//! The driver manifest — the udiprops-equivalent sidecar
//! (docs/servers.md §6 step 2, §11.5): the declarative passport a
//! driver arrives with, parsed fail-closed like the environment
//! validates udiprops before the first entry into driver code.
//!
//! The grammar is a **strict XML subset** — one root element, five
//! element types, no free text, no unknown anything:
//!
//! ```xml
//! <?xml version="1.0"?>
//! <driver name="virtio-blk" exec="virtio_blk.elf" rank="100">
//!   <!-- the rules, most specific first: the effective rank is the
//!        manifest rank plus the best rule's specificity penalty -->
//!   <match bus="pci" id="1af4:1001"/>
//!   <match bus="pci" class="010002"/>
//!   <match bus="pci" subclass="0100"/>
//!   <irq line="32"/>
//!   <irq route="inta"/>
//!   <dma pages="64" bits="32"/>
//!   <quiesce bar="0" offset="34" size="1" value="00"/>
//! </driver>
//! ```
//!
//! * `driver` (root, exactly one): `name` (`[a-z0-9._-]{1,31}`,
//!   required), `exec` (the image's file name in [`DRIVER_DIR`], required), `rank`
//!   (`u32`, default 1 000 000 — worse than any explicit one), `sha256`
//!   (optional, 64 lowercase hex — the **image pin**: when present, the
//!   spawn pipeline hashes the image as it streams to Link and refuses
//!   a mismatch — a sidecar may name an image exactly, never
//!   approximately), `class` (optional — the **serving class**, the
//!   role the driver's service contract speaks: a core name
//!   `stream`/`block`/`net`/`rtc`/`power`, or an **extension class**
//!   `vvvv:llll` — the defining vendor's PCI-SIG id and its own number,
//!   `ffff:llll` for a local role; absent = untyped, claimable by slot
//!   but never by role), `version` (optional, `1..=65535`, default 1 —
//!   the interface revision served; only with `class`), `stem`
//!   (optional, `[a-z]{1,15}` — the automatic name stem of an extension
//!   class, `npu` → `npu0`; a core class keeps devabi's), `shape`
//!   (optional, DRIVER-MODEL.md §2 — `task` (default): the driver runs
//!   as its own process, the spawn pipeline; `library`: tier S — the
//!   driver is a shared object hosted by its **class server**, which
//!   receives the device by `DEVICE_HANDOFF` and serves clients over
//!   shared memory; requires `class`, the handoff's addressee. `app` —
//!   tier H, a driver with registers inside an application — is
//!   refused by name: it needs per-client revocation and DMA isolation
//!   the kernel does not give yet. Tier L (logical libraries, no
//!   hardware) never reaches SRV.Dev: there is no device to match.
//! * `match` (at least one): `bus="pci"` plus exactly one selector —
//!   `id="vvvv:dddd"` (the exact vendor:device), `class="cccccc"`
//!   (the 24-bit class:subclass:prog-if triple) or `subclass="cccc"`
//!   (the 16-bit pair).
//! * `irq` (≤ 4): **exactly one** of `line` — a GSI claimed for the
//!   driver verbatim — or `route` — the function's INTx pin
//!   (`inta`…`intd`), resolved against the machine's baked routing
//!   facts (`dev.route.N`, config.rs) at spawn time. A `line` is a
//!   machine-specific override; a `route` is the portable claim —
//!   the manifest says what the device asserts, the machine says
//!   where it lands.
//! * `dma` (≤ 1): `pages` — the pool quota in 4 KiB page-equivalents
//!   (default 16); `bits` — the engine's DMA addressable bits
//!   16..=64 (default 64; 32 marks a legacy engine).
//! * `quiesce` (≤ 16): the abort program's MMIO store — `bar` the
//!   BAR's number in the function's header (decimal 0..=5; a memory
//!   BAR, a 64-bit one by its low half), `offset` the byte offset in it (hex, aligned by `size`), `size` the
//!   width (1, 2, 4 or 8), `value` the word (hex, ≤ `2·size`
//!   nibbles). SRV.Dev runs it on the driver's death and on a planned
//!   release, without re-entering the driver.
//! * `handback` (≤ 1): the store that gives the firmware's screen back
//!   from a video card, in the words of `quiesce`. SRV.Dev names it to the
//!   kernel when it starts the driver (`PANIC_WRITE`); a panic does it
//!   before it draws its text, when nobody else runs any more. For a card
//!   without that BAR it names nothing.
//! * `memory` (≤ 1): `pages` — the heap's fund in 4 KiB pages, a pool
//!   apart from `dma`'s (the driver's allocator draws from it, DMA
//!   buffers from the DMA fund). Absent: one fund for both.
//! * `drain` (≤ 1, no attributes): the driver speaks the DRAIN
//!   handshake (`devabi::DEV_DRAIN_OP` → `DEV_DRAIN_DONE`). A planned
//!   release drains only such a driver (bounded by
//!   `dev.drain.deadline_ms`); any other is killed at once.
//!
//! Unknown elements, unknown attributes, missing attributes, stray
//! text, duplicate singletons, malformed values and an empty rule set
//! are all parse errors — a driver whose passport does not parse never
//! reaches the matching table (fail-closed). The subset is fixed
//! small **for security**: the parser rejects `<!DOCTYPE` and
//! `<!ENTITY` declarations outright (no DTDs, no internal or external
//! entities, no expansion), rejects every other `<!...>` construct,
//! accepts no character references (`&` in a value is an error — the
//! paths and numbers a manifest carries never need escaping) and
//! accepts no CDATA sections. Attribute values are double-quoted;
//! whitespace between tokens is insignificant.

use alloc::string::String;
use alloc::vec::Vec;

use crate::pci::FunctionInfo;

/// One sidecar is one page — the FS transfer unit.
pub const MANIFEST_MAX: usize = 4096;
/// The `name` length cap.
pub const NAME_MAX: usize = 31;
/// The `exec` path length cap.
pub const EXEC_MAX: usize = 63;
/// The rank an absent `rank` attribute means: worse than any explicit one.
pub const RANK_DEFAULT: u32 = 1_000_000;
/// The DMA pool quota (4 KiB page-equivalents) an absent `pages`
/// attribute means.
pub const DMA_PAGES_DEFAULT: u32 = 16;
/// The DMA addressable bits an absent `bits` attribute means.
pub const DMA_BITS_DEFAULT: u8 = 64;
/// The load purse's quota — the whole upper bound of one driver image's
/// LINK_LOAD draw, cut as its **own** sub-pool before the load starts
/// (never the DMA budget's sibling in one fund).
///
/// The v1 draw model this bounds (pinned by the link host tests and the
/// smoke): every mapped page costs its frame **plus one page-equivalent
/// of frame-object shadow** — the load draws one order-0 page at a
/// time; the load maps the image's span pages plus the 16-page stack,
/// and the page-table walk, the task body (TCB + kernel stack + UTCB +
/// the first cap block), the birthright capability blocks and Link's
/// own scratch-window chain ride the same purse. A load that would
/// exceed it refuses at its own stage (`LINK_E_RESOURCES` — the spawn
/// fails before anything is built): the manifest's DMA budget is
/// intact by construction, not by calibration. An image that outgrows
/// this bound is refused loudly, and the spawner is free to raise it —
/// the manifest's `dma pages` never pays for the loader's business.
///
/// The bound's arithmetic, measured on the first live load
/// (drv-net.elf, 19 file pages — the 2026-11-12 drain curve):
/// the window rides (`2 × file pages`), the segment frames — the
/// image is drawn a second time per `memsz` page (`2 × memsz pages`,
/// ≈ the file's own again), the 64 KiB stack (`32`), the new task's
/// root/page tables (`≈ 8`) and the birthright cap blocks (`≈ 3`).
/// drv-net's true draw was 127 of a 128 purse — one order-0 ask short.
/// drv-usb (the stick's controller, crab-usb + SCSI + HID: ≈ 600 KB
/// file, ≈ 620 KB memsz) draws ≈ 2·151 + 2·155 + 43 ≈ 655: 1024 covers
/// it with headroom. The purse is transient (the load's own currency,
/// cached between spawns), never the driver's.
///
/// Derived from the image's own size (2026-12-08; it was a fixed 1024,
/// raised by hand as drivers grew): the read pages + the segment pages
/// (≈ the file again, a quarter more for `.bss`) + stack, page tables
/// and cap blocks. drv-net (19 file pages) → 144, drv-usb (151) → 705.
pub const fn load_purse_pages(image_bytes: u64) -> u64 {
    let file = image_bytes.div_ceil(4096);
    2 * file + 2 * file + file / 4 + LOAD_PURSE_FIXED
}

/// The image-independent part of the purse: the 64 KiB stack (16),
/// TLS (≤ 8), the new task's page tables (≈ 8), cap blocks (≈ 3) and
/// headroom.
pub const LOAD_PURSE_FIXED: u64 = 64;

/// The specificity penalties (UDI's exact > subsystem > class).
pub const PENALTY_CLASS24: u32 = 1000;
pub const PENALTY_SUBCLASS16: u32 = 2000;
/// A vendor-scoped class rule sits between the exact id and the bare
/// class: it names whose silicon, so it outranks a rule any vendor's
/// device would satisfy.
pub const PENALTY_VENDOR_CLASS24: u32 = 500;
pub const PENALTY_VENDOR_SUBCLASS16: u32 = 700;

/// The most quiesce steps one manifest declares (a bounded program —
/// the kill path never runs an unbounded one).
pub const QUIESCE_MAX: usize = 16;

/// One quiesce-program step: one MMIO store, executed by the manager
/// over its own BAR-frame authority when the driver dies (or is
/// released) — UDI's `udi_pio_abort_sequence` as manifest data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuiesceOp {
    /// The BAR's number in the function's header, as a data sheet and
    /// `lspci` name it.
    pub bar: u8,
    /// The byte offset inside the BAR span (aligned by `size`).
    pub offset: u64,
    /// The store width in bytes: 1, 2, 4 or 8.
    pub size: u8,
    /// The word to store.
    pub value: u64,
}

/// One match rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchRule {
    /// `<match bus="pci" id="vvvv:dddd"/>` — the exact function identity.
    Exact { vendor: u16, device: u16 },
    /// Platform hardware ID in compressed EISA format.
    Platform { hid: u32 },
    /// `<match bus="pci" class="cccccc"/>` — the 24-bit triple.
    Class { class_code: u32 },
    /// `<match bus="pci" subclass="cccc"/>` — the 16-bit pair.
    Subclass { class_sub: u16 },
    /// `<match bus="pci" vendor="vvvv" class="cccccc"/>` — the triple,
    /// but only from this vendor.
    VendorClass { vendor: u16, class_code: u32 },
    /// `<match bus="pci" vendor="vvvv" subclass="cccc"/>` — the pair,
    /// but only from this vendor (a GPU family without an id list).
    VendorSubclass { vendor: u16, class_sub: u16 },
}

impl MatchRule {
    /// Whether the rule claims this function.
    pub fn matches(&self, f: &FunctionInfo) -> bool {
        match *self {
            MatchRule::Exact { vendor, device } => {
                f.vendor == vendor && f.device_id == device
            }
            MatchRule::Platform { .. } => false,
            MatchRule::Class { class_code } => f.class_code == class_code,
            MatchRule::Subclass { class_sub } => (f.class_code >> 8) == class_sub as u32,
            MatchRule::VendorClass { vendor, class_code } => {
                f.vendor == vendor && f.class_code == class_code
            }
            MatchRule::VendorSubclass { vendor, class_sub } => {
                f.vendor == vendor && (f.class_code >> 8) == class_sub as u32
            }
        }
    }

    pub fn matches_platform(&self, hid: u32) -> bool {
        matches!(*self, MatchRule::Platform { hid: expected } if hid == expected)
    }

    /// The specificity penalty the rule adds to the manifest's rank.
    pub const fn penalty(&self) -> u32 {
        match *self {
            MatchRule::Exact { .. } | MatchRule::Platform { .. } => 0,
            MatchRule::Class { .. } => PENALTY_CLASS24,
            MatchRule::Subclass { .. } => PENALTY_SUBCLASS16,
            MatchRule::VendorClass { .. } => PENALTY_VENDOR_CLASS24,
            MatchRule::VendorSubclass { .. } => PENALTY_VENDOR_SUBCLASS16,
        }
    }
}

/// One IRQ claim. Either form claims exactly one GSI for the driver;
/// the spawn resolves both into lines before the kernel hears anything
/// (the birthright carries lines, never pins — the kernel's ABI does
/// not grow).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqSpec {
    /// `<irq line="N"/>` — the machine-specific claim, claimed
    /// verbatim (an override for a machine whose routing the loader
    /// has not baked yet, or a quirk).
    Line(u32),
    /// `<irq route="inta"/>` — the portable claim: the function's
    /// pin (0 = INTA … 3 = INTD), resolved against the baked routing
    /// facts at spawn time.
    Route(u8),
    /// `<irq route="inta" optional="yes"/>` — the same pin, but a
    /// machine without the routing fact drops the line instead of
    /// refusing the spawn: for drivers that wire MSI/MSI-X themselves
    /// and keep INTx only as a fallback (real boards often bake no
    /// INTx route at all).
    RouteIfKnown(u8),
}

/// One routing fact the loader bakes as config data (`dev.route.N`,
/// config.rs): the function `ecam`'s INT`pin` lands on GSI `gsi`.
/// Machine policy as data — the loader owns the ACPI/MADT knowledge
/// on real hardware, the config states the smoke's map, and the
/// manager never guesses a formula.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteFact {
    /// The function's ECAM id (`(bus << 8) | (device << 3) | fn`).
    pub ecam: u64,
    /// The INTx pin, 0 = INTA … 3 = INTD.
    pub pin: u8,
    /// The GSI the machine routes the pin to.
    pub gsi: u32,
}

/// The driver's form (DRIVER-MODEL.md §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Shape {
    /// Its own process — the spawn pipeline (the default).
    #[default]
    Task,
    /// Tier S: a shared object in its class server, handed the device
    /// by `DEVICE_HANDOFF` — never spawned.
    Library,
}

/// One parsed manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub name: String,
    /// The driver ELF's FS path (opened by Dev in its own session for
    /// the auto path; the `DEV_LOAD` caller's session rides its cap).
    pub exec: String,
    /// The image pin: the expected lowercase-hex SHA-256 of `exec`'s
    /// bytes, when the sidecar states one. The spawn pipeline streams
    /// the image through one ride frame and refuses a mismatch
    /// (`DEV_E_BAD_MANIFEST` — the manifest lied about its own image).
    pub sha256: Option<heapless::String<64>>,
    /// The manifest-declared rank (conflict resolution between
    /// drivers; smaller = prioritaire).
    pub rank: u32,
    /// The serving class (`class="stream|block|net"`, the role the
    /// driver's service contract speaks; `DEV_CLASS_NONE` = untyped —
    /// claimable by slot, never by role).
    pub serving_class: u32,
    /// The interface version the driver serves its class at
    /// (`version="N"`, default [`devabi::DEV_VERSION_DEFAULT`]; `0` when
    /// untyped).
    pub iface_version: u16,
    /// The extension class's automatic-name stem (`stem="npu"`).
    pub stem: Option<String>,
    /// The driver's form (`shape="task|library"`, DRIVER-MODEL §2).
    pub shape: Shape,
    pub rules: Vec<MatchRule>,
    /// The IRQ claims (manifest order is the birthright order).
    pub irqs: Vec<IrqSpec>,
    /// The DMA pool quota in 4 KiB page-equivalents.
    pub dma_pages: u32,
    /// The engine's DMA addressable bits (16..=64): the constraints
    /// the driver's sessions build their arenas under.
    pub dma_bits: u8,
    /// `<memory pages="N"/>` (7.10): the heap's own fund, apart from the
    /// DMA one — granted as a second pool badged `POOL_BADGE_HEAP`. `0`
    /// (absent): the DMA fund backs the heap too, as before.
    pub memory_pages: u32,
    /// The abort program: MMIO stores the manager executes when the
    /// driver dies or is released (empty = nothing to stop).
    pub quiesce: Vec<QuiesceOp>,
    /// `<handback>`: the store with which a dying kernel takes the screen
    /// back from this driver.
    pub handback: Option<QuiesceOp>,
    /// `<media/>`: the driver announces storage media to the FS server.
    /// The spawn conveys Dev's FS media sender (`ROLE_SERVICE`, badge
    /// `FS_MEDIA_BRAND`) — the only FS authority a driver can get, and
    /// only when its manifest says it serves media.
    pub media: bool,
    /// `<autostart/>`: Dev spawns this driver automatically at boot for
    /// every matching `Present` device without waiting for a client `CLAIM`.
    pub autostart: bool,
    /// `<drain/>` (2026-12-12): the driver answers `DEV_DRAIN_OP` — it
    /// quiesces on the word and says `DEV_DRAIN_DONE`. Only such a driver
    /// gets the handshake before a release's kill; any other is killed at
    /// once (waiting out a deadline for a word that never comes is waste).
    pub drain: bool,
    /// `<grant service="timer"/>`: the spawn conveys a sender of SRV.Timer
    /// (`ROLE_SERVICE`, badge `TIMER_SERVICE_BRAND`).
    pub timer: bool,
    /// `<grant service="reset"/>`: the spawn conveys a sender of Dev's
    /// door branded with this function's reset brand
    /// (`devabi::dev_reset_brand`) — the right to ask `DEV_OP_RESET`
    /// for this device and no other (a GPU driver's recovery lever).
    pub reset: bool,
    /// The package's firmware (`<firmware name pin/>`, declaration
    /// order): staged into frames at spawn, granted as `ROLE_FIRMWARE`.
    pub firmware: Vec<FirmwareRef>,
    /// `<grant service="dev"/>`: the spawn conveys a sender of Dev's own
    /// catalog door (`ROLE_SERVICE`, badge `DEV_BRAND_SERVICE`) — for a
    /// driver that also provides a class, as drv-usb provides `input`
    /// for its HID devices.
    pub catalog: bool,
    /// How the driver takes its interrupts (`<irq msi="…"/>`).
    pub msi: Msi,
}

/// Whether the driver signals through MSI/MSI-X (it arms them itself
/// through its device cap) rather than an INTx line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Msi {
    /// Not said: the `<irq>` lines are what the driver needs.
    #[default]
    Unstated,
    /// `<irq route="inta" msi="preferred"/>`: MSI first, the line only a
    /// fallback — a machine (or a card plugged in later) without the
    /// route drops it instead of refusing the spawn.
    Preferred,
    /// `<irq msi="required"/>`: no line at all, the driver works with
    /// MSI or not at all.
    Required,
}

/// The services a driver may be granted (`<grant service="…"/>`):
/// the senders Dev itself holds and may convey. A closed list — an
/// unknown name is a parse refusal.
/// `timer` (7.11, 2026-12-12): SRV.Timer's sender — deadlines and sleeps
/// for a driver's timeouts. The other services the plan named have no
/// driver-facing plane yet: srv-log has no door (it drains the kernel's
/// log ring), input and display drivers serve through the catalog
/// (`PROVIDE`/`CLAIM_CLASS`) — their servers' client brands are not a
/// driver's to hold.
pub const GRANTABLE: &[&str] = &["dev", "media", "timer", "reset"];

/// The manifest's IRQ claims resolved to GSI lines against the baked
/// routing facts: a `line` claim passes through, a `route` claim
/// looks the function's pin up. A route the machine cannot answer is
/// `None` — the spawn refuses (the manifest claimed a routing the
/// loader never baked; the client sees `DEV_E_BAD_MANIFEST`). The
/// answer rides the caller's stack: at most
/// [`devabi::DRIVER_BIRTHRIGHT_IRQ_MAX`] lines, the birthright's own
/// cap.
pub fn resolved_lines(
    manifest: &Manifest,
    ecam: u64,
    routes: &[RouteFact],
) -> Option<([u32; devabi::DRIVER_BIRTHRIGHT_IRQ_MAX], usize)> {
    let mut lines = [0u32; devabi::DRIVER_BIRTHRIGHT_IRQ_MAX];
    let mut live = 0usize;
    for irq in &manifest.irqs {
        let route = |pin: u8| {
            routes.iter().find(|fact| fact.ecam == ecam && fact.pin == pin).map(|fact| fact.gsi)
        };
        let line = match irq {
            IrqSpec::Line(line) => *line,
            IrqSpec::Route(pin) => route(*pin)?,
            IrqSpec::RouteIfKnown(pin) => match route(*pin) {
                Some(gsi) => gsi,
                None => continue,
            },
        };
        lines[live] = line;
        live += 1;
    }
    Some((lines, live))
}

/// A signed driver manifest's size: the text, NUL-padded, then the
/// 64-byte Ed25519 signature — `mimoza-sign app-sidecar`'s page.
pub const SIGNED_LEN: usize = 4096;

/// Verifies and parses a signed driver manifest (the image's fork):
/// the signature over `SHA-256(image) ‖ SHA-256(text)` must check out
/// against `key`. The manifest that comes out pins the image's digest,
/// so a spawn re-checks the bytes it loads.
pub fn admit_signed(
    bytes: &[u8],
    image_digest: &[u8; 32],
    key: &[u8; 32],
) -> Result<Manifest, ParseError> {
    use sha2::{Digest, Sha256};
    if bytes.len() != SIGNED_LEN {
        return Err(ParseError("unsigned"));
    }
    let (head, tail) = bytes.split_at(SIGNED_LEN - 64);
    let text = &head[..head.iter().position(|&b| b == 0).unwrap_or(head.len())];
    let sig: [u8; 64] = tail.try_into().map_err(|_| ParseError("unsigned"))?;
    let text_digest: [u8; 32] = Sha256::digest(text).into();
    let gate = permgate::LocalGate::new(*key, true);
    if gate.verdict(image_digest, &text_digest, &sig) != permgate::Admit::Admitted {
        return Err(ParseError("bad signature"));
    }
    let mut manifest = Manifest::parse(text)?;
    let mut pin = heapless::String::new();
    for b in image_digest {
        let _ = core::fmt::Write::write_fmt(&mut pin, format_args!("{b:02x}"));
    }
    if manifest.sha256.as_ref().is_some_and(|own| *own != pin) {
        return Err(ParseError("sha256 is not the signed image's"));
    }
    manifest.sha256 = Some(pin);
    Ok(manifest)
}

/// Why a sidecar refused to parse. The reason is a stable string for
/// the server log; the client sees `DEV_E_BAD_MANIFEST`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError(pub &'static str);

impl Manifest {
    /// The image's path: [`DRIVER_DIR`] and the sidecar's `exec`.
    pub fn exec_path(&self) -> String {
        alloc::format!("{DRIVER_DIR}/{}", self.exec)
    }

    /// Parses one sidecar page. Fail-closed: every deviation from the
    /// grammar is an error, never a guess.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        if bytes.len() > MANIFEST_MAX {
            return Err(ParseError("sidecar exceeds one page"));
        }
        let doc = Xml::scan(bytes)?;
        doc.require_element("driver", |driver| {
            check_keys(&doc, driver, &["name", "exec", "rank", "sha256", "class", "version", "stem", "shape"])?;
            let name = doc.attr(driver, "name")?;
            let exec = doc.attr(driver, "exec")?;
            let sha256 = match doc.attr_opt(driver, "sha256")? {
                Some(value) => Some(parse_sha256(value)?),
                None => None,
            };
            let rank = match doc.attr_opt(driver, "rank")? {
                Some(value) => parse_u32(value, u32::MAX)?,
                None => RANK_DEFAULT,
            };
            let serving_class = match doc.attr_opt(driver, "class")? {
                Some(value) => parse_serving_class(value)?,
                None => devabi::DEV_CLASS_NONE,
            };
            let typed = serving_class != devabi::DEV_CLASS_NONE;
            let iface_version = match doc.attr_opt(driver, "version")? {
                Some(_) if !typed => return Err(ParseError("version without a class")),
                Some(value) => match parse_u32(value, u16::MAX as u32)? {
                    0 => return Err(ParseError("version zero")),
                    v => v as u16,
                },
                None if typed => devabi::DEV_VERSION_DEFAULT,
                None => 0,
            };
            let stem = match doc.attr_opt(driver, "stem")? {
                Some(_) if !devabi::dev_class_is_ext(serving_class) => {
                    return Err(ParseError("stem on a core or absent class"))
                }
                Some(value) if devabi::dev_stem_valid(value) => {
                    Some(String::from_utf8_lossy(value).into_owned())
                }
                Some(_) => return Err(ParseError("bad stem")),
                None => None,
            };
            let shape = match doc.attr_opt(driver, "shape")? {
                None | Some(b"task") => Shape::Task,
                Some(b"library") if typed => Shape::Library,
                Some(b"library") => return Err(ParseError("library shape without a class")),
                Some(b"app") => return Err(ParseError("tier H (app shape) is not available")),
                Some(_) => return Err(ParseError("bad shape")),
            };
            let mut rules = Vec::new();
            let mut irqs = Vec::new();
            let mut dma: Option<(u32, u8)> = None;
            let mut quiesce = Vec::new();
            let mut handback = None;
            let mut media = false;
            let mut autostart = false;
            let mut drain = false;
            let mut memory_pages = 0u32;
            let mut timer = false;
            let mut reset = false;
            let mut firmware: Vec<FirmwareRef> = Vec::new();
            let mut catalog = false;
            let mut msi = Msi::Unstated;
            for child in doc.children(driver)? {
                let tag = doc.tag(child);
                match tag {
                    "match" => rules.push(parse_match(&doc, child)?),
                    "irq" => {
                        check_keys(&doc, child, &["line", "route", "msi"])?;
                        let said = match doc.attr_opt(child, "msi")? {
                            None => Msi::Unstated,
                            Some(b"preferred") => Msi::Preferred,
                            Some(b"required") => Msi::Required,
                            Some(_) => return Err(ParseError("irq msi is preferred or required")),
                        };
                        if said != Msi::Unstated {
                            if msi != Msi::Unstated {
                                return Err(ParseError("duplicate irq msi"));
                            }
                            msi = said;
                        }
                        if said == Msi::Required {
                            check_keys(&doc, child, &["msi"])?;
                            continue;
                        }
                        let optional = said == Msi::Preferred;
                        if irqs.len() >= devabi::DRIVER_BIRTHRIGHT_IRQ_MAX {
                            return Err(ParseError("too many irq lines"));
                        }
                        // Exactly one of the two forms — a claim with
                        // both (or neither) is a typo, not a policy.
                        match (doc.attr_opt(child, "line")?, doc.attr_opt(child, "route")?) {
                            (Some(_), None) if optional => {
                                return Err(ParseError("a fixed irq line takes no msi"));
                            }
                            (Some(value), None) => {
                                // GSI lines fit 24 bits on every
                                // machine we boot.
                                irqs.push(IrqSpec::Line(parse_u32(value, 1 << 24)?));
                            }
                            (None, Some(value)) => {
                                let pin = parse_pin(value)?;
                                irqs.push(if optional { IrqSpec::RouteIfKnown(pin) } else { IrqSpec::Route(pin) });
                            }
                            (Some(_), Some(_)) => {
                                return Err(ParseError("irq has both line and route"));
                            }
                            (None, None) => {
                                return Err(ParseError("irq without a line or route"));
                            }
                        }
                    }
                    "memory" => {
                        check_keys(&doc, child, &["pages"])?;
                        if memory_pages != 0 {
                            return Err(ParseError("duplicate memory"));
                        }
                        memory_pages = parse_u32(doc.attr(child, "pages")?, 1 << 22)?;
                        if memory_pages == 0 {
                            return Err(ParseError("memory pages must be nonzero"));
                        }
                    }
                    "dma" => {
                        check_keys(&doc, child, &["pages", "bits"])?;
                        if dma.is_some() {
                            return Err(ParseError("duplicate dma"));
                        }
                        let pages = match doc.attr_opt(child, "pages")? {
                            Some(value) => parse_u32(value, 1 << 22)?,
                            None => DMA_PAGES_DEFAULT,
                        };
                        let bits = match doc.attr_opt(child, "bits")? {
                            Some(value) => {
                                // The range check owns the message:
                                // the parse cap stays above the range.
                                let bits = parse_u32(value, 99)?;
                                if !(16..=64).contains(&bits) {
                                    return Err(ParseError("dma bits out of range"));
                                }
                                bits as u8
                            }
                            None => DMA_BITS_DEFAULT,
                        };
                        dma = Some((pages, bits));
                    }
                    "handback" => {
                        if handback.is_some() {
                            return Err(ParseError("duplicate handback"));
                        }
                        handback = Some(parse_quiesce(&doc, child)?);
                    }
                    "quiesce" => {
                        check_keys(&doc, child, &["bar", "offset", "size", "value"])?;
                        if quiesce.len() >= QUIESCE_MAX {
                            return Err(ParseError("too many quiesce steps"));
                        }
                        quiesce.push(parse_quiesce(&doc, child)?);
                    }
                    "firmware" => {
                        if firmware.len() >= FIRMWARE_MAX {
                            return Err(ParseError("too many firmware files"));
                        }
                        let fw = parse_firmware(&doc, child)?;
                        if firmware.iter().any(|f| f.name == fw.name) {
                            return Err(ParseError("duplicate firmware name"));
                        }
                        firmware.push(fw);
                    }
                    "grant" => {
                        check_keys(&doc, child, &["service"])?;
                        let flag = match doc.attr(child, "service")? {
                            b"dev" => &mut catalog,
                            b"media" => &mut media,
                            b"timer" => &mut timer,
                            b"reset" => &mut reset,
                            _ => return Err(ParseError("grant names an unknown service")),
                        };
                        if *flag {
                            return Err(ParseError("duplicate grant"));
                        }
                        *flag = true;
                    }
                    "autostart" => {
                        check_keys(&doc, child, &[])?;
                        if autostart {
                            return Err(ParseError("duplicate autostart"));
                        }
                        autostart = true;
                    }
                    "drain" => {
                        check_keys(&doc, child, &[])?;
                        if drain {
                            return Err(ParseError("duplicate drain"));
                        }
                        drain = true;
                    }
                    _ => return Err(ParseError("unknown element")),
                }
            }
            if rules.is_empty() {
                return Err(ParseError("no match rules"));
            }
            Ok(Manifest {
                name: parse_name(name)?,
                exec: parse_exec(exec)?,
                sha256,
                rank,
                serving_class,
                iface_version,
                stem,
                shape,
                rules,
                irqs,
                dma_pages: dma.map(|(pages, _)| pages).unwrap_or(DMA_PAGES_DEFAULT),
                dma_bits: dma.map(|(_, bits)| bits).unwrap_or(DMA_BITS_DEFAULT),
                memory_pages,
                quiesce,
                handback,
                media,
                autostart,
                drain,
                timer,
                reset,
                firmware,
                catalog,
                msi,
            })
        })
    }

    /// The best rule's effective rank against this function, or `None`
    /// when no rule claims it. The best rule is the most specific one
    /// (the smallest penalty — a driver states its rank once, its
    /// rules' specificity is the ladder UDI defined).
    pub fn effective_platform_rank(&self, hid: u32) -> Option<u32> {
        self.rules
            .iter()
            .any(|rule| rule.matches_platform(hid))
            .then_some(self.rank)
    }

    pub fn effective_rank(&self, f: &FunctionInfo) -> Option<u32> {
        self.rules
            .iter()
            .filter(|r| r.matches(f))
            .map(|r| r.penalty())
            .min()
            .map(|penalty| self.rank.saturating_add(penalty))
    }
}

/// The `class` attribute: a core name (devabi's closed vocabulary —
/// GIO-stream, GIO-volume, NIC_ABI, the platform protocols) or an
/// extension class `vvvv:llll` (vendor nonzero — the core range is
/// devabi's, named, never numbered). Anything else is a typo, not a
/// policy.
fn parse_serving_class(value: &[u8]) -> Result<u32, ParseError> {
    if value.len() == 9 && value[4] == b':' {
        let vendor = parse_hex(&value[..4], 4, 4, 0xFFFF)?;
        let local = parse_hex(&value[5..], 4, 4, 0xFFFF)?;
        if vendor == 0 {
            return Err(ParseError("extension class with vendor 0"));
        }
        return Ok(devabi::dev_class_ext(vendor as u16, local as u16));
    }
    match value {
        b"stream" => Ok(devabi::DEV_CLASS_STREAM),
        b"block" => Ok(devabi::DEV_CLASS_BLOCK),
        b"net" => Ok(devabi::DEV_CLASS_NET),
        b"rtc" => Ok(devabi::DEV_CLASS_RTC),
        b"power" => Ok(devabi::DEV_CLASS_POWER),
        b"input" => Ok(devabi::DEV_CLASS_INPUT),
        b"display" => Ok(devabi::DEV_CLASS_DISPLAY),
        b"audio" => Ok(devabi::DEV_CLASS_AUDIO),
        _ => Err(ParseError("unknown serving class")),
    }
}

/// The per-element schema check: every attribute on the node must be
/// one the element defines (XML would ignore unknown attributes —
/// fail-closed refuses them, the same rule the line grammar had).
fn check_keys(doc: &Xml, node: usize, known: &[&str]) -> Result<(), ParseError> {
    for key in doc.attr_keys(node) {
        if !known.iter().any(|k| k.as_bytes() == key) {
            return Err(ParseError("unknown attribute"));
        }
    }
    Ok(())
}

/// `parse_match`: the bus attribute is the selector's dictionary; the
/// one selector attribute decides the rule (a missing selector or two
/// are errors — a rule that matches nothing or everything by typo is
/// worse than no rule).
fn parse_match(doc: &Xml, element: usize) -> Result<MatchRule, ParseError> {
    check_keys(doc, element, &["bus", "id", "vendor", "class", "subclass", "hid"])?;
    let bus = doc.attr(element, "bus")?;
    if bus == b"platform" {
        check_keys(doc, element, &["bus", "hid"])?;
        let hid: &[u8; 7] = doc.attr(element, "hid")?.try_into().map_err(|_| ParseError("invalid platform HID"))?;
        return nomad::boot::eisa_id(hid).map(|hid| MatchRule::Platform { hid })
            .ok_or(ParseError("invalid platform HID"));
    }
    if doc.attr_opt(element, "hid")?.is_some() { return Err(ParseError("HID requires platform bus")); }
    if bus != b"pci" {
        return Err(ParseError("match names an unknown bus"));
    }
    let id = doc.attr_opt(element, "id")?;
    let class = doc.attr_opt(element, "class")?;
    let subclass = doc.attr_opt(element, "subclass")?;
    let vendor = match doc.attr_opt(element, "vendor")? {
        Some(v) => Some(parse_hex(v, 4, 4, 0xFFFF)? as u16),
        None => None,
    };
    if vendor.is_some() && id.is_some() {
        return Err(ParseError("an exact id already names its vendor"));
    }
    match (id, class, subclass) {
        (None, Some(class), None) if vendor.is_some() => Ok(MatchRule::VendorClass {
            vendor: vendor.unwrap(),
            class_code: parse_hex(class, 6, 6, 0xFF_FFFF)?,
        }),
        (None, None, Some(subclass)) if vendor.is_some() => Ok(MatchRule::VendorSubclass {
            vendor: vendor.unwrap(),
            class_sub: parse_hex(subclass, 4, 4, 0xFFFF)? as u16,
        }),
        (None, None, None) if vendor.is_some() => Err(ParseError("vendor wants a class or subclass")),
        (Some(id), None, None) => {
            let Some(colon) = id.iter().position(|&b| b == b':') else {
                return Err(ParseError("exact rule has no ':'"));
            };
            Ok(MatchRule::Exact {
                vendor: parse_hex(trim(&id[..colon]), 1, 4, 0xFFFF)? as u16,
                device: parse_hex(trim(&id[colon + 1..]), 1, 4, 0xFFFF)? as u16,
            })
        }
        (None, Some(class), None) => Ok(MatchRule::Class {
            // The class rule carries its full width — a class triple
            // is six digits (a shorter literal is a typo, not a
            // smaller class).
            class_code: parse_hex(class, 6, 6, 0xFF_FFFF)?,
        }),
        (None, None, Some(subclass)) => Ok(MatchRule::Subclass {
            class_sub: parse_hex(subclass, 4, 4, 0xFFFF)? as u16,
        }),
        _ => Err(ParseError("match wants exactly one selector")),
    }
}

/// `parse_quiesce`: `bar` (decimal 0..=5), `offset` (hex, aligned by
/// the width), `size` (1, 2, 4 or 8) and `value` (hex, at most
/// `2·size` nibbles). Fail-closed: a misaligned offset or an
/// overflowing value is a parse error, not a skipped step.
fn parse_quiesce(doc: &Xml, element: usize) -> Result<QuiesceOp, ParseError> {
    check_keys(doc, element, &["bar", "offset", "size", "value"])?;
    let bar = parse_u32(doc.attr(element, "bar")?, 5)? as u8;
    let size = parse_u32(doc.attr(element, "size")?, 8)? as u8;
    if !matches!(size, 1 | 2 | 4 | 8) {
        return Err(ParseError("quiesce size is not a width"));
    }
    let offset = parse_hex64(doc.attr(element, "offset")?, 1, 8, 0xFFFF_FFFF)?;
    if offset % size as u64 != 0 {
        return Err(ParseError("quiesce offset is misaligned"));
    }
    let value = parse_hex64(
        doc.attr(element, "value")?,
        1,
        (size as usize) * 2,
        u64::MAX >> (64 - size as u64 * 8),
    )?;
    Ok(QuiesceOp { bar, offset, size, value })
}

// ---------------------------------------------------------------------------
// The XML subset scanner: elements, attributes, comments — and nothing
// else. Every construct outside the subset is an error, and the two
// dangerous ones (DOCTYPE, ENTITY) are rejected by name before the
// generic `<!...>` rejection, so the error messages read like policy.
// ---------------------------------------------------------------------------

/// One scanned document: a flat arena of nodes (the root at 0, then
/// children in document order — the manifests have no depth beyond
/// one level, so the scan enforces it and [`Xml::children`] is the
/// root's list).
pub struct Xml {
    /// `(tag name, self-closing)` per node.
    tags: Vec<(Vec<u8>, bool)>,
    /// `(node, key, value)` — attributes in document order.
    attrs: Vec<(usize, Vec<u8>, Vec<u8>)>,
}

impl Xml {
    /// Scans one document. Rejects: DOCTYPE and ENTITY (by the generic
    /// `<!` rule — no DTDs, no internal or external entities, no
    /// expansion), every other `<!...>` construct, processing
    /// instructions other than the optional `<?xml ...?>` prolog,
    /// character references (any `&` inside a value), CDATA, stray
    /// text, nesting, mismatched close tags, duplicate attributes,
    /// unclosed tags, quotes other than `"`.
    pub fn scan(bytes: &[u8]) -> Result<Self, ParseError> {
        let mut doc = Self { tags: Vec::new(), attrs: Vec::new() };
        // The optional prolog: exactly one, exactly first.
        let mut rest = Self::skip_insignificant(bytes)?;
        if let Some(tail) = rest.strip_prefix(b"<?xml") {
            let Some(close) = tail.windows(2).position(|w| w == b"?>") else {
                return Err(ParseError("declaration construct rejected"));
            };
            rest = Self::skip_insignificant(&tail[close + 2..])?;
        }
        let mut depth = 0usize; // 0 = before the root, 1 = inside it
        loop {
            rest = Self::skip_insignificant(rest)?;
            let Some((&b'<', tail)) = rest.split_first() else {
                return Err(ParseError("unterminated document"));
            };
            match tail.first() {
                // DOCTYPE, ENTITY, CDATA and every other declaration
                // construct — rejected by the construct, not by where
                // it happened to appear (the prolog was stripped above,
                // so no `<?` and no `<!` is ever legal here).
                Some(&b'!') | Some(&b'?') => {
                    return Err(ParseError("declaration construct rejected"))
                }
                _ => {}
            }
            if tail.first() == Some(&b'/') {
                // A close tag: name, `>`.
                let (name, after) = Self::name(tail.split_at(1).1)?;
                let after = Self::expect_gt(after)?;
                if depth != 1 {
                    return Err(ParseError("stray close tag"));
                }
                if doc.root_tag() != name {
                    return Err(ParseError("mismatched close tag"));
                }
                // Only whitespace and comments may follow the root.
                Self::skip_insignificant(after)?;
                return Ok(doc);
            }
            // An open tag: name, attributes, `>` or `/>`.
            let (name, after) = Self::name(tail)?;
            let root_open = depth == 0;
            let node = doc.tags.len();
            let mut self_closing = false;
            let mut rest_after_tag = after;
            loop {
                let trimmed = Self::skip_insignificant_tag_ws(rest_after_tag)?;
                match trimmed.first() {
                    Some(&b'>') => {
                        rest_after_tag = trimmed.split_at(1).1;
                        break;
                    }
                    Some(&b'/') => {
                        let (_, after_slash) = trimmed.split_at(1);
                        rest_after_tag = Self::expect_gt(after_slash)?;
                        self_closing = true;
                        break;
                    }
                    Some(_) => {
                        let (key, value, next) = Self::attribute(trimmed)?;
                        if doc
                            .attrs
                            .iter()
                            .filter(|(n, _, _)| *n == node)
                            .any(|(_, k, _)| k.as_slice() == key)
                        {
                            return Err(ParseError("duplicate attribute"));
                        }
                        doc.attrs.push((node, key.to_vec(), value.to_vec()));
                        rest_after_tag = next;
                    }
                    None => return Err(ParseError("tag without '>'")),
                }
            }
            doc.tags.push((name.to_vec(), self_closing));
            if root_open {
                if self_closing {
                    // A self-closing root is a manifest with no rules.
                    return Err(ParseError("no match rules"));
                }
                depth = 1;
            } else {
                // Children are leaves: a non-self-closing child would
                // nest.
                if !self_closing {
                    return Err(ParseError("elements do not nest"));
                }
            }
            rest = rest_after_tag;
        }
    }

    /// Whitespace and comments are insignificant; everything else that
    /// is not `<` is stray text (the manifests carry no content).
    fn skip_insignificant(mut rest: &[u8]) -> Result<&[u8], ParseError> {
        loop {
            let Some(at) = rest.iter().position(|&b| b == b'<') else {
                if rest.iter().all(|&b| b.is_ascii_whitespace()) {
                    return Ok(&rest[rest.len()..]);
                }
                return Err(ParseError("stray text outside the root"));
            };
            if rest[..at].iter().any(|&b| !b.is_ascii_whitespace()) {
                return Err(ParseError("stray text outside the root"));
            }
            rest = &rest[at..];
            if rest.starts_with(b"<!--") {
                let tail = &rest[4..];
                let Some(close) = tail.windows(3).position(|w| w == b"-->") else {
                    return Err(ParseError("unterminated comment"));
                };
                rest = &tail[close + 3..];
                continue;
            }
            return Ok(rest);
        }
    }

    /// Whitespace inside a tag (no comments there — the subset keeps
    /// tags comment-free).
    fn skip_insignificant_tag_ws(mut rest: &[u8]) -> Result<&[u8], ParseError> {
        while let Some((&b, tail)) = rest.split_first() {
            if b.is_ascii_whitespace() {
                rest = tail;
            } else {
                break;
            }
        }
        Ok(rest)
    }

    /// A tag or attribute name: ASCII name characters only (a
    /// non-ASCII byte is outside the subset, not a valid name).
    fn name(rest: &[u8]) -> Result<(&[u8], &[u8]), ParseError> {
        let len = rest
            .iter()
            .position(|&b| {
                !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
            })
            .unwrap_or(rest.len());
        if len == 0 {
            return Err(ParseError("missing name"));
        }
        Ok((&rest[..len], &rest[len..]))
    }

    /// One `key="value"` attribute. Values are double-quoted; a `&`
    /// or `<` inside is rejected (no character references — the
    /// manifest carries no escaping).
    fn attribute(rest: &[u8]) -> Result<(&[u8], &[u8], &[u8]), ParseError> {
        let (key, tail) = Self::name(rest)?;
        let tail = Self::skip_insignificant_tag_ws(tail)?;
        let Some((&b'=', tail)) = tail.split_first() else {
            return Err(ParseError("attribute without '='"));
        };
        let tail = Self::skip_insignificant_tag_ws(tail)?;
        let Some((&b'"', tail)) = tail.split_first() else {
            return Err(ParseError("attribute value is not double-quoted"));
        };
        let Some(end) = tail.iter().position(|&b| b == b'"') else {
            return Err(ParseError("unterminated attribute value"));
        };
        let value = &tail[..end];
        if value.iter().any(|&b| b == b'&' || b == b'<') {
            return Err(ParseError("attribute value has a rejected character"));
        }
        Ok((key, value, &tail[end + 1..]))
    }

    fn expect_gt(rest: &[u8]) -> Result<&[u8], ParseError> {
        match rest.split_first() {
            Some((&b'>', tail)) => Ok(tail),
            _ => Err(ParseError("tag without '>'")),
        }
    }

    // -- The tree queries the manifest parser uses -------------------

    /// The root element's tag (bytes). The caller compares names.
    pub fn root_tag(&self) -> &[u8] {
        &self.tags[0].0
    }

    /// Runs `f` against the root after checking its tag name.
    pub fn require_element<T>(
        &self,
        name: &str,
        f: impl FnOnce(usize) -> Result<T, ParseError>,
    ) -> Result<T, ParseError> {
        if self.root_tag() != name.as_bytes() {
            return Err(ParseError("the root element is wrong"));
        }
        f(0)
    }

    /// The root's children in document order (the manifest's depth is
    /// one — the scanner enforces it).
    pub fn children(&self, _parent: usize) -> Result<Vec<usize>, ParseError> {
        Ok((1..self.tags.len()).collect())
    }

    /// A node's tag name.
    pub fn tag(&self, node: usize) -> &str {
        core::str::from_utf8(&self.tags[node].0).unwrap_or("")
    }

    /// A required attribute of `node`.
    pub fn attr(&self, node: usize, key: &str) -> Result<&[u8], ParseError> {
        self.attr_opt(node, key)?.ok_or(ParseError("missing attribute"))
    }

    /// An optional attribute of `node` (`None` = absent).
    pub fn attr_opt(&self, node: usize, key: &str) -> Result<Option<&[u8]>, ParseError> {
        Ok(self
            .attrs
            .iter()
            .find(|(n, k, _)| *n == node && k.as_slice() == key.as_bytes())
            .map(|(_, _, v)| v.as_slice()))
    }

    /// The node's attribute keys (the per-element schema check the
    /// parser runs: every key must be one of the element's own).
    pub fn attr_keys(&self, node: usize) -> Vec<&[u8]> {
        self.attrs
            .iter()
            .filter(|(n, _, _)| *n == node)
            .map(|(_, k, _)| k.as_slice())
            .collect()
    }
}

// ---------------------------------------------------------------------------
// The grammar's value parsers (no std, no regex — the grammar is that small)
// ---------------------------------------------------------------------------

/// Trims ASCII spaces and tabs both ways.
fn trim(mut line: &[u8]) -> &[u8] {
    while let Some((&b, tail)) = line.split_first() {
        if b == b' ' || b == b'\t' || b == b'\r' {
            line = tail;
        } else {
            break;
        }
    }
    while let Some((&b, head)) = line.split_last() {
        if b == b' ' || b == b'\t' || b == b'\r' {
            line = head;
        } else {
            break;
        }
    }
    line
}

/// `[a-z0-9._-]{1,31}`.
fn parse_name(value: &[u8]) -> Result<String, ParseError> {
    if value.is_empty() || value.len() > NAME_MAX {
        return Err(ParseError("name length out of range"));
    }
    for &b in value {
        if !matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-') {
            return Err(ParseError("name has a bad character"));
        }
    }
    Ok(String::from_utf8_lossy(value).into_owned())
}

/// The most firmware files one driver package declares.
pub const FIRMWARE_MAX: usize = 24;
/// The longest firmware file name (`[A-Za-z0-9._-]`).
pub const FIRMWARE_NAME_MAX: usize = 47;
/// The largest single firmware file Dev will stage (GPU microcode runs
/// to a few hundred KiB; a bigger file is a mistake, not a blob).
pub const FIRMWARE_FILE_MAX: u64 = 8 << 20;

/// One firmware file of a driver package (`<firmware name pin/>`): the
/// file's name in the package and the **content address** the signed
/// manifest vouches for. The manifest's signature covers the pins, so
/// a file is trusted exactly when it hashes to its pin — the package
/// directory needs no signatures of its own (the app manifest's
/// `<lib pin>` rule, for microcode).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareRef {
    pub name: String,
    pub pin: [u8; 32],
}

impl FirmwareRef {
    /// The word the driver finds its file by in the tranche
    /// (`devabi::dev_name_hash` of the name).
    pub fn name_word(&self) -> u64 {
        devabi::dev_name_hash(self.name.as_bytes())
    }
}

/// Where a driver package keeps its firmware: next to the images, a
/// directory named after the driver (`/system/drv/<name>.fw/`) — the
/// package is the driver's own, the way a Windows driver package
/// carries its microcode, and the place is the system's word.
pub fn firmware_dir(driver_name: &str) -> String {
    alloc::format!("{DRIVER_DIR}/{driver_name}.fw")
}

fn parse_firmware(doc: &Xml, element: usize) -> Result<FirmwareRef, ParseError> {
    check_keys(doc, element, &["name", "pin"])?;
    let name = doc.attr(element, "name")?;
    if name.is_empty()
        || name.len() > FIRMWARE_NAME_MAX
        || name[0] == b'.'
        || !name.iter().all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ParseError("bad firmware name"));
    }
    let hex = parse_sha256(doc.attr(element, "pin")?)?;
    let mut pin = [0u8; 32];
    for (i, byte) in pin.iter_mut().enumerate() {
        let hi = hex_val(hex.as_bytes()[2 * i]).ok_or(ParseError("sha256 has a bad digit"))?;
        let lo = hex_val(hex.as_bytes()[2 * i + 1]).ok_or(ParseError("sha256 has a bad digit"))?;
        *byte = (hi * 16 + lo) as u8;
    }
    Ok(FirmwareRef { name: String::from_utf8_lossy(name).into_owned(), pin })
}

/// Where every driver image lives. A sidecar names the file alone: the
/// place is the system's word, so no sidecar can point the manager at
/// an image outside of it.
pub const DRIVER_DIR: &str = "/system/drv";

/// A driver image's file name: `[A-Za-z0-9._-]`, no leading dot,
/// `<= EXEC_MAX` bytes.
fn parse_exec(value: &[u8]) -> Result<String, ParseError> {
    if value.is_empty() || value.len() > EXEC_MAX {
        return Err(ParseError("exec length out of range"));
    }
    if value[0] == b'.'
        || !value.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ParseError("exec is not a bare file name"));
    }
    Ok(String::from_utf8_lossy(value).into_owned())
}

/// A decimal u32 below `cap`.
fn parse_u32(value: &[u8], cap: u32) -> Result<u32, ParseError> {
    if value.is_empty() || value.len() > 10 {
        return Err(ParseError("number out of range"));
    }
    let mut n: u64 = 0;
    for &b in value {
        let Some(d) = (b as char).to_digit(10) else {
            return Err(ParseError("number has a non-digit"));
        };
        n = n * 10 + d as u64;
    }
    if n > cap as u64 {
        return Err(ParseError("number out of range"));
    }
    Ok(n as u32)
}

/// One hex nibble.
fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

/// A hex literal of `min..=max` nibbles below `cap`.
fn parse_hex(value: &[u8], min: usize, max: usize, cap: u32) -> Result<u32, ParseError> {
    if value.len() < min || value.len() > max {
        return Err(ParseError("hex literal out of range"));
    }
    let mut n: u32 = 0;
    for &b in value {
        n = n * 16 + hex_val(b).ok_or(ParseError("hex literal has a bad digit"))?;
    }
    if n > cap {
        return Err(ParseError("hex literal out of range"));
    }
    Ok(n)
}

/// A hex literal of `min..=max` nibbles below `cap` (the quiesce
/// program's 64-bit values).
fn parse_hex64(value: &[u8], min: usize, max: usize, cap: u64) -> Result<u64, ParseError> {
    if value.len() < min || value.len() > max {
        return Err(ParseError("hex literal out of range"));
    }
    let mut n: u64 = 0;
    for &b in value {
        n = n * 16 + hex_val(b).ok_or(ParseError("hex literal has a bad digit"))? as u64;
    }
    if n > cap {
        return Err(ParseError("hex literal out of range"));
    }
    Ok(n)
}

/// The image pin's strict form: exactly 64 lowercase hex digits (the
/// signer's `refresh` emits the same shape — the comparison is
/// byte-for-byte, never a guess about case).
fn parse_sha256(value: &[u8]) -> Result<heapless::String<64>, ParseError> {
    if value.len() != 64 {
        return Err(ParseError("sha256 is not 64 digits"));
    }
    for &b in value {
        if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return Err(ParseError("sha256 has a bad digit"));
        }
    }
    // SAFETY: none — the fixed-capacity string's builder.
    let mut out = heapless::String::new();
    for &b in value {
        let _ = out.push(b as char);
    }
    Ok(out)
}

/// An `irq route` pin letter: `inta`…`intd` → 0…3 (the vocabulary is
/// fixed — the manifest names the pin, never the number).
fn parse_pin(value: &[u8]) -> Result<u8, ParseError> {
    match value {
        b"inta" => Ok(0),
        b"intb" => Ok(1),
        b"intc" => Ok(2),
        b"intd" => Ok(3),
        _ => Err(ParseError("irq route names no pin")),
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::format;

    /// The house sidecars: every `.drv` in the drivers tree parses
    /// against the frozen grammar (a manifest the parser refuses is
    /// a build failure, not a runtime surprise).
    #[test]
    fn the_shape_is_task_by_default_library_needs_a_class_and_app_refuses() {
        let m = |extra: &str| alloc::format!(
            "<driver name=\"k\" exec=\"k\" {extra}><match bus=\"pci\" id=\"1af4:1052\"/></driver>"
        );
        assert_eq!(parse(&m("")).unwrap().shape, Shape::Task);
        assert_eq!(parse(&m("shape=\"task\"")).unwrap().shape, Shape::Task);
        assert_eq!(parse(&m("class=\"block\" shape=\"library\"")).unwrap().shape, Shape::Library);
        assert!(parse(&m("shape=\"library\"")).is_err(), "the handoff needs an addressee");
        assert!(parse(&m("class=\"block\" shape=\"app\"")).is_err(), "tier H is refused by name");
        assert!(parse(&m("shape=\"Task\"")).is_err(), "the closed dictionary");
    }

    #[test]
    fn every_sidecar_in_the_tree_parses() {
        // The test's cwd is the crate dir; the drivers tree is the
        // sibling of `servers` at the workspace root (the port's
        // layout — the old tree lived one `userspace/` deeper).
        let drivers = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .map(|root| root.join("drivers"))
            .expect("the repo root");
        let mut checked = 0;
        for entry in std::fs::read_dir(drivers)
            .expect("the drivers tree exists")
            .flatten()
        {
            // The sidecars ride their driver crates' directories: one
            // level down (userspace/drivers/<name>/<name>.drv).
            let Some(dir) = entry.path().to_str().map(alloc::string::String::from) else {
                continue;
            };
            for sidecar in std::fs::read_dir(&dir)
                .expect("the driver crate's directory exists")
                .flatten()
            {
                let path = sidecar.path();
                let Some(ext) = path.extension() else {
                    continue;
                };
                if ext != "drv" {
                    continue;
                }
                let bytes = std::fs::read(&path).expect("the sidecar reads");
                match Manifest::parse(&bytes) {
                    Ok(_) => checked += 1,
                    Err(e) => panic!(
                        "{} refuses to parse: {:?}",
                        path.display(),
                        e
                    ),
                }
            }
        }
        assert!(checked >= 2, "at least the serial and ahci sidecars checked");
    }

    fn virtio_blk() -> FunctionInfo {
        FunctionInfo {
            bus: 0,
            device: 2,
            function: 0,
            vendor: 0x1AF4,
            device_id: 0x1001,
            class_code: 0x0100_02,
            revision: 0,
            header_type: 0,
            multi_function: false,
        }
    }

    fn parse(text: &str) -> Result<Manifest, ParseError> {
        Manifest::parse(text.as_bytes())
    }

    #[test]
    fn the_house_manifest_parses_word_for_word() {
        let m = parse(concat!(
            "<?xml version=\"1.0\"?>\n",
            "<driver name=\"virtio-blk\" exec=\"virtio_blk.elf\" rank=\"100\">\n",
            "  <match bus=\"pci\" id=\"1af4:1001\"/>\n",
            "  <match bus=\"pci\" id=\"1af4:1042\"/>\n",
            "  <irq line=\"32\"/>\n",
            "  <dma pages=\"64\"/>\n",
            "</driver>\n",
        ))
        .expect("the house manifest parses");
        assert_eq!(m.name, "virtio-blk");
        assert_eq!(m.exec, "virtio_blk.elf");
        assert_eq!(m.exec_path(), "/system/drv/virtio_blk.elf");
        assert_eq!(m.rank, 100);
        assert_eq!(
            m.rules,
            alloc::vec![
                MatchRule::Exact { vendor: 0x1AF4, device: 0x1001 },
                MatchRule::Exact { vendor: 0x1AF4, device: 0x1042 },
            ]
        );
        assert_eq!(m.irqs, alloc::vec![IrqSpec::Line(32)]);
        assert_eq!(m.dma_pages, 64);
        assert_eq!(m.dma_bits, DMA_BITS_DEFAULT);
        assert!(m.quiesce.is_empty());
    }

    #[test]
    fn platform_rules_match_hids_and_keep_pci_selectors_separate() {
        let rtc = parse(r#"<driver name="rtc" exec="rtc" class="rtc"><match bus="platform" hid="PNP0B00"/></driver>"#).unwrap();
        assert_eq!(rtc.serving_class, devabi::DEV_CLASS_RTC);
        assert_eq!(
            rtc.effective_platform_rank(nomad::boot::plat::RTC_CMOS),
            Some(RANK_DEFAULT)
        );
        assert_eq!(
            rtc.effective_platform_rank(nomad::boot::plat::ACPI_POWER),
            None
        );
        assert!(!rtc.rules[0].matches(&virtio_blk()));
        let power = parse(r#"<driver name="power" exec="power" class="power"><match bus="platform" hid="NMD0001"/></driver>"#).unwrap();
        assert_eq!(power.serving_class, devabi::DEV_CLASS_POWER);
        let ps2 = parse(r#"<driver name="ps2" exec="ps2" class="input"><match bus="platform" hid="PNP0303"/></driver>"#).unwrap();
        assert_eq!(ps2.serving_class, devabi::DEV_CLASS_INPUT);
        for selector in [
            r#"bus="platform" hid="PNP0B00" id="1:1""#,
            r#"bus="pci" hid="PNP0B00""#,
            r#"bus="platform" hid="invalid""#,
        ] {
            let text = alloc::format!("<driver name=\"x\" exec=\"x\"><match {selector}/></driver>");
            assert!(parse(&text).is_err());
        }
    }

    #[test]
    fn extension_classes_carry_version_and_stem() {
        let npu = parse(
            "<driver name=\"npu\" exec=\"npu\" class=\"10ee:0001\" version=\"3\" stem=\"npu\"><match bus=\"pci\" id=\"10ee:9038\"/></driver>",
        )
        .unwrap();
        assert_eq!(npu.serving_class, devabi::dev_class_ext(0x10EE, 1));
        assert_eq!(npu.iface_version, 3);
        assert_eq!(npu.stem.as_deref(), Some("npu"));
        let blk = parse("<driver name=\"b\" exec=\"b\" class=\"block\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>").unwrap();
        assert_eq!(blk.iface_version, devabi::DEV_VERSION_DEFAULT);
        assert_eq!(blk.stem, None);
        for bad in [
            r#"class="0000:0001""#,
            r#"class="10ee:01""#,
            r#"class="block" stem="disk""#,
            r#"stem="npu""#,
            r#"version="2""#,
            r#"class="10ee:0001" version="0""#,
            r#"class="10ee:0001" stem="npu1""#,
            r#"class="10ee:0001" version="70000""#,
        ] {
            let text = alloc::format!("<driver name=\"x\" exec=\"x\" {bad}><match bus=\"pci\" id=\"1af4:1001\"/></driver>");
            assert!(parse(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn vendor_scoped_class_rules_claim_one_vendors_display_adapters() {
        let navi = FunctionInfo {
            vendor: 0x1002,
            device_id: 0x731F,
            class_code: 0x03_00_00,
            ..virtio_blk()
        };
        let nvidia = FunctionInfo { vendor: 0x10DE, ..navi };
        let by_class = parse(
            "<driver name=\"amdgpu\" exec=\"a.elf\" class=\"display\"><match bus=\"pci\" vendor=\"1002\" class=\"030000\"/></driver>",
        )
        .unwrap();
        assert_eq!(by_class.serving_class, devabi::DEV_CLASS_DISPLAY);
        assert_eq!(by_class.effective_rank(&navi), Some(by_class.rank + PENALTY_VENDOR_CLASS24));
        assert_eq!(by_class.effective_rank(&nvidia), None, "another vendor's GPU is not claimed");
        let by_sub = parse(
            "<driver name=\"amdgpu\" exec=\"a.elf\"><match bus=\"pci\" vendor=\"1002\" subclass=\"0300\"/></driver>",
        )
        .unwrap();
        assert_eq!(by_sub.effective_rank(&navi), Some(by_sub.rank + PENALTY_VENDOR_SUBCLASS16));
        assert_eq!(by_sub.effective_rank(&nvidia), None);
        // Exact < vendor class < vendor subclass < class < subclass.
        assert!(PENALTY_VENDOR_CLASS24 < PENALTY_VENDOR_SUBCLASS16);
        assert!(PENALTY_VENDOR_SUBCLASS16 < PENALTY_CLASS24);
        for bad in [
            r#"vendor="1002""#,
            r#"vendor="1002" id="1002:731f""#,
            r#"vendor="102" class="030000""#,
            r#"vendor="1002" class="0300""#,
        ] {
            let text = alloc::format!("<driver name=\"x\" exec=\"x\"><match bus=\"pci\" {bad}/></driver>");
            assert!(parse(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_serving_class_declares_the_role_and_refuses_typos() {
        // The three roles name themselves; an absent attribute is the
        // honest untyped driver (claimable by slot, never by role).
        let net = parse(
            "<driver name=\"n\" exec=\"n.elf\" class=\"net\"><match bus=\"pci\" id=\"1af4:1041\"/></driver>",
        )
        .unwrap();
        assert_eq!(net.serving_class, devabi::DEV_CLASS_NET);
        let blk = parse(
            "<driver name=\"b\" exec=\"b.elf\" class=\"block\"><match bus=\"pci\" class=\"010600\"/></driver>",
        )
        .unwrap();
        assert_eq!(blk.serving_class, devabi::DEV_CLASS_BLOCK);
        let tty = parse(
            "<driver name=\"s\" exec=\"s.elf\" class=\"stream\"><match bus=\"pci\" class=\"070002\"/></driver>",
        )
        .unwrap();
        assert_eq!(tty.serving_class, devabi::DEV_CLASS_STREAM);
        let untyped = parse(
            "<driver name=\"u\" exec=\"u.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        )
        .unwrap();
        assert_eq!(untyped.serving_class, devabi::DEV_CLASS_NONE);

        // The vocabulary is closed: anything else is a typo, not a
        // policy (a wrong class word would misroute a role claim).
        assert_eq!(
            parse("<driver name=\"x\" exec=\"x.elf\" class=\"storage\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>")
                .err(),
            Some(ParseError("unknown serving class"))
        );
    }

    #[test]
    fn irq_claims_parse_in_both_forms_and_refuse_the_rest() {
        // The portable form: a pin, resolved at spawn time.
        let m = parse(
            "<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/><irq route=\"inta\"/><irq route=\"intd\"/></driver>",
        )
        .unwrap();
        assert_eq!(m.irqs, alloc::vec![IrqSpec::Route(0), IrqSpec::Route(3)]);

        // The machine-specific form, unchanged.
        let m = parse(
            "<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/><irq line=\"19\"/></driver>",
        )
        .unwrap();
        assert_eq!(m.irqs, alloc::vec![IrqSpec::Line(19)]);

        // Both is a typo; neither is a typo; a bad pin is a typo.
        assert_eq!(
            parse("<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1:1\"/><irq line=\"5\" route=\"inta\"/></driver>"),
            Err(ParseError("irq has both line and route"))
        );
        assert_eq!(
            parse("<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1:1\"/><irq/></driver>"),
            Err(ParseError("irq without a line or route"))
        );
        assert_eq!(
            parse("<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1:1\"/><irq route=\"inte\"/></driver>"),
            Err(ParseError("irq route names no pin"))
        );
    }

    #[test]
    fn route_claims_resolve_against_the_baked_facts() {
        let m = parse(
            "<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1041\"/><irq line=\"7\"/><irq route=\"inta\"/><irq route=\"intc\"/></driver>",
        )
        .unwrap();
        let facts = [
            RouteFact { ecam: devabi::ecam_id(0, 3, 0), pin: 0, gsi: 19 },
            RouteFact { ecam: devabi::ecam_id(0, 3, 0), pin: 2, gsi: 21 },
        ];
        let (lines, live) =
            resolved_lines(&m, devabi::ecam_id(0, 3, 0), &facts).expect("every claim answers");
        assert_eq!((lines[..live].to_vec().as_slice(), live), (&[7u32, 19, 21][..], 3));

        // A foreign function: the route claims have no facts — the
        // resolver is all-or-nothing, the spawn refuses rather than
        // arming half the manifest's IRQs.
        assert!(resolved_lines(&m, devabi::ecam_id(0, 9, 0), &facts).is_none(),
            "a route claim the machine cannot answer refuses the whole spawn");

        // A line-only manifest resolves on any function — the
        // machine-specific form never consults the facts.
        let m = parse(
            "<driver name=\"b\" exec=\"b.elf\"><match bus=\"pci\" id=\"1af4:1041\"/><irq line=\"7\"/></driver>",
        )
        .unwrap();
        let (lines, live) =
            resolved_lines(&m, devabi::ecam_id(0, 9, 0), &facts).expect("lines pass through");
        assert_eq!((lines[..live].to_vec().as_slice(), live), (&[7u32][..], 1));

        // A fact-less machine: any route claim refuses.
        let m = parse(
            "<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1041\"/><irq route=\"inta\"/></driver>",
        )
        .unwrap();
        assert!(resolved_lines(&m, devabi::ecam_id(0, 3, 0), &[]).is_none(),
            "the manifest claimed a routing the machine never baked");
    }

    #[test]
    fn an_msi_driver_takes_the_line_only_if_there_is_one() {
        let m = parse(
            "<driver name=\"n\" exec=\"n.elf\"><match bus=\"pci\" id=\"10ec:8168\"/><irq route=\"inta\" msi=\"preferred\"/></driver>",
        )
        .unwrap();
        assert_eq!(m.irqs, alloc::vec![IrqSpec::RouteIfKnown(0)]);
        let (_, live) = resolved_lines(&m, devabi::ecam_id(7, 0, 0), &[]).expect("spawns without INTx");
        assert_eq!(live, 0);
        let facts = [RouteFact { ecam: devabi::ecam_id(7, 0, 0), pin: 0, gsi: 40 }];
        let (lines, live) = resolved_lines(&m, devabi::ecam_id(7, 0, 0), &facts).unwrap();
        assert_eq!(&lines[..live], &[40]);
        assert_eq!(
            parse("<driver name=\"n\" exec=\"n.elf\"><match bus=\"pci\" id=\"1:1\"/><irq line=\"5\" msi=\"preferred\"/></driver>"),
            Err(ParseError("a fixed irq line takes no msi"))
        );
        let m = parse("<driver name=\"n\" exec=\"n.elf\"><match bus=\"pci\" id=\"1:1\"/><irq msi=\"required\"/></driver>").unwrap();
        assert_eq!((m.msi, m.irqs.len()), (Msi::Required, 0), "no line at all");
        assert!(parse("<driver name=\"n\" exec=\"n.elf\"><match bus=\"pci\" id=\"1:1\"/><irq msi=\"required\" route=\"inta\"/></driver>").is_err());
        assert_eq!(
            parse("<driver name=\"n\" exec=\"n.elf\"><match bus=\"pci\" id=\"1:1\"/><irq route=\"inta\" msi=\"maybe\"/></driver>"),
            Err(ParseError("irq msi is preferred or required"))
        );
    }

    #[test]
    fn only_a_manifest_signed_with_the_system_key_comes_in() {
        use ed25519_compact::{KeyPair, Seed};
        use sha2::{Digest, Sha256};
        let kp = KeyPair::from_seed(Seed::new([7; 32]));
        let key: [u8; 32] = kp.pk[..].try_into().unwrap();
        let text = b"<driver name=\"r\" exec=\"r.elf\"><match bus=\"pci\" id=\"1:1\"/></driver>";
        let image: [u8; 32] = Sha256::digest(b"the image").into();
        let sign = |image: &[u8; 32], text: &[u8], kp: &KeyPair| {
            let mut msg = [0u8; 64];
            msg[..32].copy_from_slice(image);
            msg[32..].copy_from_slice(&Sha256::digest(text));
            let mut page = alloc::vec![0u8; SIGNED_LEN];
            page[..text.len()].copy_from_slice(text);
            page[SIGNED_LEN - 64..].copy_from_slice(&kp.sk.sign(msg, None)[..]);
            page
        };
        let page = sign(&image, text, &kp);
        let m = admit_signed(&page, &image, &key).expect("signed");
        assert_eq!(m.sha256.as_deref(), Some(alloc::format!("{:x}", Sha256::digest(b"the image")).as_str()));
        // Another image, another key, a changed text, no signature.
        let other: [u8; 32] = Sha256::digest(b"another").into();
        assert_eq!(admit_signed(&page, &other, &key), Err(ParseError("bad signature")));
        let stranger = KeyPair::from_seed(Seed::new([8; 32]));
        assert_eq!(admit_signed(&sign(&image, text, &stranger), &image, &key), Err(ParseError("bad signature")));
        let mut changed = page.clone();
        changed[20] ^= 1;
        assert_eq!(admit_signed(&changed, &image, &key), Err(ParseError("bad signature")));
        assert_eq!(admit_signed(text, &image, &key), Err(ParseError("unsigned")));
    }

    #[test]
    fn the_class_ladder_matches_by_specificity() {
        let exact = parse(
            "<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        )
        .unwrap();
        let class24 = parse(
            "<driver name=\"b\" exec=\"b.elf\"><match bus=\"pci\" class=\"010002\"/></driver>",
        )
        .unwrap();
        let subclass = parse(
            "<driver name=\"c\" exec=\"c.elf\"><match bus=\"pci\" subclass=\"0100\"/></driver>",
        )
        .unwrap();
        let f = virtio_blk();

        assert_eq!(exact.effective_rank(&f), Some(RANK_DEFAULT + 0));
        assert_eq!(class24.effective_rank(&f), Some(RANK_DEFAULT + PENALTY_CLASS24));
        assert_eq!(subclass.effective_rank(&f), Some(RANK_DEFAULT + PENALTY_SUBCLASS16));

        // A rule that does not claim the function contributes nothing.
        let other = parse(
            "<driver name=\"d\" exec=\"d.elf\"><match bus=\"pci\" id=\"8086:1234\"/></driver>",
        )
        .unwrap();
        assert_eq!(other.effective_rank(&f), None);

        // The best rule wins inside one manifest: exact + class lines
        // together rank by the exact one.
        let both = parse(
            "<driver name=\"e\" exec=\"e.elf\" rank=\"5\">\
             <match bus=\"pci\" class=\"010002\"/><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        )
        .unwrap();
        assert_eq!(both.effective_rank(&f), Some(5));
    }

    #[test]
    fn the_quiesce_program_parses_and_bounds_itself() {
        let m = parse(concat!(
            "<driver name=\"a\" exec=\"a.elf\">",
            "<match bus=\"pci\" id=\"1af4:1001\"/>",
            "<quiesce bar=\"0\" offset=\"34\" size=\"1\" value=\"00\"/>",
            "<quiesce bar=\"2\" offset=\"1000\" size=\"4\" value=\"deadbeef\"/>",
            "<quiesce bar=\"1\" offset=\"0\" size=\"8\" value=\"1122334455667788\"/>",
            "</driver>",
        ))
        .expect("a quiesce program parses");
        assert_eq!(
            m.quiesce,
            alloc::vec![
                QuiesceOp { bar: 0, offset: 0x34, size: 1, value: 0x00 },
                QuiesceOp { bar: 2, offset: 0x1000, size: 4, value: 0xDEAD_BEEF },
                QuiesceOp { bar: 1, offset: 0, size: 8, value: 0x1122_3344_5566_7788 },
            ]
        );
        // The dma constraints arrive with the quiesce in the same file.
        let m = parse(concat!(
            "<driver name=\"a\" exec=\"a.elf\">",
            "<match bus=\"pci\" id=\"1af4:1001\"/>",
            "<dma pages=\"32\" bits=\"32\"/>",
            "</driver>",
        ))
        .unwrap();
        assert_eq!(m.dma_pages, 32);
        assert_eq!(m.dma_bits, 32);
        // Absent lines: defaults (a polled 64-bit device).
        let bare = parse(
            "<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        )
        .unwrap();
        assert!(bare.quiesce.is_empty() && bare.handback.is_none());
        assert_eq!(bare.dma_bits, DMA_BITS_DEFAULT);
    }

    #[test]
    fn a_handback_is_one_store_in_the_words_of_a_quiesce_step() {
        let with = |steps: &str| {
            parse(&alloc::format!(
                "<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1:1\"/>{steps}</driver>"
            ))
        };
        let one = "<handback bar=\"2\" offset=\"1014\" size=\"1\" value=\"00\"/>";
        let m = with(one).unwrap();
        assert_eq!(m.handback, Some(QuiesceOp { bar: 2, offset: 0x1014, size: 1, value: 0 }));
        assert!(m.quiesce.is_empty(), "a panic's store is not the stop program");
        assert_eq!(with(&alloc::format!("{one}{one}")), Err(ParseError("duplicate handback")));
        assert_eq!(
            with("<handback bar=\"2\" offset=\"1\" size=\"2\" value=\"0\"/>"),
            Err(ParseError("quiesce offset is misaligned"))
        );
    }

    #[test]
    fn comments_and_whitespace_are_tolerated_everywhere() {
        let m = parse(concat!(
            "<!-- leading comment -->\n",
            "<?xml version=\"1.0\"?>\n",
            "<driver   name = \"a\"  exec=\"a.elf\" >\n",
            "  <!-- the only rule -->\n",
            "  <match\n    bus=\"pci\"\n    id=\"1af4:1001\"/>\n",
            "</driver>\n",
            "<!-- trailing -->\n",
        ))
        .expect("whitespace is not syntax");
        assert_eq!(m.name, "a");
        assert_eq!(m.irqs.len(), 0);
        // No prolog at all is fine.
        let bare = parse(
            "<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>",
        )
        .unwrap();
        assert_eq!(bare.name, "a");
        assert!(!bare.autostart);

        let auto = parse(
            "<driver name=\"rng\" exec=\"rng.elf\"><match bus=\"pci\" id=\"1af4:1044\"/><autostart/></driver>",
        )
        .unwrap();
        assert!(auto.autostart);
        assert_eq!(
            parse("<driver name=\"rng\" exec=\"rng.elf\"><match bus=\"pci\" id=\"1af4:1044\"/><autostart/><autostart/></driver>"),
            Err(ParseError("duplicate autostart"))
        );
    }

    #[test]
    fn the_dangerous_constructs_are_rejected_by_name() {
        let with = |decl: &str| {
            format!(
                "<?xml version=\"1.0\"?><!DOCTYPE driver [\n{decl}\n]>\
                 <driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>"
            )
        };
        assert_eq!(
            parse(&with("<!ENTITY hack \"payload\">")),
            Err(ParseError("declaration construct rejected"))
        );
        assert_eq!(
            parse(&with("<!ENTITY % remote SYSTEM \"http://x/y\">")),
            Err(ParseError("declaration construct rejected"))
        );
        // A bare DOCTYPE without the manifest parser even reaching the
        // element — the generic rejection.
        assert_eq!(
            parse("<!DOCTYPE driver><driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>"),
            Err(ParseError("declaration construct rejected"))
        );
        // CDATA is not in the subset either — at the document level
        // the construct itself is named, inside a value the rejected
        // character is.
        assert_eq!(
            parse("<![CDATA[x]]><driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>"),
            Err(ParseError("declaration construct rejected"))
        );
        assert_eq!(
            parse("<driver name=\"<![CDATA[x]]>\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>"),
            Err(ParseError("attribute value has a rejected character"))
        );
        // Character references: rejected, not expanded.
        assert_eq!(
            parse("<driver name=\"a&#38;b\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>"),
            Err(ParseError("attribute value has a rejected character"))
        );
        assert_eq!(
            parse("<driver name=\"a&amp;b\" exec=\"a.elf\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>"),
            Err(ParseError("attribute value has a rejected character"))
        );
    }

    #[test]
    fn the_grammar_refuses_every_deviation() {
        let ok = |body: &str| parse(&format!("<driver name=\"a\" exec=\"a.elf\">{body}</driver>"));
        // Missing singletons (the scanner's self-closing-root rule
        // fires before the root check).
        assert_eq!(parse("<match bus=\"pci\" id=\"1:1\"/>"), Err(ParseError("no match rules")));
        assert_eq!(
            parse("<driver name=\"a\" exec=\"a.elf\"/>"),
            Err(ParseError("no match rules"))
        );
        // A root without the required exec attribute.
        assert_eq!(
            parse("<driver name=\"a\"><match bus=\"pci\" id=\"1af4:1001\"/></driver>"),
            Err(ParseError("missing attribute"))
        );
        // The image's place is not the sidecar's to name.
        for exec in ["/a.elf", "../a.elf", "drv/a.elf", "..", ".a", ""] {
            assert!(parse(&format!("<driver name=\"a\" exec=\"{exec}\"><match bus=\"pci\" id=\"1:1\"/></driver>")).is_err());
        }
        assert!(ok("<match bus=\"pci\" id=\"1:1\"/><grant service=\"dev\"/>").unwrap().catalog);
        assert_eq!(ok("<match bus=\"pci\" id=\"1:1\"/><grant service=\"fs\"/>"), Err(ParseError("grant names an unknown service")));
        // Unknown element.
        assert_eq!(
            ok("<frob value=\"1\"/>"),
            Err(ParseError("unknown element"))
        );
        // Unknown attribute.
        assert_eq!(
            ok("<match bus=\"pci\" id=\"1af4:1001\" frob=\"1\"/>"),
            Err(ParseError("unknown attribute"))
        );
        // Duplicate singleton and duplicate attribute.
        assert_eq!(
            ok("<dma pages=\"1\"/><dma pages=\"2\"/>"),
            Err(ParseError("duplicate dma"))
        );
        assert_eq!(
            parse("<driver name=\"a\" name=\"b\" exec=\"a.elf\"><match bus=\"pci\" id=\"1:1\"/></driver>"),
            Err(ParseError("duplicate attribute"))
        );
        // The match rule's selector discipline.
        assert_eq!(
            ok("<match bus=\"usb\" id=\"1af4:1001\"/>"),
            Err(ParseError("match names an unknown bus"))
        );
        assert_eq!(
            ok("<match bus=\"pci\"/>"),
            Err(ParseError("match wants exactly one selector"))
        );
        assert_eq!(
            ok("<match bus=\"pci\" id=\"1af4\"/>"),
            Err(ParseError("exact rule has no ':'"))
        );
        assert_eq!(
            ok("<match bus=\"pci\" class=\"0100\"/>"),
            Err(ParseError("hex literal out of range"))
        );
        assert_eq!(
            ok("<match bus=\"pci\" id=\"1af4:10z1\"/>"),
            Err(ParseError("hex literal has a bad digit"))
        );
        assert_eq!(
            ok("<match bus=\"pci\" id=\"1af4:1001\" class=\"010002\"/>"),
            Err(ParseError("match wants exactly one selector"))
        );
        // Number grammar and the caps.
        assert_eq!(ok("<irq line=\"-1\"/>"), Err(ParseError("number has a non-digit")));
        assert_eq!(
            ok("<irq line=\"1\"/><irq line=\"2\"/><irq line=\"3\"/><irq line=\"4\"/><irq line=\"5\"/>"),
            Err(ParseError("too many irq lines"))
        );
        assert_eq!(
            ok("<dma pages=\"99999999999\"/>"),
            Err(ParseError("number out of range"))
        );
        assert!(matches!(
            ok("<dma bits=\"15\"/>"),
            Err(ParseError("dma bits out of range" | "number out of range"))
        ));
        assert_eq!(ok("<dma bits=\"65\"/>"), Err(ParseError("dma bits out of range")));
        // Quiesce grammar.
        assert_eq!(
            ok("<quiesce bar=\"6\" offset=\"0\" size=\"1\" value=\"0\"/>"),
            Err(ParseError("number out of range"))
        );
        assert_eq!(
            ok("<quiesce bar=\"0\" offset=\"0\" size=\"3\" value=\"0\"/>"),
            Err(ParseError("quiesce size is not a width"))
        );
        assert_eq!(
            ok("<quiesce bar=\"0\" offset=\"3\" size=\"4\" value=\"0\"/>"),
            Err(ParseError("quiesce offset is misaligned"))
        );
        assert_eq!(
            ok("<quiesce bar=\"0\" offset=\"0\" size=\"1\" value=\"100\"/>"),
            Err(ParseError("hex literal out of range"))
        );
        assert_eq!(
            ok("<quiesce bar=\"0\" offset=\"0\" size=\"4\" value=\"1122334455\"/>"),
            Err(ParseError("hex literal out of range"))
        );
        // The program is bounded.
        let mut text =
            alloc::string::String::from("<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1:1\"/>");
        for _ in 0..=QUIESCE_MAX {
            text.push_str("<quiesce bar=\"0\" offset=\"0\" size=\"1\" value=\"0\"/>");
        }
        text.push_str("</driver>");
        assert_eq!(parse(&text), Err(ParseError("too many quiesce steps")));
        // Structural refusals: unclosed, mismatched, stray text, depth.
        assert_eq!(
            parse("<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1:1\"/>"),
            Err(ParseError("unterminated document"))
        );
        assert_eq!(
            parse("<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1:1\"></irq></driver>"),
            Err(ParseError("elements do not nest"))
        );
        // And the close tag itself is matched against the root.
        assert_eq!(
            parse("<driver name=\"a\" exec=\"a.elf\"><match bus=\"pci\" id=\"1:1\"/></other>"),
            Err(ParseError("mismatched close tag"))
        );
        assert_eq!(
            parse("<driver name=\"a\" exec=\"a.elf\">hello<match bus=\"pci\" id=\"1:1\"/></driver>"),
            Err(ParseError("stray text outside the root"))
        );
        assert_eq!(
            parse("<a><b/></a>"),
            Err(ParseError("the root element is wrong")),
            "a foreign root is refused by the root check (the scanner's              one-level rule already kept <b> a leaf)"
        );
        assert_eq!(
            parse("<a><b><c/></b></a>"),
            Err(ParseError("elements do not nest")),
            "the scanner's one-level rule"
        );
        // A sidecar bigger than a page.
        let big = [b'a'; MANIFEST_MAX + 1];
        assert_eq!(
            Manifest::parse(&big),
            Err(ParseError("sidecar exceeds one page"))
        );
    }

    #[test]
    fn drain_is_declared_once_and_off_by_default() {
        let base = |extra: &str| {
            format!("<driver name=\"d\" exec=\"d.elf\"><match bus=\"pci\" id=\"1af4:1001\"/>{extra}</driver>")
        };
        assert!(!Manifest::parse(base("").as_bytes()).unwrap().drain);
        assert!(Manifest::parse(base("<drain/>").as_bytes()).unwrap().drain);
        assert!(Manifest::parse(base("<drain/><drain/>").as_bytes()).is_err());
        assert!(Manifest::parse(base("<drain ms=\"5\"/>").as_bytes()).is_err());
    }


    #[test]
    fn firmware_is_declared_with_content_pins_in_the_package() {
        let pin = "a".repeat(64);
        let text = alloc::format!(
            "<driver name=\"amdgpu-nv\" exec=\"amdgpu-nv.elf\"><match bus=\"pci\" id=\"1002:731f\"/>\
             <firmware name=\"navi10_sos.bin\" pin=\"{pin}\"/><firmware name=\"navi10_ta.bin\" pin=\"{pin}\"/></driver>"
        );
        let m = Manifest::parse(text.as_bytes()).unwrap();
        assert_eq!(m.firmware.len(), 2);
        assert_eq!(m.firmware[0].name, "navi10_sos.bin");
        assert_eq!(m.firmware[0].pin, [0xAA; 32]);
        assert_ne!(m.firmware[0].name_word(), m.firmware[1].name_word());
        assert_eq!(firmware_dir(&m.name), "/system/drv/amdgpu-nv.fw");
        for bad in [
            alloc::format!("<firmware name=\"a.bin\" pin=\"{}\"/>", "a".repeat(63)),
            alloc::format!("<firmware name=\".hidden\" pin=\"{pin}\"/>"),
            alloc::format!("<firmware name=\"../x\" pin=\"{pin}\"/>"),
            alloc::format!("<firmware name=\"a.bin\" pin=\"{}\"/>", "A".repeat(64)),
            alloc::format!("<firmware name=\"a.bin\" pin=\"{pin}\"/><firmware name=\"a.bin\" pin=\"{pin}\"/>"),
            alloc::format!("<firmware name=\"a.bin\"/>"),
        ] {
            let text = alloc::format!(
                "<driver name=\"d\" exec=\"d.elf\"><match bus=\"pci\" id=\"1:1\"/>{bad}</driver>"
            );
            assert!(Manifest::parse(text.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_reset_door_is_a_grantable_service() {
        let m = Manifest::parse(
            b"<driver name=\"d\" exec=\"d.elf\"><match bus=\"pci\" id=\"1002:731f\"/><grant service=\"reset\"/></driver>",
        )
        .unwrap();
        assert!(m.reset && !m.timer && !m.catalog);
        assert!(GRANTABLE.contains(&"reset"));
    }

    #[test]
    fn the_timer_is_a_grantable_service() {
        let m = Manifest::parse(
            b"<driver name=\"d\" exec=\"d.elf\"><match bus=\"pci\" id=\"1af4:1001\"/><grant service=\"timer\"/></driver>",
        )
        .unwrap();
        assert!(m.timer && !m.catalog && !m.media);
        assert!(GRANTABLE.contains(&"timer"));
        assert!(Manifest::parse(
            b"<driver name=\"d\" exec=\"d.elf\"><match bus=\"pci\" id=\"1af4:1001\"/><grant service=\"log\"/></driver>"
        )
        .is_err());
    }


    #[test]
    fn memory_is_a_fund_apart_from_dma() {
        let base = |extra: &str| {
            format!("<driver name=\"d\" exec=\"d.elf\"><match bus=\"pci\" id=\"1af4:1001\"/>{extra}</driver>")
        };
        assert_eq!(Manifest::parse(base("").as_bytes()).unwrap().memory_pages, 0);
        let m = Manifest::parse(base("<dma pages=\"64\"/><memory pages=\"512\"/>").as_bytes()).unwrap();
        assert_eq!((m.dma_pages, m.memory_pages), (64, 512));
        assert!(Manifest::parse(base("<memory pages=\"0\"/>").as_bytes()).is_err());
        assert!(Manifest::parse(base("<memory/>").as_bytes()).is_err());
        assert!(Manifest::parse(base("<memory pages=\"1\"/><memory pages=\"2\"/>").as_bytes()).is_err());
    }

}
