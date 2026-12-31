//! DEV_ABI — the SRV.Dev protocol (docs/servers.md §6): the device
//! manager's client surface, plus the **driver birthright contract**
//! every Dev-spawned driver discovers at its entry. The first client is
//! SRV.Sys.Init (the `DEV_LOAD` lever); the eventual ones are
//! applications asking for a device's service.
//!
//! ## Sessions
//!
//! A client is its brand: the DEV-endpoint cap the client holds was
//! minted (by SRV.Sys.Init) with the client's brand, and a successful
//! `DEV_CLAIM` mints the driver's service cap **with the same brand** —
//! the driver sees one brand per consumer class, the claimer's identity
//! rides the whole way down without Dev ever learning a name.
//!
//! ## Message layout (the invocation convention: 4 data + 4 cap slots)
//!
//! ```text
//! ENUM:     data = [op, tag, class_filter, 0]   caps = [-, -, -, -]
//!           reply data = [tag, status, count, 0]
//!           reply caps[0] = the table frame (read-only, Dev-mapped)
//! CLAIM:    data = [op, tag, device_id, 0]      caps = [-, -, -, -]
//!           reply data = [tag, status, srv_ep, 0]
//!           reply caps[0] = the driver-service client cap (cap transfer)
//! RELEASE:  data = [op, tag, device_id, 0]      caps = [-, -, -, -]
//!           reply data = [tag, status, 0, 0]
//! LOAD:     data = [op, tag, fs_handle, rank]   caps = [fs_endpoint, -, -, -]
//!           reply data = [tag, status, device_id, 0]
//! EVENTS:   data = [op, tag, since, 0]          caps = [-, -, -, -]
//!           reply data = [tag, status, count, next_seq]
//!           reply caps[0] = the ledger page frame (read-only, Dev-mapped)
//! ```
//!
//! `ENUM`'s `class_filter` is `0` (everything) or an exact 24-bit
//! class:subclass:prog-if triple. `CLAIM`/`RELEASE`'s `device_id` is
//! the ECAM encoding — `(bus << 8) | (device << 3) | function` — the
//! same word the kernel's `GRANT_DEVICE` uses, so a loader manifest, a
//! `DEV_ENUM` record and a `DEV_CLAIM` key are one vocabulary.
//! `EVENTS`'s `since` is the last sequence number the caller has seen
//! (`0` = from the beginning): the reply carries the events with a
//! greater `seq`, oldest first, as a repr(C) page in a frame cap
//! (one page for the whole ledger — drawn once, never per call, so
//! polling cannot drain the server's fund).
//! `LOAD`'s `fs_handle` names the manifest sidecar **in the caller's
//! FS session** (the FS-endpoint cap riding in caps[0] carries the
//! caller's brand — SRV.Dev reads the sidecar with the caller's
//! authority, exactly the rule SRV.Link applies to images); `rank`
//! overrides the manifest's rank when non-zero.
//!
//! ## Status codes are the protocol's stable contract
//!
//! They ride in the reply (`status = 0` on success), not in `r0`: the
//! invocation itself succeeded. The values are part of the ABI — never
//! renumber (the same rule the kernel subsystem codes, GIO and FS
//! follow; server codes never collide with the kernel's `0x100..`).
//!
//! ## The driver birthright contract
//!
//! The spawner (SRV.Dev) mints a driver's capabilities **back-to-back**
//! and passes the id of the first as the `SYS_TASK_START` argument
//! (delivered in the started task's invocation `r2`): the disk and link
//! entry contracts' template, extended from the end so the old ids stay
//! stable. Layout v3:
//!
//! | slot | cap |
//! |---|---|
//! | `arg + 0` | the driver's own proc capability (self-`SYS_MAP`) |
//! | `arg + 1` | the service endpoint (the driver WAITs here) |
//! | `arg + 2` | the device capability — exactly one function |
//! | `arg + 3 .. arg + 3 + irqs` | the IRQ line caps, manifest order |
//! | `arg + 3 + irqs` | the DMA pool (`DELEGATE` — may cut sub-pools) |
//! | `arg + 4 + irqs` | the function's config-space window: a 4 KiB
//!   device-memory frame — the ECAM sub-window the spawner mints
//!   from its own ECAM authority, exactly this function's slice |
//! | `arg + 5 + irqs ..` | the function's **BAR frames** (v3): one
//!   full-window device-memory frame per live MMIO BAR — the register
//!   files' authority, minted from the spawner's endowment (the
//!   kernel granted those frames right after the device cap) |
//!
//! The receive-side endpoint cap is granted with the brand
//! [`DRIVER_EP_BRAND`] so a driver finds it by `SYS_CAP_ENUM` without
//! positional assumptions; the device-memory frames are told apart by
//! their spans, never their positions: the config window is the 4 KiB
//! frame whose base names this function's ECAM slot
//! ([`ecam_function_slot`]), and a register file is the frame covering
//! the BAR span the driver decodes through that window
//! (`libdrv::kit`'s `window_covering`).
//!
//! **v3, closed** (the former "v2 → v3 open work"): the kernel's
//! `GRANT_DEVICE` boot grant decodes the function's MMIO BARs through
//! the platform's config-reader seam and grants the boot server a
//! device-memtype frame per page-rounded, merged BAR span — right
//! after the device capability (the frame objects are the kernel's;
//! the windows are pure authority). SRV.Dev conveys them to its
//! drivers as the birthright appendix above; a driver maps its
//! register file through a capability, never by ambient physical
//! knowledge.

#![no_std]

pub mod pltb;

/// The protocol version this crate speaks (bumped on incompatible
/// changes; a server refusing an unknown opcode replies `E_BAD_OPCODE`
/// rather than guessing).
pub const DEV_VERSION: u64 = 1;

/// The void capability id (matches `libmimoza`'s `abi::VOID_CAP`).
pub const VOID_CAP: u64 = u64::MAX;

// ---------------------------------------------------------------------------
// Request opcodes (stable — never renumber)
// ---------------------------------------------------------------------------

/// `ENUM`: the device table (optionally class-filtered) as a repr(C)
/// page in a frame cap.
pub const DEV_OP_ENUM: u64 = 1;
/// `CLAIM`: start (or join) the device's driver, take a service cap.
pub const DEV_OP_CLAIM: u64 = 2;
/// `RELEASE`: retire the device's driver (the supervisor lever).
pub const DEV_OP_RELEASE: u64 = 3;
/// `LOAD`: install a driver manifest and try it against the table.
pub const DEV_OP_LOAD: u64 = 4;
/// `EVENTS`: drain the supervision ledger — the deaths, the restart
/// verdicts, the respawn outcomes and the stop-sequence reports the
/// manager's run loop accumulates, as a repr(C) page in a frame cap.
/// The cold observability plane: the caller polls (`since` = the
/// last `seq` it saw), the server answers the newer events oldest
/// first, `next_seq` riding `result1` so a caught-up caller (`count =
/// 0`, no frame) knows where to resume.
pub const DEV_OP_EVENTS: u64 = 5;
/// `CLAIM_CLASS`: claim **by role, not slot** — the request's `key`
/// is a [`DEV_CLASS_*`] word, and the manager answers with the first
/// device (table order) whose serving class is it: a Running one is
/// joined (its service cap minted), a Present one gets its best
/// class-matching driver spawned. The reply is `CLAIM`'s own. The
/// door is `CLAIM`'s own (the same brand table).
pub const DEV_OP_CLAIM_CLASS: u64 = 6;
/// `PROVIDE`: register a **non-PCI provider** of a class — a software
/// server (a console multiplexer, a bonded NIC, a mirrored volume) or a
/// platform service — so the catalog answers it like any driven
/// device. `key` = the class key ([`dev_class_key`]: the class and the
/// provider's interface version), `aux` = the badge the provider's
/// clients are minted with (`0` = the claimer's brand, the PCI
/// drivers' rule), caps[0] = the provider's service endpoint (it must
/// carry `MINT`: every client cap is derived from it). The reply's
/// `result0` is the provider's catalog id ([`DEV_PROVIDER_BIT`] set),
/// `result1` its instance index within the class. The door is
/// `CLAIM`'s own.
pub const DEV_OP_PROVIDE: u64 = 7;
/// `DESCRIBE`: an instance's catalog card, **without claiming it** —
/// addressed exactly like `CLAIM_CLASS` (`key` the class key, `aux`
/// the selector), answered with the catalog id in `result0` and a
/// [`DevDescriptor`] word in `result1`; no cap, no spawn. The catalog
/// plane only: what a device *can do* (memory, queues, firmware) is
/// its interface's own `INFO`, asked of the claimed service.
pub const DEV_OP_DESCRIBE: u64 = 8;
/// `SUBSCRIBE`: register the conveyed endpoint cap (caps[0]) as a
/// **ledger subscriber** — every event the supervision ledger takes
/// from here on is also one fire-and-forget doorbell word there
/// ([`DEV_SUB_LINE`]; the `wire::door::IRQ` kind — the server loop's
/// only no-session lane). The hot half of `EVENTS`'s cold poll: a
/// catalog client (the input server riding `PROVIDE` arrivals) parks
/// on its own doorbell instead of polling. The reply's `result0` is
/// the live subscriber count (this one included), `result1` the
/// ledger's `next_seq` (the caller's first `since`). A dead lane is
/// its own unsubscribe (a full one misses the word and stays), and a
/// full table ([`DEV_SUB_MAX`]) answers [`DEV_E_LIMIT`].
pub const DEV_OP_SUBSCRIBE: u64 = 9;
/// `PLATFORM`: the platform device table, from `srv-acpi` alone
/// ([`DEV_BRAND_PLATFORM`]). caps[0] is a reference to the page
/// ([`pltb`]); the reply's `result0` is how many devices came in. A
/// repeat (the server restarted) brings in only what is new.
pub const DEV_OP_PLATFORM: u64 = 10;
/// `TREE` (2026-12-12): the whole catalog as a tree — PCI functions
/// under the bridges whose secondary bus they sit on, platform devices
/// and providers under the root — with the driver's name and task and
/// the instance's name, as a repr(C) page ([`DevTreeHeader`] +
/// [`DevTreeRecord`]s) in a read-only frame cap. Read-only like `ENUM`;
/// the one catalog word a [viewer](dev_is_viewer) brand reaches besides
/// `ENUM`, `DESCRIBE` and `EVENTS`. `key`/`aux` are reserved (zero).
pub const DEV_OP_TREE: u64 = 11;
/// `RESET`: reset one function of the device the caller drives (7.18).
/// `key` = the device id (it must be the one the caller's reset brand
/// names), `aux` = the mode ([`DEV_RESET_FLR`], [`DEV_RESET_POWER`],
/// [`DEV_RESET_BUS`]). The door is the [reset brand](dev_reset_brand) a
/// driver holding `<grant service="reset"/>` was minted at spawn — the
/// badge is the function, so a driver can name no other device. The
/// reply is sent after the reset finished (it takes 100 ms to a
/// second); BARs and `COMMAND` are restored, the rest (MSI, vendor
/// state) is the driver's to reprogram. Answers: `OK`; `REFUSED`
/// (not this brand's device, not running); `UNSUPPORTED` (no FLR / no
/// PM cap / no parent bridge); `IO` (the function never came back).
pub const DEV_OP_RESET: u64 = 12;
/// `RESET` modes.
pub const DEV_RESET_FLR: u64 = 1;
pub const DEV_RESET_POWER: u64 = 2;
pub const DEV_RESET_BUS: u64 = 3;
/// The mode needs something the function or its bridge does not have.
pub const DEV_E_UNSUPPORTED: u64 = 15;

/// The tag of a **reset** brand (`"dr"` in the top 16 bits); the low 48
/// bits are the function's device id. Dev mints it onto the door sender
/// it grants a `<grant service="reset"/>` driver.
pub const DEV_RESET_TAG: u16 = u16::from_le_bytes(*b"dr");

/// The reset brand of a function.
pub const fn dev_reset_brand(device_id: u64) -> u64 {
    ((DEV_RESET_TAG as u64) << 48) | (device_id & 0xFFFF_FFFF_FFFF)
}

/// The device id a reset brand names (`None` for any other brand).
pub const fn dev_reset_target(brand: u64) -> Option<u64> {
    if (brand >> 48) as u16 == DEV_RESET_TAG {
        Some(brand & 0xFFFF_FFFF_FFFF)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// The catalog plane: instances, selectors, names
// ---------------------------------------------------------------------------
//
// A class is an interface (its protocol); every device serving it is an
// **instance**. Instances are numbered per class in a stable order: the
// PCI functions in bus order first, then the providers in registration
// order. `CLAIM_CLASS`'s `aux` word is the selector — which instance:

/// The selector's kind field (bits 60..64).
pub const DEV_SEL_SHIFT: u32 = 60;
/// The selector's value field (bits 0..60).
pub const DEV_SEL_VALUE: u64 = (1 << 60) - 1;
/// Any instance (the first one that can serve) — `aux = 0`, the old
/// `CLAIM_CLASS` exactly.
pub const DEV_SEL_ANY: u64 = 0;
/// The instance with this index within the class (`stream1` = 1).
pub const DEV_SEL_INDEX: u64 = 1;
/// The instance with this catalog id (an ECAM id, or a provider id).
pub const DEV_SEL_DEVICE: u64 = 2;
/// The instance with this name ([`dev_name_hash`] of the name): an
/// automatic name (`stream0`, `net1`) or a configured alias
/// (`console`). With a name, the `CLAIM_CLASS` key may be `0` — the
/// name carries its class.
pub const DEV_SEL_NAME: u64 = 3;

/// A selector word from its kind and value.
pub const fn dev_selector(kind: u64, value: u64) -> u64 {
    (kind << DEV_SEL_SHIFT) | (value & DEV_SEL_VALUE)
}

/// The selector's `(kind, value)`.
pub const fn dev_selector_split(word: u64) -> (u64, u64) {
    (word >> DEV_SEL_SHIFT, word & DEV_SEL_VALUE)
}

/// The name hash the `DEV_SEL_NAME` selector carries: FNV-1a 64 over
/// the name's bytes, cut to the 60-bit value field.
pub const fn dev_name_hash(name: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < name.len() {
        h ^= name[i] as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    h & DEV_SEL_VALUE
}

/// The automatic name stem of a core class (`stream`, `block`, `net`,
/// `rtc`, `power`, `input`): instance `n` is `<stem><n>`. `None` for
/// an extension class — its stem is the manifest's (`stem="npu"`), the
/// configuration's, or [`dev_default_stem`]'s.
pub const fn dev_class_stem(class: u32) -> Option<&'static [u8]> {
    match class {
        DEV_CLASS_STREAM => Some(b"stream"),
        DEV_CLASS_BLOCK => Some(b"block"),
        DEV_CLASS_NET => Some(b"net"),
        DEV_CLASS_RTC => Some(b"rtc"),
        DEV_CLASS_POWER => Some(b"power"),
        DEV_CLASS_INPUT => Some(b"input"),
        DEV_CLASS_DISPLAY => Some(b"display"),
        DEV_CLASS_AUDIO => Some(b"audio"),
        _ => None,
    }
}

/// The longest stem a manifest or the configuration may give.
pub const DEV_STEM_MAX: usize = 15;

/// The stem of a class nobody named: the core stem, else
/// `x<vvvv><llll>_` (an extension class's word in hex — unique, so two
/// unnamed roles never share names). Returns the length written into
/// `out` (≥ 10 bytes).
pub fn dev_default_stem(class: u32, out: &mut [u8]) -> usize {
    if let Some(stem) = dev_class_stem(class) {
        out[..stem.len()].copy_from_slice(stem);
        return stem.len();
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out[0] = b'x';
    for i in 0..8 {
        out[1 + i] = HEX[((class >> (28 - 4 * i)) & 0xF) as usize];
    }
    out[9] = b'_';
    10
}

/// Whether `stem` is a well-formed stem: `[a-z]{1,15}`, no digits (a
/// trailing digit would make `<stem><n>` ambiguous).
pub fn dev_stem_valid(stem: &[u8]) -> bool {
    !stem.is_empty() && stem.len() <= DEV_STEM_MAX && stem.iter().all(|b| b.is_ascii_lowercase())
}

/// The automatic name `<stem><index>` into `out` (returns the length;
/// `out` must hold the stem plus 20 digits).
pub fn dev_auto_name_with(stem: &[u8], index: u64, out: &mut [u8]) -> usize {
    out[..stem.len()].copy_from_slice(stem);
    let mut digits = [0u8; 20];
    let mut n = index;
    let mut k = 0;
    loop {
        digits[k] = b'0' + (n % 10) as u8;
        k += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..k {
        out[stem.len() + i] = digits[k - 1 - i];
    }
    stem.len() + k
}

/// The automatic name of instance `index` of `class` under its default
/// stem ([`dev_default_stem`]).
pub fn dev_auto_name(class: u32, index: u64, out: &mut [u8]) -> usize {
    let mut stem = [0u8; 16];
    let n = dev_default_stem(class, &mut stem);
    dev_auto_name_with(&stem[..n], index, out)
}

/// The catalog id bit of a non-PCI provider (ECAM ids are 16 bits wide,
/// so a provider id never collides with a function's).
pub const DEV_PROVIDER_BIT: u64 = 1 << 32;

// ---------------------------------------------------------------------------
// Reply status codes (stable — never renumber)
// ---------------------------------------------------------------------------

/// Success (`status = 0` in the reply).
pub const DEV_OK: u64 = 0;
/// The opcode is not one this server speaks.
pub const DEV_E_BAD_OPCODE: u64 = 1;
/// No such `device_id` in the table.
pub const DEV_E_BAD_DEVICE: u64 = 2;
/// Nothing matches the device (no manifest, or all out-ranked).
pub const DEV_E_NO_DRIVER: u64 = 3;
/// The device is claimed/driven where it must be free — or free where
/// it must be driven (`RELEASE` of a dead device included). `CLAIM`:
/// another device behind the same bridge to conventional PCI has a
/// driver, and the IOMMU cannot tell the two apart.
pub const DEV_E_BUSY: u64 = 4;
/// The spawn pipeline failed (the half-built driver was destroyed).
pub const DEV_E_SPAWN: u64 = 5;
/// The FS or Link dialogue failed on the way.
pub const DEV_E_IO: u64 = 6;
/// A policy refusal (the device is dead, the authority absent).
pub const DEV_E_REFUSED: u64 = 7;
/// The server's own memory ran out (the enum table's frame).
pub const DEV_E_NO_MEMORY: u64 = 8;
/// The sidecar failed to parse (fail-closed, line and all).
pub const DEV_E_BAD_MANIFEST: u64 = 9;
/// `LOAD`: the `fs_handle` does not resolve in the caller's session.
pub const DEV_E_BAD_HANDLE: u64 = 10;
/// The role is wrong or unserved: a `CLAIM_CLASS` naming a class no
/// device on this machine serves (or a class word that is not one),
/// or a class-mismatched claim. The typed-contract refusal — the
/// caller asked for a role, the table has none of it.
pub const DEV_E_CLASS: u64 = 11;
/// The selector names no instance (an index past the class's count, an
/// unknown name or id, or an unknown selector kind).
pub const DEV_E_NO_INSTANCE: u64 = 12;
/// The instance (or, with `DEV_SEL_ANY`, every instance) serves the
/// class at a version older than the claim's minimum.
pub const DEV_E_VERSION: u64 = 13;
/// The table is full — here, the subscriber table ([`DEV_SUB_MAX`]).
pub const DEV_E_LIMIT: u64 = 14;

// ---------------------------------------------------------------------------
// The serving classes (the device-type vocabulary — devfs done the
// capability way: the type lives in the protocol, the name is the
// endpoint+brand)
// ---------------------------------------------------------------------------

/// The class words (stable — never renumber). A driver's manifest
/// states the class its service speaks; the registry answers by it.
pub const DEV_CLASS_NONE: u32 = 0;
/// A byte-stream device (the 16550 serial's own shape): the service
/// contract is **GIO-stream** — `INFO/READ/WRITE/FLUSH` with the
/// payload riding the invocation's frame (libdrv's `chardev`
/// surface, the serial driver's dialect).
pub const DEV_CLASS_STREAM: u32 = 1;
/// A block-volume device (AHCI's own shape): the service contract is
/// **GIO-volume** — `INFO/READ/WRITE/FLUSH` at LBA granularity, the
/// disk server's dialect (srv-disk consumes it).
pub const DEV_CLASS_BLOCK: u32 = 2;
/// A network interface (the virtio-net driver's own shape): the
/// service contract is **NIC_ABI** — the packet plane srv-net
/// consumes (`INFO` + the frame-capped RX/TX queue words).
pub const DEV_CLASS_NET: u32 = 3;
/// Platform UTC clock service (PLAT_ABI RTC).
pub const DEV_CLASS_RTC: u32 = 4;
/// Platform power service (PLAT_ABI power).
pub const DEV_CLASS_POWER: u32 = 5;
/// A human-input source (virtio-input, PS/2, USB HID, a software
/// keyboard): the service contract is **INPUT_ABI** — the driver plane
/// `OPEN_SOURCE`/`REGISTER`/`EVENT_KICK`/`OUTPUT` (INPUT.md §6), srv-input
/// the client. One class, every source: PCI, platform and virtual are
/// indistinguishable behind it.
pub const DEV_CLASS_INPUT: u32 = 6;
/// A display adapter (a GPU's scanout engine: virtio-gpu, amdgpu): the
/// service contract is the private backend protocol srv-display speaks
/// (`display_backend.nidl`) — topology, atomic test/commit, present,
/// and the vblank/hotplug events. srv-display is the one client.
pub const DEV_CLASS_DISPLAY: u32 = 7;
/// A sound card (HD Audio): the service contract is the private backend
/// protocol srv-audio speaks (`audio_backend.nidl`) — one mixed stream
/// in the server's own buffer. srv-audio is the one client.
pub const DEV_CLASS_AUDIO: u32 = 8;

/// The core classes' ceiling: `1..=0xFFFF` is devabi's own vocabulary
/// (the constants above — an unassigned core word is refused, the range
/// is reserved, never a free-for-all).
pub const DEV_CLASS_CORE_MAX: u32 = 0xFFFF;
/// The vendor of **local** extension classes (`0xFFFF` is never a
/// valid PCI-SIG vendor id): a machine's or a project's own roles,
/// unregistered anywhere — experiments, in-house accelerators.
pub const DEV_CLASS_VENDOR_LOCAL: u16 = 0xFFFF;

/// An **extension class** word: `(vendor << 16) | local`. `vendor` is
/// the PCI-SIG vendor id of whoever defines the contract (`0x10EE` —
/// an FPGA vendor's accelerator role, `0x10DE` — a GPU vendor's
/// compute queue) or [`DEV_CLASS_VENDOR_LOCAL`]; `local` is that
/// vendor's own numbering. The namespace is decentralised by an
/// allocation that already exists: a new role never edits devabi or
/// Dev — the manager treats an extension class as an opaque word and
/// the contract is between the driver and its client library.
pub const fn dev_class_ext(vendor: u16, local: u16) -> u32 {
    ((vendor as u32) << 16) | local as u32
}

/// Whether `class` is an extension class (a nonzero vendor half).
pub const fn dev_class_is_ext(class: u32) -> bool {
    class > DEV_CLASS_CORE_MAX
}

/// Whether `class` is one of devabi's assigned core classes.
pub const fn dev_class_known(class: u64) -> bool {
    class == DEV_CLASS_STREAM as u64
        || class == DEV_CLASS_BLOCK as u64
        || class == DEV_CLASS_NET as u64
        || class == DEV_CLASS_RTC as u64
        || class == DEV_CLASS_POWER as u64
        || class == DEV_CLASS_INPUT as u64
        || class == DEV_CLASS_DISPLAY as u64
        || class == DEV_CLASS_AUDIO as u64
}

/// Whether `class` names a claimable role: an assigned core class or
/// any extension class (the word-decidable half of the role checks).
pub const fn dev_class_valid(class: u64) -> bool {
    if class > u32::MAX as u64 {
        return false;
    }
    dev_class_known(class) || dev_class_is_ext(class as u32)
}

// ---------------------------------------------------------------------------
// Interface versions (the contract's revision)
// ---------------------------------------------------------------------------
//
// A class is a contract's identity; its **version** is a backward-
// compatible revision of it (v2 answers every v1 request the v1 way and
// adds ops). An incompatible change is a new class, never a new version.
// Instances declare theirs (a manifest's `version`, a PROVIDE's key, a
// platform grant's aux); a claim states the minimum it needs.

/// The version an instance has when it declares none.
pub const DEV_VERSION_DEFAULT: u16 = 1;
/// The key word's version field shift: `key = class | version << 32`.
pub const DEV_KEY_VERSION_SHIFT: u32 = 32;

/// A class key: the class word and a version (`CLAIM_CLASS`/`DESCRIBE`:
/// the minimum wanted, `0` = any; `PROVIDE`: the provider's own, `0` =
/// [`DEV_VERSION_DEFAULT`]).
pub const fn dev_class_key(class: u32, version: u16) -> u64 {
    class as u64 | (version as u64) << DEV_KEY_VERSION_SHIFT
}

/// A key's `(class, version)`; `None` when the reserved bits 48..64
/// are set.
pub const fn dev_class_key_split(key: u64) -> Option<(u32, u16)> {
    if key >> 48 != 0 {
        return None;
    }
    Some((key as u32, (key >> DEV_KEY_VERSION_SHIFT) as u16))
}

// ---------------------------------------------------------------------------
// Endpoint brands (the discovery vocabulary of SRV.Dev itself)
// ---------------------------------------------------------------------------

/// The brand of SRV.Dev's own service endpoint — the cap the server
/// WAITs on, created by the spawner with this brand so discovery by
/// `SYS_CAP_ENUM` needs no positional assumptions.
pub const DEV_BRAND_SERVICE: u64 = u32::from_le_bytes(*b"devs") as u64;
/// `srv-acpi`'s brand at Dev's door: the one sender of
/// [`DEV_OP_PLATFORM`], and nothing else there is for it.
pub const DEV_BRAND_PLATFORM: u64 = u32::from_le_bytes(*b"devp") as u64;
/// `srv-display`'s brand at Dev's door: the one claimer of
/// [`DEV_CLASS_DISPLAY`], and it claims nothing else. A video driver
/// serves a single client and cannot tell two apart (the claimed cap
/// carries the claimer's brand), so Dev decides who that client is.
/// For the way back after a lost card it may also `DESCRIBE` the class,
/// `RELEASE` the driver it claimed and `SUBSCRIBE` to the ledger.
pub const DEV_BRAND_DISPLAY: u64 = u32::from_le_bytes(*b"devv") as u64;
/// `srv-audio`'s brand at Dev's door: what [`DEV_BRAND_DISPLAY`] is for
/// the video cards, for [`DEV_CLASS_AUDIO`].
pub const DEV_BRAND_AUDIO: u64 = u32::from_le_bytes(*b"deva") as u64;

/// The one brand that claims drivers of `class`, and claims no others.
/// `None`: the class is open to every claimer.
pub const fn dev_sole_claimer(class: u32) -> Option<u64> {
    match class {
        DEV_CLASS_DISPLAY => Some(DEV_BRAND_DISPLAY),
        DEV_CLASS_AUDIO => Some(DEV_BRAND_AUDIO),
        _ => None,
    }
}

/// Whether `brand` belongs to a server that claims one class alone.
pub const fn dev_claims_one_class(brand: u64) -> bool {
    brand == DEV_BRAND_DISPLAY || brand == DEV_BRAND_AUDIO
}
/// The `aux` flag of a **platform provider** grant Init conveys to Dev
/// (`ROLE_SERVICE`, a delegable ref on the service endpoint of an
/// Init-spawned platform driver — the RTC, the power button). The low
/// 48 bits of `aux` carry the class key ([`dev_class_key`]); the entry's badge is the
/// clients' badge (the platform protocols' own brands: `rtcs`,
/// `pwrs`) — the kernel keeps a badged ref's badge through every mint,
/// so every client Dev mints from it carries exactly that badge.
pub const DEV_GRANT_PROVIDER: u64 = 1 << 63;
/// The brand SRV.Sys.Init mints the FS client cap with (Dev's session
/// at SRV.FS / SRV.Boot.ConstFS).
pub const DEV_BRAND_FS: u64 = u32::from_le_bytes(*b"devf") as u64;
/// The brand SRV.Sys.Init mints the Link client cap with.
pub const DEV_BRAND_LINK: u64 = u32::from_le_bytes(*b"devl") as u64;
/// The brand Dev grants a spawned driver's service endpoint with (the
/// receive side — the driver discovers "my service endpoint" by it).
pub const DRIVER_EP_BRAND: u64 = u32::from_le_bytes(*b"drvs") as u64;

/// The brand a driver binds its IRQ lines to its service endpoint
/// under (`SYS_IRQ_BIND`): the wait loop's notification marker — a
/// delivered `r1 = OPC_NOTIFY` with this `r0` is a line firing, not a
/// client CALL (the driver's own vocabulary, pinned here so the
/// runtime and the drivers never disagree).
pub const DRIVER_IRQ_BRAND: u64 = u32::from_le_bytes(*b"dirq") as u64;

/// The brand a driver binds its **MSI-X vectors** to its service
/// endpoint under (`SYS_MSIX_BIND`): the message-signaled twin of
/// [`DRIVER_IRQ_BRAND`] — a delivered `r1 = OPC_NOTIFY` with this
/// `r0` is a vector firing (`r2` = the **table entry**, not a GSI;
/// `r3` = the device — the kernel's payload words). No ack answers it
/// — MSI-X has no line to end; a storm is stemmed by masking the
/// entry, not by EOI.
pub const DRIVER_MSIX_BRAND: u64 = u32::from_le_bytes(*b"dmsx") as u64;

/// The brand SRV.Dev arms its drivers' death watches under
/// (`SYS_WATCH`): a delivered `r1 = OPC_NOTIFY` with this `r0` is a
/// driver task dying (`r2` = its task id), not a client CALL — the
/// manager's supervision trigger, the mirror of the driver-side
/// [`DRIVER_IRQ_BRAND`].
pub const DEV_BRAND_DEATH: u64 = u32::from_le_bytes(*b"devd") as u64;

// ---------------------------------------------------------------------------
// The driver birthright layout (see the crate docs)
// ---------------------------------------------------------------------------

/// The manifest's IRQ lines a spawn may convey (the birthright block
/// stays one page of capability ids in the worst case).
pub const DRIVER_BIRTHRIGHT_IRQ_MAX: usize = 4;

/// The ECAM encoding of a PCI function — the kernel's `GRANT_DEVICE`
/// word, the `DEV_ENUM` record key and the `DEV_CLAIM` argument, one
/// vocabulary end to end.
pub const fn ecam_id(bus: u8, device: u8, function: u8) -> u64 {
    ((bus as u64) << 8) | ((device as u64) << 3) | (function as u64)
}

/// One function's configuration-space window in the ECAM layout: 4
/// KiB, the slice the spawner mints a driver (the v2 birthright's
/// config grant).
pub const ECAM_FUNCTION_LEN: u64 = 4096;

/// The base of function `(bus, device, function)`'s 4 KiB slice inside
/// an ECAM window rooted at `ecam_base` — the sub-window grant's
/// coordinates (`SYS_CAP_MINT`'s window words).
pub const fn ecam_function_base(ecam_base: u64, bus: u8, device: u8, function: u8) -> u64 {
    ecam_base
        + ((bus as u64) << 20)
        + ((device as u64) << 15)
        + ((function as u64) << 12)
}

/// The function a 4 KiB ECAM slice at `window_base` names, when the
/// window root is 256 MiB-aligned (the firmware convention for an
/// MCFG region — QEMU's q35 `0xB000_0000` among them): `(bus, device,
/// function)` from the slice's offset inside the root. `None` — the
/// base is not page-aligned (a BAR, a byte-granular grant, garbage).
/// The decode is total otherwise (32 devices × 8 functions × 4 KiB
/// exactly tile each 1 MiB bus block): an absent function reads as
/// `0xFFFF_FFFF` through the window — the machine's answer, not the
/// decoder's — so a wrong guess fails closed at the first config read.
pub const fn ecam_function_slot(window_base: u64) -> Option<(u8, u8, u8)> {
    if window_base & (ECAM_FUNCTION_LEN - 1) != 0 {
        return None; // not page-aligned: not a slice
    }
    let offset = window_base & 0x0FFF_FFFF; // inside the 256 MiB root
    let bus = (offset >> 20) as u8;
    let device = ((offset >> 15) & 0x1F) as u8;
    let function = ((offset >> 12) & 0x7) as u8;
    Some((bus, device, function))
}

// ---------------------------------------------------------------------------
// The ENUM table (the cold management plane: repr(C) in a frame grant)
// ---------------------------------------------------------------------------

/// The table page's magic (`"MZDE"`).
pub const DEV_ENUM_MAGIC: u64 = u32::from_le_bytes(*b"MZDE") as u64;
/// The table page's layout version (v2: the `serving_class` column —
/// the role the device's best class-matching driver would serve, the
/// `CLAIM_CLASS` discovery plane).
/// v3: the `iface_version` column (the instance's interface version,
/// in v2's reserved half-word — the layout is unchanged).
pub const DEV_ENUM_VERSION: u64 = 3;
/// The most records one `DEV_ENUM` reply carries (the header plus this
/// many records fits one 4 KiB frame with room to spare).
pub const DEV_ENUM_MAX: usize = 63;

/// The device states the table reports (stable values).
pub const DEV_STATE_PRESENT: u32 = 0;
pub const DEV_STATE_RUNNING: u32 = 1;
pub const DEV_STATE_DEAD: u32 = 2;

/// The `DEV_ENUM` table page's header (the records follow, `count` of
/// them, packed `repr(C)`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevEnumHeader {
    pub magic: u64,
    pub version: u64,
    /// How many [`DevInfoRecord`]s follow.
    pub count: u64,
    pub reserved: u64,
}

/// One device row. All words naturally aligned; the record is exactly
/// 40 bytes (pinned by the tests).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevInfoRecord {
    /// The ECAM encoding — the `DEV_CLAIM`/`DEV_RELEASE` key.
    pub device_id: u64,
    /// The PCI vendor id (`0xFFFF` never appears — absent functions are
    /// not enumerated).
    pub vendor: u16,
    /// The PCI device id.
    pub device: u16,
    /// `(class << 16) | (subclass << 8) | prog_if` — the 24-bit
    /// class-code triple, the `DEV_ENUM` filter's comparison word.
    pub class_code: u32,
    /// One of [`DEV_STATE_PRESENT`]/[`DEV_STATE_RUNNING`]/[`DEV_STATE_DEAD`].
    pub state: u32,
    /// The role this device serves (v2): the running driver's declared
    /// class, or the best class-matching manifest's when present,
    /// [`DEV_CLASS_NONE`] when neither. The `CLAIM_CLASS` discovery
    /// plane — a consumer reads the table for the role, never the slot.
    pub serving_class: u32,
    pub revision: u8,
    /// The header type's low bits (0 endpoint, 1 bridge) — diagnostics;
    /// bridges are enumerated but never claimable.
    pub header_type: u8,
    /// The interface version the instance serves its class at (v3; `0`
    /// when it serves none).
    pub iface_version: u16,
    /// The driving record's index + 1 (`0` = none — present or dead).
    pub driver: u64,
}

// ---------------------------------------------------------------------------
// The TREE page (2026-12-12): the catalog for people — `devtree`
// ---------------------------------------------------------------------------

/// The tree page's magic (`"MZDT"`).
pub const DEV_TREE_MAGIC: u64 = u32::from_le_bytes(*b"MZDT") as u64;
/// The tree page's layout version.
pub const DEV_TREE_VERSION: u64 = 1;
/// The most records one `TREE` reply carries (header + records fit a
/// page; `total` in the header says how many there were).
pub const DEV_TREE_MAX: usize = 48;
/// A record's `parent` when it hangs off the root (bus 0, a bus no
/// bridge leads to, a platform device, a provider).
pub const DEV_TREE_ROOT: u64 = u64::MAX;
/// The fixed name fields' width (NUL-padded, not NUL-terminated when
/// full).
pub const DEV_NAME_LEN: usize = 16;

/// The `TREE` page's header.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevTreeHeader {
    pub magic: u64,
    pub version: u64,
    /// How many [`DevTreeRecord`]s follow.
    pub count: u64,
    /// How many the catalog holds (`> count` — the page was too small).
    pub total: u64,
}

/// One node of the tree. 80 bytes (pinned).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevTreeRecord {
    /// The catalog id: an ECAM id, a platform id, or a provider id
    /// ([`DEV_PROVIDER_BIT`]).
    pub id: u64,
    /// The parent's catalog id (a bridge's ECAM id), or [`DEV_TREE_ROOT`].
    pub parent: u64,
    /// The driver's task id (`0` — none running).
    pub driver_task: u64,
    /// The PCI class-code triple (`0` off PCI).
    pub class_code: u32,
    /// The class the instance serves ([`DEV_CLASS_NONE`] — none).
    pub serving_class: u32,
    /// PCI vendor:device (`0:0` off PCI); a platform device's `_HID`
    /// rides `id`'s own encoding.
    pub vendor: u16,
    pub device: u16,
    pub iface_version: u16,
    /// [`DEV_STATE_PRESENT`]/[`DEV_STATE_RUNNING`]/[`DEV_STATE_DEAD`].
    pub state: u8,
    /// [`DEV_SOURCE_PCI`]/[`DEV_SOURCE_PLATFORM`]/[`DEV_SOURCE_VIRTUAL`].
    pub source: u8,
    /// A bridge's secondary bus (`0` elsewhere).
    pub secondary_bus: u8,
    /// The PCI header type's low bits (0 endpoint, 1 bridge).
    pub header_type: u8,
    pub _reserved: [u8; 6],
    /// The driver's manifest name (empty — none).
    pub driver: [u8; DEV_NAME_LEN],
    /// The instance's catalog name (`net0`, `input1`; empty — serves no
    /// class).
    pub name: [u8; DEV_NAME_LEN],
}

/// The tag of a catalog **viewer**'s badge (`"dv"` in the top 16 bits):
/// the app manager mints each app holding the `devices` grant its own
/// badge under it. Dev answers such a brand `ENUM`, `DESCRIBE`,
/// `EVENTS` and `TREE` only — no claim, no release, no load.
pub const DEV_VIEWER_TAG: u16 = u16::from_le_bytes(*b"dv");

/// Whether `brand` is a catalog viewer's badge.
pub const fn dev_is_viewer(brand: u64) -> bool {
    (brand >> 48) as u16 == DEV_VIEWER_TAG
}

/// Whether a viewer brand may send `opcode` (the read-only words).
pub const fn dev_viewer_may(opcode: u64) -> bool {
    matches!(opcode, DEV_OP_ENUM | DEV_OP_DESCRIBE | DEV_OP_EVENTS | DEV_OP_TREE)
}

// ---------------------------------------------------------------------------
// The EVENTS ledger (the cold supervision plane: repr(C) in a frame
// grant — one page for the whole ledger, never a page per call)
// ---------------------------------------------------------------------------

/// The ledger page's magic (`"MZDL"`).
pub const DEV_EVENTS_MAGIC: u64 = u32::from_le_bytes(*b"MZDL") as u64;
/// The ledger page's layout version.
pub const DEV_EVENTS_VERSION: u64 = 1;
/// The most records one `DEV_EVENTS` reply carries — and the ledger's
/// depth (the header plus this many records fits one 4 KiB frame;
/// older events are dropped, the `seq` field stays honest about it).
pub const DEV_EVENTS_MAX: usize = 72;

/// The event kinds (stable — never renumber).
/// A driver task died: [`verdict`](DevEventRecord) is
/// [`DEV_EVT_DIED_RESTARTABLE`] or [`DEV_EVT_DIED_WENT_DEAD`].
// ---------------------------------------------------------------------------
// The drain handshake (C2, 2026-11-15): Dev -> the driver's service
// endpoint, a best-effort quiesce before RELEASE's kill. The kill
// stays the authority; the drain is a courtesy with a deadline.
// ---------------------------------------------------------------------------

/// The drain request's word (SEND-delivered to the driver's service
/// endpoint): `data = [DEV_DRAIN_OP, tag, device_id, 0]`,
/// `caps[0] = a grant of Dev's drain endpoint under
/// [`DEV_BRAND_DRAIN`]` — the done-word's road home. A driver that
/// understands drains quiesces (stops DMA, parks its host queues) and
/// SENDs [`DEV_DRAIN_DONE`] there; a driver that does not never
/// replies — the deadline (the timer's SLEEP on the same endpoint)
/// bounds the wait either way. Off by default: the
/// `dev.drain.deadline_ms` config word turns it on.
pub const DEV_DRAIN_OP: u64 = u32::from_le_bytes(*b"drnR") as u64;
/// The drained driver's word (SEND on the granted drain endpoint):
/// `data = [DEV_DRAIN_DONE, tag, status, 0]` — `status` 0 is
/// quiesced, anything else the driver's own refusal word.
pub const DEV_DRAIN_DONE: u64 = u32::from_le_bytes(*b"drnD") as u64;
/// The brand of the drain-endpoint grants Dev mints for the drivers.
pub const DEV_BRAND_DRAIN: u64 = u32::from_le_bytes(*b"dndn") as u64;

pub const DEV_EVT_DEATH: u32 = 1;
/// The manager re-spawned a driver: `verdict` is `DEV_OK` (it took —
/// `task_id` names the fresh task) or the `DEV_E_*` the spawn
/// pipeline refused with (the device stayed claimable).
pub const DEV_EVT_RESPAWN: u32 = 2;
/// A planned release (`DEV_RELEASE`): `verdict` is `DEV_OK`.
pub const DEV_EVT_RELEASE: u32 = 3;
/// The manager could not arm a driver's death watch — the device keeps
/// its service but loses automatic restart (the best-effort rule: a
/// driver whose watch failed is never killed for it). `verdict` is
/// [`DEV_EVT_WATCH_REFUSED`], `task_id` the unwatched fresh task.
pub const DEV_EVT_WATCH_FAILED: u32 = 4;
/// A device arrived on the bus — the scheduled re-walk's scan found
/// an ECAM id the table did not hold (C3, hotplug the polling way).
/// `verdict` is `DEV_OK`, `device_id` the arrival's ECAM id. The
/// arrival is `Present` and enumerated-but-not-claimable (the
/// loader's grant map is a boot fact — a runtime arrival holds no
/// device capability, `DEV_E_REFUSED` is the honest answer until the
/// bus-bridge metalanguage lands).
pub const DEV_EVT_ARRIVED: u32 = 5;
/// A device departed — the scheduled re-walk's scan lost an ECAM id
/// the table held. `verdict` is `DEV_OK`, `device_id` the departed
/// id. A claimed-and-running device's departure leaves the driver to
/// die on its own I/O (the watch fires as usual); the record leaves
/// the table with the event.
pub const DEV_EVT_DEPARTED: u32 = 6;
/// A provider registered (a `PROVIDE` landed: a new software or
/// platform instance in the catalog — the input server's hotplug
/// word, the class client's cue to `CLAIM_CLASS`). `verdict` is
/// `DEV_OK`, `device_id` the provider's catalog id
/// ([`DEV_PROVIDER_BIT`] set — a `DEV_SEL_DEVICE` selector's own
/// word), `task_id` `0`.
pub const DEV_EVT_PROVIDE: u32 = 7;

/// The subscription doorbell's word — the `aux` half of the
/// `wire::door::IRQ` doorbell a subscriber's endpoint receives when
/// the ledger takes an event (`"evnw"`: a magic no GSI can be, so a
/// demuxed IRQ lane and the subscription never collide). The word
/// carries no payload by design: the receiver re-polls `EVENTS` with
/// its own `since` — the ledger stays the one truth.
pub const DEV_SUB_LINE: u64 = u32::from_le_bytes(*b"evnw") as u64;

/// The subscriber table's depth (`DEV_OP_SUBSCRIBE`'s budget): the
/// machines's own long-lived catalog clients — the input server, the
/// session manager's watchers — a handful by design. Beyond it,
/// [`DEV_E_LIMIT`].
pub const DEV_SUB_MAX: usize = 8;

/// The watch event's verdicts.
/// The kernel refused the `SYS_WATCH` call (the ledger's only watch
/// verdict today; a manager with no service endpoint of its own says
/// so once at boot instead — a composition fact, not a per-driver
/// event).
pub const DEV_EVT_WATCH_REFUSED: u32 = 1;

/// The death-event verdicts (the supervision budget's answer).
/// The failure budget had room: the device returned to `Present` and
/// the manager re-spawns the driver.
pub const DEV_EVT_DIED_RESTARTABLE: u32 = 1;
/// The failure budget ran out: the device went `Dead` — Init's call.
pub const DEV_EVT_DIED_WENT_DEAD: u32 = 2;
/// The driver declined the device at `probe()` (exit status
/// [`DRV_EXIT_PROBE_DECLINED`]): no strike was counted. The manager
/// tries the next manifest by rank, or leaves the device unserved.
pub const DEV_EVT_DIED_DECLINED: u32 = 3;

/// The exit status of a driver that **declines** its device on purpose
/// (a chip generation it does not drive, no IOMMU to confine its DMA):
/// not a crash, so the manager spends no failure budget on it. Any
/// other exit — and any kill or fault — is a strike.
pub const DRV_EXIT_PROBE_DECLINED: u64 = 0xDEC1;

/// The generic function stop's outcomes (the PCI-level half of every
/// kill path, [`DevEventRecord::pci_stop`]):
/// The command register was reprogrammed — bus-master off, INTx
/// disabled (`cmd_after` carries the word that landed).
pub const PCI_STOP_STOPPED: u32 = 0;
/// The manager holds no ECAM window authority — only the manifest's
/// stop program ran (if it had one).
pub const PCI_STOP_NO_WINDOW: u32 = 1;
/// The kernel refused the config-page mapping — the stop is partial,
/// never fatal to the kill path.
pub const PCI_STOP_MAP_FAILED: u32 = 2;
/// No stop was attempted — the word the events that are not kill
/// paths (a RESPAWN, say) carry in [`DevEventRecord::pci_stop`].
pub const PCI_STOP_NA: u32 = 3;

/// The `DEV_EVENTS` ledger page's header (the records follow, `count`
/// of them, packed `repr(C)`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevEventsHeader {
    pub magic: u64,
    pub version: u64,
    /// How many [`DevEventRecord`]s follow.
    pub count: u64,
    /// The sequence number the **next** event will take (the caller's
    /// next `since` — the ledger never rewinds).
    pub next_seq: u64,
}

/// One supervision event. All words naturally aligned; the record is
/// exactly 56 bytes (pinned by the tests).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevEventRecord {
    /// The event's sequence number, `1`-based and monotonic (`0` is
    /// the "from the beginning" anchor of a first `EVENTS` call, never
    /// a record's).
    pub seq: u64,
    /// One of
    /// [`DEV_EVT_DEATH`]/[`DEV_EVT_RESPAWN`]/[`DEV_EVT_RELEASE`]/
    /// [`DEV_EVT_WATCH_FAILED`].
    pub kind: u32,
    /// The kind's verdict word (see the kind constants).
    pub verdict: u32,
    /// The device the event is about (the ECAM encoding).
    pub device_id: u64,
    /// The task the event is about: the dead task (DEATH, RELEASE),
    /// the fresh one (a successful RESPAWN), or `0` (a failed one).
    pub task_id: u64,
    /// The generic function stop's outcome ([`PCI_STOP_*`]) — the
    /// DEATH and RELEASE events' word ([`PCI_STOP_NA`] elsewhere).
    pub pci_stop: u32,
    /// The command register after the generic stop (`0` unless
    /// `pci_stop` is [`PCI_STOP_STOPPED`] — diagnostic).
    pub cmd_after: u32,
    /// The manifest stop program's stores that landed.
    pub q_executed: u32,
    /// The program's records the execution-time defences skipped.
    pub q_skipped: u32,
    /// The program's records whose mapping the kernel refused.
    pub q_map_failures: u32,
    pub _reserved: u32,
}

// ---------------------------------------------------------------------------
// Request / reply
// ---------------------------------------------------------------------------

/// One decoded request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub opcode: u64,
    /// The caller's correlation id (echoed in the reply).
    pub tag: u64,
    /// `ENUM`: the class filter (`0` = all, else the exact 24-bit
    /// triple). `CLAIM`/`RELEASE`: the device id. `LOAD`: the
    /// manifest sidecar's handle in the caller's FS session.
    /// `EVENTS`: the last sequence number the caller has seen (`0` =
    /// from the beginning).
    pub key: u64,
    /// `LOAD`: the rank override (`0` = the manifest's own).
    pub aux: u64,
    /// `fs_cap`: `LOAD` — the caller's FS-endpoint cap;
    /// `PROVIDE` — the provider's service endpoint; `SUBSCRIBE` — the
    /// subscriber's notification endpoint (caps[0]).
    pub fs_cap: u64,
}

impl Request {
    /// Encodes the request into the invocation payload.
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.opcode, self.tag, self.key, self.aux];
        *caps = [self.fs_cap, VOID_CAP, VOID_CAP, VOID_CAP];
    }

    /// Decodes the request from an invocation payload. The cap slot is
    /// normalized: a zero means absent (a capability id of zero is the
    /// caller's own and never names a granted cap here).
    pub fn decode(data: &[u64; 4], caps: &[u64; 4]) -> Self {
        Self {
            opcode: data[0],
            tag: data[1],
            key: data[2],
            aux: data[3],
            fs_cap: match caps[0] {
                0 => VOID_CAP,
                cap => cap,
            },
        }
    }

    /// Whether the opcode is one this protocol defines.
    pub const fn known_opcode(&self) -> bool {
        matches!(
            self.opcode,
            DEV_OP_ENUM
                | DEV_OP_CLAIM
                | DEV_OP_RELEASE
                | DEV_OP_LOAD
                | DEV_OP_EVENTS
                | DEV_OP_CLAIM_CLASS
                | DEV_OP_PROVIDE
                | DEV_OP_DESCRIBE
                | DEV_OP_SUBSCRIBE
                | DEV_OP_PLATFORM
                | DEV_OP_TREE
                | DEV_OP_RESET
        )
    }

    /// The request-word check the server performs before touching
    /// anything: a known opcode, and the per-opcode authority the words
    /// alone decide (`LOAD` names the caller's FS session — the cap
    /// must be there; `CLAIM_CLASS` names a class — the word must be
    /// one).
    pub fn validate(&self) -> Result<(), u64> {
        if !self.known_opcode() {
            return Err(DEV_E_BAD_OPCODE);
        }
        if self.opcode == DEV_OP_LOAD && self.fs_cap == VOID_CAP {
            return Err(DEV_E_IO);
        }
        if matches!(self.opcode, DEV_OP_SUBSCRIBE | DEV_OP_PLATFORM) && self.fs_cap == VOID_CAP {
            return Err(DEV_E_REFUSED);
        }
        if self.opcode == DEV_OP_CLAIM_CLASS || self.opcode == DEV_OP_DESCRIBE {
            let (kind, _) = dev_selector_split(self.aux);
            let Some((class, _)) = dev_class_key_split(self.key) else {
                return Err(DEV_E_CLASS);
            };
            // A name or a catalog id may stand alone (it carries its
            // class); any other selector names an instance *of* a class.
            let classless = class == 0 && (kind == DEV_SEL_NAME || kind == DEV_SEL_DEVICE);
            if !classless && !dev_class_valid(class as u64) {
                return Err(DEV_E_CLASS);
            }
            if kind > DEV_SEL_NAME {
                return Err(DEV_E_NO_INSTANCE);
            }
        }
        if self.opcode == DEV_OP_PROVIDE {
            match dev_class_key_split(self.key) {
                Some((class, _)) if dev_class_valid(class as u64) => {}
                _ => return Err(DEV_E_CLASS),
            }
            if self.fs_cap == VOID_CAP {
                return Err(DEV_E_REFUSED);
            }
        }
        Ok(())
    }
}

/// One reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The echoed request tag.
    pub tag: u64,
    /// `DEV_OK` or one of the `DEV_E_*` codes.
    pub status: u64,
    /// `ENUM`: the record count. `CLAIM`: the service endpoint's id in
    /// *Dev's* space (diagnostics — the caller's own id arrives in its
    /// reply register file). `LOAD`: the device the driver took
    /// (`0` = loaded, nothing to drive). `EVENTS`: the record count.
    /// Else zero.
    pub result0: u64,
    /// `EVENTS`: the next event's sequence number (the caller's next
    /// `since`). Else reserved (zero).
    pub result1: u64,
    /// `ENUM`: the table frame cap (read-only, granted to the caller).
    /// `CLAIM`: the minted driver-service client cap. `EVENTS`: the
    /// ledger page's frame cap (read-only, granted to the caller;
    /// `VOID_CAP` when `count` is `0` — caught up costs no frame).
    /// Else `VOID_CAP`.
    pub out_cap: u64,
}

impl Reply {
    /// A failure reply (results and caps void).
    pub const fn err(tag: u64, status: u64) -> Self {
        Self { tag, status, result0: 0, result1: 0, out_cap: VOID_CAP }
    }

    /// The `ENUM` success reply.
    pub const fn enumerated(tag: u64, count: u64, table_cap: u64) -> Self {
        Self { tag, status: DEV_OK, result0: count, result1: 0, out_cap: table_cap }
    }

    /// The `CLAIM` success reply.
    pub const fn claimed(tag: u64, service_ep: u64, client_cap: u64) -> Self {
        Self { tag, status: DEV_OK, result0: service_ep, result1: 0, out_cap: client_cap }
    }

    /// The `RELEASE` success reply.
    pub const fn released(tag: u64) -> Self {
        Self { tag, status: DEV_OK, result0: 0, result1: 0, out_cap: VOID_CAP }
    }

    /// The `LOAD` success reply (`device_id` `0` = nothing to drive).
    pub const fn loaded(tag: u64, device_id: u64) -> Self {
        Self { tag, status: DEV_OK, result0: device_id, result1: 0, out_cap: VOID_CAP }
    }

    /// The `EVENTS` success reply: `count` records newer than the
    /// caller's `since`, `next_seq` the caller's next `since`, the
    /// ledger page's frame cap riding `out_cap` (`VOID_CAP` when
    /// caught up).
    pub const fn events(tag: u64, count: u64, next_seq: u64, page_cap: u64) -> Self {
        Self { tag, status: DEV_OK, result0: count, result1: next_seq, out_cap: page_cap }
    }

    /// The `TREE` success reply: `count` records in the page, `total`
    /// in the catalog, the page's frame cap riding `out_cap`.
    pub const fn tree(tag: u64, count: u64, total: u64, page_cap: u64) -> Self {
        Self { tag, status: DEV_OK, result0: count, result1: total, out_cap: page_cap }
    }

    /// The `SUBSCRIBE` success reply: `count` live subscribers (this
    /// one included), `next_seq` the caller's first `since`.
    pub const fn subscribed(tag: u64, count: u64, next_seq: u64) -> Self {
        Self { tag, status: DEV_OK, result0: count, result1: next_seq, out_cap: VOID_CAP }
    }

    /// Encodes the reply into the return payload.
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.tag, self.status, self.result0, self.result1];
        *caps = [self.out_cap, VOID_CAP, VOID_CAP, VOID_CAP];
    }

    /// Decodes a reply.
    pub fn decode(data: &[u64; 4], caps: &[u64; 4]) -> Self {
        Self {
            tag: data[0],
            status: data[1],
            result0: data[2],
            result1: data[3],
            out_cap: match caps[0] {
                0 => VOID_CAP,
                cap => cap,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// DESCRIBE's card (one word)
// ---------------------------------------------------------------------------

/// Where an instance comes from.
pub const DEV_SOURCE_PCI: u8 = 0;
/// An Init-granted platform service (the RTC, the power button).
pub const DEV_SOURCE_PLATFORM: u8 = 1;
/// A software provider (`PROVIDE`).
pub const DEV_SOURCE_VIRTUAL: u8 = 2;

/// An instance's catalog card — `DESCRIBE`'s `result1`, packed:
/// `class` bits 0..32, `version` 32..48, `index` 48..60, `state` 60..62,
/// `source` 62..64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevDescriptor {
    pub class: u32,
    pub version: u16,
    /// The index within the class (`<stem><index>`; 12 bits).
    pub index: u16,
    /// [`DEV_STATE_PRESENT`]/[`DEV_STATE_RUNNING`]/[`DEV_STATE_DEAD`].
    pub state: u8,
    /// [`DEV_SOURCE_PCI`]/[`DEV_SOURCE_PLATFORM`]/[`DEV_SOURCE_VIRTUAL`].
    pub source: u8,
}

impl DevDescriptor {
    pub const fn pack(&self) -> u64 {
        self.class as u64
            | (self.version as u64) << 32
            | ((self.index & 0xFFF) as u64) << 48
            | ((self.state & 3) as u64) << 60
            | ((self.source & 3) as u64) << 62
    }

    pub const fn unpack(word: u64) -> Self {
        Self {
            class: word as u32,
            version: (word >> 32) as u16,
            index: ((word >> 48) & 0xFFF) as u16,
            state: ((word >> 60) & 3) as u8,
            source: (word >> 62) as u8,
        }
    }
}

// The table and ledger layouts are contract: one page holds each
// header plus the records.
const _: () = assert!(core::mem::size_of::<DevEnumHeader>() == 32);
const _: () = assert!(core::mem::size_of::<DevInfoRecord>() == 40);
const _: () = assert!(
    core::mem::size_of::<DevEnumHeader>()
        + DEV_ENUM_MAX * core::mem::size_of::<DevInfoRecord>()
        <= 4096
);
const _: () = assert!(core::mem::size_of::<DevTreeHeader>() == 32);
const _: () = assert!(core::mem::size_of::<DevTreeRecord>() == 80);
const _: () = assert!(
    core::mem::size_of::<DevTreeHeader>()
        + DEV_TREE_MAX * core::mem::size_of::<DevTreeRecord>()
        <= 4096
);
const _: () = assert!(core::mem::size_of::<DevEventsHeader>() == 32);
const _: () = assert!(core::mem::size_of::<DevEventRecord>() == 56);
const _: () = assert!(
    core::mem::size_of::<DevEventsHeader>()
        + DEV_EVENTS_MAX * core::mem::size_of::<DevEventRecord>()
        <= 4096
);

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn request_round_trips_through_the_invocation_payload() {
        let req = Request {
            opcode: DEV_OP_CLAIM,
            tag: 0xC0FFEE,
            key: ecam_id(0, 2, 0),
            aux: 0,
            fs_cap: VOID_CAP,
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [DEV_OP_CLAIM, 0xC0FFEE, ecam_id(0, 2, 0), 0]);
        assert_eq!(caps, [VOID_CAP; 4]);
        assert_eq!(Request::decode(&data, &caps), req);
    }

    #[test]
    fn load_carries_the_callers_fs_cap_and_zero_means_absent() {
        let req = Request::decode(&[DEV_OP_LOAD, 5, 7, 0], &[42, 0, 0, 0]);
        assert_eq!(req.fs_cap, 42);
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(Request::decode(&data, &caps), req);
        let absent = Request::decode(&[DEV_OP_LOAD, 5, 7, 0], &[0, 0, 0, 0]);
        assert_eq!(absent.fs_cap, VOID_CAP);
    }

    #[test]
    fn validation_rejects_unknown_opcodes_and_authority_less_loads() {
        assert_eq!(
            Request { opcode: 99, tag: 0, key: 0, aux: 0, fs_cap: 1 }.validate(),
            Err(DEV_E_BAD_OPCODE)
        );
        // ENUM needs no caps.
        assert_eq!(
            Request { opcode: DEV_OP_ENUM, tag: 0, key: 0, aux: 0, fs_cap: VOID_CAP }.validate(),
            Ok(())
        );
        // A load without the caller's FS session refuses.
        assert_eq!(
            Request {
                opcode: DEV_OP_LOAD,
                tag: 0,
                key: 1,
                aux: 0,
                fs_cap: VOID_CAP
            }
            .validate(),
            Err(DEV_E_IO)
        );
    }

    #[test]
    fn replies_encode_and_decode_with_their_caps() {
        let enumed = Reply::enumerated(7, 3, 0x55);
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        enumed.encode(&mut data, &mut caps);
        assert_eq!(data, [7, DEV_OK, 3, 0]);
        assert_eq!(caps, [0x55, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(Reply::decode(&data, &caps), enumed);

        let claimed = Reply::claimed(8, 0x90, 0x61);
        claimed.encode(&mut data, &mut caps);
        assert_eq!(Reply::decode(&data, &caps), claimed);

        let err = Reply::err(9, DEV_E_NO_DRIVER);
        err.encode(&mut data, &mut caps);
        assert_eq!(Reply::decode(&data, &caps).status, DEV_E_NO_DRIVER);
    }

    #[test]
    fn status_codes_are_stable() {
        assert_eq!(DEV_OK, 0);
        assert_eq!(DEV_E_BAD_OPCODE, 1);
        assert_eq!(DEV_E_BAD_DEVICE, 2);
        assert_eq!(DEV_E_NO_DRIVER, 3);
        assert_eq!(DEV_E_BUSY, 4);
        assert_eq!(DEV_E_SPAWN, 5);
        assert_eq!(DEV_E_IO, 6);
        assert_eq!(DEV_E_REFUSED, 7);
        assert_eq!(DEV_E_NO_MEMORY, 8);
        assert_eq!(DEV_E_BAD_MANIFEST, 9);
        assert_eq!(DEV_E_BAD_HANDLE, 10);
        assert_eq!(DEV_E_CLASS, 11);
    }

    #[test]
    fn the_class_vocabulary_and_the_typed_claim_are_pinned() {
        // The words: none is 0 (the absent declaration), the three
        // roles follow — never renumbered.
        assert_eq!(DEV_CLASS_NONE, 0);
        assert_eq!(DEV_CLASS_STREAM, 1);
        assert_eq!(DEV_CLASS_BLOCK, 2);
        assert_eq!(DEV_CLASS_NET, 3);
        assert_eq!(DEV_CLASS_DISPLAY, 7);
        assert_eq!(DEV_OP_RESET, 12);
        assert_eq!(dev_reset_target(dev_reset_brand(0x30_8000)), Some(0x30_8000));
        assert_eq!(dev_reset_target(DEV_BRAND_SERVICE), None);
        assert!(!dev_is_viewer(dev_reset_brand(1)));
        assert_eq!(dev_class_stem(DEV_CLASS_DISPLAY), Some(&b"display"[..]));
        assert!(dev_class_known(DEV_CLASS_DISPLAY as u64));
        assert!(dev_class_known(DEV_CLASS_STREAM as u64));
        assert!(dev_class_known(DEV_CLASS_BLOCK as u64));
        assert!(dev_class_known(DEV_CLASS_NET as u64));
        assert!(!dev_class_known(DEV_CLASS_NONE as u64), "NONE is the absence, not a claimable role");
        assert!(!dev_class_known(99));
        assert_eq!(DEV_OP_CLAIM_CLASS, 6);

        // The request: the class rides `key` (the role, not the slot).
        let req = Request {
            opcode: DEV_OP_CLAIM_CLASS,
            tag: 7,
            key: DEV_CLASS_NET as u64,
            aux: 0,
            fs_cap: VOID_CAP,
        };
        assert_eq!(req.validate(), Ok(()));
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [DEV_OP_CLAIM_CLASS, 7, DEV_CLASS_NET as u64, 0]);
        assert_eq!(Request::decode(&data, &caps), req);

        // A word that is not a class refuses before the manager's
        // table is ever read — the word-decidable half.
        let bad = Request { key: 99, ..req };
        assert_eq!(bad.validate(), Err(DEV_E_CLASS));
        let none = Request { key: DEV_CLASS_NONE as u64, ..req };
        assert_eq!(none.validate(), Err(DEV_E_CLASS));
    }

    #[test]
    fn the_event_vocabulary_and_the_page_layout_are_pinned() {
        // The opcodes and the page words are contract.
        assert_eq!(DEV_OP_EVENTS, 5);
        assert_eq!(DEV_EVENTS_MAGIC, u32::from_le_bytes(*b"MZDL") as u64);
        assert_eq!(DEV_EVENTS_VERSION, 1);
        assert_eq!(DEV_EVT_DEATH, 1);
        assert_eq!(DEV_EVT_RESPAWN, 2);
        assert_eq!(DEV_EVT_RELEASE, 3);
        assert_eq!(DEV_EVT_WATCH_FAILED, 4);
        assert_eq!(DEV_EVT_ARRIVED, 5);
        assert_eq!(DEV_EVT_DEPARTED, 6);
        assert_eq!(DEV_EVT_WATCH_REFUSED, 1);
        assert_eq!(DEV_EVT_DIED_RESTARTABLE, 1);
        assert_eq!(DEV_EVT_DIED_WENT_DEAD, 2);
        assert_eq!(PCI_STOP_STOPPED, 0);
        assert_eq!(PCI_STOP_NO_WINDOW, 1);
        assert_eq!(PCI_STOP_MAP_FAILED, 2);
        assert_eq!(PCI_STOP_NA, 3);
        // The page fits: header + the cap of records, one frame.
        assert!(DEV_EVENTS_MAX > 0);
        assert!(
            32 + DEV_EVENTS_MAX * 56 <= 4096,
            "the ledger page must hold its whole depth"
        );
        assert_eq!(core::mem::size_of::<DevEventsHeader>(), 32);
        assert_eq!(core::mem::size_of::<DevEventRecord>(), 56);
    }

    #[test]
    fn events_requests_and_replies_round_trip() {
        // A poll: since = 2, and the caught-up answer shape.
        let req = Request { opcode: DEV_OP_EVENTS, tag: 0x51, key: 2, aux: 0, fs_cap: VOID_CAP };
        assert_eq!(req.validate(), Ok(()));
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [DEV_OP_EVENTS, 0x51, 2, 0]);
        assert_eq!(caps, [VOID_CAP; 4]);
        assert_eq!(Request::decode(&data, &caps), req);

        // The served reply: 3 records, the next seq rides result1, the
        // page cap rides the transfer slot.
        let served = Reply::events(0x51, 3, 6, 0x77);
        served.encode(&mut data, &mut caps);
        assert_eq!(data, [0x51, DEV_OK, 3, 6]);
        assert_eq!(caps, [0x77, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(Reply::decode(&data, &caps), served);

        // Caught up: no frame, the next seq still rides along.
        let caught_up = Reply::events(0x51, 0, 6, VOID_CAP);
        caught_up.encode(&mut data, &mut caps);
        assert_eq!(caps, [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(Reply::decode(&data, &caps), caught_up);
    }

    #[test]
    fn brands_and_the_ecam_encoding_are_pinned() {
        assert_eq!(DEV_BRAND_SERVICE, u32::from_le_bytes(*b"devs") as u64);
        assert_eq!(DEV_BRAND_FS, u32::from_le_bytes(*b"devf") as u64);
        assert_eq!(DEV_BRAND_LINK, u32::from_le_bytes(*b"devl") as u64);
        assert_eq!(DEV_BRAND_DEATH, u32::from_le_bytes(*b"devd") as u64);
        assert_eq!(DRIVER_EP_BRAND, u32::from_le_bytes(*b"drvs") as u64);
        assert_eq!(DRIVER_IRQ_BRAND, u32::from_le_bytes(*b"dirq") as u64);
        assert_eq!(DRIVER_MSIX_BRAND, u32::from_le_bytes(*b"dmsx") as u64);
        assert_eq!(ecam_id(0, 2, 0), 0x10);
        assert_eq!(ecam_id(0, 2, 0), (0 << 8) | (2 << 3) | 0);
        assert_eq!(ecam_id(3, 16, 7), (3 << 8) | (16 << 3) | 7);
    }

    #[test]
    fn the_config_window_helpers_round_trip_the_ecam_layout() {
        // The slice base of 00:02.0 in a q35-shaped window.
        const ECAM: u64 = 0xB000_0000;
        let base = ecam_function_base(ECAM, 0, 2, 0);
        assert_eq!(base, ECAM + (2 << 15));
        assert_eq!(ecam_function_slot(base), Some((0, 2, 0)));
        // The last function of the last bus decodes.
        let last = ecam_function_base(ECAM, 255, 31, 7);
        assert_eq!(ecam_function_slot(last), Some((255, 31, 7)));
        // An unaligned base is not a slice.
        assert_eq!(ecam_function_slot(base + 4), None);
        // The tiling: 32 devices × 8 functions × 4 KiB exactly tile
        // each 1 MiB bus block, so device 32 of bus 0 IS device 0 of
        // bus 1 — the decode is total on aligned bases.
        assert_eq!(ecam_function_slot(ECAM + (32 << 15)), Some((1, 0, 0)));
        // A window rooted elsewhere (another 256 MiB region) decodes
        // identically — only the root's alignment matters.
        assert_eq!(ecam_function_slot(0xE000_0000 + (1 << 20) + (3 << 15) + 0), Some((1, 3, 0)));
    }

    #[test]
    fn the_table_records_are_the_documented_words() {
        let rec = DevInfoRecord {
            device_id: ecam_id(0, 2, 0),
            vendor: 0x1AF4,
            device: 0x1001,
            class_code: 0x0100_02,
            state: DEV_STATE_PRESENT,
            serving_class: DEV_CLASS_BLOCK,
            revision: 0,
            header_type: 0,
            iface_version: 1,
            driver: 0,
        };
        // The class-code packing: class 01, subclass 00, prog-if 02.
        assert_eq!(rec.class_code >> 16, 0x01);
        assert_eq!((rec.class_code >> 8) & 0xFF, 0x00);
        assert_eq!(rec.class_code & 0xFF, 0x02);
        assert_eq!(core::mem::size_of_val(&rec), 40);
        assert_eq!(DEV_STATE_PRESENT, 0);
        assert_eq!(DEV_STATE_RUNNING, 1);
        assert_eq!(DEV_STATE_DEAD, 2);
    }

    #[test]
    fn selectors_and_names_round_trip() {
        let w = dev_selector(DEV_SEL_INDEX, 3);
        assert_eq!(dev_selector_split(w), (DEV_SEL_INDEX, 3));
        assert_eq!(dev_selector_split(DEV_SEL_ANY), (0, 0));
        let mut buf = [0u8; 32];
        let n = dev_auto_name(DEV_CLASS_STREAM, 12, &mut buf);
        assert_eq!(&buf[..n], b"stream12");
        let n = dev_auto_name(DEV_CLASS_NET, 0, &mut buf);
        assert_eq!(&buf[..n], b"net0");
        assert_ne!(dev_name_hash(b"stream0"), dev_name_hash(b"stream1"));
        assert_eq!(dev_name_hash(b"console") >> DEV_SEL_SHIFT, 0);
        assert!(DEV_PROVIDER_BIT > 0xFFFF);
    }

    #[test]
    fn extension_classes_are_vendor_namespaced_and_opaque() {
        let fpga = dev_class_ext(0x10EE, 1);
        assert_eq!(fpga, 0x10EE_0001);
        assert!(dev_class_is_ext(fpga) && dev_class_valid(fpga as u64));
        assert!(!dev_class_is_ext(DEV_CLASS_STREAM));
        // An unassigned core word is reserved, never free.
        assert!(!dev_class_valid(0x0042));
        assert!(!dev_class_valid(0));
        assert!(!dev_class_valid(1 << 40));
        let local = dev_class_ext(DEV_CLASS_VENDOR_LOCAL, 7);
        assert!(dev_class_valid(local as u64));
        // The default stem is the word in hex; a core class keeps its own.
        let mut buf = [0u8; 32];
        let n = dev_auto_name(fpga, 2, &mut buf);
        assert_eq!(&buf[..n], b"x10ee0001_2");
        let n = dev_auto_name_with(b"npu", 0, &mut buf);
        assert_eq!(&buf[..n], b"npu0");
        assert!(dev_stem_valid(b"npu") && !dev_stem_valid(b"npu2") && !dev_stem_valid(b""));
    }

    #[test]
    fn class_keys_carry_a_version_and_validate() {
        let key = dev_class_key(DEV_CLASS_STREAM, 2);
        assert_eq!(dev_class_key_split(key), Some((DEV_CLASS_STREAM, 2)));
        assert_eq!(dev_class_key_split(key | 1 << 50), None);
        let req = Request { opcode: DEV_OP_CLAIM_CLASS, tag: 1, key, aux: 0, fs_cap: VOID_CAP };
        assert_eq!(req.validate(), Ok(()));
        let ext = Request { key: dev_class_key(dev_class_ext(0x10DE, 3), 1), ..req };
        assert_eq!(ext.validate(), Ok(()));
        assert_eq!(Request { key: key | 1 << 50, ..req }.validate(), Err(DEV_E_CLASS));
        let d = Request { opcode: DEV_OP_DESCRIBE, key: 0, aux: dev_selector(DEV_SEL_NAME, 5), ..req };
        assert_eq!(d.validate(), Ok(()));
        let p = Request { opcode: DEV_OP_PROVIDE, key: dev_class_ext(0xFFFF, 1) as u64, fs_cap: 9, ..req };
        assert_eq!(p.validate(), Ok(()));
    }

    #[test]
    fn the_descriptor_word_round_trips() {
        let d = DevDescriptor {
            class: dev_class_ext(0x10EE, 1),
            version: 3,
            index: 4095,
            state: DEV_STATE_DEAD as u8,
            source: DEV_SOURCE_VIRTUAL,
        };
        assert_eq!(DevDescriptor::unpack(d.pack()), d);
    }
}
