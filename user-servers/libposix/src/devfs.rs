//! The /dev emulation — the synthetic device tree the process sees,
//! built from a `DEV_OP_ENUM` snapshot of srv-dev's table (the stand's
//! devreg answers the same rows). `/dev` does not exist on any server:
//! **this module is the whole tree**, resolved inside libposix before
//! the FS seam is ever consulted (docs/POSIX.md §3's router).
//!
//! ## The naming plane (the round's own word)
//!
//! ```text
//! /dev/device/<vendor-hex>/<device-hex>/<ecam>     one node per function
//! /dev/console        the tty plane's own node (the claimed STREAM)
//! /dev/null           the sink (write consumes, read = EOF)
//! /dev/zero           the zero well (read fills, write consumes)
//! /dev/urandom        the entropy well (see the caveat below)
//! /dev/tty            the console's own alias
//! /dev/<name>         a stream instance by its catalog name
//!                     (`stream1`, a configured alias): srv-dev's
//!                     CLAIM_CLASS with a NAME selector
//! ```
//!
//! The PCI pair rides **lowercase hex, no leading zeros** (`1af4`,
//! `1001`); the third segment is the **ECAM id in decimal** — the
//! `DEV_CLAIM` key, `ecam_id(bus, device, function) = (bus << 8) |
//! (device << 3) | function`, the same word the kernel's
//! `GRANT_DEVICE` and the device registry speak (the discovered ECAM ID).
//! The third segment is what disambiguates two identical cards: two
//! devices with one vendor:id pair are two different ECAM leaves and
//! never collide.
//!
//! ## The open plane
//!
//! `open("/dev/device/1af4/1001/24")` answers the table's record,
//! `DEV_OP_CLAIM(ecam)`s the driver, and connects the claimed service
//! cap as a **GIO-stream session** (a STREAM-class device) — the fd's
//! read/write then ride the session, exactly the stdio plane's own
//! dialect. A BLOCK-class device opens (the table says `serving_class
//! = DEV_CLASS_BLOCK`) but its byte plane honestly refuses `ENOSYS`
//! — raw volumes are srv-disk's plane, not a byte stream; a NET-class
//! node refuses the same word (srv-net owns the packet plane). The
//! claim flows through the [`DevRegistry`] seam so the host battery
//! drives a fake registry, the target the real devabi dialogue.
//!
//! ## Entropy (2026-12-08)
//!
//! `/dev/urandom` and `getrandom` read the **kernel CSPRNG**
//! (`SYS_RANDOM`: SHA-256 pool, ChaCha20 fast-key-erasure output,
//! seeded from RDSEED/RDRAND at boot or virtio-rng later). An unseeded
//! generator answers `EAGAIN` — never a weaker stand-in. The
//! [`WeakEntropy`] walker below survives only as the host fakes' well
//! (a `Planes` with no generator); no target plane reaches it.
//!
//! ## Read-only everywhere
//!
//! The tree is born fixed: `mkdir`/`unlink`/`rename`/`symlink` inside
//! `/dev` refuse `EROFS` (POSIX's own word for a read-only filesystem),
//! and `O_CREAT` on a `/dev` path refuses the same. The refresh word
//! ([`DevFs::refresh`]) re-takes the ENUM snapshot — the hotplug
//! arrival/departure events the ledger reports land here.

use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::stat::Stat;
use crate::table::OpenFile;
use crate::tty::StreamSession;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use devabi::{
    DevInfoRecord, DEV_CLASS_BLOCK, DEV_CLASS_NET, DEV_CLASS_STREAM, DEV_STATE_DEAD,
};

/// The synthetic node kinds the tree serves (the `NodeStat.kind` words
/// beyond srv-fs's own 0/1/2 row — the stat layer maps them onto
/// `S_IFCHR`/`S_IFBLK`).
pub const NODE_CHAR: u8 = 3;
pub const NODE_BLOCK: u8 = 4;

/// The registry seam — one trait, every devabi call libposix makes.
/// The host battery drives a fake; the target rides [`crate::real`]'s
/// `RealDev` (one `ClientSession` over the Dev door, brand `devs`).
pub trait DevRegistry {
    /// `DEV_OP_ENUM(0)`: the whole table, records and all.
    fn enumerate(&mut self) -> Result<Vec<DevInfoRecord>, Errno>;

    /// `DEV_OP_CLAIM(ecam)`: the driver's service cap id (the word
    /// `connect_conveyed` then builds a stream session over).
    fn claim(&mut self, device_id: u64) -> Result<u64, Errno>;

    /// `DEV_OP_CLAIM_CLASS(class)`: the role word — the console
    /// plane's own door (`DEV_CLASS_STREAM`).
    fn claim_class(&mut self, class: u32) -> Result<u64, Errno>;

    /// `DEV_OP_CLAIM_CLASS(stream, NAME(hash))`: a stream instance by
    /// its catalog name: an automatic `stream<n>` or a configured
    /// alias (`/dev/<name>`). `ENOENT` when the catalog knows no such
    /// stream. The default knows none.
    fn claim_named(&mut self, name: &str) -> Result<u64, Errno> {
        let _ = name;
        Err(Errno::NoEnt)
    }
}

/// The claimed-session factory: the [`Planes`](crate::planes::Planes)
/// surface mints a [`StreamSession`] over a claimed service cap (the
/// target connects it; the fake answers a recorder).
pub type StreamFactory<'a> =
    dyn FnMut(u64) -> Result<Box<dyn StreamSession>, Errno> + 'a;

/// One synthetic node — the tree's own row (the words a stat answers).
/// No derived `Clone`/`Debug`: the claimed stream is a bare trait
/// object (a live session — neither copyable nor printable).
pub struct SynthNode {
    /// `NODE_CHAR`/`NODE_BLOCK` — the `S_IF*` half's own source.
    pub kind: u8,
    /// The `st_ino` word (a stable per-boot identity: the ECAM id for
    /// device nodes, a fixed hash for the fixed aliases).
    pub ino: u64,
    /// The `st_rdev` word — the ECAM id itself (the claim key; the
    /// fixed aliases keep their own small numbers).
    pub rdev: u64,
    /// The claimed stream session (device nodes and the console only).
    pub stream: Option<Box<dyn StreamSession>>,
}

/// The /dev tree: the ENUM snapshot plus the claimed sessions.
pub struct DevFs {
    /// The snapshot rows, table order (the refresh word replaces them).
    records: Vec<DevInfoRecord>,
    /// The ECAM id each `vendor/device` pair has claimed under (the
    /// second identical card check — the claim is a join, not a spawn,
    /// when the driver is already running).
    claimed: BTreeMap<u64, ()>,
    /// The fixed aliases' identities (console included — the tty
    /// round's own node).
    console: Option<Box<dyn StreamSession>>,
}

impl DevFs {
    /// The born tree: an empty snapshot (the [`Self::refresh`] word
    /// fills it; the target's init does, the battery's fake does).
    pub fn new() -> Self {
        DevFs { records: Vec::new(), claimed: BTreeMap::new(), console: None }
    }

    /// Takes the ENUM snapshot (the whole table — srv-dev answers one
    /// page, ≤ `DEV_ENUM_MAX` rows). Dead devices stay listed (the
    /// state column is the node's own word); bridges too.
    pub fn refresh(&mut self, reg: &mut dyn DevRegistry) -> Result<(), Errno> {
        self.records = reg.enumerate()?;
        Ok(())
    }

    /// Arms the console node: the claimed STREAM session the stdio
    /// plane and `/dev/console` share (the tty round's own word — the
    /// claim rides `DEV_OP_CLAIM_CLASS(DEV_CLASS_STREAM)`).
    pub fn arm_console(&mut self, session: Box<dyn StreamSession>) {
        self.console = Some(session);
    }

    /// Whether the console plane is armed (the isatty word's own
    /// source for the stdio trio).
    pub fn console_armed(&self) -> bool {
        self.console.is_some()
    }

    /// The fixed aliases' names (the readdir row for the root — the
    /// device subtree rides its own walk).
    pub fn aliases() -> [&'static str; 5] {
        ["console", "null", "tty", "urandom", "zero"]
    }

    /// One record's path segments: `[vendor-hex, device-hex, ecam]`.
    pub fn segments(r: &DevInfoRecord) -> [String; 3] {
        [format!("{:x}", r.vendor), format!("{:x}", r.device), format!("{}", r.device_id)]
    }

    /// The full path of one record — `/dev/device/...` (the battery
    /// pins the exact shape: hex pair, decimal ECAM).
    pub fn record_path(r: &DevInfoRecord) -> String {
        let [v, d, e] = Self::segments(r);
        format!("/dev/device/{v}/{d}/{e}")
    }

    /// The records (the snapshot as taken — the /proc plane and the
    /// battery read them back).
    pub fn records(&self) -> &[DevInfoRecord] {
        &self.records
    }

    /// The record an `/dev/device/<vendor>/<device>/<ecam>` path names,
    /// if the snapshot holds it (the leaf must be a full triple — a
    /// partial path is a directory, not a node).
    pub fn find(&self, vendor: &str, device: &str, ecam: &str) -> Option<&DevInfoRecord> {
        let id: u64 = match ecam.parse() {
            Ok(id) => id,
            Err(_) => return None,
        };
        self.records.iter().find(|r| {
            r.device_id == id
                && format!("{:x}", r.vendor) == vendor
                && format!("{:x}", r.device) == device
        })
    }

    /// The `vendor` levels the snapshot holds (the readdir row of
    /// `/dev/device` — deduplicated, table order).
    pub fn vendor_levels(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in &self.records {
            let v = format!("{:x}", r.vendor);
            if !out.contains(&v) {
                out.push(v);
            }
        }
        out
    }

    /// The `vendor/device` levels under one vendor (the readdir row of
    /// `/dev/device/<vendor>`).
    pub fn device_levels(&self, vendor: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in &self.records {
            if format!("{:x}", r.vendor) == vendor {
                let d = format!("{:x}", r.device);
                if !out.contains(&d) {
                    out.push(d);
                }
            }
        }
        out
    }

    /// The ECAM leaves under one `vendor/device` pair — the readdir
    /// row of the deepest level (and the collision check's own
    /// answer: two identical cards are two leaves here).
    pub fn ecam_levels(&self, vendor: &str, device: &str) -> Vec<u64> {
        let mut out = Vec::new();
        for r in &self.records {
            if format!("{:x}", r.vendor) == vendor && format!("{:x}", r.device) == device {
                out.push(r.device_id);
            }
        }
        out
    }

    /// One device node's kind word from the record's serving class:
    /// STREAM → `S_IFCHR`, BLOCK → `S_IFBLK`, NET → `S_IFCHR` (a
    /// packet plane is not a byte plane, but the node IS a device —
    /// `NODE_CHAR` keeps the stat honest, the open refuses).
    pub fn node_kind(r: &DevInfoRecord) -> u8 {
        match r.serving_class {
            DEV_CLASS_BLOCK => NODE_BLOCK,
            _ => NODE_CHAR,
        }
    }

    /// Whether the record is openable as a byte stream (the claim's
    /// own gate: only STREAM class; the rest keep the node for stat
    /// but the open answers the class word).
    pub fn stream_class(r: &DevInfoRecord) -> bool {
        r.serving_class == DEV_CLASS_STREAM
    }

    /// The dead-device word (the state column's own refusal).
    pub fn dead(r: &DevInfoRecord) -> bool {
        r.state == DEV_STATE_DEAD
    }

    /// The claim routing: `DEV_OP_CLAIM(ecam)` through the registry,
    /// the claimed cap into the stream factory, the born node.
    pub fn open_device(
        &mut self,
        r: &DevInfoRecord,
        reg: &mut dyn DevRegistry,
        factory: &mut StreamFactory<'_>,
    ) -> Result<SynthNode, Errno> {
        if Self::dead(r) {
            // A dead device is enumerated but not claimable — the
            // table's own honest word.
            return Err(Errno::NoDev);
        }
        match r.serving_class {
            DEV_CLASS_STREAM => {
                let cap = reg.claim(r.device_id)?;
                let session = factory(cap)?;
                self.claimed.insert(r.device_id, ());
                Ok(SynthNode {
                    kind: NODE_CHAR,
                    ino: r.device_id,
                    rdev: r.device_id,
                    stream: Some(session),
                })
            }
            // NET and BLOCK volumes keep their own planes (srv-net
            // and srv-disk): the node stats, the byte plane refuses.
            DEV_CLASS_BLOCK | DEV_CLASS_NET => Err(Errno::NoSys),
            _ => Err(Errno::NoDev),
        }
    }

    /// The fixed aliases' node word (no claim — the synthetic row).
    /// `console`/`tty` name the armed console session (a borrow the
    /// caller takes once; the stdio plane owns the original).
    pub fn alias_node(&self, name: &str) -> Result<SynthNode, Errno> {
        match name {
            "null" => Ok(SynthNode {
                kind: NODE_CHAR,
                ino: 0x6E756C6C, // "null" — a stable per-boot word
                rdev: 1,
                stream: None,
            }),
            "zero" => Ok(SynthNode {
                kind: NODE_CHAR,
                ino: 0x7A65726F,
                rdev: 2,
                stream: None,
            }),
            "urandom" => Ok(SynthNode {
                kind: NODE_CHAR,
                ino: 0x7572616E, // "uran" — the weak well's own word
                rdev: 3,
                stream: None,
            }),
            "console" | "tty" => Err(Errno::Io), // borrowed below by api.rs
            _ => Err(Errno::NoEnt),
        }
    }
}

impl Default for DevFs {
    fn default() -> Self {
        Self::new()
    }
}

/// The fixed wells: `/dev/null`, `/dev/zero`, `/dev/urandom`. They
/// hold no state, so a child reopens them by the word alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Well {
    Null,
    Zero,
    Random,
}

impl Well {
    /// The well of a `/dev` name.
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "null" => Some(Self::Null),
            "zero" => Some(Self::Zero),
            "urandom" => Some(Self::Random),
            _ => None,
        }
    }

    /// The well a parent's fd map names ([`FileOps::inherit_word`]).
    pub fn inherited(word: u8) -> Option<Self> {
        [Self::Null, Self::Zero, Self::Random].into_iter().find(|w| w.inherit_word() == Some(word))
    }

    /// A fresh description of this well.
    pub fn open(self, flags: i32) -> OpenFile {
        OpenFile::object(self, NODE_CHAR, flags)
    }
}

impl FileOps for Well {
    fn read(&self, _file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        match self {
            Self::Null => return Ok(0),
            Self::Zero => buf.fill(0),
            Self::Random => cx.random(buf)?,
        }
        Ok(buf.len())
    }

    /// Every well swallows what it is given.
    fn write(&self, _file: &OpenFile, _cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        Ok(data.len())
    }

    fn stat(&self) -> Stat {
        match self {
            Self::Null => Stat::from_char(0x6E75_6C6C, 1),
            Self::Zero => Stat::from_char(0x7A65_726F, 2),
            Self::Random => Stat::from_char(0x7572_616E, 3),
        }
    }

    fn poll(&self) -> Ready {
        Ready { read: true, write: true, ..Ready::default() }
    }

    fn inherit_word(&self) -> Option<u8> {
        Some(match self {
            Self::Null => crate::task::PLANE_NULL,
            Self::Zero => crate::task::PLANE_ZERO,
            Self::Random => crate::task::PLANE_RANDOM,
        })
    }
}

/// The host fakes' well (see "Entropy" above): a splitmix64 walker
/// seeded from the clock word. NOT a CSPRNG — target planes use the
/// kernel generator and never reach it.
pub struct WeakEntropy {
    state: u64,
}

impl WeakEntropy {
    /// The birth: the seed word (the clock's ticks and the caller's
    /// own address bits folded together).
    pub fn new(seed: u64) -> Self {
        WeakEntropy { state: seed | 1 }
    }

    /// The next 64-bit word (splitmix64's own walker).
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// `read(2)`'s word: the well fills the whole buffer.
    pub fn fill(&mut self, out: &mut [u8]) -> usize {
        let mut off = 0;
        while off < out.len() {
            let w = self.next_u64().to_le_bytes();
            let n = (out.len() - off).min(8);
            out[off..off + n].copy_from_slice(&w[..n]);
            off += n;
        }
        out.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The path shape: hex pair without leading zeros, decimal ECAM.
    #[test]
    fn the_record_path_is_the_round_s_own_shape() {
        let r = DevInfoRecord {
            device_id: 24, // ecam_id(0, 3, 0)
            vendor: 0x1af4,
            device: 0x1001,
            class_code: 0x020000,
            state: 1,
            serving_class: DEV_CLASS_NET,
            revision: 0,
            header_type: 0,
            iface_version: 1,
            driver: 0,
        };
        assert_eq!(DevFs::record_path(&r), "/dev/device/1af4/1001/24");
        // A low id keeps no padding, a wide one shows its digits.
        let r2 = DevInfoRecord { device_id: 0x301, vendor: 0x8086, device: 0x2922, ..r };
        assert_eq!(DevFs::record_path(&r2), "/dev/device/8086/2922/769");
    }

    /// The collision word: two identical cards are two ECAM leaves.
    #[test]
    fn two_identical_cards_are_two_ecam_leaves() {
        let one = DevInfoRecord {
            device_id: 24,
            vendor: 0x1af4,
            device: 0x1001,
            class_code: 0,
            state: 1,
            serving_class: DEV_CLASS_STREAM,
            revision: 0,
            header_type: 0,
            iface_version: 1,
            driver: 0,
        };
        let two = DevInfoRecord { device_id: 32, ..one }; // (0, 4, 0)
        let mut dev = DevFs::new();
        dev.records = alloc::vec![one, two];
        assert_eq!(dev.ecam_levels("1af4", "1001"), [24, 32]);
        assert!(dev.find("1af4", "1001", "24").is_some());
        assert!(dev.find("1af4", "1001", "32").is_some());
        // The leaf names the record it names, nothing else.
        assert!(dev.find("1af4", "1001", "25").is_none());
    }

    /// The well fills, and two births differ (the seeded word).
    #[test]
    fn the_weak_well_fills_and_seeds_differ() {
        let mut a = WeakEntropy::new(7);
        let mut b = WeakEntropy::new(9);
        let mut buf = [0u8; 16];
        assert_eq!(a.fill(&mut buf), 16);
        assert_ne!(buf, [0u8; 16]);
        let mut other = [0u8; 16];
        b.fill(&mut other);
        assert_ne!(buf, other);
    }
}
