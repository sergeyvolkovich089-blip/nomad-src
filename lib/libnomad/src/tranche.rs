//! The boot tranche: what a spawned server is born holding.
//!
//! # The problem it replaces
//!
//! On the old kernel, a spawned task learned its birthright by
//! *discovery*: `SYS_CAP_ENUM` walked the capability table, and every
//! server scanned for "first Process cap", "the endpoint with brand
//! X", "the pool". Nomad has no cap enumeration syscall — and the
//! nomad boot design deliberately makes the loader (init, the
//! "cashier") the *only* authority on what a child receives
//! (`CAP_MINT_INTO`, the seL4 CNode model).
//!
//! The tranche is the honest answer: the loader bakes **one page**
//! describing every capability it minted into the child, maps it into
//! the child's address space before start, and passes its virtual
//! address as `arg0` (arg1 carries the child's own AS-cap handle —
//! the one thing every server needs first).
//!
//! # The format
//!
//! ```text
//! +0   magic       "MZTRAN1"
//! +8   count       entries that follow
//! +16  entry[0]    { kind: u64, handle: u64, badge: u64, aux: u64 }
//! ...  entry[count-1]
//! ```
//!
//! `kind` is a **tranche role**, not a kernel object type — the
//! loader's semantic for why the child holds this cap (the table
//! below); `handle` is the child's cap-table handle; `badge` is the
//! mint's badge; `aux` carries role-specific data (e.g. an MMIO
//! span's length in pages).
//!
//! | role | the cap | who reads it |
//! |---|---|---|
//! | [`ROLE_SELF_AS`] | the child's own address space | every server (window manager) |
//! | [`ROLE_POOL`] | the memory pool (MEM_ALLOC) | every server that draws frames |
//! | [`ROLE_DOORBELL`] | the service channel (receiver side) | every server |
//! | [`ROLE_IRQ`] | an IRQ line cap | drivers (bind + ack) |
//! | [`ROLE_MMIO`] | a device MMIO frame range | drivers (register files) |
//! | [`ROLE_IOPORT`] | an I/O-port window cap | the serial driver |
//! | [`ROLE_PARENT`] | the supervisor's doorbell sender | servers that report to init |
//! | [`ROLE_SERVICE`] | a client-side doorbell sender to another server | wired servers (fs→timer, dev→fs) |
//! | [`ROLE_MODULE`] | a read-only boot-module window | the fs server (ConstFS) |
//! | [`ROLE_CONFIG`] | the config VarTable window | every server's `vars` module |
//! | [`ROLE_GROUP`] | the child's task group | servers that spawn workers |
//! | [`ROLE_DEVICE`] | a PCIe device cap (badge = ECAM id) | srv-dev (delegation to drivers) |
//! | [`ROLE_DISPLAY`] | the boot framebuffer (badge = geometry) | the console, srv-display |

/// Tranche magic: `"MZTRAN1"` little-endian.
pub const MAGIC: u64 = u64::from_le_bytes(*b"MZTRAN1\x00");

/// The child's own address-space cap.
pub const ROLE_SELF_AS: u64 = 1;
/// The memory pool cap (`MEM_ALLOC` source).
pub const ROLE_POOL: u64 = 2;
/// The badge of a `ROLE_POOL` grant that funds the **heap** alone
/// (`"heap"`; 2026-12-12, PLAN 7.10). A birthright may carry two pools:
/// the DMA fund (badge 0, the positional one) and the heap's. Without a
/// heap pool the one pool serves both, as before.
pub const POOL_BADGE_HEAP: u64 = u32::from_le_bytes(*b"heap") as u64;
/// The service channel's receiver side (the server waits here).
pub const ROLE_DOORBELL: u64 = 3;
/// An IRQ line cap (`IRQ_BIND` + `IRQ_ACK`).
pub const ROLE_IRQ: u64 = 4;
/// A device MMIO frame range (register files).
pub const ROLE_MMIO: u64 = 5;
/// An I/O-port window (`badge` = base port, `aux` = window length; a
/// platform device's window also carries the record's extra word in
/// `aux` bits 48..64 — see [`Entry::plat_aux`]).
pub const ROLE_IOPORT: u64 = 6;
/// The supervisor's doorbell sender (reports, death watches).
pub const ROLE_PARENT: u64 = 7;
/// A client-side doorbell sender toward another server.
pub const ROLE_SERVICE: u64 = 8;
/// A read-only boot-module window (ConstFS backing).
pub const ROLE_MODULE: u64 = 9;
/// The config VarTable window.
pub const ROLE_CONFIG: u64 = 10;
/// The child's task group (worker spawning).
pub const ROLE_GROUP: u64 = 11;
/// The badge of the `ROLE_GROUP` grant whose group takes the processes a
/// server starts, for one that holds another group for another reason
/// (srv-dev: the root group is its authority to claim resources).
pub const GROUP_BADGE_CHILDREN: u64 = u32::from_le_bytes(*b"kids") as u64;
/// A PCIe device cap (`DEVICE_REGISTER`'s kind); the badge carries the
/// function's ECAM id — the dev server's endowment (one per delegated
/// function) and the driver birthright it re-delegates.
pub const ROLE_DEVICE: u64 = 12;
/// The **birth blob** window: the argv/envp/fd-map conveyor the
/// process round bakes — one page mapped read-only at the loader's
/// `ARGV_VA` (the entry's `aux`), the byte length in `badge`, and
/// **no cap** (`handle = 0`: the window is pure data — the child's
/// birth parses it: argv and envp NUL-terminated sections followed by
/// optional context. See [`crate::birth`] for the native cwd format.
/// Legacy POSIX fd-map rows and the `LIBPOSIX_FORK_PID` marker are
/// not interpreted as native context).
pub const ROLE_ARGV: u64 = 13;
/// The **static TLS** word (`PT_TLS`, 2026-12-07): no cap (`handle =
/// 0`), `badge` = the template's VA in the child (0 without `PT_TLS`),
/// `aux` = `memsz | filesz << 24 | log2(align) << 48` — the encoding and
/// the block layout live in [`crate::tls`]. The loaders bake it for
/// every child; a runtime builds its other threads' blocks from it.
pub const ROLE_TLS: u64 = 14;
/// Dynamic startup package: FS connection, ELF file length, and load bias.
pub const ROLE_STARTUP_LINK: u64 = 15;
/// Unbadged mint authority for the FS server's own session door.
pub const ROLE_FS_SESSION_MINT: u64 = 16;
/// The same grant under its general name: unbadged mint authority over
/// the child's own service door (init fills the handle with the door it
/// creates). A server that hands out badged senders of itself — srv-fs
/// its scoped sessions, srv-input its driver sources — holds it.
pub const ROLE_DOOR_MINT: u64 = ROLE_FS_SESSION_MINT;
/// The boot framebuffer (the firmware's GOP span, a REF the root keeps):
/// `handle` = the frame cap, `badge` = the `RES_FB` record's flags word
/// (geometry: 16..31 width, 32..47 pitch in pixels, 48..55 `FB_FMT_*`),
/// `aux` = the span's page count | the height in rows << 32. The console's and srv-display's
/// birthright.
pub const ROLE_DISPLAY: u64 = 17;
/// The send-only reference to the process's terminal session.
pub const ROLE_TERMINAL: u64 = 18;
/// The send-only reference to the process's pad session (include/proto/pad.nidl).
pub const ROLE_PAD: u64 = 19;
/// Manifest-declared library SHA-256 pins for the dynamic linker (pure data page: handle = 0, badge = byte len, aux = VA).
pub const ROLE_LIB_PINS: u64 = 20;
/// The kernel's log ring (`BOOT_CAP_LOG`): `handle` = the frame cap
/// (read-only for the child), `aux` = its page count. srv-log's birthright.
pub const ROLE_LOG: u64 = 21;
/// A display adapter's captured video BIOS (srv-dev's boot-time copy of
/// the option ROM's first image): `handle` = a read-only RAM frame
/// (`READ | MAP`), `badge` = the image's byte length, `aux` = its page
/// count. Absent when boot found none (no assigned ROM, failed check).
pub const ROLE_VBIOS: u64 = 22;
/// One firmware file of the driver's package (srv-dev stages each file
/// the signed manifest pins, after checking its SHA-256): `handle` = a
/// read-only RAM frame (`READ | MAP`), `badge` = the file's byte
/// length, `aux` = the file name's word (`devabi::dev_name_hash`). One
/// entry per file, declaration order.
pub const ROLE_FIRMWARE: u64 = 23;
/// A pipe frame or channel passed to a child (PIPE_ROLE_FD_CAP).
pub const ROLE_PIPE: u64 = 24;
/// A disk image inside the boot pack: `handle` = a read-only slice of the
/// pack (`READ | MAP`), `badge` = the image's byte length, `aux` = its page
/// count. srv-fs keeps what is written to it in its own memory.
pub const ROLE_MEMORY_DISK: u64 = 25;

/// How many entries a tranche page holds (a 4 KiB page: 16-byte
/// header + 32-byte entries).
pub const MAX_ENTRIES: usize = (4096 - 16) / 32;

/// One tranche entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The loader's semantic role (the `ROLE_*` constants).
    pub kind: u64,
    /// The child's cap-table handle.
    pub handle: u64,
    /// The mint's badge (session identity, IRQ line number, service
    /// discriminator — the role decides the meaning).
    pub badge: u64,
    /// Role-specific data (MMIO page count, module byte length…).
    pub aux: u64,
}

/// Where a platform record's extra word rides in `aux` (the same bits
/// it rides in the resource descriptor's `flags`).
pub const PLAT_AUX_SHIFT: u32 = 48;

/// The spawner's **delegation mark** on a grant's `kind` (never seen by
/// the child): the loader mints the role's rights plus `MINT` and
/// `TRANSFER` (and `SHARE` for a pool), so the child can re-derive the
/// authority for children of its own — the device manager's pool, ECAM
/// window and the like. The child's tranche records the plain role.
pub const GRANT_DELEGATE: u64 = 1 << 63;
/// The grant source is a reference, for example a restricted ECAM page.
pub const GRANT_FROM_REF: u64 = 1 << 62;
/// The grant is minted with no badge; its `badge` is only the tranche's
/// label (how the child finds it). A badge on a reference can never be
/// replaced (the kernel keeps the first), so a manager that badges each
/// of its children at a door needs the door unbadged.
pub const GRANT_UNBADGED: u64 = 1 << 61;

/// The role a grant's `kind` names (the spawner's marks stripped).
pub const fn role_of(kind: u64) -> u64 {
    kind & !(GRANT_DELEGATE | GRANT_FROM_REF | GRANT_UNBADGED)
}

/// ECAM grant metadata: page count, first bus and the selected function.
pub const fn ecam_aux(pages: u64, bus_lo: u8, function_id: u16) -> u64 {
    (pages & 0x00ff_ffff) | ((bus_lo as u64) << 24) | ((function_id as u64) << 48)
}

/// The ECAM frame is a single 4 KiB function page. The BDF metadata
/// still names the real device; drivers use offset zero in this case.
pub const ECAM_SLICE_BIT: u64 = 1 << 32;

impl Entry {
    pub const fn ecam_pages(&self) -> u64 { self.aux & 0x00ff_ffff }
    pub const fn ecam_bus_lo(&self) -> u8 { (self.aux >> 24) as u8 }
    pub const fn ecam_function_id(&self) -> u16 { (self.aux >> 48) as u16 }
    pub const fn ecam_is_slice(&self) -> bool { self.aux & ECAM_SLICE_BIT != 0 }
    /// The span/window length without the platform extra word.
    pub const fn span(&self) -> u64 {
        self.aux & ((1 << PLAT_AUX_SHIFT) - 1)
    }

    /// The platform record's extra word (century index, power-block
    /// role…; 0 for non-platform grants).
    pub const fn plat_aux(&self) -> u16 {
        (self.aux >> PLAT_AUX_SHIFT) as u16
    }
}

/// A parsed tranche.
#[derive(Clone, Copy, Debug)]
pub struct Tranche<'a> {
    entries: &'a [Entry],
}

impl<'a> Tranche<'a> {
    /// Parses a tranche page. `None` when the magic or count is bad
    /// (a server that cannot parse its tranche refuses to boot — the
    /// fail-closed rule, never a guess).
    pub fn parse(page: &'a [u8]) -> Option<Self> {
        if page.len() < 16 || read_u64(&page[0..8]) != MAGIC {
            return None;
        }
        let count = read_u64(&page[8..16]) as usize;
        if count > MAX_ENTRIES || page.len() < 16 + count * 32 {
            return None;
        }
        // Zero-copy: the entries are 4x u64 records starting at
        // offset 16 of a page — 8-byte aligned by construction.
        let bytes = &page[16..16 + count * 32];
        let ptr = bytes.as_ptr() as *const Entry;
        if ptr as usize & 7 != 0 {
            return None;
        }
        // SAFETY: `Entry` is four plain u64s (layout-compatible with
        // the encoded words); the region is the page's own bytes and
        // the borrow outlives the struct.
        Some(Self {
            entries: unsafe { core::slice::from_raw_parts(ptr, count) },
        })
    }

    /// All entries, in loader order.
    pub fn entries(&self) -> &'a [Entry] {
        self.entries
    }

    /// The first entry with the role.
    pub fn first(&self, role: u64) -> Option<Entry> {
        self.entries.iter().copied().find(|e| e.kind == role)
    }

    /// The pool the heap draws from: the `POOL_BADGE_HEAP` one, else the
    /// first pool.
    pub fn heap_pool(&self) -> Option<Entry> {
        self.entries
            .iter()
            .copied()
            .find(|e| e.kind == ROLE_POOL && e.badge == POOL_BADGE_HEAP)
            .or_else(|| self.first(ROLE_POOL))
    }

    /// The pool DMA memory draws from: the first pool that is not the
    /// heap's (else the first pool).
    pub fn dma_pool(&self) -> Option<Entry> {
        self.entries
            .iter()
            .copied()
            .find(|e| e.kind == ROLE_POOL && e.badge != POOL_BADGE_HEAP)
            .or_else(|| self.first(ROLE_POOL))
    }

    /// Every entry with the role (module windows, IRQ lines).
    pub fn all(&self, role: u64) -> impl Iterator<Item = Entry> + 'a {
        self.entries.iter().copied().filter(move |e| e.kind == role)
    }

    /// The child's own AS-cap handle (`arg1` cross-check).
    pub fn self_as(&self) -> Option<Entry> {
        self.first(ROLE_SELF_AS)
    }
}

fn read_u64(b: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[..8]);
    u64::from_le_bytes(w)
}

/// Encodes a tranche into a page (the loader's side). Returns the
/// encoded byte length, or `None` when the entries do not fit.
pub fn encode(page: &mut [u8], entries: &[Entry]) -> Option<usize> {
    if entries.len() > MAX_ENTRIES || page.len() < 16 + entries.len() * 32 {
        return None;
    }
    page[0..8].copy_from_slice(&MAGIC.to_le_bytes());
    page[8..16].copy_from_slice(&(entries.len() as u64).to_le_bytes());
    for (i, e) in entries.iter().enumerate() {
        let off = 16 + i * 32;
        for (j, w) in [e.kind, e.handle, e.badge, e.aux].into_iter().enumerate() {
            page[off + j * 8..off + j * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
    }
    Some(16 + entries.len() * 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecam_metadata_keeps_pages_bus_and_function_separate() {
        let entry = Entry { kind: ROLE_MMIO, handle: 1, badge: 0xe100_0000,
            aux: ecam_aux(4096, 16, (23 << 8) | (7 << 3) | 2) };
        assert_eq!(entry.ecam_pages(), 4096);
        assert_eq!(entry.ecam_bus_lo(), 16);
        assert_eq!(entry.ecam_function_id(), (23 << 8) | (7 << 3) | 2);
        assert!(!entry.ecam_is_slice());
        assert!((Entry { aux: entry.aux | ECAM_SLICE_BIT, ..entry }).ecam_is_slice());
    }

    fn sample() -> Vec<Entry> {
        vec![
            Entry {
                kind: ROLE_SELF_AS,
                handle: 0x4000_0000_0000_0001,
                badge: 0,
                aux: 0,
            },
            Entry {
                kind: ROLE_POOL,
                handle: 0x2000_0000_0000_0002,
                badge: 0,
                aux: 0,
            },
            Entry {
                kind: ROLE_DOORBELL,
                handle: 0x7000_0000_0000_0003,
                badge: 0,
                aux: 0,
            },
            Entry {
                kind: ROLE_MMIO,
                handle: 0x3000_0000_0000_0004,
                badge: 6,
                aux: 2,
            },
        ]
    }

    #[test]
    fn roundtrip_and_queries() {
        let entries = sample();
        let mut page = [0u8; 4096];
        let n = encode(&mut page, &entries).unwrap();
        assert_eq!(n, 16 + 4 * 32);

        let t = Tranche::parse(&page).unwrap();
        assert_eq!(t.entries().len(), 4);
        assert_eq!(t.first(ROLE_POOL).unwrap().handle, 0x2000_0000_0000_0002);
        assert_eq!(t.self_as().unwrap().kind, ROLE_SELF_AS);
        assert!(t.first(ROLE_IRQ).is_none());
        assert_eq!(t.all(ROLE_MMIO).count(), 1);
        assert_eq!(t.all(ROLE_MMIO).next().unwrap().badge, 6);
        // Entry fields survive the zero-copy reinterpret.
        assert_eq!(t.entries()[3].aux, 2);
    }

    #[test]
    fn bad_magic_and_counts_refuse() {
        let mut page = [0u8; 4096];
        assert!(Tranche::parse(&page).is_none());
        encode(&mut page, &sample()).unwrap();
        page[0] ^= 0xFF; // break the magic
        assert!(Tranche::parse(&page).is_none());

        // A count beyond the page refuses.
        let mut evil = [0u8; 4096];
        evil[0..8].copy_from_slice(&MAGIC.to_le_bytes());
        evil[8..16].copy_from_slice(&9999u64.to_le_bytes());
        assert!(Tranche::parse(&evil).is_none());

        // Encoding refuses overflow.
        let many = vec![Entry {
            kind: 1,
            handle: 2,
            badge: 3,
            aux: 4,
        }; MAX_ENTRIES + 1];
        assert!(encode(&mut evil, &many).is_none());
    }

    #[test]
    fn page_capacity() {
        assert!(MAX_ENTRIES >= 120);
        let full = vec![
            Entry {
                kind: 1,
                handle: 2,
                badge: 3,
                aux: 4,
            };
            MAX_ENTRIES
        ];
        let mut page = [0u8; 4096];
        assert!(encode(&mut page, &full).is_some());
        assert!(Tranche::parse(&page).unwrap().entries().len() == MAX_ENTRIES);
    }

    #[test]
    fn the_heap_and_dma_pools_are_told_apart_by_badge() {
        let one = [Entry { kind: ROLE_POOL, handle: 7, badge: 0, aux: 0 }];
        let t = Tranche { entries: &one };
        assert_eq!(t.heap_pool().unwrap().handle, 7, "one pool serves both");
        assert_eq!(t.dma_pool().unwrap().handle, 7);
        let two = [
            Entry { kind: ROLE_POOL, handle: 7, badge: 0, aux: 0 },
            Entry { kind: ROLE_POOL, handle: 9, badge: POOL_BADGE_HEAP, aux: 0 },
        ];
        let t = Tranche { entries: &two };
        assert_eq!(t.heap_pool().unwrap().handle, 9);
        assert_eq!(t.dma_pool().unwrap().handle, 7);
    }

}
