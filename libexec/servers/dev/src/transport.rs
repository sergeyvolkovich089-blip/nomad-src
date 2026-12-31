//! The two transport seams the real adapters speak over — the same
//! modularity rule the link server holds (two implementations per
//! seam, core logic knows neither syscalls nor mocks).
//!
//! * [`CallTransport`] — one service CALL (the FS dialogue, the timer
//!   dialogue): four data and four cap slots in, the raw return word
//!   plus the reply's slots out.
//! * [`KernelSeam`] — every kernel effect the server causes, one
//!   typed method each: channels, capability mints, device grants,
//!   IRQ lines, pool cuts, the task lift and teardown, the frame
//!   draw/map/unmap/info the table page and the FS rides need.
//!
//! The `Real*` implementations speak the **nomad** kernel through
//! libnomad (they compile everywhere, run only on the target — the
//! QEMU path); the `fake::*` twins record scripted worlds on the
//! host, so the dispatcher's and the pipeline's dialogue logic is
//! host-tested without QEMU.
//!
//! ## The port's vocabulary reshapes (the seam's args, pinned by the
//! host tests)
//!
//! | old Mimoza syscall | the seam today |
//! |---|---|
//! | `SYS_ENDPOINT_CREATE` | `IPC_CHANNEL_CREATE` (a channel; the brand is the badge of a minted sender) |
//! | `SYS_ENDPOINT_GRANT` | `CAP_MINT_INTO` into the child (a `WRITE\|TRANSFER` sender, badge = brand); a grant into **own** space is a plain `CAP_MINT` (the tick/drain/claim caps) |
//! | `SYS_CAP_MINT` | `MEM_SLICE` followed by `CAP_MINT_INTO` (bounded range and rights) |
//! | `SYS_MAP`/`SYS_UNMAP` keyed by phys | `MEM_MAP`/`MEM_UNMAP` keyed by **VA** (the frame names the range) |
//! | `SYS_POOL_ALLOC` | `MEM_ALLOC` (the frame cap alone — no phys base exists) |
//! | `SYS_FRAME_INFO` | **kernel gap** — `CAP_INFO` exposes no frame geometry |
//! | `SYS_WATCH`/`SYS_KEEPER_SET` | **kernel gaps** — the death/fault planes need the demux worker (PORT.md) |
//! | `SYS_TASK_START(ip, sp, arg)` | the loader's lift: tranche bake + `TASK_CREATE` + `TASK_CTX_CREATE` + `TASK_CTX_REGS` (arg0 = the tranche VA) + `TASK_START` |
//!
//! The mapping-rights vocabulary collapses to nomad's `Rights` bits
//! (the old `USER` flag is unconditional in nomad); the mint-rights
//! vocabulary keeps its three marker words ([`rights`]) and the Real
//! adapter translates them.

use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::ipc;
use nomad::mem;
use nomad::task;
use nomad::tranche;
use nomad::wire::{self, VOID_CAP};
use nomad::MsgRegs;
use nomad::SysResult;

// ---------------------------------------------------------------------------
// The seam's rights/flags vocabulary (nomad bits, the old names kept)
// ---------------------------------------------------------------------------

/// The seam's mapping-rights words — nomad [`Rights`] bits. The old
/// kernel's `READ | WRITE | USER` triple collapses: nomad mappings are
/// user-mode by construction and carry no supervisor split, so the
/// `USER` bit is gone and `READ | WRITE` is the whole story.
pub mod map_flags {
    /// Nomad `Rights::READ`.
    pub const READ: u64 = 1;
    /// Nomad `Rights::WRITE`.
    pub const WRITE: u64 = 2;

    /// The read-write mapping word (the ride frames, the table pages).
    pub const READ_WRITE: u64 = READ | WRITE;
}

/// The seam's mint-rights marker words — the birthright vocabulary the
/// spawn pipeline speaks (the host tests pin them by name); the Real
/// adapter translates each onto a nomad [`Rights`] set.
pub mod rights {
    /// The read-only mint (the table/ledger pages' reply caps).
    pub const READ_ONLY: u64 = 1;
    /// The delegable mint (the driver's DMA fund: the child may draw
    /// and re-convey, never re-cut — nomad pools do not cut).
    pub const DELEGATE: u64 = 2;
    /// The full-rights mint (the birthright frames and the self-AS).
    pub const FULL: u64 = 0;
}

/// The honest kernel-gap words — nomad has no counterpart for the old
/// syscall, the refusal is named and never a silent success (PORT.md's
/// gap table owns the fixes).
pub mod gap {
    /// `SYS_POOL_CREATE`: nomad pools cannot be cut — see
    /// [`KernelSeam::pool_create`] for the degraded shape.
    pub const POOL_QUERY: u64 = 0x2002;
    /// `SYS_POOL_QUERY`: no pool quota query exists.
    pub const POOL_CUT: u64 = 0x2001;
    /// `SYS_FRAME_INFO`: `CAP_INFO` exposes no frame geometry (the
    /// FS zero-copy reply shape needs it).
    pub const FRAME_INFO: u64 = 0x2003;
    /// `SYS_WATCH`: the death-notification plane needs the demux
    /// worker (a channel word would be protocol damage for the loop).
    pub const WATCH: u64 = 0x2004;
    /// `SYS_KEEPER_SET`: the fault plane needs the demux worker too.
    pub const KEEPER: u64 = 0x2005;
    /// The IRQ line was not in the seeded (tranche `ROLE_IRQ`) table.
    pub const IRQ_LINE: u64 = 0x2006;
    /// The tranche page did not fit the spawn's grants (the birthright
    /// budget — a spawn with more than `MAX_ENTRIES` grants).
    pub const TRANCHE: u64 = 0x2007;
}

// ---------------------------------------------------------------------------
// The CALL seam
// ---------------------------------------------------------------------------

/// One service CALL: `data`/`caps` in, `(raw, reply data, reply
/// caps)` out. The raw word is the invocation's own outcome (`0` —
/// the call went through; `0x100..` a transport refusal). The
/// protocol's own status rides the reply's data (the codecs' rule).
///
/// The Real adapter speaks the port's hybrid transport: one
/// [`nomad::session::ClientSession`] per service cap (the ring mapped
/// once, the caps riding the train — the lib/gio-device client's
/// shape), the wire words unchanged.
pub trait CallTransport {
    fn call(&mut self, ep_cap: u64, data: [u64; 4], caps: [u64; 4])
        -> (u64, [u64; 4], [u64; 4]);
}

/// The threads' lanes (2026-12-08): Dev runs its loop on lane 0 and
/// the spawn worker on lane 1. State that must not be shared between
/// them — client session rings, the load's VA frontier, the copy
/// windows — is kept per lane; the lane is told by the stack pointer
/// (the worker runs on its own static stack), so no TLS is needed.
pub mod lanes {
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// The lane count (the loop and one spawn worker).
    pub const LANES: usize = 2;
    /// The worker's VA offset inside each Dev window region (regions
    /// sit 1 TiB apart; the worker takes the upper half of each).
    pub const LANE_VA_STRIDE: usize = 0x0080_0000_0000;

    static WORKER_LO: AtomicUsize = AtomicUsize::new(0);
    static WORKER_HI: AtomicUsize = AtomicUsize::new(0);

    /// Names the worker's stack (the composition root, before the
    /// worker starts).
    pub fn set_worker_stack(lo: usize, hi: usize) {
        WORKER_LO.store(lo, Ordering::Relaxed);
        WORKER_HI.store(hi, Ordering::Release);
    }

    /// The calling thread's lane.
    pub fn current() -> usize {
        let hi = WORKER_HI.load(Ordering::Acquire);
        if hi == 0 {
            return 0;
        }
        let probe = 0u8;
        let sp = core::ptr::addr_of!(probe) as usize;
        usize::from(sp >= WORKER_LO.load(Ordering::Relaxed) && sp < hi)
    }

    /// `base` moved into the calling lane's half of its region.
    pub fn va(base: usize) -> usize {
        base + current() * LANE_VA_STRIDE
    }
}

/// How many services the client half keeps sessions to (the FS server
/// and the timer — more than the composition root ever wires).
const REAL_SESSIONS: usize = 4;

/// The process's one session per service cap — shared by every client
/// half in Dev (the CALL client below, the image loader in `spawn`).
/// **One session per cap is the server's rule, not a choice**: the
/// server keys its sessions by the cap's badge, so a second CONNECT
/// under the same badge replaces the first, and the first's next REQ
/// lands on the second's ring (the FS's loop then sees an empty slot —
/// the old "two Dev sessions kill srv-fs" failure). Single-threaded by
/// lane (one table per thread lane — [`lanes`]; the server keys by badge,
/// so the two lanes' sessions under one cap are separate connections).
pub mod shared_sessions {
    use core::cell::UnsafeCell;
    use nomad::session::ClientSession;
    use super::lanes;

    struct Table {
        /// The rings' VA frontier (one 8 KiB ring per session, bumped).
        va: usize,
        slots: [Option<(u64, ClientSession)>; super::REAL_SESSIONS],
    }

    struct Cell([UnsafeCell<Table>; lanes::LANES]);
    // SAFETY: one table per lane, and a lane is one thread
    // ([`lanes::current`]); no reentrant `with` (the closure gets the
    // session, never the table).
    unsafe impl Sync for Cell {}

    static TABLE: Cell = Cell([
        UnsafeCell::new(Table { va: super::SESSION_RING_BASE, slots: [const { None }; super::REAL_SESSIONS] }),
        UnsafeCell::new(Table {
            va: super::SESSION_RING_BASE + lanes::LANE_VA_STRIDE,
            slots: [const { None }; super::REAL_SESSIONS],
        }),
    ]);

    /// Runs `f` over the calling lane's connected session for `ep_cap`,
    /// connecting on first sight (the ring drawn from `pool`, mapped
    /// through `as_cap`). `None` — the connect was refused.
    pub fn with<R>(
        ep_cap: u64,
        pool: u64,
        as_cap: u64,
        f: impl FnOnce(&mut ClientSession) -> R,
    ) -> Option<R> {
        // SAFETY: see `Cell` — the lane's own table, no reentry.
        let t = unsafe { &mut *TABLE.0[lanes::current()].get() };
        let idx = match t
            .slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|(ep, _)| *ep == ep_cap))
        {
            Some(i) => i,
            None => {
                let va = t.va;
                t.va += 0x2000;
                let session = ClientSession::connect_conveyed(
                    nomad::caps::handle_of(ep_cap as u64),
                    nomad::caps::kind_of(ep_cap as u64),
                    nomad::caps::handle_of(pool as u64),
                    nomad::caps::handle_of(as_cap as u64),
                    va,
                )
                .ok()?;
                // A full table replaces slot 0 (more services than the
                // composition root ever wires).
                let slot = t.slots.iter().position(|s| s.is_none()).unwrap_or(0);
                t.slots[slot] = Some((ep_cap, session));
                slot
            }
        };
        t.slots[idx].as_mut().map(|(_, s)| f(s))
    }
}

/// The real CALL client over [`shared_sessions`]. **Runs only on the
/// nomad target** — the syscall stubs mean something else on a host.
pub struct RealCalls {
    pool: u64,
    as_cap: u64,
}

impl RealCalls {
    /// Composes with the birthright authorities (the tranche's
    /// `ROLE_POOL` and `ROLE_SELF_AS` — both conveyed references).
    pub fn new(pool: u64, as_cap: u64) -> Self {
        Self { pool, as_cap }
    }
}

impl CallTransport for RealCalls {
    fn call(
        &mut self,
        ep_cap: u64,
        data: [u64; 4],
        caps: [u64; 4],
    ) -> (u64, [u64; 4], [u64; 4]) {
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = data[0];
        msg.r[2] = data[1];
        msg.r[3] = data[2];
        msg.r[4] = data[3];
        // The cap train: every non-void cap is minted into a
        // transferable reference (an owned handle cannot ride the
        // channel itself) and moved to the server — the old CALL's
        // cap-convey semantics.
        let mut train = [CapHandle(VOID_CAP as usize); 4];
        let mut k = 0;
        for c in caps.iter() {
            if *c != VOID_CAP && *c != 0 && k < 4 {
                let kind = nomad::caps::kind_of(*c);
                match nomad::cap::cap_mint(
                    nomad::caps::handle_of(*c as u64),
                    kind,
                    Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER),
                    0,
                ) {
                    SysResult::Ok(h) => {
                        train[k] = CapHandle(h);
                        k += 1;
                    }
                    SysResult::Err(_) => return (0x100, [0; 4], [VOID_CAP; 4]),
                }
            }
        }
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        let Some(outcome) = shared_sessions::with(ep_cap, self.pool, self.as_cap, |session| {
            session.call(&mut msg, &train, &mut reply_caps)
        }) else {
            return (0x100, [0; 4], [VOID_CAP; 4]);
        };
        match outcome {
            Ok(r0) => (
                r0,
                [msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
                [
                    reply_caps[0].0 as u64,
                    reply_caps[1].0 as u64,
                    reply_caps[2].0 as u64,
                    reply_caps[3].0 as u64,
                ],
            ),
            Err(e) => {
                let code = match e {
                    nomad::session::SessionError::Kernel(c) => c as u64,
                    nomad::session::SessionError::Closed => 0x101,
                    nomad::session::SessionError::Ring(_) => 0x102,
                    nomad::session::SessionError::Protocol => 0x103,
                };
                (0x100 + code, [0; 4], [VOID_CAP; 4])
            }
        }
    }
}

/// Where the client half's conversation rings map in Dev's own space
/// (above every service window, below the load's buffers; one 8 KiB
/// ring per session).
pub const SESSION_RING_BASE: usize = 0x0000_4800_0000_0000;

// ---------------------------------------------------------------------------
// The kernel seam
// ---------------------------------------------------------------------------

/// Why a kernel effect refused (the raw error word rides along — the
/// server log's business, the client sees the mapped DEV code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelError(pub u64);

/// Every kernel effect the server causes. One typed method each — the
/// fakes record the dialogue by method, the real adapter wraps the
/// nomad syscalls, and the dispatcher never sees a register file.
pub trait KernelSeam {
    /// The `<media/>` grant: Dev's FS media sender (badge
    /// `FS_MEDIA_BRAND`) minted into the driver as `ROLE_SERVICE`.
    /// `Ok(None)` when Dev holds none (a composition without storage):
    /// the driver then starts without the FS media lane.
    fn media_grant(&mut self, _receiver_proc: u64, _service_ep: u64) -> Result<Option<u64>, KernelError> {
        Ok(None)
    }
    /// The `<grant service="dev"/>` grant: a sender of Dev's own door,
    /// badge `DEV_BRAND_SERVICE`, as `ROLE_SERVICE`. `Ok(None)` when Dev
    /// holds no mint of its door.
    fn catalog_grant(&mut self, _receiver_proc: u64) -> Result<Option<u64>, KernelError> {
        Ok(None)
    }
    /// The `<grant service="reset"/>` grant: a sender of Dev's own door
    /// branded `devabi::dev_reset_brand(function_id)`, as `ROLE_SERVICE`
    /// — the one lever that resets this function and no other.
    fn reset_grant(
        &mut self,
        _receiver_proc: u64,
        _function_id: u64,
    ) -> Result<Option<u64>, KernelError> {
        Ok(None)
    }
    /// The `<grant service="timer"/>` grant: a sender of SRV.Timer, badge
    /// `TIMER_SERVICE_BRAND`, as `ROLE_SERVICE`. `Ok(None)` when Dev holds
    /// no delegable timer sender.
    fn timer_grant(&mut self, _receiver_proc: u64) -> Result<Option<u64>, KernelError> {
        Ok(None)
    }
    /// `IPC_CHANNEL_CREATE`: a fresh channel (badge 0 — the badges
    /// that matter are the *callers'*; the receive side's is
    /// discovery data). Returns the cap id.
    fn endpoint_create(&mut self) -> Result<u64, KernelError>;
    /// Mints a `brand`ed sender of `ep_cap` into `receiver`'s space
    /// (a grant into the **own** space is the caller passing its own
    /// AS cap — the self-mint the timer/claim caps ride). Returns the
    /// id there.
    fn endpoint_grant(
        &mut self,
        receiver_proc: u64,
        ep_cap: u64,
        brand: u64,
    ) -> Result<u64, KernelError>;
    /// Derives from `src` into `receiver`'s space (`rights` is the
    /// seam's marker vocabulary, see [`rights`]). Returns the id
    /// there.
    ///
    /// A nonzero `win_len` restricts the physical frame range with
    /// `MEM_SLICE` before granting it to the receiver.
    fn cap_mint(
        &mut self,
        receiver: u64,
        src: u64,
        rights: u64,
        win_base: u64,
        win_len: u64,
    ) -> Result<u64, KernelError>;
    /// Attach the function identity to the ECAM tranche entry just
    /// minted for a driver. Fake kernels may ignore tranche encoding.
    fn annotate_ecam_grant(&mut self, _receiver: u64, _handle: u64,
        _base: u64, _aux: u64) {}
    /// `IPC_TRY_SEND` of one subscription doorbell word on a
    /// subscriber's endpoint (the ledger's hot lane —
    /// `DEV_OP_SUBSCRIBE`'s, the `wire::door::IRQ` word whose `aux` is
    /// `DEV_SUB_LINE`). `Ok(true)` — the word landed, or the lane is
    /// full and its owner awake anyway; `Ok(false)` — the lane is dead:
    /// the caller reaps the slot ("a dead lane is its own unsubscribe",
    /// devabi's own rule). The default refuses — a seam without the
    /// lane.
    fn sub_notify(&mut self, _ep: u64) -> Result<bool, KernelError> {
        Ok(false)
    }
    /// Delegates the device authority into `receiver`'s space.
    /// Returns the id there. `dma_bits` is the manifest's DMA address
    /// width (`<dma bits=..>`): it rides in the `ROLE_DEVICE` entry's
    /// `aux`, and the driver hands it to `DMA_ATTACH` so the kernel
    /// clamps the device's IOVA arena (`0` = no limit declared).
    fn device_grant(
        &mut self,
        receiver_proc: u64,
        dev_cap: u64,
        dma_bits: u8,
    ) -> Result<u64, KernelError>;
    /// Conveys the IRQ line's seeded cap into `owner`'s space (nomad
    /// IRQ caps are born in the boot tranche, one per line — the
    /// composition root installs them; `irqc_cap` is the old
    /// controller vocabulary, unused). Returns the id there.
    fn irq_create(
        &mut self,
        owner_proc: u64,
        irqc_cap: u64,
        line: u64,
    ) -> Result<u64, KernelError>;
    /// Conveys every I/O-port window Dev claimed for the function
    /// `function_id` (its I/O BARs) into `receiver`'s space as
    /// `ROLE_IOPORT` grants (badge = first port, aux = port count).
    /// Returns how many were granted. The default grants nothing —
    /// a kernel seam without claimed port windows.
    fn ioport_grant(&mut self, _receiver: u64, _function_id: u64) -> Result<usize, KernelError> {
        Ok(0)
    }
    /// Grants the driver its package's staged firmware: one read-only
    /// frame per declared file already staged (`firmware_book`), as
    /// `ROLE_FIRMWARE` (`badge` = byte length, `aux` = the name word).
    /// Returns how many were granted; an unstaged file is skipped (the
    /// driver finds its entry absent and decides). The default grants
    /// nothing.
    fn firmware_grant(
        &mut self,
        _receiver: u64,
        _files: &[crate::manifest::FirmwareRef],
    ) -> Result<usize, KernelError> {
        Ok(0)
    }
    /// Grants the function's captured video BIOS (`ROLE_VBIOS`: a
    /// read-only RAM frame, `badge` = byte length, `aux` = pages) —
    /// `None` when none was captured (not a display adapter, no
    /// assigned ROM, an image that failed its check). The default
    /// grants nothing.
    fn vbios_grant(
        &mut self,
        _receiver: u64,
        _function_id: u64,
    ) -> Result<Option<u64>, KernelError> {
        Ok(None)
    }
    /// Mints one platform resource (`ROLE_IOPORT`, `ROLE_MMIO`, or
    /// `ROLE_IRQ`) into `receiver`'s space with `badge` and `aux`
    /// preserved in the child's tranche.
    fn platform_resource_grant(
        &mut self,
        _receiver: u64,
        _role: u64,
        _cap: u64,
        _badge: u64,
        _aux: u64,
    ) -> Result<u64, KernelError> {
        Ok(0)
    }
    /// `RESOURCE_CLAIM`: registers a platform device's resource (`kind`
    /// is `RES_*`; memory uncached) and returns Dev's own cap of it. The
    /// default refuses — a seam without the authority.
    fn resource_claim(&mut self, _kind: u64, _base: u64, _len: u64) -> Result<u64, KernelError> {
        Err(KernelError(0))
    }
    /// `PANIC_WRITE`: the store the kernel does first when it dies, into
    /// Dev's own window `frame`; `size` 0 forgets one named there.
    fn panic_write(&mut self, _frame: u64, _offset: u64, _size: u64, _value: u64) -> Result<(), KernelError> {
        Err(KernelError(0))
    }
    /// `DEVICE_REGISTER`: Dev's own cap of PCI function `id`, by the ECAM
    /// window's authority. A function registers once; the default refuses.
    fn device_register(&mut self, _ecam_cap: u64, _id: u64) -> Result<u64, KernelError> {
        Err(KernelError(0))
    }
    /// Cuts a sub-pool of `pages` page-equivalents from `parent`.
    /// Returns the pool cap id.
    ///
    /// **Kernel gap**: nomad pools cannot be cut — the Real adapter
    /// mints a drawing reference of the parent instead (the fund is a
    /// shared purse, the `pages` word is advisory; PORT.md).
    fn pool_create(&mut self, parent: u64, pages: u64) -> Result<u64, KernelError>;
    /// The pool's remaining page-equivalents.
    ///
    /// **Kernel gap**: no nomad pool query exists — the Real adapter
    /// refuses by name, the spawn cache degenerates to no-reuse.
    fn pool_query(&mut self, pool: u64) -> Result<u64, KernelError>;
    /// Fire-and-forget send (C2's drain — the handshake before kill).
    fn send(&mut self, ep: u64, data: &[u64; 4], caps: &[u64; 4]) -> Result<(), KernelError>;
    /// Receive on an own channel (C2's drain — the deadline-bounded
    /// wait for the expiry word).
    fn wait(&mut self, ep: u64) -> Result<(u64, [u64; 4], [u64; 4]), KernelError>;
    /// The lift: the tranche bake plus `TASK_CREATE` +
    /// `TASK_CTX_CREATE` + `TASK_CTX_REGS` (arg0 = the tranche VA —
    /// the birthright contract's nomad shape) + `TASK_START`.
    fn task_start(
        &mut self,
        proc_cap: u64,
        ip: u64,
        stack_top: u64,
        arg: u64,
    ) -> Result<(), KernelError>;
    /// The abort path's teardown (kill, revoke, refund).
    fn task_destroy(&mut self, proc_cap: u64) -> Result<(), KernelError>;
    /// Drops a cap Dev holds (a deferred reply's cap whose claimer is
    /// gone). The default keeps it (the fake's books).
    fn cap_drop(&mut self, _cap: u64) {}
    /// `SYS_KEEPER_SET` — the keeper designation. **Kernel gap**: the
    /// fault plane needs the demux worker (PORT.md); the Real adapter
    /// refuses by name and the composition root arms no keeper.
    fn keeper_set(&mut self, proc_cap: u64, start_cap: u64) -> Result<(), KernelError> {
        let _ = (proc_cap, start_cap);
        Ok(())
    }
    /// Arms one exit notification for the driver context named by `proc_cap`.
    fn watch(&mut self, proc_cap: u64, ep_cap: u64, brand: u64) -> Result<(), KernelError>;
    /// The driver's main thread died: ends the threads it left and lets
    /// go of Dev's handles. Its device can be attached again after this.
    fn task_release(&mut self, _proc_cap: u64) {}
    /// `MEM_ALLOC`: draws `1 << order` contiguous frames. Returns the
    /// frame cap (nomad maps key by VA and the frame names the range
    /// — there is no phys base to return).
    fn pool_alloc(&mut self, pool: u64, order: u64) -> Result<u64, KernelError>;
    /// `MEM_ANON` (2026-12-08): `pages` zeroed pages drawn from `pool`
    /// and mapped at `virt` in `proc`'s space — any page count, no frame
    /// cap (the pages belong to the space and go back to the pool on
    /// `unmap` or when the process dies).
    fn anon(&mut self, pool: u64, proc: u64, virt: u64, pages: u64, flags: u64) -> Result<(), KernelError>;
    /// `MEM_MAP`: maps the frame's whole range at `virt` in `proc`'s
    /// space (`pages` is the caller's span word; the range's own size
    /// rules the mapping).
    fn map(
        &mut self,
        proc: u64,
        virt: u64,
        pages: u64,
        flags: u64,
        frame: u64,
    ) -> Result<(), KernelError>;
    /// `MEM_MAP_RANGE`: maps the one page `page` of the frame's range at
    /// `virt`. For a store into a device window: [`map`](Self::map) would
    /// map the whole range, so a page address on top of it names the wrong
    /// register.
    fn map_page(&mut self, proc: u64, virt: u64, page: u64, flags: u64, frame: u64) -> Result<(), KernelError>;
    /// `MEM_UNMAP`: removes the mapping keyed by **VA** (nomad's key;
    /// the old kernel keyed by phys).
    fn unmap(&mut self, proc: u64, virt: u64, pages: u64) -> Result<(), KernelError>;
    /// The frame's page count.
    ///
    /// **Kernel gap**: `CAP_INFO` exposes no frame geometry — the
    /// Real adapter refuses by name (the FS zero-copy reply shape
    /// degrades to a refusal on the real path; PORT.md).
    fn frame_info(&mut self, frame: u64) -> Result<u64, KernelError>;
}

// ---------------------------------------------------------------------------
// The Real adapter's bookkeeping (single-threaded by construction)
// ---------------------------------------------------------------------------

// The owned-cap oracle that lived here (a registry of bare handle
// numbers) is gone: the kernel's owned and reference tables number
// independently from 0, so a number never said which table it named.
// Every cap word now carries its kind from birth (`nomad::caps`):
// creating syscalls tag their results owned, everything conveyed is a
// reference.

/// The seeded IRQ lines (the boot tranche's `ROLE_IRQ` entries, badge
/// = line) — the composition root installs them before the loop; the
/// spawn's `irq_create` mints the matching one into the driver.
pub mod irq_lines {
    use core::cell::UnsafeCell;

    const LINES: usize = 256;

    struct Table {
        slots: UnsafeCell<[(u64, u64); LINES]>,
        len: UnsafeCell<usize>,
    }

    // SAFETY: single-threaded (the owned-caps twin's contract).
    unsafe impl Sync for Table {}

    static TABLE: Table = Table {
        slots: UnsafeCell::new([(0, 0); LINES]),
        len: UnsafeCell::new(0),
    };

    /// Installs one line's seeded cap (the composition root, once).
    pub fn install(line: u64, cap: u64) {
        // SAFETY: the single writer.
        unsafe {
            let len = &mut *TABLE.len.get();
            if *len < LINES {
                (*TABLE.slots.get())[*len] = (line, cap);
                *len += 1;
            }
        }
    }

    pub(super) fn get(line: u64) -> Option<u64> {
        // SAFETY: the single writer's program order; the reference is
        // created explicitly (no implicit autoref).
        unsafe {
            let len = *TABLE.len.get();
            let slots: &[(u64, u64); LINES] = &*TABLE.slots.get();
            slots[..len].iter().find(|(l, _)| *l == line).map(|(_, c)| *c)
        }
    }
}

/// The claimed I/O-port windows (the PCI I/O BARs Dev took through
/// `RESOURCE_CLAIM`): `(function ECAM id, cap, first port, count)`.
/// The composition root installs them during the boot pass; the
/// spawn's `ioport_grant` conveys a function's windows to its driver.
pub mod io_ports {
    use core::cell::UnsafeCell;

    const WINDOWS: usize = 64;

    #[derive(Clone, Copy)]
    pub(super) struct Window {
        pub function: u64,
        pub cap: u64,
        pub base: u64,
        pub len: u64,
    }

    struct Table {
        slots: UnsafeCell<[Window; WINDOWS]>,
        len: UnsafeCell<usize>,
    }

    // SAFETY: single-threaded (the owned-caps twin's contract).
    unsafe impl Sync for Table {}

    static TABLE: Table = Table {
        slots: UnsafeCell::new([Window { function: 0, cap: 0, base: 0, len: 0 }; WINDOWS]),
        len: UnsafeCell::new(0),
    };

    /// Installs one claimed window (the composition root, once).
    pub fn install(function: u64, cap: u64, base: u64, len: u64) {
        // SAFETY: the single writer.
        unsafe {
            let len_slot = &mut *TABLE.len.get();
            if *len_slot < WINDOWS {
                (*TABLE.slots.get())[*len_slot] = Window { function, cap, base, len };
                *len_slot += 1;
            }
        }
    }

    /// The windows of one function, in claim order.
    pub(super) fn of(function: u64) -> impl Iterator<Item = Window> {
        // SAFETY: the single writer's program order; the table is only
        // appended to before the loop starts.
        let (slots, len) = unsafe { (&*TABLE.slots.get(), *TABLE.len.get()) };
        slots[..len].iter().copied().filter(move |w| w.function == function)
    }
}

/// The staged firmware, content-addressed: SHA-256 → the RAM frame Dev
/// owns and its byte length. A file shared by two drivers (same pin) is
/// staged once; every spawn and respawn re-grants the same frame.
pub mod firmware_book {
    use spin::Mutex;

    const FILES: usize = 96;

    #[derive(Clone, Copy)]
    pub(crate) struct Staged {
        pub pin: [u8; 32],
        pub cap: u64,
        pub len: u64,
    }

    static BOOK: Mutex<[Option<Staged>; FILES]> = Mutex::new([None; FILES]);

    /// The staged file for `pin`, if any.
    pub(crate) fn get(pin: &[u8; 32]) -> Option<Staged> {
        BOOK.lock().iter().flatten().find(|s| &s.pin == pin).copied()
    }

    /// Records a staged file; `false` when the book is full (the caller
    /// drops the frame — the driver sees the file absent).
    pub(crate) fn install(pin: [u8; 32], cap: u64, len: u64) -> bool {
        let mut book = BOOK.lock();
        match book.iter_mut().find(|s| s.is_none()) {
            Some(free) => {
                *free = Some(Staged { pin, cap, len });
                true
            }
            None => false,
        }
    }

    /// Test seam: forget everything.
    #[cfg(test)]
    pub(crate) fn clear() {
        *BOOK.lock() = [None; FILES];
    }
}

/// The captured video BIOSes (`crate::vbios`): per display function,
/// the RAM frame Dev owns and the image's byte length. Filled once at
/// boot by the composition root, read at every (re)spawn.
pub mod vbios_book {
    use spin::Mutex;

    const IMAGES: usize = 16;

    #[derive(Clone, Copy)]
    pub(super) struct Image {
        pub function: u64,
        pub cap: u64,
        pub len: u64,
    }

    static BOOK: Mutex<[Option<Image>; IMAGES]> = Mutex::new([None; IMAGES]);

    /// Records one captured image (a full book drops the newest: a
    /// driver without a VBIOS falls back to the other sources).
    pub fn install(function: u64, cap: u64, len: u64) {
        let mut book = BOOK.lock();
        if let Some(free) = book.iter_mut().find(|s| s.is_none()) {
            *free = Some(Image { function, cap, len });
        }
    }

    pub(super) fn of(function: u64) -> Option<Image> {
        BOOK.lock().iter().flatten().find(|i| i.function == function).copied()
    }

    /// Whether an image is already kept for `function`.
    pub fn has(function: u64) -> bool {
        of(function).is_some()
    }
}

/// The birthright grant log: every `CAP_MINT_INTO` the spawn pipeline
/// drove into one child, in order — the tranche page `task_start`
/// bakes (the loader's own discipline, lifted into the seam: the
/// child discovers its caps by role, never by `SYS_CAP_ENUM`).
/// Crate-visible since 2026-12-07: the load stage (`crate::spawn`)
/// logs the child's `ROLE_TLS` word here for the lift.
pub(crate) mod grant_log {
    use super::tranche;
    use spin::Mutex;

    const GRANTS: usize = 64;

    #[derive(Clone, Copy)]
    pub(crate) struct Entry {
        pub receiver: u64,
        pub role: u64,
        pub handle: u64,
        pub badge: u64,
        pub aux: u64,
    }

    const HOLE: Entry = Entry { receiver: 0, role: 0, handle: 0, badge: 0, aux: 0 };

    /// The loop (kill path) and the spawn worker (mint, lift) both
    /// touch the log: a short lock, never held across a syscall.
    static LOG: Mutex<[Option<Entry>; GRANTS]> = Mutex::new([None; GRANTS]);

    pub(crate) fn push(entry: Entry) {
        {
            let mut slots = LOG.lock();
            if let Some(free) = slots.iter_mut().find(|s| s.is_none()) {
                *free = Some(entry);
            }
        }
    }

    pub(super) fn annotate_ecam(receiver: u64, handle: u64, base: u64, aux: u64) {
        {
            if let Some(entry) = LOG.lock().iter_mut().flatten()
                .find(|e| e.receiver == receiver && e.handle == handle && e.role == tranche::ROLE_MMIO)
            {
                entry.badge = base;
                entry.aux = aux;
            }
        }
    }

    /// The grants minted into `receiver`, in mint order (the answer
    /// rides the caller's stack — the kill path allocates nothing).
    pub(super) fn take_for(receiver: u64) -> ([Entry; GRANTS], usize) {
        let mut out = [HOLE; GRANTS];
        let mut n = 0;
        {
            for slot in LOG.lock().iter().flatten() {
                if slot.receiver == receiver && n < GRANTS {
                    out[n] = *slot;
                    n += 1;
                }
            }
        }
        (out, n)
    }

    /// Drops the grants of `receiver` (the lift consumed them, or the
    /// abort never wants them again).
    pub(super) fn clear_for(receiver: u64) {
        {
            for slot in LOG.lock().iter_mut() {
                if slot.as_ref().is_some_and(|e| e.receiver == receiver) {
                    *slot = None;
                }
            }
        }
    }
}

/// The child task table: the AS cap → the child's group and the main
/// thread the lift created (the kill path's levers).
pub(crate) mod tasks {
    use alloc::vec::Vec;
    use nomad::SysResult;
    use nomad::cap::{CapHandle, CapKind};
    use spin::Mutex;

    /// One child's own task group and main thread. A driver has more
    /// threads than the main one (the interrupt pump), and its process
    /// lives, DMA domain and all, while any of them does: a kill names
    /// the group.
    pub(super) struct Child {
        as_cap: u64,
        group: u64,
        ctx: Option<u64>,
    }

    /// Every child from its address space to its burial. Locked: the
    /// worker records, the loop's kill path reads and takes.
    static TABLE: Mutex<Vec<Child>> = Mutex::new(Vec::new());

    pub(crate) fn born(as_cap: u64, group: CapHandle) {
        TABLE.lock().push(Child { as_cap, group: group.0 as u64, ctx: None });
    }

    pub(super) fn started(as_cap: u64, ctx: u64) {
        if let Some(child) = TABLE.lock().iter_mut().find(|c| c.as_cap == as_cap) {
            child.ctx = Some(ctx);
        }
    }

    pub(super) fn ctx_of(as_cap: u64) -> Option<u64> {
        TABLE.lock().iter().find(|c| c.as_cap == as_cap).and_then(|c| c.ctx)
    }

    pub(super) fn take(as_cap: u64) -> Option<Child> {
        let mut t = TABLE.lock();
        let at = t.iter().position(|c| c.as_cap == as_cap)?;
        Some(t.swap_remove(at))
    }

    /// A thread that runs on another CPU dies at its next safe point,
    /// which takes microseconds, a timer tick at worst.
    const BURIAL_MS: usize = 200;

    impl Child {
        pub(super) fn kill(&self) {
            let _ = nomad::task_group::task_group_kill(CapHandle(self.group as usize), CapKind::Owned);
        }

        /// Waits until the process is gone. The kernel lets the group go
        /// once the process's DMA domain and interrupt lines are back,
        /// and the next driver of the device needs both.
        pub(super) fn bury(self) {
            let group = CapHandle(self.group as usize);
            let deadline = match (nomad::time::time_now(), nomad::time::time_freq()) {
                (SysResult::Ok(now), SysResult::Ok(freq)) => now.saturating_add(freq / 1000 * BURIAL_MS),
                _ => 0,
            };
            while let SysResult::Err(_) = nomad::task_group::task_group_destroy(group, CapKind::Owned) {
                if !matches!(nomad::time::time_now(), SysResult::Ok(now) if now < deadline) {
                    nomad::log::log(b"dev: a killed driver lives on");
                    break;
                }
                // The kernel's queue of kills is finite: say it again.
                let _ = nomad::task_group::task_group_kill(group, CapKind::Owned);
                let _ = nomad::task::task_yield();
            }
            if let Some(ctx) = self.ctx {
                let _ = nomad::cap::cap_destroy_owned(CapHandle(ctx as usize));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The real kernel seam (nomad syscalls; runs only on the target)
// ---------------------------------------------------------------------------

/// The spawned driver's scheduling priority (the carbon band — the
/// loader's own default for spawned servers).
const DRIVER_PRIO: usize = 100;
pub(crate) const DRIVER_EXIT_BADGE: u64 = 1 << 63;

/// The tranche bake's copy window: one page in Dev's own space, above
/// the session rings and the load's buffers (mapped and unmapped per
/// bake — never concurrently live).
const TRANCHE_COPY_WINDOW: usize = 0x0000_5100_0000_0000;

/// The real kernel seam. **Runs only on the nomad target** — every
/// method wraps the libnomad syscalls; its correctness is the QEMU
/// path's, the dialogue logic above it is host-tested through the
/// fake.
/// Dev's FS media sender (`ROLE_SERVICE`, badge `FS_MEDIA_BRAND`,
/// granted by init; 0 = none): the source of every `<media/>` grant.
pub static MEDIA_SENDER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The mint of Dev's own door (`ROLE_DOOR_MINT`; 0 = none): the source of
/// every `<grant service="dev"/>`.
pub static DOOR_MINT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Dev's SRV.Timer sender (`ROLE_SERVICE`, badge `TIMER_SERVICE_BRAND`,
/// delegable; 0 = none): the source of every `<grant service="timer"/>`.
pub static TIMER_SENDER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub struct RealKernel {
    /// Dev's own AS cap (the tranche's `ROLE_SELF_AS` — a reference):
    /// the self-mint branch's identity test and the mapping-kind
    /// oracle for our own windows.
    as_cap: u64,
}

impl RealKernel {
    /// Composes with the tranche's self-AS handle.
    pub fn new(as_cap: u64) -> Self {
        Self { as_cap }
    }

    /// `CAP_MINT_INTO` with the owned-kind oracle for both ends (the
    /// child's AS cap is ours — `AS_CREATE` handed it to us; the
    /// source's kind is the owned-caps table's answer).
    fn mint_into(
        &self,
        child: u64,
        src: u64,
        rights: Rights,
        badge: u64,
    ) -> Result<u64, KernelError> {
        let src_kind = nomad::caps::kind_of(src);
        match nomad::cap::cap_mint_into(
            nomad::caps::handle_of(child as u64),
            CapKind::Owned,
            nomad::caps::handle_of(src as u64),
            src_kind,
            rights,
            badge as usize,
        ) {
            SysResult::Ok(h) => Ok(h as u64),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    /// The seam's mint-rights word → the nomad rights set.
    fn mint_rights(&self, word: u64, src: u64, receiver: u64) -> Rights {
        if src == receiver {
            // The child's own AS cap: the loader's `ROLE_SELF_AS`
            // discipline (MAP — the window manager's authority).
            return Rights::MAP;
        }
        match word {
            rights::READ_ONLY => Rights::READ.union(Rights::MAP),
            // A pool's kernel type set is ALLOC|MINT|TRANSFER (no SHARE):
            // the fund draws, and may be handed on.
            rights::DELEGATE => Rights::ALLOC.union(Rights::TRANSFER),
            // FULL: the register files' authority (the old kernel's
            // "rights 0" — read, write and map the whole range).
            _ => Rights::READ.union(Rights::WRITE).union(Rights::MAP),
        }
    }

    /// The mapping kind oracle: our own AS cap is the tranche's
    /// reference; a child's is ours (we created it).
    fn as_kind(&self, as_cap: u64) -> CapKind {
        if as_cap == self.as_cap {
            CapKind::Ref
        } else {
            CapKind::Owned
        }
    }

    /// One page mapped into Dev's own space (the tranche bake's copy
    /// window) — map, write, unmap (the loader's window discipline).
    fn copy_window(
        &self,
        frame: CapHandle,
        write: &dyn Fn(&mut [u8]),
    ) -> Result<(), KernelError> {
        let me = nomad::caps::handle_of(self.as_cap as u64);
        let kind = self.as_kind(self.as_cap);
        let window = lanes::va(TRANCHE_COPY_WINDOW);
        match mem::mem_map(
            frame,
            CapKind::Owned,
            me,
            kind,
            window,
            Rights::READ.union(Rights::WRITE),
        ) {
            SysResult::Ok(_) => {}
            SysResult::Err(c) => return Err(KernelError(c as u64)),
        }
        // SAFETY: the window covers exactly the frame just mapped;
        // the single-threaded bake is the mapping's only user.
        unsafe {
            write(core::slice::from_raw_parts_mut(
                window as *mut u8,
                4096,
            ));
        }
        match mem::mem_unmap_kind(me, kind, window, 4096) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }
}

impl KernelSeam for RealKernel {
    fn media_grant(&mut self, receiver_proc: u64, service_ep: u64) -> Result<Option<u64>, KernelError> {
        let sender = MEDIA_SENDER.load(core::sync::atomic::Ordering::Relaxed);
        if sender == 0 {
            return Ok(None);
        }
        // WRITE only: the driver announces media, it never re-grants
        // the lane (no TRANSFER, no MINT).
        let handle = self.mint_into(receiver_proc, sender, Rights::WRITE, 0)?;
        grant_log::push(grant_log::Entry {
            receiver: receiver_proc,
            role: tranche::ROLE_SERVICE,
            handle,
            badge: fs::FS_MEDIA_BRAND,
            aux: 0,
        });
        let rights = Rights::MINT.union(Rights::WRITE).union(Rights::TRANSFER);
        let mint = self.mint_into(receiver_proc, service_ep, rights, 0)?;
        grant_log::push(grant_log::Entry {
            receiver: receiver_proc,
            role: tranche::ROLE_DOOR_MINT,
            handle: mint,
            badge: 0,
            aux: 0,
        });
        Ok(Some(handle))
    }

    fn catalog_grant(&mut self, receiver_proc: u64) -> Result<Option<u64>, KernelError> {
        let mint = DOOR_MINT.load(core::sync::atomic::Ordering::Relaxed);
        if mint == 0 {
            return Ok(None);
        }
        let handle = self.mint_into(
            receiver_proc,
            mint,
            nomad::loader::rights_for_role(tranche::ROLE_SERVICE),
            devabi::DEV_BRAND_SERVICE,
        )?;
        grant_log::push(grant_log::Entry {
            receiver: receiver_proc,
            role: tranche::ROLE_SERVICE,
            handle,
            badge: devabi::DEV_BRAND_SERVICE,
            aux: 0,
        });
        Ok(Some(handle))
    }

    fn reset_grant(
        &mut self,
        receiver_proc: u64,
        function_id: u64,
    ) -> Result<Option<u64>, KernelError> {
        let mint = DOOR_MINT.load(core::sync::atomic::Ordering::Relaxed);
        if mint == 0 {
            return Ok(None);
        }
        let brand = devabi::dev_reset_brand(function_id);
        let handle = self.mint_into(
            receiver_proc,
            mint,
            nomad::loader::rights_for_role(tranche::ROLE_SERVICE),
            brand,
        )?;
        grant_log::push(grant_log::Entry {
            receiver: receiver_proc,
            role: tranche::ROLE_SERVICE,
            handle,
            badge: brand,
            aux: 0,
        });
        Ok(Some(handle))
    }

    fn timer_grant(&mut self, receiver_proc: u64) -> Result<Option<u64>, KernelError> {
        let sender = TIMER_SENDER.load(core::sync::atomic::Ordering::Relaxed);
        if sender == 0 {
            return Ok(None);
        }
        let handle = self.mint_into(
            receiver_proc,
            sender,
            nomad::loader::rights_for_role(tranche::ROLE_SERVICE),
            timerabi::TIMER_SERVICE_BRAND,
        )?;
        grant_log::push(grant_log::Entry {
            receiver: receiver_proc,
            role: tranche::ROLE_SERVICE,
            handle,
            badge: timerabi::TIMER_SERVICE_BRAND,
            aux: 0,
        });
        Ok(Some(handle))
    }

    fn endpoint_create(&mut self) -> Result<u64, KernelError> {
        match ipc::ipc_channel_create(16) {
            SysResult::Ok(h) => {
                Ok(nomad::caps::owned_word(h))
            }
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn endpoint_grant(
        &mut self,
        receiver_proc: u64,
        ep_cap: u64,
        brand: u64,
    ) -> Result<u64, KernelError> {
        if receiver_proc == self.as_cap {
            // The self-mint: a branded sender of a channel we hold,
            // in our own table — the tick cap the timer dialogue and
            // the claimer caps the replies convey.
            let kind = nomad::caps::kind_of(ep_cap);
            return match nomad::cap::cap_mint(
                nomad::caps::handle_of(ep_cap as u64),
                kind,
                Rights::WRITE.union(Rights::TRANSFER),
                brand as usize,
            ) {
                SysResult::Ok(h) => Ok(h as u64),
                SysResult::Err(c) => Err(KernelError(c as u64)),
            };
        }
        // The child's doorbell: the driver parks on it (`IPC_RECV`
        // wants READ) and its demux worker self-sends (WRITE) — the
        // loader's `ROLE_DOORBELL` rights exactly, never TRANSFER (a
        // conveyed doorbell is not re-granted onward). The brand rides
        // as the badge.
        let handle = self.mint_into(
            receiver_proc,
            ep_cap,
            nomad::loader::rights_for_role(tranche::ROLE_DOORBELL),
            brand,
        )?;
        grant_log::push(grant_log::Entry {
            receiver: receiver_proc,
            role: tranche::ROLE_DOORBELL,
            handle,
            badge: brand,
            aux: 0,
        });
        Ok(handle)
    }

    fn cap_mint(
        &mut self,
        receiver: u64,
        src: u64,
        rights_word: u64,
        win_base: u64,
        win_len: u64,
    ) -> Result<u64, KernelError> {
        let set = self.mint_rights(rights_word, src, receiver);
        if receiver == self.as_cap {
            // The reply caps' self-mint (the table/ledger pages' read
            // windows) — the old kernel's "mint into own space". It
            // exists to ride a reply, and the reply moves it
            // (`Reply::Transfer`): TRANSFER is the one right added.
            let kind = nomad::caps::kind_of(src);
            return match nomad::cap::cap_mint(
                nomad::caps::handle_of(src as u64),
                kind,
                set.union(Rights::TRANSFER),
                0,
            ) {
                SysResult::Ok(h) => Ok(h as u64),
                SysResult::Err(c) => Err(KernelError(c as u64)),
            };
        }
        let mut source = src;
        if win_len != 0 {
            let kind = nomad::caps::kind_of(src);
            source = match nomad::mem::mem_slice(nomad::caps::handle_of(src as u64), kind, win_base as usize, win_len as usize) {
                SysResult::Ok(handle) => handle as u64,
                SysResult::Err(code) => return Err(KernelError(code as u64)),
            };
        }
        let result = self.mint_into(receiver, source, set, 0);
        if source != src { let _ = nomad::cap::cap_destroy(nomad::caps::handle_of(source as u64)); }
        let handle = result?;
        let role = if src == receiver {
            tranche::ROLE_SELF_AS
        } else if rights_word == rights::DELEGATE {
            tranche::ROLE_POOL
        } else {
            tranche::ROLE_MMIO
        };
        grant_log::push(grant_log::Entry {
            receiver,
            role,
            handle,
            // A window's base; a pool's badge rides `win_base` with no
            // window (`POOL_BADGE_HEAP`, 7.10).
            badge: if role == tranche::ROLE_MMIO || (role == tranche::ROLE_POOL && win_len == 0) {
                win_base
            } else {
                0
            },
            aux: win_len / 4096,
        });
        Ok(handle)
    }

    fn annotate_ecam_grant(&mut self, receiver: u64, handle: u64, base: u64, aux: u64) {
        grant_log::annotate_ecam(receiver, handle, base, aux);
    }

    fn device_grant(
        &mut self,
        receiver_proc: u64,
        dev_cap: u64,
        dma_bits: u8,
    ) -> Result<u64, KernelError> {
        // MAP: DMA_ATTACH and the DMA mapping verbs resolve the device
        // cap with MAP (the driver's own domain lever); WRITE covers
        // MSI_ALLOC, READ the queries.
        let handle = self.mint_into(
            receiver_proc,
            dev_cap,
            Rights::READ.union(Rights::WRITE).union(Rights::MAP),
            0,
        )?;
        grant_log::push(grant_log::Entry {
            receiver: receiver_proc,
            role: tranche::ROLE_DEVICE,
            handle,
            badge: 0,
            aux: dma_bits as u64,
        });
        Ok(handle)
    }

    fn irq_create(
        &mut self,
        owner_proc: u64,
        _irqc_cap: u64,
        line: u64,
    ) -> Result<u64, KernelError> {
        let Some(seed) = irq_lines::get(line) else {
            // The line was not in the boot tranche's ROLE_IRQ set —
            // nomad has no interrupt-controller cap to claim through.
            return Err(KernelError(gap::IRQ_LINE));
        };
        let handle = self.mint_into(
            owner_proc,
            seed,
            Rights::WRITE.union(Rights::ACK).union(Rights::WAIT),
            line,
        )?;
        grant_log::push(grant_log::Entry {
            receiver: owner_proc,
            role: tranche::ROLE_IRQ,
            handle,
            badge: line,
            aux: 0,
        });
        Ok(handle)
    }

    fn firmware_grant(
        &mut self,
        receiver: u64,
        files: &[crate::manifest::FirmwareRef],
    ) -> Result<usize, KernelError> {
        let mut granted = 0;
        for file in files {
            let Some(staged) = firmware_book::get(&file.pin) else {
                continue;
            };
            let handle =
                self.mint_into(receiver, staged.cap, Rights::READ.union(Rights::MAP), 0)?;
            grant_log::push(grant_log::Entry {
                receiver,
                role: tranche::ROLE_FIRMWARE,
                handle,
                badge: staged.len,
                aux: file.name_word(),
            });
            granted += 1;
        }
        Ok(granted)
    }

    fn vbios_grant(
        &mut self,
        receiver: u64,
        function_id: u64,
    ) -> Result<Option<u64>, KernelError> {
        let Some(image) = vbios_book::of(function_id) else {
            return Ok(None);
        };
        // Read + map, never write: the copy is the one trustworthy
        // image, and every respawn is handed the same frame.
        let handle = self.mint_into(receiver, image.cap, Rights::READ.union(Rights::MAP), 0)?;
        grant_log::push(grant_log::Entry {
            receiver,
            role: tranche::ROLE_VBIOS,
            handle,
            badge: image.len,
            aux: image.len.div_ceil(4096),
        });
        Ok(Some(handle))
    }

    fn ioport_grant(&mut self, receiver: u64, function_id: u64) -> Result<usize, KernelError> {
        let mut granted = 0;
        for window in io_ports::of(function_id) {
            let handle = self.mint_into(
                receiver,
                window.cap,
                Rights::READ.union(Rights::WRITE),
                0,
            )?;
            grant_log::push(grant_log::Entry {
                receiver,
                role: tranche::ROLE_IOPORT,
                handle,
                badge: window.base,
                aux: window.len,
            });
            granted += 1;
        }
        Ok(granted)
    }

    fn platform_resource_grant(
        &mut self,
        receiver: u64,
        role: u64,
        cap: u64,
        badge: u64,
        aux: u64,
    ) -> Result<u64, KernelError> {
        let (rights, mint_badge) = match role {
            tranche::ROLE_IOPORT => (Rights::READ.union(Rights::WRITE), 0),
            tranche::ROLE_MMIO => (Rights::READ.union(Rights::WRITE).union(Rights::MAP), 0),
            tranche::ROLE_IRQ => (Rights::WRITE.union(Rights::ACK).union(Rights::WAIT), badge),
            _ => return Err(KernelError(gap::IRQ_LINE)),
        };
        let handle = self.mint_into(receiver, cap, rights, mint_badge)?;
        grant_log::push(grant_log::Entry {
            receiver,
            role,
            handle,
            badge,
            aux,
        });
        Ok(handle)
    }

    fn resource_claim(&mut self, kind: u64, base: u64, len: u64) -> Result<u64, KernelError> {
        use nomad::boot::{RES_CACHE_UC, RES_IRQ, RES_MMIO, RES_R, RES_W};
        let group = crate::spawn::loader_env::claims();
        let flags = match kind {
            RES_IRQ => 0,
            RES_MMIO => RES_R | RES_W | RES_CACHE_UC,
            _ => RES_R | RES_W,
        };
        let (handle, group_kind) = (nomad::caps::handle_of(group), nomad::caps::kind_of(group));
        match nomad::resources::claim(handle, group_kind, kind, base, len, flags) {
            SysResult::Ok(h) => Ok(nomad::caps::owned_word(h)),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn panic_write(&mut self, frame: u64, offset: u64, size: u64, value: u64) -> Result<(), KernelError> {
        // Only an owned cap: the kernel refuses the reference of a window
        // that was granted to Dev, not claimed by it.
        let frame = nomad::caps::handle_of(frame);
        match nomad::resources::panic_write(frame, offset as usize, size as usize, value) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn device_register(&mut self, ecam_cap: u64, id: u64) -> Result<u64, KernelError> {
        let (handle, kind) = (nomad::caps::handle_of(ecam_cap), nomad::caps::kind_of(ecam_cap));
        match nomad::dma::device_register(handle, kind, id as usize) {
            SysResult::Ok(h) => Ok(nomad::caps::owned_word(h)),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn pool_create(&mut self, parent: u64, _pages: u64) -> Result<u64, KernelError> {
        // KERNEL GAP (PORT.md — pool cuts): nomad pools cannot be
        // cut; the "fund" is a drawing reference of the parent (the
        // pages word is advisory — the isolation the old cut bought is
        // the gap's honest cost). The spawn cache never re-takes it
        // (pool_query refuses), so one reference per spawn.
        let kind = nomad::caps::kind_of(parent);
        // ALLOC for Dev's own draws (the purse); TRANSFER|MINT so the
        // fund can be minted into the driver. The parent must carry
        // them: init grants Dev a delegable pool (a pool's type set is
        // ALLOC|MINT|TRANSFER — SHARE would be refused).
        match nomad::cap::cap_mint(
            nomad::caps::handle_of(parent as u64),
            kind,
            Rights::ALLOC.union(Rights::TRANSFER).union(Rights::MINT),
            0,
        ) {
            SysResult::Ok(h) => Ok(h as u64),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn pool_query(&mut self, _pool: u64) -> Result<u64, KernelError> {
        // KERNEL GAP (PORT.md — pool cuts): SYS_POOL_QUERY exists
        // since 2026-12-09, but a "cut" here is a reference to the
        // parent pool (`pool_create`), so its answer would be the
        // parent's remainder, not this cut's — a spent purse would look
        // full. Refusing keeps the spawn cache honest (a fresh reference
        // per spawn) until the kernel can cut a pool.
        Err(KernelError(gap::POOL_QUERY))
    }

    fn send(&mut self, ep: u64, data: &[u64; 4], caps: &[u64; 4]) -> Result<(), KernelError> {
        // The drain word: a NOTIFY-shaped doorbell (the drain op in
        // AUX, the tag in SEQ — the driver's notify branch reads both)
        // with the conveyed cap riding the train.
        let k = caps
            .iter()
            .filter(|c| **c != VOID_CAP && **c != 0)
            .count() as u64;
        let word = wire::doorbell(
            wire::door::NOTIFY,
            k,
            data[1] & 0xFFFF,
            data[0] & 0xFFFF_FFFF,
        );
        let kind = nomad::caps::kind_of(ep);
        let first = caps.iter().copied().find(|c| *c != VOID_CAP && *c != 0);
        let sent = match first {
            Some(c) => {
                let cap_kind = nomad::caps::kind_of(c);
                ipc::ipc_send_cap(
                    nomad::caps::handle_of(ep as u64),
                    kind,
                    word as usize,
                    nomad::caps::handle_of(c as u64),
                    cap_kind,
                    false,
                )
            }
            None => ipc::ipc_send(nomad::caps::handle_of(ep as u64), kind, word as usize),
        };
        match sent {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn sub_notify(&mut self, ep: u64) -> Result<bool, KernelError> {
        // The subscription lane's word: an IRQ-kind doorbell whose aux
        // is the subscription line ("evnw" — a magic no GSI can be,
        // so a demuxed IRQ lane and the subscription never collide:
        // the receiver's loop hands it to `Handler::irq`, the
        // composition re-polls EVENTS). Try-send, never blocking:
        // the manager is serving a claim while it fires — the
        // subscriber's own park is its own business.
        let word = wire::doorbell(
            wire::door::IRQ,
            0,
            0,
            devabi::DEV_SUB_LINE,
        );
        match ipc::ipc_try_send(
            nomad::caps::handle_of(ep as u64),
            nomad::caps::kind_of(ep),
            word as usize,
        ) {
            // A full lane belongs to a busy subscriber: it is awake
            // and looks at the ledger later.
            SysResult::Ok(_) | SysResult::Err(nomad::abi::code::IPC_WOULD_BLOCK) => Ok(true),
            SysResult::Err(_) => Ok(false),
        }
    }

    fn wait(&mut self, ep: u64) -> Result<(u64, [u64; 4], [u64; 4]), KernelError> {
        // One channel word (+ its cap): the word rides the first data
        // slot — the drain loop's deadline comparison reads it there.
        let mut capbuf = [0usize; 5];
        let (res, badge) = ipc::ipc_recv_buf(
            nomad::caps::handle_of(ep as u64),
            CapKind::Owned,
            capbuf.as_mut_ptr() as usize,
            capbuf.len(),
        );
        match res {
            SysResult::Ok(word) => {
                let mut caps = [VOID_CAP; 4];
                let n = (capbuf[0] as usize).min(4);
                for (i, c) in caps.iter_mut().take(n).enumerate() {
                    *c = capbuf[1 + i] as u64;
                }
                Ok((badge, [word as u64, 0, 0, 0], caps))
            }
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn task_start(
        &mut self,
        proc_cap: u64,
        ip: u64,
        stack_top: u64,
        arg: u64,
    ) -> Result<(), KernelError> {
        let child = nomad::caps::handle_of(proc_cap as u64);
        // 1. The tranche: the birthright grants this spawn minted, in
        //    mint order, baked into one page (the loader's discipline
        //    — the child discovers its caps by role, never by
        //    enumeration). `arg` (the old first-granted-id word) is
        //    superseded by the tranche VA the regs carry below.
        let _ = arg;
        let (grants, n) = grant_log::take_for(proc_cap);
        let mut page = [0u8; 4096];
        let mut entries = [tranche::Entry {
            kind: 0,
            handle: 0,
            badge: 0,
            aux: 0,
        }; tranche::MAX_ENTRIES];
        let self_as_handle = grants
            .iter()
            .take(n)
            .find(|g| g.role == tranche::ROLE_SELF_AS)
            .map(|g| g.handle)
            .unwrap_or(0);
        for (i, g) in grants.iter().take(n).enumerate() {
            entries[i] = tranche::Entry {
                kind: g.role,
                handle: g.handle,
                badge: g.badge,
                aux: g.aux,
            };
        }
        tranche::encode(&mut page, &entries[..n]).ok_or(KernelError(gap::TRANCHE))?;
        let frame = match mem::mem_alloc_kind(
            nomad::window::pool(),
            CapKind::Ref,
            0,
        ) {
            SysResult::Ok(h) => {
                CapHandle(h)
            }
            SysResult::Err(c) => return Err(KernelError(c as u64)),
        };
        match mem::mem_map(
            frame,
            CapKind::Owned,
            child,
            CapKind::Owned,
            nomad::loader::layout::TRANCHE_VA as usize,
            Rights::READ,
        ) {
            SysResult::Ok(_) => {}
            SysResult::Err(c) => return Err(KernelError(c as u64)),
        }
        let baked = page;
        self.copy_window(frame, &move |dst: &mut [u8]| {
            dst.copy_from_slice(&baked);
        })?;
        // 2. The program and its main thread (the loader's lift).
        let tcb = match task::task_create(child, CapKind::Owned) {
            SysResult::Ok(h) => {
                CapHandle(h)
            }
            SysResult::Err(c) => return Err(KernelError(c as u64)),
        };
        let ctx = match task::task_ctx_create(tcb, CapKind::Owned, DRIVER_PRIO) {
            SysResult::Ok(h) => {
                CapHandle(h)
            }
            SysResult::Err(c) => return Err(KernelError(c as u64)),
        };
        tasks::started(proc_cap, ctx.0 as u64);
        // The FS base (2026-12-07): the main thread's TCB, from the
        // load's ROLE_TLS word (`nomad::tls`).
        let tls = grants
            .iter()
            .take(n)
            .find(|g| g.role == tranche::ROLE_TLS)
            .and_then(|g| nomad::tls::from_entry(&tranche::Entry { kind: g.role, handle: g.handle, badge: g.badge, aux: g.aux }));
        let tls_region = if entries[..n].iter().any(|e| e.kind == tranche::ROLE_STARTUP_LINK) {
            libshared::entry::START_TLS_VA
        } else {
            nomad::tls::MAIN_REGION_VA
        };
        if let Some(t) = tls
            && let SysResult::Err(c) = task::task_tls(ctx, CapKind::Owned, (tls_region + t.tp_offset()) as usize)
        {
            return Err(KernelError(c as u64));
        }
        match task::task_ctx_regs(
            ctx,
            CapKind::Owned,
            ip as usize,
            stack_top as usize,
            nomad::loader::layout::TRANCHE_VA as usize,
            self_as_handle as usize,
        ) {
            SysResult::Ok(_) => {}
            SysResult::Err(c) => return Err(KernelError(c as u64)),
        }
        match task::task_start(ctx, CapKind::Owned) {
            SysResult::Ok(_) => {}
            SysResult::Err(c) => return Err(KernelError(c as u64)),
        }
        grant_log::clear_for(proc_cap);
        Ok(())
    }

    fn cap_drop(&mut self, cap: u64) {
        let handle = nomad::caps::handle_of(cap);
        let _ = if nomad::caps::kind_of(cap) == CapKind::Owned {
            nomad::cap::cap_destroy_owned(handle)
        } else {
            nomad::cap::cap_destroy(handle)
        };
    }

    fn task_destroy(&mut self, proc_cap: u64) -> Result<(), KernelError> {
        // Every thread first, then the space's ownership: the last of
        // them takes the process, its frames and its DMA along.
        let child = tasks::take(proc_cap);
        if let Some(child) = &child {
            child.kill();
        }
        let _ = nomad::cap::cap_revoke(nomad::caps::handle_of(proc_cap as u64));
        match nomad::cap::cap_destroy_owned(nomad::caps::handle_of(proc_cap as u64)) {
            SysResult::Ok(_) => {}
            // A half-built child with live grant refs refuses the
            // ownership drop — the grants die with the revoke above;
            // the refusal is the kernel's own idempotence, not ours.
            SysResult::Err(_) => {}
        }
        if let Some(child) = child {
            child.bury();
        }
        grant_log::clear_for(proc_cap);
        Ok(())
    }

    fn watch(&mut self, proc_cap: u64, ep_cap: u64, brand: u64) -> Result<(), KernelError> {
        let ctx = tasks::ctx_of(proc_cap)
            .ok_or(KernelError(nomad::abi::code::BAD_CAP_HANDLE as u64))?;
        // The kernel reports an exit status or fault vector in the payload.
        // The badge identifies the exact incarnation in Dev's registry.
        let badge = if brand == devabi::DEV_BRAND_DEATH {
            DRIVER_EXIT_BADGE | nomad::caps::handle_of(proc_cap).0 as u64
        } else {
            brand
        };
        match nomad::task::task_exit_bind(
            CapHandle(ctx as usize),
            nomad::cap::CapKind::Owned,
            nomad::caps::handle_of(ep_cap as u64),
            nomad::caps::kind_of(ep_cap as u64),
            badge as usize,
        ) {
            nomad::SysResult::Ok(_) => Ok(()),
            nomad::SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn task_release(&mut self, proc_cap: u64) {
        // The death named the main thread; the others go now. A child
        // `task_destroy` already took has nothing left to release.
        if let Some(child) = tasks::take(proc_cap) {
            child.kill();
            self.cap_drop(proc_cap);
            child.bury();
        }
    }

    fn keeper_set(&mut self, _proc_cap: u64, _start_cap: u64) -> Result<(), KernelError> {
        // KERNEL GAP (PORT.md — the fault plane): the old keeper
        // designation has no nomad lift before the child's context
        // exists, and the fault delivery needs the same demux worker
        // the death plane does. The refusal is named; the composition
        // root arms no self-keeper, so the spawn path never asks.
        Err(KernelError(gap::KEEPER))
    }

    fn pool_alloc(&mut self, pool: u64, order: u64) -> Result<u64, KernelError> {
        // The pools this server holds are references (the tranche's
        // ROLE_POOL and the spawn's cut-shaped mints alike).
        match mem::mem_alloc_kind(nomad::caps::handle_of(pool as u64), nomad::caps::kind_of(pool as u64), order as usize) {
            SysResult::Ok(h) => {
                Ok(nomad::caps::owned_word(h))
            }
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn anon(&mut self, pool: u64, proc: u64, virt: u64, pages: u64, flags: u64) -> Result<(), KernelError> {
        let rights = Rights((flags as u32) & (Rights::READ.union(Rights::WRITE).0));
        match mem::mem_anon(
            nomad::caps::handle_of(pool),
            nomad::caps::kind_of(pool),
            nomad::caps::handle_of(proc),
            self.as_kind(proc),
            virt as usize,
            (pages as usize) * 4096,
            rights,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn map(
        &mut self,
        proc: u64,
        virt: u64,
        _pages: u64,
        flags: u64,
        frame: u64,
    ) -> Result<(), KernelError> {
        let as_kind = self.as_kind(proc);
        let frame_kind = nomad::caps::kind_of(frame);
        let rights = Rights((flags as u32) & (Rights::READ.union(Rights::WRITE).0));
        match mem::mem_map(
            nomad::caps::handle_of(frame as u64),
            frame_kind,
            nomad::caps::handle_of(proc as u64),
            as_kind,
            virt as usize,
            rights,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn map_page(&mut self, proc: u64, virt: u64, page: u64, flags: u64, frame: u64) -> Result<(), KernelError> {
        let rights = Rights((flags as u32) & (Rights::READ.union(Rights::WRITE).0));
        match mem::mem_map_range(
            nomad::caps::handle_of(frame),
            nomad::caps::kind_of(frame),
            nomad::caps::handle_of(proc),
            self.as_kind(proc),
            virt as usize,
            rights,
            page as usize,
            1,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn unmap(&mut self, proc: u64, virt: u64, pages: u64) -> Result<(), KernelError> {
        let as_kind = self.as_kind(proc);
        match mem::mem_unmap_kind(
            nomad::caps::handle_of(proc as u64),
            as_kind,
            virt as usize,
            (pages * 4096) as usize,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(KernelError(c as u64)),
        }
    }

    fn frame_info(&mut self, _frame: u64) -> Result<u64, KernelError> {
        // KERNEL GAP (PORT.md — frame geometry): nomad's CAP_INFO
        // answers type/rights/badge/status, never a frame range's page
        // count or base; the FS zero-copy reply shape (mode 1) needs
        // the geometry and degrades to a refusal here.
        Err(KernelError(gap::FRAME_INFO))
    }
}

// ---------------------------------------------------------------------------
// The host fakes
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod fake {
    //! The scripted worlds: a CALL transport that replays scripted
    //! replies (and records every call), a kernel that answers the
    //! effects from counters (and records every dialogue entry, with
    //! on-demand failure injection).

    use super::*;
    use alloc::collections::{BTreeMap, VecDeque};
    use alloc::vec::Vec;

    /// The kernel error word the fakes answer failures with.
    pub const FAKE_ERR: u64 = 0x100;

    /// One scripted CALL answer: a well-formed reply (the fake echoes
    /// the incoming tag — a correct server) or a fully raw override.
    pub enum Answer {
        /// `(status, result0, result1, out_cap)` — the protocol shape.
        Ok(u64, u64, u64, u64),
        /// The raw word plus the reply slots verbatim (failure and
        /// corruption shapes).
        Raw(u64, [u64; 4], [u64; 4]),
    }

    /// The scripted CALL transport: every call recorded as
    /// `(ep_cap, data, caps)`, every answer popped front to back (a
    /// drained script answers a raw protocol failure).
    pub struct FakeCalls {
        pub calls: Vec<(u64, [u64; 4], [u64; 4])>,
        script: VecDeque<Answer>,
    }

    impl FakeCalls {
        pub fn new() -> Self {
            Self { calls: Vec::new(), script: VecDeque::new() }
        }

        /// Scripts one protocol-shaped reply.
        pub fn reply(&mut self, status: u64, result0: u64, result1: u64, out_cap: u64) {
            self.script.push_back(Answer::Ok(status, result0, result1, out_cap));
        }

        /// Scripts one raw answer.
        pub fn raw(&mut self, ret: u64, data: [u64; 4], caps: [u64; 4]) {
            self.script.push_back(Answer::Raw(ret, data, caps));
        }
    }

    impl Default for FakeCalls {
        fn default() -> Self {
            Self::new()
        }
    }

    impl CallTransport for FakeCalls {
        fn call(
            &mut self,
            ep_cap: u64,
            data: [u64; 4],
            caps: [u64; 4],
        ) -> (u64, [u64; 4], [u64; 4]) {
            self.calls.push((ep_cap, data, caps));
            match self.script.pop_front() {
                Some(Answer::Ok(status, r0, r1, out)) => {
                    (0, [data[1], status, r0, r1], [out, u64::MAX, u64::MAX, u64::MAX])
                }
                Some(Answer::Raw(ret, d, c)) => (ret, d, c),
                None => (0x100, [data[1], 6, 0, 0], [0; 4]), // the drained script fails
            }
        }
    }

    /// One recorded kernel effect (the dialogue the tests assert).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Call {
        EndpointCreate { ep: u64 },
        EndpointGrant { receiver: u64, ep: u64, brand: u64, out: u64 },
        CapMint { receiver: u64, src: u64, rights: u64, base: u64, len: u64, out: u64 },
        DeviceGrant { receiver: u64, dev: u64, dma_bits: u8, out: u64 },
        IrqCreate { owner: u64, irqc: u64, line: u64, out: u64 },
        PoolCreate { parent: u64, pages: u64, out: u64 },
        /// The pool's remaining budget (plan C1: the cut cache asks).
        PoolQuery { pool: u64 },
        /// The drain send to a driver (C2).
        Send { ep: u64, data: [u64; 4], caps: [u64; 4] },
        /// The drain receive on an own channel (C2).
        Wait { ep: u64 },
        TaskStart { proc: u64, ip: u64, sp: u64, arg: u64 },
        TaskDestroy { proc: u64 },
        KeeperSet { proc: u64, start: u64 },
        Watch { proc: u64, ep: u64, brand: u64 },
        PoolAlloc { pool: u64, order: u64, out_cap: u64 },
        Anon { pool: u64, proc: u64, virt: u64, pages: u64, flags: u64 },
        Map { proc: u64, virt: u64, pages: u64, flags: u64, frame: u64 },
        MapPage { proc: u64, virt: u64, page: u64, flags: u64, frame: u64 },
        Unmap { proc: u64, virt: u64, pages: u64 },
        FrameInfo { frame: u64 },
        /// One I/O-port window conveyed (only recorded when the test
        /// installed windows for the function).
        IoportGrant { receiver: u64, function: u64, cap: u64, out: u64 },
        /// One platform resource (`ROLE_IOPORT`/`ROLE_MMIO`/`ROLE_IRQ`)
        /// granted to a platform driver.
        PlatformGrant { receiver: u64, role: u64, cap: u64, badge: u64, aux: u64, out: u64 },
        /// One subscription word tried on a subscriber's endpoint
        /// (`DEV_OP_SUBSCRIBE`'s hot lane).
        SubNotify { ep: u64 },
    }

    /// The recording kernel: fresh ids from monotonic counters, every
    /// effect logged, failure injection after N calls (the abort
    /// path's cue).
    pub struct FakeKernel {
        pub calls: Vec<Call>,
        /// The pools' remaining budgets (the pool_query model; a test
        /// lowers an entry — "a partially spent purse", plan C1).
        pub pool_remaining: BTreeMap<u64, u64>,
        /// The recorded deliveries for WAIT (C2): a queue.
        pub inbox: VecDeque<(u64, [u64; 4], [u64; 4])>,
        /// Every kernel effect after this many fails (the mid-pipeline
        /// abort tests).
        pub fail_after: usize,
        /// The watch seam's refusal switch: armed, every watch refuses
        /// (the supervision ledger's WATCH_FAILED event is armed by a
        /// refusal, not a call count — the mid-pipeline counters would
        /// take the whole spawn down with it).
        pub fail_watch: bool,
        /// The subscription lanes that refuse (the "dead subscriber"
        /// model: every `sub_notify` on these answers `false`, the
        /// caller reaps the slot).
        pub sub_refuse: Vec<u64>,
        /// The claimed I/O-port windows: `(function, cap)` (the
        /// `ioport_grant` model).
        pub io_windows: Vec<(u64, u64)>,
        /// The resources claimed: `(kind, base, length)`; the cap is
        /// `0xC000_0000 + base`.
        pub claims: Vec<(u64, u64, u64)>,
        /// The stores named by `panic_write`: `(frame, offset, size, value)`.
        pub panic_writes: Vec<(u64, u64, u64, u64)>,
        /// The functions `device_register` was called for.
        pub registered: Vec<u64>,
        ep: u64,
        caps: u64,
        pools: u64,
        frames: u64,
    }

    impl FakeKernel {
        pub fn new() -> Self {
            Self {
                calls: Vec::new(),
                pool_remaining: BTreeMap::new(),
                inbox: VecDeque::new(),
                fail_after: usize::MAX,
                fail_watch: false,
                sub_refuse: Vec::new(),
                io_windows: Vec::new(),
                claims: Vec::new(),
                registered: Vec::new(),
                panic_writes: Vec::new(),
                ep: 0xE000,
                caps: 0x5000,
                pools: 0x6000,
                frames: 0,
            }
        }

        /// Arms failure injection after `n` effects.
        pub fn fail_after(&mut self, n: usize) {
            self.fail_after = n;
        }

        fn ok(&mut self) -> Result<(), KernelError> {
            if self.calls.len() > self.fail_after {
                return Err(KernelError(FAKE_ERR));
            }
            Ok(())
        }
    }

    impl Default for FakeKernel {
        fn default() -> Self {
            Self::new()
        }
    }

    impl KernelSeam for FakeKernel {
        fn ioport_grant(&mut self, receiver: u64, function: u64) -> Result<usize, KernelError> {
            let windows: Vec<u64> = self
                .io_windows
                .iter()
                .filter(|(f, _)| *f == function)
                .map(|(_, cap)| *cap)
                .collect();
            for &cap in &windows {
                self.ok()?;
                self.caps += 1;
                self.calls.push(Call::IoportGrant { receiver, function, cap, out: self.caps });
            }
            Ok(windows.len())
        }

        fn resource_claim(&mut self, kind: u64, base: u64, len: u64) -> Result<u64, KernelError> {
            self.ok()?;
            self.claims.push((kind, base, len));
            Ok(0xC000_0000 + base)
        }

        fn panic_write(&mut self, frame: u64, offset: u64, size: u64, value: u64) -> Result<(), KernelError> {
            self.ok()?;
            self.panic_writes.push((frame, offset, size, value));
            Ok(())
        }

        fn device_register(&mut self, _ecam_cap: u64, id: u64) -> Result<u64, KernelError> {
            self.ok()?;
            self.registered.push(id);
            Ok(0xD000_0000 + id)
        }

        fn platform_resource_grant(
            &mut self,
            receiver: u64,
            role: u64,
            cap: u64,
            badge: u64,
            aux: u64,
        ) -> Result<u64, KernelError> {
            self.ok()?;
            self.caps += 1;
            let out = self.caps;
            self.calls.push(Call::PlatformGrant { receiver, role, cap, badge, aux, out });
            Ok(out)
        }

        fn endpoint_create(&mut self) -> Result<u64, KernelError> {
            self.ok()?;
            self.ep += 1;
            self.calls.push(Call::EndpointCreate { ep: self.ep });
            Ok(self.ep)
        }

        fn endpoint_grant(
            &mut self,
            receiver: u64,
            ep: u64,
            brand: u64,
        ) -> Result<u64, KernelError> {
            self.ok()?;
            self.caps += 1;
            let out = self.caps;
            self.calls.push(Call::EndpointGrant { receiver, ep, brand, out });
            Ok(out)
        }

        fn cap_mint(
            &mut self,
            receiver: u64,
            src: u64,
            rights: u64,
            base: u64,
            len: u64,
        ) -> Result<u64, KernelError> {
            self.ok()?;
            self.caps += 1;
            let out = self.caps;
            self.calls.push(Call::CapMint { receiver, src, rights, base, len, out });
            Ok(out)
        }

        fn device_grant(&mut self, receiver: u64, dev: u64, dma_bits: u8) -> Result<u64, KernelError> {
            self.ok()?;
            self.caps += 1;
            let out = self.caps;
            self.calls.push(Call::DeviceGrant { receiver, dev, dma_bits, out });
            Ok(out)
        }

        fn irq_create(&mut self, owner: u64, irqc: u64, line: u64) -> Result<u64, KernelError> {
            self.ok()?;
            self.caps += 1;
            let out = self.caps;
            self.calls.push(Call::IrqCreate { owner, irqc, line, out });
            Ok(out)
        }

        fn pool_create(&mut self, parent: u64, pages: u64) -> Result<u64, KernelError> {
            self.ok()?;
            self.pools += 1;
            let out = self.pools;
            self.pool_remaining.insert(out, pages);
            self.calls.push(Call::PoolCreate { parent, pages, out });
            Ok(out)
        }

        fn pool_query(&mut self, pool: u64) -> Result<u64, KernelError> {
            self.ok()?;
            self.calls.push(Call::PoolQuery { pool });
            // The fake's pools never spend: the remaining budget is
            // the recorded quota (a test lowers an entry by hand —
            // "the partially spent purse").
            Ok(self.pool_remaining.get(&pool).copied().unwrap_or(u64::MAX))
        }

        fn send(&mut self, ep: u64, data: &[u64; 4], caps: &[u64; 4]) -> Result<(), KernelError> {
            self.ok()?;
            self.calls.push(Call::Send { ep, data: *data, caps: *caps });
            Ok(())
        }

        fn sub_notify(&mut self, ep: u64) -> Result<bool, KernelError> {
            self.ok()?;
            self.calls.push(Call::SubNotify { ep });
            Ok(!self.sub_refuse.contains(&ep))
        }

        fn wait(&mut self, ep: u64) -> Result<(u64, [u64; 4], [u64; 4]), KernelError> {
            self.ok()?;
            self.calls.push(Call::Wait { ep });
            // The recorded delivery (C2's tests); an empty inbox is
            // the honest deadline word (the first zero: the sleep
            // word's expiry).
            match self.inbox.pop_front() {
                Some(delivery) => Ok(delivery),
                None => Ok((0, [0, 0, 0, 0], [VOID_CAP; 4])),
            }
        }

        fn task_start(&mut self, proc: u64, ip: u64, sp: u64, arg: u64) -> Result<(), KernelError> {
            self.ok()?;
            self.calls.push(Call::TaskStart { proc, ip, sp, arg });
            Ok(())
        }

        fn task_destroy(&mut self, proc: u64) -> Result<(), KernelError> {
            // The abort path must always run: failure injection never
            // gates the cleanup (the recorded dialogue is the point).
            self.calls.push(Call::TaskDestroy { proc });
            Ok(())
        }

        fn keeper_set(&mut self, proc: u64, start_cap: u64) -> Result<(), KernelError> {
            self.ok()?;
            self.calls.push(Call::KeeperSet { proc, start: start_cap });
            Ok(())
        }

        fn watch(&mut self, proc: u64, ep: u64, brand: u64) -> Result<(), KernelError> {
            if self.fail_watch {
                return Err(KernelError(FAKE_ERR));
            }
            self.ok()?;
            self.calls.push(Call::Watch { proc, ep, brand });
            Ok(())
        }

        fn anon(&mut self, pool: u64, proc: u64, virt: u64, pages: u64, flags: u64) -> Result<(), KernelError> {
            self.ok()?;
            self.calls.push(Call::Anon { pool, proc, virt, pages, flags });
            Ok(())
        }

        fn pool_alloc(&mut self, pool: u64, order: u64) -> Result<u64, KernelError> {
            self.ok()?;
            self.frames += 1;
            let out_cap = 0x7000 + self.frames;
            self.calls.push(Call::PoolAlloc { pool, order, out_cap });
            Ok(out_cap)
        }

        fn map(
            &mut self,
            proc: u64,
            virt: u64,
            pages: u64,
            flags: u64,
            frame: u64,
        ) -> Result<(), KernelError> {
            self.ok()?;
            self.calls.push(Call::Map { proc, virt, pages, flags, frame });
            Ok(())
        }

        fn map_page(&mut self, proc: u64, virt: u64, page: u64, flags: u64, frame: u64) -> Result<(), KernelError> {
            self.ok()?;
            self.calls.push(Call::MapPage { proc, virt, page, flags, frame });
            Ok(())
        }

        fn unmap(&mut self, proc: u64, virt: u64, pages: u64) -> Result<(), KernelError> {
            self.ok()?;
            self.calls.push(Call::Unmap { proc, virt, pages });
            Ok(())
        }

        fn frame_info(&mut self, frame: u64) -> Result<u64, KernelError> {
            self.ok()?;
            self.calls.push(Call::FrameInfo { frame });
            // The frame's "geometry": one page (the mode-1 window the
            // scripted FS hands back is page-granular).
            Ok(1)
        }
    }

    /// The load stage's scripted world: the handback outcomes behind
    /// [`crate::spawn::LoadSeam`] — the in-process loader's seam. The
    /// real implementation's dialogue is the loader library's own
    /// tested territory; here one outcome per spawn, every request
    /// recorded.
    pub struct FakeLoad {
        /// Every `(fs_cap, exec_handle, purse, own_proc)` the spawn
        /// asked the load with — the dialogue record.
        pub requests: Vec<(u64, u64, u64, u64)>,
        script: VecDeque<Result<crate::spawn::LoadOutcome, u64>>,
    }

    impl FakeLoad {
        pub fn new() -> Self {
            Self { requests: Vec::new(), script: VecDeque::new() }
        }

        /// Scripts one successful handback (the suspended child's
        /// coordinates). Chains — several spawns, several outcomes.
        pub fn ok(mut self, task: u64, entry: u64, proc_cap: u64, stack_top: u64) -> Self {
            self.script.push_back(Ok(crate::spawn::LoadOutcome {
                task_id: task,
                entry,
                proc_cap,
                stack_top,
            }));
            self
        }

        /// Scripts one refusal (a LINK-family code).
        pub fn fail(mut self, code: u64) -> Self {
            self.script.push_back(Err(code));
            self
        }
    }

    impl Default for FakeLoad {
        fn default() -> Self {
            Self::new()
        }
    }

    impl crate::spawn::LoadSeam for FakeLoad {
        fn load_suspended(
            &mut self,
            fs_cap: u64,
            exec_handle: u64,
            purse: u64,
            own_proc: u64,
        ) -> Result<crate::spawn::LoadOutcome, u64> {
            self.requests.push((fs_cap, exec_handle, purse, own_proc));
            // A drained script answers the documented empty-FS shape:
            // the image is not there.
            self.script
                .pop_front()
                .unwrap_or(Err(linkabi::LINK_E_NOT_FOUND))
        }
    }
}
