//! The transport seams the FS server speaks over — the same modularity
//! rule the dev server holds (two implementations per seam, the core
//! logic knows neither syscalls nor mocks).
//!
//! * [`KernelSeam`] — every kernel effect the dispatcher causes: the
//!   client-frame mappings (the wire's transfers live in frames the
//!   caller conveyed with the request — the server maps them into its
//!   own window, works, unmaps), the READ_WINDOW materialization draws
//!   (a pool frame per window), the read-only window mints, and the
//!   completion sends of the async BATCH plane.
//! * [`MapView`] — one mapped frame's byte view. The real adapter's
//!   pointer is the freshly mapped VA; the fake's points into its own
//!   arena. The dispatcher is VA-blind either way (the dev server's
//!   "virtual-base-agnostic" rule, pushed one seam lower).
//!
//! ## The port's seam reshape (old Mimoza syscalls → nomad verbs)
//!
//! | old syscall | the Real adapter today |
//! |---|---|
//! | `SYS_FRAME_INFO` (phys, pages) | **kernel gap** (PORT.md — frame geometry): `CAP_INFO` answers type/rights/badge/status only. The span rides the protocol: the composition root seeds the tranche's `aux` page counts ([`RealKernel::set_span`]), the server's own draws are remembered, and a client-conveyed frame maps under the wire's v1 frame contract (one page per CALL — the ABI's decided knot; `libshared`'s placement draws order-0 frames) |
//! | `SYS_MAP`/`SYS_UNMAP` keyed by phys | `MEM_MAP`/`MEM_UNMAP` keyed by **VA** (the frame names the range) |
//! | `SYS_POOL_ALLOC` → (cap, phys) | `MEM_ALLOC(pool, order)` (the frame cap alone — no phys base exists; the trait's second word stays for the pair shape, 0 under nomad) |
//! | `SYS_CAP_MINT` over `[phys+off, +len)` | `CAP_MINT(frame, Ref, READ\|MAP, badge)` — **kernel gap** (PORT.md — window narrowing): the mint conveys the WHOLE frame range; the intended sub-window span rides the reply words (READ's `result0` = n, READ_WINDOW's `result0` = window_len) — dev's documented approach |
//! | `SYS_SEND` (4 data + 4 caps) | the completion channel's word train: `IPC_TRY_SEND` per data word, `IPC_TRY_SEND_CAP` per non-void cap (a nomad channel carries one word + one cap per message) |
//! | `SYS_CALL`/`SYS_RETURN` | the timer dialogue over one connected [`ClientSession`] (the ring + doorbell + cap-train hybrid) |
//!
//! The `Real*` implementation speaks the **nomad** kernel through
//! libnomad (compiles everywhere, runs only on the target — the QEMU
//! path); the [`fake`] twin models frames as host memory so the whole
//! dispatcher is host-tested without QEMU.

use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::ipc;
use nomad::mem;
use nomad::session::ClientSession;
use nomad::wire::VOID_CAP;
use nomad::MsgRegs;
use nomad::SysResult;

/// Why a kernel effect refused (the raw error word rides along — the
/// dispatcher maps it to `FS_E_IO`, the log's business).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelError(pub u64);

// ---------------------------------------------------------------------------
// The mapped-frame view
// ---------------------------------------------------------------------------

/// One mapped frame in the server's own address space: `pages` pages
/// starting at `base` (the real adapter's VA / the fake's arena
/// pointer), the unmap's key, and the byte view.
///
/// The view is valid from [`KernelSeam::map_frame`] to
/// [`KernelSeam::unmap`]; nothing else may move or re-derive it.
pub struct MapView {
    /// The mapping's base (the real adapter: the VA; the fake: the
    /// arena pointer — the dispatcher never reads this).
    pub base: u64,
    /// The unmap's opaque key. The old kernel keyed `SYS_UNMAP` by
    /// phys; nomad's `MEM_UNMAP` keys by **VA** (the real adapter
    /// unmaps through [`MapView::base`]), and the fake keeps its own
    /// stable counter here — the legacy field name, both keys honored.
    pub phys: u64,
    /// The mapping's page count — the frame's coverage, the wire's
    /// quantum.
    pub pages: u64,
    ptr: *mut u8,
}

impl MapView {
    /// The mapping's byte length (the frame's coverage).
    pub fn len(&self) -> usize {
        self.pages as usize * 4096
    }

    /// Whether the view covers nothing (a zero-page frame).
    pub fn is_empty(&self) -> bool {
        self.pages == 0
    }

    /// The mapping's bytes, shared (reads: names, paths, the client's
    /// WRITE payloads, the batch entries).
    ///
    /// # Safety contract
    ///
    /// The caller holds the view between its map and its unmap and
    /// touches nothing that would invalidate the mapping (the real
    /// adapter's VA; the fake's arena buffer — insert-only, never
    /// resized). The dispatcher's usage pattern is exactly this.
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: the contract above — the dispatcher maps, works,
        // unmaps, and nothing moves the backing in between.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len()) }
    }

    /// The mapping's bytes, exclusive (writes: READ fillings, the STAT
    /// and READDIR reply frames, the BATCH replies written in place,
    /// the zero-and-copy of a materialized window).
    ///
    /// # Safety contract
    ///
    /// As [`MapView::bytes`]; additionally the caller is the only
    /// writer of these bytes for the mapping's lifetime.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: the contract above.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len()) }
    }
}

// ---------------------------------------------------------------------------
// The kernel seam
// ---------------------------------------------------------------------------

/// Every kernel effect the FS dispatcher causes, one typed method
/// each — the fakes model the frames as host memory and record the
/// dialogue by method; the real adapter wraps one nomad verb each; the
/// dispatcher never sees a register file.
pub trait KernelSeam {
    /// Maps the whole of `frame` (its own coverage) into the server's
    /// window — read-only or read-write as the op needs — and answers
    /// the byte view. This is the wire's coverage rule in one place:
    /// there is no count word anywhere in the protocol, the frame's
    /// coverage *is* the transfer.
    ///
    /// The Real adapter's span word (PORT.md — no frame-geometry
    /// syscall): the tranche-seeded geometry, the server's own draws,
    /// or the wire's v1 one-page-per-CALL contract.
    fn map_frame(&mut self, frame: u64, writable: bool) -> Result<MapView, KernelError>;
    /// Maps a client's data-area frame read-write for the life of its
    /// connection (`FS_OP_BIND_DATA`): the whole frame, pinned, so the
    /// client revoking it or dying never pulls it from under a request
    /// in flight. Undone by [`Self::unmap`].
    fn map_data_area(&mut self, frame: u64) -> Result<MapView, KernelError> {
        self.map_frame(frame, true)
    }
    /// [`Self::map_frame`], pinned: a mapping a worker writes through
    /// after the request's turn (`crate::lanes`) must outlive anything
    /// the client does to its frame meanwhile. Undone by [`Self::unmap`].
    fn map_frame_pinned(&mut self, frame: u64, writable: bool) -> Result<MapView, KernelError> {
        self.map_frame(frame, writable)
    }
    /// Unmaps a view `map_frame` answered (the mapping's VA is the
    /// key — nomad's `MEM_UNMAP` discipline).
    fn unmap(&mut self, view: &MapView) -> Result<(), KernelError>;
    /// Draws a fresh zero-covered frame of `pages_pow2` pages from the
    /// server's pool (`MEM_ALLOC` has no free — a drawn page is spent;
    /// see the READ_WINDOW docs). Returns `(frame cap, phys)` — the
    /// phys word is the legacy pair shape, 0 under nomad (there is no
    /// phys base to answer).
    /// `pages_pow2` must be a power of two (the pool's order form).
    fn frame_alloc(&mut self, pages_pow2: u64) -> Result<(u64, u64), KernelError>;
    /// Mints a read-only window capability over the whole of `frame`
    /// into the server's own space — the reply's caps[0] hand-off (the
    /// kernel's transfer grants the caller its own view). `len` is the
    /// window's byte length (the frame's coverage — the reply's
    /// `result0` word carries it home).
    fn mint_ro_window(&mut self, frame: u64, len: u64) -> Result<u64, KernelError>;
    fn mint_read_session(&mut self, _brand: u64) -> Result<u64, KernelError> {
        Err(KernelError(0x101))
    }
    fn mint_image_page(&mut self, frame: u64, execute: bool) -> Result<u64, KernelError>;
    fn destroy_frame(&mut self, frame: u64);
    /// The pages this server can still draw from its pool (`POOL_QUERY`,
    /// 2026-12-09). `None` — the kernel cannot say: the caller keeps the
    /// fixed window budget.
    fn pool_left(&mut self) -> Option<u64> {
        None
    }
    /// Whether nobody but this server can touch `frame` any more: no
    /// other holder of a reference and no live mapping anywhere
    /// (`CAP_INFO`'s owner words). Only then may a cache release it — a
    /// release sweeps every mapping, text of running processes included.
    /// `false` when unknown (never evict blind).
    fn frame_idle(&mut self, _frame: u64) -> bool {
        false
    }
    /// Mints a read-only **sub-window** over `[byte_off, byte_off+len)`
    /// of `frame`'s coverage into the server's own space — the
    /// zero-copy READ/READ_WINDOW shape (the module backing's own
    /// pages). `byte_off` and `len` are byte positions inside the
    /// frame, both page-aligned (`len` page-granular — the protocol's
    /// own constraint, checked fail-closed here); the window's byte 0
    /// is the frame's byte `byte_off`.
    ///
    /// **Kernel gap** (PORT.md — window narrowing): nomad's `CAP_MINT`
    /// attenuates rights only, so the WHOLE frame range is conveyed
    /// and the intended sub-window span rides the protocol (READ's
    /// `result0` = this read's n, READ_WINDOW's `result0` = the valid
    /// byte count) — dev's documented approach.
    fn mint_ro_subwindow(&mut self, frame: u64, byte_off: u64, len: u64) -> Result<u64, KernelError>;
    /// The same window for an image snapshot: READ|MAP|EXEC|TRANSFER,
    /// never WRITE or MINT (the page grant's rule). Unsupported by
    /// default — the caller falls back to the read-only window.
    fn mint_image_subwindow(&mut self, _frame: u64, _byte_off: u64, _len: u64) -> Result<u64, KernelError> {
        Err(KernelError(0x101))
    }
    /// Continue a completion's existing word train without blocking.
    /// False means the channel is full. `next` counts sent data words;
    /// the optional capability is moved only on a successful finish.
    fn try_send_completion(
        &mut self, ep: u64, reply: &fs::Reply, next: &mut usize,
    ) -> Result<bool, KernelError>;
    fn same_completion_endpoint(&self, a: u64, b: u64) -> bool {
        a == b
    }
    /// Один синхронный диалог (план #6, 2026-11-15): CALL на чужой
    /// эндпоинт и ответ. Возвращает сырой `r0` (0 — диалог состоялся;
    /// слово ошибки — иное) и регистры ответа. Единственный сегодняший
    /// клиент — таймерный TIME_NOW (часы плоскости мутаций).
    fn call(&mut self, ep: u64, data: &[u64; 4], caps: &[u64; 4]) -> (i64, [u64; 4], [u64; 4]);
    /// The kernel's own clock (`SYS_TIME_NOW`, monotone ns since boot):
    /// the mutation plane's fast path — one syscall against the timer
    /// connect's full IPC roundtrip. `None` — the seam cannot ask the
    /// kernel (the host tests' world: the synthetic tick's own clock).
    fn kernel_time_now(&mut self) -> Option<u64> {
        None // the host world's own answer; the real adapter overrides
    }
    /// Unix time in ns, once srv-timer has published it (`TIME_REALTIME`).
    fn kernel_unix_now(&mut self) -> Option<u64> {
        None
    }
    /// Maps `pages` fresh anonymous pages (`MEM_ANON`, 2026-12-08) from
    /// the server's pool at a *fixed* VA — the heap's window: any page
    /// count, no frame cap (the heap used to spend a cap per chunk).
    fn heap_anon(&mut self, virt: u64, pages: u64) -> Result<(), KernelError>;
}

// ---------------------------------------------------------------------------
// The real adapter (the nomad target)
// ---------------------------------------------------------------------------

/// The frame window's VA base — the server's own bump range, below
/// dev's `0x0000_4…` windows and the heap's `0x0000_7D…` arena (the
/// per-server VA discipline; the frontier walks forward, never back).
pub const FRAME_VA_BASE: u64 = 0x0000_5000_0000_0000;
/// Freed spans kept for reuse.
const FREE_VA_CAP: usize = 256;

/// Where the real adapter's timer conversation ring maps (one 8 KiB
/// ring per session, above the frame bump's growth headroom and below
/// the heap's arena).
pub const SESSION_RING_BASE: u64 = 0x0000_5200_0000_0000;

/// How many services the real adapter keeps connected sessions to (the
/// timer connect is today's only caller — one is plenty, two is the
/// composition's headroom).
const REAL_SESSIONS: usize = 2;

/// The real kernel seam. **Runs only on the nomad target** — every
/// method wraps the libnomad syscalls; its correctness is the QEMU
/// path's, the dispatcher's dialogue above it is host-tested through
/// the fake.
pub struct RealKernel {
    /// The server's own AS cap (the tranche's `ROLE_SELF_AS` — a
    /// conveyed reference): every mapping lands in its space.
    as_cap: u64,
    /// The server's pool (the tranche's `ROLE_POOL`) — the
    /// READ_WINDOW draws and the heap pages.
    pool: u64,
    /// The bump frontier for spans never seen before.
    va: u64,
    /// Unmapped spans (base, pages) for the next map of that size: a
    /// per-request map once took fresh VA every time, so the server's
    /// page tables only ever grew and every request touched cold ones.
    free_va: alloc::vec::Vec<(u64, u64)>,
    /// The ring frontier for the timer session.
    ring_va: u64,
    /// The seeded frame geometry (frame → page count): the tranche's
    /// `aux` words (module/config windows) and this adapter's own
    /// draws — the span words `MEM_MAP`/`MEM_UNMAP` bookkeeping needs
    /// (PORT.md: no frame-geometry syscall exists).
    spans: alloc::collections::BTreeMap<u64, u64>,
    session_mint: Option<u64>,
    /// The connected sessions (the timer dialogue).
    sessions: [Option<(u64, ClientSession)>; REAL_SESSIONS],
}

impl RealKernel {
    /// A span of `pages` for a new mapping: a freed one of that size,
    /// else fresh VA.
    fn take_va(&mut self, pages: u64) -> Result<u64, KernelError> {
        if let Some(i) = self.free_va.iter().position(|&(_, p)| p == pages) {
            return Ok(self.free_va.swap_remove(i).0);
        }
        let va = self.va;
        self.va = va.checked_add(pages * 4096).ok_or(KernelError(0x100))?;
        Ok(va)
    }

    /// An unmapped span back for reuse (bounded: past the cap the span
    /// is simply forgotten).
    fn give_va(&mut self, va: u64, pages: u64) {
        if self.free_va.len() < FREE_VA_CAP {
            self.free_va.push((va, pages));
        }
    }

    /// A frame's page count from `CAP_INFO` (word 3, high half).
    fn frame_pages(&self, frame: u64) -> Option<u64> {
        let mut buf = [0u8; 32];
        let SysResult::Ok(_) = nomad::cap::cap_info(
            nomad::caps::handle_of(frame),
            self.kind_of(frame),
            buf.as_mut_ptr() as usize,
            buf.len(),
        ) else {
            return None;
        };
        Some(u64::from_le_bytes(buf[24..32].try_into().ok()?) >> 32)
    }

    fn subwindow(&mut self, frame: u64, byte_off: u64, len: u64, rights: Rights) -> Result<u64, KernelError> {
        // MEM_SLICE_AT (2026-12-08) narrows by the offset inside the
        // frame's own window — no physical base needed (the old gap).
        // The slice keeps the frame's rights; the client's cap is a
        // read-only mint of it, and the intermediate slice is closed
        // (the mint keeps the slice's bounds).
        let kind = self.kind_of(frame);
        let slice = match nomad::mem::mem_slice_at(
            nomad::caps::handle_of(frame),
            kind,
            byte_off as usize,
            len as usize,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(c) => return Err(err(c)),
        };
        let minted = nomad::cap::cap_mint(
            slice,
            CapKind::Ref,
            rights,
            0,
        );
        let _ = nomad::cap::cap_destroy(slice);
        match minted {
            SysResult::Ok(h) => Ok(h as u64),
            SysResult::Err(c) => Err(err(c)),
        }
    }

    /// Armed with the birthright authorities (the tranche's
    /// `ROLE_SELF_AS` and `ROLE_POOL` — both conveyed references).
    pub fn new(as_cap: u64, pool: u64) -> Self {
        Self {
            as_cap,
            pool,
            va: FRAME_VA_BASE,
            free_va: alloc::vec::Vec::new(),
            ring_va: SESSION_RING_BASE,
            spans: alloc::collections::BTreeMap::new(),
            session_mint: None,
            sessions: [const { None }; REAL_SESSIONS],
        }
    }

    /// Seeds one frame's geometry (the composition root reads it off
    /// the boot tranche's `aux` word — the module/config windows' page
    /// counts). The span the later [`KernelSeam::map_frame`] of that
    /// frame uses; without a seed, the v1 frame contract (one page)
    /// answers.
    pub fn set_span(&mut self, frame: u64, pages: u64) {
        self.spans.insert(frame, pages);
    }

    pub fn set_session_mint(&mut self, cap: Option<u64>) {
        self.session_mint = cap;
    }

    /// The frame's page count: a seeded span, else the wire's v1 frame
    /// contract (one page per CALL — the ABI's decided knot; the
    /// client's placement draws order-0 frames).
    fn span(&self, frame: u64) -> u64 {
        self.spans.get(&frame).copied().unwrap_or(1)
    }

    /// The kind a cap word carries (`nomad::caps`): our own draws are
    /// tagged owned at birth, everything conveyed is a reference. The
    /// old number registry could not tell a drawn frame from a client's
    /// ride frame with the same handle (the kernel numbers its owned and
    /// reference tables independently, both from 0) and mapped the
    /// wrong one.
    fn kind_of(&self, cap: u64) -> CapKind {
        nomad::caps::kind_of(cap)
    }

    /// The connected session for `ep_cap`, connecting on first sight
    /// (the tranche's `ROLE_SERVICE` senders are references).
    fn session(&mut self, ep_cap: u64) -> Option<&mut ClientSession> {
        let idx = match self
            .sessions
            .iter()
            .position(|s| s.as_ref().is_some_and(|(ep, _)| *ep == ep_cap))
        {
            Some(i) => i,
            None => {
                let va = self.ring_va as usize;
                self.ring_va += 0x2000;
                let session = ClientSession::connect_conveyed(
                    nomad::caps::handle_of(ep_cap),
                    nomad::caps::kind_of(ep_cap),
                    nomad::caps::handle_of(self.pool),
                    nomad::caps::handle_of(self.as_cap),
                    va,
                )
                .ok()?;
                let slot = self
                    .sessions
                    .iter()
                    .position(|s| s.is_none())
                    .unwrap_or(0);
                self.sessions[slot] = Some((ep_cap, session));
                slot
            }
        };
        self.sessions[idx].as_mut().map(|(_, s)| s)
    }
}

/// One nomad verb's refusal → the seam's error word.
fn err(c: u32) -> KernelError {
    KernelError(c as u64)
}

impl RealKernel {
    fn map_frame_as(&mut self, frame: u64, writable: bool, pinned: bool) -> Result<MapView, KernelError> {
        // KERNEL GAP (PORT.md — frame geometry): nomad's CAP_INFO
        // answers no page count, so the span rides the protocol — the
        // tranche-seeded geometry (set_span), the adapter's own draws
        // (remembered below), or the wire's v1 one-page-per-CALL
        // contract for a client-conveyed frame.
        let pages = self.span(frame).max(1);
        let kind = self.kind_of(frame);
        // The mapping's rights: always readable; writable only when
        // the op writes through it — a read-only frame with a WRITE
        // map is the kernel's refusal (surfaced as FS_E_IO by the
        // dispatcher).
        let rights = if writable {
            Rights::READ.union(Rights::WRITE)
        } else {
            Rights::READ
        };
        let va = self.take_va(pages)?;
        let map = if pinned { mem::mem_map_pinned } else { mem::mem_map };
        match map(
            nomad::caps::handle_of(frame as u64),
            kind,
            nomad::caps::handle_of(self.as_cap as u64),
            nomad::caps::kind_of(self.as_cap as u64),
            va as usize,
            rights,
        ) {
            SysResult::Ok(_) => {}
            SysResult::Err(c) => {
                self.give_va(va, pages);
                return Err(err(c));
            }
        }
        Ok(MapView { base: va, phys: 0, pages, ptr: va as *mut u8 })
    }
}

impl KernelSeam for RealKernel {
    fn map_frame(&mut self, frame: u64, writable: bool) -> Result<MapView, KernelError> {
        self.map_frame_as(frame, writable, false)
    }

    fn map_frame_pinned(&mut self, frame: u64, writable: bool) -> Result<MapView, KernelError> {
        self.map_frame_as(frame, writable, true)
    }

    fn map_data_area(&mut self, frame: u64) -> Result<MapView, KernelError> {
        // The frame's own page count (CAP_INFO word 3, high half): the
        // client chose the area's size.
        let pages = self.frame_pages(frame).ok_or(KernelError(0x101))?;
        if pages == 0 || pages > fs::FS_DATA_MAX_PAGES {
            return Err(KernelError(0x102));
        }
        let va = self.take_va(pages)?;
        match mem::mem_map_pinned(
            nomad::caps::handle_of(frame),
            self.kind_of(frame),
            nomad::caps::handle_of(self.as_cap),
            nomad::caps::kind_of(self.as_cap),
            va as usize,
            Rights::READ.union(Rights::WRITE),
        ) {
            SysResult::Ok(_) => Ok(MapView { base: va, phys: 0, pages, ptr: va as *mut u8 }),
            SysResult::Err(c) => {
                self.give_va(va, pages);
                Err(err(c))
            }
        }
    }

    fn unmap(&mut self, view: &MapView) -> Result<(), KernelError> {
        // Nomad keys the unmap by VA (the old kernel keyed by phys);
        // the view's own base and page count are the span.
        match mem::mem_unmap_kind(
            nomad::caps::handle_of(self.as_cap as u64),
            nomad::caps::kind_of(self.as_cap as u64),
            view.base as usize,
            (view.pages * 4096) as usize,
        ) {
            SysResult::Ok(_) => {
                self.give_va(view.base, view.pages);
                Ok(())
            }
            SysResult::Err(c) => Err(err(c)),
        }
    }

    fn frame_alloc(&mut self, pages_pow2: u64) -> Result<(u64, u64), KernelError> {
        let order = pages_pow2.trailing_zeros() as u64;
        if 1u64 << order != pages_pow2 || pages_pow2 == 0 {
            // The pool draws powers of two; anything else is this
            // caller's arithmetic bug, refused loudly.
            return Err(KernelError(0x100));
        }
        let frame = match mem::mem_alloc_kind(
            nomad::caps::handle_of(self.pool as u64),
            nomad::caps::kind_of(self.pool as u64),
            order as usize,
        ) {
            // Drawn here: an owned cap word.
            SysResult::Ok(h) => nomad::caps::owned_word(h),
            SysResult::Err(c) => return Err(err(c)),
        };
        self.set_span(frame, pages_pow2);
        // No phys base exists under nomad (MEM_ALLOC answers the
        // frame cap alone); the second word is the trait's legacy pair
        // shape, 0 — the dispatcher ignores it.
        Ok((frame, 0))
    }

    fn mint_ro_window(&mut self, frame: u64, _len: u64) -> Result<u64, KernelError> {
        // KERNEL GAP (PORT.md — window narrowing): the old kernel
        // minted the window over `[phys, phys+len)`; nomad's CAP_MINT
        // attenuates rights only, so the whole frame range conveys and
        // the intended span (the frame's own coverage, `len`) rides
        // the reply's result0 word — the clients' reading rule.
        // TRANSFER: the window is minted for its reply, which moves it
        // (`Reply::Transfer` — a copy would demand MINT on it).
        let kind = self.kind_of(frame);
        match nomad::cap::cap_mint(
            nomad::caps::handle_of(frame as u64),
            kind,
            Rights::READ.union(Rights::MAP).union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => Ok(h as u64),
            SysResult::Err(c) => Err(err(c)),
        }
    }

    fn mint_read_session(&mut self, brand: u64) -> Result<u64, KernelError> {
        let door = self.session_mint.ok_or(KernelError(0x101))?;
        match nomad::cap::cap_mint(
            nomad::caps::handle_of(door), nomad::caps::kind_of(door),
            Rights::WRITE.union(Rights::TRANSFER).union(Rights::MINT), brand as usize,
        ) {
            SysResult::Ok(h) => Ok(h as u64),
            SysResult::Err(c) => Err(err(c)),
        }
    }

    fn mint_image_page(&mut self, frame: u64, execute: bool) -> Result<u64, KernelError> {
        let mut rights = Rights::READ.union(Rights::MAP).union(Rights::TRANSFER);
        if execute {
            rights = rights.union(Rights::EXEC);
        }
        match nomad::cap::cap_mint(nomad::caps::handle_of(frame), self.kind_of(frame), rights, 0) {
            SysResult::Ok(h) => Ok(h as u64),
            SysResult::Err(c) => Err(err(c)),
        }
    }

    fn pool_left(&mut self) -> Option<u64> {
        let pool = self.pool as u64;
        match nomad::mem::pool_query(nomad::caps::handle_of(pool), nomad::caps::kind_of(pool)) {
            SysResult::Ok(n) => Some(n as u64),
            SysResult::Err(_) => None,
        }
    }

    fn frame_idle(&mut self, frame: u64) -> bool {
        let mut buf = [0u8; 32];
        let SysResult::Ok(_) = nomad::cap::cap_info(
            nomad::caps::handle_of(frame),
            self.kind_of(frame),
            buf.as_mut_ptr() as usize,
            buf.len(),
        ) else {
            return false;
        };
        let word = |i: usize| u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
        // Word 3 low: holders (the owner counts itself); word 2: live
        // mappings anywhere (the owner's view, 2026-12-09).
        word(3) & 0xFFFF_FFFF == 1 && word(2) == 0
    }

    fn destroy_frame(&mut self, frame: u64) {
        self.spans.remove(&frame);
        let _ = nomad::cap::cap_destroy_owned(nomad::caps::handle_of(frame));
    }

    fn mint_ro_subwindow(&mut self, frame: u64, byte_off: u64, len: u64) -> Result<u64, KernelError> {
        self.subwindow(frame, byte_off, len, Rights::READ.union(Rights::MAP).union(Rights::TRANSFER))
    }

    fn mint_image_subwindow(&mut self, frame: u64, byte_off: u64, len: u64) -> Result<u64, KernelError> {
        let rights = Rights::READ.union(Rights::MAP).union(Rights::EXEC).union(Rights::TRANSFER);
        self.subwindow(frame, byte_off, len, rights)
    }

    fn try_send_completion(
        &mut self, ep: u64, reply: &fs::Reply, next: &mut usize,
    ) -> Result<bool, KernelError> {
        let kind = self.kind_of(ep);
        let channel = nomad::caps::handle_of(ep);
        let data = [reply.tag, reply.status, reply.result0, reply.result1];
        while let Some(&word) = data.get(*next) {
            match ipc::ipc_try_send(channel, kind, word as usize) {
                SysResult::Ok(_) => *next += 1,
                SysResult::Err(nomad::abi::code::IPC_WOULD_BLOCK) => return Ok(false),
                SysResult::Err(c) => return Err(err(c)),
            }
        }
        let cap = reply.window_cap;
        if cap == VOID_CAP || cap == 0 {
            return Ok(true);
        }
        match ipc::ipc_try_send_cap(
            channel, kind, 0, nomad::caps::handle_of(cap), self.kind_of(cap), false,
        ) {
            SysResult::Ok(_) => Ok(true),
            SysResult::Err(nomad::abi::code::IPC_WOULD_BLOCK) => Ok(false),
            SysResult::Err(c) => Err(err(c)),
        }
    }

    fn same_completion_endpoint(&self, a: u64, b: u64) -> bool {
        matches!(nomad::cap::cap_same(
            nomad::caps::handle_of(a), self.kind_of(a),
            nomad::caps::handle_of(b), self.kind_of(b),
        ), SysResult::Ok(1))
    }

    fn kernel_time_now(&mut self) -> Option<u64> {
        // TIME_NOW is the kernel's TSC scale (ticks), not ns — TIME_FREQ
        // converts to the seam's ns contract (polygon 2026-12-06: the
        // raw ticks of a 2 GHz TSC read as ns ran the clock 2× fast).
        match (nomad::time::time_now(), nomad::time::time_freq()) {
            (nomad::SysResult::Ok(ticks), nomad::SysResult::Ok(freq)) if freq != 0 => {
                Some((ticks as u128 * 1_000_000_000 / freq as u128) as u64)
            }
            _ => None,
        }
    }

    fn kernel_unix_now(&mut self) -> Option<u64> {
        nomad::time::time_realtime().ok().map(|ns| ns as u64)
    }

    fn call(&mut self, ep: u64, data: &[u64; 4], caps: &[u64; 4]) -> (i64, [u64; 4], [u64; 4]) {
        let Some(session) = self.session(ep) else {
            return (0x100, [0; 4], [VOID_CAP; 4]);
        };
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = data[0];
        msg.r[2] = data[1];
        msg.r[3] = data[2];
        msg.r[4] = data[3];
        // The cap train: every non-void cap rides the session's train
        // (a conveyed reference — the timer dialogue carries none).
        let mut train = [CapHandle(VOID_CAP as usize); 4];
        let mut k = 0;
        for c in caps.iter() {
            if *c != VOID_CAP && *c != 0 && k < 4 {
                train[k] = nomad::caps::handle_of(*c as u64);
                k += 1;
            }
        }
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        match session.call(&mut msg, &train, &mut reply_caps) {
            Ok(r0) => (
                r0 as i64,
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
                ((0x100 + code) as i64, [0; 4], [VOID_CAP; 4])
            }
        }
    }

    fn heap_anon(&mut self, virt: u64, pages: u64) -> Result<(), KernelError> {
        match mem::mem_anon(
            nomad::caps::handle_of(self.pool as u64),
            nomad::caps::kind_of(self.pool as u64),
            nomad::caps::handle_of(self.as_cap as u64),
            nomad::caps::kind_of(self.as_cap as u64),
            virt as usize,
            (pages as usize) * 4096,
            Rights::READ.union(Rights::WRITE),
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(err(c)),
        }
    }
}

// ---------------------------------------------------------------------------
// The host fake
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod fake {
    //! The host world: frames are pages of real memory in the fake's
    //! own arena (insert-only — a buffer, once created, never moves),
    //! mappings hand out pointers into it, and every effect is
    //! recorded for the tests' dialogue assertions.

    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    /// The kernel error word the fake answers failures with.
    pub const FAKE_ERR: u64 = 0x100;

    /// One recorded kernel effect (the dialogue the tests assert).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Call {
        MapFrame { frame: u64, writable: bool },
        Unmap { phys: u64 },
        FrameAlloc { pages: u64 },
        MintImagePage { frame: u64, execute: bool },
        MintRoWindow { src: u64, len: u64 },
        MintRoSubwindow { src: u64, off: u64, len: u64 },
        Send { ep: u64, data: [u64; 4], caps: [u64; 4] },
        /// The timer dialogue (план #6): CALL at the timer's endpoint.
        TimerCall { ep: u64, tag: u64 },
        HeapAnon { virt: u64, pages: u64 },
    }

    /// The recording kernel: frames as arena memory, fresh ids from a
    /// monotonic counter, every effect logged, failure injection after
    /// N calls.
    pub struct FakeKernel {
        pub calls: Vec<Call>,
        /// Every completion sent (the async BATCH tests' CQ).
        pub completions: Vec<(u64, [u64; 4], [u64; 4])>,
        pub blocked_completion: Option<u64>,
        /// The fake timer's TIME_NOW answer (план #6: the clock's
        /// stand-in — ns since boot, the tests' to set).
        pub now_ns: u64,
        /// The kernel clock's answer, ns (`None` — it has none).
        pub clock_ns: Option<u64>,
        /// The wall clock (`None`: not published).
        pub unix_ns: Option<u64>,
        /// The frames' backing memory, by cap id (insert-only).
        frames: BTreeMap<u64, Vec<u8>>,
        /// The minted windows: cap id → (source frame, byte offset,
        /// byte length) — the whole-frame mint records offset 0.
        pub mints: BTreeMap<u64, (u64, u64, u64)>,
        /// Every kernel effect after this many fails.
        pub fail_after: usize,
        /// The pool's remainder (`None` — the kernel has no POOL_QUERY);
        /// frames draw from it and refund on destroy.
        pub pool_left: Option<u64>,
        /// Frames someone still holds or maps (never idle).
        pub busy: alloc::collections::BTreeSet<u64>,
        next_id: u64,
        next_phys: u64,
    }

    impl FakeKernel {
        pub fn new() -> Self {
            Self {
                calls: Vec::new(),
                completions: Vec::new(),
                blocked_completion: None,
                now_ns: 0,
                clock_ns: None,
                unix_ns: None,
                frames: BTreeMap::new(),
                mints: BTreeMap::new(),
                fail_after: usize::MAX,
                pool_left: None,
                busy: alloc::collections::BTreeSet::new(),
                next_id: 0x7000,
                next_phys: 0x10_0000,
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

        /// Creates a frame whose first `bytes.len()` bytes are `bytes`
        /// (the rest of its page-rounded coverage zero) — the test's
        /// stand-in for a client frame. Returns the cap id.
        pub fn frame(&mut self, bytes: &[u8]) -> u64 {
            let pages = bytes.len().div_ceil(4096).max(1) as u64;
            let mut backing = Vec::new();
            backing.resize(pages as usize * 4096, 0u8);
            backing[..bytes.len()].copy_from_slice(bytes);
            self.next_id += 1;
            let cap = self.next_id;
            self.next_phys += pages * 4096;
            self.frames.insert(cap, backing);
            cap
        }

        /// The frame's bytes (what the server wrote — READ fills, STAT
        /// records, BATCH replies — or the materialized window's
        /// content).
        pub fn frame_bytes(&self, cap: u64) -> Option<&[u8]> {
            self.frames.get(&cap).map(|v| v.as_slice())
        }

        /// The frame's page count (its coverage).
        pub fn frame_pages(&self, cap: u64) -> Option<u64> {
            self.frames.get(&cap).map(|v| (v.len() / 4096) as u64)
        }
    }

    impl Default for FakeKernel {
        fn default() -> Self {
            Self::new()
        }
    }

    impl KernelSeam for FakeKernel {
        fn kernel_time_now(&mut self) -> Option<u64> {
            self.clock_ns
        }

        fn kernel_unix_now(&mut self) -> Option<u64> {
            self.unix_ns
        }

        fn map_frame(&mut self, frame: u64, writable: bool) -> Result<MapView, KernelError> {
            self.ok()?;
            self.calls.push(Call::MapFrame { frame, writable });
            // The arena is insert-only — the buffer behind this cap
            // never moves or resizes — and the dispatcher holds the
            // view only across one serve call while the fake is
            // untouched.
            let ptr = self
                .frames
                .get_mut(&frame)
                .ok_or(KernelError(FAKE_ERR))?
                .as_mut_ptr();
            let pages = self.frame_pages(frame).ok_or(KernelError(FAKE_ERR))?;
            let phys = self.next_phys; // any stable key; the fake's unmap only records
            Ok(MapView { base: ptr as u64, phys, pages, ptr })
        }

        fn unmap(&mut self, view: &MapView) -> Result<(), KernelError> {
            self.ok()?;
            self.calls.push(Call::Unmap { phys: view.phys });
            Ok(())
        }

        fn frame_alloc(&mut self, pages_pow2: u64) -> Result<(u64, u64), KernelError> {
            self.ok()?;
            if let Some(left) = self.pool_left.as_mut() {
                *left = left.checked_sub(pages_pow2).ok_or(KernelError(FAKE_ERR))?;
            }
            self.next_id += 1;
            let cap = self.next_id;
            self.next_phys += pages_pow2 * 4096;
            let phys = self.next_phys;
            let mut backing = Vec::new();
            backing.resize(pages_pow2 as usize * 4096, 0u8);
            self.frames.insert(cap, backing);
            self.calls.push(Call::FrameAlloc { pages: pages_pow2 });
            Ok((cap, phys))
        }

        fn mint_ro_window(&mut self, src: u64, len: u64) -> Result<u64, KernelError> {
            self.ok()?;
            self.next_id += 1;
            let cap = self.next_id;
            self.mints.insert(cap, (src, 0, len));
            self.calls.push(Call::MintRoWindow { src, len });
            Ok(cap)
        }

        fn mint_read_session(&mut self, brand: u64) -> Result<u64, KernelError> {
            self.ok()?;
            Ok(brand)
        }

        fn mint_image_page(&mut self, frame: u64, execute: bool) -> Result<u64, KernelError> {
            self.calls.push(Call::MintImagePage { frame, execute });
            self.mint_ro_window(frame, 4096)
        }

        fn destroy_frame(&mut self, frame: u64) {
            if let Some(bytes) = self.frames.remove(&frame)
                && let Some(left) = self.pool_left.as_mut()
            {
                *left += bytes.len() as u64 / 4096;
            }
        }

        fn pool_left(&mut self) -> Option<u64> {
            self.pool_left
        }

        fn frame_idle(&mut self, frame: u64) -> bool {
            self.frames.contains_key(&frame) && !self.busy.contains(&frame)
        }

        fn mint_ro_subwindow(&mut self, src: u64, off: u64, len: u64) -> Result<u64, KernelError> {
            self.ok()?;
            // The geometry the protocol itself enforces: page-aligned,
            // non-empty, page-granular, inside the source's coverage —
            // the fake refuses the shapes the wire would (a mint that
            // cannot exist never enters the dialogue).
            let page = fs::FS_PAGE_SIZE;
            let coverage = self
                .frame_pages(src)
                .ok_or(KernelError(FAKE_ERR))?
                .saturating_mul(page);
            if off % page != 0
                || len == 0
                || len % page != 0
                || off >= coverage
                || off.saturating_add(len) > coverage
            {
                return Err(KernelError(FAKE_ERR));
            }
            self.next_id += 1;
            let cap = self.next_id;
            self.mints.insert(cap, (src, off, len));
            self.calls.push(Call::MintRoSubwindow { src, off, len });
            Ok(cap)
        }

        fn try_send_completion(
            &mut self, ep: u64, reply: &fs::Reply, next: &mut usize,
        ) -> Result<bool, KernelError> {
            self.ok()?;
            if self.blocked_completion == Some(ep) {
                *next = 2; // the receiver has only the first two words
                return Ok(false);
            }
            let (mut data, mut caps) = ([0; 4], [VOID_CAP; 4]);
            reply.encode(&mut data, &mut caps);
            self.calls.push(Call::Send { ep, data, caps });
            self.completions.push((ep, data, caps));
            Ok(true)
        }

        fn call(&mut self, ep: u64, data: &[u64; 4], caps: &[u64; 4]) -> (i64, [u64; 4], [u64; 4]) {
            // The one dialogue the server speaks: TIME_NOW — the
            // fake's clock word answers, tag echoed (the protocol's
            // correlation discipline). Failure injection rides the
            // shared counter (the others' `ok` ordering).
            let failed = self.calls.len() > self.fail_after;
            self.calls.push(Call::TimerCall { ep, tag: data[1] });
            if failed {
                return (1, [data[1], 1, 0, 0], *caps);
            }
            (0, [data[1], 0, self.now_ns, 0], [VOID_CAP; 4])
        }

        fn heap_anon(&mut self, virt: u64, pages: u64) -> Result<(), KernelError> {
            self.ok()?;
            self.calls.push(Call::HeapAnon { virt, pages });
            Ok(())
        }
    }
}
