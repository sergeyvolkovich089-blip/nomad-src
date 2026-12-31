//! The client buffer seam — the disk server's frame resolver in
//! library form: a transferred frame capability becomes a mapped
//! window the dispatcher serves against, released when the reply is
/// encoded.

/// The frame resolver starts here. The server loop allocates its
/// session rings independently in the loader's window range.
pub const FRAME_WINDOW: u64 = 0x0000_6100_0000_0000;

const FRAME_WINDOW_BYTES: u64 = 0x0000_0000_1000_0000;

/// The mapping granularity every frame math assumes.
pub const PAGE: u64 = 4096;

/// One resolved client frame: a mapped window in the driver's space,
/// valid until [`FrameResolver::release`].
///
/// A `read_only` frame is mapped read-only by the kernel (`SYS_MAP`'s
/// EROS rule) regardless of the requested flags: a write through
/// `ptr` faults. The stream convention covers this — a read-only
/// buffer is only ever handed to `WRITE` (which reads it); `READ`
/// refuses one (`GIO_E_NO_BUFFER`) before any byte moves.
pub struct ResolvedFrame {
    /// The mapped window's base.
    pub ptr: *mut u8,
    /// The window's length (the frame's whole length, ≤ what was asked).
    pub len: usize,
    /// The frame capability is read-only.
    pub read_only: bool,
    /// The frame's physical base (`SYS_UNMAP` is keyed by it).
    pub phys: u64,
    /// The window's virtual base (the unmap's bookkeeping twin).
    pub virt: u64,
    /// Mapped page count.
    pub pages: u64,
}

// SAFETY: the raw pointer names a window private to the driver's own
// address space; the resolver contract is one live window per resolve.
unsafe impl Send for ResolvedFrame {}

/// The seam: capability → mapped window.
pub trait FrameResolver {
    /// Resolves `frame_cap` (a capability **of the driver**, delivered
    /// by the request's capability transfer) into a mapped window.
    /// `need` bytes must fit the frame's whole length
    /// (`GIO_E_BUFFER_RANGE` otherwise — checked before any mapping).
    ///
    /// Errors are GIO codes: `GIO_E_NO_BUFFER` (the cap is
    /// absent/invalid/wrong kind), `GIO_E_BUFFER_RANGE`, `GIO_E_IO`
    /// (the kernel refused).
    fn resolve(&mut self, frame_cap: u64, need: usize) -> Result<ResolvedFrame, u64>;

    /// Unmaps the window (the frame capability itself is the client's
    /// — the driver never revokes it; the transfer drops with the
    /// reply).
    fn release(&mut self, frame: ResolvedFrame);
}

/// The real resolver (the nomad port): the conveyed frame range maps
/// through the shared [`WindowManager`](nomad::window) — `MEM_MAP`
/// installs the whole range at a scratch VA, `MEM_UNMAP` tears it
/// down; the window manager's own free list is the recycle discipline
/// (a long-lived driver's window budget, the 2026-11-14 audit's fix).
///
/// Geometry honesty (the wire's contract, PORT.md): nomad's `CAP_INFO`
/// does not expose a frame range's page count, so the **request
/// carries the size** — the GIO protocol's `count` field decides
/// `need`, and the caller conveys a range sized to the transfer (the
/// old kernel's `SYS_FRAME_INFO` geometry check becomes the
/// protocol's own rule). `read_only` comes from the handle's actual
/// rights (`CAP_RIGHTS`: a WRITE-less reference maps read-only — the
/// old EROS rule, now the kernel's attenuation).
///
/// **Runs only on the nomad target.**
pub struct FrameResolverReal {
    /// The driver's window manager (one frontier, one free list — the
    /// tranche's `ROLE_SELF_AS` behind it).
    windows: nomad::window::WindowManager<nomad::window::RealWindowSys>,
}

impl FrameResolverReal {
    /// A resolver over its own frontier (the driver's AS cap is the
    /// birthright's `ROLE_SELF_AS`).
    pub fn new(as_cap: u64) -> Self {
        Self {
            windows: nomad::window::WindowManager::new(
                nomad::window::RealWindowSys {
                    as_cap: nomad::cap::CapHandle(as_cap as usize),
                },
                FRAME_WINDOW,
                FRAME_WINDOW + FRAME_WINDOW_BYTES,
            ),
        }
    }
}

impl FrameResolver for FrameResolverReal {
    fn resolve(&mut self, frame_cap: u64, need: usize) -> Result<ResolvedFrame, u64> {
        use nomad::cap::{CapHandle, CapKind, Rights};
        use nomad::SysResult;

        if frame_cap == gio::VOID_CAP {
            return Err(gio::GIO_E_NO_BUFFER);
        }
        let handle = CapHandle(frame_cap as usize);
        // The handle's actual rights decide the mapping's shape.
        let bits = match nomad::cap::cap_rights(handle, CapKind::Ref) {
            SysResult::Ok(b) => b as u64,
            SysResult::Err(_) => return Err(gio::GIO_E_NO_BUFFER),
        };
        let read_only = bits & (Rights::WRITE.bits() as u64) == 0;
        let pages = (need as u64).div_ceil(PAGE).max(1);
        let rights = if read_only {
            Rights::READ
        } else {
            Rights::READ.union(Rights::WRITE)
        };
        let mapping = match self.windows.map_scratch(handle, pages, rights) {
            Ok(m) => m,
            Err(_) => return Err(gio::GIO_E_IO),
        };
        Ok(ResolvedFrame {
            ptr: mapping.va as *mut u8,
            len: (pages * PAGE) as usize,
            read_only,
            phys: 0, // the nomad wire keys mappings by VA; DMA rides
                      // DMA_MAP over the cap (the Hal's share ledger)
            virt: mapping.va,
            pages,
        })
    }

    fn release(&mut self, frame: ResolvedFrame) {
        // The window returns to the free list; the frame capability
        // itself is the client's (the train moved it for the
        // request's lifetime — the reply drops it).
        //
        // The 2026-12-06 NIC IPC fix: the client's train conveys a
        // REF (a fresh mint off its owned pool cap), and the move is
        // one-way — the reply train carries no cap back. Without a
        // destroy here every resolved frame leaked one reference per
        // CALL (the cap table and the source counters fill; the long
        // run's quota invariant is the doc's own criterion). The
        // discipline is the doc's word: the unmap first, then the
        // reference's destroy — whoever refuses before the mapping
        // leaves the mint to the client (its own destroy), whoever
        // mapped owns the release.
        if let Ok(m) = self.windows.unmap(frame.virt) {
            // The mapping's frame is the resolved handle (a REF in
            // the NIC discipline; a window cap in the GIO plane —
            // destroy is the same word either way).
            let _ = nomad::cap::cap_destroy(m.frame);
        }
    }
}

/// The host fake: frame capabilities resolved against in-memory
/// buffers — the same seam, no kernel. `cap id → (bytes, read_only)`.
pub struct FrameResolverFake {
    frames: alloc::vec::Vec<(u64, alloc::vec::Vec<u8>, bool)>,
    /// The release count — the leak tests' witness (the audit's
    /// release-discipline fixes: every resolve's window releases,
    /// on success and on refusal alike).
    releases: usize,
}

impl FrameResolverFake {
    /// A resolver with no frames.
    pub fn new() -> Self {
        Self {
            frames: alloc::vec::Vec::new(),
            releases: 0,
        }
    }

    /// Registers a frame under `cap`.
    pub fn add(&mut self, cap: u64, bytes: alloc::vec::Vec<u8>, read_only: bool) {
        self.frames.push((cap, bytes, read_only));
    }

    /// Read-back helper for tests (the bytes behind `cap`).
    pub fn bytes(&self, cap: u64) -> Option<&[u8]> {
        self.frames
            .iter()
            .find(|(c, _, _)| *c == cap)
            .map(|(_, b, _)| b.as_slice())
    }

    /// How many resolved windows were released so far.
    pub fn releases(&self) -> usize {
        self.releases
    }
}

impl Default for FrameResolverFake {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameResolver for FrameResolverFake {
    fn resolve(&mut self, frame_cap: u64, need: usize) -> Result<ResolvedFrame, u64> {
        let Some((_, bytes, read_only)) =
            self.frames.iter_mut().find(|(c, _, _)| *c == frame_cap)
        else {
            return Err(gio::GIO_E_NO_BUFFER);
        };
        if need > bytes.len() {
            return Err(gio::GIO_E_BUFFER_RANGE);
        }
        Ok(ResolvedFrame {
            ptr: bytes.as_mut_ptr(),
            len: bytes.len(),
            read_only: *read_only,
            phys: 0,
            virt: 0,
            pages: (bytes.len() as u64).div_ceil(PAGE),
        })
    }

    fn release(&mut self, _frame: ResolvedFrame) {
        self.releases += 1;
    }
}
