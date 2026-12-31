//! The frame seam: turning a client's transferred frame capability into a
//! mapped buffer the dispatcher can serve against — the same modularity
//! rule the link server holds (two implementations per seam, core logic
//! knows neither syscalls nor mocks).

/// The server's frame window in its own address space — disjoint from the
/// link server's scratch (`0x0000_2000_0000_0000`) and image windows, far
/// below the TLS window. The resolver bumps through it; releases unmap
/// but do not rewind (VA space is not the scarce resource; simplicity is).
pub const FRAME_WINDOW: u64 = 0x0000_3000_0000_0000;

/// The mapping granularity every frame math assumes (the kernel's
/// `KERNEL_PAGE_SIZE`; duplicated here — userspace has no interfaces crate).
pub const PAGE: u64 = 4096;

/// One resolved client frame: a mapped window in the server's space,
/// valid until [`FrameResolver::release`].
///
/// A `read_only` frame is mapped read-only by the kernel (`SYS_MAP`'s
/// EROS rule) regardless of the requested flags: a write through `ptr`
/// faults. The dispatcher's contract covers this — a read-only buffer is
/// only ever handed to `WRITE` (which reads it); `READ` refuses one
/// (`GIO_E_NO_BUFFER`) before any byte moves.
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
    /// The frame capability id — the DMA authority the Hal's `share`
    /// needs when it installs the per-request translation (`0` in the
    /// host fake: no device ever asks there).
    pub cap: u64,
}

// SAFETY: the raw pointer names a window private to the server's own
// address space; the resolver contract is one live window per resolve.
unsafe impl Send for ResolvedFrame {}

/// The seam: capability → mapped window.
pub trait FrameResolver {
    /// Resolves `frame_cap` (a capability **of the server**, delivered by
    /// the request's capability transfer) into a mapped window. `need`
    /// bytes must fit the frame's whole length (`GIO_E_BUFFER_RANGE`
    /// otherwise — checked before any mapping happens).
    ///
    /// Errors are GIO codes directly: `GIO_E_NO_BUFFER` (the cap is
    /// absent/invalid/wrong kind), `GIO_E_BUFFER_RANGE`, `GIO_E_IO` (the
    /// kernel refused).
    fn resolve(&mut self, frame_cap: u64, need: usize) -> Result<ResolvedFrame, u64>;

    /// Unmaps the window (the frame capability itself is the client's —
    /// the server never revokes it; the transfer drops with the reply).
    fn release(&mut self, frame: ResolvedFrame);
}

/// The real resolver (the nomad port): the conveyed frame range maps
/// through the shared [`WindowManager`](nomad::window) — `MEM_MAP`
/// installs the whole range at a scratch VA, `MEM_UNMAP` tears it down.
///
/// Geometry honesty (the wire's contract, PORT.md): nomad's `CAP_INFO`
/// does not expose a frame range's page count, so the **request carries
/// the size** — the GIO protocol's `count` field decides `need`, and
/// the client conveys a range sized to the transfer (the old kernel's
/// `SYS_FRAME_INFO` geometry check becomes the protocol's own rule).
/// `read_only` comes from the handle's actual rights (`CAP_RIGHTS`: a
/// WRITE-less reference maps read-only — the old EROS rule, now the
/// kernel's attenuation).
pub struct FrameResolverReal {
    /// The server's window manager (shared with the entry loop — one
    /// frontier, one free list).
    windows: nomad::window::WindowManager<nomad::window::RealWindowSys>,
}

impl FrameResolverReal {
    /// A resolver over its own frontier (the server's AS cap is the
    /// birthright's `ROLE_SELF_AS`).
    pub fn new(as_cap: nomad::cap::CapHandle) -> Self {
        Self::with_window(
            as_cap,
            nomad::loader::layout::WINDOW_BASE,
            nomad::loader::layout::WINDOW_CEILING,
        )
    }

    pub fn with_window(as_cap: nomad::cap::CapHandle, base: u64, ceiling: u64) -> Self {
        Self {
            windows: nomad::window::WindowManager::new(
                nomad::window::RealWindowSys { as_cap },
                base,
                ceiling,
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
            Err(nomad::window::WindowError::Kernel(_)) => return Err(gio::GIO_E_IO),
            Err(_) => return Err(gio::GIO_E_IO),
        };
        Ok(ResolvedFrame {
            ptr: mapping.va as *mut u8,
            len: (pages * PAGE) as usize,
            read_only,
            phys: 0, // the nomad wire keys mappings by VA; DMA rides
                      // DMA_MAP over the cap (see virtio's share ledger)
            virt: mapping.va,
            pages,
            cap: frame_cap,
        })
    }

    fn release(&mut self, frame: ResolvedFrame) {
        // The window returns to the frontier's free list; the frame
        // capability itself is the client's (the train moved it for
        // the request's lifetime — the reply drops it).
        let _ = self.windows.unmap(frame.virt);
    }
}

/// The host fake: frame capabilities resolved against in-memory buffers —
/// the same seam, no kernel. `cap id → (bytes, read_only)`.
pub struct FrameResolverFake {
    frames: alloc::vec::Vec<(u64, alloc::vec::Vec<u8>, bool)>,
}

impl FrameResolverFake {
    /// A resolver with no frames.
    pub fn new() -> Self {
        Self {
            frames: alloc::vec::Vec::new(),
        }
    }

    /// Registers a frame under `cap` (its bytes outlive the resolver's
    /// tests via the returned id).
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
            cap: 0,
        })
    }

    fn release(&mut self, _frame: ResolvedFrame) {}
}
