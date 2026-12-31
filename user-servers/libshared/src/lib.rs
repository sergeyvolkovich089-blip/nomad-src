//! In-process ELF64 shared-object loader with eager relocations and static TLS support.

#![no_std]

extern crate alloc;

pub mod dynamic;
pub mod entry;
mod late_tls;
pub mod env;
pub mod memory;
pub mod real;
pub mod runtime;
pub mod source;
pub mod transport;

#[cfg(test)]
pub(crate) mod testso;
#[cfg(all(test, any(unix, target_os = "linux"), target_arch = "x86_64"))]
mod toolchain;

pub use dynamic::Dynamic;
pub use entry::StartupPackage;
pub use env::{AddrInfo, InitStep, PageSlot, SharedEnv, SharedHandle, SharedExport, SharedObject, SharedSym, TlsState};
pub use memory::SharedMemory;
pub use real::{FsSharedSource, SysSharedMemory};
pub use source::SharedSource;
pub use transport::{FsTransport, KernelTransport, RealFs, RealKernel};

/// Why a shared-object operation refused. Fail-closed everywhere: a
/// lying image is a [`SharedError::Format`] carrying the refusal's
/// one-line cause, never a half-placed object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedError {
    /// The path is not in the source (FS: `FS_E_NOT_FOUND`).
    NotFound,
    /// The source's backing failed (io, a bad handle, a path the
    /// inline plane cannot carry).
    Io,
    /// Unknown flag bits in the open request.
    BadFlags,
    /// The object is not a dlopen-able shared object — the payload is
    /// the refusal's cause (not PIE, no `PT_DYNAMIC`, `PT_TLS`,
    /// `DT_TEXTREL`, an unsupported relocation, a bounds failure inside
    /// the dynamic tables, …).
    Format(&'static str),
    /// The placement arena is exhausted, or the object/dependency count
    /// or page budget is over policy.
    Bounds,
    /// The memory seam refused a draw or a mapping (the pool ran out,
    /// the kernel refused a `MEM_MAP`).
    Resources,
    /// A relocation names a symbol no completed object defines.
    Undefined,
    /// The handle does not name a live object (a double close, a sym
    /// after close).
    NotLoaded,
}

/// Manifest-pinned shared library digest (`/lib/<name>` -> expected SHA-256).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryPin {
    pub name: alloc::string::String,
    pub sha256: [u8; 32],
}

/// The v2 policies: where objects land and how many of them. Constants,
/// not traits — the swap points stay traits; a knob is a knob.
#[derive(Clone, Debug)]
pub struct SharedPolicy {
    /// The arena floor: the first object's load base.
    pub arena_floor: u64,
    /// The arena ceiling: `base + span` of every object stays below.
    pub arena_ceiling: u64,
    /// Max simultaneously-live objects on the link map.
    pub max_objects: usize,
    /// Max recorded exports per object (the recorded table is what
    /// `sym` and relocation resolution search). By default the table of
    /// symbols is the bound.
    pub max_exports: usize,
    /// Max pages per object: a word against a header that lies. The memory
    /// itself is bounded by the program's pool.
    pub max_pages: u64,
    /// Where `DT_NEEDED` names resolve: `needed_root + soname`.
    pub needed_root: &'static str,
    /// The static-TLS surplus floor: where dlopen'ed blocks land. The
    /// default sits just below the per-task TLS window
    /// (`boot_protocol::USER_TLS_WINDOW`, the one source of truth) — a
    /// block there is within a signed-32 displacement of the thread
    /// pointer, the initial-exec codegen's reach.
    pub tls_floor: u64,
    /// The surplus ceiling (the window's start — the executable's own
    /// block begins there, TP above it).
    pub tls_ceiling: u64,
    /// Allocate startup TLS blocks immediately below the executable’s region.
    pub tls_from_top: bool,
    /// The thread pointer the `TPOFF64` arithmetic bakes against.
    /// **Zero — the named TP seam**: the composition root that knows
    /// its task's TP (spawn-time word) sets it; a zero refuses every
    /// `TPOFF64` (the surplus is real, the tpoff is not derivable).
    /// The `__tls_get_addr` plane never needs it.
    pub thread_pointer: u64,
    /// Optional manifest library whitelist + SHA-256 pins (`Some` enforces
    /// `/lib/<soname>` + hash match for every loaded shared object).
    pub pins: Option<alloc::vec::Vec<LibraryPin>>,
    /// Directories (absolute, no trailing `/`) whose objects an explicit
    /// open may load besides the pinned `/lib/<name>` set — the
    /// manifest's plugin directories. `DT_NEEDED` never resolves there.
    pub plugin_dirs: alloc::vec::Vec<alloc::string::String>,
    /// Whether an object from a plugin directory still needs a pin (by
    /// its file name). `false`: hashless.
    pub plugins_need_pins: bool,
    /// Whether a new object's `PT_TLS` block may lie at a fixed distance
    /// from the thread pointer (`TPOFF64`). The startup link lays such
    /// blocks out before any other thread runs. Later opens reach theirs
    /// through `__tls_get_addr` alone (`late_tls`).
    pub static_tls: bool,
}

impl Default for SharedPolicy {
    fn default() -> Self {
        Self {
            // The shared-library arena: its own region, clear of every
            // other userspace reservation — Link's image window
            // (0x0000_1000_0000_0000), the loader's module arena
            // (0x0000_0001_0000_0000, `boot_protocol::MODULE_BASE_ARENA`)
            // and the per-task TLS window (0x0000_5000_0000_0000).
            arena_floor: 0x0000_2000_0000_0000,
            arena_ceiling: 0x0000_3000_0000_0000,
            max_objects: 64,
            max_exports: dynamic::MAX_SYMS,
            max_pages: (1 << 30) / memory::SHARED_PAGE,
            needed_root: "/lib/",
            // One gigabyte of static surplus below the window: any
            // block in it stays within disp32 of TP (the window's
            // block end) for any sane executable memsz. The window
            // itself is `boot_protocol::USER_TLS_WINDOW` — the one
            // source of truth the arch backend and libmimoza's ABI
            // mirror name too.
            tls_floor: boot_protocol::USER_TLS_WINDOW - 0x4000_0000,
            tls_ceiling: boot_protocol::USER_TLS_WINDOW,
            tls_from_top: false,
            thread_pointer: 0,
            pins: None,
            plugin_dirs: alloc::vec::Vec::new(),
            plugins_need_pins: false,
            static_tls: true,
        }
    }
}
