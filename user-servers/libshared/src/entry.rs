//! Startup data shared by the process spawner and the in-process linker.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use nomad::caps::Cap;
use nomad::session::ClientSession;
use nomad::tranche::{self, Entry, Tranche};
use nomad::{CapHandle, CapKind, Rights, SysResult};

use crate::{
    FsSharedSource, LibraryPin, RealFs, RealKernel, SharedEnv, SharedError, SharedPolicy,
    SysSharedMemory, late_tls, runtime,
};

/// Temporary read-only view of the main executable's raw ELF.
pub const START_IMAGE_VA: u64 = 0x0000_4000_8000_0000;
const START_IMAGE_LIMIT: u64 = 4 * 1024 * 1024;
/// The executable's variant-II region, immediately above the library TLS arena.
pub const START_TLS_VA: u64 = 0x0000_0002_0200_0000;
pub const START_TLS_FLOOR: u64 = START_TLS_VA - 16 * 1024 * 1024;
const FILL_SCRATCH_VA: u64 = 0x0000_4000_0000_2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartupPackage {
    pub fs: u64,
    pub pool: u64,
    pub aspace: u64,
    pub image_len: u64,
    pub bias: u64,
    pub image_pages: u64,
}

impl StartupPackage {
    pub fn from_tranche(tranche: &Tranche<'_>) -> Result<Option<Self>, SharedError> {
        let Some(start) = tranche.first(tranche::ROLE_STARTUP_LINK) else {
            return Ok(None);
        };
        let pool = tranche
            .first(tranche::ROLE_POOL)
            .ok_or(SharedError::Resources)?
            .handle;
        let aspace = tranche
            .first(tranche::ROLE_SELF_AS)
            .ok_or(SharedError::Resources)?
            .handle;
        if !valid_cap(start.handle)
            || !valid_cap(pool)
            || !valid_cap(aspace)
            || !(1..=START_IMAGE_LIMIT).contains(&start.badge)
            || !(start.badge.div_ceil(4096)..=START_IMAGE_LIMIT / 4096)
                .contains(&(start.aux & 0xfff))
        {
            return Err(SharedError::Format("shared: malformed startup package"));
        }
        Ok(Some(Self {
            fs: start.handle,
            pool,
            aspace,
            image_len: start.badge,
            bias: start.aux & !0xfff,
            image_pages: start.aux & 0xfff,
        }))
    }
}

fn valid_cap(cap: u64) -> bool {
    cap != 0 && cap != nomad::wire::VOID_CAP
}

fn fs_call(session: &mut ClientSession, op: u64, handle: u64, arg: u64) -> Result<fs::Reply, SharedError> {
    let mut msg = nomad::MsgRegs::ZEROED;
    msg.r[1] = op;
    msg.r[2] = 1;
    msg.r[3] = handle;
    msg.r[4] = arg;
    let void = CapHandle(nomad::wire::VOID_CAP as usize);
    let mut caps = [void; 4];
    let status = session
        .call(&mut msg, &[void; 4], &mut caps)
        .map_err(|_| SharedError::Io)?;
    let reply = fs::Reply::decode(
        &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
        &caps.map(|c| c.0 as u64),
    );
    if status != 0 || reply.tag != 1 || reply.status != fs::FS_OK {
        if valid_cap(reply.window_cap) {
            let _ = nomad::cap::cap_destroy(CapHandle(reply.window_cap as usize));
        }
        return Err(SharedError::Io);
    }
    Ok(reply)
}

fn checked(result: SysResult) -> Result<usize, SharedError> {
    match result {
        SysResult::Ok(value) => Ok(value),
        SysResult::Err(_) => Err(SharedError::Resources),
    }
}

/// Convey a verified snapshot of the executable and a fresh scoped FS door to a child.
///
/// # Safety
/// `scratch` must be free in the caller's address space and reserved for this operation.
pub unsafe fn prepare(
    session: &mut ClientSession,
    file: u64,
    child: CapHandle,
    own: Cap,
    scratch: usize,
    bytes: &[u8],
    bias: u64,
    posix_root: bool,
) -> Result<Entry, SharedError> {
    let len = bytes.len() as u64;
    if !(1..=START_IMAGE_LIMIT).contains(&len) {
        return Err(SharedError::Bounds);
    }
    let snapshot = fs_call(session, fs::FS_OP_IMAGE_WINDOW, file, 0)?;
    if !valid_cap(snapshot.window_cap) {
        return Err(SharedError::Io);
    }
    let cap = CapHandle(snapshot.window_cap as usize);
    let result = (|| {
        let pages = if snapshot.result1 == 0 {
            len.div_ceil(4096)
        } else {
            snapshot.result1
        };
        if snapshot.result0 != len
            || !(len.div_ceil(4096)..=START_IMAGE_LIMIT / 4096).contains(&pages)
        {
            return Err(SharedError::Io);
        }
        let info =
            crate::transport::frame_info(snapshot.window_cap).map_err(|_| SharedError::Io)?;
        if crate::transport::frame_pages(&info) != pages
            || info.rights_kind & Rights::WRITE.bits() as u64 != 0
        {
            return Err(SharedError::Io);
        }
        checked(nomad::mem::mem_map(
            cap,
            CapKind::Ref,
            own.handle(),
            own.kind(),
            scratch,
            Rights::READ,
        ))?;
        let mapped = unsafe { core::slice::from_raw_parts(scratch as *const u8, bytes.len()) };
        let same = mapped == bytes;
        checked(nomad::mem::mem_unmap_kind(
            own.handle(),
            own.kind(),
            scratch,
            pages as usize * 4096,
        ))?;
        if !same {
            return Err(SharedError::Io);
        }
        checked(nomad::mem::mem_map(
            cap,
            CapKind::Ref,
            child,
            CapKind::Owned,
            START_IMAGE_VA as usize,
            Rights::READ,
        ))?;
        // Store the exact mapped length separately from the file length.
        Ok(pages)
    })();
    let _ = nomad::cap::cap_destroy(cap);
    let pages = result?;
    let flags = if posix_root { fs::FS_CLONE_POSIX } else { 0 };
    let child_fs = fs_call(session, fs::FS_OP_CLONE_READ_SESSION, 0, flags)?.window_cap;
    if !valid_cap(child_fs) {
        return Err(SharedError::Io);
    }
    let door = CapHandle(child_fs as usize);
    let handle = checked(nomad::cap::cap_mint_into(
        child,
        CapKind::Owned,
        door,
        CapKind::Ref,
        Rights::WRITE,
        0,
    ));
    let _ = nomad::cap::cap_destroy(door);
    Ok(Entry {
        kind: tranche::ROLE_STARTUP_LINK,
        handle: handle? as u64,
        badge: len,
        // A PIE bias is page aligned. Bits below it carry pages (max 1024).
        aux: bias | pages,
    })
}

struct StartupTls {
    tp: u64,
    modules: Vec<(u64, crate::TlsState)>,
}

impl StartupTls {
    fn prefix(&self) -> u64 {
        self.modules.iter().filter_map(|(_, tls)| tls.base)
            .map(|base| START_TLS_VA.saturating_sub(base))
            .max().unwrap_or(0).next_multiple_of(4096)
    }

    fn address(&self, tp: u64, module: u64, offset: u64) -> Option<u64> {
        let (_, tls) = self.modules.iter().find(|(id, _)| *id == module)?;
        if offset >= tls.memsz {
            return None;
        }
        let distance = self.tp.checked_sub(tls.base?)?;
        tp.checked_sub(distance)?.checked_add(offset)
    }

    fn fill(&self, region: &mut [u8], va: u64, tp: u64) -> Result<(), SharedError> {
        for (_, tls) in &self.modules {
            let distance = self.tp.checked_sub(tls.base.ok_or(SharedError::Bounds)?)
                .ok_or(SharedError::Bounds)?;
            let start = tp.checked_sub(distance).and_then(|base| base.checked_sub(va))
                .ok_or(SharedError::Bounds)? as usize;
            let end = start.checked_add(tls.memsz as usize).ok_or(SharedError::Bounds)?;
            if end > region.len() || tls.template.len() > end - start ||
                va.checked_add(end as u64).is_none_or(|end| end > tp)
            {
                return Err(SharedError::Bounds);
            }
            region[start..end].fill(0);
            region[start..start + tls.template.len()].copy_from_slice(&tls.template);
        }
        Ok(())
    }
}

static STARTUP_TLS: AtomicPtr<StartupTls> = AtomicPtr::new(core::ptr::null_mut());
/// The objects opened after startup.
static LATE_MODULES: late_tls::Modules = late_tls::Modules::new();
/// What the process's runtimes call for every thread.
static THREADS: nomad::tls::Loader = nomad::tls::Loader { prefix: thread_tls_prefix, lay_out, bury };

fn startup_tls() -> Option<&'static StartupTls> {
    // The layout is immutable and leaked for the process lifetime.
    unsafe { STARTUP_TLS.load(Ordering::Acquire).as_ref() }
}

/// Page-aligned surplus below the executable's variant-II TLS region.
extern "C" fn thread_tls_prefix() -> usize {
    startup_tls().map_or(0, |layout| layout.prefix() as usize)
}

/// `nomad::tls::Loader::lay_out`: the startup modules' blocks of a new thread.
unsafe extern "C" fn lay_out(at: usize, len: usize, tp: u64) -> bool {
    let Some(layout) = startup_tls() else { return true };
    let va = at as u64;
    // SAFETY: the caller's contract: its own new mapping.
    let region = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len) };
    let tcb = tp.checked_sub(va).filter(|at| at.checked_add(nomad::tls::TCB_BYTES).is_some_and(|end| end <= region.len() as u64));
    let Some(tcb) = tcb.filter(|_| tp & 4095 == 0 && tp != layout.tp) else {
        return false;
    };
    if layout.fill(region, va, tp).is_err() {
        return false;
    }
    let mark = (tcb + nomad::tls::LAID_OUT) as usize;
    region[mark..mark + 8].copy_from_slice(&1u64.to_le_bytes());
    true
}

/// `nomad::tls::Loader::bury`.
unsafe extern "C" fn bury(tp: u64) {
    // SAFETY: the caller's contract: nobody runs with this pointer now.
    unsafe { late_tls::Blocks::of(tp).free() };
}

unsafe extern "sysv64" fn tls_address(module: u64, offset: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    let tp: u64;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, fs:[0]", out(reg) tp, options(readonly, nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "x86_64"))]
    let tp = 0;
    if tp == 0 {
        return 0;
    }
    if let Some(layout) = startup_tls()
        && layout.modules.iter().any(|(id, _)| *id == module)
    {
        // SAFETY: every thread's pointer is its mapped TCB page.
        let laid_out = unsafe { ((tp + nomad::tls::LAID_OUT) as *const u64).read() } != 0;
        return if laid_out { layout.address(tp, module, offset).unwrap_or(0) } else { 0 };
    }
    // SAFETY: the running thread's own page and blocks.
    unsafe { late_tls::Blocks::of(tp).address(&LATE_MODULES, module, offset) }.unwrap_or(0)
}

/// Startup-only program headers for the native unwinder. The loader retains
/// the immutable snapshot even when its FS session is closed.
static STARTUP_IMAGES: AtomicPtr<Vec<crate::env::ImageHeaders>> = AtomicPtr::new(core::ptr::null_mut());

#[repr(C)]
pub struct PhdrInfo {
    pub addr: u64,
    pub name: *const u8,
    pub phdr: *const crate::env::Phdr,
    pub phnum: u16,
    pub adds: u64,
    pub subs: u64,
    pub tls_modid: usize,
    pub tls_data: *mut core::ffi::c_void,
}

/// Return None if this is a static process, otherwise visit the pinned
/// startup objects. Later dlopen objects are deliberately not included.
/// # Safety
/// The callback and its data must be valid for the duration of the call.
pub unsafe fn visit_startup_phdrs(
    visit: unsafe extern "C" fn(*mut PhdrInfo, usize, *mut core::ffi::c_void) -> i32,
    data: *mut core::ffi::c_void,
) -> Option<i32> {
    let images = unsafe { STARTUP_IMAGES.load(Ordering::Acquire).as_ref() }?;
    for image in images {
        let mut info = PhdrInfo {
            addr: image.bias, name: image.name.as_ptr(), phdr: image.phdr.as_ptr(),
            phnum: image.phdr.len() as u16, adds: images.len() as u64, subs: 0,
            tls_modid: 0, tls_data: core::ptr::null_mut(),
        };
        let result = unsafe { visit(&mut info, core::mem::size_of::<PhdrInfo>(), data) };
        if result != 0 {
            return Some(result);
        }
    }
    Some(0)
}

const PIN_MAGIC: [u8; 4] = *b"LPIN";
const PIN_HEADER: usize = 16;
const PIN_RECORD: usize = 64;
const PIN_NAME_MAX: usize = 31;
pub const LIB_PINS_MAX: usize = (4096 - PIN_HEADER) / PIN_RECORD;

/// The longest plugin directory path the page carries.
pub const PLUGIN_DIR_MAX: usize = PIN_RECORD - 1;

/// Whether `dir` is a plugin directory the page (and the manifest) may
/// name: absolute, no trailing `/`, every component non-empty and not
/// `.`/`..`, the bytes `[a-z0-9._-]` and `/` only.
pub fn valid_plugin_dir(dir: &[u8]) -> bool {
    dir.len() >= 2
        && dir.len() <= PLUGIN_DIR_MAX
        && dir[0] == b'/'
        && dir.iter().all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b'/'))
        && dir[1..].split(|&b| b == b'/').all(|c| !c.is_empty() && c != b"." && c != b"..")
}

/// Encode `(name, sha256)` library pins into a 4 KiB page for `ROLE_LIB_PINS`.
pub fn encode_lib_pins(out: &mut [u8; 4096], pins: &[(&[u8], &[u8; 32])]) -> Option<usize> {
    encode_lib_policy(out, pins, &[])
}

/// The pins, then the manifest's plugin directories (header word at
/// bytes 8..12 counts them; one 64-byte record each after the pins:
/// the length byte, then the path).
pub fn encode_lib_policy(
    out: &mut [u8; 4096],
    pins: &[(&[u8], &[u8; 32])],
    dirs: &[&[u8]],
) -> Option<usize> {
    if pins.len() + dirs.len() > LIB_PINS_MAX {
        return None;
    }
    out.fill(0);
    out[0..4].copy_from_slice(&PIN_MAGIC);
    out[4..8].copy_from_slice(&(pins.len() as u32).to_le_bytes());
    for (i, &(name, sha)) in pins.iter().enumerate() {
        if name.is_empty() || name.len() > PIN_NAME_MAX || name.contains(&b'/') {
            return None;
        }
        let s = core::str::from_utf8(name).ok()?;
        if s == "." || s == ".." {
            return None;
        }
        let off = PIN_HEADER + i * PIN_RECORD;
        out[off] = name.len() as u8;
        out[off + 1..off + 1 + name.len()].copy_from_slice(name);
        out[off + 32..off + 64].copy_from_slice(sha);
    }
    out[8..12].copy_from_slice(&(dirs.len() as u32).to_le_bytes());
    for (i, dir) in dirs.iter().enumerate() {
        if !valid_plugin_dir(dir) {
            return None;
        }
        let off = PIN_HEADER + (pins.len() + i) * PIN_RECORD;
        out[off] = dir.len() as u8;
        out[off + 1..off + 1 + dir.len()].copy_from_slice(dir);
    }
    Some(PIN_HEADER + (pins.len() + dirs.len()) * PIN_RECORD)
}

/// Decode the plugin directories that follow the pins (none on a page
/// written before they existed: the header word is zero).
pub fn decode_plugin_dirs(page: &[u8]) -> Result<Vec<String>, SharedError> {
    const BAD: SharedError = SharedError::Format("shared: malformed plugin dir table");
    if page.len() < PIN_HEADER || page.len() > 4096 || page[0..4] != PIN_MAGIC {
        return Err(BAD);
    }
    let pins = u32::from_le_bytes([page[4], page[5], page[6], page[7]]) as usize;
    let count = u32::from_le_bytes([page[8], page[9], page[10], page[11]]) as usize;
    let needed = PIN_HEADER.saturating_add(pins.saturating_add(count).saturating_mul(PIN_RECORD));
    if pins.saturating_add(count) > LIB_PINS_MAX || needed > page.len() {
        return Err(BAD);
    }
    let mut dirs = Vec::with_capacity(count);
    for i in 0..count {
        let off = PIN_HEADER + (pins + i) * PIN_RECORD;
        let len = page[off] as usize;
        let dir = page.get(off + 1..off + 1 + len).ok_or(BAD)?;
        if len > PLUGIN_DIR_MAX || !valid_plugin_dir(dir) {
            return Err(BAD);
        }
        // valid_plugin_dir admits ASCII only.
        dirs.push(String::from(core::str::from_utf8(dir).map_err(|_| BAD)?));
    }
    Ok(dirs)
}

/// Decode manifest library pins from a read-only `ROLE_LIB_PINS` page.
pub fn decode_lib_pins(page: &[u8]) -> Result<Vec<LibraryPin>, SharedError> {
    if page.len() < PIN_HEADER || page.len() > 4096 || page[0..4] != PIN_MAGIC {
        return Err(SharedError::Format("shared: malformed lib pins page"));
    }
    let count = u32::from_le_bytes([page[4], page[5], page[6], page[7]]) as usize;
    let needed = PIN_HEADER.saturating_add(count.saturating_mul(PIN_RECORD));
    if count > LIB_PINS_MAX || needed > page.len() {
        return Err(SharedError::Format("shared: malformed lib pins table"));
    }
    let mut pins = Vec::with_capacity(count);
    for i in 0..count {
        let off = PIN_HEADER + i * PIN_RECORD;
        let len = page[off] as usize;
        if len == 0 || len > PIN_NAME_MAX {
            return Err(SharedError::Format("shared: malformed lib pin name"));
        }
        let Ok(name) = core::str::from_utf8(&page[off + 1..off + 1 + len]) else {
            return Err(SharedError::Format("shared: invalid lib pin utf8"));
        };
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(SharedError::Format("shared: invalid lib pin name"));
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&page[off + 32..off + 64]);
        pins.push(LibraryPin {
            name: String::from(name),
            sha256,
        });
    }
    Ok(pins)
}

type KeptEnv = SharedEnv<FsSharedSource<RealFs, RealKernel>, SysSharedMemory<RealKernel>>;

/// The env a `keep` link parks for `dlopen`: one per process, behind a
/// spin lock (the loader is not reentrant; constructors run outside it).
struct Kept {
    busy: AtomicBool,
    env: UnsafeCell<Option<KeptEnv>>,
}

// SAFETY: every access to `env` holds `busy`.
unsafe impl Sync for Kept {}

static KEPT: Kept = Kept { busy: AtomicBool::new(false), env: UnsafeCell::new(None) };

struct KeptGuard;

impl KeptGuard {
    fn take() -> Self {
        while KEPT
            .busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        KeptGuard
    }

    fn slot(&mut self) -> &mut Option<KeptEnv> {
        // SAFETY: the guard holds `busy`.
        unsafe { &mut *KEPT.env.get() }
    }

    fn env(&mut self) -> Option<&mut KeptEnv> {
        self.slot().as_mut()
    }
}

impl Drop for KeptGuard {
    fn drop(&mut self) {
        KEPT.busy.store(false, Ordering::Release);
    }
}

/// Run constructors handed out by [`SharedEnv::take_inits`] — outside
/// the env lock: a constructor may itself `dlopen`.
///
/// # Safety
/// The steps must come from this process's env (relocated, mapped code).
unsafe fn run_inits(steps: &[crate::InitStep]) {
    for step in steps {
        if let Some(init) = step.init {
            let f: extern "C" fn() = unsafe { core::mem::transmute(init as usize) };
            f();
        }
        if let Some((array, count)) = step.array {
            for i in 0..count {
                let word = unsafe { core::ptr::read((array + i * 8) as *const u64) };
                if word != 0 && word != u64::MAX {
                    let f: extern "C" fn() = unsafe { core::mem::transmute(word as usize) };
                    f();
                }
            }
        }
    }
}

/// The handle word a C caller holds: the env's object id (never zero).
pub type DlHandle = u64;

/// `dlopen`: load `path` (absolute in the startup FS view) and its
/// `DT_NEEDED` closure, run new constructors, mark it global when asked.
/// `Err(NotLoaded)` when this process kept no env (a static image, a
/// system program, a fork child that has no startup door).
pub fn dl_open(path: &str, global: bool) -> Result<DlHandle, SharedError> {
    let (handle, inits) = {
        let mut guard = KeptGuard::take();
        let env = guard.env().ok_or(SharedError::NotLoaded)?;
        let opened = env.open_with(path, 0, &mut |object| {
            // `None`: its block has no place beside the thread pointers.
            if let Some(tls) = object.tls.as_ref().filter(|tls| tls.base.is_none())
                && !LATE_MODULES.add(object.id, tls)
            {
                return Err(SharedError::Bounds);
            }
            join(object)
        });
        env.source_mut().release();
        let handle = opened?;
        if global {
            env.set_global(handle)?;
        }
        (handle, env.take_inits())
    };
    unsafe { run_inits(&inits) };
    Ok(handle.id)
}

/// `dlopen` of a bare name: `/lib/<name>`, then each plugin directory.
/// A candidate that is absent or not admitted moves on; the last
/// refusal travels back.
pub fn dl_open_name(name: &str, global: bool) -> Result<DlHandle, SharedError> {
    let candidates: Vec<String> = {
        let mut guard = KeptGuard::take();
        let env = guard.env().ok_or(SharedError::NotLoaded)?;
        let policy = env.policy();
        core::iter::once(alloc::format!("{}{}", policy.needed_root, name))
            .chain(policy.plugin_dirs.iter().map(|dir| alloc::format!("{dir}/{name}")))
            .collect()
    };
    let mut last = SharedError::NotFound;
    for path in candidates {
        match dl_open(&path, global) {
            Ok(handle) => return Ok(handle),
            // A found-but-refused object explains more than a later miss.
            Err(e @ SharedError::Format(_)) => last = e,
            Err(e @ (SharedError::NotFound | SharedError::Io)) => {
                if !matches!(last, SharedError::Format(_)) {
                    last = e;
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// `RTLD_NOLOAD`: the handle of an object already loaded under `name`
/// (its soname, or the path it was opened by), with a new claim.
pub fn dl_loaded(name: &str) -> Option<DlHandle> {
    let mut guard = KeptGuard::take();
    let env = guard.env()?;
    let handle = env.find(name).or_else(|| {
        env.objects().iter().find(|o| o.refs > 0 && o.path == name).map(|o| crate::SharedHandle { id: o.id })
    })?;
    env.is_live(handle).then_some(handle.id)
}

/// `dlopen(NULL)`: the executable's handle.
pub fn dl_main() -> Result<DlHandle, SharedError> {
    let mut guard = KeptGuard::take();
    let env = guard.env().ok_or(SharedError::NotLoaded)?;
    env.main_handle().map(|h| h.id).ok_or(SharedError::NotLoaded)
}

/// `dlsym(handle, name)`; `handle == None` is `RTLD_DEFAULT`.
pub fn dl_sym(handle: Option<DlHandle>, name: &str) -> Result<u64, SharedError> {
    let mut guard = KeptGuard::take();
    let env = guard.env().ok_or(SharedError::NotLoaded)?;
    match handle {
        None => env.sym_default(name),
        Some(id) => env.sym(crate::SharedHandle { id }, name),
    }
    .map(|s| s.addr)
}

/// `dlclose`: musl's rule — the object stays resident (no unmap, no
/// destructors); only the handle is checked.
pub fn dl_close(handle: DlHandle) -> Result<(), SharedError> {
    let mut guard = KeptGuard::take();
    let env = guard.env().ok_or(SharedError::NotLoaded)?;
    if env.is_live(crate::SharedHandle { id: handle }) { Ok(()) } else { Err(SharedError::NotLoaded) }
}

/// `dladdr`: the containing object's path and base, the nearest export.
pub fn dl_addr(addr: u64) -> Option<crate::AddrInfo> {
    let mut guard = KeptGuard::take();
    guard.env()?.addr_info(addr)
}

/// The build of this process's runtime and its variables, for the libraries
/// that bring a copy of it: `nomad::host`.
struct Runtime {
    id: u64,
    process: *const (),
}

static RUNTIME: AtomicPtr<Runtime> = AtomicPtr::new(core::ptr::null_mut());

/// Before the first library is linked. Once in the life of the process.
///
/// # Safety
/// `process` belongs to this process's own runtime of the build `id`.
pub unsafe fn set_runtime(id: u64, process: *const ()) {
    RUNTIME.store(Box::into_raw(Box::new(Runtime { id, process })), Ordering::Release);
}

/// A library with a copy of the runtime uses the program's from now on.
fn join(object: &crate::SharedObject) -> Result<(), SharedError> {
    let Some(export) = object.export("__nomad_rt_join") else { return Ok(()) };
    // SAFETY: only ever a leaked box.
    let runtime = unsafe { RUNTIME.load(Ordering::Acquire).as_ref() };
    // SAFETY: the name is the contract, the object is relocated, and the
    // function touches nothing but its own variables.
    let joined = runtime.is_some_and(|runtime| unsafe {
        let enter: nomad::host::Join = core::mem::transmute(export as usize);
        enter(runtime.id, runtime.process)
    });
    if joined {
        return Ok(());
    }
    Err(SharedError::Format("shared: a Rust library built for another version of the system; build it again"))
}

/// The loader of a static program: it has no libraries from its start, and
/// opens what its manifest lets it (`<plugin dir="…"/>`). Once it is there,
/// nothing happens.
///
/// # Safety
/// `tranche` is the process's own, `files` a session of the file server that
/// becomes the loader's, asked for only when it is needed.
pub unsafe fn host(
    tranche: &Tranche<'_>,
    exports: &'static [(&'static str, u64)],
    files: impl FnOnce() -> Option<u64>,
) -> Result<(), SharedError> {
    let mut guard = KeptGuard::take();
    if guard.slot().is_some() {
        return Ok(());
    }
    let (pins, plugin_dirs) = library_policy(tranche)?;
    if plugin_dirs.is_empty() {
        return Err(SharedError::Format("shared: the program's manifest names no <plugin> folder"));
    }
    let (Some(pool), Some(aspace)) = (tranche.heap_pool(), tranche.first(tranche::ROLE_SELF_AS)) else {
        return Err(SharedError::NotLoaded);
    };
    let (pool, aspace) = (pool.handle as u64, aspace.handle as u64);
    let files = files().ok_or(SharedError::Io)?;
    runtime::install(Box::leak(Box::new(runtime::RuntimeVtable { tls_addr: tls_address, exports })));
    *guard.slot() = Some(SharedEnv::with_policy(
        FsSharedSource::new(RealFs::new(pool, aspace), RealKernel::new(pool, aspace), files),
        SysSharedMemory::new(RealKernel::new(pool, aspace), FILL_SCRATCH_VA),
        // No thread pointer: nothing may lie at a distance from it.
        SharedPolicy { pins, plugin_dirs, static_tls: false, ..SharedPolicy::default() },
    ));
    Ok(())
}

/// [`nomad::tls::Loader`] of this copy, for a runtime that is not linked
/// with the same libnomad.
pub fn threads() -> &'static nomad::tls::Loader {
    &THREADS
}

/// The loader for whatever code of the process asks ([`nomad::host`]).
pub static DL: nomad::host::Dl = nomad::host::Dl { open: dl_open_for, symbol: dl_symbol_for, close: dl_close_for };

unsafe extern "C" fn dl_open_for(path: *const u8, len: usize, global: bool, why: *mut u8, room: usize) -> u64 {
    // SAFETY: the caller's words.
    let path = core::str::from_utf8(unsafe { core::slice::from_raw_parts(path, len) });
    let opened = match path {
        Ok(path) if path.contains('/') => dl_open(path, global),
        Ok(name) => dl_open_name(name, global),
        Err(_) => Err(SharedError::NotFound),
    };
    match opened {
        Ok(handle) => handle,
        Err(error) => {
            let text = match error {
                SharedError::Format(text) => String::from(text),
                other => alloc::format!("{other:?}"),
            };
            let n = text.len().min(room.saturating_sub(1));
            // SAFETY: the caller's buffer of `room` bytes.
            unsafe {
                why.copy_from_nonoverlapping(text.as_ptr(), n);
                if room != 0 {
                    why.add(n).write(0);
                }
            }
            0
        }
    }
}

unsafe extern "C" fn dl_symbol_for(handle: u64, name: *const u8, len: usize) -> usize {
    // SAFETY: the caller's words.
    let name = core::str::from_utf8(unsafe { core::slice::from_raw_parts(name, len) });
    let handle = (handle != 0).then_some(handle);
    name.ok().and_then(|name| dl_sym(handle, name).ok()).unwrap_or(0) as usize
}

extern "C" fn dl_close_for(handle: u64) -> bool {
    dl_close(handle).is_ok()
}

/// Drop the kept env without touching its caps or mappings — a fork
/// child's copy names caps the child does not hold.
pub fn dl_forget() {
    let mut guard = KeptGuard::take();
    if let Some(env) = guard.slot().take() {
        core::mem::forget(env);
    }
}

/// The manifest's word on libraries: the pinned ones, and the folders to
/// open others from. `None`: the launcher said nothing.
fn library_policy(tranche: &Tranche<'_>) -> Result<(Option<Vec<crate::LibraryPin>>, Vec<String>), SharedError> {
    let Some(entry) = tranche.first(tranche::ROLE_LIB_PINS) else { return Ok((None, Vec::new())) };
    if entry.handle != 0 || !(16..=4096).contains(&entry.badge) || entry.aux == 0 || entry.aux & 0xfff != 0 {
        return Err(SharedError::Format("shared: malformed lib pins entry"));
    }
    // SAFETY: the spawner's page, mapped to read for the process's life.
    let page = unsafe { core::slice::from_raw_parts(entry.aux as *const u8, entry.badge as usize) };
    Ok((Some(decode_lib_pins(page)?), decode_plugin_dirs(page)?))
}

/// Complete dynamic startup before constructors and main. Static images are a no-op.
/// `keep`: park the env (and its FS door) for `dlopen` instead of
/// closing it; plugin directories from the manifest page apply then.
///
/// # Safety
/// The tranche and the mappings it describes must come from the process spawner.
pub unsafe fn link(
    tranche: &Tranche<'_>,
    exports: &'static [(&'static str, u64)],
    keep: bool,
) -> Result<(), SharedError> {
    let Some(pkg) = StartupPackage::from_tranche(tranche)? else {
        return Ok(());
    };
    let (pins, plugin_dirs) = library_policy(tranche)?;
    let tls = tranche
        .first(tranche::ROLE_TLS)
        .and_then(|entry| nomad::tls::from_entry(&entry))
        .ok_or(SharedError::Format("shared: missing startup TLS template"))?;
    tls.validate()
        .map_err(|_| SharedError::Format("shared: invalid startup TLS template"))?;
    let main_tls = Some(START_TLS_VA + nomad::tls::template_offset(&tls));
    let tp = START_TLS_VA + tls.tp_offset();
    let linker = Box::leak(Box::new(runtime::RuntimeVtable {
        tls_addr: tls_address,
        exports,
    }));
    runtime::install(linker);
    let mut env = SharedEnv::with_policy(
        FsSharedSource::new(
            RealFs::new(pkg.pool, pkg.aspace),
            RealKernel::new(pkg.pool, pkg.aspace),
            pkg.fs,
        ),
        SysSharedMemory::new(RealKernel::new(pkg.pool, pkg.aspace), FILL_SCRATCH_VA),
        SharedPolicy {
            tls_floor: START_TLS_FLOOR,
            tls_ceiling: START_TLS_VA,
            tls_from_top: true,
            thread_pointer: tp,
            pins,
            // libc++ has thousands of public ABI symbols; startup libraries
            // are pinned and still bounded by the dynamic symbol-table cap.
            max_exports: 8192,
            ..SharedPolicy::default()
        },
    );
    let bytes =
        unsafe { core::slice::from_raw_parts(START_IMAGE_VA as *const u8, pkg.image_len as usize) };
    let result = unsafe { env.link_main(bytes, pkg.bias, main_tls) }
        .and_then(|()| env.objects().iter().skip(1).try_for_each(join));
    if result.is_ok() {
        let tls = Box::new(StartupTls {
            tp,
            modules: env.tls_templates(),
        });
        STARTUP_TLS.store(Box::into_raw(tls), Ordering::Release);
        nomad::tls::set_loader(&THREADS);
        // SAFETY: the main thread's own TCB page, mapped by the spawner.
        unsafe { ((tp + nomad::tls::LAID_OUT) as *mut u64).write(1) };
        STARTUP_IMAGES.store(Box::into_raw(Box::new(env.image_headers())), Ordering::Release);
    } else {
        runtime::uninstall();
    }
    let inits = if result.is_ok() { env.take_inits() } else { Vec::new() };
    let own = Cap::from_word(pkg.aspace);
    if keep && result.is_ok() {
        env.source_mut().release();
        let policy = env.policy_mut();
        policy.plugin_dirs = plugin_dirs;
        // The blocks beside the thread pointers are laid out: later
        // objects get theirs from `late_tls`.
        policy.static_tls = false;
        policy.max_exports = SharedPolicy::default().max_exports;
        *KeptGuard::take().slot() = Some(env);
    } else {
        // Drops FS windows and disconnects the startup session. The placement
        // records do not own shared FS frames, and the process keeps its mappings.
        drop(env);
        let _ = nomad::cap::cap_destroy(CapHandle(pkg.fs as usize));
    }
    let _ = nomad::mem::mem_unmap_kind(
        own.handle(),
        own.kind(),
        START_IMAGE_VA as usize,
        pkg.image_pages as usize * 4096,
    );
    // The startup objects' constructors wait for the caller: it runs
    // them once its own runtime is up (libposix after its birth), before
    // the executable's own constructors — see `run_startup_inits`.
    if !inits.is_empty() {
        *PENDING.lock() = inits;
    }
    result
}

/// The startup objects' constructors `link` set aside.
static PENDING: SpinVec = SpinVec { busy: AtomicBool::new(false), steps: UnsafeCell::new(Vec::new()) };

struct SpinVec {
    busy: AtomicBool,
    steps: UnsafeCell<Vec<crate::InitStep>>,
}

// SAFETY: `steps` is touched only with `busy` held.
unsafe impl Sync for SpinVec {}

struct SpinVecGuard<'a>(&'a SpinVec);

impl SpinVec {
    fn lock(&self) -> SpinVecGuard<'_> {
        while self.busy.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        SpinVecGuard(self)
    }
}

impl core::ops::Deref for SpinVecGuard<'_> {
    type Target = Vec<crate::InitStep>;
    fn deref(&self) -> &Self::Target {
        // SAFETY: the guard holds `busy`.
        unsafe { &*self.0.steps.get() }
    }
}

impl core::ops::DerefMut for SpinVecGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: the guard holds `busy`.
        unsafe { &mut *self.0.steps.get() }
    }
}

impl Drop for SpinVecGuard<'_> {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

/// Run the startup objects' constructors (dependencies first) — once,
/// after a successful [`link`], before the executable's own.
///
/// # Safety
/// Call from the process's startup path, after `link` returned `Ok`.
pub unsafe fn run_startup_inits() {
    let steps = core::mem::take(&mut *PENDING.lock());
    unsafe { run_inits(&steps) };
}

#[cfg(test)]
mod tests {
    #[test]
    fn startup_templates_clone_at_identical_tp_offsets_without_thread_state() {
        use super::{StartupTls, START_TLS_VA};
        use crate::TlsState;
        let layout = StartupTls {
            tp: START_TLS_VA + 4096,
            modules: alloc::vec![
                (1, TlsState { template: alloc::vec![0x11], memsz: 8, align: 8,
                    base: Some(START_TLS_VA + 4096 - 8) }),
                (2, TlsState { template: alloc::vec![0x22, 0x33], memsz: 16, align: 16,
                    base: Some(START_TLS_VA - 4096) }),
            ],
        };
        assert_eq!(layout.prefix(), 4096);
        let va = 0x1_0000_0000;
        let tp = va + 8192;
        let mut a = alloc::vec![0xff; 12288];
        let mut b = a.clone();
        layout.fill(&mut a, va, tp).unwrap();
        assert_eq!(layout.address(tp, 2, 1), Some(va + 1));
        assert_eq!(layout.address(tp, 1, 0), Some(tp - 8));
        assert_eq!(layout.address(tp, 2, 16), None);
        assert_eq!(layout.address(tp, 3, 0), None);
        assert_eq!(&a[..16], &[0x22, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&a[8184..8192], &[0x11, 0, 0, 0, 0, 0, 0, 0]);
        a[0] = 99;
        layout.fill(&mut b, va, tp).unwrap();
        assert_eq!(b[0], 0x22);
        assert!(layout.fill(&mut b, va + 4096, tp).is_err());
    }


    use super::{decode_lib_pins, encode_lib_pins};

    #[test]
    fn lib_pins_roundtrip_and_rejects_malformed() {
        let mut page = [0u8; 4096];
        let sha_a = [0x11u8; 32];
        let sha_b = [0x22u8; 32];
        let len = encode_lib_pins(&mut page, &[(b"liba.so", &sha_a), (b"libb.so", &sha_b)]).unwrap();
        let decoded = decode_lib_pins(&page[..len]).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].name, "liba.so");
        assert_eq!(decoded[0].sha256, sha_a);
        assert_eq!(decoded[1].name, "libb.so");
        assert_eq!(decoded[1].sha256, sha_b);

        assert!(encode_lib_pins(&mut page, &[(b"bad/path.so", &sha_a)]).is_none());
        assert!(encode_lib_pins(&mut page, &[(b"", &sha_a)]).is_none());
        page[0] = b'X';
        assert!(decode_lib_pins(&page[..len]).is_err());
    }

    #[test]
    fn plugin_dirs_ride_after_the_pins() {
        use super::{decode_plugin_dirs, encode_lib_policy, valid_plugin_dir};
        let mut page = [0u8; 4096];
        let sha = [0x33u8; 32];
        let len = encode_lib_policy(&mut page, &[(b"liba.so", &sha)], &[b"/system/posix/lib/x", b"/apps/y"]).unwrap();
        assert_eq!(decode_lib_pins(&page[..len]).unwrap().len(), 1);
        assert_eq!(decode_plugin_dirs(&page[..len]).unwrap(), ["/system/posix/lib/x", "/apps/y"]);
        // A pins-only page (the old shape) carries no dirs.
        let len = encode_lib_pins(&mut page, &[(b"liba.so", &sha)]).unwrap();
        assert!(decode_plugin_dirs(&page[..len]).unwrap().is_empty());
        for bad in [&b"relative"[..], b"/", b"/a/", b"/a/../b", b"/a//b", b"/a/./b", b"/A", b"/a b"] {
            assert!(!valid_plugin_dir(bad), "{bad:?}");
            assert!(encode_lib_policy(&mut page, &[], &[bad]).is_none());
        }
        // A count past the page refuses.
        let len = encode_lib_policy(&mut page, &[], &[b"/a"]).unwrap();
        page[8] = 200;
        assert!(decode_plugin_dirs(&page[..len]).is_err());
    }
}
