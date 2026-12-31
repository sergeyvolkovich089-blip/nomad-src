//! `dlopen`/`dlsym`/`dlclose`/`dlerror`/`dladdr` over libshared's kept
//! env (`libshared::entry::dl_*`). The flags are musl's; LAZY and NOW
//! both bind eagerly (the loader's only mode). `dlerror` is per process.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::{CStr, c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use libshared::SharedError;
use libshared::entry as dl;

const RTLD_NOLOAD: c_int = 4;
const RTLD_GLOBAL: c_int = 256;
const RTLD_NEXT: usize = usize::MAX;

/// A tiny lock for the error text and the dladdr name cache.
struct Spin<T> {
    busy: AtomicBool,
    value: core::cell::UnsafeCell<T>,
}

// SAFETY: `value` is touched only with `busy` held.
unsafe impl<T> Sync for Spin<T> {}

impl<T> Spin<T> {
    const fn new(value: T) -> Self {
        Self { busy: AtomicBool::new(false), value: core::cell::UnsafeCell::new(value) }
    }

    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        while self.busy.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        // SAFETY: `busy` is held until the store below.
        let r = f(unsafe { &mut *self.value.get() });
        self.busy.store(false, Ordering::Release);
        r
    }
}

/// The pending error text (NUL-terminated) and the buffer the last
/// `dlerror` handed out (it stays valid until the next `dlerror`).
struct Errors {
    pending: Option<Vec<u8>>,
    shown: Vec<u8>,
}

static ERRORS: Spin<Errors> = Spin::new(Errors { pending: None, shown: Vec::new() });
/// NUL-terminated names `dladdr` handed out, kept for the process life.
static NAMES: Spin<BTreeMap<String, Box<[u8]>>> = Spin::new(BTreeMap::new());
/// The process that owns the kept env (its startup door). A fork child
/// sees another pid and forgets its copy before touching it.
static OWNER: AtomicI64 = AtomicI64::new(i64::MIN);

/// Called once libposix is up: the env belongs to this pid.
pub fn adopt() {
    OWNER.store(libposix::c::posix_getpid(), Ordering::Release);
}

fn owned() -> bool {
    let owner = OWNER.load(Ordering::Acquire);
    if owner == i64::MIN {
        return true;
    }
    if owner == libposix::c::posix_getpid() {
        return true;
    }
    dl::dl_forget();
    false
}

fn fail(text: &str) {
    let mut bytes = Vec::with_capacity(text.len() + 1);
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(0);
    ERRORS.with(|e| e.pending = Some(bytes));
}

fn describe(what: &str, err: SharedError) -> String {
    let why = match err {
        SharedError::NotFound => "no such file",
        SharedError::Io => "cannot read the file",
        SharedError::BadFlags => "bad flags",
        SharedError::Format(cause) => cause,
        SharedError::Bounds => "loader limits exceeded",
        SharedError::Resources => "out of memory",
        SharedError::Undefined => "undefined symbol",
        SharedError::NotLoaded => "dynamic loading is unavailable in this process (static image?)",
    };
    alloc::format!("{what}: {why}")
}

/// `name` relative to the current directory (a path with a `/` that is
/// not absolute); `None` when the cwd is unknown.
fn absolute(name: &str) -> Option<String> {
    if name.starts_with('/') {
        return Some(String::from(name));
    }
    let mut buf = [0u8; 1024];
    let cwd = libposix::c::posix_getcwd(buf.as_mut_ptr(), buf.len());
    if cwd.is_null() {
        return None;
    }
    let len = buf.iter().position(|&b| b == 0)?;
    let base = core::str::from_utf8(&buf[..len]).ok()?;
    let mut out = String::from(base.trim_end_matches('/'));
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                let cut = out.rfind('/').unwrap_or(0);
                out.truncate(cut);
            }
            p => {
                out.push('/');
                out.push_str(p);
            }
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    Some(out)
}

fn handle_word(handle: *mut c_void) -> u64 {
    handle as usize as u64
}

/// # Safety
/// `file` is NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dlopen(file: *const c_char, mode: c_int) -> *mut c_void {
    if !owned() {
        fail("dlopen: dynamic loading is unavailable in a forked child");
        return core::ptr::null_mut();
    }
    let result = if file.is_null() {
        dl::dl_main().map_err(|e| describe("dlopen", e))
    } else {
        let Ok(name) = unsafe { CStr::from_ptr(file) }.to_str() else {
            fail("dlopen: the name is not UTF-8");
            return core::ptr::null_mut();
        };
        let global = mode & RTLD_GLOBAL != 0;
        if mode & RTLD_NOLOAD != 0 {
            let path = if name.contains('/') { absolute(name) } else { None };
            match dl::dl_loaded(name).or_else(|| path.as_deref().and_then(dl::dl_loaded)) {
                Some(h) => Ok(h),
                None => Err(alloc::format!("{name}: not loaded")),
            }
        } else if name.contains('/') {
            match absolute(name) {
                Some(path) => dl::dl_open(&path, global).map_err(|e| describe(name, e)),
                None => Err(alloc::format!("{name}: no current directory")),
            }
        } else {
            dl::dl_open_name(name, global).map_err(|e| describe(name, e))
        }
    };
    match result {
        Ok(h) => h as usize as *mut c_void,
        Err(text) => {
            fail(&text);
            core::ptr::null_mut()
        }
    }
}

/// # Safety
/// `name` is a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void {
    if name.is_null() {
        fail("dlsym: no symbol name");
        return core::ptr::null_mut();
    }
    if !owned() {
        fail("dlsym: dynamic loading is unavailable in a forked child");
        return core::ptr::null_mut();
    }
    let Ok(symbol) = unsafe { CStr::from_ptr(name) }.to_str() else {
        fail("dlsym: the name is not UTF-8");
        return core::ptr::null_mut();
    };
    if handle as usize == RTLD_NEXT {
        fail("dlsym: RTLD_NEXT is not supported");
        return core::ptr::null_mut();
    }
    let which = (!handle.is_null()).then(|| handle_word(handle));
    match dl::dl_sym(which, symbol) {
        Ok(addr) => addr as usize as *mut c_void,
        Err(e) => {
            fail(&describe(symbol, e));
            core::ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn dlclose(handle: *mut c_void) -> c_int {
    if !owned() {
        fail("dlclose: dynamic loading is unavailable in a forked child");
        return -1;
    }
    match dl::dl_close(handle_word(handle)) {
        Ok(()) => 0,
        Err(_) => {
            fail("dlclose: invalid handle");
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn dlerror() -> *mut c_char {
    ERRORS.with(|e| match e.pending.take() {
        Some(text) => {
            e.shown = text;
            e.shown.as_mut_ptr() as *mut c_char
        }
        None => core::ptr::null_mut(),
    })
}

fn cached_name(name: &str) -> *const c_char {
    NAMES.with(|names| {
        names
            .entry(String::from(name))
            .or_insert_with(|| {
                let mut v = Vec::with_capacity(name.len() + 1);
                v.extend_from_slice(name.as_bytes());
                v.push(0);
                v.into_boxed_slice()
            })
            .as_ptr() as *const c_char
    })
}

/// # Safety
/// `info` is NULL or points at a writable `Dl_info`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dladdr(addr: *const c_void, info: *mut DlInfo) -> c_int {
    if info.is_null() || !owned() {
        return 0;
    }
    let Some(found) = dl::dl_addr(addr as usize as u64) else { return 0 };
    let fname = if found.path.is_empty() { "<main>" } else { found.path.as_str() };
    let (sname, saddr) = match &found.symbol {
        Some((name, value)) => (cached_name(name), *value as usize as *mut c_void),
        None => (core::ptr::null(), core::ptr::null_mut()),
    };
    unsafe {
        *info = DlInfo {
            dli_fname: cached_name(fname),
            dli_fbase: found.base as usize as *mut c_void,
            dli_sname: sname,
            dli_saddr: saddr,
        };
    }
    1
}

/// `Dl_info` (dlfcn.h).
#[repr(C)]
pub struct DlInfo {
    pub dli_fname: *const c_char,
    pub dli_fbase: *mut c_void,
    pub dli_sname: *const c_char,
    pub dli_saddr: *mut c_void,
}
