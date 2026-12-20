//! Private native runtime C ABI for the C++ PAL. No POSIX state or symbols.
extern crate alloc as heap;

use self::heap::{boxed::Box, vec::Vec};
use crate::thread::NativeThread;
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

unsafe extern "C" {
    static __nomad_tranche: usize;
}

struct Detached {
    lock: AtomicBool,
    items: UnsafeCell<Vec<NativeThread>>,
}
unsafe impl Sync for Detached {}
static DETACHED: Detached = Detached {
    lock: AtomicBool::new(false),
    items: UnsafeCell::new(Vec::new()),
};

fn detached(new: Option<NativeThread>) {
    while DETACHED.lock.swap(true, Ordering::Acquire) {
        crate::task::task_yield();
    }
    let items = unsafe { &mut *DETACHED.items.get() };
    if let Some(item) = new {
        items.push(item);
    }
    let mut i = 0;
    while i < items.len() {
        if items[i].poll_exit() {
            unsafe { items.swap_remove(i).reap() };
        } else {
            i += 1;
        }
    }
    DETACHED.lock.store(false, Ordering::Release);
}

core::arch::global_asm!(
    ".section .text.nomad_c_thread_entry,\"ax\",@progbits", ".p2align 4",
    "nomad_c_thread_entry:", "xor ebp, ebp", "and rsp, -16", "call {start}", "ud2",
    start = sym start,
);
unsafe extern "C" {
    fn nomad_c_thread_entry();
}
struct Start {
    f: extern "C" fn(usize),
    arg: usize,
}
extern "C" fn start(data: usize) -> ! {
    let start = unsafe { Box::from_raw(data as *mut Start) };
    let (f, arg) = (start.f, start.arg);
    drop(start);
    f(arg);
    crate::exit(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_c_thread_spawn(f: extern "C" fn(usize), arg: usize) -> usize {
    // crt1 has already armed the native allocator. Adopt its tranche without
    // initializing it a second time.
    crate::TRANCHE_ADDRESS.store(unsafe { __nomad_tranche }, Ordering::Release);
    detached(None);
    let data = Box::into_raw(Box::new(Start { f, arg }));
    match unsafe {
        NativeThread::spawn(
            2 * 1024 * 1024,
            nomad_c_thread_entry as *const () as usize,
            data as usize,
        )
    } {
        Ok(t) => Box::into_raw(Box::new(t)) as usize,
        Err(_) => {
            unsafe { drop(Box::from_raw(data)) };
            0
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_c_thread_id(handle: usize) -> usize {
    unsafe { &*(handle as *const NativeThread) }.id()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_c_thread_join(handle: usize) -> i32 {
    let t = unsafe { &*(handle as *const NativeThread) };
    if t.wait_exit().is_err() {
        return 22;
    }
    let t = unsafe { Box::from_raw(handle as *mut NativeThread) };
    unsafe { (*t).reap() };
    detached(None);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_c_thread_detach(handle: usize) {
    detached(Some(*unsafe { Box::from_raw(handle as *mut NativeThread) }));
}

#[unsafe(no_mangle)]
pub extern "C" fn __nomad_c_sleep_ns(ns: u64) {
    crate::thread::sleep(Duration::from_nanos(ns));
    detached(None);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_c_futex_wait(
    word: *const AtomicU32,
    expected: u32,
    ns: u64,
) -> bool {
    crate::futex::futex_wait(
        unsafe { &*word },
        expected,
        (ns != u64::MAX).then(|| Duration::from_nanos(ns)),
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_c_futex_wake(word: *const AtomicU32, all: bool) {
    let word = unsafe { &*word };
    if all {
        crate::futex::futex_wake_all(word);
    } else {
        crate::futex::futex_wake(word);
    }
}

// One native process context and FS transport. The libc DSO imports these
// reserved symbols from the executable's existing runtime/allocator.
#[unsafe(no_mangle)]
pub extern "C" fn __nomad_rt_adopt(tranche: usize, fs_base: usize) {
    crate::adopt(tranche);
    crate::fs::set_base(fs_base);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_rt_birth_vectors(
    argc: *mut i32, argv: *mut *mut *mut u8, envp: *mut *mut *mut u8,
) {
    fn vector(rows: impl Iterator<Item = &'static [u8]>) -> (usize, *mut *mut u8) {
        let mut pointers = Vec::new();
        for row in rows {
            let mut bytes = row.to_vec();
            bytes.push(0);
            pointers.push(Box::leak(bytes.into_boxed_slice()).as_mut_ptr());
        }
        let n = pointers.len();
        pointers.push(core::ptr::null_mut());
        (n, Box::leak(pointers.into_boxed_slice()).as_mut_ptr())
    }
    let (n, args) = vector(crate::birth_args());
    let (_, env) = vector(crate::birth_env());
    unsafe { argc.write(n as i32); argv.write(args); envp.write(env); }
}

use crate::fs::{self, PAGE, wire as w};
use core::ffi::{CStr, c_char};

fn status<T>(r: Result<T, u64>, ok: impl FnOnce(T)) -> u64 {
    match r {
        Ok(v) => { ok(v); w::FS_OK }
        Err(e) => e,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_native_fs_call(
    op: u64, handle: u64, offset: u64, frame: *mut u8, r0: *mut u64, r1: *mut u64,
) -> u64 {
    status(fs::with(|c| {
        if !frame.is_null() {
            c.page_mut().copy_from_slice(unsafe { core::slice::from_raw_parts(frame, PAGE) });
        }
        let r = c.call(op, handle, offset, !frame.is_null())?;
        if !frame.is_null() {
            unsafe { core::slice::from_raw_parts_mut(frame, PAGE) }.copy_from_slice(c.page());
        }
        Ok(r)
    }), |r| unsafe { r0.write(r.result0); r1.write(r.result1); })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_native_fs_read(
    handle: u64, offset: u64, buf: *mut u8, n: usize, got: *mut usize,
) -> u64 {
    if n == 0 { unsafe { got.write(0) }; return w::FS_OK; }
    let out = unsafe { core::slice::from_raw_parts_mut(buf, n.min(PAGE)) };
    status(fs::with(|c| c.read(handle, offset, out)), |n| unsafe { got.write(n) })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_native_path_absolute(path: *const c_char, out: *mut u8) -> u64 {
    let Ok(path) = (unsafe { CStr::from_ptr(path) }).to_str() else { return w::FS_E_BAD_PATH };
    status(crate::process::absolute(path, unsafe { &mut *out.cast::<[u8; PAGE]>() }), |_| {})
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_native_fs_resolve(
    path: *mut u8, follow: bool, handle: *mut u64, kind: *mut u8, size: *mut u64,
    missing_final: *mut bool,
) -> u64 {
    let buf = unsafe { &mut *path.cast::<[u8; PAGE]>() };
    let Some(len) = buf.iter().position(|b| *b == 0) else { return w::FS_E_NAME_TOO_LONG };
    let mut input = [0u8; PAGE];
    input[..len].copy_from_slice(&buf[..len]);
    let Ok(abs) = core::str::from_utf8(&input[..len]) else { return w::FS_E_BAD_PATH };
    let mut canonical = [0; PAGE];
    let mut missing = false;
    let r = fs::resolve(abs, follow, &mut canonical, &mut missing);
    if r.is_ok() || missing { buf.copy_from_slice(&canonical); }
    if !missing_final.is_null() { unsafe { missing_final.write(missing) }; }
    status(r, |node| unsafe {
        handle.write(node.handle); kind.write(node.kind); size.write(node.size);
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_native_getcwd(out: *mut u8, len: usize) -> u64 {
    if len == 0 { return w::FS_E_BOUNDS; }
    status(crate::process::cwd(unsafe { core::slice::from_raw_parts_mut(out, len) }), |_| {})
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_native_chdir(path: *const c_char) -> u64 {
    let Ok(path) = (unsafe { CStr::from_ptr(path) }).to_str() else { return w::FS_E_BAD_PATH };
    status(fs::chdir(path), |_| {})
}

// These slots are birth-context streams, not descriptors. The POSIX
// compatibility layer retains its own independent stdio hooks.
fn stdio_result(result: Result<usize, crate::pipe::Error>, err: *mut i32) -> isize {
    match result {
        Ok(n) => n as isize,
        Err(e) => {
            let code = match e {
                crate::pipe::Error::Broken => 32, // EPIPE
                crate::pipe::Error::Invalid => 9, // EBADF
                crate::pipe::Error::Resources => 12, // ENOMEM
                _ => 5, // EIO
            };
            if !err.is_null() { unsafe { *err = code }; }
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_native_stdio_read(slot: i32, buf: *mut u8, len: usize, err: *mut i32) -> isize {
    if slot != 0 { return stdio_result(Err(crate::pipe::Error::Invalid), err); }
    if len == 0 { return 0; }
    stdio_result(crate::stdio::get(0).read(unsafe { core::slice::from_raw_parts_mut(buf, len) }), err)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_native_stdio_write(slot: i32, buf: *const u8, len: usize, err: *mut i32) -> isize {
    if slot != 1 && slot != 2 { return stdio_result(Err(crate::pipe::Error::Invalid), err); }
    if len == 0 { return 0; }
    stdio_result(crate::stdio::get(slot as usize).write(unsafe { core::slice::from_raw_parts(buf, len) }), err)
}

#[unsafe(no_mangle)]
pub extern "C" fn __nomad_native_stdio_close(slot: i32) {
    if (0..=2).contains(&slot) { crate::stdio::close(slot as usize); }
}
