//! Private native runtime C ABI for the C++ PAL. No POSIX state or symbols.
extern crate alloc as heap;

use self::heap::{boxed::Box, vec::Vec};
use crate::thread::NativeThread;
use crate::exec::wire as pm;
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
    unsafe { __nomad_c_thread_spawn_sized(f, arg, 2 * 1024 * 1024) }
}

/// A thread with a stack of `stack` bytes, 32 MiB at most.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_c_thread_spawn_sized(f: extern "C" fn(usize), arg: usize, stack: usize) -> usize {
    // crt1 has already armed the native allocator. Adopt its tranche without
    // initializing it a second time.
    crate::TRANCHE_ADDRESS.store(unsafe { __nomad_tranche }, Ordering::Release);
    detached(None);
    let data = Box::into_raw(Box::new(Start { f, arg }));
    match unsafe {
        NativeThread::spawn(
            stack,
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

/// `exit()` of libc, on any thread.
#[unsafe(no_mangle)]
pub extern "C" fn __nomad_exit_process(status: i32) -> ! {
    crate::exit_process(status)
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

/// libpad opened the window (`put` takes one line for it) or, with null,
/// closes it: what the program prints goes there too.
#[unsafe(no_mangle)]
pub extern "C" fn __nomad_window_attach(put: Option<crate::window::Client>) {
    crate::window::attach(put);
}

#[unsafe(no_mangle)]
pub extern "C" fn __nomad_native_stdio_close(slot: i32) {
    if (0..=2).contains(&slot) { crate::stdio::close(slot as usize); }
}

/// Where a standard stream goes. 0: the launcher said nothing (the
/// console), 1: nowhere, 2: a pipe, 3: a file.
#[unsafe(no_mangle)]
pub extern "C" fn __nomad_native_stdio_kind(slot: i32) -> i32 {
    if !(0..=2).contains(&slot) { return 1; }
    match crate::stdio::get(slot as usize) {
        crate::stdio::Stream::Default => 0,
        crate::stdio::Stream::Null => 1,
        crate::stdio::Stream::Pipe(_) => 2,
        crate::stdio::Stream::File(_) => 3,
    }
}

// The children of a C or C++ program. Errors are errno values.
fn launch_errno(e: crate::exec::Error) -> i32 {
    use crate::exec::Error::*;
    match e {
        Fs(w::FS_E_NOT_FOUND) => 2,         // ENOENT
        Pm(pm::PM_E_SIGNATURE) => 13,  // EACCES
        Fs(_) => 5,                         // EIO
        Bounds => 7,                        // E2BIG
        Invalid => 22,                      // EINVAL
        Busy => 11,                         // EAGAIN
        Resources { .. } => 12,             // ENOMEM
        Unsupported => 95,                  // ENOTSUP
        Pm(_) => 8,                         // ENOEXEC
        Transport => 5,
    }
}

unsafe fn rows<'a>(mut list: *const *const c_char) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    while !list.is_null() && !unsafe { *list }.is_null() {
        out.push(unsafe { CStr::from_ptr(*list) }.to_bytes());
        list = unsafe { list.add(1) };
    }
    out
}

/// Starts `image` in this program's directory. Its standard output and
/// errors go where this program's go; with `output` they go to a pipe
/// instead, whose reading end is stored there (`__nomad_rt_output_read`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_rt_spawn(
    image: *const c_char, argv: *const *const c_char, envp: *const *const c_char,
    output: *mut usize, pid: *mut u32,
) -> i32 {
    use crate::stdio::Stream;
    let Ok(name) = (unsafe { CStr::from_ptr(image) }).to_str() else { return 22 };
    let mut path = [0u8; PAGE];
    let Ok(len) = crate::process::absolute(name, &mut path) else { return 22 };
    // The manifest is the file's fork, or lies beside it.
    if len + 3 > PAGE { return 36; } // ENAMETOOLONG
    let mut beside = path;
    beside[len..len + 3].copy_from_slice(b".mf");
    let mut dir = [0u8; PAGE];
    let Ok(dir_len) = crate::process::cwd(&mut dir) else { return 22 };
    let (Ok(path), Ok(beside), Ok(dir)) = (
        core::str::from_utf8(&path[..len]), core::str::from_utf8(&beside[..len + 3]),
        core::str::from_utf8(&dir[..dir_len]),
    ) else { return 22 };
    let (args, env) = unsafe { (rows(argv), rows(envp)) };
    let mut reader = None;
    let (out, err) = if output.is_null() {
        (crate::stdio::get(1), crate::stdio::get(2))
    } else {
        let Ok((r, w)) = crate::pipe::pipe() else { return 12 };
        reader = Some(r);
        (Stream::Pipe(w.clone()), Stream::Pipe(w))
    };
    let streams = [crate::exec::Stdio::Null, out.spec(1), err.spec(2)];
    match crate::exec::spawn_with_stdio(path, Some(beside), &args, &env, dir, streams) {
        Ok(child) => {
            unsafe { pid.write(child) };
            if let Some(r) = reader { unsafe { output.write(Box::into_raw(Box::new(r)) as usize) }; }
            0
        }
        Err(e) => launch_errno(e),
    }
}

/// The next bytes a child wrote; 0: it, and all it started, has ended.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_rt_output_read(output: usize, buf: *mut u8, len: usize) -> isize {
    let pipe = unsafe { &*(output as *const crate::pipe::Pipe) };
    stdio_result(pipe.read(unsafe { core::slice::from_raw_parts_mut(buf, len) }), core::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_rt_output_close(output: usize) {
    drop(unsafe { Box::from_raw(output as *mut crate::pipe::Pipe) });
}

/// Waits for a child, or with `now` only looks: `*done` says whether it
/// has ended, `*code` how: its exit code, -1 (killed) or -2 (a fault).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __nomad_rt_wait(pid: u32, now: bool, done: *mut bool, code: *mut i32) -> i32 {
    let ended = if now { crate::exec::try_wait(pid) } else { crate::exec::wait(pid).map(Some) };
    match ended {
        Ok(word) => {
            let how = match word {
                None => 0,
                Some(w) if w & !pm::PM_DEATH_MASK == pm::PM_DEATH_EXIT => (w & 0xff) as i32,
                Some(w) if w & pm::PM_DEATH_KILL != 0 => -1,
                Some(_) => -2,
            };
            unsafe { done.write(word.is_some()); code.write(how) };
            0
        }
        Err(e) => launch_errno(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __nomad_rt_kill(pid: u32) -> i32 {
    crate::exec::kill(pid).map_or_else(launch_errno, |()| 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn __nomad_rt_pid() -> u32 { crate::exec::id() }
