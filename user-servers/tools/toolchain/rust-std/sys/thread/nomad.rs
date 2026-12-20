use crate::ffi::CStr;
use crate::io;
use crate::num::NonZeroUsize;
use crate::sync::Mutex;
use crate::thread::ThreadInit;
use crate::time::Duration;
use nomad_rt::thread::NativeThread;

pub const DEFAULT_MIN_STACK_SIZE: usize = 2 * 1024 * 1024;

// A detached handle remains here until the kernel acknowledges the exit.
// Sweep at runtime entry points; process teardown covers any remaining slots.
static DETACHED: Mutex<Vec<NativeThread>> = Mutex::new(Vec::new());

fn reap_detached() {
    let mut detached = DETACHED.lock().unwrap();
    let mut i = 0;
    while i < detached.len() {
        if detached[i].poll_exit() {
            unsafe { detached.swap_remove(i).reap() };
        } else {
            i += 1;
        }
    }
}

pub struct Thread(Option<NativeThread>);

core::arch::global_asm!(
    ".section .text.nomad_thread_start,\"ax\",@progbits",
    ".p2align 4",
    "nomad_thread_start:",
    "xor ebp, ebp",
    "and rsp, -16",
    "call {start}",
    "ud2",
    start = sym start,
);

unsafe extern "C" {
    fn nomad_thread_start();
}

unsafe extern "C" fn start(arg: usize) -> ! {
    let init = unsafe { Box::from_raw(crate::ptr::with_exposed_provenance_mut::<ThreadInit>(arg)) };
    init.init()();
    unsafe { crate::sys::thread_local::destructors::run() };
    crate::rt::thread_cleanup();
    nomad_rt::exit(0)
}

impl Thread {
    pub unsafe fn new(stack: usize, init: Box<ThreadInit>) -> io::Result<Self> {
        reap_detached();
        let arg = Box::into_raw(init);
        match unsafe {
            NativeThread::spawn(
                stack,
                nomad_thread_start as *const () as usize,
                arg.expose_provenance(),
            )
        } {
            Ok(thread) => Ok(Self(Some(thread))),
            Err(e) => {
                unsafe { drop(Box::from_raw(arg)) };
                Err(io::Error::from_raw_os_error(e as i32))
            }
        }
    }

    pub fn join(mut self) {
        let thread = self.0.take().unwrap();
        thread.wait_exit().expect("Nomad thread exit notification");
        unsafe { thread.reap() };
        reap_detached();
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        if let Some(thread) = self.0.take() {
            DETACHED.lock().unwrap().push(thread);
            reap_detached();
        }
    }
}

pub fn available_parallelism() -> io::Result<NonZeroUsize> {
    NonZeroUsize::new(nomad_rt::time::cpu_count()).ok_or(io::Error::UNKNOWN_THREAD_COUNT)
}

pub fn current_os_id() -> Option<u64> {
    let tp: u64;
    // Every Nomad TLS block stores its own thread pointer at fs:0.
    unsafe {
        core::arch::asm!("mov {}, fs:[0]", out(reg) tp, options(nostack, preserves_flags, readonly))
    };
    Some(tp)
}

pub fn set_name(_: &CStr) {}

pub fn yield_now() {
    reap_detached();
    let _ = nomad_rt::task::task_yield();
}

pub fn sleep(duration: Duration) {
    nomad_rt::thread::sleep(duration);
    reap_detached();
}
