//! posix-demo — the boot binary that drives the WHOLE POSIX plane
//! end to end on the nomad target: the tranche's conveyed caps →
//! `posix_init` (the C surface's singleton) → the library's own
//! `open(O_CREAT)`/`write`/`lseek`/`dup`/`mkdir`/`readdir` battery,
//! the v10 process words (`fork`'s relay, the `WNOHANG` waitpid
//! poll), every verdict on the kernel log, the aggregate as the
//! exit code (the supervisor's cue). Built for x86_64-unknown-none
//! only (`required-features` keeps it out of host builds and tests).

#![no_std]
#![no_main]

use mimoza_libposix::c::{
    posix_birth_blob, posix_close, posix_dup, posix_errno, posix_fork, posix_getdents,
    posix_init, posix_init_full, posix_lseek, posix_nanosleep, posix_open, posix_read,
    posix_waitpid, posix_write,
};
use mimoza_libposix::stat::Timespec;
use mimoza_libposix::task::WNOHANG;
use mimoza_libposix::{O_CREAT, O_RDONLY, O_WRONLY, SEEK_SET};

/// The FS service's connect brand (the tranche's `ROLE_SERVICE` badge
/// — the crt-demo's own word).
const FS_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"fses") as u64;
/// The manager's connect brand (the process birthright's badge — the
/// process round's own word).
const PM_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"psrv") as u64;

/// The probe's VA belts (the crt-demo's own convention: the session
/// ring, then the scratch frame, then the zero-copy read window).
const RING_VA: usize = 0x0000_3F00_0000_0000;
const SCRATCH_VA: usize = 0x0000_3F10_0000_0000;
const WINDOW_VA: usize = 0x0000_3F20_0000_0000;

// The demo's heap: a static bump arena (the workspace's boot-bin
// discipline — srv-auth's own shape; the library itself allocates
// through the global allocator the HOST brings).
const HEAP_SIZE: usize = 256 * 1024;

struct Bump {
    offset: core::sync::atomic::AtomicUsize,
    arena: core::cell::UnsafeCell<[u8; HEAP_SIZE]>,
}

// SAFETY: the arena is accessed only through the atomic-offset bump.
unsafe impl core::marker::Sync for Bump {}

unsafe impl core::alloc::GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        unsafe {
            let arena = &mut *self.arena.get();
            let align = layout.align().max(1);
            let mut old = self.offset.load(core::sync::atomic::Ordering::Relaxed);
            loop {
                let aligned = (old + align - 1) & !(align - 1);
                let next = match aligned.checked_add(layout.size()) {
                    Some(next) if next <= arena.len() => next,
                    _ => return core::ptr::null_mut(),
                };
                match self.offset.compare_exchange_weak(
                    old,
                    next,
                    core::sync::atomic::Ordering::Relaxed,
                    core::sync::atomic::Ordering::Relaxed,
                ) {
                    Ok(_) => return arena.as_mut_ptr().add(aligned),
                    Err(v) => old = v,
                }
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: core::alloc::Layout) {}
}

#[global_allocator]
static HEAP: Bump = Bump {
    offset: core::sync::atomic::AtomicUsize::new(0),
    arena: core::cell::UnsafeCell::new([0u8; HEAP_SIZE]),
};

/// The pid word: the door's badge — the manager's own mint (the
/// process round's discipline); a plain tranche answers 1.
fn doorbadge(tranche: &nomad::tranche::Tranche<'_>) -> u64 {
    tranche.first(nomad::tranche::ROLE_DOORBELL).map_or(1, |e| e.badge)
}

/// Fail-fast (the workspace's discipline: nothing to unwind into).
#[cfg_attr(not(test), panic_handler)]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"posix-demo: panic");
    nomad::task::task_exit(8);
}

#[unsafe(no_mangle)]
extern "C" fn _start(arg0: usize, _arg1: usize) -> ! {
    nomad::log::log(b"posix-demo: up");
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START (the workspace's own entry contract).
    let page = unsafe { core::slice::from_raw_parts(arg0 as *const u8, 4096) };
    let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
        boot_fail(b"posix-demo: tranche incomplete");
    };
    let Some(fs_service) =
        tranche.all(nomad::tranche::ROLE_SERVICE).find(|e| e.badge == FS_SERVICE_BRAND)
    else {
        boot_fail(b"posix-demo: no fses service in tranche");
    };
    let Some(pool) = tranche.first(nomad::tranche::ROLE_POOL) else {
        boot_fail(b"posix-demo: no pool in tranche");
    };
    let Some(as_cap) = tranche.first(nomad::tranche::ROLE_SELF_AS) else {
        boot_fail(b"posix-demo: no self-AS in tranche");
    };
    // The process birthright (the process round's grant): the
    // manager's "psrv" service cap — absent in a plain tranche (the
    // spawn words refuse, the demo still runs). The pid word: the
    // doorbell badge (the discipline — getpid's own number). The
    // DOOR itself is the v13 word: the app's own front-door channel
    // (the tranche's `ROLE_DOORBELL`) — the cross-process signal
    // words land there, the poll points drain them.
    let pm_service = tranche
        .all(nomad::tranche::ROLE_SERVICE)
        .find(|e| e.badge == PM_SERVICE_BRAND)
        .map_or(0, |e| e.handle);
    let door = tranche.first(nomad::tranche::ROLE_DOORBELL).map_or(0, |e| e.handle);
    let pid = doorbadge(&tranche);

    // The library's birth: the C surface's own init (the singleton the
    // whole probe rides — the C world's own door, proven first) — the
    // FULL word when the pm door lives (the planes' VA budget covers
    // its two rings + the scratch page).
    if pm_service != 0 {
        if posix_init_full(
            fs_service.handle,
            0,
            0,
            pm_service,
            pool.handle,
            as_cap.handle,
            RING_VA as u64,
            SCRATCH_VA as u64,
            WINDOW_VA as u64,
            (WINDOW_VA + 0x1000) as u64,
            (WINDOW_VA + 0x20000) as u64,
            pid,
            core::ptr::null(),
            core::ptr::null(),
            0,
            0,
            door,
        ) != 0
        {
            boot_fail(b"posix-demo: posix_init refused");
        }
        // The birth blob's adoption (the process round's conveyor —
        // argv/envp/fd rows when the manager baked one; the fork
        // marker row strips at the seeding, arming the latch).
        let _ = posix_birth_blob(arg0 as u64);
    } else if posix_init(
        fs_service.handle,
        pool.handle,
        as_cap.handle,
        RING_VA as u64,
        SCRATCH_VA as u64,
        WINDOW_VA as u64,
    ) != 0
    {
        boot_fail(b"posix-demo: posix_init refused");
    }
    nomad::log::log(b"posix-demo: posix_init ok");

    // The probe: one aggregate code, every step's verdict on the log.
    let mut bad = 0;
    let path = b"/posix-demo.txt\0";

    // open(O_CREAT|O_RDWR) → write → close.
    let fd = posix_open(path.as_ptr(), O_WRONLY | O_CREAT);
    if fd < 0 {
        bad += 1;
        log_word(b"open refused, errno ", posix_errno() as u64);
    } else {
        let payload = b"posix on nomad\n";
        let n = posix_write(fd, payload.as_ptr(), payload.len());
        if n != payload.len() as isize {
            bad += 1;
            log_word(b"write refused, errno ", posix_errno() as u64);
        }
        if posix_close(fd) != 0 {
            bad += 1;
        }
    }

    // Reopen read-only: seek + read + EOF + dup's shared cursor.
    let fd = posix_open(path.as_ptr(), O_RDONLY);
    if fd < 0 {
        bad += 1;
    } else {
        if posix_lseek(fd, 6, 0) < 0 {
            bad += 1;
        }
        let mut buf = [0u8; 9];
        let n = posix_read(fd, buf.as_mut_ptr(), buf.len());
        if n != 9 || &buf != b"on nomad\n" {
            bad += 1;
            log_word(b"read verdict ", n as u64);
        }
        // dup: the same description, the shared cursor (9 bytes in).
        let fd2 = posix_dup(fd);
        if fd2 < 0 {
            bad += 1;
        } else {
            let n = posix_read(fd2, buf.as_mut_ptr(), buf.len());
            if n != 0 {
                bad += 1;
            }
            if posix_close(fd2) != 0 {
                bad += 1;
            }
        }
        // A seek back to the head, a reread through the original fd.
        let _ = posix_lseek(fd, 0, SEEK_SET);
        let n = posix_read(fd, buf.as_mut_ptr(), 6);
        if n != 6 || &buf[..6] != b"posix " {
            bad += 1;
        }
        if posix_close(fd) != 0 {
            bad += 1;
        }
    }

    // The stdio plane: write(1, …) rides the kernel log.
    let line = b"posix-demo: stdout line\n";
    let n = posix_write(1, line.as_ptr(), line.len());
    if n != line.len() as isize {
        bad += 1;
    }

    // The listing plane: a getdents-shaped batch over the root.
    let fd = posix_open(b"/\0".as_ptr(), O_RDONLY);
    if fd < 0 {
        bad += 1;
    } else {
        let mut names = 0;
        loop {
            let mut buf = [0u8; 512];
            let n = posix_getdents(fd, buf.as_mut_ptr(), buf.len());
            if n < 0 {
                bad += 1;
                break;
            }
            if n == 0 {
                break;
            }
            names += 1;
        }
        log_word(b"root listed, batches ", names as u64);
        let _ = posix_close(fd);
    }

    // The process plane (v10): the fork relay's honest word — the
    // pid IS the capability-slot index once the spawner server grows
    // the pid reply word (the task module's SERVER GAP list); today
    // the relay refuses ENOSYS and the probe logs the refusal, never
    // a silent success. A fork-child (the marker baked into its
    // birth) would take the `pid == 0` branch — the restart model.
    // The v13 words: the child parks in `nanosleep` (the futex-deadline
    // kernel park), the parent's BLOCKING `waitpid` parks on its own
    // wake handle (the manager's death watch wakes it — the B
    // round's own word).
    let pid = posix_fork();
    if pid == 0 {
        nomad::log::log(b"posix-demo: fork child word");
        // The park word: 20 ms in the kernel (the futex deadline), the
        // distinct exit word 7 for the parent's wait.
        let req = Timespec { tv_sec: 0, tv_nsec: 20_000_000 };
        posix_nanosleep(&req, core::ptr::null_mut());
        nomad::log::log(b"posix-demo: child slept, exiting 7");
        nomad::task::task_exit(7);
    } else if pid < 0 {
        log_word(b"fork refused, errno ", posix_errno() as u64);
    } else {
        log_word(b"fork answered pid ", pid as u64);
        // The BLOCKING wait — the B round's parked word (a real kernel
        // park on the process's own wake handle; the manager's death
        // watch wakes it with the dead pid's badge).
        let mut status = 0i32;
        let w = posix_waitpid(pid, &mut status, 0);
        if w == pid {
            log_word(b"parked wait reaped, status ", status as u64);
        } else if w == 0 {
            nomad::log::log(b"posix-demo: no zombie yet");
        } else if w < 0 {
            log_word(b"waitpid refused, errno ", posix_errno() as u64);
        }
        let _ = WNOHANG; // the poll word stays the spawner's fallback
    }

    if bad == 0 {
        nomad::log::log(b"posix-demo: ok, exiting 0\n");
        nomad::task::task_exit(0);
    }
    log_word(b"posix-demo: bad steps ", bad as u64);
    nomad::task::task_exit(0x10 + bad as usize);
}

/// The boot refusal (the log word + the exit cue).
fn boot_fail(msg: &[u8]) -> ! {
    nomad::log::log(msg);
    nomad::task::task_exit(4);
}

/// One log line: fixed text + one decimal word (the log ring's own
/// 31-byte budget).
fn log_word(text: &[u8], v: u64) {
    let mut buf = [0u8; 31];
    let mut len = 0;
    for &b in text {
        if len == buf.len() {
            break;
        }
        buf[len] = b;
        len += 1;
    }
    let mut digits = [0u8; 20];
    let mut dlen = 0;
    let mut rest = v;
    loop {
        digits[dlen] = b'0' + (rest % 10) as u8;
        dlen += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    while dlen > 0 && len < buf.len() {
        dlen -= 1;
        buf[len] = digits[dlen];
        len += 1;
    }
    nomad::log::log(&buf[..len]);
}
