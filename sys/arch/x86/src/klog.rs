//! The kernel's log ring: everything that goes to the serial port also
//! lands here, so a machine without a serial cable still has its log.
//!
//! One physically contiguous range, seeded as a boot cap (`BOOT_CAP_LOG`)
//! that the log server maps read-only. Page 0 is the header, the data
//! follows from page 1:
//!
//! ```text
//! 0   u64  magic "NOMADLOG"
//! 8   u64  data capacity in bytes
//! 16  u64  head — bytes ever reserved (monotonic; position = head % cap)
//! ```
//!
//! Writers reserve with one `fetch_add` and copy; a reader that sees the
//! head ahead of the bytes meets zeros and tries again later. Before the
//! ring exists the bytes go to a small static buffer that [`attach`]
//! copies in first.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub const MAGIC: u64 = u64::from_le_bytes(*b"NOMADLOG");
pub const HEADER_BYTES: usize = 4096;
const EARLY_BYTES: usize = 32 * 1024;

struct Early(UnsafeCell<[u8; EARLY_BYTES]>);
// SAFETY: written by the boot CPU only, before `attach`; each byte is
// claimed through `EARLY_LEN`.
unsafe impl Sync for Early {}

static EARLY: Early = Early(UnsafeCell::new([0; EARLY_BYTES]));
static EARLY_LEN: AtomicUsize = AtomicUsize::new(0);
/// The ring's base (HHDM pointer); 0 before [`attach`].
static RING: AtomicUsize = AtomicUsize::new(0);
static CAP: AtomicUsize = AtomicUsize::new(0);

/// Appends bytes to the log. Safe from any context (no lock).
pub fn push(bytes: &[u8]) {
    let base = RING.load(Ordering::Acquire);
    if base == 0 {
        let at = EARLY_LEN.fetch_add(bytes.len(), Ordering::Relaxed);
        for (i, b) in bytes.iter().enumerate() {
            if at + i >= EARLY_BYTES {
                break;
            }
            // SAFETY: the index is inside the buffer and claimed above.
            unsafe { (EARLY.0.get() as *mut u8).add(at + i).write_volatile(*b) };
        }
        return;
    }
    put(base, bytes);
}

fn put(base: usize, bytes: &[u8]) {
    let cap = CAP.load(Ordering::Relaxed);
    // SAFETY: `base` is the attached ring: header, then `cap` data bytes.
    let head = unsafe { &*((base + 16) as *const AtomicU64) };
    let at = head.fetch_add(bytes.len() as u64, Ordering::AcqRel) as usize;
    let data = (base + HEADER_BYTES) as *mut u8;
    for (i, b) in bytes.iter().enumerate() {
        // SAFETY: `(at + i) % cap` is inside the data area.
        unsafe { data.add((at + i) % cap).write_volatile(*b) };
    }
}

/// The bytes logged before the ring exists (boot CPU, while it is the
/// only one running).
pub fn early_text() -> &'static [u8] {
    let n = EARLY_LEN.load(Ordering::Relaxed).min(EARLY_BYTES);
    // SAFETY: the early buffer is written by the boot CPU only, which is
    // the caller; the first `n` bytes are initialised.
    unsafe { core::slice::from_raw_parts(EARLY.0.get() as *const u8, n) }
}

/// Makes `pages` zeroed pages at `base` the ring and moves the early
/// bytes in. Boot CPU, before the other CPUs run.
///
/// # Safety
/// `base` is a mapped, zeroed, page-aligned range of `pages` pages that
/// lives forever.
pub unsafe fn attach(base: usize, pages: usize) {
    let cap = (pages - 1) * 4096;
    // SAFETY: per the contract.
    unsafe {
        (base as *mut u64).write(MAGIC);
        ((base + 8) as *mut u64).write(cap as u64);
    }
    CAP.store(cap, Ordering::Relaxed);
    let early = EARLY_LEN.load(Ordering::Relaxed).min(EARLY_BYTES);
    // SAFETY: the early buffer is quiet (single CPU).
    let bytes = unsafe { core::slice::from_raw_parts(EARLY.0.get() as *const u8, early) };
    put(base, bytes);
    RING.store(base, Ordering::Release);
}
