//! The servers' log — a per-process ring, echoed to the kernel.
//!
//! # SYS_LOG (PORT.md gap №1, closed)
//!
//! The old kernel had `SYS_LOG`: up to 32 bytes per invocation,
//! register-only, echoed into the kernel's own boot log. Nomad has it
//! back on the same shape — number 60, four register words, no user
//! pointer dereferenced — and the kernel echoes the line into its own
//! serial boot log.
//!
//! # What this module does
//!
//! Every `mimoza_log` call site in the servers becomes a
//! [`log`]`(`[`LINE`]`)` call: the line is stamped into a fixed
//! per-process ring (4096 bytes, lock-free single-writer — every
//! Mimoza server is single-threaded by construction) and echoed through
//! the syscall on the target. The ring stays: [`snapshot`] replays the
//! last lines in order for the keeper's crash report, and the host tests
//! read it directly — off-target the echo is compiled out (see
//! [`flush`]), so a host build never traps into the host kernel.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

/// One log line's capacity (bytes, without the header word).
pub const LINE: usize = 32;
/// How many lines the ring holds.
pub const LINES: usize = 128;
/// The ring storage: `LINES` records of `[len u8; LINE]`-shaped slots
/// with a monotonic write counter.
struct Ring {
    next: AtomicUsize,
    slots: UnsafeCell<[[u8; LINE]; LINES]>,
}

// SAFETY: every writer claims its own slot with `fetch_add` on `next`
// (threads of one process — srv-dev's spawn worker logs beside its loop
// since 2026-12-08 — write different slots); two writers meet only after
// the ring wraps 128 lines within one write, and then a line is garbled,
// nothing else. Readers (`snapshot`) are host tests.
unsafe impl Sync for Ring {}

static RING: Ring = Ring {
    next: AtomicUsize::new(0),
    slots: UnsafeCell::new([[0; LINE]; LINES]),
};

/// The writer's view (single-writer discipline, see the Sync note).
fn slots_mut() -> &'static mut [[u8; LINE]; LINES] {
    // SAFETY: the only mutator is the process's single thread.
    unsafe { &mut *RING.slots.get() }
}

/// Stamps one line into the ring (truncated at [`LINE`] bytes) and
/// echoes it to the kernel's boot log ([`flush`]).
pub fn log(line: &[u8]) {
    let idx = RING.next.fetch_add(1, Ordering::Relaxed) & (LINES - 1);
    // The prefix length byte eats one byte of every slot.
    let n = line.len().min(LINE - 1);
    let slots = slots_mut();
    // The length rides in a prefix byte (0 = empty slot).
    slots[idx][0] = n as u8;
    slots[idx][1..1 + n].copy_from_slice(&line[..n]);
    flush(&line[..n]);
}

/// `SYS_LOG`: the line in four register words (little-endian, NUL ends
/// it) — no pointer is handed to the kernel at all.
///
/// TARGET ONLY. On a host build the stub would enter the HOST kernel
/// carrying our number, and 60 is Linux's `exit` — the flush is compiled
/// out and the ring stays the whole word (the tests read [`snapshot`]).
#[cfg(any(target_os = "none", target_os = "nomad"))]
fn flush(line: &[u8]) {
    let mut packed = [0u8; 32];
    let n = line.len().min(packed.len());
    packed[..n].copy_from_slice(&line[..n]);
    let mut words = [0usize; 4];
    for i in 0..4 {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&packed[i * 8..i * 8 + 8]);
        words[i] = usize::from_le_bytes(chunk);
    }
    let _ = crate::syscall::syscall4(
        crate::abi::SYS_LOG,
        words[0],
        words[1],
        words[2],
        words[3],
    );
}

/// The host twin: the ring is the record, nothing traps.
#[cfg(not(any(target_os = "none", target_os = "nomad")))]
fn flush(_line: &[u8]) {}

/// Stamps a line built from up to four little-endian words (the old
/// `SYS_LOG` r1..r4 shape — call sites that already packed words keep
/// their packing).
pub fn log_words(w: &[u64]) {
    let mut buf = [0u8; LINE];
    let mut n = 0;
    for word in w {
        if n + 8 > LINE {
            break;
        }
        buf[n..n + 8].copy_from_slice(&word.to_le_bytes());
        n += 8;
    }
    log(&buf[..n]);
}

/// Copies the last `out.len()` lines (oldest first) into `out`,
/// returning how many were filled. Empty tail slots read as
/// zero-length.
pub fn snapshot(out: &mut [[u8; LINE]; LINES]) -> usize {
    let slots = slots_mut();
    let written = RING.next.load(Ordering::Acquire);
    let start = written.saturating_sub(LINES);
    let mut filled = 0;
    for (i, slot) in out.iter_mut().enumerate() {
        let idx = (start + i) & (LINES - 1);
        let len = slots[idx][0] as usize;
        if len == 0 {
            break;
        }
        slot[0] = len as u8;
        slot[1..1 + len].copy_from_slice(&slots[idx][1..1 + len]);
        filled += 1;
    }
    filled
}

/// How many lines were ever stamped (diagnostics).
pub fn stamped() -> usize {
    RING.next.load(Ordering::Relaxed)
}

/// Resets the ring (test-only discipline: the tests are the ring's
/// second writer).
pub fn reset() {
    RING.next.store(0, Ordering::Relaxed);
    for slot in slots_mut().iter_mut() {
        *slot = [0; LINE];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// The ring is one per binary and the harness runs the tests in
    /// parallel — the ring's writers serialize here.
    static RING_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn lines_roundtrip_in_order() {
        let _ring = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        log(b"srv-fs: boot");
        log(b"srv-fs: constfs 3 modules");
        let mut out = [[0u8; LINE]; LINES];
        let n = snapshot(&mut out);
        assert_eq!(n, 2);
        assert_eq!(&out[0][1..1 + out[0][0] as usize], b"srv-fs: boot");
        assert_eq!(
            &out[1][1..1 + out[1][0] as usize],
            b"srv-fs: constfs 3 modules"
        );
    }

    #[test]
    fn truncation_and_wraparound() {
        let _ring = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        let long = [b'x'; LINE + 20];
        log(&long);
        let mut out = [[0u8; LINE]; LINES];
        assert_eq!(snapshot(&mut out), 1);
        assert_eq!(out[0][0] as usize, LINE - 1);
        // Wrap: more lines than the ring holds; the snapshot keeps the
        // newest LINES.
        for i in 0..LINES + 5 {
            let mut line = [0u8; LINE];
            let text = format!("line-{i}").into_bytes();
            line[..text.len()].copy_from_slice(&text);
            log(&line[..text.len()]);
        }
        let mut out2 = [[0u8; LINE]; LINES];
        assert_eq!(snapshot(&mut out2), LINES);
        // The oldest surviving line is line-5.
        let first_len = out2[0][0] as usize;
        assert_eq!(&out2[0][1..1 + first_len], b"line-5");
    }

    #[test]
    fn words_shape_matches_the_old_syslog() {
        let _ring = RING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        log_words(&[0x6162_6364_6566_6768, 0x2020_6f6c_6c65_68]);
        let mut out = [[0u8; LINE]; LINES];
        assert_eq!(snapshot(&mut out), 1);
        assert_eq!(out[0][0], 16);
        assert_eq!(&out[0][1..9], &0x6162_6364_6566_6768u64.to_le_bytes());
    }
}
