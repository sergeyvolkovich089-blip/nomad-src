//! Targeted reproductions of the soundness issues found by the audit
//! (run under Miri).  All three must pass cleanly after the fixes:
//!
//! 1. `empty_delete_min_self_spy` — a single-threaded delete_min on an
//!    empty queue used to hit the self-spy aliasing UB (D-3);
//! 2. `drop_race_uaf` — a concurrently running delete_min (spy phase)
//!    used to hold a victim pointer across the victim handle's drop; the
//!    DistLsm box was freed without EBR protection while the spy
//!    dereferenced it (D-2), and the registration race (D-1) fired here
//!    as well.

use klsm::{Handle, Klsm};

#[test]
fn empty_delete_min_self_spy() {
    let q: Klsm = Klsm::new(4);
    let mut h = Handle::new(&q);
    // Queue is empty: delete_min must go through the spy phase.
    assert!(h.delete_min().is_none());
    // Second call, this time with keys already drained (same path).
    assert!(h.delete_min().is_none());
}

#[test]
fn drop_race_uaf() {
    let q = std::sync::Arc::new(Klsm::new(64));
    for round in 0..40u64 {
        // Pre-create BOTH handles while nothing else runs.
        let q2 = q.clone();
        let mut producer = Handle::new(&q2);
        let q3 = q.clone();
        let consumer = std::thread::spawn(move || {
            let mut h = Handle::new(&q3);
            // Spin in the empty-queue path (spy phase) for a while.
            for _ in 0..200 {
                let _ = h.delete_min();
            }
        });
        // Producer: put one key in, take it out, then drop the handle while
        // the consumer is concurrently spying.
        producer.insert(round);
        let _ = producer.delete_min();
        drop(producer);
        consumer.join().unwrap();
    }
}
