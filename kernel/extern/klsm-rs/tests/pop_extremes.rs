//! pop_front / pop_tail (relaxed delete-min / delete-max) integration
//! tests: exact extremes at k = 0, payload integrity, multiset preservation
//! under relaxation, and no loss / no duplicates under concurrency.

#![cfg(feature = "std")]

use klsm::{Handle, Klsm};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

#[test]
fn pop_extremes_exact_k0() {
    let q = Klsm::new(0);
    let mut h = Handle::new(&q);
    for key in [5u64, 1, 9, 3, 7] {
        h.insert(key);
    }
    assert_eq!(h.pop_tail(), Some(9));
    assert_eq!(h.pop_front(), Some(1));
    assert_eq!(h.pop_tail(), Some(7));
    assert_eq!(h.pop_front(), Some(3));
    assert_eq!(h.pop_tail(), Some(5));
    assert_eq!(h.pop_front(), None);
    assert_eq!(h.pop_tail(), None);
}

#[test]
fn pop_extremes_with_payload() {
    let q: Klsm<&str, u64> = Klsm::new(0);
    let mut h = Handle::new(&q);
    h.insert_with(1, "a");
    h.insert_with(3, "c");
    h.insert_with(2, "b");
    assert_eq!(h.pop_tail_with(), Some((3, "c")));
    assert_eq!(h.pop_front_with(), Some((1, "a")));
    assert_eq!(h.pop_tail_with(), Some((2, "b")));
    assert_eq!(h.pop_tail_with(), None);
    assert_eq!(h.pop_front_with(), None);
}

#[test]
fn pop_tail_relaxed_multiset() {
    // k > 0: keys may come back relaxed, but each key exactly once.
    let q = Klsm::new(16);
    let mut h = Handle::new(&q);
    let mut expected: Vec<u64> = (0..5000u64).map(|i| (i * 7919) % 100_000).collect();
    for &key in &expected {
        h.insert(key);
    }
    let mut got = Vec::new();
    while let Some(key) = h.pop_tail() {
        got.push(key);
    }
    got.sort_unstable();
    expected.sort_unstable();
    assert_eq!(got, expected, "key loss/dup");
}

#[test]
fn pop_tail_large_shared_exact_k0() {
    // Force overflow into the shared k-LSM and drain it from the max end.
    // k = 0: max_level 1 still overflows, and the draw is the exact max.
    let q = Klsm::new(0);
    let mut h = Handle::new(&q);
    for i in 0..1000u64 {
        h.insert(i);
    }
    for i in (0..1000u64).rev() {
        assert_eq!(h.pop_tail(), Some(i), "expected exact max {i}");
    }
    assert_eq!(h.pop_tail(), None);
}

#[test]
fn mt_mixed_pops_no_loss_no_duplicates() {
    const T: usize = 4;
    const N: u64 = 5_000;
    let q = Arc::new(Klsm::new(64));
    let barrier = Arc::new(Barrier::new(T));
    let alive = Arc::new(AtomicUsize::new(T));
    let out: Vec<_> = (0..T)
        .map(|_| std::sync::Mutex::new(Vec::<u64>::new()))
        .collect();
    let outs = Arc::new(out);
    let mut handles = Vec::new();
    for t in 0..T {
        let q = q.clone();
        let barrier = barrier.clone();
        let alive = alive.clone();
        let outs = outs.clone();
        handles.push(std::thread::spawn(move || {
            let mut h = Handle::new(&q);
            let base = (t as u64) * 1_000_000;
            for i in 0..N {
                h.insert(base + i);
            }
            barrier.wait();
            // Decref-first drain protocol (see integration.rs), alternating
            // ends to exercise both paths under contention.
            let mut decremented = false;
            let mut i = 0u64;
            loop {
                let popped = if i % 2 == 0 { h.pop_front() } else { h.pop_tail() };
                i += 1;
                match popped {
                    Some(key) => outs[t].lock().unwrap().push(key),
                    None => {
                        if !decremented {
                            decremented = true;
                            alive.fetch_sub(1, Ordering::AcqRel);
                        }
                        if alive.load(Ordering::Acquire) == 0 {
                            break;
                        }
                        std::thread::yield_now();
                    }
                }
            }
            drop(h);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let mut all: Vec<u64> = Vec::new();
    for o in outs.iter() {
        all.extend(o.lock().unwrap().drain(..));
    }
    // Final solo drain of Handle::drop leftovers, from the max end.
    {
        let mut h = Handle::new(&q);
        let mut quiet = 0;
        loop {
            match h.pop_tail() {
                Some(key) => {
                    all.push(key);
                    quiet = 0;
                }
                None => {
                    quiet += 1;
                    if quiet >= 16 {
                        break;
                    }
                    std::thread::yield_now();
                }
            }
        }
    }
    all.sort_unstable();
    let expected: Vec<u64> = (0..T as u64)
        .flat_map(|t| (0..N).map(move |i| t * 1_000_000 + i))
        .collect();
    assert_eq!(all, expected, "key loss/dup");
}
