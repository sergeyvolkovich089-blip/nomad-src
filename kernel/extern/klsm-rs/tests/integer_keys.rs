//! Integer-key tests: the sealed `Key` trait must give every primitive
//! integer type the same guarantees the u64 baseline has — exact order at
//! k=0 (including negative keys), the rank bound under relaxation, and
//! loss-free multiset semantics across threads.
//!
//! `K::MAX` is the reserved empty sentinel, so tests avoid it as a key.

#![cfg(feature = "std")]

use klsm::bench_support::SimpleRng;
use klsm::{Handle, Klsm};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

macro_rules! exact_order_test {
    ($name:ident, $k:ty, $keys:expr) => {
        #[test]
        fn $name() {
            let q: Klsm<(), $k> = Klsm::new(0);
            let mut h = Handle::new(&q);
            let keys: Vec<$k> = $keys;
            for &k in keys.iter().rev() {
                h.insert(k);
            }
            let mut sorted = keys.clone();
            sorted.sort();
            for want in sorted {
                assert_eq!(h.delete_min(), Some(want));
            }
            assert_eq!(h.delete_min(), None);
        }
    };
}

exact_order_test!(i64_exact_order_k0, i64, vec![-5, 3, -100, 0, i64::MIN + 1, 42, -1]);
exact_order_test!(i32_exact_order_k0, i32, vec![7, -7, 1, 99, 0, -99]);
exact_order_test!(i8_exact_order_k0, i8, vec![-128, 126, 0, -1, 1]);
exact_order_test!(u32_exact_order_k0, u32, vec![7, 1, 99, 0, u32::MAX - 1]);
exact_order_test!(u128_exact_order_k0, u128, vec![1u128 << 100, 5, 0, (1u128 << 127) - 1]);
exact_order_test!(isize_exact_order_k0, isize, vec![-3, 0, 7, isize::MIN + 1]);
exact_order_test!(usize_exact_order_k0, usize, vec![3, 0, 7, usize::MAX - 1]);

#[test]
fn i64_rank_bound_k() {
    // Same rank-bound check as the u64 baseline, with negative keys.
    let k = 8usize;
    let q: Klsm<(), i64> = Klsm::new(k);
    let mut h = Handle::new(&q);
    let keys: Vec<i64> = (0..2000i64).map(|x| x * 3 - 3000).collect();
    for &key in keys.iter().rev() {
        h.insert(key);
    }
    let mut remaining: BTreeSet<i64> = keys.iter().copied().collect();
    while !remaining.is_empty() {
        let got = h.delete_min().expect("non-empty");
        let rank = remaining.iter().take(k + 1).position(|&x| x == got);
        assert!(rank.is_some(), "returned {got} with rank > {k}");
        remaining.remove(&got);
    }
}

#[test]
fn i32_relaxed_multiset_with_payload() {
    let q: Klsm<String, i32> = Klsm::new(8);
    let mut h = Handle::new(&q);
    let mut rng = SimpleRng::new(11);
    let mut expected: BTreeMap<String, i32> = BTreeMap::new();
    for id in 0..3000u64 {
        let key = (rng.next_u64() % 200_000) as i32 - 100_000;
        let payload = format!("p{id}");
        h.insert_with(key, payload.clone());
        expected.insert(payload, key);
    }
    let mut got: BTreeMap<String, i32> = BTreeMap::new();
    while let Some((key, payload)) = h.delete_min_with() {
        assert!(got.insert(payload, key).is_none(), "payload returned twice");
    }
    assert_eq!(got, expected, "key/payload pairing lost or corrupted");
}

#[test]
fn mt_i64_no_loss_no_duplicates() {
    const T: usize = 4;
    const N: i64 = 10_000;
    let q: Arc<Klsm<(), i64>> = Arc::new(Klsm::new(64));
    let barrier = Arc::new(Barrier::new(T));
    let alive = Arc::new(AtomicUsize::new(T));
    let out: Vec<_> = (0..T)
        .map(|_| std::sync::Mutex::new(Vec::<i64>::new()))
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
            // Negative and positive ranges, so spy comparisons cross zero.
            let base = (t as i64 - 2) * 1_000_000;
            for i in 0..N {
                h.insert(base + i);
            }
            barrier.wait();
            let mut decremented = false;
            loop {
                match h.delete_min() {
                    Some(k) => outs[t].lock().unwrap().push(k),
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
    let mut all: Vec<i64> = Vec::new();
    for o in outs.iter() {
        all.extend(o.lock().unwrap().drain(..));
    }
    {
        let mut h = Handle::new(&q);
        let mut quiet = 0;
        loop {
            match h.delete_min() {
                Some(k) => {
                    all.push(k);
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
    let mut expected: BTreeSet<i64> = BTreeSet::new();
    for t in 0..T {
        let base = (t as i64 - 2) * 1_000_000;
        for i in 0..N {
            expected.insert(base + i);
        }
    }
    let got: BTreeSet<i64> = all.iter().copied().collect();
    assert_eq!(all.len(), expected.len(), "loss/dup");
    assert_eq!(got, expected, "multiset mismatch");
}
