//! Payload (`T`) integration tests: the generic-payload fork must preserve
//! every key-only guarantee while moving each payload out exactly once, on
//! the thread that wins the deletion CAS.

#![cfg(feature = "std")]

use klsm::bench_support::SimpleRng;
use klsm::{Handle, Klsm};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

#[test]
fn payload_exact_order_k0() {
    let q = Klsm::new(0);
    let mut h = Handle::new(&q);
    for i in (0..1000u64).rev() {
        h.insert_with(i, format!("item-{i}"));
    }
    for i in 0..1000u64 {
        let (k, v) = h.delete_min_with().expect("non-empty");
        assert_eq!(k, i);
        assert_eq!(v, format!("item-{i}"));
    }
    assert!(h.delete_min_with().is_none());
}

#[test]
fn payload_relaxed_multiset() {
    // k > 0: keys may come back relaxed, but each (key, payload) pair must
    // survive intact and exactly once.
    let q = Klsm::new(16);
    let mut h = Handle::new(&q);
    let mut rng = SimpleRng::new(7);
    let mut expected: BTreeMap<u64, u64> = BTreeMap::new(); // id -> key
    for id in 0..5000u64 {
        let key = rng.next_u64() % 100_000;
        h.insert_with(key, id);
        expected.insert(id, key);
    }
    let mut got: BTreeMap<u64, u64> = BTreeMap::new();
    while let Some((key, id)) = h.delete_min_with() {
        assert!(got.insert(id, key).is_none(), "payload {id} returned twice");
    }
    assert_eq!(got, expected, "payload/key pairing lost or corrupted");
}

#[test]
fn insert_item_lazy_delete_with_payload() {
    let q = Klsm::new(4);
    let mut h = Handle::new(&q);
    let it = h.insert_item_with(10, String::from("a"));
    h.insert_with(20, String::from("b"));
    assert!(it.take()); // logical deletion without extracting the payload
    assert!(it.is_taken());
    let (k, v) = h.delete_min_with().unwrap();
    assert_eq!((k, v.as_str()), (20, "b"));
    assert!(h.delete_min_with().is_none());
}

#[test]
fn mt_payload_no_loss_no_duplicates() {
    const T: usize = 4;
    const N: u64 = 10_000;
    let q = Arc::new(Klsm::new(64));
    let barrier = Arc::new(Barrier::new(T));
    let alive = Arc::new(AtomicUsize::new(T));
    let out: Vec<_> = (0..T)
        .map(|_| std::sync::Mutex::new(Vec::<(u64, String)>::new()))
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
                h.insert_with(base + i, format!("{t}:{i}"));
            }
            barrier.wait();
            // Decref-first drain protocol (see integration.rs).
            let mut decremented = false;
            loop {
                match h.delete_min_with() {
                    Some(pair) => outs[t].lock().unwrap().push(pair),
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
    let mut all: Vec<(u64, String)> = Vec::new();
    for o in outs.iter() {
        all.extend(o.lock().unwrap().drain(..));
    }
    // Final solo drain of Handle::drop leftovers.
    {
        let mut h = Handle::new(&q);
        let mut quiet = 0;
        loop {
            match h.delete_min_with() {
                Some(pair) => {
                    all.push(pair);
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
    assert_eq!(all.len() as u64, T as u64 * N, "payload loss/dup");
    // Every pair must match its own encoding: key = t*1e6 + i, value "t:i".
    let mut seen = std::collections::BTreeSet::new();
    for (key, value) in &all {
        let (t, i) = value.split_once(':').unwrap();
        let expect_key = t.parse::<u64>().unwrap() * 1_000_000 + i.parse::<u64>().unwrap();
        assert_eq!(*key, expect_key, "payload {value} came back with wrong key");
        assert!(seen.insert(key), "key {key} returned twice");
    }
}

struct CountDrop(Arc<AtomicUsize>);
impl Drop for CountDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn payloads_dropped_exactly_once() {
    let count = Arc::new(AtomicUsize::new(0));
    {
        let q = Klsm::new(8);
        let mut h = Handle::new(&q);
        for i in 0..5000u64 {
            h.insert_with(i, CountDrop(count.clone()));
        }
        let mut n = 0;
        while let Some((_, v)) = h.delete_min_with() {
            drop(v);
            n += 1;
        }
        assert_eq!(n, 5000);
    }
    assert_eq!(count.load(Ordering::Relaxed), 5000);
}

#[test]
fn undrained_payloads_dropped_on_queue_drop() {
    let count = Arc::new(AtomicUsize::new(0));
    {
        let q = Klsm::new(8);
        {
            let mut h = Handle::new(&q);
            for i in 0..1000u64 {
                h.insert_with(i, CountDrop(count.clone()));
            }
        }
        // Handle::drop published leftovers to shared; dropping the queue
        // must free them (and their payloads).
    }
    // EBR reclamation may lag while other tests hold pins; give epoch
    // advancement a budget before asserting.
    for _ in 0..10_000 {
        if count.load(Ordering::Relaxed) == 1000 {
            break;
        }
        let reg = klsm::ebr::Registration::new();
        drop(reg.participant().pin());
        std::thread::yield_now();
    }
    assert_eq!(count.load(Ordering::Relaxed), 1000, "payloads leaked");
}
