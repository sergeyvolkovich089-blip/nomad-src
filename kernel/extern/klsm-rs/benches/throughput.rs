//! Throughput benchmark, mirroring the paper's §6 setup: a 50-50 mix of
//! inserts and delete-mins against a prefilled queue, run for a fixed
//! duration; reports ops/thread/s (constant ⇒ linear speedup).
//!
//! Usage:
//!   cargo run --release --bench throughput -- --threads 1,2,4 --k 256 \
//!       --prefill 1000000 --seconds 3

use klsm::bench_support::SimpleRng;
use klsm::{Handle, Klsm};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

struct Args {
    threads: Vec<usize>,
    k: usize,
    prefill: u64,
    seconds: f64,
}

fn parse_args() -> Args {
    let mut a = Args {
        threads: vec![1, 2, 4],
        k: 256,
        prefill: 1_000_000,
        seconds: 3.0,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--threads" => {
                if let Some(v) = it.next() {
                    a.threads = v.split(',').filter_map(|s| s.parse().ok()).collect();
                }
            }
            "--k" => {
                if let Some(v) = it.next() {
                    a.k = v.parse().unwrap_or(a.k);
                }
            }
            "--prefill" => {
                if let Some(v) = it.next() {
                    a.prefill = v.parse().unwrap_or(a.prefill);
                }
            }
            "--seconds" => {
                if let Some(v) = it.next() {
                    a.seconds = v.parse().unwrap_or(a.seconds);
                }
            }
            _ => {}
        }
    }
    a
}

fn run_throughput(threads: usize, k: usize, prefill: u64, seconds: f64) -> (u64, u64) {
    let q = Arc::new(Klsm::new(k));
    let barrier = Arc::new(Barrier::new(threads + 1));
    let deadline = Arc::new(AtomicU64::new(0));
    let inserts = Arc::new(AtomicU64::new(0));
    let deletes = Arc::new(AtomicU64::new(0));

    // Prefill with one handle, in shuffled order.
    {
        let mut h = Handle::new(&q);
        let mut rng = SimpleRng::new(123);
        let mut keys: Vec<u64> = (0..prefill).collect();
        for i in (1..keys.len()).rev() {
            let j = rng.below((i + 1) as u64) as usize;
            keys.swap(i, j);
        }
        for key in keys {
            h.insert(key);
        }
    }

    let mut kids = Vec::new();
    for t in 0..threads {
        let q = q.clone();
        let barrier = barrier.clone();
        let deadline = deadline.clone();
        let inserts = inserts.clone();
        let deletes = deletes.clone();
        kids.push(std::thread::spawn(move || {
            let mut h = Handle::new(&q);
            let mut rng = SimpleRng::new(0x1234_5678 + t as u64);
            let mut ins = 0u64;
            let mut del = 0u64;
            let mut next_key = prefill + (t as u64) * 1_000_000_000;
            barrier.wait();
            loop {
                // 50-50 mix.
                h.insert(next_key);
                next_key += 1;
                ins += 1;
                if h.delete_min().is_some() {
                    del += 1;
                }
                if (ins & 0xff) == 0 && deadline.load(Ordering::Relaxed) == 1 {
                    break;
                }
                // Randomize the insert order a bit so blocks interleave.
                if rng.below(8) == 0 {
                    std::thread::yield_now();
                }
            }
            inserts.fetch_add(ins, Ordering::Relaxed);
            deletes.fetch_add(del, Ordering::Relaxed);
        }));
    }
    barrier.wait();
    std::thread::sleep(Duration::from_secs_f64(seconds));
    deadline.store(1, Ordering::Relaxed);
    for kid in kids {
        kid.join().unwrap();
    }
    (inserts.load(Ordering::Relaxed), deletes.load(Ordering::Relaxed))
}

fn main() {
    let args = parse_args();
    println!(
        "== k-LSM throughput benchmark (50-50 mix, k={}, prefill {}) ==",
        args.k, args.prefill
    );
    println!(
        "{:>8} {:>14} {:>14} {:>16} {:>10}",
        "threads", "ins/s", "del/s", "ops/s", "ops/thr/s"
    );
    for &t in &args.threads {
        let start = Instant::now();
        let (ins, del) = run_throughput(t, args.k, args.prefill, args.seconds);
        let secs = start.elapsed().as_secs_f64();
        println!(
            "{:>8} {:>14.3e} {:>14.3e} {:>16.3e} {:>10.3e}",
            t,
            ins as f64 / secs,
            del as f64 / secs,
            (ins + del) as f64 / secs,
            (ins + del) as f64 / secs / t as f64
        );
    }
}
