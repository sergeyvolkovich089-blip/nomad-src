// Micro-benchmark: time insert-only and delete-only phases separately to
// localize the bottleneck.
use klsm::bench_support::SimpleRng;
use klsm::{Handle, Klsm};
use std::time::Instant;

fn main() {
    let n: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(100_000);
    let k: usize = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(256);
    let q = Klsm::new(k);
    let mut h = Handle::new(&q);
    let mut rng = SimpleRng::new(7);
    let mut keys: Vec<u64> = (0..n).collect();
    for i in (1..keys.len()).rev() {
        let j = rng.below((i + 1) as u64) as usize;
        keys.swap(i, j);
    }
    // Phase 1: insert only.
    let t0 = Instant::now();
    for &key in &keys {
        h.insert(key);
    }
    let t_ins = t0.elapsed();
    println!("insert {n} keys: {:.3}s ({:.0} ops/s)", t_ins.as_secs_f64(), n as f64 / t_ins.as_secs_f64());
    // Phase 2: delete only.
    let t1 = Instant::now();
    let mut cnt = 0u64;
    while h.delete_min().is_some() {
        cnt += 1;
    }
    let t_del = t1.elapsed();
    println!("delete {cnt} keys: {:.3}s ({:.0} ops/s)", t_del.as_secs_f64(), cnt as f64 / t_del.as_secs_f64());
    // Phase 3: interleaved small working set (the throughput-bench regime).
    let t2 = Instant::now();
    let m = 50_000u64;
    for i in 0..m {
        h.insert(1_000_000 + i);
        h.delete_min();
    }
    let t_mix = t2.elapsed();
    println!("mixed {m} pairs: {:.3}s ({:.0} ops/s)", t_mix.as_secs_f64(), (2 * m) as f64 / t_mix.as_secs_f64());
}
