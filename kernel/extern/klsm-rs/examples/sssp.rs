//! Parallel single-source shortest paths with the k-LSM priority queue
//! (paper §6, "SSSP"): label-correcting Dijkstra.  Keys encode
//! (dist, node) so the relaxed min still relaxes the most promising label
//! first; lazy deletion skips stale labels.
//!
//! Usage:
//!   cargo run --release --example sssp -- [nodes] [threads] [k]
//! Defaults: 20000 nodes, 4 threads, k=64.

use klsm::bench_support::SimpleRng;
use klsm::{Handle, Klsm};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;

struct Graph {
    #[allow(dead_code)]
    nodes: usize,
    offsets: Vec<usize>,
    targets: Vec<usize>,
    weights: Vec<u64>,
}

/// Erdős–Rényi random graph, weights in [1, 1e8] (paper §6 setup).
fn erdos_renyi(n: usize, p: f64, seed: u64) -> Graph {
    let mut rng = SimpleRng::new(seed);
    let mut offsets = Vec::with_capacity(n + 1);
    let mut targets = Vec::new();
    let mut weights = Vec::new();
    let mut push = 0usize;
    for _u in 0..n {
        offsets.push(push);
        // Rejection-free: expected degree = p·(n−1); sample per candidate.
        for v in 0..n {
            if v != _u && (rng.below(1_000_000) as f64 / 1_000_000.0) < p {
                targets.push(v);
                weights.push(1 + rng.below(100_000_000));
                push += 1;
            }
        }
    }
    offsets.push(push);
    Graph {
        nodes: n,
        offsets,
        targets,
        weights,
    }
}

fn main() {
    let nodes: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);
    let threads: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    let k: usize = std::env::args().nth(3).and_then(|s| s.parse().ok()).unwrap_or(64);

    println!("Building Erdős–Rényi graph: {nodes} nodes, p=8/n …");
    let g = Arc::new(erdos_renyi(nodes, 8.0 / nodes as f64, 42));
    println!("  {} edges", g.offsets[nodes]);

    let dist: Vec<_> = (0..nodes).map(|_| AtomicU64::new(u64::MAX)).collect();
    let dist = Arc::new(dist);
    let q = Arc::new(Klsm::new(k));
    let n = nodes as u64;

    // Seed with the source (node 0, distance 0): key = dist * n + node.
    {
        let mut h = Handle::new(&q);
        h.insert(0);
    }

    // Termination: threads keep draining while ANY of them is still active
    // (same liveness protocol as the MT tests — an idle thread's Handle
    // keeps spying until the whole queue is globally empty).
    let alive = Arc::new(AtomicUsize::new(threads));
    let barrier = Arc::new(Barrier::new(threads));
    let relaxed = Arc::new(AtomicU64::new(0));
    let total_pops = Arc::new(AtomicU64::new(0));

    let start = Instant::now();
    let mut kids = Vec::new();
    for _t in 0..threads {
        let q = q.clone();
        let dist = dist.clone();
        let alive = alive.clone();
        let barrier = barrier.clone();
        let g = g.clone();
        let relaxed = relaxed.clone();
        let total_pops = total_pops.clone();
        kids.push(std::thread::spawn(move || {
            let mut h = Handle::new(&q);
            barrier.wait();
            let mut decremented = false;
            loop {
                match h.delete_min() {
                    Some(key) => {
                        total_pops.fetch_add(1, Ordering::Relaxed);
                        let d = key / n;
                        let u = (key % n) as usize;
                        // Rank check (paper: rank ≤ k+1 among live labels).
                        if let Some(best) = {
                            let b = dist[u].load(Ordering::Acquire);
                            if b == u64::MAX { None } else { Some(b) }
                        } {
                            // Count how far above the current best label we
                            // popped this node (0 = exact, >0 = relaxed).
                            if d > best {
                                relaxed.fetch_add(d - best, Ordering::Relaxed);
                            }
                        }
                        // Lazy deletion: skip stale labels.  If this label
                        // is BETTER than the stored one (possible when a
                        // short label was inserted after a long one won the
                        // first CAS), adopt it before relaxing.
                        let mut cur = dist[u].load(Ordering::Acquire);
                        if d > cur {
                            continue;
                        }
                        while d < cur {
                            // Adopt the better label (dist[u]: cur → d).
                            match dist[u].compare_exchange(
                                cur,
                                d,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => break,
                                Err(actual) => cur = actual,
                            }
                        }
                        for ei in g.offsets[u]..g.offsets[u + 1] {
                            let v = g.targets[ei];
                            let nd = d.saturating_add(g.weights[ei]);
                            let cur = dist[v].load(Ordering::Acquire);
                            if nd < cur
                                && dist[v]
                                    .compare_exchange(cur, nd, Ordering::AcqRel, Ordering::Acquire)
                                    .is_ok()
                            {
                                h.insert(nd * n + v as u64);
                            }
                        }
                    }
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
        }));
    }
    for kid in kids {
        kid.join().unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();

    // Verify against a sequential Dijkstra on a few sample nodes.
    let reachable = dist.iter().filter(|d| d.load(Ordering::Relaxed) < u64::MAX).count();
    println!(
        "SSSP done in {elapsed:.3}s: {reachable}/{nodes} nodes reachable, {} pops, avg rank error {:.3}",
        total_pops.load(Ordering::Relaxed),
        relaxed.load(Ordering::Relaxed) as f64
            / total_pops.load(Ordering::Relaxed).max(1) as f64
    );

    // Spot-check 5 nodes against a binary-heap Dijkstra.
    let mut check = vec![(0u64, 0usize)];
    let mut ref_dist = vec![u64::MAX; nodes];
    ref_dist[0] = 0;
    let mut heap = std::collections::BinaryHeap::new();
    heap.push(std::cmp::Reverse((0u64, 0usize)));
    while let Some(std::cmp::Reverse((d, u))) = heap.pop() {
        if d > ref_dist[u] {
            continue;
        }
        for ei in g.offsets[u]..g.offsets[u + 1] {
            let v = g.targets[ei];
            let nd = d + g.weights[ei];
            if nd < ref_dist[v] {
                ref_dist[v] = nd;
                heap.push(std::cmp::Reverse((nd, v)));
            }
        }
    }
    check.clear();
    let mut mismatches = 0usize;
    for u in 0..nodes {
        let got = dist[u].load(Ordering::Relaxed);
        let want = ref_dist[u];
        if got != want {
            mismatches += 1;
            if mismatches <= 5 {
                println!("  MISMATCH node {u}: got {got:?} want {want:?}");
            }
        }
    }
    if mismatches == 0 {
        println!("Verification: all {nodes} distances match sequential Dijkstra ✓");
    } else {
        println!("Verification FAILED: {mismatches} mismatches");
        std::process::exit(1);
    }
}
