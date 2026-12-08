# klsm-rs — a lock-free k-LSM relaxed priority queue

A Rust implementation of the **k-LSM** relaxed priority queue from the
paper *"The Lock-free k-LSM Relaxed Priority Queue"* (Martin Wimmer, Jakob
Gruber, Jesper Larsson Träff, Philippas Tsigas; arXiv:1503.05698, poster at
PPoPP'15 — the same attribution as the crate documentation in `src/lib.rs`).
It combines:

* **dist-LSMs** — per-thread, non-shared log-structured merge trees
  (Listing 4 of the paper), and
* a **shared k-LSM** — a lock-free copy-on-write block array (Listing 3)
  that only ever receives *merged, logarithmically-sized* runs,

to give a linearizable-free, structurally ρ-relaxed priority queue whose
relaxation is **tunable in k** and independent of contention: ρ = T·k for
T threads, and the per-operation rank bound is k+1 (a `delete_min` returns
one of the k+1 smallest keys available to the calling thread).

## Guarantees

| Property | Statement | Where tested |
| --- | --- | --- |
| Exact order at k=0 | with k = 0 the queue behaves like a strict priority queue | `sequential_exact_order_k0` |
| Rank bound | a returned key is among the k+1 smallest live keys visible to the caller | `sequential_rank_bound_k` |
| No loss / no duplicates | every inserted key is returned exactly once (multiset semantics), across all threads | `mt_no_loss_no_duplicates` |
| Payload integrity | every (key, payload) pair is returned exactly once, intact; payloads drop exactly once | `payload_relaxed_multiset`, `mt_payload_no_loss_no_duplicates`, `payloads_dropped_exactly_once` |
| Local ordering | a thread's own keys return in order up to the relaxation window (k+1 ops) | `mt_local_ordering_per_thread` |
| Lock-freedom | all public operations complete in a bounded number of their own steps; CAS losers retry | design; stress tests |

## Design notes (paper → this code)

* `src/item.rs` — `Item<T>` with a CAS `taken` flag (paper §4.4's ABA-safe
  flag; in Rust the `Arc` lifetime discipline makes the flag ABA-free by
  construction — an `Item` is allocated once and freed once).  The payload
  `T` lives in an `UnsafeCell<Option<T>>` and is extracted by the unique
  deletion-CAS winner (`take_value`); all other threads only read
  `key`/`taken`.
* `src/block.rs` — `Block` (Listing 1): sorted (decreasing) array of item
  refs, `append`/`copy`/`merge_in`/`shrink`, and the per-block Bloom
  filter used for local ordering semantics (§4.1).  Blocks follow a
  *write-before-publish* discipline: `items`/`bloom` are written only by
  the creating thread; after publication the sole mutation is `filled`,
  which the owner only ever *decreases* (§4.1 states a stale-larger value
  is safe), enabling in-place tail trimming without republication.
* `src/block_array.rs` — `BlockArray` (Listing 2): strictly-decreasing
  levels, `insert`/`consolidate` (cascading same-level merges to a
  fixpoint, so at most one block per level), `calculate_pivots` (the
  (k+1)-th smallest live key as pivot), and the randomized rank-bounded
  `find_min` that draws uniformly among the k+1 smallest.
* `src/shared.rs` — `SharedKlsm` (Listing 3): a published `BlockArray`
  behind an atomic pointer; updates copy the array, mutate, and CAS.
  CAS losers retry on a fresh snapshot (Lemma 3 lock-freedom).  Old
  arrays are retired via EBR.
* `src/dist.rs` — `DistLsm` (Listing 4): the thread-local LSM with
  cascading merges and the §4.3 *modified insert* — a merge that would
  exceed level ⌊log₂ k⌋ overflows into the shared k-LSM instead of
  growing the local tree.  `spy` copies a victim's blocks, subject to the
  paper's §4.1 preconditions (only strictly smaller minima; one-way with
  respect to own keys — copying back one's own keys would round-trip
  them past the local-ordering window).
* `src/klsm.rs` — `Klsm`/`Handle` (Listing 5): victim registry,
  `delete_min` = min(local dist, shared find_min) with take/retry, and a
  spy attempt when both are empty.
* `src/ebr.rs` — epoch-based reclamation (the paper defers to a GC or
  Wimmer's scheme; §4.4).  This implementation uses a classic 3-epoch EBR
  with a slot-reusing participant registry, combined with `Arc`
  refcounts for all nested data, which removes the paper's ABA concerns
  at both the item and array level.

## Usage

Key-only queue (the paper's interface):

```rust
use klsm::{Klsm, Handle};

let q = Klsm::new(256);          // relaxation k
let mut h = Handle::new(&q);     // one per thread
h.insert(42);
if let Some(min) = h.delete_min() { /* one of the 257 smallest */ }
```

Arbitrary payloads and integer keys: the queue is generic over payload `T`
(default `()`) and key `K` (default `u64`).  Keys are primitive integers
via the sealed `Key` trait (`u8`–`u128`, `usize`, `i8`–`i128`, `isize`);
they stay `Copy`, so all internal comparisons remain cheap.  `K::MAX` is
reserved as the empty-scan sentinel.  The payload is moved out exactly
once, by the thread that wins the deletion CAS; `T: Send` is required for
cross-thread use.

```rust
let q = Klsm::new(256);
let mut h = Handle::new(&q);
h.insert_with(42, String::from("answer"));
if let Some((key, value)) = h.delete_min_with() { /* (42-ish rank, "answer") */ }

let q: Klsm<(), i64> = Klsm::new(64);   // signed priorities
let mut h = Handle::new(&q);
h.insert(-10);
```

`no_std` + `alloc` by default; the `std` feature (default on) enables the
integration tests and benchmarks.

## Benchmarks

```sh
cargo bench --bench throughput -- --threads 1,2,4 --k 256 --prefill 500000 --seconds 3
cargo run --release --example sssp -- 20000 2 64      # parallel label-correcting SSSP
cargo run --release --example micro                   # insert/delete phase timing
```

The SSSP example verifies every computed distance against a sequential
binary-heap Dijkstra before exiting.

## Tests

```sh
cargo test            # 18 unit + 26 integration tests
```

Integration tests cover: exact order at k=0, the rank bound under
relaxation, interleaved insert/delete multiset accounting, 4-thread
no-loss/no-duplicate stress with spy drain, and per-thread local
ordering under the paper's relaxation window.

## Limitations / deviations from the paper

* The paper's `k` may change per operation; this implementation fixes it
  at construction (stable pivots).
* `Handle` must not be shared between threads (`&mut` methods); the
  paper's C++ interface likewise assumes thread-affine handles.
* Payloads must be `Send` (they move to whichever thread wins the deletion
  CAS); `Clone` is not required.
* Keys are sealed to primitive integer types; `K::MAX` is reserved as the
  empty sentinel and must not be used as a key.
* Under extreme adversarial timing, a spy can still observe a victim's
  block mid-replacement; the level invariant is preserved by routing
  every spied block through the regular merge path.
