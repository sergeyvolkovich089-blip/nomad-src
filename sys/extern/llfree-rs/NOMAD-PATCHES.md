# llfree-rs (core crate), vendored for nomad

Upstream: https://github.com/luhsra/llfree-rs, commit
4990fc7c0d6c138da8d1dd899888c8d7acb783a0, the `core` crate (in `core/`)
(package `llfree`), plus the upstream LICENSE. Copied unchanged except
for the changes below. The kernel workspace uses it through
`llfree = { path = "extern/llfree-rs/core" }` in `kernel/Cargo.toml`.

## The global search lost its best candidates

`core/src/util.rs`, `SortedBuffer::add`; `core/src/trees.rs`, `Trees::search_best`.

`search_best` rates every tree and keeps the `N` best candidates in a
`SortedBuffer`, then tries them from the best down. When the buffer was
full, `add` pushed out the **largest** value, so the buffer kept the
worst candidates and the best ones were never tried. With the kernel's
global requests (no local reservation) a 2 MiB request then failed with
`Error::Memory` while hundreds of entirely free huge frames were left:
the kept trees had enough free frames, but not one aligned 2 MiB piece.

Seen 2026-12-15 in QEMU (profile `a`, 2 GiB): the kernel heap could not
grow (`free_frames` 0x7ad91, `free_huge` 980) and the kernel panicked
on a 256-byte allocation in about half of the boots.

Changes:

- `add` keeps the `N` largest values and answers whether it dropped one.
- When a value was dropped, `search_best` tries every other usable
  tree after the best `N` before it answers `Error::Memory`. The extra
  pass runs only on that failure path.
- Test `sorted_buffer_test::keeps_the_largest_values_sorted`.
