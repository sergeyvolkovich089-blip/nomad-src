# sha2 0.10.9, vendored for nomad

Upstream: crates.io `sha2` 0.10.9, copied unchanged except for the changes
below. The workspace uses it through `[patch.crates-io]` in
`user-servers/Cargo.toml`. The upstream tests need files that are not
copied; `edition` is 2021. The `asm` feature is out: it needs another crate.

## SHA-256 by the processor's instructions on bare targets

`src/sha256/shani.rs` in place of `src/sha256/x86.rs`.

Upstream asks `cpufeatures` whether the processor has the SHA
instructions, and that crate says no for every `target_os = "none"`: the
target's code has no vector registers to pass values in. So every server
hashed with the plain code, 150 MB/s, and `srv-exec` hashes a program's
whole image at each start: 0.5 s for clang.

The rounds are in `global_asm!` here, so the compiler never handles a
vector, and `CPUID` is asked directly. The same code runs in the host's
tests. A processor without the instructions gets the plain code, as before.
