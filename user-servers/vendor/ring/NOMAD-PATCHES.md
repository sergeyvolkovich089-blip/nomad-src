# ring 0.17.14, vendored for nomad

Upstream: crates.io `ring` 0.17.14. A program uses it through
`[patch.crates-io]` in its own `Cargo.toml`.

* `build.rs`, `LINUX_ABI`: `nomad` joins the systems whose x86-64
  assembly has the ELF form and the System V calling convention.
* `src/rand.rs`: `SystemRandom` exists on `nomad`. It asks the
  `getrandom` crate, which does not know the system: the program
  registers the kernel's generator (`register_custom_getrandom!`,
  feature `custom`). Without that the build of `getrandom` fails, so
  nothing weaker can slip in.

Left out: `tests/`, and the pregenerated assembly of every target but
x86-64 ELF (Nomad's and the Linux host's).

The C files are compiled by `tools/toolchain/nomad-rust-cc`.
- `src/lib.rs`: `mismatched_lifetime_syntaxes` is allowed, because cargo shows the lints of a path dependency.
- `Cargo.toml`: `unexpected_cfgs` is allowed for the same reason.
