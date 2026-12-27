# Compilers that run on Nomad

`clang` and `lld` 23.1.5, `rustc` and `cargo` 1.100.0, built on Linux,
working in the system itself. The LLVM is the one of the pinned Rust release:
all four share it.

```sh
python3 scripts/build.py sdk          # what they are linked with
python3 build/compilers.py            # out/llvm; the first time takes long
python3 build/rust.py                 # out/rustc; so does this
python3 scripts/build.py usb --profile compilers   # clang and lld
python3 scripts/build.py usb --profile rust        # and Rust
```

`out/llvm/stage` is the SDK folder as it lies on a volume: `bin/clang`,
`bin/ld.lld`, their headers, the SDK's headers and libraries. The profile
puts it into `~/sdk`:

```sh
~/sdk/bin/clang -std=c++20 -O2 cxx-smoke.cpp cxx-throw.cpp -o cxx-smoke
```

A program needs a manifest beside it (`cxx-smoke.mf`) to be started.

## How it is put together

* `bin/clang.cfg` holds what `nomad-clang` says on Linux; `build/compilers.py`
  writes it from `nomad-clang --print`, so the two cannot drift apart.
* `system/` is the descriptor layer LLVM is written against (`open`, `stat`,
  `readdir`, ...). Its headers are seen by the compilers' sources alone: a
  program in the SDK does not find them, and nothing here needs libposix.
  Every symbol is `__nomad_sys_*`.
* `llvm/llvm.patch` and `llvm/Nomad/*.inc` are LLVM's side: programs,
  memory, signals, the watchdog.
* Output goes to the shell's window, line by line, or into the log if there
  is none. The driver starts `ld.lld` through srv-exec and copies what it
  prints.

## Rust

`out/rustc/stage` is the same folder with `bin/rustc`, `bin/cargo` and the
compiled std in `lib/rustlib`:

```sh
~/sdk/bin/rustc -O hello.rs
~/sdk/bin/cargo build --offline --manifest-path ~/hello/Cargo.toml
```

* `rust/rustc.patch` is all that differs from the release, vendored crates
  included. There Nomad is a built-in target and a host.
* One program has one runtime. std brings its own copy of `nomad-rt`, so a
  Rust program with C++ in it does not link `libmalloc.a`: the crate
  `rust/nomad-c` gives libc and libc++ what they need over the copy in std.
  The std of such a program is compiled apart (`rust-std/prepare.py`, kind
  `crt`): `crt1.o` starts the program. `rust/probe` is the test of this:
  `rust-cxx-smoke`, exit code 64.
* rustc wants an LLVM with threads: `system/include/pthread.h` gives LLVM the
  native ones.
* `rustc` is one static program. It loads no code, so there are no procedural
  macros (`#[derive(Serialize)]`), and an error in the source ends it with
  `exit(1)`, for nothing unwinds.
* What rustc and cargo print goes into the shell's window: rustc's through
  the C++ side (`nomad-c`), cargo's through `rust/nomad-window`.
* `rust/example` is a package of two crates. The profile `rust` lays it into
  `~/hello`, beside `~/rust-std-smoke.rs`, one of the system's own programs.
* `cargo` has no git and no network: path dependencies and vendored crates.
  A `build.rs` is a program and needs a manifest to be started.
* An incremental build takes `File::lock`: a lock of one open handle in srv-fs
  (`FS_LOCK_OWNER_HANDLE`).

## What they need from the system

An image of over 100 MiB and more than 64 MiB of memory. Their manifests say
`memory="2048"` (MiB, the most a program may get; srv-exec gives half of what
the launcher has left at the very most), and so does the shell's.

## Not there yet

`clang++` as a name, `nomad-bundle` for the manifests, procedural macros,
cargo's registry.
