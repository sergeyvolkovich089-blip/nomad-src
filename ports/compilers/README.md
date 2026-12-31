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

A program needs a manifest beside it (`cxx-smoke.mf`) to be started; without
one `sh` says `Permission denied`, `nsh` that there is no such program. All but
plain `clang` write it: files, up to 1 GiB. One that is there already stays as
it is.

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
* `rustc` is one static program, and an error in the source ends it with
  `exit(1)`, for nothing unwinds.
* It loads no code. A crate of procedural macros (`#[derive(Serialize)]`) is
  linked as a program, under its usual name `lib*.so` and with a manifest, and
  rustc talks to it over its stdin and stdout: `rust-std/proc_macro/nomad.rs`
  has both sides. A macro cannot touch the compiler's memory, and one that
  panics or crashes ends only itself: rustc reports it as an error in the
  source. What a macro prints goes to stderr. The program stays for the next
  macros and ends with rustc; one more is started when a macro expands another
  of its crate, so `static` variables are not always the same ones. A question
  to the compiler (a span's line, a token's text) takes about 45 µs in QEMU.
* What rustc and cargo print goes into the shell's window: rustc's through
  the C++ side (`nomad-c`), cargo's through `rust/nomad-window`.
* `rust/example` is a package of three crates, one of them of macros. The
  profile `rust` lays it into `~/hello`, beside `~/rust-std-smoke.rs`, one of
  the system's own programs.
* `cargo` has no git and no network: path dependencies and crates in a folder made
  by `cargo vendor` on another machine. `nsh` has no current folder to look for
  `.cargo/config.toml` in: `cargo build --offline --config ~/x/.cargo/config.toml`.
* rustc writes the manifest of a program it links, cargo that of the copy in
  `target/debug`. A child gets no more than its parent has, and cargo has files
  alone, as `sh` and `make`: a program whose manifest lists more (`net`) is
  started from the Terminal's own prompt, not by `cargo run` or a script.
* `cargo test` starts every test as a program of its own: nothing unwinds, and
  one that fails would end the others. There is no rustdoc, so the tests in
  documentation are left out, with a warning.
* An incremental build takes `File::lock`: a lock of one open handle in srv-fs
  (`FS_LOCK_OWNER_HANDLE`).

## The folder on a user's system

`out/rustc/stage` is copied to `~/sdk` (`cpt /usb.N/sdk ~/sdk`): the shell and
the agent look there. The manifests travel as they are, in `.forks`.

* `cc` is clang for a Unix program in C (`bin/posix.cfg`: libposix and its
  headers), `clang++` for one of Nomad's own in C++. Both are scripts of `sh`
  (the port `busybox`) and write the manifest of what they link.
* `clang` alone writes none: `nomad-bundle manifest NAME.mf NAME --grant fs`.

## What they need from the system

An image of over 100 MiB and more than 64 MiB of memory. `memory="32768"` in
their manifests (MiB) is a ceiling for the program and all it starts, not a
share put aside: cargo's rustc, their linkers and the driver's own second half
draw on the same free pages.

The compiler's code is in memory once, however many run (`srv-exec` keeps it).
Small crates, looked at once a second: `cargo -j1` takes about 380 MiB, each
job more about 210. Four at once work with 2.5 GiB of memory.

## Not there yet

Rustdoc, cargo's registry, Unix programs in C++.
