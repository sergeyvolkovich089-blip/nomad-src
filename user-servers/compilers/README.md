# Compilers that run on Nomad

`clang` and `lld` 23.1.5, built on Linux, working in the system itself. The
source is the LLVM of the pinned Rust release, so that `rustc` will share it.

```sh
python3 scripts/build.py sdk          # what they are linked with
python3 build/compilers.py            # out/llvm; the first time takes long
python3 scripts/build.py usb --profile compilers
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

## What they need from the system

An image of over 100 MiB and more than 64 MiB of memory. Both manifests say
`memory="2048"` (MiB, the most a program may get; srv-exec gives half of what
the launcher has left at the very most), and so does the shell's.

## Not there yet

Threads (`lld` links in one), `clang++` as a name, `nomad-bundle` for the
manifests, `rustc` and `cargo`.
