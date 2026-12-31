# Native C++ on Nomad

The SDK uses the libc++, libc++abi and libunwind sources from the pinned Zig
distribution. `libc++.a` is a static archive; use the native C runtime and
allocator, **not** the POSIX box.

```sh
python3 scripts/build.py sdk
out/common/sdk/bin/nomad-clang compile --cxx -O2 hello.cpp -o hello.o
out/common/sdk/bin/nomad-clang link --cxx hello.o -o hello
# Or use the compiler driver with compile + link:
out/common/sdk/bin/nomad-c++ -std=c++20 hello.cpp -o hello
```

The external thread API, futexes, guarded stack mappings and ELF TLS are
backed by `nomad-rt`. Workers run in srv-exec's application priority band
(100); native boot smoke programs use the same band. The private headers in
`platform/` are libc++/libunwind adapters, not an exported POSIX ABI.
One locale (C) is supported; the empty locale name selects its facets.
`fstream` uses native ISO C FILE operations; descriptor-specific extensions,
terminal printing and time-zone database are not yet supported.

## Native filesystem

`std::filesystem` is enabled for both static and shared C++. The private
source-level adapter in `filesystem/` maps libc++'s algorithms to reserved
`__nomad_fs_*` calls in libc, not to libposix. Those calls and ISO C stdio
share a serialized, lazily connected srv-fs session. Native paths use UTF-8
and slash separators. They resolve components in order (including links
and `..`), with bounded link depth; relative paths use a process-local
current directory, initialized by the native birth context (root when absent). Operations include directory
iteration, metadata, links, rename, mode and modification time, resize,
capacity, recursive removal and server-side file copying.
The private adapter narrows FS handles to the integer representation in
libc++'s file descriptor helper, rejecting out-of-range handles; it is
not a general descriptor API. Recursive removal walks relative to native
directory handles and restarts the index-based READDIR cookie after each
deleted page. Atomic protection from concurrent renames/remounts depends
on srv-fs. Cwd is stored as a canonical path, not a retained directory
capability (renaming the cwd or an ancestor can invalidate it). The Rust
FS PAL uses the same client and resolver in nomad-rt; the native birth
codec initializes C/C++ argv, envp and cwd. Automatic inheritance from
native spawn and shared mutable environment across languages remain pending. Pre-epoch modification times are not yet representable on
the unsigned FS wire. Filesystem-specific support for permissions, links
and capacity depends on the backing.
A volume that keeps no modes (HLFS) refuses `permissions`; making a file or
a directory there and copying over a file succeed without one.

Build and run the independent acceptance profile:

```sh
python3 scripts/build.py image --profile native-toolchain
python3 scripts/debug.py run --profile native-toolchain --cpus 4
```

The smoke checks exceptions across objects, RTTI, formatting, string/file
streams, mutex/condition variables, TLS destructors, async, and entropy.
It also checks filesystem paths, metadata, symlink/hard-link behavior,
copying, relative streams, and multi-page directory deletion.
On 2026-12-20 both the independent native profile and the shared C++
smoke in the toolchain profile passed these checks (QEMU, 4 CPUs).
Success is `CXX-SMOKE-OK`, followed by static destruction and init's exit
status 0x40. A 4-CPU run passed on 2026-12-19. A single-CPU run stalled
in thread startup, but a repeat on one CPU passed both smokes. The intermittent
issue is not resolved; additional stress runs are still required.

## Dynamic runtime (2026-12-19)

The SDK also builds PIC `libc++.so` (libc++, libc++abi and libunwind).
The deployed SONAME and manifest pin name are `libcxx.so`: the boot pack
and manifest name alphabet does not admit '+'. The C++ SDK filename is
unchanged. Native dynamic applications depend on `libcxx.so` and `libc.so`,
not on libposix.

```sh
out/common/sdk/bin/nomad-clang compile --cxx --pic -O2 hello.cpp -o hello.o
out/common/sdk/bin/nomad-clang link --cxx --libc-shared hello.o -o hello
readelf -d hello
```

The same C++ acceptance program is packaged as `cxx-shared-smoke` in
profile `toolchain`. It passed in QEMU (4 CPU): exceptions, RTTI,
streams, native threads and timed waits, TLS destructors, file streams,
and static destruction (exit 64). Markers: `CXX-SHARED-SMOKE-OK` and
`CXX-SHARED-EXIT-OK`.

The early executable retains the loader and one heap. The loader copies
relocated startup TLS templates for every native worker, and the unwinder
uses an immutable snapshot of the startup objects' ELF program headers.
The CRT adopts its birth record before running DSO constructors.
The shared runtime supports startup DSOs, not exceptions/TLS through
later dlopen/dlclose or general DSO finalizer/unload lifecycle. The
separate Rust dynamic sysroot/entry, panic/TLS/allocator ABI and
`libstd` are still work in progress.
