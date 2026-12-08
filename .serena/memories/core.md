# nomad — core map

Microkernel OS (x86_64, UEFI) with a capability model, plus userspace servers in Rust. Code comments mix Russian and English; the user talks to agents in Russian.

## Layout
- `kernel/` — its own cargo workspace.
  - `impl/kernel`: the kernel binary, the dispatcher and boot.
  - `impl/system_impl`: syscall logic and `abi.rs` (syscall numbers); most host tests live here.
  - `impl/system_types`: tables such as frames, anon and device.
  - `arch/x86`, `ipc`, `impl/memory`, `impl/task`, `sheduller/carbon`, `extern/*` (vendored crates).
  - `bootloader/`: written in Zig (UEFI, mock firmware for tests).
  - `userspace/libuserspace`: raw syscall wrappers, mirrored in C as `nomad.h`.
- `user-servers/` — the second cargo workspace.
  - `servers/*`: srv-init, fs, dev, exec, net, auth, perm, timer, input, disk.
  - `libnomad`: server runtime — ServerLoop, sessions, GrowTable, threads, loader.
  - `libshared`: in-process .so loader.
  - `libposix`, `libmalloc`, `libc` (llvm-libc), `libwayland`.
  - `abi/*`: wire ABIs.
  - `proto/*.nidl`: the IDL; `tools/nidl` generates Rust and C from it.
  - `drivers/*`; `tools/build-bundle` builds the boot sets ("guests").
- `scripts/` — `build.py` and `debug.py` (QEMU/GDB); see `mem:suggested_commands`.
- Design docs: `ROADMAP.md`, `GAPS.md` at the root, plus many `user-servers/*.md` (DRIVER-MODEL, FS-*, IDL, POSIX, …).

## Invariants
- Security: caps and isolation are never weakened for speed. Mapped file/code pages: never WRITE+EXEC, never MINT to clients.
- A new syscall touches `kernel/impl/system_impl/src/abi.rs`, the dispatch table, the uniqueness test's list of unused numbers, `libuserspace`, and the C mirror `nomad.h`. Check with `kernel/scripts/check_c_mirror.py`.
- Servers are `no_std` with a libmalloc global allocator, armed from the tranche. Host tests run with std.
- Built boot images under `user-servers/servers/init/images/*` are tracked in git and change on each build.

Further: `mem:tech_stack` (toolchains), `mem:suggested_commands` (build/test/run), `mem:conventions` (code and comment style), `mem:task_completion` (checks before commit).
