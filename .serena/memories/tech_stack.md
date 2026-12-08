# Tech stack
- Rust (nightly features in places). Target `x86_64-unknown-none` for the kernel and servers. Two workspaces: `kernel/` and `user-servers/`.
- Zig 0.17.1 for the bootloader (`kernel/bootloader`, `zig build`, `zig build test`).
- Python 3 build scripts (`scripts/`).
- C: llvm-libc based libc, ISO C only (no POSIX/GNU in libc itself); `tools/toolchain/nomad-clang`.
- QEMU + OVMF to run; GDB for kernel debugging; `objcopy` from binutils.
