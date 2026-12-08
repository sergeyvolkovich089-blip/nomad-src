# Task completion
1. Run the host tests of every touched crate (`mem:suggested_commands`). If parallel runs fail but `--test-threads=1` passes, look for shared statics.
2. Kernel touched: `cargo test -q -p system_impl` and `python3 scripts/build.py kernel`. A new syscall also needs `check_c_mirror.py`.
3. Userspace touched: `python3 scripts/build.py userspace` and the console bundle build.
4. Bootloader touched: `zig build` and `zig build test`.
5. A QEMU run is the only end-to-end check. Say explicitly when it was not done.
6. Commit with `git add -A` (the tracked images change too).
