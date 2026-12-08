# Commands (run from the repo root unless noted)

## Build
- `python3 scripts/build.py kernel` — kernel ELF, release with DWARF. `NOMAD_SYSCALL_TRACE=1` adds the per-syscall serial trace.
- `python3 scripts/build.py userspace [--guest a|b|usb|console|toolchain]`
- `python3 scripts/build.py image --guest <g>` — also `iso`, `usb`, `bootloader`.
- Console bundle directly: `cd user-servers && CARGO_TARGET_DIR=$PWD/target cargo run -q -p build-bundle -- console --release`

## Tests
- Kernel: `cd kernel && cargo test -q -p system_impl` (the main suite).
- Userspace crates: `cd user-servers && cargo test -q -p <pkg>`. Package names differ from directory names, e.g. `mimoza-libposix`, `mimoza-libmalloc`, `srv-fs`, `srv-dev`, `srv-exec`, `libnomad`, `libshared`.
- C mirror: `python3 kernel/scripts/check_c_mirror.py`.
- Bootloader: `cd kernel/bootloader && zig build && zig build test`.

## Run
- `python3 scripts/debug.py run [--guest g] [--gdb]` — prints the log directory (`serial.log`, `pci-serial.log`).
