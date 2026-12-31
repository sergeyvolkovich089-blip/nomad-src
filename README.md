# Nomad

An experimental **microkernel operating system** written mostly in Rust (with C and Zig components), built around strict userspace driver isolation, a capability-based security model, and a native userspace stack.

> **Status:** Early WIP / unstable. Boots in QEMU and on real bare-metal hardware (**AMD Ryzen 5 2600, 16 GB RAM**) up to console login (`lwsyslogin`) and interactive shell (`nsh`).

<!-- Add 1–2 photos of real hardware boot (uACPI + login/nsh) here -->
<!-- [docs/boot-ryzen.jpg] -->

## Highlights

- **Microkernel & IPC:** Drivers, filesystems, input, and display run as isolated userspace servers communicating via a custom IDL (`nidl`) and capability badges.
- **Memory & Security:** ASLR, W^X, RELRO, guard pages, frame quarantine, TLB shootdowns, SMP (tested on 4 CPUs in QEMU), signed driver autoloading, and launch manifest verification.
- **Hardware Support:** `uACPI` (AML parsing, SCI/GPE — 164 devices enumerated in 11 ms on bare metal), `x2APIC`, `VT-d` / `AMD-Vi` IOMMU, MSI-X, USB HID/BOT, AHCI, VirtIO Block, and VirtIO GPU 2D.
- **Userspace KMS (`srv-display`):** Capability-separated client (`dsrv`) and compositor master (`dmst`) roles, atomic modesetting (`ATOMIC_TEST`/`COMMIT`), read-only DMA buffer capabilities for GPU drivers, MSI-X doorbell hotplug events, and `drv-virtio-gpu` with automatic UEFI GOP fallback.
- **Custom Filesystem (`HLFS`):** `no_std` Rust filesystem featuring dual-B+tree Allocation Groups (`HLAL`/`HLAS`), triple CRC32C superblocks, ordered physical WAL + CoW overwrites, `fsck` (L0–L2), write-through clock cache with adaptive readahead, and a built-in full-text `TermIndex`.
- **Native Rust `std` & POSIX Layer:** Native Rust `std::sys` PAL (`nomad-rt`, without `libposix`), dynamic linker (`.so` / `dlopen`), `libc`, and a partial POSIX compatibility layer (`fork`, `posix_spawn`, sockets, signals) running 35+ ported C utilities.
- **Testing:** 661 kernel host tests plus automated QEMU smoke profiles (`xAPIC`, `x2APIC`, `AMD-Vi`, `VirtIO`).

## Repositories

The project is split the way FreeBSD is: the base system is one repository, everything that is not the base lives beside it.

| Repository | What it holds |
| --- | --- |
| **nomad-src** (this one) | the base system and the build of the whole project |
| [nomad-ports](https://github.com/sergeyvolkovich089-blip/nomad-ports) | other people's programs with our patches, submodule `ports/` |
| [nomad-desktop](https://github.com/sergeyvolkovich089-blip/nomad-desktop) | the graphical session, submodule `giraffa/`, built as a port |
| [nomad-doc](https://github.com/sergeyvolkovich089-blip/nomad-doc) | the roadmap, plans and audits |

## The tree

| Directory | What it holds |
| --- | --- |
| `sys/` | the microkernel and its system calls |
| `stand/` | the UEFI loader and the image maker |
| `include/` | the protocols between programs: `abi/` (Rust), `proto/` (their source, nidl), `nomad/` (C) |
| `lib/` | libc, libc++, libposix, libnomad, HLFS and the other libraries |
| `libexec/` | `servers/` and `drivers/`: what the system starts by itself |
| `bin/`, `sbin/`, `usr.bin/`, `usr.sbin/` | the shell and commands; the login programs; the agent; the package manager |
| `contrib/` | other people's code: llvm-libc, musl, ring, uACPI and more |
| `tools/` | the toolchain, the SDK, host tools |
| `release/` | the profiles: what each image holds |
| `share/doc/` | how the system is made |
| `tests/` | host tests of the C programs |
| `build/`, `scripts/` | the build |

The base never depends on the ports or the desktop: without the two submodules everything but the images that need them still builds.

## Quick Start

```bash
git clone --recurse-submodules https://github.com/sergeyvolkovich089-blip/nomad-src.git
cd nomad-src
python3 scripts/build.py usb --profile full
python3 scripts/debug.py run --profile full --window --usb-kbd --usb-disk out/full/usb.img
```

The graphical system is the profile `desktop`: `image` instead of `usb`, and `--usb-disk` is not needed. What the build needs and the other profiles: [scripts/README.md](scripts/README.md). Some build scripts and logs print in Russian.

Login `sergey`, password `s3cret`.

## Important notes and limitations

- IOMMU is required: By design, the kernel currently refuses to boot on hardware or VM configurations with IOMMU disabled.
- Work in progress: Most subsystems are partially implemented and still unstable. Real-hardware testing beyond basic boot/ACPI/login (e.g., full bare-metal AMD-Vi IOMMU, NVMe, audio, 3D/GPU acceleration, IPv6, full multithreaded POSIX) is still ahead.
- Development workflow: AI tools (agentic coding) are widely used during implementation; overall architecture, protocols, and design decisions are authored and directed by the maintainer.

## Documentation

- [ROADMAP.md](https://github.com/sergeyvolkovich089-blip/nomad-doc/blob/main/ROADMAP.md): the state of every subsystem and what is tested
- [PLAN.md](https://github.com/sergeyvolkovich089-blip/nomad-doc/blob/main/PLAN.md), [GAPS.md](https://github.com/sergeyvolkovich089-blip/nomad-doc/blob/main/GAPS.md): the work under way and the known gaps
- [share/doc/DISPLAY.md](share/doc/DISPLAY.md): the display server and its protocol
- [lib/hlfs/HLFS-spec-0.2.md](lib/hlfs/HLFS-spec-0.2.md): the on-disk format of HLFS
- [share/doc](share/doc): IPC, the driver model, POSIX, the port of Rust `std`
