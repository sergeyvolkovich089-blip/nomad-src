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

## Quick Start

```bash
git clone [https://github.com/sergeyvolkovich089-blip/nomad.git](https://github.com/sergeyvolkovich089-blip/nomad.git)
cd nomad
./scripts/build.py image --profile full

(Note: some build scripts and logs currently output text in Cyrillic.)

Default login credentials:

    Login: sergey

    Password: s3cret

Important Notes & Limitations

    IOMMU is required: By design, the kernel currently refuses to boot on hardware or VM configurations with IOMMU disabled.

    Work in progress: Most subsystems are partially implemented and still unstable. Real-hardware testing beyond basic boot/ACPI/login (e.g., full bare-metal AMD-Vi IOMMU, NVMe, audio, 3D/GPU acceleration, IPv6, full multithreaded POSIX) is still ahead.

    Development workflow: AI tools (agentic coding) are widely used during implementation; overall architecture, protocols, and design decisions are authored and directed by the maintainer.

Documentation

    ROADMAP.md — detailed subsystem status and test coverage

    PLAN.md / GAPS.md — active work and known gaps

    user-servers/DISPLAY.md — srv-display architecture and protocol

    user-servers/fs/hlfs/HLFS-spec-0.2.md — HLFS on-disk format and design spec (v0.4)

    user-servers/*.md — IPC, driver model, POSIX, and Rust std porting notes
