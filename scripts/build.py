#!/usr/bin/env python3
"""Build the Nomad kernel, UEFI bootloader, userspace, or boot image."""

import argparse
import fcntl
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from uuid import uuid4

from common import ARTIFACTS, BOOTLOADER, GUESTS, KERNEL, TARGET, USER_GUESTS, USERSPACE
from common import cli, require_file, run


KERNEL_ELF = KERNEL / "target" / TARGET / "release" / "nomad_kernel"


def build_userspace(guest, env):
    env = {**env, "CARGO_TARGET_DIR": str(USERSPACE / "target")}
    run(["cargo", "run", "-p", "build-bundle", "--", guest, "--release"], USERSPACE, env)
    init = require_file(USERSPACE / "target" / TARGET / "release" / "srv-init")
    # The servers ride the boot pack (/nomad/boot.pak), not init.
    images = "a" if guest == "toolchain" else guest
    pack = require_file(USERSPACE / "servers" / "init" / "images" / images / "boot.pak")
    return init, pack


def build_image(guest, env):
    init, pack = build_userspace(guest, env) if guest != "synthetic" else (None, None)
    kernel = build_kernel(env)
    run(["zig", "build", "image-tools"], BOOTLOADER, env)
    tools = BOOTLOADER / "zig-out" / "bin"

    # Publish the boot image and matching symbols only after mkimage succeeds.
    result = ARTIFACTS / f"{guest}-{uuid4().hex[:12]}"
    with TemporaryDirectory(prefix=".image-", dir=ARTIFACTS) as temp:
        stage = Path(temp)
        symbols = stage / "kernel.elf"
        shutil.copyfile(kernel, symbols)
        # mkimage caps the kernel payload at 16 MiB. Keep symbols in the separate ELF.
        payload = stage / "kernel-boot.elf"
        run(["objcopy", "--strip-debug", symbols, payload])
        command = [tools / "mkimage", stage / "esp.img", tools / "BOOTX64.efi", payload]
        if init is not None:
            command += [init, pack]
        run(command)
        payload.unlink()
        stage.rename(result)
    link = result / ".latest"
    link.symlink_to(result.name, target_is_directory=True)
    link.replace(ARTIFACTS / f"latest-{guest}")
    print(f"Образ: {result / 'esp.img'}\nСимволы: {result / 'kernel.elf'}")


def build_iso(guest, env):
    """The guest's image as an EFI-bootable ISO: the ESP partition of the
    GPT image becomes the El Torito EFI boot image (xorriso)."""
    import struct
    build_image(guest, env)
    image = (ARTIFACTS / f"latest-{guest}" / "esp.img").read_bytes()
    header = image[512:1024]
    if header[:8] != b"EFI PART":
        raise SystemExit("esp.img: no GPT header")
    table_lba = struct.unpack_from("<Q", header, 72)[0]
    first, last = struct.unpack_from("<QQ", image, table_lba * 512 + 32)
    with TemporaryDirectory(prefix=".iso-", dir=ARTIFACTS) as temp:
        root = Path(temp) / "root"
        root.mkdir()
        (root / "efiboot.img").write_bytes(image[first * 512:(last + 1) * 512])
        iso = ARTIFACTS / f"nomad-{guest}.iso"
        run(["xorriso", "-as", "mkisofs", "-R", "-J", "-V", "NOMAD", "-e", "efiboot.img",
             "-no-emul-boot", "-isohybrid-gpt-basdat", "-o", iso, root])
    print(f"ISO: {iso}")


def build_usb(guest, env):
    """The guest as a USB stick image: GPT with the ESP and the HLFS root
    volume built from build-bundle's root tree (scripts/disk.py)."""
    from disk import esp_partition, write_disk
    build_image(guest, env)
    result = (ARTIFACTS / f"latest-{guest}").resolve()
    tree = USERSPACE / "servers" / "init" / "images" / guest / "root"
    if not tree.is_dir():
        raise RuntimeError(f"build-bundle wrote no root tree for {guest}: {tree}")
    root = result / "root.hlfs"
    run(["cargo", "run", "-q", "--release", "-p", "hlfs-tools", "--bin", "hlfs-mktree", "--",
         root, tree, "--size-mib", "128"], USERSPACE, env)
    out = ARTIFACTS / f"nomad-{guest}-usb.img"
    import uuid
    root_guid = uuid.UUID((USERSPACE / "servers" / "init" / "images" / guest / "root.guid").read_text().strip())
    write_disk(out, esp_partition((result / "esp.img").read_bytes()), root.read_bytes(), result.name, root_guid)
    root.unlink()
    print(f"USB: {out}")


def build_kernel(env):
    env = {
        **env,
        "CARGO_TARGET_DIR": str(KERNEL / "target"),
        "CARGO_PROFILE_RELEASE_DEBUG": "2",
        "CARGO_PROFILE_RELEASE_STRIP": "none",
        "CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO": "off",
    }
    features = "kernel-bin"
    if os.environ.get("NOMAD_SYSCALL_TRACE") == "1":
        features += ",syscall-trace"
    run(["cargo", "build", "-p", "nomad-kernel", "--features", features,
         "--release", "--target", TARGET], KERNEL, env)
    return require_file(KERNEL_ELF)


def main():
    parser = argparse.ArgumentParser(description="Сборка Nomad для x86_64 UEFI")
    tasks = parser.add_subparsers(dest="task", required=True)
    image = tasks.add_parser("image", help="собрать загрузочный GPT/ESP-образ")
    image.add_argument("--guest", choices=GUESTS, default="synthetic")
    iso = tasks.add_parser("iso", help="собрать загрузочный EFI ISO (xorriso)")
    iso.add_argument("--guest", choices=USER_GUESTS, default="console")
    usb = tasks.add_parser("usb", help="собрать образ USB-флешки (GPT: ESP + корневой том HLFS)")
    usb.add_argument("--guest", choices=USER_GUESTS, default="console")
    tasks.add_parser("kernel", help="собрать ELF ядра с отладочными символами")
    tasks.add_parser("bootloader", help="собрать BOOTX64.efi")
    userspace = tasks.add_parser("userspace", help="собрать комплект пользовательских серверов")
    userspace.add_argument("--guest", choices=USER_GUESTS, default="a")
    args = parser.parse_args()

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.setdefault("ZIG_GLOBAL_CACHE_DIR", str(ARTIFACTS / "zig-cache"))
    # Zig and build-bundle use shared output paths inside their workspaces.
    with (ARTIFACTS / ".build.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.task == "image":
            build_image(args.guest, env)
        elif args.task == "usb":
            build_usb(args.guest, env)
        elif args.task == "iso":
            build_iso(args.guest, env)
        elif args.task == "kernel":
            print(build_kernel(env))
        elif args.task == "bootloader":
            run(["zig", "build"], BOOTLOADER, env)
            print(require_file(BOOTLOADER / "zig-out" / "bin" / "BOOTX64.efi"))
        else:
            print(build_userspace(args.guest, env))


if __name__ == "__main__":
    raise SystemExit(cli(main))
