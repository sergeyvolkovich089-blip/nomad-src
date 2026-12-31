#!/usr/bin/env python3
"""Installs Nomad into one partition of a disk that other systems live on
(scripts/README.md).

    install.py prepare --partition PARTUUID --profile installed-ro
    sudo install.py write --profile installed-ro
    sudo install.py write --profile installed --boot-only

`prepare` builds, as the user, all there is to write and notes its hashes.
`write` needs root: it checks the partition, asks, writes the root volume
into it and the loader into the ESP, reads both back, and adds a UEFI entry
that is started once, on the next boot. The partition table, the other
partitions, the other files of the ESP and the boot order stay as they are.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out"
SECTOR, MIB = 512, 1 << 20
ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
VOLUME = "root.hlfs"
# What the loader reads, and where from: the volume it was started from.
BOOT_FILES = {
    "BOOTX64.EFI": "EFI/NOMAD/BOOTX64.EFI",
    "kernel.elf": "nomad/kernel.elf",
    "init.elf": "nomad/init.elf",
    "boot.pak": "nomad/boot.pak",
}
LABEL, LOADER = "Nomad", r"\EFI\NOMAD\BOOTX64.EFI"


class Refused(Exception):
    pass


def output(*command, **options):
    return subprocess.run(command, check=True, text=True, stdout=subprocess.PIPE, **options).stdout


def digest(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def number(path):
    return int(Path(path).read_text())


class Partition:
    """A partition of this machine, found by its GUID."""

    def __init__(self, guid):
        link = Path("/dev/disk/by-partuuid") / guid
        if not link.exists():
            raise Refused(f"раздела с PARTUUID {guid} на этой машине нет")
        self.guid, self.path = guid, link.resolve()
        self.sys = Path("/sys/class/block") / self.path.name
        if not (self.sys / "partition").exists():
            raise Refused(f"{self.path} — не раздел")
        self.bytes = number(self.sys / "size") * SECTOR
        self.disk = Path("/dev") / self.sys.resolve().parent.name
        self.number = number(self.sys / "partition")

    def model(self):
        return (Path("/sys/class/block") / self.disk.name / "device/model").read_text().strip()

    def check_unused(self):
        device = (self.sys / "dev").read_text().strip()
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            if line.split()[2] == device:
                raise Refused(f"{self.path} смонтирован в {line.split()[4]}")
        for line in Path("/proc/swaps").read_text().splitlines()[1:]:
            if Path(line.split()[0]).resolve() == self.path:
                raise Refused(f"{self.path} — раздел подкачки")
        if holders := os.listdir(self.sys / "holders"):
            raise Refused(f"{self.path} занят: {', '.join(holders)}")

    def signature(self):
        """What blkid finds on it, '' for nothing; needs root."""
        found = subprocess.run(["blkid", "-p", "-o", "export", self.path], text=True, stdout=subprocess.PIPE)
        if found.returncode not in (0, 2):
            raise Refused(f"blkid не смог прочитать {self.path}")
        # The table's own words about the partition are no content.
        return " ".join(l for l in found.stdout.split("\n") if l and not re.match(r"DEVNAME|PART_ENTRY|PTTYPE", l))


class Machine:
    """This computer: the real disk, the mounted ESP, the firmware's list."""

    def __init__(self, guid, esp):
        self.part, self.esp = Partition(guid), esp
        self.bytes = self.part.bytes

    def check(self, boot_only, size, overwrite):
        part = self.part
        print(f"раздел:  {part.path}, {part.bytes / 1e9:.1f} ГБ, диск {part.disk} ({part.model()})")
        fields = output("findmnt", "-no", "TARGET,FSTYPE,PARTUUID", "--target", self.esp).split()
        # An automount says its own line first.
        target, kind, guid = fields[-3:] if len(fields) >= 3 else (None,) * 3
        if target != str(self.esp) or kind != "vfat":
            raise Refused(f"в {self.esp} не смонтирован раздел EFI")
        self.esp_part = Partition(guid)
        kind = output("lsblk", "-dno", "PARTTYPE", self.esp_part.path).strip()
        if kind != ESP_TYPE:
            raise Refused(f"{self.esp_part.path} — не раздел EFI (тип {kind})")
        print(f"EFI:     {self.esp_part.path} в {self.esp}")
        if self.esp_part.path == part.path:
            raise Refused("раздел EFI и раздел для системы — один и тот же")
        if shutil.disk_usage(self.esp).free < size + 16 * MIB:
            raise Refused(f"в {self.esp} мало места")
        if boot_only:
            return
        part.check_unused()
        if os.geteuid() == 0:
            with open(part.path, "rb") as device:
                ours = device.read(4) == b"HLFS"
            found = part.signature()
            print(f"на нём:  {'том Nomad' if ours else found or 'ничего знакомого'}")
            if found and not ours and not overwrite:
                raise Refused(f"на {part.path} что-то есть: {found}. Если это не нужно, повторите с --overwrite")

    def open_volume(self):
        # O_EXCL: the kernel refuses a device that something uses.
        return os.open(self.part.path, os.O_RDWR | os.O_EXCL | os.O_CLOEXEC), 0

    def put(self, source, place):
        target = self.esp / place
        target.parent.mkdir(parents=True, exist_ok=True)
        fresh = target.with_name(target.name + ".new")
        with open(source, "rb") as old, open(fresh, "wb") as new:
            shutil.copyfileobj(old, new, MIB)
            new.flush()
            os.fsync(new.fileno())
        os.replace(fresh, target)
        folder = os.open(target.parent, os.O_RDONLY)
        os.fsync(folder)
        os.close(folder)
        # The disk's copy, not the page cache's.
        with open(target, "rb") as file:
            os.posix_fadvise(file.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        return digest(target)

    def boot_once(self):
        listing = output("efibootmgr")
        order = re.search(r"^BootOrder: (.*)$", listing, re.M)
        # An entry of ours that points at this very ESP.
        mark = rf"^Boot([0-9A-F]{{4}})\*? {LABEL}\t.*{self.esp_part.guid}.*{re.escape(LOADER)}"
        ours = lambda text: re.search(mark, text, re.M | re.I)
        if not ours(listing):
            output("efibootmgr", "--create-only", "--disk", self.esp_part.disk, "--part", str(self.esp_part.number),
                   "--label", LABEL, "--loader", LOADER)
        listing = output("efibootmgr")
        after = re.search(r"^BootOrder: (.*)$", listing, re.M)
        if order and (not after or after[1] != order[1]):
            output("efibootmgr", "--bootorder", order[1])
        if not (entry := ours(listing)):
            raise Refused("прошивка не приняла запись загрузки")
        output("efibootmgr", "--bootnext", entry[1])
        print(f"загрузка: запись Boot{entry[1]}, один раз, при следующем включении; порядок прежний: {order and order[1]}")


class Image:
    """A disk image with the same partitions: the rehearsal."""

    def __init__(self, guid, path):
        self.path = path
        parts = json.loads(output("sfdisk", "-J", path))["partitiontable"]["partitions"]
        find = lambda key, value: next((p for p in parts if p[key].lower() == value), None)
        part, esp = find("uuid", guid), find("type", ESP_TYPE)
        if not part or not esp:
            raise Refused(f"в {path} нет нужных разделов")
        self.start, self.bytes = part["start"] * SECTOR, part["size"] * SECTOR
        self.esp = f"{path}@@{esp['start'] * SECTOR}"

    def check(self, *_):
        print(f"образ:   {self.path}")

    def open_volume(self):
        return os.open(self.path, os.O_RDWR | os.O_CLOEXEC), self.start

    def put(self, source, place):
        folder = ""
        for name in place.split("/")[:-1]:
            folder += f"/{name}"
            if subprocess.run(["mdir", "-b", "-i", self.esp, f"::{folder}"], capture_output=True).returncode:
                output("mmd", "-i", self.esp, f"::{folder}")
        output("mcopy", "-o", "-i", self.esp, source, f"::/{place}")
        with tempfile.TemporaryDirectory(dir=OUT) as work:
            output("mcopy", "-i", self.esp, f"::/{place}", f"{work}/back")
            return digest(f"{work}/back")

    def boot_once(self):
        print("загрузка: у образа записи прошивки нет")


def prepare(args):
    guid = str(uuid.UUID(args.partition))
    size = Partition(guid).bytes
    env = {**os.environ, "NOMAD_ROOT_GUID": guid}
    subprocess.run([sys.executable, ROOT / "scripts/build.py", "usb", "--profile", args.profile], check=True, env=env)
    out = OUT / args.profile
    stage = out / "install"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir()
    # mkimage's single-partition disk: its table says where the FAT starts.
    with open(out / "esp.img", "rb") as image:
        image.seek(2 * SECTOR + 32)
        first = int.from_bytes(image.read(8), "little")
    for name, place in BOOT_FILES.items():
        inside = "EFI/BOOT/BOOTX64.EFI" if name == "BOOTX64.EFI" else place
        output("mcopy", "-i", f"{out / 'esp.img'}@@{first * SECTOR}", f"::/{inside}", stage / name)
    mktree = OUT / "common/cargo/user/release/hlfs-mktree"
    output(mktree, stage / VOLUME, out / "root", "--size-mib", str(size // MIB))
    names = [*BOOT_FILES, VOLUME]
    plan = {"partition": guid, "bytes": size, "sha256": {name: digest(stage / name) for name in names}}
    (stage / "install.json").write_text(json.dumps(plan, indent=1) + "\n")
    print(f"готово: {stage.relative_to(ROOT)}, том на {size // MIB} МиБ для раздела {guid}")


def write_volume(source, fd, base, room):
    """Copies the whole volume, zeros included: nothing of what was on the
    partition stays. Then reads it back."""
    size = os.path.getsize(source)
    if size > room:
        raise Refused("том больше раздела")
    with open(source, "rb") as file:
        for word, step in (("запись", os.pwrite), ("сверка", None)):
            at = file.seek(0)
            while part := file.read(4 * MIB):
                if step:
                    done = 0
                    while done < len(part):
                        done += step(fd, part[done:], base + at + done)
                elif os.pread(fd, len(part), base + at) != part:
                    raise Refused(f"с диска прочиталось не то, что записано: {at // MIB} МиБ от начала раздела")
                at += len(part)
                print(f"\r{word}: {at * 100 // size}%", end="", flush=True)
            if step:
                os.fsync(fd)
                os.posix_fadvise(fd, base, size, os.POSIX_FADV_DONTNEED)
            print()


def write(args):
    stage = OUT / args.profile / "install"
    if not (stage / "install.json").exists():
        raise Refused(f"сначала install.py prepare --profile {args.profile}")
    plan = json.loads((stage / "install.json").read_text())
    names = [*BOOT_FILES] + [VOLUME] * (not args.boot_only)
    for name in names:
        if digest(stage / name) != plan["sha256"][name]:
            raise Refused(f"{name} изменился после подготовки")
    place = Image(plan["partition"], args.image) if args.image else Machine(plan["partition"], args.esp)
    if place.bytes != plan["bytes"]:
        raise Refused("размер раздела не тот, для которого готовился том")
    place.check(args.boot_only, sum(os.path.getsize(stage / name) for name in BOOT_FILES), args.overwrite)
    print("в EFI:  ", ", ".join(BOOT_FILES.values()))
    if args.check:
        return print("проверка пройдена, ничего не записано")
    if not args.image:
        if os.geteuid() != 0:
            raise Refused("запись на диск требует root (sudo)")
        name = place.part.path.name
        todo = "только файлы загрузки, раздел системы остаётся как есть" if args.boot_only else f"ВСЁ на {place.part.path} будет стёрто"
        if input(f"{todo}. Чтобы продолжить, введите {name}: ").strip() != name:
            raise Refused("не подтверждено")
    if not args.boot_only:
        fd, base = place.open_volume()
        if not args.image and not stat.S_ISBLK(os.fstat(fd).st_mode):
            raise Refused("это не блочное устройство")
        try:
            write_volume(stage / VOLUME, fd, base, place.bytes)
        finally:
            os.close(fd)
    for name, target in BOOT_FILES.items():
        if place.put(stage / name, target) != plan["sha256"][name]:
            raise Refused(f"{target} записался с ошибкой")
    print("файлы загрузки записаны и сверены")
    place.boot_once()


def main():
    parser = argparse.ArgumentParser(description="Установка Nomad в раздел диска рядом с другими системами")
    tasks = parser.add_subparsers(dest="task", required=True)
    task = tasks.add_parser("prepare", help="собрать всё, что будет записано (без root)")
    task.add_argument("--partition", required=True, help="PARTUUID раздела для системы (lsblk -o NAME,PARTUUID)")
    task.add_argument("--profile", required=True)
    task.set_defaults(run=prepare)
    task = tasks.add_parser("write", help="записать подготовленное (root)")
    task.add_argument("--profile", required=True)
    task.add_argument("--boot-only", action="store_true", help="только файлы загрузки, корневой том не трогать")
    task.add_argument("--esp", type=Path, default=Path("/boot/efi"), help="где смонтирован раздел EFI (/boot/efi)")
    task.add_argument("--overwrite", action="store_true", help="стереть раздел, даже если на нём узнаётся файловая система")
    task.add_argument("--check", action="store_true", help="только проверить, ничего не записывать")
    task.add_argument("--image", help="вместо диска этой машины — образ с такими же разделами (репетиция)")
    task.set_defaults(run=write)
    args = parser.parse_args()
    try:
        args.run(args)
    except Refused as error:
        sys.exit(f"install.py: {error}")
    except subprocess.CalledProcessError as error:
        sys.exit(f"install.py: {' '.join(map(str, error.cmd))}: код {error.returncode}")


if __name__ == "__main__":
    main()
