#!/usr/bin/env python3
"""Run a Nomad image in QEMU and attach GDB to the kernel."""

import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from tempfile import mkdtemp

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "build"))

from common import OUT
import profiles


FIRMWARE_PAIRS = (
    ("/usr/share/qemu", "ovmf-x86_64-4m-code.bin", "ovmf-x86_64-4m-vars.bin"),
    ("/usr/share/OVMF", "OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd"),
    ("/usr/share/edk2/x64", "OVMF_CODE.4m.fd", "OVMF_VARS.4m.fd"),
    ("/usr/share/ovmf", "OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd"),
    ("/usr/share/edk2/ovmf", "OVMF_CODE.fd", "OVMF_VARS.fd"),
    ("/usr/share/OVMF", "OVMF_CODE.fd", "OVMF_VARS.fd"),
)


def require_file(path):
    if not path.is_file():
        raise RuntimeError(f"Файл не найден: {path}")
    return path


def find_firmware(args):
    code = args.ovmf_code or os.environ.get("OVMF_CODE")
    variables = args.ovmf_vars or os.environ.get("OVMF_VARS")
    if code and variables:
        return require_file(Path(code).resolve()), require_file(Path(variables).resolve())
    if code or variables:
        raise RuntimeError("Укажите оба файла OVMF через --ovmf-code и --ovmf-vars.")
    for directory, code_name, vars_name in FIRMWARE_PAIRS:
        code_path = Path(directory) / code_name
        vars_path = Path(directory) / vars_name
        if code_path.is_file() and vars_path.is_file():
            return code_path, vars_path
    raise RuntimeError("Не найдена пара OVMF CODE/VARS. Укажите --ovmf-code и --ovmf-vars.")


def qemu_path(path):
    return str(path).replace(",", ",,")


def accelerator(args):
    """The host's own processor runs the guest where it may (KVM)."""
    if args.tcg or args.gdb or not os.access("/dev/kvm", os.R_OK | os.W_OK):
        return "q35,accel=tcg"
    # Interrupt remapping (the IOMMU's) needs the IOAPIC in QEMU.
    return "q35,accel=kvm,kernel-irqchip=split"


def run_qemu(args, build_dir, machine):
    """`machine`: the profile's [qemu] table."""
    image = require_file(build_dir / "esp.img")
    symbols = require_file(build_dir / "kernel.elf") if args.gdb else None
    qemu = shutil.which("qemu-system-x86_64")
    if qemu is None:
        raise RuntimeError("qemu-system-x86_64 не найден в PATH.")
    code, variables = find_firmware(args)
    usb_disk = require_file(args.usb_disk.resolve()) if args.usb_disk else None

    logs = Path(mkdtemp(prefix="qemu-", dir=build_dir))
    vars_copy = logs / "OVMF_VARS.fd"
    shutil.copyfile(variables, vars_copy)
    command = [
        qemu,
        "-machine", accelerator(args), "-cpu", "max", "-m", str(args.memory),
        "-smp", args.smp or str(args.cpus), "-display", "gtk" if args.window else "none",
        "-monitor", f"unix:{args.monitor},server,nowait" if args.monitor else "none", "-no-reboot",
        "-drive", f"if=pflash,format=raw,readonly=on,file={qemu_path(code)}",
        "-drive", f"if=pflash,format=raw,file={qemu_path(vars_copy)}",
        "-drive", f"format=raw,snapshot=on,file={qemu_path(image)}",
        "-chardev", f"file,id=com1,path={qemu_path(logs / 'serial.log')}",
        "-serial", "chardev:com1",
        "-chardev", f"file,id=pci,path={qemu_path(logs / 'pci-serial.log')}",
        "-device", "pci-serial,chardev=pci",
    ]
    if args.amd_iommu:
        # Its PCI function gets a slot of its own: QEMU would put it in 03.0, the NIC's.
        command += ["-device", "AMDVI-PCI,id=amdvi,addr=0a.0", "-device",
                    "amd-iommu,pci-id=amdvi,dma-remap=on,intremap=on" + (",xtsup=on" if args.x2apic else "")]
    else:
        command += ["-device", "intel-iommu,eim=on" if args.x2apic else "intel-iommu"]
    command += ["-nic", "none"]
    # NOMAD_QEMU_TRACE="amdvi_ir*": QEMU trace events (to stderr).
    if os.environ.get("NOMAD_QEMU_TRACE"):
        command += ["-trace", os.environ["NOMAD_QEMU_TRACE"]]
    if machine.get("nic") or args.net:
        # Slot 03.0: the stand's baked INTA route (dev.route) names it.
        nic = {
            "virtio": "virtio-net-pci,netdev=stand,iommu_platform=on,disable-legacy=on,addr=03.0",
            "e1000": "e1000,netdev=stand,addr=03.0",
            "e1000e": "e1000e,netdev=stand,addr=03.0",
        }[args.nic]
        command += ["-netdev", f"user,id=stand{'' if args.net else ',restrict=on'}", "-device", nic]
    if machine.get("usb") or usb_disk is not None or args.usb_kbd or args.usb_mouse or args.usb_hub:
        if args.usb_bridge:
            # The controller behind a root port (bus 1), as on real boards.
            command += ["-device", "pcie-root-port,id=usbport,chassis=2,addr=08.0",
                        "-device", "qemu-xhci,id=xhci,bus=usbport"]
        else:
            command += ["-device", "qemu-xhci,id=xhci"]
    # --usb-hub N: a chain of N hubs on root port 1; the keyboard goes on
    # port 2 and the disk on port 4 of the last one.
    hub_port = lambda port: ""
    if args.usb_hub:
        chain = ["1" + ".1" * depth for depth in range(args.usb_hub)]
        for path in chain:
            command += ["-device", f"usb-hub,bus=xhci.0,port={path}"]
        hub_port = lambda port: f",port={chain[-1]}.{port}"
    if args.usb_kbd:
        command += ["-device", f"usb-kbd,bus=xhci.0{hub_port(2)}"]
    if args.usb_mouse:
        command += ["-device", f"usb-mouse,bus=xhci.0{hub_port(3)}"]
    if usb_disk is not None:
        command += ["-drive", f"if=none,id=usb,format=raw,snapshot={'off' if args.usb_write else 'on'},file={qemu_path(usb_disk)}",
                    "-device", f"usb-storage,id=stick,drive=usb,bus=xhci.0{hub_port(4)}"]
    if args.rng:
        command += ["-device", "virtio-rng-pci,iommu_platform=on,disable-legacy=on,addr=06.0"]
    if args.pci_bridge:
        # A conventional PCI bus: requests of its cards carry (its bus, 00.0).
        command += ["-device", "pcie-pci-bridge,id=pcibr,addr=0b.0"]
        for slot in range(1, args.pci_bridge + 1):
            command += ["-device", f"virtio-rng-pci,bus=pcibr,addr={slot:02x}.0,iommu_platform=on,disable-legacy=on"]
    if args.gpu:
        # virtio-vga keeps a VGA framebuffer for the firmware's GOP and
        # leaves it at the driver's first SET_SCANOUT.
        command += ["-vga", "none", "-device",
                    f"virtio-vga,iommu_platform=on,disable-legacy=on,max_outputs={args.gpu},addr=09.0"]
    if args.hotplug:
        # A free slot: echo 'device_add virtio-rng-pci,bus=hp0,id=d,...' | nc -U <monitor>.
        command += ["-device", "pcie-root-port,id=hp0,chassis=1,addr=07.0"]
    if args.virtio_disk is not None:
        vblk = require_file(args.virtio_disk.resolve())
        command += [
            "-drive", f"if=none,id=vblk,format=raw,snapshot=on,file={qemu_path(vblk)}",
            "-device", "virtio-blk-pci,drive=vblk,iommu_platform=on,disable-legacy=on,addr=05.0",
        ]
    command += shlex.split(args.qemu or "")
    print(f"Логи QEMU: {logs}", flush=True)
    env = os.environ.copy()
    env.setdefault("TMPDIR", str(logs))
    if args.catch_panic:
        # Unattended: GDB runs QEMU without a start pause and only stops
        # on a kernel panic, writing every CPU's state to panic.log.
        command += ["-gdb", "stdio"]
        env["NOMAD_PANIC_LOG"] = str(logs / "panic.log")
        script = Path(__file__).with_name("catch_panic.py").resolve()
        os.execvpe("gdb", ["gdb", "-q", "-batch", str(require_file(build_dir / "kernel.elf")),
                           "-ex", f"target remote | exec {shlex.join(command)}",
                           "-x", str(script)], env)
    if symbols is not None:
        # GDB owns the QEMU child and exchanges packets over its stdin/stdout.
        command += ["-S", "-gdb", "stdio"]
        gdb_commands = Path(__file__).with_name("qemu.gdb").resolve()
        os.execvpe("gdb", ["gdb", str(symbols), "-ex", f"target remote | exec {shlex.join(command)}",
                           "-x", str(gdb_commands)], env)
    print(f"+ {shlex.join(command)}", flush=True)
    subprocess.run(command, env=env, check=True)


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("ожидается целое число больше нуля")
    return number


def main():
    parser = argparse.ArgumentParser(description="Запуск и отладка ядра Nomad в QEMU")
    tasks = parser.add_subparsers(dest="task", required=True)
    launch = tasks.add_parser("run", help="запустить образ в QEMU")
    launch.add_argument("--gdb", action="store_true", help="запустить QEMU из GDB с паузой на старте")
    launch.add_argument("--catch-panic", action="store_true",
                        help="под GDB без паузы: при панике ядра стек и регистры всех CPU в panic.log")
    launch.add_argument("--window", action="store_true",
                        help="показать экран гостя в окне (GTK) и принимать клавиатуру")
    launch.add_argument("--monitor", type=Path,
                        help="сокет монитора QEMU (unix): echo system_powerdown | nc -U <путь>")
    launch.add_argument("--x2apic", action="store_true",
                        help="IOMMU с EIM (VT-d) или XTSup (AMD-Vi): ядро включает x2APIC (без флага — xAPIC)")
    launch.add_argument("--amd-iommu", action="store_true", help="AMD-Vi вместо VT-d (таблица IVRS)")
    launch.add_argument("--usb-bridge", action="store_true",
                        help="xHCI за корневым портом PCIe (шина 1), как на настоящих платах")
    launch.add_argument("--cpus", type=positive_int, default=4)
    launch.add_argument("--tcg", action="store_true", help="не использовать KVM, даже если он есть")
    launch.add_argument("--smp", metavar="SPEC",
                        help="значение -smp целиком вместо --cpus: 6,sockets=2,cores=3 — APIC ID с дырами")
    launch.add_argument("--memory", type=positive_int, default=2048, help="память гостя в МиБ")
    launch.add_argument("--ovmf-code", type=Path)
    launch.add_argument("--ovmf-vars", type=Path)
    launch.add_argument("--usb-disk", type=Path, help="подключить RAW-образ как USB-накопитель")
    launch.add_argument("--usb-write", action="store_true", help="писать в --usb-disk по-настоящему (без snapshot)")
    launch.add_argument("--rng", action="store_true", help="подключить virtio-rng-pci (IOMMU)")
    launch.add_argument("--pci-bridge", type=positive_int, choices=range(1, 5), nargs="?", const=1, metavar="N",
                        help="N карт virtio-rng-pci (IOMMU) за мостом PCIe-to-PCI: одна группа изоляции")
    launch.add_argument("--qemu", metavar="ARGS", help="ещё аргументы QEMU, одной строкой")
    launch.add_argument("--gpu", type=positive_int, choices=range(1, 9), nargs="?", const=1, metavar="N",
                        help="virtio-vga вместо обычной VGA, N выходов (драйвер drv-virtio-gpu)")
    launch.add_argument("--usb-hub", type=positive_int, choices=range(1, 6), metavar="N",
                        help="USB-накопитель и клавиатура за цепочкой из N хабов (1–5, хабы USB 1.1)")
    launch.add_argument("--usb-kbd", action="store_true", help="USB-клавиатура на xHCI (sendkey в мониторе)")
    launch.add_argument("--usb-mouse", action="store_true",
                        help="USB-мышь на xHCI (mouse_move и mouse_button в мониторе)")
    launch.add_argument("--hotplug", action="store_true",
                        help="свободный слот PCIe (шина hp0) для device_add в мониторе")
    launch.add_argument("--virtio-disk", type=Path, help="подключить RAW-образ как virtio-blk-pci (IOMMU)")
    launch.add_argument("--nic", choices=("virtio", "e1000", "e1000e"), default="virtio",
                        help="сетевая карта гостей a/b (drv-net или drv-nic)")
    launch.add_argument("--net", action="store_true",
                        help="сетевая карта с выходом в сеть хоста и интернет (без ключа гость изолирован)")
    launch.add_argument("--profile", "--guest", default="synthetic", help="профиль из profiles/")
    launch.add_argument("--build-dir", type=Path, help="каталог с esp.img и kernel.elf (копия out/<профиль>)")
    args = parser.parse_args()

    machine = profiles.load(args.profile).get("qemu", {})
    selected = args.build_dir or OUT / args.profile
    if not (selected / "esp.img").is_file():
        raise RuntimeError(f"Сборка не найдена: {selected}. Выполните scripts/build.py image --profile {args.profile}.")
    run_qemu(args, selected.resolve(), machine)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(f"{error.cmd[0]} завершился с кодом {error.returncode}.")
    except (OSError, RuntimeError) as error:
        sys.exit(f"Ошибка: {error}")
    except KeyboardInterrupt:
        sys.exit(130)
