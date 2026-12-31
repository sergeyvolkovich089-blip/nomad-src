#!/usr/bin/env python3
"""Builds Nomad images: the front door of the graph in out/build.ninja
(scripts/README.md)."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "build"))

from common import BUILD, COMMON, KERNEL, OUT, ROOT, SETTINGS, BuildError, clean_env, write_if_changed
import fetch
import ports
import profiles
import toolchain

BASE_TOOLS = ("ninja", "objcopy", "cp", "mv")


def settings(args):
    """The switches that change the graph. They hold until the next
    build.py run: plain `ninja` goes on with the last ones."""
    net = None
    if path := getattr(args, "net_profile", None) or os.environ.get("NOMAD_NET_PROFILE"):
        boot = profiles.load(args.profile).get("boot", ())
        if not any(entry["role"] == "net" for entry in boot):
            raise BuildError(f"профиль «{args.profile}» не запускает srv-net")
        net = Path(path).read_text()
    elif os.environ.get("NOMAD_NET_DHCP") == "1":
        net = "dhcp\n"
    mount_table = os.environ.get("NOMAD_FS_MOUNT_TABLE")
    return {
        "net_profile": net,
        "syscall_trace": os.environ.get("NOMAD_SYSCALL_TRACE") == "1",
        "root_guid": os.environ.get("NOMAD_ROOT_GUID"),
        "mount_table": str(Path(mount_table).resolve()) if mount_table else None,
    }


def check_host(args):
    tools = list(BASE_TOOLS)
    if args.task == "iso":
        tools.append("xorriso")
    used = []
    if getattr(args, "profile", None) and args.task in ("iso", "usb", "image", "userspace"):
        profile = profiles.load(args.profile)
        used = [*profile.get("ports", ()), *(entry["port"] for entry in profile.get("fs_files", ()) if "port" in entry)]
    elif args.task == "port":
        used = args.name
    for port in used:
        tools += ports.load(port)["tools"]
    toolchain.check_tools(tools)
    try:
        import yaml  # noqa: F401  (the generator of libc's headers)
    except ImportError:
        raise BuildError("не хватает модуля Python: PyYAML") from None
    toolchain.check_rust()
    return toolchain.zig()


def configure():
    done = subprocess.run([sys.executable, "-B", ROOT / "build/configure.py"], cwd=ROOT, env=clean_env())
    if done.returncode:
        raise SystemExit(done.returncode)


def ninja(targets, args):
    command = ["ninja", "-f", "out/build.ninja", *targets]
    if args.jobs:
        command += ["-j", str(args.jobs)]
    if args.verbose:
        command.append("-v")
    if args.explain:
        command += ["-d", "explain"]
    done = subprocess.run(command, cwd=ROOT, env=clean_env())
    if done.returncode:
        raise SystemExit(done.returncode)


def fetch_all():
    """Everything the build ever downloads: after it no network is needed."""
    sources = [toolchain.VERSIONS["wayland-protocols"]]
    for name in ports.names():
        sources += ports.load(name)["source"]
    for source in sources:
        print(fetch.archive(source))
    manifests = [KERNEL / "Cargo.toml", ROOT / "Cargo.toml"]
    # Programs that are a workspace, and so have a lock file, of their own.
    for program in tomllib.loads((BUILD / "components.toml").read_text())["program"].values():
        words = program.get("rust-std", ())
        if "--manifest-path" in words:
            manifests.append(ROOT / words[words.index("--manifest-path") + 1])
    for manifest in dict.fromkeys(manifests):
        subprocess.run(["cargo", "fetch", "--locked", "--manifest-path", manifest], cwd=manifest.parent, env=clean_env(),
                       check=True)
    subprocess.run([sys.executable, "-B", "tools/toolchain/rust-std/prepare.py", "--fetch"], cwd=ROOT,
                   env=clean_env(CARGO_TARGET_DIR=COMMON / "cargo/user"), check=True)


def run_tests(args):
    """Host tests. The marked ones need files the graph builds."""
    ninja(["sdk", "out/common/images/srv-timer"], args)
    env = clean_env(CARGO_TARGET_DIR=COMMON / "cargo/user", NOMAD_SDK=COMMON / "sdk")
    for command in (["cargo", "test", "--locked", "--workspace"],
                    ["cargo", "test", "--locked", "-p", "srv-init", "--", "--ignored"],
                    ["sh", "tests/native/host-test.sh"]):
        print("+", " ".join(command), flush=True)
        subprocess.run(command, cwd=ROOT, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description="Сборка Nomad для x86_64 UEFI")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-j", "--jobs", type=int, help="число параллельных задач")
    common.add_argument("-v", "--verbose", action="store_true", help="показывать команды целиком")
    common.add_argument("--explain", action="store_true", help="показывать, почему шаг выполняется")
    tasks = parser.add_subparsers(dest="task", required=True)

    def image_task(name, default, text):
        task = tasks.add_parser(name, help=text, parents=[common])
        task.add_argument("--profile", "--guest", default=default, help=f"профиль из release/ (по умолчанию {default})")
        task.add_argument("--net-profile", type=Path, help="профиль IPv4, созданный netcfg")

    image_task("image", "synthetic", "загрузочный GPT/ESP-образ")
    image_task("iso", "rescue", "загрузочный EFI ISO (CD, флешка, Ventoy)")
    image_task("usb", "console", "образ USB-флешки: ESP и корневой том HLFS")
    image_task("userspace", "a", "srv-init и boot.pak")
    port = tasks.add_parser("port", help="отдельный порт", parents=[common])
    port.add_argument("name", nargs="+", help=f"имя из ports ({', '.join(ports.names())})")
    programs = tasks.add_parser("programs", help="программы на C: названные или все", parents=[common])
    programs.add_argument("program", nargs="*", help="имя из build/components.toml")
    for name, text in (("kernel", "ELF ядра с отладочными символами"), ("bootloader", "BOOTX64.efi"),
                       ("sdk", "SDK целиком: C, C++, Rust, POSIX, Zig, окна рабочего стола"),
                       ("test", "тесты пользовательской части на машине сборки"),
                       ("profiles", "показать профили"), ("fetch", "заранее скачать всё для сборки без сети"),
                       ("clean", "удалить out/")):
        tasks.add_parser(name, help=text, parents=[common])
    args = parser.parse_args()

    if args.task == "profiles":
        for name, profile in profiles.load_all().items():
            print(f"{name:12} {profile.get('description', '')}")
        return
    if args.task == "fetch":
        toolchain.zig()
        toolchain.check_rust()
        return fetch_all()

    OUT.mkdir(exist_ok=True)
    with (OUT / ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Жду другую сборку в этом дереве…", flush=True)
            fcntl.flock(lock, fcntl.LOCK_EX)
        if args.task == "clean":
            for path in OUT.iterdir():
                if path.name != ".lock":
                    shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
            return
        if profile := getattr(args, "profile", None):
            chosen = profiles.load(profile)
            if chosen.get("abstract"):
                raise BuildError(f"профиль «{profile}» — только основа для других")
            root = chosen.get("root")
            if args.task == "usb" and (root is None or root.get("in_memory")):
                raise BuildError(f"у профиля «{profile}» нет корневого тома на диске ([root])")
            if args.task == "iso" and root is not None and not root.get("in_memory"):
                raise BuildError(f"корневой том профиля «{profile}» не попадёт в ISO: нужен in_memory в [root], как у «rescue»")
            if args.task == "userspace" and "boot" not in chosen:
                raise BuildError(f"профиль «{profile}» не содержит серверов")
        check_host(args)
        write_if_changed(SETTINGS, json.dumps(settings(args), indent=1) + "\n")
        configure()
        if args.task == "test":
            return run_tests(args)
        targets = {"kernel": ["kernel-elf"], "bootloader": ["bootloader"], "sdk": ["sdk-full"],
                   "programs": [f"out/common/programs/{name}" for name in getattr(args, "program", ())] or ["programs"],
                   "port": [f"port/{name}" for name in getattr(args, "name", ())]}
        ninja(targets.get(args.task) or [f"{args.profile}/{args.task}"], args)
        results = {
            "image": [OUT / str(profile) / "esp.img", OUT / str(profile) / "kernel.elf"],
            "iso": [OUT / str(profile) / "nomad.iso"], "usb": [OUT / str(profile) / "usb.img"],
            "userspace": [OUT / str(profile) / "boot.pak"],
            "kernel": [COMMON / "cargo/kernel/x86_64-unknown-none/release/nomad_kernel"],
            "bootloader": [COMMON / "bootloader/bin/BOOTX64.efi"], "sdk": [OUT / "sdk"],
            "programs": [COMMON / "programs"], "port": [COMMON / "ports" / n for n in getattr(args, "name", ())],
        }
        for path in results[args.task]:
            print(path.relative_to(ROOT))


if __name__ == "__main__":
    try:
        main()
    except (BuildError, OSError) as error:
        sys.exit(f"Ошибка: {error}")
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode if error.returncode > 0 else 1)
    except KeyboardInterrupt:
        sys.exit(130)
