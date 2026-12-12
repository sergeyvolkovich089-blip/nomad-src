"""Shared paths and command handling for the Nomad development scripts."""

from pathlib import Path
import shlex
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / "kernel"
BOOTLOADER = KERNEL / "bootloader"
USERSPACE = ROOT / "user-servers"
ARTIFACTS = KERNEL / "target" / "nomad"
TARGET = "x86_64-unknown-none"
USER_GUESTS = ("a", "b", "usb", "console", "full", "toolchain")
GUESTS = ("synthetic", *USER_GUESTS)


def run(command, cwd=ROOT, env=None):
    command = [str(arg) for arg in command]
    print(f"+ {shlex.join(command)}", flush=True)
    subprocess.run(command, cwd=cwd, env=env, check=True)


def require_file(path):
    if not path.is_file():
        raise RuntimeError(f"Файл не найден: {path}")
    return path


def cli(main):
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(f"{error.cmd[0]} завершился с кодом {error.returncode}.", file=sys.stderr)
        return error.returncode if error.returncode > 0 else 128 - error.returncode
    except (OSError, RuntimeError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0
