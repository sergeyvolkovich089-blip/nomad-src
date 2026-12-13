"""The pinned compilers and the host tools the build needs."""

from pathlib import Path
import platform
import re
import shutil
import subprocess
import tomllib

import fetch
from common import BUILD, ROOT, BuildError, cache_dir, clean_env

VERSIONS = tomllib.loads((BUILD / "versions.toml").read_text())


def output(*command):
    return subprocess.run(command, cwd=ROOT, env=clean_env(), capture_output=True, text=True).stdout


def zig(download=True):
    """The pinned zig: the one in PATH if it is that version, else a
    private copy in the cache."""
    pin = VERSIONS["zig"]
    found = shutil.which("zig")
    if found and output(found, "version").strip() == pin["version"]:
        return Path(found)
    host = f"{platform.machine()}-{platform.system().lower()}"
    private = cache_dir() / "toolchains" / f"zig-{host}-{pin['version']}"
    if not (private / "zig").is_file():
        if host not in pin:
            raise BuildError(f"нужен Zig {pin['version']}; для {host} в build/versions.toml нет архива")
        if not download:
            raise BuildError(f"нужен Zig {pin['version']}: python3 scripts/build.py fetch")
        fetch.unpack(fetch.archive(pin[host]), private)
    return private / "zig"


def zig_lib_dir(zig_path):
    found = re.search(r'\.lib_dir\s*=\s*"([^"]+)"', output(zig_path, "env"))
    if not found:
        raise BuildError("zig env не сообщил lib_dir")
    return Path(found[1])


def check_rust():
    """rustup reads rust-toolchain.toml; a distribution's rustc does not."""
    pin = VERSIONS["rust"]
    if not shutil.which("cargo") or not shutil.which("rustc"):
        raise BuildError("нет cargo и rustc: установите rustup (https://rustup.rs)")
    result = subprocess.run(["rustc", "-Vv"], cwd=ROOT, env=clean_env(), stdout=subprocess.PIPE, text=True)
    if f"commit-hash: {pin['commit']}" not in result.stdout:
        have = (result.stdout.splitlines() or ["неизвестно"])[0]
        raise BuildError(f"нужен rustc {pin['version']} ({pin['commit'][:9]}), а найден: {have}")


def check_tools(tools):
    missing = sorted(t for t in set(tools) if not shutil.which(t))
    if missing:
        raise BuildError(f"не хватает программ: {', '.join(missing)} (см. scripts/README.md)")
