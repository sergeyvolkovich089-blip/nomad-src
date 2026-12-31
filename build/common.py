"""Paths, the clean environment and file helpers of the build."""

import hashlib
import os
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
PROFILES = ROOT / "release"
KERNEL = ROOT / "sys"
BOOTLOADER = ROOT / "stand"
LIB = ROOT / "lib"
PORTS = ROOT / "ports"
# Repositories of their own, put into the tree as submodules. The system
# itself is built without them.
# An example of the SDK that is also a command of the desktop's shell.
DESCRIBE = ROOT / "giraffa/examples/describe/main.cxx"
WITHOUT = "git submodule update --init"
# The crates a program on Nomad needs beside crates.io: share/rust of the SDK.
SDK_CRATES = {
    "nomad-pad": LIB / "libpad/rust", "padabi": ROOT / "include/abi/padabi",
    "ring": ROOT / "contrib/ring",
    # Libraries at run time: libloading and what it stands on.
    "libloading": ROOT / "contrib/libloading", "nomad-dl": LIB / "nomad-dl", "libshared": LIB / "libshared",
    "libnomad": LIB / "libnomad", "libuserspace": KERNEL / "userspace/libuserspace",
    "elfobj": ROOT / "include/abi/elfobj", "bootcfg": ROOT / "include/abi/bootcfg", "fs": ROOT / "include/abi/fs",
}
OUT = ROOT / "out"
# Shared by all profiles: compiler output does not depend on the profile.
COMMON = OUT / "common"
SETTINGS = OUT / "settings.json"
TARGET = "x86_64-unknown-none"


class BuildError(RuntimeError):
    """A mistake the user can fix: shown without a traceback."""


def cache_dir():
    """Downloads: outside the tree, shared by every checkout."""
    if path := os.environ.get("NOMAD_CACHE"):
        return Path(path).resolve()
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "nomad"


# What a build step may see of the caller's environment. Everything else
# (RUSTFLAGS, CFLAGS, CPATH, CARGO_PROFILE_*...) would change the output
# behind the graph's back.
PASSED = ("PATH", "HOME", "ROOT", "TMPDIR", "XDG_CACHE_HOME", "NOMAD_CACHE", "CARGO_HOME", "RUSTUP_HOME", "CARGO_NET_OFFLINE",
          "TERM", "http_proxy", "https_proxy", "no_proxy", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
          "SSL_CERT_FILE", "SSL_CERT_DIR")


def clean_env(**extra):
    env = {name: os.environ[name] for name in PASSED if name in os.environ}
    return {**env, "LANG": "C.UTF-8", **{k: str(v) for k, v in extra.items()}}


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def write_if_changed(path, data):
    """Keeps the mtime of a file whose content stays: nothing that
    depends on it is rebuilt."""
    data = data.encode() if isinstance(data, str) else data
    path = Path(path)
    if path.is_file() and path.read_bytes() == data:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(f".{path.name}.part")
    part.write_bytes(data)
    part.replace(path)
    return True


def sync_tree(root, files):
    """Makes `root` hold exactly `files` ({relative path: source path or
    bytes}). Returns whether anything changed."""
    root = Path(root)
    changed = False
    for rel, source in files.items():
        dest = root / rel
        data = source if isinstance(source, bytes) else Path(source).read_bytes()
        changed |= write_if_changed(dest, data)
        if not isinstance(source, bytes) and os.access(source, os.X_OK) != os.access(dest, os.X_OK):
            shutil.copymode(source, dest)
    for path in sorted(root.rglob("*"), reverse=True) if root.is_dir() else ():
        if path.is_dir() and not path.is_symlink():
            if not any(path.iterdir()):
                path.rmdir()
        elif str(path.relative_to(root)) not in files:
            path.unlink()
            changed = True
    return changed
