#!/usr/bin/env python3
"""The packages of the profile `pkg`, into out/pkg-test: make.py, then build.py usb --profile pkg.

test.key is public, as this file is: only this profile's srv-keys trusts it
(profiles/files/pkg-keys.txt). `pkg-smoke` installs them in the guest."""

from pathlib import Path
import os
import random
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT, PROGRAMS = ROOT / "out/pkg-test", ROOT / "out/common/programs"
MIB = 1 << 20


def main():
    for words in (("programs", "dyn-smoke", "libsmoke.so"), ("port", "jove")):
        subprocess.run([sys.executable, "scripts/build.py", *words], cwd=ROOT, check=True)
    smoke = "out/common/cargo/user/x86_64-unknown-nomad/release/pkg-smoke"
    subprocess.run(["ninja", "-f", "out/build.ninja", smoke], cwd=ROOT, check=True)
    tool = ["cargo", "run", "--locked", "-q", "-p", "npkg-cli", "--"]
    work = OUT.with_name("pkg-test-work")
    for folder in (OUT, work):
        folder.mkdir(parents=True, exist_ok=True)

    def npkg(*words):
        subprocess.run([*tool, *map(str, words)], cwd=ROOT / "user-servers", check=True, stdout=subprocess.DEVNULL,
                       env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "out/common/cargo/user")})

    def pack(name, version, kind, files, key="test.key", file=None):
        npkg("pack", "--kind", kind, "--name", name, "--version", version, "--key", HERE / key,
             *(w for f in files for w in ("--file", f)), "--out", OUT / (file or f"{name}-{version}.npk"))

    # A theme is data alone: something to write for a while.
    noise = random.Random(1)
    for name in ("big", "huge"):
        blob = work / f"{name}.bin"
        blob.write_bytes(noise.randbytes((8 if name == "big" else 24) * MIB))
        pack(name, "1.0", "theme", [f"asset:noise.bin={blob}"])
    # A program with a library of its own, twice.
    pack("libsmoke", "1.0", "library", [f"lib:lib/libsmoke.so={PROGRAMS / 'libsmoke.so'}"])
    for version in ("1.0", "2.0"):
        (work / f"version-{version}").write_text(version)
        spec = work / f"dyn-{version}.spec"
        spec.write_text(f"""[package]
name = "dyn"
version = "{version}"
kind = "app"
description = "a program with a library of its own"
[capabilities]
grants = ["fs"]
[files]
exe:bin/dyn = "{PROGRAMS / 'dyn-smoke'}"
asset:res/version = "{work / f'version-{version}'}"
""")
        npkg("build", spec, "--key", HERE / "test.key", "--lib-dir", PROGRAMS, "--out", OUT / f"dyn-{version}.npk")
    # A program for the whole screen, `npkg run !edit`, and one that goes on
    # until Ctrl+C, `npkg run sleeper wait`.
    for name, program in (("edit", "out/common/ports/jove/files/jove"), ("sleeper", smoke)):
        spec = work / f"{name}.spec"
        spec.write_text(f"""[package]
name = "{name}"
version = "1.0"
kind = "app"
[capabilities]
grants = ["fs"]
[files]
exe:bin/{name} = "{ROOT / program}"
""")
        npkg("build", spec, "--key", HERE / "test.key", "--out", OUT / f"{name}-1.0.npk")
    # What must be refused: another's signature, and a byte that changed.
    pack("stranger", "1.0", "theme", [f"asset:version={work / 'version-1.0'}"], key="stranger.key")
    good = bytearray((OUT / "dyn-2.0.npk").read_bytes())
    good[len(good) // 2] ^= 1
    (OUT / "damaged.npk").write_bytes(good)
    print(*(f"{p.name}: {p.stat().st_size}" for p in sorted(OUT.iterdir())), sep="\n")


if __name__ == "__main__":
    main()
