#!/usr/bin/env python3
"""Build and verify the Nomad OS package manager (`npkg` + `srv-pkg`).

Targets:
  host        Run all workspace unit/integration/IPC/CLI tests + clippy (offline)
  nomad-host  Test the Nomad clients against the srv-fs and srv-keys cores on the host
  core-nomad  Compile all no_std crates for x86_64-unknown-none (offline)
  nomad       Build standalone nomad-target ELFs (out/nomad/{npkg,srv-pkg}.elf)
  all         host + core-nomad (default)
"""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
TARGET = "x86_64-unknown-none"


def run(cmd: list[str], cwd: Path = ROOT) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.check_call(cmd, cwd=cwd)


def build_host() -> None:
    run(["cargo", "test", "--offline"])
    run(["cargo", "clippy", "--offline", "--all-targets", "--", "-D", "warnings"])


def build_core_nomad() -> None:
    run([
        "cargo", "build", "--offline", "--release",
        "--target", TARGET,
        "-p", "npkg-format",
        "-p", "npkg-trust",
        "-p", "npkg-store",
        "-p", "npkg-abi",
        "-p", "npkg-server",
    ])


def build_nomad_host() -> None:
    nomad_dir = ROOT / "nomad-target"
    run(["cargo", "test", "--offline", "--lib"], cwd=nomad_dir)


def build_nomad() -> None:
    nomad_dir = ROOT / "nomad-target"
    run(["cargo", "build", "--offline", "--release", "--features", "boot", "--target", TARGET], cwd=nomad_dir)
    out_dir = ROOT / "out/nomad"
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in ("npkg", "srv-pkg"):
        src = nomad_dir / "target" / TARGET / "release" / name
        dst = out_dir / f"{name}.elf"
        shutil.copy2(src, dst)
        print(f"NOMAD-ELF-BUILD-OK: {dst} ({dst.stat().st_size} bytes)", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", default="all", choices=["host", "core-nomad", "nomad-host", "nomad", "all"])
    args = ap.parse_args()

    try:
        if args.target in ("host", "all"):
            build_host()
        if args.target in ("core-nomad", "all"):
            build_core_nomad()
        if args.target == "nomad-host":
            build_nomad_host()
        if args.target == "nomad":
            build_nomad()
    except subprocess.CalledProcessError as e:
        sys.exit(f"build failed: {e}")


if __name__ == "__main__":
    main()
