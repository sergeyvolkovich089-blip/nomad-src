#!/usr/bin/env python3
"""rustc and cargo that run on Nomad (ports/compilers/README.md).

After build/compilers.py: rustc is a Rust program around the same LLVM.
The source is that of the pinned release, with ports/compilers/rust/rustc.patch;
the build folder is out/rustc. The host's rustc of the same release builds
it, so both read the same libraries.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch
import toolchain
from common import COMMON, OUT, PORTS, USER, BuildError, sha256
from compilers import MEMORY, PLACE as LLVM, SDK, outdated, run
sys.path.append(str(USER / "tools/toolchain/rust-std"))
import prepare

HERE = PORTS / "compilers/rust"
PLACE = OUT / "rustc"
SOURCE = PLACE / "src"
TARGET = "x86_64-unknown-nomad"
TOOLS = USER / "tools/toolchain"
# What nobody here builds; of the tests, only the texts rustc includes.
WITHOUT = ("src/llvm-project", "src/gcc", "src/doc", "src/tools/rust-analyzer", "tests")
KEEP = ("tests/ui/attributes/doc_examples",)


def source():
    archive = fetch.archive(toolchain.VERSIONS["llvm"])
    patch = HERE / "rustc.patch"
    stamp, now = PLACE / "source.txt", f"{archive.name}\n{sha256(patch)}\n"
    if stamp.is_file() and stamp.read_text() == now:
        return
    print("распаковка rustc", flush=True)
    # The builds go too: cargo does not look whether a vendored crate changed.
    for old in (SOURCE, PLACE / "target", PLACE / "target-cargo"):
        shutil.rmtree(old, ignore_errors=True)
    SOURCE.mkdir(parents=True)
    top = toolchain.VERSIONS["llvm"]["top"]
    unpack = ("tar", "-xJf", archive, "-C", SOURCE, "--strip-components=1")
    run(*unpack, *(f"--exclude={top}/{p}" for p in WITHOUT), top)
    run(*unpack, *(f"{top}/{p}" for p in KEEP))
    run("patch", "-d", SOURCE, "-p1", "-s", "-i", patch)
    # cargo compares a vendored crate with its list of sums.
    for name in {line.split("/")[2] for line in patch.read_text().splitlines() if line.startswith("+++ b/vendor/")}:
        sums = SOURCE / "vendor" / name / ".cargo-checksum.json"
        sums.write_text(json.dumps({**json.loads(sums.read_text()), "files": {}}))
    (SOURCE / ".cargo").mkdir(exist_ok=True)
    (SOURCE / ".cargo/config.toml").write_text(
        '[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\ndirectory = "vendor"\n')
    stamp.write_text(now)


def macros():
    """rustc and the crates of macros it starts talk through one crate: the
    compiler's copy is that of std (rust-std/proc_macro/nomad.rs)."""
    made = PLACE / "library"
    shutil.rmtree(made, ignore_errors=True)
    shutil.copytree(prepare.rust_library() / "proc_macro", made / "proc_macro")
    prepare.macros(made)
    for new in made.rglob("*.rs"):
        old = SOURCE / "library" / new.relative_to(made)
        # cargo looks at the time of a file.
        if not old.is_file() or old.read_bytes() != new.read_bytes():
            shutil.copyfile(new, old)


def std(kind):
    """std by itself: what kinds there are, rust-std/prepare.py says."""
    out = PLACE / f"std-{kind}"
    run(sys.executable, "-B", TOOLS / "rust-std/prepare.py", "--sysroot", out, kind,
        CARGO_TARGET_DIR=COMMON / "cargo/user", NOMAD_SDK=SDK, ZIG=toolchain.zig())
    return out


def host():
    said = subprocess.check_output(["rustc", "-Vv"], text=True).splitlines()
    words = dict(line.split(": ", 1) for line in said[1:])
    want = toolchain.VERSIONS["rust"]
    if words["commit-hash"] != want["commit"]:
        raise BuildError(f"нужен rustc {want['version']}, а здесь {said[0]}")
    root = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    return said[0].removeprefix("rustc "), words, Path(root)


def cargo(folder, *args, sysroot, flags=(), jobs, **extra):
    """cargo for Nomad with a std of our own choice."""
    version, words, root = host()
    lld = root / "lib/rustlib" / words["host"] / "bin/rust-lld"
    env = {
        "RUSTC_BOOTSTRAP": "1", "CARGO_UNSTABLE_JSON_TARGET_SPEC": "true", "CARGO_NET_OFFLINE": "true",
        "CARGO_INCREMENTAL": "0", "CARGO_PROFILE_RELEASE_DEBUG": "0", "CARGO_PROFILE_RELEASE_PANIC": "abort",
        "CARGO_TARGET_X86_64_UNKNOWN_NOMAD_RUSTFLAGS": " ".join(map(str, (
            "--sysroot", sysroot, f"-Clinker={lld}", f"-Cmetadata={sha256(sysroot / 'libraries.txt')[:16]}", *flags))),
        "CC_x86_64_unknown_nomad": TOOLS / "nomad-rust-cc", "CXX_x86_64_unknown_nomad": HERE / "nomad-rust-cxx",
        "AR_x86_64_unknown_nomad": TOOLS / "nomad-ar",
        "NOMAD_SDK": SDK, "ZIG": toolchain.zig(),
        # rustc's own settings: src/bootstrap/src/core/build_steps/compile.rs.
        "CFG_VERSION": version, "CFG_RELEASE": words["release"], "CFG_RELEASE_CHANNEL": "stable",
        "CFG_VER_HASH": words["commit-hash"], "CFG_VER_DATE": words["commit-date"],
        "CFG_DEFAULT_CODEGEN_BACKEND": "llvm", "CFG_LIBDIR_RELATIVE": "lib", "CFG_DEFAULT_LINKER": "ld.lld",
        "CFG_COMPILER_HOST_TRIPLE": TARGET, "CFG_COMPILER_BUILD_TRIPLE": words["host"], "RUSTC_INSTALL_BINDIR": "bin",
        "LLVM_CONFIG": HERE / "llvm-config", "REAL_LIBRARY_PATH_VAR": "LD_LIBRARY_PATH",
        "LLVM_USE_LIBCXX": "1", "LLVM_STATIC_STDCPP": SDK / "lib/libc++.a", **extra,
    }
    # From its own folder: there cargo looks for .cargo/config.toml.
    run("cargo", "build", "--offline", "--release", "--target", TOOLS / f"{TARGET}.json", "-Zjson-target-spec",
        f"-j{jobs}", *args, cwd=folder, **{k: str(v) for k, v in env.items()})


def c_side():
    """A Rust program with C++ in it: crt1.o starts it, and the C libraries
    follow; what libmalloc.a would give comes from the crate nomad-c."""
    words = ["--gc-sections", "-z", "separate-code", SDK / "lib/crt1.o", LLVM / "system/libsystem.a",
             *(SDK / "lib" / f"lib{n}.a" for n in ("c++", "c", "pad", "nomad"))]
    return [f"-Clink-arg={w}" for w in words]


def with_c(folder, target, name, *args, objects=(), jobs):
    """Such a program; linked again if the C libraries are newer."""
    program = target / TARGET / "release" / name
    for old in outdated(program, objects=objects):
        # cargo keeps the file under a second name.
        for twin in [p for p in target.rglob(f"{name.replace('-', '?')}*") if p.is_file() and p.samefile(old)]:
            twin.unlink()
    cargo(folder, *args, sysroot=std("crt"), flags=[*(f"-Clink-arg={o}" for o in objects), *c_side()], jobs=jobs,
          CARGO_TARGET_DIR=target)
    return program


def probe(jobs):
    """ports/compilers/rust/probe: Rust and C++ over one runtime."""
    where = PLACE / "probe"
    where.mkdir(parents=True, exist_ok=True)
    run(SDK / "bin/nomad-clang", "compile", "--cxx", "-O2", "-std=c++20", "-Wall", "-Wextra", HERE / "probe/probe.cpp",
        "-o", where / "probe.o", ZIG=toolchain.zig(), NOMAD_SDK=SDK)
    program = with_c(HERE / "probe", where / "target", "rust-cxx-smoke", objects=[where / "probe.o"], jobs=jobs)
    shutil.copy2(program, where)
    run(COMMON / "cargo/user/release/nomad-bundle", "manifest", where / "rust-cxx-smoke.mf", "rust-cxx-smoke",
        "--grant", "fs")


def rustc(jobs):
    return with_c(SOURCE / "compiler/rustc", PLACE / "target", "rustc-main", "-p", "rustc-main", "--features", "llvm",
                  jobs=jobs)


def cargo_itself(jobs):
    """cargo has no C++ in it: a program like any other."""
    cargo(SOURCE / "src/tools/cargo", "-p", "cargo", "--bin", "cargo", sysroot=std("sdk"),
          jobs=jobs, CARGO_TARGET_DIR=PLACE / "target-cargo")
    return PLACE / "target-cargo" / TARGET / "release/cargo"


def stage(programs):
    """out/rustc/stage: the SDK folder of out/llvm/stage with Rust in it."""
    bundle = COMMON / "cargo/user/release/nomad-bundle"
    out = PLACE / "stage"
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(LLVM / "stage", out, copy_function=os.link)
    for name, file in programs.items():
        run(bundle, "trim", file, out / "bin" / name)
        manifest = out / "bin/.forks" / name / "nomad.manifest"
        manifest.parent.mkdir(parents=True)
        run(bundle, "manifest", manifest, name, "--grant", "fs", "--memory", MEMORY)
    # The std a program on Nomad links with: made for the target by its name.
    shutil.copytree(std("native") / "lib", out / "lib", dirs_exist_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=os.cpu_count())
    parser.add_argument("what", choices=["probe", "all"], nargs="?", default="all",
                        help="probe: только маленькая программа из Rust и C++")
    args = parser.parse_args()
    toolchain.check_tools(["cargo", "rustc", "tar", "xz", "patch"])
    if args.what == "probe":
        return probe(args.jobs)
    source()
    macros()
    stage({"rustc": rustc(args.jobs), "cargo": cargo_itself(args.jobs)})


if __name__ == "__main__":
    try:
        main()
    except BuildError as error:
        sys.exit(f"ошибка: {error}")
