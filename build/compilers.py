#!/usr/bin/env python3
"""clang and lld that run on Nomad (ports/compilers/README.md).

LLVM is thousands of files: it has a build folder of its own, out/llvm,
which stays between runs, and is no part of the images' graph. The source
is the one in the pinned Rust release, so that rustc will share it.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch
import toolchain
from common import COMMON, OUT, PORTS, BuildError, clean_env, sha256, write_if_changed

HERE = PORTS / "compilers"
PLACE = OUT / "llvm"
SOURCE = PLACE / "src"
SDK = COMMON / "sdk"
TRIPLE = "x86_64-unknown-none-elf"
# The most a compiler and all it starts may hold, MiB: cargo has several
# rustc under it, clang itself and the linker. Unused, it costs nothing.
MEMORY = 32768
# Of the archive's src/llvm-project; tests and what nobody builds stay there.
PARTS = ("llvm", "clang", "lld", "cmake", "third-party", "libunwind/include", "libc")
WITHOUT = ("llvm/test", "llvm/unittests", "clang/test", "clang/unittests", "lld/test", "libc/test")

COMMON_OPTIONS = {
    "LLVM_TARGETS_TO_BUILD": "X86",
    **dict.fromkeys(("LLVM_INCLUDE_TESTS", "LLVM_INCLUDE_BENCHMARKS", "LLVM_INCLUDE_EXAMPLES", "LLVM_INCLUDE_DOCS",
                     "LLVM_ENABLE_ZLIB", "LLVM_ENABLE_ZSTD", "LLVM_ENABLE_LIBXML2", "LLVM_ENABLE_BINDINGS",
                     "CLANG_ENABLE_STATIC_ANALYZER"), "OFF"),
}
TARGET_OPTIONS = {
    "CMAKE_BUILD_TYPE": "MinSizeRel",
    "CMAKE_TOOLCHAIN_FILE": HERE / "llvm/Nomad.cmake",
    "LLVM_ENABLE_PROJECTS": "clang;lld",
    "LLVM_DEFAULT_TARGET_TRIPLE": TRIPLE,
    "LLVM_HOST_TRIPLE": TRIPLE,
    "LLVM_NATIVE_TOOL_DIR": PLACE / "host/bin",
    "LLVM_DISABLE_ASSEMBLY_FILES": "ON",
    "LLVM_PARALLEL_LINK_JOBS": 1,
    "CMAKE_C_FLAGS": "-ffunction-sections -fdata-sections",
    "CMAKE_CXX_FLAGS": "-ffunction-sections -fdata-sections",
    # Else --version says where this tree was cloned from.
    "LLVM_APPEND_VC_REV": "OFF",
    "CLANG_DEFAULT_LINKER": "lld",
    "CLANG_DEFAULT_CXX_STDLIB": "libc++",
    # No plugins, no backtraces: what the system has no use for yet.
    **dict.fromkeys(("LLVM_ENABLE_PLUGINS", "LLVM_ENABLE_BACKTRACES",
                     "LLVM_ENABLE_CRASH_OVERRIDES", "LLVM_ENABLE_UNWIND_TABLES", "LLVM_ENABLE_PIC",
                     "LLVM_ENABLE_LIBEDIT", "LLVM_ENABLE_LIBPFM", "LLVM_ENABLE_OCAMLDOC", "LLVM_INCLUDE_UTILS",
                     "LLVM_BUILD_TOOLS", "LLVM_BUILD_UTILS", "CLANG_ENABLE_ARCMT", "CLANG_PLUGIN_SUPPORT",
                     "CLANG_ENABLE_LIBXML2", "CLANG_INCLUDE_DOCS"), "OFF"),
}


def run(*command, cwd=None, **extra):
    done = subprocess.run([str(c) for c in command], cwd=cwd, env=clean_env(**extra))
    if done.returncode:
        raise BuildError(f"{Path(str(command[0])).name} завершился с кодом {done.returncode}")


def configure(name, options):
    where = PLACE / name
    words = [f"-D{k}={v}" for k, v in {**COMMON_OPTIONS, **options}.items()]
    # A changed option starts over: a cache keeps answers to old questions.
    asked = where / "options.txt"
    if (where / "build.ninja").is_file() and asked.is_file() and asked.read_text() == "\n".join(words):
        return
    shutil.rmtree(where, ignore_errors=True)
    where.mkdir(parents=True)
    run("cmake", "-S", SOURCE / "llvm", "-B", where, "-G", "Ninja", *words)
    asked.write_text("\n".join(words))


def source():
    """The patched source; a new archive or patch unpacks it again."""
    archive = fetch.archive(toolchain.VERSIONS["llvm"])
    patch = HERE / "llvm/llvm.patch"
    stamp, now = PLACE / "source.txt", f"{archive.name}\n{sha256(patch)}\n"
    if not stamp.is_file() or stamp.read_text() != now:
        print("распаковка LLVM", flush=True)
        shutil.rmtree(SOURCE, ignore_errors=True)
        SOURCE.mkdir(parents=True)
        top = f"{toolchain.VERSIONS['llvm']['top']}/src/llvm-project"
        run("tar", "-xJf", archive, "-C", SOURCE, "--strip-components=3",
            *(f"--exclude={top}/{p}" for p in WITHOUT), *(f"{top}/{p}" for p in PARTS))
        run("patch", "-d", SOURCE, "-p1", "-s", "-i", patch)
        stamp.write_text(now)
    for part in (HERE / "llvm/Nomad").glob("*.inc"):
        write_if_changed(SOURCE / "llvm/lib/Support/Nomad" / part.name, part.read_bytes())


def system(zig):
    """libsystem.a: the descriptor calls the sources are written against."""
    out = PLACE / "system"
    out.mkdir(parents=True, exist_ok=True)
    run(SDK / "bin/nomad-clang", "compile", "--cxx", "-O2", "-Wall", "-Wextra", "-ffunction-sections",
        "-I", HERE / "system/include", HERE / "system/system.cpp", "-o", out / "system.o", ZIG=zig, NOMAD_SDK=SDK)
    part = out / "part.a"
    part.unlink(missing_ok=True)
    run("ar", "rcsD", part, out / "system.o")
    write_if_changed(out / "libsystem.a", part.read_bytes())
    part.unlink()


def outdated(*programs, objects=()):
    """The programs older than the libraries they are linked with. Those
    are words of the linker's command line: no build system looks at them."""
    newest = max(p.stat().st_mtime for p in (PLACE / "system/libsystem.a", *objects, *(SDK / "lib").glob("*.[ao]")))
    return [p for p in programs if p.is_file() and p.stat().st_mtime < newest]


# What the SDK's programs are made of; the rest of its lib/ is for a port.
LIBRARIES = ("crt1.o", "libc++.a", "libc.a", "libmalloc.a", "libnomad.a", "libpad.a", "libposix.a")
HEADERS = ("c++/include", "c++/platform", "include", "posix/include")
# What Unix's makefiles name and libposix has already.
EMPTY = ("libm.a", "libpthread.a", "libdl.a", "librt.a", "libutil.a", "libcrypt.a")
# The words of `nomad-clang` that clang decides itself: by the file's name,
# by its own triple, by its own headers. And what is not true of a program for
# a system with a libc: a freestanding `main` without a `return` ends with any
# number, not 0.
OWN_WORDS = {"-c", "-x", "c++", "-nostdinc", "-ffreestanding", f"--target={TRIPLE}"}


def options_file(zig, language="--cxx"):
    """clang.cfg: `nomad-clang`'s command lines, for a system without it.
    One file for C and C++: libc++'s headers step aside for C. With
    `--posix`, posix.cfg: Unix's programs, C only."""
    def words(kind):
        done = subprocess.run([SDK / "bin/nomad-clang", "--print", kind, language, "--"], capture_output=True, text=True,
                              env=clean_env(ZIG=zig, NOMAD_SDK=SDK))
        if done.returncode:
            raise BuildError(f"nomad-clang --print {kind}: {done.stderr.strip()}")
        return [w for w in done.stdout.splitlines()[2:] if w != "--"]

    def moved(word):
        return word.replace(str(SDK), "<CFGDIR>/..")

    lines, rest = ["-nostdlibinc", "-nostdlib"], iter(words("compile"))
    for word in rest:
        if word in ("-isystem", "-Xclang"):
            value = next(rest)
            if word == "-Xclang" or value.startswith(str(SDK)):
                lines.append(f"{word} {moved(value)}")
        elif word not in OWN_WORDS and not word.startswith("-std="):
            lines.append(word)
    for word in words("link"):
        # A library goes last, after the program's own files.
        lines.append(("$" if word.endswith(".a") else "") + f"-Wl,{moved(word)}")
    return "\n".join(lines) + "\n"


def stage(zig):
    """out/llvm/stage: the user's SDK folder, as it lies on a volume."""
    bundle = COMMON / "cargo/user/release/nomad-bundle"
    if not bundle.is_file():
        raise BuildError("нет nomad-bundle: сначала соберите любой образ")
    out, built = PLACE / "stage", PLACE / "nomad"
    shutil.rmtree(out, ignore_errors=True)
    (out / "bin").mkdir(parents=True)
    for name, file in {"clang": "clang", "ld.lld": "lld"}.items():
        run(bundle, "trim", (built / "bin" / file).resolve(), out / "bin" / name)
        manifest = out / "bin/.forks" / name / "nomad.manifest"
        manifest.parent.mkdir(parents=True)
        run(bundle, "manifest", manifest, name, "--grant", "fs", "--memory", MEMORY)
    (out / "bin/clang.cfg").write_text(options_file(zig))
    (out / "bin/posix.cfg").write_text(options_file(zig, "--posix") + "-L<CFGDIR>/../posix/lib\n")
    for part in ("bin", "share"):
        shutil.copytree(HERE / "system" / part, out / part, dirs_exist_ok=True)
    for name in HEADERS:
        shutil.copytree(SDK / name, out / name)
    resources = next((built / "lib/clang").iterdir())
    shutil.copytree(resources / "include", out / "lib/clang" / resources.name / "include")
    for name in LIBRARIES:
        shutil.copy2(SDK / "lib" / name, out / "lib" / name)
    (out / "posix/lib").mkdir()
    for name in EMPTY:
        (out / "posix/lib" / name).write_bytes(b"!<arch>\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=os.cpu_count())
    parser.add_argument("--configure", action="store_true", help="только подготовить папку сборки")
    parser.add_argument("targets", nargs="*", default=["clang", "lld", "clang-resource-headers"])
    args = parser.parse_args()
    toolchain.check_tools(["cmake", "ninja", "clang", "clang++", "tar", "xz", "patch", "ar"])
    if not (SDK / "lib/libc++.a").is_file():
        raise BuildError("сначала соберите SDK: python3 scripts/build.py sdk")
    zig = toolchain.zig()
    source()
    configure("host", {"CMAKE_BUILD_TYPE": "Release", "CMAKE_C_COMPILER": "clang", "CMAKE_CXX_COMPILER": "clang++",
                       "LLVM_ENABLE_PROJECTS": "clang"})
    run("ninja", "-C", PLACE / "host", f"-j{args.jobs}", "llvm-min-tblgen", "llvm-tblgen", "clang-tblgen")
    system(zig)
    configure("nomad", {**TARGET_OPTIONS, "NOMAD_SDK": SDK, "NOMAD_ZIG": zig, "NOMAD_SYSTEM": PLACE / "system"})
    if not args.configure:
        for program in outdated(*(PLACE / "nomad/bin").glob("*")):
            program.unlink()
        run("ninja", "-C", PLACE / "nomad", f"-j{args.jobs}", *args.targets)
        stage(zig)


if __name__ == "__main__":
    try:
        main()
    except BuildError as error:
        sys.exit(f"ошибка: {error}")
