#!/usr/bin/env python3
"""Build nomad's C library: llvm-libc 22.1.8 limited to ISO C (C23).

Policy (LIBC.md): libc provides the ISO C standard library and nothing
else. A function is built only if it is in `iso-c.txt`; a header declares
only those functions and only the standard's types. Names reserved for
the implementation (leading `__`) carry the internal glue.

Outputs, under `user-servers/target/libc/`:
    include/   the public headers
    lib/libc.a the library
    gaps.txt   ISO functions with no implementation yet

Usage: build.py [--jobs N] [--clean] [--only-headers] [--sdk DIR]

--sdk DIR also assembles the C SDK (LIBC.md §7): DIR/include (libc's
headers, <nomad.h>, <nomad/*.h>) and DIR/lib (crt1.o, libc.a,
libmalloc.a).
The compiler is zig's clang (must be 22.1.8 to match the sources).
"""

import argparse
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
VENDOR = ROOT / "vendor" / "llvm-libc"
OVERLAY = HERE / "nomad"
OUT = ROOT / "target" / "libc"
NAMESPACE = "__llvm_libc_22_1_8_"

# Provided outside libc.a, by libmalloc (declared in stdlib.h).
EXTERNAL = {"malloc", "calloc", "realloc", "free", "aligned_alloc",
            "free_sized", "free_aligned_sized"}

# Exotic math variants llvm-libc tags `stdc` but C23 does not require
# (the _FloatN and decimal interfaces are optional annexes).
# Needs llvm-libc's 80-bit long double support, which 22.1.8 lacks.
NEEDS_LONG_DOUBLE = {"atan2l"}

EXOTIC_MATH = re.compile(r"(f16|f128|bf16|f32|f64|f80|d32|d64|d128)$")

# Types each header may expose (the standard's own; `__`-names are the
# implementation's and stay).
STD_TYPES = {
    "assert.h": set(),
    "ctype.h": set(),
    "errno.h": set(),
    "fenv.h": {"fenv_t", "fexcept_t", "femode_t"},
    "float.h": set(),
    "inttypes.h": {"imaxdiv_t"},
    "limits.h": set(),
    "locale.h": {"struct lconv"},
    "math.h": {"float_t", "double_t"},
    "setjmp.h": {"jmp_buf"},
    "signal.h": {"sig_atomic_t"},
    "stdbit.h": set(),
    "stdckdint.h": set(),
    "stdint.h": set(),
    "stdio.h": {"FILE", "fpos_t", "size_t", "off_t"},
    "stdlib.h": {"div_t", "ldiv_t", "lldiv_t", "size_t", "wchar_t"},
    "string.h": {"size_t"},
    "time.h": {"clock_t", "time_t", "struct tm", "struct timespec", "size_t"},
    "uchar.h": {"mbstate_t", "size_t", "char8_t", "char16_t", "char32_t"},
    "wchar.h": {"wchar_t", "wint_t", "mbstate_t", "size_t", "struct tm", "FILE"},
    "wctype.h": {"wint_t", "wctype_t", "wctrans_t"},
}

# Support objects every program may need (not entry points themselves).
# The platform layer itself (libc/nomad/src/__support) is added whole.
SUPPORT = [
    "src/__support/File/file.cpp",
    "src/__support/CPP/new.cpp",
    "src/__support/StringUtil/error_to_string.cpp",
    "src/__support/wchar/mbrtowc.cpp", # the multibyte calls (with the overlay's character_converter)
    "src/__support/wchar/wcrtomb.cpp",
    "src/stdlib/rand_util.cpp",  # rand and srand share the seed
    "src/time/time_utils.cpp",  # gmtime, localtime, mktime share it
]


def zig_resource_dir():
    out = subprocess.run(["zig", "env"], capture_output=True, text=True, check=True).stdout
    m = re.search(r'\.lib_dir\s*=\s*"([^"]+)"', out)
    if not m:
        sys.exit("cannot find zig's lib_dir")
    return Path(m.group(1)) / "include"


def read_iso():
    """header -> ordered list of function names."""
    iso = {}
    for line in (HERE / "iso-c.txt").read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        header, _, names = line.partition(":")
        out = iso.setdefault(header.strip(), [])
        for n in names.split():
            if n.startswith("@"):
                out += [n[1:], n[1:] + "f", n[1:] + "l"]
            elif n.startswith("*"):
                y = yaml.safe_load((VENDOR / "include" / f"{header.strip()}.yaml").read_text())
                out += [f["name"] for f in y.get("functions") or [] if f["name"].startswith(n[1:])]
            else:
                out.append(n)
    return iso


SRC_DIR = {"uchar": "wchar", "errno": "errno"}


def find_source(header, name):
    d = SRC_DIR.get(header, header)
    for c in [
        OVERLAY / "src" / d / f"{name}.cpp",
        VENDOR / "src" / d / "generic" / f"{name}.cpp",
        VENDOR / "src" / d / "x86_64" / f"{name}.cpp",
        VENDOR / "src" / d / f"{name}.cpp",
    ]:
        if c.exists():
            return c
    if header == "errno" and name == "__llvm_libc_errno":
        return VENDOR / "src/errno/libc_errno.cpp"
    return None


def stage_headers(iso, available, inc):
    """Copy the yaml/def tree, filter it to ISO, generate the headers."""
    stage = OUT / "stage"
    if stage.exists():
        shutil.rmtree(stage)
    shutil.copytree(VENDOR / "include", stage)
    # Overlay yaml (declarations llvm-libc does not have).
    extra_dir = OVERLAY / "include"
    for header, names in iso.items():
        y_path = stage / f"{header}.yaml"
        if not y_path.exists():
            continue
        y = yaml.safe_load(y_path.read_text())
        merges = list(y.get("merge_yaml_files") or [])
        extra = extra_dir / f"{header}.yaml"
        if extra.exists():
            shutil.copy(extra, stage / f"{header}-nomad.yaml")
            merges.append(f"{header}-nomad.yaml")
        y["merge_yaml_files"] = merges
        allowed = STD_TYPES.get(f"{header}.h")
        if allowed is not None:
            y["types"] = [t for t in y.get("types") or []
                          if t["type_name"] in allowed or t["type_name"].startswith("__")]
        y_path.write_text(yaml.safe_dump(y, sort_keys=False))
    hdrgen = VENDOR / "utils" / "hdrgen" / "main.py"
    for header, names in iso.items():
        y_path = stage / f"{header}.yaml"
        if not y_path.exists():
            continue
        entries = [n for n in names if n in available or n in EXTERNAL]
        cmd = [sys.executable, str(hdrgen), str(y_path), "-o", str(inc / f"{header}.h")]
        # No -e at all would emit every function in the yaml; a header
        # with nothing available yet declares nothing.
        for e in entries or ["__nomad_none__"]:
            cmd += ["-e", e]
        subprocess.run(cmd, check=True)
    # Function-free headers.
    for header in ["float", "limits", "stdint", "stdckdint", "stdbit"]:
        if not (inc / f"{header}.h").exists():
            subprocess.run([sys.executable, str(hdrgen), str(stage / f"{header}.yaml"),
                            "-o", str(inc / f"{header}.h")], check=True)
    for d in ["llvm-libc-macros", "llvm-libc-types"]:
        shutil.copytree(VENDOR / "include" / d, inc / d, dirs_exist_ok=True)
    shutil.copy(VENDOR / "include" / "__llvm-libc-common.h", inc)
    # nomad's macro overrides (signal numbers, further errno codes): the
    # same files the library's own sources see through -I nomad.
    shutil.copytree(OVERLAY / "include" / "llvm-libc-macros", inc / "llvm-libc-macros",
                    dirs_exist_ok=True)


def cflags(resource, inc):
    return [
        "--target=x86_64-unknown-none-elf", "-resource-dir", str(resource.parent.parent),
        "-std=c++20", "-O2", "-fPIE",
        "-ffreestanding", "-nostdinc", "-nostdlib", "-fno-builtin",
        "-ffunction-sections", "-fdata-sections",  # programs link with --gc-sections
        "-fno-exceptions", "-fno-rtti", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-fno-lax-vector-conversions",
        "-fno-omit-frame-pointer", "-fstack-protector-strong", "-Xclang", "-fstack-clash-protection",
        "-ftrivial-auto-var-init=pattern",
        "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wconversion", "-Wno-sign-conversion",
        "-DLIBC_FULL_BUILD", f"-DLIBC_NAMESPACE={NAMESPACE}",
        "-DLIBC_COPT_PUBLIC_PACKAGING",
        "-DLIBC_TARGET_OS_IS_NOMAD",
        "-DLIBC_THREAD_MODE=LIBC_THREAD_MODE_PLATFORM",
        "-DLIBC_ERRNO_MODE=LIBC_ERRNO_MODE_THREAD_LOCAL",
        "-DLIBC_ADD_NULL_CHECKS",
        "-DLIBC_QSORT_IMPL=LIBC_QSORT_QUICK_SORT",
        "-DLIBC_COPT_STRING_LENGTH_IMPL=element",
        "-DLIBC_COPT_FIND_FIRST_CHARACTER_IMPL=element",
        "-DLIBC_MATH=0",
        "-DLIBC_CONF_WCTYPE_MODE=LIBC_WCTYPE_MODE_ASCII",
        "-DLIBC_COPT_RAW_MUTEX_DEFAULT_SPIN_COUNT=100",
        f"-I{OVERLAY}", f"-I{VENDOR}",
        "-isystem", str(ROOT.parent / "kernel" / "userspace" / "libuserspace" / "include"),
        "-isystem", str(ROOT / "include"),  # nomad/ring.h, nomad/fsfile.h, nomad/proto
        "-isystem", str(inc), "-isystem", str(resource),
    ]


def compile_one(src, obj, flags):
    dep = obj.with_suffix(".d")
    if obj.exists() and dep.exists():
        try:
            deps = dep.read_text().replace("\\\n", " ").split(":", 1)[1].split()
            t = obj.stat().st_mtime
            if all(Path(d).stat().st_mtime <= t for d in deps):
                return src, None
        except (OSError, IndexError):
            pass
    obj.parent.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["zig", "clang", "-x", "c++", *flags, "-MD", "-MF", str(dep), "-c", str(src), "-o", str(obj)],
                       capture_output=True, text=True)
    return src, (r.stderr if r.returncode else None)


def assemble_posix(sdk):
    """The POSIX world for ported programs (`nomad-clang ... --posix`):
    libposix's headers and libposix.a (libposix + libmalloc's heap + the
    bare-named wrappers of libposix/c/*.c). Native programs never
    see it; libc itself stays ISO C."""
    subprocess.run(["cargo", "build", "--release", "-p", "mimoza-libposix-c",
                    "--target", "x86_64-unknown-none"], cwd=ROOT, check=True)
    posix = ROOT / "libposix"
    shutil.copytree(posix / "include", sdk / "posix" / "include",
                    ignore=shutil.ignore_patterns("README"))
    archive = sdk / "lib" / "libposix.a"
    shutil.copy(ROOT / "target" / "x86_64-unknown-none" / "release" / "libposix.a", archive)
    driver = ROOT / "tools/toolchain/nomad-clang"
    objects = []
    for source in ("names", "net"):
        obj = OUT / f"posix-{source}.o"
        subprocess.run([sys.executable, str(driver), "compile", "--posix", "-std=c23", "-O2",
                        "-Wall", "-Wextra", "-Werror", str(posix / "c" / f"{source}.c"), "-o", str(obj)],
                       check=True, env={**os.environ, "NOMAD_SDK": str(sdk)})
        objects.append(str(obj))
    subprocess.run(["zig", "ar", "rs", str(archive), *objects, str(OUT / "wayland-c.o")], check=True)


def assemble_sdk(sdk, inc, lib):
    """The C SDK: headers and the three link inputs (LIBC.md §7)."""
    subprocess.run(["cargo", "build", "--release", "-p", "mimoza-libmalloc-c",
                    "--target", "x86_64-unknown-none"], cwd=ROOT, check=True)
    if sdk.exists():
        shutil.rmtree(sdk)
    shutil.copytree(inc, sdk / "include")
    shutil.copy(ROOT.parent / "kernel" / "userspace" / "libuserspace" / "include" / "nomad.h",
                sdk / "include" / "nomad.h")
    # The wire headers; session.h is libposix's C transport, not libc's.
    shutil.copytree(ROOT / "include" / "nomad", sdk / "include" / "nomad",
                    ignore=shutil.ignore_patterns("session.h"), dirs_exist_ok=True)
    (sdk / "lib").mkdir(parents=True)
    for name in ["crt1.o", "libc.a"]:
        shutil.copy(lib / name, sdk / "lib" / name)
    shutil.copy(ROOT / "target" / "x86_64-unknown-none" / "release" / "libmalloc.a",
                sdk / "lib" / "libmalloc.a")
    # libwayland's C ABI: the stock headers (plus wayland-nomad.h) and
    # its variadic half, compiled as ISO C into both Rust archives (the
    # Rust half is already in them: libwayland/c).
    wayland = ROOT / "libwayland" / "c"
    for h in (wayland / "include").glob("*.h"):
        shutil.copy(h, sdk / "include" / h.name)
    subprocess.run([sys.executable, str(ROOT / "tools/toolchain/nomad-clang"), "compile", "-std=c11", "-O2",
                    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", str(wayland / "wayland-c.c"),
                    "-o", str(OUT / "wayland-c.o")],
                   check=True, env={**os.environ, "NOMAD_SDK": str(sdk)})
    subprocess.run(["zig", "ar", "rs", str(sdk / "lib" / "libmalloc.a"), str(OUT / "wayland-c.o")], check=True)
    assemble_posix(sdk)
    (sdk / "bin").mkdir()
    toolchain = ROOT / "tools/toolchain"
    for name in ("nomad-clang", "nomad-zig"):
        driver = sdk / "bin" / name
        shutil.copy(toolchain / name, driver)
        driver.chmod(0o755)
    zig_package = sdk / "share/nomad/zig"
    zig_package.mkdir(parents=True)
    for name in ("nomad.zig", "io.zig"):
        shutil.copy(toolchain / "zig" / name, zig_package)
    print(f"sdk: {sdk}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--clean", action="store_true")
    ap.add_argument("--only-headers", action="store_true")
    ap.add_argument("--keep-going", action="store_true")
    ap.add_argument("--sdk", type=Path, help="assemble the C SDK into this directory")
    args = ap.parse_args()
    if args.clean and OUT.exists():
        shutil.rmtree(OUT)
    inc, objdir, lib = OUT / "include", OUT / "obj", OUT / "lib"
    for d in (inc, objdir, lib):
        d.mkdir(parents=True, exist_ok=True)

    iso = read_iso()
    sources, available, gaps = {}, set(), []
    for header, names in iso.items():
        for n in names:
            if n in EXTERNAL:
                continue
            if header == "math" and EXOTIC_MATH.search(n):
                continue
            if n in NEEDS_LONG_DOUBLE:
                gaps.append(f"{header}: {n} (80-bit long double)")
                continue
            src = find_source(header, n)
            if src is None:
                gaps.append(f"{header}: {n}")
            else:
                available.add(n)
                sources[src] = True
    (OUT / "gaps.txt").write_text("\n".join(gaps) + "\n")
    stage_headers(iso, available, inc)
    if args.only_headers:
        print(f"headers: {inc}; {len(available)} functions, {len(gaps)} gaps")
        return

    srcs = list(sources) + [VENDOR / s for s in SUPPORT]
    srcs += sorted((OVERLAY / "src" / "__support").rglob("*.cpp"))
    flags = cflags(zig_resource_dir(), inc)
    objs, failed = [], []

    def obj_for(src):
        rel = src.relative_to(OVERLAY if src.is_relative_to(OVERLAY) else VENDOR)
        tag = "nomad" if src.is_relative_to(OVERLAY) else "vendor"
        return objdir / tag / rel.with_suffix(".o")

    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
        futs = [ex.submit(compile_one, s, obj_for(s), flags) for s in srcs]
        for f in concurrent.futures.as_completed(futs):
            src, err = f.result()
            if err:
                failed.append((src, err))
            else:
                objs.append(obj_for(src))
    for src, err in failed:
        print(f"--- {src}\n{err[:3000]}", file=sys.stderr)
    if failed and not args.keep_going:
        sys.exit(f"{len(failed)} of {len(srcs)} failed")
    archive = lib / "libc.a"
    if archive.exists():
        archive.unlink()
    subprocess.run(["zig", "ar", "rcs", str(archive), *map(str, sorted(objs))], check=True)
    # The program entry, linked first (not part of the archive).
    _, err = compile_one(OVERLAY / "startup" / "crt1.cpp", objdir / "nomad" / "startup" / "crt1.o", flags)
    if err:
        sys.exit(f"crt1.cpp failed:\n{err[:3000]}")
    shutil.copy(objdir / "nomad" / "startup" / "crt1.o", lib / "crt1.o")
    if args.sdk:
        assemble_sdk(args.sdk, inc, lib)
    print(f"libc.a: {len(objs)} objects, {len(available)} ISO functions, "
          f"{len(gaps)} gaps (gaps.txt), {len(failed)} failed")


if __name__ == "__main__":
    main()
