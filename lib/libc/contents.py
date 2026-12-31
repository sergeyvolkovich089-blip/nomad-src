#!/usr/bin/env python3
"""What nomad's C library is made of: llvm-libc 22.1.8 limited to ISO C (C23).

Policy (LIBC.md): libc provides the ISO C standard library and nothing
else. A function is built only if it is in `iso-c.txt`; a header declares
only those functions and only the standard's types. Names reserved for
the implementation (leading `__`) carry the internal glue.

`build/configure.py` imports this module for the sources and flags and
writes one build edge per object. Run as a program it is the header step:

    contents.py STAGE INCLUDE GAPS

generates the public headers into INCLUDE (STAGE is scratch space) and
lists in GAPS the ISO functions with no implementation yet.

The compiler is zig's clang (must be 22.1.8 to match the sources).
"""

import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
VENDOR = ROOT / "vendor" / "llvm-libc"
OVERLAY = HERE / "nomad"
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
    "wchar.h": {"wchar_t", "wint_t", "mbstate_t", "size_t", "struct_tm", "FILE"},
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
                y = yaml.load((VENDOR / "include" / f"{header.strip()}.yaml").read_text(), LOADER)
                out += [f["name"] for f in y.get("functions") or [] if f["name"].startswith(n[1:])]
            else:
                out.append(n)
    return iso


SRC_DIR = {"uchar": "wchar", "errno": "errno"}

# nomad sources that hold a family of functions each.
GROUPED = {
    "src/wctype/classes.cpp": "iswalnum iswblank iswcntrl iswdigit iswgraph iswlower iswprint iswpunct iswspace "
                              "iswupper iswxdigit iswctype wctype towlower towupper towctrans wctrans",
    "src/wchar/collate.cpp": "wcscoll wcsxfrm",
    "src/wchar/wide_stdio.cpp": "fgetwc getwc getwchar ungetwc fputwc putwc putwchar fputws",
}
FAMILY = {name: OVERLAY / path for path, names in GROUPED.items() for name in names.split()}


def find_source(header, name):
    if name in FAMILY:
        return FAMILY[name]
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
        return OVERLAY / "src/errno/libc_errno.cpp"
    return None


def stage_headers(iso, available, stage, inc):
    """Copy the yaml/def tree, filter it to ISO, generate the headers."""
    if stage.exists():
        shutil.rmtree(stage)
    shutil.copytree(VENDOR / "include", stage)
    # Overlay yaml (declarations llvm-libc does not have).
    extra_dir = OVERLAY / "include"
    for header, names in iso.items():
        y_path = stage / f"{header}.yaml"
        if not y_path.exists():
            continue
        y = yaml.load(y_path.read_text(), LOADER)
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
        for f in y.get("functions") or []:
            # llvm-libc 22 forgot the const of ISO C's `const time_t *`.
            if f["name"] in ("gmtime", "gmtime_r") and f["arguments"][0]["type"] == "time_t *":
                f["arguments"][0]["type"] = "const time_t *"
        y_path.write_text(yaml.safe_dump(y, sort_keys=False))
    hdrgen = VENDOR / "utils" / "hdrgen" / "main.py"
    for header, names in iso.items():
        y_path = stage / f"{header}.yaml"
        if not y_path.exists():
            continue
        entries = [n for n in names if n in available or n in EXTERNAL]
        cmd = [sys.executable, "-B", str(hdrgen), str(y_path), "-o", str(inc / f"{header}.h")]
        # No -e at all would emit every function in the yaml; a header
        # with nothing available yet declares nothing.
        for e in entries or ["__nomad_none__"]:
            cmd += ["-e", e]
        subprocess.run(cmd, check=True)
    # Function-free headers.
    for header in ["float", "limits", "stdint", "stdckdint", "stdbit"]:
        if not (inc / f"{header}.h").exists():
            subprocess.run([sys.executable, "-B", str(hdrgen), str(stage / f"{header}.yaml"),
                            "-o", str(inc / f"{header}.h")], check=True)
    for d in ["llvm-libc-macros", "llvm-libc-types"]:
        shutil.copytree(VENDOR / "include" / d, inc / d, dirs_exist_ok=True)
    shutil.copy(VENDOR / "include" / "__llvm-libc-common.h", inc)
    # nomad's macro overrides (signal numbers, further errno codes) and
    # types: the same files the library's own sources see through -I nomad.
    for d in ["llvm-libc-macros", "llvm-libc-types"]:
        shutil.copytree(OVERLAY / "include" / d, inc / d, dirs_exist_ok=True)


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
        '-DLLVM_LIBC_FUNCTION_ATTR=[[gnu::visibility("default")]]',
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


def contents():
    """(iso, the functions built, their sources, the gaps)."""
    iso = read_iso()
    sources, available, gaps = {}, set(), []
    for header, names in iso.items():
        for n in names:
            if n in EXTERNAL or (header == "math" and EXOTIC_MATH.search(n)):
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
    srcs = list(sources) + [VENDOR / s for s in SUPPORT]
    srcs += sorted((OVERLAY / "src" / "__support").rglob("*.cpp"))
    return iso, available, list(dict.fromkeys(srcs)), gaps


def shared_exports():
    """Unversioned ELF surface: ISO C plus the reserved native CRT ABI.

    The allocator and canary live in the early executable bootstrap.
    The DSO's private arithmetic builtins are not part of this ABI.
    """
    _, available, _, _ = contents()
    private = {
        "__nomad_libc_run", "__llvm_libc_errno", "__assert_fail",
        "__cxa_atexit", "__cxa_finalize", "__cxa_thread_finalize",
        "__nomad_environ_slot", "__nomad_getprogname", "__nomad_stdio_flush_all",
        "stdin", "stdout", "stderr",
        *("__nomad_fs_" + name for name in (
            "lookup", "child", "unlink", "open", "close", "attr", "mode", "times", "resize", "space", "create",
            "link", "remove", "rename", "readlink", "canonical", "getcwd", "chdir", "readdir", "copy")),
    }
    return "{\n  global:\n" + "".join(f"    {name};\n" for name in sorted(available | private)) + "  local: *;\n};\n"


# The program entry, linked first (not part of the archive).
CRT1 = OVERLAY / "startup" / "crt1.cpp"


def main():
    stage, inc, gaps_file = map(Path, sys.argv[1:])
    iso, available, _, gaps = contents()
    if inc.exists():
        shutil.rmtree(inc)
    inc.mkdir(parents=True)
    stage_headers(iso, available, stage, inc)
    gaps_file.write_text("\n".join(gaps) + "\n")


if __name__ == "__main__":
    main()
