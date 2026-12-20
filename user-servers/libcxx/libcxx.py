"""What C++'s runtime on Nomad is made of: libc++, libc++abi and libunwind
as the pinned zig ships them, with the files of this directory on top.
See README.md."""

from pathlib import Path

HERE = Path(__file__).resolve().parent

# Not for Nomad, or not in the archive: tzdb and other experimental parts,
# other platforms' branches, libc++'s threads for other systems.
ABSENT = ("libcxx/src/experimental/", "libcxx/src/support/", "libcxx/src/pstl/",
          "libcxx/src/print.cpp",
          "libcxxabi/src/cxa_noexception.cpp",  # the twin for -fno-exceptions
          "libunwind/src/Unwind-sjlj.c", "libunwind/src/Unwind-seh.cpp", "libunwind/src/Unwind-wasm.c",
          "libunwind/src/Unwind-EHABI.cpp", "libunwind/src/Unwind_AIXExtras.cpp", "libunwind/src/Unwind_AppleExtras.cpp")


def _edit(text, name, old, new):
    if text.count(old) != 1:
        raise SystemExit(f"libcxx: zig's {name} is not what libcxx.py expects: {old!r}")
    return text.replace(old, new)


def headers(zig_lib):
    """{name: bytes} of the SDK's c++/include."""
    out = {}
    for base in (Path(zig_lib) / "libcxx/include", HERE / "include"):
        for path in sorted(p for p in base.rglob("*") if p.is_file()):
            out[str(path.relative_to(base))] = path.read_bytes()
    for name in ("cxxabi.h", "__cxxabi_config.h"):
        out[name] = (Path(zig_lib) / "libcxxabi/include" / name).read_bytes()
    for name in ("unwind.h", "unwind_itanium.h", "__libunwind_config.h", "libunwind.h"):
        out[name] = (Path(zig_lib) / "libunwind/include" / name).read_bytes()
    # zig passes the settings as -D flags and cut the include out; here the
    # library and every program read the one file.
    site = "/* zig patch: instead of including __config_site, zig adds -D flags when compiling */"
    for name in ("__config", *(f"__configuration/{part}.h" for part in (
            "abi", "compiler", "experimental", "hardening", "language", "platform"))):
        out[name] = _edit(out[name].decode(), name, site, "#include <__config_site>").encode()
    out["__config"] = _edit(
        out["__config"].decode(), "__config", "#  elif defined(__wasi__) || defined(__EMSCRIPTEN__)\n"
        "#    define _LIBCPP_USING_GETENTROPY", "#  elif defined(__nomad__)\n#    define _LIBCPP_USING_GETENTROPY\n"
        "#  elif defined(__wasi__) || defined(__EMSCRIPTEN__)\n#    define _LIBCPP_USING_GETENTROPY").encode()
    name = "__locale_dir/locale_base_api.h"
    out[name] = _edit(out[name].decode(), name, "#  elif defined(__Fuchsia__)\n",
                      "#  elif defined(__nomad__)\n#    include <__locale_dir/support/nomad.h>\n"
                      "#  elif defined(__Fuchsia__)\n").encode()
    # <fstream> itself needs only ISO C FILE operations on Nomad. Keep
    # the non-standard POSIX fdopen extension out; native paths are supported.
    name = "fstream"
    stream = out[name].decode()
    stream = _edit(stream, name, "#  if _LIBCPP_HAS_FILESYSTEM && _LIBCPP_HAS_LOCALIZATION",
                   "#  if _LIBCPP_HAS_LOCALIZATION")
    stream = stream.replace("#    if _LIBCPP_STD_VER >= 17",
                            "#    if _LIBCPP_STD_VER >= 17 && _LIBCPP_HAS_FILESYSTEM")
    stream = stream.replace("#    elif _LIBCPP_LIBC_NEWLIB",
                            "#    elif _LIBCPP_LIBC_NEWLIB || defined(__nomad__)")
    stream = _edit(stream, name, "  return __do_open(fdopen(__fd, __mdstr), __mode);",
                   "  (void)__fd; // Native FILE streams have no POSIX descriptors.\n  return nullptr;")
    # Those explicit instantiations are conditional in ios.instantiations.cpp.
    stream = _edit(stream, name, "#    if _LIBCPP_AVAILABILITY_HAS_ADDITIONAL_IOSTREAM_EXPLICIT_INSTANTIATIONS_1",
                   "#    if _LIBCPP_HAS_FILESYSTEM && _LIBCPP_AVAILABILITY_HAS_ADDITIONAL_IOSTREAM_EXPLICIT_INSTANTIATIONS_1")
    stream = _edit(stream, name, "#      elif __has_include(<unistd.h>)\n  using native_handle_type",
                   "#      elif defined(__nomad__)\n  using native_handle_type = FILE*;\n#      elif __has_include(<unistd.h>)\n  using native_handle_type")
    stream = _edit(stream, name, "#      elif __has_include(<unistd.h>)\n    return fileno(__file_);",
                   "#      elif defined(__nomad__)\n    return __file_;\n#      elif __has_include(<unistd.h>)\n    return fileno(__file_);")
    out[name] = stream.encode()
    return out


def objects(zig_lib, local):
    """(source, nomad-clang flags) of every object of libc++.a."""
    zig_lib = Path(zig_lib)
    include = [f"-I{zig_lib / part}" for part in ("libcxx/src", "libcxx/src/include", "libcxx/libc", "libcxxabi/src")]
    common = ["--cxx", "-std=c++23", "-O2", "-ffunction-sections", "-fdata-sections", "-w", "-DNDEBUG",
              "-D_LIBCPP_BUILDING_LIBRARY", *include]
    kinds = {
        "libcxx": [*common, "-DLIBCXX_BUILDING_LIBCXXABI",
                   "-include", local(str(HERE / "support.h"))],
        "libcxxabi": [*common, "-D_LIBCXXABI_BUILDING_LIBRARY", "-DLIBCXXABI_USE_LLVM_UNWINDER"],
    }
    unwind = ["-O2", "-ffunction-sections", "-fdata-sections", "-funwind-tables", "-w", "-DNDEBUG",
              "-D_LIBUNWIND_IS_NATIVE_ONLY", "-D_LIBUNWIND_USE_DLADDR=0",
              local(f"-I{HERE / 'unwind'}"), f"-I{zig_lib / 'libunwind/include'}"]
    out = [(HERE / "support.cpp", [*common, "-Wall", "-Wextra", local(f"-I{HERE / 'unwind'}")]),
           (HERE / "native.cpp", [*common, "-Wall", "-Wextra"])]
    for part in ("libcxx", "libcxxabi", "libunwind"):
        for source in sorted((zig_lib / part / "src").rglob("*")):
            name = str(source.relative_to(zig_lib))
            if source.suffix not in (".cpp", ".c", ".S") or name.startswith(ABSENT) or "win32" in name \
                    or "int128_builtins" in name:
                continue
            if part != "libunwind":
                flags = kinds[part]
                if name.startswith("libcxx/src/filesystem/"):
                    flags = [*flags, local(f"-I{HERE / 'filesystem'}")]
            elif source.suffix == ".cpp":
                flags = ["--cxx", "-fno-exceptions", "-fno-rtti", *unwind]
            else:
                flags = unwind
            out.append((source, flags))
    return out
