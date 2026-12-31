#!/usr/bin/env python3
"""Writes out/build.ninja: one graph for every profile.

The inputs are data: release/*.toml (what an image holds),
build/components.toml (what the parts are made of), ports/
*/recipe.toml, build/versions.toml, and out/settings.json (the switches
of scripts/build.py). cargo and zig keep their own dependency graphs: the
graph runs them every time and goes on only from outputs that changed.
"""

import hashlib
import json
from pathlib import Path
import shlex
import sys
import tomllib

sys.dont_write_bytecode = True

import fetch
import ports
import profiles
import toolchain
from disk import STICK_GUID
from common import BUILD, COMMON, DESCRIBE, KERNEL, LIB, OUT, PORTS, PROFILES, ROOT, SDK_CRATES, SETTINGS, TARGET, \
    BuildError, write_if_changed

sys.path += [str(LIB / "libc"), str(LIB / "libcxx")]

DEFAULTS = {"net_profile": None, "syscall_trace": False, "root_guid": None, "mount_table": None}


def rel(path):
    """Paths in the graph are relative to the root, where ninja runs."""
    path = Path(path)
    if not path.is_absolute():
        return str(path)
    path = Path(*_normal(path.parts))
    return str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)


def _normal(parts):
    out = []
    for part in parts:
        if part == "..":
            out.pop()
        else:
            out.append(part)
    return out


def esc(text):
    return str(text).replace("$", "$$").replace(" ", "$ ").replace(":", "$:")


def command(*words):
    """A shell command line. `$in`, `$out` and other ninja variables
    stay as they are."""
    return " ".join(str(w) if str(w).startswith("$") else shlex.quote(str(w)).replace("$", "$$") for w in words)


class Graph:
    def __init__(self):
        self.lines = []
        self.made = {}

    def rule(self, name, cmd, **options):
        self.lines.append(f"rule {name}\n  command = {cmd}")
        self.lines += [f"  {k} = {v}" for k, v in options.items()]
        self.lines.append("")

    def build(self, outputs, rule, inputs=(), implicit=(), order_only=(), **variables):
        """One edge; asking again for the same outputs is no error, the
        parts are shared. Returns the first output."""
        outputs = [rel(o) for o in ([outputs] if isinstance(outputs, (str, Path)) else outputs)]
        text = f"build {' '.join(map(esc, outputs))}: {rule}"
        for mark, paths in (("", inputs), (" |", implicit), (" ||", order_only)):
            if paths:
                text += mark + "".join(f" {esc(rel(p))}" for p in paths)
        text += "".join(f"\n  {k} = {v}" for k, v in variables.items())
        if outputs[0] in self.made:
            if self.made[outputs[0]] != text:
                raise BuildError(f"два способа собрать {outputs[0]}")
            return outputs[0]
        self.made[outputs[0]] = text
        self.lines += [text, ""]
        return outputs[0]

    def phony(self, name, *inputs):
        self.build(name, "phony", inputs)


def files_in(directory, *patterns):
    """Files below `directory` and the directories themselves: a new or
    a removed file changes its directory's mtime."""
    found = [p for pattern in patterns or ("*",) for p in directory.rglob(pattern) if p.is_file()]
    below = [p for p in directory.rglob("*") if p.is_dir()]
    return [directory, *sorted(p for p in below if p.name != "__pycache__"),
            *sorted(p for p in found if "__pycache__" not in p.parts)]


class Build:
    """The graph. Profiles whose ports are not at hand are left out of it."""

    def __init__(self):
        self.g = Graph()
        self.settings = dict(DEFAULTS)
        if SETTINGS.is_file():
            self.settings |= json.loads(SETTINGS.read_text())
        self.parts = tomllib.loads((BUILD / "components.toml").read_text())
        self.release = tomllib.loads((BUILD / "release.toml").read_text())["number"]
        self.zig = toolchain.zig(download=False)
        self.lib_dir = toolchain.zig_lib_dir(self.zig)
        # Files whose change means another graph.
        self.sources = [BUILD, *sorted(BUILD.glob("*.py")), *sorted(BUILD.glob("*.toml")), PROFILES,
                        *sorted(PROFILES.glob("*.toml")), PORTS, LIB / "libc/contents.py", LIB / "libc/iso-c.txt",
                        LIB / "libcxx/libcxx.py"]

    # --- rules -------------------------------------------------------------

    def rules(self):
        g = self.g
        g.lines += ["ninja_required_version = 1.10", f"builddir = {rel(OUT)}", "",
                    # cargo locks its target directory anyway.
                    "pool cargo_user\n  depth = 1", "", "pool cargo_kernel\n  depth = 1", "",
                    "pool port\n  depth = 1", ""]
        step = f"{shlex.quote(sys.executable)} -B build/steps.py"
        zig = shlex.quote(str(self.zig))
        cache = f"ZIG_GLOBAL_CACHE_DIR={shlex.quote(str(COMMON / 'zig-cache'))}"
        tools = f"env {cache} ZIG={zig} NOMAD_SDK={shlex.quote(str(COMMON / 'sdk'))}"
        clang = f"{tools} {rel(ROOT / 'tools/toolchain/nomad-clang')}"
        self.bundle = rel(COMMON / "cargo/user/release/nomad-bundle")
        g.rule("configure", f"{shlex.quote(sys.executable)} -B build/configure.py", generator=1, description="граф сборки")
        g.rule("step", f"env {cache} {step} $args", restat=1, description="$what $out")
        g.rule("cargo_user", f"{step} cargo --target-dir {rel(COMMON / 'cargo/user')} $args", restat=1, pool="cargo_user",
               description="CARGO $what")
        g.rule("cargo_kernel", f"{step} cargo --target-dir {rel(COMMON / 'cargo/kernel')} $args", restat=1,
               pool="cargo_kernel", description="CARGO $what")
        g.rule("rust_std", f"{step} cargo --target-dir {rel(COMMON / 'cargo/user')} $args", restat=1, pool="cargo_user",
               description="RUST-STD $what")
        g.rule("port", f"env {cache} {step} port $args", pool="port", restat=1, description="ПОРТ $what")
        g.rule("libc_cxx", f"env {cache} {zig} clang -x c++ $flags -MD -MF $out.d -c $in -o $out", depfile="$out.d",
               deps="gcc", description="LIBC $in")
        g.rule("cc", f"{clang} compile $flags -MD -MF $out.d $in -o $out", depfile="$out.d", deps="gcc",
               description="CC $in")
        g.rule("compiler_rt", f"env {cache} {zig} build-obj -target x86_64-freestanding-none -O ReleaseSmall -fPIC -fcompiler-rt -femit-bin=$out.raw && objcopy --strip-symbol=__stack_chk_guard --strip-symbol=__stack_chk_fail $out.raw $out && rm -f $out.raw",
               description="COMPILER-RT $out")
        g.rule("link", f"{clang} $mode $in $libs -o $out", description="LINK $out")
        g.rule("nomad_zig", f"{tools} {rel(COMMON / 'sdk/bin/nomad-zig')} $in -o $out", description="ZIG $out")
        # `zig ar` adds to an archive that is there.
        g.rule("ar", f"rm -f $out && env {cache} {zig} ar rcs $out @$out.rsp", rspfile="$out.rsp", rspfile_content="$in",
               description="AR $out")
        g.rule("copy", "cp -f $in $out", description="COPY $out")
        g.rule("strip", "objcopy --strip-debug $in $out", description="STRIP $out")
        g.rule("bundle", f"{self.bundle} $args", description="BUNDLE $out")
        g.rule("mkimage", f"{rel(COMMON / 'bootloader/bin/mkimage')} $out.part $in 2> $out.log && mv -f $out.part $out "
                          "|| { cat $out.log; exit 1; }", description="MKIMAGE $out")
        g.rule("mktree", f"{rel(COMMON / 'cargo/user/release/hlfs-mktree')} $out.part $tree --size-mib $size > $out.log "
                         "&& mv -f $out.part $out || { cat $out.log; exit 1; }", description="HLFS $out")
        # A phony edge without inputs: what depends on it always runs.
        g.build("always", "phony")

    def step(self, outputs, name, args, what, **edges):
        edges["implicit"] = [*edges.get("implicit", ()), BUILD / "steps.py", BUILD / "common.py"]
        return self.g.build(outputs, "step", args=f"{name} {command(*args)}", what=what, **edges)

    def make(self, output, name, args, inputs=()):
        """An edge of the build-bundle tool."""
        self.host_tool("build-bundle", "nomad-bundle")
        return self.g.build(output, "bundle", implicit=[*inputs, self.bundle], args=command(name, *args))

    # --- Rust --------------------------------------------------------------

    def cargo(self, output, cwd, args, env=None, rule="cargo_user", tool=None, implicit=(),
              order_only=()):
        if tool is None:
            own = ["--config", rel(BUILD / "cargo-user.toml")] if cwd == ROOT else []
            tool = ("cargo", *own, "build", "--locked")
        words = ["--cwd", rel(cwd), "--out", rel(output)]
        for key, value in (env or {}).items():
            words.append(f"--env={key}={value}")
        return self.g.build(output, rule, implicit=["always", *implicit], order_only=order_only,
                            args=command(*words, "--", *tool, *args), what=Path(output).name)

    def host_tool(self, package, binary):
        return self.cargo(COMMON / "cargo/user/release" / binary, ROOT, ["--release", "-p", package, "--bin", binary])

    def rust_boot(self, binary):
        """A boot binary: one cargo call each, so the features of one
        server never reach another through a shared dependency."""
        crate = self.parts["crate"].get(binary, binary)
        env = {}
        if crate == "srv-fs" and self.settings["mount_table"]:
            env["NOMAD_FS_MOUNT_TABLE"] = self.settings["mount_table"]
        return self.cargo(COMMON / "cargo/user" / TARGET / "release" / binary, ROOT,
                          ["-p", crate, "--target", TARGET, "--features", "boot", "--bin", binary, "--release"], env)

    def rust_library(self, package, library):
        return self.cargo(COMMON / "cargo/user" / TARGET / "release" / library, ROOT,
                          ["--release", "-p", package, "--target", TARGET])

    def kernel(self):
        features = "kernel-bin" + (",syscall-trace" if self.settings["syscall_trace"] else "")
        elf = self.cargo(
            COMMON / "cargo/kernel" / TARGET / "release/nomad_kernel", KERNEL,
            ["-p", "nomad-kernel", "--features", features, "--release", "--target", TARGET],
            {"CARGO_PROFILE_RELEASE_DEBUG": "2", "CARGO_PROFILE_RELEASE_STRIP": "none",
             "CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO": "off"}, rule="cargo_kernel")
        # mkimage caps the payload at 16 MiB: symbols stay in the ELF for GDB.
        payload = self.g.build(COMMON / "kernel/kernel-boot.elf", "strip", [elf])
        return elf, payload

    def bootloader(self):
        prefix = COMMON / "bootloader"
        outputs = [prefix / "bin/BOOTX64.efi", prefix / "bin/mkimage"]
        self.step(outputs, "bootloader", ["--prefix", rel(prefix), "--zig", self.zig], "ZIG", implicit=["always"])
        return outputs

    # --- the C library and the SDK -----------------------------------------

    def sdk(self):
        """Returns (the stamp of the headers and drivers, the libraries)."""
        import contents
        import libcxx
        g, out, sdk = self.g, COMMON / "libc", COMMON / "sdk"
        overlay, vendor = contents.OVERLAY, contents.VENDOR
        headers = self.step(
            out / "headers.stamp", "libc-headers", ["--out", rel(out)], "HEADERS",
            implicit=[LIB / "libc/contents.py", LIB / "libc/iso-c.txt", *files_in(overlay / "include"),
                      *files_in(vendor / "include"), *files_in(vendor / "utils/hdrgen", "*.py")])
        flags = command(*map(self.local, contents.cflags(self.lib_dir / "include", out / "include")))

        def compile_cxx(source, pic=False):
            base, tag = (overlay, "nomad") if source.is_relative_to(overlay) else (vendor, "vendor")
            obj = out / ("pic" if pic else "obj") / tag / source.relative_to(base).with_suffix(".o")
            pic_flags = " -fPIC -ftls-model=global-dynamic" if pic else ""
            return g.build(obj, "libc_cxx", [source], implicit=[headers], flags=flags + pic_flags)

        objects = sorted(compile_cxx(s) for s in contents.contents()[2])
        self.sources += [p for p in files_in(overlay) if p.is_dir()]

        pin = toolchain.VERSIONS["wayland-protocols"]
        protocols = self.fetch(pin)
        stamp = self.step(
            COMMON / "sdk.stamp", "sdk",
            ["--out", rel(sdk), "--stamp", rel(COMMON / "sdk.stamp"), "--libc-include", rel(out / "include"),
             "--protocols", protocols, "--protocols-version", pin["version"], "--zig-lib", self.lib_dir], "SDK",
            implicit=[headers, protocols, LIB / "libc/contents.py", LIB / "libc/iso-c.txt", LIB / "libcxx/libcxx.py", *files_in(LIB / "libcxx/include"), *files_in(LIB / "libcxx/platform"), KERNEL / "userspace/libuserspace/include/nomad.h",
                      *files_in(ROOT / "include/nomad"), *files_in(LIB / "libnomad-c/include"),
                      *(p for n in ("libconsole", "libgfx", "libkeymap", "libpad") for p in files_in(LIB / f"{n}/include")),
                      *files_in(LIB / "libwayland/c/include"),
                      *files_in(LIB / "libposix/include"), ROOT / "tools/sdk/nomad.cmake", ROOT / "tools/sdk/Platform/Nomad.cmake",
                      ROOT / "tools/toolchain",
                      *sorted((ROOT / "tools/toolchain").glob("nomad-*")), *files_in(ROOT / "tools/toolchain/zig")])
        self.sdk_stamp = stamp
        lib = sdk / "lib"
        self.libc = [g.build(lib / "crt1.o", "copy", [compile_cxx(contents.CRT1)], order_only=[stamp]),
                     g.build(lib / "libc.a", "ar", objects, order_only=[stamp])]
        # Shared native C runtime. The guard and the allocator are owned by
        # the early executable bootstrap, not copied into the DSO.
        startup = overlay / "startup"
        stack_chk = overlay / "src/__support/OSUtil/nomad/stack_chk.cpp"
        pic = [compile_cxx(source, pic=True) for source in contents.contents()[2] if source != stack_chk]
        pic.append(compile_cxx(startup / "shared-entry.cpp", pic=True))
        self.shared_crt = g.build(lib / "crt1-shared.o", "copy", [compile_cxx(startup / "crt1-shared.cpp")], order_only=[stamp])
        builtins = g.build(out / "compiler-rt-pic.o", "compiler_rt", implicit=[self.lib_dir / "compiler_rt.zig"])
        self.shared_libc = g.build(lib / "libc.so", "link", [*pic, builtins],
                                   mode=command("shared", "--soname", "libc.so", "--gc-sections", "--version-script", rel(lib / "libc.exports")),
                                   implicit=[stamp])
        # libwayland's variadic half goes into both Rust archives (the
        # Rust half is already in them: libwayland/c).
        wayland = self.object(LIB / "libwayland/c/wayland-c.c",
                              ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"])
        musl = ROOT / "contrib/musl"
        ours = ["-std=c23", "-O2", "-Wall", "-Wextra", "-Werror"]
        theirs = ["-std=gnu17", "-O2", "-w", "-I", rel(musl / "shim"), "-include", rel(musl / "shim/nomad.h")]
        sources = [*((LIB / f"libposix/c/{name}.c", ours) for name in ("names", "net", "exec", "unix")),
                   *((source, theirs) for source in sorted((musl / "src").glob("*.c")))]
        posix = [self.object(source, ["--posix", *flags]) for source, flags in sources]
        posix_pic = [self.object(source, ["--posix", "--pic", *flags, "-D__llvm_libc_errno=__nomad_posix_errno_slot"])
                     for source, flags in sources]
        self.libc.append(g.build(lib / "libposix.so", "link", posix_pic,
                                 mode="shared --soname libposix.so", implicit=[stamp]))
        for name, package, extra in (("libmalloc", "mimoza-libmalloc-c", [wayland]),
                                     ("libposix", "mimoza-libposix-c", [*posix, wayland])):
            base = self.rust_library(package, f"{name}.a")
            self.libc.append(self.step(
                lib / f"{name}.a", "archive", ["--out", rel(lib / f"{name}.a"), "--base", base, "--zig", self.zig, *extra],
                "AR", implicit=[base, *extra], order_only=[stamp]))
        # The system's own client layer for native programs built outside
        # this graph (ports). Programs of the tree compile it themselves.
        self.native = g.build(lib / "libnomad.a", "ar", [*self.flavored(
            {"flavor": "client", "sources": [f"lib/libnomad-c/src/{n}.c" for n in ("nm", "fsc", "launch", "accounts", "net", "netconf", "pkg", "stream", "sound", "rate")]})], order_only=[stamp])
        # Text and tables in the shell's window.
        self.pad = g.build(lib / "libpad.a", "ar", [*self.flavored(
            {"flavor": "utility", "sources": [*(f"lib/libpad/src/{n}.c" for n in ("pad", "wire", "console")),
                                              "lib/libgfx/src/gfx.c"]})], order_only=[stamp])
        # Keyboard layouts, for whoever turns keys into text.
        self.keymap = g.build(lib / "libkeymap.a", "ar", [*self.flavored(
            {"flavor": "keymap", "sources": [f"lib/libkeymap/src/{n}.c" for n in ("keymap", "layouts")]})], order_only=[stamp])
        # The console of nsh and its children, for a terminal window.
        self.console = g.build(lib / "libconsole.a", "ar", [*self.flavored(
            {"flavor": "login", "sources": [
                *(f"lib/libconsole/src/{n}.c" for n in ("console", "keymap", "padhost", "panel", "term", "terminal")),
                *(f"lib/libkeymap/src/{n}.c" for n in ("keymap", "layouts")),
                *(f"lib/libpad/src/{n}.c" for n in ("pad", "wire", "draw")),
                *(f"lib/libgfx/src/{n}.c" for n in ("gfx", "font8x16"))]})], order_only=[stamp])
        # C++'s runtime: one archive, outside self.libc so that a C
        # program does not wait for it.
        sources = libcxx.objects(self.lib_dir, self.local)
        runtime = [self.object(source, flags) for source, flags in sources]
        self.libcxx = g.build(lib / "libc++.a", "ar", runtime, order_only=[stamp])
        runtime_pic = [self.object(source, [*flags, "--pic"]) for source, flags in sources]
        self.shared_cxx = g.build(lib / "libc++.so", "link", [*runtime_pic, builtins],
                                  mode=command("shared", "--soname", "libcxx.so", "--eh-frame-hdr",
                                               "--gc-sections"),
                                  libs=command("--no-as-needed", self.shared_libc), implicit=[self.shared_libc, stamp])
        return stamp, [*self.libc, self.libcxx, self.native, self.pad, self.console, self.shared_crt, self.shared_libc, self.shared_cxx]

    @staticmethod
    def local(flag):
        """Compiler flags with the tree's paths made relative."""
        for prefix in ("-I", ""):
            if flag.startswith(f"{prefix}{ROOT}/"):
                return prefix + rel(flag[len(prefix):])
        return flag

    # --- C programs ----------------------------------------------------------

    def object(self, source, flags, include=()):
        """One object per source and set of flags, shared by all programs."""
        words = [*flags, *(f"-I{rel(ROOT / i)}" for i in include)]
        place = rel(source).removesuffix(".c").removesuffix(".cpp")
        if Path(place).is_absolute():  # zig's own libc++ sources
            place = f"zig/{Path(place).relative_to(self.lib_dir)}"
        variant = hashlib.sha256(json.dumps(words).encode()).hexdigest()[:8]
        obj = COMMON / "obj" / f"{place}.{variant}.o"
        return self.g.build(obj, "cc", [source], implicit=[self.sdk_stamp], flags=command(*words))

    def flavored(self, part):
        flavor = self.parts["flavor"].get(part["flavor"])
        if flavor is None:
            raise BuildError(f"build/components.toml: нет набора флагов «{part['flavor']}»")
        for pattern in part["sources"]:
            found = sorted(Path(rel(p)) for p in (ROOT / pattern).parent.glob((ROOT / pattern).name))
            if not found:
                raise BuildError(f"build/components.toml: нет файлов {pattern}")
            if "*" in pattern:
                self.sources.append((ROOT / pattern).parent)
            for source in found:
                yield self.object(ROOT / source, [*flavor["flags"], *(f"-D{d}" for d in part.get("define", ()))],
                                  flavor.get("include", ()))

    def program(self, name):
        """(the ELF of a program, its grants or None)."""
        # The boot-pack/manifest alphabet does not include '+'. The SDK
        # keeps the conventional filename; the deployed SONAME is libcxx.so.
        if name == "libcxx.so":
            return rel(COMMON / "sdk/lib/libc++.so"), None
        if name in ("libposix.so", "libc.so"):
            return rel(COMMON / "sdk/lib" / name), None
        utility = self.parts["utility"]
        out = COMMON / "programs" / name
        if name in utility["commands"]:
            entry = utility["entry"].get(name, name)
            about = {"grants": utility["commands"][name], "parts": [
                {"flavor": utility["flavor"], "sources": [utility["main"]], "define": [f"NOMAD_UTILITY={entry}"]},
                {"flavor": utility["flavor"], "sources": utility["sources"]}]}
        elif name in self.parts["program"]:
            about = self.parts["program"][name]
        else:
            return None, None
        if "zig" in about:
            elf = self.g.build(out, "nomad_zig", [ROOT / about["zig"]], implicit=[self.sdk_stamp, *self.libc])
        elif "rust-std" in about:
            toolchain_dir = ROOT / "tools/toolchain"
            elf = self.cargo(COMMON / "cargo/user/x86_64-unknown-nomad/release" / name, ROOT,
                             [*about["rust-std"], "--release"], rule="rust_std",
                             tool=[sys.executable, "-B", rel(toolchain_dir / "rust-std/prepare.py")])
        else:
            objects = [o for part in about["parts"] for o in self.flavored(part)]
            if about.get("shared"):
                elf = self.g.build(out, "link", objects, mode=f"shared --soname {name}", implicit=[self.sdk_stamp])
            else:
                libs = [self.program(lib)[0] for lib in about.get("libs", ())]
                # --posix-shared adds the SDK copy and its bootstrap exports.
                link_libs = [lib for lib in libs if not (
                    "--posix-shared" in about.get("link", ()) and Path(lib).name == "libposix.so"
                )]
                cxx = "--cxx" in about.get("link", ())
                shared_crt = "--libc-shared" in about.get("link", ())
                if shared_crt:
                    link_libs = [lib for lib in link_libs if Path(lib).name not in ("libc.so", "libc++.so", "libcxx.so")]
                    sdk_libs = [self.shared_crt, self.shared_libc,
                                *[lib for lib in self.libc if Path(lib).name == "libmalloc.a"]]
                else:
                    sdk_libs = [lib for lib in self.libc if not cxx or not Path(lib).name.startswith("libposix.")]
                elf = self.g.build(out, "link", objects, mode=command("link", *about.get("link", ())),
                                   libs=" ".join(link_libs), implicit=[self.sdk_stamp, *dict.fromkeys([
                                       *sdk_libs, *([self.shared_cxx if shared_crt else self.libcxx] if cxx else []), *libs])])
        return elf, about.get("grants")

    # --- files of an image ---------------------------------------------------

    def flat(self, name):
        """A boot image: the loader's flat memory image."""
        elf = self.program(name)[0]
        if elf is None and name in ports.names():
            recipe, built = self.port(name)
            elf = built[recipe["files"][0]]
        elf = elf or self.rust_boot(name)
        out = rel(COMMON / "images" / name)
        return self.make(out, "flatten", [elf, out], [elf])

    def trimmed(self, name, elf):
        out = rel(COMMON / "files" / name)
        return self.make(out, "trim", [elf, out], [elf])

    def app_manifest(self, name, grants, libs=(), posix_root=False, plugin_dirs=(), memory=None):
        out = rel(COMMON / "files" / f"{name}.mf")
        words = [w for g in grants for w in ("--grant", g)] + [w for lib in libs for w in ("--lib", lib)]
        if posix_root:
            words += ["--fs-root", "posix"]
        if memory:
            words += ["--memory", str(memory)]
        words += [w for d in plugin_dirs for w in ("--plugin-dir", d)]
        return self.make(out, "manifest", [out, name, *words], [BUILD / "components.toml", *libs])

    def app(self, name):
        """(the file, its manifest or None) of a C program."""
        elf, grants = self.program(name)
        if elf is None:
            raise BuildError(f"build/components.toml: нет программы «{name}»")
        about = self.parts["program"].get(name, {})
        libs = [self.app(lib)[0] for lib in about.get("libs", ())]
        return self.trimmed(name, elf), None if grants is None else self.app_manifest(
            name, grants, libs, about.get("posix_root", False), about.get("plugin_dirs", ()), about.get("memory"),
        )

    def port_files(self, name):
        recipe, built = self.port(name)
        binary, *_ = recipe["files"]
        scoped = recipe.get("posix_root", False)
        libs = [self.app("libposix.so")[0]] if scoped else []
        return (
            recipe["prefix"], binary, self.trimmed(binary, built[binary]),
            self.app_manifest(binary, recipe["grants"], libs, scoped, recipe.get("plugin_dirs", ()), recipe.get("memory")),
            libs,
        )

    def driver(self, name):
        """[(the file's name, where SRV.FS serves it, the file)]: the
        ELF and its signed manifest, which is the ELF's fork."""
        about = self.parts["driver"].get(name)
        if about is None:
            raise BuildError(f"build/components.toml: нет драйвера «{name}»")
        elf = self.trimmed(f"{name}.elf", self.rust_boot(about["bin"]))
        text = ROOT / about["manifest"]
        signed = rel(COMMON / "files" / text.name)
        self.make(signed, "sign", [self.key, elf, rel(text), signed], [self.key, elf, text])
        return [(f"{name}.elf", f"/system/drv/{name}.elf", elf),
                (text.name, f"/system/drv/.forks/{name}.elf/nomad.driver", signed)]

    # --- ports -----------------------------------------------------------------

    def fetch(self, source):
        path = fetch.path_of(source)
        if path.exists():
            return str(path)
        return self.step(path, "fetch-source", [json.dumps(source, sort_keys=True)], "FETCH")

    def port(self, name):
        """(the recipe, {file name: path}) of a port."""
        recipe, place = ports.load(name), COMMON / "ports" / name
        stamp = self.sdk_stamp
        libs = [*self.libc, *(rel(COMMON / "sdk/lib" / lib) for lib in recipe.get("sdk", []))]
        archives = [self.fetch(s) for s in recipe["source"]]
        own = [*files_in(PORTS / name), BUILD / "ports.py"]
        args = command("--dir", rel(place), "--sdk", rel(COMMON / "sdk"), "--zig", self.zig, "--name", name)
        prepared = self.g.build(place / "prepared.stamp", "port", implicit=[*own, *archives, stamp], order_only=libs,
                                args=f"{args} --phase prepare", what=f"{name}: подготовка")
        files = {f: rel(place / "files" / f) for f in ports.outputs(recipe)}
        # Which of the tree's files are out of date, its own build system
        # knows best.
        always = ["always"] if "tree" in recipe else []
        self.g.build(list(files.values()), "port", implicit=[prepared, *libs, *always], args=f"{args} --phase build",
                     what=f"{name}: сборка")
        self.g.phony(f"port/{name}", *files.values())
        return recipe, files

    def full_sdk(self, stamp, libs):
        """out/sdk: the SDK to take away, with the parts of the ports."""
        parts = []
        for name in ports.names():
            recipe = ports.load(name)
            if "toolkit" in recipe:
                parts.append(self.port(name)[1][recipe["toolkit"]])
        self.host_tool("build-bundle", "nomad-bundle")
        rust = COMMON / "rust-sysroot"
        std = self.cargo(rust / "libraries.txt", ROOT, [str(rust)], rule="rust_std",
                         tool=[sys.executable, "-B", "tools/toolchain/rust-std/prepare.py", "--sysroot"])
        version = toolchain.VERSIONS["rust"]
        crates = [ROOT / "Cargo.toml", *(f for crate in SDK_CRATES.values() for f in files_in(crate))]
        self.sources += [p for p in (ROOT / "tools/sdk", *(ROOT / "tools/sdk").rglob("*")) if p.is_dir()]
        done = COMMON / "sdk-full.stamp"
        self.step(done, "full-sdk",
                  ["--out", rel(OUT / "sdk"), "--stamp", rel(done), "--base", rel(COMMON / "sdk"),
                   "--bundle", self.bundle, "--zig", self.zig, "--zig-version", toolchain.VERSIONS["zig"]["version"],
                   "--rust", rel(rust), "--rust-version", f"{version['version']} {version['commit']}",
                   *(w for part in parts for w in ("--toolkit", part))], "SDK целиком, с примерами",
                  implicit=[stamp, *libs, self.bundle, std, *parts, *files_in(ROOT / "tools/sdk"),
                            *filter(Path.is_file, [DESCRIBE]), *crates])
        self.g.phony("sdk-full", done)

    def port_apps(self, name, doors):
        """[(directory, file, manifest)]: the programs of a port's `[apps]`
        that an image with these doors has."""
        recipe, built = self.port(name)
        found = []
        for app, about in ports.apps(recipe, doors).items():
            file = Path(app)
            found.append((str(Path(recipe["prefix"]) / file.parent), self.trimmed(file.name, built[app]),
                          self.app_manifest(file.name, about["grants"], memory=about.get("memory"))))
        return found

    def port_data(self, name, doors):
        """{path on the volume: file}: what a port's steps left beside its
        program, and what it takes from its tree as it is."""
        recipe, built = self.port(name)
        for source in recipe.get("data", {}).values():
            path = ports.tree(recipe) / source
            if path.is_dir():
                self.sources += [path, *(p for p in sorted(path.rglob("*")) if p.is_dir())]
        # `#!/its/path`: whoever starts programs starts the port's own and says
        # by which name it was asked for.
        program = f"{recipe['prefix']}/{recipe['files'][0]}"
        script = self.written(COMMON / "files" / f"{name}.name", f"#!/{program}\n") if recipe.get("names") else None
        beside = [*recipe["files"][1:], *(f for a in ports.apps(recipe, doors).values() for f in a.get("files", ()))]
        return {f"{recipe['prefix']}/{f}": built[f] for f in beside} | {
            f"{recipe['prefix']}/{dest}": str(path) for dest, path in ports.data(recipe).items()} | {
            f"{recipe['prefix']}/{n}": script for n in recipe.get("names", ())}

    # --- profiles ----------------------------------------------------------------

    def profile(self, name):
        """Writes a profile's graph once. What an installer takes from it:
        {name of the boot partition's file: file}, {the volume's path: file},
        the volume's folders."""
        if name in self.made:
            return self.made[name]
        profile = self.profiles[name]
        g, out, images = self.g, OUT / name, {}
        kernel, payload = self.kernel()
        efi, mkimage = self.bootloader()
        root = self.root(name, profile) if "root" in profile else None
        if root:
            volume = g.build(out / "root.hlfs", "mktree", implicit=[root[0], self.host_tool("hlfs-tools", "hlfs-mktree")],
                             tree=rel(out / "root"), size=profile["root"].get("size_mib", 128))
        in_memory = root and profile["root"].get("in_memory", False)

        served = [f for driver in profile.get("drivers", ()) for f in self.driver(driver)]
        for entry in profile.get("fs_files", ()):
            if "file" in entry:
                served.append((Path(entry["path"]).name, entry["path"], entry["file"]))
                continue
            if "port" in entry:
                prefix, binary, file, manifest, _ = self.port_files(entry["port"])
                served.append((binary, f"/{prefix}/{binary}", file))
                served.append((f"{binary}.mf", f"/{prefix}/{binary}.mf", manifest))
                continue
            file, manifest = self.app(entry["program"])
            module = entry.get("module", entry["program"])
            served.append((module, entry["path"], file))
            if "manifest" in entry:
                served.append((f"{module}.mf", entry["manifest"], manifest))

        # The plan (grammar: srv_init::facts::parse_plan_line) and what it names.
        plan = [f"# boot plan, profile {name} (release/{name}.toml)", "# name role prio image [facts=] [modules=]"]
        pages = set()
        for entry in profile.get("boot", ()):
            line = f"{entry['name']} {entry['role']} {entry['priority']} {entry['image']}"
            images[entry["image"]] = self.flat(entry["image"])
            page = entry.get("facts")
            if entry["role"] == "net" and self.settings["net_profile"] is not None:
                page = None if self.settings["net_profile"].split() == ["dhcp"] else "net-profile"
            if page:
                line += f" facts=facts-{page}.bin"
                pages.add(page)
            if entry.get("modules"):
                line += f" modules={','.join(n for n, _, _ in served)}"
                if in_memory:
                    line += " disk=root.img"
            if entry["role"] == "exec" and profile.get("doors"):
                line += f" doors={','.join(profile['doors'])}"
            plan.append(line)
        if not profile.get("boot"):
            init = []
        else:
            guid = self.guid(name, out, [*root[1], *images.values()]) if root else None
            packed = dict(images)
            for page in sorted(pages):
                packed[f"facts-{page}.bin"] = self.facts(out, page, profile, served, guid)
            if any(e.get("modules") for e in profile["boot"]):
                for n, _, f in served:
                    if n in packed and packed[n] != f:
                        raise BuildError(f"конфликт имени модуля boot.pak: {n}; задайте отдельное module в fs_files")
                    packed[n] = f
            if in_memory:
                packed["root.img"] = self.step(out / "root.img", "memory-disk",
                                               ["--out", rel(out / "root.img"), "--root", volume, "--guid", guid], "DISK",
                                               implicit=[volume, guid, BUILD / "disk.py"])
            plan_file = self.written(out / "boot.plan", "\n".join(plan) + "\n")
            pack = self.make(out / "boot.pak", "pack",
                             [plan_file, rel(out / "boot.pak"), *(f"{n}={f}" for n, f in packed.items())],
                             [plan_file, *packed.values()])
            init = [self.cargo(COMMON / "cargo/user" / TARGET / "release/srv-init", ROOT,
                               ["-p", "srv-init", "--target", TARGET, "--features", "boot", "--release"]), pack]
            g.phony(f"{name}/userspace", *init)

        esp = g.build(out / "esp.img", "mkimage", [efi, payload, *init], implicit=[mkimage])
        symbols = g.build(out / "kernel.elf", "copy", [kernel])
        g.phony(f"{name}/image", esp, symbols)
        iso = self.step(out / "nomad.iso", "iso", ["--out", rel(out / "nomad.iso"), "--esp", esp], "ISO",
                        implicit=[esp, BUILD / "disk.py"])
        g.phony(f"{name}/iso", iso, symbols)
        if root and not in_memory:
            usb = self.step(out / "usb.img", "usb",
                            ["--out", rel(out / "usb.img"), "--esp", esp, "--root", volume, "--guid", guid], "USB",
                            implicit=[esp, volume, guid, BUILD / "disk.py"])
            g.phony(f"{name}/usb", usb, symbols)
        boot = dict(zip(("BOOTX64.EFI", "kernel.elf", "init.elf", "boot.pak"), (rel(efi), payload, *init)))
        self.made[name] = boot, *(root[2:] if root else ({}, []))
        return self.made[name]

    def install_set(self, name, target, files):
        """What an installer's image holds beside its own system
        (lib/libinstall): {path: file}. The target's own files
        are not doubled: they are copied from the running system."""
        if target not in self.profiles:
            raise BuildError(f"профиль «{name}»: installs: нет профиля «{target}»")
        if self.profiles[target].get("root", {}).get("in_memory", "root" not in self.profiles[target]):
            raise BuildError(f"профиль «{name}»: installs: у «{target}» нет тома на диске")
        boot, held, dirs = self.profile(target)
        for path, file in held.items():
            if path.startswith(("state/", "home/")):
                raise BuildError(f"профиль «{target}»: {path}: установщик не кладёт файлов в /state и /home")
            if files.get(path) != file:
                raise BuildError(f"профиль «{name}» ставит «{target}», но сам не содержит его {path}")
        plan = rel(OUT / target / "root.json")
        out = rel(OUT / name / "install.list")
        boots = [f"{file}={path}" for file, path in boot.items()]
        self.step(out, "install-list", ["--out", out, "--plan", plan, "--release", str(self.release), *boots], "LIST",
                  implicit=[plan, *boot.values(), *held.values()])
        return {"list": out} | {f"boot/{file}": path for file, path in boot.items()}

    def guid(self, name, out, held):
        target = rel(out / "root.guid")
        if pinned := self.settings["root_guid"]:
            return self.written(target, pinned.lower())
        return self.step(target, "root-guid", ["--out", target, "--profile", name, *held], "GUID", implicit=held)

    def written(self, path, text):
        """A small file the configuration itself writes."""
        write_if_changed(ROOT / path, text)
        return rel(path)

    def facts(self, out, page, profile, served, guid):
        target = rel(out / f"facts-{page}.bin")
        if page == "net-profile":
            text = self.written(out / "net.profile", self.settings["net_profile"])
            return self.make(target, "net-profile", [text, target], [text])
        texts = profile["facts"].get(page)
        if texts is None:
            raise BuildError(f"нет страницы фактов «{page}» ([facts] профиля)")
        words, inputs = [], [*texts]
        if page == "dev":
            words, inputs = ["--key", self.key], [*inputs, self.key]
        if page == "fs":
            words = [w for _, path, file in served for w in ("--fs-file", f"{path}={file}")]
            inputs += [file for _, _, file in served]
            if guid:
                words += ["--str", f"fs.root.guid={guid}"]
                lines = f"u64 fs.release {self.release}\n"
                # An installer must not take the stick it runs from.
                if "install" in profile.get("doors", ()):
                    lines += f"str fs.boot.disk {STICK_GUID}\n"
                texts = [*texts, self.written(out / "release.txt", lines)]
                inputs += [guid, texts[-1]]
        return self.make(target, "facts", [target, *words, *texts], inputs)

    def root(self, name, profile):
        """The root volume's tree: (its stamp, what it is made of, {path on
        it: file}, its folders). What the
        profile puts under `system` is one release, `/releases/<n>`: srv-fs
        shows it as `/system`, and no program can write there."""
        about, out = profile["root"], OUT / name
        files, dirs = dict(about.get("files", {})), [*about.get("dirs", ())]
        # `state`: what the system's servers keep between releases. They
        # cannot make their folders in it, srv-fs guards the names.
        # `apps` is srv-pkg's: it waits for the folder to know its volume.
        dirs += ["system/binaries", "system/drv", "system/lib", "state/auth", "state/net", "apps"]
        # Whole folders that are made outside the graph (build/compilers.py).
        for place, folder in about.get("trees", {}).items():
            if not (ROOT / folder).is_dir():
                files[place] = folder  # for ninja to name, if this profile is built
            for path in sorted((ROOT / folder).rglob("*")):
                if path.is_dir():
                    self.sources.append(path)
                else:
                    files[f"{place}/{path.relative_to(ROOT / folder)}"] = rel(path)

        def app(place, file, manifest):
            files[f"{place}/{Path(file).name}"] = file
            files[f"{place}/.forks/{Path(file).name}/nomad.manifest"] = manifest

        for cmd in profile.get("commands", ()):
            file, manifest = self.app(cmd)
            if manifest is None:
                raise BuildError(f"build/components.toml: у команды «{cmd}» нет grants")
            app("system/binaries", file, manifest)
        for driver in profile.get("drivers", ()):
            for _, served, file in self.driver(driver):
                files[served.lstrip("/")] = file
        for port in profile.get("ports", ()):
            prefix, _, file, manifest, libs = self.port_files(port)
            app(prefix, file, manifest)
            files |= {f"system/posix/lib/{Path(lib).name}": lib for lib in libs}
        # A port may also be a boot image: its program rides in the boot pack.
        booted = [e["image"] for e in profile.get("boot", ()) if e["image"] in ports.names()]
        for port in dict.fromkeys([*profile.get("ports", ()), *booted]):
            doors = profile.get("doors", ())
            files |= self.port_data(port, doors)
            for place, file, manifest in self.port_apps(port, doors):
                app(place, file, manifest)
        def placed(path):
            top, _, rest = path.partition("/")
            return f"releases/{self.release}/{rest}" if top == "system" else path

        dirs, files = sorted(placed(d) for d in dirs), {placed(place): file for place, file in files.items()}
        if target := about.get("installs"):
            files |= {placed(f"system/install/{path}"): file
                      for path, file in self.install_set(name, target, files).items()}
        plan = self.written(out / "root.json", json.dumps({"dirs": dirs, "files": files}, indent=1, sort_keys=True))
        held = [files[k] for k in sorted(files)]
        stamp = self.step(out / "root.stamp", "root-tree",
                          ["--out", rel(out / "root"), "--plan", plan, "--stamp", rel(out / "root.stamp")], "ROOT",
                          implicit=[plan, *held])
        return stamp, [plan, *dict.fromkeys(held)], files, dirs

    def write(self):
        self.rules()
        # Outside out/, where a cleanup would lose it.
        self.key = rel(ROOT / "sign/driver.key")
        if not (ROOT / self.key).exists():
            self.step(self.key, "driver-key", ["--key", self.key], "KEY")
        stamp, libs = self.sdk()
        g = self.g
        g.phony("sdk", stamp, *libs)
        self.profiles, self.made = {n: p for n, p in profiles.load_all().items() if not ports.absent(p)}, {}
        for name in self.profiles:
            self.profile(name)
        g.phony("kernel-elf", *self.kernel())
        g.phony("bootloader", *self.bootloader())
        g.phony("programs", *(self.program(n)[0] for n in (*self.parts["utility"]["commands"], *self.parts["program"])))
        self.full_sdk(stamp, libs)
        for name in ports.names():
            self.port(name)
            self.sources += [PORTS / name, PORTS / name / "recipe.toml"]
        sources = list(dict.fromkeys(self.sources))
        g.build(OUT / "build.ninja", "configure", implicit=[*sources, SETTINGS] if SETTINGS.exists() else sources)
        OUT.mkdir(exist_ok=True)
        (OUT / "build.ninja").write_text("\n".join(g.lines) + "\n")


def main():
    Build().write()


if __name__ == "__main__":
    try:
        main()
    except BuildError as error:
        sys.exit(f"Ошибка: {error}")
