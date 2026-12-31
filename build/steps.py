#!/usr/bin/env python3
"""The build steps that are more than one command. Ninja runs them
(build/configure.py writes the calls); each reads the named inputs and
writes the named outputs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import uuid

sys.dont_write_bytecode = True

sys.path.append(str(Path(__file__).resolve().parents[1] / "user-servers/libcxx"))
sys.path.append(str(Path(__file__).resolve().parents[1] / "user-servers/libc"))

import contents
import disk
import fetch
import libcxx
import ports
from common import BOOTLOADER, ROOT, SDK_CRATES, USER, BuildError, clean_env, sync_tree, write_if_changed


def quiet(command, cwd, env, outputs):
    """Runs a tool with its own freshness check on every build. What it
    prints is shown if it rebuilt an output or failed."""
    before = [p.stat().st_mtime_ns if p.exists() else None for p in outputs]
    done = subprocess.run(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    after = [p.stat().st_mtime_ns if p.exists() else None for p in outputs]
    if done.returncode or before != after:
        sys.stdout.buffer.write(done.stdout)
        sys.stdout.flush()
    if done.returncode:
        sys.exit(done.returncode)
    if None in after:
        raise BuildError(f"{command[0]} не создал {outputs[after.index(None)]}")


def cargo(args):
    env = dict(pair.split("=", 1) for pair in args.env)
    quiet(args.command, args.cwd, clean_env(CARGO_TARGET_DIR=args.target_dir.resolve(), CARGO_TERM_COLOR="never", **env),
          [p.resolve() for p in args.out])


def bootloader(args):
    prefix = args.prefix.resolve()
    quiet([args.zig, "build", "image-tools", "--prefix", prefix, "--cache-dir", prefix / "cache"], BOOTLOADER,
          clean_env(ZIG_GLOBAL_CACHE_DIR=os.environ["ZIG_GLOBAL_CACHE_DIR"]),
          [prefix / "bin/BOOTX64.efi", prefix / "bin/mkimage"])


def stamp(path, changed):
    if changed or not path.exists():
        path.write_text("")


def libc_headers(args):
    """Generates the headers aside and takes over the ones that differ."""
    scratch = args.out / "generated"
    fresh = scratch / "include"
    subprocess.run([sys.executable, "-B", USER / "libc/contents.py", scratch / "stage", fresh, args.out / "gaps.txt"],
                   check=True)
    files = {str(p.relative_to(fresh)): p for p in fresh.rglob("*") if p.is_file()}
    stamp(args.out / "headers.stamp", sync_tree(args.out / "include", files))


def wayland_metadata(archive, version):
    """The pkg-config files of the SDK and the pinned protocol XMLs."""
    files = {}
    header = (USER / "libwayland/c/include/wayland-version.h").read_text()
    library = re.search(r'^#define WAYLAND_VERSION "([^"]+)"', header, re.M)[1]
    for part in ("client", "server"):
        files[f"lib/pkgconfig/wayland-{part}.pc"] = (
            "prefix=${pcfiledir}/../..\n"
            "libdir=${prefix}/lib\n"
            "includedir=${prefix}/include\n\n"
            f"Name: Wayland {part}\n"
            f"Description: Wayland {part} API for Nomad\n"
            f"Version: {library}\n"
            "Libs: -L${libdir} -lposix\n"
            "Cflags: -I${prefix}/posix/include -I${includedir}\n").encode()
    files["lib/pkgconfig/wayland-protocols.pc"] = (
        "prefix=${pcfiledir}/../..\n"
        "pkgdatadir=${prefix}/share/wayland-protocols\n\n"
        "Name: Wayland Protocols\n"
        "Description: Wayland protocol XML files\n"
        f"Version: {version}\n").encode()
    with tarfile.open(archive) as tar:
        for member in tar:
            path = member.name.split("/", 1)[-1]
            if member.isfile() and path.endswith(".xml") and path.split("/")[0] in ("stable", "staging", "unstable"):
                files[f"share/wayland-protocols/{path}"] = tar.extractfile(member).read()
    return files


CROSS = """\
[binaries]
c = '@DIRNAME@/bin/nomad-posix-cc'
ar = ['zig', 'ar']
pkg-config = 'pkg-config'

[properties]
needs_exe_wrapper = true
pkg_config_libdir = '@DIRNAME@/lib/pkgconfig'

[host_machine]
system = 'nomad'
cpu_family = 'x86_64'
cpu = 'x86_64'
endian = 'little'
"""


def sdk(args):
    """The C SDK without its libraries (LIBC.md §7): headers, drivers,
    metadata. The graph links lib/*.a and lib/crt1.o into place."""
    files = {}

    def tree(source, dest, skip=()):
        for path in sorted(source.rglob("*")):
            if path.is_file() and path.name not in skip:
                files[f"{dest}/{path.relative_to(source)}"] = path

    tree(args.libc_include, "include")
    files["include/nomad.h"] = USER.parent / "kernel/userspace/libuserspace/include/nomad.h"
    # The wire headers; session.h is libposix's C transport, not libc's.
    tree(USER / "include/nomad", "include/nomad", skip=("session.h",))
    # The native client layer (lib/libnomad.a): doors, sessions, seat0.
    tree(USER / "native/libnomad-c/include", "include")
    # A console for nsh and what it starts (lib/libconsole.a), with the
    # drawing and the pad protocol it is made of.
    for part in ("libconsole", "libgfx", "libkeymap", "libpad"):
        tree(USER / f"native/{part}/include", "include")
    tree(USER / "libwayland/c/include", "include")
    tree(USER / "libposix/include", "posix/include", skip=("README",))
    toolchain = USER / "tools/toolchain"
    for name in ("nomad-clang", "nomad-cc", "nomad-zig", "nomad-posix-cc", "nomad-c++"):
        files[f"bin/{name}"] = toolchain / name
    # Link drivers for the two independent runtime families.
    files["bin/nomad-posix-ld"] = toolchain / "nomad-posix-cc"
    files["bin/nomad-ld++"] = toolchain / "nomad-c++"
    files |= {f"c++/include/{name}": data for name, data in libcxx.headers(args.zig_lib).items()}
    tree(USER / "libcxx/platform", "c++/platform")
    for name in ("nomad.zig", "io.zig"):
        files[f"share/nomad/zig/{name}"] = toolchain / "zig" / name
    files["nomad-posix.cross"] = CROSS.encode()
    files["share/cmake/nomad.cmake"] = USER / "sdk/nomad.cmake"
    files["share/cmake/Platform/Nomad.cmake"] = USER / "sdk/Platform/Nomad.cmake"
    files |= wayland_metadata(args.protocols, args.protocols_version)
    files["lib/libc.exports"] = contents.shared_exports().encode()
    # Owned by the graph: kept.
    for name in ("crt1.o", "crt1-shared.o", "libc.a", "libc.so", "libmalloc.a", "libposix.a", "libposix.so", "libc++.a", "libc++.so",
                 "libnomad.a", "libpad.a", "libkeymap.a", "libconsole.a"):
        if (lib := args.out / "lib" / name).is_file():
            files[f"lib/{name}"] = lib
    changed = sync_tree(args.out, files)
    for path in (args.out / "bin").iterdir():
        path.chmod(0o755)
    stamp(args.stamp, changed)


def sdk_manifest(crate):
    """Cargo.toml of a crate for the SDK: there all of them lie side by side,
    in no workspace."""
    places = {source.resolve(): name for name, source in SDK_CRATES.items()}
    shared = tomllib.loads((USER / "Cargo.toml").read_text())["workspace"]["package"]

    def beside(found):
        place = (crate / found[1]).resolve()
        if not (place / "Cargo.toml").is_file():
            return found[0]  # `path` of [lib]: a file
        if place not in places:
            raise BuildError(f"{crate.name}/Cargo.toml: {found[1]} нет в SDK (build/common.py, SDK_CRATES)")
        return f'path = "../{places[place]}"'

    text = re.sub(r'\bpath = "([^"]+)"', beside, (crate / "Cargo.toml").read_text())
    text = re.sub(r"(?m)^(\w+)\.workspace = true$", lambda found: f'{found[1]} = "{shared[found[1]]}"', text)
    if "workspace = true" in text:
        raise BuildError(f"{crate.name}/Cargo.toml: в SDK нет рабочей области")
    return text.encode()


def sdk_rust(args):
    """std for Nomad, compiled, and the crates that are not on crates.io."""
    toolchain = USER / "tools/toolchain"
    files = {f"bin/{name}": toolchain / name for name in ("nomad-cargo", "nomad-rust-cc", "nomad-ar")}
    std = hashlib.sha256((args.rust / "libraries.txt").read_bytes()).hexdigest()[:16]
    files["share/rust-version"] = f"{args.rust_version} {std}\n".encode()
    files["rust/x86_64-unknown-nomad.json"] = toolchain / "x86_64-unknown-nomad.json"
    files |= {f"rust/{path.relative_to(args.rust)}": path for path in sorted(args.rust.rglob("*.rlib"))}
    for name, source in SDK_CRATES.items():
        files |= {f"share/rust/{name}/{path.relative_to(source)}": path
                  for path in sorted(source.rglob("*")) if path.is_file() and "target" not in path.parts}
        files[f"share/rust/{name}/Cargo.toml"] = sdk_manifest(source)
    return files


# An example that is also a command of the desktop's shell: one source.
SDK_DESCRIBE = ROOT / "giraffa/examples/describe/main.cxx"


def full_sdk(args):
    """The SDK for another machine: the graph's own one, the tool that
    writes manifests, Rust, the examples and what the ports add (`toolkit`).
    Then the examples are built with nothing but it."""
    source = USER / "sdk"
    files = {str(path.relative_to(args.base)): path for path in sorted(args.base.rglob("*")) if path.is_file()}
    files |= {f"share/{path.relative_to(source)}": path
              for path in sorted((source / "examples").rglob("*")) if path.is_file()}
    files["share/examples/foundation/main.cxx"] = SDK_DESCRIBE
    files["README.md"] = source / "README.md"
    files["bin/nomad-bundle"] = args.bundle
    files["share/zig-version"] = f"{args.zig_version}\n".encode()
    files |= sdk_rust(args)
    for toolkit in args.toolkit:
        with tarfile.open(toolkit) as tar:
            files |= {member.name.removeprefix("./"): tar.extractfile(member).read() for member in tar if member.isfile()}
    sync_tree(args.out, files)
    with tempfile.TemporaryDirectory(dir=args.stamp.parent, prefix="sdk-examples-") as scratch:
        done = subprocess.run(["sh", args.out / "share/examples/build.sh", scratch], env=clean_env(ZIG=args.zig),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if done.returncode:
            raise BuildError(f"{done.stdout}\nпримеры SDK не собрались")
    args.stamp.write_text("")


def archive(args):
    """A Rust static library with C objects added."""
    part = args.out.with_name(f".{args.out.name}.part")
    shutil.copyfile(args.base, part)
    subprocess.run([args.zig, "ar", "rs", part, *args.objects], check=True, stderr=subprocess.DEVNULL)
    part.replace(args.out)


def driver_key(args):
    """A development key for a tree that has none. Never replaced."""
    if not args.key.exists():
        args.key.parent.mkdir(parents=True, exist_ok=True)
        with os.fdopen(os.open(args.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            out.write(os.urandom(32).hex())
        print(f"новый ключ подписи драйверов: {args.key}")


def root_guid(args):
    """The root partition's GUID: srv-fs makes `//` of the partition
    whose GUID its boot pack names. Derived from what the image holds,
    so a stick of another build never becomes `//` and the same build
    gives the same image."""
    digest = hashlib.sha256(args.profile.encode())
    for path in args.inputs:
        data = path.read_bytes()
        digest.update(f"\0{path.name}\0{len(data)}\0".encode() + data)
    raw = bytearray(digest.digest()[:16])
    raw[6] = raw[6] & 0x0F | 0x80  # version 8: the maker's own scheme
    raw[8] = raw[8] & 0x3F | 0x80
    write_if_changed(args.out, str(uuid.UUID(bytes=bytes(raw))))


def root_tree(args):
    """The directory the root volume is made of."""
    if args.out.exists():
        shutil.rmtree(args.out)
    plan = json.loads(args.plan.read_text())
    for directory in ["", *plan["dirs"]]:
        (args.out / directory).mkdir(parents=True, exist_ok=True)
    for dest, source in plan["files"].items():
        (args.out / dest).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, args.out / dest)
    args.stamp.write_text("")


def install_list(args):
    """What an installer makes on the new root volume, a line each
    (native/libinstall/include/nomad/install.h). The forks go with their
    files, so they are not in it."""
    plan = json.loads(args.plan.read_text())
    release = f"releases/{args.release}"
    dirs = {parent.as_posix() for path in (*plan["dirs"], *(str(Path(f).parent) for f in plan["files"]))
            for parent in (Path(path), *Path(path).parents)} - {"."}
    lines, total = [f"d {path}" for path in sorted(dirs) if ".forks" not in Path(path).parts], 0
    for path, source in sorted(plan["files"].items()):
        if ".forks" in Path(path).parts:
            continue
        size = Path(source).stat().st_size
        total += size
        lines.append(f"f {size} {path}")
    for pair in args.boot:
        total += Path(pair.partition("=")[2]).stat().st_size
    if long := next((line for line in lines if len(line.encode()) > 400 or "\n" in line), None):
        raise BuildError(f"путь не для установщика: {long}")
    args.out.write_text("\n".join([f"nomad-install 1 {total} {release}", *lines]) + "\n")


def usb(args):
    guid = uuid.UUID(args.guid.read_text().strip())
    part = args.out.with_name(f".{args.out.name}.part")
    disk.write_disk(part, disk.esp_partition(args.esp.read_bytes()), args.root.read_bytes(), str(guid), guid)
    part.replace(args.out)


def memory_disk(args):
    """The root volume as a disk of its own, for the boot pack."""
    guid = uuid.UUID(args.guid.read_text().strip())
    disk.write_disk(args.out, None, args.root.read_bytes(), str(guid), guid)


def iso(args):
    """The ESP as the partition of a GPT disk and, the same bytes, as the El
    Torito boot image: for a stick written with dd, a CD and Ventoy."""
    stage = args.out.with_name(".iso")
    shutil.rmtree(stage, ignore_errors=True)
    (stage / "tree").mkdir(parents=True)
    (stage / "esp.img").write_bytes(disk.esp_partition(args.esp.read_bytes()))
    # No -isohybrid-gpt-basdat: without an MBR's boot code it makes no table,
    # and neither the firmware nor srv-fs (fs.boot.disk) knows the stick.
    subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-R", "-J", "-V", "NOMAD", "-partition_offset", "16",
                    "-append_partition", "2", str(disk.ESP_TYPE), stage / "esp.img", "-appended_part_as_gpt",
                    "-e", "--interval:appended_partition_2:all::", "-no-emul-boot",
                    "--gpt_disk_guid", str(disk.STICK_GUID), "-o", args.out, stage / "tree"], check=True)
    shutil.rmtree(stage)


def fetch_source(args):
    fetch.archive(json.loads(args.source))


def port(args):
    work = args.dir.resolve() / "work"
    sdk_dir = args.sdk.resolve()
    if args.phase == "prepare":
        ports.prepare(args.name, work, sdk_dir, args.zig)
        (args.dir / "prepared.stamp").write_text("")
    else:
        ports.build(args.name, work, sdk_dir, args.zig, args.dir.resolve() / "files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    steps = parser.add_subparsers(required=True)

    def step(function, *paths, **kinds):
        p = steps.add_parser(function.__name__.replace("_", "-"))
        p.set_defaults(run=function)
        for name in paths:
            p.add_argument(f"--{name.replace('_', '-')}", type=Path, required=True)
        for name, options in kinds.items():
            p.add_argument(name if options.pop("positional", False) else f"--{name.replace('_', '-')}", **options)

    many = {"positional": True, "nargs": "*"}
    step(cargo, "cwd", "target_dir", out={"type": Path, "action": "append", "required": True},
         env={"action": "append", "default": []}, command=dict(many))
    step(bootloader, "prefix", zig={"required": True})
    step(libc_headers, "out")
    step(sdk, "out", "stamp", "libc_include", "protocols", "zig_lib", protocols_version={"required": True})
    step(full_sdk, "out", "stamp", "base", "bundle", "rust", zig={"required": True}, zig_version={"required": True},
         rust_version={"required": True}, toolkit={"type": Path, "action": "append", "default": []})
    step(archive, "out", "base", zig={"required": True}, objects={**many, "type": Path})
    step(driver_key, "key")
    step(root_guid, "out", profile={"required": True}, inputs={**many, "type": Path})
    step(root_tree, "out", "plan", "stamp")
    step(install_list, "out", "plan", release={"required": True}, boot=dict(many))
    step(usb, "out", "esp", "root", "guid")
    step(memory_disk, "out", "root", "guid")
    step(iso, "out", "esp")
    step(fetch_source, source={"positional": True})
    step(port, "dir", "sdk", zig={"required": True}, phase={"choices": ("prepare", "build"), "required": True},
         name={"required": True})
    args = parser.parse_args()
    try:
        args.run(args)
    except (BuildError, OSError) as error:
        sys.exit(f"Ошибка: {error}")
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode or 1)


if __name__ == "__main__":
    main()
