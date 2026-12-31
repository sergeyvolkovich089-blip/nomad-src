"""Stage the versioned Nomad PAL in a private copy of rust-src."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib


HERE = Path(__file__).resolve().parent
USER_SERVERS = HERE.parents[2]
REPOSITORY = USER_SERVERS.parent
RUST = tomllib.loads((REPOSITORY / "build/versions.toml").read_text())["rust"]


def replace_once(path, old, new):
    contents = path.read_text()
    if contents.count(old) != 1:
        raise RuntimeError(f"unexpected Rust source in {path}: {old!r}")
    path.write_text(contents.replace(old, new, 1))


def rust_library():
    version = subprocess.check_output(["rustc", "-Vv"], text=True).splitlines()
    if f"commit-hash: {RUST['commit']}" not in version:
        raise RuntimeError(f"the Nomad PAL requires rustc {RUST['version']} ({RUST['commit'][:9]})")
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    library = sysroot / "lib/rustlib/src/rust/library"
    if not library.is_dir():
        raise RuntimeError("rust-src is missing; install it for the selected Rust toolchain")
    return library


def prepare(library, destination):
    shutil.copytree(library, destination / "library")
    std = destination / "library/std"

    manifest = std / "Cargo.toml"
    with manifest.open("a") as output:
        output.write("\n[target.'cfg(target_os = \"nomad\")'.dependencies]\n")
        output.write(f"nomad-rt = {{ path = {json.dumps(str(USER_SERVERS / 'nomad-rt'))}, "
                     'features = ["rustc-dep-of-std"] }\n')
    replace_once(std / "build.rs", '        || target_os == "motor"',
                 '        || target_os == "motor"\n        || target_os == "nomad"')

    sys = std / "src/sys"
    for name, declaration in {
        "pal": "mod nomad;\n        pub use self::nomad::*;",
        "alloc": "use nomad_rt::alloc as imp;",
        "time": "use nomad_rt::clock as imp;",
        "random": "mod nomad;\n        pub use nomad::fill_bytes;",
        "stdio": "mod nomad;\n        pub use nomad::*;",
        "args": "mod nomad;\n        pub use nomad::*;",
        "thread": "mod nomad;\n        pub use nomad::*;",
        "fs": "pub(super) mod nomad;\n        use nomad as imp;",
        "env": "mod nomad;\n        pub use nomad::*;",
        "paths": "mod nomad;\n        use nomad as imp;",
        "process": "pub(super) mod nomad;\n        use nomad as imp;",
        "pipe": "pub(super) mod nomad;\n        pub use nomad::{Pipe, pipe};",
        "net/connection": "mod nomad;\n        pub use nomad::*;",
    }.items():
        replace_once(sys / name / "mod.rs", '    target_os = "motor" => {',
                     f'    target_os = "nomad" => {{\n        {declaration}\n    }}\n    target_os = "motor" => {{')
    replace_once(sys / "env/mod.rs", '    target_os = "motor",',
                 '    target_os = "motor",\n    target_os = "nomad",')
    replace_once(sys / "args/mod.rs", '    target_os = "motor",',
                 '    target_os = "motor",\n    target_os = "nomad",')
    for primitive in ("mutex", "rwlock", "once", "condvar", "thread_parking"):
        replace_once(sys / f"sync/{primitive}/mod.rs", '        target_os = "motor",',
                     '        target_os = "motor",\n        target_os = "nomad",')
    replace_once(sys / "sync/futex/mod.rs", '    target_os = "motor" => {',
                 '    target_os = "nomad" => {\n        pub use nomad_rt::futex::*;\n    }\n'
                 '    target_os = "motor" => {')
    replace_once(sys / "io/error/mod.rs", '    target_os = "motor" => {',
                 '    target_os = "nomad" => {\n        mod nomad;\n        pub use nomad::*;\n    }\n'
                 '    target_os = "motor" => {')
    replace_once(sys / "exit.rs", '        target_os = "motor" => moto_rt::process::exit(code),',
                 '        target_os = "motor" => moto_rt::process::exit(code),\n'
                 '        target_os = "nomad" => nomad_rt::exit_process(code),')
    replace_once(sys / "thread_local/mod.rs", '        target_os = "solid_asp3" => {\n            mod solid;',
                 '        target_os = "nomad" => {\n            pub(crate) fn enable() {}\n        }\n'
                 '        target_os = "solid_asp3" => {\n            mod solid;')
    replace_once(sys / "path/unix.rs", 'target_os = "motor"', 'target_os = "motor", target_os = "nomad"')
    # Reuse the pinned std command builder, including its env bookkeeping.
    # Only the platform-dependent process methods are replaced.
    proc = sys / "process/nomad.rs"
    shutil.copyfile(sys / "process/unsupported.rs", proc)
    replace_once(proc, 'use crate::num::NonZero;\n', '')
    replace_once(proc, 'use crate::sys::unsupported;\n', '')
    replace_once(proc, 'use crate::{fmt, io};', 'use crate::{fmt, io};\n#[path = "nomad/implementation.rs"]\npub(crate) mod native;\npub use native::{ExitStatus, ExitStatusError, Process};')
    replace_once(proc, """        _default: Stdio,
        _needs_stdin: bool,
    ) -> io::Result<(Process, StdioPipes)> {
        unsupported()
    }""", """        default: Stdio,
        needs_stdin: bool,
    ) -> io::Result<(Process, StdioPipes)> {
        native::spawn(self, default, needs_stdin)
    }""")
    replace_once(proc, """pub fn output(_cmd: &mut Command) -> io::Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    unsupported()
}""", """pub fn output(cmd: &mut Command) -> io::Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    native::output(cmd)
}""")
    contents = proc.read_text()
    first = contents.index('#[derive(PartialEq, Eq, Clone, Copy, Debug, Default)]\npub struct ExitStatus')
    last = contents.index('#[derive(PartialEq, Eq, Clone, Copy, Debug)]\npub struct ExitCode', first)
    contents = contents[:first] + contents[last:]
    first = contents.index('pub struct Process(!);')
    last = contents.index("pub struct CommandArgs<'a>", first)
    proc.write_text(contents[:first] + contents[last:])
    replace_once(proc, "    MakePipe,", "    MakePipe,\n    Pipe(ChildPipe),")
    replace_once(proc, '        pipe.diverge()', '        Stdio::Pipe(pipe)')
    replace_once(proc, """pub fn read_output(
    out: ChildPipe,
    _stdout: &mut Vec<u8>,
    _err: ChildPipe,
    _stderr: &mut Vec<u8>,
) -> io::Result<()> {
    match out.diverge() {}
}""", """pub fn read_output(
    out: ChildPipe,
    stdout: &mut Vec<u8>,
    err: ChildPipe,
    stderr: &mut Vec<u8>,
) -> io::Result<()> {
    native::read_output(out, stdout, err, stderr)
}""")
    replace_once(proc, 'panic!("no pids on this platform")', 'nomad_rt::exec::id()')
    shutil.copytree(HERE / "sys", sys, dirs_exist_ok=True)
    replace_once(sys.parent / "os/mod.rs", '#[cfg(target_os = "motor")]\npub mod motor;',
                 '#[cfg(target_os = "motor")]\npub mod motor;\n#[cfg(target_os = "nomad")]\npub mod nomad;')
    shutil.copyfile(HERE / "os/nomad.rs", sys.parent / "os/nomad.rs")
    macros(destination / "library")


def macros(library):
    """A crate of macros is a program that the compiler talks to:
    proc_macro/nomad.rs. rustc is built with this proc_macro too
    (build/rust.py)."""
    crate = library / "proc_macro/src"
    shutil.copyfile(HERE / "proc_macro/nomad.rs", crate / "bridge/nomad.rs")
    replace_once(crate / "lib.rs", "#![feature(rustdoc_internals)]\n",
                 "#![feature(rustdoc_internals)]\n#![feature(linkage, nomad_ext, rustc_private)]\n")
    replace_once(crate / "bridge/mod.rs", "#[allow(unsafe_code)]\nmod selfless_reify;",
                 "#[allow(unsafe_code)]\npub mod nomad;\n#[allow(unsafe_code)]\nmod selfless_reify;")
    client = crate / "bridge/client.rs"
    run = "    pub(super) run: extern \"C\" fn(BridgeConfig<'_>) -> Buffer,\n"
    replace_once(client, run, run + "    /// Set in the compiler: the macro is in another program.\n"
                 "    pub(super) away: Option<super::nomad::Away>,\n")
    for call in ("run_client(bridge, f)", "run_client(bridge, |(input, input2)| f(input, input2))"):
        made = f"                {call}\n            }}),\n"
        replace_once(client, made, made + "            away: None,\n")
    # nomad.rs sends a panic's words to the compiler: nothing unwinds here.
    replace_once(client, "if force_show_panics || !is_available() || !info.can_unwind() {\n                prev(info)\n"
                 "            }", "prev(info)")
    server = crate / "bridge/server.rs"
    contents = server.read_text().replace("let client::Client { run } = *self;", "let run = *self;")
    server.write_text(contents)
    replace_once(server, "    run_client: extern \"C\" fn(BridgeConfig<'_>) -> Buffer,\n    force_show_panics: bool,\n"
                 ") -> Result<O, PanicMessage> {", "    run_client: client::Client,\n    force_show_panics: bool,\n"
                 ") -> Result<O, PanicMessage> {")
    replace_once(server, "    buf = strategy.run_bridge_and_client(&mut dispatcher, buf, run_client, force_show_panics);",
                 """    buf = match run_client.away {
        Some(away) => away.run(buf, force_show_panics, |asked| dispatcher.dispatch(asked))?,
        None => {
            strategy.run_bridge_and_client(&mut dispatcher, buf, run_client.run, force_show_panics)
        }
    };""")


def runtime_sources():
    """The files of nomad-rt and of every crate of the tree it is made of."""
    workspace = tomllib.loads((USER_SERVERS / "Cargo.toml").read_text())["workspace"].get("dependencies", {})
    crates, queue = [], [USER_SERVERS / "nomad-rt"]
    while queue:
        crate = queue.pop().resolve()
        if crate in crates:
            continue
        crates.append(crate)
        manifest = tomllib.loads((crate / "Cargo.toml").read_text())
        for name, about in manifest.get("dependencies", {}).items():
            base = crate
            if isinstance(about, dict) and about.get("workspace"):
                base, about = USER_SERVERS, workspace[name]
            if isinstance(about, dict) and "path" in about:
                queue.append(base / about["path"])
    return [path for crate in sorted(crates) for path in (crate / "Cargo.toml", *sorted((crate / "src").rglob("*.rs")))]


def staged(library, parent):
    """The copy of rust-src with the Nomad PAL, made once per content."""
    # The staged std names nomad-rt by its absolute path: a copied target
    # directory must not go on building the other tree's.
    digest = hashlib.sha256(f"{library}\0{USER_SERVERS}".encode())
    # cargo does not look at the files of the crates std is made of: a
    # new place of the source is what makes it build them again.
    for path in runtime_sources():
        digest.update(str(path.relative_to(REPOSITORY)).encode())
        digest.update(path.read_bytes())
    for path in [HERE / "prepare.py", *sorted((HERE / "sys").rglob("*.rs")), HERE / "os/nomad.rs", HERE / "proc_macro/nomad.rs"]:
        digest.update(str(path.relative_to(HERE)).encode())
        digest.update(path.read_bytes())
    source = parent / f"nomad-rust-src-{digest.hexdigest()[:16]}"
    if not source.is_dir():
        with tempfile.TemporaryDirectory(prefix="nomad-rust-stage-", dir=parent) as directory:
            staging = Path(directory) / "rust-src"
            prepare(library, staging)
            try:
                staging.rename(source)
            except OSError:
                if not source.is_dir():
                    raise
        # 80 MB each: those of earlier contents are of no use.
        for old in parent.glob("nomad-rust-src-*"):
            if old != source:
                shutil.rmtree(old, ignore_errors=True)
    return source


# The compiled std comes in three kinds.
KINDS = {
    "sdk": [],  # for programs built by nomad-cargo
    # For a program with C++ in it (ports/compilers/rust): crt1.o starts it, and
    # libc.a has what std then leaves out, mem* too.
    "crt": ["--cfg", "nomad_crt"],
    # For the rustc that runs on Nomad: a library remembers the name of its
    # target, and there it is a built-in one, not a file.
    "native": ["-Zunstable-options"],
}


def workplace():
    parent = Path(os.environ.get("CARGO_TARGET_DIR", REPOSITORY / "out/common/cargo/user"))
    parent.mkdir(parents=True, exist_ok=True)
    return parent


def fetch():
    """Downloads the crates of std. nomad-rt's own are not in the lock file of
    rust-src: cargo writes them into the copy's, else every build would ask
    the registry for them."""
    source = staged(rust_library(), workplace())
    return subprocess.call(["cargo", "fetch", "--manifest-path", str(source / "library/Cargo.toml")],
                           env={**os.environ, "RUSTC_BOOTSTRAP": "1"})


def build(args, core_only=False, sysroot=None, kind="sdk"):
    parent = workplace()
    env = os.environ.copy()
    env["RUSTC_BOOTSTRAP"] = "1"
    env["CARGO_UNSTABLE_JSON_TARGET_SPEC"] = "true"
    env["CARGO_TARGET_DIR"] = str(parent)
    # What a crate's build script compiles in C (the cc crate).
    env.setdefault("CC_x86_64_unknown_nomad", str(HERE.parent / "nomad-rust-cc"))
    env.setdefault("AR_x86_64_unknown_nomad", str(HERE.parent / "nomad-ar"))
    command = [
        "cargo", "build", "-Zjson-target-spec",
        "-Zbuild-std=core,alloc" if core_only else "-Zbuild-std=std,panic_abort",
        "-Zbuild-std-features=compiler-builtins-mem", "--target",
        str(HERE.parent / "x86_64-unknown-nomad.json"), *args,
    ]
    if core_only:
        return subprocess.call(command, env=env)

    library = rust_library()
    source = staged(library, parent)
    env["__CARGO_TESTS_ONLY_SRC_ROOT"] = str(source / "library")
    if sysroot is None:
        return subprocess.call(command, env=env)
    # What the SDK carries must not name this machine's directories.
    remap = [f"--remap-path-prefix={old}={new}" for old, new in (
        (REPOSITORY, "/nomad"), (source, "/rust"), (os.environ.get("CARGO_HOME", Path.home() / ".cargo"), "/cargo"))]
    # Bitcode lets a program with `lto` take std in.
    env["RUSTFLAGS"] = " ".join(["-Cembed-bitcode=yes", *remap, *KINDS[kind]])
    if kind == "crt":
        command.remove("-Zbuild-std-features=compiler-builtins-mem")
    elif kind == "native":
        command[command.index("--target") + 1] = "x86_64-unknown-nomad"
        env["RUST_TARGET_PATH"] = str(HERE.parent)
        # `cargo test` there: a test program links with libtest.
        command[command.index("-Zbuild-std=std,panic_abort")] += ",test"
    # Other flags, other libraries: beside those of the programs.
    env["CARGO_TARGET_DIR"] = str(parent / f"{kind}-std")
    command.append("--message-format=json-render-diagnostics")
    done = subprocess.run(command, env=env, stdout=subprocess.PIPE, text=True)
    if done.returncode:
        return done.returncode
    made = {}
    for line in done.stdout.splitlines():
        message = json.loads(line)
        # Build scripts and proc macros are the host's.
        for name in message.get("filenames", ()) if message["reason"] == "compiler-artifact" else ():
            if name.endswith(".rlib") and "/x86_64-unknown-nomad/" in name:
                made[Path(name).name] = Path(name).read_bytes()
    listing = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(made.items()))
    stamp = sysroot / "libraries.txt"
    if not stamp.exists() or stamp.read_text() != listing:
        libraries = sysroot / "lib/rustlib/x86_64-unknown-nomad/lib"
        if sysroot.exists():
            shutil.rmtree(sysroot)
        libraries.mkdir(parents=True)
        for name, data in made.items():
            (libraries / name).write_bytes(data)
        stamp.write_text(listing)
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["--fetch"]:
        sys.exit(fetch())
    if args[:1] == ["--sysroot"]:
        # The compiled std by itself: --sysroot DIR [KIND].
        smoke = str(HERE / "smoke/Cargo.toml")
        sys.exit(build(["--manifest-path", smoke, "--bin", "rust-std-smoke", "--release"], sysroot=Path(args[1]),
                       kind=args[2] if len(args) > 2 else "sdk"))
    core_only = args[:1] == ["--core"]
    sys.exit(build(args[1:] if core_only else args, core_only))
