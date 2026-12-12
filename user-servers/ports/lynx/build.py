#!/usr/bin/env python3
"""Lynx 2.9.2 for nomad: the text browser over libposix.

ncurses 6.5 (libncurses.a, the terminal descriptions compiled in) and
Lynx, both cross-built by their own configure scripts with nomad-cc.
HTTP only: there is no TLS library in the system yet.

usage: build.py [--rebuild]
"""

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]                       # user-servers
ARCHIVES = ROOT.parent / "third_party/dl-lynx"
OUT = ROOT / "target/lynx"
SDK = ROOT / "target/sdk"
CC = HERE / "nomad-cc"
SOURCES = {
    "ncurses-6.5.tar.gz": "136d91bc269a9a5785e5f9e980bc76ab57428f604ce3e5a5a90cebc767971cc6",
    "lynx2.9.2.tar.bz2": "7374b89936d991669e101f4e97f2c9592036e1e8cdaa7bafc259a77ab6fb07ce",
}
CROSS = ["--host=x86_64-unknown-elf", "--build=x86_64-pc-linux-gnu", "--with-build-cc=gcc"]


def run(cmd, cwd, log, **env):
    with open(log, "w") as out:
        rc = subprocess.run([str(c) for c in cmd], cwd=cwd, stdout=out, stderr=out,
                            env={**os.environ, **env}).returncode
    if rc:
        tail = [l for l in Path(log).read_text(errors="replace").splitlines()
                if "error:" in l][-40:]
        sys.exit("\n".join(tail) + f"\nfailed: {cmd[0]} in {cwd} (log: {log})")


def patch(path, edits):
    text = path.read_text(encoding="latin-1")
    for old, new in edits:
        if old not in text:
            sys.exit(f"{path.name}: patch anchor missing: {old!r}")
        text = text.replace(old, new, 1)
    path.write_text(text, encoding="latin-1")


def unpack():
    for name, want in SOURCES.items():
        archive = ARCHIVES / name
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if digest != want:
            sys.exit(f"{archive}: sha256 {digest}, want {want}")
        subprocess.run(["tar", "xf", archive, "-C", OUT], check=True)


def ncurses():
    build = OUT / "ncurses-build"
    build.mkdir()
    log = OUT / "ncurses.log"
    run([OUT / "ncurses-6.5/configure", *CROSS, "--prefix=/nomad", "--without-cxx", "--without-cxx-binding",
         "--without-ada", "--without-manpages", "--without-progs", "--without-tests", "--without-shared",
         "--without-debug", "--without-dlsym", "--disable-database", "--enable-widec", "--disable-ext-colors",
         "--disable-lib-suffixes", "--with-fallbacks=ansi,linux"],
        build, log, CC=str(CC), CFLAGS="-O2 -w", AR="ar", RANLIB="ranlib")
    run(["make", f"-j{os.cpu_count()}", "libs"], build, log)


def configure_lynx():
    src = OUT / "lynx2.9.2"
    patch(src / "src/LYUtils.c", [
        # The include hides behind utmp, which nomad has not.
        ("#ifdef HAVE_UTMP\n#include <pwd.h>", "#include <pwd.h>\n#ifdef HAVE_UTMP"),
        # No freopen in the libc: no reopening of a redirected stdin.
        ('freopen(term_name, "r", stdin)', "NULL"),
    ])
    # No tmpfile in the libc.
    patch(src / "src/LYBookmark.c", [("tmpfile()", 'fopen("/tmp/lynx-bookmarks.tmp", "w+")')])
    build = OUT / "lynx-build"
    build.mkdir()
    curses = OUT / "ncurses-build"
    run([src / "configure", *CROSS, "--prefix=/apps/lynx", "--sysconfdir=/apps/lynx", "--with-screen=ncurses",
         "--without-x", "--without-zlib", "--without-bzlib", "--without-pkg-config", "--disable-largefile",
         "--disable-full-paths", "--disable-trace", "--disable-ftp", "--disable-news", "--disable-finger",
         "--disable-dired", "--disable-nls", "--disable-idna", "--disable-rpath-hack",
         "--disable-file-upload", "--enable-widec"],
        build, OUT / "lynx.log", CC=str(CC), CFLAGS="-O2 -w",
        CPPFLAGS=f"-I{curses}/include", LDFLAGS=f"-L{curses}/lib")


def main():
    if "--rebuild" in sys.argv and OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True, exist_ok=True)
    stamp = OUT / "configured"
    if not stamp.exists():
        for child in OUT.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
        unpack()
        ncurses()
        configure_lynx()
        stamp.touch()
    # The SDK under it (libc, libposix) is not in Lynx's makefile: build
    # again when it changed.
    linked = OUT / "lynx-build/lynx"
    libs = [SDK / "lib" / n for n in ("libc.a", "libposix.a", "crt1.o")]
    if not linked.exists() or any(l.stat().st_mtime > linked.stat().st_mtime for l in libs):
        run(["make", "clean"], OUT / "lynx-build", OUT / "lynx.log")
    run(["make", f"-j{os.cpu_count()}"], OUT / "lynx-build", OUT / "lynx.log")
    shutil.copy(linked, OUT / "lynx")
    data = OUT / "data"
    data.mkdir(exist_ok=True)
    shutil.copy(OUT / "lynx2.9.2/samples/lynx.lss", data / "lynx.lss")
    for name in ("lynx.cfg", "start.html"):
        shutil.copy(HERE / name, data / name)
    print(f"built {OUT / 'lynx'}")


if __name__ == "__main__":
    main()
