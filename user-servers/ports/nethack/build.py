#!/usr/bin/env python3
"""NetHack 3.6.7 for nomad: the tty port over libposix.

Host half: makedefs, lev_comp, dgn_comp and dlb built with the host cc;
they generate the headers and pack the data into nhdat.
Target half: the game cross-compiled with nomad-clang against llvm-libc
plus libposix (the POSIX world: <unistd.h>, <termios.h>, ...), linked
with libposix.a in place of libmalloc.a.

usage: build.py [--keep-going]
"""

import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]                       # user-servers
REPO = ROOT.parent
TARBALL = REPO / "third_party/dl-nethack/nethack-367-src.tgz"
SHA256 = "98cf67df6debf9668a61745aa84c09bcab362e5d33f5b944ec5155d44d2aacb2"
OUT = ROOT / "target/nethack"
SDK = ROOT / "target/sdk"
CLANG = SDK / "bin/nomad-clang"

HOST_CC = "CC=gcc -std=gnu99 -w"
GAME_SRC = [
    "allmain", "alloc", "apply", "artifact", "attrib", "ball", "bones", "botl", "cmd", "dbridge",
    "decl", "detect", "dig", "display", "dlb", "do", "do_name", "do_wear", "dog", "dogmove",
    "dokick", "dothrow", "drawing", "dungeon", "eat", "end", "engrave", "exper", "explode",
    "extralev", "files", "fountain", "hack", "hacklib", "invent", "isaac64", "light", "lock",
    "mail", "makemon", "mapglyph", "mcastu", "mhitm", "mhitu", "minion", "mklev", "mkmap",
    "mkmaze", "mkobj", "mkroom", "mon", "mondata", "monmove", "monst", "mplayer", "mthrowu",
    "muse", "music", "o_init", "objects", "objnam", "options", "pager", "pickup", "pline",
    "polyself", "potion", "pray", "priest", "quest", "questpgr", "read", "rect", "region",
    "restore", "rip", "rnd", "role", "rumors", "save", "shk", "shknam", "sit", "sounds", "sp_lev",
    "spell", "steal", "steed", "sys", "teleport", "timeout", "topten", "track", "trap", "u_init",
    "uhitm", "vault", "version", "vision", "vis_tab", "weapon", "were", "wield", "windows",
    "wizard", "worm", "worn", "write", "zap",
]
OTHER_SRC = [
    "sys/unix/unixmain.c", "sys/unix/unixunix.c", "sys/share/pmatchregex.c",
    "win/tty/getline.c", "win/tty/termcap.c", "win/tty/topl.c", "win/tty/wintty.c",
    "sys/share/ioctl.c", "sys/share/unixtty.c",
]


def run(cmd, **kw):
    subprocess.run(cmd, check=True, **kw)


def unpack(dest):
    import hashlib
    digest = hashlib.sha256(TARBALL.read_bytes()).hexdigest()
    if digest != SHA256:
        sys.exit(f"{TARBALL}: sha256 {digest}, want {SHA256}")
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    run(["tar", "xzf", TARBALL, "-C", dest, "--strip-components=1"])


def host_half(tree):
    for name in ("lev_yacc.c", "lev_lex.c", "dgn_yacc.c", "dgn_lex.c"):
        shutil.copy(tree / "sys/share" / name, tree / "util" / name)
    for name in ("lev_comp.h", "dgn_comp.h"):
        shutil.copy(tree / "sys/share" / name, tree / "include" / name)
    run(["sh", "setup.sh", "hints/linux"], cwd=tree / "sys/unix", stdout=subprocess.DEVNULL)
    log = open(OUT / "host.log", "w")
    run(["make", HOST_CC, "-C", "util", "makedefs", "lev_comp", "dgn_comp", "dlb"], cwd=tree, stdout=log, stderr=log)
    run(["make", HOST_CC, "-C", "src", "../include/pm.h", "../include/onames.h", "vis_tab.c"],
        cwd=tree, stdout=log, stderr=log)
    run(["make", HOST_CC, "-C", "dat", "all"], cwd=tree, stdout=log, stderr=log)
    dlb = subprocess.run(["make", "-n", "dlb"], cwd=tree, capture_output=True, text=True).stdout
    line = next(l for l in dlb.splitlines() if "dlb cf" in l)
    run(["sh", "-c", line], cwd=tree)


def patch(path, edits):
    text = path.read_text()
    for old, new in edits:
        if old not in text:
            sys.exit(f"{path.name}: patch anchor missing: {old!r}")
        text = text.replace(old, new, 1)
    path.write_text(text)


def configure(tree):
    """The nomad configuration: no shell escape, no mail, no job control,
    no compress, no terminfo (the tty port's built-in ANSI terminal),
    data in one dlb archive."""
    inc = tree / "include"
    patch(inc / "unixconf.h", [
        ("#define TERMINFO", "/* nomad: #define TERMINFO */"),
        ("#define MAIL ", "/* nomad: no MAIL */ #define NOMAIL_ "),
        ("#define BSD_JOB_CONTROL", "/* nomad: #define BSD_JOB_CONTROL */"),
        ("#define SUSPEND ", "/* nomad: no SUSPEND */ #define NOSUSPEND_ "),
        ("#define SHELL ", "/* nomad: no SHELL */ #define NOSHELL_ "),
        ("/* #define NO_FILE_LINKS */", "#define NO_FILE_LINKS"),
        ("/* #define LOCKDIR \"/usr/games/lib/nethackdir\" */", "#define LOCKDIR \"/tmp/nethack\""),
        ("#define USE_FCNTL", "/* nomad: #define USE_FCNTL */"),
    ])
    # Save files are written straight to the descriptor: no stream over
    # a descriptor (fdopen) yet.
    patch(tree / "src/save.c", [
        ("STATIC_OVL void\ndef_bufon(fd)\nint fd;\n{\n#ifdef UNIX",
         "STATIC_OVL void\ndef_bufon(fd)\nint fd;\n{\n#if defined(UNIX) && !defined(NOMAD)"),
    ])
    # The tty port's own ANSI terminal, not a termcap library.
    patch(inc / "tcap.h", [
        ("#ifndef MICRO\n#define TERMLIB", "#if !defined(MICRO) && !defined(NOMAD)\n#define TERMLIB"),
        ("#if defined(TERMLIB) || defined(OS2) || defined(MSDOS)",
         "#if defined(TERMLIB) || defined(OS2) || defined(MSDOS) || defined(NOMAD)"),
    ])
    # Without termcap: the delay is a nap or nothing, and ospeed is ours.
    patch(tree / "win/tty/termcap.c", [
        ("    if (flags.null) {\n        tputs(", "    if (0) {\n        tputs("),
        ("        *wid = CO;\n        *hgt = LI;",
         "        *wid = CO > 0 ? CO : 80;\n        *hgt = LI > 0 ? LI : 24;"),
    ])
    patch(tree / "sys/share/ioctl.c", [
        ("#if defined(BSD) || defined(_AIX32) || defined(__linux__)",
         "#if defined(BSD) || defined(_AIX32) || defined(__linux__) || defined(NOMAD)"),
    ])
    patch(tree / "sys/unix/unixmain.c", [
        ("#ifdef VAR_PLAYGROUND\n        fqn_prefix[LEVELPREFIX] = fqn_prefix[SCOREPREFIX];",
         "#ifdef HACKDIR\n        fqn_prefix[DATAPREFIX] = HACKDIR \"/\";\n#endif\n#ifdef VAR_PLAYGROUND\n        fqn_prefix[LEVELPREFIX] = fqn_prefix[SCOREPREFIX];"),
    ])
    patch(tree / "sys/share/unixtty.c", [
        ("#if defined(TTY_GRAPHICS) && ((!defined(SYSV) && !defined(HPUX)) \\",
         "#if defined(TTY_GRAPHICS) && !defined(NOMAD) && ((!defined(SYSV) && !defined(HPUX)) \\"),
    ])
    patch(inc / "config.h", [
        ('#define COMPRESS "/usr/bin/compress"', '/* nomad: no COMPRESS */ #define NOCOMPRESS_ "x"'),
        ('#define COMPRESS_EXTENSION ".Z"', "/* nomad */"),
        ("#ifndef SYSCF\n#define SYSCF", "#if 0 /* nomad: no SYSCF */\n#define SYSCF"),
        ("/* #define DLB */", "#define DLB"),
    ])


def compile_one(tree, src, obj):
    flags = [
        "-std=gnu99", "-O2", "-w",
        "-DNOTPARMDECL", "-DANSI_DEFAULT", "-DNOMAD",
        '-DHACKDIR="/games/nethack"', '-DVAR_PLAYGROUND="/tmp/nethack"', "-DDEFAULT_WINDOW_SYS=\"tty\"",
        "-I", str(tree / "include"),
    ]
    r = subprocess.run([CLANG, "compile", "--posix", *flags, src, "-o", obj], capture_output=True, text=True)
    return src, r.returncode, r.stderr


def target_half(tree, keep_going):
    objdir = OUT / "obj"
    objdir.mkdir(parents=True, exist_ok=True)
    sources = [tree / "src" / f"{n}.c" for n in GAME_SRC] + [tree / s for s in OTHER_SRC]
    jobs = [(tree, s, objdir / (s.stem + ".o")) for s in sources]
    failed = []
    with ThreadPoolExecutor() as pool:
        for src, rc, err in pool.map(lambda j: compile_one(*j), jobs):
            if rc:
                failed.append(src)
                print(f"== {src.relative_to(tree)}\n{err}", file=sys.stderr)
    if failed:
        print(f"{len(failed)} of {len(jobs)} sources failed", file=sys.stderr)
        if not keep_going:
            sys.exit(1)
        return None
    game = OUT / "nethack"
    run([CLANG, "link", "--posix", *[j[2] for j in jobs], "-o", game])
    return game


def main():
    keep_going = "--keep-going" in sys.argv
    OUT.mkdir(parents=True, exist_ok=True)
    tree = OUT / "src"
    stamp = OUT / "host.done"
    if not stamp.exists():
        unpack(tree)
        host_half(tree)
        configure(tree)
        stamp.touch()
    game = target_half(tree, keep_going)
    if game:
        data = OUT / "data"
        data.mkdir(exist_ok=True)
        for name in ("nhdat", "license", "symbols"):
            shutil.copy(tree / "dat" / name, data / name)
        print(f"built {game}; data in {data}")


if __name__ == "__main__":
    main()
