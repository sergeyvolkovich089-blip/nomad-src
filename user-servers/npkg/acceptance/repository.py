#!/usr/bin/env python3
"""A repository for the profile `store`, into out/repository, and a web server
for it: repository.py [--edition 2] [--serve].

It has a program with a window, a widget, a command with a library of its own
and a theme, signed with test.key (see make.py). The second edition has a later
version of the command. In QEMU this machine is http://10.0.2.2:8000."""

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import argparse
import os
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT, WORK, PROGRAMS = ROOT / "out/repository", ROOT / "out/repository-work", ROOT / "out/common/programs"
DESKTOP = ROOT / "out/common/ports/giraffa/work/desktop"
ICONS = ROOT / "giraffa/share/icons/hicolor/scalable/apps"
KEY = HERE / "test.key"

THEME = """[theme]
title = "Birch"
inherits = "material-light"
scheme = "light"

[colors]
accent = "#3B7A57"
"""

ABOUT = {
    "build-monitor": """title=Build Monitor
summary=Watch a long build without its noise
developer=Giraffa
category=Develop
featured=1
description=A window that follows a build: what runs, what is done, and the lines that matter.
description=
description=It remembers where you left it.
""",
    "sysmon": """title=System Monitor
summary=Processor and memory at a glance
developer=Giraffa
category=System
featured=1
description=A widget for the side panel or the desktop.
""",
    "dyn": """title=Dyn
summary=A command with a library of its own
developer=Nomad
category=Develop
description=It says what its library told it. The library comes with it.
""",
    "libsmoke": "title=libsmoke\ndeveloper=Nomad\n",
    "birch": """title=Birch
summary=White bark and fresh leaves
developer=Nomad
category=Themes
featured=1
description=A light theme with a green accent.
""",
}


def make(edition):
    env = {**os.environ, "CARGO_TARGET_DIR": str(ROOT / "out/common/cargo/user")}
    subprocess.run([sys.executable, "scripts/build.py", "programs", "dyn-smoke", "libsmoke.so"], cwd=ROOT, check=True)
    subprocess.run(["cmake", "--build", DESKTOP, "--target", "giraffa_build", "giraffa_widget_sysmon"], check=True)
    for folder in (OUT / "about", WORK):
        folder.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.npk"):  # of another edition
        old.unlink()

    def npkg(*words):
        subprocess.run(["cargo", "run", "--locked", "-q", "-p", "npkg-cli", "--", *map(str, words)],
                       cwd=ROOT / "user-servers", check=True, stdout=subprocess.DEVNULL, env=env)

    def build(name, version, text):
        (WORK / f"{name}.spec").write_text(f'[package]\nname = "{name}"\nversion = "{version}"\n{text}')
        npkg("build", WORK / f"{name}.spec", "--key", KEY, "--lib-dir", PROGRAMS, "--out", OUT / f"{name}-{version}.npk")

    def stripped(program):
        to = WORK / program.name
        subprocess.run([shutil.which("llvm-strip") or "strip", "-o", to, program], check=True)
        return to

    window = '[capabilities]\ngrants = ["fs", "wayland"]\n'
    build("build-monitor", "1.0", f"""kind = "app"
{window}[desktop]
id = "giraffa-build"
name = "Build Monitor"
icon = "build"
category = "Develop"
[files]
exe:bin/build-monitor = "{stripped(DESKTOP / 'examples/build_monitor/giraffa_build')}"
asset:res/icon.svg = "{ICONS / 'build.svg'}"
""")
    build("sysmon", "1.0", f"""kind = "widget"
{window}[desktop]
id = "giraffa-widget-sysmon"
name = "System Monitor"
icon = "sysmon"
role = "widget"
slots = ["rail", "desktop"]
size = "medium"
[files]
exe:bin/sysmon = "{stripped(DESKTOP / 'examples/widgets/sysmon/giraffa_widget_sysmon')}"
asset:res/icon.svg = "{ICONS / 'sysmon.svg'}"
""")
    npkg("pack", "--kind", "library", "--name", "libsmoke", "--version", "1.0", "--key", KEY,
         "--file", f"lib:lib/libsmoke.so={PROGRAMS / 'libsmoke.so'}", "--out", OUT / "libsmoke-1.0.npk")
    for version in ("1.0", "2.0")[:edition]:
        (WORK / f"version-{version}").write_text(version)
        build("dyn", version, f"""kind = "app"
[capabilities]
grants = ["fs"]
[files]
exe:bin/dyn = "{PROGRAMS / 'dyn-smoke'}"
asset:res/version = "{WORK / f'version-{version}'}"
""")
    (WORK / "theme.conf").write_text(THEME)
    npkg("pack", "--kind", "theme", "--name", "birch", "--version", "1.0", "--key", KEY,
         "--file", f"asset:theme.conf={WORK / 'theme.conf'}", "--out", OUT / "birch-1.0.npk")

    for name, text in ABOUT.items():
        (OUT / f"about/{name}.txt").write_text(text)
    npkg("repo", OUT, "--key", KEY, "--name", "Nomad Test", "--about", "Packages to try the store with")
    print((OUT / "index").read_text())


def main():
    words = argparse.ArgumentParser(description=__doc__)
    words.add_argument("--edition", type=int, choices=(1, 2), default=1)
    words.add_argument("--serve", action="store_true", help="serve what is there, on port 8000 of this machine alone")
    words = words.parse_args()
    if words.serve:
        serve = partial(SimpleHTTPRequestHandler, directory=OUT)
        ThreadingHTTPServer(("127.0.0.1", 8000), serve).serve_forever()
    make(words.edition)


if __name__ == "__main__":
    main()
