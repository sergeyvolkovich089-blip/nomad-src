"""Port recipes: ports/<name>/recipe.toml (format: ports/README.md)."""

import filecmp
import os
from pathlib import Path
import shutil
import subprocess
import tomllib

import fetch
from common import PORTS, ROOT, WITHOUT, BuildError, clean_env

KEYS = {"version": str, "prefix": str, "grants": list, "files": list, "tools": list, "source": list,
        "prepare": list, "build": list}
# What `sdk` may ask for: every port gets the C library anyway.
SDK_LIBS = ("libc++.a", "libnomad.a", "libpad.a", "libkeymap.a", "libconsole.a")


def names():
    """The ports at hand: ports/ is a repository of its own, and so is the
    code of a port with a `tree`."""
    return sorted(p.parent.name for p in PORTS.glob("*/recipe.toml") if has_tree(tomllib.loads(p.read_text())))


def has_tree(recipe):
    place = ROOT / str(recipe.get("tree", "."))
    return place.is_dir() and any(place.iterdir())


def absent(profile):
    """The ports a profile names that are not at hand."""
    asked = [*profile.get("ports", ()), *(e["port"] for e in profile.get("fs_files", ()) if "port" in e)]
    return sorted(set(asked) - set(names()))


def load(name):
    path = PORTS / name / "recipe.toml"
    if not path.is_file():
        raise BuildError(f"нет порта «{name}» (есть: {', '.join(names()) or f'ни одного, их скачивает {WITHOUT}'})")
    try:
        recipe = tomllib.loads(path.read_text())
    except tomllib.TOMLDecodeError as error:
        raise BuildError(f"{path}: {error}") from None
    for key, kind in KEYS.items():
        if not isinstance(recipe.get(key), kind):
            raise BuildError(f"{path}: нужен ключ «{key}» ({kind.__name__})")
    if wrong := recipe.keys() - KEYS.keys() - {"posix_root", "plugin_dirs", "tree", "data", "sdk", "apps", "toolkit", "names", "memory"}:
        raise BuildError(f"{path}: неизвестный ключ «{wrong.pop()}»")
    if "posix_root" in recipe and not isinstance(recipe["posix_root"], bool):
        raise BuildError(f"{path}: posix_root должен быть true или false")
    dirs = recipe.get("plugin_dirs", [])
    if not isinstance(dirs, list) or not all(isinstance(d, str) and d.startswith("/") for d in dirs):
        raise BuildError(f"{path}: plugin_dirs — список абсолютных каталогов")
    if recipe.get("posix_root") and ("fs" not in recipe["grants"] or recipe["prefix"] != "system/posix/bin"):
        raise BuildError(f"{path}: POSIX-порту нужны grant fs и prefix system/posix/bin")
    if type(recipe.get("memory", 1)) is not int or recipe.get("memory", 1) < 1:
        raise BuildError(f"{path}: memory — это число МиБ")
    aliases = recipe.get("names", [])
    if not isinstance(aliases, list) or not all(isinstance(n, str) and n and "/" not in n for n in aliases):
        raise BuildError(f"{path}: names — это список имён, которыми ещё зовётся программа")
    if not set(recipe.get("sdk", [])) <= set(SDK_LIBS):
        raise BuildError(f"{path}: sdk — это список из {', '.join(SDK_LIBS)}")
    if not has_tree(recipe):
        raise BuildError(f"{path}: каталога «{recipe['tree']}» из tree нет или он пуст, его скачивает {WITHOUT}")
    data = recipe.get("data", {})
    if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()) or data and "tree" not in recipe:
        raise BuildError(f"{path}: [data] — это «путь на томе» = «путь в tree»")
    apps = recipe.get("apps", {})
    if not isinstance(apps, dict) or not all(
        isinstance(a, list) or isinstance(a, dict) and isinstance(a.get("grants"), list)
        and a.keys() <= {"grants", "memory", "door", "files"} and ("door" in a or "files" not in a)
        for a in apps.values()
    ):
        raise BuildError(f"{path}: [apps] — это «файл» = [права] или {{ grants = [права], memory = МиБ, "
                         "door = «дверь», files = [файлы, что едут только с ней] }")
    if not isinstance(recipe.get("toolkit", ""), str):
        raise BuildError(f"{path}: toolkit — это tar в $DEST, часть полного SDK")
    for source in recipe["source"]:
        if source.keys() not in ({"dir", "url", "sha256"}, {"dir", "git", "rev"}):
            raise BuildError(f"{path}: source — это dir и url+sha256 либо git+rev")
    for step in recipe["prepare"] + recipe["build"]:
        if step.keys() - {"in"} not in ({"run"}, {"patch"}):
            raise BuildError(f"{path}: шаг — это run либо patch, и необязательный in")
    return recipe


def outputs(recipe):
    """What the steps leave in $DEST: the files, the programs of `[apps]`
    and the port's part of the SDK."""
    own = [f for about in recipe.get("apps", {}).values() if isinstance(about, dict) for f in about.get("files", ())]
    return [*recipe["files"], *recipe.get("apps", {}), *own, *([recipe["toolkit"]] if "toolkit" in recipe else ())]


def apps(recipe, doors):
    """{file: about} of `[apps]` for an image with these doors: a program
    that is of use behind one door alone is only where that door is."""
    every = {f: a if isinstance(a, dict) else {"grants": a} for f, a in recipe.get("apps", {}).items()}
    return {f: a for f, a in every.items() if a.get("door") is None or a["door"] in doors}


def tree(recipe):
    """The directory of a port whose own code lies in this repository."""
    return ROOT / recipe["tree"] if "tree" in recipe else None


def data(recipe):
    """{path on the volume, under the prefix: file} of `[data]`."""
    found = {}
    for dest, source in recipe.get("data", {}).items():
        path = tree(recipe) / source
        if path.is_dir():
            found |= {f"{dest}/{p.relative_to(path)}": p for p in sorted(path.rglob("*")) if p.is_file()}
        else:
            found[dest] = path
    return found


def run_steps(name, phase, work, sdk, zig, dest=None):
    """Runs the recipe's steps. Their output goes to a log; its end is
    shown only when a step fails."""
    recipe = load(name)
    port = PORTS / name
    env = clean_env(
        NOMAD_SDK=sdk, ZIG=zig, ZIG_GLOBAL_CACHE_DIR=os.environ["ZIG_GLOBAL_CACHE_DIR"], CC=sdk / "bin/nomad-cc",
        CLANG=sdk / "bin/nomad-clang", PORT=port, TREE=tree(recipe) or "", WORK=work, DEST=dest or "", JOBS=os.cpu_count() or 1)
    log = work.parent / f"{phase}.log"
    with open(log, "wb") as out:
        for number, step in enumerate(recipe[phase], 1):
            if "patch" in step:
                command = ["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", port / step["patch"]]
            else:
                command = ["sh", "-euc", step["run"]]
            done = subprocess.run(command, cwd=work / step.get("in", "."), env=env, stdin=subprocess.DEVNULL,
                                  stdout=out, stderr=out)
            if done.returncode:
                out.flush()
                tail = log.read_text(errors="replace").splitlines()[-40:]
                raise BuildError("\n".join(tail) + f"\nпорт {name}: {phase}, шаг {number} не прошёл ({log})")


def prepare(name, work, sdk, zig):
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    for source in load(name)["source"]:
        fetch.unpack(fetch.path_of(source), work / source["dir"])
    run_steps(name, "prepare", work, sdk, zig)


def build(name, work, sdk, zig, dest):
    stage = dest.with_name("files.part")
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    run_steps(name, "build", work, sdk, zig, stage)
    files = outputs(load(name))
    if missing := [f for f in files if not (stage / f).is_file()]:
        raise BuildError(f"порт {name} не собрал: {', '.join(missing)}")
    # The steps of a working tree run every time: a file that came out the
    # same keeps its date, so nothing after it is made again.
    if dest.is_dir() and all((dest / f).is_file() and filecmp.cmp(stage / f, dest / f, shallow=False) for f in files):
        shutil.rmtree(stage)
        return
    if dest.exists():
        shutil.rmtree(dest)
    Path(stage).rename(dest)
