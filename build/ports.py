"""Port recipes: user-servers/ports/<name>/recipe.toml (format: ports/README.md)."""

import os
from pathlib import Path
import shutil
import subprocess
import tomllib

import fetch
from common import PORTS, BuildError, clean_env

KEYS = {"version": str, "prefix": str, "grants": list, "files": list, "tools": list, "source": list,
        "prepare": list, "build": list}


def names():
    return sorted(p.parent.name for p in PORTS.glob("*/recipe.toml"))


def load(name):
    path = PORTS / name / "recipe.toml"
    if not path.is_file():
        raise BuildError(f"нет порта «{name}» (есть: {', '.join(names())})")
    try:
        recipe = tomllib.loads(path.read_text())
    except tomllib.TOMLDecodeError as error:
        raise BuildError(f"{path}: {error}") from None
    for key, kind in KEYS.items():
        if not isinstance(recipe.get(key), kind):
            raise BuildError(f"{path}: нужен ключ «{key}» ({kind.__name__})")
    if wrong := recipe.keys() - KEYS.keys() - {"posix_root", "plugin_dirs"}:
        raise BuildError(f"{path}: неизвестный ключ «{wrong.pop()}»")
    if "posix_root" in recipe and not isinstance(recipe["posix_root"], bool):
        raise BuildError(f"{path}: posix_root должен быть true или false")
    dirs = recipe.get("plugin_dirs", [])
    if not isinstance(dirs, list) or not all(isinstance(d, str) and d.startswith("/") for d in dirs):
        raise BuildError(f"{path}: plugin_dirs — список абсолютных каталогов")
    if recipe.get("posix_root") and ("fs" not in recipe["grants"] or recipe["prefix"] != "system/posix/bin"):
        raise BuildError(f"{path}: POSIX-порту нужны grant fs и prefix system/posix/bin")
    for source in recipe["source"]:
        if source.keys() not in ({"dir", "url", "sha256"}, {"dir", "git", "rev"}):
            raise BuildError(f"{path}: source — это dir и url+sha256 либо git+rev")
    for step in recipe["prepare"] + recipe["build"]:
        if step.keys() - {"in"} not in ({"run"}, {"patch"}):
            raise BuildError(f"{path}: шаг — это run либо patch, и необязательный in")
    return recipe


def run_steps(name, phase, work, sdk, zig, dest=None):
    """Runs the recipe's steps. Their output goes to a log; its end is
    shown only when a step fails."""
    recipe = load(name)
    port = PORTS / name
    env = clean_env(
        NOMAD_SDK=sdk, ZIG=zig, ZIG_GLOBAL_CACHE_DIR=os.environ["ZIG_GLOBAL_CACHE_DIR"], CC=sdk / "bin/nomad-cc",
        CLANG=sdk / "bin/nomad-clang", PORT=port, WORK=work, DEST=dest or "", JOBS=os.cpu_count() or 1)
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
    files = load(name)["files"]
    if missing := [f for f in files if not (stage / f).is_file()]:
        raise BuildError(f"порт {name} не собрал: {', '.join(missing)}")
    if dest.exists():
        shutil.rmtree(dest)
    Path(stage).rename(dest)
