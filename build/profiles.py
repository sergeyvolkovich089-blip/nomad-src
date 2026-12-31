"""profiles/*.toml: what each image holds.

A profile may name another in `inherits`. Tables merge, arrays append to
the parent's, other values replace them.
"""

import tomllib

from common import PROFILES, BuildError

# key -> type of every profile key; an unknown key is an error, not silence.
SCHEMA = {
    "description": str, "abstract": bool, "inherits": str, "boot": list, "drivers": list, "fs_files": list,
    "commands": list, "ports": list, "facts": dict, "doors": list, "root": dict, "qemu": dict,
}
BOOT_KEYS = {"name", "role", "priority", "image", "facts", "modules"}
TABLE_KEYS = {"root": {"size_mib", "in_memory", "dirs", "files", "trees", "installs"}, "qemu": {"nic", "usb"}}
# Not inherited: they speak of one profile.
OWN = ("description", "abstract", "inherits")


def names():
    return sorted(p.stem for p in PROFILES.glob("*.toml"))


def merge(parent, child):
    out = dict(parent)
    for key, value in child.items():
        old = out.get(key)
        if isinstance(old, dict) and isinstance(value, dict):
            out[key] = merge(old, value)
        elif isinstance(old, list) and isinstance(value, list):
            out[key] = old + value
        else:
            out[key] = value
    return out


def check(name, data):
    for key, value in data.items():
        if key not in SCHEMA:
            raise BuildError(f"profiles/{name}.toml: неизвестный ключ «{key}»")
        if not isinstance(value, SCHEMA[key]):
            raise BuildError(f"profiles/{name}.toml: «{key}» — ожидается {SCHEMA[key].__name__}")
    for entry in data.get("boot", ()):
        if wrong := entry.keys() - BOOT_KEYS:
            raise BuildError(f"profiles/{name}.toml: boot: неизвестный ключ «{wrong.pop()}»")
        if missing := {"name", "role", "priority", "image"} - entry.keys():
            raise BuildError(f"profiles/{name}.toml: boot: нет ключа «{missing.pop()}» в {entry}")
    # What srv-exec hands out beyond the usual (srv_init::facts::parse_plan_line).
    if wrong := set(data.get("doors", ())) - {"install"}:
        raise BuildError(f"profiles/{name}.toml: doors: неизвестная дверь «{wrong.pop()}»")
    # `installs` = the profile that goes to a disk: its files are in this image.
    for table, keys in TABLE_KEYS.items():
        if wrong := data.get(table, {}).keys() - keys:
            raise BuildError(f"profiles/{name}.toml: {table}: неизвестный ключ «{wrong.pop()}»")


def load(name, seen=()):
    if name in seen:
        raise BuildError(f"профили наследуются по кругу: {' → '.join((*seen, name))}")
    path = PROFILES / f"{name}.toml"
    if name == "common" or not path.is_file():
        raise BuildError(f"нет профиля «{name}» (есть: {', '.join(names())})")
    try:
        data = tomllib.loads(path.read_text())
    except tomllib.TOMLDecodeError as error:
        raise BuildError(f"profiles/{name}.toml: {error}") from None
    check(name, data)
    if parent := data.get("inherits"):
        inherited = {k: v for k, v in load(parent, (*seen, name)).items() if k not in OWN}
        data = merge(inherited, data)
    for key in ("drivers", "commands", "ports"):
        items = data.get(key, [])
        if len(set(items)) != len(items):
            double = next(i for i in items if items.count(i) > 1)
            raise BuildError(f"профиль «{name}»: «{double}» дважды в {key}")
    for key in ("commands", "ports"):
        if data.get(key) and "root" not in data:
            raise BuildError(f"профиль «{name}»: {key} лежат на корневом томе, а таблицы [root] нет")
    return data


def load_all():
    """Every profile an image can be built from."""
    found = {name: load(name) for name in names()}
    return {name: p for name, p in found.items() if not p.get("abstract")}
