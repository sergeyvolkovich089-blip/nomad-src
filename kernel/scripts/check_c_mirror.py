#!/usr/bin/env python3
"""check_c_mirror.py — сверка зеркал ABI: ядро ↔ libuserspace ↔ nomad.h.

Дисциплина зеркал (тройная): любая правка ABI ядра — синхронная правка
Rust-обёртки (libuserspace/src/abi.rs) и C-заголовка
(libuserspace/include/nomad.h). Скрипт ловит рассинхрон по значению:

* SYS_<имя> ядра == SYS_<имя> обёртки == NOMAD_SYS_<имя> заголовка;
* code::<ИМЯ> ядра == <ИМЯ> обёртки == NOMAD_E_<ИМЯ> заголовка;
* TG_QUOTA_<имя> (символы квот, шаг 22/23) — все три зеркала;
* теги KOBJ: порядок реестра kobject.rs == NOMAD_KOBJ_* заголовка;
* права: Rights ядра == Rights обёртки == NOMAD_RIGHT_* заголовка.

Шаг 23: ядро-only-полосы больше НЕТ — IPC/Channel-номера и коды
зеркалятся как остальные (транспорт стал первым классом libuserspace:
модули ipc/urpc + C-заголовок; раньше полоса была доменом крейта nipc).

Запуск: python3 scripts/check_c_mirror.py (из корня kernel_work).
Выход 0 — зеркала синхронны; иначе список расхождений.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

KERNEL_ABI = ROOT / "impl/system_impl/src/abi.rs"
KERNEL_SYSERR = ROOT / "impl/system_impl/src/syserr.rs"
KERNEL_KOBJECT = ROOT / "impl/system_types/src/kobject.rs"
KERNEL_TG = ROOT / "impl/system_types/src/task_group.rs"
KERNEL_RIGHTS = ROOT / "impl/system_types/src/capability.rs"
RUST_RIGHTS = ROOT / "userspace/libuserspace/src/cap.rs"
RUST_ABI = ROOT / "userspace/libuserspace/src/abi.rs"
C_HEADER = ROOT / "userspace/libuserspace/include/nomad.h"

problems = []


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def parse_consts(text: str, pattern: str):
    """`pub const NAME: T = VALUE;` -> {NAME: value}."""
    out = {}
    for m in re.finditer(r"pub const (" + pattern + r"\w+):\s*[\w:]+\s*=\s*([^;]+);", text):
        out[m.group(1)] = m.group(2).strip()
    return out


def parse_c_defines(text: str, pattern: str):
    """`#define NOMAD_<PREFIX>NAME VALUE` -> {NAME: value}."""
    out = {}
    for m in re.finditer(r"#define\s+NOMAD_" + pattern + r"(\w+)\s+(\S+)", text):
        out[m.group(1)] = m.group(2).rstrip()
    return out


def norm_value(v: str) -> str:
    """Нормализация значений между зеркалами (u64::MAX == UINT64_MAX)."""
    if v in ("u64::MAX", "usize::MAX", "UINT64_MAX", "INT64_MAX"):
        return "MAX"
    return v


def kobj_c_name(typ: str) -> str:
    """Имя C-тега из типа KOBJ: TaskGroupKObj -> TASK_GROUP, IRQKObj -> IRQ
    (акроним сохраняется: IOPortKObj -> IO_PORT)."""
    base = typ[: -len("KObj")]
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", base)
    s = re.sub(r"([a-z\d])([A-Z])", r"\1_\2", s)
    return s.upper()


# ---------- SYS-номера: ядро ↔ Rust-обёртка ↔ C-заголовок ----------

k_sys = parse_consts(read(KERNEL_ABI), r"SYS_")
r_sys = parse_consts(read(RUST_ABI), r"SYS_")
c_sys = parse_c_defines(read(C_HEADER), r"SYS_")

for name, val in k_sys.items():
    if name not in r_sys:
        problems.append(f"SYS: {name}={val} есть в ядре, нет в Rust-обёртке")
    elif r_sys[name] != val:
        problems.append(f"SYS: {name}: ядро {val} != обёртка {r_sys[name]}")
    c_name = name.removeprefix("SYS_")
    if c_name not in c_sys:
        problems.append(f"SYS: {name}={val} есть в ядре, нет в nomad.h")
    elif c_sys[c_name] != val:
        problems.append(f"SYS: {name}: ядро {val} != nomad.h {c_sys[c_name]}")

# ---------- Коды ошибок: syserr::code ↔ Rust-обёртка ↔ C ----------

k_code_m = re.search(r"pub mod code \{(.*?)\n\}", read(KERNEL_SYSERR), re.S)
k_code = (
    parse_consts(k_code_m.group(1), r"[A-Z]") if k_code_m else {}
)
r_code_m = re.search(r"pub mod code \{(.*?)\n\}", read(RUST_ABI), re.S)
r_code = (
    parse_consts(r_code_m.group(1), r"[A-Z]") if r_code_m else {}
)
c_code = parse_c_defines(read(C_HEADER), r"E_")

for name, val in k_code.items():
    if name not in r_code:
        problems.append(f"code: {name}={val} есть в ядре, нет в Rust-обёртке")
    elif r_code[name] != val:
        problems.append(f"code: {name}: ядро {val} != обёртка {r_code[name]}")
    if name not in c_code:
        problems.append(f"code: {name}={val} есть в ядре, нет в nomad.h")
    elif c_code[name] != val:
        problems.append(f"code: {name}: ядро {val} != nomad.h {c_code[name]}")

# ---------- Символы квот (шаг 22): все три зеркала ----------

k_tg = parse_consts(read(KERNEL_TG), r"TG_QUOTA_")
r_tg = parse_consts(read(RUST_ABI), r"TG_QUOTA_")
c_tg = parse_c_defines(read(C_HEADER), r"TG_QUOTA_")

for name, val in k_tg.items():
    if name not in r_tg:
        problems.append(f"квота: {name}={val} есть в ядре, нет в Rust-обёртке")
    elif norm_value(r_tg[name]) != norm_value(val):
        problems.append(f"квота: {name}: ядро {val} != обёртка {r_tg[name]}")
    c_name = name.removeprefix("TG_QUOTA_")
    if c_name not in c_tg:
        problems.append(f"квота: {name}={val} есть в ядре, нет в nomad.h")
    elif norm_value(c_tg[c_name]) != norm_value(val):
        problems.append(f"квота: {name}: ядро {val} != nomad.h {c_tg[c_name]}")

# ---------- Теги KOBJ: порядок реестра ядра ↔ C-заголовок ----------

k_kobj_m = re.search(r"define_kernel_objects!\((.*?)\);", read(KERNEL_KOBJECT), re.S)
k_kobj = [s.strip() for s in re.split(r"[,\n]", k_kobj_m.group(1)) if s.strip().endswith("KObj")]
c_kobj = parse_c_defines(read(C_HEADER), r"KOBJ_")
# Порядок реестра == значение тега: IRQKObj -> 0, TaskKObj -> 1, ...
for idx, typ in enumerate(k_kobj):
    c_name = kobj_c_name(typ)
    if c_name not in c_kobj:
        problems.append(f"KOBJ: {typ} (индекс {idx}) нет в nomad.h")
    elif c_kobj[c_name] != str(idx):
        problems.append(
            f"KOBJ: {typ}: ядро {idx} != nomad.h {c_kobj[c_name]}"
        )
extra = set(c_kobj) - {kobj_c_name(t) for t in k_kobj}
if extra:
    problems.append(f"KOBJ: в nomad.h лишние теги: {sorted(extra)}")

# ---------- Права: ядро ↔ Rust-обёртка ↔ C-заголовок ----------


def rights(path: Path, pattern: str):
    found = re.findall(pattern, read(path), re.M)
    return {name: 1 << int(bit or 0) for name, bit in found}


k_rights = rights(KERNEL_RIGHTS, r"^        const ([A-Z]+) = 1(?: << (\d+))?;")
r_rights = rights(RUST_RIGHTS, r"pub const ([A-Z]+): Rights = Rights\(1(?: << (\d+))?\);")
c_rights = rights(C_HEADER, r"^#define NOMAD_RIGHT_([A-Z]+)\s+\(1u << (\d+)\)")
if not k_rights:
    problems.append("права: Rights ядра не найдены")
for where, mirror in (("Rust-обёртка", r_rights), ("nomad.h", c_rights)):
    for name in sorted(k_rights.keys() | mirror.keys()):
        if k_rights.get(name) != mirror.get(name):
            problems.append(f"права: {name}: ядро {k_rights.get(name)} != {where} {mirror.get(name)}")
c_all = re.search(r"#define NOMAD_RIGHT_ALL\s+(0x[0-9A-Fa-f]+)u", read(C_HEADER))
if not c_all or int(c_all.group(1), 16) != sum(k_rights.values()):
    problems.append("права: NOMAD_RIGHT_ALL не равна всем правам ядра")

# ---------- Итог ----------

if problems:
    print("РАССИНХРОН ЗЕРКАЛ:")
    for p in problems:
        print(f"  - {p}")
    sys.exit(1)

print(
    f"зеркала ок: {len(k_sys)} SYS + {len(k_code)} кодов "
    f"+ {len(k_tg)} квот + {len(k_kobj)} KOBJ (полос без зеркал нет — шаг 23)"
)
