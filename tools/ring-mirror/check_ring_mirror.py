#!/usr/bin/env python3
"""Check the hand-written C wire headers against their Rust sources.

* include/nomad/ring.h   <-> lib/libnomad/src/wire.rs (the session ring)
* include/nomad/fsfile.h <-> include/abi/fs/src/lib.rs     (the FS file plane)

libc's system layer speaks these wires in C++; this script fails on any
number the two sides disagree on.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
rust = (ROOT / "lib/libnomad/src/wire.rs").read_text()
c = (ROOT / "include/nomad/ring.h").read_text()


def rust_const(name):
    m = re.search(rf"pub const {name}: \w+ = ([^;]+);", rust)
    if not m:
        sys.exit(f"wire.rs: {name} not found")
    return m.group(1).strip()


def c_define(name):
    m = re.search(rf"#define {name}\s+(.+)", c)
    if not m:
        sys.exit(f"ring.h: {name} not found")
    return m.group(1).strip()


def c_int(expr):
    expr = re.sub(r"/\*.*?\*/", "", expr).strip()
    expr = re.sub(r"UINT64_C\((\w+)\)", r"\1", expr)
    for name in re.findall(r"NM_\w+", expr):
        expr = expr.replace(name, str(c_int(c_define(name))))
    return int(eval(expr, {}))


errors = []


def same(label, a, b):
    if a != b:
        errors.append(f"{label}: wire.rs {a} != ring.h {b}")


m = re.search(r'RING_MAGIC: u64 = u64::from_le_bytes\(\*b"(\w+)"\)', rust)
same("RING_MAGIC", int.from_bytes(m.group(1).encode(), "little"), c_int(c_define("NM_RING_MAGIC")))
for r, h in [("SLOT_BYTES", "NM_RING_SLOT_BYTES"), ("SLOTS", "NM_RING_SLOTS"),
             ("HEADER_BYTES", "NM_RING_HEADER_BYTES"), ("RING_ORDER", "NM_RING_ORDER")]:
    same(r, int(rust_const(r)), c_int(c_define(h)))
m = re.search(r"F_NO_REPLY: u16 = (\d+);", rust)
same("F_NO_REPLY", int(m.group(1)), c_int(c_define("NM_SLOT_F_NO_REPLY")))
for kind in ["CONNECT", "CONNECT_REPLY", "REQ", "TRAIN", "NOTIFY", "DONE", "IRQ", "BYE"]:
    m = re.search(rf"pub const {kind}: u64 = (\d+);", rust)
    same(f"door::{kind}", int(m.group(1)), c_int(c_define(f"NM_DOOR_{kind}")))

# The header field order.
rf = re.search(r"pub struct RingHeader \{(.*?)\}", rust, re.S).group(1)
cf = re.search(r"struct nm_ring_header \{(.*?)\};", c, re.S).group(1)
rnames = [n for n in re.findall(r"pub (\w+):", rf)]
cnames = [n for n in re.findall(r"uint64_t (\w+)", cf)]
rmap = {"_rsv": "reserved"}
same("RingHeader fields", [rmap.get(n, n) for n in rnames], cnames)

# The FS file plane.
fsrs = (ROOT / "include/abi/fs/src/lib.rs").read_text()
fsh = (ROOT / "include/nomad/fsfile.h").read_text()


def fs_rust(name):
    m = re.search(rf"pub const {name}: \w+ = ([^;]+);", fsrs)
    if not m:
        sys.exit(f"include/abi/fs: {name} not found")
    v = m.group(1).strip()
    b = re.match(r'u32::from_le_bytes\(\*b"(\w+)"\) as u64', v)
    if v == "u64::MAX":
        return (1 << 64) - 1
    return int.from_bytes(b.group(1).encode(), "little") if b else int(v)


def fs_c(name):
    m = re.search(rf"#define {name}\s+(\S+)", fsh)
    if not m:
        sys.exit(f"fsfile.h: {name} not found")
    if m.group(1) == "UINT64_MAX":
        return (1 << 64) - 1
    return int(re.sub(r"UINT64_C\((\w+)\)", r"\1", m.group(1)), 0)


for name in ["FS_SERVICE_BRAND", "FS_OP_READ", "FS_OP_WRITE", "FS_OP_CLOSE",
             "FS_OP_OPEN_BUF", "FS_OP_STAT", "FS_OP_READDIR", "FS_OP_CREATE", "FS_OP_REMOVE",
             "FS_OP_MOUNT", "FS_OP_UMOUNT", "FS_OP_LINK",
             "FS_OP_RENAME", "FS_OP_TRUNCATE", "FS_OP_STATVFS", "FS_OP_GETATTR", "FS_OP_SETATTR", "FS_OP_SETTIME", "FS_OP_WRITE_BUF", "FS_WRITE_BUF_HEADER",
             "FS_KIND_FILE", "FS_KIND_DIR", "FS_KIND_SYMLINK", "FS_STAT_FIXED", "FS_STATVFS_FIXED",
             "FS_READDIR_END", "FS_NAME_MAX"]:
    same(name, fs_rust(name), fs_c("NM_" + name))
# The stat record's offsets, read off Stat::encode_into.
enc = re.search(r"impl Stat<.*?pub fn encode_into\(&self, out: &mut \[u8\]\).*?\n    \}", fsrs, re.S).group(0)
same("stat kind offset", 0 if "out[0] = self.kind" in enc else -1, fs_c("NM_FS_STAT_KIND_OFFSET"))
m = re.search(r"out\[(\d+)\.\.\d+\]\.copy_from_slice\(&self\.size", enc)
same("stat size offset", int(m.group(1)), fs_c("NM_FS_STAT_SIZE_OFFSET"))

if errors:
    print("\n".join(errors))
    sys.exit(1)
print("wire mirror OK (ring.h, fsfile.h)")
