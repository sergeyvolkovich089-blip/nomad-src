import math

KiB, MiB, GiB, TiB = 1024, 1024**2, 1024**3, 1024**4

# Proposed limits from the customer
file_max = 64 * TiB          # max file size (logical stream)
objects = 64 * 10**6         # max live objects per volume (interpretation: 64 million)
cluster = 256 * KiB         # default cluster_cap
run_min = 8 * MiB           # min contiguous run for a "big file" (4.8)
fanout = 127                # B+tree entries per 4 KiB node
hash_branch = 128
raw = 180 * 10**6           # reference HDD sequential throughput, B/s

def fmt(b):
    for unit, name in ((TiB, 'TiB'), (GiB, 'GiB'), (MiB, 'MiB'), (KiB, 'KiB')):
        if b >= unit:
            return f"{b / unit:.2f} {name}"
    return f"{b} B"

print(f"file_max                     = {file_max} ({fmt(file_max)}) = 2^46: {file_max == 2**46}")
print(f"objects                     = {objects} = 2^26 x {objects / 2**26:.1f}")

# per-file structures
n_clusters = file_max // cluster
print(f"clusters per 64TiB @256KiB   = {n_clusters} (u32 max {2**32 - 1}, fits: {n_clusters < 2**32})")
print(f"single extent covers file    = {n_clusters < 2**32}")
n_ext = file_max // run_min
print(f"extents if every run >= 8MiB = {n_ext}")
print(f"extent-tree depth (127/node) = {math.ceil(math.log(n_ext, fanout))}")
print(f"hash-tree depth (128 branch) = {math.ceil(math.log(n_clusters, hash_branch))}")
print(f"clusters @16KiB min cap      = {file_max // (16 * KiB)} (u32 max {2**32 - 1})")

# metadata budget for 64M objects
heads = objects * 4096
tbl_leaf = math.ceil(objects / fanout)
tbl_bytes = tbl_leaf * 4096
print(f"heads total                  = {fmt(heads)}")
print(f"object-table leaf nodes      = {tbl_leaf}, bytes = {fmt(tbl_bytes)}, per object = {tbl_bytes / objects:.1f} B")
print(f"metadata floor heads+table   = {fmt(heads + tbl_bytes)}")

# single huge directory (FT-9: 1e7 entries)
d = 10**7
d_leaf = math.ceil(d / fanout)
levels, n = 1, d_leaf
while n > 1:
    n = math.ceil(n / fanout)
    levels += 1
print(f"dir 1e7: leaf nodes = {d_leaf}, tree = {fmt(d_leaf * 4096)}, lookup depth = {levels} nodes")
d6 = 10**6
n, lv = math.ceil(d6 / fanout), 1
while n > 1:
    n = math.ceil(n / fanout)
    lv += 1
print(f"dir 1e6: lookup depth = {lv} nodes (spec 7.1 claims <=3)")

# fsck level-3 full scan times
for vol in (2 * TiB, 20 * TiB, 64 * TiB):
    print(f"fsck L3 scan of {fmt(vol):>9} @180MB/s = {vol / raw / 3600:.1f} h")

# time representation
span = 2**64 / 1e9 / (365.25 * 86400)
print(f"u64 nanoseconds span         = {span:.0f} years from epoch anchor")
