import math

KiB, MiB, GiB, TiB = 1024, 1024**2, 1024**3, 1024**4
G = 1000**3

def fmt(b):
    for unit, name in ((TiB, 'TiB'), (GiB, 'GiB'), (MiB, 'MiB'), (KiB, 'KiB')):
        if b >= unit:
            return f"{b / unit:.2f} {name}"
    return f"{b} B"

objs = 64 * 10**6
vol = 20 * TiB  # example data volume

print("=== A. Where metadata goes (64M objects, 20 TiB data) ===")
print(f"full heads 4KiB          = {fmt(objs * 4096)}")
print(f"object table ~32B/obj    = {fmt(objs * 32 * 1.03)}")
print(f"dirs ~40B/name          = {fmt(objs * 40)}")
print(f"version records x16x96B = {fmt(objs * 16 * 96 * 1.03)}  (worst: every obj max-versioned)")
print(f"version records x4      = {fmt(objs * 4 * 96 * 1.03)}")

print("\n=== B. Head packing ===")
for slot, per_blk in ((256, 15), (128, 30)):
    blocks = math.ceil(objs / per_blk)
    print(f"slot {slot}B, {per_blk}/block: {fmt(blocks * 4096)}  ({4096 // per_blk} B/obj amortized)")
print("ext4 reference: 256B inodes -> 16/block")

print("\n=== C. Cluster header block (4096B per cluster) ===")
for cap in (16 * KiB, 64 * KiB, 256 * KiB, 512 * KiB, 1 * MiB, 4 * MiB):
    n = vol // cap
    hdr = n * 4096
    print(f"cap {fmt(cap):>7}: overhead {4096 / cap * 100:6.2f}% of payload; on 20TiB -> {fmt(hdr)}")
print("--- group header (K entries share one 4KiB block) ---")
for K in (16, 32):
    print(f"K={K:2d}: {4096 // K} B/cluster; cap 256KiB -> {4096 / K / (256 * KiB) * 100:.3f}%; cap 16KiB -> {4096 / K / (16 * KiB) * 100:.2f}%")
    n = vol // (256 * KiB)
    print(f"      on 20TiB @256KiB -> {fmt(n * 4096 // K)}")
print(f"payload CRC granularity kept per sub-cluster: entry ~64-96B fits K=42..64? entry budget = (4096 - 64) / K")

print("\n=== D. extent record 32->24B (derive logical_off) ===")
print(f"extents in head: 3836//32 = {3836 // 32}, 3836//24 = {3836 // 24}")

print("\n=== E. totals after levers (64M objs, 20 TiB) ===")
heads = math.ceil(objs / 15) * 4096
tbl = objs * 24 * 1.03
dirs = objs * 40
grp_hdr = (vol // (256 * KiB)) * (4096 // 16)
vers = objs * 4 * 96 * 1.03
total = heads + tbl + dirs + grp_hdr + vers
print(f"heads(packed 256B) {fmt(heads)} + table {fmt(tbl)} + dirs {fmt(dirs)} + cluster hdr(grouped) {fmt(grp_hdr)} + versions(x4) {fmt(vers)}")
print(f"TOTAL = {fmt(total)}  = {total / vol * 100:.2f}% of 20TiB")
cur = objs * 4096 + objs * 32 * 1.03 + objs * 40 + (vol // (256 * KiB)) * 4096 + objs * 16 * 96 * 1.03
print(f"CURRENT = {fmt(cur)} = {cur / vol * 100:.1f}% of 20TiB")
