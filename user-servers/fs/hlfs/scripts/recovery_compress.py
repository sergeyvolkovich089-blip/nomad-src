KiB, MiB, GiB, TiB = 1024, 1024**2, 1024**3, 1024**4

raw = 180 * 10**6  # HDD sequential, B/s
dec = 2 * 10**9    # LZ4 fast decompress, B/s (conservative)

print("=== blast radius of ONE bad 4KiB sector (logical bytes lost) ===")
for cap, label in ((256 * KiB, "256KiB cluster"), (16 * KiB, "16KiB cluster")):
    pages = cap // 4096
    print(f"{label}: cluster-wide CRC loses {cap // KiB} KiB ({pages} pages intact!), "
          f"per-block CRC loses 4 KiB ({(pages - 1) / pages * 100:.1f}% intact)")
chunks = 16 * KiB
print(f"compressed cluster 256KiB, 16KiB independent chunks: worst case loses {chunks // KiB} KiB "
      f"({(256 - 16) / 256 * 100:.1f}% intact if chunk-level CRC)")

print("\n=== effective read bandwidth (decompress cap not binding) ===")
for ratio in (1.5, 2, 3):
    eff = raw * ratio
    print(f"ratio {ratio}: {eff / 1e6:6.0f} MB/s effective ({eff / raw:.1f}x raw); "
          f"disk-bound until ratio > {dec / raw:.0f}")

print("\n=== COW write amplification for versioned rewrite ===")
print(f"uncompressed 256KiB rewrite: write 256KiB; ratio 2: write {256 * KiB / 2 / KiB:.0f} KiB "
      f"({(1 - 0.5) * 100:.0f}% less physical writes)")
