"""The USB stick image: a GPT disk holding the ESP and the root volume.

Layout (512-byte sectors, partitions aligned to 1 MiB):

    LBA 0        protective MBR
    LBA 1        GPT header, LBA 2..33 the partition entries
    1 MiB        partition 1: the EFI system partition (FAT16 from mkimage)
    ...          partition 2: the root volume (HLFS), type NOMAD_ROOT
    end - 33     the backup entries, end - 1 the backup header

srv-fs makes the partition whose unique GUID matches its boot fact
`fs.root.guid` the namespace root (`//`; the GUID is out/<profile>/root.guid):
//system, //home and the rest live there. The image is written to a
stick as is (`dd`), or attached to QEMU as usb-storage.
"""

import struct
import uuid
import zlib
from pathlib import Path

SECTOR = 512
ALIGN = 2048  # 1 MiB
ENTRIES = 128
ENTRY_SIZE = 128
ENTRY_SECTORS = ENTRIES * ENTRY_SIZE // SECTOR  # 32

ESP_TYPE = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
# The Nomad root volume's partition type (proto: srv-fs media probe).
NOMAD_ROOT_TYPE = uuid.UUID("e6c5aea4-5110-45fa-82e7-1b729bd0a6fb")
# The disk GUID of every image without a root volume (mkimage.zig, DISK_GUID).
STICK_GUID = uuid.UUID("616d6f6e-2d64-7365-7000-000000000001")


def esp_partition(esp_image: bytes) -> bytes:
    """The FAT partition out of mkimage's single-partition GPT image."""
    header = esp_image[SECTOR:2 * SECTOR]
    if header[:8] != b"EFI PART":
        raise SystemExit("esp.img: no GPT header")
    table_lba = struct.unpack_from("<Q", header, 72)[0]
    first, last = struct.unpack_from("<QQ", esp_image, table_lba * SECTOR + 32)
    return esp_image[first * SECTOR:(last + 1) * SECTOR]


def _align(lba: int) -> int:
    return (lba + ALIGN - 1) // ALIGN * ALIGN


def _entry(type_guid, part_guid, first, last, name):
    encoded = name.encode("utf-16-le")
    if len(encoded) > 72:
        raise ValueError("partition name too long")
    return struct.pack("<16s16sQQQ72s", type_guid.bytes_le, part_guid.bytes_le, first, last, 0, encoded)


def _header(current, backup, first_usable, last_usable, disk_guid, entries_lba, entries_crc):
    fields = struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x00010000, 92, 0, 0, current, backup,
                         first_usable, last_usable, disk_guid.bytes_le, entries_lba, ENTRIES,
                         ENTRY_SIZE, entries_crc)
    crc = zlib.crc32(fields)
    fields = fields[:16] + struct.pack("<I", crc) + fields[20:]
    return fields.ljust(SECTOR, b"\0")


def write_disk(out: Path, esp: bytes | None, root: bytes, seed: str, root_guid: uuid.UUID):
    """Writes the GPT image: the ESP (a stick has one, a disk in memory
    does not) and the root volume. `seed` makes the other GUIDs stable for
    one build; `root_guid` is the root partition's unique GUID, the one
    srv-fs (fs.root.guid) pivots `//` to."""
    guid = lambda tag: uuid.uuid5(uuid.NAMESPACE_URL, f"nomad:{seed}:{tag}")
    parts = [(ESP_TYPE, guid("esp"), esp, "EFI system")] * (esp is not None)
    parts.append((NOMAD_ROOT_TYPE, root_guid, root, "nomad"))

    entries = bytearray(ENTRIES * ENTRY_SIZE)
    starts, end = [], ALIGN
    for n, (kind, unique, data, name) in enumerate(parts):
        if len(data) % SECTOR:
            raise SystemExit(f"{name}: not a whole number of sectors")
        first = _align(end)
        end = first + len(data) // SECTOR
        starts.append(first)
        entries[n * ENTRY_SIZE:(n + 1) * ENTRY_SIZE] = _entry(kind, unique, first, end - 1, name)
    last_usable = _align(end) - 1
    total = last_usable + 1 + ENTRY_SECTORS + 1
    entries_crc = zlib.crc32(entries)
    disk_guid = guid("disk")

    mbr = bytearray(SECTOR)
    # One protective partition (type EE) over the whole disk.
    size = min(total - 1, 0xFFFFFFFF)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xEE, b"\xff\xff\xff", 1, size)
    mbr[510:512] = b"\x55\xaa"

    with open(out, "wb") as f:
        f.truncate(total * SECTOR)
        f.write(mbr)
        f.write(_header(1, total - 1, 34, last_usable, disk_guid, 2, entries_crc))
        f.write(entries)
        for first, (_, _, data, _) in zip(starts, parts):
            f.seek(first * SECTOR)
            f.write(data)
        f.seek((total - 1 - ENTRY_SECTORS) * SECTOR)
        f.write(entries)
        f.write(_header(total - 1, 1, 34, last_usable, disk_guid, total - 1 - ENTRY_SECTORS, entries_crc))
