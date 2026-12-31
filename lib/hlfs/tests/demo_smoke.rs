//! The demo volume's host smoke — the FS-smoke's QEMU precondition
//! (lib/hlfs/INTEGRATION.md step 6): the shipped `demo/demo.hfs` mounts
//! with the current code, the mkfs-embedded `pattern.bin` stats and
//! reads whole (its first page and its tail — the client probe's two
//! reads). Fails here, the QEMU run is pointless: fix the volume or
//! the core first, the boot log is a much narrower channel.

use hlfs::block::file::FileDevice;
use hlfs::block::BlockDevice;
use hlfs::volume::Volume;

/// The demo volume's own size (the disk.raw copy rides the same
/// arithmetic: 16 MiB = 4096 blocks of 4096 B).
const DEMO_BLOCKS: u64 = 4096;
/// pattern.bin: the mkfs-embedded witness (README-HLFS.txt).
const PATTERN_LEN: u64 = 600_000;

#[test]
fn demo_volume_mounts_and_reads() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("demo/demo.hfs");
    let dev = FileDevice::open(&path, true).expect("open demo.hfs");
    assert_eq!(dev.nblocks(), DEMO_BLOCKS, "the demo volume's own size");
    let mut vol = Volume::mount(dev).expect("mount demo.hfs (после смены формата: cargo run -p hlfs --example make_demo)");

    let root = vol.root_oid();
    let entries = vol.readdir(root).expect("readdir root");
    let names: Vec<String> = entries
        .iter()
        .map(|e| String::from_utf8_lossy(&e.name).into_owned())
        .collect();
    assert!(
        names.iter().any(|n| n == "pattern.bin"),
        "pattern.bin in the root listing, names: {names:?}"
    );

    let obj = vol.lookup(root, b"pattern.bin").expect("lookup pattern.bin");
    let st = vol.stat(obj.oid).expect("stat pattern.bin");
    assert_eq!(st.size, PATTERN_LEN, "pattern.bin's own size");
    assert_eq!(st.kind, 1, "a FILE");

    // READ #1: the first page (the probe's offset 0).
    let mut page = vec![0u8; 4096];
    vol.read(obj.oid, 0, &mut page).expect("read@0");
    assert_ne!(page[0], 0, "the first byte is content, not a hole");

    // READ #2: the tail — the last partial page (600000 = 146*4096 + 1728).
    let tail_off = PATTERN_LEN / 4096 * 4096;
    let tail_len = (PATTERN_LEN - tail_off) as usize;
    let mut tail = vec![0u8; tail_len];
    vol.read(obj.oid, tail_off, &mut tail).expect("read@tail");
    assert_ne!(tail[tail_len - 1], 0, "the last byte is content, not a hole");
}
