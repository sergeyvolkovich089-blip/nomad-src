//! The block cache under a live volume (2026-12-09): the same operations
//! over a plain device and over a tiny cache must read back the same
//! bytes, and the cache's device must remount with everything on it
//! (write-through).

use hlfs::block::MemDevice;
use hlfs::cache::CachedDevice;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

fn fresh() -> MemDevice {
    let mut dev = MemDevice::new(4096);
    mkfs(
        &mut dev,
        &MkfsOpts {
            vol_blocks: 4096,
            journal_len_blocks: 0,
            ag_size_blocks: 0,
            cluster_cap: 16384,
            uuid: [7; 16],
            time_ns: 1_500_000_000_000_000_000,
            embed: vec![("seed.bin".to_string(), (0..70_000u32).map(|i| (i * 7) as u8).collect())],
        },
    )
    .unwrap();
    dev
}

fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

#[test]
fn a_cached_volume_reads_and_remounts_like_a_plain_one() {
    let mut plain = Volume::mount(fresh()).unwrap();
    let mut cached = Volume::mount(CachedDevice::with_capacity(fresh(), 7)).unwrap();
    for v in 0..2 {
        let (oid_a, oid_b);
        if v == 0 {
            plain.mkdir("/d").unwrap();
            oid_a = plain.create("/d/a", &bytes(40_000, 1)).unwrap();
            oid_b = plain.create("/b", &bytes(300, 2)).unwrap();
            plain.write(oid_a, 10_000, &bytes(9_000, 3)).unwrap();
            plain.write(oid_b, 200, &bytes(5_000, 4)).unwrap();
            plain.remove("/seed.bin").unwrap();
        } else {
            cached.mkdir("/d").unwrap();
            oid_a = cached.create("/d/a", &bytes(40_000, 1)).unwrap();
            oid_b = cached.create("/b", &bytes(300, 2)).unwrap();
            cached.write(oid_a, 10_000, &bytes(9_000, 3)).unwrap();
            cached.write(oid_b, 200, &bytes(5_000, 4)).unwrap();
            cached.remove("/seed.bin").unwrap();
        }
        let _ = (oid_a, oid_b);
    }
    let read = |vol: &mut dyn FnMut(&str) -> Vec<u8>| (vol("/d/a"), vol("/b"));
    let mut from_plain = |p: &str| {
        let oe = plain.resolve_path(p).unwrap();
        let size = plain.stat(oe.oid).unwrap().size;
        plain.read_to_vec(oe.oid, 0, size).unwrap()
    };
    let expect = read(&mut from_plain);
    let mut from_cached = |p: &str| {
        let oe = cached.resolve_path(p).unwrap();
        let size = cached.stat(oe.oid).unwrap().size;
        cached.read_to_vec(oe.oid, 0, size).unwrap()
    };
    assert_eq!(read(&mut from_cached), expect);
    assert!(cached.resolve_path("/seed.bin").is_err());

    // Write-through: the device under the cache holds the whole truth.
    let mut plain_again = Volume::mount(plain.into_device()).unwrap();
    let mut from_plain_again = |p: &str| {
        let oe = plain_again.resolve_path(p).unwrap();
        let size = plain_again.stat(oe.oid).unwrap().size;
        plain_again.read_to_vec(oe.oid, 0, size).unwrap()
    };
    assert_eq!(read(&mut from_plain_again), expect, "plain remount");
    let mut again = Volume::mount(cached.into_device().inner().clone()).unwrap();
    let mut from_again = |p: &str| {
        let oe = again.resolve_path(p).unwrap();
        let size = again.stat(oe.oid).unwrap().size;
        again.read_to_vec(oe.oid, 0, size).unwrap()
    };
    assert_eq!(read(&mut from_again), expect);
}
