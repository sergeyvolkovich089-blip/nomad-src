//! Remount regressions (2026-12-09).
//!
//! 1. The revoke problem: a metadata block freed while its image was
//!    still in the journal ring got reused for file data; the next
//!    replay (or lazy checkpoint) wrote the stale image over the data
//!    ("group @630: bad magic" after mkdir, create, overwrite, remount).
//! 2. A damaged HLJ1 (one copy, rewritten at every checkpoint) made the
//!    volume unmountable.

use hlfs::block::MemDevice;
use hlfs::consts::BLK;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

fn fresh(seed: bool) -> MemDevice {
    sized(4096, seed)
}

fn sized(blocks: u64, seed: bool) -> MemDevice {
    let mut dev = MemDevice::new(blocks);
    let embed = if seed { vec![("seed.bin".to_string(), vec![5u8; 70_000])] } else { vec![] };
    mkfs(
        &mut dev,
        &MkfsOpts { vol_blocks: blocks, journal_len_blocks: 0, ag_size_blocks: 0, cluster_cap: 16384, uuid: [7; 16], time_ns: 1, embed },
    )
    .unwrap();
    dev
}

fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn contents(v: &mut Volume<MemDevice>, path: &str) -> Vec<u8> {
    let oe = v.resolve_path(path).unwrap_or_else(|e| panic!("{path}: {e:?}"));
    let size = v.stat(oe.oid).unwrap().size;
    v.read_to_vec(oe.oid, 0, size).unwrap_or_else(|e| panic!("{path}: {e:?}"))
}

type Step = (&'static str, fn(&mut Volume<MemDevice>));

#[test]
fn freed_metadata_reused_for_data_survives_remount() {
    let steps: [Step; 6] = [
        ("mkdir", |v| { v.mkdir("/d").unwrap(); }),
        ("create a", |v| { v.create("/d/a", &bytes(40_000, 1)).unwrap(); }),
        ("create b", |v| { v.create("/b", &bytes(300, 2)).unwrap(); }),
        ("write a", |v| {
            let o = v.resolve_path("/d/a").unwrap().oid;
            v.write(o, 10_000, &bytes(9_000, 3)).unwrap()
        }),
        ("write b", |v| {
            let o = v.resolve_path("/b").unwrap().oid;
            v.write(o, 200, &bytes(5_000, 4)).unwrap()
        }),
        ("rm seed", |v| v.remove("/seed.bin").unwrap()),
    ];
    for k in 1..=steps.len() {
        let mut v = Volume::mount(fresh(true)).unwrap();
        for (_, step) in &steps[..k] {
            step(&mut v);
        }
        let paths: Vec<&str> = ["/d/a", "/b"].into_iter().filter(|p| v.resolve_path(p).is_ok()).collect();
        let before: Vec<Vec<u8>> = paths.iter().map(|p| contents(&mut v, p)).collect();
        let mut again = Volume::mount(v.into_device()).unwrap();
        for (p, want) in paths.iter().zip(before) {
            assert!(contents(&mut again, p) == want, "after {:?}: {p} differs", steps[k - 1].0);
        }
    }
}

#[test]
fn a_damaged_journal_superblock_still_mounts_with_the_newest_commit() {
    let mut v = Volume::mount(fresh(false)).unwrap();
    v.create("/old", &bytes(10_000, 1)).unwrap();
    v.commit().unwrap(); // checkpoint: HLJ1 rewritten, ring retired
    v.create("/new", &bytes(20_000, 2)).unwrap(); // lives in the ring
    let hlj1 = v.sb.journal_off as usize * BLK;
    let mut dev = v.into_device();
    dev.flip_bit(hlj1 + 9, 3);
    let mut again = Volume::mount(dev).expect("mount over a damaged HLJ1");
    assert_eq!(contents(&mut again, "/old"), bytes(10_000, 1));
    assert_eq!(contents(&mut again, "/new"), bytes(20_000, 2));
    // And it keeps working.
    again.create("/more", b"x").unwrap();
    let mut third = Volume::mount(again.into_device()).unwrap();
    assert_eq!(contents(&mut third, "/more"), b"x");
}

/// Every file used to leave a 15-block hole, and at the 253rd free extent
/// the free-space tree split and lost its left half: ~245 plain creates
/// gave one block to two owners (found 2026-12-23).
#[test]
fn a_directory_of_a_thousand_files_keeps_every_block_to_one_owner() {
    let mut v = Volume::mount(sized(1 << 15, false)).unwrap();
    for i in 0..1000u32 {
        v.create(&format!("/f{i}"), &bytes(i as usize % 9000, i as u8)).unwrap();
        if i % 3 == 0 {
            v.remove(&format!("/f{}", i / 2)).unwrap();
            v.create(&format!("/f{}", i / 2), &bytes(5000, 7)).unwrap();
        }
        if i % 250 == 249 {
            v = Volume::mount(v.into_device()).unwrap();
        }
    }
    let rep = hlfs::fsck::fsck_level2(v.into_device());
    assert!(rep.healthy(), "{}", rep.summary());
}
