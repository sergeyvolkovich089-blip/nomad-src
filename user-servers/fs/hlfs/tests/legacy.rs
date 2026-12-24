//! A volume of the 0.4 code (§4.9): the physical journal is replayed, and
//! the first write moves the volume to the log.
//!
//! `data/v04-dirty.bin` was made by that code on 1536 blocks and cut right
//! after a commit block, before the blocks it covers went home. Records:
//! `[lba u32][offset u16][length u16][bytes]`, everything else is zeros.
//! What was done to it: `mkfs` with `seed.txt`; `/dir` with 18 long names,
//! every third removed; `/big`; `/after` renamed to `/dir/moved`; 5000 bytes
//! of `/big` rewritten.

mod common;

use common::{cut, Media, Recorder, Rng};
use hlfs::consts::*;
use hlfs::format::superblock::Superblock;
use hlfs::fsck::fsck_level2;
use hlfs::volume::Volume;
use std::rc::Rc;

fn old_volume() -> Media {
    let mut media = Media { blocks: Default::default(), len: 1536 };
    let mut raw = &include_bytes!("data/v04-dirty.bin")[..];
    while let Some((head, rest)) = raw.split_first_chunk::<8>() {
        let lba = u32::from_le_bytes(head[..4].try_into().unwrap()).into();
        let at = u16::from_le_bytes(head[4..6].try_into().unwrap()) as usize;
        let len = u16::from_le_bytes(head[6..].try_into().unwrap()) as usize;
        let mut block = media.get(lba);
        block[at..at + len].copy_from_slice(&rest[..len]);
        media.blocks.insert(lba, Rc::new(block));
        raw = &rest[len..];
    }
    media
}

fn bytes(n: usize, k: u64) -> Vec<u8> {
    (0..n).map(|i| if i % 256 < 4 { (i as u64 / 256 * k % 251) as u8 + 1 } else { 0 }).collect()
}

fn holds(media: &Media, when: &str) -> Volume<Recorder> {
    let mut vol = Volume::mount(Recorder::new(media.clone())).unwrap_or_else(|e| panic!("{when}: {e}"));
    let mut read = |path: &str| {
        let oid = vol.resolve_path(path).unwrap_or_else(|e| panic!("{when}: {path}: {e}")).oid;
        let size = vol.stat(oid).unwrap().size;
        vol.read_to_vec(oid, 0, size).unwrap_or_else(|e| panic!("{when}: {path}: {e}"))
    };
    assert_eq!(read("/seed.txt"), b"from mkfs");
    let mut big = bytes(40_000, 7);
    big[10_000..15_000].copy_from_slice(&bytes(5000, 11));
    assert!(read("/big") == big, "{when}: /big");
    assert!(read("/dir/moved") == bytes(9000, 3), "{when}: /dir/moved");
    for i in (0..18).filter(|i| i % 3 != 0) {
        assert_eq!(read(&format!("/dir/{}{i:02}", "n".repeat(240))), format!("file {i}").as_bytes(), "{when}");
    }
    let dir = vol.resolve_path("/dir").unwrap().oid;
    assert_eq!(vol.readdir(dir).unwrap().len(), 13, "{when}");
    assert!(vol.resolve_path("/after").is_err(), "{when}");
    let rep = fsck_level2(Recorder::new(media.clone()));
    let bad: Vec<_> = rep.issues.iter().filter(|i| !i.contains("superblock") && !i.contains("копий суперблока")).collect();
    assert!(bad.is_empty(), "{when}: {bad:?}");
    vol
}

fn copies(media: &Media) -> Vec<u32> {
    let (a, c, b) = Superblock::copies(media.len);
    [a, c, b].iter().filter_map(|&lba| Superblock::parse(&media.get(lba)).ok()).map(|sb| sb.incompat).collect()
}

#[test]
fn an_old_volume_is_read_as_it_is() {
    let media = old_volume();
    assert_eq!(copies(&media), [0; 3]);
    let vol = holds(&media, "as it was");
    assert!(vol.dev.events.is_empty(), "nothing is written before the first write");
}

#[test]
fn the_first_write_moves_it_to_the_log() {
    let media = old_volume();
    let mut vol = holds(&media, "before");
    let dir = vol.resolve_path("/dir").unwrap().oid;
    vol.set_time(2_000_000_000);
    // A mini head becomes a full one, a directory in leaves changes.
    let seed = vol.resolve_path("/seed.txt").unwrap().oid;
    vol.write(seed, 0, b"from mkfs").unwrap();
    vol.create_in(dir, b"new", KIND_FILE, &[5; 6000]).unwrap();
    vol.sync().unwrap();
    vol.remove_in(dir, b"new").unwrap();
    vol.sync().unwrap();
    let moved = vol.dev.media.clone();
    assert_eq!(copies(&moved), [INCOMPAT_LOG; 3], "no copy is left for the old code");
    holds(&moved, "in the log");
    vol.commit().unwrap();
    holds(&vol.dev.media, "after a clean unmount");

    // Whatever request the move is cut at, the volume holds the same.
    let mut rng = Rng(11);
    for at in 0..=vol.dev.events.len() {
        for _ in 0..4 {
            let after = cut(&media, &vol.dev.events, at, &mut rng);
            let mut again = Volume::mount(Recorder::new(after.clone())).unwrap_or_else(|e| panic!("cut at {at}: {e}"));
            // The file that came and went may be there.
            if again.remove_in(dir, b"new").is_ok() {
                again.sync().unwrap();
                holds(&again.dev.media, &format!("cut at {at}, cleaned"));
            } else {
                holds(&after, &format!("cut at {at}"));
            }
        }
    }
}
