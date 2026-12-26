//! A volume of the 0.4 code (§4.9): the physical journal is replayed, and
//! the first write moves the volume to the log.
//!
//! `data/v04-dirty.bin` was made by that code on 1536 blocks and cut right
//! after a commit block, before the blocks it covers went home. Records:
//! `[lba u32][offset u16][length u16][bytes]`, everything else is zeros.
//! What was done to it: `mkfs` with `seed.txt`; `/dir` with 18 long names,
//! every third removed; `/big`; `/after` renamed to `/dir/moved`; 5000 bytes
//! of `/big` rewritten.
//!
//! `data/v05-dirty.bin` is by the 0.5 code (2560 blocks, a log of 128,
//! clusters of 16 KiB), with transactions in the log that a mount replays;
//! `data/v05-checkpoint.bin` holds the blocks that differ in the same volume
//! cut inside a checkpoint, before its superblock. Extents there are by
//! clusters, 159 in `/full`; the first write converts what it touches.
//!
//! `data/v06-dirty.bin` is by the 0.6 code before it knew of rules, the trash
//! and lines (2560 blocks, a log of 128): 293 extents in `/full`, small synced
//! changes whose bytes are in the log, a file renamed over another.

mod common;

use common::{cut, Media, Recorder, Rng};
use hlfs::consts::*;
use hlfs::format::superblock::Superblock;
use hlfs::fsck::fsck_level2;
use hlfs::volume::Volume;
use std::rc::Rc;

fn old_volume() -> Media {
    let mut media = Media { blocks: Default::default(), len: 1536 };
    lay(&mut media, include_bytes!("data/v04-dirty.bin"));
    media
}

/// The records of `raw` over the volume; a block they name starts from zeros.
fn lay(media: &mut Media, mut raw: &[u8]) {
    let mut seen = std::collections::BTreeSet::new();
    while let Some((head, rest)) = raw.split_first_chunk::<8>() {
        let lba = u32::from_le_bytes(head[..4].try_into().unwrap()).into();
        let at = u16::from_le_bytes(head[4..6].try_into().unwrap()) as usize;
        let len = u16::from_le_bytes(head[6..].try_into().unwrap()) as usize;
        let mut block = if seen.insert(lba) { [0; BLK] } else { media.get(lba) };
        block[at..at + len].copy_from_slice(&rest[..len]);
        media.blocks.insert(lba, Rc::new(block));
        raw = &rest[len..];
    }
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
    assert_eq!(copies(&moved), [INCOMPAT_LOG | INCOMPAT_PAGED; 3], "no copy is left for the old code");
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

// ---- 0.5 ----

fn v05(cut_in_checkpoint: bool) -> Media {
    let mut media = Media { blocks: Default::default(), len: 2560 };
    lay(&mut media, include_bytes!("data/v05-dirty.bin"));
    if cut_in_checkpoint {
        lay(&mut media, include_bytes!("data/v05-checkpoint.bin"));
    }
    media
}

/// Mostly zeros: a number in every page, at its own place.
fn sparse(n: usize, k: usize) -> Vec<u8> {
    let mut out = vec![0; n];
    for p in 0..n.div_ceil(4096) {
        let at = p * 4096 + p * k * 8 % 4000;
        if at + 4 <= n {
            out[at..at + 4].copy_from_slice(&((p * k + 1) as u32).to_le_bytes());
        }
    }
    out
}

/// What the 0.5 code was told to write.
fn v05_files() -> Vec<(String, Vec<u8>)> {
    let mut full = vec![0; 158 * 16384 + 140];
    for i in 0..79 {
        full[(2 * i + 1) * 16384 + 5000..][..40].fill(i as u8 + 1);
    }
    full[158 * 16384 + 100..].fill(200);
    let mut big = sparse(600_000, 7);
    big[100_000..120_000].copy_from_slice(&sparse(20_000, 13));
    big.extend(sparse(3000, 17));
    let mut holes = sparse(10_000, 3);
    holes.resize(200_000, 0);
    holes[100_000..103_000].copy_from_slice(&sparse(3000, 5));
    holes.truncate(150_001);
    let mut files = vec![
        ("/seed.txt".into(), b"from mkfs".to_vec()),
        ("/seed.big".into(), sparse(20_000, 9)),
        ("/full".into(), full),
        ("/big".into(), big),
        ("/holes".into(), holes),
        ("/short".into(), sparse(5001, 11)),
        ("/dir/moved".into(), sparse(9000, 3)),
    ];
    files.extend((0..40).filter(|i| i % 3 != 0).map(|i| (format!("/dir/{}{i:02}", "n".repeat(200)), format!("file {i}").into_bytes())));
    files
}

fn same(media: &Media, files: &[(String, Vec<u8>)], when: &str) -> Volume<Recorder> {
    let rep = fsck_level2(Recorder::new(media.clone()));
    let bad: Vec<_> = rep.issues.iter().filter(|i| !i.contains("superblock") && !i.contains("копий суперблока")).collect();
    assert!(bad.is_empty(), "{when}: {bad:?}");
    let mut vol = Volume::mount(Recorder::new(media.clone())).unwrap_or_else(|e| panic!("{when}: {e}"));
    for (path, want) in files {
        let oid = vol.resolve_path(path).unwrap_or_else(|e| panic!("{when}: {path}: {e}")).oid;
        let size = vol.stat(oid).unwrap().size;
        assert!(vol.read_to_vec(oid, 0, size).unwrap_or_else(|e| panic!("{when}: {path}: {e}")) == *want, "{when}: {path}");
        let rep = vol.verify_file(oid).unwrap();
        assert!(rep.pages_bad.is_empty(), "{when}: {path}");
    }
    assert_eq!(rep.links, files.len() as u64 + 1, "{when}");
    vol
}

/// Every kind of change on every file, against the model.
fn rework(vol: &mut Volume<Recorder>, files: &mut Vec<(String, Vec<u8>)>, rng: &mut Rng) {
    for (path, bytes) in files.iter_mut() {
        let oid = vol.resolve_path(path).unwrap().oid;
        for _ in 0..3 {
            if rng.one_in(3) {
                let size = rng.below(bytes.len() as u64 + 20_000) as usize;
                vol.truncate(oid, size as u64).unwrap();
                bytes.resize(size, 0);
            } else {
                let off = rng.below(bytes.len() as u64 + 1) as usize;
                let data = vec![rng.next() as u8; 1 + rng.below(9000) as usize];
                vol.write(oid, off as u64, &data).unwrap();
                bytes.resize(bytes.len().max(off + data.len()), 0);
                bytes[off..off + data.len()].copy_from_slice(&data);
            }
        }
    }
    vol.remove(&files.remove(2).0).unwrap();
}

#[test]
fn a_volume_of_0_5_is_read_and_converted_by_the_first_write() {
    for cut_in_checkpoint in [false, true] {
        let media = v05(cut_in_checkpoint);
        let before = v05_files();
        assert_eq!(copies(&media), [INCOMPAT_LOG; 3]);
        let vol = same(&media, &before, "as it was");
        assert!(vol.dev.events.is_empty(), "nothing is written before the first write");
        for seed in 1..=6u64 {
            let when = format!("cut {cut_in_checkpoint}, seed {seed}");
            let mut vol = Volume::mount(Recorder::new(media.clone())).unwrap();
            let mut files = before.clone();
            rework(&mut vol, &mut files, &mut Rng(seed));
            vol.sync().unwrap();
            assert_eq!(copies(&vol.dev.media), [INCOMPAT_LOG | INCOMPAT_PAGED; 3], "no copy is left for the 0.5 code");
            same(&vol.dev.media, &files, &format!("{when}, in the log"));
            vol.commit().unwrap();
            let mut vol = same(&vol.dev.media, &files, &format!("{when}, clean"));
            for (path, _) in &files {
                vol.remove(path).unwrap();
            }
            vol.commit().unwrap();
            same(&vol.dev.media, &[], &format!("{when}, empty"));
        }
    }
}

/// The second volume was itself cut inside a checkpoint: the flag goes into
/// the superblocks first, then that checkpoint is finished, then the write.
#[test]
fn a_0_5_volume_cut_during_its_first_writes() {
    std::thread::scope(|scope| {
        for cut_in_checkpoint in [false, true] {
            scope.spawn(move || cut_first_writes(cut_in_checkpoint));
        }
    });
}

fn cut_first_writes(cut_in_checkpoint: bool) {
    let media = v05(cut_in_checkpoint);
    let before = v05_files();
    let mut vol = Volume::mount(Recorder::new(media.clone())).unwrap();
    let oid = vol.resolve_path("/full").unwrap().oid;
    vol.write(oid, 70_000, &[9; 5000]).unwrap();
    let mut after = before.clone();
    after[2].1[70_000..75_000].fill(9);
    vol.sync().unwrap();
    vol.commit().unwrap();
    let mut rng = Rng(3);
    let total = vol.dev.events.len();
    let mut seen = [0; 2];
    for at in 0..=total {
        for _ in 0..2 {
            let when = format!("cut in a checkpoint: {cut_in_checkpoint}, cut at {at} of {total}");
            let cut = cut(&media, &vol.dev.events, at, &mut rng);
            let mut again = Volume::mount(Recorder::new(cut.clone())).unwrap_or_else(|e| panic!("{when}: {e}"));
            let new = again.read_to_vec(oid, 70_000, 1).unwrap() == [9];
            seen[usize::from(new)] += 1;
            let files = if new { &after } else { &before };
            same(&cut, files, &when);
            // And it goes on from there.
            again.write(oid, 0, b"on").unwrap_or_else(|e| panic!("{when}: {e}"));
            again.commit().unwrap_or_else(|e| panic!("{when}: {e}"));
            let mut files = files.clone();
            files[2].1[..2].copy_from_slice(b"on");
            same(&again.dev.media, &files, &format!("{when}, written on"));
        }
    }
    assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
}

// ---- 0.6 before the history rules ----

fn v06() -> (Media, Vec<(String, Vec<u8>)>) {
    let mut media = Media { blocks: Default::default(), len: 2560 };
    lay(&mut media, include_bytes!("data/v06-dirty.bin"));
    let mut full = sparse(1_200_000, 7);
    for i in 0..146 {
        full[2 * i * 4096 + 5000..][..40].fill(i as u8 + 1);
    }
    let mut log = Vec::new();
    for i in 0..6u8 {
        log.extend([i + 1; 100]);
        full[300_000 + usize::from(i) * 50_000..][..50].fill(200 + i);
    }
    let mut files = vec![
        ("/seed.txt".into(), b"from mkfs".to_vec()),
        ("/log".into(), log),
        ("/full".into(), full),
        ("/short".into(), sparse(9000, 3)),
    ];
    files.extend((0..40).filter(|i| i % 3 != 0).map(|i| (format!("/dir/{}{i:02}", "n".repeat(200)), format!("file {i}").into_bytes())));
    (media, files)
}

/// It stays as it is until its history is turned on, and the code that made
/// it reads it till then; whatever request that is cut at, nothing is lost.
#[test]
fn a_volume_of_0_6_without_history_is_read_and_gets_one() {
    let (media, before) = v06();
    assert_eq!(copies(&media), [INCOMPAT_LOG | INCOMPAT_PAGED; 3]);
    let vol = same(&media, &before, "as it was");
    assert!(vol.dev.events.is_empty(), "nothing is written before the first write");
    for seed in 1..=4u64 {
        let mut vol = Volume::mount(Recorder::new(media.clone())).unwrap();
        let mut files = before.clone();
        rework(&mut vol, &mut files, &mut Rng(seed));
        vol.commit().unwrap();
        assert_eq!(copies(&vol.dev.media), [INCOMPAT_LOG | INCOMPAT_PAGED; 3], "no history yet");
        same(&vol.dev.media, &files, &format!("seed {seed}"));

        let from = vol.dev.media.clone();
        let mut vol = Volume::mount(Recorder::new(from.clone())).unwrap();
        vol.set_history(OID_ROOT, Some(true)).unwrap();
        vol.sync().unwrap();
        let on = vol.dev.events.len();
        assert_eq!(copies(&vol.dev.media), [INCOMPAT_LOG | INCOMPAT_PAGED | INCOMPAT_HISTORY; 3], "no copy is left for the older code");
        let kept = files.clone();
        let mut oids = Vec::new();
        for (path, bytes) in &mut files {
            let oid = vol.resolve_path(path).unwrap().oid;
            vol.write(oid, bytes.len() as u64, b"more").unwrap();
            vol.release(oid);
            bytes.extend(b"more");
            oids.push(oid);
        }
        vol.commit().unwrap();
        let mut vol = same(&vol.dev.media, &files, &format!("seed {seed}, with history"));
        for ((path, was), oid) in kept.iter().zip(oids) {
            let first = vol.versions(oid).unwrap().swap_remove(0);
            let mut bytes = vec![0; first.size as usize];
            vol.read_version(oid, first.no, 0, &mut bytes).unwrap();
            assert!(bytes == *was, "seed {seed}: {path}");
        }
        for at in 0..=on {
            let when = format!("seed {seed}, turning it on, cut at {at}");
            let mut again = Volume::mount(Recorder::new(cut(&from, &vol_events(&from), at, &mut Rng(seed * 100 + at as u64)))).unwrap_or_else(|e| panic!("{when}: {e}"));
            again.set_history(OID_ROOT, Some(true)).unwrap_or_else(|e| panic!("{when}: {e}"));
            again.commit().unwrap();
            same(&again.dev.media, &kept, &when);
        }
    }
}

/// The requests that turn the history on.
fn vol_events(from: &Media) -> Vec<common::Event> {
    let mut vol = Volume::mount(Recorder::new(from.clone())).unwrap();
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    vol.sync().unwrap();
    vol.dev.events
}
