//! Удаление версий шагами вперемежку с правками и испорченная история.

use crate::block::{BlockDevice, MemDevice};
use crate::consts::*;
use crate::err::HlfsError;
use crate::extents::MapLimits;
use crate::format::head::{Hlp1Block, MiniHead};
use crate::format::objects::ObjEntry;
use crate::fsck::fsck_level2;
use crate::mkfs::{mkfs, MkfsOpts};
use crate::volume::{HeadRef, Volume};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

type Vol = Volume<MemDevice>;

fn volume() -> Vol {
    let mut dev = MemDevice::new(2048);
    let opts = MkfsOpts { vol_blocks: 2048, journal_len_blocks: 0, ag_size_blocks: 0, cluster_cap: 0, uuid: [7; 16], time_ns: 1, embed: Vec::new() };
    mkfs(&mut dev, &opts).unwrap();
    Volume::mount(dev).unwrap()
}

fn issues(vol: &Vol) -> Vec<alloc::string::String> {
    fsck_level2(vol.dev.clone()).issues
}

fn version(vol: &mut Vol, oid: u64, no: u32) -> Result<Vec<u8>, HlfsError> {
    let size = vol.stat_version(oid, no)?.size;
    let mut bytes = alloc::vec![0; size as usize];
    vol.read_version(oid, no, 0, &mut bytes)?;
    Ok(bytes)
}

/// Удаляемых версий сразу несколько, шаги — по прогону, а между ними файл
/// меняется и получает новые версии.
#[test]
fn a_deletion_goes_on_while_the_file_changes() {
    let (mut halfway, mut frozen_between) = (0, 0);
    for seed in 1..40u64 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut vol = volume();
        vol.map_limits = MapLimits { head: 4, leaf: 4 + seed as usize % 5, inner: 4, dead: 1 + seed as usize % 6 };
        let mut now = alloc::vec![0u8; 24 * BLK];
        let oid = vol.create("/a", &now).unwrap();
        vol.set_history(oid, Some(true)).unwrap();
        let mut old: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut going: BTreeSet<u32> = BTreeSet::new();
        for step in 0..400u64 {
            match rnd(10) {
                0..=3 => {
                    if rnd(2) == 0 {
                        vol.release(oid);
                    }
                    let (at, pages) = (rnd(20) as usize, 1 + rnd(4) as usize);
                    let was = now.clone();
                    now[at * BLK..(at + pages) * BLK].fill(step as u8);
                    vol.write(oid, (at * BLK) as u64, &now[at * BLK..(at + pages) * BLK]).unwrap();
                    let no = vol.head_of(oid).unwrap().ver_cur();
                    if no > 0 && !old.contains_key(&no) && !going.contains(&no) && vol.stat_version(oid, no).is_ok() {
                        old.insert(no, was);
                        frozen_between += usize::from(!going.is_empty());
                    }
                }
                4..=5 if !old.is_empty() => {
                    let no = *old.keys().nth(rnd(old.len() as u64) as usize).unwrap();
                    vol.condemn(oid, no).unwrap();
                    old.remove(&no);
                    going.insert(no);
                }
                _ => {
                    let done = vol.mutate(|v| v.bury_part(oid, 1 + rnd(3) as usize)).unwrap();
                    let left: BTreeSet<u32> = vol.version_recs(oid).unwrap().iter().map(|r| r.0).filter(|no| !old.contains_key(no)).collect();
                    assert!(left.is_subset(&going) && (!done || left.is_empty()), "зерно {seed}, шаг {step}");
                    halfway += usize::from(!done && left == going);
                    going = left;
                }
            }
            if step % 10 == 0 {
                assert!(vol.read_to_vec(oid, 0, now.len() as u64).unwrap() == now, "зерно {seed}, шаг {step}");
                assert!(vol.versions(oid).unwrap().iter().map(|v| v.no).eq(old.keys().copied()));
                for (&no, bytes) in &old {
                    assert!(version(&mut vol, oid, no).unwrap() == *bytes, "зерно {seed}, шаг {step}, версия {no}");
                }
            }
            if step % 25 == 0 {
                vol.sync().unwrap();
                assert!(issues(&vol).is_empty(), "зерно {seed}, шаг {step}: {:?}", issues(&vol));
            }
        }
        // Монтирование помнит о неоконченном.
        vol.sync().unwrap();
        let mut vol = Volume::mount(vol.dev.clone()).unwrap();
        vol.commit().unwrap();
        assert_eq!(vol.version_recs(oid).unwrap().len(), old.len());
        assert!(issues(&vol).is_empty(), "зерно {seed}: {:?}", issues(&vol));
        // А файл уходит со всеми версиями: на томе снова только он не лежит.
        let empty = {
            let mut vol = volume();
            let oid = vol.create("/a", b"").unwrap();
            vol.set_history(oid, Some(true)).unwrap();
            vol.remove("/a").unwrap();
            vol.purge(OID_ROOT, oid).unwrap();
            vol.commit().unwrap();
            vol.df().free_blocks
        };
        vol.remove("/a").unwrap();
        vol.purge(OID_ROOT, oid).unwrap();
        vol.commit().unwrap();
        assert_eq!((vol.df().free_blocks, issues(&vol).len()), (empty, 0), "зерно {seed}");
    }
    assert!(halfway > 200 && frozen_between > 50, "{halfway} {frozen_between}");
}

/// Удалённая версия не держала ничего своего, списку соседней нужен узел, а
/// на томе нет ни блока: узлом становится голова самой версии.
#[test]
fn a_drop_that_frees_nothing_needs_nothing() {
    let mut vol = volume();
    let mut now = alloc::vec![1u8; 9 * BLK];
    let oid = vol.create("/a", &now).unwrap();
    let mut states = Vec::new();
    for pages in [&[0usize][..], &[2, 4, 6]] {
        // Закреплённые места не уступят, а без правила нет и доли.
        vol.keep(oid).unwrap();
        states.push(now.clone());
        for &page in pages {
            now[page * BLK..(page + 1) * BLK].fill(2);
            vol.write(oid, (page * BLK) as u64, &[2; BLK]).unwrap();
        }
        vol.release(oid);
    }
    let names = (0..).map(|i| alloc::format!("/{i}"));
    let full = names.map(|name| vol.create(&name, b"x")).find_map(|r| r.err());
    assert_eq!(full, Some(HlfsError::NoSpace));
    vol.commit().unwrap();
    assert!(vol.create("/one more", b"x").is_err());
    assert!(vol.df().free_blocks < 12, "{:?}", vol.df());
    let HeadRef::Full(head) = vol.head_of(oid).unwrap() else { unreachable!() };
    assert_eq!((head.dead.len(), head.dead_root), (3, 0));
    let lba = vol.version_recs(oid).unwrap()[1].1.lba;
    vol.drop_version(oid, 2).unwrap();
    let HeadRef::Full(head) = vol.head_of(oid).unwrap() else { unreachable!() };
    assert_eq!((head.ver_last, head.dead.len(), head.dead_root), (1, 0, lba));
    assert!(version(&mut vol, oid, 1).unwrap() == states[0] && vol.read_to_vec(oid, 0, now.len() as u64).unwrap() == now);
    vol.commit().unwrap();
    assert!(issues(&vol).is_empty(), "{:?}", issues(&vol));
}

/// Файл с тремя версиями, у второй и третьей — списки в узлах.
fn with_history() -> (Vol, u64, [Vec<u8>; 4]) {
    let mut vol = volume();
    vol.map_limits.dead = 4;
    let mut states = [(); 4].map(|_| alloc::vec![0u8; 40 * BLK]);
    let oid = vol.create("/a", &states[0]).unwrap();
    vol.set_history(oid, Some(true)).unwrap();
    for n in 1..4 {
        states[n] = states[n - 1].clone();
        for page in (n..40).step_by(4) {
            states[n][page * BLK..(page + 1) * BLK].fill(n as u8);
            vol.write(oid, (page * BLK) as u64, &[n as u8; BLK]).unwrap();
        }
        vol.release(oid);
    }
    vol.commit().unwrap();
    assert_eq!(vol.versions(oid).unwrap().len(), 3);
    (vol, oid, states)
}

fn spoil(vol: &mut Vol, lba: u64) {
    assert_ne!(lba, 0);
    vol.dev.write_block(lba, &[0x5a; BLK], false).unwrap();
}

fn remounted(vol: Vol) -> Vol {
    let mut vol = Volume::mount(vol.dev).unwrap();
    vol.map_limits.dead = 4;
    vol
}

/// У файла мини-голова: версией становится полная, в которую она выросла.
#[test]
fn a_file_with_a_small_head_is_kept_too() {
    for asked in [true, false] {
        let mut vol = volume();
        let mut now = alloc::vec![3u8; 5 * BLK + 100];
        let oid = vol.create("/a", &now).unwrap();
        // Свободный слот — в блоке голов служебных объектов.
        let beside = vol.entry_of(OID_TYPES).unwrap().lba;
        vol.mutate(|v| {
            let HeadRef::Full(head) = v.head_of(oid)? else { unreachable!() };
            let mut buf = alloc::boxed::Box::new([0; BLK]);
            v.read_meta(beside, &mut buf)?;
            let mut block = Hlp1Block::parse(&buf, beside)?;
            let mut small = MiniHead::from_head(&head, 9)?;
            small.self_block_lba = beside;
            block.bitmap |= 1 << 9;
            block.slots.push(small);
            block.pack_into(&mut buf);
            v.put_block(beside, buf);
            v.drop_run(head.self_lba, 1);
            let oe = v.entry_of(oid)?;
            v.set_object(oid, Some(ObjEntry { lba: beside, slot: 9, ..oe }));
            Ok(())
        })
        .unwrap();
        vol.commit().unwrap();
        let mut vol = remounted(vol);
        assert!(matches!(vol.head_of(oid).unwrap(), HeadRef::Mini(_)) && issues(&vol).is_empty(), "{:?}", issues(&vol));
        match asked {
            true => assert_eq!(vol.keep(oid), Ok(1)),
            false => vol.set_history(oid, Some(true)).unwrap(),
        }
        let old = now.clone();
        now[BLK..2 * BLK].fill(4);
        vol.write(oid, BLK as u64, &[4; BLK]).unwrap();
        vol.commit().unwrap();
        let mut vol = remounted(vol);
        assert!(version(&mut vol, oid, 1).unwrap() == old && vol.read_to_vec(oid, 0, now.len() as u64).unwrap() == now);
        assert_eq!(vol.versions(oid).unwrap().len(), 1);
        assert!(issues(&vol).is_empty(), "{:?}", issues(&vol));
    }
}

/// Больше том не правят, только размонтируют: удаление кончается и так.
#[test]
fn an_unmount_ends_what_was_dropped() {
    let (mut vol, oid, _) = with_history();
    vol.condemn(oid, 2).unwrap();
    vol.commit().unwrap();
    assert_eq!((vol.version_recs(oid).unwrap().len(), vol.versions(oid).unwrap().len()), (3, 2));
    let mut vol = remounted(vol);
    vol.commit().unwrap();
    assert_eq!(vol.version_recs(oid).unwrap().len(), 2);
    assert!(issues(&vol).is_empty(), "{:?}", issues(&vol));
}

/// Дерево истории не читается: файл живёт дальше без новых версий, и ничего
/// из принятого не пропадает.
#[test]
fn a_damaged_tree_does_not_stop_the_file() {
    let (mut vol, oid, mut states) = with_history();
    let now = &mut states[3];
    // Байты `fsync` ждут в кольце, когда история портится; её самой там
    // уже нет.
    vol.write(oid, 5, b"kept").unwrap();
    vol.commit().unwrap();
    vol.write(oid, 5, b"synced").unwrap();
    now[5..11].copy_from_slice(b"synced");
    vol.sync().unwrap();
    assert_eq!(vol.waiting_in_ring().0, 1);
    let root = vol.kv_root().unwrap();
    spoil(&mut vol, root);
    let mut vol = remounted(vol);
    assert!(matches!(vol.versions(oid), Err(HlfsError::Corrupt(_))));
    // Где ведётся история, тоже не прочесть: на этот раз — нигде.
    assert_eq!(vol.unkept, 1);
    vol.write(oid, 100, b"after").unwrap();
    now[100..105].copy_from_slice(b"after");
    vol.release(oid);
    vol.group_begin().unwrap();
    vol.write(oid, 200, b"in a group").unwrap();
    now[200..210].copy_from_slice(b"in a group");
    vol.create("/b", b"beside").unwrap();
    vol.group_commit().unwrap();
    vol.release(oid);
    vol.truncate(oid, 39 * BLK as u64 + 7).unwrap();
    now.truncate(39 * BLK + 7);
    assert!(matches!(vol.keep(oid), Err(HlfsError::Corrupt(_))));
    vol.sync().unwrap();
    assert_eq!((vol.losses, vol.told(None)), (0, Ok(())));
    let mut vol = remounted(vol);
    assert!(vol.read_to_vec(oid, 0, now.len() as u64).unwrap() == *now);
    // Имя уходит и так, а блоки ждут починки.
    vol.remove("/a").unwrap();
    vol.create("/a", b"another").unwrap();
    vol.commit().unwrap();
    assert!(issues(&vol).iter().any(|i| i.contains("дерево истории")));
}

/// Не читается узел списка: правки и чтение версий о нём не спрашивают, а
/// удаление до него не доходит.
#[test]
fn a_damaged_list_does_not_stop_the_file() {
    let (mut vol, oid, states) = with_history();
    let HeadRef::Full(head) = vol.head_of(oid).unwrap() else { unreachable!() };
    spoil(&mut vol, head.dead_root);
    let mut vol = remounted(vol);
    let mut now = states[3].clone();
    // Той же версии: нового узла хватило бы и в прежнем.
    vol.set_history(oid, Some(false)).unwrap();
    for page in 0..20 {
        now[page * BLK..(page + 1) * BLK].fill(0xee);
        vol.write(oid, (page * BLK) as u64, &[0xee; BLK]).unwrap();
    }
    vol.sync().unwrap();
    let mut vol = remounted(vol);
    assert!(vol.read_to_vec(oid, 0, now.len() as u64).unwrap() == now);
    for no in 1..4 {
        assert!(version(&mut vol, oid, no).unwrap() == states[no as usize - 1], "{no}");
    }
    vol.drop_version(oid, 3).unwrap();
    assert_eq!(version(&mut vol, oid, 3), Err(HlfsError::Noent));
    vol.write(oid, 0, b"goes on").unwrap();
    vol.commit().unwrap();
    for no in 1..3 {
        assert!(version(&mut vol, oid, no).unwrap() == states[no as usize - 1], "{no}");
    }
    assert!(issues(&vol).iter().any(|i| i.contains("версии объекта")));
}

/// Не читается голова одной версии: остальные читаются.
#[test]
fn a_damaged_version_is_alone() {
    let (mut vol, oid, states) = with_history();
    let lba = vol.version_recs(oid).unwrap()[1].1.lba;
    spoil(&mut vol, lba);
    let mut vol = remounted(vol);
    assert!(matches!(version(&mut vol, oid, 2), Err(HlfsError::Corrupt(_))));
    for no in [1, 3] {
        assert!(version(&mut vol, oid, no).unwrap() == states[no as usize - 1], "{no}");
    }
    vol.drop_version(oid, 2).unwrap();
    vol.write(oid, 0, b"goes on").unwrap();
    assert_eq!(vol.unkept, 0);
    vol.commit().unwrap();
    assert!(version(&mut vol, oid, 4).unwrap() == states[3]);
    assert!(!issues(&vol).is_empty());
}
