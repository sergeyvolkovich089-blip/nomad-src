//! Почти полный том: свободное место — одиночные блоки, оставшиеся от
//! переписанных страниц, и другого не будет.

mod common;

use common::Rng;
use hlfs::block::MemDevice;
use hlfs::err::HlfsError;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

const PAGE: usize = 4096;

fn volume(blocks: u64) -> Volume<MemDevice> {
    let mut dev = MemDevice::new(blocks);
    mkfs(&mut dev, &MkfsOpts {
        vol_blocks: blocks,
        journal_len_blocks: 0,
        ag_size_blocks: 0,
        cluster_cap: 0,
        uuid: [7; 16],
        time_ns: 1,
        embed: Vec::new(),
    })
    .expect("mkfs");
    Volume::mount(dev).expect("mount")
}

fn healthy(vol: &Volume<MemDevice>, when: &str) {
    let rep = fsck_level2(vol.dev.clone());
    assert!(rep.healthy(), "{when}: {}", rep.summary());
}

/// Файл почти во весь том переписывают вразброс, пока через него не пройдёт
/// несколько томов. Место не кончается, а всё остальное на томе по-прежнему
/// делается.
fn rewritten_forever(percent: u64) {
    const BLOCKS: u64 = 10_000;
    let mut vol = volume(BLOCKS);
    let pages = (vol.df().free_blocks * percent / 100) as usize;
    let mut model = vec![1u8; pages];
    let oid = vol.create("/big", &vec![1; pages * PAGE]).unwrap();
    let (mut rng, mut ns) = (Rng(percent), 1);
    let mut free = Vec::new();
    for i in 0..5 * BLOCKS {
        let (page, byte) = (rng.below(pages as u64) as usize, i as u8);
        vol.write(oid, (page * PAGE) as u64, &[byte; PAGE]).unwrap_or_else(|e| panic!("write {i}: {e:?}, {:?}", vol.df()));
        model[page] = byte;
        ns += 1_000_000;
        vol.set_time(ns);
        if i % BLOCKS == BLOCKS / 2 {
            let name = format!("/small{i}");
            let small = vol.create(&name, &[7; 9000]).unwrap();
            vol.truncate(small, 5000).unwrap();
            vol.remove(&name).unwrap();
            vol.truncate(oid, (pages * PAGE - 100) as u64).unwrap();
            vol.truncate(oid, (pages * PAGE) as u64).unwrap();
            vol.commit().unwrap();
            free.push(vol.df().free_blocks);
        }
    }
    vol.commit().unwrap();
    assert_eq!(vol.unordered, 0, "обещанного места не хватило");
    assert!(free[4] + BLOCKS / 200 > free[3], "место всё ещё уходит: {free:?}");
    healthy(&vol, "after the rewrites");
    for (page, &byte) in model.iter().enumerate() {
        let got = vol.read_to_vec(oid, (page * PAGE) as u64, PAGE as u64).unwrap();
        // Последнюю страницу усекали: её хвост — нули, если с тех пор её не
        // писали.
        let end = if page + 1 == pages { PAGE - 100 } else { PAGE };
        assert!(got[..end].iter().all(|&b| b == byte), "page {page}");
    }
}

#[test]
fn a_volume_filled_to_90_percent_is_rewritten_forever() {
    rewritten_forever(90);
}

#[test]
fn a_volume_filled_to_95_percent_is_rewritten_forever() {
    rewritten_forever(95);
}

/// Свободных блоков нет, а версии удаляются: каждая отдаёт то, что держала
/// одна, и ни одного блока для этого не просит. Версии закреплены, а правила
/// нет: сами они места не уступят, и доли, что осталась бы свободной, тоже нет.
#[test]
fn a_full_volume_gets_room_from_old_versions() {
    let mut vol = volume(6_000);
    let page = |n: usize| [n as u8; 4096];
    let mut states = vec![vec![0u8; 600 * 4096]];
    let oid = vol.create("/a", &states[0]).unwrap();
    for n in 1..6 {
        assert_eq!(vol.keep(oid).unwrap(), n as u32);
        // Страницы вразброс: в голове столько прогонов не поместится.
        let mut now = states[n - 1].clone();
        for p in (n % 2..600).step_by(2) {
            now[p * 4096..(p + 1) * 4096].copy_from_slice(&page(n));
            vol.write(oid, p as u64 * 4096, &page(n)).unwrap();
        }
        states.push(now);
        vol.release(oid);
    }
    for (i, size) in [400_000, 40_000, 4096].into_iter().cycle().enumerate() {
        match vol.create(&format!("/f{i}"), &vec![i as u8; size]) {
            Ok(_) => {}
            Err(HlfsError::NoSpace) if size == 4096 => break,
            Err(HlfsError::NoSpace) => {}
            Err(e) => panic!("{e:?}"),
        }
    }
    vol.commit().unwrap();
    healthy(&vol, "full");
    assert_eq!(vol.write(oid, 0, &vec![7; 200 * 4096]), Err(HlfsError::NoSpace));
    assert_eq!(vol.versions(oid).unwrap().len(), 5);
    let mut left = vol.df().free_blocks;
    assert!(left < 30, "{:?}", vol.df());
    for no in [3u32, 1, 5, 4, 2] {
        vol.drop_version(oid, no).unwrap_or_else(|e| panic!("drop {no}: {e:?}"));
        vol.commit().unwrap();
        healthy(&vol, "a version less");
        let free = vol.df().free_blocks;
        println!("without {no}: {left} -> {free} blocks free");
        assert!(free > left, "{no}: {left}, then {free}");
        left = free;
        for v in vol.versions(oid).unwrap() {
            let mut bytes = vec![0; 600 * 4096];
            vol.read_version(oid, v.no, 0, &mut bytes).unwrap();
            assert!(bytes == states[v.no as usize - 1], "version {}", v.no);
        }
    }
    assert!(vol.read_to_vec(oid, 0, 600 * 4096).unwrap() == states[5]);
    vol.write(oid, 0, &vec![7; 200 * 4096]).unwrap();
}

/// Ни одного свободного блока — и всё же файл удаляется, а место приходит.
#[test]
fn a_full_volume_can_be_emptied() {
    let mut vol = volume(6_000);
    let mut files = Vec::new();
    for (i, size) in [400_000, 40_000, 4096].into_iter().cycle().enumerate() {
        match vol.create(&format!("/f{i}"), &vec![i as u8; size]) {
            Ok(_) => files.push((i, size)),
            Err(HlfsError::NoSpace) if size == 4096 => break,
            Err(HlfsError::NoSpace) => {}
            Err(e) => panic!("{e:?}"),
        }
    }
    let full = vol.df();
    vol.commit().unwrap();
    healthy(&vol, "full");
    for &(i, _) in &files {
        vol.remove(&format!("/f{i}")).unwrap_or_else(|e| panic!("remove {i}: {e:?}"));
    }
    vol.commit().unwrap();
    assert!(vol.df().free_blocks > 5_000, "{full:?}, then {:?}", vol.df());
    healthy(&vol, "emptied");
}
