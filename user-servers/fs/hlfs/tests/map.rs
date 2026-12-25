//! Карта файла больше головы (§4.3): дерево `HLX1`, счётчики групп и
//! операции, которым одной транзакции мало.
//!
//! Узлы здесь по несколько записей: дерево в три уровня вырастает на томе
//! в десятки мегабайт, и каждая правка меняет его форму.

mod common;

use common::Rng;
use hlfs::block::MemDevice;
use hlfs::consts::*;
use hlfs::err::HlfsError;
use hlfs::extents::MapLimits;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

const PAGE: usize = 4096;

fn volume(blocks: u64, journal: u64) -> Volume<MemDevice> {
    let mut dev = MemDevice::new(blocks);
    mkfs(&mut dev, &MkfsOpts {
        vol_blocks: blocks,
        journal_len_blocks: journal,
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

fn all(vol: &mut Volume<MemDevice>, oid: u64) -> Vec<u8> {
    let size = vol.stat(oid).unwrap().size;
    vol.read_to_vec(oid, 0, size).unwrap()
}

/// Файл, у которого каждая страница — отдельный экстент.
fn shredded(vol: &mut Volume<MemDevice>, path: &str, pages: usize) -> (u64, Vec<u8>) {
    let mut model = vec![1u8; pages * PAGE];
    let oid = vol.create(path, &model).unwrap();
    for i in (0..pages).step_by(2) {
        model[i * PAGE..(i + 1) * PAGE].fill(i as u8 | 2);
        vol.write(oid, (i * PAGE) as u64, &vec![i as u8 | 2; PAGE]).unwrap();
    }
    vol.settle(oid).unwrap();
    assert!(vol.extents_of(oid).unwrap().len() >= pages - 1);
    (oid, model)
}

#[test]
fn a_tree_of_any_shape_holds_the_file() {
    let shapes = [(4, 8, 4), (1, 4, 4), (8, 16, 8), (2, 5, 4), (159, 168, 252), (6, 8, 16)];
    std::thread::scope(|scope| {
        for (lane, &(head, leaf, inner)) in shapes.iter().enumerate() {
            scope.spawn(move || shape(lane as u64, MapLimits { head, leaf, inner, ..Default::default() }));
        }
    });
}

fn shape(lane: u64, limits: MapLimits) {
    for seed in 1..=4u64 {
        let mut rng = Rng(seed * 1000 + lane + 1);
        let mut vol = volume(12_288, [64, 128, 0][seed as usize % 3]);
        vol.map_limits = limits;
        let free = vol.df().free_blocks;
        let oid = vol.create("/f", b"").unwrap();
        let mut model: Vec<u8> = Vec::new();
        let mut most = 0;
        for step in 0..500u32 {
            let when = format!("{limits:?}, seed {seed}, step {step}");
            let len = model.len() as u64;
            // Растёт, рвётся на части, потом убывает.
            match rng.below(if step < 350 { 14 } else { 20 }) {
                0..=3 => {
                    let n = 1 + rng.below(30_000) as usize;
                    let byte = rng.next() as u8;
                    vol.write(oid, len, &vec![byte; n]).unwrap_or_else(|e| panic!("{when}: {e}"));
                    model.resize(len as usize + n, byte);
                }
                4 => {
                    let size = (len + rng.below(200_000)).min(6 << 20);
                    vol.truncate(oid, size).unwrap_or_else(|e| panic!("{when}: {e}"));
                    model.resize(size as usize, 0);
                }
                5..=13 => {
                    let off = rng.below(len + 1) as usize;
                    let most = if rng.one_in(8) { 400_000 } else { 9000 };
                    let n = 1 + rng.below(most) as usize;
                    let byte = rng.next() as u8;
                    vol.write(oid, off as u64, &vec![byte; n]).unwrap_or_else(|e| panic!("{when}: {e}"));
                    model.resize(model.len().max(off + n), 0);
                    model[off..off + n].fill(byte);
                }
                _ => {
                    let size = len - rng.below(len / 6 + 1);
                    vol.truncate(oid, size).unwrap_or_else(|e| panic!("{when}: {e}"));
                    model.truncate(size as usize);
                }
            }
            if model.len() > 12 << 20 {
                vol.truncate(oid, 1 << 20).unwrap();
                model.truncate(1 << 20);
            }
            if step % 25 == 24 {
                vol.commit().unwrap();
                healthy(&vol, &when);
                assert!(all(&mut vol, oid) == model, "{when}: содержимое");
                most = most.max(vol.extents_of(oid).unwrap().len());
                if rng.one_in(2) {
                    vol = Volume::mount(vol.into_device()).unwrap();
                    // Иногда дерево правит код с другими пределами.
                    vol.map_limits = if rng.one_in(4) { MapLimits::default() } else { limits };
                }
            }
        }
        assert!(most > limits.head || limits.head == FULL_EXTS, "{limits:?}, seed {seed}: дерева не было, экстентов {most}");
        vol.truncate(oid, 0).unwrap();
        vol.remove("/f").unwrap();
        vol.commit().unwrap();
        healthy(&vol, "пусто");
        let left = free - vol.df().free_blocks;
        assert!(left < 16, "{limits:?}, seed {seed}: не вернулось {left} блоков");
    }
}

#[test]
fn a_file_too_large_for_one_transaction_goes_in_parts() {
    let limits = MapLimits { head: 4, leaf: 8, inner: 8, ..Default::default() };
    for (journal, remount) in [(64, false), (64, true), (256, false)] {
        let mut vol = volume(16_384, journal);
        vol.map_limits = limits;
        vol.commit().unwrap();
        let free = vol.df().free_blocks;
        let (oid, model) = shredded(&mut vol, "/f", 3000);
        vol.commit().unwrap();
        healthy(&vol, "до удаления");

        // Усечение: чужого не видно, остаток цел.
        let size = 2000 * PAGE + 77;
        vol.truncate(oid, size as u64).unwrap();
        assert!(all(&mut vol, oid) == model[..size]);

        // Имя уходит сразу и навсегда, место — все блоки.
        vol.create("/other", b"x").unwrap();
        vol.rename_in(OID_ROOT, b"other", OID_ROOT, b"f").unwrap();
        if remount {
            vol.sync().unwrap();
            let mut again = Volume::mount(vol.dev.clone()).unwrap();
            assert!(matches!(again.stat(oid), Err(HlfsError::Noent)));
            again.create("/first-write", b"").unwrap();
            again.remove("/first-write").unwrap();
            vol = again;
        }
        let f = vol.resolve_path("/f").unwrap().oid;
        assert_eq!(all(&mut vol, f), b"x");
        vol.remove("/f").unwrap();
        vol.commit().unwrap();
        healthy(&vol, "после удаления");
        let left = free - vol.df().free_blocks;
        assert!(left < 40, "журнал {journal}: не вернулось {left} блоков");
        assert_eq!(vol.df().objects, 5);
        println!("журнал {journal}: по частям {}", vol.log.info().short);
    }
}

/// Удалить файл в группе операций: имя уходит с группой, блоки — после неё;
/// отменённая группа не меняет ничего.
#[test]
fn a_group_removes_a_large_file() {
    let mut vol = volume(16_384, 256);
    vol.map_limits = MapLimits { head: 4, leaf: 8, inner: 8, ..Default::default() };
    let free = vol.df().free_blocks;
    let (oid, model) = shredded(&mut vol, "/f", 1500);
    vol.group_begin().unwrap();
    vol.remove("/f").unwrap();
    vol.group_abort();
    assert!(all(&mut vol, oid) == model);
    vol.group_begin().unwrap();
    vol.create("/new", b"1").unwrap();
    vol.remove("/f").unwrap();
    vol.group_commit().unwrap();
    vol.commit().unwrap();
    healthy(&vol, "после группы");
    assert!(free - vol.df().free_blocks < 40);
}

/// Свободны только отдельные блоки и пары: записывать можно, пока есть
/// пары, удалять — всегда, и журнал для этого нужен наименьший.
#[test]
fn a_shredded_volume_still_works() {
    let mut vol = volume(40_000, JOURNAL_MIN_BLOCKS);
    // Почти весь том — одним файлом, потом из него выедено.
    let pages = 36_000;
    let oid = vol.create("/f", b"").unwrap();
    for at in (0..pages).step_by(500) {
        vol.write(oid, (at * PAGE) as u64, &vec![7; 500 * PAGE]).unwrap();
    }
    vol.settle(oid).unwrap();
    let mut rng = Rng(5);
    let mut done = 0;
    for _ in 0..12_000 {
        let page = rng.below(pages as u64);
        match vol.write(oid, page * PAGE as u64, &[9; PAGE]) {
            Ok(()) => done += 1,
            Err(HlfsError::NoSpace) => break,
            Err(e) => panic!("после {done}: {e}"),
        }
    }
    vol.commit().unwrap();
    healthy(&vol, "после перезаписи");
    let (df, extents) = (vol.df(), vol.extents_of(oid).unwrap().len());
    println!("перезаписей {done}, свободно {} блоков из {}, экстентов {extents}", df.free_blocks, df.vol_blocks);
    vol.truncate(oid, 20_000 * PAGE as u64 + 5).unwrap();
    vol.commit().unwrap();
    healthy(&vol, "после усечения");
    vol.create("/small", &[1; 9000]).unwrap();
    vol.remove("/f").unwrap();
    vol.commit().unwrap();
    healthy(&vol, "после удаления");
    assert!(done > 1500, "{done}");
    assert!(vol.df().free_blocks > 39_000 - 256 - 64);
}
