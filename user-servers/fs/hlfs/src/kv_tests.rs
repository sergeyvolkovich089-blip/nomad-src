//! Дерево истории против `BTreeMap`: узлы маленькие, чтобы оно росло и
//! убывало на несколько уровней.

use crate::block::MemDevice;
use crate::consts::*;
use crate::err::HlfsError;
use crate::format::kv::{Key, KV_ROOM, KV_VALUE_MAX};
use crate::fsck::fsck_level2;
use crate::mkfs::{mkfs, MkfsOpts};
use crate::volume::Volume;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

type Vol = Volume<MemDevice>;

fn volume(room: usize) -> Vol {
    let mut dev = MemDevice::new(4096);
    let opts = MkfsOpts { vol_blocks: 4096, journal_len_blocks: 0, ag_size_blocks: 0, cluster_cap: 0, uuid: [7; 16], time_ns: 1, embed: Vec::new() };
    mkfs(&mut dev, &opts).unwrap();
    again(dev, room)
}

fn again(dev: MemDevice, room: usize) -> Vol {
    let mut vol = Volume::mount(dev).unwrap();
    vol.kv_room = room;
    vol
}

fn height(vol: &mut Vol) -> u16 {
    let root = vol.kv_root().unwrap();
    let mut buf = [0; BLK];
    vol.read_meta(root, &mut buf).unwrap();
    crate::format::get_u16(&buf, 16)
}

fn healthy(vol: &Vol) {
    // Записи здесь выдуманные, и объектов у них нет.
    let rep = fsck_level2(vol.dev.clone());
    let bad: Vec<_> = rep.issues.iter().filter(|i| !i.contains("запись неизвестного вида")).collect();
    assert!(bad.is_empty(), "{bad:?}");
}

fn all(vol: &mut Vol) -> BTreeMap<Key, Vec<u8>> {
    let mut found = BTreeMap::new();
    let blocks = vol.kv_walk(|key, value| assert!(found.insert(key, value).is_none())).unwrap();
    assert!(found.is_empty() || !blocks.is_empty());
    found
}

fn random(seed: u64) -> impl FnMut(u64) -> u64 {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    move |n| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    }
}

#[test]
fn the_tree_keeps_what_a_map_keeps() {
    let mut heights = [0; 9];
    for seed in 0..24 {
        let mut rnd = random(seed + 1);
        let (room, longest) = [(200, 40), (400, 100), (KV_ROOM, KV_VALUE_MAX as u64)][seed as usize % 3];
        let mut vol = volume(room);
        vol.kv_create().unwrap();
        let root = vol.kv_root().unwrap();
        let mut model: BTreeMap<Key, Vec<u8>> = BTreeMap::new();
        for step in 0..1500u64 {
            // То растёт, то убывает; ключи — вразброс и подряд.
            let growing = (step / 300) % 2 == 0;
            let seq = if rnd(4) == 0 { step } else { rnd(40) };
            let key = Key { kind: 1 + rnd(3) as u8, a: rnd(12), seq };
            if rnd(10) < if growing { 8 } else { 2 } {
                let value = alloc::vec![step as u8; rnd(longest + 1) as usize];
                assert_eq!(vol.mutate(|v| v.kv_put(key, &value)).unwrap(), model.insert(key, value));
            } else {
                let key = model.range(key..).next().map_or(key, |(k, _)| *k);
                assert_eq!(vol.mutate(|v| v.kv_remove(key)).unwrap(), model.remove(&key));
            }
            if rnd(20) == 0 {
                // Неудавшаяся операция не оставляет следа.
                let r = vol.mutate(|v| {
                    for i in 0..20 {
                        v.kv_put(Key { kind: 9, a: i, seq: step }, &[1; 30])?;
                        v.kv_remove(key)?;
                    }
                    Err::<(), _>(HlfsError::Noent)
                });
                assert!(matches!(r, Err(HlfsError::Noent)));
            }
            let level = height(&mut vol);
            heights[level as usize] += 1;
            let (from, to) = (Key { kind: 1 + rnd(3) as u8, a: rnd(12), seq: rnd(40) }, Key { kind: 1 + rnd(4) as u8, a: rnd(12), seq: rnd(40) });
            if from < to {
                let most = 1 + rnd(30) as usize;
                let want: Vec<_> = model.range(from..to).take(most).map(|(k, v)| (*k, v.clone())).collect();
                assert_eq!(vol.kv_range(from, Some(to), most).unwrap(), want);
            }
            assert_eq!(vol.kv_get(key).unwrap(), model.get(&key).cloned());
            match rnd(60) {
                0 => vol.commit().unwrap(),
                1 => vol.sync().unwrap(),
                2 => {
                    // Обрыв: в журнале всё, что было до барьера.
                    vol.sync().unwrap();
                    vol = again(vol.dev.clone(), room);
                }
                _ => {}
            }
            if step % 150 == 0 {
                assert_eq!(all(&mut vol), model, "seed {seed}, step {step}");
                vol.sync().unwrap();
                healthy(&vol);
            }
        }
        assert_eq!(all(&mut vol), model);
        assert_eq!(vol.kv_root().unwrap(), root, "корень не переезжает");
        for key in model.into_keys() {
            vol.mutate(|v| v.kv_remove(key)).unwrap();
        }
        vol.commit().unwrap();
        assert_eq!((height(&mut vol), vol.kv_walk(|_, _| panic!("пусто")).unwrap()), (0, alloc::vec![root]));
        healthy(&vol);
    }
    assert!(heights[3..].iter().sum::<i32>() > 1000, "дерево не выросло: {heights:?}");
}

/// Записи, которые идут подряд, не оставляют узлы полупустыми: такова
/// очередь по возрасту и версии одного файла.
#[test]
fn records_in_order_fill_the_nodes() {
    let mut vol = volume(KV_ROOM);
    vol.kv_create().unwrap();
    for seq in 0..4000 {
        vol.mutate(|v| v.kv_put(Key { kind: 1, a: 5, seq }, &[7; 100])).unwrap();
    }
    let blocks = vol.kv_walk(|_, _| ()).unwrap().len();
    assert!(blocks <= 4000 * 119 / KV_ROOM * 105 / 100 + 2, "{blocks} узлов");
}

/// Каталог, в чьей голове адрес корня, может стать большим и снова
/// маленьким; дерево остаётся.
#[test]
fn the_root_directory_keeps_the_tree() {
    let mut vol = volume(KV_ROOM);
    let key = Key { kind: 1, a: 2, seq: 3 };
    assert_eq!(vol.kv_get(key).unwrap(), None);
    assert!(vol.mutate(|v| v.kv_put(key, b"x")).is_err());
    vol.group_begin().unwrap();
    assert!(vol.kv_create().is_err());
    vol.group_commit().unwrap();
    vol.kv_create().unwrap();
    vol.mutate(|v| v.kv_put(key, b"x")).unwrap();
    let names: Vec<_> = (0..300).map(|i| alloc::format!("/a file with a long name {i}")).collect();
    for name in &names {
        vol.create(name, b"1").unwrap();
    }
    vol.commit().unwrap();
    let mut vol = again(vol.dev.clone(), KV_ROOM);
    assert_eq!(vol.kv_get(key).unwrap().as_deref(), Some(&b"x"[..]));
    names.iter().for_each(|name| vol.remove(name).unwrap());
    vol.kv_create().unwrap();
    vol.commit().unwrap();
    healthy(&vol);
    let mut vol = again(vol.dev.clone(), KV_ROOM);
    assert_eq!(vol.kv_get(key).unwrap().as_deref(), Some(&b"x"[..]));
}

#[test]
fn a_damaged_node_is_an_error_and_not_an_empty_tree() {
    let mut vol = volume(300);
    vol.kv_create().unwrap();
    for seq in 0..200 {
        vol.mutate(|v| v.kv_put(Key { kind: 1, a: 1, seq }, &[1; 30])).unwrap();
    }
    vol.commit().unwrap();
    let blocks = vol.kv_walk(|_, _| ()).unwrap();
    for lba in [blocks[0], blocks[blocks.len() / 2], blocks[blocks.len() - 1]] {
        let mut dev = vol.dev.clone();
        crate::block::BlockDevice::write_block(&mut dev, lba, &[0x5a; BLK], false).unwrap();
        assert!(!fsck_level2(dev.clone()).healthy());
        let mut bad = again(dev, 300);
        let refused = (0..200).filter(|&seq| bad.kv_get(Key { kind: 1, a: 1, seq }).is_err()).count();
        assert!(refused > 0 && (lba != blocks[0] || refused == 200), "@{lba}: {refused}");
        assert!(bad.kv_walk(|_, _| ()).is_err());
    }
}
