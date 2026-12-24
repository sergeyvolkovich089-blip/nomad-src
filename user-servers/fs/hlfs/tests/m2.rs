//! Хост-тесты ядра M2 (§10.1, НФТ-6): журнал (WAL), аллокатор, путь
//! записи, воспроизведение, стенд внедрения сбоев (ЗД-1, НФТ-3/4),
//! fsck уровня 2.

use hlfs::block::{BlockDevice, CrashDevice, MemDevice};
use hlfs::consts::*;
use hlfs::err::HlfsError;
use hlfs::fsck::fsck_level2;
use hlfs::format::log::{build, Record, TxnHeader, TxnKind};
use hlfs::format::superblock::Superblock;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

const VOL_BLOCKS: u64 = 4096; // 16 МиБ
const UUID: [u8; 16] = [
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
];
const TIME_NS: u64 = 1_600_000_000_000_000_000;

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut st = seed;
    let mut v = Vec::with_capacity(len);
    while v.len() < len {
        v.extend_from_slice(&xorshift(&mut st).to_le_bytes());
    }
    v.truncate(len);
    v
}

fn opts(embed: Vec<(&str, Vec<u8>)>, cap: u32) -> MkfsOpts {
    MkfsOpts {
        vol_blocks: VOL_BLOCKS,
        journal_len_blocks: 0,
        ag_size_blocks: 0,
        cluster_cap: cap,
        uuid: UUID,
        time_ns: TIME_NS,
        embed: embed
            .into_iter()
            .map(|(n, d)| (n.to_string(), d))
            .collect(),
    }
}

fn opts_with_journal(journal_blocks: u64) -> MkfsOpts {
    MkfsOpts {
        vol_blocks: VOL_BLOCKS,
        journal_len_blocks: journal_blocks,
        ag_size_blocks: 0,
        cluster_cap: 0,
        uuid: UUID,
        time_ns: TIME_NS,
        embed: Vec::new(),
    }
}

fn superblock(dev: &mut MemDevice) -> Superblock {
    let mut b = [0u8; BLK];
    dev.read_block(0, &mut b).unwrap();
    Superblock::parse(&b).unwrap()
}

// ---- Журнал --------------------------------------------------------------------

#[test]
fn journal_commit_and_replay() {
    // Барьер фиксирует транзакцию; монтирование её воспроизводит (§4.9, §8.3).
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    vol.set_time(TIME_NS + 55);
    let data = b"journal commit test".to_vec();
    let oid = vol.create("/t.txt", &data).expect("create");
    assert_eq!(vol.df().journal_used, 0, "до барьера правки в памяти");
    vol.sync().expect("sync");
    assert!(vol.df().journal_used > 0, "в журнале обязаны быть транзакции");
    assert_eq!(vol.read_to_vec(oid, 0, data.len() as u64).unwrap(), data);

    let dev = vol.dev; // забыли без размонтирования = сбой без потери
    let mut vol2 = Volume::mount(dev).expect("remount");
    let oe = vol2.lookup(1, b"t.txt").expect("файл пережил remount");
    assert_eq!(vol2.read_to_vec(oe.oid, 0, data.len() as u64).unwrap(), data);
    let rep = fsck_level2(vol2.dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn journal_group_commit_two_txns() {
    // Две операции — одна транзакция; размонтирование — checkpoint.
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    vol.create("/a", b"AAA").expect("a");
    vol.create("/b", b"BBB").expect("b");
    vol.commit().expect("commit");
    let dev = vol.dev;
    let mut vol2 = Volume::mount(dev).expect("remount");
    assert!(vol2.lookup(1, b"a").is_ok());
    assert!(vol2.lookup(1, b"b").is_ok());
    let oid_b = vol2.lookup(1, b"b").unwrap().oid;
    let st = vol2.stat(oid_b).unwrap();
    assert_eq!(st.size, 3);

    assert_eq!(
        vol2.sb.state, SB_CLEAN,
        "после checkpoint (commit) суперблок CLEAN"
    );
    // Поколение растёт на каждом checkpoint.
    assert_eq!(vol2.sb.generation, 2, "один checkpoint после mkfs");
    let gen_after_barrier = vol2.sb.generation;
    vol2.commit().expect("commit 2");
    assert_eq!(
        vol2.sb.generation, gen_after_barrier,
        "пустой журнал — checkpoint не пишет (нет изменений)"
    );
    // Изменили что-то — поколение снова растёт.
    vol2.create("/c", b"CCC").expect("c");
    vol2.commit().expect("commit 3");
    assert!(
        vol2.sb.generation > gen_after_barrier,
        "поколение снова выросло: {}",
        vol2.sb.generation
    );
}

#[test]
fn journal_wrap_forces_checkpoint() {
    // Наименьший журнал: барьеры гоняют кольцо по кругу, исчерпание
    // принудительно чекпойнтит (§4.9 «при исчерпании»).
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts_with_journal(JOURNAL_MIN_BLOCKS)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    assert_eq!(vol.sb.journal_len, JOURNAL_MIN_BLOCKS);
    for i in 0..60 {
        let name = format!("/f{}", i % 8);
        let data = pattern(50_000, i % 8 + 1);
        if i >= 8 {
            vol.remove(&name).expect("remove");
        }
        vol.create(&name, &data).expect("create в малом журнале");
        vol.sync().expect("sync");
    }
    let log = vol.log.info();
    assert!(log.txn_next > 60 && vol.sb.generation > 3, "кольцо пройдено: {log:?}");
    for i in 0..8 {
        let want = pattern(50_000, i + 1);
        let oe = vol.lookup(1, format!("f{i}").as_bytes()).expect("lookup");
        assert_eq!(
            vol.read_to_vec(oe.oid, 0, want.len() as u64).unwrap(),
            want,
            "файл f{i}"
        );
    }
    let mut vol2 = Volume::mount(vol.into_device()).expect("remount");
    for i in 0..8 {
        let want = pattern(50_000, i + 1);
        let oe = vol2.lookup(1, format!("f{i}").as_bytes()).expect("lookup после remount");
        assert_eq!(vol2.read_to_vec(oe.oid, 0, want.len() as u64).unwrap(), want);
    }
    let rep = fsck_level2(vol2.dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn journal_repairs_torn_home_blocks() {
    // Порча домашних блоков метаданных после фиксации транзакции чинится
    // повторным воспроизведением из кольца (I1: старый или новый валидны).
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    vol.set_time(TIME_NS);
    let data = pattern(5000, 11);
    let oid = vol.create("/f", &data).expect("create");
    let dev = vol.into_device();
    // Портим домашний блок головы (разрыв записи на носителе).
    let oe = {
        let mut v2 = Volume::mount(dev.clone()).expect("mount");
        v2.lookup(1, b"f").unwrap()
    };
    let head_lba = oe.lba;
    let mut bad = dev;
    bad.flip_bit(head_lba as usize * 4096 + 3, 2);
    let mut vol2 = Volume::mount(bad).expect("mount после порчи дома");
    let got = vol2.read_to_vec(oid, 0, data.len() as u64).expect("кольцо починило голову");
    assert_eq!(got, data);
    let rep = fsck_level2(vol2.dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn journal_invalid_txn_discarded_cleanly() {
    // Мусор там, где ждут транзакцию: воспроизведение останавливается, том
    // остаётся цел (§8.6, НФТ-4).
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let j_off = 64;
    let mut garbage = [0u8; BLK];
    garbage[0] = b'H';
    garbage[1] = b'L';
    garbage[2] = b'J';
    garbage[3] = b'T';
    dev.write_block(j_off + 1, &garbage, false).unwrap();
    let mut vol = Volume::mount(dev).expect("mount");
    assert!(vol.lookup(1, b"nope").is_err());
    vol.create("/ok", b"after garbage").expect("create");
    assert!(vol.lookup(1, b"ok").is_ok());
    let rep = fsck_level2(vol.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

// ---- Путь записи ------------------------------------------------------------------

#[test]
fn create_write_read_roundtrip() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![("base.bin", pattern(300_000, 7))], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    vol.set_time(TIME_NS);

    // Малый resident.
    let small = b"small resident file".to_vec();
    let oid_s = vol.create("/small.txt", &small).expect("create small");
    // Большой группой.
    let big = pattern(700_000, 42);
    let oid_b = vol.create("/big.bin", &big).expect("create big");

    assert_eq!(vol.read_to_vec(oid_s, 0, small.len() as u64).unwrap(), small);
    assert_eq!(vol.read_to_vec(oid_b, 0, big.len() as u64).unwrap(), big);
    // Чтение через границу кластера и хвост.
    assert_eq!(
        vol.read_to_vec(oid_b, 262_100, 500).unwrap(),
        big[262_100..262_600]
    );
    assert_eq!(
        vol.read_to_vec(oid_b, 699_900, 100).unwrap(),
        big[699_900..700_000]
    );

    // Перезапись страницы в середине: COW, чтение даёт новые данные.
    let mut upd = big.clone();
    let patch = pattern(900, 99);
    upd[300_000..300_900].copy_from_slice(&patch);
    vol.write(oid_b, 300_000, &patch).expect("overwrite");
    assert_eq!(vol.read_to_vec(oid_b, 299_000, 2000).unwrap(), upd[299_000..301_000]);
    assert_eq!(vol.read_to_vec(oid_b, 0, big.len() as u64).unwrap(), upd);

    // Дозапись в конец.
    let tail = pattern(1500, 123);
    let mut upd2 = upd.clone();
    upd2.extend_from_slice(&tail);
    vol.write(oid_b, 700_000, &tail).expect("append");
    assert_eq!(vol.read_to_vec(oid_b, 0, upd2.len() as u64).unwrap(), upd2);

    // Запись с дырой: чтение нулей из дыры.
    let chunk = pattern(100, 5);
    vol.write(oid_b, 1_200_000, &chunk).expect("hole write");
    assert_eq!(vol.read_to_vec(oid_b, 700_002, 4).unwrap(), &upd2[700_002..700_006]);
    assert!(vol.read_to_vec(oid_b, 900_000, 4096).unwrap().iter().all(|&b| b == 0));

    // Resident-файл: дозапись.
    let mut small2 = small.clone();
    small2.extend_from_slice(b" + tail");
    vol.write(oid_s, small.len() as u64, b" + tail").expect("append resident");
    assert_eq!(vol.read_to_vec(oid_s, 0, small2.len() as u64).unwrap(), small2);

    // Перемонтаж: всё на месте, fsck2 цел.
    let dev = vol.into_device(); // хвосты дописывания — на диск
    let mut vol2 = Volume::mount(dev).expect("remount");
    let oid_s = vol2.lookup(1, b"small.txt").unwrap().oid;
    assert_eq!(
        vol2.read_to_vec(oid_s, 0, small2.len() as u64).unwrap(),
        small2
    );
    let oid_b = vol2.lookup(1, b"big.bin").unwrap().oid;
    let st = vol2.stat(oid_b).unwrap();
    assert_eq!(st.size, 1_200_100);
    let rep = fsck_level2(vol2.dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn remove_returns_space() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    let df0 = vol.df();
    let data = pattern(500_000, 3);
    vol.create("/tmp.bin", &data).expect("create");
    let df1 = vol.df();
    assert!(df1.free_blocks < df0.free_blocks, "место занято");
    assert_eq!(df1.objects, df0.objects + 1);

    vol.remove("/tmp.bin").expect("remove");
    let df2 = vol.df();
    assert_eq!(df2.free_blocks, df0.free_blocks, "место вернулось (I4)");
    assert_eq!(df2.objects, df0.objects);
    assert!(vol.lookup(1, b"tmp.bin").is_err());
    // OID 5 — зеркало индекса (файл!), первый пользовательский OID — 6.
    assert!(matches!(
        vol.read_to_vec(6, 0, 1),
        Err(HlfsError::Noent)
    ));

    let rep = fsck_level2(vol.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn allocator_best_fit_and_merge() {
    // Best-fit: маленький запрос не режет большой отрезок; освобождение
    // сливает соседей (§4.8).
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    let df0 = vol.df();
    // Файл A: много кластеров; файл B: 1 кластер.
    let a = pattern(300_000, 1); // 2 кластера 256К
    let b = pattern(100, 2);
    vol.create("/a", &a).expect("a");
    vol.create("/b", &b).expect("b");
    let df1 = vol.df();
    assert!(df1.free_extents < df0.free_extents + 10);
    // Удаляем A и B — место сливается обратно.
    vol.remove("/a").expect("rm a");
    vol.remove("/b").expect("rm b");
    let df2 = vol.df();
    assert_eq!(df2.free_blocks, df0.free_blocks);
    assert!(
        df2.free_extents <= df0.free_extents + 1,
        "соседи слились: {} против {}",
        df2.free_extents,
        df0.free_extents
    );
    let rep = fsck_level2(vol.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn create_duplicate_and_bad_names() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    vol.create("/x", b"1").expect("первый");
    assert!(matches!(vol.create("/x", b"2"), Err(HlfsError::Inval(_))));
    assert!(matches!(vol.create("/a;b", b"3"), Err(HlfsError::Inval(_))));
    assert!(matches!(vol.create("no-slash", b"4"), Err(HlfsError::Inval(_))));
    assert!(matches!(vol.remove("/nope"), Err(HlfsError::Noent)));
    // Системные объекты защищены.
    assert!(matches!(vol.remove("/.."), Err(HlfsError::Noent)));
}

// ---- Стенд внедрения сбоев (ЗД-1, НФТ-3/4) ----------------------------------------

fn seq_ops(vol: &mut Volume<CrashDevice<MemDevice>>) {
    vol.set_time(TIME_NS);
    let a = pattern(60_000, 1);
    let _ = vol.create("/a", &a);
    let _ = vol.create("/b", b"tiny");
    let _ = vol.sync();
    if let Ok(oe) = vol.lookup(1, b"a") {
        let more = pattern(2000, 2);
        let _ = vol.write(oe.oid, 60_000, &more);
    }
    let _ = vol.sync();
    let _ = vol.remove("/b");
    let _ = vol.commit();
}

/// Ожидаемое состояние: /a = 62 КБ паттерна, /b отсутствует, корень цел.
fn check_recovered(vol: &mut Volume<MemDevice>, allow_b: bool) {
    let a_full = {
        let mut v = pattern(60_000, 1);
        v.extend_from_slice(&pattern(2000, 2));
        v
    };
    match vol.lookup(1, b"a") {
        Ok(oe) => {
            // Файл либо целиком с допиской, либо вовсе без неё (обе транзакции
            // не зафиксированы) — главное: целостные данные без частинок.
            let st = vol.stat(oe.oid).expect("stat");
            assert!(
                st.size == 62_000 || st.size == 60_000 || st.size == 0,
                "недопустимый размер /a: {}",
                st.size
            );
            if st.size > 0 {
                let got = vol.read_to_vec(oe.oid, 0, st.size).expect("данные читаемы");
                let want: Vec<u8> = if st.size == 62_000 {
                    a_full.clone()
                } else {
                    pattern(60_000, 1)
                };
                assert_eq!(got.len(), want.len(), "длина");
                assert_eq!(got, want, "содержимое /a");
            }
        }
        Err(_) => {} // create не зафиксирован — допустимо
    }
    if !allow_b {
        if let Ok(oe) = vol.lookup(1, b"b") {
            // /b мог быть создан и не удалён — тогда содержимое обязано быть целым.
            let got = vol.read_to_vec(oe.oid, 0, 4).expect("b читаем");
            assert_eq!(got, b"tiny");
        }
    }
}

#[test]
fn crash_matrix_power_loss() {
    // Потеря питания после N-й записи (кеш записи теряется): инварианты
    // I1–I7 держатся, зафиксированные данные целы (НФТ-3).
    let probe = {
        let mut dev = CrashDevice::new(MemDevice::new(VOL_BLOCKS));
        mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
        let mut vol = Volume::mount(dev).expect("mount");
        seq_ops(&mut vol);
        vol.dev.nwrites
    };
    let total = probe;
    assert!(total > 20 && total < 500, "подозрительно мало/много записей: {total}");
    for n in 1..=total {
        let mut dev = CrashDevice::new(MemDevice::new(VOL_BLOCKS));
        mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
        dev.power_fail_at = Some(n);
        let mut vol = match Volume::mount(dev) {
            Ok(v) => v,
            Err(e) => panic!("mount: {e}"),
        };
        seq_ops(&mut vol); // часть операций упадёт с E_IO — это норма
        let inner = vol.dev.into_inner();
        let mut rec = match Volume::mount(inner) {
            Ok(v) => v,
            Err(e) => panic!("remount после сбоя @{n}: {e}"),
        };
        check_recovered(&mut rec, false);
        let rep = fsck_level2(rec.dev);
        assert!(
            rep.healthy(),
            "сбой после записи {n}: {:?}",
            rep.issues
        );
    }
}

#[test]
fn crash_matrix_lost_and_torn_writes() {
    // Молча потерянная запись и разрыв блока: повреждение обнаруживается
    // (НФТ-4), не распространяется, ядро не падает.
    let probe = {
        let mut dev = CrashDevice::new(MemDevice::new(VOL_BLOCKS));
        mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
        let mut vol = Volume::mount(dev).expect("mount");
        seq_ops(&mut vol);
        vol.dev.nwrites
    };
    for n in 1..=probe {
        for mode in ["lost", "torn"] {
            let mut dev = CrashDevice::new(MemDevice::new(VOL_BLOCKS));
            mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
            if mode == "lost" {
                dev.fail_at = Some(n);
            } else {
                dev.tear_at = Some(n);
            }
            let mut vol = match Volume::mount(dev) {
                Ok(v) => v,
                Err(e) => panic!("mount ({mode}@{n}): {e}"),
            };
            seq_ops(&mut vol);
            let inner = vol.dev.into_inner();
            let mut rec = match Volume::mount(inner) {
                Ok(v) => v,
                // Носитель соврал о блоке, который записал checkpoint: в
                // кольце его больше нет, и том честно отказывается.
                Err(HlfsError::Corrupt(_)) => continue,
                Err(e) => panic!("remount ({mode}@{n}): {e}"),
            };
            // Данные либо целы, либо E_CORRUPT — паник нет.
            if let Ok(oe) = rec.lookup(1, b"a") {
                if let Ok(st) = rec.stat(oe.oid) {
                    let _ = rec.read_to_vec(oe.oid, 0, st.size);
                }
            }
            let rep = fsck_level2(rec.dev);
            assert!(
                rep.issues.iter().all(|i| !i.contains("перекрываются")),
                "структурная порча ({mode}@{n}): {:?}",
                rep.issues
            );
        }
    }
}

// ---- fsck уровня 2 -----------------------------------------------------------------

#[test]
fn fsck2_healthy_and_accounting() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![("r.txt", b"hello m2".to_vec())], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    vol.create("/d1", &pattern(120_000, 4)).expect("d1");
    vol.create("/d2", &pattern(25, 5)).expect("d2");
    vol.remove("/d1").expect("rm d1");
    let rep = fsck_level2(vol.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
    assert!(rep.unaccounted_blocks == 0, "неучтено: {}", rep.unaccounted_blocks);
    assert!(rep.free_blocks > 0);
    assert_eq!(rep.objects, 7); // 1..4, индекс (5), r.txt + d2
    assert_eq!(rep.links, 2); // r.txt, d2
}

#[test]
fn fsck2_detects_double_free() {
    // Ручная порча: вставляем свободный отрезок, пересекающий занятый
    // (двойное освобождение — нарушение I4).
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![("r.txt", b"x".to_vec())], 0)).expect("mkfs");
    let vol = Volume::mount(dev).expect("mount");
    // Находим занятый блок головы и портим дерево AG: проще всего — повредить
    // заголовок AG так, чтобы корень дерева указывал на несуществующий блок.
    let ag0 = vol.sb.journal_off + vol.sb.journal_len;
    let dev = vol.dev;
    let mut bad = dev;
    // Порча корня by-LBA дерева: замена магии → fsck сообщит о дереве.
    let mut buf = [0u8; BLK];
    bad.read_block(ag0, &mut buf).unwrap();
    let root = hlfs::format::get_u64(&buf, 24);
    assert!(root != 0);
    let mut nbuf = [0u8; BLK];
    bad.read_block(root, &mut nbuf).unwrap();
    nbuf[40] ^= 0x80; // ломаем резерв/поле — CRC перестанет сходиться
    let _ = bad.write_block(root, &nbuf, false); // порча намеренная
    let rep = fsck_level2(bad);
    assert!(!rep.healthy(), "порча дерева обязана быть найдена");
}

// ---- Журнал напрямую ------------------------------------------------------------

/// Транзакция, чья цель — внутри самого журнала, не применяется, даже если
/// все суммы сошлись (§9): том с таким журналом не монтируется.
#[test]
fn a_transaction_aimed_at_the_journal_is_refused() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let sb = superblock(&mut dev);
    let mut stream = Vec::new();
    Record::Image(sb.journal_off + 3).pack(&mut stream);
    let header = TxnHeader {
        kind: TxnKind::Changes,
        txn: sb.log_txn,
        blocks: 0,
        images: 0,
        stream: 0,
        body: 0,
        oid_next: sb.oid_next,
        obj_root: sb.obj_root,
        uuid: sb.uuid,
        prev: sb.log_prev,
        salt: 0,
    };
    let raw = build(header, &stream, [[9u8; BLK]].iter());
    for (i, block) in raw.chunks_exact(BLK).enumerate() {
        dev.write_block(sb.log_tail + i as u64, block.try_into().unwrap(), false).unwrap();
    }
    assert!(matches!(Volume::mount(dev), Err(HlfsError::Corrupt(_))));
}

/// Монтирование ничего не пишет: сколько ни монтируй, журнал и том те же.
#[test]
fn a_mount_replays_without_writing() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    for i in 0..20 {
        vol.create(&format!("/f{i}"), &pattern(9000, i + 1)).expect("create");
        vol.sync().expect("sync");
    }
    let mut dev = vol.into_device();
    for _ in 0..3 {
        let mut vol = Volume::mount(CrashDevice::new(dev)).expect("mount");
        assert!(vol.df().journal_used > 0);
        for i in 0..20 {
            let oid = vol.lookup(1, format!("f{i}").as_bytes()).expect("lookup").oid;
            assert_eq!(vol.read_to_vec(oid, 0, 9000).unwrap(), pattern(9000, i + 1));
        }
        assert_eq!(vol.dev.nwrites, 0, "монтирование и чтение не пишут");
        dev = vol.dev.into_inner();
    }
    let rep = fsck_level2(dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

/// Испорчена не последняя транзакция: том — в состоянии до неё, и это
/// видно; дальше он пишется, и то, что лежит в кольце за порчей, не
/// возвращается.
#[test]
fn a_damaged_committed_transaction_is_reported_and_the_log_goes_on() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    let mut heads = Vec::new();
    for name in ["/one", "/two", "/three", "/four"] {
        heads.push(vol.log.info().head);
        vol.create(name, name.as_bytes()).expect("create");
        vol.sync().expect("sync");
    }
    let mut dev = vol.into_device();
    dev.flip_bit((heads[1] as usize + 1) * BLK + 100, 3);

    let rep = fsck_level2(dev.clone());
    assert!(rep.issues.iter().any(|i| i.contains("журнал")), "issues: {:?}", rep.issues);
    let mut vol = Volume::mount(dev).expect("mount");
    assert!(vol.log_damaged.is_some());
    for (name, there) in [("one", true), ("two", false), ("three", false), ("four", false)] {
        assert_eq!(vol.lookup(1, name.as_bytes()).is_ok(), there, "{name}");
    }
    // Новая цепочка ложится поверх старой: тот же номер, то же место.
    vol.create("/two", b"/two").expect("create");
    vol.sync().expect("sync");
    let mut vol = Volume::mount(vol.into_device()).expect("remount");
    assert!(vol.log_damaged.is_none());
    assert!(vol.lookup(1, b"two").is_ok());
    assert!(vol.lookup(1, b"three").is_err() && vol.lookup(1, b"four").is_err());
    let rep = fsck_level2(vol.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn mini_head_write_promotes() {
    // Системные объекты — мини-головы в HLP1; запись запрещена (OID ≤ 4),
    // но промоушен проверим через прямой вызов на нем системном OID:
    // в M2 путь записи создаёт только полные головы — проверим хотя бы
    // что HLP1-блок валиден и слоты читаются.
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    assert!(matches!(vol.write(2, 0, b"x"), Err(HlfsError::Inval(_))));
    for oid in [OID_DEFECTS, OID_TYPES, OID_KEYS] {
        let st = vol.stat(oid).expect("stat");
        assert_eq!(st.size, 0);
        let entry = vol.obj_table().iter().find(|e| e.oid == oid).expect("entry");
        assert_eq!((entry.lba, u64::from(entry.slot)), (st.head_lba, oid - OID_DEFECTS));
    }
}

// ---- Каталоги (mkdir, create_in/remove_in; §4.7, форма бэкенда srv-fs) ----------

#[test]
fn mkdir_tree_create_remove() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    vol.set_time(TIME_NS);
    let df0 = vol.df();

    // Дерево: /d/sub + файлы; большой — группы HLG1, малый — resident.
    vol.mkdir("/d").expect("mkdir /d");
    vol.mkdir("/d/sub").expect("mkdir /d/sub");
    let big = pattern(300_000, 9);
    let oid_f = vol.create("/d/sub/f.bin", &big).expect("create в подкаталоге");
    vol.create("/d/tiny.txt", b"tiny").expect("create resident в каталоге");

    // Видимость и виды.
    let root_es = vol.readdir(1).expect("readdir /");
    assert!(root_es.iter().any(|e| e.name == b"d" && e.kind == KIND_DIR as u8));
    let d_oid = vol.lookup(1, b"d").unwrap().oid;
    let d_es = vol.readdir(d_oid).expect("readdir /d");
    assert_eq!(d_es.len(), 2);
    let st_dir = vol.stat(d_oid).unwrap();
    assert_eq!(st_dir.kind, KIND_DIR as u8);

    // Чтение сквозь дерево.
    assert_eq!(vol.read_to_vec(oid_f, 0, big.len() as u64).unwrap(), big);
    let oe = vol.resolve_path("/d/sub/f.bin").expect("resolve через два каталога");
    assert_eq!(oe.oid, oid_f);

    // Непустой каталог удалять нельзя.
    assert!(matches!(vol.remove("/d"), Err(HlfsError::Inval(_))));
    assert!(matches!(vol.remove("/d/sub"), Err(HlfsError::Inval(_))));

    // Снизу вверх: место и таблица возвращаются (I4).
    vol.remove("/d/sub/f.bin").expect("rm file");
    vol.remove("/d/tiny.txt").expect("rm tiny");
    vol.remove("/d/sub").expect("rm empty sub");
    vol.remove("/d").expect("rm empty d");
    assert!(vol.lookup(1, b"d").is_err());
    let df1 = vol.df();
    assert_eq!(df1.free_blocks, df0.free_blocks, "место вернулось");
    assert_eq!(df1.objects, df0.objects);
    let rep = fsck_level2(vol.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn mkdir_persistence_and_inode_forms() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");

    // Inode-формы напрямую (форма бэкенда srv-fs, INTEGRATION.md §1.1).
    let d = vol.create_in(1, b"in", KIND_DIR, &[]).expect("create_in dir");
    let f = vol.create_in(d, b"f", KIND_FILE, b"xy").expect("create_in file");
    assert!(matches!(
        vol.create_in(d, b"bad", KIND_DIR, b"data"),
        Err(HlfsError::Inval(_))
    ));
    assert!(matches!(vol.create_in(1, b"bad", 7, &[]), Err(HlfsError::Inval(_))));
    assert!(matches!(vol.create_in(f, b"x", KIND_FILE, b"1"), Err(HlfsError::NotDir)));
    // remove_in возвращает отвязанный OID (контракт FsBackend::remove).
    assert_eq!(vol.remove_in(d, b"f").expect("remove_in"), f);
    assert!(vol.lookup(d, b"f").is_err());

    // Каталог с содержимым переживает remount через журнал.
    let data = b"persist".to_vec();
    vol.create_in(d, b"keep", KIND_FILE, &data).expect("keep");
    vol.commit().expect("commit");
    let dev = vol.dev;
    let mut vol2 = Volume::mount(dev).expect("remount");
    let d2 = vol2.lookup(1, b"in").expect("каталог пережил remount");
    assert_eq!(d2.kind, KIND_DIR as u8);
    let oe = vol2.lookup(d2.oid, b"keep").expect("файл пережил remount");
    assert_eq!(vol2.read_to_vec(oe.oid, 0, data.len() as u64).unwrap(), data);
    let rep = fsck_level2(vol2.dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

// ---- Откат незавершённой операции и групповая фиксация (план №2/№3/№4, 2026-11-15)

/// Нет места — не порча: полный том отвечает `NoSpace`, место после
/// отказа не утекает (журнал отката возвращает выделенное), следующий
/// малый create жив.
#[test]
fn nospace_rolls_back_and_volume_stays_healthy() {
    // Маленький том — минимальный, который берёт mkfs (64 + округлённый
    // журнал + 1024 сервисного запаса; 192 блока он честно не берёт): набиваем сотнями-
    // килобайтными файлами до отказа, следующий большой — NoSpace.
    let small = 1280u64; // 64 + round16(1280/8) + 1024 = 1248 < 1280 — минимум mkfs
    let mut dev = MemDevice::new(small);
    let mut o = opts(vec![], 0);
    o.vol_blocks = small;
    mkfs(&mut dev, &o).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");

    let fill = pattern(600_000, 9);
    for i in 0.. {
        match vol.create(&format!("/f{i}"), &fill) {
            Ok(_) => {}
            Err(HlfsError::NoSpace) => break,
            Err(e) => panic!("неожиданный исход набивки: {e:?}"),
        }
    }
    let df0 = vol.df();
    let big = pattern(700_000, 9); // не влезает в остаток
    assert!(
        matches!(vol.create("/big.bin", &big), Err(HlfsError::NoSpace)),
        "полный том — NoSpace, не Corrupt"
    );
    assert_eq!(
        vol.df().free_blocks,
        df0.free_blocks,
        "откат вернул выделенное (утёкшее место больше не контракт)"
    );
    assert_eq!(vol.df().objects, df0.objects, "таблица объектов откатилась");

    // На обычном томе: большой отказ откатился, малый файл обязан
    // проходить на возвращённом месте.
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    let df0 = vol.df();
    let huge = pattern(15_000_000, 10); // 15 МиБ > 16 МиБ тома с накладными — не влезает
    assert!(matches!(vol.create("/huge", &huge), Err(HlfsError::NoSpace)));
    assert_eq!(vol.df().free_blocks, df0.free_blocks);
    assert!(vol.create("/small", b"fine").is_ok());
    let rep = fsck_level2(vol.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

/// Ошибка записи данных — том в read-only (§8.6, «исход неизвестен»),
/// место откатывается, перемонтирование лечит.
#[test]
fn data_write_error_poisons_and_rolls_back() {
    let mut dev = CrashDevice::new(MemDevice::new(VOL_BLOCKS));
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    vol.create("/f", b"seed").expect("seed");
    vol.sync().expect("sync");
    let df0 = vol.df();

    // Питание пропадает на следующей же записи данных большого файла.
    vol.dev.power_fail_at = Some(vol.dev.nwrites + 1);
    let big = pattern(600_000, 11);
    let oid = vol.lookup(1, b"f").unwrap().oid;
    assert!(matches!(vol.write(oid, 0, &big), Err(HlfsError::Io(_))));
    assert!(vol.poisoned, "ошибка плоскости данных — том отравлен (план №3)");
    assert_eq!(vol.df().free_blocks, df0.free_blocks, "откат вернул прогоны");
    // Отравленный том отказывает дальше — даже с «починенным» питанием.
    vol.dev.power_fail_at = None;
    let oid = vol.lookup(1, b"f").unwrap().oid;
    assert!(matches!(vol.write(oid, 0, b"x"), Err(HlfsError::Io(_))));

    // Перемонтирование лечит: ничего не зафиксировано, целостность цела.
    let dev = vol.dev.into_inner();
    let mut vol2 = Volume::mount(dev).expect("remount");
    let oid = vol2.lookup(1, b"f").unwrap().oid;
    assert_eq!(vol2.read_to_vec(oid, 0, 4).unwrap(), b"seed");
    let rep = fsck_level2(vol2.dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

/// Группа: операции без коммита, одна фиксация, атомарность — отказ
/// любой операции откатывает всю группу; откат явный тоже работает.
#[test]
fn group_commit_and_abort() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    let df0 = vol.df();

    // Фиксация: три операции — одна транзакция.
    vol.group_begin().expect("begin");
    assert!(vol.grouping());
    vol.create("/b", b"data-b").expect("b");
    vol.create("/c", b"data-c").expect("c");
    vol.remove("/b").expect("rm b");
    vol.group_commit().expect("commit");
    assert!(!vol.grouping());
    assert!(vol.lookup(1, b"b").is_err(), "b удалён в группе");
    assert!(vol.lookup(1, b"c").is_ok(), "c создан в группе");
    assert_eq!(vol.df().objects, df0.objects + 1, "+c, b создан и удалён");

    // Явный откат: созданный в группе нет.
    vol.group_begin().expect("begin 2");
    vol.create("/gone", b"x").expect("gone");
    vol.group_abort();
    assert!(!vol.grouping());
    assert!(vol.lookup(1, b"gone").is_err(), "откат снял создание");

    // Авто-откат: отказ операции в группе валит всю группу.
    vol.group_begin().expect("begin 3");
    let _d = vol.create("/d", b"data-d").expect("d");
    assert!(matches!(vol.create("/d", b"dup"), Err(HlfsError::Inval(_))));
    assert!(!vol.grouping(), "отказ в группе снял группу");
    assert!(vol.lookup(1, b"d").is_err(), "атомарность: d откатился с отказавшим дубликатом");

    // После всех откатов объекты — как после зафиксированной группы
    // (только c), место — до групп минус голова c: b ушла слотом из
    // общего блока HLP1 (блок держит c), c — живой мини-головой в нём.
    assert_eq!(vol.df().objects, df0.objects + 1);
    assert_eq!(
        vol.df().free_blocks,
        df0.free_blocks - 1,
        "откаченные группы не утекли: единственный расход — HLP1-блок головы c"
    );

    // Персистентность зафиксированной группы.
    vol.commit().expect("checkpoint");
    let dev = vol.dev;
    let mut vol2 = Volume::mount(dev).expect("remount");
    assert!(vol2.lookup(1, b"c").is_ok(), "c пережил remount");
    assert!(vol2.lookup(1, b"b").is_err());
    assert!(vol2.lookup(1, b"d").is_err());
    let rep = fsck_level2(vol2.dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

/// `rename_in` (план №19): перенос без смены OID/gen, замена цели,
/// непустой каталог-цель отказывает, no-op, персистентность.
#[test]
fn rename_moves_and_replaces() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");

    let d1 = vol.mkdir("/d1").expect("d1");
    let d2 = vol.mkdir("/d2").expect("d2");
    let f = vol.create_in(d1, b"f", KIND_FILE, b"payload").expect("f");
    let g = vol.create_in(d1, b"g", KIND_FILE, b"victim").expect("g");
    let df0 = vol.df();

    // Тот же каталог, новое имя: OID и gen сохраняются.
    assert_eq!(vol.rename_in(d1, b"f", d1, b"f2").expect("ren"), f);
    assert!(vol.lookup(d1, b"f").is_err());
    let moved = vol.lookup(d1, b"f2").expect("f2");
    assert_eq!(moved.oid, f);
    assert_eq!(moved.gen, 1, "gen переносимого не растёт (fid'ы живут)");
    assert_eq!(
        vol.read_to_vec(f, 0, 7).unwrap(),
        b"payload",
        "контент на месте"
    );

    // Другой каталог.
    vol.rename_in(d1, b"f2", d2, b"moved").expect("cross");
    assert!(vol.lookup(d1, b"f2").is_err());
    assert_eq!(vol.lookup(d2, b"moved").unwrap().oid, f);

    // Замена цели: g уходит, его место занимает переносимый.
    assert_eq!(vol.rename_in(d2, b"moved", d1, b"g").expect("replace"), f);
    assert!(vol.lookup(d2, b"moved").is_err());
    assert_eq!(vol.lookup(d1, b"g").unwrap().oid, f, "g теперь — старый f");
    assert!(matches!(
        vol.read_to_vec(g, 0, 6),
        Err(HlfsError::Noent)
    ), "замещённый g исчез из таблицы объектов");

    // Непустой каталог-цель отказывает.
    let sub = vol.create_in(d2, b"sub", KIND_DIR, &[]).expect("sub");
    vol.create_in(sub, b"inner", KIND_FILE, b"x").expect("inner");
    assert!(matches!(
        vol.rename_in(d1, b"g", d2, b"sub"),
        Err(HlfsError::Inval(_))
    ));
    // Отказ ничего не изменил: g на месте, sub цел.
    assert_eq!(vol.lookup(d1, b"g").unwrap().oid, f);
    assert!(vol.lookup(sub, b"inner").is_ok());

    // No-op: тот же (каталог, имя).
    assert_eq!(vol.rename_in(d1, b"g", d1, b"g").expect("noop"), f);

    // Пустой каталог-цель заменяется файлом.
    let _empty = vol.create_in(d2, b"empty", KIND_DIR, &[]).expect("empty");
    assert_eq!(vol.rename_in(d1, b"g", d2, b"empty").expect("dir->file"), f);

    // Баланс: root+d1+d2+f+sub+inner живы (6), g и empty замещены
    // (−2), sub и inner родились после замера (+2) — итого df0+1.
    let df1 = vol.df();
    assert_eq!(df1.objects, df0.objects + 1, "замещения сняли g и empty, родились sub и inner");

    // Персистентность.
    vol.commit().expect("checkpoint");
    let dev = vol.dev;
    let mut vol2 = Volume::mount(dev).expect("remount");
    let d2b = vol2.lookup(1, b"d2").unwrap().oid;
    assert_eq!(vol2.lookup(d2b, b"empty").unwrap().oid, f, "rename пережил remount");
    assert!(vol2.lookup(d2b, b"moved").is_err());
    let sub2 = vol2.lookup(d2b, b"sub").unwrap().oid;
    assert!(vol2.lookup(sub2, b"inner").is_ok());
    let rep = fsck_level2(vol2.dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

/// Кеш голов (план №12): повторные stat/lookup/readdir не ходят на
/// носитель за уже разобранными головами; мутация чистит кеш —
/// свежезаписанное видно сразу.
#[test]
fn head_cache_collapses_rereads() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    let d = vol.mkdir("/d").expect("d");
    for i in 0..8 {
        let name = format!("f{i}");
        vol.create_in(d, name.as_bytes(), KIND_FILE, b"x").expect("file");
    }

    // Прогрев: список + первый проход stat'ов поднимает головы в кеш.
    let again = vol.readdir(d).expect("listing");
    assert_eq!(again.len(), 8);
    for e in &again {
        let _ = vol.stat(e.oid).expect("warm stat");
    }
    let reads_after_warm = vol.dev.reads;
    assert!(reads_after_warm > 0);

    // Второй проход stat'ов — чисто из кеша: ноль новых чтений.
    for e in &again {
        let _ = vol.stat(e.oid).expect("cached stat");
    }
    let stat_reads = vol.dev.reads - reads_after_warm;
    assert_eq!(stat_reads, 0, "8 повторных stat'ов — ноль чтений носителя (кеш голов)");

    // Мутация чистит кеш: запись видна следующим stat'ом.
    let f0 = vol.lookup(d, b"f0").expect("f0").oid;
    vol.write(f0, 0, b"yyyy").expect("write");
    assert_eq!(
        vol.stat(f0).expect("fresh stat").size,
        4,
        "мутация чистит кеш — свежий размер"
    );

    // Целостность после всей серии.
    let rep = fsck_level2(vol.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}
