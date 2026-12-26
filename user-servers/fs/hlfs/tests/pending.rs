//! Записи, которые ждут в памяти (§4.8, НФТ-12): дописывания уходят на диск
//! целыми группами кластеров, перезаписи — вместе под одним заголовком.

mod common;

use common::Rng;
use hlfs::block::{BlockDevice, MemDevice};
use hlfs::err::{HlfsError, HlfsResult};
use hlfs::extents::MapLimits;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::pending::WRITES_MAX;
use hlfs::volume::Volume;

/// Считает записанные блоки (усиление записи).
struct Counting {
    inner: MemDevice,
    writes: u64,
}

impl BlockDevice for Counting {
    fn nblocks(&self) -> u64 {
        self.inner.nblocks()
    }
    fn read_block(&mut self, lba: u64, buf: &mut [u8; 4096]) -> HlfsResult<()> {
        self.inner.read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 4096], fua: bool) -> HlfsResult<()> {
        self.writes += 1;
        self.inner.write_block(lba, buf, fua)
    }
    fn flush(&mut self) -> HlfsResult<()> {
        self.inner.flush()
    }
}

fn volume(blocks: u64) -> Volume<Counting> {
    let mut dev = MemDevice::new(blocks);
    mkfs(&mut dev, &MkfsOpts { vol_blocks: blocks, journal_len_blocks: 0, ag_size_blocks: 0, cluster_cap: 0, uuid: [7; 16], time_ns: 1, embed: vec![] }).unwrap();
    Volume::mount(Counting { inner: dev, writes: 0 }).unwrap()
}

fn byte(i: u64) -> u8 {
    (i.wrapping_mul(2654435761) >> 13) as u8
}

fn pattern(off: u64, len: usize) -> Vec<u8> {
    (0..len as u64).map(|i| byte(off + i)).collect()
}

/// The bug the tail fixes: 64 KiB appends made one extent per 256 KiB
/// cluster and failed at ~40 MiB ("слишком фрагментирован").
#[test]
fn a_file_appended_in_small_steps_grows_past_the_extent_limit() {
    let mut v = volume(32768); // 128 MiB
    let oid = v.create("/f", &[]).unwrap();
    let step = 64 * 1024;
    let total = 64u64 << 20;
    let mut off = 0;
    while off < total {
        v.write(oid, off, &pattern(off, step)).unwrap();
        off += step as u64;
    }
    assert_eq!(v.stat(oid).unwrap().size, total);
    let dev = v.into_device();
    let mut v = Volume::mount(dev).unwrap();
    let extents = v.extents_of(oid).unwrap().len();
    // 64 MiB in groups of 14 clusters (3.5 MiB): 19 extents, not 256.
    assert!(extents <= 20, "{extents} extents");
    for at in [0u64, 4095, 3 << 20, total - 100] {
        assert_eq!(v.read_to_vec(oid, at, 100).unwrap(), pattern(at, 100), "at {at}");
    }
    let dev = v.into_device();
    assert!(fsck_level2(dev.inner).healthy());
}

#[test]
fn appends_write_each_block_about_once() {
    let mut v = volume(16384);
    let oid = v.create("/f", &[]).unwrap();
    let before = v.dev.writes;
    let total = 16u64 << 20;
    let mut off = 0;
    while off < total {
        v.write(oid, off, &pattern(off, 4096)).unwrap();
        off += 4096;
    }
    v.commit().unwrap();
    let written = v.dev.writes - before;
    let data_blocks = total / 4096;
    // Data once, plus group headers and a handful of transactions; before
    // the tail every 4 KiB append was a transaction that rewrote the
    // last cluster and the object table (~100x the data).
    assert!(written < data_blocks * 2, "{written} blocks written for {data_blocks} data blocks");
}

#[test]
fn the_tail_is_visible_to_stat_and_read_before_it_reaches_the_disk() {
    let mut v = volume(8192);
    let oid = v.create("/f", &[]).unwrap();
    v.write(oid, 0, &pattern(0, 300_000)).unwrap();
    v.write(oid, 300_000, &pattern(300_000, 5000)).unwrap();
    let st = v.stat(oid).unwrap();
    assert_eq!(st.size, 305_000);
    assert_eq!(st.pending, 2, "each append is a visible change");
    // A read straddling the disk part and the tail.
    v.settle(oid).unwrap();
    v.write(oid, 305_000, &pattern(305_000, 1000)).unwrap();
    assert_eq!(v.read_to_vec(oid, 304_000, 2000).unwrap(), pattern(304_000, 2000));
    assert!(v.read_to_vec(oid, 305_500, 1000).is_err(), "past the end is Range");
}

#[test]
fn writes_of_any_kind_wait_together() {
    let mut v = volume(8192);
    let oid = v.create("/f", &[]).unwrap();
    v.write(oid, 0, &pattern(0, 100_000)).unwrap();
    v.write(oid, 10, b"XYZ").unwrap();
    let mut want = pattern(0, 100_000);
    want[10..13].copy_from_slice(b"XYZ");
    assert_eq!(v.read_to_vec(oid, 0, 100_000).unwrap(), want);
    assert_eq!(v.stat(oid).unwrap().pending, 2, "nothing went to the disk");
    // A write past the end leaves a hole: that one goes at once.
    v.write(oid, 200_000, b"end").unwrap();
    assert_eq!((v.stat(oid).unwrap().size, v.stat(oid).unwrap().pending), (200_003, 0));
    assert!(v.read_to_vec(oid, 150_000, 100).unwrap().iter().all(|&b| b == 0));
}

#[test]
fn remove_drops_the_tail_and_a_batch_group_settles_it_first() {
    let mut v = volume(8192);
    let a = v.create("/a", &[]).unwrap();
    v.write(a, 0, &pattern(0, 50_000)).unwrap();
    v.remove("/a").unwrap();
    assert_eq!(v.read_to_vec(a, 0, 1).is_err(), true, "gone with its tail");

    let b = v.create("/b", &[]).unwrap();
    v.write(b, 0, &pattern(0, 50_000)).unwrap();
    v.group_begin().unwrap();
    v.write(b, 50_000, &pattern(50_000, 10)).unwrap();
    v.group_abort();
    // The aborted group took only its own write; the tail before it is on disk.
    let dev = v.into_device();
    let mut v = Volume::mount(dev).unwrap();
    assert_eq!(v.stat(b).unwrap().size, 50_000);
    assert_eq!(v.read_to_vec(b, 0, 50_000).unwrap(), pattern(0, 50_000));
}

#[test]
fn many_open_tails_stay_within_the_budget() {
    let mut v = volume(32768);
    let oids: Vec<u64> = (0..12).map(|i| v.create(&format!("/f{i}"), &[]).unwrap()).collect();
    // 12 files x 2 MiB, interleaved: more than the 16 MiB budget.
    let step = 64 * 1024;
    for k in 0..32u64 {
        for &oid in &oids {
            v.write(oid, k * step as u64, &pattern(oid * 1000 + k * step as u64, step)).unwrap();
        }
    }
    let dev = v.into_device();
    let mut v = Volume::mount(dev).unwrap();
    for &oid in &oids {
        assert_eq!(v.stat(oid).unwrap().size, 32 * step as u64);
        let at = 31 * step as u64 + 7;
        assert_eq!(v.read_to_vec(oid, at, 64).unwrap(), pattern(oid * 1000 + at, 64));
    }
}

/// Что владелец тома видит о несброшенных правках: число меняется с каждой,
/// барьер их снимает, внутри группы спрашивать рано.
#[test]
fn the_owner_sees_what_is_not_on_the_medium() {
    let mut v = volume(4096);
    assert_eq!(v.unsynced(), None);
    let oid = v.create("/f", b"").unwrap();
    let created = v.unsynced().expect("создание");
    v.sync().unwrap();
    assert_eq!(v.unsynced(), None);
    v.write(oid, 0, b"tail").unwrap();
    let tail = v.unsynced().expect("хвост");
    v.write(oid, 4, b"tail").unwrap();
    assert!(created < tail && v.unsynced() > Some(tail));
    v.group_begin().unwrap();
    v.create("/g", b"").unwrap();
    assert_eq!(v.unsynced(), None);
    v.group_commit().unwrap();
    assert!(v.unsynced().is_some());
    v.commit().unwrap();
    assert_eq!(v.unsynced(), None);
}

/// Одну страницу переписывают без конца: места это не прибавляет, но и
/// ждёт она не бесконечно — а версия меняется с каждой записью.
#[test]
fn a_page_rewritten_forever_does_not_wait_forever() {
    let mut v = volume(4096);
    let oid = v.create("/f", &pattern(0, 3 * 4096)).unwrap();
    let mut seen = v.stat(oid).unwrap();
    let mut flushed = 0;
    for i in 0..2 * WRITES_MAX + 5 {
        v.write(oid, 4096, &[i as u8; 16]).unwrap();
        let now = v.stat(oid).unwrap();
        assert!(now.pending < WRITES_MAX);
        assert!((now.gen, now.pending) > (seen.gen, seen.pending), "запись {i}: версия прежняя");
        flushed += u32::from(now.gen != seen.gen);
        seen = now;
    }
    assert_eq!((flushed, seen.pending), (2, 5));
}

/// Срок фиксации считается и для того, что ещё только в памяти: без
/// барьеров запись доходит до носителя со следующей после срока операцией.
#[test]
fn what_waits_too_long_goes_to_the_medium() {
    let mut v = volume(8192);
    let second = 1_000_000_000;
    v.set_time(100 * second);
    let a = v.create("/a", b"").unwrap();
    let b = v.create("/b", b"").unwrap();
    v.sync().unwrap();
    let on_medium = |v: &Volume<Counting>| {
        let mut copy = Volume::mount(v.dev.inner.clone()).unwrap();
        (copy.stat(a).unwrap().size, copy.stat(b).unwrap().size)
    };
    v.write(a, 0, &[1; 5000]).unwrap();
    v.set_time(101 * second);
    v.write(b, 0, &[2; 6000]).unwrap();
    assert_eq!((v.stat(a).unwrap().pending, on_medium(&v)), (1, (0, 0)));
    v.set_time(110 * second);
    v.write(b, 6000, &[2; 1000]).unwrap();
    assert_eq!(on_medium(&v), (5000, 7000));
    assert_eq!(v.unordered, 0);
}

/// Место под то, что ждёт, обещано: другие файлы его не займут.
#[test]
fn what_waits_has_its_room() {
    let mut v = volume(1536);
    let oid = v.create("/log", b"").unwrap();
    v.write(oid, 0, &pattern(0, 60_000)).unwrap();
    for size in [400_000, 40_000, 4000, 0] {
        for i in 0.. {
            match v.create(&format!("/fill-{size}-{i}"), &vec![1; size]) {
                Ok(_) => {}
                Err(HlfsError::NoSpace) => break,
                Err(e) => panic!("{e}"),
            }
        }
    }
    v.settle(oid).unwrap();
    v.sync().unwrap();
    assert_eq!(v.unordered, 0);
    let mut v = Volume::mount(v.into_device()).unwrap();
    assert_eq!(v.read_to_vec(oid, 0, 60_000).unwrap(), pattern(0, 60_000));
    assert!(fsck_level2(v.into_device().inner).healthy());
}

/// Файлов ждёт сразу много, у каждой AG свои деревья:
/// барьер забирает всех одной транзакцией.
#[test]
fn hundreds_of_files_wait_at_once() {
    let mut dev = MemDevice::new(20_000);
    mkfs(&mut dev, &MkfsOpts { vol_blocks: 20_000, journal_len_blocks: 600, ag_size_blocks: 1024, cluster_cap: 0, uuid: [7; 16], time_ns: 1, embed: vec![] }).unwrap();
    let mut v = Volume::mount(dev).unwrap();
    v.set_tended(true);
    let oids: Vec<u64> = (0..600).map(|i| v.create(&format!("/{i}"), &pattern(i, 5 * 4096)).unwrap()).collect();
    let mut most = 0;
    for round in 0..4u64 {
        for (i, &oid) in oids.iter().enumerate() {
            let page = (i as u64 + round) % 5;
            v.write(oid, page * 4096, &[round as u8 + 100; 4096]).unwrap();
            if i % 40 == 39 {
                most = most.max(oids.iter().filter(|&&o| v.stat(o).unwrap().pending > 0).count());
            }
        }
        v.sync().unwrap();
        assert_eq!(v.unordered, 0);
    }
    assert!(most >= 8, "{most} files waited at once");
    let mut v = Volume::mount(v.into_device()).unwrap();
    for (i, &oid) in oids.iter().enumerate() {
        let mut want = pattern(i as u64, 5 * 4096);
        for round in 0..4 {
            let page = (i + round) % 5;
            want[page * 4096..(page + 1) * 4096].fill(round as u8 + 100);
        }
        assert!(v.read_to_vec(oid, 0, 5 * 4096).unwrap() == want, "file {i}");
    }
    println!("{most} files waited at once");
    assert!(fsck_level2(v.into_device()).healthy());
}

/// Случайные записи любого размера и с любого места, усечения, удаления и
/// переименования — против модели в памяти, на томах, где места то вдоволь,
/// то нет. Принятое не пропадает: `ENOSPC` получает та операция, которой не
/// хватило, а барьер — никогда.
#[test]
fn what_was_accepted_is_kept_whatever_the_room() {
    // HLFS_SEEDS=from..to — длинный прогон; без него — и те зёрна, на
    // которых что-то ломалось.
    let long = std::env::var("HLFS_SEEDS").ok();
    let long = long.and_then(|v| v.split_once("..").map(|(a, b)| (a.parse().unwrap(), b.parse().unwrap())));
    let seeds: Vec<u64> = long.map_or_else(|| (1..17).chain([1190, 1670]).collect(), |(a, b)| (a..b).collect());
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                while let Some(&seed) = seeds.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                    model(seed, false);
                    model(seed, true);
                }
            });
        }
    });
}

fn whole(v: &mut Volume<MemDevice>, oid: u64) -> Vec<u8> {
    let size = v.stat(oid).unwrap().size;
    v.read_to_vec(oid, 0, size).unwrap()
}

/// Файл: байты и прежние состояния документа по номерам, с временем, когда
/// каждое кончилось. У удалённого — ещё и когда удалили.
struct Doc {
    oid: u64,
    bytes: Vec<u8>,
    old: std::collections::BTreeMap<u32, (u64, Vec<u8>)>,
    gone: u64,
}

impl Doc {
    fn check(&self, v: &mut Volume<MemDevice>, when: &str) {
        let oid = self.oid;
        assert!(whole(v, oid) == self.bytes, "{when}: other bytes in {oid}");
        assert!(v.versions(oid).unwrap().iter().map(|v| v.no).eq(self.old.keys().copied()), "{when}: versions of {oid}");
        for (&no, (_, bytes)) in &self.old {
            let mut got = vec![0; v.stat_version(oid, no).unwrap().size as usize];
            v.read_version(oid, no, 0, &mut got).unwrap();
            assert!(got == *bytes, "{when}: version {no} of {oid}");
        }
    }
}

/// Прежние состояния, которые том отдал сам, когда понадобилось место: старее
/// любого оставшегося. Удалённый файл уходит последним из своих состояний.
fn give_way(v: &mut Volume<MemDevice>, files: &mut [Option<Doc>], trash: &mut Vec<Doc>, when: &str) -> u64 {
    let (mut went, mut last, mut oldest) = (0, 0, u64::MAX);
    let binned = v.trash(None).unwrap();
    trash.retain(|doc| {
        let left = binned.iter().any(|g| g.oid == doc.oid);
        if left {
            oldest = oldest.min(doc.gone);
        } else {
            went += 1 + doc.old.len() as u64;
            last = last.max(doc.gone);
        }
        left
    });
    for doc in files.iter_mut().flatten().chain(trash) {
        let left: Vec<u32> = v.versions(doc.oid).unwrap().iter().map(|v| v.no).collect();
        doc.old.retain(|no, (time, _)| {
            let left = left.contains(no);
            if left {
                oldest = oldest.min(*time);
            } else {
                went += 1;
                last = last.max(*time);
            }
            left
        });
    }
    assert!(last <= oldest, "{when}: a state of {last} went before one of {oldest}");
    went
}

/// `versioned`: прежние состояния файлов и удалённые файлы остаются, пока на
/// них есть место.
fn model(seed: u64, versioned: bool) {
    let mut rng = Rng(seed * 0x9E37_79B9 | 1);
    let blocks = [1400, 2200, 4000, 9000][seed as usize % 4];
    let mut dev = MemDevice::new(blocks);
    let opts = MkfsOpts {
        vol_blocks: blocks,
        journal_len_blocks: [0, 64, 0, 300][(seed / 4) as usize % 4],
        ag_size_blocks: if seed % 3 == 0 { 1024 } else { 0 },
        cluster_cap: if seed % 2 == 0 { 16384 } else { 0 },
        uuid: [7; 16],
        time_ns: 1,
        embed: vec![],
    };
    mkfs(&mut dev, &opts).unwrap();
    let mut v = Volume::mount(dev).unwrap();
    if seed % 5 < 3 {
        v.map_limits = MapLimits { head: 4, leaf: 4 + seed as usize % 9, inner: 4, ..Default::default() };
    }
    v.set_tended(seed % 2 == 1);
    // Почти всё занято, и свободное — вразброс.
    let ballast: Vec<u64> = (0..).map_while(|i| v.create(&format!("/ballast{i}"), &vec![9; 9 * 4096]).ok()).collect();
    for i in (0..ballast.len()).step_by(3 + seed as usize % 5) {
        v.remove(&format!("/ballast{i}")).unwrap();
    }
    let mut files: Vec<Option<Doc>> = (0..6).map(|_| None).collect();
    let mut trash: Vec<Doc> = Vec::new();
    let (mut kept, mut joined, mut binned, mut evicted) = (0, 0, 0, 0);
    let (mut full, mut clock) = (0, 1);
    for step in 0..3000u64 {
        // Состояния одного мгновения — тоже по порядку.
        clock += if versioned && rng.one_in(2) { 0 } else { rng.below(40) * 1_000_000 };
        v.set_time(clock);
        if versioned {
            evicted += give_way(&mut v, &mut files, &mut trash, &format!("seed {seed}, {step}"));
        }
        let i = rng.below(files.len() as u64) as usize;
        if files[i].is_none() && !trash.is_empty() && rng.one_in(3) {
            let doc = trash.swap_remove(rng.below(trash.len() as u64) as usize);
            match v.restore(1, doc.oid, Some((1, i.to_string().as_bytes()))) {
                Ok(()) => files[i] = Some(doc),
                Err(HlfsError::NoSpace) => trash.push(doc),
                Err(e) => panic!("seed {seed}, {step}: restore {e}"),
            }
        }
        let Some(Doc { oid, bytes, .. }) = &mut files[i] else {
            match v.create(&format!("/{i}"), &vec![i as u8; rng.below(6000) as usize]) {
                Ok(oid) => {
                    files[i] = Some(Doc { oid, bytes: whole(&mut v, oid), old: Default::default(), gone: 0 });
                    // Не нашлось места на историю — файл без версий.
                    let on = if versioned { v.set_history(oid, Some(true)) } else { Ok(()) };
                    assert!(matches!(on, Ok(()) | Err(HlfsError::NoSpace)), "seed {seed}, {step}: {on:?}");
                }
                Err(HlfsError::NoSpace) => full += 1,
                Err(e) => panic!("seed {seed}, {step}: create {e}"),
            }
            continue;
        };
        let (oid, size) = (*oid, bytes.len() as u64);
        let what = rng.below(100);
        let before = (versioned && what < 85).then(|| (v.versions(oid).unwrap().last().map_or(0, |v| v.no), bytes.clone()));
        let refused = full;
        match what {
            // Куски файла: страница, меньше неё, много страниц.
            0..=79 => {
                let len = match rng.below(8) {
                    0 => 1 + rng.below(300_000),
                    1..=2 => 1 + rng.below(9000),
                    3..=4 => 1 + rng.below(100),
                    _ => 4096,
                } as usize;
                let off = match rng.below(10) {
                    0..=2 => size,
                    3 => size + rng.below(50_000),
                    _ if len == 4096 => rng.below(size / 4096 + 1) * 4096,
                    _ => rng.below(size + 1),
                } as usize;
                let data: Vec<u8> = (0..len).map(|n| (step as usize + n / 512) as u8).collect();
                match v.write(oid, off as u64, &data) {
                    Ok(()) => {
                        bytes.resize(bytes.len().max(off + len), 0);
                        bytes[off..off + len].copy_from_slice(&data);
                    }
                    Err(HlfsError::NoSpace) => {
                        // Большая запись могла лечь частью, с начала.
                        full += 1;
                        let now = whole(&mut v, oid);
                        assert!(now.len() >= bytes.len());
                        bytes.resize(now.len(), 0);
                        let differs = |a: &[u8], b: &[u8]| a.iter().zip(b).position(|(a, b)| a != b);
                        if let Some(at) = differs(&now, bytes) {
                            assert!((off..off + len).contains(&at), "seed {seed}, {step}: byte {at} of {off}+{len}");
                        }
                        *bytes = now;
                    }
                    Err(e) => panic!("seed {seed}, {step}: write {e}"),
                }
            }
            80..=84 => {
                let to = rng.below(size * 5 / 4 + 1);
                match v.truncate(oid, to) {
                    Ok(()) => bytes.resize(to as usize, 0),
                    Err(HlfsError::NoSpace) => *bytes = whole(&mut v, oid),
                    Err(e) => panic!("seed {seed}, {step}: truncate {e}"),
                }
            }
            85..=86 => {
                v.remove(&format!("/{i}")).unwrap_or_else(|e| panic!("seed {seed}, {step}: remove {e}"));
                let doc = files[i].take().unwrap();
                if v.trash(Some(1)).is_ok_and(|gone| gone.iter().any(|g| g.oid == oid)) {
                    binned += 1;
                    trash.push(Doc { gone: clock, ..doc });
                }
            }
            87..=88 => {
                let to = rng.below(files.len() as u64) as usize;
                let next = files[to].as_ref().map(|over| v.stat(over.oid).unwrap().ver_cur + 1);
                let own = v.stat(oid).unwrap().ver_cur;
                match v.rename_in(1, i.to_string().as_bytes(), 1, to.to_string().as_bytes()) {
                    Ok(_) if to != i => {
                        let mut doc = files[i].take().unwrap();
                        // Старый продолжен, лежит в корзине или его нет.
                        if let (Some(over), Some(no)) = (files[to].take(), next) {
                            if v.stat(oid).unwrap().ver_cur > own {
                                joined += 1;
                                let since = std::mem::replace(&mut doc.old, over.old);
                                doc.old.insert(no, (clock, over.bytes));
                                doc.old.extend(since.into_iter().map(|(n, state)| (no + n, state)));
                            } else if v.trash(Some(1)).is_ok_and(|gone| gone.iter().any(|g| g.oid == over.oid)) {
                                binned += 1;
                                trash.push(Doc { gone: clock, ..over });
                            }
                        }
                        files[to] = Some(doc);
                    }
                    Ok(_) => {}
                    Err(HlfsError::NoSpace) => full += 1,
                    Err(e) => panic!("seed {seed}, {step}: rename {e}"),
                }
            }
            89 => v.settle(oid).unwrap_or_else(|e| panic!("seed {seed}, {step}: settle {e}")),
            90..=91 => v.sync().unwrap_or_else(|e| panic!("seed {seed}, {step}: sync {e}")),
            92 => v.commit().unwrap_or_else(|e| panic!("seed {seed}, {step}: commit {e}")),
            _ => {
                let off = rng.below(size + 1);
                let len = rng.below((size - off).min(40_000) + 1);
                let got = v.read_to_vec(oid, off, len).unwrap();
                assert!(got == bytes[off as usize..(off + len) as usize], "seed {seed}, {step}: read {off}+{len}");
                assert_eq!(v.stat(oid).unwrap().size, size, "seed {seed}, {step}");
            }
        }
        let Some((last, before)) = before else { continue };
        if let Some(new) = v.versions(oid).unwrap().last().filter(|v| v.no > last) {
            files[i].as_mut().unwrap().old.insert(new.no, (new.time, before));
            kept += 1;
        }
        evicted += give_way(&mut v, &mut files, &mut trash, &format!("seed {seed}, {step}"));
        if rng.one_in(3) {
            v.release(oid);
        }
        // Место кончилось — уходит корзина и прежние состояния, чьи попало.
        for _ in 0..if full > refused { 4 } else { u64::from(rng.one_in(12)) } {
            if !trash.is_empty() && rng.one_in(2) {
                let doc = trash.swap_remove(rng.below(trash.len() as u64) as usize);
                v.purge(1, doc.oid).unwrap_or_else(|e| panic!("seed {seed}, {step}: purge {}: {e}", doc.oid));
                continue;
            }
            let i = rng.below(files.len() as u64) as usize;
            let Some(doc) = files[i].as_mut().filter(|doc| !doc.old.is_empty()) else { continue };
            let no = *doc.old.keys().nth(rng.below(doc.old.len() as u64) as usize).unwrap();
            match v.drop_version(doc.oid, no) {
                Ok(()) => drop(doc.old.remove(&no)),
                Err(HlfsError::Inval(_)) if doc.old.range(..no).next().is_some() => {}
                Err(e) => panic!("seed {seed}, {step}: drop {};{no}: {e}", doc.oid),
            }
        }
        assert!(v.promise_holds(), "seed {seed}, {step}");
    }
    let same = |v: &mut Volume<MemDevice>, when: &str| {
        files.iter().flatten().chain(&trash).for_each(|doc| doc.check(v, &format!("seed {seed}, {when}")));
        assert_eq!(v.trash(None).unwrap().len(), trash.len(), "seed {seed}, {when}");
    };
    same(&mut v, "at the end");
    let unordered = v.unordered;
    let mut v = Volume::mount(v.into_device()).unwrap();
    same(&mut v, "after a mount");
    let rep = fsck_level2(v.into_device());
    assert!(rep.healthy(), "seed {seed}: {}", rep.summary());
    println!("seed {seed}: {blocks} blocks, no room {full} times, unordered {unordered}, kept {kept}, joined {joined}, in the trash {binned}, evicted {evicted}");
    assert!(!versioned || kept > 0 && joined + binned > 0);
    assert_eq!(unordered, 0, "seed {seed}: committed before what waited");
}
