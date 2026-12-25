//! Кеши живого тома: после случайных операций ответы с кешами (головы,
//! карты каталогов) совпадают с моделью и с чтением мимо них. Стенд
//! обрывов питания этого не видит: он смотрит на том после монтирования,
//! когда кеши пусты.

use crate::block::{BlockDevice, MemDevice};
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::dir::Hld1Leaf;
use crate::fsck::fsck_level2;
use crate::mkfs::{mkfs, MkfsOpts};
use crate::volume::Volume;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;

/// Носитель, который может отказать в чтении.
struct Weak {
    inner: MemDevice,
    /// Отказать в чтении через столько блоков.
    fail_in: Option<u32>,
}

impl BlockDevice for Weak {
    fn nblocks(&self) -> u64 {
        self.inner.nblocks()
    }
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        if let Some(left) = &mut self.fail_in {
            if *left == 0 {
                return Err(HlfsError::Io("чтение отказало".into()));
            }
            *left -= 1;
        }
        self.inner.read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; BLK], fua: bool) -> HlfsResult<()> {
        self.inner.write_block(lba, buf, fua)
    }
    fn flush(&mut self) -> HlfsResult<()> {
        self.inner.flush()
    }
}

/// Что должно быть на томе: каталоги (имя → объект) и файлы.
#[derive(Clone, Default)]
struct Model {
    dirs: BTreeMap<u64, BTreeMap<Vec<u8>, u64>>,
    files: BTreeMap<u64, Vec<u8>>,
}

struct Run {
    vol: Volume<Weak>,
    now: Model,
    /// Состояние до открытой группы.
    before: Option<Model>,
    rnd: u64,
}

impl Run {
    fn new(seed: u64) -> Run {
        let mut dev = MemDevice::new(16384);
        // Файлы mkfs начинают с мини-голов: их рост — отдельный путь.
        let embed: Vec<_> = (0..12).map(|i| (format!("embedded{i}"), alloc::vec![i as u8; 5000 + i * 3000])).collect();
        let opts = MkfsOpts {
            vol_blocks: 16384, journal_len_blocks: 0, ag_size_blocks: 0, cluster_cap: 0, uuid: [9; 16], time_ns: 1,
            embed: embed.clone(),
        };
        mkfs(&mut dev, &opts).unwrap();
        let mut vol = Volume::mount(Weak { inner: dev, fail_in: None }).unwrap();
        let mut now = Model::default();
        for e in vol.readdir(OID_ROOT).unwrap() {
            if let Some((_, data)) = embed.iter().find(|(name, _)| name.as_bytes() == e.name) {
                now.files.insert(e.oid, data.clone());
            }
            now.dirs.entry(OID_ROOT).or_default().insert(e.name, e.oid);
        }
        assert_eq!(now.files.len(), 12);
        Run { vol, now, before: None, rnd: seed * 2 + 1 }
    }

    fn below(&mut self, n: usize) -> usize {
        self.rnd ^= self.rnd << 13;
        self.rnd ^= self.rnd >> 7;
        self.rnd ^= self.rnd << 17;
        (self.rnd >> 16) as usize % n
    }

    fn dir(&mut self) -> u64 {
        let at = self.below(self.now.dirs.len());
        *self.now.dirs.keys().nth(at).unwrap()
    }

    fn file(&mut self) -> Option<u64> {
        let n = self.now.files.len();
        let at = self.below(n.max(1));
        self.now.files.keys().nth(at).copied()
    }

    /// Имена длинные: лист вмещает записей двадцать, каталог быстро растёт
    /// в цепочку и возвращается в голову.
    fn name(&mut self) -> Vec<u8> {
        let n = self.below(150);
        format!("{n:0>180}").into_bytes()
    }

    fn data(&mut self) -> Vec<u8> {
        let len = [10, 3000, 9000, 40_000][self.below(4)] + self.below(500);
        let byte = self.below(256) as u8;
        (0..len).map(|i| byte.wrapping_add(i as u8)).collect()
    }

    /// Имя, которое в каталоге есть.
    fn taken(&mut self, dir: u64) -> Option<(Vec<u8>, u64)> {
        let names = &self.now.dirs[&dir];
        let n = names.len();
        let at = self.below(n.max(1));
        let (name, oid) = self.now.dirs[&dir].iter().nth(at)?;
        Some((name.clone(), *oid))
    }

    fn is_empty_dir_or_file(&self, oid: u64) -> bool {
        self.now.dirs.get(&oid).is_none_or(BTreeMap::is_empty) && oid > OID_INDEX
    }

    fn forget(&mut self, oid: u64) {
        self.now.dirs.remove(&oid);
        self.now.files.remove(&oid);
    }

    /// Одна операция над томом и моделью. Модель меняется, только если том
    /// ответил успехом.
    fn step(&mut self) -> HlfsResult<()> {
        let dir = self.dir();
        match self.below(100) {
            0..=34 => {
                let (name, data) = (self.name(), self.data());
                let is_dir = self.below(12) == 0 && self.now.dirs.len() < 8;
                if self.now.dirs[&dir].contains_key(&name) {
                    return Ok(());
                }
                let (kind, bytes): (_, &[u8]) = if is_dir { (KIND_DIR, &[]) } else { (KIND_FILE, &data) };
                let oid = self.vol.create_in(dir, &name, kind, bytes)?;
                self.now.dirs.get_mut(&dir).unwrap().insert(name, oid);
                if is_dir {
                    self.now.dirs.insert(oid, BTreeMap::new());
                } else {
                    self.now.files.insert(oid, data);
                }
            }
            35..=49 => {
                let Some((name, oid)) = self.taken(dir) else { return Ok(()) };
                if !self.is_empty_dir_or_file(oid) {
                    return Ok(());
                }
                assert_eq!(self.vol.remove_in(dir, &name)?, oid);
                self.now.dirs.get_mut(&dir).unwrap().remove(&name);
                self.forget(oid);
            }
            50..=69 => {
                let Some((from, oid)) = self.taken(dir) else { return Ok(()) };
                let to_dir = self.dir();
                // Каталоги — на месте: перенос внутрь себя том не проверяет.
                let to_dir = if self.now.dirs.contains_key(&oid) { dir } else { to_dir };
                let to = if self.below(3) == 0 { self.taken(to_dir).map(|t| t.0) } else { None };
                let to = match to {
                    Some(name) => name,
                    None => self.name(),
                };
                let old = self.now.dirs[&to_dir].get(&to).copied();
                if oid <= OID_INDEX || old.is_some_and(|old| !self.is_empty_dir_or_file(old)) {
                    return Ok(());
                }
                self.vol.rename_in(dir, &from, to_dir, &to)?;
                if old != Some(oid) {
                    old.into_iter().for_each(|old| self.forget(old));
                }
                self.now.dirs.get_mut(&dir).unwrap().remove(&from);
                self.now.dirs.get_mut(&to_dir).unwrap().insert(to, oid);
            }
            70..=89 => {
                let Some(oid) = self.file() else { return Ok(()) };
                let data = self.data();
                let len = self.now.files[&oid].len();
                let off = [len, len, 0, len / 2, len + 5000][self.below(5)];
                self.vol.write(oid, off as u64, &data)?;
                let file = self.now.files.get_mut(&oid).unwrap();
                file.resize(len.max(off + data.len()), 0);
                file[off..off + data.len()].copy_from_slice(&data);
            }
            90..=93 => {
                let Some(oid) = self.file() else { return Ok(()) };
                let len = self.below(20_000);
                self.vol.truncate(oid, len as u64)?;
                self.now.files.get_mut(&oid).unwrap().resize(len, 0);
            }
            94..=95 if self.before.is_none() => self.vol.sync()?,
            96 if self.before.is_none() => self.vol.commit()?,
            97..=99 if self.before.is_none() => {
                self.vol.group_begin()?;
                self.before = Some(self.now.clone());
            }
            97 | 98 => {
                self.vol.group_commit()?;
                self.before = None;
            }
            99 => {
                self.vol.group_abort();
                self.now = self.before.take().unwrap();
            }
            _ => {}
        }
        Ok(())
    }

    /// Том отвечает то же, что модель.
    fn check(&mut self, what: &str) {
        for (dir, names) in &self.now.dirs {
            let mut listed: Vec<_> = self.vol.readdir(*dir).unwrap().into_iter().map(|e| (e.name, e.oid)).collect();
            listed.sort();
            let want: Vec<_> = names.iter().map(|(n, oid)| (n.clone(), *oid)).collect();
            assert!(listed == want, "{what}: каталог {dir}");
            for n in 0..150 {
                let name = format!("{n:0>180}").into_bytes();
                let found = match self.vol.lookup(*dir, &name) {
                    Ok(oe) => Some(oe.oid),
                    Err(HlfsError::Noent) => None,
                    Err(e) => panic!("{what}: поиск в {dir}: {e}"),
                };
                assert_eq!(found, names.get(&name).copied(), "{what}: каталог {dir}, имя {n}");
            }
        }
        for (oid, data) in &self.now.files {
            assert_eq!(self.vol.stat(*oid).unwrap().size, data.len() as u64, "{what}: размер {oid}");
            assert!(self.vol.read_to_vec(*oid, 0, data.len() as u64).unwrap() == *data, "{what}: файл {oid}");
        }
    }

    /// С кешами и мимо них; кеши после проверки — те же, что до неё.
    fn check_both(&mut self, what: &str) {
        self.check(what);
        let heads = core::mem::take(&mut self.vol.heads);
        let dirs = core::mem::take(&mut self.vol.dirs);
        self.check(&format!("{what}, мимо кешей"));
        self.vol.heads = heads;
        self.vol.dirs = dirs;
    }
}

fn run(seed: u64, steps: usize) {
    let mut r = Run::new(seed);
    let (mut refused, mut undone) = (0, 0);
    for at in 0..steps {
        let what = format!("зерно {seed}, шаг {at}");
        if r.below(8) == 0 {
            // Отказ чтения посреди операции: она не случилась, группа тоже.
            r.vol.dev.fail_in = Some(r.below(6) as u32);
        }
        let grouped = r.vol.grouping();
        let result = r.step();
        let failed = r.vol.dev.fail_in.take() == Some(0);
        if let Err(e) = result {
            assert!(failed, "{what}: {e}");
            refused += 1;
            undone += 1;
            if !r.vol.grouping() {
                r.now = r.before.take().unwrap_or(core::mem::take(&mut r.now));
            }
        }
        // Сразу после отката, пока следующая операция не поправила карты.
        if at % 16 == 0 || undone > 0 || (grouped && !r.vol.grouping()) {
            r.check_both(&what);
            undone = 0;
        }
    }
    if r.vol.grouping() {
        r.vol.group_commit().unwrap();
    }
    r.check_both("в конце");
    assert!(refused > 0, "ни одно чтение не отказало");
    r.vol.commit().unwrap();
    let report = fsck_level2(r.vol.into_device().inner);
    assert!(report.issues.is_empty() && report.pages_bad == 0, "{:?}", report.issues);
}

fn blank() -> Volume<Weak> {
    let mut dev = MemDevice::new(16384);
    let opts = MkfsOpts {
        vol_blocks: 16384, journal_len_blocks: 0, ag_size_blocks: 0, cluster_cap: 0, uuid: [9; 16], time_ns: 1,
        embed: Vec::new(),
    };
    mkfs(&mut dev, &opts).unwrap();
    Volume::mount(Weak { inner: dev, fail_in: None }).unwrap()
}

/// Откат группы, в которой у листьев сменились первые записи: по карте от
/// неё эти записи искали бы в соседнем листе.
#[test]
fn an_aborted_group_leaves_no_map_behind() {
    let mut vol = blank();
    let dir = vol.create_in(OID_ROOT, b"dir", KIND_DIR, &[]).unwrap();
    let names: Vec<_> = (0..100).map(|n| format!("{n:0>180}").into_bytes()).collect();
    for name in &names {
        vol.create_in(dir, name, KIND_FILE, &[]).unwrap();
    }
    for name in &names {
        vol.group_begin().unwrap();
        vol.remove_in(dir, name).unwrap();
        vol.group_abort();
        assert!(vol.lookup(dir, name).is_ok());
    }
}

/// Короткий кластер в середине файла (§4.3): так его оставлял рост файла в
/// старом коде. Прочитать и удалить можно, править — нет.
#[test]
fn a_file_with_a_short_cluster_inside_is_read_and_removed() {
    use crate::format::extent::Place;
    let mut vol = blank();
    vol.commit().unwrap();
    let (free, cap) = (vol.df().free_blocks, u64::from(vol.sb.cluster_cap));
    let oid = vol.create("/f", &[1; 10_000]).unwrap();
    // Вторая группа называет байты сразу за первой, не кратные странице.
    let gen = vol.stat(oid).unwrap().gen;
    vol.mutate(|v| {
        let mut head = v.head_for_write(oid)?;
        let lba = v.take_run(head.self_lba, 3)?;
        let entry = crate::format::cluster::GroupEntry { logical_off: 10_000, len: 5000, prev_lba: 0, prev_ver: 0, flags: 0 };
        let mut buf = [0u8; BLK];
        crate::format::cluster::Group::build(&mut buf, oid, gen, lba + 1, &[entry], 0)?;
        for (i, len) in [(0, BLK), (1, 5000 - BLK)] {
            let mut page = [0u8; BLK];
            page[..len].fill(2);
            crate::format::cluster::Group::set_page_crc_in_buf(&mut buf, 1, i, crate::format::cluster::page_crc_of(&page, len));
            v.write_data(lba + 1 + i, &page)?;
        }
        crate::format::cluster::Group::seal(&mut buf);
        v.write_data(lba, &buf)?;
        let Place::Group { lba: first, .. } = head.extents[0].place else { panic!() };
        head.extents.clear();
        for (lba, len) in [(first, 10_000u32), (lba, 5000)] {
            let mut rec = [0u8; 24];
            crate::format::put_u64(&mut rec, 0, lba);
            crate::format::put_u32(&mut rec, 8, 1);
            crate::format::put_u32(&mut rec, 12, len);
            crate::format::put_u32(&mut rec, 16, EXT_GROUPED);
            head.crooked.push(crate::legacy::OldExtent::parse(&rec, cap as u32)?);
        }
        head.size = 15_000;
        let gen = head.gen + 1;
        v.save_content(&mut head, gen)
    })
    .unwrap();
    vol.commit().unwrap();
    let mut vol = Volume::mount(vol.into_device()).unwrap();
    let want = [alloc::vec![1u8; 10_000], alloc::vec![2; 5000]].concat();
    for (off, len) in [(0, 15_000), (9_990, 20), (10_000, 5000), (14_000, 1000), (4096, 4096)] {
        assert_eq!(vol.read_to_vec(oid, off, len).unwrap(), want[off as usize..][..len as usize], "{off}+{len}");
    }
    assert_eq!(vol.verify_file(oid).unwrap().pages_ok, 5);
    let report = fsck_level2(vol.dev.inner.clone());
    assert!(report.issues.len() == 1 && report.issues[0].contains("короткий кластер"), "{:?}", report.issues);
    assert!(matches!(vol.write(oid, 5, b"x"), Err(HlfsError::Corrupt(_))));
    assert!(matches!(vol.truncate(oid, 5000), Err(HlfsError::Corrupt(_))));
    vol.remove("/f").unwrap();
    vol.commit().unwrap();
    assert!(fsck_level2(vol.dev.inner.clone()).healthy());
    assert!(free - vol.df().free_blocks < 8);
}

/// Дерево карты сжимается вместе с файлом: узлов — по числу экстентов, а
/// короткая карта снова в голове.
#[test]
fn a_shrinking_map_gives_its_nodes_back() {
    let mut vol = blank();
    vol.map_limits = crate::extents::MapLimits { head: 8, leaf: 16, inner: 8 };
    let oid = vol.create("/f", &alloc::vec![1; 1200 * BLK]).unwrap();
    for page in (0..1200).step_by(2) {
        vol.write(oid, page * BLK as u64, &[2; BLK]).unwrap();
    }
    let shape = |vol: &mut Volume<Weak>| {
        let hr = vol.head_of(oid).unwrap();
        let map = hr.map();
        let found = vol.extents_in(&map, 0, map.pages).unwrap();
        (found.extents.len(), found.nodes.len())
    };
    assert_eq!(shape(&mut vol).0, 1200);
    // От каждого листа остаётся по паре экстентов: такие сливаются.
    for page in (0..1200).step_by(16) {
        vol.write(oid, page * BLK as u64, &alloc::vec![4; 15 * BLK]).unwrap();
    }
    let (extents, nodes) = shape(&mut vol);
    assert!(extents <= 150 && nodes <= 4 + extents / 3, "{extents} экстентов, {nodes} узлов");
    // Середина файла целиком — одним куском: листья под ней пустеют.
    vol.write(oid, 50 * BLK as u64, &alloc::vec![3; 1000 * BLK]).unwrap();
    let (extents, nodes) = shape(&mut vol);
    assert!(extents < 40 && nodes <= 4 + extents / 3, "{extents} экстентов, {nodes} узлов");
    vol.truncate(oid, 60 * BLK as u64).unwrap();
    let (extents, nodes) = shape(&mut vol);
    assert!(nodes <= 4 + extents / 3 && nodes > 0, "{extents} экстентов, {nodes} узлов");
    vol.truncate(oid, 4 * BLK as u64).unwrap();
    assert_eq!(shape(&mut vol), (1, 0));
    vol.commit().unwrap();
    assert!(fsck_level2(vol.dev.inner.clone()).healthy());
}

/// Узел карты не читается: файл всё равно удаляется, а его блоки не
/// достаются никому и видны `fsck`.
#[test]
fn a_file_with_a_damaged_map_is_removed_by_name() {
    let mut vol = blank();
    vol.map_limits = crate::extents::MapLimits { head: 4, leaf: 8, inner: 8 };
    let oid = vol.create("/f", &alloc::vec![1; 200 * BLK]).unwrap();
    for page in (0..200).step_by(2) {
        vol.write(oid, page * BLK as u64, &[2; BLK]).unwrap();
    }
    vol.commit().unwrap();
    let nodes = {
        let hr = vol.head_of(oid).unwrap();
        let map = hr.map();
        vol.extents_in(&map, 0, map.pages).unwrap().nodes
    };
    let mut dev = vol.into_device();
    dev.inner.flip_bit(*nodes.last().unwrap() as usize * BLK + 100, 1);
    let mut vol = Volume::mount(dev).unwrap();
    assert_eq!(vol.read_to_vec(oid, 0, 10).unwrap(), [2; 10]);
    assert!(vol.read_to_vec(oid, 199 * BLK as u64, 10).is_err());
    vol.remove("/f").unwrap();
    assert!(vol.resolve_path("/f").is_err() && vol.stat(oid).is_err());
    vol.create("/g", b"next").unwrap();
    vol.commit().unwrap();
    let report = fsck_level2(vol.dev.inner.clone());
    assert_eq!(report.dying, 1);
    assert!(!report.issues.is_empty());
    let mut vol = Volume::mount(vol.into_device()).unwrap();
    vol.create("/h", b"and next").unwrap();
    vol.commit().unwrap();
    assert!(vol.resolve_path("/g").is_ok());
}

/// Поиск и правка в большом каталоге читают листья своего имени, а не всю
/// цепочку.
#[test]
fn a_large_directory_costs_a_leaf_not_the_chain() {
    let mut vol = blank();
    let dir = vol.create_in(OID_ROOT, b"dir", KIND_DIR, &[]).unwrap();
    for n in 0..3000 {
        vol.create_in(dir, format!("file{n}").as_bytes(), KIND_FILE, &[]).unwrap();
    }
    vol.commit().unwrap();
    let mut vol = Volume::mount(vol.into_device()).unwrap();
    assert!(vol.lookup(dir, b"file7").is_ok());
    let budget = |vol: &mut Volume<Weak>, blocks: u32, what: &str, op: &mut dyn FnMut(&mut Volume<Weak>)| {
        vol.dev.fail_in = Some(blocks);
        op(vol);
        let left = vol.dev.fail_in.take().unwrap();
        assert!(left > 0, "{what}: прочитано не меньше {blocks} блоков");
    };
    budget(&mut vol, 3, "поиск", &mut |v| assert!(v.lookup(dir, b"file2999").is_ok()));
    budget(&mut vol, 3, "поиск отсутствующего", &mut |v| assert!(v.lookup(dir, b"nothing").is_err()));
    budget(&mut vol, 6, "отказ: имя занято", &mut |v| {
        assert!(v.create_in(dir, b"file5", KIND_FILE, &[]).is_err());
        assert!(v.remove_in(dir, b"nothing").is_err());
    });
    budget(&mut vol, 8, "создание", &mut |v| assert!(v.create_in(dir, b"new", KIND_FILE, &[]).is_ok()));
    budget(&mut vol, 8, "переименование", &mut |v| assert!(v.rename_in(dir, b"file9", dir, b"renamed").is_ok()));
    budget(&mut vol, 8, "удаление", &mut |v| assert!(v.remove_in(dir, b"file11").is_ok()));
}

/// Каталог, чьи листья стоят не по порядку хешей, карты не получает: его
/// ищут и правят обходом.
#[test]
fn a_directory_out_of_order_is_still_searched_whole() {
    let mut vol = blank();
    let dir = vol.create_in(OID_ROOT, b"dir", KIND_DIR, &[]).unwrap();
    let names: Vec<_> = (0..100).map(|n| format!("{n:0>180}").into_bytes()).collect();
    for name in &names {
        vol.create_in(dir, name, KIND_FILE, &[]).unwrap();
    }
    // Содержимое первого и последнего листа меняется местами.
    let map = vol.dirs.take(dir).unwrap();
    assert!(map.len() > 3);
    let (first, last) = (map[0].lba, map[map.len() - 1].lba);
    vol.mutate(|v| {
        let mut buf = [0u8; BLK];
        v.read_meta(first, &mut buf)?;
        let mut a = Hld1Leaf::parse(&buf, first)?;
        v.read_meta(last, &mut buf)?;
        let mut b = Hld1Leaf::parse(&buf, last)?;
        core::mem::swap(&mut a.entries, &mut b.entries);
        for leaf in [a, b] {
            let mut image = Box::new([0u8; BLK]);
            leaf.pack_into(&mut image);
            v.put_block(leaf.self_lba, image);
        }
        Ok(())
    })
    .unwrap();
    for (n, name) in names.iter().enumerate() {
        assert!(vol.lookup(dir, name).is_ok(), "{n}");
        assert!(vol.dirs.take(dir).is_none(), "карта неупорядоченного каталога");
    }
    for name in &names {
        vol.remove_in(dir, name).unwrap();
        assert_eq!(vol.lookup(dir, name).unwrap_err().to_string(), HlfsError::Noent.to_string());
    }
    assert_eq!(vol.dir_entry_count(dir).unwrap(), 0);
}

#[test]
fn caches_answer_what_the_medium_holds() {
    std::thread::scope(|s| {
        for seed in 1..=8 {
            s.spawn(move || run(seed, 600));
        }
    });
}
