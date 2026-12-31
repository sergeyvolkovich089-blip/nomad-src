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
        let entry = crate::format::cluster::GroupEntry { logical_off: 10_000, len: 5000, lba: 0, prev_ver: 0, flags: 0 };
        let mut buf = [0u8; BLK];
        crate::format::cluster::Group::build(&mut buf, oid, gen, lba + 1, &[entry], 0, 0)?;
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
    vol.map_limits = crate::extents::MapLimits { head: 8, leaf: 16, inner: 8, ..Default::default() };
    let oid = vol.create("/f", &alloc::vec![1; 1200 * BLK]).unwrap();
    for page in (0..1200).step_by(2) {
        vol.write(oid, page * BLK as u64, &[2; BLK]).unwrap();
    }
    let shape = |vol: &mut Volume<Weak>| {
        vol.settle(oid).unwrap();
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
    vol.map_limits = crate::extents::MapLimits { head: 4, leaf: 8, inner: 8, ..Default::default() };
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
    dev.inner.flip_bit(nodes.last().unwrap().0 as usize * BLK + 100, 1);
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
    // Здесь и ниже — ещё и лист, где стоял бы каталог форков.
    budget(&mut vol, 9, "переименование", &mut |v| assert!(v.rename_in(dir, b"file9", dir, b"renamed").is_ok()));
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

/// Том, где свободное — пары блоков: файл из одинаковых страниц на нём
/// лежит вразброс.
fn scattered() -> (Volume<Weak>, u64) {
    let mut vol = blank();
    let small: Vec<_> = (0..).map_while(|i| vol.create(&format!("/{i}"), &[1; BLK]).ok().map(|_| i)).collect();
    for i in small.iter().step_by(2) {
        vol.remove(&format!("/{i}")).unwrap();
    }
    vol.commit().unwrap();
    let oid = vol.create("/f", &[]).unwrap();
    vol.write(oid, 0, &alloc::vec![7; 40 * BLK]).unwrap();
    vol.commit().unwrap();
    (vol, oid)
}

/// Группа вразброс (§4.4): и запись заголовка, и экстент называют один и
/// тот же блок. Страницы здесь одинаковые, CRC подмены не видит.
#[test]
fn a_page_of_a_scattered_group_is_where_both_say() {
    use crate::format::cluster::{Group, GRPE_LEN, GRP_ENTRIES_OFF};
    use crate::format::extent::Place;
    let (mut vol, oid) = scattered();
    let places: Vec<(u64, u64, u16)> = vol.extents_of(oid).unwrap().iter().filter_map(|e| match e.place {
        Place::Group { lba, at, first, .. } => Some((lba, at, first)),
        Place::Hole => None,
    }).collect();
    assert!(places.len() >= 8 && places.iter().all(|p| p.0 == places[0].0), "{places:?}");
    assert!(places.windows(2).all(|w| w[0].1 + u64::from(w[1].2 - w[0].2) < w[1].1));
    assert_eq!(vol.read_to_vec(oid, 0, 40 * BLK as u64).unwrap(), alloc::vec![7; 40 * BLK]);
    assert_eq!(vol.verify_file(oid).unwrap().pages_ok, 40);
    let whole = vol.into_device().inner;
    assert!(fsck_level2(whole.clone()).healthy());
    let refused = |dev: MemDevice, what: &str| {
        let report = fsck_level2(dev.clone());
        assert!(!report.healthy(), "{what}: fsck молчит");
        let mut vol = Volume::mount(Weak { inner: dev, fail_in: None }).unwrap();
        let r = vol.read_to_vec(oid, 0, 40 * BLK as u64);
        assert!(matches!(r, Err(HlfsError::Corrupt(_))), "{what}: прочлось");
    };

    // Заголовок называет чужой блок.
    let mut dev = whole.clone();
    let mut buf = [0u8; BLK];
    dev.read_block(places[0].0, &mut buf).unwrap();
    let at = GRP_ENTRIES_OFF + 3 * GRPE_LEN + 12;
    let says = u64::from_le_bytes(buf[at..at + 8].try_into().unwrap());
    assert_eq!(says, places[3].1, "поле адреса — здесь");
    buf[at..at + 8].copy_from_slice(&places[5].1.to_le_bytes());
    Group::seal(&mut buf);
    dev.write_block(places[0].0, &buf, false).unwrap();
    refused(dev, "заголовок");

    // Чужой блок называет экстент.
    let mut vol = Volume::mount(Weak { inner: whole, fail_in: None }).unwrap();
    vol.mutate(|v| {
        let mut head = v.head_for_write(oid)?;
        let Place::Group { at: other, .. } = head.extents[5].place else { panic!() };
        let Place::Group { at, .. } = &mut head.extents[3].place else { panic!() };
        *at = other;
        let gen = head.gen + 1;
        v.save_content(&mut head, gen)
    })
    .unwrap();
    vol.commit().unwrap();
    refused(vol.into_device().inner, "экстент");
}

/// Карта испортилась, пока запись ждала: её байт не будет, и об этом один
/// раз узнаёт тот, кто просит их сохранить; после закрытия файла — ближайший
/// барьер. Остальные файлы ни при чём.
#[test]
fn a_map_damaged_while_a_write_waits_is_told_once() {
    for (closed, by_barrier, asked) in [(false, false, false), (false, true, false), (true, true, false), (false, false, true)] {
        let mut vol = blank();
        vol.map_limits = crate::extents::MapLimits { head: 4, leaf: 8, inner: 8, ..Default::default() };
        let oid = vol.create("/f", &alloc::vec![1; 200 * BLK]).unwrap();
        for page in (0..200).step_by(2) {
            vol.write(oid, page * BLK as u64, &[2; BLK]).unwrap();
        }
        let good = vol.create("/good", &[3; 3 * BLK]).unwrap();
        vol.commit().unwrap();
        let mut vol = Volume::mount(vol.into_device()).unwrap();
        vol.write(oid, 100 * BLK as u64, &[4; BLK]).unwrap();
        vol.write(good, 0, &[5; BLK]).unwrap();
        let nodes = {
            let hr = vol.head_of(oid).unwrap();
            vol.extents_in(&hr.map(), 100, 101).unwrap().nodes
        };
        assert_eq!(vol.pending.len(), 2);
        vol.dev.inner.flip_bit(nodes.last().unwrap().0 as usize * BLK + 100, 1);
        if closed {
            vol.release(oid);
        }
        if asked {
            // Ошибка сразу досталась операции над этим файлом: пропажа не
            // отложена, но байты пропали так же.
            assert!(vol.keep_as(oid, b"").is_err());
            assert_eq!((vol.losses, vol.dropped), (0, 1));
            assert_eq!(vol.read_to_vec(oid, 0, 10).unwrap(), [2; 10]);
            continue;
        }
        // Чужая операция, которой понадобилось место, проходит.
        vol.settle_all().unwrap();
        assert_eq!((vol.pending_bytes, vol.owed), (0, Default::default()));
        vol.settle(good).unwrap();
        if !by_barrier {
            // Барьер других записей о пропавшем молчит.
            vol.barrier().unwrap();
            vol.told(Some(good)).unwrap();
            assert!(matches!(vol.settle(oid), Err(HlfsError::Corrupt(_))));
            vol.settle(oid).unwrap();
        } else {
            assert!(matches!(vol.sync(), Err(HlfsError::Corrupt(_))));
        }
        vol.sync().unwrap();
        assert_eq!((vol.losses, vol.dropped), (1, 1));
        vol.create("/next", b"next").unwrap();
        vol.commit().unwrap();
        let mut vol = Volume::mount(vol.into_device()).unwrap();
        assert_eq!(vol.read_to_vec(good, 0, BLK as u64).unwrap(), [5; BLK]);
        assert_eq!(vol.read_to_vec(oid, 0, 10).unwrap(), [2; 10]);
        assert!(vol.resolve_path("/next").is_ok());
    }
}

/// Том, каким его оставил бы обрыв сейчас.
fn after_a_cut(vol: &Volume<Weak>) -> Volume<Weak> {
    Volume::mount(Weak { inner: vol.dev.inner.clone(), fail_in: None }).unwrap()
}

/// Мелкая запись с `fsync` — в кольце: данных на местах ещё нет, а время и
/// версия файла после обрыва те же, что видела программа.
#[test]
fn a_small_write_is_safe_in_the_ring() {
    let mut vol = blank();
    vol.set_time(100);
    let oid = vol.create("/f", &alloc::vec![1; 40 * BLK]).unwrap();
    vol.commit().unwrap();
    let old = vol.extents_of(oid).unwrap();
    for (time, off) in [(200, 5 * BLK as u64 + 7), (300, 9 * BLK as u64), (400, 5 * BLK as u64 + 50)] {
        vol.set_time(time);
        vol.write(oid, off, &[time as u8; 60]).unwrap();
        vol.sync().unwrap();
    }
    vol.set_time(900);
    vol.sync().unwrap();
    assert_eq!((vol.extents_of(oid).unwrap(), vol.waiting_in_ring()), (old, (1, 2 * BLK)));
    let (seen, bytes) = (vol.stat(oid).unwrap(), vol.read_to_vec(oid, 0, 40 * BLK as u64).unwrap());
    assert_eq!((seen.mtime, seen.pending), (400, 3));
    let mut back = after_a_cut(&vol);
    let now = back.stat(oid).unwrap();
    assert_eq!((now.gen, now.pending, now.mtime, now.size), (seen.gen, 3, 400, seen.size));
    assert_eq!(back.read_to_vec(oid, 0, 40 * BLK as u64).unwrap(), bytes);
    assert_eq!((back.waiting_in_ring(), back.unsynced()), ((1, 2 * BLK), None));
    // На место ложатся со своим временем; `rename` ставит своё.
    back.set_time(1000);
    back.settle(oid).unwrap();
    assert_eq!((back.stat(oid).unwrap().mtime, back.waiting_in_ring()), (400, (0, 0)));
    vol.rename_in(OID_ROOT, b"f", OID_ROOT, b"g").unwrap();
    assert_eq!(vol.stat(oid).unwrap().mtime, 900);
    vol.sync().unwrap();
    assert_eq!(after_a_cut(&vol).stat(oid).unwrap().mtime, 900);
}

/// Файл дописывают с `fsync`: группа ушла на место, а остаток за последней
/// границей кластера ждёт дальше — и снова нужен в кольце.
#[test]
fn an_appended_tail_is_logged_again_after_its_group() {
    let mut dev = MemDevice::new(16384);
    let opts = MkfsOpts {
        vol_blocks: 16384, journal_len_blocks: 0, ag_size_blocks: 0, cluster_cap: 16384, uuid: [9; 16], time_ns: 1, embed: Vec::new(),
    };
    mkfs(&mut dev, &opts).unwrap();
    let mut vol = Volume::mount(Weak { inner: dev, fail_in: None }).unwrap();
    let oid = vol.create("/log", b"").unwrap();
    let byte = |i: usize| (i / 97) as u8 ^ (i >> 13) as u8;
    let (mut len, mut kept) = (0, 0);
    while len < 3 << 20 {
        let gen = vol.stat(oid).unwrap().gen;
        let more: Vec<u8> = (len..len + 9001).map(byte).collect();
        vol.write(oid, len as u64, &more).unwrap();
        len += more.len();
        let group = vol.stat(oid).unwrap().gen != gen;
        vol.sync().unwrap();
        if group || len % 7 == 0 {
            let mut back = after_a_cut(&vol);
            assert_eq!(back.stat(oid).unwrap().size, len as u64);
            assert!(back.read_to_vec(oid, 0, len as u64).unwrap().iter().enumerate().all(|(i, &b)| b == byte(i)), "{len}");
            kept += usize::from(group && back.waiting_in_ring().1 > 0);
        }
    }
    assert!(kept >= 2, "остаток ждал {kept} раз");
}

/// Носитель, который не ответил на одно чтение.
struct Once(MemDevice, u32);

impl BlockDevice for Once {
    fn nblocks(&self) -> u64 {
        self.0.nblocks()
    }
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        self.1 = self.1.wrapping_sub(1);
        if self.1 == u32::MAX {
            return Err(HlfsError::Io("чтение отказало".into()));
        }
        self.0.read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; BLK], fua: bool) -> HlfsResult<()> {
        self.0.write_block(lba, buf, fua)
    }
    fn flush(&mut self) -> HlfsResult<()> {
        self.0.flush()
    }
}

/// Страница, край которой нужен записи из кольца, испортилась: этих байт
/// уже не прочесть, остальные на месте, о потере скажут один раз. Прежние
/// байты кольца не ложатся поверх того, что записали потом.
#[test]
fn what_the_ring_cannot_lay_is_told_and_does_not_return() {
    let page = BLK as u64;
    let start = || {
        let mut vol = blank();
        let oid = vol.create("/f", &alloc::vec![1; 40 * BLK]).unwrap();
        vol.commit().unwrap();
        let crate::format::extent::Place::Group { at, .. } = vol.extents_of(oid).unwrap()[0].place else { panic!() };
        // Конец страницы 4 и вся 5-я — одним куском; 9-я — отдельно.
        vol.write(oid, 5 * page - 100, &[2; 100 + BLK]).unwrap();
        vol.write(oid, 9 * page, &[3; BLK]).unwrap();
        vol.sync().unwrap();
        (vol, oid, at)
    };
    let (mut vol, oid, at) = start();
    // Носитель, который не отвечает, — не порча: тома нет, байты целы.
    let whole = vol.dev.inner.clone();
    let reads = (0..).find(|&n| Volume::mount(Weak { inner: whole.clone(), fail_in: Some(n) }).is_ok()).unwrap();
    assert!(reads > 5);
    // И когда он не ответил один раз: последнее чтение — край страницы 4.
    let mut refused = 0;
    for n in 0..reads {
        match Volume::mount(Once(whole.clone(), n)) {
            Ok(vol) => assert_eq!((vol.losses, vol.waiting_in_ring()), (0, (1, 3 * BLK)), "чтение {n}"),
            Err(_) => refused += 1,
        }
    }
    assert!(refused > 0 && Volume::mount(Once(whole, reads - 1)).is_err());
    // Страница, поверх которой ждёт целая новая, никому не нужна.
    vol.dev.inner.flip_bit((at as usize + 9) * BLK, 1);
    let rep = fsck_level2(vol.dev.inner.clone());
    assert!(rep.healthy(), "{}", rep.summary());
    vol.dev.inner.flip_bit((at as usize + 4) * BLK, 1);
    assert!(!fsck_level2(vol.dev.inner.clone()).healthy());
    let mut back = after_a_cut(&vol);
    assert_eq!((back.losses, back.unsynced()), (1, None));
    assert_eq!(back.read_to_vec(oid, 5 * page, 10).unwrap(), [2; 10]);
    assert_eq!(back.read_to_vec(oid, 9 * page, 10).unwrap(), [3; 10]);
    assert!(back.read_to_vec(oid, 4 * page, 10).is_err());
    // Новое — поверх, тоже через кольцо, и ещё раз обрыв.
    back.write(oid, 5 * page, &[7; BLK]).unwrap();
    assert!(matches!(back.sync(), Err(HlfsError::Corrupt(_))));
    back.sync().unwrap();
    let mut again = after_a_cut(&back);
    assert_eq!(again.read_to_vec(oid, 5 * page, 10).unwrap(), [7; 10]);
    // Всё, что было в файле, забыто вместе с ним усечённым.
    assert!(again.truncate(oid, 0).is_err(), "о потере — тому, кто пришёл первым");
    again.truncate(oid, 0).unwrap();
    again.truncate(oid, 40 * page).unwrap();
    again.sync().unwrap();
    let mut last = after_a_cut(&again);
    assert_eq!((last.losses, last.waiting_in_ring()), (0, (0, 0)));
    assert!(last.read_to_vec(oid, 0, 40 * page).unwrap().iter().all(|&b| b == 0));
    last.commit().unwrap();
    assert!(fsck_level2(last.into_device().inner).healthy());

    // Наложить нечего совсем: файл не ждёт, но кольцо о нём помнит.
    let (mut vol, oid, _) = start();
    vol.commit().unwrap();
    let crate::format::extent::Place::Group { at, .. } = vol.extents_of(oid).unwrap()[0].place else { panic!() };
    vol.write(oid, 10, &[8; 20]).unwrap();
    vol.sync().unwrap();
    vol.dev.inner.flip_bit(at as usize * BLK, 1);
    let mut back = after_a_cut(&vol);
    assert_eq!((back.losses, back.waiting_in_ring(), back.unsynced()), (1, (1, 0), None));
    let mut copy = after_a_cut(&vol);
    copy.commit().unwrap();
    assert_eq!((copy.waiting_in_ring(), after_a_cut(&copy).losses), ((0, 0), 0));
    back.set_tended(true);
    assert!(back.truncate(oid, 0).is_err());
    back.truncate(oid, 0).unwrap();
    back.write(oid, 0, &[5; 6]).unwrap();
    back.sync().unwrap();
    let mut last = after_a_cut(&back);
    assert_eq!((last.losses, last.stat(oid).unwrap().size, last.read_to_vec(oid, 0, 6).unwrap()), (0, 6, alloc::vec![5; 6]));
    last.commit().unwrap();
    assert!(fsck_level2(last.into_device().inner).healthy());
}

/// Мелкие файлы, записанные с `fsync` и закрытые, ждут вместе, но не без
/// счёта; временный так и не попадает на место.
#[test]
fn closed_files_wait_together() {
    let mut vol = blank();
    vol.set_tended(true);
    let mut files = Vec::new();
    let (mut most, mut together) = (0, 0);
    for i in 0..1500u64 {
        let oid = vol.create(&format!("/{i}"), b"").unwrap();
        vol.write(oid, 0, &alloc::vec![i as u8; 700]).unwrap();
        if i % 100 == 7 {
            // Без `fsync` закрытие отправляет его, как и раньше.
            vol.release(oid);
            assert!(!vol.pending.contains_key(&oid));
        }
        vol.sync().unwrap();
        let waited = vol.waiting_in_ring().0;
        vol.release(oid);
        most = most.max(waited);
        together += usize::from(waited > 1 && vol.waiting_in_ring().0 == 0);
        files.push((oid, i));
    }
    assert!(most == 256 && together >= 4, "{most} файлов, вместе ушли {together} раз");
    let mut back = after_a_cut(&vol);
    assert_eq!((back.waiting_in_ring(), back.losses), (vol.waiting_in_ring(), 0));
    for &(oid, i) in &files {
        assert_eq!(back.read_to_vec(oid, 0, 700).unwrap(), [i as u8; 700]);
    }
    back.commit().unwrap();
    assert!(fsck_level2(back.into_device().inner).healthy());

    vol.commit().unwrap();
    let free = vol.df().free_blocks;
    for i in 0..50u8 {
        let oid = vol.create("/tmp", b"").unwrap();
        vol.write(oid, 0, &alloc::vec![i; 9 * BLK]).unwrap();
        vol.sync().unwrap();
        vol.release(oid);
        vol.remove("/tmp").unwrap();
    }
    assert_eq!(vol.waiting_in_ring(), (0, 0));
    vol.commit().unwrap();
    assert_eq!(vol.df().free_blocks, free);
    assert!(fsck_level2(vol.into_device().inner).healthy());
    assert_eq!(files.len(), 1500);
}

/// Сброс, которому носитель отказал в чтении, ничего не теряет: ни байт в
/// кольце, ни тех, которых там ещё нет. И кольцо с такими байтами не отдают.
#[test]
fn a_refused_flush_keeps_what_is_in_the_ring_and_what_is_not() {
    let mut vol = blank();
    vol.map_limits = crate::extents::MapLimits { head: 4, leaf: 8, inner: 8, ..Default::default() };
    let oid = vol.create("/f", &alloc::vec![1; 200 * BLK]).unwrap();
    for page in (0..200).step_by(2) {
        vol.write(oid, page * BLK as u64, &[2; BLK]).unwrap();
    }
    vol.commit().unwrap();
    let mut vol = Volume::mount(vol.into_device()).unwrap();
    vol.write(oid, 100 * BLK as u64, &[4; BLK]).unwrap();
    vol.sync().unwrap();
    vol.write(oid, 101 * BLK as u64, &[5; BLK]).unwrap();
    let owed = vol.owed;
    vol.dev.fail_in = Some(0);
    assert!(matches!(vol.settle_all(), Err(HlfsError::Io(_))));
    vol.dev.fail_in = None;
    assert_eq!((vol.waiting_in_ring(), vol.owed, vol.unordered), ((1, 2 * BLK), owed, 0));
    assert_eq!(after_a_cut(&vol).read_to_vec(oid, 100 * BLK as u64, 10).unwrap(), [4; 10]);
    assert!(matches!(vol.checkpoint(SB_DIRTY), Err(HlfsError::NoSpace)));
    assert!(!vol.poisoned && vol.unordered == 1);
    vol.sync().unwrap();
    assert_eq!(vol.waiting_in_ring(), (1, 2 * BLK));
    let mut back = after_a_cut(&vol);
    assert_eq!(back.read_to_vec(oid, 100 * BLK as u64, 10).unwrap(), [4; 10]);
    assert_eq!(back.read_to_vec(oid, 101 * BLK as u64, 10).unwrap(), [5; 10]);
    // А порча карты — потеря: о ней сказано, и в кольце тех байт больше нет,
    // даже если карта снова читается.
    let hr = back.head_of(oid).unwrap();
    let node = back.extents_in(&hr.map(), 100, 101).unwrap().nodes.last().unwrap().0 as usize;
    back.dev.inner.flip_bit(node * BLK + 100, 1);
    assert!(matches!(back.settle(oid), Err(HlfsError::Corrupt(_))));
    back.dev.inner.flip_bit(node * BLK + 100, 1);
    back.write(oid, 100 * BLK as u64, &[6; BLK]).unwrap();
    back.settle(oid).unwrap();
    back.sync().unwrap();
    let mut back = after_a_cut(&back);
    assert_eq!(back.read_to_vec(oid, 100 * BLK as u64, 10).unwrap(), [6; 10]);
    assert_eq!(back.read_to_vec(oid, 101 * BLK as u64, 10).unwrap(), [1; 10]);
    back.commit().unwrap();
    assert!(fsck_level2(back.into_device().inner).healthy());
}

/// Удалённый файл не возвращается вместе с байтами, которые от него остались
/// в кольце; место они не держат.
#[test]
fn bytes_of_a_removed_file_go_with_it() {
    for (replaced, more) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut vol = blank();
        let oid = vol.create("/f", &alloc::vec![1; 10 * BLK]).unwrap();
        let other = vol.create("/g", b"other").unwrap();
        vol.commit().unwrap();
        vol.write(oid, 100, &[2; 100]).unwrap();
        vol.sync().unwrap();
        // Удаление фиксирует само себя раньше, чем о файле забудут.
        vol.set_time(1);
        if more {
            vol.write(oid, 300, &[2; 100]).unwrap();
        }
        vol.create("/old", b"").unwrap();
        vol.set_time(10 * COMMIT_DEADLINE_NS);
        if replaced {
            vol.rename_in(OID_ROOT, b"g", OID_ROOT, b"f").unwrap();
        } else {
            vol.remove("/f").unwrap();
        }
        assert_eq!((vol.waiting_in_ring(), vol.owed), ((0, 0), Default::default()));
        for _ in 0..2 {
            let mut back = after_a_cut(&vol);
            assert_eq!((back.waiting_in_ring(), back.losses, back.unsynced()), ((0, 0), 0, None));
            assert!(back.stat(oid).is_err());
            assert_eq!(back.read_to_vec(other, 0, 5).unwrap(), b"other");
            assert!(fsck_level2(back.dev.inner.clone()).healthy());
            vol.sync().unwrap();
        }
        vol.commit().unwrap();
        assert!(fsck_level2(vol.into_device().inner).healthy());
    }
}

/// Блок кольца, который начинался бы с магии заголовка, программа записать
/// не может, как ни сдвигай байты.
#[test]
fn a_program_cannot_forge_a_header_in_the_ring() {
    let mut logged = 0;
    for shift in 0..4 {
        let mut vol = blank();
        let oid = vol.create("/f", &alloc::vec![1; 40 * BLK]).unwrap();
        vol.commit().unwrap();
        let txn = vol.log.info().txn_next;
        let forged: Vec<u8> = MAGIC_HLJT.to_le_bytes().into_iter().cycle().skip(shift).take(12 * BLK).collect();
        vol.write(oid, 3 * BLK as u64, &forged).unwrap();
        vol.sync().unwrap();
        logged += usize::from(vol.waiting_in_ring().0 > 0);
        let info = vol.log.info();
        let (from, n) = (info.tail, info.used_blocks);
        let mut buf = [0; BLK];
        let heads = (from..from + n).filter(|&lba| {
            vol.dev.inner.read_block(lba, &mut buf).unwrap();
            buf.starts_with(&MAGIC_HLJT.to_le_bytes())
        });
        assert_eq!(heads.count() as u64, info.txn_next - txn, "сдвиг {shift}");
        assert_eq!(after_a_cut(&vol).read_to_vec(oid, 3 * BLK as u64, forged.len() as u64).unwrap(), forged);
    }
    assert_eq!(logged, 3, "прямо на место уходит только похожее");
}

/// Срок фиксации считают от первой записи, которой в кольце ещё нет, а не от
/// тех, что давно в нём ждут.
#[test]
fn what_is_in_the_ring_has_no_deadline() {
    let mut vol = blank();
    let step = COMMIT_DEADLINE_NS / 4;
    vol.set_time(step);
    let oid = vol.create("/f", &alloc::vec![1; 40 * BLK]).unwrap();
    vol.write(oid, 0, &[2; 10]).unwrap();
    vol.sync().unwrap();
    for n in 0..9u64 {
        let txn = vol.log.info().txn_next;
        // Та же страница: места под неё уже не просят.
        for k in 1..=5 {
            vol.set_time((20 * (n + 1) + k) * step);
            vol.write(oid, 10 * k, &[3; 10]).unwrap();
            let sent = vol.log.info().txn_next - txn;
            assert_eq!(sent, u64::from(k == 5), "круг {n}, четверть {k}");
        }
        assert_eq!(vol.unsynced(), None);
        if n % 3 == 2 {
            // Ушло на место в открытую транзакцию — и её срок с этого часа.
            vol.settle(oid).unwrap();
            assert_eq!(vol.log.info().txn_next, txn + 1);
            vol.sync().unwrap();
            vol.write(oid, 0, &[2; 10]).unwrap();
            vol.sync().unwrap();
        }
    }
}

/// Зёрна до `n` и `odd` — те, на которых что-то ломалось;
/// `HLFS_SEEDS=from..to` — длинный прогон.
fn seeds(n: u64, odd: &'static [u64]) -> impl Iterator<Item = u64> {
    let long = std::env::var("HLFS_SEEDS").ok();
    let long = long.and_then(|v| v.split_once("..").map(|(a, b)| a.parse().unwrap()..b.parse().unwrap()));
    let odd = if long.is_some() { &[] } else { odd };
    long.unwrap_or(1..n + 1).chain(odd.iter().copied())
}

/// Обещанного ждущему хватает на каждом шаге, пока оно ложится: образов,
/// записей журнала и свободных блоков после каждого файла занято и обещано
/// вместе не больше, чем до него. На этом стоит порядок фиксаций (НФТ-3).
#[test]
fn a_flush_takes_no_more_than_was_promised() {
    for versioned in [false, true] {
        let lanes: Vec<[f64; 4]> = std::thread::scope(|scope| {
            let lane = |lane| move || promised(seeds(60, &[812]).filter(move |seed| seed % 6 == lane), versioned);
            let lanes: Vec<_> = (0..6u64).map(|n| scope.spawn(lane(n))).collect();
            lanes.into_iter().map(|lane| lane.join().unwrap()).collect()
        });
        let nearest: [f64; 4] = core::array::from_fn(|i| lanes.iter().map(|l| l[i]).fold(0.0, f64::max));
        std::println!("версии: {versioned}; ушло от обещанного, самое большее: {nearest:.2?}");
        assert!(nearest.iter().all(|&n| n > 0.3), "обещано с большим запасом: {nearest:.2?}");
    }
}

fn promised(seeds: impl Iterator<Item = u64>, versioned: bool) -> [f64; 4] {
    let mut nearest = [0f64; 4];
    for seed in seeds {
        let mut dev = MemDevice::new(16384);
        let opts = MkfsOpts {
            vol_blocks: 16384, journal_len_blocks: 4096, ag_size_blocks: [0, 1024, 3000][seed as usize % 3],
            cluster_cap: [0, 16384][seed as usize % 2], uuid: [9; 16], time_ns: 1, embed: Vec::new(),
        };
        mkfs(&mut dev, &opts).unwrap();
        let mut vol = Volume::mount(Weak { inner: dev, fail_in: None }).unwrap();
        vol.set_tended(true);
        if seed % 5 > 0 {
            let leaf = 4 + seed as usize % 30;
            vol.map_limits = crate::extents::MapLimits { head: 4 + seed as usize % (leaf - 3), leaf, inner: 4, ..Default::default() };
        }
        if versioned && seed % 7 > 0 {
            vol.map_limits.dead = 1 + seed as usize % 6;
        }
        let mut x = seed * 0x9E37_79B9 | 1;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 11) % n
        };
        // На половине томов свободное — в крошках.
        if seed % 4 < 2 {
            let small: Vec<_> = (0..).map_while(|i| vol.create(&format!("/s{i}"), &alloc::vec![1; BLK * (1 + i % 3)]).ok().map(|_| i)).collect();
            for i in small.iter().filter(|_| rnd(3) > 0) {
                vol.remove(&format!("/s{i}")).unwrap();
            }
            vol.commit().unwrap();
        }
        let oids: Vec<u64> = (0..8).map(|i| vol.create(&format!("/{i}"), &alloc::vec![i as u8; rnd(500_000) as usize]).unwrap()).collect();
        if versioned {
            oids.iter().for_each(|&oid| vol.set_history(oid, Some(true)).unwrap());
        }
        for round in 0..25 {
            // Закрытый файл следующая запись сохранит.
            oids.iter().filter(|_| versioned && rnd(3) == 0).for_each(|&oid| vol.release(oid));
            for _ in 0..1 + rnd(60) {
                let oid = oids[rnd(8) as usize];
                let size = vol.stat(oid).unwrap().size;
                let off = if rnd(5) == 0 { size } else { rnd(size + 1) / BLK as u64 * BLK as u64 };
                // Самая большая — целая группа: остаток за ней ждёт дальше.
                let len = [100, BLK as u64, 5 * BLK as u64, 40 * BLK as u64, 400 * BLK as u64][rnd(41) as usize / 10];
                let r = vol.write(oid, off, &alloc::vec![round; 1 + rnd(len) as usize]);
                assert!(matches!(r, Ok(()) | Err(HlfsError::NoSpace)), "{r:?}");
            }
            // Половина ждёт с байтами в кольце: сброс скажет ему об этом.
            if rnd(2) == 0 {
                vol.sync().unwrap();
            }
            let left = |vol: &Volume<Weak>| {
                let (open, [images, trees, records]) = (&vol.log.open, vol.coming());
                let known = open.records();
                let blocks = vol.owed.blocks(&vol.map_limits) as i64 - vol.alloc.data_blocks() as i64;
                [(open.blocks.len() + images + trees) as i64, trees as i64, (known + records) as i64, blocks]
            };
            let waits: Vec<u64> = vol.pending.keys().copied().collect();
            let first = left(&vol)[1];
            vol.settling = true;
            for oid in waits {
                let (before, promised, used) = (left(&vol), vol.owed, vol.log.used());
                vol.flush_noted(oid).unwrap();
                let after = left(&vol);
                // Checkpoint посреди сброса: сам по себе нарушение.
                assert!(vol.log.used() >= used && vol.unordered == 0, "seed {seed}, {round}");
                let limits = &vol.map_limits;
                let sizes = |o: &crate::pending::Owed| [o.images(limits), 0, o.records(limits), o.blocks(limits) as usize];
                let had: Vec<usize> = sizes(&promised).iter().zip(sizes(&vol.owed)).map(|(a, b)| a - b).collect();
                for (i, what) in ["образов", "образов деревьев", "записей", "блоков"].into_iter().enumerate() {
                    // Деревья отдельно — с округлением, по образу на AG: его
                    // покрывает запас самого файла.
                    let slack = if i == 1 { vol.alloc.ags.len() as i64 } else { 0 };
                    assert!(after[i] <= before[i] + slack, "seed {seed}, {round}: {what} {} вместо {}, обещано {promised:?}", after[i], before[i]);
                    // Какая доля обещанного ушла; у деревьев — от всей границы.
                    let had = if i == 1 { before[1] } else { had[i] as i64 };
                    nearest[i] = nearest[i].max(1.0 - (before[i] - after[i]) as f64 / had.max(1) as f64);
                }
            }
            vol.settling = false;
            // И за весь сброс округление не накопилось.
            let (last, ags) = (left(&vol)[1], vol.alloc.ags.len() as i64);
            assert!(last <= first + ags, "seed {seed}, {round}: образов деревьев {last} вместо {first}");
            if rnd(3) == 0 {
                vol.commit().unwrap();
            }
        }
        vol.commit().unwrap();
        assert!(fsck_level2(vol.into_device().inner).healthy(), "seed {seed}");
    }
    nearest
}

/// Обещанное ждущим не достаётся другим: на томе, где тесно и блокам, и
/// журналу, после любой операции его хватает. Освобождение тоже занимает
/// место — в деревьях AG и в кольце.
#[test]
fn no_operation_takes_what_was_promised() {
    let waited: usize = std::thread::scope(|scope| {
        let lanes: Vec<_> = (0..6u64).map(|lane| scope.spawn(move || seeds(48, &[140, 160, 416]).filter(|seed| seed % 6 == lane).map(kept).sum::<usize>())).collect();
        lanes.into_iter().map(|lane| lane.join().unwrap()).sum()
    });
    std::println!("операций, при которых что-то ждало: {waited}");
    assert!(waited > 10_000, "{waited}");
}

fn kept(seed: u64) -> usize {
    let blocks = 2000 + 500 * (seed % 5);
    let mut dev = MemDevice::new(blocks);
    let opts = MkfsOpts {
        vol_blocks: blocks, journal_len_blocks: [64, 130, 300][seed as usize % 3], ag_size_blocks: if seed % 4 == 0 { 1024 } else { 0 },
        cluster_cap: 0, uuid: [9; 16], time_ns: 1, embed: Vec::new(),
    };
    mkfs(&mut dev, &opts).unwrap();
    let mut vol = Volume::mount(Weak { inner: dev, fail_in: None }).unwrap();
    vol.set_tended(true);
    let mut x = seed * 0x9E37_79B9 | 1;
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 11) % n
    };
    let (mut names, mut next, mut waited) = (Vec::new(), 0, 0);
    // Полон почти доверху, потом — прореженный.
    while let Ok(oid) = vol.create(&format!("/{next}"), &alloc::vec![1; rnd(9) as usize * BLK + 5]) {
        names.push((next, oid));
        next += 1;
    }
    for _ in 0..3000 {
        let i = rnd(names.len() as u64) as usize;
        let (name, oid) = names[i];
        let size = vol.stat(oid).unwrap().size;
        let what = rnd(20);
        let r = match what {
            0..=2 if names.len() > 30 => vol.remove(&format!("/{name}")).map(|()| {
                names.swap_remove(i);
            }),
            3..=4 => vol.create(&format!("/{next}"), &alloc::vec![2; rnd(12) as usize * BLK + 5]).map(|oid| {
                names.push((next, oid));
                next += 1;
            }),
            5..=6 => vol.truncate(oid, rnd(size + 1)),
            // На половине томов `fsync` — дело обычное: много ждёт в кольце.
            7 if seed % 2 == 0 || rnd(10) == 0 => vol.sync(),
            _ => vol.write(oid, rnd(size / BLK as u64 + 1) * BLK as u64 % (size + 1), &alloc::vec![3; 1 + rnd(3 * BLK as u64) as usize]),
        };
        assert!(matches!(r, Ok(()) | Err(HlfsError::NoSpace)), "seed {seed}: {r:?}");
        promise_holds(&mut vol).unwrap_or_else(|e| panic!("seed {seed}, после {what}: {e}"));
        waited += usize::from(!vol.pending.is_empty());
        // И после обрыва: байты из кольца снова ждут, место обещано им же.
        if what == 7 && vol.unsynced().is_none() && rnd(15) == 0 {
            let mut copy = Volume::mount(Weak { inner: vol.dev.inner.clone(), fail_in: None }).unwrap();
            // Байт в памяти может быть меньше: переехавшие страницы целы и на
            // прежнем месте.
            assert_eq!(copy.waiting_in_ring().0, vol.waiting_in_ring().0, "seed {seed}");
            assert_eq!((copy.unsynced(), copy.losses), (None, 0));
            promise_holds(&mut copy).unwrap_or_else(|e| panic!("seed {seed}, после монтирования: {e}"));
            for &(_, oid) in &names {
                let (a, b) = (vol.stat(oid).unwrap(), copy.stat(oid).unwrap());
                assert_eq!((a.size, a.gen, a.pending, a.mtime), (b.size, b.gen, b.pending, b.mtime), "seed {seed}");
                assert_eq!(vol.read_to_vec(oid, 0, a.size).unwrap(), copy.read_to_vec(oid, 0, a.size).unwrap(), "seed {seed}");
            }
            copy.commit().unwrap();
            assert!(fsck_level2(copy.into_device().inner).healthy(), "seed {seed}");
        }
    }
    vol.commit().unwrap();
    assert!(fsck_level2(vol.into_device().inner).healthy(), "seed {seed}");
    waited
}

/// Обещанное ждущим не меньше того, что им нужно: блоки и кольцо, каким
/// его увидит сброс.
fn promise_holds(vol: &mut Volume<Weak>) -> Result<(), alloc::string::String> {
    vol.alloc.check_known();
    let (has, owed) = (vol.alloc.data_blocks(), vol.owed.blocks(&vol.map_limits));
    let outer = core::mem::replace(&mut vol.settling, true);
    let fits = vol.fits();
    vol.settling = outer;
    match has >= owed && fits && vol.unordered == 0 {
        true => Ok(()),
        false => Err(format!("блоков {has}, обещано {owed}, кольца {}", if fits { "хватает" } else { "мало" })),
    }
}

/// Сброс всего, что ждёт, помещается в обещанное.
fn settles_within_the_promise(vol: &mut Volume<Weak>, what: &str) {
    let need = |vol: &Volume<Weak>| vol.log.open.blocks.len() + vol.coming()[0] + vol.coming()[1];
    let promised = need(vol);
    assert!(!vol.pending.is_empty());
    vol.settle_all().unwrap();
    assert!(need(vol) <= promised, "{what}: образов {} вместо {promised}", need(vol));
}

/// Файл дорос внутри страницы, которая уже ждала: новых страниц нет, а место
/// под слияние мелких групп в его конце обещают, как и записи в один приём.
#[test]
fn growth_inside_a_waiting_page_is_promised_too() {
    let mut vol = blank();
    let oid = vol.create("/log", b"").unwrap();
    for page in 0..9 {
        vol.write(oid, page * BLK as u64, &[page as u8; BLK]).unwrap();
        vol.settle(oid).unwrap();
    }
    vol.write(oid, 9 * BLK as u64, &[9; 100]).unwrap();
    vol.commit().unwrap();
    assert!(vol.extents_of(oid).unwrap().len() > 5);
    let mut at_once = Volume::mount(Weak { inner: vol.dev.inner.clone(), fail_in: None }).unwrap();
    at_once.write(oid, 9 * BLK as u64, &[7; 200]).unwrap();
    vol.write(oid, 9 * BLK as u64, &[7; 50]).unwrap();
    vol.write(oid, 9 * BLK as u64 + 50, &[7; 150]).unwrap();
    let promised = |vol: &Volume<Weak>| (vol.owed.blocks(&vol.map_limits), vol.owed.images(&vol.map_limits), vol.owed.records(&vol.map_limits));
    assert_eq!(promised(&vol), promised(&at_once));
}

/// Том, заполненный файлами по странице, без тех, что `gone`: свободное —
/// крошки по всему тому.
fn crumbs(blocks: u64, ag: u64, gone: impl Fn(usize) -> bool) -> (Volume<Weak>, Vec<u64>) {
    let mut dev = MemDevice::new(blocks);
    let opts = MkfsOpts {
        vol_blocks: blocks, journal_len_blocks: 8192.min(blocks / 8), ag_size_blocks: ag, cluster_cap: 0, uuid: [9; 16], time_ns: 1,
        embed: Vec::new(),
    };
    mkfs(&mut dev, &opts).unwrap();
    let mut vol = Volume::mount(Weak { inner: dev, fail_in: None }).unwrap();
    vol.set_tended(true);
    // Запас деревьев отдаёт только checkpoint: заполнять — в несколько приёмов.
    let mut small = Vec::new();
    for _ in 0..4 {
        small.extend((small.len()..).map_while(|i| vol.create(&format!("/{i}"), &[1; BLK]).ok()));
        vol.commit().unwrap();
    }
    for i in (0..small.len()).filter(|&i| gone(i)) {
        vol.remove(&format!("/{i}")).unwrap();
    }
    vol.commit().unwrap();
    let left = small.into_iter().enumerate().filter(|(i, _)| !gone(*i)).map(|(_, oid)| oid).collect();
    (vol, left)
}

/// Деревья места в сотни узлов: граница образов здесь считается по
/// правкам, а не по узлам.
#[test]
fn a_page_on_shredded_space_needs_what_was_promised() {
    let (mut vol, files) = crumbs(65_536, 0, |i| i % 2 == 0);
    for (n, some) in files.chunks(10).take(40).enumerate() {
        vol.commit().unwrap();
        // Через раз — одни перезаписи: места надо мало, а освобождается
        // столько же.
        for &oid in some {
            vol.write(oid, 0, &[2; BLK]).unwrap();
            if n % 2 == 0 {
                vol.write(oid, BLK as u64, &[3; BLK]).unwrap();
            }
        }
        settles_within_the_promise(&mut vol, &format!("десяток {n}"));
    }
    vol.commit().unwrap();
    assert!(fsck_level2(vol.into_device().inner).healthy());
}

/// В каждой AG свободно понемногу: запись расходится по многим, и у каждой
/// — свои заголовок и деревья.
#[test]
fn a_write_over_many_ags_needs_what_was_promised() {
    let (mut vol, files) = crumbs(32_768, 1024, |i| i % 40 == 0);
    assert!(vol.alloc.ags.len() > 24);
    for (n, oid) in files.into_iter().take(6).enumerate() {
        vol.commit().unwrap();
        vol.write(oid, 0, &alloc::vec![2; 60 * BLK]).unwrap();
        settles_within_the_promise(&mut vol, &format!("файл {n}"));
    }
    vol.commit().unwrap();
    assert!(fsck_level2(vol.into_device().inner).healthy());
}

/// Checkpoint, которого требует кеш метаданных, тоже забирает ждущее.
#[test]
fn a_full_cache_takes_what_waits() {
    let mut dev = MemDevice::new(40_000);
    let opts = MkfsOpts {
        vol_blocks: 40_000, journal_len_blocks: 16_000, ag_size_blocks: 0, cluster_cap: 0, uuid: [9; 16], time_ns: 1, embed: Vec::new(),
    };
    mkfs(&mut dev, &opts).unwrap();
    let mut vol = Volume::mount(Weak { inner: dev, fail_in: None }).unwrap();
    vol.set_tended(true);
    let oid = vol.create("/f", &[1; 40 * BLK]).unwrap();
    let (mut most, mut emptied) = (0, 0);
    for i in 0..3000u64 {
        vol.write(oid, i % 40 * BLK as u64, &[i as u8; BLK]).unwrap();
        vol.create(&format!("/{i}"), &[]).unwrap();
        emptied += usize::from(vol.log.cache.len() < most);
        most = vol.log.cache.len();
    }
    assert!(emptied > 0, "кеш не переполнился");
    assert_eq!(vol.unordered, 0);
}

/// Обещано впритык, и файл из сотен кусков усекают: освобождённое до
/// checkpoint только занимает место в деревьях.
#[test]
fn many_freed_runs_do_not_take_what_was_promised() {
    let mut close = 0;
    for pages in (300..340u64).step_by(5) {
        let mut vol = blank();
        vol.set_tended(true);
        let cut = vol.create("/cut", &alloc::vec![1; 2 * pages as usize * BLK]).unwrap();
        for page in 0..pages {
            vol.write(cut, 2 * page * BLK as u64, &[2; BLK]).unwrap();
        }
        let file = vol.create("/f", &alloc::vec![3; 600 * BLK]).unwrap();
        for size in [900, 9, 1] {
            let mut n = 0;
            while vol.create(&format!("/fill{size}-{n}"), &alloc::vec![4; size * BLK]).is_ok() {
                n += 1;
            }
        }
        // Под ждущее — сотня-другая блоков.
        (0..20).for_each(|i| vol.remove(&format!("/fill9-{i}")).unwrap_or(()));
        vol.commit().unwrap();
        // Пока до обещанного не останется несколько блоков.
        for page in (0..600).step_by(2) {
            if vol.alloc.data_blocks().saturating_sub(vol.owed.blocks(&vol.map_limits)) < 8 {
                break;
            }
            vol.write(file, page * BLK as u64, &[5; BLK]).unwrap();
        }
        let left = vol.alloc.data_blocks() as i64 - vol.owed.blocks(&vol.map_limits) as i64;
        close += usize::from(!vol.pending.is_empty() && left < 8);
        vol.truncate(cut, pages / 8 * BLK as u64).unwrap();
        promise_holds(&mut vol).unwrap_or_else(|e| panic!("{pages}: {e}"));
        vol.commit().unwrap();
        assert!(fsck_level2(vol.into_device().inner).healthy());
    }
    assert!(close >= 6, "впритык только {close} раз");
}
