//! История на полном томе (§4.6): кому и сколько места, что уходит первым.
//!
//! Модель помнит каждое состояние по времени, когда его сменило следующее.
//! Из истории может пропасть только самое старое, и только если место
//! понадобилось; `df` не обещает того, в чём потом откажут.
//!
//! `HLFS_AGING_SEEDS`, `HLFS_AGING_FIRST` — сколько прогонов.

mod common;

use common::{cut, Recorder, Rng};
use hlfs::block::{BlockDevice, MemDevice};
use hlfs::consts::*;
use hlfs::err::HlfsError;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

fn seeds(default: u64) -> std::ops::Range<u64> {
    let env = |name: &str, or: u64| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(or);
    let first = env("HLFS_AGING_FIRST", 1);
    first..first + env("HLFS_AGING_SEEDS", default)
}

/// Каждое зерно — своим потоком, по четыре сразу.
fn in_lanes(default: u64, each: impl Fn(u64) + Sync) {
    std::thread::scope(|scope| {
        for lane in 0..4 {
            let each = &each;
            scope.spawn(move || seeds(default).filter(|s| s % 4 == lane).for_each(each));
        }
    });
}

const HOUR: u64 = 3600 * 1_000_000_000;
const BLOCKS: u64 = 4096;

fn format(dev: &mut impl BlockDevice, blocks: u64) {
    let opts = MkfsOpts { vol_blocks: blocks, journal_len_blocks: 128, ag_size_blocks: 0, cluster_cap: 0, uuid: [5; 16], time_ns: 1, embed: vec![] };
    mkfs(dev, &opts).unwrap();
}

fn volume(blocks: u64) -> Volume<MemDevice> {
    let mut dev = MemDevice::new(blocks);
    format(&mut dev, blocks);
    let mut vol = Volume::mount(dev).unwrap();
    vol.set_time(1);
    vol
}

fn healthy<D: BlockDevice + Clone>(vol: &Volume<D>, when: &str) {
    let rep = fsck_level2(vol.dev.clone());
    assert!(rep.healthy(), "{when}: {}", rep.summary());
}

fn bytes_of<D: BlockDevice>(vol: &mut Volume<D>, oid: u64) -> Vec<u8> {
    let size = vol.stat(oid).unwrap().size;
    vol.read_to_vec(oid, 0, size).unwrap()
}

type States = BTreeMap<u64, u32>;
type Files = BTreeMap<String, u32>;

fn sum(bytes: &[u8]) -> u32 {
    hlfs::crc32c::crc32c(bytes) ^ bytes.len() as u32
}

/// Файлы и вся история: состояние — по времени, когда оно кончилось.
fn all<D: BlockDevice>(vol: &mut Volume<D>) -> (Files, States) {
    let (mut files, mut states) = (Files::new(), States::new());
    let mut oids = Vec::new();
    for e in vol.readdir(OID_ROOT).unwrap().into_iter().filter(|e| e.kind == KIND_FILE as u8 && e.oid > OID_INDEX) {
        files.insert(String::from_utf8(e.name).unwrap(), sum(&bytes_of(vol, e.oid)));
        oids.push(e.oid);
    }
    for gone in vol.trash(None).unwrap() {
        assert!(states.insert(gone.time, sum(&bytes_of(vol, gone.oid))).is_none());
        oids.push(gone.oid);
    }
    for oid in oids {
        for v in vol.versions(oid).unwrap() {
            let mut bytes = vec![0; v.size as usize];
            vol.read_version(oid, v.no, 0, &mut bytes).unwrap();
            assert!(states.insert(v.time, sum(&bytes)).is_none());
        }
    }
    (files, states)
}

/// Документ модели: его номер, есть ли закреплённое в нём и в его нынешнем
/// файле, сохранено ли уже то, что в нём сейчас.
#[derive(Clone, Copy, Default)]
struct Doc {
    no: u64,
    holds: bool,
    pinned: bool,
    still: bool,
}

/// Что ушло из `was` в `now` — самое старое из того, что вправе уйти.
fn oldest_went(was: &States, held: &BTreeSet<u64>, now: &States) -> Result<u64, String> {
    if let Some((time, _)) = now.iter().find(|&(time, sum)| was.get(time) != Some(sum)) {
        return Err(format!("the state of {time} is not what it was"));
    }
    let gone: Vec<u64> = was.keys().copied().filter(|time| !now.contains_key(time)).collect();
    if let Some(time) = gone.iter().find(|time| held.contains(time)) {
        return Err(format!("the pinned state of {time} is gone"));
    }
    match (gone.last(), now.keys().find(|time| !held.contains(time))) {
        (Some(last), Some(first)) if last > first => Err(format!("{last} is gone, and {first} is here")),
        _ => Ok(gone.len() as u64),
    }
}

struct Run<D: BlockDevice> {
    vol: Volume<D>,
    files: BTreeMap<String, Vec<u8>>,
    docs: BTreeMap<String, Doc>,
    states: States,
    /// Чьё состояние, и какие из них места не отдают; документы в корзине.
    of: BTreeMap<u64, u64>,
    held: BTreeSet<u64>,
    trash: BTreeMap<u64, u64>,
    clock: u64,
    rng: Rng,
    /// Созданий, в которых отказали, и состояний, которые вытеснили.
    refused: u64,
    evicted: u64,
}

impl<D: BlockDevice> Run<D> {
    fn new(mut vol: Volume<D>, seed: u64) -> Run<D> {
        vol.set_time(1);
        vol.set_history(OID_ROOT, Some(true)).unwrap();
        Run {
            vol,
            files: BTreeMap::new(),
            docs: BTreeMap::new(),
            states: States::new(),
            of: BTreeMap::new(),
            held: BTreeSet::new(),
            trash: BTreeMap::new(),
            clock: 1,
            rng: Rng(seed * 7919 + 1),
            refused: 0,
            evicted: 0,
        }
    }

    fn data(&mut self, most: u64) -> Vec<u8> {
        let len = 1 + self.rng.below(most * BLK as u64);
        let seed = self.rng.next();
        (0..len).map(|i| (seed >> (i % 7)) as u8 ^ (i / 251) as u8).collect()
    }

    /// Место под `pages` страниц: обещано — значит, будет, а больше
    /// обещанного не займут.
    fn answer<T>(&mut self, pages: u64, avail: u64, r: Result<T, HlfsError>, what: &str) -> Option<T> {
        match r {
            Ok(done) => {
                assert!(pages <= avail, "{what}: {pages} pages, and there were {avail}");
                Some(done)
            }
            Err(HlfsError::NoSpace) => {
                assert!(pages + pages / 16 + 4 > avail, "{what}: refused {pages} pages of {avail}: {:?}", self.vol.df());
                self.refused += 1;
                None
            }
            Err(e) => panic!("{what}: {e}"),
        }
    }

    /// Состояние документа `name` кончилось сейчас.
    fn ended(&mut self, name: &str, was: &[u8], held: bool) {
        self.states.insert(self.clock, sum(was));
        self.of.insert(self.clock, self.docs[name].no);
        if held {
            self.held.insert(self.clock);
        }
    }

    /// Документ меняют: прежнее сохранено, если не было сохранено раньше.
    fn changed(&mut self, name: &str, was: &[u8]) {
        if !std::mem::take(&mut self.docs.get_mut(name).unwrap().still) {
            self.ended(name, was, false);
        }
    }

    /// Закрепить нынешнее содержимое, а если закреплено уже много —
    /// уничтожить документ, который держит место из корзины.
    fn pin(&mut self, name: &str, oid: u64, was: &[u8]) {
        if self.held.len() < 12 && was.len() < 30 * BLK {
            match self.vol.keep(oid) {
                Ok(_) => {}
                Err(HlfsError::NoSpace) => return,
                Err(e) => panic!("keep: {e}"),
            }
            if !self.docs[name].still {
                self.ended(name, was, true);
            }
            let doc = self.docs.get_mut(name).unwrap();
            (doc.holds, doc.pinned, doc.still) = (true, true, true);
        } else if self.held.len() < 12 || !self.rng.one_in(3) {
            // Пусть полежат: старше них не должно остаться ничего.
        } else if let Some((&gone, &oid)) = self.trash.iter().find(|(no, _)| self.held.iter().any(|time| self.of[time] == **no)) {
            self.vol.purge(OID_ROOT, oid).unwrap();
            self.trash.remove(&gone);
            self.states.retain(|time, _| self.of[time] != gone);
            self.held.retain(|time| self.of[time] != gone);
        }
    }

    fn step(&mut self) {
        self.clock += 1_000_000;
        self.vol.set_time(self.clock);
        let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
        let name = names[self.rng.below(8) as usize].to_string();
        let path = format!("/{name}");
        let avail = self.vol.df().avail_blocks;
        let Some(was) = self.files.get(&name).cloned() else {
            // Иногда просят заведомо больше, чем есть.
            let data = if self.rng.one_in(6) { vec![7; (avail as usize + 40) * BLK] } else { self.data(300) };
            let pages = data.len().div_ceil(BLK) as u64;
            let before = if pages > avail { self.vol.versions_and_trash() } else { 0 };
            let r = self.vol.create(&path, &data);
            if self.answer(pages, avail, r, "create").is_some() {
                self.docs.insert(name.clone(), Doc { no: self.clock, ..Doc::default() });
                self.files.insert(name, data);
            } else if before != 0 {
                assert_eq!(self.vol.versions_and_trash(), before, "a refusal cost some history");
            }
            return;
        };
        let oid = self.vol.resolve_path(&path).unwrap().oid;
        let doc = self.docs[&name];
        if self.rng.one_in(12) {
            return self.pin(&name, oid, &was);
        }
        match self.rng.below(8) {
            0 => {
                self.vol.remove(&path).unwrap();
                self.ended(&name, &was, doc.holds);
                self.trash.insert(doc.no, oid);
                self.docs.remove(&name);
                self.files.remove(&name);
            }
            1 => {
                // Новый файл поверх старого.
                let data = self.data(120);
                let r = self.vol.create("/.new", &data);
                if self.answer(data.len().div_ceil(BLK) as u64, avail, r, "save").is_some() {
                    self.vol.rename_in(OID_ROOT, b".new", OID_ROOT, name.as_bytes()).unwrap();
                    // Прежний файл уйдёт после своих версий, закреплённых тоже.
                    self.ended(&name, &was, doc.pinned);
                    self.docs.insert(name.clone(), Doc { pinned: false, still: false, ..doc });
                    self.files.insert(name, data);
                }
            }
            2 => {
                let data = self.data(60);
                let r = self.vol.write(oid, was.len() as u64, &data);
                let pages = (was.len() + data.len()).div_ceil(BLK) - was.len().div_ceil(BLK);
                // Конец дописанного может ждать и вместе с тем, что было.
                if self.answer(pages as u64, avail, r, "append").is_some() {
                    self.changed(&name, &was);
                    self.files.get_mut(&name).unwrap().extend(data);
                } else if self.vol.versions(oid).unwrap().iter().any(|v| v.time == self.clock) {
                    self.changed(&name, &was);
                }
                self.vol.release(oid);
            }
            _ => {
                // Переписать можно всегда, сколько бы ни было занято, если
                // прежнее не закреплено.
                let data = self.data((was.len() / BLK).max(1) as u64);
                let at = self.rng.below((was.len().saturating_sub(data.len()) / BLK + 1) as u64) as usize * BLK;
                let len = data.len().min(was.len() - at);
                if len == 0 {
                    return;
                }
                match self.vol.write(oid, at as u64, &data[..len]) {
                    Ok(_) => {
                        self.changed(&name, &was);
                        self.files.get_mut(&name).unwrap()[at..at + len].copy_from_slice(&data[..len]);
                    }
                    r @ Err(HlfsError::NoSpace) if doc.pinned => {
                        self.answer(len.div_ceil(BLK) as u64, avail, r, "rewrite of a pinned file");
                        if self.vol.versions(oid).unwrap().iter().any(|v| v.time == self.clock) {
                            self.changed(&name, &was);
                        }
                    }
                    Err(e) => panic!("rewrite {len} at {at}: {e}: {:?}", self.vol.df()),
                }
                self.vol.release(oid);
            }
        }
    }

    /// Файлы целы, а из истории ушло только самое старое.
    fn compare(&mut self, when: &str) {
        let (files, states) = all(&mut self.vol);
        let want: Files = self.files.iter().map(|(name, bytes)| (name.clone(), sum(bytes))).collect();
        assert!(files == want, "{when}: files");
        self.evicted += oldest_went(&self.states, &self.held, &states)
            .unwrap_or_else(|e| panic!("{when}: {e}\n was {:?}\n held {:?}\n now {states:?}", self.states, self.held));
        self.states = states;
    }
}

trait Count {
    fn versions_and_trash(&mut self) -> usize;
}

impl<D: BlockDevice> Count for Volume<D> {
    fn versions_and_trash(&mut self) -> usize {
        all(self).1.len()
    }
}

#[test]
fn a_full_volume_loses_its_oldest_history_and_keeps_its_word() {
    let (refused, evicted) = (AtomicU64::new(0), AtomicU64::new(0));
    in_lanes(4, |seed| {
        let mut run = Run::new(volume(BLOCKS), seed);
        for i in 0..260 {
            run.step();
            if i % 13 == 0 {
                run.compare(&format!("seed {seed}, step {i}"));
            }
            if i % 65 == 64 {
                run.vol.commit().unwrap();
                healthy(&run.vol, &format!("seed {seed}, step {i}"));
            }
        }
        run.compare("the end");
        assert_eq!((run.vol.unordered, run.vol.unkept), (0, 0), "seed {seed}");
        assert!(run.states.len() > 3, "seed {seed}: {} states left", run.states.len());
        refused.fetch_add(run.refused, Relaxed);
        evicted.fetch_add(run.evicted, Relaxed);
    });
    let (refused, evicted) = (refused.into_inner(), evicted.into_inner());
    println!("refused {refused}, states evicted {evicted}");
    assert!(refused > 20 && evicted > 200, "{refused} {evicted}");
}

/// Каким том был после шага.
#[derive(Default)]
struct Mark {
    events: usize,
    synced: bool,
    clock: u64,
    files: Files,
    states: States,
    held: BTreeSet<u64>,
}

impl Mark {
    /// История после обрыва — та же, что была, без самого старого; состояние
    /// следующего шага могли сохранить раньше, чем его правку.
    fn history(&self, now: &States) -> Result<u64, String> {
        let mut now = now.clone();
        if let Some(early) = now.remove(&(self.clock + 1_000_000)) {
            if !self.files.values().any(|&sum| sum == early) {
                return Err("a state of the next step nobody saw".into());
            }
        }
        oldest_went(&self.states, &self.held, &now)
    }
}

#[test]
fn a_cut_while_history_gives_way_loses_nothing_else() {
    in_lanes(4, |seed| {
        let mut dev = Recorder::blank(2500);
        format(&mut dev, 2500);
        let base = dev.media;
        let mut run = Run::new(Volume::mount(Recorder::new(base.clone())).unwrap(), seed);
        let mut marks: Vec<Mark> = Vec::new();
        for i in 0..150 {
            run.step();
            let synced = i % 12 == 0;
            if synced {
                run.vol.sync().unwrap();
            }
            marks.push(Mark {
                events: run.vol.dev.events.len(),
                synced,
                clock: run.clock,
                files: run.files.iter().map(|(n, b)| (n.clone(), sum(b))).collect(),
                states: run.states.clone(),
                held: run.held.clone(),
            });
        }
        run.compare(&format!("seed {seed}"));
        assert!(run.evicted > 10, "seed {seed}: {}", run.evicted);
        let mut rng = Rng(seed);
        for _ in 0..25 {
            let at = rng.below(run.vol.dev.events.len() as u64 + 1) as usize;
            let when = format!("seed {seed}, cut at {at}");
            let media = cut(&base, &run.vol.dev.events, at, &mut rng);
            let mut vol = Volume::mount(Recorder::new(media)).unwrap_or_else(|e| panic!("{when}: {e}"));
            let (mut files, states) = all(&mut vol);
            // Новый файл, который ещё не лёг поверх старого.
            files.remove(".new");
            let oldest = marks.iter().rposition(|m| m.synced && m.events < at).unwrap_or(0);
            let before = Mark { clock: 1, ..Mark::default() };
            let known = marks[oldest..].iter().chain((oldest == 0).then_some(&before)).filter(|m| m.files == files);
            let told: Vec<_> = known.map(|m| m.history(&states)).collect();
            assert!(!told.is_empty(), "{when}: files nobody saw");
            assert!(told.iter().any(|r| r.is_ok()), "{when}: {told:?}\n now {states:?}");
            vol.set_time(run.clock + 1);
            vol.commit().unwrap_or_else(|e| panic!("{when}: {e}"));
            let rep = fsck_level2(Volume::mount(Recorder::new(vol.dev.media)).unwrap().dev);
            assert!(rep.healthy(), "{when}: {}", rep.summary());
        }
    });
}

/// Историю включили, когда места на её долю уже нет: расти нельзя, а менять
/// написанное можно, и прежнее сохраняется.
#[test]
fn a_share_that_is_not_there_forbids_growth_only() {
    let mut vol = volume(BLOCKS);
    let mut sizes = Vec::new();
    while vol.df().avail_blocks > 200 {
        sizes.push(vol.create(&format!("/{}", sizes.len()), &vec![1; 100 * BLK]).unwrap());
    }
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    assert_eq!(vol.df().avail_blocks, 0);
    assert!(vol.df().free_blocks > 100);
    assert_eq!(vol.create("/more", b"x"), Err(HlfsError::NoSpace));
    assert_eq!(vol.write(sizes[0], 100 * BLK as u64, &[2; BLK]), Err(HlfsError::NoSpace));
    for round in 0..30u8 {
        vol.set_time(2 + u64::from(round));
        for &oid in &sizes[..3] {
            vol.write(oid, 5 * BLK as u64, &[round; 3 * BLK]).unwrap();
            vol.release(oid);
        }
    }
    let kept = vol.versions(sizes[0]).unwrap();
    // Запас мал, а уходит из истории по шестьдесят блоков.
    assert!(kept.len() >= 3 && kept.last().unwrap().no == 30, "{}", kept.len());
    vol.commit().unwrap();
    healthy(&vol, "rewritten");
    // Удалённое — в корзине, а место уже есть.
    for i in 0..5 {
        vol.remove(&format!("/{i}")).unwrap();
    }
    let avail = vol.df().avail_blocks;
    assert!(avail > 60, "{avail}");
    assert!(!vol.trash(None).unwrap().is_empty());
    vol.create("/more", &vec![3; 50 * BLK]).unwrap();
    // Без правила доли нет.
    vol.set_history(OID_ROOT, Some(false)).unwrap();
    assert!(vol.df().avail_blocks > avail + 200);
    vol.commit().unwrap();
    healthy(&vol, "the end");
}

#[test]
fn a_group_finds_room_on_a_volume_full_of_history() {
    let mut vol = volume(BLOCKS);
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    for i in 0..60u64 {
        vol.set_time(2 + i);
        vol.create("/a", &vec![i as u8; 100 * BLK]).unwrap();
        vol.remove("/a").unwrap();
        vol.group_begin().unwrap();
        for n in 0..20 {
            vol.create(&format!("/{i}-{n}"), b"").unwrap_or_else(|e| panic!("{i}-{n}: {e}: {:?}", vol.df()));
        }
        vol.group_commit().unwrap();
    }
    assert!(vol.trash(None).unwrap().len() > 10);
    vol.commit().unwrap();
    healthy(&vol, "the end");
}

/// Закреплённая версия не стареет и места не отдаёт, и `df` об этом знает; а
/// самое старое в корзине, которое возвращают, себя не вытесняет.
#[test]
fn what_is_pinned_stays_and_what_is_restored_is_spared() {
    let mut vol = volume(BLOCKS);
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    let free = vol.df().avail_blocks;
    let doc = vol.create("/doc", &vec![1; 300 * BLK]).unwrap();
    assert_eq!(vol.keep(doc).unwrap(), 1);
    vol.set_time(5);
    vol.write(doc, 0, &vec![2; 300 * BLK]).unwrap();
    vol.release(doc);
    vol.sync().unwrap();
    let avail = vol.df().avail_blocks;
    assert!((580..=640).contains(&(free - avail)), "{free} {avail}");
    let old = vol.create("/old", &vec![9; 200 * BLK]).unwrap();
    vol.set_time(6);
    vol.remove("/old").unwrap();
    // История занимает весь том, а самое старое в ней — удалённый файл.
    let mut i = 0u64;
    while vol.df().free_blocks > 420 {
        i += 1;
        vol.set_time(6 + i);
        vol.create("/b", &vec![i as u8; 60 * BLK]).unwrap();
        vol.remove("/b").unwrap();
    }
    vol.create("/live", &vec![4; (vol.df().free_blocks as usize - 30) * BLK]).unwrap();
    vol.set_time(1000);
    vol.restore(OID_ROOT, old, None).unwrap();
    assert!(bytes_of(&mut vol, old).iter().all(|&b| b == 9));
    vol.set_time(1001);
    vol.remove("/old").unwrap();
    while vol.create(&format!("/{i}"), &vec![5; 40 * BLK]).is_ok() {
        i += 1;
    }
    let mut bytes = vec![0; 300 * BLK];
    vol.read_version(doc, 1, 0, &mut bytes).unwrap();
    assert!(bytes.iter().all(|&b| b == 1));
    for _ in 0..40 {
        vol.set_time(vol.wall_ns + 24 * HOUR);
    }
    vol.tidy_whole().unwrap();
    assert!(vol.trash(None).unwrap().is_empty());
    assert_eq!(vol.versions(doc).unwrap().len(), 1);
    // Удалённый документ стареет целиком, вместе с закреплённым.
    vol.remove("/doc").unwrap();
    for _ in 0..31 {
        vol.set_time(vol.wall_ns + 24 * HOUR);
    }
    vol.tidy_whole().unwrap();
    assert!(vol.trash(None).unwrap().is_empty() && vol.stat(doc).is_err());
    vol.commit().unwrap();
    healthy(&vol, "the end");
}

/// Удалённый документ, у которого закреплено хоть одно состояние, — в нём самом
/// или в прежнем файле, — места не отдаёт, и `df` его не обещает; срок в
/// корзине у него обычный.
#[test]
fn a_deleted_document_with_a_pinned_state_does_not_give_way() {
    let mut vol = volume(BLOCKS);
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    let mut gone = Vec::new();
    for (i, name) in ["/pinned", "/continued", "/plain"].into_iter().enumerate() {
        vol.set_time(10 + i as u64 * 10);
        let mut oid = vol.create(name, &vec![i as u8; 200 * BLK]).unwrap();
        if name != "/plain" {
            vol.keep(oid).unwrap();
        }
        if name == "/continued" {
            // Закреплено то, что было до замены, а сам документ — новый файл.
            oid = vol.create("/.new", &vec![7; 100 * BLK]).unwrap();
            vol.rename_in(OID_ROOT, b".new", OID_ROOT, b"continued").unwrap();
        }
        vol.set_time(11 + i as u64 * 10);
        let before = vol.df().avail_blocks;
        vol.remove(name).unwrap();
        let given = vol.df().avail_blocks - before;
        assert_eq!(given > 150, name == "/plain", "{name}: {given}");
        gone.push(oid);
    }
    // Без правила нет и доли, которая сберегла бы последнее.
    vol.set_history(OID_ROOT, Some(false)).unwrap();
    let mut i = 0;
    while vol.create(&format!("/{i}"), &vec![5; 40 * BLK]).is_ok() {
        i += 1;
        vol.set_time(100 + i);
    }
    let left: Vec<u64> = vol.trash(None).unwrap().iter().map(|g| g.oid).collect();
    assert_eq!(left, gone[..2]);
    assert!(bytes_of(&mut vol, gone[0]).iter().all(|&b| b == 0));
    assert!(bytes_of(&mut vol, gone[1]).iter().all(|&b| b == 7));
    let mut old = vec![0; 200 * BLK];
    vol.read_version(gone[1], 1, 0, &mut old).unwrap();
    assert!(old.iter().all(|&b| b == 1));
    vol.commit().unwrap();
    healthy(&vol, "a full volume");
    // Снять закрепление можно и в корзине, а срок общий.
    vol.drop_version(gone[0], 1).unwrap();
    vol.commit().unwrap();
    healthy(&vol, "one is dropped");
    for _ in 0..31 {
        vol.set_time(vol.wall_ns + 24 * HOUR);
    }
    vol.tidy_whole().unwrap();
    assert!(vol.trash(None).unwrap().is_empty());
    vol.commit().unwrap();
    healthy(&vol, "the end");
    assert_eq!((vol.unordered, vol.unkept), (0, 0));
}

/// Проход, которому нечего удалить, ничего и не пишет, а зовут его редко.
#[test]
fn a_pass_with_nothing_to_drop_writes_nothing() {
    let mut vol = volume(BLOCKS);
    assert_eq!(vol.tidy_due(), None);
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    assert_eq!(vol.tidy_due(), None);
    for i in 0..600u64 {
        vol.set_time(2 + i * HOUR / 700);
        vol.create(&format!("/{i}"), b"text").unwrap();
        vol.remove(&format!("/{i}")).unwrap();
    }
    vol.commit().unwrap();
    assert_eq!(vol.tidy_due(), Some(0));
    let mut pieces = 1;
    while vol.tidy().unwrap() {
        pieces += 1;
    }
    assert_eq!((pieces, vol.unsynced(), vol.trash(None).unwrap().len()), (3, None, 600));
    assert_eq!(vol.tidy_due(), Some(24 * HOUR));
    vol.set_time(vol.wall_ns + 1);
    vol.create("/x", b"").unwrap();
    vol.remove("/x").unwrap();
    assert_eq!(vol.tidy_due(), Some(HOUR - 1));
    // Часы, ушедшие назад или далеко вперёд, историю не губят.
    vol.set_time(1);
    vol.set_time(3000 * 24 * HOUR);
    vol.tidy_whole().unwrap();
    assert_eq!(vol.trash(None).unwrap().len(), 601);
}

/// Дерево истории не читается: места из неё не взять, но том работает.
#[test]
fn damaged_history_gives_nothing_and_harms_nothing() {
    let mut vol = volume(BLOCKS);
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    for i in 0..30u64 {
        vol.set_time(2 + i);
        vol.create("/a", &vec![i as u8; 100 * BLK]).unwrap();
        vol.remove("/a").unwrap();
    }
    let live = vol.create("/live", &vec![1; 50 * BLK]).unwrap();
    vol.commit().unwrap();
    let root = match vol.head_of(OID_ROOT).unwrap() {
        hlfs::volume::HeadRef::Full(h) => h.vlog_root,
        _ => unreachable!(),
    };
    let mut dev = vol.into_device();
    dev.write_block(root, &[0xA5; BLK], false).unwrap();
    let mut vol = Volume::mount(dev).unwrap();
    vol.set_time(100);
    let mut refused = false;
    for i in 0..80 {
        match vol.create(&format!("/{i}"), &vec![2; 60 * BLK]) {
            Ok(_) => {}
            Err(HlfsError::NoSpace) => refused = true,
            Err(e) => panic!("{e}"),
        }
    }
    assert!(refused && !vol.poisoned);
    vol.tidy_whole().unwrap_err();
    assert!(!vol.tidy().unwrap(), "not again until tomorrow");
    vol.write(live, 0, b"changed").unwrap();
    vol.remove("/live").unwrap();
    vol.commit().unwrap();
}
