//! Versions of a file (§4.6) against a model, with power cuts.
//!
//! The model knows when a state is kept: at the first change after a close,
//! or when the last version is an hour old. After every cut the volume shows
//! some state the program has seen, not older than its last barrier: the
//! files, all their versions and when each was superseded. `fsck` compares
//! every version's own map with what the lists of the later states say.
//!
//! `HLFS_VER_SEEDS`, `HLFS_VER_CUTS`, `HLFS_VER_FIRST` — how long to look.

mod common;

use common::{cut, Media, Recorder, Rng};
use hlfs::block::BlockDevice;
use hlfs::consts::*;
use hlfs::err::{HlfsError, HlfsResult};
use hlfs::extents::MapLimits;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::versions::VERSION_EVERY_NS;
use hlfs::volume::{HeadRef, Volume};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const NAMES: [&str; 6] = ["a", "b", "c", "d", "e", "f"];

/// What anyone can see: bytes and, by number, when superseded and the bytes.
#[derive(Clone, PartialEq, Default)]
struct File {
    bytes: Vec<u8>,
    old: BTreeMap<u32, (u64, Vec<u8>)>,
}

type Tree = BTreeMap<String, File>;

/// What decides whether the next change keeps the state before it.
#[derive(Clone, Default)]
struct Hidden {
    on: bool,
    count: u32,
    changed: bool,
    session: Option<(u32, u64)>,
    oid: u64,
}

struct Run {
    vol: Volume<Recorder>,
    tree: Tree,
    hidden: BTreeMap<String, Hidden>,
    /// Request log position and the state reached there.
    marks: Vec<(usize, Tree)>,
    synced: Vec<(usize, usize)>,
    rng: Rng,
    clock: u64,
    log: Vec<String>,
    /// Kept by themselves, dropped, and changes that were not kept.
    seen: [u64; 3],
}

fn volume(blocks: u64, journal: u64) -> Media {
    let mut dev = Recorder::blank(blocks);
    let opts = MkfsOpts {
        vol_blocks: blocks,
        journal_len_blocks: journal,
        ag_size_blocks: 3000,
        cluster_cap: 16384,
        uuid: [9; 16],
        time_ns: 1,
        embed: vec![],
    };
    mkfs(&mut dev, &opts).unwrap();
    dev.media
}

fn small(seed: u64) -> MapLimits {
    MapLimits { head: 4, leaf: 4 + seed as usize % 5, inner: 4, dead: 2 + seed as usize % 7 }
}

fn mounted(media: Media, seed: u64) -> Volume<Recorder> {
    let mut vol = Volume::mount(Recorder::new(media)).unwrap_or_else(|e| panic!("seed {seed}: mount: {e}"));
    if seed % 4 != 0 {
        vol.map_limits = small(seed);
        vol.kv_room = 300 + seed as usize % 5 * 100;
    }
    vol
}

impl Run {
    fn new(seed: u64) -> (Run, Media) {
        let base = volume(6144, [64, 128, 512][seed as usize % 3]);
        let vol = mounted(base.clone(), seed);
        let mut run = Run {
            vol, tree: Tree::new(), hidden: BTreeMap::new(), marks: Vec::new(), synced: vec![(0, 0)],
            rng: Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1), clock: 1, log: Vec::new(), seen: [0; 3],
        };
        run.mark("start".into());
        (run, base)
    }

    fn mark(&mut self, what: String) {
        self.marks.push((self.vol.dev.events.len(), self.tree.clone()));
        self.log.push(what);
    }

    fn oid(&mut self, name: &str) -> u64 {
        self.vol.resolve_path(&format!("/{name}")).unwrap().oid
    }

    fn pick(&mut self) -> Option<String> {
        let n = self.tree.len() as u64;
        (n > 0).then(|| self.tree.keys().nth(self.rng.below(n) as usize).unwrap().clone())
    }

    fn data(&mut self) -> Vec<u8> {
        let len = match self.rng.below(4) {
            0 => 1 + self.rng.below(200),
            1 => 1 + self.rng.below(5000),
            _ => 1 + self.rng.below(24_000),
        } as usize;
        let seed = self.rng.next();
        (0..len).map(|i| (seed >> (i % 7)) as u8 ^ (i / 251) as u8).collect()
    }

    /// The model's rule: `true` — the state before this change is kept.
    fn before(&mut self, name: &str) -> bool {
        let (file, h) = (self.tree.get_mut(name).unwrap(), self.hidden.get_mut(name).unwrap());
        if !h.on || h.session.is_some_and(|(count, time)| count == h.count && self.clock - time < VERSION_EVERY_NS) {
            self.seen[2] += u64::from(h.on);
            return false;
        }
        let keep = !file.bytes.is_empty() && h.changed;
        if keep {
            h.count += 1;
            file.old.insert(h.count, (self.clock, file.bytes.clone()));
            self.seen[0] += 1;
        }
        h.session = Some((h.count, self.clock));
        keep
    }

    /// A state between two requests of one operation.
    fn between(&mut self, grouped: bool, kept: bool) {
        if kept && !grouped {
            self.marks.push((usize::MAX, self.tree.clone()));
            self.log.push("kept".into());
        }
    }

    fn change(&mut self, grouped: bool) -> HlfsResult<String> {
        let what = self.rng.below(20);
        if what < 3 || self.tree.is_empty() {
            let name = NAMES[self.rng.below(NAMES.len() as u64) as usize];
            if self.tree.contains_key(name) {
                return Ok("busy".into());
            }
            let bytes = self.data();
            let on = !grouped && !self.rng.one_in(4);
            let oid = self.vol.create_in(OID_ROOT, name.as_bytes(), KIND_FILE, &bytes)?;
            self.tree.insert(name.into(), File { bytes, old: BTreeMap::new() });
            self.hidden.insert(name.into(), Hidden { on, changed: true, oid, session: None, count: 0 });
            self.between(grouped, on);
            if on {
                self.vol.set_versioned(oid, true)?;
            }
            return Ok(format!("create {name}"));
        }
        let name = self.pick().unwrap();
        let oid = self.oid(&name);
        Ok(match what {
            3..=9 => {
                let data = self.data();
                let len = self.tree[&name].bytes.len();
                let at = match self.rng.below(3) {
                    0 => len,
                    _ => self.rng.below(len as u64 + 1) as usize,
                };
                if at + data.len() > 120_000 {
                    return Ok("large".into());
                }
                let kept = self.before(&name);
                self.between(grouped, kept);
                self.vol.write(oid, at as u64, &data)?;
                let b = &mut self.tree.get_mut(&name).unwrap().bytes;
                b.resize(len.max(at + data.len()), 0);
                b[at..at + data.len()].copy_from_slice(&data);
                self.hidden.get_mut(&name).unwrap().changed = true;
                format!("write {name} @{at}+{}", data.len())
            }
            10..=11 => {
                let size = if self.rng.one_in(3) { 0 } else { self.rng.below(50_000) as usize };
                if size == self.tree[&name].bytes.len() {
                    return Ok("same".into());
                }
                let kept = self.before(&name);
                self.between(grouped, kept);
                self.vol.truncate(oid, size as u64)?;
                self.tree.get_mut(&name).unwrap().bytes.resize(size, 0);
                self.hidden.get_mut(&name).unwrap().changed = true;
                format!("truncate {name} {size}")
            }
            12..=13 => {
                self.vol.release(oid);
                self.hidden.get_mut(&name).unwrap().session = None;
                format!("close {name}")
            }
            14..=16 => {
                let old: Vec<u32> = self.tree[&name].old.keys().copied().collect();
                if old.is_empty() {
                    return Ok("none".into());
                }
                let no = old[self.rng.below(old.len() as u64) as usize];
                self.vol.drop_version(oid, no)?;
                self.tree.get_mut(&name).unwrap().old.remove(&no);
                self.hidden.get_mut(&name).unwrap().changed |= no == *old.last().unwrap();
                self.seen[1] += 1;
                format!("drop {name};{no}")
            }
            17 if !grouped => {
                let (file, h) = (self.tree.get_mut(&name).unwrap(), self.hidden.get_mut(&name).unwrap());
                let new = h.changed || file.old.is_empty();
                if new {
                    h.count += 1;
                    file.old.insert(h.count, (self.clock, file.bytes.clone()));
                    h.changed = false;
                }
                let want = *file.old.keys().last().unwrap();
                assert_eq!(self.vol.keep(oid)?, want, "keep {name}");
                format!("keep {name}")
            }
            18 if !grouped => {
                let on = self.rng.one_in(2);
                self.vol.set_versioned(oid, on)?;
                self.hidden.get_mut(&name).unwrap().on = on;
                format!("versioned {name} {on}")
            }
            19 if self.rng.one_in(2) => {
                let to = NAMES[self.rng.below(NAMES.len() as u64) as usize];
                if to == name {
                    return Ok("same".into());
                }
                self.vol.rename_in(OID_ROOT, name.as_bytes(), OID_ROOT, to.as_bytes())?;
                let (file, h) = (self.tree.remove(&name).unwrap(), self.hidden.remove(&name).unwrap());
                self.tree.insert(to.into(), file);
                self.hidden.insert(to.into(), h);
                format!("rename {name} {to}")
            }
            _ => {
                self.vol.remove(&format!("/{name}"))?;
                self.tree.remove(&name);
                self.hidden.remove(&name);
                format!("remove {name}")
            }
        })
    }

    fn step(&mut self) -> HlfsResult<()> {
        // Now and then more than an hour.
        self.clock += match self.rng.below(12) {
            0 => VERSION_EVERY_NS,
            _ => self.rng.below(900) * 1_000_000,
        };
        self.vol.set_time(self.clock);
        let what = match self.rng.below(13) {
            n @ (0 | 12) => {
                let before = (self.tree.clone(), self.hidden.clone());
                self.vol.group_begin()?;
                let count = 2 + self.rng.below(4);
                let ops = (0..count).map(|_| self.change(true)).collect::<HlfsResult<Vec<_>>>()?;
                if n == 0 {
                    self.vol.group_commit()?;
                } else {
                    self.vol.group_abort();
                    // What a file's owner did to it is taken back, that it
                    // was open is not.
                    let after = core::mem::replace(&mut self.hidden, before.1);
                    self.tree = before.0;
                    for h in self.hidden.values_mut() {
                        h.session = after.values().find(|a| a.oid == h.oid).and_then(|a| a.session);
                    }
                }
                format!("batch {} [{}]", n == 0, ops.join("; "))
            }
            n @ 1..=2 => {
                if n == 1 { self.vol.commit()? } else { self.vol.sync()? }
                self.mark(["", "commit", "sync"][n as usize].into());
                self.synced.push((self.vol.dev.events.len(), self.marks.len() - 1));
                return Ok(());
            }
            _ => self.change(false)?,
        };
        // The states in the middle of this operation were reached by now.
        let now = self.vol.dev.events.len();
        self.marks.iter_mut().rev().take_while(|m| m.0 == usize::MAX).for_each(|m| m.0 = now);
        self.mark(what);
        Ok(())
    }
}

fn read_tree<D: BlockDevice>(vol: &mut Volume<D>) -> HlfsResult<Tree> {
    let mut out = Tree::new();
    for e in vol.readdir(OID_ROOT)? {
        let name = String::from_utf8(e.name).unwrap();
        if !NAMES.contains(&name.as_str()) {
            continue;
        }
        let size = vol.stat(e.oid)?.size;
        let mut file = File { bytes: vol.read_to_vec(e.oid, 0, size)?, old: BTreeMap::new() };
        for v in vol.versions(e.oid)? {
            assert_eq!(vol.stat_version(e.oid, v.no)?, v);
            let mut bytes = vec![0; v.size as usize];
            vol.read_version(e.oid, v.no, 0, &mut bytes)?;
            assert!(vol.read_version(e.oid, v.no, 1, &mut bytes).is_err());
            file.old.insert(v.no, (v.time, bytes));
        }
        out.insert(name, file);
    }
    Ok(out)
}

fn short(t: &Tree) -> String {
    let sum = |b: &[u8]| format!("{}/{:08x}", b.len(), hlfs::crc32c::crc32c(b));
    let file = |f: &File| f.old.iter().map(|(no, (time, b))| format!(";{no}@{time}={}", sum(b))).collect::<String>();
    t.iter().map(|(name, f)| format!("{name}:{}{}", sum(&f.bytes), file(f))).collect::<Vec<_>>().join(" ")
}

struct ReadOnly<'a>(&'a Media);

impl BlockDevice for ReadOnly<'_> {
    fn nblocks(&self) -> u64 {
        self.0.len
    }
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        *buf = self.0.get(lba);
        Ok(())
    }
    fn write_block(&mut self, lba: u64, _: &[u8; BLK], _: bool) -> HlfsResult<()> {
        panic!("a check writes block {lba}")
    }
    fn flush(&mut self) -> HlfsResult<()> {
        panic!("a check flushes")
    }
}

fn issues(media: &Media) -> (Vec<String>, u64) {
    let rep = fsck_level2(ReadOnly(media));
    let bad = rep.issues.iter().filter(|i| !i.contains("superblock") && !i.contains("копий суперблока")).cloned().collect();
    (bad, rep.dying)
}

/// Deleted things whose blocks are not free yet.
fn sound(media: &Media, when: &str) -> u64 {
    let (bad, dying) = issues(media);
    assert!(bad.is_empty(), "{when}: {bad:?}");
    dying
}

/// The cut came before the checkpoint that gives an operation its spare room
/// back: whatever is asked of the volume first makes it.
fn first_operations(media: &Media, seed: u64, when: &str) {
    println!("{when}: no spare room");
    type First = fn(&mut Volume<Recorder>, u64) -> HlfsResult<()>;
    let first: [(&str, First); 8] = [
        ("create", |v, _| v.create("/new", &[1; 9000]).map(drop)),
        ("write", |v, oid| v.write(oid, 0, &[2; 30_000])),
        ("truncate", |v, oid| v.truncate(oid, 5)),
        ("keep", |v, oid| v.keep(oid).map(drop)),
        ("rename", |v, oid| {
            let names = v.readdir(OID_ROOT)?;
            let name = &names.iter().find(|e| e.oid == oid).unwrap().name;
            v.rename_in(OID_ROOT, name, OID_ROOT, b"moved").map(drop)
        }),
        ("sync", |v, _| v.sync()),
        ("commit", |v, _| v.commit()),
        ("group", |v, oid| {
            v.group_begin()?;
            v.create("/new", b"beside")?;
            v.write(oid, 0, b"in a group")?;
            v.group_commit()
        }),
    ];
    for (what, first) in first {
        let mut vol = mounted(media.clone(), seed);
        let mut names = vol.readdir(OID_ROOT).unwrap();
        names.retain(|e| e.kind == KIND_FILE as u8);
        let Some(oid) = names.first().map(|e| e.oid) else { return };
        first(&mut vol, oid).unwrap_or_else(|e| panic!("{when}: {what} first: {e}"));
        assert!(vol.promise_holds() && vol.unordered == 0, "{when}: after {what}");
        vol.commit().unwrap_or_else(|e| panic!("{when}: {what}, commit: {e}"));
        sound(&vol.dev.media, &format!("{when}: after {what}"));
    }
}

fn check(run: &Run, base: &Media, at: usize, rng: &mut Rng, seed: u64) -> [u64; 2] {
    let events = &run.vol.dev.events;
    let media = cut(base, events, at, rng);
    let when = format!("seed {seed}, cut at {at} of {}", events.len());
    let mut vol = mounted(media.clone(), seed);
    assert_eq!((vol.log_damaged, vol.unsynced(), vol.losses), (None, None, 0), "{when}");
    assert!(vol.promise_holds_after_a_cut(), "{when}: no room for {:?}", vol.waiting_in_ring());
    if !vol.promise_holds() {
        first_operations(&media, seed, &when);
    }
    let logged = vol.waiting_in_ring().0 as u64;
    let got = read_tree(&mut vol).unwrap_or_else(|e| panic!("{when}: {e}"));
    let answered = at - usize::from(at > 0 && matches!(events[at - 1], common::Event::Forced(..)));
    let oldest = run.synced.iter().rev().find(|(pos, _)| *pos <= answered).unwrap().1;
    let newest = run.marks.iter().position(|m| m.0 >= at).unwrap_or(run.marks.len() - 1);
    let newest = (newest..run.marks.len()).take_while(|&i| run.marks[i].0 <= run.marks[newest].0).last().unwrap();
    if !run.marks[oldest..=newest].iter().any(|m| m.1 == got) {
        let seen: Vec<_> = (oldest..=newest).map(|i| format!("{i} [{}]: {}", run.log[i], short(&run.marks[i].1))).collect();
        panic!("{when}: no state in {oldest}..={newest}\n got {}\n {}", short(&got), seen.join("\n "));
    }
    let dying = sound(&media, &when);
    // The recovered volume goes on: every file changes, a version goes.
    vol.set_time(run.clock + 1);
    let mut want = got.clone();
    for (name, file) in want.iter_mut() {
        let oid = vol.resolve_path(&format!("/{name}")).unwrap().oid;
        let on = matches!(vol.head_of(oid).unwrap(), HeadRef::Full(h) if h.flags & HEAD_VERSIONED != 0);
        let next = file.old.len();
        vol.write(oid, 0, b"after the cut").unwrap_or_else(|e| panic!("{when}: write {name}: {e}"));
        let now = vol.versions(oid).unwrap();
        assert!(now.len() <= next + usize::from(on), "{when}: {name}");
        if let Some(new) = now.get(next) {
            file.old.insert(new.no, (run.clock + 1, file.bytes.clone()));
        }
        file.bytes.resize(file.bytes.len().max(13), 0);
        file.bytes[..13].copy_from_slice(b"after the cut");
        if let Some(&no) = file.old.keys().nth(rng.below(4) as usize) {
            vol.drop_version(oid, no).unwrap_or_else(|e| panic!("{when}: drop {name};{no}: {e}"));
            file.old.remove(&no);
        }
    }
    let clean = rng.one_in(2);
    if clean { vol.commit() } else { vol.sync() }.unwrap_or_else(|e| panic!("{when}: commit: {e}"));
    assert_eq!(vol.unordered, 0, "{when}: committed before what waited");
    let tree = read_tree(&mut vol).unwrap_or_else(|e| panic!("{when}: after: {e}"));
    assert!(tree == want, "{when}: after\n got {}\n want {}", short(&tree), short(&want));
    let left = sound(&vol.dev.media, &format!("{when}, after a write"));
    assert!(left == 0 || !clean, "{when}: blocks nobody frees");
    [dying, logged]
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn seeds(default: u64, each: impl Fn(u64) + Sync) {
    let first = env("HLFS_VER_FIRST", 1);
    let seeds = first..first + env("HLFS_VER_SEEDS", default);
    std::thread::scope(|scope| {
        for lane in 0..4 {
            let (each, seeds) = (&each, seeds.clone());
            scope.spawn(move || seeds.filter(|s| s % 4 == lane).for_each(each));
        }
    });
}

#[test]
fn every_version_reads_back_after_a_cut() {
    let [kept, dropped, same, dying, logged] = [(); 5].map(|_| AtomicU64::new(0));
    seeds(24, |seed| {
        let (mut run, base) = Run::new(seed);
        run.vol.set_tended(seed % 2 == 0);
        for i in 0..160 {
            let r = run.step();
            r.unwrap_or_else(|e| panic!("seed {seed}, step {i}: {e}: {:?} after {:?}", run.vol.df(), run.log.last()));
            assert!(run.vol.promise_holds(), "seed {seed}, step {i}: {:?}", run.log.last());
            if i % 16 == 0 {
                let tree = read_tree(&mut run.vol).unwrap();
                assert!(tree == run.tree, "seed {seed}, step {i} {:?}\n got {}\n want {}", run.log.last(), short(&tree), short(&run.tree));
            }
        }
        assert_eq!((run.vol.unordered, run.vol.unkept), (0, 0), "seed {seed}");
        kept.fetch_add(run.seen[0], Relaxed);
        dropped.fetch_add(run.seen[1], Relaxed);
        same.fetch_add(run.seen[2], Relaxed);
        let mut rng = Rng(seed + 77);
        for _ in 0..env("HLFS_VER_CUTS", 30) {
            let at = rng.below(run.vol.dev.events.len() as u64 + 1) as usize;
            let found = check(&run, &base, at, &mut rng, seed);
            dying.fetch_add(found[0].min(1), Relaxed);
            logged.fetch_add(found[1].min(1), Relaxed);
        }
    });
    let seen = [kept, dropped, same, dying, logged].map(AtomicU64::into_inner);
    println!("kept {}, dropped {}, changed again {}; cuts: in the middle of a deletion {}, with bytes in the log {}", seen[0], seen[1], seen[2], seen[3], seen[4]);
    assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
}

/// The smallest log there is, and lists of hundreds of runs: a deletion takes
/// many transactions, and a cut falls between them.
#[test]
fn a_long_history_goes_in_steps() {
    let (dying, short) = (AtomicU64::new(0), AtomicU64::new(0));
    seeds(8, |seed| {
        let mut rng = Rng(seed * 7919);
        let lay = |vol: &mut Volume<Recorder>| vol.map_limits = MapLimits { dead: 6 + 40 * (seed as usize % 3), ..small(seed) };
        let mut vol = Volume::mount(Recorder::new(volume(8192, 64))).unwrap();
        lay(&mut vol);
        vol.set_time(1);
        let mut file = File { bytes: vec![seed as u8; 500 * BLK], old: BTreeMap::new() };
        let oid = vol.create("/a", &file.bytes).unwrap();
        vol.set_versioned(oid, true).unwrap();
        for no in 1..6 {
            file.old.insert(no, (1, file.bytes.clone()));
            for _ in 0..250 {
                let at = rng.below(500) as usize * BLK;
                file.bytes[at..at + BLK].fill(no as u8 ^ at as u8);
                vol.write(oid, at as u64, &file.bytes[at..at + BLK]).unwrap();
            }
            vol.release(oid);
        }
        vol.commit().unwrap();
        sound(&vol.dev.media, "the base");
        let base = vol.dev.media;
        let mut vol = Volume::mount(Recorder::new(base.clone())).unwrap();
        lay(&mut vol);
        let mut run = Run {
            vol, tree: Tree::from([("a".into(), file)]), hidden: BTreeMap::new(), marks: Vec::new(), synced: vec![(0, 0)],
            rng: Rng(seed), clock: 1, log: Vec::new(), seen: [0; 3],
        };
        run.mark("start".into());
        for no in [2 + seed as u32 % 3, 5, 1] {
            run.vol.drop_version(oid, no).unwrap();
            run.tree.get_mut("a").unwrap().old.remove(&no);
            run.mark(format!("drop {no}"));
        }
        run.vol.remove("/a").unwrap();
        run.tree.clear();
        run.mark("remove".into());
        run.vol.commit().unwrap();
        run.synced.push((run.vol.dev.events.len(), run.marks.len() - 1));
        assert_eq!(sound(&run.vol.dev.media, "the end"), 0, "seed {seed}");
        short.fetch_add(run.vol.log.info().short, Relaxed);
        for _ in 0..env("HLFS_VER_CUTS", 14) {
            let at = rng.below(run.vol.dev.events.len() as u64 + 1) as usize;
            dying.fetch_add(check(&run, &base, at, &mut rng, seed)[0].min(1), Relaxed);
        }
    });
    let (dying, short) = (dying.into_inner(), short.into_inner());
    println!("cuts in the middle of a deletion: {dying}, steps too long for the log: {short}");
    assert!(dying > 10 && short > 0, "{dying} {short}");
}

/// A volume with one versioned file.
fn one(bytes: &[u8]) -> (Volume<Recorder>, u64) {
    let mut vol = Volume::mount(Recorder::new(volume(2048, 128))).unwrap();
    vol.set_time(1);
    let oid = vol.create("/a", bytes).unwrap();
    vol.set_versioned(oid, true).unwrap();
    (vol, oid)
}

fn text<D: BlockDevice>(vol: &mut Volume<D>, oid: u64, no: u32) -> String {
    let size = vol.stat_version(oid, no).unwrap().size;
    let mut bytes = vec![0; size as usize];
    vol.read_version(oid, no, 0, &mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn a_state_is_kept_once_between_closes_and_once_an_hour() {
    let (mut vol, oid) = one(b"first");
    let numbers = |vol: &mut Volume<Recorder>| vol.versions(oid).unwrap().iter().map(|v| v.no).collect::<Vec<_>>();
    // Saved the way an editor does it: emptied, then written in pieces.
    let save = |vol: &mut Volume<Recorder>, parts: &[&str], now: u64| {
        vol.set_time(now);
        vol.truncate(oid, 0).unwrap();
        let mut at = 0;
        for part in parts {
            vol.write(oid, at, part.as_bytes()).unwrap();
            at += part.len() as u64;
        }
        vol.release(oid);
    };
    save(&mut vol, &["sec", "ond"], 10);
    assert_eq!(numbers(&mut vol), [1]);
    save(&mut vol, &["th", "ir", "d"], 20);
    assert_eq!(numbers(&mut vol), [1, 2]);
    assert_eq!([text(&mut vol, oid, 1), text(&mut vol, oid, 2)], ["first", "second"]);
    assert_eq!(vol.stat_version(oid, 2).unwrap().time, 20);
    // Opened and closed without a change; then left open for hours.
    vol.release(oid);
    for (minutes, want) in [(1, 3), (30, 3), (59, 3), (62, 4), (100, 4), (123, 5)] {
        vol.set_time(1000 + minutes * 60 * 1_000_000_000);
        vol.write(oid, 0, &[b'0' + want as u8]).unwrap();
        assert_eq!(numbers(&mut vol).len(), want, "{minutes}");
    }
    assert_eq!([text(&mut vol, oid, 3), text(&mut vol, oid, 4), text(&mut vol, oid, 5)], ["third", "3hird", "4hird"]);
    // On request, and only if something changed.
    assert_eq!([vol.keep(oid).unwrap(), vol.keep(oid).unwrap()], [6, 6]);
    assert!(vol.stat_version(oid, 6).unwrap().pinned && !vol.stat_version(oid, 5).unwrap().pinned);
    // Off: what is kept stays, and stays what it was.
    vol.set_versioned(oid, false).unwrap();
    vol.release(oid);
    vol.write(oid, 0, b"no more").unwrap();
    assert_eq!(text(&mut vol, oid, 6), "5hird");
    assert_eq!(numbers(&mut vol).len(), 6);
    vol.commit().unwrap();
    assert_eq!(sound(&vol.dev.media, "the end"), 0);
}

/// The file is closed while the disk is busy: what waits stays in memory, but
/// the next change belongs to another session.
#[test]
fn a_close_that_writes_nothing_ends_the_session_too() {
    let (mut vol, oid) = one(b"first");
    vol.write(oid, 0, b"second").unwrap();
    vol.write(oid, 0, b"third.").unwrap();
    assert_eq!(vol.versions(oid).unwrap().len(), 1);
    vol.closed(oid);
    vol.write(oid, 0, b"fourth").unwrap();
    assert_eq!((text(&mut vol, oid, 1), text(&mut vol, oid, 2)), ("first".into(), "third.".into()));
}

/// Dropping gives back exactly what no other state has.
#[test]
fn a_dropped_version_frees_what_only_it_held() {
    let page = |n: u8| [n; BLK];
    let (mut vol, oid) = one(&[0; 40 * BLK]);
    vol.release(oid);
    let used = |vol: &mut Volume<Recorder>| {
        vol.commit().unwrap();
        sound(&vol.dev.media, "between");
        vol.df().free_blocks
    };
    let start = used(&mut vol);
    // Version 1 loses page 1, version 2 the new page 1 and page 2...
    for n in 1..=5u8 {
        vol.write(oid, u64::from(n) * BLK as u64, &page(n)).unwrap();
        vol.write(oid, u64::from(n + 1) * BLK as u64, &page(n)).unwrap();
        vol.release(oid);
    }
    let full = used(&mut vol);
    assert!(vol.versions(oid).unwrap().len() == 5 && start - full >= 5 * 3, "{start} {full}");
    let mut left = full;
    for no in [3, 5, 1, 2, 4] {
        vol.drop_version(oid, no).unwrap();
        assert_eq!(vol.drop_version(oid, no), Err(HlfsError::Noent));
        let now = used(&mut vol);
        assert!(now > left, "{no}: {left} -> {now}");
        left = now;
        for v in vol.versions(oid).unwrap() {
            let mut bytes = vec![0; 40 * BLK];
            vol.read_version(oid, v.no, 0, &mut bytes).unwrap();
            // State n + 1: pages 1..=n have their numbers, page n + 1 the last one.
            let n = v.no as u8 - 1;
            for p in 0..40u8 {
                let want = if p == 0 || p > n + 1 || n == 0 { 0 } else { p.min(n) };
                assert_eq!(bytes[p as usize * BLK], want, "version {}, page {p}", v.no);
            }
        }
    }
    // The headers of the groups that still have a page, and nothing else.
    assert!(start - left <= 6, "{start} {left}");
}
