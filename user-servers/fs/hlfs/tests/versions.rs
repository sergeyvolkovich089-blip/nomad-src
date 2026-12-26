//! Versions of a file (§4.6) against a model, with power cuts.
//!
//! The model knows when a state is kept: at the first change after a close,
//! or when the last version is an hour old. After every cut the volume shows
//! some state the program has seen, not older than its last barrier: the
//! files, all their versions and when each was superseded. `fsck` compares
//! every version's own map with what the lists of the later states say. Now
//! and then days pass and the history is thinned: the model does it by the
//! rule, state by state.
//!
//! `HLFS_VER_SEEDS`, `HLFS_VER_CUTS`, `HLFS_VER_FIRST` — how long to look.

mod common;

use common::{cut, Media, Recorder, Rng};
use hlfs::aging::KEEP_DAYS;
use hlfs::block::BlockDevice;
use hlfs::consts::*;
use hlfs::err::{HlfsError, HlfsResult};
use hlfs::extents::MapLimits;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::versions::VERSION_EVERY_NS;
use hlfs::volume::Volume;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

const NAMES: [&str; 6] = ["a", "b", "c", "d", "e", "f"];

/// What anyone can see: bytes and, by number, when superseded and the bytes.
#[derive(Clone, PartialEq, Default)]
struct File {
    bytes: Vec<u8>,
    old: BTreeMap<u32, (u64, Vec<u8>)>,
}

/// The named files, and by object what was deleted, with its name.
#[derive(Clone, PartialEq, Default)]
struct Tree {
    files: BTreeMap<String, File>,
    trash: BTreeMap<u64, (String, File)>,
}

/// What decides whether the next change keeps the state before it, and what
/// becomes of a file that loses its name.
#[derive(Clone, Default)]
struct Hidden {
    rule: Option<bool>,
    /// States the document had before this file, and that this file had.
    base: u32,
    count: u32,
    changed: bool,
    session: Option<(u32, u64)>,
    /// The earlier files of the document: the number of the last state of
    /// each and its own `base`.
    line: Vec<(u32, u32)>,
    in_line: bool,
    /// The volume's age when each state was superseded, and when the file
    /// was deleted; the states kept on request.
    ages: BTreeMap<u32, u64>,
    gone: u64,
    pins: BTreeSet<u32>,
}

const HOUR: u64 = 3600 * 1_000_000_000;
const DAY: u64 = 24 * HOUR;

impl Hidden {
    /// The states that thinning takes from the document at the age `now`.
    fn thinned(&self, now: u64) -> BTreeSet<u32> {
        let old = |no: u32, next: Option<u32>| {
            let (age, next) = (self.ages[&no], next.map(|no| self.ages[&no]));
            match now - age {
                d if d < HOUR => false,
                d if d < DAY => next.is_some_and(|n| n / HOUR == age / HOUR),
                d if d < KEEP_DAYS * DAY => next.is_some_and(|n| n / DAY == age / DAY),
                _ => true,
            }
        };
        let mut out = BTreeSet::new();
        let states: Vec<u32> = self.ages.keys().copied().collect();
        // Versions first: an earlier file waits for its own ones.
        for (i, &no) in states.iter().enumerate() {
            let whole = self.line.iter().any(|l| l.0 == no);
            // What follows the last state before the present file is not
            // looked for.
            let next = states.get(i + 1).copied().filter(|&next| !(whole && next > self.base));
            if !whole && !self.pins.contains(&no) && old(no, next) {
                out.insert(no);
            }
        }
        for &(no, base) in &self.line {
            // The next file was changed before it was put over this one: its
            // first version may be older than this state, itself it is not.
            let first = states.iter().copied().find(|&next| next > no).filter(|&next| next <= self.base);
            let file = self.line.iter().map(|l| l.0).find(|&next| next > no);
            if (old(no, first) || old(no, file)) && states.iter().all(|n| *n <= base || *n >= no || out.contains(n)) {
                out.insert(no);
            }
        }
        out
    }

    fn forget(&mut self, no: u32) {
        self.changed |= no > self.base && Some(&no) == self.ages.keys().last();
        self.ages.remove(&no);
        self.pins.remove(&no);
        self.line.retain(|state| state.0 != no);
    }
}

struct Run {
    vol: Volume<Recorder>,
    tree: Tree,
    hidden: BTreeMap<u64, Hidden>,
    root: Option<bool>,
    /// Request log position and the state reached there.
    marks: Vec<(usize, Tree)>,
    synced: Vec<(usize, usize)>,
    rng: Rng,
    clock: u64,
    ticked: u64,
    age: u64,
    log: Vec<String>,
    /// Kept by themselves, dropped, changes that were not kept, files that
    /// went on with a document, deleted ones kept and brought back, states
    /// and deleted files that grew old.
    seen: [u64; 8],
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

/// How the log calls a thinning: each state goes on its own.
const OLDER: &str = "older by ";

/// `t` has everything `after` has and nothing `before` had not.
fn between(before: &Tree, t: &Tree, after: &Tree) -> bool {
    let file = |b: &File, t: &File, a: &File| {
        b.bytes == t.bytes && a.bytes == t.bytes && t.old.iter().all(|s| b.old.get(s.0) == Some(s.1)) && a.old.iter().all(|s| t.old.get(s.0) == Some(s.1))
    };
    t.files.keys().eq(before.files.keys())
        && t.files.iter().all(|(name, f)| file(&before.files[name], f, &after.files[name]))
        && after.trash.keys().all(|oid| t.trash.contains_key(oid))
        && t.trash.iter().all(|(oid, (_, f))| {
            before.trash.get(oid).is_some_and(|(_, was)| {
                let bare = File { bytes: was.bytes.clone(), old: BTreeMap::new() };
                file(was, f, after.trash.get(oid).map_or(&bare, |a| &a.1))
            })
        })
}

impl Run {
    fn new(seed: u64) -> (Run, Media) {
        let base = volume(6144, [64, 128, 512][seed as usize % 3]);
        let vol = mounted(base.clone(), seed);
        let mut run = Run {
            vol, tree: Tree::default(), hidden: BTreeMap::new(), root: None, marks: Vec::new(), synced: vec![(0, 0)],
            rng: Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1), clock: 1, ticked: 0, age: 0, log: Vec::new(), seen: [0; 8],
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
        let n = self.tree.files.len() as u64;
        (n > 0).then(|| self.tree.files.keys().nth(self.rng.below(n) as usize).unwrap().clone())
    }

    fn kept(&self, oid: u64) -> bool {
        self.hidden[&oid].rule.or(self.root).unwrap_or(false)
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
    fn before(&mut self, name: &str, oid: u64) -> bool {
        let on = self.kept(oid);
        let (file, h) = (self.tree.files.get_mut(name).unwrap(), self.hidden.get_mut(&oid).unwrap());
        if !on || h.session.is_some_and(|(count, time)| count == h.count && self.clock - time < VERSION_EVERY_NS) {
            self.seen[2] += u64::from(on);
            return false;
        }
        let keep = !file.bytes.is_empty() && h.changed;
        if keep {
            h.count += 1;
            file.old.insert(h.base + h.count, (self.clock, file.bytes.clone()));
            h.ages.insert(h.base + h.count, self.age);
            self.seen[0] += 1;
        }
        h.session = Some((h.count, self.clock));
        keep
    }

    /// The object loses its name: `true` — it stays in the trash.
    fn unnamed(&mut self, name: &str, file: File, oid: u64) -> bool {
        self.hidden.get_mut(&oid).unwrap().session = None;
        let kept = self.kept(oid);
        if kept {
            self.tree.trash.insert(oid, (name.into(), file));
            self.hidden.get_mut(&oid).unwrap().gone = self.age;
            self.seen[4] += 1;
        }
        kept
    }

    /// `name` moves over the file `to`, if there is one.
    fn moved(&mut self, name: &str, oid: u64, to: &str, over: Option<u64>) -> &'static str {
        let mut file = self.tree.files.remove(name).unwrap();
        let mut how = "";
        if let (Some(old), Some(was)) = (over, self.tree.files.remove(to)) {
            self.hidden.get_mut(&old).unwrap().session = None;
            let o = self.hidden[&old].clone();
            let own = was.old.keys().any(|&no| no > o.base);
            if (self.kept(old) || own || o.in_line) && !self.hidden[&oid].in_line {
                let no = o.base + o.count + 1;
                let h = self.hidden.get_mut(&oid).unwrap();
                h.line = o.line.iter().copied().chain([(no, o.base)]).collect();
                (h.in_line, h.base, h.rule) = (true, no, h.rule.or(o.rule));
                let ages = core::mem::take(&mut h.ages).into_iter().map(|(n, age)| (no + n, age));
                h.ages = o.ages.into_iter().chain([(no, self.age)]).chain(ages).collect();
                h.pins = o.pins.into_iter().chain(h.pins.iter().map(|n| no + n)).collect();
                let since = core::mem::replace(&mut file.old, was.old);
                file.old.insert(no, (self.clock, was.bytes));
                file.old.extend(since.into_iter().map(|(n, state)| (no + n, state)));
                self.seen[3] += 1;
                how = ", the next of it";
            } else if self.unnamed(to, was, old) {
                how = ", it is in the trash";
            }
        }
        self.tree.files.insert(to.into(), file);
        how
    }

    /// A state between two requests of one operation.
    fn between(&mut self, grouped: bool, kept: bool) {
        if kept && !grouped {
            self.marks.push((usize::MAX, self.tree.clone()));
            self.log.push("kept".into());
        }
    }

    fn change(&mut self, grouped: bool) -> HlfsResult<String> {
        let what = self.rng.below(26);
        if what < 3 || self.tree.files.is_empty() {
            let name = NAMES[self.rng.below(NAMES.len() as u64) as usize];
            if self.tree.files.contains_key(name) {
                return Ok("busy".into());
            }
            let bytes = self.data();
            let on = !grouped && !self.rng.one_in(4);
            let oid = self.vol.create_in(OID_ROOT, name.as_bytes(), KIND_FILE, &bytes)?;
            self.tree.files.insert(name.into(), File { bytes, old: BTreeMap::new() });
            self.hidden.insert(oid, Hidden { rule: on.then_some(true), changed: true, ..Default::default() });
            self.between(grouped, on);
            if on {
                self.vol.set_history(oid, Some(true))?;
            }
            return Ok(format!("create {name}"));
        }
        let name = self.pick().unwrap();
        let oid = self.oid(&name);
        Ok(match what {
            3..=9 => {
                let data = self.data();
                let len = self.tree.files[&name].bytes.len();
                let at = match self.rng.below(3) {
                    0 => len,
                    _ => self.rng.below(len as u64 + 1) as usize,
                };
                if at + data.len() > 120_000 {
                    return Ok("large".into());
                }
                let kept = self.before(&name, oid);
                self.between(grouped, kept);
                self.vol.write(oid, at as u64, &data)?;
                let b = &mut self.tree.files.get_mut(&name).unwrap().bytes;
                b.resize(len.max(at + data.len()), 0);
                b[at..at + data.len()].copy_from_slice(&data);
                self.hidden.get_mut(&oid).unwrap().changed = true;
                format!("write {name} @{at}+{}", data.len())
            }
            10..=11 => {
                let size = if self.rng.one_in(3) { 0 } else { self.rng.below(50_000) as usize };
                if size == self.tree.files[&name].bytes.len() {
                    return Ok("same".into());
                }
                let kept = self.before(&name, oid);
                self.between(grouped, kept);
                self.vol.truncate(oid, size as u64)?;
                self.tree.files.get_mut(&name).unwrap().bytes.resize(size, 0);
                self.hidden.get_mut(&oid).unwrap().changed = true;
                format!("truncate {name} {size}")
            }
            12..=13 => {
                self.vol.release(oid);
                self.hidden.get_mut(&oid).unwrap().session = None;
                format!("close {name}")
            }
            14..=16 => {
                let old: Vec<u32> = self.tree.files[&name].old.keys().copied().collect();
                if old.is_empty() {
                    return Ok("none".into());
                }
                let no = old[self.rng.below(old.len() as u64) as usize];
                let h = self.hidden.get_mut(&oid).unwrap();
                let whole = h.line.iter().find(|state| state.0 == no).copied();
                if whole.is_some_and(|(_, base)| old.iter().any(|&n| n > base && n < no)) {
                    assert!(matches!(self.vol.drop_version(oid, no), Err(HlfsError::Inval(_))), "drop {name};{no}");
                    return Ok(format!("not yet {name};{no}"));
                }
                h.forget(no);
                self.vol.drop_version(oid, no)?;
                self.tree.files.get_mut(&name).unwrap().old.remove(&no);
                self.seen[1] += 1;
                format!("drop {name};{no}")
            }
            17 if !grouped => {
                let (file, h) = (self.tree.files.get_mut(&name).unwrap(), self.hidden.get_mut(&oid).unwrap());
                let new = h.changed || file.old.keys().all(|&no| no <= h.base);
                if new {
                    h.count += 1;
                    file.old.insert(h.base + h.count, (self.clock, file.bytes.clone()));
                    h.ages.insert(h.base + h.count, self.age);
                    h.changed = false;
                }
                let want = *file.old.keys().last().unwrap();
                h.pins.insert(want);
                assert_eq!(self.vol.keep(oid)?, want, "keep {name}");
                format!("keep {name}")
            }
            18 if !grouped => {
                let rule = [Some(true), Some(false), None][self.rng.below(3) as usize];
                if self.rng.one_in(3) {
                    self.vol.set_history(OID_ROOT, rule)?;
                    self.root = rule;
                    return Ok(format!("history / {rule:?}"));
                }
                self.vol.set_history(oid, rule)?;
                self.hidden.get_mut(&oid).unwrap().rule = rule;
                format!("history {name} {rule:?}")
            }
            19..=21 => {
                let to = NAMES[self.rng.below(NAMES.len() as u64) as usize];
                if to == name {
                    return Ok("same".into());
                }
                let over = self.tree.files.contains_key(to).then(|| self.oid(to));
                self.vol.rename_in(OID_ROOT, name.as_bytes(), OID_ROOT, to.as_bytes())?;
                let how = self.moved(&name, oid, to, over);
                format!("rename {name} {to}{how}")
            }
            22..=23 if !self.tree.trash.is_empty() => {
                let nth = self.rng.below(self.tree.trash.len() as u64) as usize;
                let (&gone, (was, _)) = self.tree.trash.iter().nth(nth).unwrap();
                let was = was.clone();
                if self.rng.one_in(3) {
                    self.vol.purge(OID_ROOT, gone)?;
                    self.tree.trash.remove(&gone);
                    return Ok(format!("purge {was}"));
                }
                let to = NAMES[self.rng.below(NAMES.len() as u64) as usize];
                let place = (to != was).then_some((OID_ROOT, to.as_bytes()));
                if self.tree.files.contains_key(to) {
                    assert!(matches!(self.vol.restore(OID_ROOT, gone, place), Err(HlfsError::Inval(_))), "restore {to}");
                    return Ok("busy".into());
                }
                self.vol.restore(OID_ROOT, gone, place)?;
                let (_, file) = self.tree.trash.remove(&gone).unwrap();
                self.tree.files.insert(to.into(), file);
                self.seen[5] += 1;
                format!("restore {was} as {to}")
            }
            _ => {
                self.vol.remove(&format!("/{name}"))?;
                let file = self.tree.files.remove(&name).unwrap();
                let kept = self.unnamed(&name, file, oid);
                format!("remove {name}, kept: {kept}")
            }
        })
    }

    fn tick(&mut self) {
        self.age += (self.clock - self.ticked).min(DAY);
        self.ticked = self.clock;
        self.vol.set_time(self.clock);
    }

    /// Days pass, and the history is thinned.
    fn grow_old(&mut self) -> HlfsResult<String> {
        let days = [0, 0, 0, 1, 1, 2, 12, 31][self.rng.below(8) as usize];
        for _ in 0..days {
            // A clock that is set forward by months is a day at most.
            self.clock += if self.rng.one_in(3) { 90 * DAY } else { DAY };
            self.tick();
        }
        // An earlier file goes in the pass after its versions.
        (0..3).try_for_each(|_| self.vol.tidy_whole())?;
        let (mut states, was) = (0, self.tree.trash.len());
        let hidden = &mut self.hidden;
        self.tree.trash.retain(|oid, _| self.age - hidden[oid].gone < KEEP_DAYS * DAY);
        let named = self.tree.files.iter_mut().map(|(name, file)| (self.vol.resolve_path(&format!("/{name}")).unwrap().oid, file));
        let trash = self.tree.trash.iter_mut().map(|(&oid, (_, file))| (oid, file));
        for (oid, file) in named.collect::<Vec<_>>().into_iter().chain(trash) {
            let h = hidden.get_mut(&oid).unwrap();
            let gone = h.thinned(self.age);
            states += gone.len();
            for no in gone.into_iter().rev() {
                h.forget(no);
                file.old.remove(&no);
            }
        }
        let gone = was - self.tree.trash.len();
        self.seen[6] += states as u64;
        self.seen[7] += gone as u64;
        Ok(format!("{OLDER}{days} days: {states} states, {gone} files"))
    }

    fn step(&mut self) -> HlfsResult<()> {
        // Now and then more than an hour.
        self.clock += match self.rng.below(12) {
            0 => VERSION_EVERY_NS,
            _ => self.rng.below(900) * 1_000_000,
        };
        self.tick();
        let what = match self.rng.below(14) {
            13 => self.grow_old()?,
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
                    for (oid, h) in &mut self.hidden {
                        h.session = after[oid].session;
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

fn read_file<D: BlockDevice>(vol: &mut Volume<D>, oid: u64) -> HlfsResult<File> {
    let size = vol.stat(oid)?.size;
    let mut file = File { bytes: vol.read_to_vec(oid, 0, size)?, old: BTreeMap::new() };
    for v in vol.versions(oid)? {
        assert_eq!(vol.stat_version(oid, v.no)?, v);
        let mut bytes = vec![0; v.size as usize];
        vol.read_version(oid, v.no, 0, &mut bytes)?;
        assert!(vol.read_version(oid, v.no, 1, &mut bytes).is_err());
        file.old.insert(v.no, (v.time, bytes));
    }
    Ok(file)
}

fn read_tree<D: BlockDevice>(vol: &mut Volume<D>) -> HlfsResult<Tree> {
    let mut out = Tree::default();
    for e in vol.readdir(OID_ROOT)? {
        let name = String::from_utf8(e.name).unwrap();
        if NAMES.contains(&name.as_str()) {
            out.files.insert(name, read_file(vol, e.oid)?);
        }
    }
    for gone in vol.trash(None)? {
        assert!(vol.index.is_gone(gone.oid) && gone.dir == OID_ROOT);
        assert_eq!(vol.write(gone.oid, 0, b"x"), Err(HlfsError::Noent));
        out.trash.insert(gone.oid, (String::from_utf8(gone.name).unwrap(), read_file(vol, gone.oid)?));
    }
    Ok(out)
}

fn short(t: &Tree) -> String {
    let sum = |b: &[u8]| format!("{}/{:08x}", b.len(), hlfs::crc32c::crc32c(b));
    let file = |f: &File| {
        let old = f.old.iter().map(|(no, (time, b))| format!(";{no}@{time}={}", sum(b)));
        format!("{}{}", sum(&f.bytes), old.collect::<String>())
    };
    let files = t.files.iter().map(|(name, f)| format!("{name}:{}", file(f)));
    files.chain(t.trash.iter().map(|(oid, (name, f))| format!("~{oid}={name}:{}", file(f)))).collect::<Vec<_>>().join(" ")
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
    let thinning = |i: usize| i > oldest && run.log[i].starts_with(OLDER) && between(&run.marks[i - 1].1, &got, &run.marks[i].1);
    if !(oldest..=newest).any(|i| run.marks[i].1 == got || thinning(i)) {
        let seen: Vec<_> = (oldest..=newest).map(|i| format!("{i} [{}]: {}", run.log[i], short(&run.marks[i].1))).collect();
        panic!("{when}: no state in {oldest}..={newest}\n got {}\n {}", short(&got), seen.join("\n "));
    }
    let dying = sound(&media, &when);
    // The recovered volume goes on: every file changes, a version goes.
    vol.set_time(run.clock + 1);
    let mut want = got.clone();
    for (name, file) in want.files.iter_mut() {
        let oid = vol.resolve_path(&format!("/{name}")).unwrap().oid;
        let on = vol.has_history(oid);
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
            match vol.drop_version(oid, no) {
                Ok(()) => drop(file.old.remove(&no)),
                // The last state of an earlier file goes after its others.
                Err(HlfsError::Inval(_)) if file.old.range(..no).next().is_some() => {}
                Err(e) => panic!("{when}: drop {name};{no}: {e}"),
            }
        }
    }
    let gone: Vec<u64> = want.trash.keys().copied().collect();
    for (oid, free) in gone.into_iter().zip(NAMES) {
        let (_, file) = want.trash.remove(&oid).unwrap();
        if want.files.contains_key(free) {
            vol.purge(OID_ROOT, oid).unwrap_or_else(|e| panic!("{when}: purge {oid}: {e}"));
        } else {
            vol.restore(OID_ROOT, oid, Some((OID_ROOT, free.as_bytes()))).unwrap_or_else(|e| panic!("{when}: restore {oid}: {e}"));
            want.files.insert(free.into(), file);
        }
    }
    let clean = rng.one_in(2);
    if clean { vol.commit() } else { vol.sync() }.unwrap_or_else(|e| panic!("{when}: commit: {e}"));
    assert_eq!(vol.unordered, 0, "{when}: committed before what waited");
    let tree = read_tree(&mut vol).unwrap_or_else(|e| panic!("{when}: after: {e}"));
    assert!(tree == want, "{when}: after\n got {}\n want {}", short(&tree), short(&want));
    let left = sound(&vol.dev.media, &format!("{when}, after a write"));
    assert!(left == 0 || !clean, "{when}: blocks nobody frees");
    vol.tidy_whole().and_then(|()| vol.commit()).unwrap_or_else(|e| panic!("{when}: thinning: {e}"));
    assert_eq!(sound(&vol.dev.media, &format!("{when}, thinned")), 0, "{when}");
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
    let counts = [(); 10].map(|_| AtomicU64::new(0));
    let [kept, dropped, same, joined, gone, back, thinned, buried, dying, logged] = &counts;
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
        for (count, seen) in [kept, dropped, same, joined, gone, back, thinned, buried].into_iter().zip(run.seen) {
            count.fetch_add(seen, Relaxed);
        }
        let mut rng = Rng(seed + 77);
        for _ in 0..env("HLFS_VER_CUTS", 30) {
            let at = rng.below(run.vol.dev.events.len() as u64 + 1) as usize;
            let found = check(&run, &base, at, &mut rng, seed);
            dying.fetch_add(found[0].min(1), Relaxed);
            logged.fetch_add(found[1].min(1), Relaxed);
        }
    });
    let seen = counts.map(AtomicU64::into_inner);
    println!("kept {}, dropped {}, changed again {}, saved over {}, deleted {}, restored {}", seen[0], seen[1], seen[2], seen[3], seen[4], seen[5]);
    println!("grown old: states {}, deleted files {}", seen[6], seen[7]);
    println!("cuts: in the middle of a deletion {}, with bytes in the log {}", seen[8], seen[9]);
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
        vol.set_history(oid, Some(true)).unwrap();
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
            vol, tree: Tree { files: BTreeMap::from([("a".into(), file)]), ..Default::default() }, hidden: BTreeMap::new(), root: None, marks: Vec::new(), synced: vec![(0, 0)],
            rng: Rng(seed), clock: 1, ticked: 0, age: 0, log: Vec::new(), seen: [0; 8],
        };
        run.mark("start".into());
        for no in [2 + seed as u32 % 3, 5, 1] {
            run.vol.drop_version(oid, no).unwrap();
            run.tree.files.get_mut("a").unwrap().old.remove(&no);
            run.mark(format!("drop {no}"));
        }
        run.vol.remove("/a").unwrap();
        let file = run.tree.files.remove("a").unwrap();
        run.tree.trash.insert(oid, ("a".into(), file));
        run.mark("remove".into());
        run.vol.purge(OID_ROOT, oid).unwrap();
        run.tree.trash.clear();
        run.mark("purge".into());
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
    vol.set_history(oid, Some(true)).unwrap();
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
    vol.set_history(oid, Some(false)).unwrap();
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
