//! Power cuts at any request, against a model (§8, НФТ-3).
//!
//! A run is a random list of operations over a small volume. Every request
//! to the device is recorded, and for a cut at any of them the media it
//! could leave is built (`common::cut`), mounted and compared:
//!
//! * the tree is the model's at some operation boundary, not older than the
//!   last barrier the program asked for, and a batch is one operation;
//! * a file's bytes are the model's at that same boundary, also those that
//!   waited in memory when the operation after them was committed;
//! * fsck level 2 finds nothing, before the volume is used and after;
//! * a second cut, right after the recovery's first writes, changes nothing.
//!
//! `HLFS_CRASH_SEEDS`, `HLFS_CRASH_CUTS` — how long to look,
//! `HLFS_CRASH_FIRST` — from which seed.

mod common;

use common::{cut, Media, Recorder, Rng};
use hlfs::block::BlockDevice;
use hlfs::consts::*;
use hlfs::err::HlfsResult;
use hlfs::extents::MapLimits;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;
use std::collections::BTreeMap;

const BLOCKS: u64 = 6144;

#[derive(Clone, PartialEq, Debug)]
enum Node {
    Dir,
    File(Vec<u8>),
}

type Tree = BTreeMap<String, Node>;

/// A model state and where in the request log it was reached.
struct Mark {
    at: usize,
    tree: Tree,
    /// The operation that led here may be cut into several transactions.
    parts: Option<Parts>,
}

/// What a cut inside such an operation leaves of the file.
#[derive(Clone)]
enum Parts {
    /// Shrinks from the end, in whole pages.
    Shrink(String),
    /// Written from the start, up to a page's edge.
    Write(String, usize, Vec<u8>),
}

impl Parts {
    /// The states between `before` and `after`.
    fn between(&self, got: &Tree, before: &Tree) -> bool {
        let (Parts::Shrink(path) | Parts::Write(path, ..)) = self;
        let (Some(Node::File(g)), Some(Node::File(old))) = (got.get(path), before.get(path)) else { return false };
        let mut want = old.clone();
        match self {
            Parts::Shrink(_) => want.truncate(g.len()),
            Parts::Write(_, off, data) => {
                // The longest part that `got` has: up to a page's edge.
                let end = (1..=data.len()).rev().filter(|n| (off + n) % BLK == 0).find(|n| g.get(*off..off + n) == Some(&data[..*n]));
                let Some(n) = end else { return false };
                want.resize(want.len().max(off + n), 0);
                want[*off..off + n].copy_from_slice(&data[..n]);
            }
        }
        let mut tree = before.clone();
        tree.insert(path.clone(), Node::File(want));
        (g.len() % BLK == 0 || g.len() == old.len()) && *got == tree
    }
}

struct Run {
    vol: Volume<Recorder>,
    tree: Tree,
    marks: Vec<Mark>,
    /// (request log position, mark index): a finished barrier.
    synced: Vec<(usize, usize)>,
    rng: Rng,
    clock: u64,
    log: Vec<String>,
    /// Set by an operation that may go in parts.
    parts: Option<Parts>,
}

fn split(path: &str) -> (&str, &str) {
    let at = path.rfind('/').unwrap();
    (&path[..at], &path[at + 1..])
}

impl Run {
    /// `holes`: the free space starts in that many pieces (a tree of them
    /// has 252 entries to a leaf).
    fn new(seed: u64, journal: u64, holes: usize) -> (Self, Media) {
        let mut dev = Recorder::blank(BLOCKS);
        let opts = MkfsOpts {
            vol_blocks: BLOCKS,
            journal_len_blocks: journal,
            ag_size_blocks: 3000,
            cluster_cap: 16384,
            uuid: [9; 16],
            time_ns: 1,
            embed: vec![],
        };
        mkfs(&mut dev, &opts).unwrap();
        let mut tree = Tree::new();
        if holes != 0 {
            let mut vol = Volume::mount(dev).unwrap();
            for i in 0..2 * holes {
                vol.create(&format!("/h{i}"), b"").unwrap();
            }
            for i in 0..2 * holes {
                if i % 2 == 0 {
                    vol.remove(&format!("/h{i}")).unwrap();
                } else {
                    tree.insert(format!("/h{i}"), Node::File(Vec::new()));
                }
            }
            vol.commit().unwrap();
            dev = vol.into_device();
        }
        let base = dev.media;
        let vol = Volume::mount(Recorder::new(base.clone())).unwrap();
        let mut run = Self { vol, tree, marks: Vec::new(), synced: Vec::new(), rng: Rng(seed | 1), clock: 1, log: Vec::new(), parts: None };
        run.mark();
        run.synced.push((0, 0));
        (run, base)
    }

    fn mark(&mut self) {
        let at = self.vol.dev.events.len();
        self.marks.push(Mark { at, tree: self.tree.clone(), parts: self.parts.take() });
    }

    fn oid(&mut self, path: &str) -> u64 {
        if path.is_empty() { OID_ROOT } else { self.vol.resolve_path(path).unwrap().oid }
    }

    fn pick(&mut self, want_dir: bool) -> Option<String> {
        let of_kind: Vec<&String> = self.tree.iter().filter(|(_, n)| (**n == Node::Dir) == want_dir).map(|(p, _)| p).collect();
        if of_kind.is_empty() {
            return None;
        }
        let i = self.rng.below(of_kind.len() as u64) as usize;
        Some(of_kind[i].clone())
    }

    /// Long names: a dozen entries already leave the resident area.
    fn fresh_name(&mut self) -> String {
        let dir = if self.rng.one_in(3) { String::new() } else { self.pick(true).unwrap_or_default() };
        let n = self.rng.below(40);
        let pad = "n".repeat(if n % 2 == 0 { 180 } else { 3 });
        format!("{dir}/{pad}{n}")
    }

    fn bytes(&mut self, max: u64) -> Vec<u8> {
        let len = match self.rng.below(4) {
            0 => self.rng.below(200),
            1 => self.rng.below(5000),
            _ => self.rng.below(max),
        } as usize;
        let seed = self.rng.next();
        (0..len).map(|i| (seed >> (i % 7)) as u8 ^ (i / 251) as u8).collect()
    }

    fn change(&mut self) -> HlfsResult<String> {
        Ok(match self.rng.below(12) {
            0..=2 => {
                let p = self.fresh_name();
                if self.tree.contains_key(&p) {
                    return Ok("busy".into());
                }
                let data = self.bytes(30_000);
                let (dir, name) = split(&p);
                let dir = self.oid(dir);
                if self.rng.one_in(6) {
                    self.vol.create_in(dir, name.as_bytes(), KIND_DIR, &[])?;
                    self.tree.insert(p.clone(), Node::Dir);
                    return Ok(format!("mkdir {p}"));
                }
                self.vol.create_in(dir, name.as_bytes(), KIND_FILE, &data)?;
                let n = data.len();
                self.tree.insert(p.clone(), Node::File(data));
                format!("create {p} {n}")
            }
            3..=4 => {
                let Some(p) = self.pick(false) else { return Ok("none".into()) };
                let data = self.bytes(20_000);
                let oid = self.oid(&p);
                let Some(Node::File(b)) = self.tree.get_mut(&p) else { unreachable!() };
                if b.len() + data.len() > 80_000 {
                    return Ok("large".into());
                }
                self.vol.write(oid, b.len() as u64, &data)?;
                b.extend_from_slice(&data);
                format!("append {p} {}", data.len())
            }
            5..=6 => {
                let Some(p) = self.pick(false) else { return Ok("none".into()) };
                let data = self.bytes(9000);
                let oid = self.oid(&p);
                let off = {
                    let Some(Node::File(b)) = self.tree.get(&p) else { unreachable!() };
                    self.rng.below(b.len() as u64 + 5000) as usize
                };
                if data.is_empty() {
                    return Ok("empty".into());
                }
                self.vol.write(oid, off as u64, &data)?;
                let Some(Node::File(b)) = self.tree.get_mut(&p) else { unreachable!() };
                let end = off + data.len();
                if b.len() < end {
                    b.resize(end, 0);
                }
                b[off..end].copy_from_slice(&data);
                format!("write {p} @{off}+{}", data.len())
            }
            7 => {
                let Some(p) = self.pick(false) else { return Ok("none".into()) };
                let size = self.rng.below(40_000) as usize;
                let oid = self.oid(&p);
                self.vol.truncate(oid, size as u64)?;
                let Some(Node::File(b)) = self.tree.get_mut(&p) else { unreachable!() };
                b.resize(size, 0);
                format!("truncate {p} {size}")
            }
            8..=9 => {
                let Some(from) = self.pick(false) else { return Ok("none".into()) };
                let to = if self.rng.one_in(3) { self.pick(false).unwrap() } else { self.fresh_name() };
                if matches!(self.tree.get(&to), Some(Node::Dir)) || from == to {
                    return Ok("busy".into());
                }
                let (od, on) = split(&from);
                let (nd, nn) = split(&to);
                let (od, nd) = (self.oid(od), self.oid(nd));
                self.vol.rename_in(od, on.as_bytes(), nd, nn.as_bytes())?;
                let node = self.tree.remove(&from).unwrap();
                self.tree.insert(to.clone(), node);
                format!("rename {from} {to}")
            }
            _ => {
                let Some(p) = self.pick(false) else { return Ok("none".into()) };
                self.vol.remove(&p)?;
                self.tree.remove(&p);
                format!("remove {p}")
            }
        })
    }

    /// The owner's barrier in steps: the volume works on while the device
    /// flushes, and may finish the transaction before the owner comes back.
    fn fence(&mut self) -> HlfsResult<()> {
        let mut left = self.vol.fence()?;
        self.noted("fence".into());
        let covered = self.marks.len() - 1;
        while let Some(txn) = left {
            self.meanwhile()?;
            let flushed = self.vol.dev.flush();
            let batch = self.rng.one_in(6);
            if batch && flushed.is_ok() {
                self.vol.group_begin()?;
                let first = self.change()?;
                left = self.vol.fence_passed(txn, flushed)?;
                let second = self.change()?;
                self.vol.group_commit()?;
                self.noted(format!("batch over a step [{first}; {second}]"));
            } else {
                self.meanwhile()?;
                left = self.vol.fence_passed(txn, flushed)?;
            }
        }
        // What was there when it began; a nested barrier may cover more.
        let covered = covered.max(self.synced.last().unwrap().1);
        self.synced.push((self.vol.dev.events.len(), covered));
        Ok(())
    }

    fn meanwhile(&mut self) -> HlfsResult<()> {
        for _ in 0..self.rng.below(4) {
            match self.rng.below(12) {
                0 => self.barrier(false)?,
                1 => self.barrier(true)?,
                2 => self.fence()?,
                _ => {
                    let what = self.change()?;
                    self.noted(what);
                }
            }
        }
        Ok(())
    }

    /// The program's own barrier, or the unmount's.
    fn barrier(&mut self, clean: bool) -> HlfsResult<()> {
        if clean { self.vol.commit()? } else { self.vol.sync()? }
        self.noted(if clean { "commit" } else { "sync" }.into());
        self.synced.push((self.vol.dev.events.len(), self.marks.len() - 1));
        Ok(())
    }

    fn noted(&mut self, what: String) {
        self.mark();
        self.log.push(what);
    }

    fn step(&mut self) -> HlfsResult<()> {
        self.clock += self.rng.below(900) * 1_000_000;
        self.vol.set_time(self.clock);
        let what = match self.rng.below(20) {
            0 => {
                self.vol.group_begin()?;
                let n = 2 + self.rng.below(4);
                let ops = (0..n).map(|_| self.change()).collect::<HlfsResult<Vec<String>>>()?;
                self.vol.group_commit()?;
                format!("batch [{}]", ops.join("; "))
            }
            n @ 1..=3 => return self.barrier(n == 3),
            4..=5 => return self.fence(),
            6..=7 => {
                // The last handle closed: what the log holds may wait on.
                if let Some(path) = self.pick(false) {
                    let oid = self.oid(&path);
                    self.vol.release(oid);
                }
                return Ok(());
            }
            _ => self.change()?,
        };
        self.noted(what);
        Ok(())
    }
}

/// A file that only takes up room: too large to keep a copy of it for every
/// state. That its pages are its own and whole, fsck says.
const REST: &str = "/rest";

fn read_tree<D: hlfs::block::BlockDevice>(vol: &mut Volume<D>) -> Result<Tree, String> {
    let mut out = Tree::new();
    let mut dirs = vec![(OID_ROOT, String::new())];
    while let Some((dir, at)) = dirs.pop() {
        for e in vol.readdir(dir).map_err(|e| format!("readdir {at}: {e}"))? {
            let path = format!("{at}/{}", String::from_utf8_lossy(&e.name));
            if e.kind == KIND_DIR as u8 {
                dirs.push((e.oid, path.clone()));
                out.insert(path, Node::Dir);
            } else if path != REST {
                let st = vol.stat(e.oid).map_err(|x| format!("stat {path}: {x}"))?;
                let bytes = vol.read_to_vec(e.oid, 0, st.size).map_err(|x| format!("read {path}: {x}"))?;
                out.insert(path, Node::File(bytes));
            }
        }
    }
    Ok(out)
}

fn short(t: &Tree) -> String {
    t.iter()
        .map(|(p, n)| match n {
            Node::Dir => format!("{}/", p.replace("nnnn", "")),
            Node::File(b) => format!("{}:{}/{:08x}", p.replace("nnnn", ""), b.len(), hlfs::crc32c::crc32c(b)),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The media as they are: a look at a volume must not change it.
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

/// Files without a name that still hold their blocks, and extents that do not
/// lie behind their group's header.
fn sound(media: &Media, when: &str) -> [u64; 2] {
    let rep = fsck_level2(ReadOnly(media));
    // A torn superblock copy is what the other two are for.
    let bad: Vec<_> = rep.issues.iter().filter(|i| !i.contains("superblock") && !i.contains("копий суперблока")).collect();
    assert!(bad.is_empty(), "{when}: {bad:?}");
    [rep.dying, rep.apart]
}

/// Also: how many files have bytes that only the log holds.
fn check(run: &Run, base: &Media, at: usize, rng: &mut Rng, seed: u64) -> [u64; 3] {
    let media = cut(base, &run.vol.dev.events, at, rng);
    let when = format!("seed {seed}, cut at {at} of {}", run.vol.dev.events.len());
    let mut vol = Volume::mount(Recorder::new(media.clone())).unwrap_or_else(|e| panic!("{when}: mount: {e}"));
    assert_eq!(vol.log_damaged, None, "{when}: a cut is not damage");
    // What the log holds waits again, with its room, and is no news to the
    // volume's owner.
    assert!(vol.promise_holds_after_a_cut(), "{when}: no room for {:?}", vol.waiting_in_ring());
    assert_eq!((vol.unsynced(), vol.losses), (None, 0), "{when}");
    let logged = vol.waiting_in_ring().0 as u64;
    let got = read_tree(&mut vol).unwrap_or_else(|e| panic!("{when}: {e}"));
    // A forced write the cut fell on may have had no answer yet, and then
    // neither had the barrier that ends with it.
    let answered = at - usize::from(at > 0 && matches!(run.vol.dev.events[at - 1], common::Event::Forced(..)));
    let oldest = run.synced.iter().rev().find(|(pos, _)| *pos <= answered).unwrap().1;
    let newest = run.marks.iter().position(|m| m.at >= at).unwrap_or(run.marks.len() - 1);
    // Marks past `newest` at the same position saw no more requests.
    let newest = (newest..run.marks.len()).take_while(|&i| run.marks[i].at <= at.max(run.marks[newest].at)).last().unwrap_or(newest);
    let hit = (oldest..=newest).rev().find(|&i| {
        let parts = run.marks[i].parts.as_ref().filter(|_| i > 0);
        got == run.marks[i].tree || parts.is_some_and(|p| p.between(&got, &run.marks[i - 1].tree))
    });
    if hit.is_none() {
        panic!(
            "{when}: no state in {oldest}..={newest}\n got {}\n {}\n ops {:?}",
            short(&got),
            (oldest..=newest).map(|i| format!("{i}: {}", short(&run.marks[i].tree))).collect::<Vec<_>>().join("\n "),
            &run.log[oldest.saturating_sub(1)..newest.min(run.log.len())]
        );
    }
    let found = sound(&media, &when);
    assert!(vol.dev.events.is_empty(), "{when}: a mount writes nothing");
    // The recovered volume takes writes, and a cut in the middle of those
    // brings back the same tree, without them or with the first ones.
    vol.set_time(run.clock + 1);
    let new = "/after-the-cut";
    let mut trees = vec![got.clone()];
    vol.create(new, &[7; 9000]).unwrap_or_else(|e| panic!("{when}: create: {e}"));
    let mut tree = got.clone();
    tree.insert(new.into(), Node::File(vec![7; 9000]));
    trees.push(tree.clone());
    let files: Vec<_> = got.iter().filter_map(|(p, n)| matches!(n, Node::File(b) if !b.is_empty()).then_some(p)).collect();
    if !files.is_empty() {
        let path = files[rng.below(files.len() as u64) as usize];
        let Some(Node::File(b)) = tree.get_mut(path) else { unreachable!() };
        let off = rng.below(b.len() as u64) as usize;
        let oid = vol.resolve_path(path).unwrap().oid;
        vol.write(oid, off as u64, &[9; 300]).unwrap_or_else(|e| panic!("{when}: write: {e}"));
        b.resize(b.len().max(off + 300), 0);
        b[off..off + 300].fill(9);
        trees.push(tree);
    }
    let small = rng.one_in(2);
    if small { vol.sync() } else { vol.commit() }.unwrap_or_else(|e| panic!("{when}: commit: {e}"));
    assert_eq!(vol.unordered, 0, "{when}");
    assert_eq!(sound(&vol.dev.media, &format!("{when}, after a write"))[0], 0, "{when}: blocks nobody frees");
    let at = rng.below(vol.dev.events.len() as u64 + 1) as usize;
    let again = cut(&media, &vol.dev.events, at, rng);
    let when = format!("{when}, again at {at} of {}", vol.dev.events.len());
    let mut second = Volume::mount(Recorder::new(again.clone())).unwrap_or_else(|e| panic!("{when}: mount: {e}"));
    let tree = read_tree(&mut second).unwrap_or_else(|e| panic!("{when}: {e}"));
    assert!(trees.contains(&tree), "{when}: the second recovery differs\n {}\n {}", short(&got), short(&tree));
    assert!(second.promise_holds_after_a_cut(), "{when}: no room for {:?}", second.waiting_in_ring());
    sound(&again, &when);
    second.create("/after-two", &[8; 5000]).unwrap_or_else(|e| panic!("{when}: create: {e}"));
    second.commit().unwrap_or_else(|e| panic!("{when}: commit: {e}"));
    sound(&second.dev.media, &format!("{when}, after a write"));
    [found[0], found[1], logged]
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

impl Run {
    fn go(&mut self, seed: u64) {
        let r = self.step();
        r.unwrap_or_else(|e| panic!("seed {seed}: {e}: {:?} {:?} after {:?}", self.vol.log.info(), self.vol.df(), self.log.last()));
    }
}

/// Seeds in lanes, each with its own volume.
fn seeds(default: u64, each: impl Fn(u64) + Sync) {
    let first = env("HLFS_CRASH_FIRST", 1);
    let seeds = first..first + env("HLFS_CRASH_SEEDS", default);
    std::thread::scope(|scope| {
        for lane in 0..4 {
            let (each, seeds) = (&each, seeds.clone());
            scope.spawn(move || seeds.filter(|s| s % 4 == lane).for_each(each));
        }
    });
}

fn start(seed: u64, holes: usize) -> (Run, Media) {
    Run::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), [64, 128, 512][seed as usize % 3], holes)
}

/// Of the cuts, how many left files without a name, extents lying apart, and
/// how many left bytes in the log.
fn cuts(run: &Run, base: &Media, seed: u64, default: u64) -> [u64; 3] {
    assert_eq!(run.vol.unordered, 0, "seed {seed}: committed before what waited");
    let mut rng = Rng(seed + 77);
    let mut found = [0; 3];
    for _ in 0..env("HLFS_CRASH_CUTS", default) {
        let at = rng.below(run.vol.dev.events.len() as u64 + 1) as usize;
        let after = check(run, base, at, &mut rng, seed);
        found = [found[0] + after[0].min(1), found[1] + after[1], found[2] + after[2].min(1)];
    }
    found
}

#[test]
fn a_cut_at_any_request_leaves_a_state_the_program_has_seen() {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let (all, logged) = (AtomicU64::new(0), AtomicU64::new(0));
    seeds(24, |seed| {
        let (mut run, base) = start(seed, 0);
        // Tries again are not seen in the log: the device ends the same.
        run.vol.dev.flaky = seed % 5 == 0;
        run.vol.set_tended(seed % 2 == 0);
        for _ in 0..120 {
            run.go(seed);
        }
        logged.fetch_add(cuts(&run, &base, seed, 40)[2], Relaxed);
        all.fetch_add(env("HLFS_CRASH_CUTS", 40), Relaxed);
    });
    let (all, logged) = (all.into_inner(), logged.into_inner());
    println!("{logged} cuts of {all} left bytes in the log");
    assert!(logged > all / 10);
}

/// The same with free space in hundreds of pieces: its trees have several
/// nodes, and they split and merge as the run goes.
#[test]
fn a_cut_while_the_free_space_trees_change_shape() {
    seeds(8, |seed| {
        let (mut run, base) = start(seed, 240 + seed as usize % 40);
        for _ in 0..120 {
            run.go(seed);
        }
        cuts(&run, &base, seed, 15);
    });
}

/// The volume is nearly full and what is free lies in single blocks: a group
/// is a header and its pages apart from it and from each other. A cut leaves
/// none of them lost or taken twice.
#[test]
fn a_cut_among_single_blocks() {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let apart = AtomicU64::new(0);
    seeds(8, |seed| {
        let mut rng = Rng(seed * 104_729);
        let (mut run, _) = start(seed, 0);
        for (path, pages) in [("/a", 60), ("/b", 40), ("/c", 30)] {
            let data = vec![seed as u8; pages * BLK];
            run.vol.create(path, &data).unwrap();
            run.tree.insert(path.into(), Node::File(data));
        }
        let pages = run.vol.df().free_blocks - 500;
        let rest = run.vol.create(REST, &vec![seed as u8; pages as usize * BLK]).unwrap();
        let mut rounds = 0;
        while sound(&run.vol.dev.media, "the base")[1] < 200 {
            for _ in 0..100 {
                run.vol.write(rest, rng.below(pages) * BLK as u64, &[rounds; BLK]).unwrap();
            }
            run.vol.commit().unwrap();
            rounds += 1;
            assert!(rounds < 100, "seed {seed}: the free space stays whole");
        }
        // Bytes in any file (a fence makes, renames and removes some between
        // its steps), many before the next one.
        let mut writes = |run: &mut Run, n: u64| {
            for k in 0..n {
                let Some(path) = run.pick(false) else { return };
                let oid = run.oid(&path);
                let Some(Node::File(b)) = run.tree.get_mut(&path) else { unreachable!() };
                let at = rng.below(b.len().min(60 * BLK) as u64 + 1) as usize;
                let data = vec![(n * 7 + k) as u8; 1 + rng.below(BLK as u64) as usize];
                b.resize(b.len().max(at + data.len()), 0);
                b[at..at + data.len()].copy_from_slice(&data);
                run.vol.write(oid, at as u64, &data).unwrap();
                run.noted(format!("write {path} @{at}+{}", data.len()));
            }
        };
        let base = run.vol.dev.media.clone();
        run.vol = Volume::mount(Recorder::new(base.clone())).unwrap();
        run.vol.set_tended(seed % 2 == 0);
        run.marks.clear();
        run.synced.clear();
        run.mark();
        run.synced.push((0, 0));
        for i in 0..24 {
            match i % 6 {
                3 => run.barrier(i % 4 == 0).unwrap(),
                5 => run.fence().unwrap(),
                _ => writes(&mut run, 1 + i * 11 % 60),
            }
        }
        assert_eq!(run.vol.unordered, 0, "seed {seed}: committed before what waited");
        // Those of the run itself, which the log brings back.
        let old = sound(&base, "the base")[1] * env("HLFS_CRASH_CUTS", 14);
        apart.fetch_add(cuts(&run, &base, seed, 14)[1] - old, Relaxed);
    });
    let apart = apart.into_inner();
    println!("extents apart from their headers after the cuts: {apart}");
    assert!(apart > 1000);
}

/// Files with an extent to every page or two and the smallest log there has
/// ever been: some operations do not fit one transaction. A name goes at
/// once, a shrinking file is cut from its end, a large write lands in parts.
#[test]
fn a_cut_in_the_middle_of_a_long_change() {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let (short, dying) = (AtomicU64::new(0), AtomicU64::new(0));
    seeds(8, |seed| {
        let mut rng = Rng(seed * 7919);
        let (mut run, _) = Run::new(seed, 64, 0);
        run.vol.map_limits = MapLimits { head: 4, leaf: 4 + seed as usize % 5, inner: 4, ..Default::default() };
        for (path, pages) in [("/a", 900), ("/b", 500), ("/c", 300)] {
            let mut data = vec![seed as u8; pages * BLK];
            let oid = run.vol.create(path, &data).unwrap();
            for page in (0..pages).filter(|p| p % 2 == 0) {
                data[page * BLK..(page + 1) * BLK].fill(page as u8);
                run.vol.write(oid, (page * BLK) as u64, &data[page * BLK..(page + 1) * BLK]).unwrap();
                // Each a group of its own: more to free.
                run.vol.settle(oid).unwrap();
            }
            run.tree.insert(path.into(), Node::File(data));
        }
        run.vol.commit().unwrap();
        sound(&run.vol.dev.media, "the base");
        let base = run.vol.dev.media.clone();
        let limits = run.vol.map_limits;
        run.vol = Volume::mount(Recorder::new(base.clone())).unwrap();
        run.vol.map_limits = limits;
        run.marks.clear();
        run.mark();
        for i in 0..18 {
            let path = ["/a", "/b", "/c"][rng.below(3) as usize].to_string();
            let Some(Node::File(old)) = run.tree.get(&path).cloned() else { continue };
            let oid = run.oid(&path);
            let what = match rng.below(8) {
                0..=2 => {
                    let size = rng.below(old.len() as u64 + 1) as usize;
                    run.vol.truncate(oid, size as u64).unwrap();
                    run.parts = Some(Parts::Shrink(path.clone()));
                    run.tree.insert(path.clone(), Node::File(old[..size].to_vec()));
                    format!("truncate {path} {size}")
                }
                3..=4 => {
                    let off = rng.below(old.len() as u64 / 2 + 1) as usize;
                    let data: Vec<u8> = (0..rng.below(1_500_000) + 1).map(|n| (n / 4096) as u8 ^ i).collect();
                    run.vol.write(oid, off as u64, &data).unwrap();
                    let mut new = old;
                    new.resize(new.len().max(off + data.len()), 0);
                    new[off..off + data.len()].copy_from_slice(&data);
                    let len = data.len();
                    run.parts = Some(Parts::Write(path.clone(), off, data));
                    run.tree.insert(path.clone(), Node::File(new));
                    format!("write {path} @{off}+{len}")
                }
                5 => {
                    // Pages of all the files in turn: they wait together.
                    for n in 0..rng.below(60) {
                        let Some(path) = run.pick(false) else { break };
                        let oid = run.oid(&path);
                        let Some(Node::File(b)) = run.tree.get_mut(&path) else { unreachable!() };
                        let at = rng.below((b.len() / BLK) as u64 + 1) as usize * BLK;
                        let page = [n as u8 ^ i; BLK];
                        run.vol.write(oid, at as u64, &page).unwrap();
                        b.resize(b.len().max(at + BLK), 0);
                        b[at..at + BLK].copy_from_slice(&page);
                        run.noted(format!("page {path} @{at}"));
                    }
                    continue;
                }
                6 if rng.one_in(2) => {
                    run.vol.remove(&path).unwrap();
                    run.tree.remove(&path);
                    format!("remove {path}")
                }
                6 => {
                    run.vol.rename_in(OID_ROOT, path[1..].as_bytes(), OID_ROOT, b"c").unwrap();
                    let node = run.tree.remove(&path).unwrap();
                    run.tree.insert("/c".into(), node);
                    format!("rename {path} /c")
                }
                _ => {
                    run.barrier(rng.one_in(2)).unwrap();
                    continue;
                }
            };
            run.noted(what);
        }
        assert_eq!(run.vol.unordered, 0, "seed {seed}: committed before what waited");
        short.fetch_add(run.vol.log.info().short, Relaxed);
        dying.fetch_add(cuts(&run, &base, seed, 14)[0], Relaxed);
    });
    let (short, dying) = (short.into_inner(), dying.into_inner());
    println!("operations in parts: {short}, cuts between a name and its blocks: {dying}");
    assert!(short > 10 && dying > 0 || std::env::var("HLFS_CRASH_SEEDS").is_ok(), "{short}, {dying}");
}

/// A checkpoint cut between its transaction and the superblock can leave
/// the ring with no room for another: the next mount finishes that one.
#[test]
fn a_ring_left_full_is_emptied() {
    let (mut run, base) = Run::new(1, JOURNAL_FLOOR_BLOCKS, 0);
    let oids: Vec<u64> = (0..70).map(|i| run.vol.create(&format!("/{i}"), b"a").unwrap()).collect();
    for round in 0..4 {
        // The largest batch that still fits the ring.
        let batch = (1..oids.len()).rev().find(|&n| {
            run.vol.group_begin().unwrap();
            oids[..n].iter().for_each(|&oid| run.vol.write(oid, 0, &[round as u8; 5]).unwrap());
            run.vol.group_commit().is_ok()
        });
        assert!(batch.is_some_and(|n| n > 50), "{batch:?}");
    }
    let copies = [0, BLOCKS / 2, BLOCKS - 1];
    let mut least = u64::MAX;
    for (at, event) in run.vol.dev.events.iter().enumerate() {
        if !matches!(event, common::Event::Forced(lba, _) if copies.contains(lba)) {
            continue;
        }
        let mut media = base.clone();
        for event in &run.vol.dev.events[..at] {
            if let common::Event::Write(lba, b) | common::Event::Forced(lba, b) = event {
                media.blocks.insert(*lba, b.clone());
            }
        }
        let mut vol = Volume::mount(Recorder::new(media)).unwrap();
        least = least.min(vol.log.info().free_blocks);
        vol.create("/new", b"b").unwrap_or_else(|e| panic!("cut at {at}: {e}"));
        vol.commit().unwrap();
        sound(&vol.dev.media, "after the cut");
    }
    assert!(least < 4, "the ring was never full: {least} blocks left");
}

/// Two owners at one barrier: the flush of the second began before the
/// header was written, so it says nothing about the header.
#[test]
fn a_flush_covers_only_what_was_written_before_it() {
    let (mut run, _) = start(1, 0);
    let vol = &mut run.vol;
    vol.sync().unwrap();
    vol.create("/data", &[7; 50_000]).unwrap();
    let body = vol.fence().unwrap().expect("the body");
    assert_eq!(vol.fence().unwrap(), Some(body));
    let header = vol.fence_passed(body, Ok(())).unwrap().expect("the header");
    assert_eq!(vol.fence_passed(body, Ok(())).unwrap(), Some(header));
    assert!(vol.unsynced().is_some());
    assert_eq!(vol.fence_passed(header, Ok(())).unwrap(), None);
    assert_eq!(vol.unsynced(), None);
    // Late for its transaction, and the next one is not its business.
    vol.create("/small", b"x").unwrap();
    let next = vol.fence().unwrap().expect("one step: no new data");
    assert_eq!(vol.fence_passed(header, Ok(())).unwrap(), None);
    assert!(vol.unsynced().is_some());
    assert_eq!(vol.fence_passed(next, Ok(())).unwrap(), None);
    assert_eq!(vol.unsynced(), None);
}

/// The device refuses from some request on: the volume stops there, says
/// so to every later operation, and writes nothing more even if the device
/// comes back.
#[test]
fn a_refused_write_stops_the_volume() {
    seeds(6, |seed| {
        let (mut whole, base) = start(seed, 0);
        for _ in 0..60 {
            whole.go(seed);
        }
        let total = whole.vol.dev.events.len();
        for n in (0..total).step_by(1 + total / 40) {
            let (mut run, _) = start(seed, 0);
            run.vol.dev.refuse_after = Some(n);
            // Refused after the last operation was done: the barrier tells.
            let failed = (0..60).find_map(|_| run.step().err()).or_else(|| run.vol.sync().err());
            let failed = failed.unwrap_or_else(|| panic!("seed {seed}, {n} of {total}: no error"));
            assert!(matches!(failed, hlfs::err::HlfsError::Io(_)), "seed {seed}, {n}: {failed}");
            assert!(run.vol.poisoned, "seed {seed}, {n}: still writable");
            run.vol.dev.refuse_after = None;
            assert!(run.vol.create("/later", b"x").is_err());
            assert!(run.vol.sync().is_err() && run.vol.commit().is_err() && run.vol.group_begin().is_err());
            read_tree(&mut run.vol).unwrap_or_else(|e| panic!("seed {seed}, {n}: {e}"));
            assert_eq!(run.vol.dev.events.len(), n, "seed {seed}, {n}: written after the refusal");
            let mut rng = Rng(seed + n as u64);
            check(&whole, &base, n, &mut rng, seed);
        }
    });
}
