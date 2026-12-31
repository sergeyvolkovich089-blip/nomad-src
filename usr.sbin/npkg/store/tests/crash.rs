//! Every change of the store, cut short at every step.
//!
//! `Faulty` counts the steps that write. Either the power goes at step N (that
//! step is done by half and nothing answers any more), or step N alone fails.
//! Afterwards `/apps` must be byte for byte what it was before the change, or
//! what it is after a whole one.

mod common;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use common::*;
use npkg_format::archive::{FileKind, PackageKind};
use npkg_format::elf::build_test_elf;
use npkg_format::manifest::{RIGHT_FS, RIGHT_NET};
use npkg_store::{FsError, MemFs, Monitor, Phase, PkgFs, StoreEngine, StoreError, TxnAction, TxnOptions};
use npkg_trust::LocalTrustOracle;

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    PowerCut(usize),
    OneError(usize),
}

struct Faulty {
    inner: MemFs,
    fault: Fault,
    steps: usize,
}

type Engine = StoreEngine<Faulty, LocalTrustOracle>;
type Tree = Vec<(String, Option<Vec<u8>>, Vec<(String, Vec<u8>)>)>;

fn broken<T>() -> Result<T, FsError> {
    Err(FsError::Io("fault".into()))
}

impl Faulty {
    fn dead(&self) -> bool {
        matches!(self.fault, Fault::PowerCut(at) if self.steps > at)
    }

    /// Counts a step and says whether it is to fail, and whether by half.
    fn step(&mut self) -> Option<bool> {
        let now = self.steps;
        self.steps += 1;
        match self.fault {
            Fault::PowerCut(at) if now >= at => Some(now == at),
            Fault::OneError(at) if now == at => Some(false),
            _ => None,
        }
    }
}

impl PkgFs for Faulty {
    fn mkdir_p(&mut self, path: &str) -> Result<(), FsError> {
        if self.inner.is_dir(path) {
            return if self.dead() { broken() } else { Ok(()) };
        }
        match self.step() {
            None => self.inner.mkdir_p(path),
            Some(_) => broken(),
        }
    }
    fn read_file(&self, path: &str) -> Result<Vec<u8>, FsError> {
        if self.dead() { broken() } else { self.inner.read_file(path) }
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        match self.step() {
            None => self.inner.write_file(path, data),
            Some(half) => {
                if half {
                    let _ = self.inner.write_file(path, &data[..data.len() / 2]);
                }
                broken()
            }
        }
    }
    fn copy_file(&mut self, src: &str, dst: &str) -> Result<(), FsError> {
        let data = self.read_file(src)?;
        self.write_file(dst, &data)
    }
    fn remove_file(&mut self, path: &str) -> Result<(), FsError> {
        match self.step() {
            None => self.inner.remove_file(path),
            Some(_) => broken(),
        }
    }
    fn remove_dir_all(&mut self, path: &str) -> Result<(), FsError> {
        if !self.dead() && !self.inner.exists(path) {
            return Err(FsError::NotFound);
        }
        match self.step() {
            None => self.inner.remove_dir_all(path),
            Some(half) => {
                let names = self.inner.list_dir(path).unwrap_or_default();
                for name in names.iter().take(names.len().div_ceil(2)).filter(|_| half) {
                    let _ = self.inner.remove_dir_all(&format!("{path}/{name}"));
                }
                broken()
            }
        }
    }
    fn rename(&mut self, from: &str, to: &str) -> Result<(), FsError> {
        match self.step() {
            None => self.inner.rename(from, to),
            Some(_) => broken(),
        }
    }
    fn list_dir(&self, path: &str) -> Result<Vec<String>, FsError> {
        if self.dead() { broken() } else { self.inner.list_dir(path) }
    }
    fn exists(&self, path: &str) -> bool {
        !self.dead() && self.inner.exists(path)
    }
    fn is_dir(&self, path: &str) -> bool {
        !self.dead() && self.inner.is_dir(path)
    }
    fn fsync(&mut self, path: &str) -> Result<(), FsError> {
        match self.step() {
            None => self.inner.fsync(path),
            Some(_) => broken(),
        }
    }
    fn xset(&mut self, path: &str, name: &str, data: &[u8]) -> Result<(), FsError> {
        match self.step() {
            None => self.inner.xset(path, name, data),
            Some(_) => broken(),
        }
    }
    fn xget(&self, path: &str, name: &str) -> Result<Vec<u8>, FsError> {
        if self.dead() { broken() } else { self.inner.xget(path, name) }
    }
    fn xlist(&self, path: &str) -> Result<Vec<String>, FsError> {
        if self.dead() { broken() } else { self.inner.xlist(path) }
    }
    fn xremove(&mut self, path: &str, name: &str) -> Result<(), FsError> {
        match self.step() {
            None => self.inner.xremove(path, name),
            Some(_) => broken(),
        }
    }
}

fn tree(fs: &MemFs) -> Tree {
    let mut out = Vec::new();
    let mut work = vec![String::from("/apps")];
    while let Some(path) = work.pop() {
        if fs.is_dir(&path) {
            work.extend(fs.list_dir(&path).unwrap().iter().map(|name| format!("{path}/{name}")));
            out.push((path, None, Vec::new()));
        } else {
            let forks = fs.xlist(&path).unwrap();
            let forks = forks.into_iter().map(|f| (f.clone(), fs.xget(&path, &f).unwrap())).collect();
            let data = fs.read_file(&path).unwrap();
            out.push((path, Some(data), forks));
        }
    }
    out.sort();
    out
}

fn open(fs: MemFs, keys: &Keys, fault: Fault) -> Engine {
    let mut engine = StoreEngine::new(Faulty { inner: fs, fault: Fault::None, steps: 0 }, keys.oracle.clone());
    engine.init().unwrap();
    engine.recover().unwrap();
    engine.fs.fault = fault;
    engine.fs.steps = 0;
    engine
}

/// Runs `change` whole, then once for each of its steps and each kind of fault.
fn torture(name: &str, start: &MemFs, keys: &Keys, change: impl Fn(&mut Engine) -> Result<(), StoreError>) -> MemFs {
    let mut engine = open(start.clone(), keys, Fault::None);
    let before = tree(&engine.fs.inner);
    change(&mut engine).unwrap();
    let steps = engine.fs.steps;
    let done = engine.fs.inner;
    let after = tree(&done);
    assert_ne!(before, after, "{name} changes nothing");
    assert!(steps > 3, "{name}: {steps} steps");

    let (mut undone, mut finished) = (0, 0);
    for at in 0..steps {
        // The power goes, and once more while the store is being put right.
        for second in [None, Some(0), Some(1), Some(3), Some(7)] {
            let mut engine = open(start.clone(), keys, Fault::PowerCut(at));
            let result = change(&mut engine);
            let mut left = engine.fs.inner;
            if let Some(second) = second {
                let fs = Faulty { inner: left, fault: Fault::PowerCut(second), steps: 0 };
                let mut engine = StoreEngine::new(fs, keys.oracle.clone());
                let _ = engine.recover();
                left = engine.fs.inner;
            }
            let mut engine = open(left, keys, Fault::None);
            let now = tree(&engine.fs.inner);
            assert!(now == before || now == after, "{name}: a mixture after a cut at step {at} of {steps}");
            assert!(result.is_err() || now == after, "{name}: step {at} was reported done and is not");
            assert!(engine.verify(None).unwrap().is_ok());
            assert_eq!(engine.recover().unwrap(), Default::default(), "{name}: put right only by half");
            if now == before { undone += 1 } else { finished += 1 }
        }

        // One step fails, the rest work: the answer must match what is there.
        let mut engine = open(start.clone(), keys, Fault::OneError(at));
        let result = change(&mut engine);
        engine.recover().unwrap();
        let expected = if result.is_ok() { &after } else { &before };
        assert!(tree(&engine.fs.inner) == *expected, "{name}: {result:?} at step {at} of {steps}, and /apps says otherwise");
    }
    assert!(undone > 0 && finished > 0, "{name}: undone {undone}, finished {finished}");
    cancel_everywhere(name, start, keys, &change, &after);
    done
}

/// Says stop from the `from`-th question on, and never takes it back.
#[derive(Clone, Default)]
struct Stop {
    from: usize,
    asked: Rc<Cell<usize>>,
    seen: Rc<RefCell<Vec<(Phase, u64, u64)>>>,
}

impl Monitor for Stop {
    fn at(&self, phase: Phase, done: u64, total: u64) {
        self.seen.borrow_mut().push((phase, done, total));
    }
    fn cancelled(&self) -> bool {
        self.asked.set(self.asked.get() + 1);
        self.asked.get() > self.from
    }
}

/// A change stopped at any question leaves everything as it was, and the same
/// engine can then make it. After the last question it is too late.
fn cancel_everywhere(name: &str, start: &MemFs, keys: &Keys, change: impl Fn(&mut Engine) -> Result<(), StoreError>, after: &Tree) {
    let run = |from| {
        let mut engine = open(start.clone(), keys, Fault::None);
        let stop = Stop { from, ..Stop::default() };
        engine.set_monitor(Box::new(stop.clone()));
        let result = change(&mut engine);
        (engine, stop, result)
    };
    let (_, all, _) = run(usize::MAX);
    let questions = all.asked.get();
    assert!(questions > 1, "{name} cannot be stopped");
    let before = tree(start);
    for from in 0..questions {
        let (mut engine, _, result) = run(from);
        assert_eq!(result, Err(StoreError::Cancelled), "{name}: question {from} of {questions}");
        assert!(tree(&engine.fs.inner) == before, "{name}: not undone after question {from}");
        engine.set_monitor(Box::new(()));
        change(&mut engine).unwrap();
        assert!(tree(&engine.fs.inner) == *after, "{name}: question {from} left something behind");
    }
    let (engine, _, result) = run(questions);
    assert_eq!(result, Ok(()), "{name}: stopped when it was too late");
    assert!(tree(&engine.fs.inner) == *after);

    // What is shown to people adds up: no phase goes past its end, and those
    // with an end reach it.
    let seen = all.seen.borrow();
    for (i, (phase, done, total)) in seen.iter().enumerate().filter(|(_, (.., total))| *total > 0) {
        assert!(done <= total, "{name}: {phase:?} {done} of {total}");
        let last = seen.get(i + 1).is_none_or(|(next, ..)| next != phase);
        assert!(!last || done == total, "{name}: {phase:?} ended at {done} of {total}");
    }
}

fn txn(engine: &mut Engine, actions: &[TxnAction], keys: &Keys) -> Result<(), StoreError> {
    let opts = TxnOptions { install: keys.sign_opts(false), dry_run: false };
    engine.execute_txn(actions, &opts).map(|_| ())
}

fn set(version: &str, keys: &Keys) -> Vec<TxnAction> {
    let payload = version.as_bytes();
    let (lib, hash) = build_lib_pkg("libfoo", version, "libfoo.so", &[], payload, &keys.leaf_seed, keys.chain());
    let app = |name: &str, rights| {
        let pins = [("libfoo.so", hash)];
        build_app_pkg(name, version, &["libfoo.so"], &pins, rights, payload, &keys.leaf_seed, keys.chain())
    };
    let first = build_test_elf(Some("one.datatype"), &[], payload);
    let second = build_test_elf(Some("two.datatype"), &[], payload);
    let mut plugins = vec![("one.datatype", FileKind::Plugin, &first[..])];
    if version == "1.0.0" {
        plugins.push(("two.datatype", FileKind::Plugin, &second[..]));
    }
    let css = format!(":root {{ --version: \"{version}\"; }}");
    let theme = [("tokens.css", FileKind::Asset, css.as_bytes())];
    [
        app("editor", RIGHT_FS),
        app("viewer", RIGHT_FS | RIGHT_NET),
        lib,
        build_data_pkg(PackageKind::Datatype, "formats", version, &plugins, keys),
        build_data_pkg(PackageKind::Theme, "dark", version, &theme, keys),
    ]
    .into_iter()
    .map(TxnAction::Install)
    .collect()
}

type Change<'a> = &'a dyn Fn(&mut Engine) -> Result<(), StoreError>;

/// The volume after some changes made without faults.
fn after(keys: &Keys, changes: &[Change]) -> MemFs {
    let mut engine = StoreEngine::new(
        Faulty { inner: MemFs::new(), fault: Fault::None, steps: 0 },
        keys.oracle.clone(),
    );
    engine.init().unwrap();
    changes.iter().for_each(|change| change(&mut engine).unwrap());
    engine.fs.inner
}

fn names() -> [TxnAction; 3] {
    ["editor", "formats", "dark"].map(|n| TxnAction::Remove(n.into()))
}

#[test]
fn an_installation_is_made_whole_or_not_at_all() {
    let keys = Keys::new(false);
    let one = set("1.0.0", &keys);
    torture("install", &after(&keys, &[]), &keys, |e| txn(e, &one, &keys));
}

#[test]
fn an_upgrade_is_made_whole_or_not_at_all() {
    let keys = Keys::new(false);
    let (one, two) = (set("1.0.0", &keys), set("2.0.0", &keys));
    let start = after(&keys, &[&|e| txn(e, &one, &keys)]);
    let end = torture("upgrade", &start, &keys, |e| txn(e, &two, &keys));
    // The second version has one plugin less, and it leaves with the upgrade.
    assert!(start.exists("/apps/.datatypes/two.datatype"));
    assert!(!end.exists("/apps/.datatypes/two.datatype"));
}

#[test]
fn a_rollback_is_made_whole_or_not_at_all() {
    let keys = Keys::new(false);
    let (one, two) = (set("1.0.0", &keys), set("2.0.0", &keys));
    let start = after(&keys, &[&|e| txn(e, &one, &keys), &|e| txn(e, &two, &keys)]);
    let end = torture("rollback", &start, &keys, |e| e.rollback(1, Some(NOW)).map(|_| ()));
    assert!(end.exists("/apps/.datatypes/two.datatype"));
}

#[test]
fn a_removal_is_made_whole_or_not_at_all() {
    let keys = Keys::new(false);
    let one = set("1.0.0", &keys);
    let start = after(&keys, &[&|e| txn(e, &one, &keys)]);
    let end = torture("remove", &start, &keys, |e| txn(e, &names(), &keys));
    assert!(!end.exists("/apps/editor") && end.exists("/apps/viewer"));
}

#[test]
fn a_collection_is_made_whole_or_not_at_all() {
    let keys = Keys::new(false);
    let one = set("1.0.0", &keys);
    let start = after(&keys, &[&|e| txn(e, &one, &keys), &|e| txn(e, &names(), &keys)]);
    let end = torture("gc", &start, &keys, |e| e.gc(1).map(|_| ()));
    assert_eq!(end.list_dir("/apps/.store").unwrap().len(), 2, "viewer and its library");
}

#[test]
fn what_no_package_owns_is_left_alone() {
    let keys = Keys::new(false);
    let mut engine = open(MemFs::new(), &keys, Fault::None);
    engine.fs.mkdir_p("/apps/jove/lib").unwrap();
    engine.fs.write_file("/apps/jove/jove", b"from the image").unwrap();
    engine.fs.write_file("/apps/.datatypes/mine.datatype", b"by hand").unwrap();

    let jove = build_app_pkg("jove", "1.0.0", &[], &[], RIGHT_FS, b"jove", &keys.leaf_seed, keys.chain());
    let refused = txn(&mut engine, &[TxnAction::Install(jove)], &keys);
    assert!(matches!(refused, Err(StoreError::Conflict(_))), "{refused:?}");
    engine.recover().unwrap();
    assert_eq!(engine.fs.read_file("/apps/jove/jove").unwrap(), b"from the image");
    assert_eq!(engine.fs.read_file("/apps/.datatypes/mine.datatype").unwrap(), b"by hand");
    assert!(engine.list_store().is_empty());
    assert!(engine.fs.list_dir("/apps/.store").unwrap().is_empty());
}

#[test]
fn installing_again_repairs() {
    let keys = Keys::new(false);
    let mut engine = open(MemFs::new(), &keys, Fault::None);
    txn(&mut engine, &set("1.0.0", &keys), &keys).unwrap();
    let sid = engine.info("editor").unwrap().store_id.clone();
    for path in [format!("/apps/.store/{sid}/files/bin/editor"), "/apps/editor/bin/editor".into()] {
        engine.fs.write_file(&path, b"damaged").unwrap();
    }
    assert!(!engine.verify(None).unwrap().is_ok());
    txn(&mut engine, &set("1.0.0", &keys), &keys).unwrap();
    let verify = engine.verify(None).unwrap();
    assert!(verify.is_ok(), "{:?}", verify.failures);
}

#[test]
fn a_lost_database_is_not_an_empty_store() {
    let keys = Keys::new(false);
    let mut engine = open(MemFs::new(), &keys, Fault::None);
    txn(&mut engine, &set("1.0.0", &keys), &keys).unwrap();
    engine.fs.remove_file("/apps/.db/state.db").unwrap();
    let mut engine = StoreEngine::new(engine.fs, keys.oracle.clone());
    assert!(matches!(engine.recover(), Err(StoreError::CorruptState(_))));
    assert!(engine.fs.exists("/apps/editor/bin/editor"));
    assert_eq!(engine.fs.list_dir("/apps/.store").unwrap().len(), 5);
}

/// The stop is meant for the change, not for what is put right before it.
#[test]
fn a_stop_does_not_reach_the_repair() {
    let keys = Keys::new(false);
    let (one, two) = (set("1.0.0", &keys), set("2.0.0", &keys));
    let whole = after(&keys, &[&|e| txn(e, &one, &keys)]);
    let mut cut = whole.clone();
    cut.remove_dir_all("/apps/editor").unwrap();
    let mut engine = StoreEngine::new(Faulty { inner: cut, fault: Fault::None, steps: 0 }, keys.oracle.clone());
    engine.init().unwrap();
    engine.set_monitor(Box::new(Stop::default()));
    assert_eq!(txn(&mut engine, &two, &keys), Err(StoreError::Cancelled));
    assert!(tree(&engine.fs.inner) == tree(&whole));
}
