//! The front and the worker over one disk in memory. The worker runs when a
//! test says so, as if its thread were that slow.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec;
use core::cell::{Cell, RefCell};

use npkg_format::archive::{ArchiveFile, FileKind, PackageArchive, PackageKind, PackageMeta, PackageSignature};
use npkg_format::elf::build_test_elf;
use npkg_format::index::{Entry, Index};
use npkg_format::manifest::{Manifest, RIGHT_FS, sign_sidecar};
use npkg_format::{ALG_ED25519, sha256};
use npkg_store::{FsError, MemFs, Phase, StoreEngine, StoreState};
use npkg_trust::{Anchor, LocalTrustOracle, pubkey_of_seed, purpose};

use super::*;

const NOW: u64 = 14_000_000_000_000_000_000;
const SEED: [u8; 32] = [1; 32];
const EPOCH: u32 = 7;
const ADMIN: u64 = app_badge(10, true);
const VIEWER: u64 = app_badge(11, false);
/// The clients' caps: a frame, a channel, the sender of an FS session.
const FRAME: u64 = 50;
const NOTIFY: u64 = 60;
const FS: u64 = 70;

#[derive(Clone, Default)]
struct Disk(Rc<RefCell<MemFs>>);

macro_rules! disk {
    (
        reads { $(fn $r:ident($($rarg:ident: $rty:ty),*) -> $rout:ty;)* }
        writes { $(fn $w:ident($($warg:ident: $wty:ty),*) -> $wout:ty;)* }
    ) => {
        impl PkgFs for Disk {
            $(fn $r(&self, $($rarg: $rty),*) -> $rout { self.0.borrow().$r($($rarg),*) })*
            $(fn $w(&mut self, $($warg: $wty),*) -> $wout { self.0.borrow_mut().$w($($warg),*) })*
        }
    };
}

disk! {
    reads {
        fn read_file(path: &str) -> Result<Vec<u8>, FsError>;
        fn list_dir(path: &str) -> Result<Vec<String>, FsError>;
        fn exists(path: &str) -> bool;
        fn is_dir(path: &str) -> bool;
        fn xget(path: &str, name: &str) -> Result<Vec<u8>, FsError>;
        fn xlist(path: &str) -> Result<Vec<String>, FsError>;
    }
    writes {
        fn mkdir_p(path: &str) -> Result<(), FsError>;
        fn write_file(path: &str, data: &[u8]) -> Result<(), FsError>;
        fn copy_file(src: &str, dst: &str) -> Result<(), FsError>;
        fn remove_file(path: &str) -> Result<(), FsError>;
        fn remove_dir_all(path: &str) -> Result<(), FsError>;
        fn rename(from: &str, to: &str) -> Result<(), FsError>;
        fn fsync(path: &str) -> Result<(), FsError>;
        fn xset(path: &str, name: &str, data: &[u8]) -> Result<(), FsError>;
        fn xremove(path: &str, name: &str) -> Result<(), FsError>;
    }
}

#[derive(Default)]
struct Io {
    frames: BTreeMap<u64, Vec<u8>>,
    dropped: Vec<u64>,
    words: Vec<u64>,
}

impl ServerIo for Io {
    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<usize, ()> {
        let page = self.frames.get(&cap).ok_or(())?;
        out[..page.len()].copy_from_slice(page);
        Ok(page.len())
    }
    fn write_frame(&mut self, cap: u64, data: &[u8]) -> Result<(), ()> {
        self.frames.insert(cap, data.to_vec()).map(|_| ()).ok_or(())
    }
    fn drop_cap(&mut self, cap: u64) {
        self.dropped.push(cap);
    }
    fn is_fs(&mut self, cap: u64) -> bool {
        cap == FS
    }
    fn send_word(&mut self, _: u64, word: u64) -> Sent {
        self.words.push(word);
        Sent::Yes
    }
    fn now_ns(&self) -> Option<u64> {
        Some(NOW)
    }
}

/// The clients' files by handle, whoever asks.
#[derive(Clone, Default)]
struct Files(Rc<RefCell<BTreeMap<u64, Vec<u8>>>>);

impl WorkerIo for Files {
    fn client_file_size(&mut self, fs: u64, handle: u64) -> Result<u64, FsError> {
        assert_eq!(fs, FS);
        self.0.borrow().get(&handle).map(|f| f.len() as u64).ok_or(FsError::NotFound)
    }
    fn read_client_file(
        &mut self,
        _: u64,
        handle: u64,
        _: u64,
        step: &mut dyn FnMut(u64) -> bool,
    ) -> Result<Vec<u8>, FsError> {
        let bytes = self.0.borrow()[&handle].clone();
        if step(bytes.len() as u64) { Ok(bytes) } else { Err(FsError::Io("stopped".into())) }
    }
    fn now_ns(&self) -> Option<u64> {
        Some(NOW)
    }
}

/// Orders and outcomes lie here until somebody takes them.
#[derive(Clone, Default)]
struct Held(Rc<RefCell<(Option<Order>, VecDeque<Outcome>)>>);

impl Lane for Held {
    fn start(&mut self, order: Order) {
        assert!(self.0.borrow_mut().0.replace(order).is_none(), "two orders at once");
    }
    fn finished(&mut self) -> Option<Outcome> {
        self.0.borrow_mut().1.pop_front()
    }
}

std::thread_local!(static RINGS: Cell<usize> = const { Cell::new(0) });

struct Bench {
    front: PkgServer<Disk, LocalTrustOracle, Io, Held, u32>,
    worker: Worker<Disk, LocalTrustOracle, Files>,
    lane: Held,
    files: Files,
    disk: Disk,
}

impl Bench {
    fn new() -> Self {
        let anchor = Anchor::new(pubkey_of_seed(&SEED), purpose::APP_SIGN, 0, 0);
        let oracle = LocalTrustOracle::new(vec![anchor], false);
        let (disk, files, lane) = (Disk::default(), Files::default(), Held::default());
        let progress = Arc::new(Progress::default());
        let mut engine = StoreEngine::new(disk.clone(), oracle.clone());
        engine.recover().unwrap();
        let store = StoreReader::new(disk.clone(), oracle, StoreState::default());
        lane.0.borrow_mut().1.push_back(Outcome::opened(Ok((engine.state().clone(), Vec::new()))));
        let ring = || RINGS.with(|n| n.set(n.get() + 1));
        let worker = Worker::new(engine, files.clone(), progress.clone(), ring);
        let mut io = Io::default();
        io.frames.insert(FRAME, Vec::new());
        let mut front = PkgServer::new(store, io, lane.clone(), progress, EPOCH);
        front.on_worker();
        Self { front, worker, lane, files, disk }
    }

    fn ask_to(&mut self, badge: u64, op: u64, [a, b]: [u64; 2], cap: u64, to: Option<u32>) -> Option<[u64; 3]> {
        let answer = self.front.serve(badge, [op, 9, a, b], [cap, VOID_CAP, VOID_CAP, VOID_CAP], to)?;
        assert_eq!(answer.data[0], 9);
        Some([answer.data[1], answer.data[2], answer.data[3]])
    }

    fn ask(&mut self, badge: u64, op: u64, a: u64, b: u64) -> [u64; 3] {
        self.ask_to(badge, op, [a, b], VOID_CAP, None).unwrap()
    }

    fn put(&mut self, text: &str) {
        let mut page = vec![0; PKG_FRAME_SIZE];
        encode_query_frame(text.as_bytes(), &mut page).unwrap();
        self.front.io.frames.insert(FRAME, page);
    }

    /// One page of an answer: the status, the mark and the text.
    fn page(&mut self, badge: u64, op: u64, a: u64, at: u64, query: &str) -> (u64, u64, String) {
        self.put(query);
        let [status, bytes, mark] = self.ask_to(badge, op, [a, at], FRAME, None).unwrap();
        let text = decode_query_frame(&self.front.io.frames[&FRAME]).unwrap();
        assert!(status != PKG_OK || bytes == text.len() as u64);
        (status, mark, String::from_utf8(text.to_vec()).unwrap())
    }

    fn info(&mut self, badge: u64, job: u64) -> JobInfo {
        assert_eq!(self.ask_to(badge, PKG_OP_JOB_STATUS, [job, 0], FRAME, None).unwrap()[0], PKG_OK);
        JobInfo::decode(&self.front.io.frames[&FRAME]).unwrap()
    }

    fn state(&mut self, job: u64) -> u64 {
        self.info(VIEWER, job).state
    }

    /// The worker's thread gets its turn.
    fn work(&mut self) {
        let order = self.lane.0.borrow_mut().0.take().expect("nothing to do");
        let outcome = self.worker.run(order);
        self.lane.0.borrow_mut().1.push_back(outcome);
        self.front.on_worker();
    }

    /// A transaction of archives and names (`-name` removes), committed.
    fn commit(&mut self, badge: u64, flags: u64, archives: &[Vec<u8>], removes: &[&str]) -> [u64; 3] {
        assert_eq!(self.ask_to(badge, PKG_OP_ATTACH_FS, [0, 0], FS, None).unwrap()[0], PKG_OK);
        let [status, txn, _] = self.ask(badge, PKG_OP_TXN_BEGIN, flags, 0);
        assert_eq!(status, PKG_OK);
        for bytes in archives {
            let handle = 100 + self.files.0.borrow().len() as u64;
            self.files.0.borrow_mut().insert(handle, bytes.clone());
            assert_eq!(self.ask(badge, PKG_OP_TXN_ADD, txn, handle)[0], PKG_OK);
        }
        for name in removes {
            self.put(name);
            assert_eq!(self.ask_to(badge, PKG_OP_TXN_REMOVE, [txn, 0], FRAME, None).unwrap()[0], PKG_OK);
        }
        self.ask(badge, PKG_OP_TXN_COMMIT, txn, 0)
    }

    fn install(&mut self, archives: &[Vec<u8>]) -> u64 {
        let [status, job, _] = self.commit(ADMIN, 0, archives, &[]);
        assert_eq!(status, PKG_OK);
        job
    }
}

fn package(name: &str, kind: PackageKind, file: ArchiveFile) -> Vec<u8> {
    let mut pkg = PackageArchive {
        meta: PackageMeta {
            name: name.into(),
            version: "1.0.0".into(),
            kind,
            description: "Two\nlines".into(),
            deps: Vec::new(),
        },
        files: vec![file],
        signature: PackageSignature { alg: ALG_ED25519, signer_key_id: [0; 32], sig: [0; 64], certs: Vec::new() },
    };
    pkg.sign(&SEED, Vec::new()).unwrap();
    pkg.encode().unwrap()
}

fn file(rel_path: &str, kind: FileKind, data: Vec<u8>) -> ArchiveFile {
    ArchiveFile {
        rel_path: rel_path.into(),
        kind,
        sha256: sha256(&data),
        data,
        manifest_sidecar: None,
        extra_forks: Vec::new(),
    }
}

fn theme(name: &str) -> Vec<u8> {
    package(name, PackageKind::Theme, file("t.css", FileKind::Asset, format!("/* {name} */").into()))
}

fn app(name: &str) -> Vec<u8> {
    let exe = build_test_elf(None, &[], name.as_bytes());
    let manifest = Manifest {
        name: name.into(),
        rights: RIGHT_FS,
        fs_handles: 64,
        posix_root: false,
        libs: Vec::new(),
        plugin_dirs: Vec::new(),
    };
    let sidecar = sign_sidecar(&exe, &manifest.to_xml().unwrap(), &SEED).unwrap();
    let mut f = file(&format!("bin/{name}"), FileKind::Executable, exe);
    f.manifest_sidecar = Some(sidecar);
    package(name, PackageKind::App, f)
}

#[test]
fn only_an_administrator_changes_anything() {
    let mut b = Bench::new();
    for op in [PKG_OP_TXN_BEGIN, PKG_OP_ROLLBACK, PKG_OP_GC, PKG_OP_SOURCE_SET, PKG_OP_SOURCE_REMOVE] {
        assert_eq!(b.ask(VIEWER, op, 0, 0)[0], PKG_E_DENIED, "op {op}");
    }
    // The badges of other services are no better.
    for tag in [*b"fm", *b"au", *b"\xff\xff"] {
        let badge = u64::from(u16::from_le_bytes(tag)) << 48 | 10;
        assert_eq!(b.ask(badge, PKG_OP_GC, 0, 0)[0], PKG_E_DENIED);
    }
    // Anybody may ask what an installation would do.
    let [status, job, _] = b.commit(VIEWER, PKG_TXN_FLAG_TEST, &[app("zip")], &[]);
    assert_eq!(status, PKG_OK);
    b.work();
    let info = b.info(VIEWER, job);
    assert_eq!((info.state, info.kind, info.flags), (PKG_STATE_DONE, PKG_KIND_TEST, PKG_JOB_MINE));
    assert_eq!(b.page(VIEWER, PKG_OP_JOB_TEXT, job, 0, "").2, "+\tzip\t1.0.0\t0x1\n");
    assert!(b.front.store.list_store().is_empty() && !b.disk.exists("/apps/zip"));

    // A job of an administrator is seen by all, stopped and read by few.
    let job = b.install(&[app("zip")]);
    assert_eq!(b.info(VIEWER, job).flags, 0);
    assert_eq!(b.ask(VIEWER, PKG_OP_JOB_CANCEL, job, 0)[0], PKG_E_DENIED);
    assert_eq!(b.page(VIEWER, PKG_OP_JOB_TEXT, job, 0, "").0, PKG_E_DENIED);
    assert_eq!(b.ask(VIEWER, 99, 0, 0)[0], PKG_E_BAD_OPCODE);
}

#[test]
fn an_installation_is_a_job_that_others_do_not_wait_for() {
    let mut b = Bench::new();
    assert_eq!(b.ask_to(VIEWER, PKG_OP_WATCH, [0, 0], NOTIFY, None).unwrap()[0], PKG_OK);
    b.install(&[app("old")]);
    b.work();
    b.front.io.words.clear();

    let job = b.install(&[app("zip"), theme("dark")]);
    assert_eq!(job, u64::from(EPOCH) << 32 | 2);
    let info = b.info(ADMIN, job);
    assert_eq!((info.state, info.kind, info.flags), (PKG_STATE_RUNNING, PKG_KIND_TXN, PKG_JOB_MINE));
    // Somebody waits for news, and everybody else is answered.
    assert_eq!(b.ask_to(ADMIN, PKG_OP_JOB_WAIT, [job, info.seq], VOID_CAP, Some(1)), None);
    assert!(b.front.take_ready().is_none());
    assert_eq!(b.page(VIEWER, PKG_OP_LIST, 0, 0, "").2.lines().count(), 1);
    assert_eq!(b.page(VIEWER, PKG_OP_PREPARE_RUN, 0, 0, "old").0, PKG_OK);
    // The programs change places: not now.
    for (phase, status) in [(Phase::Stage, PKG_OK), (Phase::Switch, PKG_E_BUSY), (Phase::Undo, PKG_E_BUSY)] {
        b.front.progress.at(phase, 3, 4);
        assert_eq!(b.page(VIEWER, PKG_OP_PREPARE_RUN, 0, 0, "old").0, status, "{phase:?}");
        let info = b.info(VIEWER, job);
        assert_eq!((info.phase, info.done, info.total), (phase as u64, 3, 4));
    }
    b.front.on_worker();
    let (to, answer) = b.front.take_ready().unwrap();
    assert_eq!((to, answer.data), (1, [9, PKG_OK, info.seq + 1, PKG_STATE_RUNNING]));

    assert_eq!(b.ask_to(ADMIN, PKG_OP_JOB_WAIT, [job, info.seq + 1], VOID_CAP, Some(2)), None);
    RINGS.with(|n| n.set(0));
    b.work();
    assert!(RINGS.with(Cell::get) >= 5, "read, check, store, stage, switch");
    let (to, answer) = b.front.take_ready().unwrap();
    assert_eq!((to, answer.data[3]), (2, PKG_STATE_DONE));
    assert!(b.front.take_ready().is_none());
    // Whoever asks later is not kept waiting.
    assert_eq!(b.ask(ADMIN, PKG_OP_JOB_WAIT, job, answer.data[2])[2], PKG_STATE_DONE);

    assert_eq!(b.info(ADMIN, job).value, 2);
    assert_eq!(b.page(ADMIN, PKG_OP_JOB_TEXT, job, 0, "").2, "+\tdark\t1.0.0\t0x0\n+\tzip\t1.0.0\t0x1\n");
    let (_, _, text) = b.page(VIEWER, PKG_OP_PREPARE_RUN, 0, 0, "zip/zip");
    assert!(text.ends_with("-zip-1.0.0\n/apps/zip/bin/zip\n"), "{text}");
    assert_eq!(b.page(VIEWER, PKG_OP_PREPARE_RUN, 0, 0, "zip/other").0, PKG_E_NOT_FOUND);
    assert!(b.page(VIEWER, PKG_OP_INFO, 0, 0, "dark").2.contains("\ndescription=Two lines\n"));
    let word = event_word(PKG_EVENT_JOB, job);
    assert_eq!(b.front.io.words, [word, event_word(PKG_EVENT_INSTALLED, 2), word]);
}

#[test]
fn a_job_is_cancelled_waiting_and_running() {
    let mut b = Bench::new();
    let first = b.install(&[theme("one")]);
    let second = b.install(&[theme("two")]);
    let third = b.install(&[theme("three")]);
    assert_eq!(b.state(second), PKG_STATE_QUEUED);
    for job in [first, second] {
        assert_eq!(b.ask(ADMIN, PKG_OP_JOB_CANCEL, job, 0)[0], PKG_OK);
    }
    assert_eq!((b.state(first), b.state(second)), (PKG_STATE_RUNNING, PKG_STATE_CANCELLED));
    b.work();
    let info = b.info(ADMIN, first);
    assert_eq!((info.state, info.status), (PKG_STATE_CANCELLED, PKG_E_CANCELLED));
    // The wish was for the first one only, however late it comes again.
    assert_eq!(b.ask(ADMIN, PKG_OP_JOB_CANCEL, first, 0)[0], PKG_OK);
    b.work();
    assert_eq!(b.state(third), PKG_STATE_DONE);
    let names = b.disk.list_dir("/apps/.themes").unwrap();
    assert_eq!(names, ["three"]);
    assert_eq!(b.ask(ADMIN, PKG_OP_JOB_CANCEL, 1, 0)[0], PKG_E_NOT_FOUND, "a number of an earlier life");
}

#[test]
fn a_job_that_fails_says_why() {
    let mut b = Bench::new();
    let [_, job, _] = b.commit(ADMIN, 0, &[theme("dark")], &["ghost"]);
    b.work();
    let info = b.info(ADMIN, job);
    assert_eq!((info.state, info.status), (PKG_STATE_FAILED, PKG_E_NOT_FOUND));
    assert_eq!(b.page(ADMIN, PKG_OP_JOB_TEXT, job, 0, "").2, "not found: package 'ghost'\n");
    assert!(b.front.store.list_store().is_empty());
    // And the next one is not harmed.
    let job = b.install(&[theme("dark")]);
    b.work();
    assert_eq!(b.state(job), PKG_STATE_DONE);
}

#[test]
fn what_reads_waits_for_what_changes_and_nobody_fills_the_queue() {
    let mut b = Bench::new();
    let running = b.ask(VIEWER, PKG_OP_AUDIT, 0, 0)[1];
    let mut waiting = vec![];
    for pid in 0..15 {
        let badge = app_badge(100 + pid, false);
        waiting.push(b.ask(badge, PKG_OP_AUDIT, 0, 0)[1]);
    }
    assert_eq!(b.ask(VIEWER, PKG_OP_AUDIT, 0, 0)[0], PKG_E_FULL);
    let job = b.install(&[theme("dark")]);
    assert_eq!(b.state(running), PKG_STATE_RUNNING);
    b.work();
    assert_eq!((b.state(job), b.state(waiting[0])), (PKG_STATE_RUNNING, PKG_STATE_QUEUED));
    b.work();
    assert_eq!(b.state(waiting[0]), PKG_STATE_RUNNING);

    // One client has four at a time; its transaction waits for room.
    for _ in 0..4 {
        b.install(&[theme("dark")]);
    }
    let [status, ..] = b.commit(ADMIN, 0, &[theme("dark")], &[]);
    assert_eq!(status, PKG_E_FULL);
    b.work();
    b.work();
    assert_eq!(b.ask(ADMIN, PKG_OP_TXN_COMMIT, 6, 0)[0], PKG_OK);

    // The list goes over pages by the last number seen.
    let [_, count, _] = b.ask_to(VIEWER, PKG_OP_JOB_LIST, [0, 0], FRAME, None).unwrap();
    assert_eq!(count, 22);
    let page = b.front.io.frames[&FRAME].clone();
    let ids: Vec<u64> = page.chunks(JobInfo::LEN).map(|r| JobInfo::decode(r).unwrap().id).collect();
    assert_eq!(ids[0], running);
    assert!(ids.is_sorted());
    assert_eq!(b.ask_to(VIEWER, PKG_OP_JOB_LIST, [ids[20], 0], FRAME, None).unwrap()[1], 1);
}

#[test]
fn a_client_cannot_make_the_list_grow() {
    let mut b = Bench::new();
    let running = b.install(&[theme("dark")]);
    for _ in 0..100 {
        let [status, job, _] = b.ask(VIEWER, PKG_OP_AUDIT, 0, 0);
        assert_eq!(status, PKG_OK);
        assert_eq!(b.ask(VIEWER, PKG_OP_JOB_CANCEL, job, 0)[0], PKG_OK);
    }
    assert_eq!(b.front.jobs.iter().count(), 1 + 8);
    for pid in 100..200 {
        let badge = app_badge(pid, false);
        let job = b.ask(badge, PKG_OP_AUDIT, 0, 0)[1];
        assert_eq!(b.ask(badge, PKG_OP_JOB_CANCEL, job, 0)[0], PKG_OK);
    }
    assert_eq!(b.front.jobs.iter().count(), 1 + 32);
    // The oldest number, and yet the last to end.
    b.work();
    assert_eq!(b.state(running), PKG_STATE_DONE);
}

#[test]
fn a_long_list_goes_over_pages() {
    let mut b = Bench::new();
    for part in 0..2 {
        let some: Vec<_> = (0..60).map(|i| theme(&format!("a-theme-with-a-long-name-{part}-{i:02}"))).collect();
        b.install(&some);
        b.work();
    }
    let whole = lines(b.front.store.list_active().into_iter().map(list_line));
    assert!(whole.len() > 2 * PKG_FRAME_MAX_PAYLOAD);
    let (mut text, mut at) = (String::new(), 0);
    loop {
        let (status, mark, part) = b.page(VIEWER, PKG_OP_LIST, 0, at, "");
        assert_eq!(status, PKG_OK);
        text.push_str(&part);
        at = mark >> 32 << 32 | text.len() as u64;
        if text.len() as u64 == mark & 0xFFFF_FFFF {
            break;
        }
    }
    assert_eq!(text, whole);
    // Past the end there is nothing, and another state has other pages.
    assert_eq!(b.page(VIEWER, PKG_OP_LIST, 0, at, "").2, "");
    assert_eq!(b.page(VIEWER, PKG_OP_LIST, 0, at + 1, "").0, PKG_E_BAD_FRAME);
    b.commit(ADMIN, 0, &[], &["a-theme-with-a-long-name-0-00"]);
    b.work();
    assert_eq!(b.page(VIEWER, PKG_OP_LIST, 0, at, "").0, PKG_E_STALE);
}

#[test]
fn a_client_that_leaves_takes_along_only_what_was_its_own() {
    let mut b = Bench::new();
    assert_eq!(b.ask(ADMIN, PKG_OP_INSPECT, 100, 0)[0], PKG_E_NO_FS);
    // A channel where nobody answers would hold the worker for ever.
    assert_eq!(b.ask_to(VIEWER, PKG_OP_ATTACH_FS, [0, 0], NOTIFY, None).unwrap()[0], PKG_E_BAD_FRAME);
    assert_eq!(b.ask(VIEWER, PKG_OP_INSPECT, 100, 0)[0], PKG_E_NO_FS);
    assert_eq!(core::mem::take(&mut b.front.io.dropped), [NOTIFY]);
    let job = b.install(&[theme("dark")]);
    let audit = b.ask(ADMIN, PKG_OP_AUDIT, 0, 0)[1];
    let [_, txn, _] = b.ask(ADMIN, PKG_OP_TXN_BEGIN, 0, 0);
    assert_eq!(b.ask(ADMIN, PKG_OP_TXN_BEGIN, 0, 0)[0], PKG_E_TXN_BUSY);
    let other = app_badge(12, true);
    assert_eq!(b.ask(other, PKG_OP_TXN_BEGIN, 0, 0)[0], PKG_OK, "each client has its own");
    assert_eq!(b.ask(other, PKG_OP_TXN_ABORT, txn, 0)[0], PKG_E_NO_TXN);
    assert_eq!(b.ask_to(ADMIN, PKG_OP_WATCH, [0, 0], NOTIFY, None).unwrap()[0], PKG_OK);
    assert_eq!(b.ask_to(ADMIN, PKG_OP_JOB_WAIT, [job, b.front.jobs.get(job).unwrap().seq], VOID_CAP, Some(1)), None);

    b.front.disconnected(ADMIN);
    assert_eq!(b.state(audit), PKG_STATE_CANCELLED);
    assert_eq!(b.ask(ADMIN, PKG_OP_TXN_COMMIT, txn, 0)[0], PKG_E_NO_TXN);
    // Its files are still to be read.
    assert!(b.front.io.dropped.contains(&NOTIFY) && !b.front.io.dropped.contains(&FS));
    b.work();
    assert_eq!(b.state(job), PKG_STATE_DONE);
    assert_eq!(b.front.io.dropped.iter().filter(|cap| **cap == FS).count(), 1);
    assert!(b.front.take_ready().is_none());
}

#[test]
fn the_keys_ring_once_however_often_they_change() {
    let mut b = Bench::new();
    b.install(&[theme("dark")]);
    b.work();
    b.install(&[theme("light")]);
    b.front.on_keys_event();
    b.front.on_keys_event();
    b.work();
    b.work();
    assert!(b.lane.0.borrow().0.is_none(), "one audit for both");
}

#[test]
fn the_protocol_and_the_engine_count_phases_alike() {
    for (phase, number) in [
        (Phase::Idle, PKG_PHASE_IDLE),
        (Phase::Read, PKG_PHASE_READ),
        (Phase::Check, PKG_PHASE_CHECK),
        (Phase::Store, PKG_PHASE_STORE),
        (Phase::Stage, PKG_PHASE_STAGE),
        (Phase::Switch, PKG_PHASE_SWITCH),
        (Phase::Sweep, PKG_PHASE_SWEEP),
        (Phase::Undo, PKG_PHASE_UNDO),
    ] {
        assert_eq!(phase as u64, number);
        assert_eq!(Phase::from_u8(phase as u8), phase);
    }
}

#[test]
fn until_the_volume_is_there_nobody_waits_and_nobody_is_lied_to() {
    for (opened, status) in [
        (Ok((StoreState::default(), Vec::new())), PKG_OK),
        (Err(StoreError::CorruptState("state.db".into())), PKG_E_BAD_STORE),
    ] {
        let mut b = Bench::new();
        b.front.closed = PKG_E_NO_STORE;
        // Who waits for the store may say so at once.
        assert_eq!(b.ask_to(VIEWER, PKG_OP_WATCH, [0, 0], NOTIFY, None).unwrap()[0], PKG_OK);
        assert_eq!(b.ask_to(ADMIN, PKG_OP_ATTACH_FS, [0, 0], FS, None).unwrap()[0], PKG_OK);
        assert_eq!(b.page(VIEWER, PKG_OP_LIST, 0, 0, "").0, PKG_E_NO_STORE);
        for op in [PKG_OP_TXN_BEGIN, PKG_OP_GC, PKG_OP_AUDIT, PKG_OP_JOB_LIST] {
            assert_eq!(b.ask(ADMIN, op, 0, 0)[0], PKG_E_NO_STORE);
        }
        assert_eq!(b.ask_to(VIEWER, PKG_OP_JOB_WAIT, [1, 0], VOID_CAP, Some(5)).unwrap()[0], PKG_E_NO_STORE);
        b.front.on_keys_event();
        assert!(b.lane.0.borrow().0.is_none(), "there is nothing to look at yet");

        b.lane.0.borrow_mut().1.push_back(Outcome::opened(opened));
        b.front.on_worker();
        assert_eq!(b.front.io.words, [event_word(PKG_EVENT_STORE, 0)]);
        assert_eq!(b.page(VIEWER, PKG_OP_LIST, 0, 0, "").0, status);
        assert_eq!(b.ask(ADMIN, PKG_OP_TXN_BEGIN, 0, 0)[0], status);
    }
}

/// An index with many packages, signed; and its key.
fn index(serial: u64) -> (Vec<u8>, String) {
    let entry = |n| {
        let mut entry = Entry::new(&format!("app{n}"), "1", PackageKind::App);
        entry.file = format!("app{n}.npk");
        entry
    };
    let mut index = Index {
        name: "Test\u{444}".into(),
        about: "what there is".into(),
        key: [0; 32],
        serial,
        time: 5,
        entries: (0..100).map(entry).collect(),
    };
    let text = index.sign(&SEED).unwrap();
    (text.into_bytes(), hex_encode(&index.key))
}

#[test]
fn repositories_are_added_read_and_removed() {
    let mut b = Bench::new();
    let set = |b: &mut Bench, text: &[u8], query: &str| {
        b.files.0.borrow_mut().insert(1, text.to_vec());
        b.put(query);
        let [status, job, _] = b.ask_to(ADMIN, PKG_OP_SOURCE_SET, [1, 0], FRAME, None).unwrap();
        if status != PKG_OK {
            return Err(status);
        }
        b.work();
        let info = b.info(ADMIN, job);
        assert_eq!(info.kind, PKG_KIND_SOURCE);
        if info.state == PKG_STATE_DONE { Ok(info.value) } else { Err(info.status) }
    };
    let (text, key) = index(3);
    let query = format!("http://host/repo\n{key}");
    assert_eq!(set(&mut b, &text, &query), Err(PKG_E_NO_FS));
    b.ask_to(ADMIN, PKG_OP_ATTACH_FS, [0, 0], FS, None);
    assert_eq!(b.ask_to(VIEWER, PKG_OP_WATCH, [0, 0], NOTIFY, None).unwrap()[0], PKG_OK);
    for bad in ["http://host/repo", "http://host/repo\nabc", ""] {
        assert_eq!(set(&mut b, &text, bad), Err(PKG_E_BAD_FRAME), "{bad}");
    }
    assert_eq!(set(&mut b, &text, &query), Ok(1));
    assert!(b.front.io.words.contains(&event_word(PKG_EVENT_SOURCES, 1)));

    // Everybody may look, and nobody sees two editions in one text.
    let line = format!("{key}\t3\t5\t{NOW}\t100\thttp://host/repo\tTest\u{444}\twhat there is\n");
    assert_eq!(b.page(VIEWER, PKG_OP_SOURCES, 0, 0, "").2, line);
    let (status, mark, first) = b.page(VIEWER, PKG_OP_INDEX, 0, 0, &key);
    assert_eq!((status, first.len()), (PKG_OK, PKG_FRAME_MAX_PAYLOAD));
    let at = mark >> 32 << 32 | first.len() as u64;
    let rest = b.page(VIEWER, PKG_OP_INDEX, 0, at, &key);
    assert!(rest.0 == PKG_OK && text.starts_with((first + &rest.2).as_bytes()));
    assert_eq!(b.page(VIEWER, PKG_OP_INDEX, 0, 0, "0").0, PKG_E_NOT_FOUND);

    assert_eq!(set(&mut b, &index(4).0, &query), Ok(1));
    assert_eq!(b.page(VIEWER, PKG_OP_INDEX, 0, at, &key).0, PKG_E_STALE);
    // What was here stays when something worse comes.
    assert_eq!(set(&mut b, &text, &query), Err(PKG_E_CONFLICT));
    assert_eq!(set(&mut b, &text[..200], &query), Err(PKG_E_BAD_ARCHIVE));
    let forged = String::from_utf8(index(9).0).unwrap().replace("app7.npk", "app8.npk");
    assert_eq!(set(&mut b, forged.as_bytes(), &query), Err(PKG_E_BAD_SIG));
    assert_eq!(set(&mut b, &vec![0; (1 << 20) + 1], &query), Err(PKG_E_BAD_ARCHIVE));
    assert!(b.page(VIEWER, PKG_OP_SOURCES, 0, 0, "").2.contains("\t4\t5\t"));

    b.put(&key);
    let [_, job, _] = b.ask_to(ADMIN, PKG_OP_SOURCE_REMOVE, [0, 0], FRAME, None).unwrap();
    b.work();
    assert_eq!((b.state(job), b.page(VIEWER, PKG_OP_SOURCES, 0, 0, "").2.as_str()), (PKG_STATE_DONE, ""));
}
