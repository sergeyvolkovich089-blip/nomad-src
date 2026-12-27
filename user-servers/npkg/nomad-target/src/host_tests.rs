//! The clients against the servers' own cores: `srv_fs::server::Vfs` behind the
//! FS words and `srv_keys::core::Keys` behind the keys words, as the servers'
//! dispatchers decode them. Only the kernel (rings, caps, mappings) is missing.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use fsabi as fs;
use nomad::server::{Handler, Reply};
use npkg_abi::*;
use npkg_format::archive::{ArchiveFile, FileKind, PackageArchive, PackageKind, PackageMeta, PackageSignature};
use npkg_format::elf::build_test_elf;
use npkg_format::manifest::{LibPin, Manifest, RIGHT_FS, sign_sidecar, split_sidecar};
use npkg_format::{ALG_ED25519, FORK_PAGE, MANIFEST_FORK, sha256};
use npkg_server::{PkgServer, Sent, ServerIo};
use npkg_store::{AuditState, FsError, MemFs, PkgFs, StoreEngine, StoreError};
use npkg_trust::{Cert, KeyId, TrustError, TrustOracle, pubkey_of_seed, purpose};
use srv_fs::server::{R_ALL, Vfs};
use srv_keys::core::{Clock, Frames, Keys, Snapshot};

use crate::fs_client::{FsClient, FsWire, PAGE};
use crate::handler::{KEYS_LINE, PkgHandler};
use crate::keys_client::{KeysClient, KeysWire};

const NOW: u64 = 14_000_000_000_000_000_000;
const DAY: u64 = 86_400 * 1_000_000_000;

// -- srv-fs ------------------------------------------------------------------

type SharedVfs = Rc<RefCell<Vfs>>;

fn vfs() -> SharedVfs {
    Rc::new(RefCell::new(Vfs::new(vec![Box::new(srv_fs::ramfs::RamFs::new())])))
}

/// One session (a brand) and its page.
struct VfsWire {
    vfs: SharedVfs,
    brand: u64,
    page: Box<[u8; PAGE]>,
}

fn session(vfs: &SharedVfs, brand: u64) -> FsClient<VfsWire> {
    vfs.borrow_mut().register_session(brand, "test", R_ALL);
    FsClient::new(VfsWire { vfs: vfs.clone(), brand, page: Box::new([0; PAGE]) })
}

impl VfsWire {
    fn text(&self) -> Result<String, u64> {
        let end = self.page.iter().position(|b| *b == 0).ok_or(fs::FS_E_BAD_PATH)?;
        String::from_utf8(self.page[..end].to_vec()).map_err(|_| fs::FS_E_BAD_PATH)
    }

    fn name(&self) -> Result<String, u64> {
        fs::decode_name(&self.page[..]).map(String::from).ok_or(fs::FS_E_BAD_PATH)
    }

    /// `serve.rs`' dispatcher for the words the client uses.
    fn serve(&mut self, op: u64, h: u64, off: u64) -> Result<(u64, u64), u64> {
        let (vfs, brand) = (self.vfs.clone(), self.brand);
        let mut v = vfs.borrow_mut();
        let done = |()| (0, 0);
        match op {
            fs::FS_OP_OPEN_BUF => v.open(brand, &self.text()?).map(|(h, qid, _)| (h, qid)),
            fs::FS_OP_CLOSE => v.close(brand, h).map(done),
            fs::FS_OP_CREATE => v.create(brand, h, &self.name()?, off, 1),
            fs::FS_OP_REMOVE => v.remove(brand, h, 1).map(done),
            fs::FS_OP_FSYNC => v.fsync(brand, h).map(done),
            fs::FS_OP_MOUNT => v.mount(brand, h, &self.text()?).map(done),
            fs::FS_OP_READ => v.read(brand, h, off, &mut self.page[..]).map(|n| (n as u64, 0)),
            fs::FS_OP_WRITE_BUF => {
                let len = u64::from_le_bytes(self.page[..8].try_into().unwrap()) as usize;
                let data = self.page.get(8..8 + len).ok_or(fs::FS_E_BOUNDS)?;
                v.write(brand, h, off, data, 1).map(|n| (n as u64, 0))
            }
            fs::FS_OP_COPY => {
                let (from, to) = fs::decode_copy_arg(h);
                if off == 0 {
                    let _ = v.copy_forks(brand, from, to, 1);
                }
                let mut buf = vec![0; 64 * 1024];
                let n = v.read(brand, from, off, &mut buf)? as usize;
                if n == 0 {
                    return Ok((0, 0));
                }
                v.write(brand, to, off, &buf[..n], 1).map(|n| (n as u64, 0))
            }
            fs::FS_OP_RENAME => {
                let (old, new) = fs::decode_two_names(&self.page[..]).ok_or(fs::FS_E_BAD_PATH)?;
                v.rename(brand, h, off, old, new, 1).map(done)
            }
            fs::FS_OP_STAT => {
                let e = v.stat(brand, h)?;
                record(&e, &mut self.page[..]).map(|n| (n as u64, 0)).ok_or(fs::FS_E_BOUNDS)
            }
            fs::FS_OP_READDIR => {
                let (entries, end) = v.readdir(brand, h, off, usize::MAX)?;
                let (mut at, mut packed) = (0, 0);
                for e in &entries {
                    let Some(n) = record(e, &mut self.page[at..]) else { break };
                    at += n;
                    packed += 1;
                }
                // The cookie of the last record that fitted.
                let next = if packed == entries.len() { end } else { v.readdir(brand, h, off, packed)?.1 };
                Ok((at as u64, next))
            }
            fs::FS_OP_XGET => {
                let value = v.xattr_get(brand, h, &self.name()?)?;
                self.page.get_mut(..value.len()).ok_or(fs::FS_E_BOUNDS)?.copy_from_slice(&value);
                Ok((value.len() as u64, 0))
            }
            fs::FS_OP_XSET => {
                let name = self.text()?;
                let at = name.len() + 1;
                let value = self.page.get(at..at + fs::xattr_value_len(off)).ok_or(fs::FS_E_BAD_PATH)?;
                v.xattr_set(brand, h, &name, value, fs::xattr_flags(off), 1).map(done)
            }
            fs::FS_OP_XLIST => {
                let mut at = 0;
                for name in v.xattr_list(brand, h)? {
                    self.page[at..at + name.len()].copy_from_slice(name.as_bytes());
                    self.page[at + name.len()] = 0;
                    at += name.len() + 1;
                }
                Ok((at as u64, 0))
            }
            fs::FS_OP_XREMOVE => v.xattr_remove(brand, h, &self.name()?, 1).map(done),
            other => panic!("the client sent FS op {other}"),
        }
    }
}

fn record(e: &srv_fs::server::Entry, out: &mut [u8]) -> Option<usize> {
    let s = &e.stat;
    fs::Stat {
        kind: s.kind.as_byte(),
        version: s.version,
        ident: s.ident,
        size: s.size,
        mtime_ms: s.mtime_ms,
        name: &e.name,
    }
    .encode_into(out)
}

impl FsWire for VfsWire {
    fn call(&mut self, op: u64, handle: u64, offset: u64, with_page: bool) -> Result<fs::Reply, FsError> {
        // The server refuses these shapes before any effect.
        let req = fs::Request { opcode: op, tag: 1, handle, offset, path: [0, 0], frame_cap: if with_page { 1 } else { VOID_CAP } };
        assert_eq!(req.validate(), Ok(()), "op {op}");
        Ok(match self.serve(op, handle, offset) {
            Ok((r0, r1)) => fs::Reply::ok(1, r0, r1),
            Err(status) => fs::Reply::err(1, status),
        })
    }
    fn page(&self) -> &[u8] {
        &self.page[..]
    }
    fn page_mut(&mut self) -> &mut [u8] {
        &mut self.page[..]
    }
}

/// What the store engine relies on; `MemFs`, its other host backing, must agree.
fn pkgfs_contract(f: &mut impl PkgFs) {
    f.mkdir_p("/apps/.store/a").unwrap();
    f.mkdir_p("/apps/.store/a").unwrap();
    assert!(f.is_dir("/apps/.store") && f.exists("/apps") && !f.exists("/nope"));

    // More than one page each way, and an exact page.
    let big: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    for data in [&big[..], &big[..PAGE], &[]] {
        f.write_file("/apps/f", data).unwrap();
        assert_eq!(f.read_file("/apps/f").unwrap(), data);
    }
    assert!(!f.is_dir("/apps/f"));
    assert_eq!(f.read_file("/apps/none"), Err(FsError::NotFound));
    assert_eq!(f.read_file("/apps"), Err(FsError::NotFile));
    assert_eq!(f.write_file("/apps/.store", b"x"), Err(FsError::NotFile));
    assert_eq!(f.mkdir_p("/apps/f/x"), Err(FsError::NotDir));

    // `write_atomic` stands on this: the new file takes the old one's place.
    f.write_file("/apps/state.db", b"old").unwrap();
    f.write_file("/apps/state.db.tmp", b"new").unwrap();
    f.fsync("/apps/state.db.tmp").unwrap();
    f.rename("/apps/state.db.tmp", "/apps/state.db").unwrap();
    assert_eq!(f.read_file("/apps/state.db").unwrap(), b"new");
    assert!(!f.exists("/apps/state.db.tmp"));

    f.write_file("/apps/big", &big).unwrap();
    f.copy_file("/apps/big", "/apps/.store/a/big").unwrap();
    assert_eq!(f.read_file("/apps/.store/a/big").unwrap(), big);

    // Forks, up to the last byte that fits the page with the name.
    assert_eq!(f.xget("/apps/f", MANIFEST_FORK), Err(FsError::NoFork));
    let most = vec![7u8; FORK_PAGE - MANIFEST_FORK.len() - 1];
    f.xset("/apps/f", MANIFEST_FORK, &most).unwrap();
    assert_eq!(f.xget("/apps/f", MANIFEST_FORK).unwrap(), most);
    let over = vec![7u8; most.len() + 1];
    assert_eq!(f.xset("/apps/f", MANIFEST_FORK, &over), Err(FsError::ForkTooLarge));
    f.xset("/apps/f", "file.mf", b"[app]").unwrap();
    assert_eq!(f.xlist("/apps/f").unwrap(), ["file.mf", MANIFEST_FORK]);
    f.xremove("/apps/f", "file.mf").unwrap();
    assert_eq!(f.xlist("/apps/f").unwrap(), [MANIFEST_FORK]);

    // A listing longer than one page of records, then a tree to remove.
    let names: Vec<String> = (0..150).map(|i| format!("entry-{i:04}")).collect();
    f.mkdir_p("/apps/many/sub/deep").unwrap();
    f.write_file("/apps/many/sub/deep/x", b"x").unwrap();
    for n in &names {
        f.write_file(&format!("/apps/many/{n}"), b"").unwrap();
    }
    let mut listed = f.list_dir("/apps/many").unwrap();
    assert_eq!(listed.pop().as_deref(), Some("sub"));
    assert_eq!(listed, names);
    assert_eq!(f.list_dir("/apps/f"), Err(FsError::NotDir));
    f.remove_dir_all("/apps/many").unwrap();
    assert!(!f.exists("/apps/many"));
}

#[test]
fn the_fs_client_keeps_the_stores_contract() {
    pkgfs_contract(&mut MemFs::new());
    pkgfs_contract(&mut session(&vfs(), 7));
}

#[test]
fn a_mounted_lib_directory_is_seen_by_that_session_only() {
    let v = vfs();
    let (mut a, b) = (session(&v, 1), session(&v, 2));
    a.mkdir_p("/lib").unwrap();
    a.mkdir_p("/apps/zip/lib").unwrap();
    a.write_file("/apps/zip/lib/libz.so", b"z").unwrap();
    a.mount("/apps/zip/lib", "/lib").unwrap();
    assert_eq!(a.read_file("/lib/libz.so").unwrap(), b"z");
    assert!(!b.exists("/lib/libz.so"));
}

// -- srv-keys ----------------------------------------------------------------

/// Our cap for the page of the request in flight.
const PAGE_CAP: u64 = 0x77;

#[derive(Default)]
struct KeyFrames {
    page: Vec<u8>,
    sent: Vec<(u64, u64)>,
}

impl Frames for KeyFrames {
    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<(), ()> {
        assert_eq!(cap, PAGE_CAP);
        out.copy_from_slice(self.page.get(..out.len()).ok_or(())?);
        Ok(())
    }
    fn write_frame(&mut self, _cap: u64, _data: &[u8]) -> Result<(), ()> {
        Err(())
    }
    fn drop_cap(&mut self, _cap: u64) {}
    fn send_word(&mut self, cap: u64, word: u64) -> srv_keys::core::Sent {
        self.sent.push((cap, word));
        srv_keys::core::Sent::Yes
    }
}

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Option<u64> {
        Some(NOW)
    }
}

type SharedKeys = Rc<RefCell<Keys<KeyFrames, FixedClock>>>;

struct CoreWire {
    keys: SharedKeys,
    page: Vec<u8>,
}

impl KeysWire for CoreWire {
    fn call(&mut self, op: u64, a: u64, b: u64, with_page: bool) -> Option<[u64; 3]> {
        let mut keys = self.keys.borrow_mut();
        keys.frames.page = self.page.clone();
        let cap = if with_page { PAGE_CAP } else { VOID_CAP };
        let [tag, status, r0, r1] = keys.serve(5, [op, 9, a, b], [cap, VOID_CAP, VOID_CAP, VOID_CAP]).data;
        assert_eq!(tag, 9);
        Some([status, r0, r1])
    }
    fn page_mut(&mut self) -> &mut [u8] {
        &mut self.page
    }
}

const ROOT: [u8; 32] = [1; 32];
const LEAF: [u8; 32] = [2; 32];

/// srv-keys as `main` starts it: one system anchor, signing and CA.
fn keys() -> SharedKeys {
    let anchor = libtrust::Anchor::ed25519(pubkey_of_seed(&ROOT), libtrust::purpose::APP_SIGN | libtrust::purpose::CA, 0, 255);
    Rc::new(RefCell::new(Keys::new(KeyFrames::default(), FixedClock, Snapshot::new(vec![anchor], libtrust::KeyId([0; 32])))))
}

fn oracle(keys: &SharedKeys) -> KeysClient<CoreWire> {
    KeysClient::new(CoreWire { keys: keys.clone(), page: vec![0; PAGE] })
}

fn root_id() -> KeyId {
    KeyId::of(ALG_ED25519, &pubkey_of_seed(&ROOT))
}

fn leaf_cert() -> Vec<[u8; 512]> {
    let mut cert = Cert::unsigned(root_id(), pubkey_of_seed(&LEAF), purpose::APP_SIGN, NOW - DAY, NOW + DAY, 0);
    cert.sign(&ROOT);
    vec![cert.to_bytes()]
}

fn revoke_root(keys: &SharedKeys) {
    let op = [keysabi::KEYS_OP_ANCHOR_REVOKE, 1, root_id().short_id(), 0];
    let answer = keys.borrow_mut().serve(keysabi::KEYS_BADGE_ADMIN | 1, op, [VOID_CAP; 4]);
    assert_eq!(answer.data[1], keysabi::KEYS_OK);
}

// -- packages ----------------------------------------------------------------

fn package(name: &str, kind: PackageKind, file: ArchiveFile, seed: &[u8; 32], certs: Vec<[u8; 512]>) -> Vec<u8> {
    let mut pkg = PackageArchive {
        meta: PackageMeta { name: name.into(), version: "1.0.0".into(), kind, description: String::new(), deps: Vec::new() },
        files: vec![file],
        signature: PackageSignature { alg: ALG_ED25519, signer_key_id: [0; 32], sig: [0; 64], certs: Vec::new() },
    };
    pkg.sign(seed, certs).unwrap();
    pkg.encode().unwrap()
}

fn file(rel_path: &str, kind: FileKind, data: Vec<u8>) -> ArchiveFile {
    ArchiveFile { rel_path: rel_path.into(), kind, sha256: sha256(&data), data, manifest_sidecar: None, extra_forks: Vec::new() }
}

fn library(seed: &[u8; 32], certs: Vec<[u8; 512]>) -> Vec<u8> {
    let so = build_test_elf(Some("libz.so"), &[], &[9; 9000]);
    package("libz", PackageKind::Library, file("lib/libz.so", FileKind::SharedLib, so), seed, certs)
}

fn app(seed: &[u8; 32], certs: Vec<[u8; 512]>) -> Vec<u8> {
    let so = build_test_elf(Some("libz.so"), &[], &[9; 9000]);
    let exe = build_test_elf(None, &["libz.so"], b"zip");
    let manifest = Manifest {
        name: "zip".into(),
        rights: RIGHT_FS,
        fs_handles: 64,
        posix_root: false,
        libs: vec![LibPin { name: "libz.so".into(), pin: sha256(&so) }],
        plugin_dirs: Vec::new(),
    };
    let mut f = file("bin/zip", FileKind::Executable, exe.clone());
    f.manifest_sidecar = Some(sign_sidecar(&exe, &manifest.to_xml().unwrap(), seed).unwrap());
    f.extra_forks = vec![("file.mf".into(), b"[app]\nid = zip\n".to_vec())];
    package("zip", PackageKind::App, f, seed, certs)
}

// -- srv-pkg -----------------------------------------------------------------

/// The server's effects: frames by cap; an FS cap is the client's brand.
struct Io {
    vfs: SharedVfs,
    frames: BTreeMap<u64, Vec<u8>>,
    sent: Vec<(u64, u64)>,
}

impl ServerIo for Io {
    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<usize, ()> {
        let page = self.frames.get(&cap).ok_or(())?;
        let n = page.len().min(out.len());
        out[..n].copy_from_slice(&page[..n]);
        Ok(n)
    }
    fn write_frame(&mut self, cap: u64, data: &[u8]) -> Result<(), ()> {
        self.frames.insert(cap, data.to_vec());
        Ok(())
    }
    fn read_client_file(&mut self, fs_cap: u64, handle: u64) -> Result<Vec<u8>, ()> {
        let wire = VfsWire { vfs: self.vfs.clone(), brand: fs_cap, page: Box::new([0; PAGE]) };
        FsClient::new(wire).read_handle(handle, 1 << 20).map_err(|_| ())
    }
    fn drop_cap(&mut self, _cap: u64) {}
    fn send_word(&mut self, cap: u64, word: u64) -> Sent {
        self.sent.push((cap, word));
        Sent::Yes
    }
    fn now_ns(&self) -> Option<u64> {
        Some(NOW)
    }
}

type Srv = PkgHandler<FsClient<VfsWire>, KeysClient<CoreWire>, Io>;

const SRV_BRAND: u64 = 100;
const CLIENT_BRAND: u64 = 200;
const ADMIN: u64 = PKG_BADGE_ADMIN | 1;
const LAUNCHER: u64 = PKG_BADGE_LAUNCH | 2;

fn server(vfs: &SharedVfs, keys: &SharedKeys) -> Srv {
    let mut engine = StoreEngine::new(session(vfs, SRV_BRAND), oracle(keys));
    engine.init().unwrap();
    PkgHandler { server: PkgServer::new(engine, Io { vfs: vfs.clone(), frames: BTreeMap::new(), sent: Vec::new() }) }
}

fn ask(srv: &mut Srv, badge: u64, op: u64, [a, b]: [u64; 2], cap: u64) -> [u64; 3] {
    let Reply::Sync { r0: 0, data: [77, status, r0, r1], .. } = srv.request(badge, [op, 77, a, b], [cap, VOID_CAP, VOID_CAP, VOID_CAP]) else {
        panic!("no answer")
    };
    [status, r0, r1]
}

fn query(srv: &mut Srv, badge: u64, op: u64, text: &str) -> (u64, String) {
    let mut page = vec![0; PKG_FRAME_SIZE];
    encode_query_frame(text.as_bytes(), &mut page).unwrap();
    srv.server.io.frames.insert(50, page);
    let [status, ..] = ask(srv, badge, op, [0, 0], 50);
    (status, String::from_utf8(decode_query_frame(&srv.server.io.frames[&50]).unwrap().to_vec()).unwrap())
}

/// A client opens its archives in its own session and conveys the handles.
fn install(srv: &mut Srv, client: &mut FsClient<VfsWire>, archives: &[Vec<u8>]) -> [u64; 3] {
    let [status, txn, _] = ask(srv, ADMIN, PKG_OP_TXN_BEGIN, [0, 0], VOID_CAP);
    assert_eq!(status, PKG_OK);
    client.mkdir_p("/home/me").unwrap();
    for (i, bytes) in archives.iter().enumerate() {
        let path = format!("/home/me/{i}.npk");
        client.write_file(&path, bytes).unwrap();
        let handle = client.open(&path).unwrap();
        let added = ask(srv, ADMIN, PKG_OP_TXN_ADD_HANDLE, [txn, handle], CLIENT_BRAND);
        assert_eq!(added, [PKG_OK, i as u64 + 1, 0]);
        client.close(handle);
    }
    ask(srv, ADMIN, PKG_OP_TXN_COMMIT, [txn, 0], VOID_CAP)
}

#[test]
fn a_signed_package_installs_launches_and_stops_at_a_revocation() {
    // Signed by a certified developer, and by the system key itself (no chain).
    for (seed, certs) in [(LEAF, leaf_cert()), (ROOT, Vec::new())] {
        let (v, k) = (vfs(), keys());
        let mut client = session(&v, CLIENT_BRAND);
        let mut srv = server(&v, &k);
        assert_eq!(ask(&mut srv, 9, PKG_OP_WATCH, [0, 0], 60)[0], PKG_OK);
        let archives = [app(&seed, certs.clone()), library(&seed, certs)];
        assert_eq!(install(&mut srv, &mut client, &archives), [PKG_OK, 1, 2]);
        assert_eq!(srv.server.io.sent, [(60, event_word(PKG_EVENT_INSTALLED, 1))]);

        // What srv-exec reads: the image's own manifest fork, its tail signed.
        let sidecar = client.xget("/apps/zip/bin/zip", MANIFEST_FORK).unwrap();
        assert!(split_sidecar(&sidecar).is_ok());
        assert_eq!(client.xget("/apps/zip/bin/zip", "file.mf").unwrap(), b"[app]\nid = zip\n");
        assert_eq!(client.list_dir("/apps/zip/lib").unwrap(), ["libz.so"]);

        // A restarted server finds the same store.
        drop(srv);
        let mut srv = server(&v, &k);
        let (status, text) = query(&mut srv, LAUNCHER, PKG_OP_PREPARE_RUN, "zip/zip");
        assert_eq!(status, PKG_OK);
        assert!(text.ends_with("-zip-1.0.0\n/apps/zip/bin/zip\n/apps/zip/lib"), "{text}");
        assert_eq!(srv.server.engine.verify(None).unwrap().failures, Vec::<String>::new());

        // The revocation: every launch refuses, and the keys' ring reaches the watchers.
        assert_eq!(ask(&mut srv, 9, PKG_OP_WATCH, [0, 0], 60)[0], PKG_OK);
        revoke_root(&k);
        assert_ne!(query(&mut srv, LAUNCHER, PKG_OP_PREPARE_RUN, "zip").0, PKG_OK);
        srv.irq(KEYS_LINE);
        let states: Vec<_> = srv.server.engine.audit(Some(NOW)).unwrap().entries.iter().map(|e| e.state).collect();
        assert_eq!(states, [AuditState::Revoked; 2]);
        assert_eq!(srv.server.io.sent, [(60, event_word(PKG_EVENT_REVOKED, 2))]);
    }
}

#[test]
fn srv_keys_refuses_what_it_should() {
    let (v, k) = (vfs(), keys());
    let mut client = session(&v, CLIENT_BRAND);
    let mut srv = server(&v, &k);
    // Nobody certified this key.
    assert_eq!(install(&mut srv, &mut client, &[library(&LEAF, Vec::new())])[0], PKG_E_BAD_SIG);
    // The right chain over another package's digest.
    let mut other = PackageArchive::decode(&library(&LEAF, leaf_cert())).unwrap();
    other.meta.version = "2.0.0".into();
    let mut client = session(&v, CLIENT_BRAND);
    assert_eq!(install(&mut srv, &mut client, &[other.encode().unwrap()])[0], PKG_E_BAD_SIG);
    assert!(srv.server.engine.list_store().is_empty());
    // VERIFY takes 64 bytes: another length is never signed as something else.
    let short = oracle(&k).verify_message(purpose::APP_SIGN, &[0; 45], &[0; 64], root_id(), &[], None);
    assert_eq!(short.map(|_| ()), Err(TrustError::BadFormat));
}

/// The loader's gate is a different door from VERIFY: it sees no chain, so a
/// sidecar signed under a certificate installs but does not start.
#[test]
fn the_loader_gate_knows_anchors_only() {
    let k = keys();
    let verdict = |archive: Vec<u8>| {
        let pkg = PackageArchive::decode(&archive).unwrap();
        let f = &pkg.files[0];
        let (text, sig) = split_sidecar(f.manifest_sidecar.as_deref().unwrap()).unwrap();
        let mut keys = k.borrow_mut();
        keys.frames.page = [&sha256(&f.data)[..], &sha256(text), &sig, &[0; PAGE]].concat();
        let badge = permabi::PM_GATE_BRAND;
        keys.serve(badge, [permabi::PM_OP_AUTHORIZE, 1, 0, 0], [PAGE_CAP, VOID_CAP, VOID_CAP, VOID_CAP]).data[2]
    };
    assert_eq!(verdict(app(&ROOT, Vec::new())), permabi::PM_AUTH_VERIFIED);
    assert_eq!(verdict(app(&LEAF, leaf_cert())), permabi::PM_AUTH_REFUSED);
}

/// A disk that fails to read must not look like a disk with no store on it.
#[test]
fn a_failed_read_never_resets_the_store() {
    struct Failing(FsClient<VfsWire>);
    impl PkgFs for Failing {
        fn read_file(&self, _: &str) -> Result<Vec<u8>, FsError> {
            Err(FsError::Io("disk".into()))
        }
        fn mkdir_p(&mut self, p: &str) -> Result<(), FsError> { self.0.mkdir_p(p) }
        fn write_file(&mut self, _: &str, _: &[u8]) -> Result<(), FsError> { panic!("overwrote the store") }
        fn copy_file(&mut self, a: &str, b: &str) -> Result<(), FsError> { self.0.copy_file(a, b) }
        fn remove_file(&mut self, p: &str) -> Result<(), FsError> { self.0.remove_file(p) }
        fn remove_dir_all(&mut self, p: &str) -> Result<(), FsError> { self.0.remove_dir_all(p) }
        fn rename(&mut self, a: &str, b: &str) -> Result<(), FsError> { self.0.rename(a, b) }
        fn list_dir(&self, p: &str) -> Result<Vec<String>, FsError> { self.0.list_dir(p) }
        fn exists(&self, p: &str) -> bool { self.0.exists(p) }
        fn is_dir(&self, p: &str) -> bool { self.0.is_dir(p) }
        fn fsync(&mut self, p: &str) -> Result<(), FsError> { self.0.fsync(p) }
        fn xset(&mut self, p: &str, n: &str, d: &[u8]) -> Result<(), FsError> { self.0.xset(p, n, d) }
        fn xget(&self, p: &str, n: &str) -> Result<Vec<u8>, FsError> { self.0.xget(p, n) }
        fn xlist(&self, p: &str) -> Result<Vec<String>, FsError> { self.0.xlist(p) }
        fn xremove(&mut self, p: &str, n: &str) -> Result<(), FsError> { self.0.xremove(p, n) }
    }
    let mut engine = StoreEngine::new(Failing(session(&vfs(), 1)), oracle(&keys()));
    assert!(matches!(engine.init(), Err(StoreError::Fs(FsError::Io(_)))));
}
