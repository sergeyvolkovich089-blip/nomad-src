//! Old states and removed entries through the server (v14), on a real HLFS
//! volume in memory: who sees them, who destroys them, and what the handle of
//! an old state can do.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use fs::VOID_CAP;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

use crate::backend::{FsBackend, Kind};
use crate::hlfs_backend::HlfsBackend;
use crate::ramfs::RamFs;
use crate::serve::{FsServer, Invocation, Policy};
use crate::server::{Vfs, FORK_DIR, R_ALL, R_CREATE, R_HISTORY, R_PURGE, R_READ, R_USER, R_WRITE};
use crate::shared::{cell, SharedBackend};
use crate::transport::fake::FakeKernel;

type Srv = FsServer<FakeKernel>;

/// Sessions: a person's own, a program's, one that may look back but not
/// destroy, and srv-auth's, which holds every label.
const USER: u64 = 7;
const APP: u64 = 8;
const LOOK: u64 = 9;
const AUTH: u64 = 10;

fn world() -> Srv {
    let mut dev = hlfs::block::MemDevice::new(4096);
    let opts = MkfsOpts {
        vol_blocks: 4096,
        journal_len_blocks: 0,
        ag_size_blocks: 0,
        cluster_cap: 0,
        uuid: [7; 16],
        time_ns: 0,
        embed: Vec::new(),
    };
    mkfs(&mut dev, &opts).unwrap();
    // Behind the wrapper the server mounts it by: what that forgets to
    // forward falls back to a default.
    let volume = HlfsBackend::new(Volume::mount(dev).unwrap());
    let backends: Vec<Box<dyn FsBackend>> = vec![Box::new(SharedBackend(cell(Box::new(volume)))), Box::new(RamFs::new())];
    let mut vfs = Vfs::new(backends);
    vfs.bind("/ram", "/", 1).unwrap();
    vfs.register_session(USER, "u", R_USER);
    vfs.register_session(APP, "u", R_ALL);
    vfs.register_session(LOOK, "u", R_ALL | R_HISTORY);
    vfs.register_session(AUTH, "srv-auth", R_USER);
    vfs.grant_labels(AUTH, &["auth", fs::FS_LABEL_ALL]).unwrap();
    let mut srv = FsServer::new(vfs, FakeKernel::new(), Policy::DEMO);
    let root = open(&mut srv, USER, "/");
    assert_eq!(srv.vfs.history(USER, root, fs::FS_HISTORY_ON, 1), Ok((fs::FS_HISTORY_ON, true)));
    srv
}

fn call(srv: &mut Srv, brand: u64, op: u64, handle: u64, arg: u64, frame: u64) -> (u64, u64, u64) {
    let (d, c) = srv.handle(&Invocation::call(brand, [op, 1, handle, arg], [frame, VOID_CAP, VOID_CAP, VOID_CAP]));
    let reply = fs::Reply::decode(&d, &c);
    (reply.status, reply.result0, reply.result1)
}

fn open(srv: &mut Srv, brand: u64, path: &str) -> u64 {
    srv.vfs.open(brand, path).unwrap_or_else(|e| panic!("{path}: {e}")).0
}

/// One more state of the file, as an editor leaves it.
fn save(srv: &mut Srv, brand: u64, path: &str, text: &str, now: u64) {
    let (dir, name) = path.rsplit_once('/').unwrap();
    let h = match srv.vfs.open(brand, path) {
        Ok((h, ..)) => h,
        Err(_) => {
            let dir = open(srv, brand, if dir.is_empty() { "/" } else { dir });
            srv.vfs.create(brand, dir, name, Kind::File.as_byte().into(), now).unwrap().0
        }
    };
    srv.vfs.truncate(brand, h, 0, now).unwrap();
    srv.vfs.write(brand, h, 0, text.as_bytes(), now).unwrap();
    srv.vfs.close(brand, h).unwrap();
}

fn text(srv: &Srv, brand: u64, h: u64) -> String {
    let mut buf = [0; 64];
    let n = srv.vfs.read(brand, h, 0, &mut buf).unwrap_or_else(|e| panic!("read: {e}")) as usize;
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

fn at(srv: &mut Srv, brand: u64, path: &str) -> Result<String, u64> {
    let h = srv.vfs.open(brand, path)?.0;
    let text = text(srv, brand, h);
    srv.vfs.close(brand, h).unwrap();
    Ok(text)
}

fn mkdir(srv: &mut Srv, brand: u64, dir: &str, name: &str) -> u64 {
    let dir = open(srv, brand, dir);
    srv.vfs.create(brand, dir, name, Kind::Dir.as_byte().into(), 1).unwrap().0
}

fn remove(srv: &mut Srv, brand: u64, path: &str) {
    let h = open(srv, brand, path);
    srv.vfs.remove(brand, h, 50).unwrap();
}

/// (number, flags, label) of every state, by the request itself; `frame` in
/// rows at a time.
fn versions(srv: &mut Srv, brand: u64, h: u64) -> Vec<(u32, u64, String)> {
    let frame = srv.kernel.frame(&[]);
    let (status, rows, next) = call(srv, brand, fs::FS_OP_VERSIONS, h, 0, frame);
    assert_eq!((status, next), (fs::FS_OK, 0));
    let bytes = srv.kernel.frame_bytes(frame).unwrap();
    let rows = bytes.chunks(fs::VersionRow::LEN).take(rows as usize).map(|row| fs::VersionRow::decode(row).unwrap());
    rows.map(|row| (row.no, row.flags.into(), String::from_utf8(row.label.to_vec()).unwrap().trim_end_matches('\0').into())).collect()
}

/// (id, name) of what was removed from the directory.
fn trash(srv: &mut Srv, brand: u64, dir: u64) -> Vec<(u64, String)> {
    srv.vfs.trash(brand, dir).unwrap().into_iter().map(|gone| (gone.id, gone.name)).collect()
}

fn place(srv: &mut Srv, dir: u64, name: &str) -> u64 {
    let mut place = fs::PlaceFrame { dir, name: [0; 256] };
    place.name[..name.len()].copy_from_slice(name.as_bytes());
    let mut bytes = vec![0; fs::PlaceFrame::LEN];
    place.encode_into(&mut bytes).unwrap();
    srv.kernel.frame(&bytes)
}

fn labeled(srv: &mut Srv, path: &str, label: &str) {
    let h = open(srv, AUTH, path);
    srv.vfs.xattr_set(AUTH, h, fs::FS_LABEL_FORK, label.as_bytes(), 0, 2).unwrap();
    srv.vfs.close(AUTH, h).unwrap();
}

#[test]
fn the_volume_and_the_server_agree_on_the_fork_directory() {
    assert_eq!(FORK_DIR.as_bytes(), hlfs::consts::FORKS);
}

#[test]
fn an_old_state_is_read_by_name_and_only_read() {
    let mut srv = world();
    mkdir(&mut srv, USER, "/", "d");
    for (n, words) in ["one", "second", "the third"].iter().enumerate() {
        save(&mut srv, USER, "/d/doc", words, 1000 * (n as u64 + 1));
    }
    let h = open(&mut srv, USER, "/d/doc");
    let all = versions(&mut srv, USER, h);
    let numbers: Vec<u32> = all.iter().map(|v| v.0).collect();
    assert_eq!(all.last().unwrap().1, fs::FS_VERSION_PRESENT, "{all:?}");
    let first = *numbers.iter().find(|no| at(&mut srv, USER, &format!("/d/doc;{no}")).unwrap() == "one").unwrap();
    let present = *numbers.last().unwrap();
    for (named, words) in [("0", "the third"), ("-1", "second"), (&present.to_string(), "the third")] {
        assert_eq!(at(&mut srv, USER, &format!("/d/doc;{named}")).unwrap(), words, ";{named}");
    }
    for bad in ["", "99", "-99", "no-such", "-", "0x1"] {
        assert_eq!(srv.vfs.open(USER, &format!("/d/doc;{bad}")), Err(fs::FS_E_NOT_FOUND), ";{bad}");
    }

    // Every way to a name leads there.
    let old = format!("doc;{first}");
    let (root, dir) = (open(&mut srv, USER, "/"), open(&mut srv, USER, "/d"));
    let (by_walk, _) = srv.vfs.walk(USER, dir, &old).unwrap();
    let (by_openat, qid, size) = srv.vfs.openat(USER, root, &format!("d/{old}")).unwrap();
    assert_eq!((size, fs::unpack_qid(qid).0), (3, fs::FS_KIND_FILE));
    let view = open(&mut srv, USER, &format!("/d/{old}"));
    for h in [by_walk, by_openat, view] {
        assert_eq!(text(&srv, USER, h), "one");
        let stat = srv.vfs.stat(USER, h).unwrap().stat;
        assert_eq!((stat.size, stat.mtime_ms), (3, 1000));
    }
    // The tail of the state, and past it.
    let mut buf = [0; 8];
    assert_eq!(srv.vfs.read(USER, view, 1, &mut buf), Ok(2));
    assert_eq!(&buf[..2], b"ne");
    assert_eq!(srv.vfs.read(USER, view, 3, &mut buf), Ok(0));

    // A directory has no states, and the name of a hidden one gives nothing.
    for path in ["/d;0", "/;0", "/d/.forks;0", "/d/..;0", "/d;0/doc"] {
        assert!(srv.vfs.open(USER, path).is_err(), "{path}");
    }
    let not_file = fs::FS_E_NOT_FILE;
    assert_eq!(srv.vfs.open(USER, "/d;0"), Err(not_file));
    assert_eq!(srv.vfs.states(USER, dir), Err(not_file));
    assert_eq!(srv.vfs.keep(USER, dir, "", 9), Err(not_file));
    assert_eq!(srv.vfs.drop_state(USER, dir, 0, 9), Err(not_file));

    // The handle of a state reads, and nothing else, whatever the session
    // may do; not even its present state is written through it.
    let now = open(&mut srv, USER, "/d/doc;0");
    for h in [view, now] {
        let ro = fs::FS_E_READ_ONLY;
        assert_eq!(srv.vfs.write(USER, h, 0, b"x", 9), Err(ro));
        assert_eq!(srv.vfs.append(USER, h, b"x", 9), Err(ro));
        assert_eq!(srv.vfs.truncate(USER, h, 0, 9), Err(ro));
        assert_eq!(srv.vfs.remove(USER, h, 9), Err(ro));
        assert_eq!(srv.vfs.remove_tree(USER, h, 9), Err(ro));
        assert_eq!(srv.vfs.xattr_set(USER, h, "user.x", b"x", 0, 9), Err(ro));
        assert_eq!(srv.vfs.xattr_list(USER, h), Err(ro));
        assert_eq!(srv.vfs.watch(USER, h, fs::FS_EVT_MASK_ALL), Err(ro));
        assert_eq!(srv.vfs.data_target(USER, h, true), Err(ro));
        assert_eq!(srv.vfs.keep(USER, h, "", 9), Err(ro));
        assert_eq!(srv.vfs.drop_state(USER, h, 0, 9), Err(ro));
        assert_eq!(srv.vfs.history(USER, h, fs::FS_HISTORY_OFF, 9), Err(ro));
        assert_eq!(srv.vfs.states(USER, h), Err(ro));
        for op in [fs::FS_OP_CACHE_PAGE, fs::FS_OP_IMAGE_WINDOW] {
            assert_ne!(call(&mut srv, USER, op, h, 0, VOID_CAP).0, fs::FS_OK, "{op}");
        }
    }
    assert_eq!(text(&srv, USER, view), "one");
    srv.vfs.close(USER, h).unwrap();

    // DUP is a handle to the same state, a window holds its bytes, a copy is
    // a file of its own.
    let dup = srv.vfs.dup(USER, view).unwrap();
    srv.vfs.close(USER, view).unwrap();
    assert_eq!(text(&srv, USER, dup), "one");
    assert_eq!(call(&mut srv, USER, fs::FS_OP_READ_WINDOW, dup, 0, VOID_CAP).0, fs::FS_OK);
    let copy = srv.vfs.create(USER, dir, "copy", 0, 9).unwrap().0;
    let word = dup | copy << 32;
    let copied = call(&mut srv, USER, fs::FS_OP_COPY, word, 0, VOID_CAP);
    assert_eq!((copied.0, copied.1), (fs::FS_OK, 3));
    assert_eq!(at(&mut srv, USER, "/d/copy").unwrap(), "one");

    // The present state stays what it was when the file goes on, and a
    // state destroyed under its handle is gone, not a bad handle.
    save(&mut srv, USER, "/d/doc", "four", 4000);
    assert_eq!(text(&srv, USER, now), "the third");
    assert_eq!(text(&srv, USER, dup), "one");
    let h = open(&mut srv, USER, "/d/doc");
    srv.vfs.drop_state(USER, h, first.into(), 9).unwrap();
    assert_eq!(srv.vfs.read(USER, dup, 0, &mut buf), Err(fs::FS_E_NOT_FOUND));
    assert!(srv.vfs.stat(USER, dup).is_err());
    srv.vfs.close(USER, dup).unwrap();
    assert_eq!(srv.vfs.read(USER, dup, 0, &mut buf), Err(fs::FS_E_BAD_HANDLE));
    assert_eq!(text(&srv, USER, now), "the third");
}

/// To a session without the right, `name;1` is a name like any other, and
/// the words of the history plane are refused before the handle is looked at.
#[test]
fn without_the_right_there_is_no_past() {
    let mut srv = world();
    save(&mut srv, USER, "/doc", "secret", 1);
    save(&mut srv, USER, "/doc", "public", 2);
    save(&mut srv, USER, "/junk", "x", 2);
    remove(&mut srv, USER, "/junk");
    let user = open(&mut srv, USER, "/doc");
    let old = versions(&mut srv, USER, user)[0].0;
    let missing = srv.vfs.open(APP, "/no-such;1");
    assert_eq!(missing, Err(fs::FS_E_NOT_FOUND));
    assert_eq!(srv.vfs.open(APP, &format!("/doc;{old}")), missing, "tells nothing");
    let (doc, root) = (open(&mut srv, APP, "/doc"), open(&mut srv, APP, "/"));
    assert_eq!(srv.vfs.walk(APP, root, "doc;0").map(|_| ()), missing.map(|_| ()));
    assert_eq!(srv.vfs.openat(APP, root, "doc;0"), missing);
    let user_root = open(&mut srv, USER, "/");
    let id = trash(&mut srv, USER, user_root)[0].0;
    let perm = fs::FS_E_PERM;
    let app = |srv: &mut Srv, op, handle, arg| {
        let frame = srv.kernel.frame(&[]);
        [handle, 999].map(|handle| call(srv, APP, op, handle, arg, frame).0)
    };
    for (op, handle, arg) in [
        (fs::FS_OP_VERSIONS, doc, 0),
        (fs::FS_OP_DROP, doc, 0),
        (fs::FS_OP_DROP, doc, fs::FS_DROP_UNKEEP | 1),
        (fs::FS_OP_TRASH, root, 0),
        (fs::FS_OP_RESTORE, root, id),
        (fs::FS_OP_PURGE, root, id),
        (fs::FS_OP_HISTORY, root, fs::FS_HISTORY_ON),
        (fs::FS_OP_HISTORY, root, fs::FS_HISTORY_OFF),
        (fs::FS_OP_HISTORY, root, fs::FS_HISTORY_INHERIT),
    ] {
        assert_eq!(app(&mut srv, op, handle, arg), [perm; 2], "{op}");
    }
    assert_eq!(call(&mut srv, APP, fs::FS_OP_KEEP, doc, 0, VOID_CAP).0, perm);
    // Whether history is kept is no secret: a program shows what is safe.
    assert_eq!(call(&mut srv, APP, fs::FS_OP_HISTORY, root, 0, VOID_CAP), (fs::FS_OK, fs::FS_HISTORY_ON, 1));

    // To look back is not to destroy, or to let the past be lost.
    let (doc, root) = (open(&mut srv, LOOK, "/doc"), open(&mut srv, LOOK, "/"));
    assert_eq!(at(&mut srv, LOOK, &format!("/doc;{old}")).unwrap(), "secret");
    assert_eq!(srv.vfs.keep(LOOK, doc, "mine", 3).map(|_| ()), Ok(()));
    assert_eq!(srv.vfs.drop_state(LOOK, doc, old.into(), 3), Err(perm));
    assert_eq!(srv.vfs.drop_state(LOOK, doc, fs::FS_DROP_UNKEEP | u64::from(old), 3), Err(perm));
    assert_eq!(srv.vfs.purge(LOOK, root, id, 3), Err(perm));
    for rule in [fs::FS_HISTORY_OFF, fs::FS_HISTORY_INHERIT] {
        assert_eq!(srv.vfs.history(LOOK, root, rule, 3), Err(perm));
    }
    assert_eq!(srv.vfs.restore(LOOK, root, id, None, 3), Ok(()));
    assert_eq!(at(&mut srv, APP, "/junk").unwrap(), "x");
    // Reading old states takes the right to read, keeping one to write.
    srv.vfs.register_session(20, "w", R_WRITE | R_CREATE | R_HISTORY | R_PURGE);
    srv.vfs.register_session(21, "r", R_READ | R_HISTORY | R_PURGE);
    let doc = open(&mut srv, 21, "/doc");
    assert!(srv.vfs.states(21, doc).is_ok());
    assert_eq!(srv.vfs.keep(21, doc, "", 3), Err(perm));
    assert_eq!(srv.vfs.drop_state(21, doc, 0, 3), Err(perm));
    remove(&mut srv, USER, "/junk");
    let root = open(&mut srv, 21, "/");
    assert_eq!(trash(&mut srv, 21, root).len(), 1);
    assert_eq!(srv.vfs.restore(21, root, id, None, 3), Err(perm), "takes the right to create");
    assert_eq!(srv.vfs.purge(21, root, id, 3), Err(perm), "takes the right to remove");
    assert_eq!(srv.vfs.states(20, 1), Err(perm));
}

/// A file system without history says so, and a name with a `;` is there a
/// name like any other.
#[test]
fn other_file_systems_have_no_past() {
    let mut srv = world();
    save(&mut srv, USER, "/ram/a", "live", 1);
    save(&mut srv, USER, "/ram/b;1", "a plain name", 1);
    assert_eq!(at(&mut srv, USER, "/ram/b;1").unwrap(), "a plain name");
    assert_eq!(srv.vfs.open(USER, "/ram/a;1"), Err(fs::FS_E_NOT_FOUND));
    let (file, dir) = (open(&mut srv, USER, "/ram/a"), open(&mut srv, USER, "/ram"));
    let no = fs::FS_E_UNSUPPORTED;
    assert_eq!(srv.vfs.states(USER, file), Err(no));
    assert_eq!(srv.vfs.trash(USER, dir), Err(no));
    assert_eq!(srv.vfs.history(USER, dir, fs::FS_HISTORY_ON, 2), Err(no));
    let sub = mkdir(&mut srv, USER, "/ram", "sub");
    assert_eq!(srv.vfs.remove_tree(USER, sub, 2), Err(no));
    assert!(srv.vfs.open(USER, "/ram/sub").is_ok(), "the tool removes it step by step");
}

/// The rights over the past are passed on only when asked for, and never
/// come from nowhere.
#[test]
fn a_clone_gets_the_past_only_when_asked() {
    let (posix, handles) = (fs::FS_CLONE_POSIX, fs::FS_CLONE_HANDLES);
    let (look, purge) = (fs::FS_CLONE_HISTORY, fs::FS_CLONE_PURGE);
    let mut srv = world();
    // Under a POSIX root the same file is another path: put it in both.
    mkdir(&mut srv, USER, "/", "home");
    mkdir(&mut srv, USER, "/", "system");
    mkdir(&mut srv, USER, "/system", "posix");
    for path in ["/doc", "/system/posix/doc"] {
        save(&mut srv, USER, path, "1", 1);
        save(&mut srv, USER, path, "2", 2);
    }
    let clone = |srv: &mut Srv, parent: u64, read: bool, flags: u64| {
        let op = if read { fs::FS_OP_CLONE_READ_SESSION } else { fs::FS_OP_CLONE_SESSION };
        match call(srv, parent, op, 0, flags, VOID_CAP) {
            (fs::FS_OK, brand, _) => Ok(brand),
            (status, ..) => Err(status),
        }
    };
    // (sees old states, may destroy them)
    let can = |srv: &mut Srv, brand: u64| {
        let doc = open(srv, brand, "/doc");
        let sees = srv.vfs.states(brand, doc).is_ok();
        // A number nobody has: the right is asked about, nothing is lost.
        (sees, srv.vfs.drop_state(brand, doc, 77, 3) != Err(fs::FS_E_PERM))
    };
    for (flags, want) in [
        (0, (false, false)),
        (posix, (false, false)),
        (look, (true, false)),
        (purge, (true, true)),
        (look | purge, (true, true)),
        (posix | look, (true, false)),
        (posix | purge, (true, true)),
        (handles, (true, true)),
    ] {
        let child = clone(&mut srv, USER, false, flags).unwrap();
        assert_eq!(can(&mut srv, child), want, "{flags}");
        // The POSIX root is a narrower view, whatever else is asked for.
        assert_eq!(srv.vfs.open(child, "/system").is_err(), flags & posix != 0, "{flags}");
        // What a clone does not have it does not pass on either.
        let grand = clone(&mut srv, child, false, purge).unwrap();
        assert_eq!(can(&mut srv, grand), want, "{flags}, then all");
    }
    let app = clone(&mut srv, APP, false, purge).unwrap();
    assert_eq!(can(&mut srv, app), (false, false));
    let looker = clone(&mut srv, LOOK, false, posix | purge).unwrap();
    assert_eq!(can(&mut srv, looker), (true, false));

    // The linker's view never looks back, and flags that go with nothing
    // are not guessed at.
    for flags in [look, purge, posix | look] {
        assert_eq!(clone(&mut srv, USER, true, flags), Err(fs::FS_E_BOUNDS));
    }
    for flags in [handles | look, handles | purge, 16] {
        assert_eq!(clone(&mut srv, USER, false, flags), Err(fs::FS_E_BOUNDS), "{flags}");
    }
    let linker = clone(&mut srv, USER, true, 0).unwrap();
    assert_eq!(can(&mut srv, linker), (false, false));
}

/// A program its launcher holds to `/work` (in full) and `/lib` (to read),
/// with every right over the past a manifest can ask for.
#[test]
fn a_scoped_session_has_the_past_of_its_places_only() {
    const HELD: u64 = 30;
    let mut srv = world();
    for dir in ["work", "lib", "private"] {
        mkdir(&mut srv, USER, "/", dir);
        for name in ["kept", "lost"] {
            let path = format!("/{dir}/{name}");
            save(&mut srv, USER, &path, "old", 2);
            save(&mut srv, USER, &path, "new", 3);
        }
        remove(&mut srv, USER, &format!("/{dir}/lost"));
    }
    save(&mut srv, USER, "/letter", "old", 2);
    save(&mut srv, USER, "/letter", "new", 3);
    remove(&mut srv, USER, "/letter");
    srv.vfs.clone_view(USER, HELD, 0, false, false, R_HISTORY | R_PURGE).unwrap();
    for (dir, read_only) in [("/work", false), ("/lib", true)] {
        let dir = open(&mut srv, USER, dir);
        srv.vfs.scope(USER, dir, HELD, read_only).unwrap();
    }
    let private = open(&mut srv, USER, "/private/kept");
    srv.vfs.clone_view(HELD, 31, 0, false, false, R_HISTORY | R_PURGE).unwrap();
    srv.vfs.clone_view(HELD, 32, 0, false, false, 0).unwrap();
    let (perm, absent) = (fs::FS_E_PERM, fs::FS_E_NOT_FOUND);

    for brand in [HELD, 31] {
        // The way to its places: what was removed there is not its to see.
        let root = open(&mut srv, brand, "/");
        assert_eq!(srv.vfs.trash(brand, root).err(), Some(perm));
        for rule in [fs::FS_HISTORY_ASK, fs::FS_HISTORY_ON, fs::FS_HISTORY_OFF, fs::FS_HISTORY_INHERIT] {
            assert_eq!(srv.vfs.history(brand, root, rule, 4).err(), Some(perm));
        }
        let id = trash(&mut srv, USER, crate::server::ROOT_HANDLE).into_iter().find(|gone| gone.1 == "letter").unwrap().0;
        assert_eq!(srv.vfs.restore(brand, root, id, None, 4), Err(perm));
        assert_eq!(srv.vfs.purge(brand, root, id, 4), Err(perm));
        for hidden in ["/private/kept;1", "/private/kept;-1", "/private/kept;0", "/private/none;1"] {
            assert_eq!(at(&mut srv, brand, hidden), Err(absent), "{hidden}");
        }
        // A mount point goes for nobody.
        assert_eq!(srv.vfs.remove_tree(brand, root, 4).err(), Some(fs::FS_E_BAD_PATH));

        // What it only reads: the past to read, nothing to change.
        assert_eq!(at(&mut srv, brand, "/lib/kept;-1").as_deref(), Ok("old"));
        let (lib, kept) = (open(&mut srv, brand, "/lib"), open(&mut srv, brand, "/lib/kept"));
        assert!(srv.vfs.states(brand, kept).unwrap().len() >= 2);
        assert_eq!(srv.vfs.keep(brand, kept, "mine", 4), Err(perm));
        assert_eq!(srv.vfs.drop_state(brand, kept, 0, 4), Err(perm));
        assert_eq!(srv.vfs.history(brand, lib, fs::FS_HISTORY_ASK, 4).map(|h| h.1), Ok(true));
        assert_eq!(srv.vfs.history(brand, lib, fs::FS_HISTORY_OFF, 4), Err(perm));
        assert_eq!(srv.vfs.history(brand, lib, fs::FS_HISTORY_ON, 4), Err(perm));
        let [(id, _)] = trash(&mut srv, brand, lib)[..] else { panic!("one file was removed") };
        let work = open(&mut srv, brand, "/work");
        assert_eq!(srv.vfs.restore(brand, lib, id, None, 4), Err(perm));
        assert_eq!(srv.vfs.restore(brand, lib, id, Some((work, "stolen")), 4), Err(perm));
        assert_eq!(srv.vfs.purge(brand, lib, id, 4), Err(perm));
        // Its places lie side by side: neither goes, tree or not.
        assert_eq!(srv.vfs.remove_tree(brand, lib, 4).err(), Some(perm));
        assert_eq!(srv.vfs.remove_tree(brand, work, 4).err(), Some(perm));
        // Something of its own does not come back where it may not write.
        let [(id, _)] = trash(&mut srv, brand, work)[..] else { panic!("one file was removed") };
        for to in [root, lib] {
            assert_eq!(srv.vfs.restore(brand, work, id, Some((to, "mine")), 4), Err(perm));
        }
    }

    // A handle of the past opens nothing but the past.
    let old = open(&mut srv, HELD, "/work/kept;-1");
    assert_eq!(srv.vfs.write(HELD, old, 0, b"evil", 5), Err(fs::FS_E_READ_ONLY));
    // Inside its place it does as a person does.
    let (work, kept) = (open(&mut srv, HELD, "/work"), open(&mut srv, HELD, "/work/kept"));
    let id = trash(&mut srv, HELD, work)[0].0;
    srv.vfs.restore(HELD, work, id, Some((work, "back")), 5).unwrap();
    assert_eq!(at(&mut srv, HELD, "/work/back").as_deref(), Ok("new"));
    srv.vfs.keep(HELD, kept, "mine", 5).unwrap();
    assert_eq!(at(&mut srv, HELD, "/work/kept;mine").as_deref(), Ok("new"));
    remove(&mut srv, HELD, "/work/back");
    let id = trash(&mut srv, HELD, work)[0].0;
    srv.vfs.purge(HELD, work, id, 6).unwrap();
    mkdir(&mut srv, HELD, "/work", "deep");
    let deep = mkdir(&mut srv, HELD, "/work/deep", "deeper");
    srv.vfs.close(HELD, deep).unwrap();
    let deep = open(&mut srv, HELD, "/work/deep");
    srv.vfs.remove_tree(HELD, deep, 7).unwrap();
    assert_eq!(srv.vfs.open(HELD, "/work/deep").err(), Some(absent));

    // A file handed over keeps the rights its giver had, its past included;
    // a session that did not ask for the past has none of it anywhere.
    srv.vfs.give(USER, private, HELD).unwrap();
    assert!(srv.vfs.states(HELD, private).is_ok());
    let kept = open(&mut srv, 32, "/work/kept");
    assert_eq!(srv.vfs.states(32, kept).err(), Some(perm));
    assert_eq!(at(&mut srv, 32, "/work/kept;-1"), Err(absent));
}

#[test]
fn states_are_kept_under_a_label_and_destroyed_by_request() {
    let mut srv = world();
    save(&mut srv, USER, "/doc", "draft", 1);
    let h = open(&mut srv, USER, "/doc");
    let label = srv.kernel.frame(b"as-sent\0");
    let (status, no, _) = call(&mut srv, USER, fs::FS_OP_KEEP, h, 0, label);
    assert_eq!(status, fs::FS_OK);
    save(&mut srv, USER, "/doc", "later", 2);
    save(&mut srv, USER, "/doc", "last", 3);
    assert_eq!(at(&mut srv, USER, "/doc;as-sent").unwrap(), "draft");
    let all = versions(&mut srv, USER, h);
    assert!(all.contains(&(no as u32, fs::FS_VERSION_KEPT, "as-sent".into())), "{all:?}");
    assert_eq!(call(&mut srv, USER, fs::FS_OP_KEEP, h, 0, label).0, fs::FS_E_EXISTS, "one label, one state");
    for bad in [&b"\0"[..], b"a;b\0", b"7\0", b"\xff\0"] {
        let bad = srv.kernel.frame(bad);
        assert_eq!(call(&mut srv, USER, fs::FS_OP_KEEP, h, 0, bad).0, fs::FS_E_BAD_PATH);
    }

    // What is kept is let go first, and is then a state like the others.
    assert_ne!(call(&mut srv, USER, fs::FS_OP_DROP, h, 99, VOID_CAP).0, fs::FS_OK);
    assert_eq!(call(&mut srv, USER, fs::FS_OP_DROP, h, fs::FS_DROP_UNKEEP | no, VOID_CAP).0, fs::FS_OK);
    assert!(versions(&mut srv, USER, h).iter().all(|v| v.1 & fs::FS_VERSION_KEPT == 0));
    assert_eq!(call(&mut srv, USER, fs::FS_OP_DROP, h, 1 << 33, VOID_CAP).0, fs::FS_E_BAD_PATH);

    // The whole history, in bounded steps, all but what is kept. A state ends when the last
    // handle closes: this one is in the way.
    srv.vfs.close(USER, h).unwrap();
    for n in 0..150 {
        save(&mut srv, USER, "/doc", &format!("text {n}"), 10 + n);
    }
    let h = open(&mut srv, USER, "/doc");
    srv.vfs.keep(USER, h, "mine", 200).unwrap();
    srv.vfs.close(USER, h).unwrap();
    save(&mut srv, USER, "/doc", "the end", 201);
    let h = open(&mut srv, USER, "/doc");
    let before = srv.vfs.states(USER, h).unwrap().len();
    assert!(before > 129, "{before}: the test needs three steps");
    let mut left = Vec::new();
    while left.last() != Some(&0) {
        let (status, rest, _) = call(&mut srv, USER, fs::FS_OP_DROP, h, 0, VOID_CAP);
        assert_eq!(status, fs::FS_OK);
        left.push(rest);
        assert!(left.len() < 9, "{left:?}: no end");
    }
    assert!(left.len() > 2, "{left:?}");
    let names: Vec<String> = versions(&mut srv, USER, h).into_iter().map(|v| v.2).collect();
    assert_eq!(names, ["mine", ""]);
    assert_eq!(at(&mut srv, USER, "/doc").unwrap(), "the end");
    assert_eq!(at(&mut srv, USER, "/doc;mine").unwrap(), "text 149");
    // One that was the content of a former file, with a kept version in it.
    let root = open(&mut srv, USER, "/");
    save(&mut srv, USER, "/doc.new", "by rename", 202);
    srv.vfs.rename(USER, root, root, "doc.new", "doc", 203).unwrap();
    let h = open(&mut srv, USER, "/doc");
    assert_eq!(srv.vfs.drop_state(USER, h, 0, 204), Ok(0));
    assert_eq!(at(&mut srv, USER, "/doc;mine").unwrap(), "text 149");
    assert_eq!(at(&mut srv, USER, "/doc;-1").unwrap(), "the end", "stays with it");
    assert_eq!(at(&mut srv, USER, "/doc").unwrap(), "by rename");
}

/// A frame holds 42 rows of states or 14 of removed entries; the rest comes
/// by the cursor, nothing twice and nothing lost.
#[test]
fn long_lists_come_in_pages() {
    let mut srv = world();
    let root = open(&mut srv, USER, "/");
    for n in 0..100 {
        save(&mut srv, USER, "/doc", &format!("{n}"), 10 + n);
    }
    for n in 0..30 {
        save(&mut srv, USER, &format!("/f{n}"), "x", 10);
        remove(&mut srv, USER, &format!("/f{n}"));
    }
    let doc = open(&mut srv, USER, "/doc");
    let states: Vec<u64> = srv.vfs.states(USER, doc).unwrap().iter().map(|s| s.no.into()).collect();
    let gone: Vec<u64> = srv.vfs.trash(USER, root).unwrap().iter().map(|g| g.id).collect();
    assert!(states.len() >= 100 && gone.len() == 30, "{} {}", states.len(), gone.len());
    let read = |srv: &mut Srv, op: u64, h: u64, len: usize, id: fn(&[u8]) -> u64| {
        let (mut all, mut cursor) = (Vec::new(), 0);
        loop {
            let frame = srv.kernel.frame(&[]);
            let (status, rows, next) = call(srv, USER, op, h, cursor, frame);
            assert_eq!(status, fs::FS_OK);
            all.extend(srv.kernel.frame_bytes(frame).unwrap().chunks(len).take(rows as usize).map(id));
            if next == 0 {
                return all;
            }
            assert!(rows > 0 && next != cursor);
            cursor = next;
        }
    };
    let no = |row: &[u8]| fs::VersionRow::decode(row).unwrap().no.into();
    let id = |row: &[u8]| fs::TrashRow::decode(row).unwrap().id;
    assert_eq!(read(&mut srv, fs::FS_OP_VERSIONS, doc, fs::VersionRow::LEN, no), states);
    assert_eq!(read(&mut srv, fs::FS_OP_TRASH, root, fs::TrashRow::LEN, id), gone);
}

#[test]
fn what_was_removed_comes_back_where_it_is_asked_to() {
    let mut srv = world();
    let (root, dir) = (open(&mut srv, USER, "/"), mkdir(&mut srv, USER, "/", "d"));
    save(&mut srv, USER, "/doc", "old", 1);
    save(&mut srv, USER, "/doc", "new", 2);
    remove(&mut srv, USER, "/doc");
    save(&mut srv, USER, "/doc", "another", 3);
    let id = trash(&mut srv, USER, root)[0].0;
    let restore = |srv: &mut Srv, dir: u64, id: u64, frame: u64| call(srv, USER, fs::FS_OP_RESTORE, dir, id, frame).0;
    assert_eq!(restore(&mut srv, root, id, VOID_CAP), fs::FS_E_EXISTS, "the name is taken");
    for bad in [".forks", "a/b", "..", "a:b", "a;1"] {
        let to = place(&mut srv, root, bad);
        assert_eq!(restore(&mut srv, root, id, to), fs::FS_E_BAD_PATH, "{bad}");
    }
    let ram = open(&mut srv, USER, "/ram");
    let to = place(&mut srv, ram, "doc");
    assert_eq!(restore(&mut srv, root, id, to), fs::FS_E_XDEV);
    let to = place(&mut srv, root, "ram");
    assert_eq!(restore(&mut srv, root, id, to), fs::FS_E_BAD_PATH, "a mount point is no free name");
    let to = place(&mut srv, 999, "doc");
    assert_eq!(restore(&mut srv, root, id, to), fs::FS_E_BAD_HANDLE);
    let to = place(&mut srv, dir, "back");
    // Ids are of their directory: another one's trash does not hold it.
    assert_eq!(restore(&mut srv, dir, id, to), fs::FS_E_NOT_FOUND);
    let (seen, _) = srv.vfs.watch(USER, dir, fs::FS_EVT_MASK_ALL).unwrap();
    assert_eq!(restore(&mut srv, root, id, to), fs::FS_OK);
    let events = srv.vfs.events(USER, seen, 0).unwrap();
    assert_eq!((events.len(), events[0].kind), (1, fs::FS_EVT_CREATE));
    assert_eq!(at(&mut srv, USER, "/d/back").unwrap(), "new");
    assert_eq!(at(&mut srv, USER, "/d/back;-1").unwrap(), "old", "with its history");
    assert_eq!(at(&mut srv, USER, "/doc").unwrap(), "another");
    assert_eq!(restore(&mut srv, root, id, to), fs::FS_E_NOT_FOUND);
    // Under its own name, and out of a whole tree at once.
    save(&mut srv, USER, "/d/more", "m", 4);
    let (watched, _) = {
        let h = open(&mut srv, USER, "/d/more");
        srv.vfs.watch(USER, h, fs::FS_EVT_MASK_WRITE).unwrap()
    };
    assert_eq!(srv.vfs.remove(USER, dir, 5), Err(fs::FS_E_DIR_NOT_EMPTY));
    assert_eq!(call(&mut srv, USER, fs::FS_OP_REMOVE_TREE, dir, 0, VOID_CAP).0, fs::FS_OK);
    assert_eq!(srv.vfs.stat(USER, dir).map(|_| ()), Err(fs::FS_E_BAD_HANDLE), "the handle goes with it");
    assert_eq!(srv.vfs.events(USER, watched, 0).unwrap()[0].kind, fs::FS_EVT_GONE);
    assert_eq!(srv.vfs.open(USER, "/d/back"), Err(fs::FS_E_NOT_FOUND));
    let id = trash(&mut srv, USER, root).into_iter().find(|gone| gone.1 == "d").unwrap().0;
    assert_eq!(restore(&mut srv, root, id, VOID_CAP), fs::FS_OK);
    assert_eq!(at(&mut srv, USER, "/d/back").unwrap(), "new");
    // Destroyed is destroyed.
    remove(&mut srv, USER, "/d/back");
    let dir = open(&mut srv, USER, "/d");
    let id = trash(&mut srv, USER, dir)[0].0;
    assert_eq!(call(&mut srv, USER, fs::FS_OP_PURGE, root, id, VOID_CAP).0, fs::FS_E_NOT_FOUND);
    assert_eq!(call(&mut srv, USER, fs::FS_OP_PURGE, dir, id, VOID_CAP).0, fs::FS_OK);
    assert!(trash(&mut srv, USER, dir).is_empty());
    assert_eq!(call(&mut srv, USER, fs::FS_OP_REMOVE_TREE, root, 0, VOID_CAP).0, fs::FS_E_BAD_PATH);
}

/// A label hides what it is on after the removal as well, and nothing under
/// one is destroyed or taken away by a session that could not see it.
#[test]
fn a_label_holds_in_the_trash_too() {
    let mut srv = world();
    let (root, auth_root) = (open(&mut srv, USER, "/"), open(&mut srv, AUTH, "/"));
    save(&mut srv, AUTH, "/keys", "hidden", 1);
    labeled(&mut srv, "/keys", "auth");
    remove(&mut srv, AUTH, "/keys");
    let id = trash(&mut srv, AUTH, auth_root)[0].0;
    assert!(trash(&mut srv, USER, root).is_empty());
    let to = place(&mut srv, root, "mine");
    assert_eq!(call(&mut srv, USER, fs::FS_OP_RESTORE, root, id, to).0, fs::FS_E_NOT_FOUND);
    assert_eq!(call(&mut srv, USER, fs::FS_OP_PURGE, root, id, VOID_CAP).0, fs::FS_E_NOT_FOUND);
    // Back with its label on.
    assert_eq!(srv.vfs.restore(AUTH, auth_root, id, None, 3), Ok(()));
    assert_eq!(srv.vfs.open(USER, "/keys"), Err(fs::FS_E_NOT_FOUND));
    assert_eq!(srv.vfs.open(USER, "/keys;0"), Err(fs::FS_E_NOT_FOUND));
    assert_eq!(at(&mut srv, AUTH, "/keys").unwrap(), "hidden");

    // A tree with something hidden deep inside stays, whether that is there
    // or lies in a trash within.
    let dir = mkdir(&mut srv, USER, "/", "d");
    mkdir(&mut srv, USER, "/d", "e");
    save(&mut srv, AUTH, "/d/e/keys", "hidden", 1);
    labeled(&mut srv, "/d/e/keys", "auth");
    assert_eq!(srv.vfs.remove_tree(USER, dir, 4), Err(fs::FS_E_DIR_NOT_EMPTY));
    remove(&mut srv, AUTH, "/d/e/keys");
    assert_eq!(srv.vfs.remove_tree(USER, dir, 4), Err(fs::FS_E_DIR_NOT_EMPTY), "in the trash of e");
    remove(&mut srv, USER, "/d/e");
    assert_eq!(srv.vfs.remove_tree(USER, dir, 4), Err(fs::FS_E_DIR_NOT_EMPTY), "in the trash of the trash");
    remove(&mut srv, USER, "/d");
    let id = trash(&mut srv, USER, root).into_iter().find(|gone| gone.1 == "d").unwrap().0;
    assert_eq!(srv.vfs.purge(USER, root, id, 5), Err(fs::FS_E_DIR_NOT_EMPTY));
    assert_eq!(srv.vfs.purge(AUTH, auth_root, id, 5), Ok(()));
    assert!(trash(&mut srv, AUTH, auth_root).is_empty());
}

/// A program saves by writing a new file over the old one's name. A handle
/// opened before still names the old one, which lives on as a state: what is
/// done by that handle must not fall on the new file.
#[test]
fn an_old_handle_does_not_act_on_its_names_new_file() {
    let mut srv = world();
    save(&mut srv, USER, "/doc", "old", 1);
    let (stale, root) = (open(&mut srv, USER, "/doc"), open(&mut srv, APP, "/"));
    let label = open(&mut srv, AUTH, "/doc");
    srv.vfs.xattr_set(USER, stale, "user.a", b"old", 0, 1).unwrap();
    save(&mut srv, APP, "/doc.new", "new", 2);
    srv.vfs.rename(APP, root, root, "doc.new", "doc", 3).unwrap();
    let new = open(&mut srv, APP, "/doc");
    srv.vfs.xattr_set(APP, new, "user.b", b"new", 0, 3).unwrap();
    assert_eq!(srv.vfs.xattr_set(AUTH, label, fs::FS_LABEL_FORK, b"auth", 0, 4), Err(fs::FS_E_NOT_FOUND));
    assert_eq!(srv.vfs.xattr_set(USER, stale, "user.b", b"", 0, 4), Err(fs::FS_E_NOT_FOUND));
    assert_eq!(srv.vfs.xattr_get(USER, stale, "user.b"), Err(fs::FS_E_NOT_FOUND));
    assert_eq!(srv.vfs.xattr_list(USER, stale), Err(fs::FS_E_NOT_FOUND));
    assert_eq!(srv.vfs.xattr_remove(USER, stale, "user.b", 4), Err(fs::FS_E_NOT_FOUND));
    assert_eq!(srv.vfs.remove(USER, stale, 4), Err(fs::FS_E_NOT_FOUND));
    assert!(srv.vfs.write(USER, stale, 0, b"XXX", 4).is_err(), "a state is not written");
    assert_eq!(at(&mut srv, APP, "/doc").unwrap(), "new");
    assert_eq!(at(&mut srv, USER, "/doc;-1").unwrap(), "old");
    assert_eq!(srv.vfs.xattr_get(APP, new, "user.b").unwrap(), b"new");
}

/// What a mutation batch may hold is a closed list; history is not on it.
#[test]
fn a_batch_does_not_destroy_history() {
    let mut srv = world();
    save(&mut srv, USER, "/doc", "1", 1);
    save(&mut srv, USER, "/doc", "2", 2);
    let doc = open(&mut srv, USER, "/doc");
    for opcode in [fs::FS_OP_DROP, fs::FS_OP_PURGE, fs::FS_OP_REMOVE_TREE] {
        let op = fs::BatchOp { opcode, tag: 1, handle: doc, arg: 0, name: [0; 2] };
        let (mut words, mut bytes) = ([0; fs::FS_BATCH_ENTRY_WORDS], [0; fs::FS_BATCH_ENTRY_SIZE]);
        op.encode(&mut words);
        fs::batch_write_entry(&mut bytes, 0, &words);
        let frame = srv.kernel.frame(&bytes);
        assert_ne!(call(&mut srv, USER, fs::FS_OP_BATCH, 0, 0, frame).0, fs::FS_OK);
    }
    assert_eq!(at(&mut srv, USER, "/doc;-1").unwrap(), "1");
}

#[test]
fn a_tree_goes_to_the_trash_where_the_rule_is_its_own_or_further_in() {
    let mut srv = world();
    let root = open(&mut srv, USER, "/");
    srv.vfs.history(USER, root, fs::FS_HISTORY_INHERIT, 2).unwrap();
    // `own` keeps history itself, `outer` only in `outer/inner`.
    for (dir, inside) in [("own", ""), ("outer", "inner")] {
        let mut kept = mkdir(&mut srv, USER, "/", dir);
        let mut file = format!("/{dir}/doc");
        if !inside.is_empty() {
            kept = mkdir(&mut srv, USER, &format!("/{dir}"), inside);
            file = format!("/{dir}/{inside}/doc");
        }
        srv.vfs.history(USER, kept, fs::FS_HISTORY_ON, 3).unwrap();
        save(&mut srv, USER, &file, "first", 4);
        save(&mut srv, USER, &file, "second", 5);
        // A program that may neither read nor destroy the past.
        let top = open(&mut srv, APP, &format!("/{dir}"));
        srv.vfs.remove_tree(APP, top, 6).unwrap();
        let root = open(&mut srv, USER, "/");
        let gone = trash(&mut srv, USER, root);
        assert_eq!(gone.len(), 1, "{dir}");
        assert_eq!(gone[0].1, dir);
        srv.vfs.restore(USER, root, gone[0].0, None, 7).unwrap();
        assert_eq!(at(&mut srv, USER, &format!("{file};1")).unwrap(), "first");
        assert_eq!(at(&mut srv, USER, &file).unwrap(), "second");
    }
}
