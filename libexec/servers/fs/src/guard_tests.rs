//! The protected places of the root volume, on a real HLFS volume in memory:
//! every session that can be made, every road to them, every operation that
//! changes something. After each attempt the volume must be what it was.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use fs::{FS_AUTH_BRAND, FS_NET_BRAND, FS_PKG_BRAND, FS_E_NOT_FOUND, FS_E_PERM, FS_KIND_DIR, FS_KIND_FILE};
use hlfs::mkfs::{MkfsOpts, mkfs};
use hlfs::volume::Volume;

use crate::backend::{FsBackend, FsError, Kind};
use crate::hlfs_backend::HlfsBackend;
use crate::ramfs::RamFs;
use crate::server::{R_ALL, R_USER, Vfs};

const SYSTEM: u64 = 5; // a boot session with all rights (`fses`)
const USER: u64 = 6;
const CLONE: u64 = 7;
const SCOPED: u64 = 8;
const POSIX: u64 = 9;

type Tree = Vec<(String, Vec<u8>)>;

fn volume() -> HlfsBackend<hlfs::block::MemDevice> {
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
    HlfsBackend::new(Volume::mount(dev).unwrap())
}

fn put(b: &mut dyn FsBackend, path: &str, data: Option<&str>) {
    let mut at = b.root();
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    for (i, part) in parts.iter().enumerate() {
        let file = data.filter(|_| i + 1 == parts.len());
        let kind = if file.is_some() { Kind::File } else { Kind::Dir };
        at = match b.lookup(at, part) {
            Ok(node) => node,
            Err(_) => b.create(at, part, kind, "image", 0).unwrap(),
        };
        if let Some(text) = file {
            b.write(at, 0, text.as_bytes(), 0).unwrap();
        }
    }
}

/// A system that runs release 1 while release 2 lies beside it.
fn world() -> (Vfs, usize) {
    let mut boot = RamFs::new();
    put(&mut boot, "/system/binaries/ld", Some("boot"));
    let mut vfs = Vfs::new(vec![Box::new(boot), Box::new(RamFs::new())]);
    vfs.bind("/tmp", "/", 1).unwrap();
    vfs.set_root_volume([1; 16]);
    vfs.set_release(1);
    let mut disk = volume();
    for (path, data) in [
        ("/releases/1/binaries/ld", Some("ld 1")),
        // The manifest of `ld`: this backing keeps forks as files.
        ("/releases/1/binaries/.forks/ld/nomad.manifest", Some("signed")),
        ("/releases/1/configs/session.nsh", Some("echo")),
        ("/releases/1/posix/bin/sh", Some("sh")),
        ("/releases/1/lib/libc.so", Some("libc 1")),
        ("/releases/2/binaries/ld", Some("ld 2")),
        ("/state/auth/users.db", Some("accounts")),
        ("/state/net/config", Some("addresses")),
        ("/apps/jove/jove", Some("jove")),
        ("/home/me/notes", Some("notes")),
        ("/home/me/dir", None),
    ] {
        put(&mut disk, path, data);
    }
    let root = vfs.mount_root("disk", Box::new(disk));
    vfs.register_session(SYSTEM, "root", R_ALL);
    vfs.register_session(FS_AUTH_BRAND, "srv-auth", R_USER);
    vfs.grant_labels(FS_AUTH_BRAND, &[fs::FS_LABEL_ALL]).unwrap();
    vfs.register_session(FS_PKG_BRAND, "srv-pkg", R_ALL);
    vfs.register_session(FS_NET_BRAND, "srv-net", R_USER);
    vfs.user_session(USER, 1000, 1).unwrap();
    vfs.clone_view(USER, CLONE, 0, false, false, R_USER).unwrap();
    vfs.clone_view(USER, SCOPED, 0, false, false, R_USER).unwrap();
    for place in ["/system/binaries", "/home/me"] {
        let h = vfs.open(USER, place).unwrap().0;
        vfs.scope(USER, h, SCOPED, false).unwrap();
        vfs.close(USER, h).unwrap();
    }
    vfs.clone_view(USER, POSIX, 0, false, true, R_USER).unwrap();
    (vfs, root)
}

/// The protected places as they are, forks and all.
fn tree(vfs: &mut Vfs, root: usize) -> Tree {
    let b = vfs.backend_mut(root);
    assert!(!b.native_forks());
    let mut out = Vec::new();
    let mut work = vec![(String::from("/"), b.root())];
    while let Some((path, node)) = work.pop() {
        let mut data = Vec::new();
        if b.stat(node).unwrap().kind == Kind::Dir {
            for (name, _) in b.readdir(node).unwrap() {
                let child = b.lookup(node, &name).unwrap();
                if path != "/" || ["releases", "state", "apps"].contains(&name.as_str()) {
                    work.push((format!("{path}{name}/"), child));
                }
            }
        } else {
            data = vec![0; b.stat(node).unwrap().size as usize];
            let n = b.read(node, 0, &mut data).unwrap();
            data.truncate(n as usize);
        }
        out.push((path, data));
    }
    out.sort();
    out
}

/// Everything that changes something, tried on the folder `dir` and the file
/// `name` in it. The answers do not matter here, the volume does.
fn attack(vfs: &mut Vfs, who: u64, dir: &str, name: &str) -> usize {
    let file = format!("{}/{name}", dir.trim_end_matches('/'));
    let home = "/home/me";
    let mut tried = 0;
    if let Ok((h, ..)) = vfs.open(who, &file) {
        tried += 1;
        let set = fs::AttrSet { mode: Some(0o777), uid: None, gid: None };
        let times = fs::TimeSet { atime_sec: 1, atime_nsec: 0, mtime_sec: 1, mtime_nsec: 0 };
        assert!(vfs.write(who, h, 0, b"x", 1).is_err(), "{who} writes {file}");
        assert!(vfs.append(who, h, b"x", 1).is_err(), "{who} appends to {file}");
        assert!(vfs.truncate(who, h, 0, 1).is_err(), "{who} cuts {file}");
        assert!(vfs.xattr_set(who, h, "nomad.manifest", b"x", 0, 1).is_err(), "{who} signs {file}");
        if file.ends_with("binaries/ld") && !file.contains("/2/") {
            assert!(vfs.xattr_get(who, h, "nomad.manifest").is_ok(), "{who} reads the manifest of {file}");
        }
        assert!(vfs.setattr(who, h, &set, 1).is_err(), "{who} changes the mode of {file}");
        assert!(vfs.set_times(who, h, &times, 1).is_err(), "{who} changes the times of {file}");
        assert!(vfs.xattr_remove(who, h, "nomad.manifest", 1).is_err(), "{who} unsigns {file}");
        assert!(vfs.keep(who, h, "mine", 1).is_err(), "{who} keeps a state of {file}");
        assert!(vfs.drop_state(who, h, 0, 1).is_err(), "{who} drops a state of {file}");
        assert!(vfs.data_target(who, h, true).is_err(), "{who} maps {file}");
        if let Ok((to, ..)) = vfs.open(who, home) {
            // A second name, in a folder where everything is allowed.
            assert!(vfs.link(who, h, to, "ld", 1).is_err(), "{who} links {file} home");
            let _ = vfs.close(who, to);
        }
        assert!(vfs.remove(who, h, 1).is_err(), "{who} removes {file}");
        let _ = vfs.close(who, h);
    }
    if let Ok((h, ..)) = vfs.open(who, dir) {
        tried += 1;
        assert!(vfs.create(who, h, "new", FS_KIND_FILE as u64, 1).is_err(), "{who} creates in {dir}");
        assert!(vfs.create(who, h, "sub", FS_KIND_DIR as u64, 1).is_err(), "{who} creates in {dir}");
        assert!(vfs.rename(who, h, h, name, "gone", 1).is_err(), "{who} renames {file}");
        if let Ok((to, ..)) = vfs.open(who, home) {
            assert!(vfs.rename(who, h, to, name, "ld", 1).is_err(), "{who} moves {file} home");
            assert!(vfs.rename(who, to, h, "notes", name, 1).is_err(), "{who} moves over {file}");
            let notes = vfs.open(who, "/home/me/notes").unwrap().0;
            assert!(vfs.link(who, notes, h, "notes", 1).is_err(), "{who} links into {dir}");
            let _ = vfs.close(who, notes);
            let _ = vfs.close(who, to);
        }
        assert!(vfs.history(who, h, fs::FS_HISTORY_OFF, 1).is_err(), "{who} stops the history of {dir}");
        assert!(vfs.trash(who, h).unwrap_or_default().is_empty());
        assert!(vfs.remove_tree(who, h, 1).is_err(), "{who} removes {dir}");
        let _ = vfs.close(who, h);
    }
    tried
}

#[test]
fn nobody_writes_to_the_running_system() {
    let (mut vfs, root) = world();
    let before = tree(&mut vfs, root);
    let mut tried = 0;
    for who in [SYSTEM, USER, CLONE, SCOPED, POSIX, FS_AUTH_BRAND, FS_PKG_BRAND] {
        for (dir, name) in [
            ("/system", "binaries"),
            ("/system/binaries", "ld"),
            ("/system/configs", "session.nsh"),
            ("/system/posix/bin", "sh"),
            ("/releases", "1"),
            ("/releases/1/binaries", "ld"),
            ("/releases/2/binaries", "ld"),
            ("/disk/releases/1/binaries", "ld"),
            ("/disk/releases", "2"),
            // The POSIX view: its root and a folder in it.
            ("/bin", "sh"),
        ] {
            tried += attack(&mut vfs, who, dir, name);
        }
    }
    for who in [SYSTEM, USER, CLONE, SCOPED, POSIX, FS_AUTH_BRAND] {
        for (dir, name) in [("/apps", "jove"), ("/apps/jove", "jove"), ("/disk/apps/jove", "jove")] {
            tried += attack(&mut vfs, who, dir, name);
        }
    }
    for who in [SYSTEM, USER, CLONE, SCOPED, POSIX, FS_PKG_BRAND] {
        for dir in ["/state", "/state/auth", "/disk/state/auth"] {
            assert_eq!(vfs.open(who, dir), Err(FS_E_NOT_FOUND), "{who} opens {dir}");
            tried += attack(&mut vfs, who, dir, "users.db");
        }
    }
    for who in [SYSTEM, USER, CLONE, SCOPED, POSIX, FS_PKG_BRAND, FS_AUTH_BRAND] {
        for dir in ["/state/net", "/disk/state/net"] {
            assert_eq!(vfs.open(who, dir), Err(FS_E_NOT_FOUND), "{who} opens {dir}");
            tried += attack(&mut vfs, who, dir, "config");
        }
    }
    assert!(tried > 30, "{tried} attempts: the roads are blocked, not the places");
    assert!(tree(&mut vfs, root) == before);
}

/// The network server parses what strangers send: its session has the one
/// folder, whatever else is mounted, and works there.
#[test]
fn the_network_server_sees_its_folder_alone() {
    let (mut vfs, root) = world();
    let before = tree(&mut vfs, root);
    for place in ["/", "/tmp", "/disk", "/home/me/notes", "/system/binaries/ld", "/apps/jove", "/state", "/state/auth",
                  "/state/auth/users.db", "/releases/1/configs/session.nsh", "/state/network"] {
        assert_eq!(vfs.open(FS_NET_BRAND, place), Err(FS_E_NOT_FOUND), "{place}");
    }
    assert!(tree(&mut vfs, root) == before);
    let dir = vfs.open(FS_NET_BRAND, "/state/net").unwrap().0;
    let file = vfs.walk(FS_NET_BRAND, dir, "config").unwrap().0;
    vfs.write(FS_NET_BRAND, file, 0, b"new", 1).unwrap();
    vfs.create(FS_NET_BRAND, dir, "other", FS_KIND_FILE as u64, 1).unwrap();
    assert!(vfs.walk(FS_NET_BRAND, dir, "..").is_err());
    // Without a root volume there is nothing for it at all.
    let mut early = Vfs::new(vec![Box::new(RamFs::new())]);
    early.register_session(FS_NET_BRAND, "srv-net", R_USER);
    assert_eq!(early.open(FS_NET_BRAND, "/"), Err(FS_E_NOT_FOUND));
}

#[test]
fn the_names_of_the_places_are_fixed() {
    let (mut vfs, root) = world();
    let before = tree(&mut vfs, root);
    for who in [SYSTEM, USER, CLONE, FS_AUTH_BRAND, FS_PKG_BRAND] {
        for top in ["/", "/disk"] {
            let h = vfs.open(who, top).unwrap().0;
            let home = vfs.open(who, "/home/me").unwrap().0;
            for name in ["releases", "state", "apps"] {
                assert_eq!(vfs.rename(who, h, h, name, "old", 1), Err(FS_E_PERM), "{who} moves {name} away");
                assert!(vfs.rename(who, home, h, "dir", name, 1).is_err(), "{who} puts a folder in its place");
                assert!(vfs.create(who, h, name, FS_KIND_DIR as u64, 1).is_err());
            }
            vfs.close(who, home).unwrap();
            vfs.close(who, h).unwrap();
        }
    }
    let state = vfs.open(FS_AUTH_BRAND, "/state/auth").unwrap().0;
    assert_eq!(vfs.remove_tree(FS_AUTH_BRAND, state, 1), Err(FS_E_PERM));
    assert!(tree(&mut vfs, root) == before);

    // A volume that never had them does not get them from a program either.
    let mut vfs = Vfs::new(vec![Box::new(RamFs::new())]);
    vfs.mount_root("disk", Box::new(volume()));
    vfs.register_session(SYSTEM, "root", R_ALL);
    let h = vfs.open(SYSTEM, "/").unwrap().0;
    for name in ["releases", "state", "apps"] {
        assert_eq!(vfs.create(SYSTEM, h, name, FS_KIND_DIR as u64, 1), Err(FS_E_PERM));
    }
    vfs.create(SYSTEM, h, "statement", FS_KIND_DIR as u64, 1).unwrap();
}

/// A session may put any folder it reads under any name, in its own view. The
/// rules stay with the place, and nobody else sees another `/system`.
#[test]
fn a_mount_changes_no_rights_and_no_other_view() {
    let (mut vfs, root) = world();
    let before = tree(&mut vfs, root);
    for who in [SYSTEM, USER, CLONE] {
        let top = vfs.open(who, "/").unwrap().0;
        vfs.mount(who, top, "/home/me/dir").unwrap();
        for (dir, name) in [("/releases/1/binaries", "ld"), ("/releases/2/binaries", "ld"), ("/system/binaries", "ld")] {
            attack(&mut vfs, who, &format!("/home/me/dir{dir}"), name);
        }
        for hidden in ["/state", "/state/auth", "/state/auth/users.db", "/releases"] {
            assert_eq!(vfs.open(who, &format!("/home/me/dir{hidden}")), Err(FS_E_NOT_FOUND), "{who}");
        }
        let under = vfs.open(who, "/home/me/dir").unwrap().0;
        assert_eq!(vfs.create(who, under, "state", FS_KIND_DIR as u64, 1), Err(FS_E_PERM));
        assert_eq!(vfs.rename(who, under, under, "releases", "old", 1), Err(FS_E_PERM));
    }
    let fake = vfs.open(USER, "/apps/jove").unwrap().0;
    assert_eq!(vfs.mount(USER, fake, "/system"), Err(FS_E_PERM));
    vfs.mount(USER, fake, "/system/binaries").unwrap();
    assert!(vfs.open(USER, "/system/binaries/jove").is_ok());
    for who in [SYSTEM, CLONE, FS_AUTH_BRAND] {
        assert!(vfs.open(who, "/system/binaries/ld").is_ok(), "{who}");
        assert_eq!(vfs.open(who, "/system/binaries/jove"), Err(FS_E_NOT_FOUND), "{who}");
    }
    assert!(tree(&mut vfs, root) == before);
}

/// What was removed does not come back under a protected name, nor into a
/// protected place.
#[test]
fn nothing_is_restored_into_a_protected_place() {
    let (mut vfs, root) = world();
    let top = vfs.open(USER, "/").unwrap().0;
    vfs.history(USER, top, fs::FS_HISTORY_ON, 1).unwrap();
    let home = vfs.open(USER, "/home/me").unwrap().0;
    let notes = vfs.open(USER, "/home/me/notes").unwrap().0;
    vfs.remove(USER, notes, 2).unwrap();
    let gone = vfs.trash(USER, home).unwrap();
    assert_eq!(gone.len(), 1);
    let before = tree(&mut vfs, root);
    let binaries = vfs.open(USER, "/system/binaries").unwrap().0;
    let apps = vfs.open(USER, "/apps").unwrap().0;
    for (dir, name) in
        [(top, "state"), (top, "releases"), (top, "apps"), (binaries, "ld"), (binaries, "new"), (apps, "new")]
    {
        assert_eq!(vfs.restore(USER, home, gone[0].id, Some((dir, name)), 3), Err(FS_E_PERM), "{name}");
    }
    assert!(tree(&mut vfs, root) == before);
    vfs.restore(USER, home, gone[0].id, None, 3).unwrap();
}

#[test]
fn a_stick_cannot_pass_for_a_protected_place() {
    // Also one that comes before the root volume.
    let vfs = Vfs::new(vec![Box::new(RamFs::new())]);
    for name in ["system", "releases", "state", "apps"] {
        assert_eq!(vfs.check_media_name(name), Err(fs::FS_E_BAD_PATH));
    }
    assert_eq!(vfs.check_media_name("usb0"), Ok(()));
}

#[test]
fn everybody_reads_the_system_and_sees_no_other_release() {
    let (mut vfs, _) = world();
    for who in [SYSTEM, USER, CLONE, SCOPED] {
        let h = vfs.open(who, "/system/binaries/ld").unwrap().0;
        let mut out = [0; 8];
        assert_eq!(vfs.read(who, h, 0, &mut out), Ok(4));
        assert_eq!(&out[..4], b"ld 1");
        assert_eq!(vfs.open(who, "/releases"), Err(FS_E_NOT_FOUND));
        assert_eq!(vfs.open(who, "/releases/2/binaries/ld"), Err(FS_E_NOT_FOUND));
        assert_eq!(vfs.openat(who, 0, "releases"), Err(FS_E_NOT_FOUND));
        assert!(vfs.walk(who, 0, "state").is_err());
        let names = names(&vfs, who, 0);
        assert!(names.contains(&"system".into()), "{who}: {names:?}");
        assert!(!names.iter().any(|n| n == "releases" || n == "state"), "{who}: {names:?}");
    }
}

fn names(vfs: &Vfs, who: u64, dir: u64) -> Vec<String> {
    let (entries, next) = vfs.readdir(who, dir, 0, 64).unwrap();
    assert_eq!(next, fs::FS_READDIR_END);
    entries.into_iter().map(|e| e.name).collect()
}

/// The index knows the whole volume, the answers only what the session sees.
#[test]
fn a_search_does_not_tell_of_hidden_places() {
    let (mut vfs, _) = world();
    let found = |vfs: &Vfs, who, dir, query| -> Vec<String> {
        vfs.search(who, dir, query, true, 16).unwrap().0.into_iter().map(|hit| hit.path).collect()
    };
    for who in [SYSTEM, USER, CLONE] {
        assert_eq!(found(&vfs, who, 0, "notes"), ["home/me/notes"]);
        assert!(found(&vfs, who, 0, "users").is_empty() && found(&vfs, who, 0, "ld").is_empty(), "{who}");
    }
    let own = vfs.open(FS_AUTH_BRAND, "/state/auth").unwrap().0;
    assert_eq!(found(&vfs, FS_AUTH_BRAND, own, "users"), ["users.db"]);
}

#[test]
fn a_package_brings_its_own_libraries() {
    let (mut vfs, _) = world();
    for who in [USER, CLONE] {
        assert!(vfs.open(who, "/lib/libc.so").is_ok(), "the system's own");
    }
    let own = vfs.open(USER, "/apps/jove").unwrap().0;
    vfs.mount(USER, own, "/lib").unwrap();
    assert_eq!(vfs.open(USER, "/lib/libc.so"), Err(FS_E_NOT_FOUND));
    assert!(vfs.open(CLONE, "/lib/libc.so").is_ok(), "nobody else sees that");
    // The system's libraries are no more to be written than before.
    assert_eq!(attack(&mut vfs, SYSTEM, "/lib", "libc.so"), 2);
}

#[test]
fn srv_auth_keeps_its_store() {
    let (mut vfs, _) = world();
    let dir = vfs.open(FS_AUTH_BRAND, "/state/auth").unwrap().0;
    vfs.xattr_set(FS_AUTH_BRAND, dir, fs::FS_LABEL_FORK, b"auth", 0, 1).unwrap();
    let db = vfs.open(FS_AUTH_BRAND, "/state/auth/users.db").unwrap().0;
    vfs.write(FS_AUTH_BRAND, db, 0, b"more accounts", 1).unwrap();
    let log = vfs.create(FS_AUTH_BRAND, dir, "accounts.log", FS_KIND_FILE as u64, 1).unwrap().0;
    vfs.append(FS_AUTH_BRAND, log, b"one", 1).unwrap();
}

#[test]
fn srv_pkg_alone_changes_the_programs() {
    let (mut vfs, _) = world();
    let apps = vfs.open(FS_PKG_BRAND, "/apps").unwrap().0;
    let (staged, _) = vfs.create(FS_PKG_BRAND, apps, ".staging-calc", FS_KIND_DIR as u64, 1).unwrap();
    let (exe, _) = vfs.create(FS_PKG_BRAND, staged, "calc", FS_KIND_FILE as u64, 1).unwrap();
    vfs.write(FS_PKG_BRAND, exe, 0, b"calc", 1).unwrap();
    vfs.xattr_set(FS_PKG_BRAND, exe, "nomad.manifest", b"signed", 0, 1).unwrap();
    vfs.close(FS_PKG_BRAND, exe).unwrap();
    vfs.close(FS_PKG_BRAND, staged).unwrap();
    vfs.rename(FS_PKG_BRAND, apps, apps, ".staging-calc", "calc", 1).unwrap();

    // Everybody else reads it and starts it, manifest and all.
    for who in [SYSTEM, USER, CLONE] {
        let h = vfs.open(who, "/apps/calc/calc").unwrap().0;
        assert_eq!(vfs.xattr_get(who, h, "nomad.manifest").unwrap(), b"signed");
        assert!(vfs.write(who, h, 0, b"mine", 1).is_err(), "{who}");
        assert!(names(&vfs, who, 0).contains(&"apps".into()));
    }
    let old = vfs.open(FS_PKG_BRAND, "/apps/calc").unwrap().0;
    vfs.remove_tree(FS_PKG_BRAND, old, 1).unwrap();
    assert_eq!(vfs.open(USER, "/apps/calc"), Err(FS_E_NOT_FOUND));
}

#[test]
fn everything_else_is_as_before() {
    let (mut vfs, _) = world();
    for who in [SYSTEM, USER, CLONE] {
        for dir in ["/", "/home/me", "/home/me/dir", "/tmp"] {
            let h = vfs.open(who, dir).unwrap().0;
            let (made, _) = vfs.create(who, h, "new", FS_KIND_FILE as u64, 1).unwrap();
            vfs.write(who, made, 0, b"text", 1).unwrap();
            vfs.rename(who, h, h, "new", "newer", 1).unwrap();
            let made = vfs.open(who, &format!("{}/newer", dir.trim_end_matches('/'))).unwrap().0;
            vfs.remove(who, made, 1).unwrap();
        }
    }
    // The runtime's folder is read-only, so its programs share `/tmp`.
    let tmp = vfs.open(POSIX, "/tmp").unwrap().0;
    vfs.create(POSIX, tmp, "scratch", FS_KIND_FILE as u64, 1).unwrap();
    assert!(vfs.open(USER, "/tmp/scratch").is_ok());
    assert!(vfs.open(POSIX, "/system").is_err());
}

#[test]
fn without_the_volume_the_boot_files_serve() {
    let (mut vfs, root) = world();
    vfs.unmount_media(root, false).unwrap();
    let h = vfs.open(SYSTEM, "/system/binaries/ld").unwrap().0;
    let mut out = [0; 8];
    assert_eq!(vfs.read(SYSTEM, h, 0, &mut out), Ok(4));
    assert_eq!(&out[..4], b"boot");

    // The next volume in the same slot is no root volume: no rules there.
    let again = vfs.mount_media("stick", Box::new(volume()));
    assert_eq!(again, root);
    let h = vfs.open(SYSTEM, "/stick").unwrap().0;
    vfs.create(SYSTEM, h, "state", FS_KIND_DIR as u64, 1).unwrap();
}

#[test]
fn a_volume_without_the_release_has_no_system() {
    let mut vfs = Vfs::new(vec![Box::new(RamFs::new())]);
    vfs.set_release(3);
    let mut disk = volume();
    put(&mut disk, "/releases/1/binaries/ld", Some("ld 1"));
    put(&mut disk, "/system/binaries/ld", Some("a program's own"));
    vfs.mount_root("disk", Box::new(disk));
    vfs.register_session(SYSTEM, "root", R_ALL);
    assert_eq!(vfs.open(SYSTEM, "/system/binaries/ld"), Err(FS_E_NOT_FOUND));
}

/// The rules go by the path in the volume, which holds because nothing on it
/// leads elsewhere. If HLFS learns symbolic links, a walk on the root volume
/// has to refuse them for every session, as it does for scoped ones
/// (`Vfs::require_directory`).
#[test]
fn a_root_volume_knows_no_symbolic_links() {
    let mut disk = volume();
    let root = disk.root();
    assert_eq!(disk.create_symlink(root, "jump", "/releases/1", "me", 1), Err(FsError::Unsupported));
}
