//! One name, one content ([`crate::contents`]), whatever is done to the
//! files of a volume, on every kind of volume there is.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use fs::VOID_CAP;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

use crate::backend::{FsBackend, FsError, Kind, NodeId};
use crate::disk::{shared, MemDisk, Slice};
use crate::hadris_backend::{HadrisBackend, CLOCK};
use crate::hlfs_backend::HlfsBackend;
use crate::ramfs::RamFs;
use crate::serve::{FsServer, Invocation, Policy};
use crate::server::{Vfs, R_ALL, R_READ, R_WRITE};
use crate::shared::{cell, SharedBackend};
use crate::transport::fake::FakeKernel;

const NOW: u64 = 1_700_000_000_000;

fn hlfs() -> Box<dyn FsBackend + Send> {
    let mut dev = hlfs::block::MemDevice::new(8192);
    let opts = MkfsOpts {
        vol_blocks: 8192, journal_len_blocks: 0, ag_size_blocks: 0, cluster_cap: 0, uuid: [7; 16], time_ns: 0, embed: Vec::new(),
    };
    mkfs(&mut dev, &opts).unwrap();
    Box::new(HlfsBackend::new(Volume::mount(dev).unwrap()))
}

fn fat(sectors: u64) -> Box<dyn FsBackend + Send> {
    let mut slice = Slice::whole(shared(MemDisk::new(sectors, 512)), false);
    hadris_fat::sync::format(&mut slice, &hadris_fat::FatOptions::new()).unwrap();
    let options = hadris_fs::MountOptions::new().with_clock(&CLOCK);
    Box::new(HadrisBackend::new(hadris_fat::sync::FatFs::mount(slice, options).ok().unwrap()))
}

fn volumes() -> Vec<(&'static str, SharedBackend)> {
    let all: [(_, Box<dyn FsBackend + Send>); 3] = [("hlfs", hlfs()), ("fat", fat(32 * 2048)), ("ram", Box::new(RamFs::new()))];
    // Behind the wrapper the server mounts them by.
    all.into_iter().map(|(name, b)| (name, SharedBackend(cell(b)))).collect()
}

fn whole(b: &SharedBackend, node: NodeId) -> Vec<u8> {
    let mut out = vec![0; b.stat(node).unwrap().size as usize];
    let mut at = 0;
    while at < out.len() {
        at += b.read(node, at as u64, &mut out[at..]).unwrap() as usize;
    }
    out
}

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }
}

/// Four names, everything that can be done to them in any order; after each
/// step every file's name either is new or stands for the bytes it stood for.
#[test]
fn a_name_always_stands_for_the_same_bytes() {
    let mut seen: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut kept = 0;
    for seed in 1..=12 {
        for (kind, mut b) in volumes() {
            let mut dice = Dice(0x9E37_79B9 * seed);
            let root = b.root();
            let mut group = false;
            for step in 0..160 {
                let now = NOW + step * 2000;
                let name = ["a", "b", "c", "d"][dice.roll(4) as usize];
                let to = ["a", "b", "c", "d"][dice.roll(4) as usize];
                let node = b.lookup(root, name).ok();
                match (dice.roll(12), node) {
                    (0..=4, Some(node)) => {
                        // Not a hole's end: FAT has none.
                        let off = dice.roll(b.stat(node).unwrap().size + 1);
                        let data = vec![dice.roll(255) as u8 + 1; dice.roll(9000) as usize + 1];
                        b.write(node, off, &data, now).unwrap();
                    }
                    (5, Some(node)) => {
                        let size = b.stat(node).unwrap().size;
                        b.truncate(node, dice.roll(size + 1), now).unwrap();
                    }
                    (6, Some(_)) => {
                        let gone = b.remove(root, name, now).unwrap();
                        b.release(gone);
                    }
                    (7, Some(_)) if name != to => {
                        let over = b.lookup(root, to).ok();
                        let moved = b.rename(root, name, root, to, now).unwrap();
                        assert_eq!(b.lookup(root, to), Ok(moved), "{kind}");
                        if let Some(over) = over.filter(|&n| n != moved) {
                            b.release(over);
                        }
                    }
                    (8, Some(node)) => b.release(node),
                    (9, _) if !group => b.flush().unwrap(),
                    (10, _) if kind == "hlfs" => {
                        match group {
                            false => drop(b.group_begin().unwrap()),
                            true if dice.roll(2) == 0 => b.group_abort(),
                            true => b.group_commit().unwrap(),
                        }
                        group = !group;
                    }
                    (_, None) => drop(b.create(root, name, Kind::File, "u", now).unwrap()),
                    _ => {}
                }
                for name in ["a", "b", "c", "d"] {
                    let Ok(node) = b.lookup(root, name) else { continue };
                    let bytes = whole(&b, node);
                    let named = b.content(node).unwrap();
                    assert_eq!(b.content(node), Some(named), "{kind}: it stays while nothing happens");
                    match seen.get(&named) {
                        Some(before) => {
                            kept += 1;
                            assert!(*before == bytes, "{kind}, seed {seed}, step {step}: {name} changed under its name");
                        }
                        None => drop(seen.insert(named, bytes)),
                    }
                }
            }
        }
    }
    assert!(kept > 2000, "the names are worth something: {kept}");
}

/// A write that stops half way has changed the file too.
#[test]
fn a_failed_write_takes_the_name_away() {
    let mut b = SharedBackend(cell(fat(4 * 2048)));
    let root = b.root();
    let node = b.create(root, "full", Kind::File, "u", NOW).unwrap();
    b.write(node, 0, b"old", NOW).unwrap();
    let old = b.content(node);
    assert_eq!(b.write(node, 0, &vec![b'x'; 8 << 20], NOW), Err(FsError::NoSpace));
    let (after, bytes) = (b.content(node), whole(&b, node));
    assert!(bytes == b"old" || after != old, "{} bytes under the old name", bytes.len());
}

type Srv = FsServer<FakeKernel>;

fn ask(srv: &mut Srv, brand: u64, handle: u64) -> (u64, u64, u64) {
    let (d, c) = srv.handle(&Invocation::call(brand, [fs::FS_OP_CONTENT, 1, handle, 0], [VOID_CAP; 4]));
    let reply = fs::Reply::decode(&d, &c);
    (reply.status, reply.result0, reply.result1)
}

/// Two sticks in one port: the second takes the first one's place in the
/// server, and its files the same numbers.
#[test]
fn another_stick_in_the_same_port_has_other_names() {
    crate::contents::seed(1 << 40);
    let mut srv = FsServer::new(Vfs::new(vec![Box::new(RamFs::new())]), FakeKernel::new(), Policy::DEMO);
    srv.vfs.register_session(7, "u", R_ALL);
    let mut names = Vec::new();
    for text in ["one stick", "the other"] {
        let mut stick = SharedBackend(cell(fat(16 * 2048)));
        let root = stick.root();
        let node = stick.create(root, "prog", Kind::File, "u", NOW).unwrap();
        stick.write(node, 0, text.as_bytes(), NOW).unwrap();
        let backend = srv.vfs.mount_media("usb", Box::new(stick));
        let h = srv.vfs.open(7, "/usb/prog").unwrap().0;
        let (status, name, size) = ask(&mut srv, 7, h);
        assert_eq!((status, size), (fs::FS_OK, 9));
        names.push((backend, name));
        srv.vfs.close(7, h).unwrap();
        srv.vfs.unmount_media(backend, false).unwrap();
    }
    assert_eq!(names[0].0, names[1].0, "the same place");
    assert_ne!(names[0].1, names[1].1);
}

/// Only who may read a file is told its name; a folder has none.
#[test]
fn a_name_is_for_readers() {
    crate::contents::seed(1 << 50);
    let mut srv = FsServer::new(Vfs::new(vec![Box::new(RamFs::new())]), FakeKernel::new(), Policy::DEMO);
    srv.vfs.register_session(7, "u", R_ALL);
    srv.vfs.register_session(8, "u", R_WRITE);
    srv.vfs.register_session(9, "u", R_READ);
    let root = srv.vfs.open(7, "/").unwrap().0;
    let h = srv.vfs.create(7, root, "f", Kind::File.as_byte().into(), NOW).unwrap().0;
    srv.vfs.write(7, h, 0, b"text", NOW).unwrap();
    let named = ask(&mut srv, 7, h);
    assert_eq!((named.0, named.2), (fs::FS_OK, 4));
    let reader = srv.vfs.open(9, "/f").unwrap().0;
    assert_eq!(ask(&mut srv, 9, reader), named, "the same file, the same name");
    assert_eq!(ask(&mut srv, 7, root).0, fs::FS_E_NOT_FILE);
    assert_eq!(ask(&mut srv, 9, h + 100).0, fs::FS_E_BAD_HANDLE);
    if let Ok(writer) = srv.vfs.open(8, "/f") {
        assert_ne!(ask(&mut srv, 8, writer.0).0, fs::FS_OK);
    }
    srv.vfs.write(7, h, 1, b"E", NOW).unwrap();
    assert_ne!(ask(&mut srv, 9, reader).1, named.1);
}
