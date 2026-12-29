//! The installer's plane through the server: a disk with other systems on
//! it, where a write outside the place and the partition table fails the
//! test the moment it is made.

extern crate std;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;
use std::sync::{Arc, Mutex};

use fs::{DiskRow, InstallFrame, ReplacedPart, VOID_CAP};
use hadris_part::{Disk as Table, Gpt, GptEntry, Guid, Hybrid, HybridMbr, PartitionName, PartitionTable, gpt::types};
use hadris_storage::BlockSize;

use crate::backend::{FsBackend, Kind};
use crate::disk::{Disk, DiskError, Sectors, Slice};
use crate::media::Device;
use crate::ramfs::RamFs;
use crate::serve::{FsServer, Invocation, Policy};
use crate::server::{R_ALL, Vfs};
use crate::transport::fake::FakeKernel;

type Srv = FsServer<FakeKernel>;

const MIB: u64 = 1 << 20;
const DISK: u64 = 2048 * MIB;
const SATA: u64 = 4;
const INSTALLER: u64 = fs::FS_INSTALL_USER_TAG << 48 | 31;
const USER: u64 = 7;

/// A disk that keeps only what is not zero.
#[derive(Clone, Default)]
struct Model {
    pages: BTreeMap<u64, Box<[u8]>>,
    sector: u32,
    /// Bytes that may be written; empty: all.
    open: Vec<Range<u64>>,
    writes: usize,
    /// Reads, writes and flushes: on a rotating disk each may cost a turn.
    trips: usize,
    /// The power goes after so many writes.
    power: Option<usize>,
    /// Bytes that cannot be read, and how many times more.
    bad: Option<(Range<u64>, usize)>,
}

#[derive(Clone)]
struct Sata(Arc<Mutex<Model>>);

const PAGE: u64 = 4096;

impl Sata {
    fn new(sector: u32) -> Self {
        Self(Arc::new(Mutex::new(Model { sector, ..Model::default() })))
    }

    fn whole(&self) -> Slice {
        Slice::whole(Disk::shared(Box::new(self.clone())), false)
    }

    fn put(&self, at: u64, bytes: &[u8]) {
        self.0.lock().unwrap().store(at, bytes);
    }

    fn get(&self, at: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.0.lock().unwrap().load(at, &mut out);
        out
    }

    /// Everything outside `open`.
    fn rest(&self, open: &[Range<u64>]) -> BTreeMap<u64, Box<[u8]>> {
        let mut pages = self.0.lock().unwrap().pages.clone();
        for run in open {
            for (page, bytes) in pages.range_mut(run.start / PAGE..run.end.div_ceil(PAGE)) {
                let at = page * PAGE;
                let inside = |edge: u64| (edge.clamp(at, at + PAGE) - at) as usize;
                bytes[inside(run.start)..inside(run.end)].fill(0);
            }
        }
        pages.retain(|_, bytes| bytes.iter().any(|&b| b != 0));
        pages
    }
}

impl Model {
    fn load(&self, at: u64, out: &mut [u8]) {
        let mut done = 0;
        while done < out.len() {
            let at = at + done as u64;
            let from = (at % PAGE) as usize;
            let n = (PAGE as usize - from).min(out.len() - done);
            match self.pages.get(&(at / PAGE)) {
                Some(page) => out[done..done + n].copy_from_slice(&page[from..from + n]),
                None => out[done..done + n].fill(0),
            }
            done += n;
        }
    }

    fn store(&mut self, at: u64, bytes: &[u8]) {
        let mut done = 0;
        while done < bytes.len() {
            let at = at + done as u64;
            let from = (at % PAGE) as usize;
            let n = (PAGE as usize - from).min(bytes.len() - done);
            let part = &bytes[done..done + n];
            done += n;
            if part.iter().all(|&b| b == 0) && !self.pages.contains_key(&(at / PAGE)) {
                continue;
            }
            let page = self.pages.entry(at / PAGE).or_insert_with(|| vec![0; PAGE as usize].into());
            page[from..from + n].copy_from_slice(part);
        }
    }
}

impl Sectors for Sata {
    fn sector_size(&self) -> u32 {
        self.0.lock().unwrap().sector
    }
    fn sectors(&self) -> u64 {
        DISK / u64::from(self.sector_size())
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DiskError> {
        let mut model = self.0.lock().unwrap();
        model.trips += 1;
        let at = lba * u64::from(model.sector);
        if let Some((bad, times)) = &mut model.bad
            && *times > 0 && at < bad.end && bad.start < at + buf.len() as u64
        {
            *times -= 1;
            return Err(DiskError::Io);
        }
        model.load(at, buf);
        Ok(())
    }
    fn max_transfer(&self) -> usize {
        256 * 1024
    }
    fn write(&mut self, lba: u64, data: &[u8], _fua: bool) -> Result<(), DiskError> {
        let mut model = self.0.lock().unwrap();
        if model.power.is_some_and(|after| model.writes >= after) {
            return Err(DiskError::Io);
        }
        let at = lba * u64::from(model.sector);
        let end = at + data.len() as u64;
        let allowed = model.open.is_empty() || model.open.iter().any(|run| run.start <= at && end <= run.end);
        assert!(allowed, "bytes {at:#x}..{end:#x} are somebody else's");
        model.writes += 1;
        model.trips += 1;
        model.store(at, data);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), DiskError> {
        self.0.lock().unwrap().trips += 1;
        Ok(())
    }
}

/// The partitions of [`theirs`]: (GUID byte, type, name, start, size), MiB.
const PARTS: [(u8, Guid, &str, u64, u64); 5] = [
    (1, types::EFI_SYSTEM, "EFI system partition", 1, 100),
    (2, types::BASIC_DATA, "Basic data partition", 117, 583),
    // 700 to 1200 is free.
    (3, types::LINUX_FILESYSTEM, "root", 1200, 300),
    (4, types::LINUX_FILESYSTEM, "home", 1500, 100),
    (5, types::LINUX_FILESYSTEM, "swap", 1600, 100),
    // The rest is free too.
];
const GAP: Range<u64> = 700 * MIB..1200 * MIB;
const DISK_GUID: [u8; 16] = [0xd1; 16];

fn table(sector: u32) -> Gpt {
    let per = MIB / u64::from(sector);
    let mut gpt = Gpt::new(Guid::from_bytes(DISK_GUID), DISK / u64::from(sector), BlockSize::new(sector).unwrap()).unwrap();
    for (id, kind, name, start, len) in PARTS {
        let entry = GptEntry::new(kind, Guid::from_bytes([id; 16]), start * per, len * per);
        gpt.add(entry.with_name(PartitionName::new(name).unwrap()).with_attributes(1 << 63 | u64::from(id))).unwrap();
    }
    gpt
}

/// Other systems' disk: a loader in sector 0, five partitions, data in each
/// and between them.
fn theirs(sector: u32) -> Sata {
    let disk = Sata::new(sector);
    let mut table = Table::new(table(sector));
    table.set_bootstrap(&[0xeb; 446]).unwrap();
    hadris_part::sync::write(&mut disk.whole(), &table).unwrap();
    // A mark some tools leave: the protective partition is active.
    disk.put(446, &[0x80]);
    let head = |part: usize, at: u64, magic: &[u8]| disk.put(PARTS[part].3 * MIB + at, magic);
    head(1, 3, b"NTFS    ");
    head(2, 1080, b"\x53\xef");
    head(3, 0x10040, b"_BHRfS_M");
    head(4, 4086, b"SWAPSPACE2");
    for at in (0..DISK).step_by(37 * MIB as usize) {
        disk.put(at + 7 * PAGE, b"somebody's data");
    }
    disk
}

/// The table's own places on the disk.
fn tables(sector: u32) -> [Range<u64>; 2] {
    let s = u64::from(sector);
    let array = 16384;
    [s..2 * s + array, DISK - s - array..DISK]
}

fn world(disk: &Sata, flags: u64) -> Srv {
    let backends: Vec<Box<dyn FsBackend>> = vec![Box::new(RamFs::new())];
    let mut vfs = Vfs::new(backends);
    vfs.register_session(USER, "u", R_ALL);
    let mut srv = FsServer::new(vfs, FakeKernel::new(), Policy::DEMO);
    arrive(&mut srv, SATA, "sata", disk, flags, false);
    srv
}

fn arrive(srv: &mut Srv, id: u64, name: &str, disk: &Sata, flags: u64, read_only: bool) {
    let disk = disk.clone();
    srv.set_media_connector(move |_, _| Ok(Device { disk: Box::new(disk.clone()), read_only }));
    let label = srv.kernel.frame(alloc::format!("{name}\0QUICK DISK 2\0").as_bytes());
    let caps = [42, label, VOID_CAP, VOID_CAP];
    let (d, c) = srv.handle(&Invocation::call(fs::FS_MEDIA_BRAND, [fs::FS_OP_MEDIA_ARRIVE, 1, id, flags], caps));
    assert_eq!(fs::Reply::decode(&d, &c).status, fs::FS_OK);
}

fn call(srv: &mut Srv, badge: u64, op: u64, handle: u64, arg: u64, frame: u64) -> Result<(u64, u64), u64> {
    let (d, c) = srv.handle(&Invocation::call(badge, [op, 1, handle, arg], [frame, VOID_CAP, VOID_CAP, VOID_CAP]));
    let reply = fs::Reply::decode(&d, &c);
    if reply.status == fs::FS_OK { Ok((reply.result0, reply.result1)) } else { Err(reply.status) }
}

fn disks(srv: &mut Srv) -> Vec<DiskRow> {
    let mut rows = Vec::new();
    let mut cursor = 0;
    loop {
        let frame = srv.kernel.frame(&[]);
        let (count, next) = call(srv, INSTALLER, fs::FS_OP_DISKS, cursor, 0, frame).unwrap();
        let bytes = srv.kernel.frame_bytes(frame).unwrap();
        rows.extend(bytes.chunks(DiskRow::LEN).take(count as usize).map(|row| DiskRow::decode(row).unwrap()));
        if next == 0 {
            return rows;
        }
        cursor = next;
    }
}

fn install(srv: &mut Srv, badge: u64, flags: u64, place: &InstallFrame) -> Result<(u64, u64), u64> {
    let mut bytes = vec![0; InstallFrame::LEN];
    place.encode_into(&mut bytes).unwrap();
    let frame = srv.kernel.frame(&bytes);
    call(srv, badge, fs::FS_OP_INSTALL, SATA, flags, frame)
}

fn installed(srv: &mut Srv, badge: u64) -> Result<(u64, u64), u64> {
    call(srv, badge, fs::FS_OP_INSTALLED, SATA, 0, VOID_CAP)
}

/// A place, with the GUID bytes `new` and `new + 1` for the partitions.
fn place(run: Range<u64>, replaced: &[usize], new: u8) -> InstallFrame {
    let mut frame = InstallFrame {
        disk: DISK_GUID,
        start: run.start,
        bytes: run.end - run.start,
        boot_bytes: 64 * MIB,
        boot_guid: [new; 16],
        root_guid: [new + 1; 16],
        count: replaced.len() as u32,
        ..InstallFrame::ZERO
    };
    for (slot, &part) in frame.replaced.iter_mut().zip(replaced) {
        let (id, _, _, start, len) = PARTS[part];
        *slot = ReplacedPart { guid: [id; 16], start: start * MIB, bytes: len * MIB };
    }
    frame
}

fn save(srv: &mut Srv, dir: &str, name: &str) -> Result<(), u64> {
    let dir = srv.vfs.open(USER, dir)?.0;
    let made = srv.vfs.create(USER, dir, name, Kind::File.as_byte().into(), 1);
    srv.vfs.close(USER, dir).unwrap();
    let file = made?.0;
    srv.vfs.write(USER, file, 0, b"new system", 1)?;
    srv.vfs.fsync(USER, file)?;
    srv.vfs.close(USER, file)
}

fn text(field: &[u8]) -> String {
    String::from_utf8(field.to_vec()).unwrap().trim_end_matches('\0').to_string()
}

fn mounted(srv: &Srv) -> Vec<String> {
    srv.media.volumes(SATA).into_iter().filter(|v| v.1).map(|v| v.0).collect()
}

#[test]
fn a_disk_is_listed_with_what_is_on_it_and_what_is_free() {
    for sector in [512, 4096] {
        let disk = theirs(sector);
        disk.0.lock().unwrap().open = vec![0..0];
        let mut srv = world(&disk, 0);
        let rows = disks(&mut srv);
        let head = &rows[0];
        assert_eq!((head.media_id, head.start, head.bytes, u64::from(head.kind), head.sector), (SATA, 0, DISK, fs::FS_DISK_WHOLE, sector));
        assert_eq!((head.guid, text(&head.name), text(&head.volume)), (DISK_GUID, "QUICK DISK 2".into(), "sata".into()));
        assert_eq!(u64::from(head.flags), fs::FS_DISK_BUILT_IN | fs::FS_DISK_TABLE | fs::FS_DISK_DIVIDES);
        let seen: Vec<_> = rows[1..].iter().map(|r| (u64::from(r.kind), r.partition, r.start / MIB, r.bytes / MIB, r.content, text(&r.name))).collect();
        let part = |n: u32, start, len, content, name: &str| (fs::FS_DISK_PART, n, start, len, content, name.to_string());
        let free = |start, len| (fs::FS_DISK_FREE, 0, start, len, 0, String::new());
        assert_eq!(seen, [
            part(1, 1, 100, 0, "EFI system partition"),
            free(101, 16),
            part(2, 117, 583, fs::FS_CONTENT_NTFS, "Basic data partition"),
            free(700, 500),
            part(3, 1200, 300, fs::FS_CONTENT_EXT, "root"),
            part(4, 1500, 100, fs::FS_CONTENT_BTRFS, "home"),
            part(5, 1600, 100, fs::FS_CONTENT_SWAP, "swap"),
            free(1700, 347),
        ]);
        assert_eq!((rows[3].guid, rows[3].type_guid, text(&rows[3].volume)), ([2; 16], types::BASIC_DATA.to_bytes(), "sata.2".into()));
    }
}

/// More rows than a frame holds come in pages, and none is lost between.
/// The window asks every other second, and every request waits for this one's
/// thread: the first real disk was kept busy by the list alone, and took
/// minutes for the partitions, a block of the journal at a time.
#[test]
fn a_slow_disk_is_not_asked_twice_nor_block_by_block() {
    let disk = theirs(512);
    let trips = || core::mem::take(&mut disk.0.lock().unwrap().trips);
    for flags in [0, fs::FS_MEDIA_WHOLE] {
        let mut srv = world(&disk, flags);
        let before = disks(&mut srv);
        trips();
        assert_eq!(disks(&mut srv).len(), before.len());
        assert_eq!(trips(), 0, "listed again");

        let new = 0x60 + 2 * flags as u8;
        let run = if flags == 0 { GAP } else { 1200 * MIB..1700 * MIB };
        let replaced: &[usize] = if flags == 0 { &[] } else { &[2, 3, 4] };
        install(&mut srv, INSTALLER, 0, &place(run, replaced, new)).unwrap();
        let made = trips();
        assert!(made < 100, "{made} trips for two partitions");
        // What changed is seen.
        let ours = |rows: Vec<DiskRow>| rows.iter().filter(|r| [new, new + 1].contains(&r.guid[0])).map(|r| r.content).collect::<Vec<_>>();
        let kinds = [fs::FS_FORMAT_FAT, fs::FS_FORMAT_HLFS];
        assert_eq!(ours(disks(&mut srv)), kinds);
        installed(&mut srv, INSTALLER).unwrap();
        assert_eq!(ours(disks(&mut srv)), kinds);
    }
}

#[test]
fn a_long_list_comes_in_pages() {
    let disk = theirs(512);
    let mut srv = world(&disk, 0);
    for id in 10..15 {
        arrive(&mut srv, id, &alloc::format!("disk{id}"), &theirs(512), 0, false);
    }
    let rows = disks(&mut srv);
    assert_eq!(rows.len(), 6 * 9);
    assert_eq!(rows.iter().filter(|r| u64::from(r.kind) == fs::FS_DISK_WHOLE).map(|r| r.media_id).collect::<Vec<_>>(), [4, 10, 11, 12, 13, 14]);
    assert!(rows.iter().all(|r| u64::from(r.kind) != fs::FS_DISK_PART || r.partition != 2 || r.content == fs::FS_CONTENT_NTFS));
}

/// In unused space, and in the place of three partitions with the space
/// around them; on a built-in disk and on one that is the system's to write.
#[test]
fn beside_others_only_the_place_and_the_table_change() {
    let runs = [(GAP, vec![]), (GAP.start..1700 * MIB, vec![2, 3, 4])];
    for (run, replaced) in runs {
        for (sector, flags) in [(512, 0), (512, fs::FS_MEDIA_WHOLE), (4096, 0)] {
            let disk = theirs(sector);
            let before = (disk.get(0, sector as usize), disk.clone().0.lock().unwrap().clone());
            let mut open = tables(sector).to_vec();
            open.push(run.clone());
            disk.0.lock().unwrap().open = open.clone();
            let kept = disk.rest(&open);

            let mut srv = world(&disk, flags);
            let (boot, root) = install(&mut srv, INSTALLER, 0, &place(run.clone(), &replaced, 0x60)).unwrap();
            let [boot, root] = [boot, root].map(|part| alloc::format!("/sata.{part}"));
            let mut names = [boot[1..].to_string(), root[1..].to_string()];
            names.sort();
            assert_eq!(mounted(&srv), names, "these two and no other");
            for volume in [&boot, &root] {
                save(&mut srv, volume, "kernel").unwrap();
            }
            // Nobody formats or divides the disk meanwhile, or mounts the rest.
            for badge in [fs::FS_MEDIA_BRAND, fs::FS_MEDIA_USER_TAG << 48 | 9] {
                let format = fs::FormatFrame { uuid: [1; 16], partition: 2, label: [0; 16] };
                let mut bytes = vec![0; fs::FormatFrame::LEN];
                format.encode_into(&mut bytes).unwrap();
                let frame = srv.kernel.frame(&bytes);
                assert!(call(&mut srv, badge, fs::FS_OP_FORMAT, SATA, fs::FS_FORMAT_FAT, frame).is_err());
                assert!(call(&mut srv, badge, fs::FS_OP_MEDIA_MOUNT, SATA, 0, VOID_CAP).is_err());
            }
            assert_eq!(installed(&mut srv, INSTALLER + 1), Err(fs::FS_E_PERM));
            assert_eq!(installed(&mut srv, INSTALLER), Ok((0, 0)));
            assert_eq!(installed(&mut srv, INSTALLER), Err(fs::FS_E_NOT_FOUND));

            assert_eq!(disk.rest(&open), kept);
            assert_eq!(disk.get(0, sector as usize), before.0, "sector 0");
            // Both copies hold the others' entries as they were.
            let gone: Vec<usize> = replaced.iter().map(|&part| part + 1).collect();
            for (copy, at) in [("primary", 2 * u64::from(sector)), ("backup", DISK - u64::from(sector) - 16384)] {
                for slot in (1..=PARTS.len()).filter(|slot| !gone.contains(slot)) {
                    let at = at + (slot as u64 - 1) * 128;
                    let mut was = [0; 128];
                    before.1.load(at, &mut was);
                    assert_eq!(disk.get(at, 128), was, "{copy} entry {slot}");
                }
            }
            let after = hadris_part::sync::read(&mut disk.whole()).unwrap();
            let PartitionTable::Gpt(gpt) = after.table() else { panic!("not a GPT") };
            assert_eq!((gpt.damaged_copy(), gpt.partitions().count()), (None, PARTS.len() - gone.len() + 2));

            if flags == 0 {
                assert_eq!(mounted(&srv), [""; 0]);
                assert_eq!(call(&mut srv, fs::FS_MEDIA_BRAND, fs::FS_OP_MEDIA_MOUNT, SATA, 0, VOID_CAP), Ok((SATA, 0)));
                assert_eq!(save(&mut srv, &root, "late"), Err(fs::FS_E_READ_ONLY), "protected again");
            }
            let mut buf = [0; 16];
            let file = srv.vfs.open(USER, &alloc::format!("{root}/kernel")).unwrap().0;
            assert_eq!(srv.vfs.read(USER, file, 0, &mut buf), Ok(10));
            assert_eq!(&buf[..10], b"new system");
            // And it can be found and replaced by the next one.
            let rows = disks(&mut srv);
            let ours: Vec<_> = rows.iter().filter(|r| r.guid == [0x60; 16] || r.guid == [0x61; 16]).map(|r| (r.content, text(&r.name))).collect();
            assert_eq!(ours, [(fs::FS_FORMAT_FAT, "Nomad boot".into()), (fs::FS_FORMAT_HLFS, "Nomad".into())]);
        }
    }
}

/// Whatever is not as it was listed, or not a place at all, is refused before
/// the first write.
#[test]
fn a_place_that_does_not_hold_is_refused_before_the_first_write() {
    let whole = |disk: [u8; 16]| InstallFrame { disk, new_disk: [0x70; 16], ..place(0..DISK, &[], 0x60) };
    let cases: Vec<(&str, u64, InstallFrame, u64)> = vec![
        ("a partition nobody named", 0, place(GAP.start..1500 * MIB, &[], 0x60), fs::FS_E_NOT_FOUND),
        ("one named, one not", 0, place(GAP.start..1600 * MIB, &[2], 0x60), fs::FS_E_NOT_FOUND),
        ("a partition that sticks out", 0, place(GAP.start..1400 * MIB, &[2], 0x60), fs::FS_E_BAD_PATH),
        ("another disk", 0, InstallFrame { disk: [9; 16], ..place(GAP, &[], 0x60) }, fs::FS_E_NOT_FOUND),
        ("named twice", 0, place(GAP.start..1500 * MIB, &[2, 2], 0x60), fs::FS_E_NOT_FOUND),
        ("moved since", 0, {
            let mut frame = place(GAP.start..1500 * MIB, &[2], 0x60);
            frame.replaced[0].start += MIB;
            frame
        }, fs::FS_E_NOT_FOUND),
        ("over the first table", 0, place(0..1200 * MIB, &[0, 1], 0x60), fs::FS_E_NOT_FOUND),
        ("over the second table", 0, place(1700 * MIB..DISK, &[], 0x60), fs::FS_E_NOT_FOUND),
        ("past the end", 0, place(1700 * MIB..DISK + MIB, &[], 0x60), fs::FS_E_NOT_FOUND),
        ("around the world", 0, InstallFrame { start: 700 * MIB, bytes: u64::MAX - 511, ..place(GAP, &[], 0x60) }, fs::FS_E_NOT_FOUND),
        ("half a sector", 0, InstallFrame { start: GAP.start + 100, ..place(GAP, &[], 0x60) }, fs::FS_E_BAD_PATH),
        ("too small", 0, place(101 * MIB..117 * MIB, &[], 0x60), fs::FS_E_NOSPC),
        ("no room left for the root", 0, InstallFrame { boot_bytes: 400 * MIB, ..place(GAP, &[], 0x60) }, fs::FS_E_NOSPC),
        ("no boot partition", 0, InstallFrame { boot_bytes: 0, ..place(GAP, &[], 0x60) }, fs::FS_E_NOSPC),
        ("an endless boot partition", 0, InstallFrame { boot_bytes: u64::MAX, ..place(GAP, &[], 0x60) }, fs::FS_E_NOSPC),
        ("no GUID", 0, InstallFrame { root_guid: [0; 16], ..place(GAP, &[], 0x60) }, fs::FS_E_BAD_PATH),
        ("one GUID for both", 0, InstallFrame { root_guid: [0x60; 16], ..place(GAP, &[], 0x60) }, fs::FS_E_BAD_PATH),
        ("somebody's GUID", 0, InstallFrame { root_guid: [3; 16], ..place(GAP, &[], 0x60) }, fs::FS_E_EXISTS),
        ("a flag nobody knows", 2, place(GAP, &[], 0x60), fs::FS_E_BAD_PATH),
        ("whole, of another size", 1, InstallFrame { bytes: DISK - MIB, ..whole(DISK_GUID) }, fs::FS_E_NOT_FOUND),
        ("whole, another disk", 1, whole([0; 16]), fs::FS_E_NOT_FOUND),
        ("whole, without a GUID", 1, InstallFrame { new_disk: [0; 16], ..whole(DISK_GUID) }, fs::FS_E_BAD_PATH),
    ];
    for flags in [0, fs::FS_MEDIA_WHOLE] {
        let disk = theirs(512);
        let mut srv = world(&disk, flags);
        let before = disk.0.lock().unwrap().writes;
        for (what, how, frame, status) in &cases {
            assert_eq!(install(&mut srv, INSTALLER, *how, frame), Err(*status), "{what}");
        }
        assert_eq!(disk.0.lock().unwrap().writes, before);
        assert!(install(&mut srv, INSTALLER, 0, &place(GAP, &[], 0x60)).is_ok(), "and the good one holds");
    }
}

/// Only a sound GPT can be shared: other disks are taken whole or not at all.
#[test]
fn a_disk_that_does_not_divide_is_taken_whole() {
    let hybrid = {
        let disk = theirs(512);
        let mut mirror = HybridMbr::new();
        mirror.add_mirrored(2, hadris_part::MbrType::new(0x83), hadris_part::PartitionFlags::empty()).unwrap();
        let table = Hybrid::new(table(512), &mirror).unwrap();
        hadris_part::sync::write(&mut disk.whole(), &Table::new(table)).unwrap();
        (disk, DISK_GUID)
    };
    let damaged = {
        let disk = theirs(512);
        disk.put(DISK - 512, &[0; 512]);
        (disk, DISK_GUID)
    };
    let mbr = {
        let disk = Sata::new(512);
        let layout = hadris_part::DiskLayout::mbr()
            .partition(hadris_part::PartitionSpec::new(hadris_part::MbrType::new(7), hadris_part::Size::MiB(500)));
        hadris_part::sync::create(&mut disk.whole(), &layout).unwrap();
        (disk, [0; 16])
    };
    let blank = (Sata::new(4096), [0; 16]);
    for (what, (disk, guid)) in [("hybrid", hybrid), ("damaged", damaged), ("mbr", mbr), ("blank", blank)] {
        let mut srv = world(&disk, 0);
        let rows = disks(&mut srv);
        assert_eq!((rows[0].guid, u64::from(rows[0].flags) & fs::FS_DISK_DIVIDES), (guid, 0), "{what}");
        assert!(rows.iter().all(|r| u64::from(r.kind) != fs::FS_DISK_FREE), "{what}");
        let beside = InstallFrame { disk: guid, ..place(GAP, &[], 0x60) };
        assert_eq!(install(&mut srv, INSTALLER, 0, &beside), Err(fs::FS_E_UNSUPPORTED), "{what}");

        let whole = InstallFrame { disk: guid, new_disk: [0x70; 16], ..place(0..DISK, &[], 0x60) };
        assert_eq!(install(&mut srv, INSTALLER, fs::FS_INSTALL_WHOLE, &whole), Ok((1, 2)), "{what}");
        assert_eq!(mounted(&srv), ["sata.1", "sata.2"], "{what}");
        save(&mut srv, "/sata.2", "kernel").unwrap();
        installed(&mut srv, INSTALLER).unwrap();
        let rows = disks(&mut srv);
        let seen: Vec<_> = rows.iter().map(|r| (r.guid[0], r.start / MIB, r.bytes / MIB)).collect();
        assert_eq!(seen, [(0x70, 0, 2048), (0x60, 1, 64), (0x61, 65, 1982)], "{what}");
    }
}

/// The disk the system runs from is no place for another, by whatever way it
/// is known.
#[test]
fn the_running_systems_disk_is_not_for_sale() {
    let refused = |srv: &mut Srv, what: &str| {
        let flags = u64::from(disks(srv)[0].flags);
        assert_ne!(flags & (fs::FS_DISK_IN_USE | fs::FS_DISK_READ_ONLY), 0, "{what}");
        assert_eq!(install(srv, INSTALLER, 0, &place(GAP, &[], 0x40)), Err(fs::FS_E_READ_ONLY), "{what}");
        let whole = InstallFrame { new_disk: [0x70; 16], ..place(0..DISK, &[], 0x40) };
        assert_eq!(install(srv, INSTALLER, fs::FS_INSTALL_WHOLE, &whole), Err(fs::FS_E_READ_ONLY), "{what}");
    };
    // Installed there once, and started from it now.
    let disk = theirs(512);
    let mut srv = world(&disk, 0);
    install(&mut srv, INSTALLER, 0, &place(GAP, &[], 0x60)).unwrap();
    installed(&mut srv, INSTALLER).unwrap();
    let mut vfs = Vfs::new(vec![Box::new(RamFs::new())]);
    vfs.set_root_volume([0x61; 16]);
    let mut srv = FsServer::new(vfs, FakeKernel::new(), Policy::DEMO);
    arrive(&mut srv, SATA, "sata", &disk, 0, false);
    assert!(srv.vfs.root_backend().is_some());
    disk.0.lock().unwrap().open = vec![0..0];
    refused(&mut srv, "the root volume is there");

    let mut srv = world(&disk, 0);
    srv.media.set_started_from(DISK_GUID);
    refused(&mut srv, "the loader came from it");

    let mut srv = world(&Sata::new(512), 0);
    srv.media.remove(&mut srv.vfs, SATA).unwrap();
    arrive(&mut srv, SATA, "sata", &disk, 0, true);
    refused(&mut srv, "the device takes no writes");
}

/// An installer that ended without a word does not hold the disk; one whose
/// files are open does.
#[test]
fn the_next_installer_takes_over() {
    let disk = theirs(512);
    let mut srv = world(&disk, 0);
    let (_, root) = install(&mut srv, INSTALLER, 0, &place(GAP, &[], 0x60)).unwrap();
    let held = srv.vfs.open(USER, &alloc::format!("/sata.{root}")).unwrap().0;
    let again = |new| {
        let mut frame = place(GAP, &[], new);
        frame.count = 2;
        frame.replaced[0] = ReplacedPart { guid: [0x60; 16], start: GAP.start, bytes: 64 * MIB };
        frame.replaced[1] = ReplacedPart { guid: [0x61; 16], start: GAP.start + 64 * MIB, bytes: 436 * MIB };
        frame
    };
    assert_eq!(install(&mut srv, INSTALLER + 5, 0, &again(0x40)), Err(fs::FS_E_BUSY));
    save(&mut srv, &alloc::format!("/sata.{root}"), "still-mine").unwrap();
    srv.vfs.close(USER, held).unwrap();
    let (_, root) = install(&mut srv, INSTALLER + 5, 0, &again(0x40)).unwrap();
    assert_eq!(installed(&mut srv, INSTALLER), Err(fs::FS_E_PERM));
    assert!(srv.vfs.open(USER, &alloc::format!("/sata.{root}/still-mine")).is_err(), "a new volume");
    installed(&mut srv, INSTALLER + 5).unwrap();
    assert_eq!(disks(&mut srv).iter().filter(|r| u64::from(r.kind) == fs::FS_DISK_PART).count(), PARTS.len() + 2);
}

/// A window closed in the middle of a copy: the next installation waits for
/// the piece on the worker, and nothing of it lands in the new volume.
#[test]
fn a_copy_left_behind_ends_before_the_disk_changes_hands() {
    let disk = theirs(512);
    let mut srv = world(&disk, 0);
    let lanes = crate::lanes::QueueLanes::default();
    srv.set_lanes(lanes.boxed());
    let (_, root) = install(&mut srv, INSTALLER, 0, &place(GAP, &[], 0x60)).unwrap();
    let dir = srv.vfs.open(USER, "/").unwrap().0;
    let from = srv.vfs.create(USER, dir, "system", Kind::File.as_byte().into(), 1).unwrap().0;
    srv.vfs.write(USER, from, 0, &[0x5a; 300_000], 1).unwrap();
    let dir = srv.vfs.open(USER, &alloc::format!("/sata.{root}")).unwrap().0;
    let to = srv.vfs.create(USER, dir, "system", Kind::File.as_byte().into(), 1).unwrap().0;
    let copy = [fs::FS_OP_COPY, 1, fs::copy_arg(from, to).unwrap(), 0];
    let token = nomad::server::ReplyToken::for_test(USER, 1);
    let reply = nomad::server::Handler::request_token(&mut srv, token, USER, copy, [VOID_CAP; 4]);
    assert!(matches!(reply, nomad::server::Reply::Deferred));
    nomad::server::Handler::disconnected(&mut srv, USER);
    assert_eq!((lanes.queued(), srv.pending_jobs()), (1, 1), "the copy is under way");

    let mut frame = place(GAP, &[], 0x40);
    frame.count = 2;
    frame.replaced[0] = ReplacedPart { guid: [0x60; 16], start: GAP.start, bytes: 64 * MIB };
    frame.replaced[1] = ReplacedPart { guid: [0x61; 16], start: GAP.start + 64 * MIB, bytes: 436 * MIB };
    let (_, root) = install(&mut srv, INSTALLER + 5, 0, &frame).unwrap();
    assert_eq!((lanes.queued(), srv.pending_jobs()), (0, 0));
    let writes = disk.0.lock().unwrap().writes;
    lanes.run_all();
    assert_eq!(disk.0.lock().unwrap().writes, writes);
    srv.vfs.register_session(USER, "u", R_ALL);
    save(&mut srv, &alloc::format!("/sata.{root}"), "whole").unwrap();
    installed(&mut srv, INSTALLER + 5).unwrap();
}

/// A table that cannot be read is not an empty disk.
#[test]
fn a_disk_that_cannot_be_read_is_not_offered() {
    let whole = || InstallFrame { disk: [0; 16], new_disk: [0x77; 16], ..place(0..DISK, &[], 0x60) };
    let fail = |disk: &Sata, bad: Range<u64>, times| disk.0.lock().unwrap().bad = Some((bad, times));
    let flags = |srv: &mut Srv| {
        let rows = disks(srv);
        (u64::from(rows[0].flags) & (fs::FS_DISK_UNREAD | fs::FS_DISK_READ_ONLY | fs::FS_DISK_TABLE | fs::FS_DISK_DIVIDES), rows.len())
    };
    let unread = fs::FS_DISK_UNREAD | fs::FS_DISK_READ_ONLY;
    let good = fs::FS_DISK_TABLE | fs::FS_DISK_DIVIDES;
    // Sector 0, once: both the run and the sector alone.
    let disk = theirs(512);
    let mut srv = world(&disk, 0);
    fail(&disk, 0..512, 2);
    assert_eq!(flags(&mut srv), (unread, 1));
    assert_eq!(flags(&mut srv).0, good, "asked again");
    // The same at the installation: nothing is written.
    let writes = disk.0.lock().unwrap().writes;
    fail(&disk, 0..512, 2);
    assert_eq!(install(&mut srv, INSTALLER, fs::FS_INSTALL_WHOLE, &whole()), Err(fs::FS_E_READ_ONLY));
    // One copy of the GPT is not enough to change the table by.
    fail(&disk, 512..1024, 2);
    assert_eq!(install(&mut srv, INSTALLER, 0, &place(GAP, &[], 0x60)), Err(fs::FS_E_READ_ONLY));
    assert_eq!(disk.0.lock().unwrap().writes, writes);

    // A sector beside the table is nobody's concern.
    let mut srv = world(&disk, 0);
    fail(&disk, 20 * 1024..20 * 1024 + 512, usize::MAX);
    assert_eq!(flags(&mut srv).0, good);
    // One that stays bad is not asked for ever.
    let mut srv = world(&disk, 0);
    fail(&disk, 0..512, usize::MAX);
    for _ in 0..3 {
        assert_eq!(flags(&mut srv).0, unread);
    }
    disk.0.lock().unwrap().trips = 0;
    assert_eq!(flags(&mut srv).0, unread);
    assert_eq!(disk.0.lock().unwrap().trips, 0);
}

/// Whenever the power goes, the others' partitions are still in the table.
#[test]
fn a_power_cut_leaves_one_sound_copy_of_the_table() {
    let mut cut = 0;
    loop {
        let disk = theirs(512);
        let mut srv = world(&disk, 0);
        let writes = {
            let mut model = disk.0.lock().unwrap();
            model.power = Some(model.writes + cut);
            model.writes
        };
        let result = install(&mut srv, INSTALLER, 0, &place(GAP, &[], 0x60));
        disk.0.lock().unwrap().power = None;
        let table = hadris_part::sync::read(&mut disk.whole()).unwrap();
        let guids: Vec<u8> = table.partitions().map(|p| p.unique_guid().unwrap().to_bytes()[0]).collect();
        assert_eq!(guids[..5], [1, 2, 3, 4, 5], "after {cut} writes");
        assert!(matches!(guids[5..], [] | [0x60, 0x61]), "after {cut} writes: {guids:?}");
        if result.is_ok() {
            break;
        }
        assert_eq!(disk.0.lock().unwrap().writes, writes + cut);
        assert_eq!(mounted(&srv), [""; 0], "after {cut} writes");
        // Sparse beyond the table: formatting takes many more.
        cut += if guids.len() == 7 { 97 } else { 1 };
    }
    assert!(cut > 60);
}

#[test]
fn only_an_installers_badge_reaches_the_plane() {
    let disk = theirs(512);
    let mut srv = world(&disk, fs::FS_MEDIA_WHOLE);
    for badge in [USER, fs::FS_MEDIA_BRAND, fs::FS_MEDIA_USER_TAG << 48 | 9, 0] {
        for op in [fs::FS_OP_DISKS, fs::FS_OP_INSTALL, fs::FS_OP_INSTALLED] {
            let frame = srv.kernel.frame(&[]);
            assert_eq!(call(&mut srv, badge, op, SATA, 0, frame), Err(fs::FS_E_PERM), "badge {badge:#x} op {op}");
        }
    }
    // Nor is it more than that.
    let frame = srv.kernel.frame(&[]);
    for op in [fs::FS_OP_MEDIA_LIST, fs::FS_OP_FORMAT, fs::FS_OP_PARTITION, fs::FS_OP_MEDIA_EJECT, fs::FS_OP_SESSION_USER] {
        assert_eq!(call(&mut srv, INSTALLER, op, SATA, 0, frame), Err(fs::FS_E_PERM), "op {op}");
    }
    assert!(!srv.vfs.has_session(INSTALLER));
}
