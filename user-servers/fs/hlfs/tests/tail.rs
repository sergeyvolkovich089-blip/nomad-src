//! Хвосты дописывания (спецификация 0.3, §4.8, НФТ-12): запись в конец
//! копится в памяти и уходит на диск целыми группами кластеров.

use hlfs::block::{BlockDevice, MemDevice};
use hlfs::err::{HlfsError, HlfsResult};
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

/// Считает записанные блоки (усиление записи).
struct Counting {
    inner: MemDevice,
    writes: u64,
}

impl BlockDevice for Counting {
    fn nblocks(&self) -> u64 {
        self.inner.nblocks()
    }
    fn read_block(&mut self, lba: u64, buf: &mut [u8; 4096]) -> HlfsResult<()> {
        self.inner.read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 4096], fua: bool) -> HlfsResult<()> {
        self.writes += 1;
        self.inner.write_block(lba, buf, fua)
    }
    fn flush(&mut self) -> HlfsResult<()> {
        self.inner.flush()
    }
}

fn volume(blocks: u64) -> Volume<Counting> {
    let mut dev = MemDevice::new(blocks);
    mkfs(&mut dev, &MkfsOpts { vol_blocks: blocks, journal_len_blocks: 0, ag_size_blocks: 0, cluster_cap: 0, uuid: [7; 16], time_ns: 1, embed: vec![] }).unwrap();
    Volume::mount(Counting { inner: dev, writes: 0 }).unwrap()
}

fn byte(i: u64) -> u8 {
    (i.wrapping_mul(2654435761) >> 13) as u8
}

fn pattern(off: u64, len: usize) -> Vec<u8> {
    (0..len as u64).map(|i| byte(off + i)).collect()
}

/// The bug the tail fixes: 64 KiB appends made one extent per 256 KiB
/// cluster and failed at ~40 MiB ("слишком фрагментирован").
#[test]
fn a_file_appended_in_small_steps_grows_past_the_extent_limit() {
    let mut v = volume(32768); // 128 MiB
    let oid = v.create("/f", &[]).unwrap();
    let step = 64 * 1024;
    let total = 64u64 << 20;
    let mut off = 0;
    while off < total {
        v.write(oid, off, &pattern(off, step)).unwrap();
        off += step as u64;
    }
    assert_eq!(v.stat(oid).unwrap().size, total);
    let dev = v.into_device();
    let mut v = Volume::mount(dev).unwrap();
    let extents = v.extents_of(oid).unwrap().len();
    // 64 MiB in groups of 14 clusters (3.5 MiB): 19 extents, not 256.
    assert!(extents <= 20, "{extents} extents");
    for at in [0u64, 4095, 3 << 20, total - 100] {
        assert_eq!(v.read_to_vec(oid, at, 100).unwrap(), pattern(at, 100), "at {at}");
    }
    let dev = v.into_device();
    assert!(fsck_level2(dev.inner).healthy());
}

#[test]
fn appends_write_each_block_about_once() {
    let mut v = volume(16384);
    let oid = v.create("/f", &[]).unwrap();
    let before = v.dev.writes;
    let total = 16u64 << 20;
    let mut off = 0;
    while off < total {
        v.write(oid, off, &pattern(off, 4096)).unwrap();
        off += 4096;
    }
    v.commit().unwrap();
    let written = v.dev.writes - before;
    let data_blocks = total / 4096;
    // Data once, plus group headers and a handful of transactions; before
    // the tail every 4 KiB append was a transaction that rewrote the
    // last cluster and the object table (~100x the data).
    assert!(written < data_blocks * 2, "{written} blocks written for {data_blocks} data blocks");
}

#[test]
fn the_tail_is_visible_to_stat_and_read_before_it_reaches_the_disk() {
    let mut v = volume(8192);
    let oid = v.create("/f", &[]).unwrap();
    v.write(oid, 0, &pattern(0, 300_000)).unwrap();
    v.write(oid, 300_000, &pattern(300_000, 5000)).unwrap();
    let st = v.stat(oid).unwrap();
    assert_eq!(st.size, 305_000);
    assert_eq!(st.pending, 2, "each append is a visible change");
    // A read straddling the disk part and the tail.
    v.settle(oid).unwrap();
    v.write(oid, 305_000, &pattern(305_000, 1000)).unwrap();
    assert_eq!(v.read_to_vec(oid, 304_000, 2000).unwrap(), pattern(304_000, 2000));
    assert!(v.read_to_vec(oid, 305_500, 1000).is_err(), "past the end is Range");
}

#[test]
fn an_overwrite_settles_the_tail_first() {
    let mut v = volume(8192);
    let oid = v.create("/f", &[]).unwrap();
    v.write(oid, 0, &pattern(0, 100_000)).unwrap();
    v.write(oid, 10, b"XYZ").unwrap();
    let mut want = pattern(0, 100_000);
    want[10..13].copy_from_slice(b"XYZ");
    assert_eq!(v.read_to_vec(oid, 0, 100_000).unwrap(), want);
    assert_eq!(v.stat(oid).unwrap().pending, 0, "no tail left");
    // A write past the end (a hole) is not an append either.
    v.write(oid, 200_000, b"end").unwrap();
    assert_eq!(v.stat(oid).unwrap().size, 200_003);
    assert!(v.read_to_vec(oid, 150_000, 100).unwrap().iter().all(|&b| b == 0));
}

#[test]
fn remove_drops_the_tail_and_a_batch_group_settles_it_first() {
    let mut v = volume(8192);
    let a = v.create("/a", &[]).unwrap();
    v.write(a, 0, &pattern(0, 50_000)).unwrap();
    v.remove("/a").unwrap();
    assert_eq!(v.read_to_vec(a, 0, 1).is_err(), true, "gone with its tail");

    let b = v.create("/b", &[]).unwrap();
    v.write(b, 0, &pattern(0, 50_000)).unwrap();
    v.group_begin().unwrap();
    v.write(b, 50_000, &pattern(50_000, 10)).unwrap();
    v.group_abort();
    // The aborted group took only its own write; the tail before it is on disk.
    let dev = v.into_device();
    let mut v = Volume::mount(dev).unwrap();
    assert_eq!(v.stat(b).unwrap().size, 50_000);
    assert_eq!(v.read_to_vec(b, 0, 50_000).unwrap(), pattern(0, 50_000));
}

#[test]
fn many_open_tails_stay_within_the_budget() {
    let mut v = volume(32768);
    let oids: Vec<u64> = (0..12).map(|i| v.create(&format!("/f{i}"), &[]).unwrap()).collect();
    // 12 files x 2 MiB, interleaved: more than the 16 MiB budget.
    let step = 64 * 1024;
    for k in 0..32u64 {
        for &oid in &oids {
            v.write(oid, k * step as u64, &pattern(oid * 1000 + k * step as u64, step)).unwrap();
        }
    }
    let dev = v.into_device();
    let mut v = Volume::mount(dev).unwrap();
    for &oid in &oids {
        assert_eq!(v.stat(oid).unwrap().size, 32 * step as u64);
        let at = 31 * step as u64 + 7;
        assert_eq!(v.read_to_vec(oid, at, 64).unwrap(), pattern(oid * 1000 + at, 64));
    }
}

/// Что владелец тома видит о несброшенных правках: число меняется с каждой,
/// барьер их снимает, внутри группы спрашивать рано.
#[test]
fn the_owner_sees_what_is_not_on_the_medium() {
    let mut v = volume(4096);
    assert_eq!(v.unsynced(), None);
    let oid = v.create("/f", b"").unwrap();
    let created = v.unsynced().expect("создание");
    v.sync().unwrap();
    assert_eq!(v.unsynced(), None);
    v.write(oid, 0, b"tail").unwrap();
    let tail = v.unsynced().expect("хвост");
    v.write(oid, 4, b"tail").unwrap();
    assert!(created < tail && v.unsynced() > Some(tail));
    v.group_begin().unwrap();
    v.create("/g", b"").unwrap();
    assert_eq!(v.unsynced(), None);
    v.group_commit().unwrap();
    assert!(v.unsynced().is_some());
    v.commit().unwrap();
    assert_eq!(v.unsynced(), None);
}

/// Хвост, которому не нашлось места, не пропадает: байты приняты.
#[test]
fn a_tail_without_room_stays_in_memory() {
    let mut v = volume(1536);
    let oid = v.create("/log", b"").unwrap();
    v.write(oid, 0, &pattern(0, 60_000)).unwrap();
    // Место кончилось уже после того, как их приняли.
    let mut fillers = Vec::new();
    for size in [400_000, 40_000, 4000, 0] {
        for i in 0.. {
            let name = format!("/fill-{size}-{i}");
            match v.create(&name, &vec![1; size]) {
                Ok(_) => fillers.push(name),
                Err(HlfsError::NoSpace) => break,
                Err(e) => panic!("{name}: {e}"),
            }
        }
    }
    assert!(matches!(v.settle(oid), Err(HlfsError::NoSpace)));
    assert!(matches!(v.sync(), Err(HlfsError::NoSpace)));
    assert_eq!(v.read_to_vec(oid, 0, 60_000).unwrap(), pattern(0, 60_000));
    for name in &fillers[..3] {
        v.remove(name).unwrap();
    }
    v.sync().unwrap();
    let mut v = Volume::mount(v.into_device()).unwrap();
    assert_eq!(v.read_to_vec(oid, 0, 60_000).unwrap(), pattern(0, 60_000));
    assert!(fsck_level2(v.into_device().inner).healthy());
}
