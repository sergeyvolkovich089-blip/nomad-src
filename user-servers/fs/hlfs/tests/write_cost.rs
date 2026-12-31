//! What a workload costs the medium (НФТ-7, НФТ-9): blocks written, by
//! destination, and barriers. The calls are the ones srv-fs makes: a file's
//! last close is `settle`, FSYNC is `sync`.
//!
//! The table: `cargo test --release -p hlfs --test write_cost -- --nocapture`.

use hlfs::block::{BlockDevice, MemDevice};
use hlfs::consts::*;
use hlfs::err::HlfsResult;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

#[derive(Clone, Copy, Default, Debug)]
struct Cost {
    /// Device round trips: one per write call.
    calls: u64,
    ring: u64,
    home: u64,
    data: u64,
    flushes: u64,
    fua: u64,
    /// Read requests, and blocks in them.
    asked: u64,
    read: u64,
}

impl Cost {
    fn blocks(&self) -> u64 {
        self.ring + self.home + self.data
    }
}

struct Meter {
    inner: MemDevice,
    journal: core::ops::Range<u64>,
    cost: Cost,
}

impl BlockDevice for Meter {
    fn nblocks(&self) -> u64 {
        self.inner.nblocks()
    }
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        self.cost.asked += 1;
        self.cost.read += 1;
        self.inner.read_block(lba, buf)
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> HlfsResult<()> {
        self.cost.asked += 1;
        self.cost.read += (buf.len() / BLK) as u64;
        self.inner.read_blocks(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; BLK], fua: bool) -> HlfsResult<()> {
        let magic = u32::from_le_bytes(buf[..4].try_into().unwrap());
        let meta = [MAGIC_HLFS, MAGIC_HLH1, MAGIC_HLP1, MAGIC_HLD1, MAGIC_HLT1, MAGIC_HLA1, MAGIC_HLAL, MAGIC_HLAS, MAGIC_HLAC, MAGIC_HLX1, MAGIC_HLK1];
        if self.journal.contains(&lba) {
            self.cost.ring += 1;
        } else if meta.contains(&magic) {
            self.cost.home += 1;
        } else {
            self.cost.data += 1;
        }
        self.cost.fua += u64::from(fua);
        self.cost.calls += 1;
        self.inner.write_block(lba, buf, fua)
    }
    fn max_transfer_blocks(&self) -> usize {
        32
    }
    fn flush(&mut self) -> HlfsResult<()> {
        self.cost.flushes += 1;
        self.inner.flush()
    }
}

const BLOCKS: u64 = 1 << 18; // 1 GiB

struct Bench {
    vol: Volume<Meter>,
    clock: u64,
}

impl Bench {
    fn new() -> Self {
        Self::of(BLOCKS)
    }

    fn of(blocks: u64) -> Self {
        let mut dev = MemDevice::new(blocks);
        let opts = MkfsOpts { vol_blocks: blocks, journal_len_blocks: 0, ag_size_blocks: 0, cluster_cap: 0, uuid: [7; 16], time_ns: 1, embed: vec![] };
        mkfs(&mut dev, &opts).unwrap();
        let vol = Volume::mount(Meter { inner: dev, journal: 0..0, cost: Cost::default() }).unwrap();
        let mut b = Self { vol, clock: 1_000_000_000 };
        b.vol.dev.journal = b.vol.sb.journal_off..b.vol.sb.journal_off + b.vol.sb.journal_len;
        b
    }

    /// 1 ms per operation: the 5 s deadlines act as they would at 1000 ops/s.
    fn tick(&mut self) {
        self.clock += 1_000_000;
        self.vol.set_time(self.clock);
    }

    fn close(&mut self, oid: u64) {
        self.vol.release(oid);
    }

    fn file(&mut self, name: &str, bytes: &[u8]) -> u64 {
        self.tick();
        let oid = self.vol.create_in(OID_ROOT, name.as_bytes(), KIND_FILE, &[]).unwrap();
        if !bytes.is_empty() {
            self.vol.write(oid, 0, bytes).unwrap();
        }
        self.close(oid);
        oid
    }

    fn measure(&mut self, ops: u64, f: impl FnOnce(&mut Self)) -> (Cost, u64, std::time::Duration) {
        self.vol.commit().unwrap();
        self.vol.dev.cost = Cost::default();
        let at = std::time::Instant::now();
        f(self);
        self.vol.commit().unwrap();
        (self.vol.dev.cost, ops, at.elapsed())
    }
}

/// Prints a row and holds it to a limit: blocks and barriers per operation.
/// The limits are for any number of files: what an operation costs must not
/// grow with the volume.
fn row(name: &str, (c, ops, t): (Cost, u64, std::time::Duration), blocks: f64, barriers: f64) {
    let per = |v: u64| v as f64 / ops as f64;
    println!(
        "{name:<36} {:>9.2} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>9.1}",
        per(c.blocks()), per(c.ring), per(c.home), per(c.data), per(c.calls), per(c.flushes + c.fua), t.as_micros() as f64 / ops as f64
    );
    assert!(per(c.blocks()) <= blocks, "{name}: {} blocks, limit {blocks}", per(c.blocks()));
    let waits = per(c.flushes + c.fua);
    assert!(waits <= barriers, "{name}: {waits} barriers, limit {barriers}");
}

#[test]
fn an_operation_costs_what_it_changes() {
    println!("{:<36} {:>9} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9}", "per operation", "blocks", "ring", "home", "data", "calls", "barrier", "us");
    for objects in [10u32, 1000, 5000] {
        println!("-- {objects} files on the volume");
        let mut b = Bench::new();
        // Several directories, as a real tree has.
        let mut dirs = Vec::new();
        for d in 0..objects.div_ceil(100) {
            b.tick();
            dirs.push(b.vol.create_in(OID_ROOT, format!("d{d}").as_bytes(), KIND_DIR, &[]).unwrap());
        }
        b.vol.group_begin().unwrap();
        for i in 0..objects {
            b.vol.create_in(dirs[i as usize / 100], format!("f{i}").as_bytes(), KIND_FILE, b"seed text").unwrap();
            if i % 5 == 4 {
                b.vol.group_commit().unwrap();
                b.vol.commit().unwrap();
                b.vol.group_begin().unwrap();
            }
        }
        b.vol.group_commit().unwrap();
        b.vol.commit().unwrap();

        let n = 200u64;
        let r = b.measure(n, |b| for i in 0..n { b.file(&format!("e{i}"), &[]); });
        row("create an empty file, close", r, 3.0, 0.1);
        let r = b.measure(n, |b| for i in 0..n { b.file(&format!("s{i}"), &[b'a' + (i % 26) as u8; 2000]); });
        row("create a 2000-byte file, close", r, 3.0, 0.1);
        let r = b.measure(n, |b| for i in 0..n { b.file(&format!("m{i}"), &vec![i as u8; 16 << 10]); });
        row("create a 16 KiB file, close", r, 8.0, 0.1);

        let cfg = b.file("cfg", &[1; 1500]);
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            b.vol.write(cfg, 0, &[i as u8; 1500]).unwrap();
            b.vol.sync().unwrap();
        });
        // One ring block and one barrier; the page goes home once.
        row("rewrite 1500 bytes, fsync", r, 1.7, 1.1);
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            b.vol.write(cfg, 0, &[i as u8; 1500]).unwrap();
        });
        row("rewrite 1500 bytes, no fsync", r, 0.6, 0.1);
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            b.vol.write(cfg, 0, &[i as u8; 1500]).unwrap();
            b.vol.sync().unwrap();
            b.close(cfg);
        });
        row("rewrite 1500 bytes, fsync, close", r, 1.7, 1.1);
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            let oid = b.vol.create_in(OID_ROOT, format!("n{i}").as_bytes(), KIND_FILE, &[]).unwrap();
            b.vol.write(oid, 0, &[i as u8; 6000]).unwrap();
            b.vol.sync().unwrap();
            b.close(oid);
        });
        row("a new 6000-byte file, fsync, close", r, 10.0, 1.1);
        // An editor: the new text beside the old one, then over it.
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            let oid = b.vol.create_in(OID_ROOT, b"cfg.new", KIND_FILE, &[]).unwrap();
            b.vol.write(oid, 0, &[i as u8; 6000]).unwrap();
            b.vol.sync().unwrap();
            b.close(oid);
            b.vol.rename_in(OID_ROOT, b"cfg.new", OID_ROOT, b"cfg").unwrap();
        });
        // The old text never went home.
        row("the same, renamed over the old one", r, 7.0, 1.1);

        let big = b.file("big", &vec![5u8; 32 << 20]);
        let mut x = 88172645463325252u64;
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            b.vol.write(big, x % (8 << 10) * 4096, &[i as u8; 4096]).unwrap();
        });
        // The page, its group's header, and a share of the map.
        row("4 KiB at random in a 32 MiB file", r, 4.0, 0.1);
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            b.vol.write(big, x % (8 << 10) * 4096, &[i as u8; 4096]).unwrap();
            b.vol.sync().unwrap();
        });
        row("4 KiB at random, fsync", r, 4.0, 1.1);

        // The same with the states before them kept.
        let doc = b.file("doc", &[1; 6000]);
        let save = |b: &mut Bench| for i in 0..n {
            b.tick();
            b.vol.truncate(doc, 0).unwrap();
            b.vol.write(doc, 0, &[i as u8; 6000]).unwrap();
            b.close(doc);
        };
        let r = b.measure(n, save);
        row("save 6000 bytes in place", r, 3.7, 0.1);
        b.vol.set_history(doc, Some(true)).unwrap();
        // The old head stays where it is, and the new one is a block more.
        let r = b.measure(n, save);
        row("the same, each a version", r, 5.7, 0.1);
        let held = b.vol.versions(doc).unwrap().len() as u64;
        assert_eq!(held, n);
        let r = b.measure(n, |b| (1..=n as u32).for_each(|no| b.vol.drop_version(doc, no).unwrap()));
        row("drop such a version", r, 0.5, 0.1);
        b.vol.set_history(big, Some(true)).unwrap();
        b.close(big);
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            b.vol.write(big, x % (8 << 10) * 4096, &[i as u8; 4096]).unwrap();
        });
        row("4 KiB at random after a version", r, 4.0, 0.1);
        b.vol.set_history(big, Some(false)).unwrap();

        let log = b.file("log", &[]);
        let r = b.measure(1024, |b| for i in 0..1024u64 {
            b.tick();
            b.vol.write(log, i * 4096, &[i as u8; 4096]).unwrap();
        });
        row("append 4 KiB (1024 times)", r, 1.2, 0.1);
        let logs = b.file("logs", &[]);
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            b.vol.write(logs, i * 100, &[b'x'; 100]).unwrap();
            b.vol.sync().unwrap();
        });
        row("append 100 bytes, fsync", r, 1.8, 1.1);

        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            b.vol.rename_in(OID_ROOT, format!("e{i}").as_bytes(), OID_ROOT, format!("r{i}").as_bytes()).unwrap();
        });
        row("rename", r, 3.0, 0.1);
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            b.vol.remove_in(OID_ROOT, format!("m{i}").as_bytes()).unwrap();
        });
        row("remove a 16 KiB file", r, 0.6, 0.1);

        let rep = fsck_level2(b.vol.into_device().inner);
        assert!(rep.healthy(), "{}", rep.summary());
    }
}

/// What the history of a whole volume costs, with room for it and without:
/// then every operation makes an old state go, and pays its share of that.
#[test]
fn history_gives_way_cheaply() {
    println!("{:<36} {:>9} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9}", "per operation", "blocks", "ring", "home", "data", "calls", "barrier", "us");
    let mut b = Bench::of(1 << 15);
    b.tick();
    b.vol.set_history(OID_ROOT, Some(true)).unwrap();
    let doc = b.file("doc", &[1; 6000]);
    let big = b.file("big", &vec![5u8; 16 << 20]);
    let mut x = 88172645463325252u64;
    for (state, extra) in [("room", 0.0), ("full", 1.5)] {
        println!("-- {state}: {:?}", b.vol.df());
        let n = 1000u64;
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            b.vol.truncate(doc, 0).unwrap();
            b.vol.write(doc, 0, &[i as u8; 6000]).unwrap();
            b.close(doc);
        });
        row("save 6000 bytes in place", r, 5.7 + extra, 0.1 + extra / 10.0);
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            let oid = b.vol.create_in(OID_ROOT, b"text.new", KIND_FILE, &[]).unwrap();
            b.vol.write(oid, 0, &[i as u8; 6000]).unwrap();
            b.close(oid);
            b.vol.rename_in(OID_ROOT, b"text.new", OID_ROOT, b"text").unwrap();
        });
        row("save beside, rename over", r, 6.0 + extra, 0.1 + extra / 10.0);
        let r = b.measure(n, |b| for i in 0..n {
            b.file("short", &[i as u8; 6000]);
            b.vol.remove_in(OID_ROOT, b"short").unwrap();
        });
        row("create 6000 bytes, remove", r, 6.0 + extra, 0.1 + extra / 10.0);
        b.close(big);
        let r = b.measure(n, |b| for i in 0..n {
            b.tick();
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            b.vol.write(big, x % (4 << 10) * 4096, &[i as u8; 4096]).unwrap();
        });
        row("4 KiB at random in a 16 MiB file", r, 4.0 + extra, 0.1 + extra / 10.0);
        // Till the oldest states of just such saves have to go.
        let mut saves = 0;
        while b.vol.versions(doc).unwrap().first().is_some_and(|v| v.no == 1) {
            b.tick();
            b.vol.write(doc, 0, &[saves as u8; 6000]).unwrap();
            b.close(doc);
            saves += 1;
        }
        println!("    {saves} more saves filled it");
    }
    assert_eq!((b.vol.unordered, b.vol.unkept), (0, 0));
    let rep = fsck_level2(b.vol.into_device().inner);
    assert!(rep.healthy(), "{}", rep.summary());
}

/// A 32 MiB file whose every page is rewritten twice at random: what a write
/// costs then, how much space the file holds, how it is read.
#[test]
fn a_file_rewritten_at_random_stays_cheap() {
    println!("{:<36} {:>9} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9}", "per operation", "blocks", "ring", "home", "data", "calls", "barrier", "us");
    const PAGES: u64 = 8 << 10;
    let mut b = Bench::new();
    b.vol.commit().unwrap();
    let empty = b.vol.df().free_blocks;
    let big = b.file("big", &vec![5u8; PAGES as usize * BLK]);
    let mut x = 88172645463325252u64;
    let mut model = vec![5u8; PAGES as usize];
    // Four quarters, then whole passes; the last ones by a writer so slow
    // that every 50 writes are committed on their own.
    for step in 0..12u64 {
        let (n, slow) = (if step < 4 { PAGES / 4 } else { PAGES }, step >= 9);
        let r = b.measure(n, |b| for i in 0..n {
            if slow && i % 50 == 0 {
                b.vol.sync().unwrap();
            }
            b.tick();
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            let page = x % PAGES;
            model[page as usize] = i as u8;
            b.vol.write(big, page * 4096, &[i as u8; 4096]).unwrap();
        });
        let done = if step < 4 { (step + 1) * 25 } else { (step - 2) * 100 };
        let (blocks, barriers, most) = if slow { (2.0, 0.05, 1.18) } else { (1.25, 0.01, 1.08) };
        row(&format!("4 KiB at random, {done}% rewritten"), r, blocks, barriers);
        let held = empty - b.vol.df().free_blocks;
        println!("    extents {}, space held {:.2} of the size", b.vol.extents_of(big).unwrap().len(), held as f64 / PAGES as f64);
        assert!((held as f64) < PAGES as f64 * most, "{held} blocks held");
    }
    // Read as srv-fs reads: through the block cache.
    let mut vol = Volume::mount(hlfs::cache::CachedDevice::new(b.vol.into_device())).unwrap();
    vol.dev.inner_mut().cost = Cost::default();
    let at = std::time::Instant::now();
    for page in (0..PAGES).step_by(16) {
        let got = vol.read_to_vec(big, page * 4096, 16 * 4096).unwrap();
        assert!(got.chunks(4096).zip(&model[page as usize..]).all(|(g, m)| g.iter().all(|b| b == m)), "page {page}");
    }
    let c = vol.dev.inner().cost;
    assert!(c.asked < 17 * PAGES / 16, "{} requests", c.asked);
    println!("read in order by 64 KiB: {:.1} requests, {:.1} blocks a step, {} us", c.asked as f64 / (PAGES / 16) as f64, c.read as f64 / (PAGES / 16) as f64, at.elapsed().as_micros() / (PAGES / 16) as u128);
    assert!(fsck_level2(vol.into_device().inner().inner.clone()).healthy());
}
