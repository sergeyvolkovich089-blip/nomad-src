//! Раскладка экстентов (§4.3): неполным бывает только последний кластер.
//! Запись за концом файла и рост `truncate` раньше оставляли короткий
//! кластер перед дырой, и следующая запись делала файл нечитаемым.

use hlfs::block::MemDevice;
use hlfs::consts::{EXT_GROUPED, EXT_HOLE};
use hlfs::format::head::{check_extent_layout, Extent};
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

const CAP: u64 = 256 << 10;

fn volume() -> Volume<MemDevice> {
    let blocks = 8192;
    let mut dev = MemDevice::new(blocks);
    mkfs(&mut dev, &MkfsOpts {
        vol_blocks: blocks,
        journal_len_blocks: 0,
        ag_size_blocks: 0,
        cluster_cap: 0,
        uuid: [7; 16],
        time_ns: 1_500_000_000_000_000_000,
        embed: Vec::new(),
    })
    .expect("mkfs");
    Volume::mount(dev).expect("mount")
}

/// Файл тома рядом с его моделью в памяти.
struct Twin {
    vol: Volume<MemDevice>,
    oid: u64,
    model: Vec<u8>,
    log: Vec<String>,
}

impl Twin {
    fn new() -> Self {
        let mut vol = volume();
        let oid = vol.create("/f", b"").expect("create");
        Twin { vol, oid, model: Vec::new(), log: Vec::new() }
    }

    fn write(&mut self, off: u64, len: u64, byte: u8) {
        self.log.push(format!("write {off}+{len}"));
        let data = vec![byte; len as usize];
        self.vol.write(self.oid, off, &data).unwrap_or_else(|e| panic!("{e}: {:?}", self.log));
        let end = (off + len) as usize;
        if self.model.len() < end {
            self.model.resize(end, 0);
        }
        self.model[off as usize..end].copy_from_slice(&data);
        self.check();
    }

    fn truncate(&mut self, size: u64) {
        self.log.push(format!("truncate {size}"));
        self.vol.truncate(self.oid, size).unwrap_or_else(|e| panic!("{e}: {:?}", self.log));
        self.model.resize(size as usize, 0);
        self.check();
    }

    fn check(&mut self) {
        let size = self.vol.stat(self.oid).expect("stat").size;
        assert_eq!(size, self.model.len() as u64, "{:?}", self.log);
        let got = self.vol.read_to_vec(self.oid, 0, size).unwrap_or_else(|e| panic!("{e}: {:?}", self.log));
        assert!(got == self.model, "содержимое разошлось: {:?}", self.log);
    }

    /// Том цел, файл читается и после перемонтирования.
    fn finish(mut self) {
        self.vol.commit().expect("commit");
        let dev = self.vol.into_device();
        let rep = fsck_level2(dev.clone());
        assert!(rep.healthy(), "{}\n{:?}", rep.summary(), self.log);
        self.vol = Volume::mount(dev).expect("remount");
        self.check();
    }
}

#[test]
fn a_write_into_a_grown_file_keeps_it_readable() {
    let mut t = Twin::new();
    t.write(0, 10_000, 1);
    t.truncate(600_000);
    t.write(300_000, 100, 2);
    t.finish();
}

#[test]
fn writes_past_the_end_leave_zeros_between() {
    for first in [0, 1, 3_000, 10_000, CAP - 1, CAP, CAP + 1] {
        for off in [CAP - 1, CAP, CAP + 1, 3 * CAP, 3 * CAP + 77] {
            let mut t = Twin::new();
            if first > 0 {
                t.write(0, first, 1);
            }
            t.write(off.max(first), 500, 2);
            t.write(CAP + 10, 20, 3);
            t.finish();
        }
    }
}

#[test]
fn repeated_growth_does_not_pile_up_extents() {
    let mut t = Twin::new();
    t.write(0, 10_000, 1);
    for i in 1..=300 {
        t.vol.truncate(t.oid, 10_000 + i * 70_000).expect("growth");
    }
    assert!(t.vol.extents_of(t.oid).expect("extents").len() <= 2);
}

#[test]
fn random_writes_and_truncates_match_the_model() {
    for seed in 1..=40u64 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut t = Twin::new();
        for _ in 0..10 {
            let max = if rnd(2) == 0 { 9_000 } else { 900_000 };
            if rnd(2) == 0 {
                t.truncate(rnd(max));
            } else {
                let end = t.model.len() as u64;
                let off = if rnd(2) == 0 { end } else { rnd(end + max) };
                let (len, byte) = (rnd(20_000) + 1, rnd(255) as u8 + 1);
                t.write(off, len, byte);
            }
        }
        t.finish();
    }
}

#[test]
fn the_layout_check_catches_what_the_old_growth_left() {
    let data = |count, last_len| Extent { lba: 100, count, last_len, flags: EXT_GROUPED };
    let hole = |count, last_len| Extent { lba: 0, count, last_len, flags: EXT_HOLE };
    check_extent_layout(&[], 100, CAP).expect("resident");
    check_extent_layout(&[data(1, 0), hole(2, 77)], 2 * CAP + 77, CAP).expect("целая раскладка");
    // Файл 10000 → truncate 600000 в прежней версии: сумма верна.
    assert!(check_extent_layout(&[data(1, 10_000), hole(3, 65_712)], 600_000, CAP).is_err());
    // И после записи в его середину: сумма меньше размера.
    assert!(check_extent_layout(&[data(1, 0), data(1, 85_712)], 600_000, CAP).is_err());
}

/// Журнал дописей и хвост в памяти меняют те же экстенты.
#[test]
fn appends_mixed_with_holes_keep_the_layout() {
    let mut t = Twin::new();
    for round in 0..12u64 {
        for i in 0..40 {
            let end = t.model.len() as u64;
            t.write(end, 700 + i * 13, (i + 1) as u8);
        }
        if round % 3 == 0 {
            t.vol.commit().expect("commit");
        }
        let end = t.model.len() as u64;
        if round % 2 == 0 {
            t.write(end + round * 50_000 + 1, 300, 200);
        } else {
            t.truncate(end + round * 60_000);
        }
    }
    t.finish();
}
