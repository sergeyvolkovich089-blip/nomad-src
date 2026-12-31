//! Хост-тесты ядра (НФТ-6, §10.1): без ОС, устройство в памяти.
//! Полное имя: цикл mkfs → mount → readdir → lookup → read (resident и
//! HLG1-группы), recovery-on-read (гранулярность страницы), fail-closed,
//! избыточность суперблоков, fsck L0.

use hlfs::block::{BlockDevice, MemDevice};
use hlfs::consts::*;
use hlfs::err::{HlfsError, HlfsResult};
use hlfs::format::dir::Hld1Leaf;
use hlfs::format::head::Head;
use hlfs::format::superblock::Superblock;
use hlfs::fsck::fsck_level0;
use hlfs::mkfs::{mkfs, mkfs_fresh, MkfsOpts};
use hlfs::volume::Volume;

const VOL_BLOCKS: u64 = 4096; // 16 МиБ
const UUID: [u8; 16] = [
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
];
const TIME_NS: u64 = 1_500_000_000_000_000_000;

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut st = seed;
    let mut v = Vec::with_capacity(len);
    while v.len() < len {
        v.extend_from_slice(&xorshift(&mut st).to_le_bytes());
    }
    v.truncate(len);
    v
}

fn opts(embed: Vec<(&str, Vec<u8>)>, cap: u32) -> MkfsOpts {
    MkfsOpts {
        vol_blocks: VOL_BLOCKS,
        journal_len_blocks: 0,
        ag_size_blocks: 0,
        cluster_cap: cap,
        uuid: UUID,
        time_ns: TIME_NS,
        embed: embed
            .into_iter()
            .map(|(n, d)| (n.to_string(), d))
            .collect(),
    }
}

fn big() -> Vec<u8> {
    pattern(500_000, 42)
}

/// Считает обращения к устройству: на вращающемся диске каждое может стоить
/// оборота.
struct Trips {
    inner: MemDevice,
    trips: u64,
}

impl BlockDevice for Trips {
    fn nblocks(&self) -> u64 {
        self.inner.nblocks()
    }
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        self.trips += 1;
        self.inner.read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; BLK], fua: bool) -> HlfsResult<()> {
        self.trips += 1;
        self.inner.write_block(lba, buf, fua)
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> HlfsResult<()> {
        self.trips += 1;
        self.inner.read_blocks(lba, buf)
    }
    fn write_blocks(&mut self, lba: u64, data: &[u8]) -> HlfsResult<()> {
        self.trips += 1;
        self.inner.write_blocks(lba, data)
    }
    fn flush(&mut self) -> HlfsResult<()> {
        self.inner.flush()
    }
}

/// Том поверх прежнего: журнал прежнего не доигрывается ни с тем же UUID
/// (кольцо вычищено), ни с новым (кольцо не читали), и форматирование не
/// ходит к диску за каждым блоком кольца. Сколько бы прежний том ни жил.
#[test]
fn mkfs_over_an_old_volume_is_quick_and_forgets_its_journal() {
    const BLOCKS: u64 = 65536; // 256 МиБ, кольцо 32 МиБ
    let at = |uuid| MkfsOpts { vol_blocks: BLOCKS, uuid, ..opts(vec![], 0) };
    for files in [1, 7, 40] {
        for fresh in [false, true] {
            let mut dev = MemDevice::new(BLOCKS);
            // Следы чего-то совсем другого до и после начала кольца.
            for lba in (0..BLOCKS).step_by(97) {
                dev.write_block(lba, &[0xa5; BLK], false).unwrap();
            }
            mkfs(&mut dev, &at(UUID)).unwrap();
            let mut old = Volume::mount(dev).unwrap();
            for i in 0..files {
                old.create(&format!("/old{i}"), &pattern(9000, i)).unwrap();
                old.sync().unwrap();
            }
            let mut dev = Trips { inner: old.into_device(), trips: 0 };
            let uuid = if fresh { [0x5a; 16] } else { UUID };
            let make = if fresh { mkfs_fresh } else { mkfs };
            make(&mut dev, &at(uuid)).unwrap();
            assert!(dev.trips < if fresh { 20 } else { 80 }, "{} trips, fresh {fresh}", dev.trips);
            let mut new = Volume::mount(dev).unwrap();
            assert_eq!(new.log_damaged, None);
            for i in 0..files {
                assert!(new.resolve_path(&format!("/old{i}")).is_err());
            }
            // И свой журнал новый том доигрывает.
            let body = pattern(9000, 99);
            new.create("/new", &body).unwrap();
            let mut new = Volume::mount(new.into_device()).unwrap();
            let oid = new.resolve_path("/new").unwrap().oid;
            assert_eq!(new.read_to_vec(oid, 0, body.len() as u64).unwrap(), body);
            assert!(fsck_level0(new.into_device().inner, true).healthy());
        }
    }
}

#[test]
fn mkfs_mount_read_roundtrip() {
    let readme: Vec<u8> = b"HLFS: hello, world!\n".to_vec();
    let big = big();
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(
        vec![
            ("readme.txt", readme.clone()),
            ("big.bin", big.clone()),
            ("tiny", b"x".to_vec()),
        ],
        0,
    );
    let info = mkfs(&mut dev, &o).expect("mkfs");
    assert_eq!(info.vol_blocks, VOL_BLOCKS);
    assert_eq!(info.root_oid, 1);
    // Встраивали 3 файла: oid 5,6,7.
    assert_eq!(info.embedded.len(), 3);

    let mut vol = Volume::mount(dev).expect("mount");
    let root = vol.root_oid();
    assert_eq!(root, 1);

    // Каталог корня: 3 записи.
    let entries = vol.readdir(root).expect("readdir");
    assert_eq!(entries.len(), 3);

    // lookup по имени.
    let oe = vol.lookup(root, b"readme.txt").expect("lookup");
    assert_eq!(oe.kind, KIND_FILE as u8);
    assert!(vol.lookup(root, b"no-such").is_err());

    // stat.
    let st = vol.stat(oe.oid).expect("stat");
    assert_eq!(st.size, readme.len() as u64);
    assert_eq!(st.kind, KIND_FILE as u8);
    assert_eq!(st.ver_cur, 0);
    assert!(st.ident.is_none());
    assert_eq!(st.mtime, TIME_NS);

    // Чтение resident-файла.
    let got = vol.read_to_vec(oe.oid, 0, readme.len() as u64).expect("read");
    assert_eq!(got, readme);
    // Дочитывание со смещением.
    let got = vol.read_to_vec(oe.oid, 6, 5).expect("read off");
    assert_eq!(got, b"hello");

    // Путь целиком.
    let oe = vol.resolve_path("/big.bin").expect("resolve");
    let st = vol.stat(oe.oid).expect("stat");
    assert_eq!(st.size, 500_000);

    // Чтение HLG1-группы: целиком и кусками через границы страниц/кластеров.
    let got = vol.read_to_vec(oe.oid, 0, 500_000).expect("read big");
    assert_eq!(got.len(), 500_000);
    assert_eq!(got, big);
    // Через границу кластера (cap 256 КиБ = 262144).
    let got = vol.read_to_vec(oe.oid, 262_100, 200).unwrap();
    assert_eq!(&got[..], &big[262_100..262_300]);
    // Хвост с неполной последней страницей.
    let got = vol.read_to_vec(oe.oid, 499_000, 900).unwrap();
    assert_eq!(&got[..], &big[499_000..499_900]);
    // Диапазон за пределами — E_RANGE.
    assert!(matches!(vol.read_to_vec(oe.oid, 499_999, 2), Err(HlfsError::Range)));

    // Пустое чтение допустимо.
    let got = vol.read_to_vec(oe.oid, 500_000, 0).unwrap();
    assert!(got.is_empty());
}

#[test]
fn many_clusters_64k_cap() {
    // cap 64 КиБ → 8 кластеров (500000/65536): проверка арифметики групп.
    let big = big();
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![("big.bin", big.clone())], 64 * 1024);
    mkfs(&mut dev, &o).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    let oe = vol.resolve_path("/big.bin").expect("resolve");
    let got = vol.read_to_vec(oe.oid, 0, 500_000).expect("read");
    assert_eq!(got, big);
    let got = vol.read_to_vec(oe.oid, 393_000, 5_000).unwrap();
    assert_eq!(&got[..], &big[393_000..398_000]);
}

#[test]
fn recovery_on_read_page_granularity() {
    // ФТ-11: битая страница отравляет только свой диапазон; соседние читаемы.
    let big = big();
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![("big.bin", big.clone())], 0);
    mkfs(&mut dev, &o).expect("mkfs");
    let (a, c, b) = Superblock::copies(VOL_BLOCKS);
    assert_eq!((a, c, b), (0, 2048, 4095));

    // Позиции вычисляются из самого тома (раскладка зависит от аллокатора):
    // голова → экстент → заголовок группы → payload.
    let page_lba;
    {
        let mut vol = Volume::mount(dev.clone()).expect("mount");
        let oe = vol.resolve_path("/big.bin").expect("resolve");
        let st = vol.stat(oe.oid).expect("stat");
        let mut hbuf = [0u8; BLK];
        vol.dev.read_block(st.head_lba, &mut hbuf).unwrap();
        let head = hlfs::format::head::Head::parse(&hbuf, st.head_lba, oe.oid).expect("head");
        assert!(!head.extents.is_empty());
        let group_lba = head.extents[0].lba();
        let mut gbuf = [0u8; BLK];
        vol.dev.read_block(group_lba, &mut gbuf).unwrap();
        let group = hlfs::format::cluster::Group::parse(&gbuf, group_lba, oe.oid).expect("group");
        // Байт ~300000: кластер 1 (лог. 262144..), локальная страница 9,
        // глобальная 64+9=73.
        page_lba = group.payload_lba + 73;
        let byte_off = page_lba as usize * 4096 + 5;
        dev.flip_bit(byte_off, 3);
    }
    let mut vol = Volume::mount(dev).expect("mount");
    let oe = vol.resolve_path("/big.bin").expect("resolve");

    // Страница с порчей — E_CORRUPT с указанием диапазона.
    let err = vol.read_to_vec(oe.oid, 300_000, 16).unwrap_err();
    match &err {
        HlfsError::Corrupt(msg) => assert!(msg.contains("CRC"), "{msg}"),
        other => panic!("ожидался E_CORRUPT, получено {other}"),
    }
    // Соседние страницы того же кластера и другие кластеры — читаются.
    let got = vol.read_to_vec(oe.oid, 0, 4096).expect("первая страница цела");
    assert_eq!(&got[..], &big[0..4096]);
    let got = vol
        .read_to_vec(oe.oid, 262_144 + 32_768, 4096)
        .expect("страница до повреждённой цела");
    assert_eq!(&got[..], &big[262_144 + 32_768..262_144 + 36_864]);
    let got = vol
        .read_to_vec(oe.oid, 262_144 + 45_056, 4096)
        .expect("страница после повреждённой цела");
    assert_eq!(&got[..], &big[262_144 + 45_056..262_144 + 49_152]);

    // verify_file: ровно одна плохая страница из 123.
    let rep = vol.verify_file(oe.oid).expect("verify");
    assert_eq!(rep.pages_ok + rep.pages_bad.len() as u64, 123);
    assert_eq!(rep.pages_bad.len(), 1);
    assert_eq!(rep.pages_bad[0].0, page_lba);
}

#[test]
fn fail_closed_format() {
    // Имена с запрещёнными символами (§4.6) — отказ на этапе mkfs.
    for bad in ["a;b", "a/b", "a\0b", ""] {
        let mut dev = MemDevice::new(VOL_BLOCKS);
        let o = opts(vec![(bad, b"x".to_vec())], 0);
        assert!(
            mkfs(&mut dev, &o).is_err(),
            "имя {bad:?} обязано быть отказано"
        );
    }
}

#[test]
fn fail_closed_unknown_incompat() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![], 0);
    mkfs(&mut dev, &o).expect("mkfs");
    // Вписать незнакомый incompat-бит в копию A (§2.3: не монтировать).
    let mut buf = [0u8; BLK];
    dev.read_block(0, &mut buf).unwrap();
    let mut sb = Superblock::parse(&buf).unwrap();
    sb.incompat = 1 << 20; // неизвестный битовому пространству v0.2
    sb.pack_into(&mut buf);
    dev.write_block(0, &buf, false).unwrap();
    // A испорчен для нас → монтирование с C/B должно пройти… но их sb без
    // incompat. Портуем и их тем же флагом.
    for lba in [VOL_BLOCKS / 2, VOL_BLOCKS - 1] {
        dev.read_block(lba, &mut buf).unwrap();
        let mut sb = Superblock::parse(&buf).unwrap();
        sb.incompat = 1 << 20;
        sb.pack_into(&mut buf);
        dev.write_block(lba, &buf, false).unwrap();
    }
    let err = match Volume::mount(dev) {
        Ok(_) => panic!("том с неизвестным incompat-флагом не должен монтироваться"),
        Err(e) => e,
    };
    assert!(matches!(err, HlfsError::Unsupported(_)), "{err}");
}

#[test]
fn superblock_redundancy_and_generation() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![], 0);
    mkfs(&mut dev, &o).expect("mkfs");

    // Порча A: том монтируется с B/C (избыточность, §4.2).
    let mut buf = [0u8; BLK];
    dev.read_block(0, &mut buf).unwrap();
    buf[100] ^= 0xFF; // внутри резерва… CRC сломается — этого достаточно
    dev.write_block(0, &buf, false).unwrap();
    let vol = Volume::mount(dev.clone()).expect("A испорчен, B/C живы");
    assert_eq!(vol.sb.vol_blocks, VOL_BLOCKS);

    // Порча всех трёх → отказ монтирования.
    let mut dev2 = dev.clone();
    let mut buf = [0u8; BLK];
    dev2.write_block(0, &mut buf, false).unwrap();
    dev2.write_block(VOL_BLOCKS / 2, &mut buf, false).unwrap();
    dev2.write_block(VOL_BLOCKS - 1, &mut buf, false).unwrap();
    assert!(Volume::mount(dev2).is_err());

    // Наибольшее поколение побеждает: в B пишем generation=2.
    let mut dev3 = dev.clone();
    dev3.write_block(0, &mut [0u8; BLK], false).unwrap();
    dev3.read_block(VOL_BLOCKS - 1, &mut buf).unwrap();
    let mut sb = Superblock::parse(&buf).unwrap();
    sb.generation = 2;
    sb.pack_into(&mut buf);
    dev3.write_block(VOL_BLOCKS - 1, &buf, false).unwrap();
    let vol = Volume::mount(dev3).expect("mount по B");
    assert_eq!(vol.sb.generation, 2);
}

#[test]
fn superblock_read_error_uses_redundant_copy() {
    struct UnreadablePrimary(MemDevice);

    impl BlockDevice for UnreadablePrimary {
        fn nblocks(&self) -> u64 {
            self.0.nblocks()
        }

        fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
            if lba == 0 {
                return Err(HlfsError::Io("primary superblock read failed".into()));
            }
            self.0.read_block(lba, buf)
        }

        fn write_block(&mut self, lba: u64, data: &[u8; BLK], fua: bool) -> HlfsResult<()> {
            self.0.write_block(lba, data, fua)
        }

        fn flush(&mut self) -> HlfsResult<()> {
            self.0.flush()
        }
    }

    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let (_, middle, last) = Superblock::copies(VOL_BLOCKS);
    dev.flip_bit(middle as usize * BLK, 0);
    let vol = Volume::mount(UnreadablePrimary(dev)).expect("last copy remains readable");
    assert_eq!(vol.sb.vol_blocks, VOL_BLOCKS);

    let mut dev = vol.dev;
    dev.0.flip_bit(last as usize * BLK, 0);
    assert!(matches!(Volume::mount(dev), Err(HlfsError::Io(_))));
}

#[test]
fn a_damaged_directory_leaf_is_never_taken_for_an_absent_name() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(vec![], 0)).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    let root = vol.root_oid();
    for index in 0..24 {
        let name = format!("file-{index:02}-{}", "x".repeat(220));
        vol.create_in(root, name.as_bytes(), KIND_FILE, b"").expect("create file");
    }
    vol.commit().expect("commit");

    let mut buf = [0u8; BLK];
    let head_lba = vol.stat(root).unwrap().head_lba;
    vol.dev.read_block(head_lba, &mut buf).unwrap();
    let head = Head::parse(&buf, head_lba, root).unwrap();
    vol.dev.read_block(head.ext_tree, &mut buf).unwrap();
    let first_leaf = Hld1Leaf::parse(&buf, head.ext_tree).unwrap();
    let first = &first_leaf.entries[0];
    assert_ne!(first_leaf.next_lba, 0);
    assert_eq!(vol.dir_entry_count(root).unwrap(), 24);
    assert_eq!(vol.lookup(root, &first.name).unwrap().oid, first.oid);
    let last = vol.readdir(root).unwrap().pop().unwrap();
    assert_eq!(vol.lookup(root, &last.name).unwrap().oid, last.oid);

    vol.dev.read_block(first_leaf.next_lba, &mut buf).unwrap();
    let damaged = Hld1Leaf::parse(&buf, first_leaf.next_lba).unwrap();
    vol.dev.flip_bit(first_leaf.next_lba as usize * BLK, 0);
    // A directory already checked: a search reads the leaf of its name.
    assert_eq!(vol.lookup(root, &first.name).unwrap().oid, first.oid);
    assert!(matches!(vol.lookup(root, &damaged.entries[0].name), Err(HlfsError::Corrupt(_))));
    // Damage once met refuses the directory: the search goes over it whole again.
    assert!(matches!(vol.lookup(root, &first.name), Err(HlfsError::Corrupt(_))));
    // So does the first search of a mounted volume, also after a match.
    let mut vol = Volume::mount(vol.into_device()).expect("mount");
    for _ in 0..2 {
        assert!(matches!(vol.lookup(root, &first.name), Err(HlfsError::Corrupt(_))));
    }
}

#[test]
fn head_corruption_detected() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![("readme.txt", b"data".to_vec())], 0);
    mkfs(&mut dev, &o).expect("mkfs");
    let mut vol = Volume::mount(dev.clone()).expect("mount");
    let oe = vol.resolve_path("/readme.txt").unwrap();
    let st = vol.stat(oe.oid).unwrap();
    // Портим блок головы (самоссылка/CRC).
    let byte_off = st.head_lba as usize * 4096 + 8; // поле oid
    dev.flip_bit(byte_off, 0);
    let mut vol2 = Volume::mount(dev).expect("mount");
    match vol2.stat(oe.oid) {
        Err(HlfsError::Corrupt(m)) => assert!(m.contains("oid") || m.contains("CRC")),
        other => panic!("ожидался E_CORRUPT, получено {other:?}"),
    }
}

#[test]
fn mini_heads_of_system_objects() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![], 0);
    mkfs(&mut dev, &o).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    // OID 2,3,4 — мини-головы (слоты 0..2 блока HLP1), пустые файлы.
    for oid in [OID_DEFECTS, OID_TYPES, OID_KEYS] {
        let st = vol.stat(oid).expect("stat mini");
        assert_eq!(st.kind, KIND_FILE as u8);
        assert_eq!(st.size, 0);
        let entry = vol.obj_table().iter().find(|e| e.oid == oid).expect("entry");
        assert_eq!((entry.lba, u64::from(entry.slot)), (st.head_lba, oid - OID_DEFECTS));
    }
    // Пустое чтение системного объекта.
    assert!(vol.read_to_vec(OID_TYPES, 0, 0).is_ok());
    assert!(matches!(vol.read_to_vec(OID_TYPES, 0, 1), Err(HlfsError::Range)));
}

#[test]
fn fsck_level0_healthy_and_deep() {
    let big = big();
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![("big.bin", big.clone()), ("readme.txt", b"hello".to_vec())], 0);
    mkfs(&mut dev, &o).expect("mkfs");

    // Чистый том — отчёт без проблем.
    let rep = fsck_level0(dev.clone(), false);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
    assert_eq!(rep.objects, 7); // 1..4, индекс (5) + 2 файла
    assert_eq!(rep.heads_ok, 7);
    assert_eq!(rep.dirs_ok, 1);

    // Deep: все 123 страницы целы.
    let rep = fsck_level0(dev.clone(), true);
    assert!(rep.healthy());
    assert_eq!(rep.pages_ok, 123);

    // Порча страницы → fsck deep локализует её (E_CORRUPT в отчёте).
    let page_lba = {
        let mut vol = Volume::mount(dev.clone()).expect("mount");
        let oe = vol.resolve_path("/big.bin").expect("resolve");
        let st = vol.stat(oe.oid).expect("stat");
        let mut hbuf = [0u8; BLK];
        vol.dev.read_block(st.head_lba, &mut hbuf).unwrap();
        let head = hlfs::format::head::Head::parse(&hbuf, st.head_lba, oe.oid).expect("head");
        let group_lba = head.extents[0].lba();
        let mut gbuf = [0u8; BLK];
        vol.dev.read_block(group_lba, &mut gbuf).unwrap();
        let group = hlfs::format::cluster::Group::parse(&gbuf, group_lba, oe.oid).expect("group");
        group.payload_lba + 73
    };
    let mut bad = dev.clone();
    bad.flip_bit(page_lba as usize * 4096 + 200, 1);
    let rep = fsck_level0(bad, true);
    assert!(!rep.healthy());
    assert_eq!(rep.pages_bad, 1);
    assert!(rep.issues.iter().any(|i| i.contains("CRC не сходится") || i.contains("CRC mismatch")));
}

#[test]
fn golden_bytes() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![("readme.txt", b"golden".to_vec())], 0);
    mkfs(&mut dev, &o).expect("mkfs");
    let mut buf = [0u8; BLK];
    dev.read_block(0, &mut buf).unwrap();
    assert_eq!(&buf[0..4], b"HLFS");
    assert_eq!(hlfs::format::get_u16(&buf, 4), FMT);
    assert_eq!(hlfs::format::get_u32(&buf, 4092), hlfs::crc32c::crc32c(&buf[..4092]));
    assert_eq!(hlfs::format::get_u64(&buf, 36), VOL_BLOCKS);
    assert_eq!(hlfs::format::get_u64(&buf, 76), 1); // root_oid
    assert_eq!(hlfs::format::get_u32(&buf, 8), INCOMPAT_LOG | INCOMPAT_PAGED);
    assert_eq!(hlfs::format::get_u64(&buf, 120), 65); // хвост журнала
    assert_eq!(hlfs::format::get_u64(&buf, 128), 1); // номер первой транзакции
    // Кольцо чистое.
    for lba in [64, 65, 66] {
        dev.read_block(lba, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
    }
    // Таблица объектов: HLT1, записи отсортированы, слоты мини-голов.
    let sb = {
        let mut b2 = [0u8; BLK];
        dev.read_block(0, &mut b2).unwrap();
        Superblock::parse(&b2).unwrap()
    };
    dev.read_block(sb.obj_root, &mut buf).unwrap();
    assert_eq!(&buf[0..4], b"HLT1");
    let count = hlfs::format::get_u32(&buf, 24);
    assert_eq!(count, 6); // 1..4, индекс (5) + readme
    for i in 0..count as usize {
        let off = 32 + i * 24;
        let oid = hlfs::format::get_u64(&buf, off);
        let lba = hlfs::format::get_u64(&buf, off + 8);
        if (2..=4).contains(&oid) {
            assert_eq!(u64::from(buf[off + 21]), oid - 2 + 1); // слот мини-головы
        }
        if oid == OID_INDEX {
            // Сеянное зеркало — полная голова: в поле слота 1 + 0; пустое
            // жило бы в слоте 3 блока HLP1.
            assert_eq!(buf[off + 21], 1);
            assert_ne!(lba, hlfs::format::get_u64(&buf, 32 + 24 + 8), "не в блоке мини-голов");
        }
        if i > 0 {
            let prev = hlfs::format::get_u64(&buf, 32 + (i - 1) * 24);
            assert!(oid > prev, "записи HLT1 обязаны быть отсортированы");
        }
    }
}

#[test]
fn duplicate_names_rejected() {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![("a", b"1".to_vec()), ("a", b"2".to_vec())], 0);
    assert!(mkfs(&mut dev, &o).is_err());
}

#[test]
fn crafted_group_count_is_refused_before_anything() {
    // Крафтовый диск (аудит 2026-11-14): count в блоке группы — сырой
    // u32, и до фикса он шёл в Vec::with_capacity и в срезы ДО любой
    // границы блока: count = u32::MAX — отказ аллокации (~16 ГиБ),
    // count >= 145 — срез мимо BLK. Оба — смерть процесса сервера ФС
    // (CRC32c публичен, злоумышленник пересчитывает поле). Теперь
    // отказ до распределения; правильная группа не задета.
    let big = big();
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![("big.bin", big)], 64 * 1024);
    mkfs(&mut dev, &o).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    let oe = vol.resolve_path("/big.bin").expect("resolve");
    let st = vol.stat(oe.oid).expect("stat");
    let mut hbuf = [0u8; BLK];
    vol.dev.read_block(st.head_lba, &mut hbuf).unwrap();
    let head = hlfs::format::head::Head::parse(&hbuf, st.head_lba, oe.oid).expect("head");
    let group_lba = head.extents[0].lba();
    let mut gbuf = [0u8; BLK];
    vol.dev.read_block(group_lba, &mut gbuf).unwrap();

    for crafted in [u32::MAX, 0xFFFF, 145] {
        let mut bad = gbuf;
        hlfs::format::put_u32(
            &mut bad,
            hlfs::format::cluster::GRP_OFF_COUNT,
            crafted,
        );
        // Злоумышленник честно пересчитывает публичный CRC блока.
        hlfs::format::seal_crc(&mut bad);
        match hlfs::format::cluster::Group::parse(&bad, group_lba, oe.oid) {
            Err(HlfsError::Corrupt(msg)) => {
                assert!(msg.contains("overflows"), "count {crafted}: {msg}")
            }
            Err(other) => panic!("count {crafted}: ожидался отказ по границе, получено {other}"),
            Ok(_) => panic!("count {crafted}: крафтовый count принят"),
        }
    }

    // Не пострадавшая оригинальная группа всё ещё разбирается.
    hlfs::format::cluster::Group::parse(&gbuf, group_lba, oe.oid)
        .expect("the honest group still parses");
}

#[test]
fn write_offset_overflow_is_refused() {
    // Аудит 2026-11-14: защитник `off + len > MAX_FILE_BYTES` считал сырое
    // сложение — у края адресного пространства оно заворачивается:
    // write(oid, u64::MAX - 9, 16) проходил защиту и падал ниже (срез
    // или Abort аллокации). Write-плоскость пока за шлюзом HlfsBackend,
    // но защита обязана встать до её включения — один вызов, никакой
    // записи на диск до отказа (checked_add стоит до entry_of).
    let mut dev = MemDevice::new(VOL_BLOCKS);
    let o = opts(vec![("f", b"0123456789".to_vec())], 0);
    mkfs(&mut dev, &o).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    let oe = vol.resolve_path("/f").expect("resolve");

    // Три формы заворачивания и одна честно за пределами тома.
    for (off, len) in [(u64::MAX - 9, 16usize), (u64::MAX, 1), (u64::MAX - 5, 6)] {
        let data = vec![0u8; len];
        match vol.write(oe.oid, off, &data) {
            Err(HlfsError::Range) => {}
            Err(other) => panic!("off {off:#x} len {len}: ожидался Range, получено {other}"),
            Ok(()) => panic!("off {off:#x} len {len}: заворачивающий write принят"),
        }
    }

    // Обычная запись не задета.
    vol.write(oe.oid, 0, b"abc").expect("honest write");
}
