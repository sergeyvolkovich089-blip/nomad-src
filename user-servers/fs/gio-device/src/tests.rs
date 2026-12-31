//! Хост-тесты (НФТ-6): GioDevice против хост-фейка GIO + ядро hlfs.
//! Золотой roundtrip (mkfs → копия через GIO в 512-байтовые секторы →
//! Volume::mount → файлы совпадают), путь записи с диалогом, порча
//! сектора с гранулярностью страницы, честный read-only, границы,
//! порченный диалог (скриптованный шов).

use crate::channel::{CallResult, ChannelError, GioChannel};
use crate::device::GioDevice;
use crate::fake::{FakeChannel, FAKE_FRAME_CAP};
use alloc::collections::VecDeque;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use hlfs::block::{BlockDevice, MemDevice};
use hlfs::consts::BLK;
use hlfs::err::HlfsError;
use hlfs::mkfs::{mkfs, MkfsOpts};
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

fn opts(embed: Vec<(&str, Vec<u8>)>) -> MkfsOpts {
    MkfsOpts {
        vol_blocks: VOL_BLOCKS,
        journal_len_blocks: 0,
        ag_size_blocks: 0,
        cluster_cap: 0,
        uuid: UUID,
        time_ns: TIME_NS,
        embed: embed
            .into_iter()
            .map(|(n, d)| (n.to_string(), d))
            .collect(),
    }
}

fn mkfs_mem(embed: Vec<(&str, Vec<u8>)>) -> MemDevice {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(embed)).expect("mkfs");
    dev
}

/// Поблочная копия тома hlfs через GIO WRITE в фейк-диск с секторами
/// `block_size` — тот самый путь, каким srv-fs запишет том на диск.
fn copy_to_fake(mem: &mut MemDevice, block_size: u64) -> FakeChannel {
    let mut dev = GioDevice::new(FakeChannel::new(mem.nblocks(), block_size, false))
        .expect("INFO");
    let mut buf = [0u8; BLK];
    for lba in 0..mem.nblocks() {
        mem.read_block(lba, &mut buf).expect("mem read");
        dev.write_block(lba, &buf, false).expect("gio write");
    }
    dev.into_channel()
}

#[test]
fn info_decodes_and_refuses_untranslatable_block_sizes() {
    // 512-байтовые секторы: 8 секторов на блок 4К.
    let dev = GioDevice::new(FakeChannel::new(VOL_BLOCKS, 512, false)).expect("INFO");
    assert_eq!(dev.nblocks(), VOL_BLOCKS);
    assert_eq!(dev.info().block_size, 512);
    assert_eq!(dev.info().lba_count, VOL_BLOCKS * 8);
    assert!(!dev.media_ro());

    // 4096: трансляция 1:1.
    let dev = GioDevice::new(FakeChannel::new(VOL_BLOCKS, 4096, false)).expect("INFO");
    assert_eq!(dev.nblocks(), VOL_BLOCKS);

    // MEDIA_RO виден сразу.
    let dev = GioDevice::new(FakeChannel::new(2, 512, true)).expect("INFO");
    assert!(dev.media_ro());

    // fail-closed: размер, не делящий 4096.
    let bad = FakeChannel::with_backing(vec![0u8; 4096 * 1000], 1000, false);
    assert!(GioDevice::new(bad).is_err());

    // fail-closed: больше 4096 — блок 4К не выражается целым числом
    // секторов (count был бы 0 — невалидный GIO-запрос).
    let bad = FakeChannel::with_backing(vec![0u8; 4096 * 2], 8192, false);
    assert!(GioDevice::new(bad).is_err());
}

#[test]
fn read_write_speak_the_server_language() {
    let mut fake = FakeChannel::new(4, 512, false); // 16 КиБ = 32 сектора
    {
        let sectors = fake.backing_mut();
        for (i, b) in sectors[..16 * 512].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
    }
    let expected = fake.backing_mut()[..16 * 512].to_vec();

    let mut dev = GioDevice::new(fake).expect("INFO");
    let mut buf = [0u8; BLK];
    dev.read_block(0, &mut buf).expect("READ");
    assert_eq!(&buf[..], &expected[..4096], "секторы 0..8 собрались в блок 4К");

    let mut data = [0u8; BLK];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i as u8) ^ 0xA5;
    }
    dev.write_block(1, &data, true).expect("WRITE + FLUSH");
    dev.flush().expect("FLUSH");

    // Диалог в точности на языке сервера: теги 0..4 подряд, трансляция
    // lba 4К → секторный (1·8), фрейм в caps[0], fua → отдельный FLUSH.
    let want = [
        gio::Request {
            opcode: gio::GIO_OP_INFO,
            tag: 0,
            lba: 0,
            count: 0,
            frame_cap: gio::VOID_CAP,
        },
        gio::Request {
            opcode: gio::GIO_OP_READ,
            tag: 1,
            lba: 0,
            count: 8,
            frame_cap: FAKE_FRAME_CAP,
        },
        gio::Request {
            opcode: gio::GIO_OP_WRITE,
            tag: 2,
            lba: 8,
            count: 8,
            frame_cap: FAKE_FRAME_CAP,
        },
        gio::Request {
            opcode: gio::GIO_OP_FLUSH,
            tag: 3,
            lba: 0,
            count: 0,
            frame_cap: gio::VOID_CAP,
        },
        gio::Request {
            opcode: gio::GIO_OP_FLUSH,
            tag: 4,
            lba: 0,
            count: 0,
            frame_cap: gio::VOID_CAP,
        },
    ];
    let mut ch = dev.into_channel();
    assert_eq!(ch.calls, want);
    // WRITE лёг в секторы 8..16 (трансляция 512 Б).
    assert_eq!(&ch.backing_mut()[8 * 512..16 * 512], &data[..]);
    assert_eq!(ch.writes(), 1);
    assert_eq!(ch.flushes(), 2, "fua-барьер + явный flush");
}

#[test]
fn golden_roundtrip_mkfs_volume_through_512_byte_sectors() {
    let readme = b"HLFS: hello via GIO!\n".to_vec();
    let big = pattern(500_000, 42);
    let tiny = b"x".to_vec();
    let mut mem = mkfs_mem(vec![
        ("readme.txt", readme.clone()),
        ("big.bin", big.clone()),
        ("tiny", tiny.clone()),
    ]);

    // Поблочная копия тома через GIO в 512-байтовые секторы.
    let dev = GioDevice::new(copy_to_fake(&mut mem, 512)).expect("INFO");
    let mut vol = Volume::mount(dev).expect("mount");

    // Файлы совпадают — трансляция секторов прозрачна для hlfs.
    let oe = vol.resolve_path("/big.bin").expect("resolve");
    let st = vol.stat(oe.oid).expect("stat");
    assert_eq!(st.size, 500_000);
    let got = vol.read_to_vec(oe.oid, 0, 500_000).expect("read big");
    assert_eq!(got, big);
    // Через границу кластера (cap 256 КиБ) и хвост с неполной страницей.
    let got = vol.read_to_vec(oe.oid, 262_100, 200).expect("через кластер");
    assert_eq!(&got[..], &big[262_100..262_300]);
    let got = vol.read_to_vec(oe.oid, 499_000, 900).expect("хвост");
    assert_eq!(&got[..], &big[499_000..499_900]);

    let oe = vol.resolve_path("/readme.txt").expect("resolve");
    let got = vol.read_to_vec(oe.oid, 0, readme.len() as u64).expect("readme");
    assert_eq!(got, readme);
    let oe = vol.resolve_path("/tiny").expect("resolve");
    let got = vol.read_to_vec(oe.oid, 0, 1).expect("tiny");
    assert_eq!(got, tiny);

    // Сверка с исходным томом без GIO — байт в байт.
    let mut src = Volume::mount(mem).expect("mount src");
    let oe = src.resolve_path("/big.bin").expect("resolve");
    let got = src.read_to_vec(oe.oid, 0, 500_000).expect("src big");
    assert_eq!(got, big);
}

#[test]
fn golden_roundtrip_4096_byte_sectors_is_identity() {
    let note = b"identity translation".to_vec();
    let mut mem = mkfs_mem(vec![("note.txt", note)]);
    let dev = GioDevice::new(copy_to_fake(&mut mem, 4096)).expect("INFO");
    let mut vol = Volume::mount(dev).expect("mount");
    let oe = vol.resolve_path("/note.txt").expect("resolve");
    let got = vol.read_to_vec(oe.oid, 0, 20).expect("read");
    assert_eq!(got, b"identity translation");
}

#[test]
fn write_commit_rereads_and_persists_through_the_dialogue() {
    let mut mem = mkfs_mem(vec![]);
    let dev = GioDevice::new(copy_to_fake(&mut mem, 512)).expect("INFO");
    let mut vol = Volume::mount(dev).expect("mount");

    // 20 КиБ со смещением — resident не влезет, hlfs заведёт HLG1-группу.
    let blob = pattern(20_000, 7);
    let oid = vol.create("/note.txt", b"hello gio").expect("create");
    vol.write(oid, 10, &blob).expect("write");
    vol.commit().expect("commit");

    // Перечитали — совпало (байт 9 — дыра от записи со смещением 10).
    let mut want: Vec<u8> = b"hello gio".iter().chain(core::iter::once(&0u8)).copied().collect();
    want.extend_from_slice(&blob);
    let got = vol.read_to_vec(oid, 0, want.len() as u64).expect("reread");
    assert_eq!(got, want);

    // Под капотом случились WRITE и FLUSH; теги монотонны без пропусков
    // (в пределах устройства: с его INFO — копирующее устройство до того
    // вело свой счётчик 0..4095).
    let dev = vol.dev;
    let fake = dev.into_channel();
    assert!(fake.writes() > 0, "запись тома обязана была уйти в GIO WRITE");
    assert!(fake.flushes() > 0, "commit обязан был дать GIO FLUSH");
    let start = fake
        .calls
        .iter()
        .rposition(|r| r.opcode == gio::GIO_OP_INFO)
        .expect("mount INFO");
    assert!(
        fake.calls[start..].windows(2).all(|w| w[1].tag == w[0].tag + 1),
        "теги — монотонный счётчик"
    );

    // Том пережил диалог: тот же носитель, новый фейк — читается.
    let backing = fake.into_backing();
    let dev = GioDevice::new(FakeChannel::with_backing(backing, 512, false)).expect("INFO");
    let mut vol2 = Volume::mount(dev).expect("mount again");
    let oe = vol2.resolve_path("/note.txt").expect("resolve");
    let got = vol2.read_to_vec(oe.oid, 0, want.len() as u64).expect("persisted");
    assert_eq!(got, want);
}

#[test]
fn corrupted_sector_poisons_one_page_only() {
    let readme = b"read me".to_vec();
    let big = pattern(500_000, 42);
    let mut mem = mkfs_mem(vec![("readme.txt", readme), ("big.bin", big.clone())]);
    let dev = GioDevice::new(copy_to_fake(&mut mem, 512)).expect("INFO");
    let mut vol = Volume::mount(dev).expect("mount");
    let oe = vol.resolve_path("/big.bin").expect("resolve");
    let st = vol.stat(oe.oid).expect("stat");

    // Страница с байтом ~300000 (кластер 1, локальная страница 9 —
    // глобальная 64+9=73, как в hlfs/tests/core.rs).
    let page_lba = {
        let mut hbuf = [0u8; BLK];
        vol.dev.read_block(st.head_lba, &mut hbuf).expect("head");
        let head =
            hlfs::format::head::Head::parse(&hbuf, st.head_lba, oe.oid).expect("parse head");
        let group_lba = head.extents[0].lba();
        let mut gbuf = [0u8; BLK];
        vol.dev.read_block(group_lba, &mut gbuf).expect("group");
        let group = hlfs::format::cluster::Group::parse(&gbuf, group_lba, oe.oid)
            .expect("parse group");
        group.payload_lba + 73
    };

    // Порча байта после записи — media decay через шов фейка.
    vol.dev.channel_mut().flip_bit(page_lba as usize * BLK + 5, 3);

    // Страница с порчей — E_CORRUPT (per-page CRC работает поверх GIO),
    // соседние страницы читаются.
    let err = vol.read_to_vec(oe.oid, 300_000, 16).unwrap_err();
    match &err {
        HlfsError::Corrupt(m) => assert!(m.contains("CRC"), "{m}"),
        other => panic!("ожидался E_CORRUPT, получено {other}"),
    }
    let got = vol.read_to_vec(oe.oid, 0, 4096).expect("первая страница цела");
    assert_eq!(&got[..], &big[0..4096]);
    let got = vol
        .read_to_vec(oe.oid, 262_144 + 45_056, 4096)
        .expect("страница после порчи цела");
    assert_eq!(&got[..], &big[262_144 + 45_056..262_144 + 49_152]);

    // Гранулярность: ровно одна плохая страница из 123.
    let rep = vol.verify_file(oe.oid).expect("verify");
    assert_eq!(rep.pages_ok + rep.pages_bad.len() as u64, 123);
    assert_eq!(rep.pages_bad.len(), 1);
    assert_eq!(rep.pages_bad[0].0, page_lba);
}

#[test]
fn read_only_medium_refuses_writes_honestly() {
    let mut mem = mkfs_mem(vec![("r.txt", b"data".to_vec())]);
    let backing = copy_to_fake(&mut mem, 512).into_backing();
    let mut dev = GioDevice::new(FakeChannel::with_backing(backing, 512, true)).expect("INFO");
    assert!(dev.media_ro());

    // Напрямую: честный Io с текстом, до всякого диалога.
    let err = dev.write_block(0, &[0u8; BLK], false).unwrap_err();
    match &err {
        HlfsError::Io(m) => assert!(m.contains("read-only"), "{m}"),
        other => panic!("ожидался E_IO, получено {other}"),
    }
    assert_eq!(
        dev.channel_mut().calls.len(),
        1,
        "отказ без обращения к серверу"
    );

    // И на уровне Volume: читается, а правку том держит в памяти, пока её
    // не попросят записать. Барьер отказывает, и больше том не пишет. Кто
    // знает о защите от записи заранее (srv-fs), до тома не доходит.
    let mut vol = Volume::mount(dev).expect("mount ro");
    let oe = vol.resolve_path("/r.txt").expect("resolve");
    let got = vol.read_to_vec(oe.oid, 0, 4).expect("read ro");
    assert_eq!(got, b"data");
    assert!(vol.write(oe.oid, 0, b"xx").is_err() || vol.sync().is_err());
    assert!(vol.poisoned);
    assert!(vol.create("/new.txt", b"y").is_err());
    assert!(vol.sync().is_err());

    // Фейк-сервер сам отказал бы WRITE как настоящий: validate → E_MEDIA_RO.
    let mut ro = FakeChannel::new(8, 512, true);
    let caps = [
        FAKE_FRAME_CAP,
        gio::VOID_CAP,
        gio::VOID_CAP,
        gio::VOID_CAP,
    ];
    let out = ro
        .call([gio::GIO_OP_WRITE, 0, 0, 1], caps)
        .expect("call");
    assert_eq!(gio::Reply::decode(&out).status, gio::GIO_E_MEDIA_RO);
}

#[test]
fn out_of_bounds_refuses_without_panicking() {
    let mut dev = GioDevice::new(FakeChannel::new(VOL_BLOCKS, 512, false)).expect("INFO");
    let mut buf = [0u8; BLK];
    assert!(dev.read_block(VOL_BLOCKS, &mut buf).is_err());
    assert!(dev.write_block(VOL_BLOCKS + 777, &[0u8; BLK], false).is_err());
    assert!(dev.read_block(u64::MAX, &mut buf).is_err());

    // Фейк отвечает как настоящий сервер: validate слов запроса.
    let mut fake = FakeChannel::new(VOL_BLOCKS, 512, false);
    let caps = [
        FAKE_FRAME_CAP,
        gio::VOID_CAP,
        gio::VOID_CAP,
        gio::VOID_CAP,
    ];
    // lba за концом тома → E_BOUNDS.
    let out = fake
        .call([gio::GIO_OP_READ, 0, VOL_BLOCKS * 8 + 1, 1], caps)
        .expect("call");
    assert_eq!(gio::Reply::decode(&out).status, gio::GIO_E_BOUNDS);
    // переполнение lba + count → E_BOUNDS.
    let out = fake
        .call([gio::GIO_OP_READ, 0, u64::MAX, 2], caps)
        .expect("call");
    assert_eq!(gio::Reply::decode(&out).status, gio::GIO_E_BOUNDS);
    // нулевой count → E_BOUNDS.
    let out = fake.call([gio::GIO_OP_READ, 0, 0, 0], caps).expect("call");
    assert_eq!(gio::Reply::decode(&out).status, gio::GIO_E_BOUNDS);
    // передача шире фрейма → E_BUFFER_RANGE (правило покрытия).
    let out = fake
        .call([gio::GIO_OP_READ, 0, 0, crate::fake::FAKE_FRAME_BLOCKS as u64 * 8 + 1], caps)
        .expect("call");
    assert_eq!(gio::Reply::decode(&out).status, gio::GIO_E_BUFFER_RANGE);
    // инъекция GIO_E_IO — отказ самого устройства после валидации.
    fake.fail_io(1);
    let out = fake
        .call([gio::GIO_OP_READ, 0, 0, 8], caps)
        .expect("call");
    assert_eq!(gio::Reply::decode(&out).status, gio::GIO_E_IO);
}

/// Скриптованный шов: ответы из очереди — порченные ответы сервера и
/// отказы шины, которых честный фейк не порождает.
struct Scripted {
    replies: VecDeque<CallResult>,
    frame: Vec<u8>,
}

impl Scripted {
    fn new() -> Self {
        Self {
            replies: VecDeque::new(),
            frame: vec![0u8; BLK],
        }
    }

    fn push(&mut self, r: CallResult) {
        self.replies.push_back(r);
    }
}

impl GioChannel for Scripted {
    fn frame_cap(&self) -> u64 {
        0x7000
    }

    fn frame(&mut self) -> &mut [u8] {
        &mut self.frame
    }

    fn call(&mut self, _data: [u64; 4], _caps: [u64; 4]) -> CallResult {
        self.replies.pop_front().unwrap_or(Ok([0, gio::GIO_E_IO, 0, 0]))
    }
}

/// INFO-ответ в payload-форме (данные сервера, как их отдаёт шов).
fn info_ok(tag: u64, lba_count: u64, block_size: u64, ro: bool) -> CallResult {
    let info = gio::DeviceInfo {
        lba_count,
        block_size,
        media_ro: ro,
    };
    Ok([tag, gio::GIO_OK, info.lba_count, info.encode_result1()])
}

#[test]
fn corrupted_dialogue_and_statuses_map_onto_hlfs_errors() {
    // Тег не эхился — диалог порчен, монтирование отказывает.
    let mut ch = Scripted::new();
    ch.push(info_ok(5, 64, 512, false)); // устройство шлёт tag 0
    assert!(GioDevice::new(ch).is_err());

    // Шов сломался до протокола — Io.
    let mut ch = Scripted::new();
    ch.push(Err(ChannelError::Call(0x100)));
    assert!(matches!(GioDevice::new(ch), Err(HlfsError::Io(_))));

    // Статус INFO не 0 — Io с кодом.
    let mut ch = Scripted::new();
    ch.push(Ok([0, gio::GIO_E_REFUSED, 0, 0]));
    assert!(matches!(GioDevice::new(ch), Err(HlfsError::Io(_))));

    // block_size 0 в result1 — не том, Inval.
    let mut ch = Scripted::new();
    ch.push(Ok([0, gio::GIO_OK, 64, 0]));
    assert!(matches!(GioDevice::new(ch), Err(HlfsError::Inval(_))));

    // Живое устройство со скриптом ответов: 64 сектора 512 Б = 8 блоков.
    let mut ch = Scripted::new();
    ch.push(info_ok(0, 64, 512, false));
    let mut dev = GioDevice::new(ch).expect("INFO");
    let mut buf = [0u8; BLK];

    // E_BOUNDS из ответа → Range; E_IO → Io.
    dev.channel_mut().push(Ok([1, gio::GIO_E_BOUNDS, 0, 0]));
    assert!(matches!(dev.read_block(0, &mut buf), Err(HlfsError::Range)));
    dev.channel_mut().push(Ok([2, gio::GIO_E_IO, 0, 0]));
    assert!(matches!(dev.read_block(0, &mut buf), Err(HlfsError::Io(_))));

    // Нарушение all-or-nothing (result0 != count) — Io.
    dev.channel_mut().push(Ok([3, gio::GIO_OK, 4, 0])); // ждали 8
    assert!(matches!(dev.read_block(0, &mut buf), Err(HlfsError::Io(_))));

    // Сырой отказ шва посреди жизни — Io.
    dev.channel_mut().push(Err(ChannelError::Call(0x101)));
    assert!(matches!(dev.read_block(0, &mut buf), Err(HlfsError::Io(_))));

    // media_ro из INFO — честный отказ записи без диалога.
    let mut ch = Scripted::new();
    ch.push(info_ok(0, 64, 512, true));
    let mut ro = GioDevice::new(ch).expect("INFO");
    assert!(matches!(
        ro.write_block(0, &[0u8; BLK], false),
        Err(HlfsError::Io(_))
    ));
}

#[test]
fn gio_e_io_injection_is_all_or_nothing() {
    let mut dev = GioDevice::new(FakeChannel::new(8, 512, false)).expect("INFO");
    let mut buf = [0u8; BLK];

    // READ при сбое устройства — ошибка наверх (hlfs видит Io).
    dev.channel_mut().fail_io(1);
    assert!(matches!(dev.read_block(3, &mut buf), Err(HlfsError::Io(_))));

    // WRITE при сбое устройства: носитель не тронут (all-or-nothing).
    dev.channel_mut().fail_io(1);
    assert!(dev.write_block(3, &[0xAB; BLK], false).is_err());
    dev.read_block(3, &mut buf).expect("read after failed write");
    assert!(
        buf.iter().all(|&b| b == 0),
        "отказанная запись не изменила носитель"
    );

    // Инъекция исчерпана — устройство снова живо.
    dev.write_block(3, &[0xAB; BLK], false).expect("write");
    dev.read_block(3, &mut buf).expect("read");
    assert!(buf.iter().all(|&b| b == 0xAB));
}

#[test]
fn sector_io_crosses_frame_pages_at_any_sector() {
    // 4 x 4 KiB = 32 sectors; a transfer of 10 sectors from sector 3
    // spans two frame loads and starts off any 4 KiB boundary.
    let mut dev = GioDevice::new(FakeChannel::new(4, 512, false)).expect("INFO");
    let data = pattern(10 * 512, 7);
    dev.write_sectors(3, &data, true).expect("write");
    let mut back = vec![0u8; data.len()];
    dev.read_sectors(3, &mut back).expect("read");
    assert_eq!(back, data);
    let mut whole = vec![0u8; 32 * 512];
    dev.read_sectors(0, &mut whole).expect("read all");
    assert_eq!(&whole[3 * 512..13 * 512], &data[..]);
    assert!(whole[..3 * 512].iter().all(|&b| b == 0));
    assert!(dev.read_sectors(31, &mut [0; 1024]).is_err());
    assert!(dev.read_sectors(0, &mut [0; 100]).is_err());
    let backing = dev.into_channel();
    assert_eq!(backing.flushes(), 1);
}

#[test]
fn multi_block_transfers_ride_one_request_per_frame() {
    use crate::fake::FAKE_FRAME_BLOCKS;
    let mut dev = GioDevice::new(FakeChannel::new(VOL_BLOCKS, 512, false)).expect("INFO");
    let blocks = FAKE_FRAME_BLOCKS * 2 + 1;
    let data: alloc::vec::Vec<u8> = (0..blocks * BLK).map(|i| (i % 251) as u8).collect();
    dev.write_sectors(80, &data, false).expect("write");
    let mut back = alloc::vec![0u8; data.len()];
    let before = dev.channel_mut().calls.len();
    hlfs::block::BlockDevice::read_blocks(&mut dev, 10, &mut back).expect("read");
    assert_eq!(back, data);
    // Three frame-fulls, not nine single blocks.
    assert_eq!(dev.channel_mut().calls.len() - before, 3);
    assert_eq!(hlfs::block::BlockDevice::max_transfer_blocks(&dev), FAKE_FRAME_BLOCKS);
}
