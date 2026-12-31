//! Термовый индекс и усечение (спецификация 0.4, §5 и §13): поиск по
//! имени и содержимому, пути от корня, зеркальная сериализация и её
//! границы (призраков не бывает, отставание — только назад), откат
//! группы с индексом, усечение файлов (resident, граничный кластер,
//! дыры) со свежим fsck уровня 2.

use hlfs::block::{BlockDevice, MemDevice};
use hlfs::consts::*;
use hlfs::err::HlfsError;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

const VOL_BLOCKS: u64 = 4096; // 16 МиБ
const UUID: [u8; 16] = [
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
];
const TIME_NS: u64 = 1_500_000_000_000_000_000;

fn opts(embed: Vec<(&str, Vec<u8>)>) -> MkfsOpts {
    MkfsOpts {
        vol_blocks: VOL_BLOCKS,
        journal_len_blocks: 0,
        ag_size_blocks: 0,
        cluster_cap: 0,
        uuid: UUID,
        time_ns: TIME_NS,
        embed: embed.into_iter().map(|(n, d)| (n.to_string(), d)).collect(),
    }
}

fn volume() -> Volume<MemDevice> {
    let mut dev = MemDevice::new(VOL_BLOCKS);
    mkfs(&mut dev, &opts(Vec::new())).expect("mkfs");
    let mut vol = Volume::mount(dev).expect("mount");
    vol.set_time(TIME_NS + 100);
    vol
}

fn paths(hits: &[hlfs::index::Hit]) -> Vec<String> {
    hits.iter()
        .map(|h| String::from_utf8_lossy(&h.path).into_owned())
        .collect()
}

fn search(vol: &mut Volume<MemDevice>, query: &str, names_only: bool) -> Vec<String> {
    let (hits, _) = vol.search(query.as_bytes(), names_only, 16).expect("search");
    paths(&hits)
}

// ---- Термовый индекс --------------------------------------------------------

#[test]
fn tokenizer_folds_ascii_and_keeps_utf8_words() {
    let mut tf = alloc_shim();
    hlfs::index::tokenize("Hello, HELLO! x1 -42- привет-world".as_bytes(), 2, &mut tf);
    let term = |t: &str| tf.get(t.as_bytes()).copied().unwrap_or(0);
    assert_eq!(term("hello"), 2, "регистр сложен, повторы считаются");
    assert_eq!(term("x1"), 1, "цифры — часть слова");
    assert_eq!(term("42"), 1);
    assert_eq!(term("привет"), 1, "байты ≥ 0x80 — часть слова (UTF-8 целиком)");
    assert_eq!(term("world"), 1);
    assert!(!tf.contains_key(&b"x"[..]), "короче min_len — пропущены");
}

fn alloc_shim() -> std::collections::BTreeMap<Vec<u8>, u16> {
    std::collections::BTreeMap::new()
}

#[test]
fn search_by_name_and_content_with_paths() {
    let mut vol = volume();
    let docs = vol.mkdir("/docs").expect("mkdir");
    vol.create_in(docs, b"readme.txt", KIND_FILE, b"the nomad journey\n").expect("create");
    vol.create_in(docs, b"notes.txt", KIND_FILE, b"journey notes: the road\n").expect("create");
    vol.create("/budget.csv", b"journey,cost\nnomad,1\n").expect("create");

    // По имени: одно слово из имени.
    assert_eq!(search(&mut vol, "readme", true), vec!["/docs/readme.txt"]);
    // По содержимому: конъюнкция «nomad AND journey».
    let mut got = search(&mut vol, "nomad journey", false);
    got.sort();
    assert_eq!(
        got,
        vec!["/budget.csv", "/docs/readme.txt"],
        "имя тоже отвечает за терм"
    );
    // «notes» есть и в имени, и в содержимом — вес выше.
    let (hits, _) = vol.search("notes".as_bytes(), false, 16).expect("search");
    assert_eq!(paths(&hits), vec!["/docs/notes.txt"]);
    // Отсутствующий терм — пусто.
    assert!(search(&mut vol, "zebra", false).is_empty());
    // Пустой запрос — отказ (нечестного «всё найдено» нет).
    assert!(matches!(vol.search(b"  ", false, 16), Err(HlfsError::Inval(_))));
}

#[test]
fn limit_and_ranking() {
    let mut vol = volume();
    for i in 0..8 {
        let name = format!("rep{i}.txt");
        vol.create_in(1, name.as_bytes(), KIND_FILE, b"quarterly report\n").expect("create");
    }
    let (hits, _) = vol.search(b"report", false, 3).expect("search");
    assert_eq!(hits.len(), 3, "лимит ответа");
    let (all, _) = vol.search(b"report", false, 64).expect("search");
    assert_eq!(all.len(), 8);
    // Равные веса — по OID (порядок стабилен).
    let mut oids: Vec<u64> = all.iter().map(|h| h.oid).collect();
    oids.sort();
    assert_eq!(oids, (6..14).collect::<Vec<u64>>());
}

#[test]
fn mirror_survives_remount_and_never_lies() {
    let mut vol = volume();
    vol.create("/a.txt", b"apple banana\n").expect("a");
    vol.create("/b.txt", b"cherry\n").expect("b");
    vol.commit().expect("commit"); // барьер: зеркало на носителе

    // Перезапуск без потери: всё находится из зеркала.
    let dev = vol.into_device();
    let mut vol2 = Volume::mount(dev).expect("remount");
    assert_eq!(search(&mut vol2, "apple", false), vec!["/a.txt"]);
    assert_eq!(search(&mut vol2, "cherry", false), vec!["/b.txt"]);
    assert!(!vol2.index_stat().mirror_dirty, "зеркало чистое после загрузки");

    // Перезапись без размонтирования: память точна — старого терма больше
    // нет.
    let a = vol2.lookup(1, b"a.txt").expect("a").oid;
    vol2.write(a, 0, b"XXXXXXXXXXXXX").expect("overwrite");
    assert!(search(&mut vol2, "apple", false).is_empty());
    assert!(search(&mut vol2, "banana", false).is_empty());
    vol2.sync().expect("sync");
    // Дописывание после барьера — в хвост, и он теряется вместе с томом.
    vol2.write(a, 13, b" dragonfruit\n").expect("append");
    assert_eq!(search(&mut vol2, "dragonfruit", false), vec!["/a.txt"]);

    // Сбой (том брошен): хвост потерян,
    // зеркало честно отстаёт — новое не обязано найтись, старое
    // (действительно живущее в байтах) — находится.
    let dev = vol2.dev;
    let mut vol3 = Volume::mount(dev).expect("remount");
    assert_eq!(search(&mut vol3, "cherry", false), vec!["/b.txt"]);
    assert!(search(&mut vol3, "dragonfruit", false).is_empty(), "хвост не на носителе");
    // Перезапись была зафиксирована (ген головы вырос) — сверка после
    // сбоя сняла устаревшие термы: призраков нет.
    assert!(search(&mut vol3, "apple", false).is_empty());
    assert!(search(&mut vol3, "banana", false).is_empty());
    let a3 = vol3.lookup(1, b"a.txt").unwrap().oid;
    assert_eq!(vol3.read_to_vec(a3, 0, 13).unwrap(), b"XXXXXXXXXXXXX");
}

#[test]
fn remove_and_rename_move_the_index() {
    let mut vol = volume();
    let docs = vol.mkdir("/docs").expect("mkdir");
    vol.create_in(docs, b"one.txt", KIND_FILE, b"first\n").expect("one");
    vol.create_in(docs, b"two.txt", KIND_FILE, b"second\n").expect("two");
    vol.commit().expect("commit");

    vol.rename_in(docs, b"two.txt", docs, b"second.txt").expect("rename");
    assert_eq!(search(&mut vol, "second", true), vec!["/docs/second.txt"]);
    assert!(search(&mut vol, "two.txt", true).is_empty());

    // Каталог переименован: путь детей собрался через OID переносимого
    // (OID каталога при rename не меняется).
    vol.rename_in(1, b"docs", 1, b"notes").expect("rename dir");
    assert_eq!(search(&mut vol, "first", false), vec!["/notes/one.txt"]);

    assert!(vol.remove_in(1, b"notes").is_err(), "не пуст");
    vol.remove_in(docs, b"second.txt").expect("remove");
    vol.remove_in(docs, b"one.txt").expect("remove");
    vol.remove_in(1, b"notes").expect("remove dir");
    vol.commit().expect("commit");
    assert!(search(&mut vol, "first", false).is_empty());
    assert!(search(&mut vol, "second", false).is_empty());

    let dev = vol.into_device();
    let rep = fsck_level2(dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn group_abort_rolls_the_index_back() {
    let mut vol = volume();
    vol.create("/keep.txt", b"keeper\n").expect("keep");

    vol.group_begin().expect("begin");
    let docs = vol.mkdir("/vanish").expect("mkdir in group");
    vol.create_in(docs, b"ghost.txt", KIND_FILE, b"phantom\n").expect("ghost in group");
    // Внутри группы поиск видит RAM-состояние.
    assert_eq!(search(&mut vol, "phantom", false), vec!["/vanish/ghost.txt"]);
    vol.group_abort();
    // Откат: ни каталога, ни документа.
    assert!(search(&mut vol, "phantom", false).is_empty());
    assert!(search(&mut vol, "vanish", true).is_empty());
    assert_eq!(search(&mut vol, "keeper", false), vec!["/keep.txt"]);
    vol.commit().expect("commit");
    let dev = vol.into_device();
    let rep = fsck_level2(dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn corrupt_mirror_rebuilds_on_mount() {
    let mut vol = volume();
    vol.create("/real.txt", b"authentic\n").expect("real");
    vol.commit().expect("commit");
    // Ломаем зеркало на носителе: блок головы объекта OID 5 несёт
    // сериализацию в resident-области — битый байт ломает CRC головы,
    // читатель зеркала откажет, монтирование перестроит индекс обходом.
    let head_lba = vol
        .obj_table()
        .iter()
        .find(|e| e.oid == OID_INDEX)
        .expect("index object")
        .lba;
    let mut dev = vol.into_device();
    let mut buf = [0u8; 4096];
    dev.read_block(head_lba, &mut buf).unwrap();
    buf[HEAD_AREA + 3] ^= 0xFF;
    dev.write_block(head_lba, &buf, false).unwrap();

    let mut vol2 = Volume::mount(dev).expect("remount с битым зеркалом");
    // Перестройка: имена на месте, содержимое — лениво.
    assert_eq!(search(&mut vol2, "real", false), vec!["/real.txt"]);
    assert!(vol2.index_stat().mirror_dirty, "зеркало ждёт барьера");
    vol2.commit().expect("commit");
    assert!(!vol2.index_stat().mirror_dirty);

    // И снова перезагрузка: уже из честного зеркала.
    let dev = vol2.into_device();
    let mut vol3 = Volume::mount(dev).expect("remount");
    assert_eq!(search(&mut vol3, "authentic", false), vec!["/real.txt"]);
    let rep = fsck_level2(vol3.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

// ---- Усечение ----------------------------------------------------------------

#[test]
fn truncate_resident_file_both_ways() {
    let mut vol = volume();
    let oid = vol.create("/small.txt", b"0123456789").expect("create");
    vol.truncate(oid, 4).expect("shrink");
    assert_eq!(vol.read_to_vec(oid, 0, 4).unwrap(), b"0123");
    assert!(matches!(vol.read_to_vec(oid, 0, 10), Err(HlfsError::Range)));
    vol.truncate(oid, 8).expect("grow");
    assert_eq!(vol.read_to_vec(oid, 0, 8).unwrap(), b"0123\0\0\0\0");
    // Перезапись в выросшей нулевой зоне.
    vol.write(oid, 4, b"ABCD").expect("write");
    assert_eq!(vol.read_to_vec(oid, 0, 8).unwrap(), b"0123ABCD");
    vol.commit().expect("commit");
    let dev = vol.into_device();
    let rep = fsck_level2(dev);
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn truncate_groups_boundary_and_holes() {
    let mut vol = volume();
    // 3 кластера по 256 КиБ (группы HLG1), усечение в середине второго.
    let data: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
    let oid = vol.create("/big.bin", &data).expect("create");
    vol.truncate(oid, 300_000).expect("no-op");
    assert_eq!(vol.stat(oid).unwrap().size, 300_000);

    let cut = 256 * 1024 + 20_000; // середина второго кластера (< 300000)
    vol.truncate(oid, cut).expect("cut");
    let st = vol.stat(oid).unwrap();
    assert_eq!(st.size, cut);
    let cut_len = cut as usize;
    let mut back = vec![0u8; cut_len];
    vol.read(oid, 0, &mut back).expect("read back");
    assert_eq!(&back[..], &data[..cut_len], "байты до среза — те же");

    // Рост дырой: нули без обращения к носителю, поверх — запись.
    let grown = 2 * 256 * 1024 + 12345;
    vol.truncate(oid, grown).expect("grow");
    let st = vol.stat(oid).unwrap();
    assert_eq!(st.size, grown);
    let mut probe = vec![0u8; 4096];
    vol.read(oid, cut, &mut probe).expect("read hole");
    assert_eq!(probe, vec![0u8; 4096], "дыра читается нулями");
    vol.write(oid, grown - 4, b"tail").expect("write into hole end");

    // До нуля и обратно.
    vol.truncate(oid, 0).expect("zero");
    assert_eq!(vol.stat(oid).unwrap().size, 0);
    vol.truncate(oid, 100).expect("regrow");
    let mut hundred = vec![0u8; 100];
    vol.read(oid, 0, &mut hundred).expect("read regrow");
    assert_eq!(hundred, vec![0u8; 100]);

    vol.commit().expect("commit");
    let dev = vol.into_device();
    let mut vol2 = Volume::mount(dev).expect("remount");
    assert_eq!(vol2.stat(oid).unwrap().size, 100);
    let rep = fsck_level2(vol2.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
    assert_eq!(rep.unaccounted_blocks, 0, "усечение вернуло место аллокатору");
}

#[test]
fn truncate_rejects_dirs_and_service_objects() {
    let mut vol = volume();
    let docs = vol.mkdir("/d").expect("mkdir");
    assert!(matches!(vol.truncate(docs, 0), Err(HlfsError::IsDir)));
    assert!(matches!(
        vol.truncate(OID_KEYS, 0),
        Err(HlfsError::Inval(_))
    ));
    assert!(matches!(
        vol.truncate(OID_INDEX, 0),
        Err(HlfsError::Inval(_))
    ));
    assert!(matches!(vol.truncate(999, 5), Err(HlfsError::Noent)));
}

#[test]
fn truncate_marks_index_dirty_and_search_follows() {
    let mut vol = volume();
    let oid = vol.create("/log.txt", b"alpha beta\n").expect("create");
    assert_eq!(search(&mut vol, "beta", false), vec!["/log.txt"]);
    vol.truncate(oid, 5).expect("cut");
    // Память точна: «beta» ушёл вместе с байтами.
    assert!(search(&mut vol, "beta", false).is_empty());
    assert_eq!(search(&mut vol, "alpha", false), vec!["/log.txt"]);
    vol.commit().expect("commit");
    let dev = vol.into_device();
    let mut vol2 = Volume::mount(dev).expect("remount");
    assert!(search(&mut vol2, "beta", false).is_empty());
    assert_eq!(search(&mut vol2, "alpha", false), vec!["/log.txt"]);
}

// ---- Замещение и сверка после сбоя ---------------------------------------------

#[test]
fn replacing_renames_leave_one_document() {
    let mut vol = volume();
    let body: String = (0..500).map(|i| format!("word{i} ")).collect();
    vol.create("/doc", body.as_bytes()).expect("doc");
    for _ in 0..80 {
        vol.create("/doc.tmp", body.as_bytes()).expect("tmp");
        vol.rename_in(1, b"doc.tmp", 1, b"doc").expect("replace");
    }
    let st = vol.index_stat();
    assert_eq!((st.docs, st.terms, st.degraded), (1, 500, false));
    assert_eq!(search(&mut vol, "word7", false), vec!["/doc"]);

    // Откат группы возвращает обоих.
    vol.create("/doc.tmp", b"fresh").expect("tmp");
    vol.group_begin().expect("begin");
    vol.rename_in(1, b"doc.tmp", 1, b"doc").expect("replace in group");
    vol.group_abort();
    assert_eq!(search(&mut vol, "fresh", false), vec!["/doc.tmp"]);
    assert_eq!(search(&mut vol, "word7", false), vec!["/doc"]);
}

/// Хвост замещённого файла уходит вместе с ним: `commit` не ищет
/// объект, которого нет.
#[test]
fn replacing_a_file_with_a_tail_commits() {
    let mut vol = volume();
    let old = vol.create("/log", b"start").expect("log");
    vol.write(old, 5, b" tail").expect("append");
    vol.create("/log.new", b"rotated").expect("new");
    vol.rename_in(1, b"log.new", 1, b"log").expect("replace");
    vol.commit().expect("commit");
    let rep = fsck_level2(vol.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

#[test]
fn a_crash_keeps_names_made_after_the_barrier() {
    let mut vol = volume();
    vol.create("/before.txt", b"apple").expect("before");
    vol.create("/gone.txt", b"plum").expect("gone");
    vol.create("/kept.txt", b"cherry").expect("kept");
    vol.mkdir("/dir").expect("dir");
    vol.commit().expect("commit");
    vol.create("/dir/after.txt", b"banana").expect("after");
    vol.rename_in(1, b"before.txt", 1, b"renamed.txt").expect("rename");
    vol.remove_in(1, b"gone.txt").expect("remove");

    // Том брошен без размонтирования.
    let mut vol = Volume::mount(vol.into_device()).expect("remount");
    for _ in 0..2 {
        assert_eq!(search(&mut vol, "after", true), vec!["/dir/after.txt"]);
        assert_eq!(search(&mut vol, "renamed", true), vec!["/renamed.txt"]);
        assert!(search(&mut vol, "before", true).is_empty());
        assert!(search(&mut vol, "gone", true).is_empty());
        assert_eq!(search(&mut vol, "apple", false), vec!["/renamed.txt"]);
        assert_eq!(search(&mut vol, "banana", false), vec!["/dir/after.txt"]);
        assert_eq!(search(&mut vol, "cherry", false), vec!["/kept.txt"]);
        // Второй круг — из записанного барьером зеркала.
        vol.commit().expect("commit");
        vol = Volume::mount(vol.into_device()).expect("remount");
        assert!(!vol.index_stat().mirror_dirty);
    }
}

/// Зеркало чистого тома, разошедшееся с составом объектов (том писала
/// версия, где замещение теряло документы), чинится при монтировании.
#[test]
fn a_clean_mirror_with_other_objects_is_reconciled() {
    let mut vol = volume();
    vol.create("/real.txt", b"authentic").expect("real");
    vol.create("/lost.txt", b"hidden").expect("lost");
    let lost = vol.lookup(1, b"lost.txt").expect("lost").oid;
    let mut stale = hlfs::index::TermIndex::new();
    let real = vol.lookup(1, b"real.txt").expect("real").oid;
    stale.note_create(real, 1, b"real.txt", KIND_FILE as u8, b"authentic");
    stale.note_create(lost + 100, 1, b"ghost.txt", KIND_FILE as u8, b"phantom");
    vol.index = stale;
    vol.commit().expect("commit");

    let mut vol = Volume::mount(vol.into_device()).expect("remount");
    assert_eq!(vol.index_stat().docs, 2);
    assert_eq!(search(&mut vol, "hidden", false), vec!["/lost.txt"]);
    assert_eq!(search(&mut vol, "authentic", false), vec!["/real.txt"]);
    assert!(search(&mut vol, "ghost", true).is_empty());
}

/// Зеркало не записать (его голова испорчена): данные всё равно
/// зафиксированы, а отставшее зеркало не выдаётся за чистое.
#[test]
fn a_failed_mirror_does_not_fail_the_barrier() {
    let mut vol = volume();
    vol.create("/old.txt", b"apple").expect("old");
    vol.commit().expect("commit");
    let head = vol.obj_table().iter().find(|e| e.oid == OID_INDEX).expect("mirror").lba;
    let mut good = [0u8; 4096];
    vol.dev.read_block(head, &mut good).unwrap();
    let mut bad = good;
    bad[HEAD_AREA + 3] ^= 0xFF;
    vol.dev.write_block(head, &bad, false).unwrap();

    vol.rename_in(1, b"old.txt", 1, b"new.txt").expect("rename");
    assert!(vol.index_flush().is_err(), "зеркало и правда не пишется");
    vol.commit().expect("данные на носителе");
    vol.group_begin().expect("begin");
    vol.create("/grouped.txt", b"pear").expect("create");
    vol.group_commit().expect("батч на носителе");
    vol.rename_in(1, b"grouped.txt", 1, b"group.txt").expect("rename");
    vol.commit().expect("commit");
    assert!(vol.index_stat().mirror_dirty);

    // Прежнее зеркало снова читается — но оно старое.
    let mut dev = vol.dev;
    dev.write_block(head, &good, false).unwrap();
    let mut vol = Volume::mount(dev).expect("remount");
    assert!(search(&mut vol, "old", true).is_empty());
    assert_eq!(search(&mut vol, "new", true), vec!["/new.txt"]);
    assert_eq!(search(&mut vol, "pear", false), vec!["/group.txt"]);
    vol.commit().expect("commit");
    let rep = fsck_level2(vol.into_device());
    assert!(rep.healthy(), "issues: {:?}", rep.issues);
}

/// Вытеснение журнала посреди работы — не барьер: состав тома тот же,
/// а имя в зеркале старое.
#[test]
fn a_ring_checkpoint_is_not_a_clean_unmount() {
    let mut vol = volume();
    vol.create("/first.txt", b"apple").expect("file");
    vol.create("/a", b"").expect("a");
    vol.commit().expect("commit");
    vol.rename_in(1, b"first.txt", 1, b"second.txt").expect("rename");
    // До вытеснения сразу за операцией: кольцо пусто, новых транзакций за
    // ним нет.
    // Три вытеснения подряд: каждое попадает в свою копию суперблока.
    for round in 0..3 {
        let mut renames = 0;
        loop {
            let (from, to): (&[u8], &[u8]) = if vol.lookup(1, b"a").is_ok() { (b"a", b"b") } else { (b"b", b"a") };
            vol.rename_in(1, from, 1, to).expect("rename");
            if renames > 0 && vol.df().journal_used == 0 {
                break;
            }
            vol.sync().expect("sync");
            renames += 1;
            assert!(renames < 1_000, "кольцо не вытеснилось");
        }
        let mut crashed = Volume::mount(vol.dev.clone()).expect("remount");
        assert_eq!(search(&mut crashed, "second", true), vec!["/second.txt"], "вытеснение {round}");
        assert!(search(&mut crashed, "first", true).is_empty());
    }
}

/// Слов в документе помещается больше, чем в счётчик слова.
#[test]
fn a_word_repeated_beyond_its_counter_is_still_found() {
    let mut vol = volume();
    vol.create("/log.txt", "tick ".repeat(3 << 16).as_bytes()).expect("log");
    vol.create("/other.txt", b"tick").expect("other");
    assert_eq!(search(&mut vol, "tick", false), vec!["/log.txt", "/other.txt"]);
}
