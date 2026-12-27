//! История места (§4.6): правила, корзина и линия документа — по сценариям.
//! Против модели и с обрывами питания то же проверяет `versions`.

use hlfs::block::MemDevice;
use hlfs::consts::*;
use hlfs::err::HlfsError;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;

type Vol = Volume<MemDevice>;

fn volume() -> Vol {
    let mut dev = MemDevice::new(4096);
    let opts = MkfsOpts { vol_blocks: 4096, journal_len_blocks: 128, ag_size_blocks: 0, cluster_cap: 0, uuid: [3; 16], time_ns: 1, embed: vec![] };
    mkfs(&mut dev, &opts).unwrap();
    let mut vol = Volume::mount(dev).unwrap();
    vol.set_time(1000);
    vol
}

/// Всё записано, проверка довольна, и новое монтирование видит то же.
fn again(mut vol: Vol) -> Vol {
    vol.commit().unwrap();
    assert_eq!(vol.unkept, 0);
    let dev = vol.into_device();
    let rep = fsck_level2(dev.clone());
    assert!(rep.healthy() && rep.dying == 0, "{}", rep.summary());
    let mut vol = Volume::mount(dev).unwrap();
    vol.set_time(2000);
    vol
}

fn oid(vol: &mut Vol, path: &str) -> u64 {
    vol.resolve_path(path).unwrap().oid
}

fn dir(vol: &mut Vol, parent: u64, name: &str) -> u64 {
    vol.create_in(parent, name.as_bytes(), KIND_DIR, b"").unwrap()
}

fn text(vol: &mut Vol, oid: u64) -> String {
    let size = vol.stat(oid).unwrap().size;
    String::from_utf8(vol.read_to_vec(oid, 0, size).unwrap()).unwrap()
}

/// Состояния документа с их номерами.
fn states(vol: &mut Vol, oid: u64) -> String {
    let all = vol.versions(oid).unwrap();
    let one = |v: &hlfs::versions::Version| {
        let mut bytes = vec![0; v.size as usize];
        vol.read_version(oid, v.no, 0, &mut bytes).unwrap();
        format!("{}:{}", v.no, String::from_utf8(bytes).unwrap())
    };
    all.iter().map(one).collect::<Vec<_>>().join(" ")
}

/// Сохранить так, как это делают программы: новый файл — поверх старого.
fn save(vol: &mut Vol, dir: u64, name: &str, bytes: &str) -> u64 {
    let new = vol.create_in(dir, b".new", KIND_FILE, bytes.as_bytes()).unwrap();
    vol.release(new);
    vol.rename_in(dir, b".new", dir, name.as_bytes()).unwrap();
    new
}

#[test]
fn the_nearest_rule_decides_and_moves_with_the_place() {
    let mut vol = volume();
    let home = dir(&mut vol, OID_ROOT, "home");
    let work = dir(&mut vol, home, "work");
    let cache = dir(&mut vol, home, "cache");
    let deep = dir(&mut vol, cache, "deep");
    let file = vol.create_in(work, b"a", KIND_FILE, b"one").unwrap();
    assert!(!vol.has_history(file));
    vol.set_history(home, Some(true)).unwrap();
    vol.set_history(cache, Some(false)).unwrap();
    let mut vol = again(vol);
    assert_eq!([home, work, file, cache, deep, OID_ROOT].map(|o| vol.has_history(o)), [true, true, true, false, false, false]);
    assert_eq!([home, cache, work].map(|o| vol.rule_of(o)), [Some(true), Some(false), None]);
    // Туда, где истории нет, файл уносит свою, и обратно — с нею же.
    vol.rename_in(work, b"a", deep, b"a").unwrap();
    vol.write(file, 0, b"two").unwrap();
    assert_eq!((states(&mut vol, file), vol.rule_of(file)), ("1:one".into(), Some(true)));
    vol.remove_in(deep, b"a").unwrap();
    vol.restore(deep, file, None).unwrap();
    vol.rename_in(deep, b"a", work, b"a").unwrap();
    vol.release(file);
    vol.write(file, 0, b"six").unwrap();
    assert_eq!(states(&mut vol, file), "1:one 2:two");
    // Удаление там, где истории нет, — обычное.
    let gone = vol.create_in(deep, b"x", KIND_FILE, b"x").unwrap();
    vol.remove_in(deep, b"x").unwrap();
    assert!(vol.stat(gone).is_err() && vol.trash(None).unwrap().is_empty());
    vol.set_history(home, None).unwrap();
    assert!(vol.has_history(file) && !vol.has_history(work));
    vol.set_history(file, None).unwrap();
    assert!(!vol.has_history(file) && vol.set_history(OID_INDEX, Some(true)).is_err());
    again(vol);
}

#[test]
fn a_document_saved_as_a_new_file_keeps_counting() {
    let mut vol = volume();
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    let first = vol.create("/doc", b"one").unwrap();
    save(&mut vol, OID_ROOT, "doc", "two");
    let mut vol = again(vol);
    let third = save(&mut vol, OID_ROOT, "doc", "three");
    // Одна программа пишет на место, другая — новым файлом.
    vol.write(third, 0, b"THREE").unwrap();
    vol.release(third);
    vol.write(third, 0, b"Three").unwrap();
    let doc = save(&mut vol, OID_ROOT, "doc", "six");
    let mut vol = again(vol);
    assert_eq!(states(&mut vol, doc), "1:one 2:two 3:three 4:THREE 5:Three");
    assert_eq!(vol.stat(doc).unwrap().ver_cur, 5);
    // Прежний файл жив, но больше не меняется, и по имени его нет.
    assert_eq!(text(&mut vol, first), "one");
    for r in [vol.write(first, 0, b"x"), vol.truncate(first, 0), vol.keep(first).map(drop), vol.set_history(first, None)] {
        assert_eq!(r, Err(HlfsError::Noent));
    }
    assert_eq!(vol.readdir(OID_ROOT).unwrap().iter().filter(|e| e.name == b"doc").count(), 1);
    // Последнее состояние файла держит и его версии: оно уходит после них.
    assert!(matches!(vol.drop_version(doc, 5), Err(HlfsError::Held)));
    for (no, left) in [(4, "1:one 2:two 3:three 5:Three"), (1, "2:two 3:three 5:Three"), (3, "2:two 5:Three"), (5, "2:two")] {
        vol.drop_version(doc, no).unwrap();
        assert_eq!(vol.drop_version(doc, no), Err(HlfsError::Noent));
        assert_eq!(states(&mut vol, doc), left);
    }
    let mut vol = again(vol);
    assert_eq!((states(&mut vol, doc), vol.keep(doc).unwrap()), ("2:two".into(), 6));
    // В корзину и обратно документ ходит целиком.
    vol.remove("/doc").unwrap();
    let mut vol = again(vol);
    assert_eq!(states(&mut vol, doc), "2:two 6:six");
    vol.restore(OID_ROOT, doc, None).unwrap();
    let doc = save(&mut vol, OID_ROOT, "doc", "seven");
    assert_eq!(states(&mut vol, doc), "2:two 6:six 7:six");
    again(vol);
}

/// Прежний файл лишился в одной группе и своей версии, и последнего
/// состояния: уходит он один, без остальной линии.
#[test]
fn an_earlier_file_goes_alone() {
    let mut vol = volume();
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    vol.create("/doc", b"one").unwrap();
    let second = save(&mut vol, OID_ROOT, "doc", "two");
    vol.write(second, 0, b"TWO").unwrap();
    let doc = save(&mut vol, OID_ROOT, "doc", "four");
    assert_eq!(states(&mut vol, doc), "1:one 2:two 3:TWO");
    vol.group_begin().unwrap();
    vol.drop_version(doc, 2).unwrap();
    vol.drop_version(doc, 3).unwrap();
    vol.group_commit().unwrap();
    assert_eq!(states(&mut vol, doc), "1:one");
    let mut vol = again(vol);
    assert_eq!((states(&mut vol, doc), vol.stat(second).map(drop)), ("1:one".into(), Err(HlfsError::Noent)));
}

/// Файл, у которого своё прошлое, чужого не продолжает.
#[test]
fn a_document_over_another_sends_it_to_the_trash() {
    let mut vol = volume();
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    vol.create("/a", b"a1").unwrap();
    let a = save(&mut vol, OID_ROOT, "a", "a2");
    vol.create("/b", b"b1").unwrap();
    let b = save(&mut vol, OID_ROOT, "b", "b2");
    vol.rename_in(OID_ROOT, b"a", OID_ROOT, b"b").unwrap();
    assert_eq!((states(&mut vol, a), states(&mut vol, b)), ("1:a1".into(), "1:b1".into()));
    let gone = vol.trash(Some(OID_ROOT)).unwrap();
    assert_eq!((gone.len(), gone[0].oid, gone[0].name.as_slice(), gone[0].kind, gone[0].time), (1, b, &b"b"[..], KIND_FILE as u8, 1000));
    let mut vol = again(vol);
    // Имя занято — под другим.
    assert!(matches!(vol.restore(OID_ROOT, b, None), Err(HlfsError::Exists)));
    vol.restore(OID_ROOT, b, Some((OID_ROOT, b"old b"))).unwrap();
    assert_eq!(vol.restore(OID_ROOT, b, None), Err(HlfsError::Noent));
    assert_eq!((oid(&mut vol, "/b"), oid(&mut vol, "/old b")), (a, b));
    assert_eq!(states(&mut vol, b), "1:b1");
    again(vol);
}

/// История выключена — файл уходит со всем, что у него было; место
/// возвращается до блока.
#[test]
fn without_a_rule_a_document_goes_with_its_past() {
    let mut vol = volume();
    let home = dir(&mut vol, OID_ROOT, "home");
    vol.set_history(home, Some(true)).unwrap();
    let mut vol = again(vol);
    vol.commit().unwrap();
    let free = vol.df().free_blocks;
    let page = "x".repeat(3 * BLK);
    vol.create_in(home, b"doc", KIND_FILE, page.as_bytes()).unwrap();
    for _ in 0..100 {
        let doc = save(&mut vol, home, "doc", &page);
        vol.write(doc, 5, b"y").unwrap();
        vol.release(doc);
        vol.write(doc, 6, b"z").unwrap();
    }
    let doc = oid(&mut vol, "/home/doc");
    assert_eq!(vol.versions(doc).unwrap().len(), 100 + 2 * 100 - 1 + 1);
    let mut vol = again(vol);
    vol.set_history(home, Some(false)).unwrap();
    vol.remove("/home/doc").unwrap();
    assert!(vol.trash(None).unwrap().is_empty());
    vol.set_history(home, Some(true)).unwrap();
    let mut vol = again(vol);
    vol.commit().unwrap();
    assert_eq!(vol.df().free_blocks, free);
}

#[test]
fn directories_go_to_the_trash_and_what_was_in_them_outlives_them() {
    let mut vol = volume();
    let home = dir(&mut vol, OID_ROOT, "home");
    vol.set_history(home, Some(true)).unwrap();
    let notes = dir(&mut vol, home, "notes");
    let deep = dir(&mut vol, notes, "deep");
    let long: Vec<u64> = (0..200).map(|i| dir(&mut vol, deep, &format!("directory with a long name {i}"))).collect();
    for i in 0..200 {
        vol.remove_in(deep, format!("directory with a long name {i}").as_bytes()).unwrap();
    }
    let a = vol.create_in(deep, b"a", KIND_FILE, b"in deep").unwrap();
    assert!(vol.remove_in(notes, b"deep").is_err());
    vol.remove_in(deep, b"a").unwrap();
    vol.remove_in(notes, b"deep").unwrap();
    let mut vol = again(vol);
    // Каталог в корзине — не место для нового.
    for r in [
        vol.create_in(deep, b"b", KIND_FILE, b"").map(drop),
        vol.restore(deep, a, None),
        vol.restore(notes, deep, Some((deep, b"itself"))),
        vol.rename_in(home, b"notes", deep, b"notes").map(drop),
    ] {
        assert_eq!(r, Err(HlfsError::Noent));
    }
    vol.restore(notes, deep, None).unwrap();
    vol.restore(deep, a, None).unwrap();
    assert_eq!(oid(&mut vol, "/home/notes/deep/a"), a);
    assert!(vol.has_history(a));
    // Каталог уничтожают вместе с его корзиной, а срок уносит его одного.
    vol.remove_in(deep, b"a").unwrap();
    vol.remove_in(notes, b"deep").unwrap();
    assert_eq!(vol.trash(Some(deep)).unwrap().len(), 201);
    vol.restore(deep, a, Some((home, b"found"))).unwrap();
    assert_eq!(text(&mut vol, a), "in deep");
    vol.purge(notes, deep).unwrap();
    assert_eq!((vol.purge(notes, deep), vol.stat(deep).map(drop)), (Err(HlfsError::Noent), Err(HlfsError::Noent)));
    assert!(long.iter().all(|&oid| vol.stat(oid).is_err()));
    let mut vol = again(vol);
    assert!(vol.trash(None).unwrap().is_empty());
    // Каталог поверх пустого каталога: прежний — в корзине.
    let (one, two) = (dir(&mut vol, home, "one"), dir(&mut vol, home, "two"));
    vol.rename_in(home, b"one", home, b"two").unwrap();
    assert_eq!(oid(&mut vol, "/home/two"), one);
    vol.restore(home, two, Some((home, b"one"))).unwrap();
    again(vol);
}

/// Поиск не видит того, у чего нет имени, и снова видит вернувшееся.
#[test]
fn the_search_forgets_what_has_no_name() {
    let mut vol = volume();
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    let doc = vol.create("/doc", b"zebra crossing").unwrap();
    vol.release(doc);
    let found = |vol: &mut Vol, word: &str| vol.search(word.as_bytes(), false, 10).unwrap().0.iter().map(|h| h.oid).collect::<Vec<_>>();
    assert_eq!(found(&mut vol, "zebra"), [doc]);
    let new = save(&mut vol, OID_ROOT, "doc", "giraffe crossing");
    for _ in 0..2 {
        assert_eq!((found(&mut vol, "zebra"), found(&mut vol, "giraffe")), (vec![], vec![new]));
        vol = again(vol);
    }
    vol.remove("/doc").unwrap();
    for _ in 0..2 {
        assert_eq!((found(&mut vol, "giraffe"), found(&mut vol, "doc")), (vec![], vec![]));
        vol = again(vol);
    }
    vol.restore(OID_ROOT, new, None).unwrap();
    for _ in 0..2 {
        assert_eq!((found(&mut vol, "giraffe"), found(&mut vol, "doc")), (vec![new], vec![new]));
        vol = again(vol);
    }
}
