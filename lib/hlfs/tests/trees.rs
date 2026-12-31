//! Деревья без имени и форки (§4.6): удаление целиком, корзина, перенос и
//! обрывы питания посреди всего этого.

mod common;

use common::{cut, Event, Media, Recorder, Rng};
use hlfs::block::BlockDevice;
use hlfs::consts::*;
use hlfs::err::HlfsError;
use hlfs::fsck::fsck_level2;
use hlfs::mkfs::{mkfs, MkfsOpts};
use hlfs::volume::Volume;
use std::collections::BTreeMap;

type Vol = Volume<Recorder>;

fn volume(blocks: u64) -> Vol {
    let mut dev = Recorder::blank(blocks);
    let opts = MkfsOpts { vol_blocks: blocks, journal_len_blocks: 128, ag_size_blocks: 0, cluster_cap: 0, uuid: [5; 16], time_ns: 1, embed: vec![] };
    mkfs(&mut dev, &opts).unwrap();
    let mut vol = Volume::mount(dev).unwrap();
    vol.set_time(1000);
    vol
}

/// Проверка довольна, и новое монтирование видит то же.
fn again(mut vol: Vol) -> Vol {
    vol.commit().unwrap();
    assert_eq!(vol.unkept, 0);
    let media = vol.into_device().media;
    let rep = fsck_level2(Recorder::new(media.clone()));
    assert!(rep.healthy() && rep.dying == 0, "{}", rep.summary());
    let mut vol = Volume::mount(Recorder::new(media)).unwrap();
    vol.set_time(2000);
    vol
}

/// Том после обрыва цел; копию суперблока обрыв порвать вправе — их три.
/// Возвращает, сколько удалений не доделано.
fn sound(media: &Media, when: &str) -> u64 {
    let mut rep = fsck_level2(Recorder::new(media.clone()));
    rep.issues.retain(|issue| !issue.contains("superblock"));
    assert!(rep.healthy(), "{when}: {}", rep.summary());
    rep.dying
}

fn dir(vol: &mut Vol, parent: u64, name: &str) -> u64 {
    vol.create_in(parent, name.as_bytes(), KIND_DIR, b"").unwrap()
}

fn file(vol: &mut Vol, parent: u64, name: &str, bytes: &[u8]) -> u64 {
    let oid = vol.create_in(parent, name.as_bytes(), KIND_FILE, b"").unwrap();
    vol.write(oid, 0, bytes).unwrap();
    oid
}

/// Форк `fork` записи `name` — как его кладёт srv-fs.
fn fork(vol: &mut Vol, parent: u64, name: &str, fork: &str, bytes: &[u8]) {
    let mut at = parent;
    for step in [".forks", name] {
        at = match vol.lookup(at, step.as_bytes()) {
            Ok(oe) => oe.oid,
            Err(_) => dir(vol, at, step),
        };
    }
    file(vol, at, fork, bytes);
}

/// Всё под `top`: путь → содержимое, у каталогов — пустое с косой чертой.
fn tree<D: BlockDevice>(vol: &mut Volume<D>, top: u64) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut left = vec![(top, String::new())];
    while let Some((at, path)) = left.pop() {
        for e in vol.readdir(at).unwrap() {
            let path = format!("{path}{}", String::from_utf8(e.name).unwrap());
            if e.kind == KIND_DIR as u8 {
                left.push((e.oid, format!("{path}/")));
                out.insert(format!("{path}/"), Vec::new());
            } else {
                let size = vol.stat(e.oid).unwrap().size;
                out.insert(path, vol.read_to_vec(e.oid, 0, size).unwrap());
            }
        }
    }
    out
}

fn names(vol: &mut Vol, top: u64) -> String {
    tree(vol, top).into_keys().collect::<Vec<_>>().join(" ")
}

fn free(vol: &mut Vol) -> u64 {
    vol.commit().unwrap();
    vol.df().free_blocks
}

/// Дерево: `width` файлов и каталогов в каждом из `depth` уровней.
fn grow(vol: &mut Vol, parent: u64, name: &str, width: usize, depth: usize) -> u64 {
    let top = dir(vol, parent, name);
    let mut at = top;
    for level in 0..depth {
        for i in 0..width {
            file(vol, at, &format!("file {i} with a long enough name"), &vec![level as u8 ^ i as u8; 700 * i % 9000 + 1]);
        }
        fork(vol, at, "file 0 with a long enough name", "nomad.label", b"u7");
        at = dir(vol, at, "deeper");
    }
    top
}

#[test]
fn forks_go_where_their_file_goes() {
    let mut vol = volume(4096);
    let home = dir(&mut vol, OID_ROOT, "home");
    let other = dir(&mut vol, OID_ROOT, "other");
    vol.set_history(home, Some(true)).unwrap();
    let doc = file(&mut vol, home, "doc", b"text");
    fork(&mut vol, home, "doc", "nomad.label", b"u1");
    let start = names(&mut vol, home);
    assert_eq!(start, ".forks/ .forks/doc/ .forks/doc/nomad.label doc");
    // Переименование на месте, в соседний каталог и обратно.
    vol.rename_in(home, b"doc", home, b"note").unwrap();
    assert_eq!(names(&mut vol, home), ".forks/ .forks/note/ .forks/note/nomad.label note");
    vol.rename_in(home, b"note", other, b"doc").unwrap();
    assert_eq!((names(&mut vol, home), names(&mut vol, other)), (String::new(), start.clone()));
    let mut vol = again(vol);
    vol.rename_in(other, b"doc", home, b"doc").unwrap();
    // В корзину и обратно — вместе; среди записей каталога форков нет.
    let whole = tree(&mut vol, home);
    vol.remove_in(home, b"doc").unwrap();
    assert_eq!(names(&mut vol, home), "");
    let mut vol = again(vol);
    let gone = vol.trash(Some(home)).unwrap();
    assert_eq!(gone.len(), 1);
    assert!(gone[0].oid == doc && gone[0].forks != 0 && gone[0].blocks.is_some());
    // Ничего в доме не меняется, пока он в корзине.
    let label = vol.lookup(gone[0].forks, b"nomad.label").unwrap().oid;
    for r in [
        vol.write(label, 0, b"u2"),
        vol.truncate(label, 0),
        vol.remove_in(gone[0].forks, b"nomad.label").map(drop),
        vol.create_in(gone[0].forks, b"x", KIND_FILE, b"").map(drop),
        vol.rename_in(gone[0].forks, b"nomad.label", home, b"x").map(drop),
        vol.rename_in(home, b"doc", gone[0].forks, b"x").map(drop),
    ] {
        assert_eq!(r, Err(HlfsError::Noent));
    }
    vol.restore(home, doc, None).unwrap();
    assert_eq!(tree(&mut vol, home), whole);
    // У другого файла в том же каталоге — свой дом.
    file(&mut vol, home, "second", b"2");
    fork(&mut vol, home, "second", "nomad.label", b"u2");
    vol.remove_in(home, b"doc").unwrap();
    assert_eq!(names(&mut vol, home), ".forks/ .forks/second/ .forks/second/nomad.label second");
    vol.restore(home, doc, Some((home, b"third"))).unwrap();
    assert!(names(&mut vol, home).contains(".forks/third/nomad.label"));
    // Замена: форки прежнего не достаются новому.
    vol.rename_in(home, b"second", home, b"third").unwrap();
    let all = tree(&mut vol, home);
    assert_eq!((all.len(), &all[".forks/third/nomad.label"][..], &all["third"][..]), (4, &b"u2"[..], &b"2"[..]));
    again(vol);
}

/// Ничей дом под именем возвращаемого файла: старые форки ему не достаются.
#[test]
fn a_forgotten_home_gives_way() {
    let mut vol = volume(4096);
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    let doc = file(&mut vol, OID_ROOT, "doc", b"text");
    fork(&mut vol, OID_ROOT, "doc", "nomad.label", b"mine");
    vol.remove("/doc").unwrap();
    fork(&mut vol, OID_ROOT, "doc", "nomad.label", b"left behind");
    fork(&mut vol, OID_ROOT, "doc", "other", b"left behind");
    vol.restore(OID_ROOT, doc, None).unwrap();
    let all = tree(&mut vol, OID_ROOT);
    assert_eq!((all.len(), &all[".forks/doc/nomad.label"][..]), (4, &b"mine"[..]));
    again(vol);
}

#[test]
fn forks_keep_no_history_of_their_own() {
    let mut vol = volume(4096);
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    file(&mut vol, OID_ROOT, "doc", b"text");
    fork(&mut vol, OID_ROOT, "doc", "a", b"one");
    let forks = vol.lookup(OID_ROOT, b".forks").unwrap().oid;
    let home = vol.lookup(forks, b"doc").unwrap().oid;
    let a = vol.lookup(home, b"a").unwrap().oid;
    vol.release(a);
    vol.write(a, 0, b"two").unwrap();
    assert!([forks, home, a].iter().all(|&oid| !vol.has_history(oid)) && vol.versions(a).unwrap().is_empty());
    assert!([forks, home, a].iter().all(|&oid| vol.set_history(oid, Some(true)).is_err()));
    vol.remove_in(home, b"a").unwrap();
    vol.remove_in(forks, b"doc").unwrap();
    vol.remove_in(OID_ROOT, b".forks").unwrap();
    assert!(vol.trash(None).unwrap().is_empty());
    again(vol);
}

#[test]
fn a_tree_goes_and_comes_back_as_one() {
    let mut vol = volume(8192);
    let home = dir(&mut vol, OID_ROOT, "home");
    vol.set_history(home, Some(true)).unwrap();
    let before = free(&mut vol);
    let top = grow(&mut vol, home, "work", 30, 4);
    fork(&mut vol, home, "work", "nomad.label", b"u9");
    let whole = tree(&mut vol, home);
    assert!(vol.remove_in(home, b"work").is_err(), "не пуст");
    vol.remove_tree_in(home, b"work").unwrap();
    assert_eq!(names(&mut vol, home), "");
    let mut vol = again(vol);
    // Сколько он занимает, выяснится в простое.
    assert_eq!(vol.trash(Some(home)).unwrap()[0].blocks, None);
    let mut calls = 0;
    while vol.tidy().unwrap() {
        calls += 1;
    }
    let gone = vol.trash(Some(home)).unwrap();
    assert!(calls > 1 && gone.len() == 1 && gone[0].blocks.unwrap() > 100, "{calls} {gone:?}");
    let mut vol = again(vol);
    vol.restore(home, top, None).unwrap();
    assert_eq!(tree(&mut vol, home), whole);
    let mut vol = again(vol);
    // Уничтоженное целиком не оставляет ничего.
    vol.remove_tree_in(home, b"work").unwrap();
    vol.purge(home, top).unwrap();
    let mut vol = again(vol);
    assert!(vol.trash(None).unwrap().is_empty() && vol.stat(top).is_err());
    assert_eq!(free(&mut vol), before);
}

/// Байты, которые к удалению ещё не дошли до диска, уходят в корзину вместе с
/// деревом: дописанные потом, они разошлись бы с подсчитанным местом.
#[test]
fn a_tree_takes_along_what_was_still_waiting() {
    for named in [false, true] {
        let mut vol = volume(8192);
        let home = dir(&mut vol, OID_ROOT, "home");
        vol.set_history(home, Some(true)).unwrap();
        let top = dir(&mut vol, home, "work");
        let inner = dir(&mut vol, top, "inner");
        let doc = vol.create_in(inner, b"doc", KIND_FILE, b"").unwrap();
        vol.commit().unwrap();
        let bytes: Vec<u8> = (0..200_000u32).map(|i| (i / 7) as u8).collect();
        vol.write(doc, 0, &bytes).unwrap();
        vol.remove_tree_in(home, b"work").unwrap();
        // Обрыв сразу за удалением: содержимое на месте, а не «где-то в памяти».
        if named {
            vol.barrier().unwrap();
            vol = Volume::mount(Recorder::new(vol.dev.media.clone())).unwrap();
        }
        while vol.tidy().unwrap() {}
        let blocks = vol.trash(Some(home)).unwrap()[0].blocks.unwrap();
        assert!(blocks >= 49, "{blocks}");
        let mut vol = again(vol);
        assert_eq!(vol.trash(Some(home)).unwrap()[0].blocks, Some(blocks));
        vol.restore(home, top, None).unwrap();
        assert_eq!(vol.read_to_vec(doc, 0, bytes.len() as u64).unwrap(), bytes);
        again(vol);
    }
}

/// Форки, чьих файлов уже нет, никому не видны: каталог с ними пуст, и
/// удаляют его как пустой, замещают как пустой, возвращают целым.
#[test]
fn a_directory_of_lost_forks_is_empty() {
    for history in [false, true] {
        let mut vol = volume(8192);
        let home = dir(&mut vol, OID_ROOT, "home");
        vol.set_history(home, Some(history)).unwrap();
        let lost = |vol: &mut Vol, name: &str| {
            let oid = dir(vol, home, name);
            fork(vol, oid, "gone", "user.of", &[7; 9000]);
            oid
        };
        let oid = lost(&mut vol, "d");
        let real = file(&mut vol, oid, "real", b"x");
        assert!(matches!(vol.remove_in(home, b"d"), Err(HlfsError::NotEmpty)));
        vol.remove_in(oid, b"real").unwrap();
        assert!(history || vol.stat(real).is_err());
        assert_eq!(vol.remove_in(home, b"d").unwrap(), oid);
        let mut vol = again(vol);
        while vol.tidy().unwrap() {}
        if history {
            let gone = vol.trash(Some(home)).unwrap();
            assert!(gone[0].blocks.unwrap() >= 5, "{gone:?}");
            vol.restore(home, oid, None).unwrap();
            assert_eq!(names(&mut vol, oid), ".forks/ .forks/gone/ .forks/gone/user.of");
            vol.remove_in(home, b"d").unwrap();
        }
        // То же в группе, и в ней же — отказ.
        for keep in [false, true] {
            let oid = lost(&mut vol, "e");
            vol.group_begin().unwrap();
            vol.remove_in(home, b"e").unwrap();
            match keep {
                true => vol.group_commit().unwrap(),
                false => vol.group_abort(),
            }
            vol = again(vol);
            assert_eq!(vol.lookup(home, b"e").is_err(), keep);
            if !keep {
                assert_eq!(names(&mut vol, oid), ".forks/ .forks/gone/ .forks/gone/user.of");
                vol.remove_in(home, b"e").unwrap();
            }
        }
        lost(&mut vol, "f");
        dir(&mut vol, home, "g");
        vol.rename_in(home, b"g", home, b"f").unwrap();
        while vol.tidy().unwrap() {}
        let mut vol = again(vol);
        assert_eq!(names(&mut vol, home), "f/");
    }
}

/// Там, где истории нет, дерево просто исчезает; ни глубина, ни число файлов
/// не упираются в стек или в кольцо журнала.
#[test]
fn a_tree_without_history_is_freed_whole() {
    let mut vol = volume(20_000);
    let mut left = Vec::new();
    for _ in 0..3 {
        grow(&mut vol, OID_ROOT, "wide", 900, 1);
        let mut at = dir(&mut vol, OID_ROOT, "deep");
        for _ in 0..3000 {
            at = dir(&mut vol, at, "d");
        }
        vol.remove_tree_in(OID_ROOT, b"wide").unwrap();
        vol.remove_tree_in(OID_ROOT, b"deep").unwrap();
        assert_eq!(names(&mut vol, OID_ROOT), "");
        while vol.tidy().unwrap() {}
        vol = again(vol);
        left.push(free(&mut vol));
        assert!(vol.stat(at).is_err());
    }
    // Разница — запас узлов у деревьев аллокатора.
    assert!(left.iter().all(|&n| n.abs_diff(left[0]) <= 2) && left[0] > 19_700, "{left:?}");
}

/// Удалённое дерево ещё не посчитано, а место уже нужно.
#[test]
fn a_deleted_tree_gives_its_room_at_once() {
    for remount in [false, true] {
        let mut vol = volume(4096);
        let home = dir(&mut vol, OID_ROOT, "home");
        vol.set_history(home, Some(true)).unwrap();
        let work = dir(&mut vol, home, "work");
        for i in 0..20 {
            file(&mut vol, work, &format!("{i}"), &vec![i; 120 * BLK]);
        }
        vol.remove_tree_in(home, b"work").unwrap();
        if remount {
            vol = again(vol);
        }
        let big = file(&mut vol, home, "big", &vec![7; 2400 * BLK]);
        assert_eq!(vol.read_to_vec(big, 2399 * BLK as u64, 3).unwrap(), [7; 3]);
        assert!(vol.trash(None).unwrap().is_empty());
        while vol.tidy().unwrap() {}
        again(vol);
    }
}

#[test]
fn a_tree_with_something_pinned_does_not_give_way() {
    let mut vol = volume(4096);
    let home = dir(&mut vol, OID_ROOT, "home");
    vol.set_history(home, Some(true)).unwrap();
    let work = dir(&mut vol, home, "work");
    let doc = file(&mut vol, work, "doc", b"final");
    vol.keep_as(doc, b"done").unwrap();
    file(&mut vol, work, "big", &vec![1; 1000 * BLK]);
    vol.remove_tree_in(home, b"work").unwrap();
    while vol.tidy().unwrap() {}
    assert!(vol.trash(None).unwrap()[0].held);
    let mut vol = again(vol);
    let mut n = 0;
    while vol.create_in(home, format!("{n}").as_bytes(), KIND_FILE, &vec![2; 100 * BLK]).is_ok() {
        n += 1;
    }
    assert!((15..30).contains(&n), "{n}");
    vol.restore(home, work, None).unwrap();
    assert_eq!(vol.which(doc, "done").unwrap(), Some(1));
    again(vol);
}

/// История не пропадает оттого, что её переложили или стёрли место вокруг.
#[test]
fn history_leaves_its_place_only_with_its_owner() {
    let mut vol = volume(4096);
    let home = dir(&mut vol, OID_ROOT, "home");
    let tmp = dir(&mut vol, OID_ROOT, "tmp");
    vol.set_history(home, Some(true)).unwrap();
    let work = dir(&mut vol, home, "work");
    let doc = file(&mut vol, work, "doc", b"text");
    vol.release(doc);
    // Каталог вынесли и стёрли там, где истории нет.
    vol.rename_in(home, b"work", tmp, b"work").unwrap();
    assert_eq!((vol.rule_of(work), vol.has_history(doc)), (Some(true), true));
    vol.remove_tree_in(OID_ROOT, b"tmp").unwrap();
    assert_eq!(vol.trash(Some(OID_ROOT)).unwrap()[0].oid, tmp);
    vol.restore(OID_ROOT, tmp, None).unwrap();
    // Из корзины — туда, где истории нет, и снова удалить.
    vol.rename_in(tmp, b"work", home, b"work").unwrap();
    vol.remove_in(work, b"doc").unwrap();
    assert_eq!(vol.rule_of(doc), None);
    vol.restore(work, doc, Some((tmp, b"doc"))).unwrap();
    assert_eq!(vol.rule_of(doc), Some(true));
    vol.remove_in(tmp, b"doc").unwrap();
    assert_eq!(vol.trash(Some(tmp)).unwrap()[0].oid, doc);
    let mut vol = again(vol);
    // Чужое поверх: прежний файл — состояние нового.
    vol.restore(tmp, doc, None).unwrap();
    let new = file(&mut vol, tmp, "new", b"");
    vol.rename_in(tmp, b"new", tmp, b"doc").unwrap();
    assert_eq!((vol.versions(new).unwrap().len(), vol.rule_of(new)), (1, Some(true)));
    again(vol);
}

#[test]
fn a_state_is_named_by_number_distance_or_label() {
    let mut vol = volume(4096);
    vol.set_history(OID_ROOT, Some(true)).unwrap();
    let doc = file(&mut vol, OID_ROOT, "doc", b"1");
    assert_eq!(vol.keep_as(doc, b"first").unwrap(), 1);
    vol.write(doc, 0, b"2").unwrap();
    vol.keep(doc).unwrap();
    // Метка — той же версии: содержимое не менялось.
    assert_eq!(vol.keep_as(doc, b"second").unwrap(), 2);
    vol.write(doc, 0, b"3").unwrap();
    for bad in [&b"3"[..], b"a;b", b"-x", b"a b"] {
        assert!(matches!(vol.keep_as(doc, bad), Err(HlfsError::Inval(_))), "{bad:?}");
    }
    for taken in [b"first".as_slice(), b"second"] {
        assert!(matches!(vol.keep_as(doc, taken), Err(HlfsError::Exists)), "{taken:?}");
    }
    // Документ, продолженный новым файлом, помнит и метки прежнего.
    let new = file(&mut vol, OID_ROOT, "new", b"4");
    vol.rename_in(OID_ROOT, b"new", OID_ROOT, b"doc").unwrap();
    let mut vol = again(vol);
    assert!(vol.keep_as(new, b"first").is_err());
    let want = [("0", None), ("4", None), ("1", Some(1)), ("3", Some(3)), ("-1", Some(3)), ("-3", Some(1)), ("first", Some(1)), ("second", Some(2))];
    for (named, no) in want {
        assert_eq!(vol.which(new, named), Ok(no), "{named}");
    }
    for bad in ["-4", "5", "third", "", "99999999999999999999", "+x"] {
        assert_eq!(vol.which(new, bad), Err(HlfsError::Noent), "{bad}");
    }
    let label = |vol: &mut Vol, no| vol.stat_version(new, no).map(|v| (v.pinned, v.label)).unwrap();
    assert_eq!((label(&mut vol, 1), label(&mut vol, 3)), ((true, b"first".to_vec()), (false, vec![])));
    // Открепить: метки нет, и версия стареет.
    vol.unkeep(new, 1).unwrap();
    assert_eq!((label(&mut vol, 1), vol.which(new, "first")), ((false, vec![]), Err(HlfsError::Noent)));
    vol.unkeep(new, 2).unwrap();
    assert_eq!(vol.keep_as(new, b"first").unwrap(), 4);
    again(vol);
}

/// Группа с форками: откат возвращает и их, фиксация уносит.
#[test]
fn a_group_takes_forks_along_or_brings_them_back() {
    for (history, commit) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut vol = volume(4096);
        let d = dir(&mut vol, OID_ROOT, "d");
        let e = dir(&mut vol, OID_ROOT, "e");
        if history {
            vol.set_history(d, Some(true)).unwrap();
        }
        for name in ["a", "b", "c"] {
            file(&mut vol, d, name, name.as_bytes());
            fork(&mut vol, d, name, "f", name.as_bytes());
        }
        let before = tree(&mut vol, OID_ROOT);
        vol.group_begin().unwrap();
        vol.remove_in(d, b"a").unwrap();
        vol.rename_in(d, b"b", e, b"b").unwrap();
        vol.rename_in(d, b"c", d, b"a").unwrap();
        assert!(vol.search(b"f", true, 10).unwrap().0.len() == 2);
        if commit {
            vol.group_commit().unwrap();
            assert_eq!(names(&mut vol, d), ".forks/ .forks/a/ .forks/a/f a");
            assert_eq!(names(&mut vol, e), ".forks/ .forks/b/ .forks/b/f b");
        } else {
            vol.group_abort();
            assert_eq!(tree(&mut vol, OID_ROOT), before);
        }
        assert_eq!(vol.trash(None).unwrap().len(), usize::from(history && commit));
        let mut vol = again(vol);
        assert_eq!(vol.search(b"f", true, 10).unwrap().0.len(), if commit { 2 } else { 3 });
    }
}

/// Обрыв после каждой записи: дерево либо на месте целиком, либо его нет, и
/// остаток удаления доделывает следующая правка.
#[test]
fn a_cut_leaves_the_whole_tree_or_none_of_it() {
    let ops: [(&str, fn(&mut Vol, u64, u64)); 6] = [
        ("remove", |vol, d, _| assert!(vol.remove_tree_in(d, b"work").unwrap() > OID_INDEX)),
        ("purge", |vol, d, top| {
            vol.remove_tree_in(d, b"work").unwrap();
            vol.purge(d, top).unwrap();
        }),
        ("move", |vol, d, _| assert!(vol.rename_in(d, b"work", OID_ROOT, b"work").unwrap() > OID_INDEX)),
        ("restore", |vol, d, top| {
            vol.remove_tree_in(d, b"work").unwrap();
            while vol.tidy().unwrap() {}
            vol.restore(d, top, Some((OID_ROOT, b"back"))).unwrap();
        }),
        ("a file", |vol, d, _| assert!(vol.remove_in(d, b"doc").unwrap() > OID_INDEX)),
        ("replaced", |vol, d, _| assert!(vol.rename_in(d, b"new", d, b"doc").unwrap() > OID_INDEX)),
    ];
    for (what, op) in ops {
        for history in [false, true] {
            if !history && matches!(what, "purge" | "restore") {
                continue;
            }
            let mut vol = volume(4096);
            let d = dir(&mut vol, OID_ROOT, "d");
            if history {
                vol.set_history(d, Some(true)).unwrap();
            }
            let top = grow(&mut vol, d, "work", 12, 3);
            for name in ["work", "doc", "new"] {
                if name != "work" {
                    file(&mut vol, d, name, name.as_bytes());
                }
                fork(&mut vol, d, name, "nomad.label", name.as_bytes());
            }
            vol.commit().unwrap();
            let base: Media = vol.into_device().media;
            let mut vol = Volume::mount(Recorder::new(base.clone())).unwrap();
            vol.set_time(3000);
            let mut states = vec![tree(&mut vol, OID_ROOT)];
            op(&mut vol, d, top);
            // Между удалением и возвратом дерева нет нигде.
            let mut gone = states[0].clone();
            gone.retain(|path, _| !path.starts_with("d/work/") && !path.starts_with("d/.forks/work/"));
            states.push(gone);
            states.push(tree(&mut vol, OID_ROOT));
            vol.barrier().unwrap();
            vol.commit().unwrap();
            let events: Vec<Event> = vol.into_device().events;
            let mut rng = Rng(77);
            for at in 0..=events.len() {
                let when = format!("{what}, history {history}, cut {at} of {}", events.len());
                let media = cut(&base, &events, at, &mut rng);
                sound(&media, &when);
                let mut vol = Volume::mount(Recorder::new(media)).unwrap();
                let found = tree(&mut vol, OID_ROOT);
                assert!(states.contains(&found), "{when}: {:?}", found.keys());
                vol.create_in(OID_ROOT, b"after", KIND_FILE, b"x").unwrap();
                while vol.tidy().unwrap() {}
                again(vol);
            }
        }
    }
}

/// Большое дерево освобождается многими транзакциями, и обрыв приходится
/// между ними: имени уже нет, места ещё нет.
#[test]
fn a_cut_in_the_middle_of_a_large_deletion_is_made_good() {
    let mut vol = volume(8192);
    let d = dir(&mut vol, OID_ROOT, "d");
    let top = grow(&mut vol, d, "work", 1500, 1);
    let mut at = top;
    for _ in 0..1000 {
        at = dir(&mut vol, at, "down");
    }
    fork(&mut vol, d, "work", "nomad.label", b"u1");
    for history in [false, true] {
        if history {
            vol.set_history(d, Some(true)).unwrap();
        }
        vol.commit().unwrap();
        let base = vol.dev.media.clone();
        let whole = tree(&mut vol, OID_ROOT);
        vol.dev.events.clear();
        vol.remove_tree_in(d, b"work").unwrap();
        if history {
            vol.purge(d, top).unwrap();
        }
        while vol.tidy().unwrap() {
            vol.barrier().unwrap();
        }
        vol.commit().unwrap();
        let events = core::mem::take(&mut vol.dev.events);
        let mut rng = Rng(9);
        let (mut dying, mut kept) = (0, 0);
        for _ in 0..40 {
            let at = rng.below(events.len() as u64 + 1) as usize;
            let when = format!("history {history}, cut {at} of {}", events.len());
            let media = cut(&base, &events, at, &mut rng);
            let halfway = sound(&media, &when) > 0;
            let mut vol = Volume::mount(Recorder::new(media)).unwrap();
            let found = tree(&mut vol, OID_ROOT);
            assert!(found == whole || names(&mut vol, OID_ROOT) == "d/", "{when}");
            (dying, kept) = (dying + usize::from(halfway), kept + usize::from(found == whole));
            vol.create_in(OID_ROOT, b"after", KIND_FILE, b"x").unwrap();
            while vol.tidy().unwrap() {}
            again(vol);
        }
        assert!(dying > 5 && kept < 40, "history {history}: посреди удаления {dying}, до него {kept}");
        vol = Volume::mount(Recorder::new(base)).unwrap();
    }
}

/// Всё, что ещё можно прочесть: живое, корзина, прежние состояния.
fn contents(vol: &mut Vol) -> BTreeMap<Vec<u8>, String> {
    let mut out = BTreeMap::new();
    let mut left = vec![(OID_ROOT, KIND_DIR as u8, String::new())];
    for gone in vol.trash(None).unwrap() {
        left.push((gone.oid, gone.kind, format!("trash {}", gone.oid)));
    }
    while let Some((oid, kind, path)) = left.pop() {
        if kind == KIND_DIR as u8 {
            for e in vol.readdir(oid).unwrap() {
                let kind = if e.name == b".forks" { continue } else { e.kind };
                left.push((e.oid, kind, format!("{path}/{}", String::from_utf8(e.name).unwrap())));
            }
            continue;
        }
        let size = vol.stat(oid).unwrap().size;
        out.insert(vol.read_to_vec(oid, 0, size).unwrap(), path.clone());
        for v in vol.versions(oid).unwrap() {
            let mut bytes = vec![0; v.size as usize];
            vol.read_version(oid, v.no, 0, &mut bytes).unwrap();
            out.insert(bytes, format!("{path};{}", v.no));
        }
    }
    out
}

/// Программа переносит, удаляет, кладёт поверх и возвращает из корзины как
/// угодно, но уничтожать ей не дали. Ничего из созданного под историей не
/// пропадает, форки не отстают от своих файлов, а обрыв оставляет одно из
/// бывших состояний.
#[test]
fn nothing_kept_is_lost_without_the_right_to_destroy() {
    wander_all(false);
}

/// То же на тесном томе, где корзина уступает место, а владелец её чистит и
/// закрепляет: пропадать теперь есть чему, но том и живые файлы целы.
#[test]
fn trees_give_way_on_a_full_volume() {
    wander_all(true);
}

fn wander_all(tight: bool) {
    let seeds: u64 = std::env::var("HLFS_TREE_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(24);
    let next = std::sync::atomic::AtomicU64::new(0);
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().min(6));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if seed >= seeds {
                    break;
                }
                wander(seed + 1, tight);
            });
        }
    });
    let gave = GAVE.load(std::sync::atomic::Ordering::Relaxed);
    assert!(!tight || gave > seeds / 10, "деревьев уступило место: {gave}");
    println!("деревьев уступило место: {gave}");
}

fn wander(seed: u64, tight: bool) {
    let mut vol = volume(if tight { 1400 } else { 16_384 });
    let mut rng = Rng(seed * 104_729);
    let home = dir(&mut vol, OID_ROOT, "home");
    let cache = dir(&mut vol, home, "cache");
    let tmp = dir(&mut vol, OID_ROOT, "tmp");
    vol.set_history(if tight { OID_ROOT } else { home }, Some(true)).unwrap();
    vol.set_history(cache, Some(false)).unwrap();
    let mut safe: Vec<Vec<u8>> = Vec::new();
    vol.commit().unwrap();
    let base = vol.dev.media.clone();
    vol.dev.events.clear();
    // Состояние после каждого шага и сколько записей к нему сделано.
    let mut marks = vec![(0, tree(&mut vol, OID_ROOT))];
    let mut synced = vec![(0, 0)];
    let mut gave = 0;
    for step in 0..150 {
        let when = format!("seed {seed}, step {step}");
        // Каталоги, живые и доступные по имени.
        let mut dirs = vec![(OID_ROOT, String::new())];
        let mut entries = Vec::new();
        let mut at = 0;
        while let Some((oid, path)) = dirs.get(at).cloned() {
            at += 1;
            for e in vol.readdir(oid).unwrap() {
                let name = String::from_utf8(e.name).unwrap();
                if name == ".forks" {
                    continue;
                }
                if e.kind == KIND_DIR as u8 {
                    dirs.push((e.oid, format!("{path}/{name}")));
                }
                if ![home, cache, tmp].contains(&e.oid) {
                    entries.push((oid, name, e.oid, e.kind));
                }
            }
        }
        let some_dir = |rng: &mut Rng| dirs[rng.below(dirs.len() as u64) as usize].0;
        let name = format!("n{}", rng.below(12));
        let what = rng.below(100);
        // На тесном томе удаляют чаще каталоги, и не пустые.
        if tight && entries.iter().any(|e| e.3 == KIND_DIR as u8 && vol.dir_entry_count(e.2).unwrap() > 0) {
            entries.retain(|e| !(65..82).contains(&what) || e.3 == KIND_DIR as u8 && vol.dir_entry_count(e.2).unwrap() > 0);
        }
        let picked = (!entries.is_empty()).then(|| entries[rng.below(entries.len() as u64) as usize].clone());
        match (what, picked) {
            (0..30, _) => {
                let at = some_dir(&mut rng);
                if vol.lookup(at, name.as_bytes()).is_err() {
                    let bytes = format!("{seed}.{step}:").repeat(1 + rng.below(if tight { 80_000 } else { 900 }) as usize).into_bytes();
                    if tight {
                        let trees = |vol: &mut Vol| vol.trash(None).unwrap().iter().filter(|g| g.kind == KIND_DIR as u8 && g.blocks.is_none_or(|n| n > 2)).count();
                        let before = trees(&mut vol);
                        if let Ok(oid) = vol.create_in(at, name.as_bytes(), KIND_FILE, &bytes) {
                            if rng.one_in(4) && vol.has_history(oid) {
                                let _ = vol.keep(oid);
                            }
                        }
                        gave += before - trees(&mut vol).min(before);
                        marks.push((vol.dev.events.len(), tree(&mut vol, OID_ROOT)));
                        continue;
                    }
                    vol.group_begin().unwrap();
                    let oid = file(&mut vol, at, &name, &bytes);
                    if rng.one_in(2) {
                        fork(&mut vol, at, &name, "nomad.label", format!("{oid}").as_bytes());
                    }
                    vol.group_commit().unwrap();
                    if vol.has_history(oid) {
                        safe.push(bytes);
                    }
                }
            }
            (30..42, _) => {
                let at = some_dir(&mut rng);
                if vol.lookup(at, name.as_bytes()).is_err() {
                    if tight {
                        let _ = vol.create_in(at, name.as_bytes(), KIND_DIR, b"");
                        marks.push((vol.dev.events.len(), tree(&mut vol, OID_ROOT)));
                        continue;
                    }
                    vol.group_begin().unwrap();
                    let oid = dir(&mut vol, at, &name);
                    fork(&mut vol, at, &name, "nomad.label", format!("{oid}").as_bytes());
                    vol.group_commit().unwrap();
                }
            }
            (42..65, Some((from, old, ..))) => {
                // Отказ (каталог в самого себя, поверх непустого) — тоже ответ.
                let to = some_dir(&mut rng);
                let moved = vol.lookup(from, old.as_bytes()).unwrap().oid;
                if !vol.index.is_under(to, moved) {
                    let _ = vol.rename_in(from, old.as_bytes(), to, name.as_bytes());
                }
            }
            (65..75, Some((from, old, ..))) if !tight => drop(vol.remove_in(from, old.as_bytes())),
            (65..82, Some((from, old, ..))) => assert!(vol.remove_tree_in(from, old.as_bytes()).is_ok(), "{when}"),
            (82..84, _) if tight => {
                if let Some(gone) = vol.trash(None).unwrap().first() {
                    vol.purge(gone.dir, gone.oid).unwrap_or_else(|e| panic!("{when}: purge: {e}"));
                }
            }
            (82..92, _) => {
                let gone = vol.trash(None).unwrap();
                if !gone.is_empty() {
                    let gone = &gone[rng.below(gone.len() as u64) as usize];
                    let to = some_dir(&mut rng);
                    let _ = match rng.one_in(3) {
                        true => vol.restore(gone.dir, gone.oid, None),
                        false => vol.restore(gone.dir, gone.oid, Some((to, name.as_bytes()))),
                    };
                }
            }
            (92..96, _) => {
                vol.barrier().unwrap();
                synced.push((vol.dev.events.len(), marks.len() - 1));
            }
            _ => drop(vol.tidy().unwrap()),
        }
        assert!(vol.unkept == 0 || tight, "{when}");
        assert!(vol.promise_holds(), "{when}");
        marks.push((vol.dev.events.len(), tree(&mut vol, OID_ROOT)));
        if step % 10 == 9 && !tight {
            let have = contents(&mut vol);
            let lost: Vec<_> = safe.iter().filter(|bytes| !have.contains_key(*bytes)).map(|b| String::from_utf8_lossy(&b[..b.len().min(12)]).into_owned()).collect();
            assert!(lost.is_empty(), "{when}: пропало {lost:?}");
            // Метка — номер того, кого она метит.
            for (path, bytes) in tree(&mut vol, OID_ROOT).iter().filter(|(path, _)| path.ends_with("/nomad.label")) {
                let owner = path.strip_suffix("/nomad.label").unwrap().replacen(".forks/", "\u{0}", path.matches(".forks/").count()).replace('\u{0}', "");
                let oid = vol.resolve_path(&format!("/{owner}")).unwrap_or_else(|e| panic!("{when}: {path}: {e}")).oid;
                assert_eq!(format!("{oid}").as_bytes(), &bytes[..], "{when}: {path}");
            }
        }
    }
    vol.barrier().unwrap();
    synced.push((vol.dev.events.len(), marks.len() - 1));
    GAVE.fetch_add(gave as u64, std::sync::atomic::Ordering::Relaxed);
    let events = core::mem::take(&mut vol.dev.events);
    for _ in 0..12 {
        let at = rng.below(events.len() as u64 + 1) as usize;
        let when = format!("seed {seed}, cut {at} of {}", events.len());
        let media = cut(&base, &events, at, &mut rng);
        sound(&media, &when);
        let mut after = Volume::mount(Recorder::new(media)).unwrap();
        let found = tree(&mut after, OID_ROOT);
        let oldest = synced.iter().rev().find(|(n, _)| *n <= at).unwrap().1;
        assert!(marks[oldest..].iter().any(|(_, tree)| shape(tree) == shape(&found)), "{when}");
        let _ = after.create_in(OID_ROOT, b"after", KIND_FILE, b"x");
        while after.tidy().unwrap() {}
        after.unkept = 0;
        again(after);
    }
    vol.unkept = 0;
    again(vol);
}

/// Сколько деревьев корзины уступило место.
static GAVE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Пути без содержимого: запись до `fsync` обрыв вправе потерять.
fn shape(tree: &BTreeMap<String, Vec<u8>>) -> Vec<&String> {
    tree.keys().collect()
}
