//! hlfs-shell: инспекция и изменение тома в духе debugfs (M0+M2).
//! Запись идёт через журнал (WAL): create/write/rm — транзакции, commit —
//! checkpoint (§4.9).
//!
//! Использование:
//!   hlfs-shell <image>                — интерактивно
//!   hlfs-shell <image> "ls /" "..."   — разовые команды
//!
//! Команды: info, ls [path], stat <path>, cat <path>[;состояние], hex <path> <off> <len>,
//!           verify <path>, df, journal, index, search <термы...>,
//!           create <path> <text|@file>, append <path> <text|@file>,
//!           write <path> <off> <text|@file>, trunc <path> <size>,
//!           mkdir <path>, rm <path>, rmtree <path>, history <path> on|off|inherit,
//!           versions <path>, keep <path> [метка], drop <path;состояние>,
//!           trash [каталог], restore <oid> [path], purge <oid>, tidy, commit, quit
//!
//! Состояние — номер из versions, -K (на K раньше нынешнего) или метка.

use std::io::{self, BufRead, Read, Write};
use std::process::ExitCode;

use hlfs::block::file::FileDevice;
use hlfs::volume::Volume;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("использование: hlfs-shell <image> [команда...]");
        return ExitCode::from(2);
    }
    let image = args[0].clone();
    let dev = match FileDevice::open(std::path::Path::new(&image), false) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("не удалось открыть {image}: {e}");
            return ExitCode::from(1);
        }
    };
    let mut vol = match Volume::mount(dev) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("монтирование не удалось: {e}");
            return ExitCode::from(1);
        }
    };

    let one_shot: Vec<String> = args[1..].to_vec();
    if !one_shot.is_empty() {
        for cmd in &one_shot {
            if !(run(&mut vol, cmd) && synced(&mut vol)) {
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }

    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();
    loop {
        print!("hlfs> ");
        if io::stdout().flush().is_err() {
            break;
        }
        match lines.next() {
            Some(Ok(line)) => {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                if t == "quit" || t == "exit" {
                    break;
                }
                run(&mut vol, t);
                synced(&mut vol);
            }
            _ => break,
        }
    }
    ExitCode::SUCCESS
}

fn run(vol: &mut Volume<FileDevice>, line: &str) -> bool {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        return true;
    }
    match parts[0] {
        "info" => info(vol),
        "ls" => ls(vol, parts.get(1).copied().unwrap_or("/")),
        "stat" => {
            if parts.len() < 2 {
                eprintln!("stat <path>");
                return false;
            }
            stat(vol, parts[1])
        }
        "cat" => {
            if parts.len() < 2 {
                eprintln!("cat <path>[;состояние]");
                return false;
            }
            cat(vol, parts[1])
        }
        "history" => match parts[1..] {
            [path, rule @ ("on" | "off" | "inherit")] => {
                on_file(vol, path, |vol, oid| vol.set_history(oid, (rule != "inherit").then_some(rule == "on")))
            }
            _ => {
                eprintln!("history <path> on|off|inherit — сохранять ли прежние состояния файла или всего под каталогом");
                false
            }
        },
        "versions" => match parts[1..] {
            [path] => on_file(vol, path, |vol, oid| {
                for v in vol.versions(oid)? {
                    let how = if v.pinned { ", по просьбе" } else { "" };
                    let label = String::from_utf8_lossy(&v.label);
                    println!("  {:>5}  {:>12} Б  изменён {}, сменён {}{how}  {label}", v.no, v.size, v.mtime, v.time);
                }
                Ok(())
            }),
            _ => {
                eprintln!("versions <path>");
                false
            }
        },
        "keep" => match parts[1..] {
            [path, ref label @ ..] if label.len() < 2 => {
                let label = label.first().map_or("", |label| label);
                on_file(vol, path, |vol, oid| vol.keep_as(oid, label.as_bytes()).map(|no| println!("версия {no}")))
            }
            _ => {
                eprintln!("keep <path> [метка] — сохранить нынешнее состояние");
                false
            }
        },
        "drop" => match parts.get(1).and_then(|name| name.rsplit_once(';')) {
            Some((path, state)) => on_file(vol, path, |vol, oid| match vol.which(oid, state)? {
                Some(no) => vol.drop_version(oid, no),
                None => Err(hlfs::err::HlfsError::Inval("нынешнее состояние удаляет rm".into())),
            }),
            None => {
                eprintln!("drop <path;состояние>");
                false
            }
        },
        "hex" => {
            if parts.len() < 4 {
                eprintln!("hex <path> <off> <len>");
                return false;
            }
            match (parts[2].parse::<u64>(), parts[3].parse::<usize>()) {
                (Ok(off), Ok(len)) => hex(vol, parts[1], off, len),
                _ => {
                    eprintln!("hex: off/len должны быть числами");
                    false
                }
            }
        }
        "verify" => {
            if parts.len() < 2 {
                eprintln!("verify <path>");
                return false;
            }
            verify(vol, parts[1])
        }
        "df" => df(vol),
        "journal" => journal_info(vol),
        "index" => index_info(vol),
        "search" => {
            if parts.len() < 2 {
                eprintln!("search <термы...> — конъюнкция, имена и содержимое");
                return false;
            }
            search(vol, &parts[1..].join(" "))
        }
        "trunc" => {
            if parts.len() < 3 {
                eprintln!("trunc <path> <size>");
                return false;
            }
            match parts[2].parse::<u64>() {
                Ok(size) => trunc(vol, parts[1], size),
                _ => {
                    eprintln!("trunc: size должно быть числом");
                    false
                }
            }
        }
        "create" => {
            if parts.len() < 3 {
                eprintln!("create <path> <text|@file>");
                return false;
            }
            create(vol, parts[1], parts[2])
        }
        "append" => {
            if parts.len() < 3 {
                eprintln!("append <path> <text|@file>");
                return false;
            }
            append(vol, parts[1], parts[2])
        }
        "write" => {
            if parts.len() < 4 {
                eprintln!("write <path> <off> <text|@file>");
                return false;
            }
            match parts[2].parse::<u64>() {
                Ok(off) => write_at(vol, parts[1], off, parts[3]),
                _ => {
                    eprintln!("write: off должно быть числом");
                    false
                }
            }
        }
        "rm" => {
            if parts.len() < 2 {
                eprintln!("rm <path>");
                return false;
            }
            rm(vol, parts[1], false)
        }
        "rmtree" => {
            if parts.len() < 2 {
                eprintln!("rmtree <path> — каталог со всем, что в нём");
                return false;
            }
            rm(vol, parts[1], true)
        }
        "trash" => trash(vol, parts.get(1).copied()),
        "restore" | "purge" => {
            let Some(oid) = parts.get(1).and_then(|s| s.parse::<u64>().ok()) else {
                eprintln!("{} <oid из trash>", parts[0]);
                return false;
            };
            from_trash(vol, oid, parts[0] == "purge", parts.get(2).copied())
        }
        "tidy" => {
            vol.set_time(now_ns());
            match vol.tidy_whole() {
                Ok(()) => synced(vol),
                Err(e) => fail(e),
            }
        }
        "mkdir" => {
            if parts.len() < 2 {
                eprintln!("mkdir <path>");
                return false;
            }
            mkdir(vol, parts[1])
        }
        "commit" => {
            match vol.commit().and_then(|()| vol.told(None)) {
                Ok(()) => {
                    println!("checkpoint: журнал зафиксирован, суперблок CLEAN");
                    true
                }
                Err(e) => fail(e),
            }
        }
        "help" | "?" => {
            println!("команды: info | ls [path] | stat <path> | cat <path>[;состояние] | hex <path> <off> <len> |");
            println!("          verify <path> | df | journal | index | search <термы...> |");
            println!("          create <path> <text|@file> | append <path> <text|@file> |");
            println!("          write <path> <off> <text|@file> | trunc <path> <size> |");
            println!("          mkdir <path> | rm <path> | rmtree <path> | history <path> on|off|inherit |");
            println!("          versions <path> | keep <path> [метка] | drop <path;состояние> |");
            println!("          trash [каталог] | restore <oid> [path] |");
            println!("          purge <oid> | tidy | commit | quit");
            true
        }
        other => {
            eprintln!("неизвестная команда: {other} (help — список)");
            false
        }
    }
}

fn info(vol: &mut Volume<FileDevice>) -> bool {
    let sb = &vol.sb;
    // The first write turns an older volume into one of 0.6.
    let version = match sb.incompat {
        bits if bits & hlfs::consts::INCOMPAT_PAGED != 0 => "0.6",
        bits if bits & hlfs::consts::INCOMPAT_LOG != 0 => "0.5",
        _ => "0.4",
    };
    println!("HLFS {version}, том {} блоков ({} МиБ)", sb.vol_blocks, sb.vol_blocks / 256);
    println!("  UUID: {}", hex16(&sb.uuid));
    println!("  AG: {} x {} блоков; журнал: {} блоков @{}", sb.ag_count, sb.ag_size, sb.journal_len, sb.journal_off);
    println!("  корень: OID {}; объектов: {}", sb.root_oid, vol.obj_table().len());
    println!("  oid_next: {}; cluster_cap: {} КиБ; поколение SB: {}", sb.oid_next, sb.cluster_cap / 1024, sb.generation);
    true
}

fn hex16(b: &[u8; 16]) -> String {
    let mut s = String::new();
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn ls(vol: &mut Volume<FileDevice>, path: &str) -> bool {
    let oe = match vol.resolve_path(path) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    let entries = match vol.readdir(oe.oid) {
        Ok(es) => es,
        Err(e) => return fail(e),
    };
    println!("{} записей:", entries.len());
    for e in &entries {
        let kind = if e.kind == 1 { "file" } else { "dir " };
        let name = String::from_utf8_lossy(&e.name);
        let st = vol.stat(e.oid).ok();
        let size = st.map(|s| s.size).unwrap_or(0);
        println!("  {kind}  {name:<24} oid={:<4} {size:>10} Б  hash={:#018x}", e.oid, e.hash);
    }
    true
}

fn stat(vol: &mut Volume<FileDevice>, path: &str) -> bool {
    let oe = match vol.resolve_path(path) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    let st = match vol.stat(oe.oid) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let kind = if st.kind == 1 { "файл" } else { "каталог" };
    println!("{kind} oid={} gen={} head@{:#x}", st.oid, st.gen, st.head_lba);
    println!("  size: {} Б; версий было: {}", st.size, st.ver_cur);
    println!("  ctime: {} (нс от 1601); mtime: {}", st.ctime, st.mtime);
    match st.ident {
        Some(id) => {
            let mut s = String::new();
            for b in id.iter().take(8) {
                s.push_str(&format!("{b:02x}"));
            }
            println!("  ident: {s}... (SHA-256)");
        }
        None => println!("  ident: — (не посчитан)"),
    }
    true
}

fn on_file(vol: &mut Volume<FileDevice>, path: &str, what: impl FnOnce(&mut Volume<FileDevice>, u64) -> hlfs::err::HlfsResult<()>) -> bool {
    match vol.resolve_path(path).and_then(|oe| what(vol, oe.oid)) {
        Ok(()) => true,
        Err(e) => fail(e),
    }
}

fn cat(vol: &mut Volume<FileDevice>, name: &str) -> bool {
    let (path, state) = name.rsplit_once(';').unwrap_or((name, "0"));
    let found = vol.resolve_path(path).and_then(|oe| Ok((vol.which(oe.oid, state)?, oe)));
    let (version, oe) = match found {
        Ok(found) => found,
        Err(e) => return fail(e),
    };
    let st = match vol.stat(oe.oid) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    if st.kind != 1 {
        eprintln!("это каталог");
        return false;
    }
    let data = match version {
        None => vol.read_to_vec(oe.oid, 0, st.size),
        Some(no) => vol.stat_version(oe.oid, no).and_then(|v| {
            let mut data = vec![0; v.size as usize];
            vol.read_version(oe.oid, no, 0, &mut data).map(|()| data)
        }),
    };
    let data = match data {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let mut out = io::stdout();
    if out.write_all(&data).is_err() {
        return false;
    }
    let _ = out.flush();
    true
}

fn hex(vol: &mut Volume<FileDevice>, path: &str, off: u64, len: usize) -> bool {
    let oe = match vol.resolve_path(path) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    let data = match vol.read_to_vec(oe.oid, off, len as u64) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    for (i, chunk) in data.chunks(16).enumerate() {
        let mut h = String::new();
        let mut a = String::new();
        for b in chunk {
            h.push_str(&format!("{b:02x} "));
            a.push(if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' });
        }
        println!("{:08x}  {:<48} {}", off as usize + i * 16, h, a);
    }
    true
}

fn verify(vol: &mut Volume<FileDevice>, path: &str) -> bool {
    let oe = match vol.resolve_path(path) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    let rep = match vol.verify_file(oe.oid) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    println!("страниц проверено: {}, повреждено: {}", rep.pages_ok, rep.pages_bad.len());
    for (lba, plen) in &rep.pages_bad {
        println!("  E_CORRUPT: страница @{lba} ({plen} Б)");
    }
    rep.pages_bad.is_empty()
}

fn fail(e: hlfs::err::HlfsError) -> bool {
    eprintln!("{e}");
    false
}


fn arg_data(arg: &str) -> Option<Vec<u8>> {
    if let Some(path) = arg.strip_prefix('@') {
        let mut f = std::fs::File::open(path).ok()?;
        let mut v = Vec::new();
        f.read_to_end(&mut v).ok()?;
        Some(v)
    } else {
        Some(arg.as_bytes().to_vec())
    }
}

fn now_ns() -> u64 {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    hlfs::consts::unix_ns_to_hlfs(dur.as_nanos() as u128)
}

fn create(vol: &mut Volume<FileDevice>, path: &str, arg: &str) -> bool {
    let Some(data) = arg_data(arg) else {
        eprintln!("create: не удалось прочитать {arg}");
        return false;
    };
    vol.set_time(now_ns());
    match vol.create(path, &data) {
        Ok(oid) => {
            println!("создан {path}: oid={oid}, {} Б (транзакция в журнале)", data.len());
            true
        }
        Err(e) => fail(e),
    }
}

fn append(vol: &mut Volume<FileDevice>, path: &str, arg: &str) -> bool {
    let Some(data) = arg_data(arg) else {
        eprintln!("append: не удалось прочитать {arg}");
        return false;
    };
    let oe = match vol.resolve_path(path) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    let st = match vol.stat(oe.oid) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    vol.set_time(now_ns());
    match vol.write(oe.oid, st.size, &data) {
        Ok(()) => {
            println!("дописано {} Б в {path}", data.len());
            true
        }
        Err(e) => fail(e),
    }
}

fn write_at(vol: &mut Volume<FileDevice>, path: &str, off: u64, arg: &str) -> bool {
    let Some(data) = arg_data(arg) else {
        eprintln!("write: не удалось прочитать {arg}");
        return false;
    };
    let oe = match vol.resolve_path(path) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    vol.set_time(now_ns());
    match vol.write(oe.oid, off, &data) {
        Ok(()) => {
            println!("записано {} Б в {path}@{off}", data.len());
            true
        }
        Err(e) => fail(e),
    }
}

fn rm(vol: &mut Volume<FileDevice>, path: &str, tree: bool) -> bool {
    vol.set_time(now_ns());
    let target = vol.resolve_path(path);
    let (dir, name) = path.trim_end_matches('/').rsplit_once('/').unwrap_or(("", path));
    let removed = match tree {
        true => vol.resolve_path(if dir.is_empty() { "/" } else { dir }).and_then(|dir| vol.remove_tree_in(dir.oid, name.as_bytes()).map(drop)),
        false => vol.remove(path),
    };
    match removed {
        Ok(()) => {
            let oid = target.map_or(0, |oe| oe.oid);
            match vol.index.is_gone(oid) {
                true => println!("удалён {path}: в корзине, oid={oid}"),
                false => println!("удалён {path}, место свободно"),
            }
            true
        }
        Err(e) => fail(e),
    }
}

fn trash(vol: &mut Volume<FileDevice>, dir: Option<&str>) -> bool {
    let list = dir.map(|dir| vol.resolve_path(dir).map(|oe| oe.oid)).transpose().and_then(|dir| vol.trash(dir));
    let list = match list {
        Ok(list) => list,
        Err(e) => return fail(e),
    };
    println!("в корзине: {}", list.len());
    for g in &list {
        let kind = if g.kind == 1 { "file" } else { "dir " };
        let size = g.blocks.map_or("ещё не посчитан".into(), |blocks| format!("{} КиБ", blocks * 4));
        println!("  {kind}  {:<24} oid={:<6} из каталога {:<6} {size}, удалён {} (нс от 1601)", String::from_utf8_lossy(&g.name), g.oid, g.dir, g.time);
    }
    true
}

fn from_trash(vol: &mut Volume<FileDevice>, oid: u64, forever: bool, to: Option<&str>) -> bool {
    vol.set_time(now_ns());
    let r = vol.trash(None).and_then(|list| {
        let gone = list.into_iter().find(|g| g.oid == oid).ok_or(hlfs::err::HlfsError::Noent)?;
        if forever {
            return vol.purge(gone.dir, oid);
        }
        let Some(path) = to else { return vol.restore(gone.dir, oid, None) };
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = vol.resolve_path(if dir.is_empty() { "/" } else { dir })?.oid;
        vol.restore(gone.dir, oid, Some((dir, name.as_bytes())))
    });
    match r {
        Ok(()) => true,
        Err(e) => fail(e),
    }
}

fn mkdir(vol: &mut Volume<FileDevice>, path: &str) -> bool {
    vol.set_time(now_ns());
    match vol.mkdir(path) {
        Ok(oid) => {
            println!("создан каталог {path}: oid={oid} (транзакция в журнале)");
            true
        }
        Err(e) => fail(e),
    }
}

/// После команды — барьер: утилита может кончиться на ней.
fn synced(vol: &mut Volume<FileDevice>) -> bool {
    if vol.unsynced().is_none() {
        return true;
    }
    match vol.sync() {
        Ok(()) => true,
        Err(e) => fail(e),
    }
}

fn df(vol: &mut Volume<FileDevice>) -> bool {
    let d = vol.df();
    println!(
        "том: {} блоков; AG: {}; объектов: {}",
        d.vol_blocks, d.ag_count, d.objects
    );
    println!(
        "свободно: {} блоков ({:.1}%), отрезков: {}",
        d.free_blocks,
        d.free_blocks as f64 / d.vol_blocks as f64 * 100.0,
        d.free_extents
    );
    println!("можно записать: {} блоков (история уступает место, но не всю свою долю)", d.avail_blocks);
    println!(
        "журнал: занято {} / свободно {} блоков",
        d.journal_used, d.journal_free
    );
    true
}

fn journal_info(vol: &mut Volume<FileDevice>) -> bool {
    let j = vol.log.info();
    println!("следующая транзакция {}, блоков ждут checkpoint: {}", j.txn_next, j.cached_blocks);
    if let Some(txn) = vol.log_damaged {
        println!("транзакция {txn} испорчена: том в состоянии до неё");
    }
    println!(
        "кольцо: tail={}, head={}, занято {} блоков (регион {}..{})",
        j.tail,
        j.head,
        j.used_blocks,
        vol.sb.journal_off,
        vol.sb.journal_off + vol.sb.journal_len
    );
    let (files, bytes) = vol.waiting_in_ring();
    if files > 0 {
        println!("в кольце ждут места {bytes} Б, файлов: {files}");
    }
    true
}

/// `index`: снимок термового индекса (0.4, §13).
fn index_info(vol: &mut Volume<FileDevice>) -> bool {
    let st = vol.index_stat();
    println!(
        "термовый индекс: документов {}, термов {}, грязных {}",
        st.docs, st.terms, st.dirty
    );
    println!(
        "  зеркало на носителе: {}, деградация: {}",
        if st.mirror_dirty { "отстаёт (барьер догонит)" } else { "в курсе" },
        if st.degraded { "да — предел термов исчерпан" } else { "нет" }
    );
    true
}

/// `search`: конъюнкция термов по именам и содержимому (§13).
fn search(vol: &mut Volume<FileDevice>, query: &str) -> bool {
    match vol.search(query.as_bytes(), false, 20) {
        Ok((hits, flags)) => {
            if hits.is_empty() {
                println!("ничего не найдено: {query:?}");
            }
            for h in &hits {
                let kind = if h.kind == 1 { "file" } else { "dir " };
                let path = String::from_utf8_lossy(&h.path);
                println!("  {kind}  {path:<40} вес={:<3} {} Б", h.score, h.size);
            }
            if flags & hlfs::index::SEARCH_DEGRADED != 0 {
                println!("  (индекс деградировал: предел термов тома исчерпан)");
            }
            true
        }
        Err(e) => fail(e),
    }
}

/// `trunc`: сменить размер файла (усечение/рост, §5).
fn trunc(vol: &mut Volume<FileDevice>, path: &str, size: u64) -> bool {
    let oe = match vol.resolve_path(path) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    match vol.truncate(oe.oid, size) {
        Ok(()) => {
            println!("усечён до {size} Б: {path}");
            true
        }
        Err(e) => fail(e),
    }
}
