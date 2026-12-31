//! `npkg`: the command.
//!
//! A client of `srv-pkg` like any store: it opens the archives with its own
//! rights. Once the server has read them, the job goes on without it.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use npkg_nomad::pkg_client::PkgError;
use npkg_nomad::program;
use npkg_nomad::repos::{self, Offers, Source, fingerprint};
use npkg_nomad::real::NomadPkg;
use nomad_pad::{Style, output};
use npkg_format::hex_encode;
use npkg_format::index::{Entry, Index};
use pkgabi::*;

const USAGE: &str = "usage: npkg list | info <package> | files <package> | owner <path> | \
install <package or file.npk>... | remove <package>... | run [!]<program>[/<executable>] [args...] | \
verify [package] | audit | generations | rollback <generation> | gc [keep] | jobs | cancel <job>
repositories: npkg sources | source add <address> [fingerprint] | source remove <name> | \
update | search [words...] | upgrade";

fn number(arg: &str) -> Result<u64, String> {
    arg.parse().map_err(|_| format!("not a number: {arg}"))
}

fn words(e: PkgError) -> String {
    e.to_string()
}

/// The number of a job for people: the low half of its id.
fn short(job: u64) -> u64 {
    job & 0xFFFF_FFFF
}

/// The columns of the lines that people read, the first ones.
fn show(text: &str, columns: usize) {
    for line in text.lines() {
        println!("{}", line.split('\t').take(columns).collect::<Vec<_>>().join(" "));
    }
}

fn command(pkg: &mut NomadPkg, args: &[&str]) -> Result<u8, String> {
    let job = match *args {
        [] | ["list"] => {
            let text = pkg.list(false).map_err(words)?;
            show(if text.is_empty() { "no packages" } else { &text }, 2);
            return Ok(0);
        }
        ["info", name] => return ask(pkg, PKG_OP_INFO, name, 1),
        ["files", name] => return ask(pkg, PKG_OP_FILES, name, 1),
        ["owner", path] => return ask(pkg, PKG_OP_OWNER, path, 2),
        ["generations"] => {
            for line in pkg.ask(PKG_OP_GENERATIONS, "").map_err(words)?.lines() {
                if let [number, time, programs, current, note] = line.split('\t').collect::<Vec<_>>()[..] {
                    let mark = if current == "current" { '*' } else { ' ' };
                    println!("{mark} {number}  {}  programs: {programs}  {note}", date(time.parse().unwrap_or(0)));
                }
            }
            return Ok(0);
        }
        ["jobs"] => {
            for job in pkg.jobs().map_err(words)? {
                println!("{} {} {}", short(job.id), kind_name(job.kind), state_text(&job));
            }
            return Ok(0);
        }
        ["cancel", id] => {
            let id = number(id)?;
            let jobs = pkg.jobs().map_err(words)?;
            let job = jobs.iter().find(|job| short(job.id) == id).ok_or("no such job")?;
            return pkg.cancel(job.id).map(|()| 0).map_err(words);
        }
        ["run", program, ..] => return program::run(pkg, output::open(), program, &args[2..]),
        ["install", ref names @ ..] if !names.is_empty() => return install(pkg, names),
        ["sources"] => {
            let sources = sources(pkg)?;
            if sources.is_empty() {
                println!("no repositories");
            }
            for s in sources {
                println!("{}  {} packages, edition {}  {}", s.name, s.packages, s.serial, s.url);
            }
            return Ok(0);
        }
        ["source", "add", url] => {
            let (_, index) = repos::fetch_index(url)?;
            println!("{}, {} packages. Its key is", index.name, index.entries.len());
            println!("    {}", fingerprint(&index.key));
            println!("If that is what the repository's owner tells, add it:");
            println!("    npkg source add {url} {}", fingerprint(&index.key));
            return Ok(0);
        }
        ["source", "add", url, ref said @ ..] => {
            let key = repos::fetch_index(url)?.1.key;
            if !repos::is_key(&key, &said.concat()) {
                return Err(format!("{url} has another key, {}", fingerprint(&key)));
            }
            return take_index(pkg, url, &hex_encode(&key));
        }
        ["source", "remove", name] => {
            let sources = sources(pkg)?;
            let found: Vec<&Source> = sources.iter().filter(|s| s.name == name || s.url == name || s.key == name).collect();
            let [source] = found[..] else {
                return Err(format!("{name}: {} repositories are called so, give the address", found.len()));
            };
            pkg.remove_source(&source.key).map_err(words)?
        }
        ["update"] => {
            let mut code = 0;
            for source in sources(pkg)? {
                if let Err(e) = take_index(pkg, &source.url, &source.key) {
                    fail(&format!("{}: {e}", source.name));
                    code = 1;
                }
            }
            return Ok(code);
        }
        ["search", ref words @ ..] => {
            let (_, offers) = offers(pkg)?;
            for (_, e) in offers.search(words) {
                println!("{} {}  {}", e.name, e.version, if e.summary.is_empty() { &e.title } else { &e.summary });
            }
            return Ok(0);
        }
        ["upgrade"] => {
            let (sources, offers) = offers(pkg)?;
            let installed = repos::parse_installed(&pkg.list(false).map_err(words)?);
            let names: Vec<&str> = offers.updates(&installed).iter().map(|(_, e)| e.name.as_str()).collect();
            if names.is_empty() {
                println!("everything is up to date");
                return Ok(0);
            }
            return fetch_and_install(pkg, &sources, &offers.plan(&names, &installed)?, &[]);
        }
        ["remove", ref names @ ..] if !names.is_empty() => pkg.change(0, &[], names).map_err(words)?,
        ["verify"] => pkg.verify(None).map_err(words)?,
        ["verify", name] => pkg.verify(Some(name)).map_err(words)?,
        ["audit"] => pkg.audit().map_err(words)?,
        ["rollback", generation] => pkg.rollback(number(generation)?).map_err(words)?,
        ["gc"] => pkg.gc(5).map_err(words)?,
        ["gc", keep] => pkg.gc(number(keep)?).map_err(words)?,
        _ => return Err(USAGE.into()),
    };
    follow(pkg, job)
}

fn sources(pkg: &mut NomadPkg) -> Result<Vec<Source>, String> {
    pkg.sources().map(|text| repos::parse_sources(&text)).map_err(words)
}

fn offers(pkg: &mut NomadPkg) -> Result<(Vec<Source>, Offers), String> {
    let sources = sources(pkg)?;
    let read = |s: &Source| Index::parse(&pkg.index(&s.key).map_err(words)?).map_err(|e| format!("{}: {e}", s.name));
    let indexes = sources.iter().map(read).collect::<Result<_, String>>()?;
    Ok((sources, Offers::new(indexes)))
}

/// A file of this program's own while the server reads it.
struct Temporary(PathBuf);

impl Temporary {
    fn new(name: &str, bytes: &[u8]) -> Result<Self, String> {
        let path = PathBuf::from(format!("/tmp/npkg-{}-{name}", std::process::id()));
        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self(path))
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap_or("")
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn take_index(pkg: &mut NomadPkg, url: &str, key: &str) -> Result<u8, String> {
    let (text, index) = repos::fetch_index(url)?;
    let file = Temporary::new("index", &text)?;
    let job = program::set_source(pkg, file.path(), url, key)?;
    let code = follow(pkg, job)?;
    println!("{}: {} packages, edition {}", index.name, index.entries.len(), index.serial);
    Ok(code)
}

/// Files are what looks like a path; all else is asked from the repositories.
fn install(pkg: &mut NomadPkg, words: &[&str]) -> Result<u8, String> {
    let (files, names): (Vec<&str>, Vec<&str>) = words.iter().partition(|w| w.contains('/') || w.ends_with(".npk"));
    if names.is_empty() {
        let job = program::install(pkg, &files)?;
        return follow(pkg, job);
    }
    let (sources, offers) = offers(pkg)?;
    let installed = repos::parse_installed(&pkg.list(false).map_err(self::words)?);
    fetch_and_install(pkg, &sources, &offers.plan(&names, &installed)?, &files)
}

fn fetch_and_install(pkg: &mut NomadPkg, sources: &[Source], plan: &[&(usize, Entry)], files: &[&str]) -> Result<u8, String> {
    let mut fetched = Vec::new();
    for (at, entry) in plan {
        println!("fetching {} {}, {} KiB", entry.name, entry.version, entry.size.div_ceil(1024));
        let bytes = repos::fetch_archive(&sources[*at].url, entry)?;
        fetched.push(Temporary::new(&format!("{}.npk", entry.name), &bytes)?);
    }
    let all: Vec<&str> = fetched.iter().map(Temporary::path).chain(files.iter().copied()).collect();
    let job = program::install(pkg, &all)?;
    follow(pkg, job)
}

fn ask(pkg: &mut NomadPkg, op: u64, query: &str, columns: usize) -> Result<u8, String> {
    pkg.ask(op, query).map(|text| show(&text, columns)).map(|()| 0).map_err(words)
}

/// Shows how the job goes until it is over: every phase, and a long one again
/// each second.
fn follow(pkg: &mut NomadPkg, job: u64) -> Result<u8, String> {
    let mut info = pkg.job(job).map_err(words)?;
    let mut shown: Option<(u64, Instant)> = None;
    while info.state < PKG_STATE_DONE {
        if shown.is_none_or(|(phase, at)| phase != info.phase || at.elapsed() >= Duration::from_secs(1)) {
            println!("{} {}", kind_name(info.kind), state_text(&info));
            shown = Some((info.phase, Instant::now()));
        }
        info = pkg.wait(job, info.seq).map_err(words)?;
    }
    let text = pkg.job_text(job).map_err(words)?;
    match info.state {
        PKG_STATE_DONE => {
            show(&text, 3);
            let faults = matches!(info.kind, PKG_KIND_VERIFY | PKG_KIND_AUDIT) && info.value != 0;
            if info.kind == PKG_KIND_VERIFY && !faults {
                println!("every file is as it was installed");
            }
            Ok(u8::from(faults))
        }
        PKG_STATE_CANCELLED => Err(words(PkgError::Status(PKG_E_CANCELLED))),
        _ => Err(text.trim_end().into()),
    }
}

/// `2026-12-28 06:45` (UTC) of nanoseconds since 1601.
fn date(ns: u64) -> String {
    let minutes = ns / 60_000_000_000;
    let (mut day, mut year) = (minutes / 1440, 1601);
    let leap = |year: u64| u64::from(year.is_multiple_of(4) && !year.is_multiple_of(100) || year.is_multiple_of(400));
    while day >= 365 + leap(year) {
        day -= 365 + leap(year);
        year += 1;
    }
    let mut month = 0;
    for days in [31, 28 + leap(year), 31, 30, 31, 30, 31, 31, 30, 31, 30] {
        if day < days {
            break;
        }
        day -= days;
        month += 1;
    }
    format!("{year}-{:02}-{:02} {:02}:{:02}", month + 1, day + 1, minutes / 60 % 24, minutes % 60)
}

fn kind_name(kind: u64) -> &'static str {
    match kind {
        PKG_KIND_TXN => "change",
        PKG_KIND_ROLLBACK => "rollback",
        PKG_KIND_GC => "gc",
        PKG_KIND_TEST => "test",
        PKG_KIND_VERIFY => "verify",
        PKG_KIND_AUDIT => "audit",
        PKG_KIND_INSPECT => "inspect",
        PKG_KIND_SOURCE => "repository",
        _ => "job",
    }
}

fn state_text(job: &JobInfo) -> String {
    let state = match job.state {
        PKG_STATE_QUEUED => "waits",
        PKG_STATE_DONE => "done",
        PKG_STATE_FAILED => "failed",
        PKG_STATE_CANCELLED => "cancelled",
        _ => match job.phase {
            PKG_PHASE_READ => "reading",
            PKG_PHASE_CHECK => "checking",
            PKG_PHASE_STORE => "writing",
            PKG_PHASE_STAGE => "laying out",
            PKG_PHASE_SWITCH => "switching over",
            PKG_PHASE_SWEEP => "cleaning up",
            PKG_PHASE_UNDO => "putting right",
            _ => "begins",
        },
    };
    match job.done.saturating_mul(100).checked_div(job.total) {
        Some(percent @ 1..) => format!("{state} {percent}%"),
        _ => state.into(),
    }
}

fn fail(msg: &str) {
    match output::open() {
        Some(window) => _ = window.text(Style::Error, &format!("npkg: {msg}")),
        None => eprintln!("npkg: {msg}"),
    }
}

fn main() -> ExitCode {
    output::open();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let Some(mut pkg) = program::connect() else {
        fail("srv-pkg cannot be reached");
        return ExitCode::from(4);
    };
    match command(&mut pkg, &args) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            fail(&msg);
            ExitCode::FAILURE
        }
    }
}
