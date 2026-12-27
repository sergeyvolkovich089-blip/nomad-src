//! `npkg`: the command.
//!
//! A client of `srv-pkg` like any store: it opens the archives with its own
//! rights. Once the server has read them, the job goes on without it.

#![feature(nomad_ext, rustc_private)]

use std::io::{self, ErrorKind};
use std::os::nomad::rt;
use std::process::{Command, ExitCode};
use std::thread;
use std::time::Duration;

use fsabi as wire;
use npkg_nomad::pkg_client::{PkgClient, PkgError};
use npkg_nomad::real::{LANE_PKG, NomadPkg, Own, PageConn, service};
use pkgabi::*;

const USAGE: &str = "usage: npkg list | info <package> | files <package> | owner <path> | \
install <file.npk>... | remove <package>... | run <program>[/<executable>] [args...] | \
verify [package] | audit | generations | rollback <generation> | gc [keep] | jobs | cancel <job>";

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
        [] | ["list"] => return pkg.list(false).map(|text| show(&text, 2)).map(|()| 0).map_err(words),
        ["info", name] => return ask(pkg, PKG_OP_INFO, name, 1),
        ["files", name] => return ask(pkg, PKG_OP_FILES, name, 1),
        ["owner", path] => return ask(pkg, PKG_OP_OWNER, path, 2),
        ["generations"] => return ask(pkg, PKG_OP_GENERATIONS, "", 5),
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
        ["run", program, ..] => return run(pkg, program, &args[2..]),
        ["install", ref files @ ..] if !files.is_empty() => install(pkg, files)?,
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

fn ask(pkg: &mut NomadPkg, op: u64, query: &str, columns: usize) -> Result<u8, String> {
    pkg.ask(op, query).map(|text| show(&text, columns)).map(|()| 0).map_err(words)
}

/// Shows how the job goes until it is over.
fn follow(pkg: &mut NomadPkg, job: u64) -> Result<u8, String> {
    let mut info = pkg.job(job).map_err(words)?;
    let mut shown = String::new();
    while info.state < PKG_STATE_DONE {
        let text = state_text(&info);
        if text != shown {
            println!("{} {text}", kind_name(info.kind));
            shown = text;
        }
        info = pkg.wait(job, info.seq).map_err(words)?;
    }
    let text = pkg.job_text(job).map_err(words)?;
    match info.state {
        PKG_STATE_DONE => {
            show(&text, 3);
            Ok(u8::from(matches!(info.kind, PKG_KIND_VERIFY | PKG_KIND_AUDIT) && info.value != 0))
        }
        PKG_STATE_CANCELLED => Err(words(PkgError::Status(PKG_E_CANCELLED))),
        _ => Err(text.trim_end().into()),
    }
}

/// Opens a file in std's own session. The handle, a bare number, is good for
/// everybody who holds the sender of that session.
fn open(path: &str) -> Result<u64, u64> {
    let mut whole = [0; rt::fs::PAGE];
    let len = rt::process::absolute(path, &mut whole)?;
    let whole = std::str::from_utf8(&whole[..len]).map_err(|_| wire::FS_E_BAD_PATH)?;
    rt::fs::resolve(whole, true, &mut [0; rt::fs::PAGE], &mut false).map(|node| node.handle)
}

fn install(pkg: &mut NomadPkg, files: &[&str]) -> Result<u64, String> {
    // std's session opens here at the latest: afterwards its sender is gone.
    // The server reads the files later, so nobody closes the handles.
    let mut handles = Vec::new();
    for file in files {
        handles.push(open(file).map_err(|status| format!("{file}: cannot be opened (srv-fs: status {status})"))?);
    }
    let door = rt::tranche().and_then(|t| service(&t, wire::FS_SERVICE_BRAND)).ok_or("no fs service")?;
    pkg.attach_fs(door).map_err(words)?;
    pkg.change(0, &handles, &[]).map_err(words)
}

/// Puts the directory `dir` in the place of `/lib`, for this program and those
/// it starts from now on: a launch passes the view of the files on.
fn bind_libraries(dir: &str) -> Result<(), u64> {
    let handle = open(dir)?;
    rt::fs::with(|fs| {
        let bound = fs.strings("/lib", None).and_then(|()| fs.call(wire::FS_OP_MOUNT, handle, 0, true));
        let _ = fs.call(wire::FS_OP_CLOSE, handle, 0, false);
        bound.map(|_| ())
    })
}

fn run(pkg: &mut NomadPkg, program: &str, args: &[&str]) -> Result<u8, String> {
    // An installation may be putting another version in its place: before the
    // answer (BUSY), or between the answer and the start (not found, once).
    let mut missed = false;
    for _ in 0..200 {
        match pkg.prepare_run(program) {
            Err(PkgError::Status(PKG_E_BUSY)) => {}
            Err(e) => return Err(format!("{program}: {e}")),
            Ok(found) => {
                let bound = if found.lib_dir.is_empty() { Ok(()) } else { bind_libraries(&found.lib_dir) };
                let status = match bound {
                    Ok(()) => Command::new(&found.bin_path).args(args).status(),
                    Err(wire::FS_E_NOT_FOUND) => Err(io::Error::from(ErrorKind::NotFound)),
                    Err(status) => return Err(format!("{program}: its libraries: srv-fs: status {status}")),
                };
                match status {
                    Err(e) if e.kind() == ErrorKind::NotFound && !missed => missed = true,
                    Err(e) => return Err(format!("{program}: {e}")),
                    Ok(status) => return Ok(status.code().map_or(1, |code| code as u8)),
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!("{program}: {}", PkgError::Status(PKG_E_BUSY)))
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
        // Tens are enough for a log.
        Some(percent) => format!("{state} {}%", percent / 10 * 10),
        None => state.into(),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let connect = || {
        let t = rt::tranche()?;
        PageConn::open(service(&t, PKG_SERVICE_BRAND)?, Own::from_tranche(&t)?, LANE_PKG).map(PkgClient::new)
    };
    let Some(mut pkg) = connect() else {
        eprintln!("npkg: srv-pkg cannot be reached");
        return ExitCode::from(4);
    };
    match command(&mut pkg, &args) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("npkg: {msg}");
            ExitCode::FAILURE
        }
    }
}
