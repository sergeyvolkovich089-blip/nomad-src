//! What a program does with `srv-pkg`, over std: the command `npkg`, a store.

use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::os::nomad::rt;
use std::os::nomad::rt::exec::{self, Console};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use fsabi as wire;
use nomad_pad::Pad;
use pkgabi::PKG_E_BUSY;

use crate::pkg_client::{PkgClient, PkgError};
use crate::real::{LANE_PKG, NomadPkg, Own, PageConn, pkg_service, service};

const SIGINT: u8 = 2;

/// This program's connection. `None`: it holds no `pkg` service.
pub fn connect() -> Option<NomadPkg> {
    let t = rt::tranche()?;
    PageConn::open(pkg_service(&t)?, Own::from_tranche(&t)?, LANE_PKG).map(PkgClient::new)
}

/// Opens a file in std's own session. The handle, a bare number, is good for
/// everybody who holds the sender of that session.
fn open(path: &str) -> Result<u64, u64> {
    let mut whole = [0; rt::fs::PAGE];
    let len = rt::process::absolute(path, &mut whole)?;
    let whole = std::str::from_utf8(&whole[..len]).map_err(|_| wire::FS_E_BAD_PATH)?;
    rt::fs::resolve(whole, true, &mut [0; rt::fs::PAGE], &mut false).map(|node| node.handle)
}

/// Opens the archives with this program's rights and begins their installation:
/// the number of the job.
pub fn install(pkg: &mut NomadPkg, files: &[&str]) -> Result<u64, String> {
    let handles = hand_over(pkg, files)?;
    pkg.change(0, &handles, &[]).map_err(|e| e.to_string())
}

/// Begins to take the index in `file`, found at `url`, of the repository `key`.
pub fn set_source(pkg: &mut NomadPkg, file: &str, url: &str, key: &str) -> Result<u64, String> {
    let handle = hand_over(pkg, &[file])?[0];
    pkg.set_source(handle, url, key).map_err(|e| e.to_string())
}

/// Opens files for the server to read.
fn hand_over(pkg: &mut NomadPkg, files: &[&str]) -> Result<Vec<u64>, String> {
    // The server reads the files later, so nobody closes the handles.
    let mut handles = Vec::new();
    for file in files {
        std::fs::metadata(file).map_err(|e| format!("{file}: {}", e.kind()))?;
        handles.push(open(file).map_err(|status| format!("{file}: cannot be opened (srv-fs: status {status})"))?);
    }
    // std's session is open by now, and the sender may go: once, for all the
    // later installations too.
    static GIVEN: AtomicBool = AtomicBool::new(false);
    if !GIVEN.swap(true, Ordering::Relaxed) {
        let door = rt::tranche().and_then(|t| service(&t, wire::FS_SERVICE_BRAND)).ok_or("no fs service")?;
        pkg.attach_fs(door).map_err(|e| e.to_string())?;
    }
    Ok(handles)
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

/// Starts a program of a package with its libraries, waits for its end and
/// gives its exit code, or 128 and the signal. Its services and its memory come
/// out of this program's own.
///
/// With a `window` in the shell the program gets one beside it, or, by the name
/// `!program`, the screen as a terminal. Without one its words go where this
/// program's go.
pub fn run(pkg: &mut NomadPkg, window: Option<&'static Pad>, program: &str, args: &[&str]) -> Result<u8, String> {
    let (console, program) = match program.strip_prefix('!') {
        Some(program) => (Console::Terminal, program),
        None => (Console::Pad, program),
    };
    // An installation may be putting another version in its place: before the
    // answer (BUSY), or between the answer and the start (not found, once).
    let mut missed = false;
    for _ in 0..200 {
        match pkg.prepare_run(program) {
            Err(PkgError::Status(PKG_E_BUSY)) => {}
            Err(e) => return Err(format!("{program}: {e}")),
            Ok(found) => {
                let bound = if found.lib_dir.is_empty() { Ok(()) } else { bind_libraries(&found.lib_dir) };
                let ended = match (bound, window) {
                    (Err(wire::FS_E_NOT_FOUND), _) => Err(io::Error::from(ErrorKind::NotFound)),
                    (Err(status), _) => return Err(format!("{program}: its libraries: srv-fs: status {status}")),
                    (Ok(()), Some(pad)) => on_console(pad, console, &found.bin_path, args),
                    (Ok(()), None) => Command::new(&found.bin_path).args(args).status().map(|s| s.code().unwrap_or(128 + 9) as u8),
                };
                match ended {
                    Err(e) if e.kind() == ErrorKind::NotFound && !missed => missed = true,
                    Err(e) => return Err(format!("{program}: {e}")),
                    Ok(code) => return Ok(code),
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err(format!("{program}: {}", PkgError::Status(PKG_E_BUSY)))
}

fn on_console(pad: &'static Pad, console: Console, path: &str, args: &[&str]) -> io::Result<u8> {
    let mut env: Vec<(OsString, OsString)> = std::env::vars_os().filter(|(key, _)| key != "PWD").collect();
    env.push(("PWD".into(), std::env::current_dir()?.into()));
    if console == Console::Terminal && env.iter().all(|(key, _)| key != "TERM") {
        env.push(("TERM".into(), "linux".into()));
    }
    let row = |(key, value): &(OsString, OsString)| [key.as_encoded_bytes(), b"=", value.as_encoded_bytes()].concat();
    let env: Vec<Vec<u8>> = env.iter().map(row).collect();
    let env: Vec<&[u8]> = env.iter().map(Vec::as_slice).collect();
    let argv: Vec<&[u8]> = [path].iter().chain(args).map(|arg| arg.as_bytes()).collect();

    let seen = pad.cancels();
    let name = path.rsplit('/').next().unwrap_or(path);
    let (sender, session) = pad.child(console == Console::Terminal, name).ok_or_else(|| io::Error::other("no place on the console"))?;
    let ended = exec::spawn_on_console(path, &argv, &env, console, sender).and_then(|pid| {
        let over = Arc::new(AtomicBool::new(false));
        let watched = over.clone();
        thread::spawn(move || {
            if pad.wait_cancel(seen, &watched) {
                let _ = exec::signal(pid, SIGINT);
            }
        });
        let word = exec::wait(pid);
        over.store(true, Ordering::Release);
        word
    });
    let code = ended.map(exit_code);
    pad.child_end(session, *code.as_ref().unwrap_or(&127));
    code.map_err(|e| match e {
        exec::Error::Fs(wire::FS_E_NOT_FOUND) => ErrorKind::NotFound.into(),
        e => io::Error::other(format!("{e:?}")),
    })
}

/// A death word as the shell reads it (native/nsh/src/main.c, death_status).
fn exit_code(word: u64) -> u8 {
    use exec::wire::*;
    match word & !PM_DEATH_MASK {
        PM_DEATH_KILL => 128 + 9,
        PM_DEATH_FAULT => 128 + 11,
        _ if word & PM_EXIT_SIGNALED != 0 => 128 + (word & 0x7F) as u8,
        _ => word as u8,
    }
}
