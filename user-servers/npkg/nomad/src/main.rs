//! `npkg`: the command, as a native application (`#![no_std] #![no_main]`).
//!
//! A client of `srv-pkg` like any store: it opens the archives with its own
//! rights, and what it asks for goes on without it once it is a job.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use nomad::birth::Birth;
use nomad::tranche::{ROLE_ARGV, Tranche};
use npkg_nomad::fs_client::FsClient;
use npkg_nomad::launcher::NomadLauncher;
use npkg_nomad::pkg_client::{Launch, PkgClient, PkgError};
use npkg_nomad::real::{LANE_FS, LANE_PKG, NomadPkg, Own, PageConn, nap, service};
use npkg_store::{FsError, LaunchSpec, PkgLauncher, StoreError};
use pkgabi::*;

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"npkg: panic");
    nomad::task::task_exit(101);
}

const USAGE: &str = "usage: npkg list | info <package> | files <package> | owner <path> | \
install <file.npk>... | remove <package>... | run <program>[/<executable>] [args...] | \
verify [package] | audit | generations | rollback <generation> | gc [keep] | jobs | cancel <job>";

fn say(msg: &str) {
    msg.lines().for_each(|line| nomad::log::log(line.as_bytes()));
}

fn fail(msg: &str, code: usize) -> ! {
    say(msg);
    nomad::task::task_exit(code);
}

fn number(arg: &str) -> Result<u64, String> {
    arg.parse().map_err(|_| format!("not a number: {arg}"))
}

/// The number of a job for people: the low half of its id.
fn short(job: u64) -> u64 {
    job & 0xFFFF_FFFF
}

/// What the program was started with.
struct Npkg {
    pkg: NomadPkg,
    own: Own,
    fs_door: Option<u64>,
    exec_door: Option<u64>,
    cwd: String,
}

impl Npkg {
    fn command(&mut self, args: &[&str]) -> Result<i32, String> {
        let words = |e: PkgError| e.to_string();
        let pkg = &mut self.pkg;
        let job = match *args {
            [] | ["list"] => {
                for line in pkg.list(false).map_err(words)?.lines() {
                    let mut fields = line.split('\t');
                    say(&format!("{} {}", fields.next().unwrap_or(""), fields.next().unwrap_or("")));
                }
                return Ok(0);
            }
            ["info", name] => return pkg.ask(PKG_OP_INFO, name).map(|text| say(&text)).map(|()| 0).map_err(words),
            ["files", name] => {
                for line in pkg.ask(PKG_OP_FILES, name).map_err(words)?.lines() {
                    say(line.split('\t').next().unwrap_or(""));
                }
                return Ok(0);
            }
            ["owner", path] => {
                let text = pkg.ask(PKG_OP_OWNER, path).map_err(words)?;
                say(&text.split('\t').take(2).collect::<Vec<_>>().join(" "));
                return Ok(0);
            }
            ["generations"] => {
                return pkg.ask(PKG_OP_GENERATIONS, "").map(|text| say(&text)).map(|()| 0).map_err(words);
            }
            ["jobs"] => {
                for job in pkg.jobs().map_err(words)? {
                    say(&format!("{} {} {}", short(job.id), kind_name(job.kind), state_text(&job)));
                }
                return Ok(0);
            }
            ["cancel", id] => {
                let id = number(id)?;
                let jobs = pkg.jobs().map_err(words)?;
                let job = jobs.iter().find(|job| short(job.id) == id).ok_or("no such job")?;
                return pkg.cancel(job.id).map(|()| 0).map_err(words);
            }
            ["run", program, ..] => return self.run(program, &args[1..]),
            ["install", ref files @ ..] if !files.is_empty() => self.install(files)?,
            ["remove", ref names @ ..] if !names.is_empty() => pkg.change(0, &[], names).map_err(words)?,
            ["verify"] => pkg.verify(None).map_err(words)?,
            ["verify", name] => pkg.verify(Some(name)).map_err(words)?,
            ["audit"] => pkg.audit().map_err(words)?,
            ["rollback", generation] => pkg.rollback(number(generation)?).map_err(words)?,
            ["gc"] => pkg.gc(5).map_err(words)?,
            ["gc", keep] => pkg.gc(number(keep)?).map_err(words)?,
            _ => return Err(USAGE.into()),
        };
        self.follow(job)
    }

    /// Shows how the job goes until it is over.
    fn follow(&mut self, job: u64) -> Result<i32, String> {
        let words = |e: PkgError| e.to_string();
        let mut info = self.pkg.job(job).map_err(words)?;
        let mut shown = String::new();
        while info.state < PKG_STATE_DONE {
            let text = state_text(&info);
            if text != shown {
                say(&format!("{} {text}", kind_name(info.kind)));
                shown = text;
            }
            info = self.pkg.wait(job, info.seq).map_err(words)?;
        }
        let text = self.pkg.job_text(job).map_err(words)?;
        match info.state {
            PKG_STATE_DONE => {
                say(&text);
                let faults = matches!(info.kind, PKG_KIND_VERIFY | PKG_KIND_AUDIT) && info.value != 0;
                Ok(i32::from(faults))
            }
            PKG_STATE_CANCELLED => Err(PkgError::Status(PKG_E_CANCELLED).to_string()),
            _ => Err(text),
        }
    }

    fn install(&mut self, files: &[&str]) -> Result<u64, String> {
        let door = self.fs_door.take().ok_or("no fs service")?;
        // This session goes on after its sender is given away.
        let fs = PageConn::open(door, self.own, LANE_FS).map(FsClient::new).ok_or("srv-fs refused")?;
        let mut handles = Vec::new();
        for file in files {
            let path = if file.starts_with('/') { String::from(*file) } else { format!("{}/{file}", self.cwd) };
            handles.push(fs.open(&path).map_err(|e| format!("{file}: {e}"))?);
        }
        self.pkg.attach_fs(door).map_err(|e| e.to_string())?;
        // The server reads the files later: the handles live as long as the
        // session, and the session as long as this program.
        core::mem::forget(fs);
        self.pkg.change(0, &handles, &[]).map_err(|e| e.to_string())
    }

    fn run(&mut self, program: &str, argv: &[&str]) -> Result<i32, String> {
        let door = self.fs_door.ok_or("no fs service")?;
        let exec = self.exec_door.ok_or("no srv-exec service")?;
        let fs = PageConn::open(door, self.own, LANE_FS).map(FsClient::new).ok_or("srv-fs refused")?;
        let mut launcher = NomadLauncher::connect(&fs, exec, self.own).ok_or("srv-exec refused")?;
        // An installation may be putting another version in its place.
        for _ in 0..200 {
            let found = match self.pkg.prepare_run(program) {
                Err(PkgError::Status(PKG_E_BUSY)) => {
                    nap(10);
                    continue;
                }
                other => other.map_err(|e| format!("{program}: {e}"))?,
            };
            match launcher.launch(&self.spec(program, argv, found)) {
                Err(StoreError::Fs(FsError::NotFound)) => nap(10),
                other => return other.map_err(|e| e.to_string()),
            }
        }
        Err(format!("{program}: {}", PkgError::Status(PKG_E_BUSY)))
    }

    fn spec(&self, program: &str, argv: &[&str], found: Launch) -> LaunchSpec {
        LaunchSpec {
            app_name: program.split('/').next().unwrap_or(program).into(),
            has_pinned_libs: !found.lib_dir.is_empty(),
            store_id: found.store_id,
            bin_path: found.bin_path,
            lib_dir: found.lib_dir,
            args: argv.iter().map(|arg| String::from(*arg)).collect(),
            env: Vec::new(),
            cwd: self.cwd.clone(),
        }
    }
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

/// Entered by `srv-exec`; the argument is the tranche's address.
#[unsafe(no_mangle)]
extern "C" fn _start(tranche_va: usize) -> ! {
    // SAFETY: the loader maps the tranche page for the process's life.
    if !unsafe { libmalloc::global::init_from_tranche(tranche_va) } {
        fail("npkg: no heap", 2);
    }
    // SAFETY: as above.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let Some(t) = Tranche::parse(page) else { fail("npkg: bad tranche", 2) };
    let Some(own) = Own::from_tranche(&t) else { fail("npkg: tranche incomplete", 2) };

    let birth = t.first(ROLE_ARGV).filter(|e| e.aux != 0 && e.badge > 0).and_then(|e| {
        // SAFETY: srv-exec maps the birth record at `aux`, `badge` bytes long.
        let blob = unsafe { core::slice::from_raw_parts(e.aux as *const u8, e.badge as usize) };
        Birth::parse(blob).ok()
    });
    let args: Vec<&str> = birth
        .iter()
        .flat_map(|b| b.args())
        .skip(1)
        .filter_map(|a| core::str::from_utf8(a).ok())
        .collect();
    let cwd = birth.as_ref().map_or("/", |b| b.cwd());

    let Some(pkg) = service(&t, PKG_SERVICE_BRAND) else { fail("npkg: no pkg service", 3) };
    let Some(pkg) = PageConn::open(pkg, own, LANE_PKG) else { fail("npkg: srv-pkg refused", 4) };
    let mut npkg = Npkg {
        pkg: PkgClient::new(pkg),
        own,
        fs_door: service(&t, fsabi::FS_SERVICE_BRAND),
        exec_door: service(&t, permabi::PM_SERVICE_BRAND),
        cwd: cwd.into(),
    };
    match npkg.command(&args) {
        Ok(code) => nomad::task::task_exit(code as usize),
        Err(msg) => fail(&format!("npkg: {msg}"), 1),
    }
}
