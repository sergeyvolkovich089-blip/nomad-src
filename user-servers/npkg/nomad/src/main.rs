//! `npkg`: the command, as a native application (`#![no_std] #![no_main]`).
//!
//! Works on the store directly, with its own `fs` door and `srv-keys`' verdicts.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use nomad::birth::Birth;
use nomad::tranche::{ROLE_ARGV, Tranche};
use npkg_nomad::fs_client::FsClient;
use npkg_nomad::keys_client::KeysClient;
use npkg_nomad::launcher::NomadLauncher;
use npkg_nomad::real::{LANE_FS, LANE_KEYS, NomadFs, NomadKeys, Own, PageConn, now_1601_ns, service};
use npkg_store::{InstallOptions, PkgFs, StoreEngine, TxnAction, TxnOptions};

#[global_allocator]
static HEAP: libmalloc::global::System = libmalloc::global::System;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    nomad::log::log(b"npkg: panic");
    nomad::task::task_exit(101);
}

const USAGE: &str = "usage: npkg install <file.npk>... | remove <app>... | run <app>[/<exe>] [args...] | \
list | files <app> | owner <path> | verify [app] | audit | rollback <generation> | gc [keep]";

fn say(msg: &str) {
    nomad::log::log(msg.as_bytes());
}

fn fail(msg: &str, code: usize) -> ! {
    say(msg);
    nomad::task::task_exit(code);
}

type Engine = StoreEngine<NomadFs, NomadKeys>;

fn text(e: impl core::fmt::Display) -> String {
    format!("{e}")
}

fn number(arg: Option<&&str>) -> Result<Option<u64>, String> {
    arg.map(|s| s.parse().map_err(|_| format!("not a number: {s}"))).transpose()
}

fn command(engine: &mut Engine, args: &[&str], cwd: &str, exec: Option<u64>, own: Own) -> Result<i32, String> {
    let now = now_1601_ns();
    let (cmd, rest) = args.split_first().map_or(("list", args), |(cmd, rest)| (*cmd, rest));
    match cmd {
        "install" | "remove" if !rest.is_empty() => {
            let mut actions = Vec::new();
            for arg in rest {
                actions.push(match cmd {
                    "install" => TxnAction::Install(engine.fs.read_file(arg).map_err(|e| format!("{arg}: {e}"))?),
                    _ => TxnAction::Remove(String::from(*arg)),
                });
            }
            let install = InstallOptions { now_ns: now, ..InstallOptions::default() };
            let report = engine.execute_txn(&actions, &TxnOptions { dry_run: false, install }).map_err(text)?;
            say(&format!("{} installed, {} removed", report.installed.len(), report.removed.len()));
        }
        "run" if !rest.is_empty() => {
            let (app, exe) = match rest[0].split_once('/') {
                Some((app, exe)) => (app, Some(exe)),
                None => (rest[0], None),
            };
            let exec = exec.ok_or("no srv-exec service")?;
            let argv = rest.iter().map(|a| String::from(*a)).collect();
            let spec = engine.prepare_launch(app, exe, argv, Vec::new(), String::from(cwd), now).map_err(text)?;
            let mut launcher = NomadLauncher::connect(&engine.fs, exec, own).ok_or("srv-exec refused")?;
            return npkg_store::PkgLauncher::launch(&mut launcher, &spec).map_err(text);
        }
        "list" => {
            for app in engine.list_apps() {
                say(&format!("{} {}", app.app_name, app.version));
            }
        }
        "files" if rest.len() == 1 => {
            for file in engine.query_files(rest[0]).map_err(text)? {
                say(&file.rel_path);
            }
        }
        "owner" if rest.len() == 1 => match engine.query_owner(rest[0]).map_err(text)? {
            Some(owner) => say(&format!("{} {}", owner.name, owner.version)),
            None => return Err(format!("no package owns {}", rest[0])),
        },
        "verify" => {
            let report = engine.verify(rest.first().copied()).map_err(text)?;
            report.failures.iter().for_each(|f| say(f));
            say(&format!("{} files checked, {} failures", report.checked_files, report.failures.len()));
            return Ok(i32::from(!report.is_ok()));
        }
        "audit" => {
            let report = engine.audit(now).map_err(text)?;
            for e in &report.entries {
                say(&format!("{} {}: {}", e.state.as_str(), e.store_id, e.detail));
            }
            return Ok(i32::from(report.has_critical_issues()));
        }
        "rollback" if rest.len() == 1 => {
            let target = number(rest.first())?.unwrap_or(0);
            let generation = engine.rollback(target, now).map_err(text)?;
            say(&format!("generation {generation}"));
        }
        "gc" => {
            let report = engine.gc(number(rest.first())?.unwrap_or(5) as usize).map_err(text)?;
            say(&format!("{} removed, {} kept", report.removed_store_ids.len(), report.kept_store_ids));
        }
        _ => return Err(String::from(USAGE)),
    }
    Ok(0)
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

    let Some(fs) = service(&t, fsabi::FS_SERVICE_BRAND) else { fail("npkg: no fs service", 3) };
    // Nothing is trusted without srv-keys.
    let Some(keys) = service(&t, keysabi::KEYS_SERVICE_BRAND) else { fail("npkg: no keys service", 4) };
    let Some(fs) = PageConn::open(fs, own, LANE_FS) else { fail("npkg: srv-fs refused", 5) };
    let Some(keys) = PageConn::open(keys, own, LANE_KEYS) else { fail("npkg: srv-keys refused", 6) };

    let mut engine = StoreEngine::new(FsClient::new(fs), KeysClient::new(keys));
    if let Err(e) = engine.init() {
        fail(&format!("npkg: store: {e}"), 1);
    }
    match command(&mut engine, &args, cwd, service(&t, permabi::PM_SERVICE_BRAND), own) {
        Ok(code) => nomad::task::task_exit(code as usize),
        Err(msg) => fail(&format!("npkg: {msg}"), 1),
    }
}
