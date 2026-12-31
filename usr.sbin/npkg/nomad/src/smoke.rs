//! `pkg-smoke [directory]`: `srv-pkg` under a client that does more than one
//! thing at a time, on the packages of `usr.sbin/npkg/acceptance/make.py`. In one of
//! them it lies itself: `npkg run sleeper wait` goes on until Ctrl+C.

#![feature(nomad_ext, rustc_private)]

use std::process::ExitCode;
use std::time::{Duration, Instant};
use std::{fs, thread};

use npkg_nomad::pkg_client::PkgError;
use npkg_nomad::program;
use npkg_nomad::real::NomadPkg;
use nomad_pad::output;
use pkgabi::*;

type Step<T = ()> = Result<T, String>;

fn say(line: &str) {
    println!("{line}");
    std::os::nomad::rt::nomad::log::log(line.as_bytes());
}

fn text(e: PkgError) -> String {
    e.to_string()
}

fn check(ok: bool, what: &str) -> Step {
    if ok { Ok(()) } else { Err(what.into()) }
}

struct Smoke {
    pkg: NomadPkg,
    dir: String,
}

impl Smoke {
    fn install(&mut self, files: &[&str]) -> Step<u64> {
        let files: Vec<String> = files.iter().map(|file| format!("{}/{file}.npk", self.dir)).collect();
        program::install(&mut self.pkg, &files.iter().map(String::as_str).collect::<Vec<_>>())
    }

    /// The state in which the job ends, and its text.
    fn end(&mut self, job: u64) -> Step<(u64, String)> {
        let mut info = self.pkg.job(job).map_err(text)?;
        while info.state < PKG_STATE_DONE {
            info = self.pkg.wait(job, info.seq).map_err(text)?;
        }
        Ok((info.state, self.pkg.job_text(job).map_err(text)?))
    }

    fn done(&mut self, job: u64) -> Step {
        match self.end(job)? {
            (PKG_STATE_DONE, _) => Ok(()),
            (state, text) => Err(format!("state {state}: {text}")),
        }
    }

    /// The version in use, by the list.
    fn version(&mut self, name: &str) -> Step<Option<String>> {
        let list = self.pkg.list(false).map_err(text)?;
        let mut lines = list.lines().map(|line| line.split('\t').collect::<Vec<_>>());
        Ok(lines.find(|line| line[0] == name).map(|line| line[1].into()))
    }

    fn expect(&mut self, name: &str, version: Option<&str>) -> Step {
        let found = self.version(name)?;
        check(found.as_deref() == version, &format!("{name} is {found:?}, not {version:?}"))
    }

    /// The program of version `version` is the one that runs.
    fn runs(&mut self, version: &str) -> Step {
        self.expect("dyn", Some(version))?;
        let file = fs::read_to_string("/apps/dyn/res/version").map_err(|e| format!("/apps/dyn: {e}"))?;
        check(file == version, "the file of another version")?;
        let code = program::run(&mut self.pkg, output::open(), "dyn", &[])?;
        check(code == 0, &format!("dyn {version} ended with {code}"))
    }

    /// While an archive is being installed, the others get their answers.
    fn progress(&mut self) -> Step {
        let job = self.install(&["big-1.0"])?;
        let (mut asked, mut longest) = (0, Duration::ZERO);
        loop {
            let start = Instant::now();
            self.version("dyn")?;
            longest = longest.max(start.elapsed());
            if self.pkg.job(job).map_err(text)?.state >= PKG_STATE_DONE {
                break;
            }
            asked += 1;
            thread::sleep(Duration::from_millis(5));
        }
        self.done(job)?;
        say(&format!("pkg-smoke: {asked} lists during the job, the longest {} ms", longest.as_millis()));
        check(asked > 0, "the job was over at once")?;
        self.expect("big", Some("1.0"))
    }

    /// A job stops in the middle of its writing and leaves nothing behind.
    fn cancel(&mut self) -> Step {
        let job = self.install(&["huge-1.0"])?;
        let mut info = self.pkg.job(job).map_err(text)?;
        while info.phase != PKG_PHASE_STORE || info.done == 0 {
            check(info.state < PKG_STATE_DONE, "over before it could be cancelled")?;
            info = self.pkg.wait(job, info.seq).map_err(text)?;
        }
        self.pkg.cancel(job).map_err(text)?;
        let (state, _) = self.end(job)?;
        check(state == PKG_STATE_CANCELLED, "the job went on")?;
        self.expect("huge", None)
    }

    fn refused(&mut self, file: &str) -> Step {
        let job = self.install(&[file])?;
        let (state, reason) = self.end(job)?;
        say(&format!("pkg-smoke: {file}: {}", reason.trim_end()));
        check(state == PKG_STATE_FAILED, "it was installed")
    }

    fn all(&mut self) -> Step {
        let job = self.install(&["libsmoke-1.0", "dyn-1.0"])?;
        self.done(job)?;
        self.runs("1.0")?;
        say("PKG-INSTALL-OK");
        self.progress()?;
        say("PKG-PROGRESS-OK");
        self.cancel()?;
        say("PKG-CANCEL-OK");
        for file in ["damaged", "stranger-1.0"] {
            self.refused(file)?;
        }
        self.runs("1.0")?;
        say("PKG-REFUSED-OK");

        let before = self.pkg.ask(PKG_OP_GENERATIONS, "").map_err(text)?;
        let before = before.lines().find(|line| line.split('\t').nth(3) == Some("current"));
        let before = before.and_then(|line| line.split('\t').next()?.parse().ok()).ok_or("no current generation")?;
        let job = self.install(&["dyn-2.0"])?;
        self.done(job)?;
        self.runs("2.0")?;
        let job = self.pkg.rollback(before).map_err(text)?;
        self.done(job)?;
        self.runs("1.0")?;
        say("PKG-ROLLBACK-OK");

        // Nobody but srv-pkg writes there, not even an administrator.
        for path in ["/apps/mine", "/apps/dyn/res/version", "/apps/.db/state.db"] {
            check(fs::write(path, "x").is_err(), &format!("{path} was written"))?;
        }
        check(fs::remove_file("/apps/dyn/res/version").is_err(), "a program's file was removed")?;
        say("PKG-GUARD-OK");

        let job = self.pkg.change(0, &[], &["dyn", "big"]).map_err(text)?;
        self.done(job)?;
        self.expect("dyn", None)?;
        check(fs::metadata("/apps/dyn").is_err(), "/apps/dyn is still there")?;
        let job = self.pkg.verify(None).map_err(text)?;
        self.done(job)?;
        say("PKG-REMOVE-OK");
        Ok(())
    }
}

fn main() -> ExitCode {
    output::open();
    let dir = std::env::args().nth(1).unwrap_or_else(|| "/home/sergey/pkg".into());
    if dir == "wait" {
        println!("Ctrl+C ends this");
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }
    let result = match program::connect() {
        Some(pkg) => Smoke { pkg, dir }.all(),
        None => Err("srv-pkg cannot be reached".into()),
    };
    match result {
        Ok(()) => {
            say("PKG-SMOKE-OK");
            ExitCode::SUCCESS
        }
        Err(why) => {
            say(&format!("PKG-SMOKE-FAIL: {why}"));
            ExitCode::FAILURE
        }
    }
}
