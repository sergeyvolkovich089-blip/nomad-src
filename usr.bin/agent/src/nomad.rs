//! The system's side: the shell's pad, the process view, the entropy.
use std::fmt::Write;
use std::os::nomad::rt::{exec, nomad};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use nomad::SysResult;
use nomad_pad::{Answer, Pad};

use crate::ui::{Input, Screen, Style};

fn random(out: &mut [u8]) -> Result<(), getrandom::Error> {
    nomad::random::fill(out).map_err(|_| getrandom::Error::UNSUPPORTED)
}
// ring's randomness on a target the crate does not know.
getrandom::register_custom_getrandom!(random);

struct Window(Pad);

impl Screen for Window {
    fn text(&self, style: Style, text: &str) {
        let style = match style {
            Style::Normal => nomad_pad::Style::Normal,
            Style::Dim => nomad_pad::Style::Dim,
            Style::Strong => nomad_pad::Style::Strong,
            Style::Error => nomad_pad::Style::Error,
            Style::Ok => nomad_pad::Style::Ok,
        };
        self.0.text(style, text);
    }
    fn ask(&self, prompt: &str, secret: bool) -> Input {
        match self.0.ask(prompt, secret) {
            Answer::Line(line) => Input::Line(line),
            Answer::Escape => Input::Escape,
            Answer::Gone => Input::Gone,
        }
    }
}

pub fn screen() -> Option<Arc<dyn Screen>> {
    Some(Arc::new(Window(Pad::open()?)))
}

/// What a program needs to run, to read only: the installed programs with
/// their libraries and settings, no user's files.
const INSTALLED: [&str; 11] = [
    "/system/binaries",
    "/system/configs",
    "/system/lib",
    "/system/giraffa",
    "/system/posix/bin",
    "/system/posix/etc",
    "/system/posix/lib",
    "/system/posix/usr",
    "/lib",
    "/apps",
    "/games",
];

/// The compilers in the user's own folder: the programs read them too, from
/// whatever directory the user works in.
fn sdk(cwd: &Path) -> Option<PathBuf> {
    let sdk = Path::new(&std::env::var_os("HOME")?).join("sdk");
    // Inside the working directory it is theirs already.
    (sdk.is_dir() && !sdk.starts_with(cwd)).then_some(sdk)
}

/// The folder for the temporary files of the programs started here:
/// compilers do not work without one. It is this agent's own, of /tmp they
/// see nothing else.
static SCRATCH: OnceLock<PathBuf> = OnceLock::new();

pub fn scratch() -> Option<&'static Path> {
    SCRATCH.get().map(PathBuf::as_path)
}

fn new_scratch() -> std::io::Result<PathBuf> {
    let mut n = std::process::id();
    loop {
        let dir = PathBuf::from(format!("/tmp/agent-{n}"));
        match std::fs::create_dir(&dir) {
            // One that an agent before this left is not ours to open.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n = n.wrapping_add(1),
            made => return made.map(|()| dir),
        }
    }
}

/// From here on the programs this one starts, and all they start, have no
/// network and see `cwd`, their temporary folder and the installed programs
/// alone. The system holds them to it: nothing may be started if it does not
/// take the order.
pub fn fence(cwd: &Path) -> Result<(), String> {
    exec::withhold(exec::wire::RIGHT_NET);
    let scope = |dir: &str, read_only| exec::scope(dir, read_only).map_err(|e| format!("{dir}: {e:?}"));
    scope(cwd.to_str().ok_or("its name is not UTF-8")?, false)?;
    let dir = new_scratch().map_err(|e| format!("no temporary folder: {e}"))?;
    let dir = SCRATCH.get_or_init(|| dir);
    scope(dir.to_str().ok_or("the temporary folder's name is not UTF-8")?, false)?;
    if let Some(sdk) = sdk(cwd) {
        scope(sdk.to_str().ok_or("the SDK's name is not UTF-8")?, true)?;
    }
    INSTALLED.iter().filter(|dir| Path::new(dir).is_dir()).try_for_each(|dir| scope(dir, true))
}

fn ok(r: SysResult) -> u64 {
    match r {
        SysResult::Ok(v) => v as u64,
        SysResult::Err(_) => 0,
    }
}

/// The machine and its programs, as the kernel and the process manager
/// count them.
pub fn status() -> String {
    let per_second = ok(nomad::time::time_freq()).max(1);
    let mut out = String::new();
    let _ = writeln!(out, "uptime: {} s", ok(nomad::time::time_boot()) / per_second);
    if let Ok((free, all)) = nomad::time::cpu_stats(nomad::abi::STATS_MEMORY) {
        let _ = writeln!(out, "memory: {} MiB free of {} MiB", free / 256, all / 256);
    }
    let cores = nomad::time::cpu_count();
    let sample = || (0..cores).map(|c| nomad::time::cpu_stats(c).unwrap_or((0, 0))).collect::<Vec<_>>();
    let before = sample();
    std::thread::sleep(std::time::Duration::from_millis(500));
    for (core, (now, then)) in sample().iter().zip(&before).enumerate() {
        let busy = now.0.saturating_sub(then.0);
        let all = busy + now.1.saturating_sub(then.1);
        let _ = writeln!(out, "core {core}: {}% busy", (busy * 100).checked_div(all).unwrap_or(0));
    }
    out.push_str("programs (pid, name, seconds of CPU time):\n");
    let me = std::process::id();
    let walked = exec::processes(|p| {
        let name = p.name.split(|b| *b == 0).next().unwrap_or_default();
        let tag = match (p.alive, p.pid == me, p.own) {
            (false, ..) => " (ended)",
            (_, true, _) => " (this agent)",
            (.., true) => " (started by this agent)",
            _ => "",
        };
        let seconds = p.ticks as f64 / per_second as f64;
        let _ = writeln!(out, "{} {} {seconds:.1}{tag}", p.pid, String::from_utf8_lossy(name));
    });
    if let Err(e) = walked {
        let _ = writeln!(out, "[the list is incomplete: {e:?}]");
    }
    out
}
