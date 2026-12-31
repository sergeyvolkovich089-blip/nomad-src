//! Native process client: a supervised child is identified by its
//! manager-issued PID within the parent session. No POSIX fd or fork ABI.
extern crate alloc as heap;
pub use permabi as wire;
pub use nomad::birth::Stdio;
use crate::{fs, lock::Lock, SysResult};
use core::sync::atomic::{AtomicU64, Ordering};
use nomad::host::OneOf;
use nomad::{
    cap::{self, CapHandle, CapKind, Rights},
    session::ClientSession,
    tranche::{ROLE_DOORBELL, ROLE_SELF_AS, ROLE_SERVICE},
    wire::MsgRegs,
};
use wire::*;

const VOID: CapHandle = CapHandle(VOID_CAP as usize);
const RING: usize = 0x0000_4002_0000_0000;
pub const BIRTH_MAX: usize = PM_ARGV_MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    Bounds,
    Busy,
    Fs(u64),
    Pm(u64),
    Resources { operation: u64, detail: u64 },
    Transport,
}

pub(crate) struct Manager {
    session: ClientSession,
    tag: u64,
    broken: bool,
}
pub(crate) static MANAGER: OneOf<Lock<Option<Manager>>> = OneOf::new(Lock::new(None));
/// # Safety
/// In the child of a fork: the session is the parent's, and is not closed.
pub(crate) unsafe fn reset_after_fork() {
    unsafe { MANAGER.renew(None) };
}
/// `RIGHT_*` that no child gets any more.
pub(crate) static WITHHELD: OneOf<AtomicU64> = OneOf::new(AtomicU64::new(0));

/// Every program started from now on goes without `rights` (`RIGHT_*`),
/// whatever its manifest declares. There is no way back.
pub fn withhold(rights: u64) {
    WITHHELD.fetch_or(rights, Ordering::Relaxed);
}

/// The only directories the children see, as (handle, to read only).
pub(crate) struct Scope {
    dirs: [(u64, bool); PM_SCOPES_MAX],
    len: usize,
}
pub(crate) static SCOPE: OneOf<Lock<Scope>> = OneOf::new(Lock::new(Scope { dirs: [(0, false); PM_SCOPES_MAX], len: 0 }));

/// Every program started from now on, and all it starts, sees the
/// directory `dir`, and nothing but the directories so named: to read
/// only, or with this program's own rights there. The file server holds
/// them to it. There is no way back.
///
/// The directory itself is meant, whatever its name becomes.
pub fn scope(dir: &str, read_only: bool) -> Result<(), Error> {
    let mut resolved = [0; fs::PAGE];
    let node = fs::resolve(dir, true, &mut resolved, &mut false).map_err(Error::Fs)?;
    let handle = Handle(node.handle);
    if node.kind != fs::wire::FS_KIND_DIR { return Err(Error::Fs(fs::wire::FS_E_NOT_DIR)); }
    SCOPE.with(|s| {
        *s.dirs.get_mut(s.len).ok_or(Error::Bounds)? = (handle.0, read_only);
        s.len += 1;
        // Kept open for the launches to come.
        core::mem::forget(handle);
        Ok(())
    })
}

impl Manager {
    fn connect() -> Result<Self, Error> {
        let t = crate::tranche().ok_or(Error::Unsupported)?;
        let door = t.all(ROLE_SERVICE).find(|e| e.badge == PM_SERVICE_BRAND)
            .ok_or(Error::Unsupported)?;
        let pool = t.heap_pool().ok_or(Error::Transport)?;
        let aspace = t.first(ROLE_SELF_AS).ok_or(Error::Transport)?;
        let session = ClientSession::connect_conveyed(
            CapHandle(door.handle as usize), CapKind::Ref,
            CapHandle(pool.handle as usize), CapHandle(aspace.handle as usize), RING,
        ).map_err(|_| Error::Transport)?;
        Ok(Self { session, tag: 1, broken: false })
    }

    // The session lock covers each request and the complete launch
    // transaction, but is never held while waiting for a child to exit.
    fn call(&mut self, op: u64, a: u64, b: u64, conveyed: CapHandle) -> Result<Reply, Error> {
        if self.broken {
            if conveyed != VOID { let _ = cap::cap_destroy(conveyed); }
            return Err(Error::Transport);
        }
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        let mut msg = MsgRegs::ZEROED;
        msg.r[1..5].copy_from_slice(&[op, tag, a, b]);
        let mut received = [VOID; 4];
        let generation = self.session.generation();
        let result = self.session.call(&mut msg, &[conveyed, VOID, VOID, VOID], &mut received);
        for c in received {
            if c != VOID { let _ = cap::cap_destroy(c); }
        }
        if result.is_err() {
            if conveyed != VOID { let _ = cap::cap_destroy(conveyed); }
            self.broken = true;
            return Err(Error::Transport);
        }
        let r = Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &[VOID_CAP; 4]);
        if r.tag != tag || generation != self.session.generation() {
            self.broken = true;
            return Err(Error::Transport);
        }
        if r.status == PM_E_RESOURCES { return Err(Error::Resources { operation: op, detail: r.word0 }); }
        if r.status != PM_OK { return Err(Error::Pm(r.status)); }
        Ok(r)
    }

    /// `console`: the opcode of a launch with a console sender, and the sender.
    fn spawn(&mut self, image: u64, manifest: u64, blob: &[u8], streams: [Stdio; 3], console: Option<(u64, Sender)>) -> Result<u32, Error> {
        self.call(PM_OP_ARGV_RESET, 0, 0, VOID)?;
        let result = (|| {
            let mut sent = 0;
            for chunk in blob.chunks(16) {
                let mut row = [0; 16];
                row[..chunk.len()].copy_from_slice(chunk);
                let r = self.call(PM_OP_ARGV,
                    u64::from_le_bytes(row[..8].try_into().unwrap()),
                    u64::from_le_bytes(row[8..].try_into().unwrap()), VOID)
                    .map_err(|e| if sent == 0 && e == Error::Pm(PM_E_ARGS) { Error::Busy } else { e })?;
                sent += 16;
                if r.word0 != sent { return Err(Error::Transport); }
            }
            // Merge identical pipe IDs so the child receives exactly
            // one set of frame/DATA/ROOM capabilities for each pipe.
            let mut passed = [(0u64, 0u64); 3];
            for (slot, stream) in streams.iter().enumerate() {
                if let Stdio::Pipe(id) = *stream {
                    let ends = if slot == 0 { PM_PIPE_READ } else { PM_PIPE_WRITE };
                    let row = passed.iter().position(|p| p.0 == id || p.0 == 0).ok_or(Error::Invalid)?;
                    passed[row].0 = id;
                    passed[row].1 |= ends;
                }
            }
            for (id, ends) in passed {
                if id != 0 { self.call(PM_OP_PIPE_PASS, id, ends, VOID)?; }
            }
            // The next LAUNCH consumes the word, so nothing goes between.
            let withheld = WITHHELD.load(Ordering::Relaxed);
            if withheld != 0 { self.call(PM_OP_NARROW, withheld, 0, VOID)?; }
            SCOPE.with(|s| s.dirs[..s.len].iter().try_for_each(|&(dir, read_only)| {
                let word = if read_only { PM_ATTR_SCOPE_READ } else { PM_ATTR_SCOPE_FULL };
                self.call(PM_OP_LAUNCH_ATTR, word, dir, VOID).map(drop)
            }))?;
            // Void FS/purse: srv-exec uses our registered session and pool
            // and enforces the parent's grant ceiling.
            let (op, conveyed) = console.map_or((PM_OP_LAUNCH, VOID), |(op, sender)| (op, sender.convey()));
            let r = self.call(op, image, manifest, conveyed)?;
            if !(PM_PID_FIRST..=PM_PID_MAX).contains(&r.word0) { return Err(Error::Transport); }
            Ok(r.word0 as u32)
        })();
        if result.is_err() { let _ = self.call(PM_OP_ARGV_RESET, 0, 0, VOID); }
        result
    }
}

fn with<T>(f: impl FnOnce(&mut Manager) -> Result<T, Error>) -> Result<T, Error> {
    MANAGER.with(|slot| {
        if slot.is_none() { *slot = Some(Manager::connect()?); }
        f(slot.as_mut().unwrap())
    })
}

/// Whether this program has a manager to ask.
pub(crate) fn managed() -> bool {
    crate::tranche().is_some_and(|t| t.all(ROLE_SERVICE).any(|e| e.badge == PM_SERVICE_BRAND))
}

/// Asks the manager to end this program. Returns only if there is none
/// to ask: a program of the boot plan.
pub(crate) fn exit(status: i32) {
    if with(|m| m.call(PM_OP_EXIT, status as u8 as u64, 0, VOID)).is_ok() {
        loop {
            crate::thread::sleep(core::time::Duration::from_secs(1));
        }
    }
}

/// A console's sender for a child, spent by the launch.
struct Sender(CapHandle);
impl Sender {
    fn convey(self) -> CapHandle {
        let sender = self.0;
        core::mem::forget(self);
        sender
    }
}
impl Drop for Sender {
    fn drop(&mut self) { let _ = cap::cap_destroy(self.0); }
}

struct Handle(u64);
impl Drop for Handle {
    fn drop(&mut self) {
        let _ = fs::with(|c| c.call(fs::wire::FS_OP_CLOSE, self.0, 0, false));
    }
}
fn open(path: &str) -> Result<Handle, Error> {
    let mut resolved = [0; fs::PAGE];
    let node = fs::resolve(path, true, &mut resolved, &mut false).map_err(Error::Fs)?;
    let h = Handle(node.handle);
    if node.kind != fs::wire::FS_KIND_FILE { return Err(Error::Fs(fs::wire::FS_E_NOT_FILE)); }
    Ok(h)
}

/// The first line of a script, `#!INTERPRETER [ARGUMENT]`.
fn script_line(head: &[u8]) -> Option<(&str, Option<&str>)> {
    let line = head.strip_prefix(b"#!")?;
    let line = core::str::from_utf8(&line[..line.iter().position(|&b| b == b'\n')?]).ok()?.trim();
    let (interpreter, argument) = line.split_once([' ', '\t']).map_or((line, ""), |(name, rest)| (name, rest.trim()));
    interpreter.starts_with('/').then_some((interpreter, (!argument.is_empty()).then_some(argument)))
}

/// The interpreter a script names and the argument there. /bin and /usr/bin
/// are /system/posix/bin (libnomad-c's nm_script, libposix's exec.c).
fn interpreter(image: &str) -> Option<(heap::string::String, Option<heap::string::String>)> {
    use heap::string::ToString;
    let mut head = [0; 256];
    let file = open(image).ok()?;
    let n = fs::with(|c| c.read(file.0, 0, &mut head)).ok()?;
    let (name, argument) = script_line(&head[..n])?;
    let posix = name.strip_prefix("/usr/bin/").or(name.strip_prefix("/bin/")).filter(|_| open(name).is_err());
    let path = posix.map_or(name.to_string(), |base| ["/system/posix/bin/", base].concat());
    Some((path, argument.map(ToString::to_string)))
}

/// An interpreter may be a script itself, so deep.
const SCRIPTS_MAX: usize = 4;

/// The words of a script's command, the program first: what goes before the
/// script's own arguments. One word: `image` is a program.
fn script_words(image: &str) -> heap::vec::Vec<heap::string::String> {
    let mut words = heap::vec![heap::string::String::from(image)];
    for _ in 0..SCRIPTS_MAX {
        let Some((path, argument)) = interpreter(&words[0]) else { break };
        words.splice(0..0, core::iter::once(path).chain(argument));
    }
    words
}

/// Spawn using absolute paths and a native birth context. Resolve all
/// file handles before touching the launch conveyor. Manifest fork wins;
/// the caller may supply the sidecar used by ConstFS deployments.
pub fn spawn(image: &str, sidecar: Option<&str>, args: &[&[u8]], env: &[&[u8]], cwd: &str) -> Result<u32, Error> {
    spawn_with_stdio(image, sidecar, args, env, cwd, [Stdio::Default; 3])
}
pub fn spawn_with_stdio(image: &str, sidecar: Option<&str>, args: &[&[u8]], env: &[&[u8]], cwd: &str, streams: [Stdio; 3]) -> Result<u32, Error> {
    let words = script_words(image);
    if words.len() > 1 {
        let mut all: heap::vec::Vec<&[u8]> = words.iter().map(|w| w.as_bytes()).collect();
        all.extend(args.iter().skip(1));
        return spawn_program(&words[0], None, &all, env, cwd, streams);
    }
    spawn_program(image, sidecar, args, env, cwd, streams)
}
fn spawn_program(image: &str, sidecar: Option<&str>, args: &[&[u8]], env: &[&[u8]], cwd: &str, streams: [Stdio; 3]) -> Result<u32, Error> {
    let streams = crate::stdio::lend(streams);
    // Too large for the stack of a small thread.
    let mut blob = heap::vec![0; BIRTH_MAX];
    let n = nomad::birth::encode_with_stdio(args, env, cwd, streams, &mut blob).map_err(|e| match e {
        nomad::birth::Error::Bounds => Error::Bounds,
        nomad::birth::Error::Invalid => Error::Invalid,
    })?;
    launch(image, sidecar, &blob[..n], streams, None)
}

/// What a program gets from the console of the one that starts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Console {
    /// Its own part of the shell's window (include/proto/pad.nidl).
    Pad,
    /// The whole screen as a terminal (include/proto/term.nidl).
    Terminal,
}

/// Spawn into a place on the console: `sender` is the door of the child's
/// session there (`PAD_OP_CHILD`), spent whatever the answer. The child's
/// working directory is the `PWD` of `env`.
pub fn spawn_on_console(image: &str, args: &[&[u8]], env: &[&[u8]], console: Console, sender: u64) -> Result<u32, Error> {
    let sender = Sender(CapHandle(sender as usize));
    let mut blob = heap::vec![0; BIRTH_MAX];
    let cwd = env.iter().find_map(|row| row.strip_prefix(b"PWD=")).and_then(|cwd| core::str::from_utf8(cwd).ok());
    let (op, encoded) = match console {
        Console::Pad => (PM_OP_LAUNCH_PAD, nomad::birth::encode(args, env, cwd.unwrap_or("/"), &mut blob)),
        Console::Terminal => (PM_OP_LAUNCH_TERMINAL, nomad::birth::encode_for_terminal(args, env, &mut blob)),
    };
    let n = encoded.map_err(|e| match e {
        nomad::birth::Error::Bounds => Error::Bounds,
        nomad::birth::Error::Invalid => Error::Invalid,
    })?;
    launch(image, None, &blob[..n], [Stdio::Default; 3], Some((op, sender)))
}

fn launch(image: &str, sidecar: Option<&str>, blob: &[u8], streams: [Stdio; 3], console: Option<(u64, Sender)>) -> Result<u32, Error> {
    // Fail without opening files if the boot task lacks srv-exec.
    with(|_| Ok(()))?;
    let image = open(image)?;
    let sidecar = match sidecar {
        Some(path) => match open(path) {
            Ok(h) => Some(h),
            Err(Error::Fs(fs::wire::FS_E_NOT_FOUND)) => None,
            Err(e) => return Err(e),
        },
        None => None,
    };
    with(|m| m.spawn(image.0, sidecar.as_ref().map_or(image.0, |h| h.0), blob, streams, console))
}

pub(crate) fn pipe_word(op: u64, id: u64, ends: u64) -> Result<Reply, Error> {
    with(|m| m.call(op, id, ends, VOID))
}

pub fn id() -> u32 {
    crate::tranche().and_then(|t| t.first(ROLE_DOORBELL))
        .and_then(|e| u32::try_from(e.badge).ok()).unwrap_or(0)
}

pub fn kill(pid: u32) -> Result<(), Error> {
    with(|m| m.call(PM_OP_KILL, pid as u64, 0, VOID).map(drop))
}

/// Sends a program this one started a POSIX signal. Who does not handle it
/// ends by it.
pub fn signal(pid: u32, signal: u8) -> Result<(), Error> {
    with(|m| m.call(PM_OP_SIGNAL, pid as u64, u64::from(signal), VOID).map(drop))
}

pub fn try_wait(pid: u32) -> Result<Option<u64>, Error> {
    with(|m| {
        let r = m.call(PM_OP_WAIT, pid as u64, PM_WAIT_FLAG_NOHANG, VOID)?;
        match r.word0 { 0 => Ok(None), 1 => Ok(Some(r.word1)), _ => Err(Error::Transport) }
    })
    .inspect(|dead| if dead.is_some() { crate::relay::drain() })
}

struct Wake(CapHandle);
impl Drop for Wake {
    fn drop(&mut self) { let _ = cap::cap_destroy_owned(self.0); }
}
pub fn wait(pid: u32) -> Result<u64, Error> {
    let SysResult::Ok(wake) = nomad::sleep::sleep_handle_create() else { return Err(Error::Transport); };
    let wake = Wake(CapHandle(wake));
    loop {
        let r = with(|m| {
            let SysResult::Ok(reference) = cap::cap_mint(wake.0, CapKind::Owned, Rights::SIGNAL.union(Rights::TRANSFER), 0)
                else { return Err(Error::Transport); };
            m.call(PM_OP_WAIT, pid as u64, PM_WAIT_FLAG_PARK, CapHandle(reference))
        })?;
        match r.word0 {
            1 => {
                // Its words stand before what its parent says next.
                crate::relay::drain();
                return Ok(r.word1);
            }
            0 if r.word1 == PM_WAIT_PARKED => {
                if !matches!(nomad::sleep::sleep_wait(wake.0, CapKind::Owned), SysResult::Ok(_)) {
                    return Err(Error::Transport);
                }
            }
            // A full wait table must not force a busy spin at a higher
            // priority than the child.
            0 => crate::thread::sleep(core::time::Duration::from_millis(10)),
            _ => return Err(Error::Transport),
        }
    }
}

/// A program of the process view (`tasks`).
#[derive(Clone, Copy, Debug)]
pub struct Process {
    pub pid: u32,
    /// Otherwise it ended and its launcher has not looked yet.
    pub alive: bool,
    /// This program started it.
    pub own: bool,
    /// Run time in `TIME_FREQ` ticks.
    pub ticks: u64,
    /// NUL-padded.
    pub name: [u8; 16],
}

/// Every program the manager keeps. Only a view: a foreign program
/// cannot be steered by its pid.
pub fn processes(mut each: impl FnMut(Process)) -> Result<(), Error> {
    let mut cursor = 0;
    // The walk is over at pid 0; the bound is against a list that grows.
    for _ in 0..4096 {
        let row = with(|m| m.call(PM_OP_LIST, cursor, 0, VOID))?;
        if row.word0 == 0 { break; }
        cursor = row.word1 & 0xffff_ffff;
        // One that ended in between has no details.
        let info = |field| with(|m| m.call(PM_OP_INFO, row.word0, field, VOID));
        let (Ok(cpu), Ok(label)) = (info(PM_INFO_CPU), info(PM_INFO_NAME)) else { continue };
        let mut name = [0; 16];
        name[..8].copy_from_slice(&label.word0.to_le_bytes());
        name[8..].copy_from_slice(&label.word1.to_le_bytes());
        each(Process {
            pid: row.word0 as u32,
            alive: row.word1 & PM_LIST_ALIVE != 0,
            own: row.word1 & PM_LIST_MINE != 0,
            ticks: cpu.word0,
            name,
        });
    }
    Ok(())
}
