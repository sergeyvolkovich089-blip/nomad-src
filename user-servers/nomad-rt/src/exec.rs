//! Native process client: a supervised child is identified by its
//! manager-issued PID within the parent session. No POSIX fd or fork ABI.
pub use permabi as wire;
pub use nomad::birth::Stdio;
use crate::{fs, lock::Lock, SysResult};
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

struct Manager {
    session: ClientSession,
    tag: u64,
    broken: bool,
}
static MANAGER: Lock<Option<Manager>> = Lock::new(None);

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

    fn spawn(&mut self, image: u64, manifest: u64, blob: &[u8], streams: [Stdio; 3]) -> Result<u32, Error> {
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
            // Void FS/purse: srv-exec uses our registered session and pool
            // and enforces the parent's grant ceiling.
            let r = self.call(PM_OP_LAUNCH, image, manifest, VOID)?;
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

/// Spawn using absolute paths and a native birth context. Resolve all
/// file handles before touching the launch conveyor. Manifest fork wins;
/// the caller may supply the sidecar used by ConstFS deployments.
pub fn spawn(image: &str, sidecar: Option<&str>, args: &[&[u8]], env: &[&[u8]], cwd: &str) -> Result<u32, Error> {
    spawn_with_stdio(image, sidecar, args, env, cwd, [Stdio::Default; 3])
}
pub fn spawn_with_stdio(image: &str, sidecar: Option<&str>, args: &[&[u8]], env: &[&[u8]], cwd: &str, streams: [Stdio; 3]) -> Result<u32, Error> {
    let mut blob = [0; BIRTH_MAX];
    let n = nomad::birth::encode_with_stdio(args, env, cwd, streams, &mut blob).map_err(|e| match e {
        nomad::birth::Error::Bounds => Error::Bounds,
        nomad::birth::Error::Invalid => Error::Invalid,
    })?;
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
    with(|m| m.spawn(image.0, sidecar.as_ref().map_or(image.0, |h| h.0), &blob[..n], streams))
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

pub fn try_wait(pid: u32) -> Result<Option<u64>, Error> {
    with(|m| {
        let r = m.call(PM_OP_WAIT, pid as u64, PM_WAIT_FLAG_NOHANG, VOID)?;
        match r.word0 { 0 => Ok(None), 1 => Ok(Some(r.word1)), _ => Err(Error::Transport) }
    })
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
            1 => return Ok(r.word1),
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
