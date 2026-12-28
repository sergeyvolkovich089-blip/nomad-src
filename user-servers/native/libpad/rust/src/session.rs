//! The session with the console: libpad's console.c in Rust.
use std::os::nomad::rt::nomad::cap::{self, CapHandle, CapKind, Rights};
use std::os::nomad::rt::nomad::tranche::{ROLE_SELF_AS, Tranche};
use std::os::nomad::rt::nomad::{SysResult, ipc, mem, sleep, time};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use padabi::*;

use crate::ring::{self, FRAME, Put, Ring, Taken};
use crate::{Answer, Style};

/// Clear of what nomad-rt maps (0x4001... to 0x4400...).
const RING_VA: usize = 0x0000_6300_0000_0000;
/// A console that takes nothing for this long is gone.
const STALL_MS: usize = 5000;
/// Two threads may wait on the one bell, which wakes one of them: a wait
/// looks again by itself after this long.
const LOOK_MS: usize = 100;
static OPEN: AtomicBool = AtomicBool::new(false);

fn ok(r: SysResult) -> Option<usize> {
    match r {
        SysResult::Ok(v) => Some(v),
        SysResult::Err(_) => None,
    }
}

fn after(ms: usize) -> usize {
    let (now, frequency) = (ok(time::time_now()).unwrap_or(0), ok(time::time_freq()).unwrap_or(0));
    now.saturating_add(frequency / 1000 * ms)
}

/// The program's pad. One per process; share it by reference.
pub struct Pad {
    door: CapHandle,
    aspace: CapHandle,
    /// Our reply channel, where the console says "room" and "answered".
    reply: CapHandle,
    /// What a word on `reply` rings.
    bell: CapHandle,
    ring: Ring,
    /// Records of one thread stay together (a table's rows).
    writing: Mutex<()>,
}

// Capabilities are process-wide numbers; the ring's words are atomic.
unsafe impl Send for Pad {}
unsafe impl Sync for Pad {}

impl Pad {
    /// The pad the shell gave this program, once.
    pub fn open() -> Option<Self> {
        if OPEN.swap(true, Ordering::AcqRel) {
            return None;
        }
        let pad = Self::connect();
        if pad.is_none() {
            OPEN.store(false, Ordering::Release);
        }
        pad
    }

    fn connect() -> Option<Self> {
        let tranche: Tranche<'static> = std::os::nomad::rt::tranche()?;
        let door = CapHandle(tranche.first(PAD_ROLE_PAD as _)?.handle as usize);
        let aspace = CapHandle(tranche.first(ROLE_SELF_AS)?.handle as usize);
        let reply = CapHandle(ok(ipc::ipc_channel_create(4))?);
        // A console that dies closes it, so no wait is for ever.
        let _ = ipc::ipc_channel_orphan_close(reply);
        let made = Self::handshake(door, aspace, reply);
        if made.is_none() {
            let _ = ipc::ipc_channel_close(reply, CapKind::Owned);
            let _ = cap::cap_destroy_owned(reply);
        }
        let (ring, bell) = made?;
        Some(Self { door, aspace, reply, bell, ring, writing: Mutex::new(()) })
    }

    fn handshake(door: CapHandle, aspace: CapHandle, reply: CapHandle) -> Option<(Ring, CapHandle)> {
        let rights = Rights::WRITE.union(Rights::TRANSFER);
        let sender = CapHandle(ok(cap::cap_mint(reply, CapKind::Owned, rights, 0))?);
        let word = (PAD_OP_OPEN | PAD_VERSION << 8) as usize;
        if ok(ipc::ipc_try_send_cap(door, CapKind::Ref, word, sender, CapKind::Ref, false)).is_none() {
            let _ = cap::cap_destroy(sender);
            return None;
        }
        if ok(ipc::ipc_recv(reply, CapKind::Owned).0)? as u64 != PAD_OK {
            return None;
        }
        let mut caps = [0u64; 2];
        let capacity = ok(ipc::ipc_recv_buf(reply, CapKind::Owned, caps.as_mut_ptr() as usize, 2).0);
        if caps[0] == 0 || caps[1] == 0 || caps[1] == VOID_CAP {
            return None;
        }
        // The frame is the console's; pinned, it outlives a console that
        // goes away while this side still looks into it.
        let frame = CapHandle(caps[1] as usize);
        let rw = Rights::READ.union(Rights::WRITE);
        let mapped = ok(mem::mem_map_pinned(frame, CapKind::Ref, aspace, CapKind::Ref, RING_VA, rw));
        let _ = cap::cap_destroy(frame);
        mapped?;
        let made = (|| {
            let ring = unsafe { Ring::new(RING_VA as *mut u8, capacity? as u64) }?;
            let bell = CapHandle(ok(sleep::sleep_handle_create())?);
            if ok(ipc::ipc_channel_notify(reply, CapKind::Owned, bell, CapKind::Owned, 1)).is_none() {
                let _ = cap::cap_destroy_owned(bell);
                return None;
            }
            Some((ring, bell))
        })();
        if made.is_none() {
            let _ = mem::mem_unmap_kind(aspace, CapKind::Ref, RING_VA, FRAME);
        }
        made
    }

    fn kick(&self) {
        // A full channel already holds a kick.
        let _ = ipc::ipc_try_send(self.door, CapKind::Ref, PAD_OP_EVENT_KICK as usize);
    }

    /// Takes the waiting words; whether the console is gone.
    fn gone(&self) -> bool {
        for _ in 0..4096 {
            match ipc::ipc_try_recv(self.reply, CapKind::Owned).0 {
                SysResult::Ok(_) => {}
                SysResult::Err(e) => {
                    return self.ring.closed() || e == std::os::nomad::rt::nomad::abi::code::IPC_CLOSED;
                }
            }
        }
        self.ring.closed()
    }

    /// Writes a record, waiting for room; `false` when the console is gone.
    fn put(&self, kind: u64, arg: u64, payload: &[u8]) -> bool {
        loop {
            let stalled = match self.ring.put(kind, arg, payload) {
                Put::Done { kick } => {
                    if kick {
                        self.kick();
                    }
                    return true;
                }
                Put::Closed => return false,
                Put::Full { tail } => tail,
            };
            if self.ring.claim_kick() {
                self.kick();
            }
            let give_up = after(STALL_MS);
            while self.ring.want_room() == stalled {
                let _ = sleep::sleep_wait_until(self.bell, CapKind::Owned, after(LOOK_MS).min(give_up));
                if self.ring.tail() != stalled {
                    break;
                }
                if self.gone() || after(0) >= give_up {
                    return false;
                }
            }
        }
    }

    /// Lines of text; `false` when nobody reads them any more.
    pub fn text(&self, style: Style, text: &str) -> bool {
        let _whole = self.writing.lock().unwrap();
        ring::lines(text).iter().all(|line| self.put(PAD_KIND_TEXT, style as u64, line.as_bytes()))
    }

    /// A table; `right` names the columns aligned to the right. Extra
    /// cells of a row are dropped, missing ones are empty.
    pub fn table<S: AsRef<str>>(&self, head: &[&str], right: &[usize], rows: &[Vec<S>]) -> bool {
        let columns = head.len().min(PAD_COLS_MAX);
        if columns == 0 {
            return true;
        }
        let align = |c: usize| if right.contains(&c) { PAD_ALIGN_RIGHT } else { PAD_ALIGN_LEFT } as u8;
        let aligns: Vec<u8> = (0..columns).map(align).collect();
        let _whole = self.writing.lock().unwrap();
        self.put(PAD_KIND_TABLE, columns as u64, &ring::row(&head[..columns], &aligns))
            && rows.iter().all(|cells| {
                let cells: Vec<&str> = (0..columns).map(|c| cells.get(c).map_or("", |s| s.as_ref())).collect();
                self.put(PAD_KIND_ROW, columns as u64, &ring::row(&cells, &[]))
            })
            && self.put(PAD_KIND_END, 0, &[])
    }

    /// Asks for a line on the shell's input panel and waits for it.
    /// `secret`: what is typed is not shown. Other threads may write
    /// meanwhile, but only one may ask.
    pub fn ask(&self, prompt: &str, secret: bool) -> Answer {
        let kind = if secret { PAD_ASK_SECRET } else { PAD_ASK_LINE };
        let line = ring::lines(prompt).swap_remove(0);
        let asked = {
            let _whole = self.writing.lock().unwrap();
            self.put(PAD_KIND_ASK, kind, line.as_bytes())
        };
        while asked {
            match self.ring.take_answer() {
                Some(Taken::Line(line)) => return Answer::Line(line),
                Some(Taken::None) => return Answer::Escape,
                None if self.gone() => break,
                None => {
                    let _ = sleep::sleep_wait_until(self.bell, CapKind::Owned, after(LOOK_MS));
                }
            }
        }
        Answer::Gone
    }

    /// A place on the console for a program this one starts: the sender for
    /// its launch and the number of its session. Until [`Pad::child_end`] it
    /// stands in front of this program's own.
    pub fn child(&self, terminal: bool, name: &str) -> Option<(u64, u64)> {
        // One at a time: the name has one place.
        let _whole = self.writing.lock().unwrap();
        self.ring.name(name);
        let lane = CapHandle(ok(ipc::ipc_channel_create(2))?);
        let _ = ipc::ipc_channel_orphan_close(lane);
        let made = (|| {
            let sender = CapHandle(ok(cap::cap_mint(lane, CapKind::Owned, Rights::WRITE.union(Rights::TRANSFER), 0))?);
            let kind = if terminal { PAD_CHILD_TERMINAL } else { PAD_CHILD_PAD };
            let word = (PAD_OP_CHILD | kind << 8) as usize;
            if ok(ipc::ipc_try_send_cap(self.door, CapKind::Ref, word, sender, CapKind::Ref, false)).is_none() {
                let _ = cap::cap_destroy(sender);
                return None;
            }
            if ok(ipc::ipc_recv(lane, CapKind::Owned).0)? as u64 != PAD_OK {
                return None;
            }
            let mut caps = [0u64; 2];
            let session = ok(ipc::ipc_recv_buf(lane, CapKind::Owned, caps.as_mut_ptr() as usize, 2).0);
            (caps[0] != 0 && caps[1] != 0 && caps[1] != VOID_CAP).then_some((caps[1], session? as u64))
        })();
        let _ = ipc::ipc_channel_close(lane, CapKind::Owned);
        let _ = cap::cap_destroy_owned(lane);
        made
    }

    /// The child of `session` is gone, with this status.
    pub fn child_end(&self, session: u64, status: u8) {
        let word = PAD_OP_CHILD_END | (session & 0xFFFF_FFFF) << 8 | u64::from(status) << 40;
        let _ = ipc::ipc_try_send(self.door, CapKind::Ref, word as usize);
    }

    /// How many times Ctrl+C was pressed in front of a child's pad.
    pub fn cancels(&self) -> u32 {
        self.ring.cancels()
    }

    /// Waits for one more Ctrl+C than `seen`; `false`: the child is `over`, or
    /// the console gone.
    pub fn wait_cancel(&self, seen: u32, over: &AtomicBool) -> bool {
        while self.ring.cancels() == seen {
            if over.load(Ordering::Acquire) || self.gone() {
                return false;
            }
            let _ = sleep::sleep_wait_until(self.bell, CapKind::Owned, after(LOOK_MS));
        }
        true
    }
}

impl Drop for Pad {
    fn drop(&mut self) {
        let _ = ipc::ipc_try_send(self.door, CapKind::Ref, PAD_OP_CLOSE as usize);
        let _ = cap::cap_destroy_owned(self.bell);
        let _ = ipc::ipc_channel_close(self.reply, CapKind::Owned);
        let _ = cap::cap_destroy_owned(self.reply);
        let _ = mem::mem_unmap_kind(self.aspace, CapKind::Ref, RING_VA, FRAME);
        OPEN.store(false, Ordering::Release);
    }
}
