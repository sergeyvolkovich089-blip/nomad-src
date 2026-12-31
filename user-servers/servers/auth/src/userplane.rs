//! The user plane's wiring: the logon gate over the shared [`Plane`]
//! and the request server behind SRV.Auth's door (frames in and out,
//! the watchers). The decisions are [`crate::userdb`]'s.

extern crate alloc;

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use authabi::users::{
    LogRecord, SessionInfo, Settings, UserEdit, UserInfo, USERS_E_BAD_FRAME, USERS_E_BAD_OPCODE, USERS_E_DENIED, USERS_E_FULL, USERS_E_NO_STORE, USERS_E_NO_USER, USERS_OK,
    USERS_OP_SETTINGS_GET, USERS_OP_SETTINGS_SET, USERS_OP_USER_ADD, USERS_OP_USER_LIST,
    USERS_OP_USER_PASSWORD, USERS_OP_USER_REMOVE, USERS_OP_USER_UPDATE, USERS_OP_WATCH,
    USERS_OP_LOG_READ, USERS_OP_PROOF, USERS_OP_PROPOSAL_CLOSE, USERS_OP_PROPOSAL_NEXT, USERS_OP_PROPOSAL_STATE,
    USERS_OP_PROPOSE, USERS_OP_SESSION_END, USERS_OP_SESSION_LIST, VOID_CAP,
};
use authcore::{Gate, GateError, Projection};
use nomad::cap::{CapHandle, Rights};
use nomad::{CapKind, SysResult};

use crate::proposals::Proposals;
use crate::run::UserPlaneSeam;
use crate::userdb::{Caller, Plane, SessionChange, StoreIo};

/// The request frames' window.
pub const USER_WINDOW: u64 = 0x0000_0002_6000_0000;
const PAGE: usize = 4096;
/// The most watchers at once (the GUI, the login screen, a few tools).
pub const WATCHERS_MAX: usize = 16;

/// The logon gate over the plane (the store's hashes and lockouts;
/// the facts before the store opens).
pub struct DbGate<I: StoreIo> {
    pub plane: Rc<RefCell<Plane<I>>>,
}

impl<I: StoreIo> Gate for DbGate<I> {
    fn logon(&self, name: Option<&[u8]>, credential: Option<&[u8]>) -> Result<Projection, GateError> {
        self.plane.borrow_mut().logon(name, credential)
    }

    fn default_projection(&self) -> Result<Projection, GateError> {
        self.plane.borrow_mut().default_projection()
    }
}

enum Sent {
    Yes,
    Full,
    Dead,
}

/// Never blocks; the sender of a closed channel is destroyed.
fn send(notify: CapHandle, word: u64) -> Sent {
    match nomad::ipc::ipc_try_send(notify, CapKind::Ref, word as usize) {
        SysResult::Ok(_) => Sent::Yes,
        SysResult::Err(nomad::abi::code::IPC_WOULD_BLOCK) => Sent::Full,
        SysResult::Err(_) => {
            let _ = nomad::cap::cap_destroy(notify);
            Sent::Dead
        }
    }
}

/// The user plane's server.
pub struct UsersServe<I: StoreIo> {
    pub plane: Rc<RefCell<Plane<I>>>,
    pub as_cap: CapHandle,
    /// The source word SETTINGS_GET reports.
    pub source: &'static [u8],
    watchers: Vec<Watcher>,
    /// The sessions LOGON opened, oldest first.
    sessions: Vec<SessionInfo>,
    proposals: Proposals,
}

/// Whether `badge` may use the word `op`: a program with `accounts` looks and
/// proposes, the login program (no program of the manager's) takes proposals.
fn allowed(badge: u64, op: u64) -> bool {
    match op {
        USERS_OP_USER_LIST | USERS_OP_SETTINGS_GET | USERS_OP_WATCH | USERS_OP_SESSION_LIST => true,
        USERS_OP_PROPOSE | USERS_OP_PROPOSAL_STATE => permabi::is_accounts_app_brand(badge),
        USERS_OP_PROPOSAL_NEXT | USERS_OP_PROPOSAL_CLOSE => {
            !permabi::is_accounts_app_brand(badge) && !permabi::is_auth_app_brand(badge)
        }
        _ => !permabi::is_accounts_app_brand(badge),
    }
}

struct Watcher {
    badge: u64,
    notify: CapHandle,
    /// The client's own word instead of the event's; 0: none.
    word: u64,
    /// That word did not fit into the channel yet.
    owed: bool,
}

impl<I: StoreIo> UsersServe<I> {
    pub fn new(plane: Rc<RefCell<Plane<I>>>, as_cap: CapHandle, source: &'static [u8]) -> Self {
        UsersServe { plane, as_cap, source, watchers: Vec::new(), sessions: Vec::new(), proposals: Proposals::default() }
    }

    /// Runs `f` over the request frame mapped read-write; the frame
    /// reference is consumed. Pinned: a caller killed now takes its
    /// memory with it, not this server.
    fn with_frame<R>(&mut self, cap: u64, f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        if cap == VOID_CAP {
            return None;
        }
        let frame = CapHandle(cap as usize);
        let mapped = nomad::mem::mem_map_pinned(
            frame,
            CapKind::Ref,
            self.as_cap,
            CapKind::Ref,
            USER_WINDOW as usize,
            Rights::READ.union(Rights::WRITE),
        );
        let out = match mapped {
            SysResult::Ok(_) => {
                // SAFETY: one page mapped just now, ours alone.
                let page = unsafe { core::slice::from_raw_parts_mut(USER_WINDOW as *mut u8, PAGE) };
                let r = f(page);
                let _ = nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, USER_WINDOW as usize, PAGE);
                Some(r)
            }
            SysResult::Err(_) => None,
        };
        let _ = nomad::cap::cap_destroy(frame);
        out
    }

    fn edit(&mut self, cap: u64) -> Option<UserEdit> {
        self.with_frame(cap, |page| {
            let e = UserEdit::decode(&page[..UserEdit::LEN]);
            // The proof does not outlive the call in the caller's page.
            page[..UserEdit::LEN].fill(0);
            e
        })
        .flatten()
    }

    /// Delivers the plane's pending events and writes its new log lines.
    fn flush(&mut self) {
        let events: Vec<(u64, u64)> = {
            let mut plane = self.plane.borrow_mut();
            plane.save_log();
            core::mem::take(&mut plane.events)
        };
        self.watchers.retain_mut(|w| {
            if w.word != 0 {
                w.owed |= !events.is_empty();
                if !w.owed {
                    return true;
                }
                return match send(w.notify, w.word) {
                    Sent::Yes => {
                        w.owed = false;
                        true
                    }
                    Sent::Full => true,
                    Sent::Dead => false,
                };
            }
            events.iter().all(|(kind, uid)| !matches!(send(w.notify, kind << 32 | (uid & 0xFFFF_FFFF)), Sent::Dead))
        });
    }

    /// Drops `badge`'s subscription.
    fn unwatch(&mut self, badge: u64) {
        self.watchers.retain(|w| {
            if w.badge == badge {
                let _ = nomad::cap::cap_destroy(w.notify);
            }
            w.badge != badge
        });
    }

    fn op(&mut self, badge: u64, data: &[u64; 4], caps: &[u64; 4]) -> (u64, u64, u64) {
        let (a, b) = (data[2], data[3]);
        if !allowed(badge, data[0]) {
            for &c in caps.iter().filter(|&&c| c != VOID_CAP) {
                let _ = nomad::cap::cap_destroy(CapHandle(c as usize));
            }
            return (USERS_E_DENIED, 0, 0);
        }
        match data[0] {
            USERS_OP_PROPOSE => {
                let Some(e) = self.edit(caps[0]) else { return (USERS_E_BAD_FRAME, 0, 0) };
                match self.proposals.propose(badge, a, b, e) {
                    Ok(id) => (USERS_OK, id, 0),
                    Err(status) => (status, 0, 0),
                }
            }
            USERS_OP_PROPOSAL_STATE => {
                let outcome = self.proposals.state(badge, a, b != 0);
                (USERS_OK, outcome.is_some() as u64, outcome.unwrap_or(0))
            }
            USERS_OP_PROPOSAL_NEXT => {
                let next = self.proposals.next();
                let written = self.with_frame(caps[0], |page| {
                    next.map(|(id, kind, fields, e)| (e.encode_into(&mut page[..UserEdit::LEN]), id, kind << 32 | fields))
                });
                match written {
                    Some(Ok((Some(_), id, what))) => (USERS_OK, id, what),
                    Some(Err(status)) => (status, 0, 0),
                    _ => (USERS_E_BAD_FRAME, 0, 0),
                }
            }
            USERS_OP_PROPOSAL_CLOSE => {
                self.proposals.close(a, b);
                (USERS_OK, 0, 0)
            }
            USERS_OP_USER_LIST => {
                let Some((info, next)) = self.plane.borrow_mut().list(a) else {
                    if caps[0] != VOID_CAP {
                        let _ = nomad::cap::cap_destroy(CapHandle(caps[0] as usize));
                    }
                    let open = self.plane.borrow().has_store();
                    return (if open { USERS_E_NO_USER } else { USERS_E_NO_STORE }, 0, 0);
                };
                let written = self.with_frame(caps[0], |page| info.encode_into(&mut page[..UserInfo::LEN]));
                match written {
                    Some(Some(_)) => (USERS_OK, next, info.uid as u64),
                    _ => (USERS_E_BAD_FRAME, 0, 0),
                }
            }
            USERS_OP_USER_ADD => match self.edit(caps[0]) {
                Some(e) => match self.plane.borrow_mut().add(&e) {
                    Ok(uid) => (USERS_OK, uid, 0),
                    Err(s) => (s, 0, 0),
                },
                None => (USERS_E_BAD_FRAME, 0, 0),
            },
            USERS_OP_USER_UPDATE | USERS_OP_USER_REMOVE | USERS_OP_USER_PASSWORD => {
                let Some(e) = self.edit(caps[0]) else { return (USERS_E_BAD_FRAME, 0, 0) };
                let mut plane = self.plane.borrow_mut();
                let r = match data[0] {
                    USERS_OP_USER_UPDATE => plane.update(a, b, &e),
                    USERS_OP_USER_REMOVE => plane.remove(a, &e),
                    _ => plane.password(a, &e),
                };
                (r.err().unwrap_or(USERS_OK), 0, 0)
            }
            USERS_OP_SETTINGS_GET => {
                let s = self.plane.borrow_mut().settings(self.source);
                match self.with_frame(caps[0], |page| s.encode_into(&mut page[..Settings::LEN])) {
                    Some(Some(_)) => (USERS_OK, 0, 0),
                    _ => (USERS_E_BAD_FRAME, 0, 0),
                }
            }
            USERS_OP_SETTINGS_SET => {
                let s = self.with_frame(caps[0], |page| {
                    let s = Settings::decode(&page[..Settings::LEN]);
                    page[..Settings::LEN].fill(0);
                    s
                });
                match s.flatten() {
                    Some(s) => (self.plane.borrow_mut().set_settings(&s).err().unwrap_or(USERS_OK), 0, 0),
                    None => (USERS_E_BAD_FRAME, 0, 0),
                }
            }
            USERS_OP_WATCH => {
                if caps[0] == VOID_CAP {
                    return (USERS_E_BAD_FRAME, 0, 0);
                }
                self.unwatch(badge);
                let notify = CapHandle(caps[0] as usize);
                if self.watchers.len() >= WATCHERS_MAX {
                    let _ = nomad::cap::cap_destroy(notify);
                    return (USERS_E_FULL, 0, 0);
                }
                self.watchers.push(Watcher { badge, notify, word: a, owed: false });
                (USERS_OK, 0, 0)
            }
            USERS_OP_SESSION_LIST => {
                let mut open = self.sessions.iter().filter(|s| s.id >= a);
                let (first, next) = (open.next().copied(), open.next().map_or(0, |s| s.id));
                let Some(info) = first else {
                    if caps[0] != VOID_CAP {
                        let _ = nomad::cap::cap_destroy(CapHandle(caps[0] as usize));
                    }
                    return (USERS_E_NO_USER, 0, 0);
                };
                match self.with_frame(caps[0], |page| info.encode_into(&mut page[..SessionInfo::LEN])) {
                    Some(Some(_)) => (USERS_OK, next, 0),
                    _ => (USERS_E_BAD_FRAME, 0, 0),
                }
            }
            USERS_OP_SESSION_END | USERS_OP_PROOF => {
                let Some(e) = self.edit(caps[0]) else { return (USERS_E_BAD_FRAME, 0, 0) };
                let mut plane = self.plane.borrow_mut();
                let r = if data[0] == USERS_OP_PROOF {
                    plane.proof(&e)
                } else {
                    match self.sessions.iter().find(|s| s.id == a) {
                        Some(s) => plane.end_session(a, s.uid, &s.name, &e),
                        None => Err(USERS_E_NO_USER),
                    }
                };
                (r.err().unwrap_or(USERS_OK), 0, 0)
            }
            USERS_OP_LOG_READ => {
                let plane = self.plane.clone();
                let done = self.with_frame(caps[0], |page| {
                    let e = UserEdit::decode(&page[..UserEdit::LEN]);
                    page.fill(0);
                    let (records, next) =
                        plane.borrow_mut().read_log(a, PAGE / LogRecord::LEN, &e.ok_or(USERS_E_BAD_FRAME)?)?;
                    for (slot, r) in page.chunks_exact_mut(LogRecord::LEN).zip(&records) {
                        let _ = r.encode_into(slot);
                    }
                    Ok((records.len() as u64, next))
                });
                match done.unwrap_or(Err(USERS_E_BAD_FRAME)) {
                    Ok((count, next)) => (USERS_OK, count, next),
                    Err(status) => (status, 0, 0),
                }
            }
            _ => {
                for c in caps {
                    if *c != VOID_CAP {
                        let _ = nomad::cap::cap_destroy(CapHandle(*c as usize));
                    }
                }
                (USERS_E_BAD_OPCODE, 0, 0)
            }
        }
    }
}

impl<I: StoreIo> UserPlaneSeam for UsersServe<I> {
    fn serve(&mut self, badge: u64, data: &[u64; 4], caps: &[u64; 4]) -> ([u64; 4], [u64; 4]) {
        self.caller(badge);
        let (status, r0, r1) = self.op(badge, data, caps);
        ([data[1], status, r0, r1], [VOID_CAP; 4])
    }

    fn caller(&mut self, badge: u64) {
        let caller = if permabi::is_auth_app_brand(badge) { Caller::App(badge as u32) } else { Caller::System };
        self.plane.borrow_mut().set_caller(caller);
    }

    fn next_session_change(&mut self) -> Option<SessionChange> {
        self.plane.borrow_mut().session_changes.pop()
    }

    fn session_opened(&mut self, id: u64, uid: u32, name: &str, badge: u64) {
        let app = permabi::is_auth_app_brand(badge);
        let mut info = SessionInfo { id, uid, pid: if app { badge as u32 } else { 0 }, ..SessionInfo::ZERO };
        let n = name.len().min(info.name.len() - 1);
        info.name[..n].copy_from_slice(&name.as_bytes()[..n]);
        let mut plane = self.plane.borrow_mut();
        info.since = plane.now();
        plane.session_opened(uid, name.as_bytes());
        drop(plane);
        self.sessions.push(info);
    }

    fn settle(&mut self, is_live: &dyn Fn(u64) -> bool) {
        let mut plane = self.plane.borrow_mut();
        self.sessions.retain(|s| {
            let live = is_live(s.id);
            if !live {
                plane.session_closed(s.uid, &s.name);
            }
            live
        });
        drop(plane);
        self.flush();
    }

    fn disconnected(&mut self, badge: u64) {
        self.unwatch(badge);
        self.proposals.gone(badge);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_say_what() {
        let (accounts, auth, login) = (permabi::accounts_app_brand(0x1000), permabi::auth_app_brand(0x1000), 0x6874_7561);
        for op in USERS_OP_USER_LIST..=USERS_OP_PROPOSAL_CLOSE {
            let reads = [USERS_OP_USER_LIST, USERS_OP_SETTINGS_GET, USERS_OP_WATCH, USERS_OP_SESSION_LIST].contains(&op);
            let asks = op == USERS_OP_PROPOSE || op == USERS_OP_PROPOSAL_STATE;
            let takes = op == USERS_OP_PROPOSAL_NEXT || op == USERS_OP_PROPOSAL_CLOSE;
            assert_eq!(allowed(accounts, op), reads || asks, "{op}");
            assert_eq!(allowed(auth, op), !asks && !takes, "{op}");
            assert_eq!(allowed(login, op), !asks, "{op}");
        }
        assert!(!allowed(accounts, 99));
    }
}
