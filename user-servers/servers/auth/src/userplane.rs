//! The user plane's wiring: the logon gate over the shared [`Plane`]
//! and the request server behind SRV.Auth's door (frames in and out,
//! the watchers). The decisions are [`crate::userdb`]'s.

extern crate alloc;

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use authabi::users::{
    Settings, UserEdit, UserInfo, USERS_E_BAD_FRAME, USERS_E_BAD_OPCODE, USERS_E_NO_USER, USERS_OK,
    USERS_OP_SETTINGS_GET, USERS_OP_SETTINGS_SET, USERS_OP_USER_ADD, USERS_OP_USER_LIST,
    USERS_OP_USER_PASSWORD, USERS_OP_USER_REMOVE, USERS_OP_USER_UPDATE, USERS_OP_WATCH, VOID_CAP,
};
use authcore::{Gate, GateError, Projection};
use nomad::cap::{CapHandle, Rights};
use nomad::{CapKind, SysResult};

use crate::run::UserPlaneSeam;
use crate::userdb::{Plane, StoreIo};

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

/// The user plane's server.
pub struct UsersServe<I: StoreIo> {
    pub plane: Rc<RefCell<Plane<I>>>,
    pub as_cap: CapHandle,
    /// The source word SETTINGS_GET reports.
    pub source: &'static [u8],
    watchers: Vec<CapHandle>,
}

impl<I: StoreIo> UsersServe<I> {
    pub fn new(plane: Rc<RefCell<Plane<I>>>, as_cap: CapHandle, source: &'static [u8]) -> Self {
        UsersServe { plane, as_cap, source, watchers: Vec::new() }
    }

    /// Runs `f` over the request frame mapped read-write; the frame
    /// reference is consumed.
    fn with_frame<R>(&mut self, cap: u64, f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        if cap == VOID_CAP {
            return None;
        }
        let frame = CapHandle(cap as usize);
        let mapped = nomad::mem::mem_map(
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

    /// Delivers the plane's pending events; a watcher that cannot take
    /// one is dropped.
    fn flush(&mut self) {
        let events: Vec<(u64, u64)> = core::mem::take(&mut self.plane.borrow_mut().events);
        for (kind, uid) in events {
            let word = (kind << 32 | (uid & 0xFFFF_FFFF)) as usize;
            self.watchers.retain(|w| match nomad::ipc::ipc_try_send(*w, CapKind::Ref, word) {
                SysResult::Ok(_) => true,
                SysResult::Err(_) => {
                    let _ = nomad::cap::cap_destroy(*w);
                    false
                }
            });
        }
    }

    fn op(&mut self, data: &[u64; 4], caps: &[u64; 4]) -> (u64, u64, u64) {
        let (a, b) = (data[2], data[3]);
        match data[0] {
            USERS_OP_USER_LIST => {
                let Some((info, next)) = self.plane.borrow_mut().list(a) else {
                    if caps[0] != VOID_CAP {
                        let _ = nomad::cap::cap_destroy(CapHandle(caps[0] as usize));
                    }
                    return (USERS_E_NO_USER, 0, 0);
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
                if caps[0] == VOID_CAP || self.watchers.len() >= WATCHERS_MAX {
                    if caps[0] != VOID_CAP {
                        let _ = nomad::cap::cap_destroy(CapHandle(caps[0] as usize));
                    }
                    return (USERS_E_BAD_FRAME, 0, 0);
                }
                self.watchers.push(CapHandle(caps[0] as usize));
                (USERS_OK, 0, 0)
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
    fn serve(&mut self, data: &[u64; 4], caps: &[u64; 4]) -> ([u64; 4], [u64; 4]) {
        let (status, r0, r1) = self.op(data, caps);
        self.flush();
        ([data[1], status, r0, r1], [VOID_CAP; 4])
    }
}
