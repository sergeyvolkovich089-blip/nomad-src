//! `users.db` through srv-fs: the [`StoreIo`] of the target. SRV.Auth
//! speaks to srv-fs under its own brand (`fsau`), the one session that
//! holds the `auth` label; the store's directory carries that label,
//! so no other session sees it.
//!
//! The layout: `/system/configs/auth/users.db`. Every `load` walks it
//! again (creating the two directories and the file when they are
//! missing, labeling `auth`); before the root volume is mounted `/` is
//! the read-only boot image and the walk fails: no store yet.

extern crate alloc;

use alloc::vec::Vec;

use fs::{
    FS_E_NOT_FOUND, FS_KIND_DIR, FS_KIND_FILE, FS_OK, FS_OP_CLOSE, FS_OP_CREATE, FS_OP_FSYNC,
    FS_OP_OPEN_BUF, FS_OP_READ, FS_OP_WALK, FS_OP_RENAME, FS_OP_WRITE_BUF, FS_OP_XGET, FS_OP_XSET, FS_WRITE_BUF_HEADER,
};
use nomad::cap::{CapHandle, Rights};
use nomad::session::ClientSession;
use nomad::{CapKind, MsgRegs, SysResult};

use crate::userdb::StoreIo;

/// The session ring (above the net client's).
pub const FS_RING_VA: u64 = 0x0000_0002_4000_0000;
/// Temporary ring for closing user sessions (`FS_OP_END_SESSION`).
pub const FS_END_RING_VA: u64 = 0x0000_0002_4001_0000;
/// The request frame.
pub const FS_SCRATCH_VA: u64 = 0x0000_0002_5000_0000;
/// A zero-copy READ's window.
pub const FS_WINDOW_VA: u64 = 0x0000_0002_5001_0000;

const PAGE: usize = 4096;
const VOID: u64 = u64::MAX;

/// The store's directory under `/system`, and its file.
const DIRS: [&str; 2] = ["configs", "auth"];
const FILE: &str = "users.db";
/// The account log beside it.
const LOG_FILE: &str = "accounts.log";

struct Link {
    session: ClientSession,
    tag: u64,
}

/// The store's file over srv-fs.
pub struct FsStore {
    door: CapHandle,
    pool: CapHandle,
    as_cap: CapHandle,
    /// The request frame (owned), mapped at [`FS_SCRATCH_VA`].
    scratch: Option<CapHandle>,
    link: Option<Link>,
    /// The open file (after a successful `load`), and the log's.
    file: Option<u64>,
    log: Option<u64>,
}

struct Answer {
    status: u64,
    r0: u64,
    window: Option<CapHandle>,
}

impl FsStore {
    /// `door`: srv-fs under `fsau`; `pool`, `as_cap`: the tranche's.
    pub fn new(door: CapHandle, pool: CapHandle, as_cap: CapHandle) -> Self {
        FsStore { door, pool, as_cap, scratch: None, link: None, file: None, log: None }
    }

    fn scratch(&mut self) -> &mut [u8] {
        // SAFETY: mapped read-write at connect, one page, ours alone.
        unsafe { core::slice::from_raw_parts_mut(FS_SCRATCH_VA as *mut u8, PAGE) }
    }

    fn connect(&mut self) -> Result<(), ()> {
        if self.scratch.is_none() {
            let frame = match nomad::mem::mem_alloc_kind(self.pool, CapKind::Ref, 0) {
                SysResult::Ok(h) => CapHandle(h),
                SysResult::Err(_) => return Err(()),
            };
            if let SysResult::Err(_) = nomad::mem::mem_map(
                frame,
                CapKind::Owned,
                self.as_cap,
                CapKind::Ref,
                FS_SCRATCH_VA as usize,
                Rights::READ.union(Rights::WRITE),
            ) {
                let _ = nomad::cap::cap_destroy_owned(frame);
                return Err(());
            }
            self.scratch = Some(frame);
        }
        if self.link.is_none() {
            let session = ClientSession::connect_conveyed(
                self.door,
                CapKind::Ref,
                self.pool,
                self.as_cap,
                FS_RING_VA as usize,
            )
            .map_err(|_| ())?;
            self.link = Some(Link { session, tag: 1 });
        }
        Ok(())
    }

    /// One request; `frame` conveys the scratch page.
    fn call(&mut self, op: u64, handle: u64, offset: u64, frame: bool) -> Result<Answer, ()> {
        self.connect()?;
        let scratch = self.scratch.ok_or(())?;
        let link = self.link.as_mut().ok_or(())?;
        link.tag = link.tag.wrapping_add(1) & 0xFFFF_FFFF;
        let tag = link.tag;
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = op;
        msg.r[2] = tag;
        msg.r[3] = handle;
        msg.r[4] = offset;
        let mut caps = [CapHandle(VOID as usize); 4];
        let mut minted = None;
        if frame {
            let reference = match nomad::cap::cap_mint(
                scratch,
                CapKind::Owned,
                Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER),
                0,
            ) {
                SysResult::Ok(h) => CapHandle(h),
                SysResult::Err(_) => return Err(()),
            };
            caps[0] = reference;
            minted = Some(reference);
        }
        let mut reply_caps = [CapHandle(VOID as usize); 4];
        match link.session.call(&mut msg, &caps, &mut reply_caps) {
            Ok(0) => {}
            _ => {
                if let Some(reference) = minted {
                    let _ = nomad::cap::cap_destroy(reference);
                }
                // A dead session: the next call connects again.
                self.link = None;
                self.file = None;
                self.log = None;
                return Err(());
            }
        }
        let window = (reply_caps[0].0 as u64 != VOID).then_some(reply_caps[0]);
        for extra in &reply_caps[1..] {
            if extra.0 as u64 != VOID {
                let _ = nomad::cap::cap_destroy(*extra);
            }
        }
        if msg.r[1] != tag {
            if let Some(w) = window {
                let _ = nomad::cap::cap_destroy(w);
            }
            return Err(());
        }
        Ok(Answer { status: msg.r[2], r0: msg.r[3], window })
    }

    /// A call that must succeed: its first result.
    fn ok(&mut self, op: u64, handle: u64, offset: u64, frame: bool) -> Result<u64, u64> {
        let a = self.call(op, handle, offset, frame).map_err(|_| u64::MAX)?;
        if let Some(w) = a.window {
            let _ = nomad::cap::cap_destroy(w);
        }
        if a.status != FS_OK {
            return Err(a.status);
        }
        Ok(a.r0)
    }

    fn close(&mut self, handle: u64) {
        let _ = self.ok(FS_OP_CLOSE, handle, 0, false);
    }

    fn name_frame(&mut self, name: &str) -> Result<(), u64> {
        fs::encode_name(name, self.scratch()).map(|_| ()).ok_or(u64::MAX)
    }

    fn walk(&mut self, dir: u64, name: &str) -> Result<u64, u64> {
        self.name_frame(name)?;
        self.ok(FS_OP_WALK, dir, 0, true)
    }

    fn create(&mut self, dir: u64, name: &str, kind: u8) -> Result<u64, u64> {
        self.name_frame(name)?;
        self.ok(FS_OP_CREATE, dir, kind as u64, true)
    }

    fn walk_or_create_dir(&mut self, dir: u64, name: &str) -> Result<u64, u64> {
        match self.walk(dir, name) {
            Err(FS_E_NOT_FOUND) => match self.create(dir, name, FS_KIND_DIR) {
                // A racing creator: walk to what it made.
                Err(fs::FS_E_EXISTS) => self.walk(dir, name),
                other => other,
            },
            other => other,
        }
    }

    fn label(&mut self, handle: u64, label: &[u8]) -> Result<(), u64> {
        let fork = fs::FS_LABEL_FORK.as_bytes();
        let frame = self.scratch();
        frame[..fork.len()].copy_from_slice(fork);
        frame[fork.len()] = 0;
        frame[fork.len() + 1..fork.len() + 1 + label.len()].copy_from_slice(label);
        self.ok(FS_OP_XSET, handle, fs::xattr_offset(0, label.len()), true).map(|_| ())
    }

    /// The labeled directory, open: `/system/configs/auth`.
    fn store_dir(&mut self) -> Result<u64, u64> {
        let path = b"/system\0";
        self.scratch()[..path.len()].copy_from_slice(path);
        let mut dir = self.ok(FS_OP_OPEN_BUF, 0, 0, true)?;
        for name in DIRS {
            let next = self.walk_or_create_dir(dir, name);
            self.close(dir);
            dir = next?;
        }
        // Every open re-labels (an older store, a label lost to a copy).
        if let Err(e) = self.label(dir, fs::FS_AUTH_LABEL.as_bytes()) {
            self.close(dir);
            return Err(e);
        }
        Ok(dir)
    }

    /// The label of the directory behind `handle`, when it has one.
    fn label_of(&mut self, handle: u64) -> Result<Option<Vec<u8>>, u64> {
        self.name_frame(fs::FS_LABEL_FORK)?;
        match self.ok(FS_OP_XGET, handle, 0, true) {
            Ok(n) => {
                let n = (n as usize).min(PAGE);
                Ok(Some(self.scratch()[..n].to_vec()))
            }
            Err(fs::FS_E_NOATTR) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `/home/<name>` of another account (a removed one whose name was
    /// given out again): it moves to `<name>.<its label>`, so the new
    /// account never inherits the old one's files.
    fn set_aside(&mut self, home: u64, name: &str, label: &[u8]) -> Result<(), u64> {
        let mut pair = Vec::with_capacity(2 * name.len() + label.len() + 3);
        pair.extend_from_slice(name.as_bytes());
        pair.push(0);
        pair.extend_from_slice(name.as_bytes());
        pair.push(b'.');
        pair.extend_from_slice(label);
        pair.push(0);
        self.scratch()[..pair.len()].copy_from_slice(&pair);
        self.ok(FS_OP_RENAME, home, home, true).map(|_| ())
    }

    /// The history of `dir` is kept, or not, unless somebody has decided it
    /// already. A file system without history and a read-only one have
    /// nothing to set.
    fn keep_history(&mut self, dir: u64, rule: u64) -> Result<(), u64> {
        let own = match self.ok(fs::FS_OP_HISTORY, dir, fs::FS_HISTORY_ASK, false) {
            Err(fs::FS_E_UNSUPPORTED) => return Ok(()),
            own => own?,
        };
        if own != fs::FS_HISTORY_INHERIT {
            return Ok(());
        }
        match self.ok(fs::FS_OP_HISTORY, dir, rule, false) {
            Err(fs::FS_E_READ_ONLY) => Ok(()),
            set => set.map(|_| ()),
        }
    }

    /// The history of a home is kept (HLFS-spec §4.6), that of its caches is
    /// not: they are rewritten all the time and can be made again.
    fn home_history(&mut self, home: u64) -> Result<(), u64> {
        self.keep_history(home, fs::FS_HISTORY_ON)?;
        let cache = match self.walk_or_create_dir(home, ".cache") {
            Err(fs::FS_E_READ_ONLY) => return Ok(()),
            cache => cache?,
        };
        let set = self.keep_history(cache, fs::FS_HISTORY_OFF);
        self.close(cache);
        set
    }

    /// Ensures `/home/<name>` exists, carries label `u<uid>` and keeps its
    /// history. Best-effort: fails cleanly when `/` is read-only (e.g. boot
    /// image).
    pub fn ensure_home(&mut self, name: &str, uid: u32) -> Result<(), u64> {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(u64::MAX);
        }
        self.connect().map_err(|_| u64::MAX)?;
        let root_path = b"/\0";
        self.scratch()[..root_path.len()].copy_from_slice(root_path);
        let root = self.ok(FS_OP_OPEN_BUF, 0, 0, true)?;
        let home = match self.walk_or_create_dir(root, "home") {
            Ok(h) => h,
            Err(e) => {
                self.close(root);
                return Err(e);
            }
        };
        self.close(root);
        let user_dir = match self.walk_or_create_dir(home, name) {
            Ok(h) => h,
            Err(e) => {
                self.close(home);
                return Err(e);
            }
        };
        let mut lbuf = [0u8; 11];
        let llen = fs::user_label(uid, &mut lbuf);
        let user_dir = match self.label_of(user_dir) {
            Ok(Some(l)) if l.first() == Some(&b'u') && l.len() <= lbuf.len() && l != lbuf[..llen] => {
                self.close(user_dir);
                let fresh = self.set_aside(home, name, &l).and_then(|()| self.create(home, name, FS_KIND_DIR));
                match fresh {
                    Ok(h) => h,
                    Err(e) => {
                        self.close(home);
                        return Err(e);
                    }
                }
            }
            Ok(_) => user_dir,
            Err(e) => {
                self.close(user_dir);
                self.close(home);
                return Err(e);
            }
        };
        self.close(home);
        // The label first: without it the home is everybody's.
        let res = self.label(user_dir, &lbuf[..llen]).and_then(|()| self.home_history(user_dir));
        self.close(user_dir);
        res
    }

    /// Requests a user-scoped FS session (`FS_OP_USER_SESSION`) for `uid`.
    pub fn open_user_session(&mut self, uid: u32, id: u64) -> Result<CapHandle, u64> {
        let a = self.call(fs::FS_OP_USER_SESSION, uid as u64, id, false).map_err(|_| u64::MAX)?;
        if a.status != FS_OK {
            if let Some(w) = a.window {
                let _ = nomad::cap::cap_destroy(w);
            }
            return Err(a.status);
        }
        a.window.ok_or(u64::MAX)
    }

    /// Closes a user FS session (`FS_OP_END_SESSION`) and drops its cap.
    pub fn close_user_session(&mut self, fs_cap: CapHandle) {
        if let Ok(mut session) = ClientSession::connect_conveyed(
            fs_cap,
            CapKind::Ref,
            self.pool,
            self.as_cap,
            FS_END_RING_VA as usize,
        ) {
            let void = CapHandle(VOID as usize);
            let mut msg = MsgRegs::ZEROED;
            msg.r[1] = fs::FS_OP_END_SESSION;
            msg.r[2] = 1;
            let mut reply_caps = [void; 4];
            let _ = session.call(&mut msg, &[void; 4], &mut reply_caps);
            session.disconnect(self.as_cap, CapKind::Ref);
        }
        let _ = nomad::cap::cap_destroy(fs_cap);
    }

    fn read_all(&mut self, file: u64) -> Result<Vec<u8>, ()> {
        let mut out = Vec::new();
        loop {
            let a = self.call(FS_OP_READ, file, out.len() as u64, true)?;
            if a.status != FS_OK {
                if let Some(w) = a.window {
                    let _ = nomad::cap::cap_destroy(w);
                }
                return Err(());
            }
            let n = (a.r0 as usize).min(PAGE);
            match a.window {
                Some(w) => {
                    let mapped = n == 0
                        || matches!(
                            nomad::mem::mem_map(w, CapKind::Ref, self.as_cap, CapKind::Ref, FS_WINDOW_VA as usize, Rights::READ),
                            SysResult::Ok(_)
                        );
                    if mapped && n > 0 {
                        // SAFETY: the window maps one read-only page.
                        let page = unsafe { core::slice::from_raw_parts(FS_WINDOW_VA as *const u8, n) };
                        out.extend_from_slice(page);
                        let _ = nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, FS_WINDOW_VA as usize, PAGE);
                    }
                    let _ = nomad::cap::cap_destroy(w);
                    if !mapped {
                        return Err(());
                    }
                }
                None => {
                    let page = self.scratch()[..n].to_vec();
                    out.extend_from_slice(&page);
                }
            }
            if n == 0 {
                return Ok(out);
            }
        }
    }
}

impl FsStore {
    /// `name` in the store's directory, opened or created, and its bytes
    /// (`None`: it was created).
    fn open_file(&mut self, name: &str) -> Result<(u64, Option<Vec<u8>>), ()> {
        // The request frame is mapped by the connect: before any write.
        self.connect()?;
        let dir = self.store_dir().map_err(|_| ())?;
        let found = self.walk(dir, name);
        let file = match found {
            Err(FS_E_NOT_FOUND) => self.create(dir, name, FS_KIND_FILE),
            other => other,
        };
        self.close(dir);
        let file = file.map_err(|_| ())?;
        if found.is_err() {
            return Ok((file, None));
        }
        match self.read_all(file) {
            Ok(bytes) => Ok((file, Some(bytes))),
            Err(()) => {
                self.close(file);
                Err(())
            }
        }
    }

    fn write_file(&mut self, file: u64, offset: u64, bytes: &[u8]) -> Result<(), ()> {
        self.connect()?;
        let mut done = 0usize;
        while done < bytes.len() {
            let chunk = (bytes.len() - done).min(PAGE - FS_WRITE_BUF_HEADER);
            let frame = self.scratch();
            frame[..8].copy_from_slice(&(chunk as u64).to_le_bytes());
            frame[FS_WRITE_BUF_HEADER..FS_WRITE_BUF_HEADER + chunk].copy_from_slice(&bytes[done..done + chunk]);
            let n = self.ok(FS_OP_WRITE_BUF, file, offset + done as u64, true).map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            done += (n as usize).min(chunk);
        }
        Ok(())
    }
}

impl StoreIo for FsStore {
    fn load(&mut self) -> Result<Option<Vec<u8>>, ()> {
        if let Some(old) = self.file.take() {
            self.close(old);
        }
        let (file, bytes) = self.open_file(FILE)?;
        self.file = Some(file);
        Ok(bytes)
    }

    fn write_at(&mut self, offset: u64, bytes: &[u8]) -> Result<(), ()> {
        let file = self.file.ok_or(())?;
        self.write_file(file, offset, bytes)
    }

    fn sync(&mut self) -> Result<(), ()> {
        let file = self.file.ok_or(())?;
        self.ok(FS_OP_FSYNC, file, 0, false).map(|_| ()).map_err(|_| ())
    }

    fn load_log(&mut self) -> Result<Vec<u8>, ()> {
        if let Some(old) = self.log.take() {
            self.close(old);
        }
        let (file, bytes) = self.open_file(LOG_FILE)?;
        self.log = Some(file);
        Ok(bytes.unwrap_or_default())
    }

    fn write_log(&mut self, offset: u64, bytes: &[u8]) -> Result<(), ()> {
        let file = match self.log {
            Some(file) => file,
            // The connection was lost with its handles.
            None => {
                let (file, _) = self.open_file(LOG_FILE)?;
                *self.log.insert(file)
            }
        };
        self.write_file(file, offset, bytes)?;
        self.ok(FS_OP_FSYNC, file, 0, false).map(|_| ()).map_err(|_| ())
    }
}
