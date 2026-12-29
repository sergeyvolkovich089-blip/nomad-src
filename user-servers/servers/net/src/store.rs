//! The interface's configuration between two starts: `/state/net/config`, the
//! bytes of [`netsockabi::NetConfig`]. srv-net speaks to srv-fs under its own
//! brand (`fsnt`), whose session sees that folder and nothing else of the
//! tree. The volume brings the folder; before it is mounted there is none,
//! so the main loop asks again later.
//!
//! **Runs only on the target.**

use fs::{
    FS_E_NOT_FOUND, FS_KIND_FILE, FS_OK, FS_OP_CLOSE, FS_OP_CREATE, FS_OP_FSYNC, FS_OP_OPEN_BUF, FS_OP_READ,
    FS_OP_WALK, FS_OP_WRITE_BUF, FS_WRITE_BUF_HEADER,
};
use netsockabi::{NET_CONFIG_BYTES, NetConfig};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::session::ClientSession;
use nomad::wire::VOID_CAP;
use nomad::{MsgRegs, SysResult};

const DIR: &[u8] = b"/state/net\0";
const FILE: &str = "config";
const PAGE: usize = 4096;

// Between the frame-copy page of `sockets` and the NIC driver's slabs.
const RING_VA: usize = 0x0000_6600_0000_0000;
const PAGE_VA: usize = 0x0000_6600_0010_0000;
const WINDOW_VA: usize = 0x0000_6600_0020_0000;

/// What the file says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    Config(NetConfig),
    /// The volume is there, and nothing was ever set or the file is damaged.
    Nothing,
}

/// The file over srv-fs.
pub struct ConfigStore {
    door: CapHandle,
    pool: CapHandle,
    as_cap: CapHandle,
    /// The request's page (owned), mapped at [`PAGE_VA`].
    page: Option<CapHandle>,
    session: Option<ClientSession>,
    tag: u64,
}

impl ConfigStore {
    /// `door`: srv-fs under `fsnt`; `pool`, `as_cap`: the tranche's.
    pub fn new(door: u64, pool: u64, as_cap: u64) -> Self {
        let handle = |cap: u64| CapHandle(cap as usize);
        ConfigStore { door: handle(door), pool: handle(pool), as_cap: handle(as_cap), page: None, session: None, tag: 0 }
    }

    /// `Err`: there is no such place (yet).
    pub fn load(&mut self) -> Result<Kept, ()> {
        let dir = self.folder()?;
        let file = self.walk(dir);
        self.close(dir);
        let file = match file {
            Ok(file) => file,
            Err(FS_E_NOT_FOUND) => return Ok(Kept::Nothing),
            Err(_) => return Err(()),
        };
        let mut bytes = [0; NET_CONFIG_BYTES];
        let read = self.read(file, &mut bytes);
        self.close(file);
        let config = NetConfig::decode(&bytes[..read?]);
        Ok(config.map_or(Kept::Nothing, Kept::Config))
    }

    pub fn save(&mut self, bytes: &[u8]) -> Result<(), ()> {
        let dir = self.folder()?;
        let file = match self.walk(dir) {
            Err(FS_E_NOT_FOUND) => self.name().and_then(|()| self.ok(FS_OP_CREATE, dir, FS_KIND_FILE as u64, true)),
            found => found,
        };
        self.close(dir);
        let file = file.map_err(|_| ())?;
        // All the bytes in one request: the volume takes them whole or not.
        let page = self.page();
        page[..8].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        page[FS_WRITE_BUF_HEADER..FS_WRITE_BUF_HEADER + bytes.len()].copy_from_slice(bytes);
        let written = self.ok(FS_OP_WRITE_BUF, file, 0, true);
        let safe = self.ok(FS_OP_FSYNC, file, 0, false);
        self.close(file);
        if written == Ok(bytes.len() as u64) && safe.is_ok() { Ok(()) } else { Err(()) }
    }

    fn connect(&mut self) -> Result<(), ()> {
        if self.page.is_none() {
            let SysResult::Ok(frame) = nomad::mem::mem_alloc_kind(self.pool, CapKind::Ref, 0) else { return Err(()) };
            let frame = CapHandle(frame);
            let rights = Rights::READ.union(Rights::WRITE);
            if let SysResult::Err(_) =
                nomad::mem::mem_map(frame, CapKind::Owned, self.as_cap, CapKind::Ref, PAGE_VA, rights)
            {
                let _ = nomad::cap::cap_destroy_owned(frame);
                return Err(());
            }
            self.page = Some(frame);
        }
        if self.session.is_none() {
            let session = ClientSession::connect_conveyed(self.door, CapKind::Ref, self.pool, self.as_cap, RING_VA);
            self.session = Some(session.map_err(|_| ())?);
        }
        Ok(())
    }

    /// The page, once [`Self::connect`] has succeeded.
    fn page(&mut self) -> &mut [u8] {
        debug_assert!(self.page.is_some());
        // SAFETY: mapped read-write at connect for the process's life, one
        // page, only ever borrowed through `self`.
        unsafe { core::slice::from_raw_parts_mut(PAGE_VA as *mut u8, PAGE) }
    }

    /// One request, and the page with it if `page`: the first result and the
    /// window of a READ.
    fn call(&mut self, op: u64, handle: u64, offset: u64, page: bool) -> Result<(u64, Option<CapHandle>), u64> {
        self.connect().map_err(|()| u64::MAX)?;
        let (Some(frame), Some(session)) = (self.page, self.session.as_mut()) else { return Err(u64::MAX) };
        self.tag = self.tag.wrapping_add(1) & 0xFFFF_FFFF;
        let void = CapHandle(VOID_CAP as usize);
        let mut caps = [void; 4];
        if page {
            let rights = Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER);
            let SysResult::Ok(copy) = nomad::cap::cap_mint(frame, CapKind::Owned, rights, 0) else {
                return Err(u64::MAX);
            };
            caps[0] = CapHandle(copy);
        }
        let mut msg = MsgRegs::ZEROED;
        (msg.r[1], msg.r[2], msg.r[3], msg.r[4]) = (op, self.tag, handle, offset);
        let mut back = [void; 4];
        if session.call(&mut msg, &caps, &mut back) != Ok(0) {
            if page {
                let _ = nomad::cap::cap_destroy(caps[0]);
            }
            // The next request connects again.
            self.session = None;
            return Err(u64::MAX);
        }
        let mut window = None;
        for (i, cap) in back.into_iter().enumerate().filter(|(_, cap)| *cap != void) {
            if i == 0 && msg.r[2] == FS_OK && op == FS_OP_READ {
                window = Some(cap);
            } else {
                let _ = nomad::cap::cap_destroy(cap);
            }
        }
        if msg.r[1] == self.tag && msg.r[2] == FS_OK { Ok((msg.r[3], window)) } else { Err(msg.r[2]) }
    }

    fn ok(&mut self, op: u64, handle: u64, offset: u64, page: bool) -> Result<u64, u64> {
        self.call(op, handle, offset, page).map(|(first, _)| first)
    }

    fn close(&mut self, handle: u64) {
        let _ = self.ok(FS_OP_CLOSE, handle, 0, false);
    }

    fn folder(&mut self) -> Result<u64, ()> {
        self.connect()?;
        self.page()[..DIR.len()].copy_from_slice(DIR);
        self.ok(FS_OP_OPEN_BUF, 0, 0, true).map_err(|_| ())
    }

    fn name(&mut self) -> Result<(), u64> {
        fs::encode_name(FILE, self.page()).map(|_| ()).ok_or(u64::MAX)
    }

    fn walk(&mut self, dir: u64) -> Result<u64, u64> {
        self.name()?;
        self.ok(FS_OP_WALK, dir, 0, true)
    }

    /// The file's first bytes: on the page, or in a window srv-fs lends.
    fn read(&mut self, file: u64, out: &mut [u8]) -> Result<usize, ()> {
        let (n, window) = self.call(FS_OP_READ, file, 0, true).map_err(|_| ())?;
        let n = (n as usize).min(out.len());
        let Some(window) = window else {
            out[..n].copy_from_slice(&self.page()[..n]);
            return Ok(n);
        };
        let mapped = nomad::mem::mem_map(window, CapKind::Ref, self.as_cap, CapKind::Ref, WINDOW_VA, Rights::READ);
        let done = matches!(mapped, SysResult::Ok(_));
        if done {
            // SAFETY: one page, just mapped, unmapped below.
            out[..n].copy_from_slice(unsafe { core::slice::from_raw_parts(WINDOW_VA as *const u8, n) });
            let _ = nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, WINDOW_VA, PAGE);
        }
        let _ = nomad::cap::cap_destroy(window);
        if done { Ok(n) } else { Err(()) }
    }
}
