//! RealVfs — the target's [`Vfs`](crate::vfs::Vfs) seam: one
//! `ClientSession` over the FS service doorbell (the tranche's
//! `ROLE_SERVICE` entry, badge `fses`), one scratch frame the calls
//! ride (paths, names, payloads — conveyed by reference, the server
//! maps it on its side), and the standard Request/Reply dialogues of
//! `include/abi/fs`.
//!
//! The dialogue shapes are the demo's own (lib/libcrt/demo — the FS-smoke
//! client): `msg.r[1..4]` = `[opcode, tag, handle, offset]`, the frame
//! cap riding `caps[0]` of the request train, the reply's
//! `result0/result1` in `r[2..4]`, a granted read window (the zero-copy
//! READ shape) in `reply_caps[0]`.
//!
//! The C surface (`posix_*`, below) hangs off one process-wide
//! singleton — the no-threads, one-init world this library serves
//! (docs/POSIX.md §6).

use crate::errno::Errno;
use crate::path::PATH_MAX;
use crate::planes::Planes;
use crate::time::Clock;
use crate::vfs::{DirEntry, NodeStat, Vfs, VfsError};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use fs::{Reply, FS_OK, VOID_CAP};
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::session::ClientSession;
use nomad::SysResult;
use nomad::wire::MsgRegs;

/// The FS service's connect brand (the tranche's `ROLE_SERVICE`
/// badge — permabi's SERVICE_FS row, the crt-demo's own word).
/// The FS service door's brand — the ABI's own word now (the v4
/// round promoted libposix's local `fses` to
/// [`fs::FS_SERVICE_BRAND`], the composition and this library name the
/// one constant).
pub const FS_SERVICE_BRAND: u64 = fs::FS_SERVICE_BRAND;

/// One page — the wire's transfer quantum.
const PAGE: usize = 0x1000;

/// A session train moves REF entries, so persistent scratch frames must
/// be minted for each call. The receiver destroys the moved reference
/// after it finishes mapping/copying the frame.
fn call_with_frame(
    session: &mut ClientSession,
    msg: &mut MsgRegs,
    frame: Option<CapHandle>,
    reply_caps: &mut [CapHandle; 4],
) -> Result<u64, ()> {
    let minted = if let Some(frame) = frame {
        match nomad::cap::cap_mint(
            frame,
            CapKind::Owned,
            Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(handle) => Some(CapHandle(handle)),
            SysResult::Err(_) => return Err(()),
        }
    } else {
        None
    };
    let caps = [
        minted.unwrap_or(CapHandle(VOID_CAP as usize)),
        CapHandle(VOID_CAP as usize),
        CapHandle(VOID_CAP as usize),
        CapHandle(VOID_CAP as usize),
    ];
    match session.call(msg, &caps, reply_caps) {
        Ok(status) => Ok(status),
        Err(_) => {
            if let Some(handle) = minted {
                // If the send was refused, the kernel returned the
                // moved reference to this table; after a later failure
                // it may already be gone, which cap_destroy tolerates.
                let _ = nomad::cap::cap_destroy(handle);
            }
            Err(())
        }
    }
}

/// The real seam: a connected session, a scratch frame, a spare
/// window VA (the zero-copy READ's landing zone).
pub struct RealVfs {
    session: Option<ClientSession>,
    boot_fs: CapHandle,
    pool: CapHandle,
    as_cap: CapHandle,
    ring_va: usize,
    scratch: CapHandle,
    scratch_va: usize,
    window_va: usize,
    tag: u64,
    /// The bound data area (`FS_OP_BIND_DATA`): its VA here and its
    /// byte length; 0 — none (an older server, or no VA budget), and
    /// file bytes ride the scratch frame a page per call.
    data_va: usize,
    data_len: usize,
    data_frame: Option<CapHandle>,
}

impl RealVfs {
    /// Connects: the session over the conveyed FS service sender, the
    /// scratch frame drawn from the pool and mapped RW (the belt's
    /// VAs are the caller's word — the demo's convention).
    pub fn connect(
        fs_service: CapHandle,
        pool: CapHandle,
        as_cap: CapHandle,
        ring_va: usize,
        scratch_va: usize,
        window_va: usize,
    ) -> Result<Self, VfsError> {
        let session = ClientSession::connect_conveyed(
            fs_service,
            CapKind::Ref,
            pool,
            as_cap,
            ring_va,
        )
        .map_err(|_| VfsError::Transport)?;
        let frame = match nomad::mem::mem_alloc_kind(pool, CapKind::Ref, 0) {
            nomad::SysResult::Ok(h) => CapHandle(h),
            nomad::SysResult::Err(_) => {
                session.disconnect(as_cap, CapKind::Ref);
                return Err(VfsError::Transport);
            }
        };
        if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Owned,
            as_cap,
            CapKind::Ref,
            scratch_va,
            Rights::READ.union(Rights::WRITE),
        ) {
            let _ = nomad::cap::cap_destroy_owned(frame);
            session.disconnect(as_cap, CapKind::Ref);
            return Err(VfsError::Transport);
        }
        Ok(RealVfs {
            session: Some(session),
            boot_fs: fs_service,
            pool,
            as_cap,
            ring_va,
            scratch: frame,
            scratch_va,
            window_va,
            tag: 1,
            data_va: 0,
            data_len: 0,
            data_frame: None,
        })
    }

    /// Switches the active FS session to `fs_cap` (or restores the boot
    /// FS session when `fs_cap` is `None`). Used by `lwsyslogin` on
    /// user LOGON/LOGOFF. Re-binds the pinned data area on the new
    /// connection when one was previously allocated.
    pub fn set_fs_session(&mut self, fs_cap: Option<CapHandle>) -> Result<(), VfsError> {
        let target = fs_cap.unwrap_or(self.boot_fs);
        if let Some(old) = self.session.take() {
            old.disconnect(self.as_cap, CapKind::Ref);
        }
        self.data_len = 0;
        let session = ClientSession::connect_conveyed(
            target,
            CapKind::Ref,
            self.pool,
            self.as_cap,
            self.ring_va,
        )
        .map_err(|_| VfsError::Transport)?;
        self.session = Some(session);
        if let Some(frame) = self.data_frame {
            let tag = self.next_tag();
            let mut msg = MsgRegs::ZEROED;
            msg.r[1] = fs::FS_OP_BIND_DATA;
            msg.r[2] = tag;
            let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
            if let Some(sess) = self.session.as_mut()
                && call_with_frame(sess, &mut msg, Some(frame), &mut reply_caps).is_ok()
            {
                let reply = Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &[VOID_CAP; 4]);
                if reply.tag == tag && reply.status == FS_OK && reply.result0 > 0 {
                    let max_bytes = (fs::FS_DATA_MAX_PAGES as usize) * PAGE;
                    self.data_len = (reply.result0 as usize).min(max_bytes);
                }
            }
        }
        Ok(())
    }

    /// Binds a data area at `va` (`FS_DATA_MAX_PAGES` pages of VA the
    /// caller reserved): one frame from `pool`, mapped here and handed
    /// to the server once; file reads and writes then move up to its
    /// size per call with no frame, map or TLB shootdown each. A refusal
    /// leaves the page-per-call path.
    pub fn bind_data(&mut self, pool: CapHandle, va: usize) -> bool {
        let pages = fs::FS_DATA_MAX_PAGES as usize;
        let order = pages.trailing_zeros() as usize;
        let frame = match nomad::mem::mem_alloc_kind(pool, CapKind::Ref, order) {
            nomad::SysResult::Ok(h) => CapHandle(h),
            nomad::SysResult::Err(_) => return false,
        };
        if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Owned,
            self.as_cap,
            CapKind::Ref,
            va,
            Rights::READ.union(Rights::WRITE),
        ) {
            let _ = nomad::cap::cap_destroy_owned(frame);
            return false;
        }
        let tag = self.next_tag();
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = fs::FS_OP_BIND_DATA;
        msg.r[2] = tag;
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        let Some(session) = self.session.as_mut() else {
            return false;
        };
        let ok = call_with_frame(session, &mut msg, Some(frame), &mut reply_caps).is_ok();
        let reply = Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &[VOID_CAP; 4]);
        if !ok || reply.tag != tag || reply.status != FS_OK || reply.result0 == 0 {
            let _ = nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, va, pages * PAGE);
            let _ = nomad::cap::cap_destroy_owned(frame);
            return false;
        }
        self.data_va = va;
        self.data_len = (reply.result0 as usize).min(pages * PAGE);
        self.data_frame = Some(frame);
        true
    }

    /// The bound data area's first `len` bytes.
    fn data_mut(&mut self, len: usize) -> &mut [u8] {
        // SAFETY: the area stays mapped for the process's life once
        // bound; only this client writes it between dialogues, and the
        // server only during one.
        unsafe { core::slice::from_raw_parts_mut(self.data_va as *mut u8, len.min(self.data_len)) }
    }

    /// One tag (the correlation word every reply must echo).
    fn next_tag(&mut self) -> u64 {
        let t = self.tag;
        self.tag = self.tag.wrapping_add(1);
        t
    }

    /// The scratch page as a slice.
    fn page(&self) -> &[u8] {
        // SAFETY: the scratch page is mapped for the process's whole
        // life (the constructor's own mapping); nothing else writes it
        // between the dialogue's publish and its reply.
        unsafe { core::slice::from_raw_parts(self.scratch_va as *const u8, PAGE) }
    }

    /// The scratch page as a mutable slice.
    fn page_mut(&mut self) -> &mut [u8] {
        // SAFETY: as `page`, and the caller is the only writer between
        // dialogues.
        unsafe { core::slice::from_raw_parts_mut(self.scratch_va as *mut u8, PAGE) }
    }

    /// Writes `payload` (NUL-terminated by the caller's word —
    /// `[u8]` + the terminating 0) into the scratch page.
    fn frame_write(&mut self, payload: &[u8]) -> Result<(), VfsError> {
        if payload.len() + 1 > PAGE {
            return Err(VfsError::Fs(fs::FS_E_NAME_TOO_LONG));
        }
        let page = self.page_mut();
        page[..payload.len()].copy_from_slice(payload);
        page[payload.len()] = 0;
        Ok(())
    }

    /// One dialogue: the request words, the frame riding `caps[0]`
    /// when the op takes one. Returns the decoded reply (tag checked,
    /// status carried — the CALLER translates).
    fn dialogue(
        &mut self,
        opcode: u64,
        handle: u64,
        offset: u64,
        ride_frame: bool,
    ) -> Result<Reply, VfsError> {
        let tag = self.next_tag();
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = opcode;
        msg.r[2] = tag;
        msg.r[3] = handle;
        msg.r[4] = offset;
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        let session = self.session.as_mut().ok_or(VfsError::Transport)?;
        call_with_frame(
            session,
            &mut msg,
            ride_frame.then_some(self.scratch),
            &mut reply_caps,
        )
            .map_err(|_| VfsError::Transport)?;
        let reply = Reply::decode(
            &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
            &[reply_caps[0].0 as u64, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        if reply.tag != tag {
            return Err(VfsError::Protocol);
        }
        Ok(reply)
    }

    /// The reply's refusal translation (status ≠ OK).
    fn checked(reply: Reply) -> Result<Reply, VfsError> {
        if reply.status == FS_OK {
            Ok(reply)
        } else {
            Err(VfsError::Fs(reply.status))
        }
    }

    /// OPEN_BUF + STAT: the open's own answer plus the node's record
    /// (the kind/mtime/ident half the open reply does not carry).
    fn open_shape(&mut self, path: &str) -> Result<(u64, NodeStat), VfsError> {
        self.frame_write(path.as_bytes())?;
        let reply = Self::checked(self.dialogue(fs::FS_OP_OPEN_BUF, 0, 0, true)?)?;
        let handle = reply.result0;
        match self.stat_handle(handle) {
            Ok(st) => Ok((handle, st)),
            Err(e) => {
                let _ = self.close(handle);
                Err(e)
            }
        }
    }

    /// STAT into the scratch frame, decoded onto the seam's record.
    fn stat_handle(&mut self, handle: u64) -> Result<NodeStat, VfsError> {
        let reply = Self::checked(self.dialogue(fs::FS_OP_STAT, handle, 0, true)?)?;
        let _ = reply.result0;
        let page = self.page();
        let (st, _total) = fs::Stat::decode(page).ok_or(VfsError::Protocol)?;
        Ok(NodeStat {
            kind: st.kind,
            size: st.size,
            mtime_ms: st.mtime_ms,
            ino: u64::from_le_bytes(st.ident[..8].try_into().unwrap_or([0; 8])),
        })
    }

    /// READ, both reply shapes: the frame-fill (the server copied into
    /// the conveyed scratch) and the zero-copy window grant (a fresh
    /// read-only view mapped at the spare VA, copied, retired).
    fn read_shape(&mut self, handle: u64, offset: u64, out: &mut [u8]) -> Result<u32, VfsError> {
        let reply = Self::checked(self.dialogue(fs::FS_OP_READ, handle, offset, true)?)?;
        let n = reply.result0 as usize;
        if reply.window_cap != VOID_CAP && n > 0 {
            let n = n.min(out.len()).min(PAGE);
            let window = CapHandle(reply.window_cap as usize);
            if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
                window,
                CapKind::Ref,
                self.as_cap,
                CapKind::Ref,
                self.window_va,
                Rights::READ,
            ) {
                let _ = nomad::cap::cap_destroy(window);
                return Err(VfsError::Transport);
            }
            // SAFETY: the mapping covers the granted window's span;
            // the copy is this call's own whole use of it.
            let src = unsafe {
                core::slice::from_raw_parts(self.window_va as *const u8, PAGE)
            };
            out[..n].copy_from_slice(&src[..n]);
            let _ = nomad::mem::mem_unmap_kind(
                self.as_cap,
                CapKind::Ref,
                self.window_va,
                PAGE,
            );
            let _ = nomad::cap::cap_destroy(window);
            return Ok(n as u32);
        }
        let n = n.min(out.len()).min(PAGE);
        out[..n].copy_from_slice(&self.page()[..n]);
        Ok(n as u32)
    }

    // -- v4: the attribute plane's dialogue shapes ---------------------

    /// GETATTR: the row into the scratch frame, decoded onto the seam's
    /// own re-export of the ABI record.
    fn attrs_handle(&mut self, handle: u64) -> Result<crate::vfs::AttrRow, VfsError> {
        let reply = Self::checked(self.dialogue(fs::FS_OP_GETATTR, handle, 0, true)?)?;
        let _ = reply.result0;
        let (row, _) = fs::AttrRow::decode(self.page()).ok_or(VfsError::Protocol)?;
        Ok(row)
    }

    /// SETATTR: the 24-byte AttrSet record into the scratch frame, the
    /// verb's reply the words alone.
    fn set_attrs_handle(
        &mut self,
        handle: u64,
        mode: Option<u64>,
        uid: Option<u64>,
        gid: Option<u64>,
    ) -> Result<(), VfsError> {
        let set = fs::AttrSet { mode, uid, gid };
        let page = self.page_mut();
        let wrote = set.encode_into(&mut page[..fs::FS_ATTR_SET_FIXED]).ok_or(VfsError::Protocol)?;
        let _ = wrote;
        Self::checked(self.dialogue(fs::FS_OP_SETATTR, handle, 0, true)?)?;
        Ok(())
    }

    /// SETTIME: the 32-byte TimeSet record (each `None` field — the
    /// omit sentinel).
    fn set_times_handle(
        &mut self,
        handle: u64,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        let omit = fs::FS_UTIME_OMIT;
        let times = fs::TimeSet {
            atime_sec: atime.map(|t| t.0).unwrap_or(0),
            atime_nsec: atime.map(|t| t.1).unwrap_or(omit),
            mtime_sec: mtime.map(|t| t.0).unwrap_or(0),
            mtime_nsec: mtime.map(|t| t.1).unwrap_or(omit),
        };
        let page = self.page_mut();
        times
            .encode_into(&mut page[..fs::FS_TIME_SET_FIXED])
            .ok_or(VfsError::Protocol)?;
        Self::checked(self.dialogue(fs::FS_OP_SETTIME, handle, 0, true)?)?;
        Ok(())
    }

    /// XGET: the name into the frame, the value out of it (the same
    /// conveyed frame, both directions — the READ discipline).
    fn xattr_get_handle(&mut self, handle: u64, name: &str) -> Result<Vec<u8>, VfsError> {
        self.frame_write(name.as_bytes())?;
        let reply = Self::checked(self.dialogue(fs::FS_OP_XGET, handle, 0, true)?)?;
        let n = (reply.result0 as usize).min(PAGE);
        Ok(self.page()[..n].to_vec())
    }

    /// XSET: the `name NUL value` frame, the offset word carrying the
    /// flags and the value's byte length (the frame's tail past the
    /// value is this scratch page's residue — the length is what makes
    /// the record's edge the wire's word).
    fn xattr_set_handle(
        &mut self,
        handle: u64,
        name: &str,
        value: &[u8],
        flags: u64,
    ) -> Result<(), VfsError> {
        if name.len() + 1 + value.len() > PAGE {
            return Err(VfsError::Fs(fs::FS_E_NAME_TOO_LONG));
        }
        let page = self.page_mut();
        page[..name.len()].copy_from_slice(name.as_bytes());
        page[name.len()] = 0;
        page[name.len() + 1..name.len() + 1 + value.len()].copy_from_slice(value);
        let offset = fs::xattr_offset(flags, value.len());
        Self::checked(self.dialogue(fs::FS_OP_XSET, handle, offset, true)?)?;
        Ok(())
    }

    /// XLIST: the names packed `name NUL name NUL …` in the reply
    /// frame (`result0` the total bytes).
    fn xattr_list_handle(&mut self, handle: u64) -> Result<Vec<String>, VfsError> {
        let reply = Self::checked(self.dialogue(fs::FS_OP_XLIST, handle, 0, true)?)?;
        let total = (reply.result0 as usize).min(PAGE);
        let bytes = &self.page()[..total];
        let mut out = Vec::new();
        let mut at = 0usize;
        while at < total {
            let end = bytes[at..total]
                .iter()
                .position(|&b| b == 0)
                .map(|p| at + p)
                .ok_or(VfsError::Protocol)?;
            let name = core::str::from_utf8(&bytes[at..end]).map_err(|_| VfsError::Protocol)?;
            out.push(String::from(name));
            at = end + 1;
        }
        Ok(out)
    }

    /// XREMOVE: the name into the frame.
    fn xattr_remove_handle(&mut self, handle: u64, name: &str) -> Result<(), VfsError> {
        self.frame_write(name.as_bytes())?;
        Self::checked(self.dialogue(fs::FS_OP_XREMOVE, handle, 0, true)?)?;
        Ok(())
    }
}

impl Vfs for RealVfs {
    fn open_abs(&mut self, path: &str) -> Result<(u64, NodeStat), VfsError> {
        self.open_shape(path)
    }

    fn openat(&mut self, dir: u64, path: &str) -> Result<(u64, NodeStat), VfsError> {
        self.frame_write(path.as_bytes())?;
        let reply = Self::checked(self.dialogue(fs::FS_OP_OPENAT, dir, 0, true)?)?;
        let handle = reply.result0;
        match self.stat_handle(handle) {
            Ok(st) => Ok((handle, st)),
            Err(e) => {
                let _ = self.close(handle);
                Err(e)
            }
        }
    }

    fn walk(&mut self, dir: u64, name: &str) -> Result<(u64, NodeStat), VfsError> {
        self.frame_write(name.as_bytes())?;
        let reply = Self::checked(self.dialogue(fs::FS_OP_WALK, dir, 0, true)?)?;
        let handle = reply.result0;
        match self.stat_handle(handle) {
            Ok(st) => Ok((handle, st)),
            Err(e) => {
                let _ = self.close(handle);
                Err(e)
            }
        }
    }

    fn read(&mut self, handle: u64, offset: u64, out: &mut [u8]) -> Result<u32, VfsError> {
        if self.data_len > 0 {
            let want = out.len().min(self.data_len);
            if let Some(word) = fs::data_arg(handle, want as u32) {
                let reply = Self::checked(self.dialogue(fs::FS_OP_READ_DATA, word, offset, false)?)?;
                let n = (reply.result0 as usize).min(want);
                out[..n].copy_from_slice(&self.data_mut(n)[..n]);
                return Ok(n as u32);
            }
        }
        self.read_shape(handle, offset, out)
    }

    fn io_chunk(&self) -> usize {
        self.data_len.max(PAGE)
    }

    fn write(&mut self, handle: u64, offset: u64, data: &[u8]) -> Result<u32, VfsError> {
        if self.data_len > 0 && data.len() <= self.data_len {
            if let Some(word) = fs::data_arg(handle, data.len() as u32) {
                self.data_mut(data.len()).copy_from_slice(data);
                let reply = Self::checked(self.dialogue(fs::FS_OP_WRITE_DATA, word, offset, false)?)?;
                return Ok(reply.result0 as u32);
            }
        }
        if data.len() > PAGE {
            return Err(VfsError::Fs(fs::FS_E_BOUNDS));
        }
        let page = self.page_mut();
        if data.len() == PAGE {
            page.copy_from_slice(data);
            let reply = Self::checked(self.dialogue(fs::FS_OP_WRITE, handle, offset, true)?)?;
            return Ok(reply.result0 as u32);
        }
        // Fallback for < PAGE writes: FS_OP_WRITE writes the entire 4 KiB
        // scratch frame, so use FS_OP_WRITE_BUF (8-byte LE length + payload).
        let n = data.len().min(PAGE - fs::FS_WRITE_BUF_HEADER);
        page[..fs::FS_WRITE_BUF_HEADER].copy_from_slice(&(n as u64).to_le_bytes());
        page[fs::FS_WRITE_BUF_HEADER..fs::FS_WRITE_BUF_HEADER + n].copy_from_slice(&data[..n]);
        let reply = Self::checked(self.dialogue(fs::FS_OP_WRITE_BUF, handle, offset, true)?)?;
        Ok(reply.result0 as u32)
    }

    /// `APPEND` (v10): the server's own anchor. One page at most moves
    /// per call — a longer piece is a short append, the caller's loop
    /// sends the rest ([`append_shape`]). An older server answers
    /// `FS_E_BAD_OPCODE` — the caller degrades to the cached size,
    /// the old client-side anchor.
    fn append(&mut self, handle: u64, data: &[u8]) -> Result<(u32, u64), VfsError> {
        let (opcode, at, n) = append_shape(data.len());
        let page = self.page_mut();
        if at > 0 {
            page[..at].copy_from_slice(&(n as u64).to_le_bytes());
        }
        page[at..at + n].copy_from_slice(&data[..n]);
        let reply = Self::checked(self.dialogue(opcode, handle, 0, true)?)?;
        Ok((reply.result0 as u32, reply.result1))
    }

    fn close(&mut self, handle: u64) -> Result<(), VfsError> {
        Self::checked(self.dialogue(fs::FS_OP_CLOSE, handle, 0, false)?)?;
        Ok(())
    }

    fn create(&mut self, dir: u64, name: &str, kind: u8) -> Result<u64, VfsError> {
        self.frame_write(name.as_bytes())?;
        let reply = Self::checked(self.dialogue(fs::FS_OP_CREATE, dir, kind as u64, true)?)?;
        Ok(reply.result0)
    }

    fn symlink(&mut self, dir: u64, name: &str, target: &str) -> Result<u64, VfsError> {
        if name.len() + target.len() + 2 > PAGE {
            return Err(VfsError::Fs(fs::FS_E_NAME_TOO_LONG));
        }
        let page = self.page_mut();
        page[..name.len()].copy_from_slice(name.as_bytes());
        page[name.len()] = 0;
        page[name.len() + 1..name.len() + 1 + target.len()].copy_from_slice(target.as_bytes());
        page[name.len() + 1 + target.len()] = 0;
        let reply =
            Self::checked(self.dialogue(fs::FS_OP_CREATE, dir, fs::FS_KIND_SYMLINK as u64, true)?)?;
        Ok(reply.result0)
    }

    fn remove(&mut self, handle: u64) -> Result<(), VfsError> {
        Self::checked(self.dialogue(fs::FS_OP_REMOVE, handle, 0, false)?)?;
        Ok(())
    }

    fn rename(
        &mut self,
        old_dir: u64,
        old_name: &str,
        new_dir: u64,
        new_name: &str,
    ) -> Result<(), VfsError> {
        if old_name.len() + new_name.len() + 2 > PAGE {
            return Err(VfsError::Fs(fs::FS_E_NAME_TOO_LONG));
        }
        let page = self.page_mut();
        page[..old_name.len()].copy_from_slice(old_name.as_bytes());
        page[old_name.len()] = 0;
        let mid = old_name.len() + 1;
        page[mid..mid + new_name.len()].copy_from_slice(new_name.as_bytes());
        page[mid + new_name.len()] = 0;
        Self::checked(self.dialogue(fs::FS_OP_RENAME, old_dir, new_dir, true)?)?;
        Ok(())
    }

    fn link(&mut self, file: u64, dir: u64, name: &str) -> Result<(), VfsError> {
        self.frame_write(name.as_bytes())?;
        Self::checked(self.dialogue(fs::FS_OP_LINK, file, dir, true)?)?;
        Ok(())
    }

    fn mount(&mut self, dir: u64, target: &str) -> Result<(), VfsError> {
        self.frame_write(target.as_bytes())?;
        Self::checked(self.dialogue(fs::FS_OP_MOUNT, dir, 0, true)?)?;
        Ok(())
    }

    fn umount(&mut self, target: &str) -> Result<(), VfsError> {
        self.frame_write(target.as_bytes())?;
        Self::checked(self.dialogue(fs::FS_OP_UMOUNT, 0, 0, true)?)?;
        Ok(())
    }

    fn fsync(&mut self, handle: u64) -> Result<(), VfsError> {
        Self::checked(self.dialogue(fs::FS_OP_FSYNC, handle, 0, false)?)?;
        Ok(())
    }

    fn truncate(&mut self, handle: u64, len: u64) -> Result<(), VfsError> {
        Self::checked(self.dialogue(fs::FS_OP_TRUNCATE, handle, len, false)?)?;
        Ok(())
    }

    fn description_call(&mut self, op: u64, handle: u64, value: u64) -> Result<(u64, u64), VfsError> {
        let reply = Self::checked(self.dialogue(op, handle, value, false)?)?;
        Ok((reply.result0, reply.result1))
    }

    fn lock(&mut self, handle: u64, rec: &fs::LockRec) -> Result<fs::LockRec, VfsError> {
        rec.encode_into(self.page_mut()).ok_or(VfsError::Protocol)?;
        Self::checked(self.dialogue(fs::FS_OP_LOCK, handle, 0, true)?)?;
        fs::LockRec::decode(self.page()).ok_or(VfsError::Protocol)
    }

    fn dup(&mut self, handle: u64) -> Result<u64, VfsError> {
        let reply = Self::checked(self.dialogue(fs::FS_OP_DUP, handle, 0, false)?)?;
        Ok(reply.result0)
    }

    fn handle_quota(&mut self) -> Option<u64> {
        let reply = Self::checked(self.dialogue(fs::FS_OP_SESSION_LIMITS, 0, 0, false).ok()?).ok()?;
        Some(reply.result0)
    }

    fn stat(&mut self, handle: u64) -> Result<NodeStat, VfsError> {
        self.stat_handle(handle)
    }

    fn readdir(
        &mut self,
        handle: u64,
        cookie: u64,
    ) -> Result<(Vec<DirEntry>, u64), VfsError> {
        let reply = Self::checked(self.dialogue(fs::FS_OP_READDIR, handle, cookie, true)?)?;
        let next = reply.result1;
        let page = self.page();
        let mut off = 0usize;
        let mut out = Vec::new();
        let total = (reply.result0 as usize).min(PAGE);
        while off + fs::FS_STAT_FIXED <= total {
            let Some((st, used)) = fs::Stat::decode(&page[off..total]) else {
                break;
            };
            // The listing's cookie is the entry's own identity (the
            // resume anchor — the server's readdir_cookie word).
            out.push(DirEntry {
                name: String::from(st.name),
                kind: st.kind,
                cookie: server_readdir_cookie(st.name),
            });
            off += used;
        }
        Ok((out, next))
    }

    fn readlink(&mut self, handle: u64) -> Result<String, VfsError> {
        let reply = Self::checked(self.dialogue(fs::FS_OP_READ, handle, 0, true)?)?;
        let n = (reply.result0 as usize).min(PAGE);
        let bytes = &self.page()[..n];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(n);
        String::from_utf8(bytes[..end].to_vec()).map_err(|_| VfsError::Protocol)
    }

    // -- v4: the attribute plane (one dialogue per verb) ---------------

    fn attrs(&mut self, handle: u64) -> Result<crate::vfs::AttrRow, VfsError> {
        self.attrs_handle(handle)
    }

    fn set_attrs(
        &mut self,
        handle: u64,
        mode: Option<u64>,
        uid: Option<u64>,
        gid: Option<u64>,
    ) -> Result<(), VfsError> {
        self.set_attrs_handle(handle, mode, uid, gid)
    }

    fn set_times(
        &mut self,
        handle: u64,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        self.set_times_handle(handle, atime, mtime)
    }

    fn xattr_get(&mut self, handle: u64, name: &str) -> Result<Vec<u8>, VfsError> {
        self.xattr_get_handle(handle, name)
    }

    fn xattr_set(
        &mut self,
        handle: u64,
        name: &str,
        value: &[u8],
        flags: u64,
    ) -> Result<(), VfsError> {
        self.xattr_set_handle(handle, name, value, flags)
    }

    fn xattr_list(&mut self, handle: u64) -> Result<Vec<String>, VfsError> {
        self.xattr_list_handle(handle)
    }

    fn xattr_remove(&mut self, handle: u64, name: &str) -> Result<(), VfsError> {
        self.xattr_remove_handle(handle, name)
    }
}

// ---------------------------------------------------------------------------
// The real planes: the dev door (devabi), the claimed GIO-stream
// sessions, the net door (netsockabi), the clock, the sleeper, the
// task subset — the target's [`Planes`](crate::planes::Planes) bundle.
// ---------------------------------------------------------------------------

/// The dev door's session — the devabi dialogue over one
/// `ClientSession` (the tranche's `ROLE_SERVICE` entry, badge
/// `devs`), the ENUM table frame mapped at a spare VA when taken.
pub struct RealDev {
    session: Option<ClientSession>,
    as_cap: CapHandle,
    window_va: usize,
    tag: u64,
}

impl RealDev {
    /// Connects over the dev service sender (the same conveyance
    /// discipline `RealVfs` rides).
    pub fn connect(
        dev_service: Option<CapHandle>,
        pool: CapHandle,
        as_cap: CapHandle,
        ring_va: usize,
        window_va: usize,
    ) -> Result<Self, VfsError> {
        match dev_service {
            None => Ok(RealDev {
                session: None,
                as_cap,
                window_va,
                tag: 1,
            }),
            Some(door) => {
                let session = ClientSession::connect_conveyed(
                    door,
                    CapKind::Ref,
                    pool,
                    as_cap,
                    ring_va,
                )
                .map_err(|_| VfsError::Transport)?;
                Ok(RealDev { session: Some(session), as_cap, window_va, tag: 1 })
            }
        }
    }

    /// One devabi dialogue: data = `[op, tag, key, aux]`, reply data =
    /// `[tag, status, result0, result1]` (the reply cap, when the op
    /// conveys one, lands in `reply_caps[0]`).
    fn dialogue(
        &mut self,
        op: u64,
        key: u64,
        aux: u64,
    ) -> Result<(devabi::Reply, u64), VfsError> {
        let Some(session) = self.session.as_mut() else {
            // No door in the tranche: the honest transport refusal.
            return Err(VfsError::Transport);
        };
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = op;
        msg.r[2] = tag;
        msg.r[3] = key;
        msg.r[4] = aux;
        let caps = [
            CapHandle(fs::VOID_CAP as usize),
            CapHandle(fs::VOID_CAP as usize),
            CapHandle(fs::VOID_CAP as usize),
            CapHandle(fs::VOID_CAP as usize),
        ];
        let mut reply_caps = [CapHandle(fs::VOID_CAP as usize); 4];
        session
            .call(&mut msg, &caps, &mut reply_caps)
            .map_err(|_| VfsError::Transport)?;
        let reply = devabi::Reply {
            tag: msg.r[1],
            status: msg.r[2],
            result0: msg.r[3],
            result1: msg.r[4],
            out_cap: reply_caps[0].0 as u64,
        };
        if reply.tag != tag {
            return Err(VfsError::Protocol);
        }
        Ok((reply, reply_caps[0].0 as u64))
    }
}

impl crate::devfs::DevRegistry for RealDev {
    fn enumerate(&mut self) -> Result<Vec<devabi::DevInfoRecord>, Errno> {
        let (reply, table_cap) = self.dialogue(devabi::DEV_OP_ENUM, 0, 0)
            .map_err(|e| e.errno())?;
        if reply.status != devabi::DEV_OK || table_cap == devabi::VOID_CAP {
            return Err(Errno::Io);
        }
        let frame = CapHandle(table_cap as usize);
        if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Ref,
            self.as_cap,
            CapKind::Ref,
            self.window_va,
            Rights::READ,
        ) {
            let _ = nomad::cap::cap_destroy(frame);
            return Err(Errno::Io);
        }
        // SAFETY: the mapped table page — the header plus `count`
        // 40-byte records, all inside the one page (DEV_ENUM_MAX=63).
        let page = unsafe { core::slice::from_raw_parts(self.window_va as *const u8, 0x1000) };
        let out = (|| -> Option<Vec<devabi::DevInfoRecord>> {
            let hdr = unsafe { &*(page.as_ptr() as *const devabi::DevEnumHeader) };
            if hdr.magic != devabi::DEV_ENUM_MAGIC || hdr.count > devabi::DEV_ENUM_MAX as u64 {
                return None;
            }
            let base =
                page.as_ptr() as usize + core::mem::size_of::<devabi::DevEnumHeader>();
            let recs = unsafe {
                core::slice::from_raw_parts(
                    base as *const devabi::DevInfoRecord,
                    hdr.count as usize,
                )
            };
            Some(recs.iter().copied().collect())
        })();
        let _ = nomad::mem::mem_unmap_kind(
            self.as_cap,
            CapKind::Ref,
            self.window_va,
            0x1000,
        );
        let _ = nomad::cap::cap_destroy(frame);
        out.ok_or(Errno::Io)
    }

    fn claim(&mut self, device_id: u64) -> Result<u64, Errno> {
        let (reply, cap) = self.dialogue(devabi::DEV_OP_CLAIM, device_id, 0)
            .map_err(|e| e.errno())?;
        if reply.status != devabi::DEV_OK || cap == devabi::VOID_CAP {
            return Err(Errno::Io);
        }
        Ok(cap)
    }

    fn claim_class(&mut self, class: u32) -> Result<u64, Errno> {
        let (reply, cap) = self.dialogue(devabi::DEV_OP_CLAIM_CLASS, class as u64, 0)
            .map_err(|e| e.errno())?;
        if reply.status != devabi::DEV_OK || cap == devabi::VOID_CAP {
            return Err(Errno::Io);
        }
        Ok(cap)
    }

    fn claim_named(&mut self, name: &str) -> Result<u64, Errno> {
        let selector = devabi::dev_selector(devabi::DEV_SEL_NAME, devabi::dev_name_hash(name.as_bytes()));
        let (reply, cap) = self
            .dialogue(devabi::DEV_OP_CLAIM_CLASS, devabi::DEV_CLASS_STREAM as u64, selector)
            .map_err(|e| e.errno())?;
        match reply.status {
            devabi::DEV_OK if cap != devabi::VOID_CAP => Ok(cap),
            devabi::DEV_E_NO_INSTANCE => Err(Errno::NoEnt),
            // A name of another class (`rtc0`): no byte plane.
            devabi::DEV_E_CLASS => Err(Errno::NoDev),
            _ => Err(Errno::Io),
        }
    }
}

/// One claimed STREAM service cap's session — the GIO-stream dialect
/// (`INFO/READ/WRITE/FLUSH`, the payload riding the conveyed frame).
pub struct RealStream {
    session: Option<ClientSession>,
    as_cap: CapHandle,
    scratch: CapHandle,
    scratch_va: usize,
    tag: u64,
}

impl Drop for RealStream {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            session.disconnect(self.as_cap, CapKind::Ref);
        }
        let _ = nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, self.scratch_va, 0x1000);
        let _ = nomad::cap::cap_destroy_owned(self.scratch);
    }
}

impl RealStream {
    /// Connects over the claimed service cap (the claim reply's
    /// conveyed client cap), one scratch frame drawn and mapped RW.
    pub fn connect(
        service: CapHandle,
        pool: CapHandle,
        as_cap: CapHandle,
        ring_va: usize,
        scratch_va: usize,
    ) -> Result<Self, VfsError> {
        let session = ClientSession::connect_conveyed(
            service,
            CapKind::Ref,
            pool,
            as_cap,
            ring_va,
        )
        .map_err(|_| VfsError::Transport)?;
        let frame = match nomad::mem::mem_alloc_kind(pool, CapKind::Ref, 0) {
            nomad::SysResult::Ok(h) => CapHandle(h),
            nomad::SysResult::Err(_) => {
                session.disconnect(as_cap, CapKind::Ref);
                return Err(VfsError::Transport);
            }
        };
        if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Owned,
            as_cap,
            CapKind::Ref,
            scratch_va,
            Rights::READ.union(Rights::WRITE),
        ) {
            let _ = nomad::cap::cap_destroy_owned(frame);
            session.disconnect(as_cap, CapKind::Ref);
            return Err(VfsError::Transport);
        }
        Ok(RealStream { session: Some(session), as_cap, scratch: frame, scratch_va, tag: 1 })
    }

    /// One GIO dialogue: `data = [op, tag, lba, count]`, the frame
    /// cap riding `caps[0]` when the op takes one; reply =
    /// `[tag, status, result0, result1]`.
    fn dialogue(
        &mut self,
        op: u64,
        count: u64,
        ride_frame: bool,
    ) -> Result<gio::Reply, VfsError> {
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = op;
        msg.r[2] = tag;
        msg.r[3] = 0; // lba: the stream dialect's unused word
        msg.r[4] = count;
        let mut reply_caps = [CapHandle(fs::VOID_CAP as usize); 4];
        let session = self.session.as_mut().ok_or(VfsError::Transport)?;
        call_with_frame(
            session,
            &mut msg,
            ride_frame.then_some(self.scratch),
            &mut reply_caps,
        )
            .map_err(|_| VfsError::Transport)?;
        let reply = gio::Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]]);
        if reply.tag != tag {
            return Err(VfsError::Protocol);
        }
        Ok(reply)
    }

    /// The scratch page as a slice.
    fn page_mut(&mut self) -> &mut [u8] {
        // SAFETY: the scratch page is mapped for the session's whole
        // life; nothing else writes it between publish and reply.
        unsafe { core::slice::from_raw_parts_mut(self.scratch_va as *mut u8, 0x1000) }
    }

    /// The scratch page as a const slice.
    fn page(&self) -> &[u8] {
        // SAFETY: as `page_mut`, read-only view.
        unsafe { core::slice::from_raw_parts(self.scratch_va as *const u8, 0x1000) }
    }
}

impl crate::tty::StreamSession for RealStream {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        if out.is_empty() {
            return Ok(0);
        }
        let reply = self
            .dialogue(gio::GIO_OP_READ, out.len().min(0x1000) as u64, true)
            .map_err(|e| e.errno())?;
        if reply.status != gio::GIO_OK {
            return Err(Errno::Io);
        }
        let n = (reply.result0 as usize).min(out.len()).min(0x1000);
        out[..n].copy_from_slice(&self.page()[..n]);
        Ok(n)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, Errno> {
        if data.is_empty() {
            return Ok(0);
        }
        let n = data.len().min(0x1000);
        self.page_mut()[..n].copy_from_slice(&data[..n]);
        let reply = self
            .dialogue(gio::GIO_OP_WRITE, n as u64, true)
            .map_err(|e| e.errno())?;
        if reply.status != gio::GIO_OK {
            return Err(Errno::Io);
        }
        Ok(reply.result0 as usize)
    }

    fn flush(&mut self) -> Result<(), Errno> {
        let reply = self
            .dialogue(gio::GIO_OP_FLUSH, 0, false)
            .map_err(|e| e.errno())?;
        if reply.status != gio::GIO_OK {
            return Err(Errno::Io);
        }
        Ok(())
    }

    fn capacity(&mut self) -> Result<u64, Errno> {
        let reply = self
            .dialogue(gio::GIO_OP_INFO, 0, false)
            .map_err(|e| e.errno())?;
        if reply.status != gio::GIO_OK {
            return Err(Errno::Io);
        }
        Ok(reply.result0)
    }
}

/// The net door's session — the netsockabi dialogue (DIAL/LISTEN/
/// SEND/SEND_TO/RECV/POLL/CLOSE), one scratch frame for the datagram
/// payloads.
pub struct RealNet {
    session: ClientSession,
    scratch: CapHandle,
    scratch_va: usize,
    tag: u64,
    /// The SET_WAKE lane's receiving end, bound to [`WAKE`]; `None` —
    /// srv-net does not ring, the waits poll.
    lane: Option<CapHandle>,
}

impl RealNet {
    /// Connects over the net service sender (badge `nsrv`).
    pub fn connect(
        net_service: CapHandle,
        pool: CapHandle,
        as_cap: CapHandle,
        ring_va: usize,
        scratch_va: usize,
    ) -> Result<Self, VfsError> {
        let session = ClientSession::connect_conveyed(
            net_service,
            CapKind::Ref,
            pool,
            as_cap,
            ring_va,
        )
        .map_err(|_| VfsError::Transport)?;
        let frame = match nomad::mem::mem_alloc_kind(pool, CapKind::Ref, 0) {
            nomad::SysResult::Ok(h) => CapHandle(h),
            nomad::SysResult::Err(_) => {
                session.disconnect(as_cap, CapKind::Ref);
                return Err(VfsError::Transport);
            }
        };
        if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Owned,
            as_cap,
            CapKind::Ref,
            scratch_va,
            Rights::READ.union(Rights::WRITE),
        ) {
            let _ = nomad::cap::cap_destroy_owned(frame);
            session.disconnect(as_cap, CapKind::Ref);
            return Err(VfsError::Transport);
        }
        let mut net = RealNet { session, scratch: frame, scratch_va, tag: 1, lane: None };
        net.lane = net.set_wake();
        Ok(net)
    }

    /// Gives srv-net a lane to ring (`NS_OP_SET_WAKE`).
    fn set_wake(&mut self) -> Option<CapHandle> {
        let wake = process_wake()?;
        let SysResult::Ok(lane) = nomad::ipc::ipc_channel_create(2) else {
            return None;
        };
        let lane = CapHandle(lane);
        let forget = |lane| {
            let _ = nomad::ipc::ipc_channel_close(lane, CapKind::Owned);
            let _ = nomad::cap::cap_destroy_owned(lane);
            None
        };
        if nomad::ipc::ipc_channel_notify(lane, CapKind::Owned, wake, CapKind::Owned, WAKE_NET).ok().is_none() {
            return forget(lane);
        }
        let SysResult::Ok(sender) =
            nomad::cap::cap_mint(lane, CapKind::Owned, Rights::WRITE.union(Rights::TRANSFER), 0)
        else {
            return forget(lane);
        };
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        let data = netsock::Request::set_wake(tag).data();
        let mut msg = MsgRegs::ZEROED;
        msg.r[1..5].copy_from_slice(&data);
        let void = CapHandle(VOID_CAP as usize);
        let mut reply_caps = [void; 4];
        if self.session.call(&mut msg, &[CapHandle(sender), void, void, void], &mut reply_caps).is_err() {
            let _ = nomad::cap::cap_destroy(CapHandle(sender));
            return forget(lane);
        }
        let reply = netsock::Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]]);
        if reply.tag != tag || reply.status != netsock::NS_OK {
            return forget(lane);
        }
        Some(lane)
    }

    /// One netsockabi dialogue: `data = [op, tag, a0, a1]`, the frame
    /// riding `caps[0]` when the op takes one.
    fn dialogue(
        &mut self,
        req: netsock::Request,
        ride_frame: bool,
    ) -> Result<netsock::Reply, VfsError> {
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        let mut msg = MsgRegs::ZEROED;
        let data = req.data();
        msg.r[1] = data[0];
        msg.r[2] = tag;
        msg.r[3] = data[2];
        msg.r[4] = data[3];
        let mut reply_caps = [CapHandle(fs::VOID_CAP as usize); 4];
        call_with_frame(
            &mut self.session,
            &mut msg,
            ride_frame.then_some(self.scratch),
            &mut reply_caps,
        )
            .map_err(|_| VfsError::Transport)?;
        let reply = netsock::Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]]);
        if reply.tag != tag {
            return Err(VfsError::Protocol);
        }
        Ok(reply)
    }

    /// The scratch page as slices.
    fn page_mut(&mut self) -> &mut [u8] {
        // SAFETY: the session's own scratch, no other writer.
        unsafe { core::slice::from_raw_parts_mut(self.scratch_va as *mut u8, 0x1000) }
    }
    fn page(&self) -> &[u8] {
        // SAFETY: as `page_mut`, read-only view.
        unsafe { core::slice::from_raw_parts(self.scratch_va as *const u8, 0x1000) }
    }

    /// The errno translation (the module doc's row — the v3 words
    /// joined: `E_CLOSED` is `EPIPE`'s stream shape, `E_NOT_STREAM` the
    /// mix wall).
    fn tr(status: u64) -> Errno {
        match status {
            netsock::NS_OK => Errno::Io, // unreachable (the callers gate)
            netsock::E_BAD_HANDLE => Errno::BadF,
            netsock::E_TOO_SMALL | netsock::E_TOO_LARGE => Errno::MsgSize,
            netsock::E_EMPTY => Errno::Again,
            netsock::E_REFUSED => Errno::ConnRefused,
            netsock::E_BAD_ARGS => Errno::InVal,
            netsock::E_CLOSED => Errno::Pipe,
            netsock::E_NOT_STREAM => Errno::OpNotSup,
            netsock::E_IN_USE => Errno::AddrInUse,
            _ => Errno::Io,
        }
    }

    /// The packed ip word (netsockabi's little-endian-by-octet).
    fn ip(octets: [u8; 4]) -> u64 {
        octets[0] as u64
            | (octets[1] as u64) << 8
            | (octets[2] as u64) << 16
            | (octets[3] as u64) << 24
    }
}

impl crate::netsock::NetPlane for RealNet {
    fn rings(&mut self) -> bool {
        // Emptied, so the next word lands and rings again.
        let Some(lane) = self.lane else { return false };
        while let (SysResult::Ok(_), _) = nomad::ipc::ipc_try_recv(lane, CapKind::Owned) {}
        true
    }

    fn dial(&mut self, src_port: u16, dst: [u8; 4], dst_port: u16) -> Result<u64, Errno> {
        let req = netsock::Request::dial(0, Self::ip(dst), dst_port as u64, src_port as u64);
        let reply = self.dialogue(req, false).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok(reply.r0)
    }

    fn listen(&mut self, port: u16) -> Result<u64, Errno> {
        let req = netsock::Request::listen(0, port as u64);
        let reply = self.dialogue(req, false).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok(reply.r0)
    }

    fn send(&mut self, handle: u64, data: &[u8]) -> Result<usize, Errno> {
        if data.len() > netsock::MAX_DGRAM as usize {
            return Err(Errno::MsgSize);
        }
        self.page_mut()[..data.len()].copy_from_slice(data);
        let req = netsock::Request::send(0, handle, data.len() as u64);
        let reply = self.dialogue(req, true).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok(data.len())
    }

    fn send_to(
        &mut self,
        handle: u64,
        dst: [u8; 4],
        dst_port: u16,
        data: &[u8],
    ) -> Result<usize, Errno> {
        if data.len() > netsock::MAX_DGRAM as usize {
            return Err(Errno::MsgSize);
        }
        self.page_mut()[..data.len()].copy_from_slice(data);
        let src = Self::ip(dst) | (dst_port as u64) << 32;
        let req = netsock::Request::send_to(0, handle, data.len() as u64, src);
        let reply = self.dialogue(req, true).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok(data.len())
    }

    fn recv(&mut self, handle: u64, out: &mut [u8]) -> Result<(usize, [u8; 4], u16), Errno> {
        let cap = out.len().min(0x1000);
        let req = netsock::Request::recv(0, handle, cap as u64);
        let reply = self.dialogue(req, true).map_err(|e| e.errno())?;
        match reply.status {
            netsock::NS_OK => {}
            netsock::E_EMPTY => return Err(Errno::Again),
            s => return Err(Self::tr(s)),
        }
        let n = (reply.r0 as usize).min(cap);
        out[..n].copy_from_slice(&self.page()[..n]);
        let ip = reply.r1 & 0xFFFF_FFFF;
        let port = (reply.r1 >> 32) as u16;
        let (a, b, c, d) = netsock::ip_unpack(ip);
        Ok((n, [a, b, c, d], port))
    }

    fn poll(&mut self, handle: u64) -> Result<bool, Errno> {
        let req = netsock::Request::poll(0, handle);
        let reply = self.dialogue(req, false).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok(reply.r0 != 0)
    }

    fn close(&mut self, handle: u64) -> Result<(), Errno> {
        let req = netsock::Request::close(0, handle);
        let reply = self.dialogue(req, false).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok(())
    }

    // -- the v3 stream wing (TCP over smoltcp's own sockets) --------

    fn stream_dial(&mut self, src_port: u16, dst: [u8; 4], dst_port: u16) -> Result<u64, Errno> {
        let req =
            netsock::Request::stream_dial(0, Self::ip(dst), dst_port as u64, src_port as u64);
        let reply = self.dialogue(req, false).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok(reply.r0)
    }

    fn stream_listen(&mut self, port: u16) -> Result<u64, Errno> {
        let req = netsock::Request::stream_listen(0, port as u64);
        let reply = self.dialogue(req, false).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok(reply.r0)
    }

    fn stream_accept(&mut self, handle: u64) -> Result<(u64, [u8; 4], u16), Errno> {
        let req = netsock::Request::stream_accept(0, handle);
        let reply = self.dialogue(req, false).map_err(|e| e.errno())?;
        match reply.status {
            netsock::NS_OK => {}
            netsock::E_EMPTY => return Err(Errno::Again),
            s => return Err(Self::tr(s)),
        }
        let ip = reply.r1 & 0xFFFF_FFFF;
        let port = (reply.r1 >> 32) as u16;
        let (a, b, c, d) = netsock::ip_unpack(ip);
        Ok((reply.r0, [a, b, c, d], port))
    }

    fn stream_send(&mut self, handle: u64, data: &[u8]) -> Result<usize, Errno> {
        if data.is_empty() {
            return Ok(0);
        }
        let chunk = &data[..data.len().min(netsock::MAX_STREAM as usize)];
        self.page_mut()[..chunk.len()].copy_from_slice(chunk);
        let req = netsock::Request::stream_send(0, handle, chunk.len() as u64);
        let reply = self.dialogue(req, true).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok(reply.r0 as usize)
    }

    fn stream_recv(&mut self, handle: u64, out: &mut [u8]) -> Result<usize, Errno> {
        let cap = out.len().min(0x1000);
        let req = netsock::Request::stream_recv(0, handle, cap as u64);
        let reply = self.dialogue(req, true).map_err(|e| e.errno())?;
        match reply.status {
            netsock::NS_OK => {}
            netsock::E_EMPTY => return Err(Errno::Again),
            s => return Err(Self::tr(s)),
        }
        let n = (reply.r0 as usize).min(cap);
        out[..n].copy_from_slice(&self.page()[..n]);
        Ok(n)
    }

    fn dns_start(&mut self, name: &str) -> Result<u64, Errno> {
        if name.is_empty() || name.len() > netsock::MAX_DNS_NAME as usize {
            return Err(Errno::InVal);
        }
        self.page_mut()[..name.len()].copy_from_slice(name.as_bytes());
        let req = netsock::Request::dns_start(0, name.len() as u64);
        let reply = self.dialogue(req, true).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok(reply.r0)
    }

    fn dns_poll(&mut self, handle: u64) -> Result<[u8; 4], Errno> {
        let reply = self
            .dialogue(netsock::Request::dns_poll(0, handle), false)
            .map_err(|e| e.errno())?;
        match reply.status {
            netsock::NS_OK => {
                let (a, b, c, d) = netsock::ip_unpack(reply.r1 & 0xFFFF_FFFF);
                Ok([a, b, c, d])
            }
            netsock::E_EMPTY => Err(Errno::Again),
            netsock::E_NOT_FOUND => Err(Errno::NoEnt),
            s => Err(Self::tr(s)),
        }
    }

    fn stream_state(&mut self, handle: u64) -> Result<(u8, bool, bool), Errno> {
        let req = netsock::Request::stream_state(0, handle);
        let reply = self.dialogue(req, false).map_err(|e| e.errno())?;
        if reply.status != netsock::NS_OK {
            return Err(Self::tr(reply.status));
        }
        Ok((reply.r0 as u8, reply.r1 & netsock::STREAM_READABLE != 0, reply.r1 & netsock::STREAM_WRITABLE != 0))
    }
}

/// The kernel's own clock (`TIME_NOW`/`TIME_FREQ` — the TSC scale).
pub struct RealClock;

impl crate::time::Clock for RealClock {
    fn realtime_ns(&self) -> Result<u64, Errno> {
        match nomad::time::time_realtime() {
            nomad::SysResult::Ok(ns) => Ok(ns as u64),
            nomad::SysResult::Err(_) => Err(Errno::Io),
        }
    }
    fn now_ns(&self) -> Result<u64, Errno> {
        let (t, f) = (nomad::time::time_now(), nomad::time::time_freq());
        match (t, f) {
            (nomad::SysResult::Ok(t), nomad::SysResult::Ok(f)) if f > 0 => {
                u64::try_from(t as u128 * 1_000_000_000 / f as u128).map_err(|_| Errno::Io)
            }
            _ => Err(Errno::Io),
        }
    }
    /// U4: `TIME_BOOT` — the same TSC scale, but from the kernel's
    /// entry (the hardware counter is rarely zero at boot, and the
    /// raw `TIME_NOW` word carries that offset).
    fn boot_ns(&self) -> Result<u64, Errno> {
        let (t, f) = (nomad::time::time_boot(), nomad::time::time_freq());
        match (t, f) {
            (nomad::SysResult::Ok(t), nomad::SysResult::Ok(f)) if f > 0 => {
                u64::try_from(t as u128 * 1_000_000_000 / f as u128).map_err(|_| Errno::Io)
            }
            _ => Err(Errno::Io),
        }
    }
}

/// The real sleeper — the B round's own word: `nanosleep` parks in the
/// KERNEL, not the spin. The timed park rides the futex plane's own
/// deadline discipline: a `FUTEX_WAIT` over a never-touched zero word
/// with an ABSOLUTE deadline (`TIME_NOW` ticks + the ask — nobody ever
/// wakes the word, so the kernel's timeout badge is the wake; the
/// alarm's own alarm.rs discipline). The sync object is the process's
/// ONE sleeper bucket (lazily created under the book's global lock —
/// the park itself holds nothing).
pub struct RealSleeper;

/// The sleeper's own zero word — the futex value that never moves
/// (the timeout is the only wake).
static SLEEPER_ZERO: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The sleeper's sync bucket (lazily `SLEEP_HANDLE_CREATE`'d — one
/// per process, under the C module's global lock).
static SLEEPER_BUCKET: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// The process's wake handle: what a waiting call sleeps on
/// ([`crate::wait`]). The signal door rings it, and so does a child's
/// death. `0` — not created yet.
static WAKE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// [`WAKE`], created by the first caller; `None` — the kernel refused
/// one, and waits are plain timed sleeps.
pub(crate) fn process_wake() -> Option<CapHandle> {
    use core::sync::atomic::Ordering;
    let known = WAKE.load(Ordering::Acquire);
    if known != 0 {
        return Some(CapHandle(known));
    }
    let SysResult::Ok(new) = nomad::sleep::sleep_handle_create() else {
        return None;
    };
    match WAKE.compare_exchange(0, new, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(CapHandle(new)),
        Err(first) => {
            let _ = nomad::cap::cap_destroy_owned(CapHandle(new));
            Some(CapHandle(first))
        }
    }
}

/// The badges [`WAKE`] gets: the signal door's, a terminal lane's.
pub(crate) const WAKE_DOOR: usize = 1;
#[cfg_attr(not(target_os = "none"), allow(dead_code))]
pub(crate) const WAKE_TERMINAL: usize = 2;
pub(crate) const WAKE_NET: usize = 4;
pub(crate) const WAKE_SELF: usize = 8;
pub(crate) const WAKE_PIPE: usize = 16;

/// B.3: the shared pipes' pages in this process's space — one 32 KiB
/// window per slot.
mod pipes {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering};

    const BASE: usize = 0x0000_3FA0_0000_0000;
    const SPAN: usize = 4096 << pipeabi::PIPE_RING_ORDER;
    static SLOTS: AtomicU64 = AtomicU64::new(0);

    fn self_as() -> Option<CapHandle> {
        // SAFETY: the loaders map the tranche read-only at TRANCHE_VA.
        let page = unsafe { core::slice::from_raw_parts(nomad::loader::layout::TRANCHE_VA as *const u8, 4096) };
        let t = nomad::tranche::Tranche::parse(page)?;
        Some(CapHandle(t.first(nomad::tranche::ROLE_SELF_AS)?.handle as usize))
    }

    /// Maps the pipe's frame (a reference the manager gave).
    pub fn map(id: u64, frame: u64, data: u64, room: u64) -> Result<crate::task::SharedPipe, Errno> {
        let aspace = self_as().ok_or(Errno::Io)?;
        let slot = loop {
            let used = SLOTS.load(Ordering::Acquire);
            let free = (!used).trailing_zeros() as usize;
            if free >= 64 {
                return Err(Errno::MFile);
            }
            if SLOTS.compare_exchange(used, used | 1 << free, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                break free;
            }
        };
        let va = BASE + slot * SPAN;
        if nomad::mem::mem_map(
            CapHandle(frame as usize),
            CapKind::Ref,
            aspace,
            CapKind::Ref,
            va,
            Rights::READ.union(Rights::WRITE),
        )
        .ok()
        .is_none()
        {
            SLOTS.fetch_and(!(1 << slot), Ordering::AcqRel);
            return Err(Errno::Io);
        }
        Ok(crate::task::SharedPipe { id, frame, data, room, va, len: SPAN })
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub fn reset_after_fork() {
        // The parent's windows are not in the child (the snapshot copies
        // anonymous memory only), and its channel bindings were the
        // parent's: the child maps and binds its own.
        SLOTS.store(0, Ordering::Release);
        for b in &BOUND {
            b.store(0, Ordering::Release);
        }
    }

    /// The channels this process bound to its WAKE (0 — free), each
    /// with the wait epoch of its binding.
    static BOUND: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
    static BOUND_EPOCH: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];

    /// Bound in this epoch already (every bind rings WAKE once — the
    /// kernel's word — so binding on each try would never let the wait
    /// sleep).
    pub fn bound(channel: u64, epoch: u64) -> bool {
        BOUND.iter().zip(&BOUND_EPOCH).any(|(b, e)| {
            b.load(Ordering::Acquire) == channel && e.load(Ordering::Acquire) == epoch
        })
    }

    pub fn mark_bound(channel: u64, epoch: u64) {
        for (b, e) in BOUND.iter().zip(&BOUND_EPOCH) {
            if b.load(Ordering::Acquire) == channel {
                e.store(epoch, Ordering::Release);
                return;
            }
        }
        for (b, e) in BOUND.iter().zip(&BOUND_EPOCH) {
            if b.compare_exchange(0, channel, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                e.store(epoch, Ordering::Release);
                return;
            }
        }
        // Full: the channel gets bound again next time (a spare wake).
    }

    fn unbind(channel: u64) {
        for b in &BOUND {
            let _ = b.compare_exchange(channel, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    /// Unmaps the page and drops the references.
    pub fn unmap(p: &crate::task::SharedPipe) {
        unbind(p.data);
        unbind(p.room);
        if let Some(aspace) = self_as() {
            let _ = nomad::mem::mem_unmap_kind(aspace, CapKind::Ref, p.va, p.len);
        }
        for cap in [p.data, p.room, p.frame] {
            let _ = nomad::cap::cap_destroy(CapHandle(cap as usize));
        }
        let slot = (p.va - BASE) / SPAN;
        if slot < 64 {
            SLOTS.fetch_and(!(1 << slot), Ordering::AcqRel);
        }
    }
}

/// Signals landing on the front door ring [`WAKE`]. Whether they do.
fn bind_door(door: CapHandle) -> bool {
    process_wake().is_some_and(|wake| {
        nomad::ipc::ipc_channel_notify(door, CapKind::Ref, wake, CapKind::Owned, WAKE_DOOR).ok().is_some()
    })
}

impl RealSleeper {
    /// The sleeper bucket (the lazy word — the C row arms it under the
    /// global lock before the first sleep).
    fn bucket() -> Result<usize, Errno> {
        let known = SLEEPER_BUCKET.load(core::sync::atomic::Ordering::Acquire);
        if known != 0 {
            return Ok(known);
        }
        let h = match nomad::sleep::sleep_handle_create() {
            SysResult::Ok(h) => h,
            SysResult::Err(c) => return Err(crate::mem::errno_from_kernel(c)),
        };
        match SLEEPER_BUCKET.compare_exchange(
            0,
            h,
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
        ) {
            Ok(_) => Ok(h),
            Err(existing) => {
                let _ = nomad::cap::cap_destroy_owned(CapHandle(h));
                Ok(existing)
            }
        }
    }

    /// The timed park: `FUTEX_WAIT` on the zero word with the absolute
    /// deadline — the timeout badge is the wake. A platform without
    /// the futex timer degrades to the v1 yield cadence (the honest
    /// fallback word, stated).
    pub fn park_ns(ns: u64) -> Result<(), Errno> {
        let bucket = Self::bucket()?;
        // The deadline: absolute ticks — `now + ns·freq/1e9` (u128
        // words: a long sleep's multiplication would wrap a u64).
        let now = match nomad::time::time_now() {
            SysResult::Ok(t) => t,
            SysResult::Err(_) => return Err(Errno::Io),
        };
        let freq = match nomad::time::time_freq() {
            SysResult::Ok(f) if f > 0 => f,
            _ => return Err(Errno::Io),
        };
        let ticks = now as u128 + (ns as u128) * (freq as u128) / 1_000_000_000u128;
        let deadline = if ticks >= usize::MAX as u128 {
            usize::MAX - 1 // the forever word's own neighbor — a very long sleep
        } else {
            ticks as usize
        };
        let r = nomad::sleep::futex_wait(
            &SLEEPER_ZERO as *const _ as usize,
            0,
            CapHandle(bucket),
            CapKind::Owned,
            deadline,
        );
        match r {
            // The timeout badge is the wake — the sleep's own word.
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(_) => {
                // A platform without the futex timer (Unavailable) or a
                // refused park: the v1 yield cadence — busy but correct,
                // the honest fallback, never a lie.
                let start = match RealClock.now_ns() {
                    Ok(t) => t,
                    Err(e) => return Err(e),
                };
                loop {
                    if let Ok(t) = RealClock.now_ns() {
                        if t.saturating_sub(start) >= ns {
                            return Ok(());
                        }
                    }
                    let _ = nomad::task::task_yield();
                }
            }
        }
    }
}

impl RealSleeper {
    /// The absolute deadline ticks for a `ns`-long park (the
    /// `TIME_NOW` + ask·freq word, u128 so a long sleep never wraps).
    fn deadline_ticks(ns: u64) -> Result<usize, Errno> {
        let now = match nomad::time::time_now() {
            SysResult::Ok(t) => t,
            SysResult::Err(_) => return Err(Errno::Io),
        };
        let freq = match nomad::time::time_freq() {
            SysResult::Ok(f) if f > 0 => f,
            _ => return Err(Errno::Io),
        };
        let ticks = now as u128 + (ns as u128) * (freq as u128) / 1_000_000_000u128;
        Ok(if ticks >= usize::MAX as u128 { usize::MAX - 1 } else { ticks as usize })
    }

}

impl crate::time::Sleeper for RealSleeper {
    fn sleep_ms(&mut self, ms: u64) -> Result<(), Errno> {
        Self::park_ns(ms.saturating_mul(1_000_000))
    }

    fn ring(&mut self) {
        if let Some(wake) = process_wake() {
            let _ = nomad::sleep::sleep_wake(wake, CapKind::Owned, WAKE_SELF);
        }
    }

    fn wait_ns(&mut self, ns: u64) -> Result<bool, Errno> {
        let Some(wake) = process_wake() else {
            return Self::park_ns(ns).map(|()| false);
        };
        let deadline = Self::deadline_ticks(ns)?;
        match nomad::sleep::sleep_wait_until(wake, CapKind::Owned, deadline) {
            // A kick of the thread (`SLEEP_INTR_BADGE`) is a ring too.
            SysResult::Ok(word) => Ok(word & nomad::abi::FUTEX_TIMEOUT_BADGE == 0),
            SysResult::Err(_) => Self::park_ns(ns).map(|()| false),
        }
    }
}

/// The task plane's real subset — **live since the process round**: the
/// doorbell badge word (`getpid`), `TASK_EXIT` verbatim (`_exit`), and
/// the whole spawn/respawn/wait/kill row over the PM words (the
/// loader's door since the iter-14 split — SRV.Exec behind the
/// same "psrv" brand)
/// (the W1–W4 server side landed with the same round — this adapter
/// is its client).
///
/// The pid discipline the relay rides (the task module's design):
/// **the pid IS the capability-slot index** — the manager's table's
/// own word for the child's service channel; the reply's `word0`, the
/// child's doorbell badge, and the death word's badge are ONE number.
///
/// The client's own words:
/// * **the birth blob conveyor**: the request's argv/envp/fd-map
///   streams into the manager's pending store in 16-byte
///   `PM_OP_ARGV` appends (the wire's four data words — the blob is
///   opaque to the manager);
/// * **the image and sidecar**: the module word resolves to TWO file
///   handles in this process's FS session (the image, `<image>.mf`),
///   opened here and named in the `LAUNCH` (the manager reads them
///   with THIS session's authority — the conveyed cap is the session
///   itself);
/// * **the purse**: a transferable mint of the birthright pool (the
///   wallet the child draws from — the manager re-delegates it);
/// * **the wait**: `PM_OP_WAIT` polls (the manager never parks — the
///   busy-yield cadence between polls is the same honest word the
///   sleeper rides; the blocking `waitpid` is the loop);
/// * **the exec relay**: `PM_OP_RESPAWN` arms the displace word, then
///   the ordinary `LAUNCH` performs the swap (the row rekeys, the
///   relay's own exit word dies under the suppression badge).
pub struct RealTask {
    pid: u64,
    /// The manager's session (the "psrv" service cap the tranche
    /// granted — `None` in a tranche without the process birthright:
    /// every spawn word refuses `ENOSYS`, the honest word).
    pm: Option<PmClient>,
    /// The FS service cap (the image/sidecar opens ride a session over
    /// it — the SAME session the `LAUNCH` conveys, the per-brand
    /// inheritance shape). Held for the image opens; not read yet.
    #[allow(dead_code)]
    fs_service: CapHandle,
    boot_fs: CapHandle,
    /// The birthright pool (the purse mint's source).
    pool: CapHandle,
    /// The process's OWN front door — the service channel the manager
    /// minted and badged with the pid (the tranche's `ROLE_DOORBELL`):
    /// the cross-process signal words land here, the poll points
    /// drain them (the F round's own delivery word).
    door: Option<CapHandle>,
    /// The process's own sleep handle (lazily created — the parked
    /// waitpid's park object; the manager's death watch wakes it).
    wake: Option<CapHandle>,
    /// The controlling terminal's session (the tranche's
    /// `ROLE_TERMINAL`): a copy goes to every child and every `execve`
    /// image but a new session's (ROADMAP Г3).
    terminal: Option<CapHandle>,
}

/// The PM client — one session over the manager's doorbell, a scratch
/// frame for the path opens, and the tag cursor.
pub(crate) struct PmClient {
    session: ClientSession,
    /// The FS session over the same service cap (the opens' own).
    fs: Option<ClientSession>,
    fs_ring_va: [usize; 2],
    pool: CapHandle,
    aspace: CapHandle,
    /// The FS service cap — the `LAUNCH`'s conveyed caps[0] (the
    /// session's own authority: the manager reads the image and its
    /// sidecar through THIS session, never sees a path).
    fs_ep: CapHandle,
    scratch: CapHandle,
    scratch_va: usize,
    tag: u64,
}

impl PmClient {
    /// One PM dialogue: `[op, tag, arg, arg2]` with the four-cap
    /// train; the reply checked (the tag echoed), the PM row decoded.
    fn call(
        &mut self,
        opcode: u64,
        arg: u64,
        arg2: u64,
        caps: [CapHandle; 4],
    ) -> Result<permabi::Reply, Errno> {
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = opcode;
        msg.r[2] = tag;
        msg.r[3] = arg;
        msg.r[4] = arg2;
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        self.session
            .call(&mut msg, &caps, &mut reply_caps)
            .map_err(|_| Errno::Io)?;
        let reply = permabi::Reply::decode(
            &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
            &[
                reply_caps[0].0 as u64,
                reply_caps[1].0 as u64,
                reply_caps[2].0 as u64,
                reply_caps[3].0 as u64,
            ],
        );
        if reply.tag != tag {
            return Err(Errno::Io);
        }
        Ok(reply)
    }

    fn connect_fs(&mut self) -> Result<(), Errno> {
        let active = self.fs.as_ref().map(ClientSession::ring_va);
        let va = if active == Some(self.fs_ring_va[0]) { self.fs_ring_va[1] } else { self.fs_ring_va[0] };
        let session = ClientSession::connect_conveyed(
            self.fs_ep, CapKind::Ref, self.pool, self.aspace, va,
        ).map_err(|_| Errno::Io)?;
        // The previous spawn's connection: closed (BYE) — each
        // connection is its own server-side ring, never shared.
        if let Some(old) = self.fs.replace(session) {
            old.disconnect(self.aspace, CapKind::Ref);
        }
        Ok(())
    }

    /// Opens one file by path in the caller's own FS session (the
    /// `FS_OP_OPEN_BUF` dialogue — the path rides the scratch page).
    /// Closes a handle `fs_open` gave (best effort: a launch's image
    /// and manifest are not the caller's open files).
    fn fs_close(&mut self, handle: u64) {
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        let Some(fs) = self.fs.as_mut() else { return };
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = fs::FS_OP_CLOSE;
        msg.r[2] = tag;
        msg.r[3] = handle;
        let void = CapHandle(VOID_CAP as usize);
        let mut reply_caps = [void; 4];
        let _ = fs.call(&mut msg, &[void; 4], &mut reply_caps);
    }

    fn fs_open(&mut self, path: &str) -> Result<u64, Errno> {
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        // SAFETY: the scratch page is this client's own — the only
        // writer between the publish and the reply.
        let page =
            unsafe { core::slice::from_raw_parts_mut(self.scratch_va as *mut u8, PAGE) };
        if path.len() + 1 > page.len() {
            return Err(Errno::NameTooLong);
        }
        page[..path.len()].copy_from_slice(path.as_bytes());
        page[path.len()] = 0;
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = fs::FS_OP_OPEN_BUF;
        msg.r[2] = tag;
        msg.r[3] = 0;
        msg.r[4] = 0;
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        call_with_frame(self.fs.as_mut().ok_or(Errno::Io)?, &mut msg, Some(self.scratch), &mut reply_caps)
            .map_err(|_| Errno::Io)?;
        let reply = fs::Reply::decode(
            &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &[VOID_CAP; 4],
        );
        if reply.tag != tag {
            return Err(Errno::Io);
        }
        match reply.status {
            fs::FS_OK => Ok(reply.result0),
            fs::FS_E_NOT_FOUND | fs::FS_E_BAD_PATH => Err(Errno::NoEnt),
            _ => Err(Errno::Io),
        }
    }

    /// The birth blob's conveyor: 16 bytes per `PM_OP_ARGV` word pair.
    fn send_blob(&mut self, blob: &[u8]) -> Result<(), Errno> {
        for chunk in blob.chunks(16) {
            let mut w0 = [0u8; 8];
            let mut w1 = [0u8; 8];
            let n = chunk.len().min(8);
            w0[..n].copy_from_slice(&chunk[..n]);
            if chunk.len() > 8 {
                w1[..chunk.len() - 8].copy_from_slice(&chunk[8..]);
            }
            let reply = self.call(
                permabi::PM_OP_ARGV,
                u64::from_le_bytes(w0),
                u64::from_le_bytes(w1),
                [CapHandle(VOID_CAP as usize); 4],
            )?;
            if reply.status != permabi::PM_OK {
                return Err(Errno::InVal);
            }
        }
        Ok(())
    }

    /// One `LAUNCH` (the image and sidecar handles, the conveyed
    /// session and purse): the reply's `word0` IS the pid.
    fn launch(
        &mut self,
        image: u64,
        sidecar: u64,
        purse: CapHandle,
        terminal: Option<(CapHandle, u64)>,
    ) -> Result<u64, Errno> {
        // A launcher holding its FS door with MINT conveys it. A
        // program (an app: its door has no MINT) conveys nothing, and
        // srv-exec takes the program's own session and pool (B.3).
        let fs = match nomad::cap::cap_mint(
            self.fs_ep,
            CapKind::Ref,
            Rights::WRITE.union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => {
                if purse.0 as u64 != VOID_CAP {
                    let _ = nomad::cap::cap_destroy(purse);
                }
                CapHandle(VOID_CAP as usize)
            }
        };
        let purse = if fs.0 as u64 == VOID_CAP { CapHandle(VOID_CAP as usize) } else { purse };
        let caps = [
            fs,
            purse,
            terminal.map_or(CapHandle(VOID_CAP as usize), |(sender, _)| sender),
            CapHandle(VOID_CAP as usize),
        ];
        let opcode = terminal.map_or(permabi::PM_OP_LAUNCH, |(_, opcode)| opcode);
        let reply = self.call(opcode, image, sidecar, caps)?;
        if reply.proc_cap != VOID_CAP {
            let _ = nomad::cap::cap_destroy(CapHandle(reply.proc_cap as usize));
        }
        if reply.status != permabi::PM_OK {
            nomad::log::log(format!("term spawn {} ({:#x})", reply.status, reply.word0).as_bytes());
        }
        pm_errno(reply.status)?;
        Ok(reply.word0)
    }
}

/// The PM status row onto the errno row (the refusal words' own map).
fn pm_errno(status: u64) -> Result<(), Errno> {
    match status {
        s if s == permabi::PM_OK => Ok(()),
        s if s == permabi::PM_E_NO_TASK => Err(Errno::Srch),
        s if s == permabi::PM_E_FORK_UNSUPPORTED => Err(Errno::NoSys),
        // As many programs as there may be is over by itself.
        s if s == permabi::PM_E_FORK_BUSY || s == permabi::PM_E_TABLE_FULL => Err(Errno::Again),
        s if s == permabi::PM_E_ARGS => Err(Errno::InVal),
        s if s == permabi::PM_E_SIGNATURE => Err(Errno::Acces),
        s if s == permabi::PM_E_RESOURCES => Err(Errno::NoMem),
        s if s == permabi::PM_E_NO_AUTHORITY => Err(Errno::Perm),
        s if s == permabi::PM_E_NO_SERVICE => Err(Errno::NoEnt),
        s if s == permabi::PM_E_EXECD => Err(Errno::Acces),
        // No manifest fork on the image, or one that does not parse: nobody
        // allowed the program anything. Not ENOEXEC, at which a shell runs
        // the file as a script.
        s if s == permabi::PM_E_BAD_HANDLE || s == permabi::PM_E_BAD_MANIFEST => Err(Errno::Acces),
        _ => Err(Errno::Io),
    }
}

/// The console's door for a child, which may pass it on in turn (MINT).
fn console_copy(door: CapHandle) -> Option<CapHandle> {
    let rights = Rights::WRITE.union(Rights::TRANSFER).union(Rights::MINT);
    match nomad::cap::cap_mint(door, CapKind::Ref, rights, 0) {
        SysResult::Ok(h) => Some(CapHandle(h)),
        SysResult::Err(_) => None,
    }
}

impl RealTask {
    /// The birth over the tranche's words: the doorbell badge (the
    /// pid), the pm door (None without the process birthright), the fs
    /// service cap (the image opens' own session), the process's own
    /// front door (the signal drain's channel — None when the boot
    /// spawned without one).
    pub(crate) fn new(
        pid: u64,
        pm: Option<PmClient>,
        fs_service: CapHandle,
        pool: CapHandle,
        door: Option<CapHandle>,
    ) -> Self {
        if door.is_some_and(|door| !bind_door(door)) {
            nomad::log::log(b"libposix: signals do not wake");
        }
        OWN_PID.store(pid, core::sync::atomic::Ordering::Release);
        if let Some(door) = door {
            SIGNAL_DOOR.store(door.0, core::sync::atomic::Ordering::Release);
        }
        RealTask { pid, pm, fs_service, boot_fs: fs_service, pool, door, wake: None, terminal: None }
    }

    /// Switches the FS session cap used for spawning children (or
    /// restores the boot cap when `None`).
    pub(crate) fn set_fs_session(&mut self, fs_cap: Option<CapHandle>) {
        let target = fs_cap.unwrap_or(self.boot_fs);
        self.fs_service = target;
        if let Some(pm) = self.pm.as_mut() {
            if let Some(old_fs) = pm.fs.take() {
                old_fs.disconnect(pm.aspace, CapKind::Ref);
            }
            pm.fs_ep = target;
        }
    }

    /// The event loop's handle (`nomad_wait_handle`), created by the
    /// first use. Not [`WAKE`]: a blocking call sleeping there would
    /// take the rings the program's own loop waits for.
    fn wake_handle(&mut self) -> Option<CapHandle> {
        if let Some(h) = self.wake {
            return Some(h);
        }
        if let SysResult::Ok(h) = nomad::sleep::sleep_handle_create() {
            self.wake = Some(CapHandle(h));
            return self.wake;
        }
        None
    }

    /// Send the startup blob, image and sidecar handles, and the purse
    /// to `LAUNCH` and return the new pid.
    fn do_spawn(&mut self, req: &crate::task::SpawnRequest, terminal: Option<(CapHandle, u64)>) -> Result<u64, Errno> {
        self.do_spawn_inner(req, terminal, None, (None, None))
    }

    fn do_spawn_inner(
        &mut self,
        req: &crate::task::SpawnRequest,
        terminal: Option<(CapHandle, u64)>,
        respawn_pid: Option<u64>,
        // The shell's window goes to the next image (`execve`) alone, and
        // so does the pipe of whoever shows this program's words.
        (window, lent): (Option<CapHandle>, Option<u64>),
    ) -> Result<u64, Errno> {
        // The controlling terminal goes on unless the child starts a
        // session of its own.
        let minted = terminal.is_none();
        let terminal = terminal.or_else(|| {
            let (door, opcode) = match (self.terminal, window) {
                (Some(door), _) => (door, permabi::PM_OP_LAUNCH_TERMINAL),
                (None, Some(door)) => (door, permabi::PM_OP_LAUNCH_PAD),
                (None, None) => return None,
            };
            if matches!(req.group, crate::task::SpawnGroup::NewSession) {
                return None;
            }
            Some((console_copy(door)?, opcode))
        });
        // Without a terminal a child has no place for its words: they come
        // back through a pipe, and this program's runtime shows them. Not
        // after `execve`: the runtime goes with the old image, and only
        // the pipe it had for itself stays.
        let mut fd_map = req.fd_map.clone();
        if terminal.is_none() {
            crate::task::lend_console(&mut fd_map, || {
                let id = match respawn_pid {
                    None => (crate::stdio::native()?.children)()?,
                    Some(_) => lent?,
                };
                self.pm_word(permabi::PM_OP_PIPE_PASS, id, permabi::PM_PIPE_WRITE).ok().map(|_| id)
            });
        }
        let Some(pm) = self.pm.as_mut() else {
            if let Some((copy, _)) = terminal {
                let _ = nomad::cap::cap_destroy(copy);
            }
            return Err(Errno::NoSys); // no psrv grant: the honest word
        };
        let blob = crate::task::encode_birth_blob_signals(&req.argv, &req.envp, &fd_map, &req.cwd, &req.signals);
        // The session's handles are its brand's, whatever connection
        // carries them: `fexecve`'s copy of its descriptor's handle is
        // good on this one too, and closes with the launch below.
        let drop_copy = |e: Errno| {
            if let (true, Some((copy, _))) = (minted, terminal) {
                let _ = nomad::cap::cap_destroy(copy);
            }
            e
        };
        pm.connect_fs().map_err(drop_copy)?;
        let image = match req.image {
            Some(h) => h,
            None => pm.fs_open(&req.module).map_err(drop_copy)?,
        };
        // The manifest is the image's fork; a boot pack serves it
        // beside the image instead (`<image>.mf`), which srv-exec
        // reads when the image carries none.
        let sidecar = if req.module.is_empty() {
            image
        } else {
            pm.fs_open(&format!("{}.mf", req.module)).unwrap_or(image)
        };
        // No MINT on the pool: a program, srv-exec bills its own pool.
        let purse = match nomad::cap::cap_mint(
            self.pool,
            CapKind::Ref,
            Rights::ALLOC.union(Rights::MINT).union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => CapHandle(VOID_CAP as usize),
        };
        let launched = (|| {
            if let Err(e) = pm.send_blob(&blob) {
                return Err((e, purse));
            }
            // Process model C: what the manager honours until the
            // child's runtime takes over, and the child's group.
            let sig = &req.signals;
            let mut attrs = Vec::new();
            if sig.ignored != 0 || sig.mask != 0 {
                attrs.push((permabi::PM_ATTR_SIGNALS, u64::from(sig.ignored) | (u64::from(sig.mask) << 32)));
            }
            match req.group {
                crate::task::SpawnGroup::Inherit => {}
                crate::task::SpawnGroup::Join(g) => attrs.push((permabi::PM_ATTR_PGROUP, g)),
                crate::task::SpawnGroup::NewSession => attrs.push((permabi::PM_ATTR_SETSID, 0)),
            }
            for (kind, value) in attrs {
                let reply = pm
                    .call(permabi::PM_OP_LAUNCH_ATTR, kind, value, [CapHandle(VOID_CAP as usize); 4])
                    .map_err(|e| (e, purse))?;
                pm_errno(reply.status).map_err(|e| (e, purse))?;
            }
            // Arm PM_OP_RESPAWN only after opening the executable and sending the
            // birth blob, so a failed execve (e.g. ENOENT) never leaves respawn armed.
            if let Some(pid) = respawn_pid {
                let reply = pm
                    .call(permabi::PM_OP_RESPAWN, pid, 0, [CapHandle(VOID_CAP as usize); 4])
                    .map_err(|e| (e, purse))?;
                pm_errno(reply.status).map_err(|e| (e, purse))?;
            }
            pm.launch(image, sidecar, purse, terminal).map_err(|e| (e, CapHandle(VOID_CAP as usize)))
        })();
        if sidecar != image {
            pm.fs_close(sidecar);
        }
        pm.fs_close(image);
        launched.map_err(|(e, purse)| {
            if purse.0 as u64 != VOID_CAP {
                let _ = nomad::cap::cap_destroy(purse);
            }
            e
        })
    }

    /// The exec relay: arm the displace word (the pid's own row),
    /// stream the replacement's blob, launch — `Ok(())` = the caller
    /// may exit (the server suppresses the relay's own death word).
    fn do_respawn(&mut self, pid: u64, req: &crate::task::SpawnRequest) -> Result<(), Errno> {
        let Some(native) = crate::stdio::native() else {
            return self.do_spawn_inner(req, None, Some(pid), (None, None)).map(|_| ());
        };
        let mut launched = Err(Errno::NoSys);
        (native.hand_over)(&mut |window, lent| {
            launched = self.do_spawn_inner(req, None, Some(pid), (window, lent)).map(|_| ());
            launched.is_ok()
        });
        launched
    }

    /// One `WAIT` poll: `Ok(Some((pid, death_word)))` when reaped,
    /// `Ok(None)` while the child lives, `Err` the refusal. The v3
    /// word: with `PARK` set the request conveys a minted wake
    /// reference (`SIGNAL|TRANSFER` — the manager's wake right), and
    /// `registered` answers whether the reply's `word1` was the
    /// `PM_WAIT_PARKED` marker (the wait is REGISTERED — the caller's
    /// own park will be woken; a plain zero is the v2 server's
    /// fallback poll word).
    fn wait_poll(
        &mut self,
        pid: u64,
        wake: Option<CapHandle>,
        registered: &mut bool,
    ) -> Result<Option<crate::task::WaitWord>, Errno> {
        let Some(pm) = self.pm.as_mut() else {
            return Err(Errno::NoSys);
        };
        let group = if pid & crate::task::WAIT_GROUP != 0 { permabi::PM_WAIT_FLAG_GROUP } else { 0 };
        let mut keep = if pid & crate::task::WAIT_KEEP != 0 { permabi::PM_WAIT_FLAG_KEEP } else { 0 };
        for (bit, flag) in [
            (crate::task::WAIT_STOPPED, permabi::PM_WAIT_FLAG_STOPPED),
            (crate::task::WAIT_CONTINUED, permabi::PM_WAIT_FLAG_CONTINUED),
            (crate::task::WAIT_NO_EXITED, permabi::PM_WAIT_FLAG_NO_EXITED),
        ] {
            if pid & bit != 0 {
                keep |= flag;
            }
        }
        let pid = pid & !crate::task::WAIT_FLAGS;
        let flags = if wake.is_none() {
            permabi::PM_WAIT_FLAG_NOHANG
        } else {
            permabi::PM_WAIT_FLAG_PARK
        };
        // The wake reference: a mint of the process's own sleep handle
        // (SIGNAL — the manager's wake right; TRANSFER — the ride);
        // no handle (or a refused mint) rides the plain v2 poll word.
        let mut caps = [CapHandle(VOID_CAP as usize); 4];
        if let Some(wake) = wake {
            if let SysResult::Ok(h) = nomad::cap::cap_mint(
                wake,
                CapKind::Owned,
                Rights::SIGNAL.union(Rights::TRANSFER),
                0,
            ) {
                caps[0] = CapHandle(h);
            }
        }
        let reply = pm.call(permabi::PM_OP_WAIT, pid, flags | group | keep, caps)?;
        if reply.status == permabi::PM_E_NO_TASK {
            return Err(Errno::Child);
        }
        pm_errno(reply.status)?;
        if reply.word0 != 0 {
            // Its words stand before what its parent says next.
            if let Some(native) = crate::stdio::native() {
                (native.drain)();
            }
            Ok(Some(crate::task::WaitWord {
                // An any-child or group wait answers the reaped pid.
                pid: if pid == 0 || group != 0 { reply.word0 } else { pid },
                status: crate::task::death_word_to_status(reply.word1),
            }))
        } else {
            *registered = reply.word1 == permabi::PM_WAIT_PARKED;
            Ok(None)
        }
    }
}

impl RealTask {
    /// One plain manager call; `Ok` — the reply's `word0`.
    /// A v14 object word: an older manager (or none) answers `ENOSYS`.
    fn memfd_word(&mut self, op: u64, arg: u64, arg2: u64) -> Result<u64, Errno> {
        let pm = self.pm.as_mut().ok_or(Errno::NoSys)?;
        let reply = pm.call(op, arg, arg2, [CapHandle(VOID_CAP as usize); 4])?;
        if reply.status == permabi::PM_E_BAD_OPCODE || reply.status == permabi::PM_E_NO_SERVICE {
            return Err(Errno::NoSys);
        }
        pm_errno(reply.status)?;
        Ok(reply.word0)
    }

    fn pm_word(&mut self, op: u64, arg: u64, arg2: u64) -> Result<u64, Errno> {
        let Some(pm) = self.pm.as_mut() else {
            return Err(Errno::NoSys);
        };
        let reply = pm.call(op, arg, arg2, [CapHandle(VOID_CAP as usize); 4])?;
        pm_errno(reply.status)?;
        Ok(reply.word0)
    }
}

impl crate::task::TaskPlane for RealTask {
    fn pid(&self) -> u64 {
        self.pid
    }

    fn ppid(&mut self) -> u64 {
        self.pm_word(permabi::PM_OP_GETPPID, 0, 0).unwrap_or(1)
    }

    fn spawn(&mut self, req: &crate::task::SpawnRequest) -> Result<u64, Errno> {
        self.do_spawn(req, None)
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn fork(&mut self, continuation: crate::task::ForkContinuation<'_>) -> Result<core::num::NonZeroU64, Errno> {
        let pm = self.pm.as_mut().ok_or(Errno::NoSys)?;
        let mut args = [0; 16];
        args[..8].copy_from_slice(&current_tls().to_le_bytes());
        let tranche = c::fork_tranche().ok_or(Errno::NoSys)?;
        let linked = u64::from(tranche.first(nomad::tranche::ROLE_STARTUP_LINK).is_some());
        args[8..].copy_from_slice(&linked.to_le_bytes());
        pm.send_blob(&args)?;
        let mut caps = [CapHandle(VOID_CAP as usize); 4];
        if let Some(door) = self.terminal {
            caps[0] = console_copy(door).ok_or(Errno::NoMem)?;
        }
        let reply = pm.call(
            permabi::PM_OP_FORK,
            c::posix_fork_child as *const () as u64,
            continuation.frame as *const _ as u64,
            caps,
        )?;
        if reply.status == permabi::PM_E_BAD_OPCODE {
            return Err(Errno::NoSys);
        }
        pm_errno(reply.status)?;
        let pid = core::num::NonZeroU64::new(reply.word0).ok_or(Errno::Io)?;
        let void = [CapHandle(VOID_CAP as usize); 4];
        loop {
            let status = pm.call(permabi::PM_OP_FORK_STATUS, pid.get(), 0, void)?;
            pm_errno(status.status)?;
            if status.word0 == 1 {
                return Ok(pid);
            }
            RealSleeper::park_ns(1_000_000)?;
        }
    }

    fn spawn_terminal(&mut self, req: &crate::task::SpawnRequest, sender: u64, pad: bool) -> Result<u64, Errno> {
        let opcode = if pad { permabi::PM_OP_LAUNCH_PAD } else { permabi::PM_OP_LAUNCH_TERMINAL };
        self.do_spawn(req, Some((CapHandle(sender as usize), opcode)))
    }

    fn respawn(&mut self, pid: u64, req: &crate::task::SpawnRequest) -> Result<(), Errno> {
        self.do_respawn(pid, req)
    }

    fn wait(&mut self, pid: u64) -> Result<Option<crate::task::WaitWord>, Errno> {
        self.wait_poll(pid, None, &mut false)
    }

    fn wait_ringing(&mut self, pid: u64) -> Result<(Option<crate::task::WaitWord>, bool), Errno> {
        let mut rings = false;
        self.wait_poll(pid, process_wake(), &mut rings).map(|w| (w, rings))
    }

    fn wait_armed(&mut self, pid: u64) -> Result<Option<crate::task::WaitWord>, Errno> {
        let wake = self.wake_handle();
        self.wait_poll(pid, wake, &mut false)
    }

    fn wait_handle(&mut self) -> Option<u64> {
        self.wake_handle().map(|h| h.0 as u64)
    }

    fn kill(&mut self, pid: u64) -> Result<(), Errno> {
        let Some(pm) = self.pm.as_mut() else {
            return Err(Errno::Perm);
        };
        let reply =
            pm.call(permabi::PM_OP_KILL, pid, 0, [CapHandle(VOID_CAP as usize); 4])?;
        pm_errno(reply.status)
    }

    /// The F round's drain: every signal word sitting on the process's
    /// own front door — `IPC_TRY_RECV` until the channel runs dry; the
    /// marked words (the high bit) land in the broker, any foreign
    /// word drops (the door is the signal word's own reserve — a real
    /// session CONNECT would refuse here, the documented v1).
    fn drain_signals(&mut self, land: &mut dyn FnMut(u64)) {
        if let Some(door) = self.door {
            drain_door(door, land);
        }
    }

    /// The F round's delivery: `PM_OP_SIGNAL` over the manager's own
    /// session (the brand-scoped registry: a session signals the apps
    /// IT launched — the pid alone is not authority; the refusals map
    /// `PM_E_NO_TASK` → `ESRCH`, the honest no-such-process word).
    fn signal(&mut self, pid: u64, sig: i32) -> Result<(), Errno> {
        let Some(pm) = self.pm.as_mut() else {
            return Err(Errno::NoSys);
        };
        let reply = pm.call(
            permabi::PM_OP_SIGNAL,
            pid,
            (sig & 0x7F) as u64,
            [CapHandle(VOID_CAP as usize); 4],
        )?;
        pm_errno(reply.status)
    }

    fn signal_group(&mut self, group: u64, sig: i32) -> Result<u64, Errno> {
        let reply = self.pm_word(
            permabi::PM_OP_SIGNAL,
            if group == crate::task::GROUP_ALL { permabi::PM_GROUP_ALL } else { group },
            (sig & 0x7F) as u64 | permabi::PM_SIGNAL_GROUP,
        )?;
        Ok(reply)
    }

    fn set_group(&mut self, pid: u64, group: u64) -> Result<u64, Errno> {
        self.pm_word(permabi::PM_OP_SETPGID, pid, group)
    }

    fn new_session(&mut self) -> Result<u64, Errno> {
        self.pm_word(permabi::PM_OP_SETSID, 0, 0)
    }

    fn group_of(&mut self, pid: u64, session: bool) -> Result<u64, Errno> {
        self.pm_word(permabi::PM_OP_GETPGID, pid, u64::from(session))
    }

    fn hold_threads(&mut self, on: bool) {
        STOPPER.store(if on { current_tls() } else { 0 }, core::sync::atomic::Ordering::Release);
    }

    fn report_stopped(&mut self, sig: i32) {
        let _ = self.pm_word(permabi::PM_OP_STOPPED, sig as u64, 0);
    }

    fn tells_child_events(&self) -> bool {
        self.pm.is_some()
    }

    fn declare_runtime(&mut self) {
        let _ = self.pm_word(permabi::PM_OP_RUNTIME, permabi::PM_RUNTIME_POSIX, 0);
    }

    fn pipe_share(&mut self) -> Result<crate::task::SharedPipe, Errno> {
        let Some(pm) = self.pm.as_mut() else {
            return Err(Errno::NoSys);
        };
        let void = [CapHandle(VOID_CAP as usize); 4];
        let made = pm.call(permabi::PM_OP_PIPE_CREATE, 0, 0, void)?;
        if made.status == permabi::PM_E_TABLE_FULL {
            return Err(Errno::MFile);
        }
        if made.status != permabi::PM_OK {
            // An older manager, or one that keeps no pipes.
            return Err(Errno::NoSys);
        }
        let id = made.word0;
        let frame = made.word1;
        let chans = pm.call(permabi::PM_OP_PIPE_CAPS, id, 0, void)?;
        if chans.status != permabi::PM_OK {
            let _ = pm.call(permabi::PM_OP_PIPE_CLOSE, id, 3, void);
            return Err(Errno::Io);
        }
        pipes::map(id, frame, chans.word0, chans.word1).inspect_err(|_| {
            let _ = pm.call(permabi::PM_OP_PIPE_CLOSE, id, 3, void);
        })
    }

    fn pipe_adopt(&mut self, id: u64) -> Result<crate::task::SharedPipe, Errno> {
        // SAFETY: the loaders map the tranche read-only at TRANCHE_VA.
        let page = unsafe { core::slice::from_raw_parts(nomad::loader::layout::TRANCHE_VA as *const u8, 4096) };
        let tranche = nomad::tranche::Tranche::parse(page).ok_or(Errno::Io)?;
        let mut caps = [None; 3];
        for e in tranche.all(pipeabi::PIPE_ROLE_FD_CAP).filter(|e| e.aux >> 8 == id) {
            if let Some(slot) = caps.get_mut((e.aux & 0xFF) as usize) {
                *slot = Some(e.handle);
            }
        }
        let [Some(frame), Some(data), Some(room)] = caps else {
            return Err(Errno::BadF);
        };
        pipes::map(id, frame, data, room)
    }

    fn pipe_close(&mut self, id: u64, ends: u64) {
        let _ = self.pm_word(permabi::PM_OP_PIPE_CLOSE, id, ends);
    }

    fn pipe_pass(&mut self, id: u64, ends: u64) -> Result<(), Errno> {
        self.pm_word(permabi::PM_OP_PIPE_PASS, id, ends).map(|_| ())
    }

    fn pipe_forget(&mut self, pipe: &crate::task::SharedPipe) {
        pipes::unmap(pipe);
    }

    fn launch_dropped(&mut self) {
        let _ = self.pm_word(permabi::PM_OP_ARGV_RESET, 0, 0);
    }

    fn file_pass(&mut self, handle: u64) -> Result<(), Errno> {
        self.pm_word(permabi::PM_OP_FILE_PASS, handle, 0).map(|_| ())
    }

    fn memfd_create(&mut self) -> Result<u64, Errno> {
        self.memfd_word(permabi::PM_OP_MEMFD_CREATE, 0, 0)
    }

    fn memfd_resize(&mut self, id: u64, size: u64) -> Result<(), Errno> {
        self.memfd_word(permabi::PM_OP_MEMFD_RESIZE, id, size).map(|_| ())
    }

    fn memfd_size(&mut self, id: u64) -> Result<u64, Errno> {
        self.memfd_word(permabi::PM_OP_MEMFD_SIZE, id, 0)
    }

    fn memfd_map(&mut self, id: u64, flags: u64, first: u64, va: usize, pages: u64) -> Result<(), Errno> {
        let (a, b) = permabi::memfd_map_words(id, flags, first, va as u64, pages);
        self.memfd_word(permabi::PM_OP_MEMFD_MAP, a, b).map(|_| ())
    }

    fn memfd_close(&mut self, id: u64) -> Result<(), Errno> {
        self.memfd_word(permabi::PM_OP_MEMFD_CLOSE, id, 0).map(|_| ())
    }

    fn memfd_pass(&mut self, id: u64) -> Result<(), Errno> {
        self.memfd_word(permabi::PM_OP_MEMFD_PASS, id, 0).map(|_| ())
    }

    fn sock_pass(&mut self, handle: u64) -> Result<(), Errno> {
        let pm = self.pm.as_mut().ok_or(Errno::NoSys)?;
        let reply = pm.call(permabi::PM_OP_SOCK_PASS, handle, 0, [CapHandle(VOID_CAP as usize); 4])?;
        // An older manager, or one without srv-net: the socket stays here.
        if reply.status == permabi::PM_E_BAD_OPCODE || reply.status == permabi::PM_E_NO_SERVICE {
            return Err(Errno::NoSys);
        }
        pm_errno(reply.status)
    }

    fn pipe_ring(&mut self, channel: u64) {
        let _ = nomad::ipc::ipc_try_send(CapHandle(channel as usize), CapKind::Ref, pipeabi::PIPE_WAKE_WORD as usize);
    }

    fn pipe_arm(&mut self, channel: u64) -> bool {
        let ch = CapHandle(channel as usize);
        // Old words first: the channel holds two, a full one would
        // drop the next ring.
        while nomad::ipc::ipc_try_recv(ch, CapKind::Ref).0.ok().is_some() {}
        // Bound once per wait epoch (crate::pipe::WAIT_EPOCH): every
        // bind rings WAKE at once, and another waiter's bind replaces
        // ours.
        let epoch = crate::pipe::WAIT_EPOCH.load(core::sync::atomic::Ordering::Acquire);
        if pipes::bound(channel, epoch) {
            return true;
        }
        let ok = process_wake().is_some_and(|wake| {
            nomad::ipc::ipc_channel_notify(ch, CapKind::Ref, wake, CapKind::Owned, WAKE_PIPE).ok().is_some()
        });
        if ok {
            pipes::mark_bound(channel, epoch);
        }
        ok
    }

    fn exit(&self, status: i32) -> ! {
        nomad::task::task_exit(status as usize)
    }
}


/// The process's pid, for the paths that take no state (`kill` to
/// itself).
pub(crate) static OWN_PID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The thread that stopped the process (its TLS word), `0` — running:
/// every other thread's upcall waits while it is set.
pub(crate) static STOPPER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The process's front door (the signal words), `0` when it has none.
pub(crate) static SIGNAL_DOOR: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Hands `land` the signal words waiting on the front door. It may not
/// allocate: the asynchronous trampoline runs it on a thread stopped
/// anywhere, inside `malloc` with the heap's lock taken too (a SIGTERM
/// there hung the process for good, 2026-12-19).
pub(crate) fn drain_door(door: CapHandle, land: &mut dyn FnMut(u64)) {
    loop {
        let (res, _badge) = nomad::ipc::ipc_try_recv(door, CapKind::Ref);
        match res {
            SysResult::Ok(word) => {
                let word = word as u64;
                if word & permabi::PM_SIGNAL_MARK != 0 && (1..=31).contains(&(word & 0x7F)) {
                    // The number and, for a child event, what happened
                    // (permabi's `pm_child_word`).
                    land(word & !permabi::PM_SIGNAL_MARK);
                }
                // A foreign word on the door: dropped whole (the
                // documented discipline — the door is the signal
                // plane's own reserve this round).
            }
            SysResult::Err(_) => break, // dry (or dead) — either way, drained
        }
    }
}

/// The real memory plane — the kernel's MEM verbs over the
/// birthright pool and self-AS caps (the same pair every Real*
/// adapter rides): `MEM_ALLOC` draws the frame-range cap,
/// `MEM_MAP` places it at the ledger's chosen VA, `MEM_UNMAP` the
/// VA word, `MEM_PROTECT` (№35) the on-the-fly rights word,
/// `CAP_DESTROY_OWNED` the frames' road home. The kernel's error
/// row rides [`crate::mem::errno_from_kernel`] onto the errno row.
pub struct RealMem {
    pool: CapHandle,
    as_cap: CapHandle,
}

impl RealMem {
    /// The birth over the birthright pair.
    pub fn new(pool: CapHandle, as_cap: CapHandle) -> Self {
        RealMem { pool, as_cap }
    }

    /// One syscall's answer onto the errno row.
    fn res(r: nomad::SysResult) -> Result<usize, Errno> {
        match r {
            nomad::SysResult::Ok(v) => Ok(v),
            nomad::SysResult::Err(c) => Err(crate::mem::errno_from_kernel(c)),
        }
    }
}

impl crate::mem::MemPlane for RealMem {
    // The birthright pool and self-AS are conveyed references (the
    // tranche's grants), never owned: every verb names `Ref` — the
    // 2026-12-12 fix (PLAN 5.4's stand run): the `Owned` word answered
    // CAP_NOT_FOUND, so no app `mmap` had ever mapped a page.
    fn anon(&mut self, va: usize, len: usize, rights: crate::mem::MemRights) -> Result<(), Errno> {
        Self::res(nomad::mem::mem_anon(
            self.pool,
            CapKind::Ref,
            self.as_cap,
            CapKind::Ref,
            va,
            len,
            Rights(rights.0),
        ))
        .map(|_| ())
    }

    fn unmap(&mut self, va: usize, len: usize) -> Result<(), Errno> {
        Self::res(nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, va, len)).map(|_| ())
    }

    fn protect(&mut self, va: usize, len: usize, rights: crate::mem::MemRights) -> Result<(), Errno> {
        Self::res(nomad::mem::mem_protect_kind(self.as_cap, CapKind::Ref, va, len, Rights(rights.0))).map(|_| ())
    }

    fn write_page(&mut self, va: usize, data: &[u8]) {
        // SAFETY: the mapped, writable fill window.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), va as *mut u8, data.len());
        }
    }

    fn reserve(&mut self, va: usize, len: usize, rights: crate::mem::MemRights) -> Result<(), Errno> {
        Self::res(nomad::mem::mem_reserve(
            self.pool,
            CapKind::Ref,
            self.as_cap,
            CapKind::Ref,
            va,
            len,
            Rights(rights.0),
        ))
        .map(|_| ())
    }

    fn unreserve(&mut self, va: usize, len: usize) -> Result<(), Errno> {
        Self::res(nomad::mem::mem_unreserve(self.as_cap, CapKind::Ref, va, len)).map(|_| ())
    }
}

/// The real thread plane — the kernel's own thread words over the
/// birthright pair: the process's own TCB (lazily `TASK_CREATE`'d —
/// a process owns its AS cap with `MAP`, the verb's own right), the
/// per-thread `TASK_CTX_CREATE`/`TASK_TLS`/`TASK_CTX_REGS`/
/// `TASK_START` lift, the per-thread `TASK_EXIT_BIND` onto a private
/// channel, and the `FUTEX_WAIT`/
/// `FUTEX_WAKE` pair over per-page buckets of `SLEEP_HANDLE_CREATE`
/// sync objects (the key IS the sync cap — the address is the WAIT's
/// own value check only; a bucket collision wakes a wrong waiter,
/// which re-reads and re-parks: correct, the spurious-wake word).
pub struct RealThread {
    as_cap: CapHandle,
    /// Held for per-thread allocations; not read yet.
    #[allow(dead_code)]
    pool: CapHandle,
    /// The process's own TCB (lazily created — the first thread's
    /// word; the contexts of one TCB share the address space).
    tcb: Option<CapHandle>,
    /// The initial thread's TLS pointer, which the loader may randomize.
    main_tls: u64,
    /// The futex bucket table: 16 sync handles, keyed by
    /// `(uaddr >> 12) & 15` — lazily created, never freed (the
    /// process-lifetime word).
    buckets: [Option<CapHandle>; 16],
    /// Whether any thread ever spawned (the lock-arming word).
    armed: bool,
}

impl RealThread {
    /// The birth over the birthright pair.
    pub fn new(as_cap: CapHandle, pool: CapHandle) -> Self {
        RealThread {
            as_cap,
            pool,
            tcb: None,
            main_tls: 0,
            buckets: [None; 16],
            armed: false,
        }
    }

    /// One kernel word's answer onto the errno row.
    fn res(r: nomad::SysResult) -> Result<usize, Errno> {
        match r {
            nomad::SysResult::Ok(v) => Ok(v),
            nomad::SysResult::Err(c) => Err(crate::mem::errno_from_kernel(c)),
        }
    }

    // The notification is queued only after the kernel has removed the
    // context. A blocking join and a nonblocking detached sweep can use
    // the same event, with exactly one consumer selected by the book.
    fn wait_for_exit(handles: crate::thread::ThreadHandles) -> Result<(), Errno> {
        loop {
            let (result, _) = nomad::ipc::ipc_recv_buf(handles.death, CapKind::Owned, 0, 0);
            match result {
                nomad::SysResult::Err(nomad::abi::code::IPC_INTERRUPTED) => continue,
                result => return Self::res(result).map(|_| ()),
            }
        }
    }

    /// The process's own TCB (the lazy word — `TASK_CREATE(self_as)`:
    /// the TCB belongs to THIS process's own address space; the
    /// self-AS cap is the tranche's REF — the loader's mint shape).
    fn own_tcb(&mut self) -> Result<CapHandle, Errno> {
        if let Some(t) = self.tcb {
            return Ok(t);
        }
        let h = Self::res(nomad::task::task_create(self.as_cap, CapKind::Ref))
            .map(|v| CapHandle(v))?;
        self.tcb = Some(h);
        Ok(h)
    }

    /// The futex bucket's sync handle (lazily `SLEEP_HANDLE_CREATE`'d
    /// — the WAIT/WAKE pair's key).
    fn bucket(&mut self, uaddr: usize) -> Result<CapHandle, Errno> {
        let i = (uaddr >> 12) & 15;
        if let Some(h) = self.buckets[i] {
            return Ok(h);
        }
        let h = Self::res(nomad::sleep::sleep_handle_create())
            .map(|v| CapHandle(v))?;
        self.buckets[i] = Some(h);
        Ok(h)
    }
}

impl crate::thread::ThreadPlane for RealThread {
    fn armed(&self) -> bool {
        self.armed
    }

    fn kick(&mut self, handles: crate::thread::ThreadHandles) {
        let _ = nomad::task::task_kick(handles.ctx, CapKind::Owned);
    }

    fn thread_spawn(&mut self, spec: &crate::thread::ThreadSpec) -> Result<crate::thread::ThreadHandles, Errno> {
        if !self.armed {
            self.main_tls = current_tls();
        }
        let tcb = self.own_tcb()?;
        let death = CapHandle(Self::res(nomad::ipc::ipc_channel_create(2))?);
        let ctx = match Self::res(nomad::task::task_ctx_create(tcb, CapKind::Owned, spec.prio)) {
            Ok(ctx) => CapHandle(ctx),
            Err(e) => {
                let _ = nomad::cap::cap_destroy_owned(death);
                return Err(e);
            }
        };

        let start = || {
            Self::res(nomad::task::task_tls(ctx, CapKind::Owned, spec.tls_va as usize))?;
            Self::res(nomad::task::task_ctx_regs(
                ctx,
                CapKind::Owned,
                spec.entry,
                spec.sp as usize,
                spec.tls_va as usize,
                spec.upcall_stack,
            ))?;
            Self::res(nomad::task::task_exit_bind(ctx, CapKind::Owned, death, CapKind::Owned, 0))?;
            Self::res(nomad::task::task_start(ctx, CapKind::Owned))
        };
        let handles = crate::thread::ThreadHandles { ctx, death };
        if let Err(e) = start() {
            // An unstarted context cannot use the mappings. Kill it before
            // giving up the cap used to name it.
            let _ = nomad::task::task_kill(ctx, CapKind::Owned);
            self.thread_reap(handles);
            return Err(e);
        }
        self.armed = true;
        Ok(handles)
    }

    fn thread_wait(&self, handles: crate::thread::ThreadHandles) -> Result<(), Errno> {
        Self::wait_for_exit(handles)
    }

    fn thread_poll_exit(&self, handles: crate::thread::ThreadHandles) -> bool {
        matches!(
            nomad::ipc::ipc_try_recv_buf(handles.death, CapKind::Owned, 0, 0).0,
            nomad::SysResult::Ok(_)
        )
    }

    fn thread_reap(&mut self, handles: crate::thread::ThreadHandles) {
        let _ = nomad::cap::cap_destroy_owned(handles.ctx);
        let _ = nomad::cap::cap_destroy_owned(handles.death);
    }

    fn self_tls(&self) -> u64 {
        if !self.armed {
            return 0; // the single-threaded word: the caller IS main
        }
        let tls = current_tls();
        if tls == self.main_tls {
            0
        } else {
            tls
        }
    }

    fn futex_bucket(&mut self, uaddr: usize) -> Result<u64, Errno> {
        Ok(self.bucket(uaddr)?.0 as u64)
    }

    fn tls_template(&self) -> Option<nomad::tls::Template> {
        // The loaders map the tranche read-only at the fixed TRANCHE_VA
        // in every child; its ROLE_TLS word names the template.
        // SAFETY: the page is mapped for the process's whole life and
        // nobody writes it.
        let page = unsafe {
            core::slice::from_raw_parts(nomad::loader::layout::TRANCHE_VA as *const u8, 4096)
        };
        let t = nomad::tranche::Tranche::parse(page)?.first(nomad::tranche::ROLE_TLS)?;
        nomad::tls::from_entry(&t)
    }
}

/// The lock-free futex seam's real word — the D+ round's own: the
/// wait/wake pair over a CAPTURED bucket handle, bare syscalls, NO
/// library state (any thread, any time — the parked locker holds
/// nothing; the state machines ride it whole).
pub struct RealFutex;

impl crate::thread::RawFutex for RealFutex {
    fn wait(&self, bucket: u64, uaddr: usize, expected: u32) -> Result<(), Errno> {
        // FOREVER — the mutex discipline's own word.
        self.wait_until(bucket, uaddr, expected, usize::MAX)
    }

    fn wait_until(&self, bucket: u64, uaddr: usize, expected: u32, deadline: usize) -> Result<(), Errno> {
        let r = nomad::sleep::futex_wait(
            uaddr,
            expected as usize,
            CapHandle(bucket as usize),
            CapKind::Owned,
            deadline,
        );
        match r {
            // The timeout is a badge, not an error.
            nomad::SysResult::Ok(word) if word & nomad::abi::FUTEX_TIMEOUT_BADGE != 0 => Err(Errno::TimedOut),
            nomad::SysResult::Ok(_) => Ok(()),
            // The VALUE-MISMATCH word (819): the caller re-reads and
            // retries — EAGAIN, musl's own map.
            nomad::SysResult::Err(c) if c as u64 == 819 => Err(Errno::Again),
            nomad::SysResult::Err(c) => Err(crate::mem::errno_from_kernel(c)),
        }
    }

    fn wake(&self, bucket: u64, _count: usize) -> Result<usize, Errno> {
        // Buckets are shared across (uaddr >> 12) & 15, so waking only 1 waiter
        // can wake a thread parked on an unrelated mutex/condvar in the same
        // bucket and lose the wakeup. Wake all waiters on the shared bucket;
        // unrelated waiters re-check their futex word and re-park.
        match nomad::sleep::futex_wake(CapHandle(bucket as usize), CapKind::Owned, i32::MAX as usize) {
            nomad::SysResult::Ok(n) => Ok(n),
            nomad::SysResult::Err(c) => Err(crate::mem::errno_from_kernel(c)),
        }
    }
}

/// The loader and pthread startup both put the thread pointer at FS:0.
fn current_tls() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let tls: u64;
        // SAFETY: thread startup installs a mapped TLS block with a self pointer.
        unsafe { core::arch::asm!("mov {}, fs:[0]", out(reg) tls, options(nostack, readonly)) };
        tls
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

/// The thread trampoline's address (the `TASK_CTX_REGS` entry word).
pub fn thread_trampoline_va() -> usize {
    posix_thread_trampoline as *const () as usize
}

/// The thread trampoline — the entry every spawned thread starts at
/// (arg0 = the TLS block's VA): reads its own block's fn/arg words,
/// runs the routine, and rides the library's `pthread_exit` word (the
/// retval stored, the destructors run, then `TASK_EXIT`).
#[unsafe(no_mangle)]
unsafe extern "C" fn posix_thread_trampoline(tls: usize, upcall_stack: usize) -> ! {
    // SAFETY: the block is the CURRENT thread's own, written by its
    // creator — the trampoline's own contract.
    let f = unsafe { core::ptr::read_volatile((tls + crate::thread::tls::FUNC) as *const usize) };
    let arg = unsafe { core::ptr::read_volatile((tls + crate::thread::tls::ARG) as *const usize) };
    // SAFETY: the fn word was stored from a live `extern "C" fn` by
    // the creating thread — the same type's own round trip.
    let f: extern "C" fn(usize) -> usize = unsafe { core::mem::transmute(f) };
    crate::real::c::arm_thread_upcall(upcall_stack, crate::thread::UPCALL_STACK_SIZE);
    let retval = f(arg);
    crate::real::c::posix_pthread_exit(retval)
}

/// The target's planes bundle: the dev door, the net door (when the
/// tranche granted it), the clock, the busy sleeper, the LIVE task
/// plane (the PM client — the process round's word), the memory plane
/// (the birthright pair), the thread plane (the threads round's), and
/// the VA cursor the claimed stream sessions draw from.
pub struct RealPlanes {
    dev: RealDev,
    net: Option<RealNet>,
    clock: RealClock,
    sleeper: RealSleeper,
    task: RealTask,
    mem: RealMem,
    thread: RealThread,
    pool: CapHandle,
    as_cap: CapHandle,
    va: usize,
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    va_base: usize,
    /// The VA cursor's ceiling (the caller's budget word — the
    /// window range's own discipline, PORTING-GUIDE's layout).
    va_ceiling: usize,
    /// The sessions the C transport surface opened (`nomad_session_*`).
    sessions: crate::ipc::Sessions<ClientSession>,
}

impl RealPlanes {
    /// Reserves `len` bytes of the planes' VA budget (None past the
    /// ceiling).
    pub fn take_va(&mut self, len: usize) -> Option<usize> {
        let va = self.va;
        let end = va.checked_add(len)?;
        if end > self.va_ceiling {
            return None;
        }
        self.va = end;
        Some(va)
    }

    /// Whether the dev door exists (the tty arming's own gate — a
    /// tranche without the grant keeps the log console).
    pub fn dev_armed(&self) -> bool {
        self.dev.session.is_some()
    }

    /// The console claim: the STREAM class's service cap, connected
    /// as a tty console (the stdio plane's own arming word — the
    /// `/dev` round's whole claim, `DEV_OP_CLAIM_CLASS(STREAM)` →
    /// `RealStream` → `TtyConsole`).
    pub fn claim_console(
        &mut self,
    ) -> Result<alloc::boxed::Box<dyn crate::stdio::Console>, Errno> {
        let cap =
            crate::devfs::DevRegistry::claim_class(&mut self.dev, devabi::DEV_CLASS_STREAM)?;
        if self.va + 0x3000 > self.va_ceiling {
            return Err(Errno::NoMem);
        }
        let stream = RealStream::connect(
            CapHandle(cap as usize),
            self.pool,
            self.as_cap,
            self.va,
            self.va + 0x2000,
        )
        .map_err(|e| e.errno())?;
        self.va += 0x3000;
        Ok(alloc::boxed::Box::new(crate::tty::TtyConsole::new(stream)))
    }

    /// The birth: each present door takes one session (the dev door
    /// a ring + a table window; the net door a ring + a scratch),
    /// the PM client two rings + a scratch page (the process
    /// birthright's own budget — 0x5000), the stream sessions draw
    /// from the cursor on. The process's own front door (the signal
    /// drain's channel — the F round) rides whole: no session, no
    /// scratch — the poll points `TRY_RECV` it bare.
    pub fn connect(
        dev_service: Option<CapHandle>,
        net_service: Option<CapHandle>,
        pm_service: Option<CapHandle>,
        fs_service: CapHandle,
        pool: CapHandle,
        as_cap: CapHandle,
        va_base: usize,
        va_ceiling: usize,
        pid: u64,
        door: Option<CapHandle>,
    ) -> Result<Self, VfsError> {
        let mut va = va_base;
        let dev = RealDev::connect(dev_service, pool, as_cap, va, va + 0x2000)?;
        va += 0x3000;
        let net = match net_service {
            None => None,
            Some(door) => {
                // A dead network service is no network, not a failed birth.
                let n = RealNet::connect(door, pool, as_cap, va, va + 0x2000).ok();
                va += 0x3000;
                n
            }
        };
        // The PM client (the process birthright — the "psrv" grant):
        // the manager's session ring, the FS session ring (the image
        // and sidecar opens ride it), and the scratch page (the
        // `FS_OP_OPEN_BUF` path's own window).
        let pm = match pm_service {
            Some(door) => {
                if va + 0x7000 > va_ceiling {
                    return Err(VfsError::Transport);
                }
                let pm_session = ClientSession::connect_conveyed(
                    door,
                    CapKind::Ref,
                    pool,
                    as_cap,
                    va,
                )
                .map_err(|_| VfsError::Transport)?;
                let frame = match nomad::mem::mem_alloc_kind(pool, CapKind::Ref, 0) {
                    nomad::SysResult::Ok(h) => CapHandle(h),
                    nomad::SysResult::Err(_) => return Err(VfsError::Transport),
                };
                if let nomad::SysResult::Err(_) = nomad::mem::mem_map(
                    frame,
                    CapKind::Owned,
                    as_cap,
                    CapKind::Ref,
                    va + 0x4000,
                    Rights::READ.union(Rights::WRITE),
                ) {
                    return Err(VfsError::Transport);
                }
                let client = PmClient {
                    session: pm_session,
                    fs: None,
                    fs_ring_va: [va + 0x2000, va + 0x5000],
                    pool,
                    aspace: as_cap,
                    fs_ep: fs_service,
                    scratch: frame,
                    scratch_va: va + 0x4000,
                    tag: 1,
                };
                va += 0x7000;
                Some(client)
            }
            None => None,
        };
        Ok(RealPlanes {
            dev,
            net,
            clock: RealClock,
            sleeper: RealSleeper,
            task: RealTask::new(pid, pm, fs_service, pool, door),
            mem: RealMem::new(pool, as_cap),
            thread: RealThread::new(as_cap, pool),
            pool,
            as_cap,
            va,
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            va_base,
            va_ceiling,
            sessions: crate::ipc::Sessions::default(),
        })
    }

    /// Opens a session to the server behind `service` (a doorbell
    /// sender, for example a tranche `ROLE_SERVICE` entry). The ring
    /// takes the planes' address budget; a closed session's span is
    /// reused.
    pub fn session_open(&mut self, service: CapHandle) -> Result<i64, Errno> {
        let va = self.sessions.ring_va(&mut self.va, self.va_ceiling)?;
        match ClientSession::connect_conveyed(service, CapKind::Ref, self.pool, self.as_cap, va) {
            Ok(session) => Ok(self.sessions.insert(session, va)),
            Err(_) => {
                self.sessions.unused_ring(va);
                Err(Errno::Io)
            }
        }
    }

    /// One call: the protocol's four data words and packed capability
    /// slots out (the capabilities move to the server), its reply's
    /// words and capabilities back.
    pub fn session_call(
        &mut self,
        handle: i64,
        data: [u64; 4],
        caps: [u64; 4],
    ) -> Result<([u64; 4], [u64; 4]), Errno> {
        crate::ipc::cap_count(&caps)?;
        let session = self.sessions.get(handle)?;
        let mut msg = MsgRegs::invocation(0, data, [crate::ipc::VOID_CAP; 4]);
        let handles = caps.map(|c| CapHandle(c as usize));
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        session.call(&mut msg, &handles, &mut reply_caps).map_err(|_| Errno::Io)?;
        Ok(([msg.r[1], msg.r[2], msg.r[3], msg.r[4]], reply_caps.map(|c| c.0 as u64)))
    }

    /// A request without a reply (the protocol's NOTIFY form).
    pub fn session_send(&mut self, handle: i64, data: [u64; 4], caps: [u64; 4]) -> Result<(), Errno> {
        crate::ipc::cap_count(&caps)?;
        let session = self.sessions.get(handle)?;
        let msg = MsgRegs::invocation(0, data, [crate::ipc::VOID_CAP; 4]);
        session.send(&msg, &caps.map(|c| CapHandle(c as usize))).map_err(|_| Errno::Io)
    }

    /// Says goodbye to the server and releases the ring.
    pub fn session_close(&mut self, handle: i64) -> Result<(), Errno> {
        let session = self.sessions.remove(handle)?;
        session.disconnect(self.as_cap, CapKind::Ref);
        Ok(())
    }
}

impl crate::planes::Planes for RealPlanes {
    fn dev(&mut self) -> &mut dyn crate::devfs::DevRegistry {
        &mut self.dev
    }

    fn stream(&mut self, service_cap: u64) -> Result<Box<dyn crate::tty::StreamSession>, Errno> {
        if self.va + 0x3000 > self.va_ceiling {
            return Err(Errno::NoMem);
        }
        let stream = RealStream::connect(
            CapHandle(service_cap as usize),
            self.pool,
            self.as_cap,
            self.va,
            self.va + 0x2000,
        )
        .map_err(|e| e.errno())?;
        self.va += 0x3000;
        Ok(Box::new(stream))
    }

    fn clock(&mut self) -> &mut dyn crate::time::Clock {
        &mut self.clock
    }

    fn sleeper(&mut self) -> &mut dyn crate::time::Sleeper {
        &mut self.sleeper
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), Errno> {
        nomad::random::fill(out).map_err(|c| {
            if c == nomad::abi::code::UNAVAILABLE {
                Errno::Again
            } else {
                Errno::Io
            }
        })
    }

    fn net(&mut self) -> Option<&mut dyn crate::netsock::NetPlane> {
        self.net.as_mut().map(|n| n as &mut dyn crate::netsock::NetPlane)
    }

    fn task(&mut self) -> &mut dyn crate::task::TaskPlane {
        &mut self.task
    }

    fn mem(&mut self) -> &mut dyn crate::mem::MemPlane {
        &mut self.mem
    }

    fn thread(&mut self) -> &mut dyn crate::thread::ThreadPlane {
        &mut self.thread
    }
}

/// The dev door's connect brand (the tranche's `ROLE_SERVICE` badge
/// — permabi's SERVICE row will grow the dev word; until it does the
/// composition root conveys the cap it holds).
pub const DEV_SERVICE_BRAND: u64 = devabi::DEV_BRAND_SERVICE;
/// The net door's connect brand (`nsrv`).
pub const NET_SERVICE_BRAND: u64 = netsock::NET_SERVICE_BRAND;


/// The C surface: the `posix_*` row over one process-wide
/// singleton — the no-threads, one-init world this library serves
/// (docs/POSIX.md §6). Every symbol follows POSIX's own return
/// conventions: `0`/the count/the fd on success, `-1` with
/// [`posix_errno`](c::posix_errno) set on refusal. The names carry
/// the `posix_` prefix — llvm-libc's `libc.a` owns the bare `open`/
/// `read`/… words; a C program links THESE (or the OSUtil overlay
/// round aliases them, docs/servers.md §15).
pub mod c {
    use super::*;
    use crate::api::*;
    use crate::errno::Errno;
    use crate::stdio::Console;

    /// The target's whole POSIX state: the FS seam, the boxed console
    /// (the claimed tty when the dev door armed one, the log
    /// otherwise), the real planes bundle.
    pub type TargetPosix = Posix<RealVfs, alloc::boxed::Box<dyn Console>, RealPlanes>;

    /// A one-thread shared cell (the no-threads world's own lock:
    /// one thread, one library, one state — the edition-2024 shape,
    /// never a bare `static mut` reference).
    struct Exclusive<T>(core::cell::UnsafeCell<Option<T>>);
    // SAFETY: the whole C surface runs on the process's one thread
    // (there is no thread plane yet — docs/POSIX.md §6).
    unsafe impl<T> Sync for Exclusive<T> {}

    /// The process-wide POSIX state (born by [`posix_init`]).
    static POSIX: Exclusive<TargetPosix> =
        Exclusive(core::cell::UnsafeCell::new(None));

    /// The calling thread's last errno (set on refusal, `0` on
    /// success): a word of its TCB page, as `errno` is in musl's
    /// `struct pthread`.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn set_errno(code: i32) {
        // SAFETY: the loaders and `pthread_create` both start a thread
        // with the FS base at its own mapped, writable TCB page.
        unsafe {
            core::arch::asm!("mov dword ptr fs:[{at}], {code:e}", at = const crate::thread::tls::ERRNO,
                code = in(reg) code, options(nostack, preserves_flags));
        }
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn errno() -> i32 {
        let code: i32;
        // SAFETY: as in `set_errno`.
        unsafe {
            core::arch::asm!("mov {code:e}, dword ptr fs:[{at}]", at = const crate::thread::tls::ERRNO,
                code = out(reg) code, options(nostack, preserves_flags, readonly));
        }
        code
    }

    /// Off the target (host builds only type-check this module) the
    /// FS base is the host libc's: one plain word.
    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    static ERRNO: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);
    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    fn set_errno(code: i32) {
        ERRNO.store(code, core::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    fn errno() -> i32 {
        ERRNO.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// The process's signals (set by `posix_init`): the paths that take
    /// only the signals' lock (ROADMAP B.4 4b) reach them here.
    static SIGNALS: core::sync::atomic::AtomicPtr<crate::signal::Signals> =
        core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

    fn signals() -> Option<&'static crate::signal::Signals> {
        // SAFETY: set once from a leaked, never-freed set.
        unsafe { SIGNALS.load(core::sync::atomic::Ordering::Acquire).as_ref() }
    }

    /// Delivers what is due on `s` with no lock held (errno kept): the
    /// border of the calls that take only the signals' lock.
    fn deliver_signals(s: &crate::signal::Signals) -> bool {
        let e = errno();
        let ran = s.deliver(&mut |fate| match fate {
            crate::signal::Fate::Term(sig) => nomad::task::task_exit(crate::task::signal_exit_word(sig) as usize),
            // A stop needs the state (the manager's word, the lock the
            // other threads wait on). A thread already inside a call
            // leaves it to that call's border; otherwise it takes the
            // state and stops here.
            crate::signal::Fate::Stop(sig) => {
                if crate::lock::depth() > 0 {
                    DEFERRED_STOP.store(sig, core::sync::atomic::Ordering::Release);
                } else if let Ok(mut st) = state() {
                    crate::api::blocking::stop(&mut st, sig);
                }
            }
        });
        set_errno(e);
        ran
    }

    /// A stop that came due where the state could not be taken: the
    /// border of the call in flight carries it out.
    static DEFERRED_STOP: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

    /// Answers the state, or `EINVAL`'s refusal (an uninit call —
    /// the caller forgot `posix_init`; the answer is a plain -1 +
    /// EINVAL, never a crash). Takes the state's lock
    /// ([`crate::lock::STATE`]) and counts the call in flight on this
    /// thread; dropping the answer gives both back.
    #[inline(always)]
    fn state() -> Result<St, i32> {
        // Counted first: a kick between the two would run a handler
        // over a half-taken lock.
        crate::lock::enter();
        crate::lock::STATE.acquire();
        held()
    }

    /// The state under the lock this thread just took.
    fn held() -> Result<St, i32> {
        // SAFETY: the lock is ours, so no other thread has the state.
        // The same thread may hold an outer `St` (a call inside a call);
        // the inner one ends before the outer is used again.
        let Some(r) = (unsafe { (&mut *POSIX.0.get()).as_mut() }) else {
            crate::lock::STATE.release();
            crate::lock::leave();
            return Err(Errno::InVal.code());
        };
        Ok(St(r))
    }

    /// The state under the lock, with a drop word: dropping it leaves the
    /// call. It keeps a pointer, not a reference: a reference is made
    /// for each use, so none is alive while a handler runs or the call
    /// sleeps with the lock let go.
    pub struct St(*mut TargetPosix);
    impl core::ops::Deref for St {
        type Target = TargetPosix;
        fn deref(&self) -> &TargetPosix {
            // SAFETY: the lock is ours (see `held`).
            unsafe { &*self.0 }
        }
    }
    impl core::ops::DerefMut for St {
        fn deref_mut(&mut self) -> &mut TargetPosix {
            // SAFETY: the lock is ours (see `held`).
            unsafe { &mut *self.0 }
        }
    }
    impl Drop for St {
        /// The outermost call delivers what came due on its way
        /// (ROADMAP B.4 4b), as a kernel does on its way back to user
        /// mode; the call's errno survives the handlers.
        fn drop(&mut self) {
            if crate::lock::depth() == 1 {
                let e = errno();
                let deferred = DEFERRED_STOP.swap(0, core::sync::atomic::Ordering::AcqRel);
                if deferred != 0 {
                    crate::api::blocking::stop(self, deferred);
                }
                crate::api::blocking::deliver(self);
                set_errno(e);
            }
            crate::lock::STATE.release();
            crate::lock::leave();
        }
    }

    impl crate::api::Held<RealVfs, alloc::boxed::Box<dyn Console>, RealPlanes> for St {
        fn posix(&mut self) -> &mut TargetPosix {
            // SAFETY: the lock is ours (see `held`).
            unsafe { &mut *self.0 }
        }

        /// Sleeps with the state's lock let go: another thread's call
        /// goes on meanwhile (the call in flight stays counted).
        fn park(&mut self, ns: u64) -> Result<bool, Errno> {
            use crate::time::Sleeper;
            let held = crate::lock::STATE.release_all();
            let rang = RealSleeper.wait_ns(ns);
            crate::lock::STATE.restore(held);
            rang
        }

        /// A stopped process sleeps holding the state's lock: the other
        /// threads' calls wait for the continue.
        fn stop_wait(&mut self, ns: u64) {
            use crate::time::Sleeper;
            let _ = RealSleeper.wait_ns(ns);
        }
    }

    /// One call's wrapper: `Ok(v)` → v, `Err(e)` → -1 + the errno.
    fn answer<T>(r: Result<T, Errno>) -> Result<T, i32> {
        match r {
            Ok(v) => {
                set_errno(0);
                Ok(v)
            }
            Err(e) => {
                set_errno(e.code());
                Err(-1)
            }
        }
    }

    /// Reads a NUL-terminated path (the C world's `*const char`).
    /// `None` — a missing NUL within `PATH_MAX`, or a bad pointer's
    /// empty word.
    fn cstr(p: *const u8) -> Option<&'static str> {
        if p.is_null() {
            return None;
        }
        // Scan byte-by-byte up to PATH_MAX so we never read past the NUL
        // terminator or assert dereferenceability of 4096 bytes.
        let mut len = 0usize;
        while len < PATH_MAX {
            // SAFETY: caller passed a NUL-terminated C string.
            if unsafe { p.add(len).read() } == 0 {
                let bytes = unsafe { core::slice::from_raw_parts(p, len) };
                return core::str::from_utf8(bytes).ok();
            }
            len += 1;
        }
        None
    }

    /// The errno word (the C world reads it after every -1).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_errno() -> i32 {
        errno()
    }

    // -- the transport surface (include/nomad/session.h) -----------------

    /// The four words at `p`, or `None` for a null pointer.
    ///
    /// # Safety
    /// A non-null `p` points at four readable `u64`s.
    unsafe fn words(p: *const u64) -> Option<[u64; 4]> {
        // SAFETY: the caller's contract.
        (!p.is_null()).then(|| unsafe { core::ptr::read_unaligned(p as *const [u64; 4]) })
    }

    /// Opens a session to a server's doorbell sender: the handle, or
    /// -1 and errno (`EIO` when the server refused, `ENOMEM` when the
    /// session address budget is spent).
    #[unsafe(no_mangle)]
    pub extern "C" fn nomad_session_open(service: u64) -> i64 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        answer(st.planes_mut().session_open(CapHandle(service as usize))).unwrap_or(-1)
    }

    /// One synchronous call. `data` and `caps` are four words each;
    /// capabilities are packed at the front and `NM_VOID_CAP` fills
    /// the rest; they move to the server. The reply's words land in
    /// `reply_data` and `reply_caps` (either may be null to drop them).
    /// 0, or -1 and errno.
    #[unsafe(no_mangle)]
    pub extern "C" fn nomad_session_call(
        session: i64,
        data: *const u64,
        caps: *const u64,
        reply_data: *mut u64,
        reply_caps: *mut u64,
    ) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        // SAFETY: the C contract: four words behind each non-null pointer.
        let (Some(data), caps) = (unsafe { words(data) }, unsafe { words(caps) }) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        let caps = caps.unwrap_or([crate::ipc::VOID_CAP; 4]);
        match answer(st.planes_mut().session_call(session, data, caps)) {
            Ok((out, out_caps)) => {
                // SAFETY: the C contract: four writable words behind each non-null pointer.
                unsafe {
                    if !reply_data.is_null() {
                        core::ptr::write_unaligned(reply_data as *mut [u64; 4], out);
                    }
                    if !reply_caps.is_null() {
                        core::ptr::write_unaligned(reply_caps as *mut [u64; 4], out_caps);
                    }
                }
                0
            }
            Err(code) => code,
        }
    }

    /// One request without a reply (the protocol's NOTIFY form).
    #[unsafe(no_mangle)]
    pub extern "C" fn nomad_session_send(session: i64, data: *const u64, caps: *const u64) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        // SAFETY: the C contract, as nomad_session_call.
        let (Some(data), caps) = (unsafe { words(data) }, unsafe { words(caps) }) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        let caps = caps.unwrap_or([crate::ipc::VOID_CAP; 4]);
        answer(st.planes_mut().session_send(session, data, caps)).map_or_else(|c| c, |()| 0)
    }

    /// Closes a session. 0, or -1 and `EBADF`.
    #[unsafe(no_mangle)]
    pub extern "C" fn nomad_session_close(session: i64) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        answer(st.planes_mut().session_close(session)).map_or_else(|c| c, |()| 0)
    }

    /// The handle of the tranche's `ROLE_SERVICE` entry minted with
    /// `brand` (a server's four-letter service tag), or 0 when the
    /// process holds none. `tranche` is the loader's `arg0`.
    #[unsafe(no_mangle)]
    pub extern "C" fn nomad_service_find(tranche: u64, brand: u64) -> u64 {
        if tranche == 0 {
            return 0;
        }
        // SAFETY: the tranche page the loader mapped at `arg0`.
        let page = unsafe { core::slice::from_raw_parts(tranche as *const u8, 4096) };
        nomad::tranche::Tranche::parse(page)
            .and_then(|t| t.all(nomad::tranche::ROLE_SERVICE).find(|e| e.badge == brand))
            .map_or(0, |e| e.handle)
    }

    /// The library's birth: connects the FS session over the
    /// tranche's conveyed caps (the FS service sender, the pool, the
    /// own AS cap) and arms the singleton. `0` on success, `-1` +
    /// `EIO` when the connect refuses. Idempotent (a second init is
    /// a plain success against the standing state).
    ///
    /// The v1 word: the FS plane alone (the log console, no dev/net
    /// doors — the `/dev` and `/proc` trees still serve, the device
    /// nodes refuse `EIO` through the disabled door). The full birth
    /// is [`posix_init_full`].
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_init(
        fs_service: u64,
        pool: u64,
        as_cap: u64,
        ring_va: u64,
        scratch_va: u64,
        window_va: u64,
    ) -> i32 {
        posix_init_full(
            fs_service,
            0,
            0,
            0, // no pm door: the process words refuse ENOSYS
            pool,
            as_cap,
            ring_va,
            scratch_va,
            window_va,
            window_va.saturating_add(0x1000), // the planes' VA floor
            0,                                // no ceiling: no sessions
            1,                                // pid: the module-0 word
            core::ptr::null(),
            core::ptr::null(),
            0,                                // the arena's defaults ride
            0,
            0,                                // no front door: the boot-spawned word
        )
    }

    /// The library's FULL birth: the FS session, the dev door (the
    /// /dev plane's registry — `0` = absent, the honest disabled
    /// door), the net door (`0` = absent), the **pm door** (the
    /// process birthright — the tranche's "psrv" service grant, `0` =
    /// absent: the spawn/exec/wait row refuses `ENOSYS`, the honest
    /// word), the planes' VA budget (`planes_va_base ..
    /// planes_va_ceiling` — every claimed stream session draws
    /// `0x3000` from it, the pm client `0x5000`), the doorbell badge
    /// (the pid word), the environment and cmdline blobs (C-style
    /// NUL-separated `NAME=VALUE` / argv rows, `NULL` = absent), —
    /// the v11 word — the **memory arena's own budget**
    /// (`mem_va_base .. mem_va_ceiling`, `0 0` = the `mem` module's
    /// `0x7D00…` defaults: the brk takes the lower quarter growing
    /// up, the mmap arena the rest growing down), and — the v13 word
    /// — the process's **own front door** (`0` = absent: the cross-
    /// process signal words never land; the manager-launched app
    /// carries its tranche's `ROLE_DOORBELL` there).
    ///
    /// The tty arming is the round's own word: when the dev door is
    /// present, the birth claims the STREAM class
    /// (`DEV_OP_CLAIM_CLASS(DEV_CLASS_STREAM)`) and arms the claimed
    /// session as the stdio console — the write/read of slots 0/1/2
    /// rides the device from this moment on; a tranche without the
    /// door (or a refused claim) keeps the kernel-log console, the
    /// honest fallback.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_init_full(
        fs_service: u64,
        dev_service: u64,
        net_service: u64,
        pm_service: u64,
        pool: u64,
        as_cap: u64,
        ring_va: u64,
        scratch_va: u64,
        window_va: u64,
        planes_va_base: u64,
        planes_va_ceiling: u64,
        pid: u64,
        envp: *const u8,
        argv: *const u8,
        mem_va_base: u64,
        mem_va_ceiling: u64,
        door: u64,
    ) -> i32 {
        // SAFETY: the no-threads singleton (one thread's whole use).
        unsafe {
            let slot = &mut *POSIX.0.get();
            if slot.is_some() {
                set_errno(0);
                return 0;
            }
            let dev = (dev_service != 0).then(|| CapHandle(dev_service as usize));
            let net = (net_service != 0).then(|| CapHandle(net_service as usize));
            let pm = (pm_service != 0).then(|| CapHandle(pm_service as usize));
            let pool_h = CapHandle(pool as usize);
            let as_h = CapHandle(as_cap as usize);
            let vfs = match RealVfs::connect(
                CapHandle(fs_service as usize),
                pool_h,
                as_h,
                ring_va as usize,
                scratch_va as usize,
                window_va as usize,
            ) {
                Ok(v) => v,
                Err(_) => {
                    set_errno(Errno::Io.code());
                    return -1;
                }
            };
            let mut planes = match RealPlanes::connect(
                dev,
                net,
                pm,
                CapHandle(fs_service as usize),
                pool_h,
                as_h,
                planes_va_base as usize,
                planes_va_ceiling as usize,
                pid,
                (door != 0).then(|| CapHandle(door as usize)),
            ) {
                Ok(p) => p,
                Err(_) => {
                    set_errno(Errno::Io.code());
                    return -1;
                }
            };
            // The FS data area (2026-12-09): file bytes in 64 KiB
            // pieces through one pinned shared frame; no VA budget or an
            // older server keeps the page-per-call path.
            let mut vfs = vfs;
            if let Some(va) = planes.take_va(fs::FS_DATA_MAX_PAGES as usize * PAGE) {
                let _ = vfs.bind_data(pool_h, va);
            }
            // The console word: the claimed STREAM class when the door
            // exists and the claim answers, the log otherwise.
            let console: alloc::boxed::Box<dyn Console> = if planes.dev_armed() {
                match planes.claim_console() {
                    Ok(boxed) => boxed,
                    // A refused claim is not a failed birth: the log
                    // console is the standing fallback word.
                    Err(_) => alloc::boxed::Box::new(crate::stdio::LogConsole),
                }
            } else {
                alloc::boxed::Box::new(crate::stdio::LogConsole)
            };
            let mut posix = Posix::with_cwd_and_planes(vfs, console, planes, "/");
            // The v11 word: the caller's own arena budget, the
            // module's `0x7D00…` defaults otherwise.
            if mem_va_base != 0 {
                posix.set_mem_arena(mem_va_base as usize, (mem_va_ceiling.max(mem_va_base + 1)) as usize);
            }
            // The environ and cmdline seeds (the C world's own blobs).
            if !envp.is_null() {
                let blob = bounded_nul_row(envp, 0x1000);
                posix.seed_environ(&blob);
            }
            if !argv.is_null() {
                let blob = bounded_nul_row(argv, 0x1000);
                posix.set_cmdline(&blob);
            }
            if let Ok(salt) = nomad::random::u64() {
                posix.salt_ports(salt);
            }
            // The devfs snapshot (the tree's first fill — a refused
            // snapshot leaves the tree empty, the refresh word's own
            // retry discipline).
            let _ = posix.refresh_dev();
            SIGNALS.store(
                posix.signals_ref() as *const crate::signal::Signals as *mut crate::signal::Signals,
                core::sync::atomic::Ordering::Release,
            );
            *slot = Some(posix);
            // PLAN 5.3: faults become signals on the main thread.
            arm_thread_upcall(MAIN_UPCALL_STACK.0.get() as usize, 65536);
            set_errno(0);
            0
        }
    }

    /// Reads a bounded NUL-separated row (the C blobs' own word —
    /// `NAME=VALUE` and argv pairs, ending at the first empty entry
    /// — a double NUL — or the bound).
    fn bounded_nul_row(p: *const u8, bound: usize) -> alloc::vec::Vec<u8> {
        // SAFETY: the C caller's blob, `bound` bytes of it at most.
        let bytes = unsafe { core::slice::from_raw_parts(p, bound) };
        let end = bytes
            .windows(2)
            .position(|w| w == [0, 0])
            .map(|i| i + 1)
            .unwrap_or(bound);
        bytes[..end.min(bound)].to_vec()
    }

    // -- the thread upcall (PLAN 5.3): hardware faults as signals ----------

    /// The alternate stack the upcall runs on (the faulting stack may
    /// be the overflowed one): 64 KiB for the main thread; spawned
    /// threads get their own (see `arm_thread_upcall`).
    #[repr(align(16))]
    struct UpcallStack(core::cell::UnsafeCell<[u8; 65536]>);
    // SAFETY: handed to the kernel as the main thread's alt stack only.
    unsafe impl Sync for UpcallStack {}
    static MAIN_UPCALL_STACK: UpcallStack = UpcallStack(core::cell::UnsafeCell::new([0; 65536]));

    /// The upcall entry: the kernel calls it as `entry(reason, frame,
    /// fault_addr)` on the alt stack with the faulting thread's whole
    /// register state in `frame`. A synchronous fault (SIGSEGV/SIGILL/
    /// SIGFPE/SIGBUS/SIGTRAP) goes to the broker: a catch handler runs
    /// right here (it may long-jump out; the kernel's block is lifted
    /// first so that leaving without returning never wedges delivery),
    /// anything else ends the process as killed by `sig`. Returning
    /// resumes the faulting instruction through `UPCALL_RETURN`.
    #[unsafe(no_mangle)]
    extern "C" fn posix_upcall_body(reason: u64, frame: *mut nomad::task::UpcallFrame) {
        // The interrupted code may stand between a refused call and its
        // `posix_errno`: the handler's own calls must not change it.
        let interrupted = errno();
        upcall(reason, frame);
        set_errno(interrupted);
    }

    fn upcall(reason: u64, frame: *mut nomad::task::UpcallFrame) {
        let vector = reason & 0xFFFF_FFFF;
        if vector == nomad::task::UPCALL_KICK {
            // SAFETY: the frame is the kernel's, on our alt stack.
            unsafe { async_doorbell(frame) };
            return; // UPCALL_RETURN lifts the block
        }
        // The handler may never return (a long jump): lift the kernel's
        // block now, the broker is the authority on masks.
        let _ = nomad::task::upcall_block(false);
        let sig = crate::signal::signal_of_vector(vector as u32);
        // B.3 SA_SIGINFO: the fault's si_code (the page-fault error
        // word's P bit picks ACCERR vs MAPERR) and si_addr ride along.
        let errcode = reason >> 32;
        let code = if sig == crate::signal::SIGSEGV {
            if errcode & 1 != 0 { crate::signal::SEGV_ACCERR } else { crate::signal::SEGV_MAPERR }
        } else {
            0
        };
        // SAFETY: the kernel's frame for this very upcall.
        let addr = unsafe { (*frame).fault_addr };
        // The handler runs with the state let go (ROADMAP B.4 4b); if
        // it long-jumps out, `siglongjmp` puts the mask back.
        // Counted as one more call in flight, so the state's drop does
        // not deliver pending asynchronous signals first: the fault is
        // synchronous and goes before them.
        crate::lock::enter();
        let taken = match state() {
            Ok(mut st) => st.fault_take(sig, code, addr),
            Err(_) => nomad::task::task_exit(crate::task::signal_exit_word(sig) as usize),
        };
        crate::lock::leave_quiet();
        match taken {
            Ok(mut pending) => {
                crate::signal::invoke(&mut pending);
                if let Ok(mut st) = state() {
                    st.signal_finish(pending.restore);
                }
            }
            Err(s) => {
                // SAFETY: the kernel's frame, on our alt stack.
                unsafe { log_fatal(s, &*frame) };
                nomad::task::task_exit(128 + s as usize)
            }
        }
    }

    /// A fatal fault's epitaph in the kernel log: where, and on what
    /// address. `rip` is the distance from `posix_upcall_body`,
    /// a symbol of this very image (the image base is random).
    fn log_fatal(sig: i32, frame: &nomad::task::UpcallFrame) {
        let here = posix_upcall_body as *const () as usize as u64;
        // A log record is short: one fact a line.
        for line in [
            alloc::format!("posix: died sig={sig}"),
            alloc::format!("posix: body-rip={:#x}", here.wrapping_sub(frame.regs.rip)),
            alloc::format!("posix: addr={:#x}", frame.fault_addr),
            alloc::format!("posix: rsp={:#x}", frame.regs.rsp),
        ] {
            nomad::log::log(line.as_bytes());
        }
    }

    /// UPCALL_RETURN refused (a garbled frame): nothing sane to resume.
    #[unsafe(no_mangle)]
    extern "C" fn posix_upcall_dead() -> ! {
        nomad::task::task_exit(128 + 11)
    }

    unsafe extern "C" {
        fn posix_upcall_entry();
    }

    // The entry itself: the kernel's frame holds the integer registers
    // only, so the interrupted SSE state is saved here, before any
    // compiled code, and put back right before UPCALL_RETURN. Every
    // register is free (the frame has them); rbx keeps the frame.
    core::arch::global_asm!(
        ".globl posix_upcall_entry",
        ".p2align 4",
        "posix_upcall_entry:",
        "mov rbx, rsi",
        "sub rsp, 528",
        "and rsp, -16",
        "fxsave [rsp]",
        "cld",
        "call posix_upcall_body",
        "fxrstor [rsp]",
        "mov rdi, rbx",
        "mov eax, {ret}",
        "syscall",
        "call posix_upcall_dead",
        "ud2",
        ret = const nomad::abi::SYS_UPCALL_RETURN,
    );

    /// The asynchronous word: a door word / pending signal is waiting.
    /// When NO libposix call is in flight on the interrupted thread
    /// (the state is not borrowed), the thread is redirected into
    /// [`posix_async_tramp`] — a call-shaped detour that saves every
    /// register, delivers through the broker on the thread's OWN stack
    /// (so a handler may long-jump out) and resumes the interrupted
    /// instruction. A kick in the middle of a call is noted and taken up
    /// when the call leaves ([`crate::lock::leave`]): the redirect would
    /// alias the state.
    ///
    /// # Safety
    /// `frame` is the kernel's frame for this very upcall.
    unsafe fn async_doorbell(frame: *mut nomad::task::UpcallFrame) {
        let regs = unsafe { &mut (*frame).regs };
        let sp = regs.rsp as usize;
        if sp < 0x1000 || sp >= (1usize << 47) || sp & 7 != 0 {
            return;
        }
        if crate::lock::depth() != 0 {
            // The call in flight may have polled already: it looks once
            // more when it leaves.
            crate::lock::note_kick();
            return;
        }
        let new_sp = sp - 128 - 8;
        // SAFETY: the thread's own stack, below its red zone — the slot
        // `posix_async_tramp`'s `ret 128` pops.
        unsafe { core::ptr::write(new_sp as *mut u64, regs.rip) };
        regs.rsp = new_sp as u64;
        regs.rip = posix_async_tramp as *const () as u64;
    }

    /// Runs on the interrupted thread's stack inside the trampoline.
    #[unsafe(no_mangle)]
    pub(crate) extern "C" fn posix_async_poll() {
        // As in `posix_upcall_body`: the thread's errno is not ours.
        let interrupted = errno();
        // The process is stopped by another thread: wait here, holding
        // nothing, until it continues (job control reaches a thread that
        // makes no calls through this kick).
        loop {
            let stopper = STOPPER.load(core::sync::atomic::Ordering::Acquire);
            if stopper == 0 || stopper == current_tls() {
                break;
            }
            use crate::time::Sleeper;
            let _ = RealSleeper.wait_ns(10_000_000);
        }
        // Only the signals' lock: another thread's call holding the
        // state does not hold this up (ROADMAP B.4 4b).
        if let Some(s) = signals() {
            let door = SIGNAL_DOOR.load(core::sync::atomic::Ordering::Acquire);
            if door != 0 {
                drain_door(CapHandle(door), &mut |word| {
                    let _ = s.with(|b| b.enqueue_word(word));
                });
            }
            deliver_signals(s);
        }
        set_errno(interrupted);
    }

    unsafe extern "C" {
        fn posix_async_tramp();
    }

    // The trampoline: every GPR + flags + the SSE state saved, the broker
    // run on an aligned stack, everything restored, `ret 128` pops the
    // interrupted rip AND the red zone the redirect skipped.
    core::arch::global_asm!(
        ".globl posix_async_tramp",
        ".p2align 4",
        "posix_async_tramp:",
        "pushfq",
        "push rax", "push rcx", "push rdx", "push rbx", "push rbp", "push rsi", "push rdi",
        "push r8", "push r9", "push r10", "push r11", "push r12", "push r13", "push r14", "push r15",
        "mov rbp, rsp",
        "sub rsp, 528",
        "and rsp, -16",
        "fxsave [rsp]",
        "cld",
        "call posix_async_poll",
        "fxrstor [rsp]",
        "mov rsp, rbp",
        "pop r15", "pop r14", "pop r13", "pop r12", "pop r11", "pop r10", "pop r9", "pop r8",
        "pop rdi", "pop rsi", "pop rbp", "pop rbx", "pop rdx", "pop rcx", "pop rax",
        "popfq",
        "ret 128",
    );

    /// Registers the calling thread's upcall on `alt` (base, len); a
    /// kernel without the upcall word (older image) refuses and the
    /// thread keeps the old behavior (a fault kills it).
    pub fn arm_thread_upcall(alt_base: usize, alt_len: usize) {
        let _ = nomad::task::thread_upcall_set(posix_upcall_entry as *const () as usize, alt_base, alt_len);
    }

    // -- the locks (the threads round's own words) ----------------------

    /// The library's one global lock — the book words' own (the
    /// pthread create/join/detach/exit row, the key table): the
    /// spin-yield discipline (correct, CPU-burning under contention —
    /// the same honest word the busy sleeper rides; the futex lock
    /// is the park round's own item, stated).
    static GLOBAL_LOCK: core::sync::atomic::AtomicU32 =
        core::sync::atomic::AtomicU32::new(0);

    fn global_lock() {
        while GLOBAL_LOCK
            .compare_exchange(
                0,
                1,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            let _ = nomad::task::task_yield();
        }
    }

    fn global_unlock() {
        GLOBAL_LOCK.store(0, core::sync::atomic::Ordering::Release);
    }


    // -- the pthread row (the threads round, D) -------------------------

    /// `pthread_attr_init(3)`: the defaults (64 KiB stacks, joinable).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_attr_init(attr: *mut crate::thread::PthreadAttr) -> i32 {
        if attr.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        // SAFETY: the caller's out-attribute.
        unsafe { *attr = crate::thread::PthreadAttr::default() };
        set_errno(0);
        0
    }

    /// `pthread_attr_destroy(3)` — the no-op word (the attribute is a
    /// plain struct, no resource rides it).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_attr_destroy(_attr: *mut crate::thread::PthreadAttr) -> i32 {
        set_errno(0);
        0
    }

    /// `pthread_attr_setstacksize(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_attr_setstacksize(
        attr: *mut crate::thread::PthreadAttr,
        size: usize,
    ) -> i32 {
        if attr.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        // SAFETY: the caller's attribute.
        let a = unsafe { &mut *attr };
        match answer(a.set_stacksize(size)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_attr_getstacksize(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_attr_getstacksize(attr: *const crate::thread::PthreadAttr) -> usize {
        if attr.is_null() {
            set_errno(Errno::InVal.code());
            return 0;
        }
        // SAFETY: the caller's attribute.
        unsafe { (*attr).stack_size() }
    }

    /// `pthread_attr_setdetachstate(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_attr_setdetachstate(
        attr: *mut crate::thread::PthreadAttr,
        state: i32,
    ) -> i32 {
        if attr.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        // SAFETY: the caller's attribute.
        let a = unsafe { &mut *attr };
        match answer(a.set_detach(state)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_create(3)`: the whole word — the attribute (NULL = the
    /// defaults), the routine, its argument, the out `pthread_t`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_create(
        attr: *const crate::thread::PthreadAttr,
        start: extern "C" fn(usize) -> usize,
        arg: usize,
        out: *mut u64,
    ) -> i32 {
        if out.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let a = if attr.is_null() {
            crate::thread::PthreadAttr::default()
        } else {
            // SAFETY: the caller's attribute.
            unsafe { *attr }
        };
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let mut t = 0u64;
        global_lock();
        let r = st.pthread_create(&mut t, &a, start, arg);
        global_unlock();
        match answer(r) {
            Ok(()) => {
                // SAFETY: the caller's out word.
                unsafe { *out = t };
                0
            }
            Err(_) => -1,
        }
    }

    /// Reserve the join and release the POSIX state before waiting. The
    /// target may need the same lock to publish its retval.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_join(t: u64, retval: *mut usize) -> i32 {
        // The lock order: the state, then the thread book.
        let handles = state().and_then(|mut st| {
            global_lock();
            let r = st.pthread_join_begin(t).map_err(Errno::code);
            global_unlock();
            r
        });
        let handles = match handles {
            Ok(handles) => handles,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };

        let waited = RealThread::wait_for_exit(handles);
        let out = state().and_then(|mut st| {
            global_lock();
            let r = st.pthread_join_finish(t, waited).map_err(Errno::code);
            global_unlock();
            r
        });
        match out {
            Ok(value) => {
                if !retval.is_null() {
                    // SAFETY: the caller's out word.
                    unsafe { *retval = value };
                }
                set_errno(0);
                0
            }
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `pthread_detach(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_detach(t: u64) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        global_lock();
        let r = st.pthread_detach(t);
        global_unlock();
        match answer(r) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_self(3)` — the plane's own word (the real reads the
    /// FS base; no lock: the word is the CURRENT thread's own).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_self() -> u64 {
        match state() {
            Ok(mut s) => s.planes_mut().thread().self_tls(),
            Err(_) => 0,
        }
    }

    /// `pthread_equal(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_equal(a: u64, b: u64) -> i32 {
        (a == b) as i32
    }

    /// `pthread_exit(3)` — the exit word (the trampoline's own ride):
    /// the state pass under the global lock, then the thread's own
    /// `TASK_EXIT` (never returns; the main thread's word — `self_tls
    /// == 0` — exits the PROCESS, POSIX's own answer for the main).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_exit(retval: usize) -> ! {
        // The lock order: the state, then the thread book. Both are
        // given back before the thread ends.
        let code = match state() {
            Ok(mut st) => {
                global_lock();
                let t = st.pthread_self();
                let code = if t == 0 {
                    retval as i32 as usize
                } else {
                    st.pthread_exit_state(t, retval);
                    0
                };
                global_unlock();
                code
            }
            Err(code) => code as usize,
        };
        nomad::task::task_exit(code)
    }

    /// `pthread_mutex_init(3)` (kind = `PTHREAD_MUTEX_NORMAL`/
    /// `ERRORCHECK` — the closed row).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_mutex_init(m: *mut crate::thread::Mutex, kind: i32) -> i32 {
        if m.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        // SAFETY: the caller's mutex.
        match answer(crate::thread::mutex_init(unsafe { &mut *m }, kind)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_mutex_destroy(3)` — the no-op word (the mutex is a
    /// plain word, no kernel object rides it).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_mutex_destroy(_m: *mut crate::thread::Mutex) -> i32 {
        set_errno(0);
        0
    }

    /// One call on the state; the error goes to `errno`.
    /// One call over the state: `f` gets the lock's owner, so a wait
    /// lets the lock go while it sleeps ([`crate::api::Held`]).
    fn call<T>(f: impl FnOnce(&mut St) -> Result<T, Errno>) -> Result<T, i32> {
        match state() {
            Ok(mut st) => answer(f(&mut st)),
            Err(code) => {
                set_errno(code);
                Err(-1)
            }
        }
    }

    /// `pthread_mutex_lock(3)` — the D+ discipline: the bucket's
    /// lookup under the book's global lock, then the whole state
    /// machine over the LOCK-FREE seam (the parked locker holds
    /// nothing — the waker's book words never starve).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_mutex_lock(m: *mut crate::thread::Mutex) -> i32 {
        if m.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        // SAFETY: the caller's mutex.
        let m = unsafe { &mut *m };
        let tid = crate::thread::thread_id_of(st.planes_mut().thread().self_tls());
        global_lock();
        let bucket = st.planes_mut().thread().futex_bucket(crate::thread::lock_addr(m));
        global_unlock();
        // The wait holds no state: the owner's unlock needs it.
        drop(st);
        let bucket = match bucket {
            Ok(b) => b,
            Err(e) => {
                set_errno(e.code());
                return -1;
            }
        };
        let r = crate::thread::mutex_lock(&RealFutex, tid, bucket, m);
        match answer(r) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_mutex_trylock(3)` — the plain CAS word (no bucket, no
    /// park — the tid is the raw FS read).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_mutex_trylock(m: *mut crate::thread::Mutex) -> i32 {
        if m.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let tid = crate::thread::thread_id_of(st.planes_mut().thread().self_tls());
        // SAFETY: the caller's mutex.
        let r = crate::thread::mutex_trylock(tid, unsafe { &mut *m });
        match answer(r) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_mutex_unlock(3)` — the D+ discipline: the bucket's
    /// lookup under the book's lock, the release over the lock-free
    /// seam (the waker's book words never starve).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_mutex_unlock(m: *mut crate::thread::Mutex) -> i32 {
        if m.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        // SAFETY: the caller's mutex.
        let m = unsafe { &mut *m };
        let tid = crate::thread::thread_id_of(st.planes_mut().thread().self_tls());
        global_lock();
        let bucket = st.planes_mut().thread().futex_bucket(crate::thread::lock_addr(m));
        global_unlock();
        // The wait holds no state: the owner's unlock needs it.
        drop(st);
        let bucket = match bucket {
            Ok(b) => b,
            Err(e) => {
                set_errno(e.code());
                return -1;
            }
        };
        let r = crate::thread::mutex_unlock(&RealFutex, tid, bucket, m);
        match answer(r) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_cond_init(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_cond_init(c: *mut crate::thread::Cond) -> i32 {
        if c.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        // SAFETY: the caller's cond.
        crate::thread::cond_init(unsafe { &mut *c });
        set_errno(0);
        0
    }

    /// `pthread_cond_destroy(3)` — the no-op word.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_cond_destroy(_c: *mut crate::thread::Cond) -> i32 {
        set_errno(0);
        0
    }

    /// `pthread_cond_wait(3)` — the D+ discipline: BOTH buckets
    /// resolved under the book's lock (the mutex's and the cond's —
    /// the pair's own pages), the unlock/park/relock over the
    /// lock-free seam (the parked waiter holds nothing).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_cond_wait(
        c: *mut crate::thread::Cond,
        m: *mut crate::thread::Mutex,
    ) -> i32 {
        cond_wait_c(c, m, None)
    }

    /// `pthread_cond_timedwait(3)`: `abstime` is a moment of
    /// `CLOCK_REALTIME`. The kernel counts in ticks, so the time left is
    /// taken once, here: a clock set during the wait does not move it.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_cond_timedwait(
        c: *mut crate::thread::Cond,
        m: *mut crate::thread::Mutex,
        abstime: *const crate::stat::Timespec,
    ) -> i32 {
        if abstime.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        // SAFETY: the caller's timespec word.
        let until = unsafe { *abstime };
        if !(0..1_000_000_000).contains(&until.tv_nsec) {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut now = crate::stat::Timespec { tv_sec: 0, tv_nsec: 0 };
        if posix_clock_gettime(crate::time::CLOCK_REALTIME, &mut now) != 0 {
            return -1;
        }
        let left = (until.tv_sec as i128 - now.tv_sec as i128) * 1_000_000_000
            + (until.tv_nsec as i128 - now.tv_nsec as i128);
        match RealSleeper::deadline_ticks(left.clamp(0, u64::MAX as i128) as u64) {
            Ok(deadline) => cond_wait_c(c, m, Some(deadline)),
            Err(e) => {
                set_errno(e.code());
                -1
            }
        }
    }

    fn cond_wait_c(
        c: *mut crate::thread::Cond,
        m: *mut crate::thread::Mutex,
        deadline: Option<usize>,
    ) -> i32 {
        if c.is_null() || m.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        // SAFETY: the caller's own pair.
        let (c, m) = unsafe { (&*c, &mut *m) };
        let tid = crate::thread::thread_id_of(st.planes_mut().thread().self_tls());
        let maddr = crate::thread::lock_addr(m);
        let caddr = (&c.seq as *const core::sync::atomic::AtomicU32) as usize;
        global_lock();
        let mb = st.planes_mut().thread().futex_bucket(maddr);
        let cb = st.planes_mut().thread().futex_bucket(caddr);
        global_unlock();
        // The wait holds no state: the thread that signals needs it.
        drop(st);
        let (mb, cb) = match (mb, cb) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                set_errno(e.code());
                return -1;
            }
        };
        let r = match deadline {
            None => crate::thread::cond_wait(&RealFutex, tid, mb, cb, c, m),
            Some(deadline) => crate::thread::cond_wait_until(&RealFutex, tid, mb, cb, c, m, deadline),
        };
        match answer(r) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_cond_signal(3)` — the bucket under the book's lock,
    /// the wake over the lock-free seam.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_cond_signal(c: *mut crate::thread::Cond) -> i32 {
        if c.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        // SAFETY: the caller's cond.
        let c = unsafe { &*c };
        let addr = (&c.seq as *const core::sync::atomic::AtomicU32) as usize;
        global_lock();
        let bucket = st.planes_mut().thread().futex_bucket(addr);
        global_unlock();
        // The futex call needs no state (and `once` runs program code).
        drop(st);
        let bucket = match bucket {
            Ok(b) => b,
            Err(e) => {
                set_errno(e.code());
                return -1;
            }
        };
        let r = crate::thread::cond_signal(&RealFutex, bucket, c);
        match answer(r) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_cond_broadcast(3)` — the bucket under the book's
    /// lock, the wake over the lock-free seam.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_cond_broadcast(c: *mut crate::thread::Cond) -> i32 {
        if c.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        // SAFETY: the caller's cond.
        let c = unsafe { &*c };
        let addr = (&c.seq as *const core::sync::atomic::AtomicU32) as usize;
        global_lock();
        let bucket = st.planes_mut().thread().futex_bucket(addr);
        global_unlock();
        // The futex call needs no state (and `once` runs program code).
        drop(st);
        let bucket = match bucket {
            Ok(b) => b,
            Err(e) => {
                set_errno(e.code());
                return -1;
            }
        };
        let r = crate::thread::cond_broadcast(&RealFutex, bucket, c);
        match answer(r) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_once(3)` — the bucket under the book's lock, the
    /// state machine over the lock-free seam (the parked waiter holds
    /// nothing — the runner's book words run free).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_once(
        o: *mut crate::thread::Once,
        init: extern "C" fn(),
    ) -> i32 {
        if o.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        // SAFETY: the caller's once word.
        let o = unsafe { &mut *o };
        let addr = (&o.state as *const core::sync::atomic::AtomicU32) as usize;
        global_lock();
        let bucket = st.planes_mut().thread().futex_bucket(addr);
        global_unlock();
        // The futex call needs no state (and `once` runs program code).
        drop(st);
        let bucket = match bucket {
            Ok(b) => b,
            Err(e) => {
                set_errno(e.code());
                return -1;
            }
        };
        let r = crate::thread::once(&RealFutex, bucket, o, init);
        match answer(r) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_key_create(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_key_create(
        key: *mut usize,
        dtor: Option<extern "C" fn(*mut core::ffi::c_void)>,
    ) -> i32 {
        if key.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        global_lock();
        let r = st.pthread_key_create(dtor);
        global_unlock();
        match answer(r) {
            Ok(k) => {
                // SAFETY: the caller's out key.
                unsafe { *key = k };
                0
            }
            Err(_) => -1,
        }
    }

    /// `pthread_key_delete(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_key_delete(key: usize) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        global_lock();
        let r = st.pthread_key_delete(key);
        global_unlock();
        match answer(r) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_setspecific(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_setspecific(key: usize, value: usize) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        global_lock();
        let r = st.pthread_setspecific(key, value);
        global_unlock();
        match answer(r) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `pthread_getspecific(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pthread_getspecific(key: usize) -> usize {
        let mut st = match state() {
            Ok(s) => s,
            Err(_) => return 0,
        };
        global_lock();
        let v = st.pthread_getspecific(key);
        global_unlock();
        v
    }

    // -- the birth blob's adoption (W2's consumer half) ------------------

    /// The birth blob's adoption: reads the boot tranche at
    /// `tranche_va` (the loader's `arg0`), finds the `ROLE_ARGV`
    /// window (the process round's conveyor — one page at the
    /// loader's `ARGV_VA`, the byte length in the entry's badge), and
    /// adopts the command line, environment, and open descriptors.
    /// The composition root
    /// calls it right after `posix_init_full`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_birth_blob(tranche_va: u64) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        // SAFETY: the tranche page the loader mapped at `arg0` before
        // TASK_START — the process's own boot protocol.
        let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
        let Some(tranche) = nomad::tranche::Tranche::parse(page) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        #[cfg(target_os = "none")]
        if let Some(entry) = tranche.first(termabi::TERM_ROLE_TERMINAL) {
            let Some(aspace) = tranche.first(nomad::tranche::ROLE_SELF_AS) else {
                set_errno(Errno::InVal.code());
                return -1;
            };
            let pid = st.planes().task.pid;
            st.planes_mut().task.terminal = Some(CapHandle(entry.handle as usize));
            match crate::terminal::Terminal::open(
                CapHandle(entry.handle as usize), CapHandle(aspace.handle as usize), pid,
            ) {
                Ok(terminal) => st.attach_terminal(alloc::boxed::Box::new(terminal)),
                // It is on its way out. A program without a screen still has
                // its arguments and files.
                Err(_) => nomad::log::log(b"posix: no terminal"),
            }
        }
        let Some(entry) = tranche.first(nomad::tranche::ROLE_ARGV) else {
            // No conveyor: the plain birth (the v11 world) — a plain
            // success, never a failure of what never rode.
            st.declare_runtime();
            set_errno(0);
            return 0;
        };
        let len = (entry.badge as usize).min(nomad::birth::MAX_BLOB);
        // SAFETY: the blob's window — the mapped pages the manager
        // baked (the entry's aux word).
        let blob = unsafe { core::slice::from_raw_parts(entry.aux as *const u8, len) };
        match answer(st.adopt_birth_blob(blob)) {
            // The signal state is ours now: the manager stops carrying
            // out default actions and leaves the door to us.
            Ok(()) => {
                st.declare_runtime();
                0
            }
            Err(_) => -1,
        }
    }

    // -- the pipe/socket plane ----------------------------------------

    /// `pipe(2)`: `fds[0]` the read end, `fds[1]` the write end.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pipe(fds: *mut i32) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        if fds.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        match answer(st.pipe()) {
            Ok((r, w)) => {
                // SAFETY: the caller's two-int array.
                unsafe {
                    *fds = r;
                    *fds.add(1) = w;
                }
                0
            }
            Err(_) => -1,
        }
    }

    /// `memfd_create(2)` (PM v14).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_memfd_create(flags: u32) -> i32 {
        call(|st| st.memfd_create(flags)).unwrap_or(-1)
    }

    /// `posix_openpt(3)`: a PTY's master.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pty_open(flags: i32) -> i32 {
        call(|st| st.posix_openpt(flags)).unwrap_or(-1)
    }

    /// `grantpt(3)` (`op` 0) and `unlockpt(3)` (`op` 1).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pty_ctl(fd: i32, op: i32) -> i32 {
        call(|st| if op == 0 { st.grantpt(fd) } else { st.unlockpt(fd) }).map_or(-1, |()| 0)
    }

    /// `ptsname_r(3)` into `buf` (NUL-terminated); `ERANGE` if it does
    /// not fit.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pty_name(fd: i32, buf: *mut u8, len: usize) -> i32 {
        if buf.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        match call(|st| st.ptsname(fd)) {
            Ok(name) if name.len() < len => {
                // SAFETY: the caller's buffer of `len` bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(name.as_ptr(), buf, name.len());
                    *buf.add(name.len()) = 0;
                }
                0
            }
            Ok(_) => {
                set_errno(Errno::Range.code());
                -1
            }
            Err(_) => -1,
        }
    }

    /// `socketpair(2)`: `AF_UNIX`, `SOCK_STREAM` (over two pipe rings).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_socketpair(domain: i32, ty: i32, proto: i32, fds: *mut i32) -> i32 {
        if fds.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        match call(|st| st.socketpair(domain, ty, proto)) {
            Ok((a, b)) => {
                // SAFETY: the caller's two-int array.
                unsafe {
                    *fds = a;
                    *fds.add(1) = b;
                }
                0
            }
            Err(_) => -1,
        }
    }

    /// `MSG_PEEK` (musl 2).
    const MSG_PEEK: i32 = 2;
    /// `MSG_DONTWAIT` (musl 0x40): this call only, as if `O_NONBLOCK`.
    const MSG_DONTWAIT: i32 = 0x40;
    /// `MSG_WAITALL` (musl 0x100): a blocking `recv` fills the buffer
    /// (or stops at EOF, an error, a signal).
    const MSG_WAITALL: i32 = 0x100;
    /// `MSG_NOSIGNAL` (musl 0x4000): libposix raises no `SIGPIPE` anyway.
    const MSG_NOSIGNAL: i32 = 0x4000;

    /// `send(2)` on a stream: `write` with the flags above; others
    /// (and `MSG_PEEK`) refuse `EOPNOTSUPP`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_send(fd: i32, buf: *const u8, count: usize, flags: i32) -> isize {
        if flags & !(MSG_DONTWAIT | MSG_NOSIGNAL) != 0 {
            set_errno(Errno::OpNotSup.code());
            return -1;
        }
        if buf.is_null() && count > 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let data = if count == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(buf, count) } };
        let done = if flags & MSG_DONTWAIT != 0 {
            call(|st| st.write(fd, data))
        } else {
            call(|st| crate::api::blocking::block_on(st, fd, |p| p.write(fd, data)))
        };
        done.map_or(-1, |n| n as isize)
    }

    /// `recv(2)` on a stream: `read` with `MSG_DONTWAIT`/`MSG_WAITALL`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_recv(fd: i32, buf: *mut u8, count: usize, flags: i32) -> isize {
        if flags & MSG_PEEK != 0 || flags & !(MSG_DONTWAIT | MSG_WAITALL | MSG_NOSIGNAL) != 0 {
            set_errno(Errno::OpNotSup.code());
            return -1;
        }
        if buf.is_null() && count > 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let out = if count == 0 { &mut [][..] } else { unsafe { core::slice::from_raw_parts_mut(buf, count) } };
        if flags & MSG_DONTWAIT != 0 {
            return call(|st| st.read(fd, out)).map_or(-1, |n| n as isize);
        }
        let mut got = 0;
        loop {
            let rest = &mut out[got..];
            match call(|st| crate::api::blocking::block_on(st, fd, |p| p.read(fd, rest))) {
                Ok(0) => return got as isize,
                Ok(n) => {
                    got += n;
                    if flags & MSG_WAITALL == 0 || got == out.len() {
                        return got as isize;
                    }
                }
                // A partial fill stands; the error waits for the next call.
                Err(_) if got > 0 => return got as isize,
                Err(_) => return -1,
            }
        }
    }

    /// `socket(2)`: AF_INET datagram slots only (the vocabulary
    /// gate's own refusals ride the errno row).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_socket(domain: i32, ty: i32, proto: i32) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.socket(domain, ty, proto)) {
                Ok(fd) => fd,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `connect(2)` — the B round's blocking word: a stream lane's
    /// handshake is asynchronous (the stack's own polls drive it), so
    /// the C row parks between the probes until the lane establishes
    /// (or dies — `ECONNREFUSED`). A datagram lane's dial answers at
    /// once — B.2 (2026-12-12): the kind is checked client-side, the
    /// stream probe never rides a UDP slot (the old mix-wall round
    /// trip is gone).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_connect(
        fd: i32,
        addr: *const crate::netsock::SockaddrIn,
        _len: usize,
    ) -> i32 {
        // SAFETY: the caller's address row, or NULL.
        let addr = unsafe { addr.as_ref() };
        call(|st| crate::api::blocking::connect_wait(st, fd, addr.ok_or(Errno::InVal)?)).map_or(-1, |()| 0)
    }

    /// `listen(2)` — the stream door's word (the port the bind stored;
    /// the backlog is inert this v1 — the door's own budget is the
    /// server's fixed one).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_listen(fd: i32, _backlog: i32) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.listen(fd)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `accept(2)` — the B round's blocking word: the single-shot
    /// probe (`EAGAIN` when nothing landed) parks between the retries
    /// until a connection lands; the accepted fd and the peer's
    /// address ride home.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_accept(
        fd: i32,
        addr: *mut crate::netsock::SockaddrIn,
        _alen: usize,
    ) -> i32 {
        // SAFETY: the caller's address row, or NULL.
        let mut addr = unsafe { addr.as_mut() };
        call(|st| crate::api::blocking::block_on(st, fd, |p| p.accept(fd, addr.as_deref_mut()))).unwrap_or(-1)
    }

    /// Resolves a host name to an IPv4 address (network byte order in
    /// `out`): the network service's resolver, at most 15 s. The names
    /// layer's `gethostbyname`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_resolve4(name: *const u8, out: *mut [u8; 4]) -> i32 {
        let (Some(name), false) = (cstr(name), out.is_null()) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        call(|st| crate::api::blocking::resolve4(st, name)).map_or(-1, |addr| {
            // SAFETY: the caller's four bytes, checked.
            unsafe { *out = addr };
            0
        })
    }

    /// The numeric IPv4 parse (`a.b.c.d`, decimal octets — the
    /// getaddrinfo node's local half).
    fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
        let mut out = [0u8; 4];
        let mut parts = s.split('.');
        for o in out.iter_mut() {
            let p = parts.next()?;
            if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *o = p.parse::<u8>().ok()?;
        }
        if parts.next().is_some() {
            return None;
        }
        Some(out)
    }

    /// `getaddrinfo(3)` (B.2, 2026-12-12): an A lookup over the
    /// network service's resolver (`NS_OP_DNS_*`), numeric nodes parse
    /// locally. A zero socktype answers BOTH stream and dgram entries
    /// (musl's own row); the service word is numeric only (no services
    /// table). Returns the EAI_* word directly (0 = success, the chain
    /// rides `res`); `EAI_SYSTEM` sets errno alongside. The chain is
    /// freed by [`posix_freeaddrinfo`].
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getaddrinfo(
        node: *const u8,
        service: *const u8,
        hints: *const crate::netsock::AddrInfo,
        res: *mut *mut crate::netsock::AddrInfo,
    ) -> i32 {
        use crate::netsock::{
            AddrInfo, SockaddrIn, AF_INET, AF_UNSPEC, AI_CANONNAME, AI_NUMERICHOST, AI_PASSIVE,
            EAI_AGAIN, EAI_BADFLAGS, EAI_FAMILY, EAI_MEMORY, EAI_NONAME, EAI_SERVICE,
            EAI_SOCKTYPE, EAI_SYSTEM, SOCK_DGRAM, SOCK_STREAM,
        };
        use alloc::alloc::{alloc, dealloc, Layout};
        if res.is_null() {
            return EAI_BADFLAGS;
        }
        // SAFETY: the caller's out pointer.
        unsafe { *res = core::ptr::null_mut() };
        // SAFETY: the caller's hints (optional).
        let h = unsafe { hints.as_ref() };
        let flags = h.map_or(0, |h| h.ai_flags);
        let family = h.map_or(AF_UNSPEC, |h| h.ai_family);
        let socktype = h.map_or(0, |h| h.ai_socktype);
        if family != AF_UNSPEC && family != AF_INET {
            return EAI_FAMILY;
        }
        if socktype != 0 && socktype != SOCK_STREAM && socktype != SOCK_DGRAM {
            return EAI_SOCKTYPE;
        }
        // The service word: numeric only (no services table).
        let port: u16 = match cstr(service) {
            None => 0,
            Some(s) if s.is_empty() => 0,
            Some(s) => match s.parse::<u16>() {
                Ok(p) => p,
                Err(_) => return EAI_SERVICE,
            },
        };
        // The node word: numeric first, the resolver second.
        let node_str = cstr(node);
        let addr: [u8; 4] = match node_str {
            None => {
                if flags & AI_PASSIVE != 0 {
                    [0, 0, 0, 0]
                } else {
                    return EAI_NONAME;
                }
            }
            Some(n) => {
                if let Some(a) = parse_ipv4(n) {
                    a
                } else if flags & AI_NUMERICHOST != 0 {
                    return EAI_NONAME;
                } else {
                    let mut st = match state() {
                        Ok(s) => s,
                        Err(code) => {
                            set_errno(code);
                            return EAI_SYSTEM;
                        }
                    };
                    match crate::api::blocking::resolve4(&mut st, n) {
                        Ok(addr) => addr,
                        Err(Errno::Again) => return EAI_AGAIN,
                        Err(Errno::NoEnt) => return EAI_NONAME,
                        Err(e) => {
                            set_errno(e.code());
                            return EAI_SYSTEM;
                        }
                    }
                }
            }
        };
        // The chain: one entry per allowed socktype.
        let types = [SOCK_STREAM, SOCK_DGRAM];
        let count = if socktype != 0 { 1 } else { 2 };
        let mut head: *mut AddrInfo = core::ptr::null_mut();
        let mut prev: *mut AddrInfo = core::ptr::null_mut();
        for i in 0..count {
            let ty = if socktype != 0 { socktype } else { types[i] };
            // SAFETY: plain Layout allocations, checked for null.
            let ai = unsafe { alloc(Layout::new::<AddrInfo>()) } as *mut AddrInfo;
            let sa = unsafe { alloc(Layout::new::<SockaddrIn>()) } as *mut SockaddrIn;
            if ai.is_null() || sa.is_null() {
                if !ai.is_null() {
                    unsafe { dealloc(ai as *mut u8, Layout::new::<AddrInfo>()) };
                }
                if !sa.is_null() {
                    unsafe { dealloc(sa as *mut u8, Layout::new::<SockaddrIn>()) };
                }
                posix_freeaddrinfo(head);
                return EAI_MEMORY;
            }
            // SAFETY: both blocks are fresh, sized for their types.
            unsafe {
                *sa = SockaddrIn::new(addr, port);
                (*ai).ai_flags = flags & (AI_PASSIVE | AI_CANONNAME);
                (*ai).ai_family = AF_INET;
                (*ai).ai_socktype = ty;
                (*ai).ai_protocol = if ty == SOCK_STREAM { 6 } else { 17 };
                (*ai).ai_addrlen = core::mem::size_of::<SockaddrIn>() as u32;
                (*ai).ai_addr = sa;
                (*ai).ai_canonname = core::ptr::null_mut();
                (*ai).ai_next = core::ptr::null_mut();
            }
            if i == 0 && flags & AI_CANONNAME != 0 {
                if let Some(n) = node_str {
                    let layout = match Layout::array::<u8>(n.len() + 1) {
                        Ok(l) => l,
                        Err(_) => {
                            unsafe {
                                dealloc(sa as *mut u8, Layout::new::<SockaddrIn>());
                                dealloc(ai as *mut u8, Layout::new::<AddrInfo>());
                            }
                            posix_freeaddrinfo(head);
                            return EAI_MEMORY;
                        }
                    };
                    // SAFETY: the layout covers the name + NUL.
                    let p = unsafe { alloc(layout) };
                    if p.is_null() {
                        unsafe {
                            dealloc(sa as *mut u8, Layout::new::<SockaddrIn>());
                            dealloc(ai as *mut u8, Layout::new::<AddrInfo>());
                        }
                        posix_freeaddrinfo(head);
                        return EAI_MEMORY;
                    }
                    unsafe {
                        core::ptr::copy_nonoverlapping(n.as_ptr(), p, n.len());
                        *p.add(n.len()) = 0;
                        (*ai).ai_canonname = p;
                    }
                }
            }
            if prev.is_null() {
                head = ai;
            } else {
                // SAFETY: prev is a live entry of this chain.
                unsafe { (*prev).ai_next = ai };
            }
            prev = ai;
        }
        // SAFETY: the caller's out pointer.
        unsafe { *res = head };
        set_errno(0);
        0
    }

    /// `freeaddrinfo(3)` (B.2): walk and free the chain
    /// [`posix_getaddrinfo`] allocated (the sockaddr and canonname
    /// blocks ride each entry).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_freeaddrinfo(mut ai: *mut crate::netsock::AddrInfo) {
        use alloc::alloc::{dealloc, Layout};
        while !ai.is_null() {
            // SAFETY: the chain posix_getaddrinfo allocated; the next
            // pointer is read before the entry dies.
            let next = unsafe { (*ai).ai_next };
            unsafe {
                if !(*ai).ai_addr.is_null() {
                    dealloc(
                        (*ai).ai_addr as *mut u8,
                        Layout::new::<crate::netsock::SockaddrIn>(),
                    );
                }
                if !(*ai).ai_canonname.is_null() {
                    // SAFETY: the canonname block is NUL-terminated
                    // (posix_getaddrinfo wrote it).
                    let mut len = 0usize;
                    while *(*ai).ai_canonname.add(len) != 0 {
                        len += 1;
                    }
                    if let Ok(l) = Layout::array::<u8>(len + 1) {
                        dealloc((*ai).ai_canonname, l);
                    }
                }
                dealloc(ai as *mut u8, Layout::new::<crate::netsock::AddrInfo>());
            }
            ai = next;
        }
    }

    /// `bind(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_bind(
        fd: i32,
        addr: *const crate::netsock::SockaddrIn,
        _len: usize,
    ) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let Some(a) = (unsafe { addr.as_ref() }) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        match answer(st.bind(fd, a)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `sendto(2)` (`addr == NULL` rides the dialed lane — `send`'s
    /// own word). B.2 (2026-12-12): the full TX buffer's `EAGAIN`
    /// parks between the retries (the recvfrom row's own discipline);
    /// `O_NONBLOCK` answers the dry word at once.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_sendto(
        fd: i32,
        buf: *const u8,
        len: usize,
        _flags: i32,
        addr: *const crate::netsock::SockaddrIn,
        _alen: usize,
    ) -> isize {
        if buf.is_null() && len > 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let data = if len == 0 {
            &[]
        } else {
            // SAFETY: non-null C buffer of `len` bytes.
            unsafe { core::slice::from_raw_parts(buf, len) }
        };
        // SAFETY: the caller's address row, or NULL.
        let a = unsafe { addr.as_ref() };
        call(|st| crate::api::blocking::block_on(st, fd, |p| p.send_to(fd, data, a))).map_or(-1, |n| n as isize)
    }

    /// `shutdown(2)` (B.2): the local half-close — SHUT_RD reads EOF,
    /// SHUT_WR sends EPIPE (the wire has no FIN word yet).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_shutdown(fd: i32, how: i32) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.shutdown(fd, how)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `getsockopt(2)` (B.2): `SOL_SOCKET/SO_ERROR` takes and clears
    /// the pending socket error; the rest of the option row refuses
    /// `EOPNOTSUPP` (the stack has no options to read).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getsockopt(
        fd: i32,
        level: i32,
        name: i32,
        value: *mut u8,
        len: *mut u32,
    ) -> i32 {
        const SOL_SOCKET: i32 = 1;
        const SO_ERROR: i32 = 4;
        if level != SOL_SOCKET || name != SO_ERROR || value.is_null() || len.is_null() {
            set_errno(Errno::OpNotSup.code());
            return -1;
        }
        // SAFETY: the caller's socklen_t word.
        let cap = unsafe { *len } as usize;
        if cap < core::mem::size_of::<i32>() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match st.sock_error(fd) {
            Ok(e) => {
                // SAFETY: the caller's int-sized buffer (checked).
                unsafe { *(value as *mut i32) = e };
                // SAFETY: the caller's socklen_t word.
                unsafe { *len = core::mem::size_of::<i32>() as u32 };
                set_errno(0);
                0
            }
            Err(e) => {
                set_errno(e.code());
                -1
            }
        }
    }

    /// `recvfrom(2)` (`addr == NULL` is `recv`'s own word — the
    /// origin still comes home, the caller just ignores it) — the B
    /// round's blocking word: the dry lane's `EAGAIN` parks between
    /// the retries (a real kernel park — the park slice), every
    /// retry a poll point; `O_NONBLOCK` answers the dry word at once.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_recvfrom(
        fd: i32,
        buf: *mut u8,
        len: usize,
        _flags: i32,
        addr: *mut crate::netsock::SockaddrIn,
        _alen: usize,
    ) -> isize {
        if buf.is_null() && len > 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let out = if len == 0 {
            &mut []
        } else {
            // SAFETY: non-null C buffer of `len` bytes.
            unsafe { core::slice::from_raw_parts_mut(buf, len) }
        };
        // SAFETY: the caller's address row, or NULL.
        let mut a = unsafe { addr.as_mut() };
        call(|st| crate::api::blocking::block_on(st, fd, |p| p.recv_from(fd, out, a.as_deref_mut()))).map_or(-1, |n| n as isize)
    }

    // -- the fcntl/poll/time planes -------------------------------------

    /// `fcntl(2)`'s record-lock commands (`F_GETLK`, `F_SETLK`,
    /// `F_SETLKW`): the `struct flock` the C surface passes.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fcntl_lock(fd: i32, cmd: i32, fl: *mut crate::api::Flock) -> i32 {
        // SAFETY: the caller's struct flock, or NULL.
        let Some(fl) = (unsafe { fl.as_mut() }) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        let r = if cmd == crate::api::F_SETLKW {
            call(|st| crate::api::blocking::setlkw(st, fd, fl))
        } else {
            call(|st| st.fcntl_lock(fd, cmd, fl))
        };
        r.map_or(-1, |_| 0)
    }

    /// `fcntl(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fcntl(fd: i32, cmd: i32, arg: i32) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.fcntl(fd, cmd, arg)) {
                Ok(v) => v,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `isatty(3)`: 1 = the tty word, 0 + `ENOTTY` the refusal.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_isatty(fd: i32) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.isatty(fd)) {
                Ok(()) => 1,
                Err(_) => 0,
            },
            Err(code) => {
                set_errno(code);
                0
            }
        }
    }

    /// `poll(2)` — the B round's blocking word: the readiness
    /// snapshot first; a none-ready word parks between the re-probes
    /// (the park slice — a real kernel park), each retry a poll
    /// point, until something readies, the timeout spends, or a
    /// handler interrupts (`EINTR`). A negative timeout is the
    /// forever word; zero answers the snapshot at once.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_poll(
        fds: *mut PollFd,
        nfds: usize,
        timeout: i32,
    ) -> i32 {
        if fds.is_null() && nfds > 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let rows = if nfds == 0 {
            &mut []
        } else {
            // SAFETY: the caller's pollfd array, `nfds` rows of it.
            unsafe { core::slice::from_raw_parts_mut(fds, nfds) }
        };
        call(|st| crate::api::blocking::poll_wait(st, rows, timeout)).map_or(-1, |n| n as i32)
    }

    /// `ppoll(2)`, its time in ms: [`posix_poll`] with the signals in `set`
    /// blocked instead of the caller's.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_ppoll(fds: *mut PollFd, nfds: usize, timeout: i32, set: *const u32) -> i32 {
        if set.is_null() {
            return posix_poll(fds, nfds, timeout);
        }
        if fds.is_null() && nfds > 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let rows = if nfds == 0 {
            &mut []
        } else {
            // SAFETY: the caller's pollfd array, `nfds` rows of it.
            unsafe { core::slice::from_raw_parts_mut(fds, nfds) }
        };
        // SAFETY: the caller's set word.
        let mask = crate::signal::Sigset::from_bits(unsafe { core::ptr::read(set) });
        call(|st| {
            crate::api::blocking::under_mask(st, mask, |st| crate::api::blocking::poll_wait(st, rows, timeout))
        })
        .map_or(-1, |n| n as i32)
    }

    /// `clock_gettime(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_clock_gettime(
        clock_id: i32,
        ts: *mut crate::stat::Timespec,
    ) -> i32 {
        match state() {
            Ok(mut st) => {
                if ts.is_null() {
                    set_errno(Errno::InVal.code());
                    return -1;
                }
                // SAFETY: the caller's timespec word.
                let out = unsafe { &mut *ts };
                match answer(st.clock_gettime(clock_id, out)) {
                    Ok(()) => 0,
                    Err(_) => -1,
                }
            }
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `clock_getres(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_clock_getres(
        clock_id: i32,
        ts: *mut crate::stat::Timespec,
    ) -> i32 {
        if ts.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        // SAFETY: the caller's timespec word.
        let out = unsafe { &mut *ts };
        match crate::time::clock_getres(clock_id, out) {
            Ok(()) => {
                set_errno(0);
                0
            }
            Err(e) => {
                set_errno(e.code());
                -1
            }
        }
    }

    /// `nanosleep(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_nanosleep(
        req: *const crate::stat::Timespec,
        rem: *mut crate::stat::Timespec,
    ) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let Some(r) = (unsafe { req.as_ref() }) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        let m = unsafe { rem.as_mut() };
        match answer(crate::api::blocking::nanosleep(&mut st, r, m)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    // -- the process/environ planes -------------------------------------

    /// `getpid(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getpid() -> i64 {
        match state() {
            Ok(mut st) => st.getpid() as i64,
            Err(_) => -1,
        }
    }

    /// `setpgid(2)` (process model C).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_setpgid(pid: i64, pgid: i64) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.setpgid(pid, pgid)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `setsid(2)`: the new session's id.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_setsid() -> i64 {
        match state() {
            Ok(mut st) => match answer(st.setsid()) {
                Ok(sid) => sid as i64,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `getpgid(2)`, and with `session` set `getsid(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getpgid(pid: i64, session: i32) -> i64 {
        match state() {
            Ok(mut st) => match answer(st.getpgid(pid, session != 0)) {
                Ok(g) => g as i64,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `waitpid(2)` (`WNOHANG` is the flags' bit 1; a `NULL` status
    /// is a plain success; the status comes home in the `W*`-encoded
    /// shape — `WEXITSTATUS` decodes it). `-1` + `ENOSYS` until the
    /// park-point round (the task plane's own doc).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_waitpid(pid: i64, status: *mut i32, flags: i32) -> i64 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let nohang = flags & crate::task::WNOHANG != 0;
        // -1 — any child; 0 — the caller's group; -pgid — that group.
        let mut pid = match pid {
            -1 => 0,
            0 => crate::task::WAIT_GROUP,
            p if p < 0 => crate::task::WAIT_GROUP | p.unsigned_abs(),
            p => p as u64,
        };
        // WUNTRACED (WSTOPPED's value) and WCONTINUED.
        if flags & crate::task::WSTOPPED != 0 {
            pid |= crate::task::WAIT_STOPPED;
        }
        if flags & crate::task::WCONTINUED != 0 {
            pid |= crate::task::WAIT_CONTINUED;
        }
        match answer(crate::api::blocking::waitpid(&mut st, pid, nohang)) {
            Ok(Some(w)) => {
                if let Some(out) = unsafe { status.as_mut() } {
                    *out = w.status;
                }
                w.pid as i64
            }
            Ok(None) => 0, // WNOHANG's own word: no zombie yet
            Err(_) => -1,
        }
    }

    /// `waitid(2)`: `P_ALL`/`P_PID` (process groups come with step C of
    /// the process model); `WEXITED` must be asked, `WNOHANG` and
    /// `WNOWAIT` are honoured. Stopped and continued children come with
    /// job control. `info` gets `SIGCHLD`, `CLD_EXITED`/`CLD_KILLED`,
    /// the pid and the status; with `WNOHANG` and nothing ended its
    /// `si_pid` is 0.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_waitid(idtype: i32, id: i64, info: *mut u8, options: i32) -> i32 {
        use crate::task::{P_ALL, P_PGID, P_PID, WAIT_GROUP, WCONTINUED, WEXITED, WNOHANG, WNOWAIT, WSTOPPED};
        let known = WNOHANG | WSTOPPED | WEXITED | WCONTINUED | WNOWAIT;
        if options & !known != 0 || options & (WEXITED | WSTOPPED | WCONTINUED) == 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut pid = match idtype {
            P_ALL => 0,
            P_PID if id > 0 => id as u64,
            // Process model C: 0 — the caller's own group.
            P_PGID if id >= 0 => WAIT_GROUP | id as u64,
            _ => {
                set_errno(Errno::InVal.code());
                return -1;
            }
        };
        // Process model Г: stops and continues when asked; without
        // WEXITED ended children are left alone.
        if options & WSTOPPED != 0 {
            pid |= crate::task::WAIT_STOPPED;
        }
        if options & WCONTINUED != 0 {
            pid |= crate::task::WAIT_CONTINUED;
        }
        if options & WEXITED == 0 {
            pid |= crate::task::WAIT_NO_EXITED;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let got = crate::api::blocking::wait_child(&mut st, pid, options & WNOHANG != 0, options & WNOWAIT != 0);
        drop(st);
        let w = match answer(got) {
            Ok(w) => w,
            Err(_) => return -1,
        };
        if let Some(info) = unsafe { (info as *mut [u8; 128]).as_mut() } {
            *info = [0; 128];
            if let Some(w) = w {
                let (code, status) = crate::task::child_info(w.status);
                let put = |b: &mut [u8; 128], at: usize, v: i32| b[at..at + 4].copy_from_slice(&v.to_ne_bytes());
                put(info, 0, crate::signal::SIGCHLD);
                put(info, 8, code);
                put(info, 16, w.pid as i32);
                put(info, 24, status);
            }
        }
        set_errno(0);
        0
    }

    /// The event loop's `waitpid` (2026-12-08): like `WNOHANG`, but a
    /// live child also arms a wake on [`nomad_wait_handle`] — the loop
    /// sleeps on that handle (its channels bound to it too) instead of
    /// polling. The pid, `0` while the child lives, `-1` + errno.
    #[unsafe(no_mangle)]
    pub extern "C" fn nomad_waitpid_arm(pid: i64, status: *mut i32) -> i64 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match answer(st.waitpid_armed(pid as u64)) {
            Ok(Some(w)) => {
                if let Some(out) = unsafe { status.as_mut() } {
                    *out = w.status;
                }
                w.pid as i64
            }
            Ok(None) => 0,
            Err(_) => -1,
        }
    }

    /// The process's wake handle (an owned sleep handle): armed waits
    /// ring it with the dead pid as the badge. `-1` when none.
    #[unsafe(no_mangle)]
    pub extern "C" fn nomad_wait_handle() -> i64 {
        match state() {
            Ok(mut st) => st.wait_handle().map_or(-1, |h| h as i64),
            Err(_) => -1,
        }
    }

    /// `kill(2)` — the signal round's own split (the api module's
    /// doc: self-signals through the broker, `SIGKILL` to a child
    /// through the kernel's `TASK_KILL`, the rest the honest
    /// refusals).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_kill(pid: i64, sig: i32) -> i32 {
        // To itself: only the signals' lock, and the signal is delivered
        // before kill returns (POSIX). SIGKILL ends the process now.
        let own = OWN_PID.load(core::sync::atomic::Ordering::Acquire) as i64;
        if let (Some(s), true) = (signals(), pid == own && own > 0) {
            if !(0..=crate::signal::SIG_WALL).contains(&sig) {
                set_errno(Errno::InVal.code());
                return -1;
            }
            if sig == crate::signal::SIGKILL {
                nomad::task::task_exit(crate::task::signal_exit_word(sig) as usize);
            }
            if let Err(e) = s.with(|b| b.enqueue(sig)) {
                set_errno(e.code());
                return -1;
            }
            deliver_signals(s);
            set_errno(0);
            return 0;
        }
        match state() {
            Ok(mut st) => match answer(st.kill(pid, sig)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `getenv(3)`: the value into the one-thread scratch buffer (the
    /// C contract's own word — the pointer lives until the next
    /// `getenv`), `NULL` when absent.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getenv(name: *const u8) -> *const u8 {
        let mut st = match state() {
            Ok(s) => s,
            Err(_) => return core::ptr::null(),
        };
        let Some(n) = cstr(name) else {
            return core::ptr::null();
        };
        let Some(v) = st.environ().get(n) else {
            return core::ptr::null();
        };
        // SAFETY: the one-thread getenv buffer (the no-threads
        // world's own lock — the same discipline the singleton
        // rides).
        static ENVBUF: Exclusive<[u8; 4096]> =
            Exclusive(core::cell::UnsafeCell::new(Some([0; 4096])));
        // SAFETY: same one-thread word; the slot is born `Some` and
        // never cleared.
        let buf = match unsafe { (&mut *ENVBUF.0.get()).as_mut() } {
            Some(b) => b,
            None => return core::ptr::null(),
        };
        let n = v.len().min(4095);
        buf[..n].copy_from_slice(&v.as_bytes()[..n]);
        buf[n] = 0;
        buf.as_ptr()
    }

    /// `setenv(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_setenv(name: *const u8, value: *const u8, overwrite: i32) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match (cstr(name), cstr(value)) {
            (Some(n), Some(v)) => {
                if n.is_empty() || n.contains('=') {
                    set_errno(Errno::InVal.code());
                    return -1;
                }
                if overwrite == 0 && st.environ().get(n).is_some() {
                    return 0;
                }
                match st.environ().set(n, v) {
                    Ok(()) => 0,
                    Err(()) => {
                        set_errno(Errno::InVal.code());
                        -1
                    }
                }
            }
            _ => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// `unsetenv(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_unsetenv(name: *const u8) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match cstr(name) {
            Some(n) if !n.is_empty() && !n.contains('=') => {
                st.environ().unset(n);
                set_errno(0);
                0
            }
            _ => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// The devfs refresh word: re-takes the ENUM snapshot (the
    /// hotplug ledger's arrival/departure events land here).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_dev_refresh() -> i32 {
        match state() {
            Ok(mut st) => match answer(st.refresh_dev()) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    // -- the signal plane (v9) ----------------------------------------

    /// One `struct sigaction` in the C shape (the handler word: 0 =
    /// `SIG_DFL`, 1 = `SIG_IGN`, anything else the handler's address —
    /// musl's own sentinels).
    #[repr(C)]
    pub struct CSigaction {
        /// The handler word (`sa_handler`'s sentinel row).
        pub handler: usize,
        /// The mask worn while the handler runs (the u32 bitset).
        pub mask: u32,
        /// The flag row (`sa_flags`).
        pub flags: i32,
    }

    /// `sigaction(2)`: install (`act != NULL`) and/or query (`old !=
    /// NULL`) — the previous row comes home whole.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_sigaction(
        sig: i32,
        act: *const CSigaction,
        old: *mut CSigaction,
    ) -> i32 {
        let Some(signals) = signals() else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        let new = if act.is_null() {
            None
        } else {
            // SAFETY: the caller's sigaction word.
            let a = unsafe { &*act };
            Some(crate::signal::Sigaction {
                handler: crate::signal::SigHandler::from_word(a.handler),
                mask: crate::signal::Sigset::from_bits(a.mask),
                flags: a.flags,
            })
        };
        let got = signals.with(|b| match new {
            Some(a) => b.set_action(sig, a),
            None => b.action(sig),
        });
        match answer(got) {
            Ok(prev) => {
                if let Some(o) = unsafe { old.as_mut() } {
                    *o = CSigaction {
                        handler: prev.handler.to_word(),
                        mask: prev.mask.bits(),
                        flags: prev.flags,
                    };
                }
                0
            }
            Err(_) => -1,
        }
    }

    /// `sigprocmask(2)` (the set word a `u32` bitset — musl's own
    /// one-word `sigset_t` shape for the standard row).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_sigprocmask(how: i32, set: *const u32, old: *mut u32) -> i32 {
        let Some(signals) = signals() else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        let new = if set.is_null() {
            None
        } else {
            // SAFETY: the caller's set word.
            Some(crate::signal::Sigset::from_bits(unsafe { core::ptr::read(set) }))
        };
        let mut oldv = crate::signal::Sigset::empty();
        match answer(signals.with(|b| b.set_mask(how, new.as_ref(), Some(&mut oldv)))) {
            Ok(()) => {
                if let Some(o) = unsafe { old.as_mut() } {
                    *o = oldv.bits();
                }
                // An unblocked pending one is delivered before the
                // return (POSIX).
                deliver_signals(signals);
                0
            }
            Err(_) => -1,
        }
    }

    /// `sigsetjmp`'s mask save (B.3, 2026-12-12): the broker's current
    /// blocked word (the C `sigsetjmp` wrapper stashes it).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_sigmask_save() -> u32 {
        signals().map_or(0, |s| s.with(|b| b.blocked_set().bits()))
    }

    /// `siglongjmp`'s mask restore (B.3): the saved blocked word back
    /// before the jump — a handler that long-jumped out never ran the
    /// broker's own restore, so the mask would stay elevated otherwise.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_sigmask_restore(bits: u32) {
        if let Some(s) = signals() {
            s.with(|b| b.restore_mask(bits));
        }
    }

    /// `SA_RESTART`'s hint (B.3): take and clear — the data rows read it
    /// on `EINTR` (1 = restart the call, 0 = answer `EINTR`).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_take_restart() -> i32 {
        signals().map_or(0, |s| s.with(|b| b.take_restart()) as i32)
    }

    /// `sigpending(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_sigpending(set: *mut u32) -> i32 {
        if set.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        match signals() {
            Some(s) => {
                // SAFETY: the caller's set word.
                unsafe { *set = s.with(|b| b.pending()).bits() };
                set_errno(0);
                0
            }
            None => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// The explicit poll point — a program's own pump word: `1`
    /// when a catch handler ran, `0` when calm.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_sigpoll() -> i32 {
        match state() {
            Ok(mut st) => {
                let ran = st.sigpoll();
                set_errno(0);
                ran as i32
            }
            Err(_) => -1,
        }
    }

    /// `raise(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_raise(sig: i32) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.raise(sig)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `alarm(2)`: the previous remaining seconds come home.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_alarm(seconds: u32) -> u32 {
        match state() {
            Ok(mut st) => st.alarm(seconds),
            Err(_) => 0,
        }
    }

    /// `pause(2)` — always `-1`/`EINTR` when it returns at all (the
    /// poll-point wait).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pause() -> i32 {
        match state() {
            Ok(mut st) => match answer(crate::api::blocking::pause(&mut st)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `sigsuspend(2)`: `-1`/`EINTR` once a handler ran.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_sigsuspend(set: *const u32) -> i32 {
        if set.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        // SAFETY: the caller's set word.
        let mask = crate::signal::Sigset::from_bits(unsafe { core::ptr::read(set) });
        match state() {
            Ok(mut st) => match answer(crate::api::blocking::under_mask(&mut st, mask, crate::api::blocking::pause)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    // -- the spawn plane (v9) -------------------------------------------

    /// One `posix_spawn_file_actions` entry in the C shape.
    #[repr(C)]
    pub struct CSpawnAction {
        /// 0 = `adddup2`, 1 = `addopen`, 2 = `addclose`.
        pub kind: u32,
        /// dup: the source fd; open: the target fd; close: the fd.
        pub fd: i32,
        /// dup: the new fd; open: the `O_*` flags row.
        pub arg: i32,
        /// open: the path (`NULL` for the other kinds).
        pub path: *const u8,
        /// open: the mode a created file gets (less the umask).
        pub mode: u32,
    }

    /// Reads a NUL-terminated pointer row (the `argv`/`envp` shape).
    fn cstr_array(p: *const *const u8) -> Vec<String> {
        use alloc::string::ToString;
        let mut out = Vec::new();
        if p.is_null() {
            return out;
        }
        // SAFETY: the caller's NULL-terminated pointer row.
        unsafe {
            let mut i = 0usize;
            loop {
                let s = *p.add(i);
                if s.is_null() {
                    break;
                }
                if let Some(word) = cstr(s) {
                    out.push(word.to_string());
                }
                i += 1;
            }
        }
        out
    }

    /// The terminal provider transfers a sender for this child only.
    #[cfg(target_os = "none")]
    #[unsafe(no_mangle)]
    pub extern "C" fn nomad_spawn_terminal(
        path: *const u8, argv: *const *const u8, envp: *const *const u8, sender: u64,
    ) -> i64 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -(code as i64);
            }
        };
        let Some(path) = cstr(path) else {
            set_errno(Errno::InVal.code());
            return -(Errno::InVal.code() as i64);
        };
        match answer(st.spawn_terminal(path, cstr_array(argv), cstr_array(envp), sender, false)) {
            Ok(pid) => pid as i64,
            Err(_) => -i64::from(errno()),
        }
    }

    /// The pad provider transfers a sender for this child only
    /// (include/proto/pad.nidl): the child's records land in the provider's
    /// transcript. The child's fds 0..2 stay on the console plane.
    #[cfg(target_os = "none")]
    #[unsafe(no_mangle)]
    pub extern "C" fn nomad_spawn_pad(
        path: *const u8, argv: *const *const u8, envp: *const *const u8, sender: u64,
    ) -> i64 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -(code as i64);
            }
        };
        let Some(path) = cstr(path) else {
            set_errno(Errno::InVal.code());
            return -(Errno::InVal.code() as i64);
        };
        // The refusal answers `-errno` (the documented shape): `answer`
        // folds every error into -1, which this negation turned into a
        // "pid 1" the shell then waited on (2026-12-09).
        match answer(st.spawn_terminal(path, cstr_array(argv), cstr_array(envp), sender, true)) {
            Ok(pid) => pid as i64,
            Err(_) => -i64::from(errno()),
        }
    }

    /// Switches libposix's active FS session (both VFS and spawned
    /// children's FS grant) to `fs_cap`, or restores the boot FS
    /// session when `fs_cap == 0`. Returns 0 on success, -1 on error.
    #[cfg(target_os = "none")]
    #[unsafe(no_mangle)]
    pub extern "C" fn nomad_set_fs_session(fs_cap: u64) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let target = (fs_cap != 0 && fs_cap != nomad::wire::VOID_CAP)
            .then(|| CapHandle(fs_cap as usize));
        if st.vfs_mut().set_fs_session(target).is_err() {
            set_errno(Errno::Io.code());
            return -1;
        }
        st.planes_mut().task.set_fs_session(target);
        0
    }

    /// `posix_spawn(2)` (the `spawnattr` word: NULL only — there is no
    /// attribute plane yet; the file actions ride whole). `0` on
    /// success with the pid in `*pid`, `-1` + errno otherwise.
    // The name is glibc's own on a host build, and the host's libc
    // binds to it with the 3-arg POSIX shape — exporting it there
    // breaks the host process's allocator. The C surface is the
    // target's word: llvm-libc links these, a host build does not.
    #[cfg_attr(target_os = "none", unsafe(no_mangle))]
    pub extern "C" fn nomad_posix_spawn_raw(
        pid: *mut i64,
        path: *const u8,
        argv: *const *const u8,
        envp: *const *const u8,
        actions: *const CSpawnAction,
        n_actions: usize,
    ) -> i32 {
        posix_spawn_ex(pid, path, argv, envp, actions, n_actions, 0, 0, 0, 0)
    }

    /// `POSIX_SPAWN_SETSIGDEF` / `POSIX_SPAWN_SETSIGMASK` (spawn.h).
    pub const SPAWN_SETSIGDEF: u32 = 4;
    pub const SPAWN_SETSIGMASK: u32 = 8;
    pub const SPAWN_SETPGROUP: u32 = 2;
    pub const SPAWN_SETSID: u32 = 128;

    /// [`nomad_posix_spawn_raw`] with the attribute words of `posix_spawnattr_t`:
    /// `flags` (`SPAWN_SETSIGDEF`, `SPAWN_SETSIGMASK`), the mask and the
    /// signals put back to their default (sigset words). Other flags
    /// refuse `EINVAL` (the C header filters them first).
    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub extern "C" fn posix_spawn_ex(
        pid: *mut i64,
        path: *const u8,
        argv: *const *const u8,
        envp: *const *const u8,
        actions: *const CSpawnAction,
        n_actions: usize,
        flags: u32,
        sigmask: u32,
        sigdefault: u32,
        pgroup: i64,
    ) -> i32 {
        use alloc::string::ToString;
        if flags & !(SPAWN_SETSIGDEF | SPAWN_SETSIGMASK | SPAWN_SETPGROUP | SPAWN_SETSID) != 0
            || (flags & SPAWN_SETPGROUP != 0 && pgroup < 0)
        {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let group = if flags & SPAWN_SETSID != 0 {
            crate::task::SpawnGroup::NewSession
        } else if flags & SPAWN_SETPGROUP != 0 {
            crate::task::SpawnGroup::Join(pgroup as u64)
        } else {
            crate::task::SpawnGroup::Inherit
        };
        let attr = crate::task::SpawnAttr {
            sigmask: (flags & SPAWN_SETSIGMASK != 0).then_some(sigmask),
            sigdefault: if flags & SPAWN_SETSIGDEF != 0 { sigdefault } else { 0 },
            group,
        };
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let Some(p) = cstr(path) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        if actions.is_null() && n_actions > 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut acts = Vec::new();
        for i in 0..n_actions {
            // SAFETY: the caller's action row, `n_actions` of it.
            let a = unsafe { &*actions.add(i) };
            match a.kind {
                0 => acts.push(crate::task::SpawnAction::Dup { fd: a.fd, new: a.arg }),
                1 => {
                    let Some(open_path) = cstr(a.path) else {
                        set_errno(Errno::InVal.code());
                        return -1;
                    };
                    acts.push(crate::task::SpawnAction::Open {
                        fd: a.fd,
                        path: open_path.to_string(),
                        flags: a.arg,
                        mode: a.mode,
                    });
                }
                2 => acts.push(crate::task::SpawnAction::Close { fd: a.fd }),
                _ => {
                    set_errno(Errno::InVal.code());
                    return -1;
                }
            }
        }
        let argv = cstr_array(argv);
        let envp = cstr_array(envp);
        match answer(st.posix_spawn_attr(p, &argv, &envp, &acts, &attr)) {
            Ok(kid) => {
                if let Some(out) = unsafe { pid.as_mut() } {
                    *out = kid as i64;
                }
                0
            }
            Err(_) => -1,
        }
    }

    /// The path `fd` was opened by, NUL-terminated into `buf`
    /// (`fexecve`): its length, or `-1` + errno (`ERANGE` when it does
    /// not fit).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fd_origin(fd: i32, buf: *mut u8, len: usize) -> i64 {
        let st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match answer(st.fd_origin(fd)) {
            Ok(p) if p.len() < len && !buf.is_null() => {
                // SAFETY: the caller's buffer, `len` bytes.
                unsafe {
                    core::ptr::copy_nonoverlapping(p.as_ptr(), buf, p.len());
                    *buf.add(p.len()) = 0;
                }
                p.len() as i64
            }
            Ok(_) => {
                set_errno(Errno::Range.code());
                -1
            }
            Err(_) => -1,
        }
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    core::arch::global_asm!(
        include_str!("fork_x86_64.S"),
        entry = sym posix_fork,
        submit = sym posix_fork_submit,
    );

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    unsafe extern "C" {
        /// Capture the caller's continuation, then request a process snapshot.
        pub safe fn posix_fork() -> i64;
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(super) fn fork_tranche() -> Option<nomad::tranche::Tranche<'static>> {
        // SAFETY: srv-exec maps the fixed read-only tranche for the
        // lifetime of each app which has a process-manager session.
        let page = unsafe {
            core::slice::from_raw_parts(nomad::loader::layout::TRANCHE_VA as *const u8, 4096)
        };
        nomad::tranche::Tranche::parse(page)
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    extern "C" fn posix_fork_submit(frame: &crate::task::ForkFrame, resume: usize) -> i64 {
        let mut st = match state() {
            Ok(st) => st,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        if crate::lock::depth() != 1 || !libmalloc::global::fork_ready() {
            set_errno(Errno::Again.code());
            return -1;
        }
        // A terminal two processes draw on is one that both share.
        let own_terminal = st.planes().task.terminal.is_some() && !st.shares_terminal();
        if st.planes().task.pm.is_none() || own_terminal || !st.planes().sessions.is_empty()
            || st.planes().task.fs_service != st.planes().task.boot_fs
        {
            set_errno(Errno::NoSys.code());
            return -1;
        }
        let continuation = crate::task::ForkContinuation { frame, resume };
        let native = crate::stdio::native();
        let forked = st.prepare_fork_descriptors().and_then(|()| {
            native.inspect(|native| (native.before_fork)());
            let forked = st.fork(continuation);
            native.inspect(|native| (native.after_fork)());
            forked
        });
        match answer(forked) {
            Ok(pid) => pid as i64,
            Err(_) => -1,
        }
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(super) extern "C" fn posix_fork_child(tranche: usize, frame: &crate::task::ForkFrame) -> ! {
        unsafe extern "C" {
            fn __nomad_fork_resume(frame: &crate::task::ForkFrame) -> !;
        }

        let inherited_errno = errno();
        if let Err(error) = fork_reconnect(tranche) {
            nomad::log::log(match error {
                Errno::Io => b"fork: child reconnect io",
                _ => b"fork: child reconnect refused",
            });
            nomad::task::task_exit(127);
        }
        set_errno(inherited_errno);
        // SAFETY: the loader copied the continuation and its caller's
        // stack at their original addresses. Reconnection is complete.
        unsafe { __nomad_fork_resume(frame) }
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn fork_reconnect(tranche: usize) -> Result<(), Errno> {
        use nomad::tranche::{ROLE_DOORBELL, ROLE_POOL, ROLE_SELF_AS, ROLE_SERVICE, Tranche};

        // SAFETY: the child loader mapped the new read-only tranche here.
        let page = unsafe { core::slice::from_raw_parts(tranche as *const u8, 4096) };
        let tranche = Tranche::parse(page).ok_or(Errno::Io)?;
        let cap = |role| tranche.first(role).map(|e| CapHandle(e.handle as usize)).ok_or(Errno::Io);
        let service = |badge| tranche.all(ROLE_SERVICE).find(|e| e.badge == badge)
            .map(|e| CapHandle(e.handle as usize)).ok_or(Errno::Io);
        let pool = cap(ROLE_POOL)?;
        let aspace = cap(ROLE_SELF_AS)?;
        let door = tranche.first(ROLE_DOORBELL).ok_or(Errno::Io)?;
        let fs = service(u32::from_le_bytes(*b"fses") as u64)?;
        let pm = service(permabi::PM_SERVICE_BRAND)?;
        crate::lock::reset_after_fork();
        WAKE.store(0, core::sync::atomic::Ordering::Release);
        SLEEPER_BUCKET.store(0, core::sync::atomic::Ordering::Release);
        STOPPER.store(0, core::sync::atomic::Ordering::Release);
        DEFERRED_STOP.store(0, core::sync::atomic::Ordering::Release);
        if !libmalloc::global::rebind_after_fork(pool, aspace) {
            return Err(Errno::Io);
        }
        nomad::window::set_pool(pool);
        // SAFETY: the child has this thread alone, and its tranche.
        let shown_by = crate::stdio::native().and_then(|native| unsafe { (native.forked)() });

        let mut st = state().map_err(|_| Errno::Io)?;
        let old = st.vfs_mut();
        let mut vfs = RealVfs::connect(fs, pool, aspace, old.ring_va, old.scratch_va, old.window_va)
            .map_err(|_| Errno::Io)?;
        let old = st.planes();
        let dev = service(permabi::devices_app_brand(door.badge)).ok();
        let net = service(permabi::net_app_brand(door.badge)).ok();
        let mut planes = RealPlanes::connect(
            dev, net, Some(pm), fs, pool, aspace, old.va_base, old.va_ceiling,
            door.badge, Some(CapHandle(door.handle as usize)),
        ).map_err(|_| Errno::Io)?;
        if let Some(va) = planes.take_va(fs::FS_DATA_MAX_PAGES as usize * PAGE) {
            let _ = vfs.bind_data(pool, va);
        }
        if let Some(id) = shown_by {
            // The parent reads it, and nobody when the parent is gone.
            let _ = planes.task.pm_word(permabi::PM_OP_PIPE_CLOSE, id, permabi::PM_PIPE_READ);
        }
        let console: Option<alloc::boxed::Box<dyn crate::stdio::Console>> =
            if let Some(entry) = tranche.first(termabi::TERM_ROLE_TERMINAL) {
                let terminal = CapHandle(entry.handle as usize);
                planes.task.terminal = Some(terminal);
                Some(alloc::boxed::Box::new(crate::terminal::Terminal::open(terminal, aspace, door.badge)?))
            } else if old.dev_armed() {
                Some(planes.claim_console()?)
            } else {
                None
            };
        st.reconnect_after_fork(vfs, planes, console);
        pipes::reset_after_fork();
        st.rebind_fork_pipes()?;
        st.rebind_fork_memfds()?;
        arm_thread_upcall(MAIN_UPCALL_STACK.0.get() as usize, 65536);
        st.planes_mut().task.pm_word(permabi::PM_OP_RUNTIME, permabi::PM_RUNTIME_POSIX, 0)?;
        Ok(())
    }

    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fork() -> i64 {
        set_errno(Errno::NoSys.code());
        -1
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getppid() -> i64 {
        state().map_or(1, |mut st| st.getppid() as i64)
    }

    /// `execve(2)`: the respawn relay's C word — `-1` + errno on the
    /// refused launch (the caller keeps running); on success it
    /// never returns (the new image launched under the same pid,
    /// this task exits — the task module's design). The `path` is a
    /// module image id in this world (no exec of arbitrary files,
    /// the honest word `posix_spawn`'s own doc spells).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_execve(
        path: *const u8,
        argv: *const *const u8,
        envp: *const *const u8,
    ) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let Some(p) = cstr(path) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        let argv = cstr_array(argv);
        let envp = cstr_array(envp);
        match answer(st.execve(p, &argv, &envp)) {
            Ok(()) => 0, // unreachable on the target (the relay exits)
            Err(_) => -1,
        }
    }

    /// `fexecve(2)` on the descriptor itself (see
    /// [`crate::api::Posix::fexecve`]): `-1` + errno on refusal.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fexecve(
        fd: i32,
        argv: *const *const u8,
        envp: *const *const u8,
    ) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let argv = cstr_array(argv);
        let envp = cstr_array(envp);
        match answer(st.fexecve(fd, &argv, &envp)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    // -- the termios plane (v9) ------------------------------------------

    /// `tcgetattr(3)` into the caller's `struct termios`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_tcgetattr(fd: i32, out: *mut crate::tty::Termios) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        if out.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        // SAFETY: the caller's termios word (the musl layout's own).
        let o = unsafe { &mut *out };
        match answer(st.tcgetattr(fd)) {
            Ok(t) => {
                *o = t;
                0
            }
            Err(_) => -1,
        }
    }

    /// `tcgetpgrp(3)`, and with `session` set `tcgetsid(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_tcgetpgrp(fd: i32, session: i32) -> i64 {
        match state() {
            Ok(mut st) => {
                let r = if session != 0 { st.tcgetsid(fd) } else { st.tcgetpgrp(fd) };
                match answer(r) {
                    Ok(g) => g as i64,
                    Err(_) => -1,
                }
            }
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `tcsetpgrp(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_tcsetpgrp(fd: i32, group: i64) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.tcsetpgrp(fd, group)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `tcsetattr(3)` (`opt`: `TCSANOW` 0 / `TCSADRAIN` 1 /
    /// `TCSAFLUSH` 2).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_tcsetattr(
        fd: i32,
        opt: i32,
        t: *const crate::tty::Termios,
    ) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let Some(t) = (unsafe { t.as_ref() }) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        match answer(st.tcsetattr(fd, opt, *t)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `ioctl(2)`: `TIOCGWINSZ` the stub window; an unknown request
    /// on a tty answers `ENOSYS` (the honest "no such ioctl here"),
    /// a non-tty fd `ENOTTY`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_ioctl(fd: i32, req: i64, arg: *mut u8) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match req {
            crate::tty::TIOCGWINSZ => {
                if arg.is_null() {
                    set_errno(Errno::InVal.code());
                    return -1;
                }
                // SAFETY: the caller's winsize word.
                let out = unsafe { &mut *(arg as *mut crate::tty::Winsize) };
                match answer(st.ioctl_winsize(fd, out)) {
                    Ok(()) => 0,
                    Err(_) => -1,
                }
            }
            crate::tty::TIOCSWINSZ => {
                if arg.is_null() {
                    set_errno(Errno::InVal.code());
                    return -1;
                }
                // SAFETY: the caller's winsize word.
                let ws = unsafe { *(arg as *const crate::tty::Winsize) };
                answer(st.ioctl_set_winsize(fd, &ws)).map_or(-1, |()| 0)
            }
            crate::tty::TIOCSCTTY => answer(st.take_ctty(fd, false)).map_or(-1, |()| 0),
            crate::tty::TIOCGPTN => {
                if arg.is_null() {
                    set_errno(Errno::InVal.code());
                    return -1;
                }
                match answer(st.ioctl_ptn(fd)) {
                    Ok(n) => {
                        // SAFETY: the caller's unsigned int.
                        unsafe { *(arg as *mut u32) = n as u32 };
                        0
                    }
                    Err(_) => -1,
                }
            }
            crate::tty::TIOCSPTLCK => {
                if arg.is_null() {
                    set_errno(Errno::InVal.code());
                    return -1;
                }
                // SAFETY: the caller's int.
                let lock = unsafe { *(arg as *const i32) } != 0;
                answer(st.ioctl_ptlck(fd, lock)).map_or(-1, |()| 0)
            }
            _ => {
                set_errno(Errno::NoSys.code());
                -1
            }
        }
    }

    // -- the conf plane (level 0) ------------------------------------------

    /// `sysconf(3)`: the value, `-1` the honest "not supported",
    /// `-1` + `EINVAL` the unknown name (the C side reads errno).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_sysconf(name: i32) -> i64 {
        if matches!(name, crate::conf::_SC_NPROCESSORS_CONF | crate::conf::_SC_NPROCESSORS_ONLN) {
            return nomad::time::cpu_count() as i64;
        }
        match state() {
            Ok(mut st) => match st.sysconf(name) {
                Ok(v) => {
                    set_errno(0);
                    v
                }
                Err(e) => {
                    set_errno(e.code());
                    -1
                }
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `pathconf(3)` (the path itself is inert — the budgets are the
    /// router's own; the word rides the C shape anyway).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_pathconf(_path: *const u8, name: i32) -> i64 {
        match state() {
            Ok(mut st) => match st.pathconf(name) {
                Ok(v) => {
                    set_errno(0);
                    v
                }
                Err(e) => {
                    set_errno(e.code());
                    -1
                }
            },
            Err(_) => -1,
        }
    }

    /// `fpathconf(3)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fpathconf(fd: i32, name: i32) -> i64 {
        match state() {
            Ok(mut st) => match st.fpathconf(fd, name) {
                Ok(v) => {
                    set_errno(0);
                    v
                }
                Err(e) => {
                    set_errno(e.code());
                    -1
                }
            },
            Err(_) => -1,
        }
    }

    /// `uname(2)` into the caller's `struct utsname`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_uname(out: *mut crate::conf::Utsname) -> i32 {
        match state() {
            Ok(mut st) => {
                if out.is_null() {
                    set_errno(Errno::InVal.code());
                    return -1;
                }
                // SAFETY: the caller's utsname record.
                let o = unsafe { &mut *out };
                st.uname(o);
                set_errno(0);
                0
            }
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `getrlimit(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getrlimit(resource: i32, out: *mut crate::conf::Rlimit) -> i32 {
        match state() {
            Ok(mut st) => {
                if out.is_null() {
                    set_errno(Errno::InVal.code());
                    return -1;
                }
                // SAFETY: the caller's rlimit word.
                let o = unsafe { &mut *out };
                match answer(st.getrlimit(resource, o)) {
                    Ok(()) => 0,
                    Err(_) => -1,
                }
            }
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `setrlimit(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_setrlimit(resource: i32, new: *const crate::conf::Rlimit) -> i32 {
        match state() {
            Ok(mut st) => {
                let Some(n) = (unsafe { new.as_ref() }) else {
                    set_errno(Errno::InVal.code());
                    return -1;
                };
                match answer(st.setrlimit(resource, n)) {
                    Ok(()) => 0,
                    Err(_) => -1,
                }
            }
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    // -- the pure words (no state at all) ------------------------------------

    /// `fnmatch(3)`: `0` = match, `FNM_NOMATCH` (1) = no match,
    /// `-1` + `EINVAL` a bad pointer.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fnmatch(
        pattern: *const u8,
        string: *const u8,
        flags: i32,
    ) -> i32 {
        match (cstr(pattern), cstr(string)) {
            (Some(p), Some(s)) => {
                set_errno(0);
                if crate::fnmatch::fnmatch(p, s, flags) {
                    0
                } else {
                    crate::fnmatch::FNM_NOMATCH
                }
            }
            _ => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// `realpath(3)`: the resolved buffer on success, `NULL` +
    /// errno otherwise.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_realpath(path: *const u8, buf: *mut u8, size: usize) -> *mut u8 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return core::ptr::null_mut();
            }
        };
        let Some(p) = cstr(path) else {
            set_errno(Errno::InVal.code());
            return core::ptr::null_mut();
        };
        if buf.is_null() || size == 0 {
            set_errno(Errno::InVal.code());
            return core::ptr::null_mut();
        }
        // SAFETY: the caller's buffer, `size` bytes of it.
        let out = unsafe { core::slice::from_raw_parts_mut(buf, size) };
        match answer(st.realpath(p, out)) {
            Ok(_) => buf,
            Err(_) => core::ptr::null_mut(),
        }
    }

    /// `open(2)` with explicit creation mode (`O_CREAT`): the fd, or -1 + errno.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_open_mode(path: *const u8, flags: i32, mode: u32) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let Some(p) = cstr(path) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        match answer(st.open_mode(p, flags, mode)) {
            Ok(fd) => fd,
            Err(_) => -1,
        }
    }

    /// `open(2)`: the fd, or -1 + errno.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_open(path: *const u8, flags: i32) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match cstr(path) {
            Some(p) => match answer(st.open(p, flags)) {
                Ok(fd) => fd,
                Err(_) => -1,
            },
            None => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// `close(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_close(fd: i32) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.close(fd)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `getrandom(2)` over the kernel CSPRNG.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getrandom(buf: *mut u8, count: usize, _flags: u32) -> isize {
        // getrandom(2): the kernel CSPRNG; EAGAIN until seeded (the
        // GRND_NONBLOCK word for every caller — no thread parks here).
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        if buf.is_null() && count > 0 {
            set_errno(Errno::Io.code());
            return -1;
        }
        let out = if count == 0 {
            &mut []
        } else {
            // SAFETY: non-null C buffer of `count` bytes.
            unsafe { core::slice::from_raw_parts_mut(buf, count) }
        };
        answer(st.random_bytes(out).map(|()| count as isize)).unwrap_or(-1)
    }

    /// getentropy(3): at most 256 bytes (`EIO` beyond, POSIX 2024).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getentropy(buf: *mut u8, count: usize) -> i32 {
        if count > 256 {
            set_errno(Errno::Io.code());
            return -1;
        }
        if posix_getrandom(buf, count, 0) < 0 { -1 } else { 0 }
    }

    /// `read(2)` — the B round's blocking word: the api row's
    /// `EAGAIN` (the dry pipe, the tty's nothing-yet, the dry socket)
    /// parks between the retries when the descriptor is not
    /// `O_NONBLOCK` (the park slice — a real kernel park; each retry
    /// a poll point). EOF and the refusals answer at once.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_read(fd: i32, buf: *mut u8, count: usize) -> isize {
        if buf.is_null() && count > 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let out = if count == 0 {
            &mut []
        } else {
            // SAFETY: non-null C buffer of `count` bytes.
            unsafe { core::slice::from_raw_parts_mut(buf, count) }
        };
        call(|st| crate::api::blocking::block_on(st, fd, |p| p.read(fd, out))).map_or(-1, |n| n as isize)
    }
    /// `write(2)`: the count written, or -1.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_write(fd: i32, buf: *const u8, count: usize) -> isize {
        if buf.is_null() && count > 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let data = if count == 0 {
            &[]
        } else {
            // SAFETY: non-null C buffer of `count` bytes.
            unsafe { core::slice::from_raw_parts(buf, count) }
        };
        call(|st| crate::api::blocking::block_on(st, fd, |p| p.write(fd, data))).map_or(-1, |n| n as isize)
    }

    /// `lseek(2)`: the new position, or -1.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_lseek(fd: i32, offset: i64, whence: i32) -> isize {
        match state() {
            Ok(mut st) => match answer(st.lseek(fd, offset, whence)) {
                Ok(pos) => pos as isize,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `ftruncate(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_ftruncate(fd: i32, len: i64) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.ftruncate(fd, len)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `fsync(2)` (and `fdatasync(2)`: a journal commit has no cheaper half).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fsync(fd: i32) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.fsync(fd)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `dup(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_dup(fd: i32) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.dup(fd)) {
                Ok(fd) => fd,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `dup2(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_dup2(fd: i32, new: i32) -> i32 {
        match state() {
            Ok(mut st) => match answer(st.dup2(fd, new)) {
                Ok(fd) => fd,
                Err(_) => -1,
            },
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `unlink(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_unlink(path: *const u8) -> i32 {
        wrap_unit(state(), path, |st, p| st.unlink(p))
    }

    /// `mkdir(2)` with explicit mode.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_mkdir_mode(path: *const u8, mode: u32) -> i32 {
        wrap_unit(state(), path, |st, p| st.mkdir_mode(p, mode))
    }

    /// `mkdir(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_mkdir(path: *const u8) -> i32 {
        wrap_unit(state(), path, |st, p| st.mkdir(p))
    }

    /// `rmdir(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_rmdir(path: *const u8) -> i32 {
        wrap_unit(state(), path, |st, p| st.rmdir(p))
    }

    /// `chdir(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_chdir(path: *const u8) -> i32 {
        wrap_unit(state(), path, |st, p| st.chdir(p))
    }

    /// `readlink(2)`: the copied count, or -1.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_readlink(path: *const u8, buf: *mut u8, size: usize) -> isize {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let Some(p) = cstr(path) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        if buf.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        // SAFETY: the C caller's buffer, `size` bytes of it.
        let out = unsafe { core::slice::from_raw_parts_mut(buf, size) };
        match answer(st.readlink(p, out)) {
            Ok(n) => n as isize,
            Err(_) => -1,
        }
    }

    /// `rename(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_rename(old: *const u8, new: *const u8) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match (cstr(old), cstr(new)) {
            (Some(o), Some(n)) => match answer(st.rename(o, n)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            _ => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// `symlink(2)` in the C order: what the link says, then its name.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_symlink(target: *const u8, path: *const u8) -> i32 {
        let Some(target) = cstr(target) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        wrap_unit(state(), path, |st, p| st.symlink(p, target))
    }

    /// `link(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_link(old: *const u8, new: *const u8) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match (cstr(old), cstr(new)) {
            (Some(o), Some(n)) => match answer(st.link(o, n)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            _ => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// `mount(2)`'s bind half: the box model has no fstype/data words,
    /// and the only flag spoken is `MS_BIND` (0 stands for it).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_mount(
        source: *const u8,
        target: *const u8,
        fstype: *const u8,
        flags: u64,
        data: *const u8,
    ) -> i32 {
        let _ = (fstype, data);
        const MS_BIND: u64 = 0x1000;
        if flags & !MS_BIND != 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match (cstr(source), cstr(target)) {
            (Some(s), Some(t)) => match answer(st.mount(s, t)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            _ => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// `umount(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_umount(target: *const u8) -> i32 {
        wrap_unit(state(), target, |st, p| st.umount(p))
    }

    /// `stat(2)` into the caller's `struct stat` buffer.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_stat(path: *const u8, out: *mut crate::stat::Stat) -> i32 {
        wrap_stat(state(), path, out, |st, p, o| st.stat(p, o))
    }

    /// `lstat(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_lstat(path: *const u8, out: *mut crate::stat::Stat) -> i32 {
        wrap_stat(state(), path, out, |st, p, o| st.lstat(p, o))
    }

    /// `fstat(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fstat(fd: i32, out: *mut crate::stat::Stat) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let Some(o) = (unsafe { out.as_mut() }) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        match answer(st.fstat(fd, o)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    // -- the v4 attribute plane's C row (the metadata round) ----------

    /// `chmod(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_chmod(path: *const u8, mode: u32) -> i32 {
        wrap_unit(state(), path, |st, p| st.chmod(p, mode))
    }

    /// `fchmod(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fchmod(fd: i32, mode: u32) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match answer(st.fchmod(fd, mode)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `fchmodat(2)` (`AT_SYMLINK_NOFOLLOW` names the link itself).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fchmodat(path: *const u8, mode: u32, flag: i32) -> i32 {
        wrap_unit(state(), path, |st, p| st.fchmodat(p, mode, flag))
    }

    /// `lchmod`'s row (the BSD word the C world still names).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_lchmod(path: *const u8, mode: u32) -> i32 {
        wrap_unit(state(), path, |st, p| st.lchmod(p, mode))
    }

    /// `umask(2)`: the old mask is the answer.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_umask(mask: u32) -> u32 {
        match state() {
            Ok(mut st) => st.umask(mask),
            Err(_) => 0o022,
        }
    }

    /// `chown(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_chown(path: *const u8, uid: i32, gid: i32) -> i32 {
        wrap_unit(state(), path, |st, p| st.chown(p, uid, gid))
    }

    /// `lchown(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_lchown(path: *const u8, uid: i32, gid: i32) -> i32 {
        wrap_unit(state(), path, |st, p| st.lchown(p, uid, gid))
    }

    /// `fchown(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fchown(fd: i32, uid: i32, gid: i32) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match answer(st.fchown(fd, uid, gid)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `fchownat(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_fchownat(path: *const u8, uid: i32, gid: i32, flag: i32) -> i32 {
        wrap_unit(state(), path, |st, p| st.fchownat(p, uid, gid, flag))
    }

    /// `utimensat(2)`: `times` is the two-timespec row (NULL — the
    /// current clock stamps both).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_utimensat(
        path: *const u8,
        times: *const crate::stat::Timespec,
        flag: i32,
    ) -> i32 {
        let row = if times.is_null() {
            None
        } else {
            // SAFETY: the C caller's two-timespec row (two elements —
            // the NULL check above already refused the empty word).
            let a = unsafe { &*times };
            let m = unsafe { &*(times.add(1)) };
            Some([(a.tv_sec, a.tv_nsec), (m.tv_sec, m.tv_nsec)])
        };
        wrap_unit(state(), path, |st, p| st.utimensat(p, row, flag))
    }

    /// `futimens(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_futimens(fd: i32, times: *const crate::stat::Timespec) -> i32 {
        let row = if times.is_null() {
            None
        } else {
            // SAFETY: the C caller's two-timespec row.
            let t = unsafe { &*times };
            let m = unsafe { &*(times.add(1)) };
            Some([(t.tv_sec, t.tv_nsec), (m.tv_sec, m.tv_nsec)])
        };
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match answer(st.futimens(fd, row)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `setxattr(2)` (flags: 0, `XATTR_CREATE` 1, `XATTR_REPLACE` 2).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_setxattr(
        path: *const u8,
        name: *const u8,
        value: *const u8,
        size: usize,
        flags: i32,
    ) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        let v = if value.is_null() || size == 0 {
            &[][..]
        } else {
            // SAFETY: the C caller's value, `size` bytes of it.
            unsafe { core::slice::from_raw_parts(value, size) }
        };
        match (cstr(path), cstr(name)) {
            (Some(p), Some(n)) => match answer(st.setxattr(p, n, v, flags)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            _ => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// `getxattr(2)`: the value's byte count, or -1 (a missing name —
    /// ENODATA; a too-small buffer — ERANGE's EINVAL-shaped word here).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getxattr(
        path: *const u8,
        name: *const u8,
        buf: *mut u8,
        size: usize,
    ) -> isize {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match (cstr(path), cstr(name)) {
            (Some(p), Some(n)) => match answer(st.getxattr(p, n)) {
                Ok(v) => {
                    if size == 0 {
                        return v.len() as isize;
                    }
                    if v.len() > size {
                        set_errno(Errno::Range.code());
                        return -1;
                    }
                    if !buf.is_null() && !v.is_empty() {
                        // SAFETY: the C caller's buffer, `size` bytes of
                        // it (size >= the value's length above).
                        unsafe {
                            core::ptr::copy_nonoverlapping(v.as_ptr(), buf, v.len());
                        }
                    }
                    v.len() as isize
                }
                Err(_) => -1,
            },
            _ => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// `listxattr(2)`: the names' packed byte count (name NUL name NUL
    /// …), or -1.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_listxattr(path: *const u8, list: *mut u8, size: usize) -> isize {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match cstr(path) {
            Some(p) => match answer(st.listxattr(p)) {
                Ok(names) => {
                    let total: usize = names.iter().map(|n| n.len() + 1).sum();
                    if size == 0 {
                        return total as isize;
                    }
                    if total > size {
                        set_errno(Errno::Range.code());
                        return -1;
                    }
                    if !list.is_null() {
                        // SAFETY: the C caller's buffer, `size` bytes of
                        // it (size >= the total above).
                        let out = unsafe { core::slice::from_raw_parts_mut(list, size) };
                        let mut at = 0usize;
                        for name in &names {
                            let b = name.as_bytes();
                            out[at..at + b.len()].copy_from_slice(b);
                            out[at + b.len()] = 0;
                            at += b.len() + 1;
                        }
                    }
                    total as isize
                }
                Err(_) => -1,
            },
            None => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// `removexattr(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_removexattr(path: *const u8, name: *const u8) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match (cstr(path), cstr(name)) {
            (Some(p), Some(n)) => match answer(st.removexattr(p, n)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            _ => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// `getcwd(2)`: the buffer, or NULL + errno.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getcwd(buf: *mut u8, size: usize) -> *mut u8 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return core::ptr::null_mut();
            }
        };
        if buf.is_null() || size == 0 {
            set_errno(Errno::InVal.code());
            return core::ptr::null_mut();
        }
        // SAFETY: the C caller's buffer, `size` bytes of it.
        let out = unsafe { core::slice::from_raw_parts_mut(buf, size) };
        match answer(st.getcwd(out)) {
            Ok(_) => buf,
            Err(_) => core::ptr::null_mut(),
        }
    }

    /// `getdents(2)`-shaped: the packed records' byte count (0 =
    /// the end), or -1.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getdents(fd: i32, buf: *mut u8, size: usize) -> isize {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        if buf.is_null() && size > 0 {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let out = if size == 0 {
            &mut []
        } else {
            // SAFETY: non-null C buffer of `size` bytes.
            unsafe { core::slice::from_raw_parts_mut(buf, size) }
        };
        match answer(st.getdents(fd, out)) {
            Ok(n) => n as isize,
            Err(_) => -1,
        }
    }

    // -- the memory row (the v11 word) ----------------------------------

    /// `MAP_FAILED`'s own word — `(void *)-1`, exactly the C row.
    const C_MAP_FAILED: *mut u8 = usize::MAX as *mut u8;

    /// The C `(void *)-1` word for the brk row's refusal.
    const C_BRK_FAILED: *mut u8 = usize::MAX as *mut u8;

    /// `mmap(2)`: the placed VA, `MAP_FAILED` + the errno word on
    /// refusal. `PROT_*`/`MAP_*` are the `mem` module's own musl row.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_mmap(
        addr: usize,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        off: usize,
    ) -> *mut u8 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return C_MAP_FAILED;
            }
        };
        match st.mmap(addr, len, prot, flags, fd, off as u64) {
            Ok(va) => {
                set_errno(0);
                va as *mut u8
            }
            Err(e) => {
                set_errno(e.code());
                C_MAP_FAILED
            }
        }
    }

    /// `munmap(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_munmap(addr: usize, len: usize) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match answer(st.munmap(addr, len)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `mprotect(2)`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_mprotect(addr: usize, len: usize, prot: i32) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match answer(st.mprotect(addr, len, prot)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `msync(2)` — the C+ word: a span inside a live mapping answers
    /// the plain success (the anonymous shared frames ARE the mapping —
    /// nothing to flush; `MS_*` rides accepted-and-inert); an
    /// unmapped span answers `ENOMEM`.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_msync(addr: usize, len: usize, flags: i32) -> i32 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match answer(st.msync(addr, len, flags)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    /// `getpeername(2)`: the stream lane's peer word (the dial's or
    /// the accept's own row — the C surface reads it back).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getpeername(
        fd: i32,
        addr: *mut crate::netsock::SockaddrIn,
        _alen: usize,
    ) -> i32 {
        match state() {
            Ok(st) => {
                let Some(out) = (unsafe { addr.as_mut() }) else {
                    set_errno(Errno::InVal.code());
                    return -1;
                };
                match answer(st.getpeername(fd)) {
                    Ok(Some((ip, port))) => {
                        *out = crate::netsock::SockaddrIn::new(ip, port);
                        0
                    }
                    Ok(None) => {
                        set_errno(Errno::NoTConn.code());
                        -1
                    }
                    Err(_) => -1,
                }
            }
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `getsockname(2)`: the lane's bound port word.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_getsockname(
        fd: i32,
        addr: *mut crate::netsock::SockaddrIn,
        _alen: usize,
    ) -> i32 {
        match state() {
            Ok(st) => {
                let Some(out) = (unsafe { addr.as_mut() }) else {
                    set_errno(Errno::InVal.code());
                    return -1;
                };
                match answer(st.getsockname(fd)) {
                    Ok(port) => {
                        *out = crate::netsock::SockaddrIn::new([0, 0, 0, 0], port as u16);
                        0
                    }
                    Err(_) => -1,
                }
            }
            Err(code) => {
                set_errno(code);
                -1
            }
        }
    }

    /// `brk(2)`: the new break, `(void *)-1` + `ENOMEM` on refusal.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_brk(addr: usize) -> *mut u8 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return C_BRK_FAILED;
            }
        };
        match st.brk(addr) {
            Ok(v) => {
                set_errno(0);
                v as *mut u8
            }
            Err(e) => {
                set_errno(e.code());
                C_BRK_FAILED
            }
        }
    }

    /// `sbrk(2)`: the OLD break on success, `(void *)-1` +
    /// `ENOMEM` on refusal.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_sbrk(incr: isize) -> *mut u8 {
        let mut st = match state() {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return C_BRK_FAILED;
            }
        };
        match st.sbrk(incr) {
            Ok(v) => {
                set_errno(0);
                v as *mut u8
            }
            Err(e) => {
                set_errno(e.code());
                C_BRK_FAILED
            }
        }
    }

    // -- the malloc row: libmalloc's process heap ----------------------
    //
    // The heap is libmalloc's (one per process, shared with libc and
    // Rust code, its own lock). These names stay for C code written
    // against libposix; they only add the errno word.

    fn alloc_answer(p: *mut u8) -> *mut u8 {
        set_errno(if p.is_null() { Errno::NoMem.code() } else { 0 });
        p
    }

    /// `malloc(3)`: `NULL` + `ENOMEM` the refusal word.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_malloc(size: usize) -> *mut u8 {
        alloc_answer(libmalloc::global::malloc(size))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn posix_calloc(n: usize, size: usize) -> *mut u8 {
        alloc_answer(libmalloc::global::calloc(n, size))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn posix_realloc(mem: *mut u8, size: usize) -> *mut u8 {
        let p = libmalloc::global::realloc(mem, size);
        if p.is_null() && size != 0 {
            set_errno(Errno::NoMem.code());
        } else {
            set_errno(0);
        }
        p
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn posix_free(mem: *mut u8) {
        libmalloc::global::free(mem);
    }

    /// `posix_memalign(3)` itself — the C name, not a `posix_` wrapper
    /// of `memalign`: the error number is the answer (`EINVAL`,
    /// `ENOMEM`) and `*memptr` is set only on success. As
    /// posix_spawn's: glibc owns this name on a host build — the export
    /// is the target's alone.
    #[cfg_attr(target_os = "none", unsafe(no_mangle))]
    pub extern "C" fn posix_memalign(memptr: *mut *mut u8, align: usize, size: usize) -> i32 {
        if memptr.is_null() || align < core::mem::size_of::<usize>() || !align.is_power_of_two() {
            return Errno::InVal.code();
        }
        let p = libmalloc::global::aligned_alloc(align, size);
        if p.is_null() {
            return Errno::NoMem.code();
        }
        // SAFETY: the caller's out-pointer.
        unsafe { *memptr = p };
        0
    }

    /// `posix_memalign(3)`: `EINVAL` for an alignment that is not a
    /// power of two at least `sizeof(void *)`, `ENOMEM` for a dry heap.
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_posix_memalign(
        memptr: *mut *mut u8,
        align: usize,
        size: usize,
    ) -> i32 {
        if memptr.is_null() || align < core::mem::size_of::<usize>() || !align.is_power_of_two() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let p = alloc_answer(libmalloc::global::aligned_alloc(align, size));
        if p.is_null() {
            return -1;
        }
        // SAFETY: the caller's out-pointer.
        unsafe { *memptr = p };
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn posix_malloc_usable_size(mem: *mut u8) -> usize {
        libmalloc::global::usable_size(mem)
    }

    /// `mallopt`: the trim threshold only (this dlmalloc port has no
    /// separate mmap threshold — `ENOSYS` for it).
    #[unsafe(no_mangle)]
    pub extern "C" fn posix_mallopt(mmap_threshold: usize, trim_threshold: usize) -> i32 {
        if mmap_threshold != 0 {
            set_errno(Errno::NoSys.code());
            return -1;
        }
        if trim_threshold != 0 {
            libmalloc::global::set_trim_threshold(trim_threshold);
        }
        set_errno(0);
        0
    }

    /// The unit-return row's shared shape (unlink/mkdir/rmdir/chdir).
    fn wrap_unit(
        st: Result<St, i32>,
        path: *const u8,
        f: impl FnOnce(&mut TargetPosix, &str) -> Result<(), Errno>,
    ) -> i32 {
        let mut st = match st {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        match cstr(path) {
            Some(p) => match answer(f(&mut st, p)) {
                Ok(()) => 0,
                Err(_) => -1,
            },
            None => {
                set_errno(Errno::InVal.code());
                -1
            }
        }
    }

    /// The stat row's shared shape.
    fn wrap_stat(
        st: Result<St, i32>,
        path: *const u8,
        out: *mut crate::stat::Stat,
        f: impl FnOnce(
            &mut TargetPosix,
            &str,
            &mut crate::stat::Stat,
        ) -> Result<(), Errno>,
    ) -> i32 {
        let mut st = match st {
            Ok(s) => s,
            Err(code) => {
                set_errno(code);
                return -1;
            }
        };
        if out.is_null() {
            set_errno(Errno::InVal.code());
            return -1;
        }
        let Some(p) = cstr(path) else {
            set_errno(Errno::InVal.code());
            return -1;
        };
        // SAFETY: the C caller's stat buffer (the musl layout's own
        // shape — 144 bytes of it).
        let o = unsafe { &mut *out };
        match answer(f(&mut st, p, o)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }
}

// ---------------------------------------------------------------------------
// The readdir cookie — the server's own word, linked (never mirrored:
// hlfs::sip::siphash13 with the server's fixed key; a resumed listing
// depends on the identity staying identical, so the seam links the
// same implementation the server links).
// ---------------------------------------------------------------------------

/// The listing cookie of a name (the resume anchor — the same word
/// srv-fs's `readdir_cookie` builds; the mirror rule does not apply
/// here because there is no mirror: one implementation, two linkers).
pub fn server_readdir_cookie(name: &str) -> u64 {
    let key: [u8; 16] = [
        0x4d, 0x49, 0x4d, 0x4f, 0x5a, 0x2d, 0x72, 0x65, 0x61, 0x64, 0x64, 0x69, 0x72, 0x2d,
        0x63, 0x6b,
    ];
    match hlfs::sip::siphash13(&key, name.as_bytes()) {
        0 | u64::MAX => 1,
        c => c,
    }
}

/// How an append of `len` bytes rides the scratch page: the opcode, the
/// payload's offset and the bytes this call takes. A full page is
/// APPEND's own frame; anything shorter needs APPEND_BUF's length
/// header, which leaves `PAGE - 8` bytes for the payload.
fn append_shape(len: usize) -> (u64, usize, usize) {
    if len >= PAGE {
        return (fs::FS_OP_APPEND, 0, PAGE);
    }
    let at = fs::FS_WRITE_BUF_HEADER;
    (fs::FS_OP_APPEND_BUF, at, len.min(PAGE - at))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// io_chunk hands `append` a page or more: every length must fit the
    /// scratch page and make progress.
    #[test]
    fn an_append_of_any_length_fits_the_page() {
        for len in [1, 4087, 4088, 4089, 4095, 4096, 4097, 65536] {
            let (opcode, at, n) = append_shape(len);
            assert!(n > 0 && n <= len && at + n <= PAGE, "{len}");
            assert_eq!(opcode == fs::FS_OP_APPEND, at == 0 && n == PAGE, "{len}");
        }
        assert_eq!(append_shape(4088), (fs::FS_OP_APPEND_BUF, 8, 4088));
    }

    /// The linked cookie is the server's own word (the same
    /// implementation, the same key — the integration battery drives
    /// the resumed listings end to end).
    #[test]
    fn the_cookie_is_the_servers_own_word() {
        let a = server_readdir_cookie("mimoza");
        let b = server_readdir_cookie("mimoza");
        assert_eq!(a, b);
        assert_ne!(server_readdir_cookie("a"), server_readdir_cookie("b"));
    }
}
