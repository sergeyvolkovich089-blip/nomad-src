//! Native FS_ABI client. One session and an exclusive scratch page per
//! process, and from its first long read or write on an area the server
//! fills and empties without a frame going with every page. The runtime serializes access for every native language PAL.
pub use fsabi as wire;

use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::host::OneOf;
use nomad::{
    SysResult, cap, mem,
    session::ClientSession,
    tranche::{ROLE_SELF_AS, ROLE_SERVICE},
    wire::MsgRegs,
};
use wire::{Reply, VOID_CAP};

pub const PAGE: usize = 4096;
const RING_VA: usize = 0x0000_4001_0000_0000;
const SCRATCH_OFFSET: usize = 0x10000;
const WINDOW_OFFSET: usize = 0x20000;
const DATA_OFFSET: usize = 0x30000;
const DATA_BYTES: usize = wire::FS_DATA_MAX_PAGES as usize * PAGE;
const VOID: CapHandle = CapHandle(VOID_CAP as usize);
const IO: u64 = wire::FS_E_IO;

fn value(r: SysResult) -> Result<usize, u64> {
    match r {
        SysResult::Ok(v) => Ok(v),
        SysResult::Err(_) => Err(IO),
    }
}

/// This client is process-wide; construction is private to the PAL's
/// singleton. All operations require exclusive access.
pub struct Client {
    session: ClientSession,
    aspace: CapHandle,
    scratch: CapHandle,
    scratch_va: usize,
    window_va: usize,
    data_va: usize,
    data: Data,
    tag: u64,
    broken: bool,
}

/// The area shared with the server.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Data {
    Unasked,
    /// The server takes none: a page a call.
    Refused,
    Bound(usize),
}

impl Client {
    /// # Safety
    /// At most one live client may use the runtime's fixed mapping range.
    unsafe fn connect(base: usize) -> Result<Self, u64> {
        let scratch_va = base + SCRATCH_OFFSET;
        let window_va = base + WINDOW_OFFSET;
        let data_va = base + DATA_OFFSET;
        let t = crate::tranche().ok_or(wire::FS_E_UNSUPPORTED)?;
        let service = t
            .all(ROLE_SERVICE)
            .find(|e| e.badge as u32 == wire::FS_SERVICE_BRAND as u32)
            .ok_or(wire::FS_E_UNSUPPORTED)?;
        let pool = CapHandle(t.heap_pool().ok_or(IO)?.handle as usize);
        let aspace = CapHandle(t.first(ROLE_SELF_AS).ok_or(IO)?.handle as usize);
        let session = ClientSession::connect_conveyed(
            CapHandle(service.handle as usize),
            CapKind::Ref,
            pool,
            aspace,
            base,
        )
        .map_err(|_| IO)?;
        let scratch = match value(mem::mem_alloc_kind(pool, CapKind::Ref, 0)) {
            Ok(h) => CapHandle(h),
            Err(e) => {
                session.disconnect(aspace, CapKind::Ref);
                return Err(e);
            }
        };
        if let Err(e) = value(mem::mem_map(
            scratch,
            CapKind::Owned,
            aspace,
            CapKind::Ref,
            scratch_va,
            Rights::READ.union(Rights::WRITE),
        )) {
            let _ = cap::cap_destroy_owned(scratch);
            session.disconnect(aspace, CapKind::Ref);
            return Err(e);
        }
        Ok(Self {
            session,
            aspace,
            scratch,
            scratch_va,
            window_va,
            data_va,
            data: Data::Unasked,
            tag: 1,
            broken: false,
        })
    }

    pub fn page(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.scratch_va as *const u8, PAGE) }
    }
    pub fn page_mut(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.scratch_va as *mut u8, PAGE) }
    }

    pub fn strings(&mut self, first: &str, second: Option<&str>) -> Result<(), u64> {
        if first.as_bytes().contains(&0) || second.is_some_and(|s| s.as_bytes().contains(&0)) {
            return Err(wire::FS_E_BAD_PATH);
        }
        let n = first.len() + 1 + second.map_or(0, |s| s.len() + 1);
        if n > PAGE {
            return Err(wire::FS_E_NAME_TOO_LONG);
        }
        let page = self.page_mut();
        page[..first.len()].copy_from_slice(first.as_bytes());
        page[first.len()] = 0;
        if let Some(s) = second {
            page[first.len() + 1..n - 1].copy_from_slice(s.as_bytes());
            page[n - 1] = 0;
        }
        Ok(())
    }

    fn request(
        &mut self,
        opcode: u64,
        handle: u64,
        offset: u64,
        frame: Option<CapHandle>,
    ) -> Result<Reply, u64> {
        if self.broken {
            return Err(IO);
        }
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        let mut msg = MsgRegs::ZEROED;
        msg.r[1..5].copy_from_slice(&[opcode, tag, handle, offset]);
        let mut caps = [VOID; 4];
        if let Some(frame) = frame {
            caps[0] = CapHandle(value(cap::cap_mint(
                frame,
                CapKind::Owned,
                Rights::READ
                    .union(Rights::WRITE)
                    .union(Rights::MAP)
                    .union(Rights::TRANSFER),
                0,
            ))?);
        }
        let mut reply_caps = [VOID; 4];
        if self.session.call(&mut msg, &caps, &mut reply_caps).is_err() {
            if frame.is_some() {
                let _ = cap::cap_destroy(caps[0]);
            }
            // Handles belong to this generation. Never silently reconnect
            // and accidentally use an old handle against another session.
            self.broken = true;
            return Err(IO);
        }
        let reply = Reply::decode(
            &[msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
            &[reply_caps[0].0 as u64, VOID_CAP, VOID_CAP, VOID_CAP],
        );
        for c in &reply_caps[1..] {
            if *c != VOID {
                let _ = cap::cap_destroy(*c);
            }
        }
        if reply.tag != tag || reply.status != wire::FS_OK || self.session.generation() != 0 {
            if reply.window_cap != VOID_CAP {
                let _ = cap::cap_destroy(CapHandle(reply.window_cap as usize));
            }
            if reply.tag != tag || self.session.generation() != 0 {
                self.broken = true;
                return Err(IO);
            }
            return Err(reply.status);
        }
        Ok(reply)
    }

    pub fn call(
        &mut self,
        opcode: u64,
        handle: u64,
        offset: u64,
        frame: bool,
    ) -> Result<Reply, u64> {
        let r = self.request(opcode, handle, offset, frame.then_some(self.scratch))?;
        if r.window_cap != VOID_CAP {
            let _ = cap::cap_destroy(CapHandle(r.window_cap as usize));
            return Err(IO);
        }
        Ok(r)
    }

    /// A session of its own, to read only: the caller's capability.
    pub(crate) fn read_door(&mut self) -> Result<u64, u64> {
        let door = self.request(wire::FS_OP_CLONE_READ_SESSION, 0, 0, None)?.window_cap;
        if door == VOID_CAP { Err(IO) } else { Ok(door) }
    }

    /// How many of `bytes` the shared area takes; `None`: a page a call.
    /// Only a transfer longer than a page asks for the area.
    fn data_room(&mut self, bytes: usize) -> Option<usize> {
        if self.data == Data::Unasked && bytes > PAGE {
            self.data = self.bind_data().map_or(Data::Refused, Data::Bound);
        }
        match self.data {
            Data::Bound(room) => Some(bytes.min(room)),
            _ => None,
        }
    }

    fn bind_data(&mut self) -> Option<usize> {
        let pool = CapHandle(crate::tranche()?.heap_pool()?.handle as usize);
        let order = wire::FS_DATA_MAX_PAGES.trailing_zeros() as usize;
        let frame = CapHandle(value(mem::mem_alloc_kind(pool, CapKind::Ref, order)).ok()?);
        let both = Rights::READ.union(Rights::WRITE);
        let mapped = value(mem::mem_map(frame, CapKind::Owned, self.aspace, CapKind::Ref, self.data_va, both)).is_ok();
        let bound = if mapped { self.request(wire::FS_OP_BIND_DATA, 0, 0, Some(frame)).ok() } else { None };
        let room = bound.map_or(0, |r| (r.result0 as usize).min(DATA_BYTES));
        if room == 0 {
            if mapped {
                let _ = mem::mem_unmap_kind(self.aspace, CapKind::Ref, self.data_va, DATA_BYTES);
            }
            let _ = cap::cap_destroy_owned(frame);
            return None;
        }
        Some(room)
    }

    pub fn read(&mut self, handle: u64, offset: u64, out: &mut [u8]) -> Result<usize, u64> {
        if out.is_empty() {
            return Ok(0);
        }
        if let Some(want) = self.data_room(out.len())
            && let Some(word) = wire::data_arg(handle, want as u32)
        {
            let n = self.call(wire::FS_OP_READ_DATA, word, offset, false)?.result0 as usize;
            if n > want {
                return Err(IO);
            }
            // SAFETY: the bound area is ours for the client's life, and the
            // server fills it only during a call.
            out[..n].copy_from_slice(unsafe { core::slice::from_raw_parts(self.data_va as *const u8, n) });
            return Ok(n);
        }
        let r = self.request(wire::FS_OP_READ, handle, offset, Some(self.scratch))?;
        if r.result0 > PAGE as u64 {
            if r.window_cap != VOID_CAP { let _ = cap::cap_destroy(CapHandle(r.window_cap as usize)); }
            return Err(IO);
        }
        let n = (r.result0 as usize).min(out.len());
        if r.window_cap != VOID_CAP {
            let window = CapHandle(r.window_cap as usize);
            let mapped = value(mem::mem_map(
                window,
                CapKind::Ref,
                self.aspace,
                CapKind::Ref,
                self.window_va,
                Rights::READ,
            ));
            if mapped.is_ok() {
                out[..n].copy_from_slice(unsafe {
                    core::slice::from_raw_parts(self.window_va as *const u8, n)
                });
                if value(mem::mem_unmap_kind(
                    self.aspace,
                    CapKind::Ref,
                    self.window_va,
                    PAGE,
                ))
                .is_err()
                {
                    self.broken = true;
                }
            }
            let _ = cap::cap_destroy(window);
            mapped?;
        } else {
            out[..n].copy_from_slice(&self.page()[..n]);
        }
        Ok(n)
    }

    pub fn write(
        &mut self,
        handle: u64,
        offset: u64,
        data: &[u8],
        append: bool,
    ) -> Result<(usize, u64), u64> {
        if data.is_empty() {
            return Ok((0, offset));
        }
        if !append
            && let Some(n) = self.data_room(data.len())
            && let Some(word) = wire::data_arg(handle, n as u32)
        {
            // SAFETY: as in `read`.
            unsafe { core::slice::from_raw_parts_mut(self.data_va as *mut u8, n) }.copy_from_slice(&data[..n]);
            let wrote = self.call(wire::FS_OP_WRITE_DATA, word, offset, false)?.result0;
            if wrote > n as u64 {
                return Err(IO);
            }
            return Ok((wrote as usize, offset.checked_add(wrote).ok_or(IO)?));
        }
        let n = data.len().min(PAGE - 8);
        self.page_mut()[..8].copy_from_slice(&(n as u64).to_le_bytes());
        self.page_mut()[8..8 + n].copy_from_slice(&data[..n]);
        let r = self.call(
            if append {
                wire::FS_OP_APPEND_BUF
            } else {
                wire::FS_OP_WRITE_BUF
            },
            handle,
            offset,
            true,
        )?;
        if r.result0 > n as u64 {
            return Err(IO);
        }
        Ok((
            r.result0 as usize,
            if append {
                r.result1
            } else {
                offset.checked_add(r.result0).ok_or(IO)?
            },
        ))
    }
}

// The scratch page, handles and ring have one owner per process. No PAL
// may retain a slice of page() beyond its closure.
pub(crate) struct SessionSlot {
    base: usize,
    session: Option<Result<Client, u64>>,
}
pub(crate) static SESSION: OneOf<crate::lock::Lock<SessionSlot>> = OneOf::new(crate::lock::Lock::new(SessionSlot {
    base: RING_VA, session: None,
}));

/// # Safety
/// In the child of a fork: the session is the parent's, and is not closed.
pub(crate) unsafe fn reset_after_fork() {
    let base = SESSION.with_for(core::time::Duration::ZERO, |s| s.base).unwrap_or(RING_VA);
    unsafe { SESSION.renew(SessionSlot { base, session: None }) };
}

#[doc(hidden)]
pub fn set_base(base: usize) {
    SESSION.with(|s| {
        if s.session.is_none() { s.base = base; }
    });
}

pub fn with<T>(f: impl FnOnce(&mut Client) -> Result<T, u64>) -> Result<T, u64> {
    SESSION.with(|s| {
        if s.session.is_none() {
            s.session = Some(unsafe { Client::connect(s.base) });
        }
        match s.session.as_mut().unwrap() {
            Ok(c) => f(c),
            Err(e) => Err(*e),
        }
    })
}

/// A runtime-only error (not an FS wire status).
pub const E_LOOP: u64 = u64::MAX;
#[derive(Clone, Copy, Debug)]
pub struct Node { pub handle: u64, pub kind: u8, pub size: u64 }

fn close(c: &mut Client, h: u64) {
    let _ = c.call(wire::FS_OP_CLOSE, h, 0, false);
}
fn open_exact(c: &mut Client, abs: &str) -> Result<Node, u64> {
    c.strings(abs, None)?;
    let h = c.call(wire::FS_OP_OPEN_BUF, 0, 0, true)?.result0;
    let attr = c.call(wire::FS_OP_STAT, h, 0, true).and_then(|_| {
        let (info, _) = wire::Stat::decode(c.page()).ok_or(IO)?;
        Ok(Node { handle: h, kind: info.kind, size: info.size })
    });
    if attr.is_err() { close(c, h); }
    attr
}

/// Traverse absolute UTF-8 paths in namespace order, resolving links
/// before dot/dotdot. Output is NUL terminated, and on a missing *last*
/// component it also contains the canonical name suitable for creation.
/// A failed intermediate component is not a creatable final name.
pub fn resolve(abs: &str, follow: bool, out: &mut [u8; PAGE], missing: &mut bool) -> Result<Node, u64> {
    *missing = false;
    if !abs.starts_with('/') || abs.as_bytes().contains(&0) { return Err(wire::FS_E_BAD_PATH); }
    if abs.len() >= PAGE { return Err(wire::FS_E_NAME_TOO_LONG); }
    with(|c| {
        let mut pending = [0u8; PAGE];
        let mut target = [0u8; PAGE];
        pending[..abs.len()].copy_from_slice(abs.as_bytes());
        let mut end = abs.len();
        let mut pos = 0;
        let mut len = 1;
        let mut hops = 0;
        out[0] = b'/';
        out[1] = 0;
        loop {
            while pos < end && pending[pos] == b'/' { pos += 1; }
            if pos == end {
                return open_exact(c, core::str::from_utf8(&out[..len]).map_err(|_| IO)?);
            }
            let start = pos;
            while pos < end && pending[pos] != b'/' { pos += 1; }
            let component = &pending[start..pos];
            let more = pos != end;
            if component == b"." { continue; }
            if component == b".." {
                if len > 1 {
                    len = out[..len].iter().rposition(|b| *b == b'/').unwrap().max(1);
                }
                out[len] = 0;
                continue;
            }
            let n = component.len();
            if n > wire::FS_NAME_MAX || len + usize::from(len > 1) + n >= PAGE {
                return Err(wire::FS_E_NAME_TOO_LONG);
            }
            let parent = len;
            if len > 1 { out[len] = b'/'; len += 1; }
            out[len..len + n].copy_from_slice(component);
            len += n;
            out[len] = 0;
            let path = core::str::from_utf8(&out[..len]).map_err(|_| wire::FS_E_BAD_PATH)?;
            let node = match open_exact(c, path) {
                Ok(node) => node,
                Err(e) => {
                    *missing = e == wire::FS_E_NOT_FOUND && !more;
                    return Err(e);
                }
            };
            if node.kind == wire::FS_KIND_SYMLINK && (follow || more) {
                hops += 1;
                let result = if hops > 40 { Err(E_LOOP) }
                    else if node.size >= PAGE as u64 { Err(wire::FS_E_NAME_TOO_LONG) }
                    else { c.read(node.handle, 0, &mut target[..PAGE - 1]) };
                close(c, node.handle);
                let got = result?;
                let n = target[..got].iter().position(|b| *b == 0).unwrap_or(got);
                if n == 0 { return Err(wire::FS_E_NOT_FOUND); }
                core::str::from_utf8(&target[..n]).map_err(|_| wire::FS_E_BAD_PATH)?;
                if n + end - pos >= PAGE { return Err(wire::FS_E_NAME_TOO_LONG); }
                pending.copy_within(pos..end, n);
                pending[..n].copy_from_slice(&target[..n]);
                end = n + end - pos;
                pos = 0;
                len = if target[0] == b'/' { 1 } else { parent };
                out[len] = 0;
            } else if !more {
                return Ok(node);
            } else {
                close(c, node.handle);
                if node.kind != wire::FS_KIND_DIR { return Err(wire::FS_E_NOT_DIR); }
            }
        }
    })
}

/// Validate the directory in the caller's namespace before changing cwd.
pub fn chdir(path: &str) -> Result<(), u64> {
    let mut abs = [0u8; PAGE];
    let len = crate::process::absolute(path, &mut abs)?;
    let mut canonical = [0u8; PAGE];
    let node = resolve(core::str::from_utf8(&abs[..len]).map_err(|_| IO)?,
                       true, &mut canonical, &mut false)?;
    with(|c| c.call(wire::FS_OP_CLOSE, node.handle, 0, false).map(|_| ()))?;
    if node.kind != wire::FS_KIND_DIR { return Err(wire::FS_E_NOT_DIR); }
    let len = canonical.iter().position(|b| *b == 0).ok_or(IO)?;
    let path = core::str::from_utf8(&canonical[..len]).map_err(|_| IO)?;
    crate::process::replace_cwd(path);
    Ok(())
}
