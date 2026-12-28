//! The kernel side of the seams: one connected session with one page.


use fsabi as fs;
use npkg_server::{Sent, ServerIo, WorkerIo};
use npkg_store::FsError;
use pkgabi::{PKG_FRAME_SIZE, VOID_CAP};

use crate::fs_client::{FsClient, FsWire, PAGE};
use crate::keys_client::{KeysClient, KeysWire};
use crate::nomad::SysResult;
use crate::nomad::abi::code;
use crate::nomad::cap::{self, CapHandle, CapKind, Rights};
use crate::nomad::caps::{handle_of, kind_of};
use crate::nomad::session::ClientSession;
use crate::nomad::tranche::{ROLE_POOL, ROLE_SELF_AS, ROLE_SERVICE, Tranche};
use crate::nomad::wire::MsgRegs;
use crate::nomad::{self, ipc, mem};
use crate::pkg_client::{PkgClient, PkgWire};

const VOID: CapHandle = CapHandle(VOID_CAP as usize);

/// Where one connection maps its ring and its page. Connections open at the
/// same time take different lanes.
#[derive(Clone, Copy)]
pub struct Lane {
    ring: usize,
    page: usize,
}

const fn lane(n: usize) -> Lane {
    let base = 0x0000_6000_0000_0000 + (n << 32);
    Lane { ring: base, page: base + 0x1_0000 }
}

pub const LANE_FS: Lane = lane(0);
pub const LANE_KEYS: Lane = lane(1);
pub const LANE_PKG: Lane = lane(2);
/// The second pair of `srv-pkg`: its worker's own.
pub const LANE_WORKER_FS: Lane = lane(3);
pub const LANE_WORKER_KEYS: Lane = lane(4);
/// A client's own FS session, for the length of one read by the worker.
const LANE_CLIENT_FS: Lane = lane(5);
/// Where the front maps a client's frame for one read or write.
const FRAME_WINDOW: usize = 0x0000_6100_0000_0000;

/// The process's own pool and address space, conveyed in the tranche.
#[derive(Clone, Copy)]
pub struct Own {
    pub pool: CapHandle,
    pub aspace: CapHandle,
}

impl Own {
    pub fn from_tranche(t: &Tranche<'_>) -> Option<Self> {
        Some(Self {
            pool: handle_of(t.first(ROLE_POOL)?.handle),
            aspace: handle_of(t.first(ROLE_SELF_AS)?.handle),
        })
    }
}

/// The sender of the service whose brand is `brand` (the badge's low half).
pub fn service(t: &Tranche<'_>, brand: u64) -> Option<u64> {
    t.all(ROLE_SERVICE).find(|e| e.badge as u32 == brand as u32).map(|e| e.handle)
}

/// The sender of `srv-pkg` the process manager gave this program, under the
/// program's own badge.
pub fn pkg_service(t: &Tranche<'_>) -> Option<u64> {
    t.all(ROLE_SERVICE).find(|e| pkgabi::is_app(e.badge)).map(|e| e.handle)
}

pub struct PageConn {
    session: Option<ClientSession>,
    own: Own,
    page: CapHandle,
    va: usize,
    tag: u64,
}

pub type NomadFs = FsClient<PageConn>;
pub type NomadKeys = KeysClient<PageConn>;
pub type NomadPkg = PkgClient<PageConn>;

impl PageConn {
    /// Connects to the server behind the sender `service` (a cap word). Two
    /// connections must not hold one lane at the same time.
    pub fn open(service: u64, own: Own, lane: Lane) -> Option<Self> {
        let page = match mem::mem_alloc_kind(own.pool, CapKind::Ref, 0) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return None,
        };
        let rights = Rights::READ.union(Rights::WRITE);
        if let SysResult::Err(_) = mem::mem_map(page, CapKind::Owned, own.aspace, CapKind::Ref, lane.page, rights) {
            let _ = cap::cap_destroy_owned(page);
            return None;
        }
        // From here `Drop` undoes the page.
        let mut conn = Self { session: None, own, page, va: lane.page, tag: 0 };
        conn.session = Some(
            ClientSession::connect_conveyed(
                handle_of(service),
                kind_of(service),
                own.pool,
                own.aspace,
                lane.ring,
            )
            .ok()?,
        );
        Some(conn)
    }

    /// A one-shot reference to the page, moved to the server with the call.
    fn page_ref(&self) -> Option<CapHandle> {
        let rights = Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER);
        match cap::cap_mint(self.page, CapKind::Owned, rights, 0) {
            SysResult::Ok(h) => Some(CapHandle(h)),
            SysResult::Err(_) => None,
        }
    }

    /// One call: `[op, a, b]` and at most one cap, which it consumes. Answers
    /// `[tag, status, r0, r1]`. No word in use here answers with a cap: one that
    /// comes anyway is dropped.
    pub fn exchange(&mut self, [op, a, b]: [u64; 3], cap0: Option<CapHandle>) -> Option<[u64; 4]> {
        self.tag = self.tag.wrapping_add(1);
        let mut msg = MsgRegs::ZEROED;
        msg.r[1..5].copy_from_slice(&[op, self.tag, a, b]);
        let mut back = [VOID; 4];
        let sent = self.session.as_mut()?.call(&mut msg, &[cap0.unwrap_or(VOID), VOID, VOID, VOID], &mut back);
        if sent.is_err() {
            if let Some(cap) = cap0 {
                let _ = cap::cap_destroy(cap);
            }
            return None;
        }
        for cap in back {
            if cap != VOID {
                let _ = cap::cap_destroy(cap);
            }
        }
        (msg.r[1] == self.tag).then_some([msg.r[1], msg.r[2], msg.r[3], msg.r[4]])
    }

    fn exchange_page(&mut self, words: [u64; 3], with_page: bool) -> Option<[u64; 4]> {
        let page = if with_page { Some(self.page_ref()?) } else { None };
        self.exchange(words, page)
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the page is mapped read-write at `va` until `Drop`, and the
        // server writes it only inside `exchange`, which borrows `self` mutably.
        unsafe { core::slice::from_raw_parts(self.va as *const u8, PAGE) }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in `bytes`.
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, PAGE) }
    }
}

impl Drop for PageConn {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            session.disconnect(self.own.aspace, CapKind::Ref);
        }
        let _ = mem::mem_unmap_kind(self.own.aspace, CapKind::Ref, self.va, PAGE);
        let _ = cap::cap_destroy_owned(self.page);
    }
}

impl FsWire for PageConn {
    fn call(&mut self, op: u64, handle: u64, offset: u64, with_page: bool) -> Result<fs::Reply, FsError> {
        let words = self
            .exchange_page([op, handle, offset], with_page)
            .ok_or_else(|| FsError::Io("no answer from srv-fs".into()))?;
        Ok(fs::Reply::decode(&words, &[VOID_CAP; 4]))
    }

    fn page(&self) -> &[u8] {
        self.bytes()
    }

    fn page_mut(&mut self) -> &mut [u8] {
        self.bytes_mut()
    }
}

impl KeysWire for PageConn {
    fn call(&mut self, op: u64, a: u64, b: u64, with_page: bool) -> Option<[u64; 3]> {
        let [_, status, r0, r1] = self.exchange_page([op, a, b], with_page)?;
        Some([status, r0, r1])
    }

    fn page_mut(&mut self) -> &mut [u8] {
        self.bytes_mut()
    }
}

impl PkgWire for PageConn {
    fn call(&mut self, op: u64, a: u64, b: u64, with_page: bool) -> Option<[u64; 3]> {
        KeysWire::call(self, op, a, b, with_page)
    }

    fn give(&mut self, op: u64, cap: u64) -> Option<[u64; 3]> {
        let [_, status, r0, r1] = self.exchange([op, 0, 0], Some(handle_of(cap)))?;
        Some([status, r0, r1])
    }

    fn page(&self) -> &[u8] {
        self.bytes()
    }

    fn page_mut(&mut self) -> &mut [u8] {
        self.bytes_mut()
    }
}

/// UTC in the certificates' epoch (nanoseconds since 1601); `None` until
/// `srv-timer` has read the RTC. std's clock would panic where there is none.
pub fn now_1601_ns() -> Option<u64> {
    const UNIX_TO_1601_NS: u64 = 11_644_473_600 * 1_000_000_000;
    match nomad::time::time_realtime() {
        SysResult::Ok(ns) if ns != 0 => (ns as u64).checked_add(UNIX_TO_1601_NS),
        _ => None,
    }
}

/// The effects of `srv-pkg`'s front on what its clients convey.
pub struct NomadServerIo {
    pub own: Own,
    /// Our own sender to `srv-fs`.
    pub fs: u64,
}

impl NomadServerIo {
    /// Maps the client's frame for the length of `f`.
    fn with_frame(&self, cap: u64, rights: Rights, f: impl FnOnce(*mut u8)) -> Result<(), ()> {
        let (handle, kind) = (handle_of(cap), kind_of(cap));
        let mut info = [0u8; 32];
        match cap::cap_info(handle, kind, info.as_mut_ptr() as usize, info.len()) {
            SysResult::Ok(_) if cap::parse_cap_info(&info).object_type == cap::kobj::FRAME_RANGE as u64 => {}
            _ => return Err(()),
        }
        match mem::mem_map(handle, kind, self.own.aspace, CapKind::Ref, FRAME_WINDOW, rights) {
            SysResult::Ok(_) => {}
            SysResult::Err(_) => return Err(()),
        }
        f(FRAME_WINDOW as *mut u8);
        let _ = mem::mem_unmap_kind(self.own.aspace, CapKind::Ref, FRAME_WINDOW, PKG_FRAME_SIZE);
        Ok(())
    }
}

impl ServerIo for NomadServerIo {
    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<usize, ()> {
        let n = out.len().min(PKG_FRAME_SIZE);
        self.with_frame(cap, Rights::READ, |window| {
            // The client may write meanwhile: the copy is volatile.
            for (i, byte) in out[..n].iter_mut().enumerate() {
                // SAFETY: a frame covers at least the one page `n` stays within.
                *byte = unsafe { window.add(i).read_volatile() };
            }
        })?;
        Ok(n)
    }

    fn write_frame(&mut self, cap: u64, data: &[u8]) -> Result<(), ()> {
        if data.len() > PKG_FRAME_SIZE {
            return Err(());
        }
        self.with_frame(cap, Rights::READ.union(Rights::WRITE), |window| {
            for (i, byte) in data.iter().enumerate() {
                // SAFETY: as in `read_frame`; the mapping is writable.
                unsafe { window.add(i).write_volatile(*byte) };
            }
        })
    }

    fn drop_cap(&mut self, cap: u64) {
        let _ = match kind_of(cap) {
            CapKind::Owned => cap::cap_destroy_owned(handle_of(cap)),
            CapKind::Ref => cap::cap_destroy(handle_of(cap)),
        };
    }

    fn is_fs(&mut self, cap: u64) -> bool {
        // The same channel, whatever the badges.
        let same = cap::cap_same(handle_of(cap), kind_of(cap), handle_of(self.fs), kind_of(self.fs));
        matches!(same, SysResult::Ok(1))
    }

    fn send_word(&mut self, cap: u64, word: u64) -> Sent {
        match ipc::ipc_try_send(handle_of(cap), kind_of(cap), word as usize) {
            SysResult::Ok(_) => Sent::Yes,
            SysResult::Err(code::IPC_WOULD_BLOCK) => Sent::Full,
            SysResult::Err(_) => Sent::Dead,
        }
    }

    fn now_ns(&self) -> Option<u64> {
        now_1601_ns()
    }
}

/// The worker's access to the clients' files: a connection of its own to
/// `srv-fs`, under the client's badge. The handle is the client's, and only the
/// client's rights apply.
pub struct NomadWorkerIo {
    pub own: Own,
}

impl NomadWorkerIo {
    fn session(&self, fs: u64) -> Result<NomadFs, FsError> {
        let conn = PageConn::open(fs, self.own, LANE_CLIENT_FS);
        conn.map(FsClient::new).ok_or_else(|| FsError::Io("the client's files cannot be reached".into()))
    }
}

impl WorkerIo for NomadWorkerIo {
    fn client_file_size(&mut self, fs: u64, handle: u64) -> Result<u64, FsError> {
        self.session(fs)?.handle_size(handle)
    }

    fn read_client_file(
        &mut self,
        fs: u64,
        handle: u64,
        max: u64,
        step: &mut dyn FnMut(u64) -> bool,
    ) -> Result<Vec<u8>, FsError> {
        self.session(fs)?.read_handle(handle, max as usize, step)
    }

    fn now_ns(&self) -> Option<u64> {
        now_1601_ns()
    }
}
