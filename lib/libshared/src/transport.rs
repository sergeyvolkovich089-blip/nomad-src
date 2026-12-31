//! The two transport seams the real adapters speak over (the house
//! rule — one swap point per changeable part).
//!
//! Every effect the adapters cause goes through one of these traits —
//! the seams decide *what* to do, these decide *how it reaches the
//! world*. The `Real*` implementations speak the **nomad** kernel
//! through libnomad (they compile everywhere, run only on the target
//! — the QEMU path); the `fake::*` twins replay scripted worlds on
//! the host, so the adapters' dialogue logic (opcodes, slots, tags,
//! the window math) is host-tested without QEMU.
//!
//! ## The port's seam reshape (the old register-file funnel → typed
//! verbs)
//!
//! The old kernel's transport was one raw trap (`SYS_*` + a
//! ten-register file, `invoke(op, msg)`); nomad has no such funnel —
//! its verbs are typed syscalls with different argument shapes. The
//! seam follows (the srv-dev `KernelSeam` discipline): one typed
//! method per nomad verb the placement and the FS window need, the
//! fakes recording by method. The reshape map (pinned by the host
//! tests):
//!
//! | old Mimoza syscall | the typed seam today |
//! |---|---|
//! | `SYS_POOL_ALLOC(pool, order)` → (cap, phys) | [`KernelTransport::draw`] → `MEM_ALLOC(pool, 0)` (the frame cap alone — no phys base exists; the second word is an opaque placement key, see the trait's docs) |
//! | `SYS_MAP(proc, virt, phys, pages, flags, frame)` | [`KernelTransport::map`] → `MEM_MAP(frame, as, va, rights)` — the whole range, keyed by VA |
//! | `SYS_UNMAP(proc, phys)` | [`KernelTransport::unmap`] → `MEM_UNMAP(as, va, len)` keyed by VA |
//! | `SYS_FRAME_DESTROY(frame)` | [`KernelTransport::destroy`] → `CAP_DESTROY_OWNED(frame)` |
//! | `SYS_FRAME_INFO(frame)` → (phys, pages) | **kernel gap** (PORT.md — frame geometry): the window's length rides the protocol (the FS `READ_WINDOW` reply's `result0`), the mapping's coverage the kernel's own `MEM_MAP` check — a window that lies about its coverage refuses at the map, never a guess |
//!
//! The FS half keeps the CALL shape (the wire dialogue is protocol,
//! not kernel): the Real client is one connected
//! [`nomad::session::ClientSession`] per service cap — the ring +
//! doorbell + cap-train hybrid, the gio-device real client's shape.

use nomad::cap::{CapHandle, CapKind, Rights};

use nomad::mem;
use nomad::session::ClientSession;
use nomad::wire::{MsgRegs, VOID_CAP};
use nomad::SysResult;

/// The kernel half: the placement's typed verbs — one method per
/// nomad verb the open/close paths drive.
///
/// The placement **key** (the old `phys` word): nomad keys mappings
/// by VA and draws have no phys base to answer — the second word of
/// [`KernelTransport::draw`] is an opaque cookie the caller passes
/// back to [`KernelTransport::map`] verbatim. The Real adapter spells
/// it as the drawn frame's own handle (the one word every later verb
/// can key on); the host mock keeps its own monotonic words. The core
/// treats it opaquely — it never interprets it.
pub trait KernelTransport {
    /// Draws one zeroed page: `(frame cap, placement key)`.
    fn draw(&mut self) -> Result<(u64, u64), u64>;
    /// Maps `frame`'s whole range at `va` (`pages` = the span the
    /// caller vouches for; a range that does not cover it refuses).
    fn map(&mut self, frame: u64, key: u64, va: u64, pages: u64, writable: bool)
        -> Result<(), u64>;
    fn protect_readonly(&mut self, va: u64, len: u64) -> Result<(), u64>;
    /// Maps one final page with the ELF segment permissions.
    fn map_page(&mut self, frame: u64, key: u64, va: u64, flags: u64) -> Result<(), u64> {
        self.map(frame, key, va, 1, flags & crate::memory::WRITE_FLAG != 0)
    }
    /// Maps pages `[first, first + pages)` of `frame`'s window at `va`
    /// with the ELF flags (`MEM_MAP_RANGE`, 2026-12-08). Unsupported by
    /// default: the caller falls back to page grants.
    fn map_run(&mut self, _frame: u64, _first: u64, _pages: u64, _va: u64, _flags: u64) -> Result<(), u64> {
        Err(1)
    }
    /// Closes a reference received from FS without revoking the object.
    fn close_ref(&mut self, _cap: u64) -> Result<(), u64> { Ok(()) }
    /// Removes the mapping at `va` (`pages` = its span).
    fn unmap(&mut self, va: u64, pages: u64) -> Result<(), u64>;
    /// Destroys the frame capability (the kernel's revoke: every
    /// capability to the frame in every task space, the frames back
    /// to the allocator, the pool's refund).
    fn destroy(&mut self, frame: u64) -> Result<(), u64>;
}

/// The FS half: one CALL to the FS endpoint — the four data and four
/// cap slots in, the raw return word plus the reply's slots out.
pub trait FsTransport {
    fn call(&mut self, fs_cap: u64, data: [u64; 4], caps: [u64; 4])
        -> (u64, [u64; 4], [u64; 4]);
}

// ---------------------------------------------------------------------------
// The Real adapters (nomad target only)
// ---------------------------------------------------------------------------

/// The real kernel adapter: the placement verbs over the nomad
/// syscalls, against the process's own pool and AS caps. **Runs only
/// on the nomad target** — the syscall stubs mean something else on a
/// host OS.
///
pub struct RealKernel {
    pool: u64,
    as_cap: u64,
}

impl RealKernel {
    pub fn new(pool: u64, as_cap: u64) -> Self {
        Self { pool, as_cap }
    }

    fn map_rights(&mut self, frame: u64, va: u64, rights: Rights) -> Result<(), u64> {
        match mem::mem_map(
            nomad::caps::handle_of(frame), nomad::caps::kind_of(frame),
            nomad::caps::handle_of(self.as_cap), nomad::caps::kind_of(self.as_cap),
            va as usize, rights,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c as u64),
        }
    }
}

pub(crate) fn frame_info(frame: u64) -> Result<nomad::cap::CapInfo, u64> {
    let cap = nomad::caps::Cap::from_word(frame);
    let mut buf = [0u8; 32];
    match nomad::cap::cap_info(cap.handle(), cap.kind(), buf.as_mut_ptr() as usize, buf.len()) {
        SysResult::Ok(_) => {
            let info = nomad::cap::parse_cap_info(&buf);
            if info.object_type != nomad::cap::kobj::FRAME_RANGE as u64 {
                return Err(1);
            }
            Ok(info)
        }
        SysResult::Err(code) => Err(u64::from(code)),
    }
}

pub(crate) fn frame_pages(info: &nomad::cap::CapInfo) -> u64 {
    info.status >> 32
}

pub(crate) fn valid_run_window(frame_pages: u64, first: u64, pages: u64) -> bool {
    pages != 0 && first.checked_add(pages).is_some_and(|end| end <= frame_pages)
}

impl KernelTransport for RealKernel {
    fn draw(&mut self) -> Result<(u64, u64), u64> {
        match mem::mem_alloc_kind(nomad::caps::handle_of(self.pool), nomad::caps::kind_of(self.pool), 0) {
            SysResult::Ok(h) => {
                let frame = nomad::caps::owned_word(h);
                // The placement key: the drawn frame's own handle (the
                // core passes it back opaquely; the adapter keys its
                // final-VA ledger by it).
                Ok((frame, frame))
            }
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn map(&mut self, frame: u64, _key: u64, va: u64, pages: u64, writable: bool) -> Result<(), u64> {
        if nomad::caps::kind_of(frame) == CapKind::Ref && frame_pages(&frame_info(frame)?) != pages {
            return Err(1);
        }
        let rights = if writable {
            Rights::READ.union(Rights::WRITE)
        } else {
            Rights::READ
        };
        self.map_rights(frame, va, rights)
    }

    fn map_page(&mut self, frame: u64, _key: u64, va: u64, flags: u64) -> Result<(), u64> {
        let rights = match flags & 6 {
            0 => Rights::READ,
            2 => Rights::READ.union(Rights::WRITE),
            4 => Rights::READ.union(Rights::EXEC),
            _ => return Err(1),
        };
        if nomad::caps::kind_of(frame) == CapKind::Ref {
            let info = frame_info(frame)?;
            let forbidden = Rights::WRITE.union(Rights::MINT).bits() as u64;
            if frame_pages(&info) != 1 || info.rights_kind & forbidden != 0 {
                return Err(1);
            }
        }
        self.map_rights(frame, va, rights)
    }

    fn map_run(&mut self, frame: u64, first: u64, pages: u64, va: u64, flags: u64) -> Result<(), u64> {
        // Shared file pages are never writable, and the cap must not let
        // anyone write or re-mint them (the page grant's own rule).
        let rights = match flags & 6 {
            0 => Rights::READ,
            4 => Rights::READ.union(Rights::EXEC),
            _ => return Err(1),
        };
        if nomad::caps::kind_of(frame) != CapKind::Ref {
            return Err(1);
        }
        let info = frame_info(frame)?;
        let forbidden = Rights::WRITE.union(Rights::MINT).bits() as u64;
        if !valid_run_window(frame_pages(&info), first, pages) || info.rights_kind & forbidden != 0 {
            return Err(1);
        }
        match mem::mem_map_range(
            nomad::caps::handle_of(frame), nomad::caps::kind_of(frame),
            nomad::caps::handle_of(self.as_cap), nomad::caps::kind_of(self.as_cap),
            va as usize, rights, first as usize, pages as usize,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn protect_readonly(&mut self, va: u64, len: u64) -> Result<(), u64> {
        match mem::mem_protect_kind(nomad::caps::handle_of(self.as_cap), nomad::caps::kind_of(self.as_cap), va as usize, len as usize, Rights::READ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn close_ref(&mut self, cap: u64) -> Result<(), u64> {
        match nomad::cap::cap_destroy(nomad::caps::handle_of(cap)) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn unmap(&mut self, va: u64, pages: u64) -> Result<(), u64> {
        match mem::mem_unmap_kind(
            nomad::caps::handle_of(self.as_cap),
            nomad::caps::kind_of(self.as_cap),
            va as usize,
            (pages * 4096) as usize,
        ) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c as u64),
        }
    }

    fn destroy(&mut self, frame: u64) -> Result<(), u64> {
        match nomad::cap::cap_destroy_owned(nomad::caps::handle_of(frame)) {
            SysResult::Ok(_) => Ok(()),
            SysResult::Err(c) => Err(c as u64),
        }
    }
}

/// How many services the FS client keeps sessions to (the FS server
/// and the link server — more than a composition ever wires).
const REAL_SESSIONS: usize = 4;

/// The real FS client: one connected session per service cap, the
/// conversation rings mapped in the caller's own space (the
/// gio-device real client's shape). **Runs only on the nomad
/// target.**
pub struct RealFs {
    pool: u64,
    as_cap: u64,
    /// The rings' VA frontier (one 8 KiB ring per session, bumped).
    va: usize,
    sessions: [Option<(u64, ClientSession)>; REAL_SESSIONS],
}

impl RealFs {
    /// Composes with the birthright authorities (the tranche's
    /// `ROLE_POOL` and `ROLE_SELF_AS`; the service caps are
    /// `ROLE_SERVICE` senders — conveyed references).
    pub fn new(pool: u64, as_cap: u64) -> Self {
        Self {
            pool,
            as_cap,
            va: SESSION_RING_BASE,
            sessions: [const { None }; REAL_SESSIONS],
        }
    }

    /// The connected session for `ep_cap`, connecting on first sight.
    fn session(&mut self, ep_cap: u64) -> Option<&mut ClientSession> {
        let idx = match self
            .sessions
            .iter()
            .position(|s| s.as_ref().is_some_and(|(ep, _)| *ep == ep_cap))
        {
            Some(i) => i,
            None => {
                let va = self.va;
                self.va += 0x2000;
                let session = ClientSession::connect_conveyed(
                    CapHandle(ep_cap as usize),
                    CapKind::Ref,
                    CapHandle(self.pool as usize),
                    CapHandle(self.as_cap as usize),
                    va,
                )
                .ok()?;
                let slot = self.sessions.iter().position(|s| s.is_none()).unwrap_or(0);
                self.sessions[slot] = Some((ep_cap, session));
                slot
            }
        };
        self.sessions[idx].as_mut().map(|(_, s)| s)
    }
}

impl Drop for RealFs {
    fn drop(&mut self) {
        for (_, session) in self.sessions.iter_mut().filter_map(Option::take) {
            session.disconnect(nomad::caps::handle_of(self.as_cap), nomad::caps::kind_of(self.as_cap));
        }
    }
}

/// Where the FS client's conversation rings map in the caller's own
/// space (one 8 KiB ring per session — the srv-dev belt's twin).
pub const SESSION_RING_BASE: usize = 0x0000_4F00_0000_0000;

impl FsTransport for RealFs {
    fn call(
        &mut self,
        fs_cap: u64,
        data: [u64; 4],
        caps: [u64; 4],
    ) -> (u64, [u64; 4], [u64; 4]) {
        let Some(session) = self.session(fs_cap) else {
            return (0x100, [0; 4], [VOID_CAP; 4]);
        };
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = data[0];
        msg.r[2] = data[1];
        msg.r[3] = data[2];
        msg.r[4] = data[3];
        let mut train = [CapHandle(VOID_CAP as usize); 4];
        let mut count = 0;
        for word in caps.into_iter().filter(|c| *c != VOID_CAP && *c != 0) {
            let cap = nomad::caps::Cap::from_word(word);
            let handle = if cap.kind() == CapKind::Owned {
                match nomad::cap::cap_mint(
                    cap.handle(), cap.kind(), Rights::READ.union(Rights::MAP).union(Rights::TRANSFER), 0,
                ) {
                    SysResult::Ok(h) => CapHandle(h),
                    SysResult::Err(c) => return (u64::from(c), [0; 4], [VOID_CAP; 4]),
                }
            } else {
                cap.handle()
            };
            train[count] = handle;
            count += 1;
        }
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        match session.call(&mut msg, &train, &mut reply_caps) {
            Ok(r0) => (
                r0,
                [msg.r[1], msg.r[2], msg.r[3], msg.r[4]],
                [
                    reply_caps[0].0 as u64,
                    reply_caps[1].0 as u64,
                    reply_caps[2].0 as u64,
                    reply_caps[3].0 as u64,
                ],
            ),
            Err(e) => {
                let code = match e {
                    nomad::session::SessionError::Kernel(c) => c as u64,
                    nomad::session::SessionError::Closed => 0x101,
                    nomad::session::SessionError::Ring(_) => 0x102,
                    nomad::session::SessionError::Protocol => 0x103,
                };
                (0x100 + code, [0; 4], [VOID_CAP; 4])
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The host fakes (the scripted worlds)
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod fake {
    //! The scripted host worlds: a kernel that records every typed
    //! verb (frame draws with monotonic caps, declared window
    //! geometries) and an FS that replays canned replies.

    extern crate std;

    use super::*;
    use alloc::vec::Vec;
    use std::prelude::rust_2024::*;

    /// One recorded kernel effect (the dialogue the tests assert).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum KCall {
        /// `MEM_ALLOC` — the draw.
        Draw,
        /// `MEM_MAP` — `(frame, va, pages, writable)`.
        Map { frame: u64, va: u64, pages: u64, writable: bool },
        /// `MEM_UNMAP` — `(va, pages)`.
        Unmap { va: u64, pages: u64 },
        /// `CAP_DESTROY_OWNED` — the frame.
        Destroy { frame: u64 },
    }

    /// The scripted kernel: every typed verb recorded; draws hand
    /// out `(0x5000 + i, 0x5000 + i)` (the frame is its own key — the
    /// Real adapter's discipline); a declared window refuses a map
    /// that asks beyond its geometry (the kernel's own `MEM_MAP`
    /// coverage check, host-shaped).
    pub struct FakeKernel {
        pub calls: Vec<KCall>,
        next_frame: u64,
        /// The declared geometry of conveyed window caps: (cap, pages)
        /// — what the kernel's own range check would enforce.
        windows: Vec<(u64, u64)>,
        fail_draws: bool,
        fail_maps: bool,
        fail_destroys: bool,
    }

    impl FakeKernel {
        pub fn new() -> Self {
            Self {
                calls: Vec::new(),
                next_frame: 0x5000,
                windows: Vec::new(),
                fail_draws: false,
                fail_maps: false,
                fail_destroys: false,
            }
        }

        /// Teaches the geometry of a conveyed window cap (what the
        /// kernel's own `MEM_MAP` range check would enforce for it).
        pub fn declare_window(&mut self, cap: u64, pages: u64) {
            self.windows.push((cap, pages));
        }

        /// Makes the draw verb refuse (the resource-refusal path).
        pub fn fail_draws(&mut self) {
            self.fail_draws = true;
        }

        /// Makes the map verb refuse.
        pub fn fail_maps(&mut self) {
            self.fail_maps = true;
        }

        /// Makes the destroy verb refuse.
        pub fn fail_destroys(&mut self) {
            self.fail_destroys = true;
        }
    }

    impl Default for FakeKernel {
        fn default() -> Self {
            Self::new()
        }
    }

    impl KernelTransport for FakeKernel {
        fn draw(&mut self) -> Result<(u64, u64), u64> {
            self.calls.push(KCall::Draw);
            if self.fail_draws {
                return Err(0x100);
            }
            let frame = self.next_frame;
            self.next_frame += 1;
            Ok((frame, frame))
        }

        fn map(
            &mut self,
            frame: u64,
            _key: u64,
            va: u64,
            pages: u64,
            writable: bool,
        ) -> Result<(), u64> {
            self.calls.push(KCall::Map { frame, va, pages, writable });
            if self.fail_maps {
                return Err(0x100);
            }
            // The coverage gate: a declared window whose range does
            // not cover the asked span refuses — the kernel's own
            // `MEM_MAP` check (PORT.md's geometry gap: the check moved
            // from a FRAME_INFO query to the map itself).
            if let Some(&(_, declared)) = self.windows.iter().find(|&&(cap, _)| cap == frame) {
                if pages > declared {
                    return Err(0x100);
                }
            }
            Ok(())
        }

        fn protect_readonly(&mut self, _va: u64, _len: u64) -> Result<(), u64> {
            Ok(())
        }

        fn unmap(&mut self, va: u64, pages: u64) -> Result<(), u64> {
            self.calls.push(KCall::Unmap { va, pages });
            Ok(())
        }

        fn destroy(&mut self, frame: u64) -> Result<(), u64> {
            self.calls.push(KCall::Destroy { frame });
            if self.fail_destroys {
                return Err(0x100);
            }
            Ok(())
        }
    }

    /// The scripted FS: canned replies, every CALL recorded. The
    /// success shape echoes the request's tag (the protocol's
    /// correlation rule); the raw shape is the test's business.
    pub struct FakeFs {
        pub calls: Vec<(u64, [u64; 4], [u64; 4])>,
        replies: Vec<Answer>,
    }

    enum Answer {
        /// (status, result0, result1, window cap) — tag-echoed.
        Ok(u64, u64, u64, u64),
        /// The raw return word and slots, verbatim (corruption shapes).
        Raw(u64, [u64; 4], [u64; 4]),
    }

    impl FakeFs {
        pub fn new() -> Self {
            Self { calls: Vec::new(), replies: Vec::new() }
        }

        /// Scripts one reply: the status, the two result words and the
        /// window cap riding caps[0] (the tag echoes whatever the call
        /// carried).
        pub fn reply(&mut self, status: u64, r0: u64, r1: u64, window: u64) {
            self.replies.push(Answer::Ok(status, r0, r1, window));
        }

        /// Scripts one raw answer (a failed invocation, a tag that does
        /// not echo — the corruption shapes).
        pub fn raw(&mut self, ret: u64, data: [u64; 4], caps: [u64; 4]) {
            self.replies.push(Answer::Raw(ret, data, caps));
        }
    }

    impl Default for FakeFs {
        fn default() -> Self {
            Self::new()
        }
    }

    impl FsTransport for FakeFs {
        fn call(
            &mut self,
            fs_cap: u64,
            data: [u64; 4],
            caps: [u64; 4],
        ) -> (u64, [u64; 4], [u64; 4]) {
            self.calls.push((fs_cap, data, caps));
            // An unexpected call (past the scripted replies) answers the
            // way a real server answers a dead session: the invocation
            // itself fails — the adapters' refusal mapping, never a
            // host panic.
            if self.replies.is_empty() {
                return (0x100, [0; 4], [0; 4]);
            }
            match self.replies.remove(0) {
                Answer::Ok(status, r0, r1, window) => {
                    (0, [data[1], status, r0, r1], [window, u64::MAX, u64::MAX, u64::MAX])
                }
                Answer::Raw(ret, d, c) => (ret, d, c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{frame_pages, valid_run_window};

    #[test]
    fn run_window_checks_bounds_and_overflow() {
        assert!(valid_run_window(1, 0, 1));
        assert!(valid_run_window(4, 0, 4));
        assert!(valid_run_window(4, 1, 3));
        assert!(!valid_run_window(4, 0, 0));
        assert!(!valid_run_window(4, 2, 3));
        assert!(!valid_run_window(4, 5, 1));
        assert!(!valid_run_window(8, u64::MAX, 1));

        let info = nomad::cap::CapInfo {
            object_type: nomad::cap::kobj::FRAME_RANGE as u64,
            rights_kind: 1 << 32,
            badge: 0,
            status: 1 | (31 << 32),
        };
        assert_eq!(frame_pages(&info), 31);
        assert!(valid_run_window(frame_pages(&info), 0, 31));
    }
}
