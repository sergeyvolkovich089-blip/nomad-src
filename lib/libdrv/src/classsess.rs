//! Class-server sessions (DRIVER-MODEL.md §4): the bookkeeping every
//! persistence server of a driver class shares — so `srv-input`, a
//! future audio or block-cache server, do not each write it again.
//!
//! A **session** is one client app attached to the class: the client
//! library maps the session's frames (rings, shared state) and wakes
//! through its futex; the server owns the frames and can revoke them.
//! What this module keeps:
//!
//! * the table: session id → attested pid, the watch id, the owned
//!   frames (each client gets its OWN frame ranges, so `CAP_REVOKE` of
//!   one session's frame touches nobody else — the kernel's revoke is
//!   owner-wide, DRIVER-MODEL §1.2);
//! * the **open**: the client's watch ticket is redeemed at the keeper
//!   (`PM_OP_WATCH`) with a sink badged `PM_WATCH_SINK_BADGE | sid`
//!   on the server's own doorbell — the pid the server learns is the
//!   keeper's attestation, not the client's word, and the session goes
//!   live only after the redeem (a client that withholds the ticket
//!   never gets frames, so it cannot leak them by dying unwatched);
//! * the **event**: a death-shaped word on the doorbell under a sink
//!   badge closes that session (death or exec); the same word under
//!   any other badge came through some client's door — a forgery,
//!   reported and ignored;
//! * the **close**: the server's own teardown (`UNWATCH` + revoke).
//!
//! Every kernel and keeper effect rides [`SessionSeam`]; the table is
//! pure and host-tested. [`PmWatchSeam`] is the real keeper half (the
//! `psrv` door session) for composition roots.

use permabi::{PM_WATCH_SINK_BADGE, pm_watch_is_exec};

/// Sessions per class server.
pub const SESSIONS_MAX: usize = 32;
/// Owned frame ranges per session (rings + a shared-state page).
pub const FRAMES_PER_SESSION: usize = 4;

/// The sink badge's session-id band (below the namespace bit).
const SID_MASK: u64 = PM_WATCH_SINK_BADGE - 1;

/// The kernel's death kinds (bits 60..62 of a death-shaped word).
const DEATH_BITS: u64 = (1 << 60) | (1 << 61) | (1 << 62);

/// The keeper and kernel effects a session needs.
pub trait SessionSeam {
    /// Mints a sink: a reference to the server's own doorbell, rights
    /// `WRITE|TRANSFER` (no `MINT`: the keeper can neither copy nor
    /// re-badge it), badged `badge`. Returns the cap word.
    fn sink_mint(&mut self, badge: u64) -> Result<u64, u64>;
    /// `PM_OP_WATCH` over the server's own keeper door: conveys the
    /// ticket and the sink (both moved). `(attested pid, watch id)`.
    fn watch(&mut self, ticket: u64, sink: u64) -> Result<(u64, u64), u64>;
    /// `PM_OP_UNWATCH` (best effort: a dead keeper has no watch left).
    fn unwatch(&mut self, watch_id: u64);
    /// Revokes and destroys one owned frame range of a session (every
    /// reference the client holds dies, the mappings with it).
    fn frame_revoke(&mut self, frame: u64);
    /// Releases a cap word the open did not spend.
    fn drop_cap(&mut self, cap: u64);
}

/// Why an open refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The table is full.
    Full,
    /// The sink mint refused (the kernel's word).
    Sink(u64),
    /// The keeper refused the ticket (`PM_E_*` or the transport's word).
    Watch(u64),
}

/// Why a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The client's task died; the raw death word.
    Died(u64),
    /// The client exec'd: its old image (the session's owner) is gone.
    Exec,
    /// The server closed it.
    Closed,
}

/// What a doorbell death-shaped word meant to the session table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// A watched client ended; the session is torn down already.
    Ended { sid: u64, pid: u64, how: Ended },
    /// A sink badge naming no live session (a late event after the
    /// server's own close — harmless).
    Stale,
    /// A death-shaped word under a non-sink badge: it came through a
    /// client's door, not from the keeper. Ignore it.
    Forged,
    /// Not a death-shaped word at all (the caller's other branches).
    NotMine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Session {
    sid: u64,
    pid: u64,
    watch: u64,
    frames: [u64; FRAMES_PER_SESSION],
    nframes: usize,
}

/// The class server's session table.
#[derive(Debug)]
pub struct Sessions {
    rows: [Option<Session>; SESSIONS_MAX],
    next_sid: u64,
}

impl Sessions {
    pub const fn new() -> Self {
        Self { rows: [None; SESSIONS_MAX], next_sid: 1 }
    }

    /// Opens a session from the client's watch ticket (moved here by
    /// the client). The session is live only once the keeper attested
    /// the pid; on any refusal nothing stays behind.
    pub fn open(&mut self, seam: &mut impl SessionSeam, ticket: u64) -> Result<(u64, u64), OpenError> {
        let Some(slot) = self.rows.iter().position(|r| r.is_none()) else {
            seam.drop_cap(ticket);
            return Err(OpenError::Full);
        };
        // Session ids are never reused within the badge band: a late
        // event of a closed session can never hit its successor.
        let sid = self.next_sid & SID_MASK;
        self.next_sid = (self.next_sid + 1) & SID_MASK;
        if self.next_sid == 0 {
            self.next_sid = 1;
        }
        let sink = match seam.sink_mint(PM_WATCH_SINK_BADGE | sid) {
            Ok(s) => s,
            Err(e) => {
                seam.drop_cap(ticket);
                return Err(OpenError::Sink(e));
            }
        };
        // Both caps ride the call (moved): the keeper spends them.
        let (pid, watch) = seam.watch(ticket, sink).map_err(OpenError::Watch)?;
        self.rows[slot] = Some(Session { sid, pid, watch, frames: [0; FRAMES_PER_SESSION], nframes: 0 });
        Ok((sid, pid))
    }

    /// Records an owned frame range handed (by reference) to the
    /// session's client — revoked when the session ends. `false` = no
    /// such session or no room (the caller must not hand it out).
    pub fn adopt_frame(&mut self, sid: u64, frame: u64) -> bool {
        let Some(s) = self.row_mut(sid) else { return false };
        if s.nframes == FRAMES_PER_SESSION {
            return false;
        }
        s.frames[s.nframes] = frame;
        s.nframes += 1;
        true
    }

    /// The attested pid of a live session.
    pub fn pid_of(&self, sid: u64) -> Option<u64> {
        self.rows.iter().flatten().find(|s| s.sid == sid).map(|s| s.pid)
    }

    /// The server's own close: unwatch, revoke the client's frames.
    pub fn close(&mut self, seam: &mut impl SessionSeam, sid: u64) -> bool {
        match self.take(sid) {
            Some(s) => {
                seam.unwatch(s.watch);
                Self::revoke(seam, &s);
                true
            }
            None => false,
        }
    }

    /// Interprets one doorbell delivery the server loop routed to its
    /// death branch (`Handler::notify(badge, [payload, word, ..])`).
    /// A keeper event tears the session down here (the watch is spent
    /// by the keeper — no unwatch), and the caller hears who ended.
    pub fn on_notify(&mut self, seam: &mut impl SessionSeam, badge: u64, word: u64) -> Notice {
        if word & DEATH_BITS == 0 {
            return Notice::NotMine;
        }
        if badge & PM_WATCH_SINK_BADGE == 0 {
            return Notice::Forged;
        }
        let sid = badge & SID_MASK;
        let Some(s) = self.take(sid) else { return Notice::Stale };
        Self::revoke(seam, &s);
        let how = if pm_watch_is_exec(word) { Ended::Exec } else { Ended::Died(word) };
        Notice::Ended { sid, pid: s.pid, how }
    }

    /// Live sessions.
    pub fn len(&self) -> usize {
        self.rows.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn row_mut(&mut self, sid: u64) -> Option<&mut Session> {
        self.rows.iter_mut().flatten().find(|s| s.sid == sid)
    }

    fn take(&mut self, sid: u64) -> Option<Session> {
        let slot = self.rows.iter_mut().find(|r| r.is_some_and(|s| s.sid == sid))?;
        slot.take()
    }

    fn revoke(seam: &mut impl SessionSeam, s: &Session) {
        for f in &s.frames[..s.nframes] {
            seam.frame_revoke(*f);
        }
    }
}

impl Default for Sessions {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// The real keeper half
// ---------------------------------------------------------------------------

/// The real [`SessionSeam`]: sinks minted off the server's OWNED
/// doorbell, the watch words over a session to the keeper's `psrv`
/// door, revocation through `CAP_REVOKE` + `CAP_DESTROY_OWNED`.
pub struct PmWatchSeam<'s> {
    /// The server's own doorbell (owned: the sink's mint source).
    pub doorbell: nomad::cap::CapHandle,
    /// The open session to the keeper's door.
    pub keeper: &'s mut nomad::session::ClientSession,
    /// The request tag counter.
    pub tag: u64,
}

impl PmWatchSeam<'_> {
    fn call(&mut self, opcode: u64, arg: u64, caps: [nomad::cap::CapHandle; 4]) -> Result<permabi::Reply, u64> {
        self.tag = self.tag.wrapping_add(1);
        let req = permabi::Request { opcode, tag: self.tag, arg, arg2: 0, caps: [permabi::VOID_CAP; 4] };
        let (mut data, mut _caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut _caps);
        let mut msg = nomad::MsgRegs::ZEROED;
        msg.r[1..5].copy_from_slice(&data);
        let void = nomad::cap::CapHandle(nomad::wire::VOID_CAP as usize);
        let mut reply_caps = [void; 4];
        self.keeper.call(&mut msg, &caps, &mut reply_caps).map_err(|_| permabi::PM_E_RESOURCES)?;
        let reply = permabi::Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &[permabi::VOID_CAP; 4]);
        if reply.tag != self.tag {
            return Err(permabi::PM_E_RESOURCES);
        }
        Ok(reply)
    }
}

impl SessionSeam for PmWatchSeam<'_> {
    fn sink_mint(&mut self, badge: u64) -> Result<u64, u64> {
        use nomad::cap::Rights;
        match nomad::cap::cap_mint(
            self.doorbell,
            nomad::CapKind::Owned,
            Rights::WRITE.union(Rights::TRANSFER),
            badge as usize,
        ) {
            nomad::SysResult::Ok(h) => Ok(nomad::caps::Cap::reference(h).word()),
            nomad::SysResult::Err(c) => Err(c as u64),
        }
    }

    fn watch(&mut self, ticket: u64, sink: u64) -> Result<(u64, u64), u64> {
        let void = nomad::cap::CapHandle(nomad::wire::VOID_CAP as usize);
        let caps = [nomad::caps::handle_of(ticket), nomad::caps::handle_of(sink), void, void];
        let reply = self.call(permabi::PM_OP_WATCH, 0, caps)?;
        if reply.status != permabi::PM_OK {
            return Err(reply.status);
        }
        Ok((reply.word0, reply.word1))
    }

    fn unwatch(&mut self, watch_id: u64) {
        let void = nomad::cap::CapHandle(nomad::wire::VOID_CAP as usize);
        let _ = self.call(permabi::PM_OP_UNWATCH, watch_id, [void; 4]);
    }

    fn frame_revoke(&mut self, frame: u64) {
        let h = nomad::caps::handle_of(frame);
        let _ = nomad::cap::cap_revoke(h);
        let _ = nomad::cap::cap_destroy_owned(h);
    }

    fn drop_cap(&mut self, cap: u64) {
        let h = nomad::caps::handle_of(cap);
        let _ = match nomad::caps::kind_of(cap) {
            nomad::CapKind::Owned => nomad::cap::cap_destroy_owned(h),
            nomad::CapKind::Ref => nomad::cap::cap_destroy(h),
        };
    }
}

/// The client library's half: ask the keeper for a watch ticket on
/// itself (`PM_OP_WATCH_TICKET` over the app's own `psrv` session).
/// The returned cap word is a `TRANSFER`-only reference — convey it to
/// the class server in the session-open request (it moves).
pub fn request_ticket(keeper: &mut nomad::session::ClientSession, tag: u64) -> Result<u64, u64> {
    let req = permabi::Request {
        opcode: permabi::PM_OP_WATCH_TICKET,
        tag,
        arg: 0,
        arg2: 0,
        caps: [permabi::VOID_CAP; 4],
    };
    let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
    req.encode(&mut data, &mut caps);
    let mut msg = nomad::MsgRegs::ZEROED;
    msg.r[1..5].copy_from_slice(&data);
    let void = nomad::cap::CapHandle(nomad::wire::VOID_CAP as usize);
    let mut reply_caps = [void; 4];
    keeper.call(&mut msg, &[void; 4], &mut reply_caps).map_err(|_| permabi::PM_E_RESOURCES)?;
    let reply = permabi::Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &[permabi::VOID_CAP; 4]);
    if reply.tag != tag || reply.status != permabi::PM_OK || reply_caps[0] == void {
        return Err(if reply.status != permabi::PM_OK { reply.status } else { permabi::PM_E_RESOURCES });
    }
    Ok(nomad::caps::Cap::reference(reply_caps[0].0).word())
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use permabi::{PM_DEATH_EXIT, PM_DEATH_KILL, pm_watch_exec_word};
    use std::vec::Vec;

    #[derive(Default)]
    struct Fake {
        minted: Vec<u64>,
        watched: Vec<(u64, u64)>,
        unwatched: Vec<u64>,
        revoked: Vec<u64>,
        dropped: Vec<u64>,
        refuse_watch: Option<u64>,
    }

    impl SessionSeam for Fake {
        fn sink_mint(&mut self, badge: u64) -> Result<u64, u64> {
            self.minted.push(badge);
            Ok(0x500 + self.minted.len() as u64)
        }
        fn watch(&mut self, ticket: u64, sink: u64) -> Result<(u64, u64), u64> {
            self.watched.push((ticket, sink));
            match self.refuse_watch {
                Some(e) => Err(e),
                None => Ok((0x1000 + ticket, 70 + ticket)),
            }
        }
        fn unwatch(&mut self, id: u64) {
            self.unwatched.push(id);
        }
        fn frame_revoke(&mut self, f: u64) {
            self.revoked.push(f);
        }
        fn drop_cap(&mut self, c: u64) {
            self.dropped.push(c);
        }
    }

    #[test]
    fn an_open_sinks_in_the_namespace_and_learns_the_attested_pid() {
        let (mut t, mut f) = (Sessions::new(), Fake::default());
        let (sid, pid) = t.open(&mut f, 3).unwrap();
        assert_eq!(pid, 0x1003, "the keeper's word, not the client's");
        assert_eq!(f.minted, [PM_WATCH_SINK_BADGE | sid]);
        assert_eq!(t.pid_of(sid), Some(0x1003));
    }

    #[test]
    fn a_refused_ticket_leaves_no_session() {
        let (mut t, mut f) = (Sessions::new(), Fake::default());
        f.refuse_watch = Some(permabi::PM_E_BAD_TICKET);
        assert_eq!(t.open(&mut f, 3), Err(OpenError::Watch(permabi::PM_E_BAD_TICKET)));
        assert!(t.is_empty());
    }

    #[test]
    fn a_death_revokes_only_that_clients_frames() {
        let (mut t, mut f) = (Sessions::new(), Fake::default());
        let (a, _) = t.open(&mut f, 1).unwrap();
        let (b, _) = t.open(&mut f, 2).unwrap();
        assert!(t.adopt_frame(a, 0xA0) && t.adopt_frame(a, 0xA1) && t.adopt_frame(b, 0xB0));
        let n = t.on_notify(&mut f, PM_WATCH_SINK_BADGE | a, PM_DEATH_KILL);
        assert_eq!(n, Notice::Ended { sid: a, pid: 0x1001, how: Ended::Died(PM_DEATH_KILL) });
        assert_eq!(f.revoked, [0xA0, 0xA1], "b's frame untouched");
        assert!(f.unwatched.is_empty(), "the keeper spent the watch itself");
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn exec_ends_the_session_too() {
        let (mut t, mut f) = (Sessions::new(), Fake::default());
        let (a, _) = t.open(&mut f, 1).unwrap();
        let n = t.on_notify(&mut f, PM_WATCH_SINK_BADGE | a, pm_watch_exec_word());
        assert!(matches!(n, Notice::Ended { how: Ended::Exec, .. }));
    }

    #[test]
    fn a_death_word_through_a_client_door_is_a_forgery() {
        let (mut t, mut f) = (Sessions::new(), Fake::default());
        let (a, _) = t.open(&mut f, 1).unwrap();
        // The client's door badge has no namespace bit: ignored, the
        // session lives on.
        assert_eq!(t.on_notify(&mut f, a, PM_DEATH_EXIT), Notice::Forged);
        assert_eq!(t.len(), 1);
        assert_eq!(t.on_notify(&mut f, PM_WATCH_SINK_BADGE | a, 5), Notice::NotMine);
    }

    #[test]
    fn the_servers_close_unwatches_and_a_late_event_is_stale() {
        let (mut t, mut f) = (Sessions::new(), Fake::default());
        let (a, _) = t.open(&mut f, 1).unwrap();
        t.adopt_frame(a, 0xA0);
        assert!(t.close(&mut f, a));
        assert_eq!((f.unwatched.as_slice(), f.revoked.as_slice()), (&[71u64][..], &[0xA0u64][..]));
        assert_eq!(t.on_notify(&mut f, PM_WATCH_SINK_BADGE | a, PM_DEATH_EXIT), Notice::Stale);
    }

    #[test]
    fn a_full_table_spends_the_ticket() {
        let (mut t, mut f) = (Sessions::new(), Fake::default());
        for i in 0..SESSIONS_MAX as u64 {
            t.open(&mut f, i).unwrap();
        }
        assert_eq!(t.open(&mut f, 99), Err(OpenError::Full));
        assert_eq!(f.dropped, [99]);
    }

    #[test]
    fn session_ids_are_not_reused() {
        let (mut t, mut f) = (Sessions::new(), Fake::default());
        let (a, _) = t.open(&mut f, 1).unwrap();
        t.close(&mut f, a);
        let (b, _) = t.open(&mut f, 2).unwrap();
        assert_ne!(a, b, "a late event of a must never close b");
    }
}
