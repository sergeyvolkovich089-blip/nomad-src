//! The deadline server: the TIMER_ABI dispatcher and the expiry
//! machine, generic over the [`Clock`] and [`NotifySeam`] seams (the
//! composition instantiates them over the real nomad transport, the
//! tests over the fakes).
//!
//! ## The wait discipline (the nomad port)
//!
//! One park point: the service **doorbell** (the boot tranche's
//! `ROLE_DOORBELL`, parked by [`nomad::server::ServerLoop`]). Requests
//! arrive as ring frames + doorbell words; the handler answers through
//! the session's reply lane. The expiry pass runs **on every request
//! boundary** (the honest v1: the IRQ demux worker — a second context
//! that `SLEEP_WAIT`s the bound line and forwards `IRQ` doorbell words
//! — is not spawned yet, PORT.md's gap table owns the pipeline); the
//! handler's [`Handler::irq`](nomad::server::Handler::irq) branch is
//! the worker's future lane, wired and ready.
//!
//! The expiry delivery itself is the client's conveyed channel: the
//! SLEEP request's cap slot carries the client's notify-channel sender
//! ref (moved by the cap train); on expiry the server sends one word
//! on it — the value is the fired deadline, the badge is the ref's own
//! mint badge (the client's tag correlation: the badge *is* the brand,
//! the old `r1 = tag` word's replacement; the client mints the sender
//! per SLEEP with `badge = tag`).

use alloc::vec::Vec;
use timerabi::{
    Reply, Request, TIMER_E_BAD_OPCODE, TIMER_E_BAD_TAG, TIMER_E_NO_MEMORY, TIMER_E_REFUSED, TIMER_OP_CANCEL, TIMER_OP_SLEEP, TIMER_OP_TIME_NOW,
};

/// Why an expiry's delivery failed — the raw kernel code rides along
/// (the record drops; the client's own supervision reconnects).
pub type NotifyError = u64;

/// The expiry delivery (the real channel send / the scripted fake).
pub trait NotifySeam {
    /// Sends the expiry on the conveyed channel ref `ep_cap`: the
    /// message word is the fired `deadline`; the sender ref's own mint
    /// badge carries the client's `tag` (the client mints its notify
    /// sender per SLEEP with `badge = tag` — the badge *is* the brand).
    fn notify(&mut self, ep_cap: u64, tag: u64, deadline: u64) -> Result<(), NotifyError>;

    /// Retires a spent conveyed channel ref (`CAP_DESTROY` — the
    /// 2026-11-14 remainder's srv-net debt, landed): every SLEEP
    /// conveys the client's sender ref into the server's table (the
    /// cap train moved it), and the pre-fix record's death left the
    /// conveyed slot on the books — one leaked cap per sleep, one per
    /// re-arm for the periodic sleepers. The server owns the ref by
    /// contract from the moment the record adopts it; when the record
    /// dies (the expiry sends, a cancel retires, a refused sleep never
    /// adopts), the slot frees. The real seam ignores the kernel's
    /// answer — a cap the kernel refuses to retire is already gone (a
    /// stale word, a revoked original).
    fn retire_ep(&mut self, ep_cap: u64);
}

/// One accepted sleep: the record's bookkeeping and the authority it
/// took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sleep {
    /// The client's correlation id (rides the expiry's badge).
    pub tag: u64,
    /// The absolute deadline.
    pub deadline: u64,
    /// The transferred notify-channel ref (the server's own id for it).
    pub ep_cap: u64,
}

/// Why a dispatcher refusal happened — the caller sees the ABI code.
/// The internal shapes stay here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    BadOpcode,
    BadTag,
    NoMemory,
    Refused,
}

impl Reject {
    /// The ABI's stable code.
    pub const fn code(self) -> u64 {
        match self {
            Reject::BadOpcode => TIMER_E_BAD_OPCODE,
            Reject::BadTag => TIMER_E_BAD_TAG,
            Reject::NoMemory => TIMER_E_NO_MEMORY,
            Reject::Refused => TIMER_E_REFUSED,
        }
    }
}

/// One deadline server: the sorted list (nearest first) and the
/// seams. Generic over the clock and the delivery — the portability
/// boundary's users.
pub struct DeadlineServer {
    pub sleeps: Vec<Sleep>,
}

impl Default for DeadlineServer {
    fn default() -> Self {
        Self::new()
    }
}

impl DeadlineServer {
    pub fn new() -> Self {
        Self { sleeps: Vec::new() }
    }

    /// Answers one decoded request over the clock: the reply, plus
    /// the side effects (an insert, a cancel, a now-read) and the
    /// conveyed-cap lifecycle (every cap the request carried and the
    /// server does not keep retires through the seam).
    pub fn serve<N: NotifySeam, C: clock::Clock>(
        &mut self,
        req: Request,
        clock: &mut C,
        notify: &mut N,
    ) -> Reply {
        if let Err(code) = req.validate() {
            // The refusal spends the request's conveyed cap (if any):
            // the server never adopted it, the slot frees now.
            if req.ep_cap != timerabi::VOID_CAP && req.ep_cap != 0 {
                notify.retire_ep(req.ep_cap);
            }
            return Reply::err(req.tag, code);
        }
        match req.opcode {
            TIMER_OP_TIME_NOW => {
                // TIME_NOW carries no endpoint by protocol; a stray cap
                // slot is still the server's to spend.
                if req.ep_cap != timerabi::VOID_CAP && req.ep_cap != 0 {
                    notify.retire_ep(req.ep_cap);
                }
                Reply::now_is(req.tag, clock.now_ns())
            }
            TIMER_OP_SLEEP => self.sleep(req, clock, notify),
            TIMER_OP_CANCEL => self.cancel(req, clock, notify),
            _ => Reply::err(req.tag, Reject::BadOpcode.code()),
        }
    }

    /// `SLEEP`: accept the record, re-arm if it is the nearest
    /// deadline. A deadline the clock has already passed is honest —
    /// it is accepted and the notification sends on the *next* expiry
    /// pass (the server never busy-delivers from a request path: the
    /// caller's re-check loop owns the "did it fire yet" question, and
    /// the alarm's next fire covers it within one period).
    fn sleep<N: NotifySeam, C: clock::Clock>(
        &mut self,
        req: Request,
        clock: &mut C,
        notify: &mut N,
    ) -> Reply {
        if self.sleeps.len() >= self.capacity() {
            // The record was never adopted — the conveyed cap spends
            // with the refusal (nothing to spend when the transfer
            // conveyed nothing: `VOID_CAP` / 0).
            if req.ep_cap != timerabi::VOID_CAP && req.ep_cap != 0 {
                notify.retire_ep(req.ep_cap);
            }
            return Reply::err(req.tag, TIMER_E_NO_MEMORY);
        }
        let sleep = Sleep {
            tag: req.tag,
            deadline: req.arg,
            ep_cap: req.ep_cap,
        };
        // Sorted insert: nearest first (the expiry pass walks the
        // prefix; the re-arm reads the head).
        let at = self
            .sleeps
            .iter()
            .position(|s| s.deadline > sleep.deadline)
            .unwrap_or(self.sleeps.len());
        self.sleeps.insert(at, sleep);
        // The head changed (the new deadline is the nearest): re-arm.
        if at == 0 {
            match clock.arm(self.sleeps[0].deadline) {
                Ok(()) => {}
                Err(_) => {
                    // The clock cannot represent it — the record is
                    // refused before any bookkeeping lied, and the
                    // machine's alarm is restored to the surviving head.
                    // The validate-first `arm` never touched the line
                    // for a refused deadline (the 2026-11-14 audit's
                    // machine-wide wedge: pre-fix, the refusal left the
                    // line disabled and every pending sleep hung
                    // forever); the re-arm is the belt-and-braces twin
                    // of `cancel`'s was_head restore.
                    self.sleeps.remove(0);
                    if let Some(next) = self.sleeps.first() {
                        let _ = clock.arm(next.deadline);
                    }
                    // The refused record never adopted the cap — the
                    // conveyed slot spends with the refusal.
                    notify.retire_ep(req.ep_cap);
                    return Reply::err(req.tag, TIMER_E_REFUSED);
                }
            }
        }
        Reply::accepted(req.tag)
    }

    /// `CANCEL`: retire the sleep by tag — **the caller's own** sleep.
    /// The record's `ep_cap` names the sleeping client; a CANCEL whose
    /// endpoint cap differs is a stranger retiring someone else's
    /// timer by tag guess (the pre-fix match keyed on the tag alone —
    /// the 2026-11-14 audit). The stranger's answer is the same
    /// `TIMER_E_BAD_TAG`: the honest "no such sleep of yours".
    fn cancel<N: NotifySeam, C: clock::Clock>(
        &mut self,
        req: Request,
        clock: &mut C,
        notify: &mut N,
    ) -> Reply {
        // The CANCEL's own conveyed cap spends with the request either
        // way (the copy in the server's space is the server's — the
        // caller keeps its original across the transfer). Nothing to
        // spend when the request conveyed nothing (`VOID_CAP` / 0 —
        // the ABI's cancel-by-tag shape rides a word, not a cap).
        if req.ep_cap != timerabi::VOID_CAP && req.ep_cap != 0 {
            notify.retire_ep(req.ep_cap);
        }
        // The tag names the record; a conveyed cap narrows it (the
        // 2026-11-14 audit's stranger-by-tag guard). A `VOID_CAP`
        // cancel is the ABI's own shape — the client cannot know the
        // server-side slot the SLEEP's conveyance minted (every
        // transfer derives a fresh id), so tag-only is the contract
        // there. The residual: a connect-holder cancelling a
        // stranger's tag — every connect-holder is a trusted boot
        // server today; the ownership proof returns with cap
        // introspection (an endpoint-kind query on the conveyed cap).
        let Some(at) = self
            .sleeps
            .iter()
            .position(|s| {
                s.tag == req.arg
                    && (req.ep_cap == timerabi::VOID_CAP
                        || req.ep_cap == 0
                        || s.ep_cap == req.ep_cap)
            })
        else {
            return Reply::err(req.tag, TIMER_E_BAD_TAG);
        };
        let was_head = at == 0;
        let retired = self.sleeps.remove(at);
        // The record's own adopted cap (the SLEEP's conveyance — a
        // different slot than the CANCEL's copy) spends with it (a
        // `VOID_CAP` adoption — the conveyance refused — spends
        // nothing).
        if retired.ep_cap != timerabi::VOID_CAP && retired.ep_cap != 0 {
            notify.retire_ep(retired.ep_cap);
        }
        if was_head {
            match self.sleeps.first() {
                Some(next) => {
                    let _ = clock.arm(next.deadline);
                }
                None => {
                    let _ = clock.disarm();
                }
            }
        }
        Reply::accepted(req.tag)
    }

    /// The list's bound (the smoke heap's generous shape — the real
    /// pool-backed heap replaces the bound with the pool's quota).
    fn capacity(&self) -> usize {
        1024
    }

    /// The expiry pass: every deadline at or before `now` sends its
    /// notification (a failed send — a dead client — drops the
    /// record), then the nearest survivor re-arms. Returns how many
    /// records fired.
    pub fn expire<N: NotifySeam, C: clock::Clock>(
        &mut self,
        now: u64,
        notify: &mut N,
        clock: &mut C,
    ) -> usize {
        let mut fired = 0;
        while self.sleeps.first().is_some_and(|s| s.deadline <= now) {
            let sleep = self.sleeps.remove(0);
            match notify.notify(sleep.ep_cap, sleep.tag, sleep.deadline) {
                Ok(()) => fired += 1,
                Err(_) => fired += 0, // the record is gone either way
            }
            // The record's death spends its adopted cap — the delivery
            // succeeded or the client is dead, and either way the
            // conveyed slot is not the notification's to keep (the
            // pre-fix leak: one cap per sleep, one per re-arm for the
            // periodic sleepers). A `VOID_CAP` adoption — the
            // conveyance refused — spends nothing.
            if sleep.ep_cap != timerabi::VOID_CAP && sleep.ep_cap != 0 {
                notify.retire_ep(sleep.ep_cap);
            }
        }
        // The head is the next promise — arm it (an empty list
        // disarms; the alarm's spurious fire on an empty list is the
        // loop's no-op).
        match self.sleeps.first() {
            Some(next) => {
                let _ = clock.arm(next.deadline);
            }
            None => {
                let _ = clock.disarm();
            }
        }
        fired
    }
}

/// Serves one delivered request — the handler's host-tested body: the
/// TIMER_ABI request decoded from the four data words and four cap
/// words (the old CALL branch, unchanged in shape), the reply encoded
/// back into the four data words.
pub fn serve_request<N: NotifySeam, C: clock::Clock>(
    server: &mut DeadlineServer,
    clock: &mut C,
    notify: &mut N,
    data: &[u64; 4],
    caps: &[u64; 4],
) -> [u64; 4] {
    let req = Request::decode(data, caps);
    let reply = server.serve(req, clock, notify);
    let mut out = [0u64; 4];
    let mut reply_caps = [timerabi::VOID_CAP; 4];
    reply.encode(&mut out, &mut reply_caps);
    out
}

/// The deadline server as a [`nomad::server::Handler`] — the port's
/// entry shape: one request in, one reply out, and the expiry pass
/// running on every boundary (the honest v1 — see the module docs).
pub struct TimerHandler<'a, N: NotifySeam, C: clock::Clock> {
    /// The deadline list.
    pub server: &'a mut DeadlineServer,
    /// The clock backend (the `timer.backend` world's choice).
    pub clock: &'a mut C,
    /// The expiry delivery (the conveyed channel sends).
    pub notify: N,
}

impl<'a, N: NotifySeam, C: clock::Clock> TimerHandler<'a, N, C> {
    /// One expiry pass: every deadline at or before *now* delivers,
    /// the nearest survivor re-arms (or an empty list disarms).
    fn expiry_pass(&mut self) {
        let now = self.clock.now_ns();
        self.server.expire(now, &mut self.notify, &mut *self.clock);
    }
}

impl<N: NotifySeam, C: clock::Clock> nomad::server::Handler for TimerHandler<'_, N, C> {
    fn request(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        // The v1 poll-on-boundary: due deadlines deliver before the
        // answer (a TIME_NOW poll or a fresh SLEEP observes them; the
        // alarm's line is armed for the round that wakes on it).
        self.expiry_pass();
        let out = serve_request(self.server, &mut *self.clock, &mut self.notify, &data, &caps);
        nomad::server::Reply::ok(out)
    }

    fn notify(&mut self, _badge: u64, data: [u64; 4], caps: [u64; 4]) {
        // A fire-and-forget frame rides the same body (the client
        // that never reads the reply — the old SYS_SEND shape).
        self.expiry_pass();
        let _ = serve_request(self.server, &mut *self.clock, &mut self.notify, &data, &caps);
    }

    fn irq(&mut self, _line: u64) {
        // The demux worker's future lane (the bound line's wake,
        // forwarded as an `IRQ` doorbell word — PORT.md's gap table
        // owns the worker pipeline). The pass is the whole branch.
        self.expiry_pass();
    }
}

/// The run loop: [`nomad::server::ServerLoop`] over the tranche's
/// doorbell and self-AS (both loader-conveyed references — see
/// `ServerLoop::bind_conveyed`), the [`TimerHandler`] under it.
///
/// Returns the loop's error word as the process exit code (the old
/// ABI's error-word discipline, carried over for the supervisor's
/// logs). **Runs only on the nomad target.**
pub fn run<N: NotifySeam, C: clock::Clock>(
    server: &mut DeadlineServer,
    clock: &mut C,
    notify: N,
    doorbell: nomad::cap::CapHandle,
    as_cap: nomad::cap::CapHandle,
) -> u32 {
    let mut loop_ = match nomad::server::ServerLoop::bind_conveyed(doorbell, as_cap) {
        Ok(l) => l,
        Err(e) => return loop_exit(e),
    };
    let mut handler = TimerHandler { server, clock, notify };
    // The supervisor's cue: the doorbell died or the kernel refused.
    loop_exit(loop_.run(&mut handler))
}

/// The loop's error word as the process exit code.
fn loop_exit(e: nomad::server::LoopError) -> u32 {
    match e {
        nomad::server::LoopError::Kernel(c) => 0x100 + c,
        nomad::server::LoopError::Window(_) => 0x200,
        nomad::server::LoopError::Protocol => 0x201,
        nomad::server::LoopError::Closed => 0x202,
    }
}

// The clock re-export keeps the module path flat for the entry.
pub use crate::clock;

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::clock::{Clock, ClockError};
    use timerabi::TIMER_OK;

    #[test]
    fn a_request_answers_the_abi_reply() {
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        c.advance(7_000);
        let data = [timerabi::TIMER_OP_TIME_NOW, 3, 0, 0];
        let caps = [timerabi::VOID_CAP; 4];
        assert_eq!(
            serve_request(&mut s, &mut c, &mut FakeNotify::new(), &data, &caps),
            [3, TIMER_OK, 7_000, 0]
        );
        // A SLEEP stages the record (the request branch serves it).
        let data = [timerabi::TIMER_OP_SLEEP, 9, 5_000, 0];
        let caps = [0xA0, timerabi::VOID_CAP, timerabi::VOID_CAP, timerabi::VOID_CAP];
        assert_eq!(
            serve_request(&mut s, &mut c, &mut FakeNotify::new(), &data, &caps),
            [9, TIMER_OK, 0, 0]
        );
        assert_eq!(c.armed, Some(5_000));
    }

    #[test]
    fn the_irq_branch_runs_the_expiry_pass() {
        // The demux worker's lane (v2 on target, host-pinned here): one
        // IRQ word, one pass — the due deadline delivers, the emptied
        // list disarms.
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        s.serve(req(timerabi::TIMER_OP_SLEEP, 1, 2_000, 0xA0), &mut c, &mut n);
        c.advance(2_500);
        let mut handler = TimerHandler { server: &mut s, clock: &mut c, notify: n };
        nomad::server::Handler::irq(&mut handler, 2);
        assert_eq!(handler.notify.sent, alloc::vec![(1, 2_000)], "the due deadline fired");
        assert!(handler.clock.armed.is_none(), "the emptied list disarmed");
    }

    #[test]
    fn the_handler_polls_the_pass_on_request_boundaries() {
        // The v1 discipline: with no demux worker, due deadlines
        // deliver on the next request boundary — a TIME_NOW poll (or a
        // fresh SLEEP) observes them.
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        s.serve(req(timerabi::TIMER_OP_SLEEP, 1, 2_000, 0xA0), &mut c, &mut n);
        c.advance(3_000);
        let data = [timerabi::TIMER_OP_TIME_NOW, 7, 0, 0];
        let caps = [timerabi::VOID_CAP; 4];
        let mut handler = TimerHandler { server: &mut s, clock: &mut c, notify: n };
        let reply = nomad::server::Handler::request(&mut handler, 0xCD, data, caps);
        assert_eq!(
            reply,
            nomad::server::Reply::ok([7, TIMER_OK, 3_000, 0]),
            "the poll answered with the advanced clock"
        );
        assert_eq!(handler.notify.sent, alloc::vec![(1, 2_000)], "the pass ran before the answer");
        assert!(handler.clock.armed.is_none(), "the emptied list disarmed");
        // The fired record's cap retired with it (the conveyed-ref
        // lifecycle — the pre-fix leak's guard).
        assert_eq!(handler.notify.retired, alloc::vec![0xA0]);
    }

    /// The scripted clock: `now` moves on demand, the arm/disarm
    /// record themselves. `refuse` names a deadline the clock cannot
    /// represent (the unrepresentable-`SLEEP` shape; a refused arm
    /// touches nothing, like the validate-first `HpetClock`).
    struct FakeClock {
        pub now: u64,
        pub armed: Option<u64>,
        pub disarmed: usize,
        pub refuse: Option<u64>,
        pub arms: alloc::vec::Vec<u64>,
    }

    impl FakeClock {
        fn new() -> Self {
            Self {
                now: 0,
                armed: None,
                disarmed: 0,
                refuse: None,
                arms: alloc::vec::Vec::new(),
            }
        }
        fn advance(&mut self, to: u64) {
            self.now = to;
        }
    }

    impl Clock for FakeClock {
        fn now_ns(&mut self) -> u64 {
            self.now
        }

        fn arm(&mut self, deadline: u64) -> Result<(), ClockError> {
            self.arms.push(deadline);
            if self.refuse == Some(deadline) {
                // A refused arm touches nothing (the validate-first
                // `HpetClock` contract this fake models).
                return Err(ClockError::Deadline);
            }
            self.armed = Some(deadline);
            Ok(())
        }

        fn disarm(&mut self) -> Result<(), ClockError> {
            self.disarmed += 1;
            self.armed = None;
            Ok(())
        }

        fn gsi(&self) -> u64 {
            2
        }
    }

    /// The scripted delivery: records every notification, fails on
    /// demand (the dead-client shape) and records every retired cap
    /// (the conveyed-cap lifecycle's assertions).
    struct FakeNotify {
        pub sent: Vec<(u64, u64)>,
        pub fail_from: usize,
        pub retired: Vec<u64>,
    }

    impl FakeNotify {
        fn new() -> Self {
            Self { sent: Vec::new(), fail_from: usize::MAX, retired: Vec::new() }
        }
    }

    impl NotifySeam for FakeNotify {
        fn notify(&mut self, _ep: u64, tag: u64, deadline: u64) -> Result<(), NotifyError> {
            if self.sent.len() >= self.fail_from {
                return Err(0x1FF);
            }
            self.sent.push((tag, deadline));
            Ok(())
        }

        fn retire_ep(&mut self, ep_cap: u64) {
            self.retired.push(ep_cap);
        }
    }

    fn req(opcode: u64, tag: u64, arg: u64, ep: u64) -> Request {
        Request { opcode, tag, arg, ep_cap: ep }
    }

    #[test]
    fn time_now_reads_the_clock() {
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        c.advance(1234);
        assert_eq!(s.serve(req(TIMER_OP_TIME_NOW, 7, 0, 0), &mut c, &mut n), Reply::now_is(7, 1234));
    }

    #[test]
    fn the_unknown_and_the_bare_sleep_refuse() {
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        assert_eq!(
            s.serve(req(9, 1, 0, 0), &mut c, &mut n),
            Reply::err(1, TIMER_E_BAD_OPCODE)
        );
        // A SLEEP without the endpoint: the gate's own refusal.
        assert_eq!(
            s.serve(req(TIMER_OP_SLEEP, 1, 0, timerabi::VOID_CAP), &mut c, &mut n),
            Reply::err(1, TIMER_E_REFUSED)
        );
    }

    #[test]
    fn sleeps_sort_and_the_nearest_arms() {
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        s.serve(req(TIMER_OP_SLEEP, 1, 5_000, 0xA0), &mut c, &mut n);
        assert_eq!(c.armed, Some(5_000), "the first deadline arms");
        // An earlier deadline: the head changes, the alarm re-arms.
        s.serve(req(TIMER_OP_SLEEP, 2, 2_000, 0xA1), &mut c, &mut n);
        assert_eq!(c.armed, Some(2_000));
        // A later one: the alarm stays.
        s.serve(req(TIMER_OP_SLEEP, 3, 9_000, 0xA2), &mut c, &mut n);
        assert_eq!(c.armed, Some(2_000));
        // The list's order: nearest first.
        assert_eq!(
            s.sleeps.iter().map(|s| s.tag).collect::<alloc::vec::Vec<_>>(),
            alloc::vec![2, 1, 3]
        );
        // The acceptance replies carry no time.
        assert_eq!(Reply::accepted(2), Reply { tag: 2, status: TIMER_OK, now: 0 });
    }

    #[test]
    fn the_expiry_pass_fires_the_due_prefix_and_rearms_the_rest() {
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        s.serve(req(TIMER_OP_SLEEP, 1, 2_000, 0xA0), &mut c, &mut n);
        s.serve(req(TIMER_OP_SLEEP, 2, 4_000, 0xA1), &mut c, &mut n);
        s.serve(req(TIMER_OP_SLEEP, 3, 9_000, 0xA2), &mut c, &mut n);

        // Not yet: nothing fires, nothing re-arms differently.
        c.advance(1_999);
        assert_eq!(s.expire(c.now, &mut n, &mut c), 0);
        assert_eq!(c.armed, Some(2_000));

        // The first fires: 2_000 ≤ now — the record goes, the next
        // deadline arms.
        c.advance(2_500);
        assert_eq!(s.expire(c.now, &mut n, &mut c), 1);
        assert_eq!(n.sent, alloc::vec![(1, 2_000)]);
        assert_eq!(c.armed, Some(4_000));

        // The second and the third fire in one pass (both due).
        c.advance(9_001);
        assert_eq!(s.expire(c.now, &mut n, &mut c), 2);
        assert_eq!(n.sent.len(), 3);
        assert!(c.armed.is_none(), "an empty list disarms");
        assert_eq!(c.disarmed, 1);
        // The conveyed-cap lifecycle: every fired record's adopted
        // endpoint cap retired with it — the pre-fix leak was one cap
        // per sleep (one per re-arm for the periodic sleepers).
        assert_eq!(n.retired, alloc::vec![0xA0, 0xA1, 0xA2]);
    }

    #[test]
    fn a_dead_client_loses_its_record_without_stopping_the_pass() {
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        n.fail_from = 0; // every delivery fails — the client is dead
        s.serve(req(TIMER_OP_SLEEP, 1, 2_000, 0xA0), &mut c, &mut n);
        c.advance(2_000);
        assert_eq!(s.expire(c.now, &mut n, &mut c), 0);
        assert!(s.sleeps.is_empty(), "the failed record dropped");
        assert!(c.armed.is_none());
        // A dead client's record still spends its cap — the slot is
        // not the dead notification's to keep.
        assert_eq!(n.retired, alloc::vec![0xA0]);
    }

    #[test]
    fn cancel_retires_by_tag_and_rearms() {
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        s.serve(req(TIMER_OP_SLEEP, 1, 2_000, 0xA0), &mut c, &mut n);
        s.serve(req(TIMER_OP_SLEEP, 2, 5_000, 0xA1), &mut c, &mut n);

        // The head's cancel re-arms the next deadline (the owner's
        // own endpoint — the brand-scope match).
        assert_eq!(
            s.serve(req(TIMER_OP_CANCEL, 9, 1, 0xA0), &mut c, &mut n),
            Reply::accepted(9)
        );
        assert_eq!(c.armed, Some(5_000));
        assert_eq!(s.sleeps.len(), 1);

        // A cancel of the last one disarms (the second client's own).
        assert_eq!(
            s.serve(req(TIMER_OP_CANCEL, 9, 2, 0xA1), &mut c, &mut n),
            Reply::accepted(9)
        );
        assert!(c.armed.is_none());
        assert_eq!(c.disarmed, 1);

        // An unknown tag: the stable code.
        assert_eq!(
            s.serve(req(TIMER_OP_CANCEL, 9, 42, 0xA0), &mut c, &mut n),
            Reply::err(9, TIMER_E_BAD_TAG)
        );
    }

    #[test]
    fn a_stranger_cannot_retire_another_clients_sleep() {
        // Аудит 2026-11-14: CANCEL матчил только тег — любой клиент
        // снимал чужой сон угадыванием тега. Матч по (тег, ep_cap):
        // чужой эндпоинт получает тот же BAD_TAG, чужой сон жив.
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        s.serve(req(TIMER_OP_SLEEP, 1, 2_000, 0xA0), &mut c, &mut n);

        // Stranger (another client's endpoint cap): refused.
        assert_eq!(
            s.serve(req(TIMER_OP_CANCEL, 9, 1, 0xB0), &mut c, &mut n),
            Reply::err(9, TIMER_E_BAD_TAG)
        );
        assert_eq!(s.sleeps.len(), 1, "the stranger did not retire it");

        // The owner: accepted.
        assert_eq!(
            s.serve(req(TIMER_OP_CANCEL, 9, 1, 0xA0), &mut c, &mut n),
            Reply::accepted(9)
        );
        assert!(s.sleeps.is_empty());
    }

    #[test]
    fn a_refused_deadline_leaves_no_bookkeeping() {
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        // The fake clock never refuses — the server's own capacity is
        // the reachable refusal: fill it.
        // 1024 accepts fill the list; the 1025th refuses.
        for tag in 0..1024 {
            s.serve(req(TIMER_OP_SLEEP, tag, 10_000_000 + tag as u64, 0x10), &mut c, &mut n);
        }
        assert_eq!(
            s.serve(req(TIMER_OP_SLEEP, 9999, 99_000_000, 0x10), &mut c, &mut n),
            Reply::err(9999, TIMER_E_NO_MEMORY)
        );
        assert_eq!(s.sleeps.len(), 1024);
    }

    #[test]
    fn a_refused_sleep_restores_the_heads_alarm() {
        // The machine-wide wedge shape (the 2026-11-14 audit's timer
        // find): a live head, then a nearer SLEEP the clock cannot
        // represent. The refusal must answer `TIMER_E_REFUSED` AND
        // leave the machine's alarm on the surviving head — pre-fix,
        // the head-change arm had already silenced the line, nothing
        // re-armed it, and every pending sleep hung forever.
        let mut s = DeadlineServer::new();
        let mut c = FakeClock::new();
        let mut n = FakeNotify::new();
        s.serve(req(TIMER_OP_SLEEP, 1, 5_000, 0xA0), &mut c, &mut n);
        assert_eq!(c.armed, Some(5_000));

        c.refuse = Some(2_000);
        assert_eq!(
            s.serve(req(TIMER_OP_SLEEP, 2, 2_000, 0xA1), &mut c, &mut n),
            Reply::err(2, TIMER_E_REFUSED)
        );
        // The refused record is gone, the survivor is the head again
        // — and its alarm was restored.
        assert_eq!(s.sleeps.len(), 1);
        assert_eq!(s.sleeps[0].tag, 1);
        assert_eq!(
            c.armed,
            Some(5_000),
            "the previous head's alarm survives the refusal"
        );
        assert_eq!(
            c.arms.last(),
            Some(&5_000),
            "the server re-armed the surviving head"
        );

        // And the survivor still fires: the expiry pass delivers it.
        c.advance(5_000);
        assert_eq!(s.expire(c.now, &mut n, &mut c), 1);
        assert_eq!(n.sent, alloc::vec![(1, 5_000)]);
    }
}
