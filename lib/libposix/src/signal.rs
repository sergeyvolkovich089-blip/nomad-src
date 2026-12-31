//! The signal broker — **there is no signal plane anywhere in nomad**
//! (verified: the kernel owns `TASK_KILL`/`TASK_EXIT` and nothing
//! else; no exception frames, no doorbell notify, no signal numbers on
//! any wire), so the POSIX signal half — the actions, the mask, the
//! pending set, the delivery — lives in THIS library, the same home
//! the /dev and /proc emulations took. One library, one process, one
//! broker; no new servers, no kernel changes.
//!
//! ## Hardware faults (PLAN 5.3, 2026-12-11)
//!
//! The kernel now has a thread upcall (`THREAD_UPCALL_SET`): a
//! synchronous fault (`SIGSEGV`/`SIGILL`/`SIGFPE`/`SIGBUS`/`SIGTRAP`)
//! enters `real::c::posix_upcall_entry` on an alternate stack, and the
//! broker delivers it AT ONCE ([`SignalBroker::deliver_fault`]): a
//! catch handler runs (it may long-jump out; returning resumes the
//! faulting instruction), anything else — default, ignored, blocked —
//! ends the process as killed by the signal (`task::signal_exit_word`). Armed at `posix_init_full` and by
//! every spawned thread's trampoline. Stand check: `lib/libc/tests/
//! posix-smoke.c` (NULL store x2 -> handler -> long jump). An
//! asynchronous signal arrives as a `TASK_KICK` after the door word and
//! is delivered at once outside libposix calls; inside one, the
//! poll-point discipline below stands.
//!
//! ## The delivery discipline (the v9's own word)
//!
//! There is no asynchronous preemption a library can perform on
//! itself, so signals are delivered at **poll points** — the borders
//! of the blocking-shaped calls (`read`, `recvfrom`, `poll`,
//! `nanosleep`, `pause`, and the explicit [`Posix::sigpoll`] word):
//! the call arms, the broker delivers every pending unblocked signal
//! (lowest number first, musl's own order), and a call whose answer
//! would be `EAGAIN` answers `EINTR` instead **when a catch handler
//! ran** — exactly the word POSIX spells, honestly narrowed to the
//! poll-point seam and never pretended wider. A signal that arrives
//! MID-call (after the poll point) waits for the NEXT border — the
//! kernel-gap sentence below.
//!
//! KERNEL GAP (the park-point round): a signal arriving while no
//! poll point is crossed (a compute loop, a busy sleeper's inner
//! reads) is not delivered until the process next crosses a border.
//! The kernel's doorbell notify + the SLEEP park word close this; the
//! broker's seam stays — only the delivery TRIGGER moves.
//!
//! ## The refused words (never a silent success)
//!
//! * **job control** — `SIGCONT`/`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/
//!   `SIGTTOU` refuse `ENOSYS` at `kill` time: there is no session
//!   plane, no process group, no stop verb in the kernel. The refusal
//!   is the honest word (a job-control round that grows a session
//!   plane swaps it).
//! * `SA_SIGINFO` (B.3, 2026-12-12) delivers a `siginfo_t` (si_signo/
//!   si_code, si_addr for a fault, SI_USER for kill/raise); the
//!   ucontext argument is NULL (no full ucontext reconstruction).
//!   `sigsetjmp`/`siglongjmp` save/restore the broker mask; `SA_RESTART`
//!   restarts the interrupted data rows (read/write/recv/send/accept).
//! * `SIGKILL`/`SIGSTOP` refuse `sigaction` (`EINVAL`, POSIX's own
//!   untouchable pair); a self-`SIGKILL` exits through the task
//!   plane's `TASK_EXIT` word — the one verb that IS owned.
//! * Cross-process delivery (`kill(pid, sig)` with `sig != SIGKILL`)
//!   is the doorbell-notify round's own item — `ENOSYS` until then;
//!   `SIGKILL` alone rides the kernel's `TASK_KILL` (the task plane's
//!   own seam).
//! * No RT signals (no `SIGRTMIN..MAX` queue): the pending set is a
//!   SET, standard signals never queue — POSIX's own semantics,
//!   documented as the ceiling, not a gap.
//!
//! The numbers are musl's x86-64 row (the crate's whole provenance
//! discipline): 1..=31, the bit for signal `n` at position `n` of a
//! `u32` word.

use crate::errno::Errno;
use core::array::from_fn;

// -- the musl signal row (arch/x86_64) ------------------------------------

/// `SIGHUP` (musl: 1).
pub const SIGHUP: i32 = 1;
/// `SIGINT` (musl: 2) — Ctrl-C's own word (ISIG in the line editor).
pub const SIGINT: i32 = 2;
/// `SIGQUIT` (musl: 3).
pub const SIGQUIT: i32 = 3;
/// `SIGILL` (musl: 4).
pub const SIGILL: i32 = 4;
/// `SIGTRAP` (musl: 5).
pub const SIGTRAP: i32 = 5;
/// `SIGABRT`/`SIGIOT` (musl: 6).
pub const SIGABRT: i32 = 6;
/// `SIGBUS` (musl: 7).
pub const SIGBUS: i32 = 7;
/// `SIGFPE` (musl: 8).
pub const SIGFPE: i32 = 8;
/// `SIGKILL` (musl: 9) — the uncatchable word; a self-KILL rides
/// `TASK_EXIT` straight from the api layer.
pub const SIGKILL: i32 = 9;
/// `SIGUSR1` (musl: 10).
pub const SIGUSR1: i32 = 10;
/// `SIGSEGV` (musl: 11).
pub const SIGSEGV: i32 = 11;
/// `SIGUSR2` (musl: 12).
pub const SIGUSR2: i32 = 12;
/// `SIGPIPE` (musl: 13) — the broken-pipe word (only ever SENT here;
/// the pipe plane itself still answers `EPIPE`, no implicit
/// generation — the api's own documented discipline).
pub const SIGPIPE: i32 = 13;
/// `SIGALRM` (musl: 14) — `alarm`'s own word, the deadline check
/// riding every poll point.
pub const SIGALRM: i32 = 14;
/// `SIGTERM` (musl: 15).
pub const SIGTERM: i32 = 15;
/// `SIGCHLD` (musl: 17) — reaped by the waitpid-lite word (the only
/// GENERATED signal this v9 owns).
pub const SIGCHLD: i32 = 17;
/// `SIGCONT` (musl: 18) — continues a stopped process (job control).
pub const SIGCONT: i32 = 18;
/// `SIGSTOP` (musl: 19) — stops; never caught, blocked or ignored.
pub const SIGSTOP: i32 = 19;
/// `SIGTSTP` (musl: 20) — the terminal's stop (^Z).
pub const SIGTSTP: i32 = 20;
/// `SIGTTIN` (musl: 21) — a background read from the terminal.
pub const SIGTTIN: i32 = 21;
/// `SIGTTOU` (musl: 22) — a background write with `TOSTOP`.
pub const SIGTTOU: i32 = 22;

/// Whether a signal's default action stops the process.
pub fn default_stops(sig: i32) -> bool {
    matches!(sig, 19..=22)
}
/// `SIGWINCH` (musl: 28).
pub const SIGWINCH: i32 = 28;

/// The signal wall: 1..=31 (no RT row).
pub const SIG_WALL: i32 = 31;

// -- the sigaction row (musl's x86-64 bits) --------------------------------

/// `SA_NOCLDSTOP` (musl x86-64: 1) — accepted, inert (no stop plane).
pub const SA_NOCLDSTOP: i32 = 1;
/// `SA_NOCLDWAIT` (musl x86-64: 2) — accepted, inert.
pub const SA_NOCLDWAIT: i32 = 2;
/// `SA_SIGINFO` (musl x86-64: 4) — the three-argument handler with a
/// `siginfo_t` (B.3, 2026-12-12; ucontext NULL).
pub const SA_SIGINFO: i32 = 4;
/// `SA_ONSTACK` (musl x86-64: 0x08000000) — accepted, inert (no alt
/// signal stack a library could switch to).
pub const SA_ONSTACK: i32 = 0x0800_0000;
/// `SA_RESTART` (musl x86-64: 0x10000000) — accepted and STORED; the
/// poll-point model answers `EINTR` regardless (no kernel restart
/// word to ride) — the stored bit is the caller's record, never a
/// promised behavior. Documented divergence.
pub const SA_RESTART: i32 = 0x1000_0000;
/// `SA_NODEFER` (musl x86-64: 0x40000000) — honored: the handler's
/// own signal is not masked while it runs.
pub const SA_NODEFER: i32 = 0x4000_0000;
/// `SA_RESETHAND` (musl x86-64: 0x80000000) — honored: the action
/// resets to `SIG_DFL` after one delivery.
pub const SA_RESETHAND: i32 = 0x8000_0000u32 as i32;

/// `SIG_BLOCK` (musl: 0).
pub const SIG_BLOCK: i32 = 0;
/// `SIG_UNBLOCK` (musl: 1).
pub const SIG_UNBLOCK: i32 = 1;
/// `SIG_SETMASK` (musl: 2).
pub const SIG_SETMASK: i32 = 2;

/// The C world's `SIG_DFL` word (musl: 0 — the pointer sentinel).
pub const SIG_DFL: usize = 0;
/// The C world's `SIG_IGN` word (musl: 1 — the pointer sentinel).
pub const SIG_IGN: usize = 1;

// -- the classification helpers --------------------------------------------

/// Whether a signal's DEFAULT disposition is termination (the
/// kernel's own `default_term_sig` row, Linux's table: every signal
/// but the ignore/stop/continue set — those are the broker's `Dropped`
/// word at delivery).
pub fn default_terminates(sig: i32) -> bool {
    matches!(
        sig,
        SIGHUP
            | SIGINT
            | SIGQUIT
            | SIGILL
            | SIGTRAP
            | SIGABRT
            | SIGBUS
            | SIGFPE
            | SIGKILL
            | SIGUSR1
            | SIGSEGV
            | SIGUSR2
            | SIGPIPE
            | SIGALRM
            | SIGTERM
            | 16 // SIGSTKFLT (x86's own word)
            | 24 // SIGXCPU
            | 25 // SIGXFSZ
            | 26 // SIGVTALRM
            | 27 // SIGPROF
            | 30 // SIGPWR
            | 31 // SIGSYS
    )
}

/// Whether a signal is the job-control row (refused `ENOSYS` at
/// enqueue — no session plane anywhere in nomad).
pub fn is_job_control(sig: i32) -> bool {
    matches!(sig, 18 | 19 | 20 | 21 | 22) // CONT/STOP/TSTP/TTIN/TTOU
}

// -- the set ----------------------------------------------------------------

/// A signal set — one bit per signal 1..=31 (musl's own `sigset_t`
/// shape for the standard row; no RT bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Sigset(u32);

impl Sigset {
    /// The empty set.
    pub fn empty() -> Self {
        Sigset(0)
    }

    /// The full set (every signal 1..=31, POSIX/musl 0-based bit layout).
    pub fn full() -> Self {
        Sigset(0x7FFF_FFFF)
    }

    /// The set from the raw word (the C `sigset_t`'s own bits: signal `n` at bit `n - 1`).
    pub fn from_bits(bits: u32) -> Self {
        Sigset(bits & 0x7FFF_FFFF)
    }

    /// The raw word (the C world's shape).
    pub fn bits(self) -> u32 {
        self.0
    }

    /// Adds `sig` (out-of-range words are a no-op — the caller
    /// validated the range first).
    pub fn add(&mut self, sig: i32) {
        if (1..=SIG_WALL).contains(&sig) {
            self.0 |= 1 << (sig - 1);
        }
    }

    /// Removes `sig`.
    pub fn del(&mut self, sig: i32) {
        if (1..=SIG_WALL).contains(&sig) {
            self.0 &= !(1 << (sig - 1));
        }
    }

    /// Whether `sig` is in the set.
    pub fn has(self, sig: i32) -> bool {
        (1..=SIG_WALL).contains(&sig) && (self.0 >> (sig - 1)) & 1 == 1
    }

    /// The member row, ascending (the delivery order's own source).
    /// Walks the bits, with no memory of its own: the delivery runs on
    /// a thread that may have been interrupted inside `malloc`.
    pub fn iter(self) -> impl Iterator<Item = i32> {
        (1..=SIG_WALL).filter(move |&s| self.has(s))
    }

    /// The union.
    pub fn union(self, other: Sigset) -> Sigset {
        Sigset(self.0 | other.0)
    }
}

// -- the action -------------------------------------------------------------

/// One action's handler word: the default, the ignore, or the catch
/// (a plain `extern "C" fn(i32)`, or the `SA_SIGINFO` three-argument
/// shape; no closures).
// Comparing `Catch` handlers compares fn addresses: good enough for
// sigaction's "same handler as before" bookkeeping, never an identity.
#[allow(unpredictable_function_pointer_comparisons)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigHandler {
    /// `SIG_DFL` — the default disposition (terminative signals exit
    /// through the task plane at delivery; the quiet row is dropped).
    Default,
    /// `SIG_IGN` — the signal is never pended.
    Ignore,
    /// `SIG_ERR`-free catch: the plain handler.
    Catch(extern "C" fn(i32)),
    /// `SA_SIGINFO` catch (B.3, 2026-12-12): the handler takes the
    /// signal, a `siginfo_t` and a ucontext pointer (NULL this round —
    /// no full ucontext reconstruction).
    CatchInfo(extern "C" fn(i32, *mut SigInfo, *mut core::ffi::c_void)),
}

/// `si_code` words (musl's): a user-sent signal (`kill`/`raise`), the
/// two SIGSEGV flavours (the fault's own classification).
pub const SI_USER: i32 = 0;
pub const SEGV_MAPERR: i32 = 1;
pub const SEGV_ACCERR: i32 = 2;

/// `siginfo_t` (B.3 SA_SIGINFO, 2026-12-12): musl's x86-64 layout —
/// `si_signo`/`si_errno`/`si_code` at 0/4/8, a pad word at 12, the
/// 112-byte payload union at 16 (`_kill.si_pid`/`si_uid` at 16/20,
/// `_sigfault.si_addr` at 16). 128 bytes exactly. The Rust side fills
/// the payload by offset; the C header spells the union.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SigInfo {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub __pad0: i32,
    pub __payload: [u8; 112],
}

impl SigInfo {
    /// A user-sent signal's row (`kill`/`raise`): `SI_USER`, the
    /// sender's pid/uid (0 when unknown — the async door word carries
    /// no sender identity this round).
    /// A child event's row (`SIGCHLD`): the `CLD_*` code, the child's
    /// pid and its status (`_sigchld`: pid, uid, status).
    pub fn child(code: i32, pid: i32, status: i32) -> Self {
        let mut s = SigInfo { si_signo: SIGCHLD, si_errno: 0, si_code: code, __pad0: 0, __payload: [0; 112] };
        s.__payload[0..4].copy_from_slice(&pid.to_ne_bytes());
        s.__payload[8..12].copy_from_slice(&status.to_ne_bytes());
        s
    }

    pub fn user(sig: i32, pid: i32, uid: i32) -> Self {
        let mut s = SigInfo { si_signo: sig, si_errno: 0, si_code: SI_USER, __pad0: 0, __payload: [0; 112] };
        s.__payload[0..4].copy_from_slice(&pid.to_ne_bytes());
        s.__payload[4..8].copy_from_slice(&uid.to_ne_bytes());
        s
    }

    /// A hardware fault's row: the `si_code` flavour and the faulting
    /// address (`_sigfault.si_addr`).
    pub fn fault(sig: i32, code: i32, addr: u64) -> Self {
        let mut s = SigInfo { si_signo: sig, si_errno: 0, si_code: code, __pad0: 0, __payload: [0; 112] };
        s.__payload[0..8].copy_from_slice(&addr.to_ne_bytes());
        s
    }

    /// The faulting address (`_sigfault.si_addr`, payload offset 0).
    pub fn addr(&self) -> u64 {
        u64::from_ne_bytes(self.__payload[0..8].try_into().unwrap())
    }
}

impl SigHandler {
    /// The C sentinel word (`SIG_DFL` 0, `SIG_IGN` 1, else the
    /// handler's own address).
    pub fn to_word(self) -> usize {
        match self {
            SigHandler::Default => SIG_DFL,
            SigHandler::Ignore => SIG_IGN,
            SigHandler::Catch(h) => h as usize,
            SigHandler::CatchInfo(h) => h as usize,
        }
    }

    /// The C sentinel word back (0/1 the specials, anything else the
    /// catch).
    pub fn from_word(word: usize) -> Self {
        match word {
            SIG_DFL => SigHandler::Default,
            SIG_IGN => SigHandler::Ignore,
            _ => SigHandler::Catch(unsafe { core::mem::transmute::<usize, extern "C" fn(i32)>(word) }),
        }
    }
}

/// One action: the handler, the mask worn while it runs, the flag row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sigaction {
    /// The disposition.
    pub handler: SigHandler,
    /// The `sa_mask` — blocked while the handler runs, restored after.
    pub mask: Sigset,
    /// The `sa_flags` row (the accepted/stored/inert words the module
    /// doc spells; `SA_NODEFER`/`SA_RESETHAND`/`SA_RESTART` honored,
    /// `SA_SIGINFO` selects the three-argument handler).
    pub flags: i32,
}

impl Sigaction {
    /// The born word: the default disposition, no mask, no flags.
    pub fn new() -> Self {
        Sigaction { handler: SigHandler::Default, mask: Sigset::empty(), flags: 0 }
    }
}

impl Default for Sigaction {
    fn default() -> Self {
        Self::new()
    }
}

// -- the broker --------------------------------------------------------------

/// One delivery's outcome — the poll point's own answer word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing pending and deliverable.
    Calm,
    /// A catch handler ran (the `EINTR` swap's own trigger).
    Ran,
    /// A default-terminative signal came due: the CALLER exits
    /// through the task plane (the broker never exits — the battery
    /// proves the classification without dying).
    Term(i32),
    /// A quiet default (CHLD/URG/WINCH/POLL) was dropped.
    Dropped,
    /// A stop signal's default came due: the CALLER stops.
    Stop(i32),
}

/// The signal broker: the pending set, the action row, the block mask
/// — one process's whole signal half, client-side.
pub struct SignalBroker {
    pending: Sigset,
    actions: [Sigaction; 32],
    blocked: Sigset,
    /// `SA_RESTART` hint (B.3, 2026-12-12): the last delivered catch
    /// handler's action carried `SA_RESTART` — the interrupted data
    /// row restarts instead of answering `EINTR`. Taken (cleared) by
    /// the C row that reads it.
    restart: bool,
    /// Job control: a `SIGCONT` arrived — the stop ends (POSIX: whatever
    /// its action and mask). Taken by the stopped thread.
    cont: bool,
    /// The process is stopped: nothing is delivered until it continues.
    pub stopped: bool,
    /// The last child event's `siginfo` (the launcher's door word):
    /// what a `SA_SIGINFO` handler of `SIGCHLD` sees.
    child: Option<SigInfo>,
}

impl SignalBroker {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn reset_after_fork(&mut self) {
        self.pending = Sigset::empty();
        self.restart = false;
        self.cont = false;
        self.stopped = false;
        self.child = None;
    }

    /// The born broker: every action the default, nothing pending,
    /// nothing blocked.
    pub fn new() -> Self {
        SignalBroker {
            pending: Sigset::empty(),
            actions: from_fn(|_| Sigaction::new()),
            blocked: Sigset::empty(),
            restart: false,
            cont: false,
            stopped: false,
            child: None,
        }
    }

    /// The stop has ended if a `SIGCONT` came (taken: the flag clears).
    pub fn take_continue(&mut self) -> bool {
        core::mem::replace(&mut self.cont, false)
    }

    /// One word from the signal door (process model Г): the number in
    /// the low 7 bits; a child event (`SIGCHLD` with a `CLD_*` code
    /// above it, permabi's `pm_child_word`) keeps its `siginfo`, and a
    /// stop or continue of the child drops under `SA_NOCLDSTOP`.
    pub fn enqueue_word(&mut self, word: u64) -> Result<(), Errno> {
        let sig = (word & 0x7f) as i32;
        let code = ((word >> 8) & 0xff) as i32;
        // A terminal stop to a member of an orphaned group: dropped at
        // its default (POSIX), caught as ever.
        if (SIGTSTP..=SIGTTOU).contains(&sig)
            && word & permabi::PM_SIGNAL_ORPHANED != 0
            && self.actions[sig as usize].handler == SigHandler::Default
        {
            return Ok(());
        }
        if sig == SIGCHLD && code != 0 {
            if matches!(code, crate::task::CLD_STOPPED | crate::task::CLD_CONTINUED) && self.actions[SIGCHLD as usize].flags & SA_NOCLDSTOP != 0 {
                return Ok(());
            }
            let status = ((word >> 16) & 0xff) as i32;
            let pid = ((word >> 24) & 0xffff_ffff) as i32;
            self.child = Some(SigInfo::child(code, pid, status));
        }
        self.enqueue(sig)
    }

    /// `SA_RESTART`'s hint (B.3): take and clear — `true` when the last
    /// delivered catch handler's action carried `SA_RESTART` (the data
    /// row restarts rather than answering `EINTR`).
    pub fn take_restart(&mut self) -> bool {
        core::mem::replace(&mut self.restart, false)
    }

    /// `siglongjmp`'s mask restore (B.3, 2026-12-12): the saved blocked
    /// word back (a handler that long-jumped out never ran the broker's
    /// own restore — `sigsetjmp` saved the mask, `siglongjmp` puts it
    /// back here before the jump). The untouchable pair stays unblocked.
    pub fn restore_mask(&mut self, bits: u32) {
        self.blocked = Sigset::from_bits(bits);
        self.blocked.del(SIGKILL);
        self.blocked.del(19);
    }

    /// `sigaction(2)`: install, and hand back the previous word.
    /// `SIGKILL`/`SIGSTOP` refuse `EINVAL` (POSIX's untouchable pair).
    /// `SA_SIGINFO` (B.3, 2026-12-12) selects the three-argument
    /// handler: the same address the C world spells `sa_sigaction`.
    pub fn set_action(&mut self, sig: i32, mut act: Sigaction) -> Result<Sigaction, Errno> {
        if !(1..=SIG_WALL).contains(&sig) || sig == SIGKILL || sig == 19 {
            return Err(Errno::InVal);
        }
        if act.flags & SA_SIGINFO != 0 {
            if let SigHandler::Catch(h) = act.handler {
                // SAFETY: the C contract — SA_SIGINFO means the address
                // is the three-argument `sa_sigaction`, not sa_handler.
                act.handler = SigHandler::CatchInfo(unsafe {
                    core::mem::transmute::<extern "C" fn(i32), extern "C" fn(i32, *mut SigInfo, *mut core::ffi::c_void)>(h)
                });
            }
        }
        let old = self.actions[sig as usize];
        self.actions[sig as usize] = act;
        // POSIX: setting SIG_IGN (or SIG_DFL for a signal whose default is ignore)
        // discards any pending instance immediately.
        if act.handler == SigHandler::Ignore
            || (act.handler == SigHandler::Default && !default_terminates(sig))
        {
            self.pending.del(sig);
        }
        Ok(old)
    }

    /// The signals whose action is `SIG_IGN`.
    pub fn ignored_set(&self) -> Sigset {
        let mut out = Sigset::empty();
        for sig in 1..=SIG_WALL {
            if self.actions[sig as usize].handler == SigHandler::Ignore {
                out.add(sig);
            }
        }
        out
    }

    /// The signal state a new image gets ([`crate::task::BirthSignals`]):
    /// the mask, the ignored set, and — for `exec` — the pending set.
    pub fn birth_signals(&self, keep_pending: bool) -> crate::task::BirthSignals {
        crate::task::BirthSignals {
            mask: self.blocked.bits(),
            ignored: self.ignored_set().bits(),
            pending: if keep_pending { self.pending.bits() } else { 0 },
        }
    }

    /// A new image takes the state its creator passed: the mask, the
    /// ignored signals (`SIGKILL` and `SIGSTOP` never), the pending set
    /// less what is ignored. Every other action is the default already.
    pub fn adopt_birth(&mut self, b: &crate::task::BirthSignals) {
        self.restore_mask(b.mask);
        let ignored = Sigset::from_bits(b.ignored);
        for sig in ignored.iter() {
            if (1..=SIG_WALL).contains(&sig) && sig != SIGKILL && sig != 19 {
                self.actions[sig as usize] = Sigaction { handler: SigHandler::Ignore, ..Sigaction::new() };
            }
        }
        for sig in Sigset::from_bits(b.pending).iter() {
            if (1..=SIG_WALL).contains(&sig) && !ignored.has(sig) {
                self.pending.add(sig);
            }
        }
    }

    /// The action row's read word.
    pub fn action(&self, sig: i32) -> Result<Sigaction, Errno> {
        if !(1..=SIG_WALL).contains(&sig) {
            return Err(Errno::InVal);
        }
        Ok(self.actions[sig as usize])
    }

    /// `sigprocmask(2)`: `how` = `SIG_BLOCK`/`SIG_UNBLOCK`/
    /// `SIG_SETMASK` (`None` = the query word — the old mask still
    /// comes home). `SIGKILL`/`SIGSTOP` cannot be blocked (POSIX's
    /// own word: the bits simply never land in the mask).
    pub fn set_mask(
        &mut self,
        how: i32,
        new: Option<&Sigset>,
        old: Option<&mut Sigset>,
    ) -> Result<(), Errno> {
        if !matches!(how, SIG_BLOCK | SIG_UNBLOCK | SIG_SETMASK) {
            return Err(Errno::InVal);
        }
        let was = self.blocked;
        if let Some(out) = old {
            *out = was;
        }
        let Some(set) = new else {
            return Ok(());
        };
        match how {
            SIG_BLOCK => self.blocked = was.union(*set),
            SIG_UNBLOCK => {
                let mut m = was;
                for s in set.iter() {
                    m.del(s);
                }
                self.blocked = m;
            }
            SIG_SETMASK => self.blocked = *set,
            _ => return Err(Errno::InVal),
        }
        // The untouchable pair never blocks (kernel's own rule).
        self.blocked.del(SIGKILL);
        self.blocked.del(19);
        Ok(())
    }

    /// `sigpending(2)`: the pending set, blocked ones included
    /// (POSIX's own word).
    pub fn pending(&self) -> Sigset {
        self.pending
    }

    /// The blocked set's read word (the poll discipline's own query).
    pub fn blocked_set(&self) -> Sigset {
        self.blocked
    }

    /// `kill(self, sig)`'s enqueue word: valid range, the
    /// job-control row refused `ENOSYS`, an `SIG_IGN` action dropping
    /// the signal at the door (POSIX: ignored signals never pend).
    pub fn enqueue(&mut self, sig: i32) -> Result<(), Errno> {
        if !(0..=SIG_WALL).contains(&sig) {
            return Err(Errno::InVal);
        }
        if sig == 0 {
            return Ok(()); // the existence probe's own word
        }
        // Job control's generation rules (POSIX): a continue discards
        // the pending stops and resumes the process whatever its action
        // and mask; a stop discards a pending continue.
        if sig == SIGCONT {
            for s in 19..=22 {
                self.pending.del(s);
            }
            self.cont = true;
        } else if default_stops(sig) {
            self.pending.del(SIGCONT);
        }
        if self.actions[sig as usize].handler == SigHandler::Ignore {
            return Ok(());
        }
        self.pending.add(sig);
        Ok(())
    }

    /// The signal [`Self::take`] would deliver next, without taking it:
    /// the lowest unblocked pending one (`SIGKILL` first).
    fn next_due(&self) -> Option<i32> {
        if self.stopped {
            return None; // a stopped process runs no handler
        }
        if self.pending.has(SIGKILL) {
            return Some(SIGKILL);
        }
        self.pending.iter().find(|s| !self.blocked.has(*s))
    }

    /// Whether a pending signal would interrupt the call now: one with a
    /// handler, or one whose default ends the process. Quiet ones
    /// (ignored, or a default that drops them) are dropped here.
    /// ROADMAP B.4 4b: the poll point only notices; the handler runs
    /// later, at the call's border, with no borrow of the state.
    pub fn due(&mut self) -> bool {
        while let Some(sig) = self.next_due() {
            match self.actions[sig as usize].handler {
                SigHandler::Catch(_) | SigHandler::CatchInfo(_) => return true,
                SigHandler::Default if default_terminates(sig) || default_stops(sig) => return true,
                SigHandler::Ignore | SigHandler::Default => self.pending.del(sig),
            }
        }
        false
    }

    /// Takes ONE signal for delivery, the lowest deliverable number
    /// (musl's own order). A handler's mask is worn at once; the
    /// caller runs the handler ([`invoke`]) holding nothing, then gives
    /// the mask back with [`Self::finish`]. The broker never exits and
    /// never touches the task plane: the caller owns `Term`.
    pub fn take(&mut self) -> Delivery {
        let Some(sig) = self.next_due() else {
            return Delivery::Calm;
        };
        self.pending.del(sig);
        let act = self.actions[sig as usize];
        match act.handler {
            SigHandler::Ignore => Delivery::Dropped, // raced an un-ignore: quiet
            SigHandler::Catch(_) | SigHandler::CatchInfo(_) => {
                let restore = self.wear_mask(sig, &act);
                let info = match (sig, self.child.take()) {
                    (SIGCHLD, Some(info)) => info,
                    _ => SigInfo::user(sig, 0, 0),
                };
                Delivery::Run(Pending { handler: act.handler, sig, info, restore })
            }
            SigHandler::Default => {
                if default_stops(sig) {
                    Delivery::Stop(sig)
                } else if default_terminates(sig) {
                    Delivery::Term(sig)
                } else {
                    Delivery::Dropped
                }
            }
        }
    }

    /// A handler [`Self::take`] handed out has returned: its mask comes
    /// off. (A handler that long-jumped out never comes here;
    /// `siglongjmp` restores the mask it saved.)
    pub fn finish(&mut self, restore: Sigset) {
        self.blocked = restore;
        self.blocked.del(SIGKILL);
        self.blocked.del(19);
    }

    /// [`Self::take`], [`invoke`] and [`Self::finish`] in one, for a
    /// caller that may run the handler where it stands (the broker's
    /// own tests).
    pub fn deliver(&mut self) -> Outcome {
        match self.take() {
            Delivery::Calm => Outcome::Calm,
            Delivery::Dropped => Outcome::Dropped,
            Delivery::Term(sig) => Outcome::Term(sig),
            Delivery::Stop(sig) => Outcome::Stop(sig),
            Delivery::Run(mut p) => {
                invoke(&mut p);
                self.finish(p.restore);
                Outcome::Ran
            }
        }
    }

    /// The handler's mask discipline (shared by both catch shapes):
    /// `SA_RESETHAND` resets BEFORE the call, the worn mask is the old
    /// union `sa_mask` (+ the signal itself unless `SA_NODEFER`), the
    /// old word answered for the restore (it rides in the [`Pending`],
    /// so a nested handler keeps its own), and the `SA_RESTART` hint
    /// set. A long-jumping handler never reaches the restore —
    /// `siglongjmp` owns that path.
    fn wear_mask(&mut self, sig: i32, act: &Sigaction) -> Sigset {
        if act.flags & SA_RESETHAND != 0 {
            self.actions[sig as usize] = Sigaction::new();
        }
        let before = self.blocked;
        self.blocked = self.blocked.union(act.mask);
        if act.flags & SA_NODEFER == 0 {
            self.blocked.add(sig);
        }
        self.blocked.del(SIGKILL);
        self.blocked.del(19);
        self.restart = act.flags & SA_RESTART != 0;
        before
    }
}

/// The process's signals under their own lock (ROADMAP B.4 4b): the
/// asynchronous trampoline, `kill` to itself, `sigaction`, `sigprocmask`
/// and `sigpending` take only this lock, never the state's. In the lock
/// order it comes after the state's lock and before the thread book's.
/// The lock is never held while a handler runs: [`SignalBroker::take`]
/// under it, [`invoke`] outside, [`SignalBroker::finish`] under it again.
pub struct Signals {
    lock: crate::lock::StateLock,
    broker: core::cell::UnsafeCell<SignalBroker>,
}

// SAFETY: the broker is only reached through `with`, under the lock.
unsafe impl Sync for Signals {}

impl Signals {
    pub fn new() -> Self {
        Self { lock: crate::lock::StateLock::new(), broker: core::cell::UnsafeCell::new(SignalBroker::new()) }
    }

    /// A fresh set that lives as long as the process: `Posix` and the
    /// lock-free C paths share it by reference.
    pub fn leak() -> &'static Signals {
        alloc::boxed::Box::leak(alloc::boxed::Box::new(Signals::new()))
    }

    /// Runs `f` on the broker under the lock. `f` must not run a handler
    /// or wait. Counts as a call in flight: a kick that comes meanwhile
    /// runs its handlers after the lock is let go, not under it.
    pub fn with<R>(&self, f: impl FnOnce(&mut SignalBroker) -> R) -> R {
        crate::lock::enter();
        self.lock.acquire();
        // SAFETY: the lock is ours; `f` cannot reach `with` again, as
        // it only sees the broker.
        let r = f(unsafe { &mut *self.broker.get() });
        self.lock.release();
        crate::lock::leave();
        r
    }

    /// Delivers what is due, lowest first, each handler with no lock of
    /// this set held; `exit` ends the process for a terminating one.
    /// `true` — a handler ran.
    pub fn deliver(&self, fate: &mut dyn FnMut(Fate)) -> bool {
        let mut ran = false;
        loop {
            match self.with(|b| b.take()) {
                Delivery::Calm => return ran,
                Delivery::Dropped => {}
                Delivery::Term(sig) => fate(Fate::Term(sig)),
                Delivery::Stop(sig) => fate(Fate::Stop(sig)),
                Delivery::Run(mut p) => {
                    invoke(&mut p);
                    self.with(|b| b.finish(p.restore));
                    ran = true;
                }
            }
        }
    }
}

impl Default for Signals {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`SignalBroker::take`] hands out.
#[derive(Clone, Copy, Debug)]
pub enum Delivery {
    /// Nothing pending and deliverable.
    Calm,
    /// A quiet one was dropped.
    Dropped,
    /// A default-terminative signal came due: the caller exits.
    Term(i32),
    /// A stop signal's default came due: the caller stops the process.
    Stop(i32),
    /// A handler to run, its mask already worn.
    Run(Pending),
}

/// What [`Signals::deliver`] asks its caller to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// End the process as killed by the signal.
    Term(i32),
    /// Stop the process until a `SIGCONT`.
    Stop(i32),
}

/// A handler taken for delivery ([`SignalBroker::take`]).
#[derive(Clone, Copy)]
pub struct Pending {
    handler: SigHandler,
    sig: i32,
    info: SigInfo,
    /// The blocked set to restore once the handler returns.
    pub restore: Sigset,
}

impl core::fmt::Debug for Pending {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pending").field("sig", &self.sig).finish_non_exhaustive()
    }
}

/// Runs a taken handler. The caller must hold no borrow of the state:
/// the handler is program code and may call libposix (ROADMAP B.4 4b).
pub fn invoke(p: &mut Pending) {
    match p.handler {
        SigHandler::Catch(h) => run_handler(h, p.sig),
        SigHandler::CatchInfo(h) => run_handler_info(h, p.sig, &mut p.info),
        SigHandler::Ignore | SigHandler::Default => {}
    }
}

/// Runs the program's handler. The call that delivers it is not "in
/// flight" meanwhile, and the state's lock is let go: the handler is
/// program code, it may call libposix, and it may long-jump out — then
/// the count stays at zero and the lock free, instead of wedging the
/// asynchronous delivery and the other threads for good. A handler that
/// returns finds the call where it was.
fn run_handler(h: extern "C" fn(i32), sig: i32) {
    let (depth, held) = (crate::lock::suspend(), crate::lock::STATE.release_all());
    h(sig);
    crate::lock::STATE.restore(held);
    crate::lock::resume(depth);
}

/// The `SA_SIGINFO` handler's call (B.3): the same in-flight discipline,
/// the `siginfo_t` and a NULL ucontext ride along (no full ucontext
/// reconstruction this round — the fault address lives in the siginfo).
fn run_handler_info(h: extern "C" fn(i32, *mut SigInfo, *mut core::ffi::c_void), sig: i32, info: &mut SigInfo) {
    let (depth, held) = (crate::lock::suspend(), crate::lock::STATE.release_all());
    h(sig, info, core::ptr::null_mut());
    crate::lock::STATE.restore(held);
    crate::lock::resume(depth);
}

/// The synchronous-fault word's outcome (PLAN 5.3: the thread upcall
/// hands the broker a hardware fault as `SIGSEGV`/`SIGILL`/`SIGFPE`/
/// `SIGBUS`/`SIGTRAP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultOutcome {
    /// The catch handler ran and returned (the caller resumes the
    /// faulting instruction — POSIX's own undefined-but-classic word —
    /// unless the handler left through a long jump).
    Ran,
    /// No handler, ignored or blocked: a synchronous fault cannot be
    /// ignored (POSIX: undefined) — the process dies of the signal.
    Die(i32),
}

impl SignalBroker {
    /// Deliver a synchronous fault signal RIGHT NOW (never queued — the
    /// faulting instruction cannot proceed). A blocked or ignored or
    /// default action is fatal: re-executing the instruction would
    /// fault forever. `code`/`addr` feed the `SA_SIGINFO` handler's
    /// `siginfo_t` (B.3): the `si_code` flavour and the faulting address.
    pub fn deliver_fault(&mut self, sig: i32, code: i32, addr: u64) -> FaultOutcome {
        match self.take_fault(sig, code, addr) {
            Ok(mut p) => {
                invoke(&mut p);
                self.finish(p.restore);
                FaultOutcome::Ran
            }
            Err(sig) => FaultOutcome::Die(sig),
        }
    }

    /// The fault's handler, taken as [`Self::take`] does (mask worn), or
    /// `Err(sig)`: the process dies (no handler, blocked or ignored).
    pub fn take_fault(&mut self, sig: i32, code: i32, addr: u64) -> Result<Pending, i32> {
        if !(1..=SIG_WALL).contains(&sig) || self.blocked.has(sig) {
            return Err(sig);
        }
        let act = self.actions[sig as usize];
        match act.handler {
            SigHandler::Catch(_) | SigHandler::CatchInfo(_) => {
                let restore = self.wear_mask(sig, &act);
                Ok(Pending { handler: act.handler, sig, info: SigInfo::fault(sig, code, addr), restore })
            }
            _ => Err(sig),
        }
    }
}

/// The POSIX signal of a hardware exception (the x86 vector): the
/// kernel reports vectors only, the numbers are this library's.
pub fn signal_of_vector(vector: u32) -> i32 {
    match vector {
        0 | 16 | 19 => 8, // SIGFPE
        1 | 3 => 5,       // SIGTRAP
        6 => 4,           // SIGILL
        17 => 7,          // SIGBUS
        _ => 11,          // SIGSEGV
    }
}

impl Default for SignalBroker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicI32, Ordering};

    static RAN: AtomicI32 = AtomicI32::new(-1);
    extern "C" fn mark(sig: i32) {
        RAN.store(sig, Ordering::Relaxed);
    }

    /// Process model B: what a new image keeps — the mask, the ignored
    /// signals (never SIGKILL/SIGSTOP), the pending set less the
    /// ignored; a caught signal is back at its default.
    #[test]
    fn a_new_image_keeps_the_mask_and_the_ignored() {
        let mut b = SignalBroker::new();
        let ign = Sigaction { handler: SigHandler::Ignore, ..Sigaction::new() };
        let catch = Sigaction { handler: SigHandler::Catch(mark), ..Sigaction::new() };
        b.set_action(SIGPIPE, ign).unwrap();
        b.set_action(SIGUSR1, catch).unwrap();
        let mut m = Sigset::empty();
        m.add(SIGUSR2);
        b.set_mask(SIG_SETMASK, Some(&m), None).unwrap();
        b.enqueue(SIGUSR2).unwrap();
        let exec = b.birth_signals(true);
        assert_eq!(exec.pending, m.bits());
        assert_eq!(b.birth_signals(false).pending, 0, "a spawned child starts with none pending");

        let mut child = SignalBroker::new();
        let mut kill = Sigset::empty();
        kill.add(SIGKILL);
        child.adopt_birth(&crate::task::BirthSignals { ignored: exec.ignored | kill.bits(), ..exec });
        assert_eq!(child.blocked_set(), m);
        assert_eq!(child.action(SIGPIPE).unwrap().handler, SigHandler::Ignore);
        assert_eq!(child.action(SIGUSR1).unwrap().handler, SigHandler::Default);
        assert_eq!(child.action(SIGKILL).unwrap().handler, SigHandler::Default);
        assert!(child.pending().has(SIGUSR2));
    }

    /// B.4 4b: the signals' own set — a handler runs with its lock let
    /// go (the handler may take it: `kill` to itself inside it), a
    /// terminating one goes to the caller's exit.
    #[test]
    fn the_signals_set_delivers_outside_its_lock() {
        let s = Signals::leak();
        let act = Sigaction { handler: SigHandler::Catch(mark), mask: Sigset::empty(), flags: 0 };
        s.with(|b| b.set_action(SIGUSR1, act)).unwrap();
        s.with(|b| b.enqueue(SIGUSR1)).unwrap();
        s.with(|b| b.enqueue(SIGTERM)).unwrap();
        RAN.store(-1, Ordering::Relaxed);
        let mut exits = alloc::vec::Vec::new();
        assert!(s.deliver(&mut |sig| exits.push(sig)));
        assert_eq!(RAN.load(Ordering::Relaxed), SIGUSR1);
        assert_eq!(exits, alloc::vec![Fate::Term(SIGTERM)]);
        assert!(!s.lock.held(), "no lock left behind");
        assert_eq!(s.with(|b| b.blocked_set()), Sigset::empty());
    }

    /// B.4 4b: a handler taken while another one runs (the inner
    /// call's border) keeps its own restore word; each `finish` puts
    /// back exactly what its `take` covered, and the poll point only
    /// notices (`due`), dropping the quiet ones.
    #[test]
    fn nested_handlers_restore_their_own_masks() {
        let mut b = SignalBroker::new();
        let act = Sigaction { handler: SigHandler::Catch(mark), mask: Sigset::empty(), flags: 0 };
        b.set_action(SIGUSR1, act).unwrap();
        b.set_action(SIGUSR2, act).unwrap();
        b.enqueue(SIGCHLD).unwrap(); // default: dropped quietly
        assert!(!b.due());
        assert_eq!(b.pending(), Sigset::empty());
        b.enqueue(SIGUSR1).unwrap();
        assert!(b.due());
        let Delivery::Run(outer) = b.take() else { panic!("usr1 runs") };
        assert!(b.blocked_set().has(SIGUSR1));
        b.enqueue(SIGUSR2).unwrap();
        let Delivery::Run(inner) = b.take() else { panic!("usr2 runs") };
        assert!(b.blocked_set().has(SIGUSR1) && b.blocked_set().has(SIGUSR2));
        b.finish(inner.restore);
        assert!(b.blocked_set().has(SIGUSR1) && !b.blocked_set().has(SIGUSR2));
        b.finish(outer.restore);
        assert_eq!(b.blocked_set(), Sigset::empty());
        assert!(matches!(b.take(), Delivery::Calm));
    }

    /// The action row: install/get round trip, the untouchable pair
    /// and SA_SIGINFO refuse EINVAL.
    #[test]
    fn the_action_row() {
        let mut b = SignalBroker::new();
        assert_eq!(b.action(SIGINT).unwrap().handler, SigHandler::Default);
        let old = b
            .set_action(SIGINT, Sigaction {
                handler: SigHandler::Catch(mark),
                mask: Sigset::from_bits(1 << SIGUSR2),
                flags: 0,
            })
            .unwrap();
        assert_eq!(old.handler, SigHandler::Default);
        assert_eq!(b.action(SIGINT).unwrap().handler, SigHandler::Catch(mark));
        assert_eq!(b.set_action(SIGKILL, Sigaction::new()), Err(Errno::InVal));
        assert_eq!(b.set_action(19, Sigaction::new()), Err(Errno::InVal));
        // B.3 (2026-12-12): SA_SIGINFO is accepted — a Catch handler
        // becomes the three-argument CatchInfo shape.
        b.set_action(SIGUSR1, Sigaction {
            handler: SigHandler::Catch(mark),
            mask: Sigset::empty(),
            flags: SA_SIGINFO,
        })
        .unwrap();
        assert!(matches!(b.action(SIGUSR1).unwrap().handler, SigHandler::CatchInfo(_)));
        assert_eq!(b.action(0), Err(Errno::InVal));
        assert_eq!(b.action(32), Err(Errno::InVal));
    }

    /// The mask words: block/unblock/setmask, the old word home, the
    /// untouchable pair never blocked.
    #[test]
    fn the_mask_words() {
        let mut b = SignalBroker::new();
        let mut old = Sigset::empty();
        b.set_mask(SIG_BLOCK, Some(&Sigset::from_bits(1 << (SIGINT - 1))), Some(&mut old))
            .unwrap();
        assert_eq!(old, Sigset::empty());
        assert!(b.blocked_set().has(SIGINT));
        b.set_mask(
            SIG_BLOCK,
            Some(&Sigset::from_bits(1 << (SIGKILL - 1) | 1 << (19 - 1))),
            None,
        )
            .unwrap();
        assert!(!b.blocked_set().has(SIGKILL)); // never blocked
        let mut old2 = Sigset::full();
        b.set_mask(SIG_SETMASK, Some(&Sigset::empty()), Some(&mut old2))
            .unwrap();
        assert!(old2.has(SIGINT));
        b.set_mask(SIG_UNBLOCK, Some(&Sigset::from_bits(1 << (SIGTERM - 1))), None)
            .unwrap();
        assert_eq!(b.set_mask(9, None, None), Err(Errno::InVal));
    }

    /// The enqueue word: job control's generation rules, SIG_IGN drops
    /// at the door, the pending set answers.
    #[test]
    fn the_enqueue_word() {
        let mut b = SignalBroker::new();
        b.enqueue(SIGUSR1).unwrap();
        assert!(b.pending().has(SIGUSR1));
        // A stop at its default stops; a continue discards it and
        // resumes; a stop discards a pending continue.
        assert!(matches!(b.take(), Delivery::Term(SIGUSR1)));
        b.enqueue(SIGTSTP).unwrap();
        assert!(matches!(b.take(), Delivery::Stop(SIGTSTP)));
        b.enqueue(SIGSTOP).unwrap();
        b.enqueue(SIGCONT).unwrap();
        assert!(!b.pending().has(SIGSTOP) && b.take_continue() && !b.take_continue());
        b.enqueue(SIGSTOP).unwrap();
        assert!(!b.pending().has(SIGCONT));
        b.stopped = true;
        assert!(matches!(b.take(), Delivery::Calm), "a stopped process runs nothing");
        b.stopped = false;
        assert!(matches!(b.take(), Delivery::Stop(SIGSTOP)));
        // A child event under SA_NOCLDSTOP: a stop drops, an exit stays.
        extern "C" fn quiet(_: i32) {}
        b.set_action(SIGCHLD, Sigaction { handler: SigHandler::Catch(quiet), mask: Sigset::empty(), flags: SA_NOCLDSTOP })
            .unwrap();
        b.enqueue_word(permabi::pm_child_word(5, 19, 0x1234)).unwrap();
        assert!(!b.pending().has(SIGCHLD));
        b.enqueue_word(permabi::pm_child_word(1, 3, 0x1234)).unwrap();
        assert!(b.pending().has(SIGCHLD));
        b.set_action(SIGUSR2, Sigaction {
            handler: SigHandler::Ignore,
            mask: Sigset::empty(),
            flags: 0,
        })
        .unwrap();
        b.enqueue(SIGUSR2).unwrap();
        assert!(!b.pending().has(SIGUSR2));
        assert_eq!(b.enqueue(32), Err(Errno::InVal));
    }

    /// The delivery word: the catch runs (the lowest number first),
    /// the mask is worn and restored, SA_RESETHAND resets, the
    /// default terminative classification answers Term, the quiet
    /// row drops.
    #[test]
    fn the_delivery_word() {
        let mut b = SignalBroker::new();
        RAN.store(0, Ordering::Relaxed);
        b.set_action(SIGUSR1, Sigaction {
            handler: SigHandler::Catch(mark),
            mask: Sigset::from_bits(1 << (SIGUSR2 - 1)),
            flags: 0,
        })
        .unwrap();
        b.enqueue(SIGUSR1).unwrap();
        assert_eq!(b.deliver(), Outcome::Ran);
        assert_eq!(RAN.load(Ordering::Relaxed), SIGUSR1);
        assert_eq!(b.deliver(), Outcome::Calm);
        // Lowest first: two pended, the lower delivers first.
        b.enqueue(SIGTERM).unwrap();
        b.enqueue(SIGUSR1).unwrap();
        assert_eq!(b.deliver(), Outcome::Ran);
        assert_eq!(RAN.load(Ordering::Relaxed), SIGUSR1);
        assert_eq!(b.deliver(), Outcome::Term(SIGTERM)); // default terminates
        // Blocked: stays pending, sigpending answers it.
        b.set_mask(SIG_BLOCK, Some(&Sigset::from_bits(1 << (SIGUSR1 - 1))), None)
            .unwrap();
        b.enqueue(SIGUSR1).unwrap();
        assert_eq!(b.deliver(), Outcome::Calm);
        assert!(b.pending().has(SIGUSR1));
        b.set_mask(SIG_UNBLOCK, Some(&Sigset::from_bits(1 << (SIGUSR1 - 1))), None)
            .unwrap();
        assert_eq!(b.deliver(), Outcome::Ran);
        // The quiet row drops.
        b.enqueue(SIGCHLD).unwrap();
        assert_eq!(b.deliver(), Outcome::Dropped);
        // RESETHAND: one catch, then the default word.
        b.set_action(SIGUSR2, Sigaction {
            handler: SigHandler::Catch(mark),
            mask: Sigset::empty(),
            flags: SA_RESETHAND,
        })
        .unwrap();
        b.enqueue(SIGUSR2).unwrap();
        assert_eq!(b.deliver(), Outcome::Ran);
        assert_eq!(b.action(SIGUSR2).unwrap().handler, SigHandler::Default);
    }

    /// The set's own words: full/empty/union round trips.
    #[test]
    fn the_set_s_own_words() {
        let f = Sigset::full();
        assert!(f.has(1) && f.has(31) && !f.has(0) && !f.has(32));
        let mut a = Sigset::empty();
        a.add(SIGINT);
        assert!(a.iter().eq([SIGINT]));
        a.del(SIGINT);
        assert_eq!(a.iter().next(), None);
        assert_eq!(Sigset::from_bits(0xFFFF_FFFF).bits(), 0x7FFF_FFFF);
    }

    /// PLAN 5.3: a hardware fault delivers at once to a catch handler,
    /// and is fatal when blocked, ignored or defaulted.
    #[test]
    fn a_fault_is_delivered_now_or_kills() {
        let mut b = SignalBroker::new();
        assert_eq!(b.deliver_fault(SIGSEGV, SEGV_MAPERR, 0), FaultOutcome::Die(SIGSEGV), "default: die");
        b.set_action(SIGSEGV, Sigaction { handler: SigHandler::Catch(mark), mask: Sigset::empty(), flags: 0 }).unwrap();
        RAN.store(-1, Ordering::Relaxed);
        assert_eq!(b.deliver_fault(SIGSEGV, SEGV_MAPERR, 0), FaultOutcome::Ran);
        assert_eq!(RAN.load(Ordering::Relaxed), SIGSEGV);
        assert!(!b.blocked_set().has(SIGSEGV), "mask restored after the handler");
        // Blocked in the broker: re-executing would fault forever -> die.
        let mut m = Sigset::empty();
        m.add(SIGSEGV);
        b.set_mask(0, Some(&m), None).unwrap();
        assert_eq!(b.deliver_fault(SIGSEGV, SEGV_MAPERR, 0), FaultOutcome::Die(SIGSEGV));
        b.set_mask(1, Some(&m), None).unwrap();
        b.set_action(SIGILL, Sigaction { handler: SigHandler::Ignore, mask: Sigset::empty(), flags: 0 }).unwrap();
        assert_eq!(b.deliver_fault(SIGILL, SEGV_MAPERR, 0), FaultOutcome::Die(SIGILL), "a fault cannot be ignored");
        assert_eq!(b.deliver_fault(0, SEGV_MAPERR, 0), FaultOutcome::Die(0));
    }

    // -- B.3 (2026-12-12): SA_SIGINFO / SA_RESTART / siglongjmp mask --

    static INFO_SIG: AtomicI32 = AtomicI32::new(-1);
    static INFO_CODE: AtomicI32 = AtomicI32::new(-1);
    static INFO_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    extern "C" fn mark_info(sig: i32, info: *mut SigInfo, _uc: *mut core::ffi::c_void) {
        INFO_SIG.store(sig, Ordering::Relaxed);
        // SAFETY: the broker hands a live siginfo_t.
        let info = unsafe { &*info };
        INFO_CODE.store(info.si_code, Ordering::Relaxed);
        INFO_ADDR.store(info.addr(), Ordering::Relaxed);
    }

    /// SA_SIGINFO: the three-argument handler runs with the siginfo —
    /// a user signal carries SI_USER, a fault its code and address.
    #[test]
    fn sa_siginfo_delivers_the_siginfo() {
        let mut b = SignalBroker::new();
        b.set_action(SIGUSR1, Sigaction {
            handler: SigHandler::CatchInfo(mark_info),
            mask: Sigset::empty(),
            flags: SA_SIGINFO,
        })
        .unwrap();
        b.enqueue(SIGUSR1).unwrap();
        assert_eq!(b.deliver(), Outcome::Ran);
        assert_eq!(INFO_SIG.load(Ordering::Relaxed), SIGUSR1);
        assert_eq!(INFO_CODE.load(Ordering::Relaxed), SI_USER);
        // A fault: si_code + si_addr ride the siginfo.
        b.set_action(SIGSEGV, Sigaction {
            handler: SigHandler::CatchInfo(mark_info),
            mask: Sigset::empty(),
            flags: SA_SIGINFO,
        })
        .unwrap();
        assert_eq!(b.deliver_fault(SIGSEGV, SEGV_ACCERR, 0xdead_beef), FaultOutcome::Ran);
        assert_eq!(INFO_SIG.load(Ordering::Relaxed), SIGSEGV);
        assert_eq!(INFO_CODE.load(Ordering::Relaxed), SEGV_ACCERR);
        assert_eq!(INFO_ADDR.load(Ordering::Relaxed), 0xdead_beef);
        assert!(!b.blocked_set().has(SIGSEGV), "mask restored");
    }

    /// SA_RESTART: the hint is set when the caught action carries it,
    /// taken (cleared) by the reader; absent otherwise.
    #[test]
    fn sa_restart_sets_the_takeable_hint() {
        let mut b = SignalBroker::new();
        b.set_action(SIGUSR1, Sigaction { handler: SigHandler::Catch(mark), mask: Sigset::empty(), flags: SA_RESTART })
            .unwrap();
        b.enqueue(SIGUSR1).unwrap();
        assert_eq!(b.deliver(), Outcome::Ran);
        assert!(b.take_restart(), "SA_RESTART set the hint");
        assert!(!b.take_restart(), "taken once");
        // Without the flag: no hint.
        b.set_action(SIGUSR2, Sigaction { handler: SigHandler::Catch(mark), mask: Sigset::empty(), flags: 0 })
            .unwrap();
        b.enqueue(SIGUSR2).unwrap();
        assert_eq!(b.deliver(), Outcome::Ran);
        assert!(!b.take_restart());
    }

    /// siglongjmp's mask restore: a handler that long-jumps out leaves
    /// the mask elevated; restore_mask puts the saved word back.
    #[test]
    fn restore_mask_unwinds_the_handlers_mask() {
        let mut b = SignalBroker::new();
        let saved = b.blocked_set().bits();
        b.set_action(SIGUSR1, Sigaction {
            handler: SigHandler::Catch(mark),
            mask: Sigset::from_bits(1 << (SIGUSR2 - 1)),
            flags: 0,
        })
        .unwrap();
        b.enqueue(SIGUSR1).unwrap();
        // Simulate the long-jump: wear the mask, never restore.
        let act = b.action(SIGUSR1).unwrap();
        b.wear_mask(SIGUSR1, &act);
        assert!(b.blocked_set().has(SIGUSR1), "worn: the signal blocked");
        assert!(b.blocked_set().has(SIGUSR2), "worn: sa_mask blocked");
        b.restore_mask(saved);
        assert!(!b.blocked_set().has(SIGUSR1), "restored");
        assert!(!b.blocked_set().has(SIGUSR2), "restored");
    }
}
