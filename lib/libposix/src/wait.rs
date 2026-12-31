//! How a blocking call waits (ROADMAP B.4, step 3). There is one loop,
//! [`crate::Posix::block`]: try the operation, deliver signals, look at
//! the deadline, sleep. The sleep ends by whatever rings the process's
//! wake handle ([`crate::time::Sleeper::wait_ns`]). The kernel keeps a
//! ring that comes before the sleep, so nothing between the try and the
//! sleep is lost.

/// How long to sleep when something waited for cannot ring: the time
/// between two tries.
pub const POLL_NS: u64 = 2_000_000;

/// The longest sleep when everything can ring. It is a check on the
/// ringers: what it finds ready, somebody forgot to ring for.
pub const CHECK_NS: u64 = 1_000_000_000;

/// What a caught signal does to the call that waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnSignal {
    /// `EINTR`, always: `poll`, `pause`, `nanosleep`.
    Fail,
    /// `EINTR`, or another try when the handler has `SA_RESTART`.
    Restart,
    /// Another try, always: a wait inside a call that has no `EINTR`.
    Retry,
}

/// The tried operation's word about its `EAGAIN`.
#[derive(Debug, Default)]
pub struct Wakes {
    /// All it waits for rings the wake handle; otherwise it is tried
    /// again every [`POLL_NS`].
    pub all: bool,
}
