//! The thread plane — `pthread_*` over the kernel's own thread words
//! (the threads round, D). nomad's kernel already owns every verb the
//! POSIX form needs (this round's own reading, like the memory
//! round's): **`TASK_CTX_CREATE` №9** creates a context under a TCB
//! (the contexts of one TCB share the process's address space — the
//! thread's whole truth), **`TASK_CTX_REGS` №10** sets the entry and
//! the two argument words (the TLS pointer and alternate stack base),
//! **`TASK_TLS` №11** binds the FS base (the TLS plane — settable
//! pre-start, exactly where `pthread_create` is), **`TASK_START` №12**
//! lifts, **`TASK_EXIT_BIND` №39** delivers the thread's death word
//! to a private channel (used by `join` and the detached sweep), and
//! **`FUTEX_WAIT`/`FUTEX_WAKE` №55/№56** are the mutex/cond/once
//! words. There is no clone verb and none is needed: a thread IS a
//! context of the process's own TCB.
//!
//! ## The TLS block (musl's own discipline: `pthread_t` IS the block)
//!
//! Per thread, the FS base pointing at it. Since 2026-12-07 the block
//! is the **TCB** of a `nomad::tls` region: an image with `PT_TLS` gets
//! its static TLS (`.tdata` copied, `.tbss` zero) right below it, the
//! x86-64 variant II layout; without `PT_TLS` the region is this one
//! page alone, as before. The main thread's TCB is the loader's (at
//! `nomad::tls::MAIN_REGION_VA`): `self_tls` reports it as 0, the main
//! thread's word, so the main/spawned split below is unchanged.
//!
//!
//! ```text
//! +0   self     the block's own address (fs:[0] — pthread_self's word,
//!               no rdfsbase needed: the segment register reads the
//!               first word directly)
//! +8   fn       the start routine
//! +16  arg      the routine's argument
//! +24  flags    bit0 = detached
//! +32  retval   pthread_exit's word — the joiner reads it after the
//!               death (the address space is shared: the block is
//!               readable from the surviving thread)
//! +40  id       the book's thread id (the book's own cursor)
//! +48  stack_base / +56 stack_size   the stack block's words
//! +64  keys[128] the pthread_specific slots (the destructors live in
//!               the GLOBAL key table — the block holds the values)
//! +1088 errno   the library's errno word for this thread; the main
//!               thread keeps it at the same offset of its TCB
//! ```
//!
//! ## The locks (the honest split, stated — the D+ round's word)
//!
//! * the **synchronization row** (`pthread_mutex`/`cond`/`once`) is
//!   stateless against the POSIX state and rides the **lock-free
//!   futex seam** ([`RawFutex`]): the C row resolves the word's
//!   bucket under the library's one global lock, then parks and wakes
//!   on the CAPTURED bucket handle with NO lock held (a park under
//!   the book's lock would starve every book word — the join/exit
//!   live-lock the D+ round closed);
//! * the **book words** (`pthread_create`/`join`/`detach`/`exit`,
//!   the key table) take the library's one global lock — but the
//!   join's PARK runs OUTSIDE it (the `begin`/`finish` split: the
//!   lock covers the book lookups alone);
//! * the **fd/vfs/conf row stays the main-thread discipline this
//!   round** (the singleton's every-word sweep is the next round's
//!   own item, stated here — never silently pretended safe);
//! * `malloc` has its OWN arena lock (the `malloc` module's word,
//!   armed at the first thread's creation — the C module's malloc
//!   words take it whole).
//!
//! ## The honest subset (each refusal in its place)
//!
//! * no `pthread_cancel` (no cancellation plane — `ENOSYS`);
//! * no `pthread_attr_setstack` (the stack words are the library's
//!   own — the `pthread_self` discipline needs the block's shape;
//!   `stacksize` IS honored), no `pthread_getattr_np`;
//! * stacks are power-of-two page multiples (the mask word's own
//!   budget: default 64 KiB, minimum one page, ceiling 8 MiB);
//! * the signal mask is process-wide (no per-thread `sigmask` —
//!   `pthread_sigmask` is the process mask's alias, the signal
//!   round's own word);
//! * robust mutexes, priority inheritance, spinlocks, rwlocks,
//!   barriers: `ENOSYS` — the profile's own row.

use crate::errno::Errno;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

/// `PTHREAD_STACK_MIN`-shaped word: one page (the minimum stack this
/// library arms).
pub const STACK_MIN: usize = 4096;
/// The default stack size (64 KiB — a power-of-two word; the mask
/// discipline's budget).
pub const STACK_DEFAULT: usize = 64 * 1024;
/// The stack size's ceiling (8 MiB).
pub const STACK_MAX: usize = 8 * 1024 * 1024;
pub(crate) const UPCALL_STACK_SIZE: usize = 32 * 1024;
/// How many specific-data keys the TLS block holds (POSIX's least).
pub const KEYS_MAX: usize = 128;
/// The TLS block's own size (one page, the keys inside).
pub const TLS_BYTES: usize = tls::KICKED + 8;

// -- the pthread constants (musl's row) ------------------------------------

/// `PTHREAD_CREATE_DETACHED` (musl: 1).
pub const CREATE_DETACHED: i32 = 1;
/// `PTHREAD_CREATE_JOINABLE` (musl: 0).
pub const CREATE_JOINABLE: i32 = 0;
/// `PTHREAD_MUTEX_NORMAL` (musl: 0).
pub const MUTEX_NORMAL: i32 = 0;
/// `PTHREAD_MUTEX_ERRORCHECK` (musl: 1).
pub const MUTEX_ERRORCHECK: i32 = 1;
/// `PTHREAD_MUTEX_RECURSIVE` (musl: 2).
pub const MUTEX_RECURSIVE: i32 = 2;

// -- the TLS block's layout words -------------------------------------------

/// The TLS block's own words (the layout above, as offsets).
pub mod tls {
    /// `self` — the block's own address (fs:[0]'s word).
    pub const SELF: usize = 0;
    /// The start routine.
    pub const FUNC: usize = 8;
    /// The routine's argument.
    pub const ARG: usize = 16;
    /// The flags word (bit0 = detached).
    pub const FLAGS: usize = 24;
    /// `pthread_exit`'s retval word (the joiner reads it).
    pub const RETVAL: usize = 32;
    /// The book's thread id.
    pub const ID: usize = 40;
    /// The stack block's base.
    pub const STACK_BASE: usize = 48;
    /// The stack block's size.
    pub const STACK_SIZE: usize = 56;
    /// The specific-data slots (KEYS_MAX of them).
    pub const KEYS: usize = 64;
    /// The thread's errno (an `i32`). The main thread's TCB page has
    /// it at the same offset: the loaders map a zeroed page there.
    pub const ERRNO: usize = KEYS + super::KEYS_MAX * 8;
    /// The thread's libposix calls in flight ([`crate::lock::depth`]).
    pub const LIB_DEPTH: usize = ERRNO + 8;
    /// A kick came during a call in flight ([`crate::lock::note_kick`]).
    pub const KICKED: usize = LIB_DEPTH + 8;
}

const _: () = assert!(TLS_BYTES as u64 <= nomad::tls::RUNTIME_BYTES);

// -- the spawn spec (the plane's word) --------------------------------------

/// `pthread_attr_t` — the attribute word (this library's own shape):
/// the detached state, the stack size ask (clamped to the
/// power-of-two mask discipline at use), and the priority band. The
/// C header's `pthread_attr_t` has this layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PthreadAttr {
    /// `PTHREAD_CREATE_JOINABLE` (0) or `PTHREAD_CREATE_DETACHED` (1).
    pub detached: i32,
    /// The stack size ask (the word clamped: ≥ [`STACK_MIN`], ≤
    /// [`STACK_MAX`], rounded up to a power of two — the mask
    /// discipline's budget).
    pub stacksize: usize,
    /// The priority band (the loader's own 100 default).
    pub prio: usize,
}

impl Default for PthreadAttr {
    fn default() -> Self {
        Self { detached: CREATE_JOINABLE, stacksize: STACK_DEFAULT, prio: 100 }
    }
}

impl PthreadAttr {
    /// The effective stack size: the ask clamped to the budget row,
    /// then rounded up to the power of two (the mask discipline — the
    /// block's own word).
    pub fn stack_size(&self) -> usize {
        let want = self.stacksize.clamp(STACK_MIN, STACK_MAX);
        let mut size = STACK_MIN;
        while size < want {
            size <<= 1;
        }
        size.min(STACK_MAX)
    }

    /// `pthread_attr_setdetachstate` (the closed row: 0/1 — else EINVAL).
    pub fn set_detach(&mut self, state: i32) -> Result<(), Errno> {
        if !(CREATE_JOINABLE..=CREATE_DETACHED).contains(&state) {
            return Err(Errno::InVal);
        }
        self.detached = state;
        Ok(())
    }

    /// `pthread_attr_setstacksize` (the ask clamps at use — an ask
    /// below the minimum or above the ceiling refuses EINVAL).
    pub fn set_stacksize(&mut self, size: usize) -> Result<(), Errno> {
        if size < STACK_MIN || size > STACK_MAX {
            return Err(Errno::InVal);
        }
        self.stacksize = size;
        Ok(())
    }
}

/// One thread's spawn spec — everything the kernel words need: the
/// TLS block's VA (the FS base word AND the trampoline's arg0), the
/// trampoline's entry, the stack's top (the sp word), and the
/// priority band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadSpec {
    /// The TLS block's VA (the `TASK_TLS` word and `arg0` both).
    pub tls_va: u64,
    /// The entry — the library's own trampoline (the real adapter's
    /// word; the fake never runs it).
    pub entry: usize,
    /// The stack's top (the `sp` word).
    pub sp: u64,
    /// Base of the alternate upcall stack.
    pub upcall_stack: usize,
    /// The priority band (the loader's own 100 default).
    pub prio: usize,
}

// -- the plane ---------------------------------------------------------------

/// The thread plane seam — the kernel's own thread words, typed. The
/// fake drives the battery; the real adapter ([`crate::real::RealThread`])
/// drives `TASK_CTX_CREATE`/`TASK_TLS`/`TASK_CTX_REGS`/`TASK_START`,
/// the per-thread `TASK_EXIT_BIND` onto a private IPC channel, and
/// the `FUTEX_WAIT`/`WAKE` pair over per-page buckets of
/// `SLEEP_HANDLE_CREATE` sync objects.
pub trait ThreadPlane {
    /// Whether any thread ever spawned (the lock-arming word: the
    /// first creation arms the library's locks — the C module's own).
    fn armed(&self) -> bool;

    /// One thread's spawn: the ctx under the process's own TCB (the
    /// lazy `TASK_CREATE(self_as)` — a process owns its AS cap with
    /// `MAP`, the TCB verb's own right), the FS base bound to the
    /// TLS block, the regs pointed at the trampoline with the TLS
    /// pointer as arg0, the death bind, and the start.
    fn thread_spawn(&mut self, spec: &ThreadSpec) -> Result<ThreadHandles, Errno>;

    /// Pushes a thread into its upcall (`TASK_KICK`): a process stop
    /// reaches a thread that makes no calls this way.
    fn kick(&mut self, _handles: ThreadHandles) {}

    /// Wait for the kernel's exit notification. A failed wait leaves the
    /// thread's resources owned by the book.
    fn thread_wait(&self, handles: ThreadHandles) -> Result<(), Errno>;

    /// Try to consume the same notification without parking.
    fn thread_poll_exit(&self, handles: ThreadHandles) -> bool;

    /// Release a context and its notification channel after confirmation.
    fn thread_reap(&mut self, handles: ThreadHandles);

    /// `pthread_self`'s word: the CURRENT thread's TLS block address
    /// (the real reads `fs:[0]` — the segment register reads the
    /// block's self word directly, no `rdfsbase` needed; the fake
    /// answers its own model).
    fn self_tls(&self) -> u64;

    /// The address's **bucket handle** — the sync object the WAIT/WAKE
    /// pair keys on (the split discipline's own word: the C row takes
    /// the global lock around this lookup, then parks on the captured
    /// handle LOCK-FREE — a park under the lock would deadlock the
    /// waker; the handle is the kernel's own object, safe bare).
    fn futex_bucket(&mut self, uaddr: usize) -> Result<u64, Errno>;

    /// The process's static TLS template (2026-12-07, `nomad::tls`):
    /// the real reads the loader's `ROLE_TLS` tranche word; `None` (the
    /// default, and the fake's) builds one-page blocks — the old shape.
    fn tls_template(&self) -> Option<nomad::tls::Template> {
        None
    }
}

// -- the lock-free futex seam (the D+ round's word) ------------------------

/// The **lock-free futex seam** — the wait/wake pair over a CAPTURED
/// bucket handle, no library state touched: the kernel's sync objects
/// are bare handles (safe from any thread, no lock between the call
/// and the syscall). The C row resolves the bucket once under the
/// book's global lock, then runs the whole state machine through THIS
/// seam — the parked locker never holds the book's lock, so the
/// waker's book words never starve (the join/exit live-lock's own
/// closing word).
pub trait RawFutex {
    /// `FUTEX_WAIT(bucket, uaddr, expected)`: parks until the 4-byte
    /// word at `uaddr` changes from `expected` (a wake on the bucket)
    /// — `Err(EAGAIN)` is the VALUE-MISMATCH word (the caller re-reads
    /// and retries).
    fn wait(&self, bucket: u64, uaddr: usize, expected: u32) -> Result<(), Errno>;

    /// [`RawFutex::wait`] until the kernel tick `deadline`: `ETIMEDOUT`
    /// when it passed first.
    fn wait_until(&self, bucket: u64, uaddr: usize, expected: u32, deadline: usize) -> Result<(), Errno>;

    /// `FUTEX_WAKE(bucket, count)`: wakes up to `count` waiters parked
    /// on the bucket — the answer is how many woke.
    fn wake(&self, bucket: u64, count: usize) -> Result<usize, Errno>;
}

// -- the book (the api state's own rows) ------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadHandles {
    /// Owned handle for the kernel context.
    pub ctx: nomad::cap::CapHandle,
    /// Owned handle for its exit channel.
    pub death: nomad::cap::CapHandle,
}

/// One book row: a thread the api created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadRow {
    /// The thread's id (the book's own cursor — the book's key).
    pub id: u64,
    /// The TLS block's VA (the `pthread_t` word — the row's address).
    pub tls: u64,
    /// The stack block's span (the cleanup words).
    pub stack_base: u64,
    pub stack_size: usize,
    pub handles: ThreadHandles,
    /// Whether detached (never joinable; the stack frees at the sweep).
    pub detached: bool,
}

/// The thread book — the api state's own rows (the C module's global
/// lock guards every touch).
#[derive(Clone, Debug, Default)]
pub struct ThreadBook {
    rows: Vec<ThreadRow>,
    /// The id cursor (never 0 — 0 is the main thread's word).
    next_id: u64,
    /// The key table: `None` = free slot (reusable after `key_delete`),
    /// `Some(dtor)` = allocated key with optional destructor.
    keys: Vec<Option<Option<KeyDtor>>>,
    /// Threads currently being joined (prevents concurrent double-join).
    joining: alloc::collections::BTreeSet<u64>,
}

/// A key's destructor (the exit pass runs it over each non-null slot).
#[derive(Clone, Copy, Debug)]
pub struct KeyDtor(pub extern "C" fn(*mut core::ffi::c_void));

impl ThreadBook {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn reset_after_fork(&mut self) {
        self.rows.clear();
        self.joining.clear();
    }

    /// The handles of the `at`-th thread the book holds (a stop kicks
    /// them all; it may not allocate, see [`crate::lock::note_kick`]).
    pub fn handles_at(&self, at: usize) -> Option<ThreadHandles> {
        self.rows.get(at).map(|r| r.handles)
    }

    /// The born book (the main thread's own word: id 0, no rows).
    pub fn new() -> Self {
        Self {
            rows: Vec::new(),
            next_id: 1,
            keys: Vec::new(),
            joining: alloc::collections::BTreeSet::new(),
        }
    }

    /// Adds a row (the create's second half).
    pub fn add(&mut self, row: ThreadRow) {
        self.rows.push(row);
    }

    /// The row under `tls` (the pthread_t word's own lookup).
    pub fn by_tls(&self, tls: u64) -> Option<ThreadRow> {
        self.rows.iter().copied().find(|r| r.tls == tls)
    }

    /// The mutable row under `tls`.
    pub fn by_tls_mut(&mut self, tls: u64) -> Option<&mut ThreadRow> {
        self.rows.iter_mut().find(|r| r.tls == tls)
    }

    /// Marks a thread as currently being joined (`false` if already being joined).
    pub fn mark_joining(&mut self, tls: u64) -> bool {
        self.joining.insert(tls)
    }

    pub fn is_joining(&self, tls: u64) -> bool {
        self.joining.contains(&tls)
    }

    pub fn clear_joining(&mut self, tls: u64) {
        self.joining.remove(&tls);
    }

    /// Removes the row (the join's reaping word).
    pub fn remove(&mut self, tls: u64) -> Option<ThreadRow> {
        self.joining.remove(&tls);
        let i = self.rows.iter().position(|r| r.tls == tls)?;
        Some(self.rows.remove(i))
    }

    /// One fresh id (the book's own cursor).
    pub fn fresh_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn detached(&self) -> impl Iterator<Item = &ThreadRow> {
        self.rows.iter().filter(|row| row.detached)
    }

    /// `pthread_key_create`: one fresh key id (≤ [`KEYS_MAX`] — else
    /// `EAGAIN`'s own word), reusing deleted slots first.
    pub fn key_create(&mut self, dtor: Option<KeyDtor>) -> Result<usize, Errno> {
        if let Some(id) = self.keys.iter().position(|slot| slot.is_none()) {
            self.keys[id] = Some(dtor);
            return Ok(id);
        }
        if self.keys.len() >= KEYS_MAX {
            return Err(Errno::Again);
        }
        let id = self.keys.len();
        self.keys.push(Some(dtor));
        Ok(id)
    }

    /// Whether `key` is currently allocated.
    pub fn key_active(&self, key: usize) -> bool {
        matches!(self.keys.get(key), Some(Some(_)))
    }

    /// The key's destructor (the exit pass's own lookup).
    pub fn key_dtor(&self, key: usize) -> Option<KeyDtor> {
        self.keys.get(key).copied().flatten().flatten()
    }

    /// `pthread_key_delete`: frees the key slot for reuse and clears its destructor.
    pub fn key_delete(&mut self, key: usize) -> Result<(), Errno> {
        match self.keys.get_mut(key) {
            Some(slot) if slot.is_some() => {
                *slot = None;
                Ok(())
            }
            _ => Err(Errno::InVal),
        }
    }
}

// -- the mutex/cond/once state machines (the caller's own structs) -----------

const _: () = assert!(core::mem::size_of::<PthreadAttr>() == 24);
const _: () = assert!(core::mem::size_of::<Mutex>() == 20);
const _: () = assert!(core::mem::size_of::<Cond>() == 8);
const _: () = assert!(core::mem::size_of::<Once>() == 4);

/// `pthread_mutex_t` — the mutex word (the layout is THIS library's
/// own; the C headers ride with it).
#[repr(C)]
pub struct Mutex {
    /// The lock word: 0 free, 1 held (no waiters), 2 held (waiters
    /// parked) — the futex's own value row.
    pub lock: AtomicU32,
    /// The owner's thread id (the errorcheck word).
    pub owner: AtomicU32,
    /// The kind word (`PTHREAD_MUTEX_*`).
    pub kind: i32,
    /// The waiters ledger (whether the unlock must wake).
    pub waiters: AtomicU32,
    /// How many times the owner holds a recursive mutex (only the owner
    /// touches it).
    pub count: AtomicU32,
}

/// `pthread_mutex_init` — the born mutex (the kind word rides).
pub fn mutex_init(m: &mut Mutex, kind: i32) -> Result<(), Errno> {
    if !(MUTEX_NORMAL..=MUTEX_RECURSIVE).contains(&kind) {
        return Err(Errno::InVal);
    }
    m.lock = AtomicU32::new(0);
    m.owner = AtomicU32::new(0);
    m.waiters = AtomicU32::new(0);
    m.count = AtomicU32::new(0);
    m.kind = kind;
    Ok(())
}

/// `pthread_mutex_lock` — the futex discipline over the **lock-free
/// seam**: the fast path one CAS, the contended path the parked retry
/// loop (the value's own re-read — the kernel's mismatch word,
/// restated). `bucket` is the lock word's own bucket (the C row
/// resolved it under the book's lock; the park holds NOTHING).
pub fn mutex_lock(f: &dyn RawFutex, tid: u32, bucket: u64, m: &Mutex) -> Result<(), Errno> {
    // Owner zero is reserved for an unlocked mutex, including when
    // the main thread has ID zero.
    let owner = tid.wrapping_add(1);
    if m.kind == MUTEX_RECURSIVE && m.owner.load(Ordering::Acquire) == owner {
        return recurse(m);
    }
    if m.lock.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
        if m.kind == MUTEX_ERRORCHECK && m.owner.load(Ordering::Acquire) == owner {
            return Err(Errno::DeadLk);
        }
        m.waiters.fetch_add(1, Ordering::Relaxed);
        while m.lock.swap(2, Ordering::Acquire) != 0 {
            let _ = f.wait(bucket, lock_addr(m), 2);
        }
        m.waiters.fetch_sub(1, Ordering::Relaxed);
    }
    m.owner.store(owner, Ordering::Release);
    m.count.store(1, Ordering::Relaxed);
    Ok(())
}

/// One more hold of a recursive mutex its owner already has.
fn recurse(m: &Mutex) -> Result<(), Errno> {
    let n = m.count.load(Ordering::Relaxed);
    if n == u32::MAX {
        return Err(Errno::Again); // POSIX: the recursion limit
    }
    m.count.store(n + 1, Ordering::Relaxed);
    Ok(())
}

/// `pthread_mutex_trylock` — the one CAS word (a recursive mutex's
/// owner takes it again).
pub fn mutex_trylock(tid: u32, m: &Mutex) -> Result<(), Errno> {
    let owner = tid.wrapping_add(1);
    if m.kind == MUTEX_RECURSIVE && m.owner.load(Ordering::Acquire) == owner {
        return recurse(m);
    }
    if m.lock
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        m.owner.store(owner, Ordering::Release);
        m.count.store(1, Ordering::Relaxed);
        return Ok(());
    }
    Err(Errno::Busy)
}

/// `pthread_mutex_unlock` — the release word; the wake if waiters (the
/// wake rides the lock-free seam — no book lock held).
pub fn mutex_unlock(f: &dyn RawFutex, tid: u32, bucket: u64, m: &Mutex) -> Result<(), Errno> {
    if m.lock.load(Ordering::Relaxed) == 0 || m.owner.load(Ordering::Acquire) != tid.wrapping_add(1) {
        return Err(Errno::Perm); // not ours: EPERM, the honest word
    }
    if m.kind == MUTEX_RECURSIVE {
        let n = m.count.load(Ordering::Relaxed);
        if n > 1 {
            m.count.store(n - 1, Ordering::Relaxed);
            return Ok(());
        }
    }
    m.count.store(0, Ordering::Relaxed);
    m.owner.store(0, Ordering::Relaxed);
    if m.lock.swap(0, Ordering::Release) == 2 {
        let _ = f.wake(bucket, 1);
    }
    Ok(())
}

/// `pthread_cond_t` — the condition variable word (a sequence the
/// waiters park on).
#[repr(C)]
pub struct Cond {
    /// The sequence word (the futex's own value row — every signal
    /// bumps it, every waiter parks on the value it saw).
    pub seq: AtomicU32,
    /// The waiters ledger (the broadcast's count word).
    pub waiters: AtomicU32,
}

/// `pthread_cond_init`.
pub fn cond_init(c: &mut Cond) {
    c.seq = AtomicU32::new(0);
    c.waiters = AtomicU32::new(0);
}

/// `pthread_cond_wait` — the textbook discipline over the lock-free
/// seam: unlock (the MUTEX's bucket), park on the sequence's value
/// (the COND's bucket), relock (the spurious-return row is the
/// futex's own — every wake re-checks the predicate, the caller's
/// loop).
pub fn cond_wait(
    f: &dyn RawFutex,
    tid: u32,
    mutex_bucket: u64,
    cond_bucket: u64,
    c: &Cond,
    m: &Mutex,
) -> Result<(), Errno> {
    cond_park(f, tid, mutex_bucket, cond_bucket, c, m, None)
}

/// `pthread_cond_timedwait` — [`cond_wait`] until the kernel tick
/// `deadline`; `ETIMEDOUT` also answers with the mutex held.
pub fn cond_wait_until(
    f: &dyn RawFutex,
    tid: u32,
    mutex_bucket: u64,
    cond_bucket: u64,
    c: &Cond,
    m: &Mutex,
    deadline: usize,
) -> Result<(), Errno> {
    cond_park(f, tid, mutex_bucket, cond_bucket, c, m, Some(deadline))
}

fn cond_park(
    f: &dyn RawFutex,
    tid: u32,
    mutex_bucket: u64,
    cond_bucket: u64,
    c: &Cond,
    m: &Mutex,
    deadline: Option<usize>,
) -> Result<(), Errno> {
    let seen = c.seq.load(Ordering::Acquire);
    c.waiters.fetch_add(1, Ordering::AcqRel);
    if let Err(e) = mutex_unlock(f, tid, mutex_bucket, m) {
        c.waiters.fetch_sub(1, Ordering::AcqRel);
        return Err(e);
    }
    let word = (&c.seq as *const AtomicU32) as usize;
    let r = match deadline {
        None => f.wait(cond_bucket, word, seen),
        Some(deadline) => f.wait_until(cond_bucket, word, seen, deadline),
    };
    c.waiters.fetch_sub(1, Ordering::AcqRel);
    mutex_lock(f, tid, mutex_bucket, m)?;
    // Value mismatch (EAGAIN) means cond_signal/broadcast raced between unlock
    // and futex_wait — that is a valid wakeup, not an error. A signal that
    // broke the wait (EINTR) is a spurious wakeup: POSIX never lets
    // pthread_cond_wait answer EINTR.
    match r {
        Ok(()) | Err(Errno::Again) | Err(Errno::Intr) => Ok(()),
        Err(e) => Err(e),
    }
}

/// `pthread_cond_signal` — one waiter's wake (the lock-free seam).
pub fn cond_signal(f: &dyn RawFutex, cond_bucket: u64, c: &Cond) -> Result<(), Errno> {
    c.seq.fetch_add(1, Ordering::AcqRel);
    if c.waiters.load(Ordering::Acquire) > 0 {
        let _ = f.wake(cond_bucket, 1);
    }
    Ok(())
}

/// `pthread_cond_broadcast` — every waiter's wake (the count word's
/// own budget, the lock-free seam).
pub fn cond_broadcast(f: &dyn RawFutex, cond_bucket: u64, c: &Cond) -> Result<(), Errno> {
    c.seq.fetch_add(1, Ordering::AcqRel);
    let n = c.waiters.load(Ordering::Acquire);
    if n > 0 {
        let _ = f.wake(cond_bucket, n as usize);
    }
    Ok(())
}

/// `pthread_once_t`'s state word: 0 = pending, 1 = running (the
/// waiters park), 2 = done.
#[repr(C)]
pub struct Once {
    pub state: AtomicU32,
}

/// `pthread_once` — the init word over the lock-free seam: the first
/// caller runs the routine, the rest park on the state word until the
/// 2 (the bucket resolved once by the C row, the park holds nothing).
pub fn once(
    f: &dyn RawFutex,
    bucket: u64,
    o: &mut Once,
    init: extern "C" fn(),
) -> Result<(), Errno> {
    if o.state.load(Ordering::Acquire) == 2 {
        return Ok(());
    }
    if o.state
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        init();
        o.state.store(2, Ordering::Release);
        let _ = f.wake(bucket, usize::MAX);
        return Ok(());
    }
    // Another thread runs the routine — park until done.
    while o.state.load(Ordering::Acquire) != 2 {
        let _ = f.wait(bucket, (&o.state as *const AtomicU32) as usize, 1);
    }
    Ok(())
}

// -- the id word (the errorcheck row's own) ----------------------------------

/// The current thread's id word (the TLS block's +40 — the owner
/// check's own number; the main thread's word is 0). The caller
/// reads it through the plane's `self_tls` (the C row's raw read —
/// the FS base word, no library state touched).
pub fn thread_id_of(tls: u64) -> u32 {
    if tls == 0 {
        return 0; // the main thread (the fake's zero word)
    }
    // SAFETY: the block is the current thread's own, mapped, written
    // by its creator — the id word's own read.
    unsafe { core::ptr::read_volatile((tls + tls::ID as u64) as *const u64) as u32 }
}

/// The mutex word's own address (the bucket resolution's key — the
/// lock word's page).
pub fn lock_addr(m: &Mutex) -> usize {
    (&m.lock as *const AtomicU32) as usize
}

// -- the fake (the battery's world) ------------------------------------------

/// The fake thread plane — the battery's own model: the spawn script,
/// the join's book, the futex ledgers (the wait NEVER parks — the
/// host has no threads to park; the state machines ride it whole).
/// The ledgers are `RefCell`'d (the lock-free seam's shared reference:
/// the fake's book is its own word).
pub struct FakeThread {
    /// Whether any thread was ever created (the lock-arming word).
    armed: bool,
    /// The spawned specs (the battery's own record).
    pub specs: Vec<ThreadSpec>,
    /// The self word (the current "thread" — 0 = the main thread).
    pub self_word: u64,
    /// The scripted deaths (the join's answers).
    dead: Vec<u64>,
    /// The futex wake ledger (address → count).
    pub wakes: core::cell::RefCell<Vec<(usize, usize)>>,
    /// The waiters ledger (address → count) — the fake's word.
    pub parked: core::cell::RefCell<Vec<(usize, usize)>>,
    /// The static TLS template the fake reports (`None`: one-page
    /// blocks, the old shape).
    pub tls: Option<nomad::tls::Template>,
}

impl FakeThread {
    pub fn new() -> Self {
        Self {
            armed: false,
            specs: Vec::new(),
            self_word: 0,
            dead: Vec::new(),
            wakes: core::cell::RefCell::new(Vec::new()),
            parked: core::cell::RefCell::new(Vec::new()),
            tls: None,
        }
    }

    /// The test word: a thread dies (the join's script).
    pub fn die(&mut self, tls: u64) {
        self.dead.push(tls);
    }
}

impl Default for FakeThread {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadPlane for FakeThread {
    fn armed(&self) -> bool {
        self.armed
    }

    fn tls_template(&self) -> Option<nomad::tls::Template> {
        self.tls
    }

    fn thread_spawn(&mut self, spec: &ThreadSpec) -> Result<ThreadHandles, Errno> {
        self.armed = true;
        self.specs.push(*spec);
        let handle = nomad::cap::CapHandle(spec.tls_va as usize);
        Ok(ThreadHandles { ctx: handle, death: handle })
    }

    fn thread_wait(&self, handles: ThreadHandles) -> Result<(), Errno> {
        if self.thread_poll_exit(handles) {
            Ok(())
        } else {
            Err(Errno::Again)
        }
    }

    fn thread_poll_exit(&self, handles: ThreadHandles) -> bool {
        self.dead.contains(&(handles.death.0 as u64))
    }

    fn thread_reap(&mut self, handles: ThreadHandles) {
        self.dead.retain(|tls| *tls != handles.death.0 as u64);
    }

    fn self_tls(&self) -> u64 {
        self.self_word
    }

    fn futex_bucket(&mut self, uaddr: usize) -> Result<u64, Errno> {
        // The fake's bucket word: the address's own page identity.
        Ok((uaddr >> 12) as u64)
    }
}

impl RawFutex for FakeThread {
    fn wait(&self, _bucket: u64, uaddr: usize, _expected: u32) -> Result<(), Errno> {
        // The host has no park: record the intent, answer the spurious
        // word (the caller's loop re-checks — the discipline holds).
        let mut parked = self.parked.borrow_mut();
        if let Some(row) = parked.iter_mut().find(|(a, _)| *a == uaddr) {
            row.1 += 1;
        } else {
            parked.push((uaddr, 1));
        }
        Ok(())
    }

    /// Nobody else runs on the host: a timed wait always runs out.
    fn wait_until(&self, bucket: u64, uaddr: usize, expected: u32, _deadline: usize) -> Result<(), Errno> {
        self.wait(bucket, uaddr, expected)?;
        Err(Errno::TimedOut)
    }

    fn wake(&self, bucket: u64, count: usize) -> Result<usize, Errno> {
        let woke = self
            .parked
            .borrow()
            .iter()
            .map(|(_, n)| *n)
            .sum::<usize>()
            .min(count);
        let mut parked = self.parked.borrow_mut();
        let mut left = woke;
        for (_, n) in parked.iter_mut() {
            let take = (*n).min(left);
            *n -= take;
            left -= take;
            if left == 0 {
                break;
            }
        }
        parked.retain(|(_, n)| *n > 0);
        drop(parked);
        self.wakes.borrow_mut().push((bucket as usize, count));
        Ok(woke)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The book's own words: ids never 0, rows by TLS, and keys reuse slots.
    #[test]
    fn the_books_own_words() {
        let mut b = ThreadBook::new();
        let id = b.fresh_id();
        assert_eq!(id, 1);
        let cap = nomad::cap::CapHandle(1);
        b.add(ThreadRow {
            id, tls: 0x1000, stack_base: 0x2000, stack_size: 4096, detached: true,
            handles: ThreadHandles { ctx: cap, death: cap },
        });
        assert!(b.by_tls(0x1000).is_some());
        assert_eq!(b.by_tls(0x1000).unwrap().id, 1);
        assert_eq!(b.detached().count(), 1);
        assert_eq!(b.remove(0x1000).unwrap().tls, 0x1000);
        assert!(b.by_tls(0x1000).is_none());
        // The keys: fresh ids, the delete drops the destructor row.
        let k = b.key_create(None).unwrap();
        assert_eq!(k, 0);
        assert!(b.key_delete(k).is_ok());
        assert!(b.key_delete(99).is_err());
    }

    /// The mutex state machine on the fake seam: fast lock/unlock,
    /// trylock's Busy, the errorcheck words (self-lock EINVAL, the
    /// foreign unlock EPERM).
    #[test]
    fn the_mutex_state_machine() {
        let p = FakeThread::new();
        let tid = thread_id_of(p.self_tls());
        let mut m = core::mem::MaybeUninit::<Mutex>::zeroed();
        // SAFETY: the test's own aligned storage, init'd below.
        let m = unsafe { m.assume_init_mut() };
        mutex_init(m, MUTEX_ERRORCHECK).unwrap();
        let bucket = (lock_addr(m) >> 12) as u64;
        mutex_lock(&p, tid, bucket, m).unwrap();
        assert_eq!(mutex_lock(&p, tid, bucket, m), Err(Errno::DeadLk), "errorcheck: self-lock");
        assert_eq!(mutex_trylock(tid, m), Err(Errno::Busy));
        mutex_unlock(&p, tid, bucket, m).unwrap();
        assert_eq!(mutex_unlock(&p, tid, bucket, m), Err(Errno::Perm));
        assert!(mutex_trylock(tid, m).is_ok());
        mutex_unlock(&p, tid, bucket, m).unwrap();
        // Recursive: the owner takes it again (lock and trylock), each
        // unlock gives one hold back, the last one frees it.
        let mut r = core::mem::MaybeUninit::<Mutex>::zeroed();
        let r = unsafe { r.assume_init_mut() };
        mutex_init(r, MUTEX_RECURSIVE).unwrap();
        let rb = (lock_addr(r) >> 12) as u64;
        mutex_lock(&p, tid, rb, r).unwrap();
        mutex_lock(&p, tid, rb, r).unwrap();
        mutex_trylock(tid, r).unwrap();
        assert_eq!(r.count.load(Ordering::Relaxed), 3);
        mutex_unlock(&p, tid, rb, r).unwrap();
        mutex_unlock(&p, tid, rb, r).unwrap();
        assert_ne!(r.lock.load(Ordering::Relaxed), 0, "still held once");
        assert_eq!(mutex_trylock(tid + 1, r), Err(Errno::Busy), "another thread waits");
        mutex_unlock(&p, tid, rb, r).unwrap();
        assert_eq!(r.lock.load(Ordering::Relaxed), 0);
        assert_eq!(mutex_unlock(&p, tid, rb, r), Err(Errno::Perm));
        assert_eq!(mutex_init(r, 7), Err(Errno::InVal));
    }

    /// The cond/once state machines: the sequence bumps, the broadcast
    /// counts, the once runs exactly once — the lock-free seam's
    /// discipline (the buckets resolved once, the parks hold nothing).
    #[test]
    fn the_cond_and_once_words() {
        let p = FakeThread::new();
        let tid = thread_id_of(p.self_tls());
        let mut m = core::mem::MaybeUninit::<Mutex>::zeroed();
        let m = unsafe { m.assume_init_mut() };
        mutex_init(m, MUTEX_NORMAL).unwrap();
        let mb = (lock_addr(m) >> 12) as u64;
        let mut c = Cond { seq: AtomicU32::new(0), waiters: AtomicU32::new(0) };
        cond_init(&mut c);
        let cb = ((&c.seq as *const AtomicU32) as usize >> 12) as u64;
        // The wait word: unlock → (the fake's never-parking wait) →
        // relock — the discipline holds synchronously.
        mutex_lock(&p, tid, mb, m).unwrap();
        cond_wait(&p, tid, mb, cb, &c, m).unwrap();
        assert_eq!(c.seq.load(Ordering::Acquire), 0);
        // The timed form answers the timeout with the mutex held again
        // and nobody left on the waiters' count.
        assert_eq!(cond_wait_until(&p, tid, mb, cb, &c, m, 1), Err(Errno::TimedOut));
        assert_eq!(c.waiters.load(Ordering::Acquire), 0);
        assert_eq!(mutex_trylock(tid, m), Err(Errno::Busy));
        cond_signal(&p, cb, &c).unwrap();
        assert_eq!(c.seq.load(Ordering::Acquire), 1);
        c.waiters.store(3, Ordering::Release);
        cond_broadcast(&p, cb, &c).unwrap();
        assert_eq!(c.seq.load(Ordering::Acquire), 2);
        assert_eq!(p.wakes.borrow().last().unwrap().1, 3, "the broadcast's count word");
        // The once word: runs once, the second call is the no-op.
        extern "C" fn bump() -> () {
            // A nested fn cannot capture: the static is the counter.
            COUNT.fetch_add(1, Ordering::AcqRel);
        }
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let mut o = Once { state: AtomicU32::new(0) };
        let ob = ((&o.state as *const AtomicU32) as usize >> 12) as u64;
        once(&p, ob, &mut o, bump).unwrap();
        once(&p, ob, &mut o, bump).unwrap();
        assert_eq!(COUNT.load(Ordering::Acquire), 1);
    }

    /// The fake's futex ledgers: the wait records the intent, the wake
    /// consumes it (the bucket is the address's own page — the lock-free
    /// seam's shared reference discipline).
    #[test]
    fn the_fake_futex_ledgers() {
        let p = FakeThread::new();
        let addr = 0x7F00usize;
        let bucket = (addr >> 12) as u64;
        p.wait(bucket, addr, 5).unwrap();
        p.wait(bucket, addr, 5).unwrap();
        assert_eq!(p.wake(bucket, 1).unwrap(), 1);
        assert_eq!(p.wake(bucket, 1).unwrap(), 1);
        assert_eq!(p.wake(bucket, 1).unwrap(), 0, "no waiter left");
    }

    /// The lock word's own address (the bucket resolution's pin).
    #[test]
    fn the_lock_addr_word() {
        let m = Mutex {
            lock: AtomicU32::new(0),
            owner: AtomicU32::new(0),
            kind: 0,
            waiters: AtomicU32::new(0),
            count: AtomicU32::new(0),
        };
        assert_eq!(lock_addr(&m), &m.lock as *const AtomicU32 as usize);
    }
}
