//! Pseudo-terminals (`posix_openpt`, `/dev/ptmx`, `/dev/pts/N`).
//!
//! A PTY is built from parts the process manager already keeps: two
//! pipes — input (master → slave) and output (slave → master) — and one
//! shared memory object holding the terminal's state page: termios, the
//! session and its foreground group, the window size, the flags. No
//! server of its own and nothing in the kernel.
//!
//! * The **slave** is a terminal line like the console
//!   ([`crate::stdio::LineDev`]): its own line editor (canonical mode,
//!   echo), `OPOST`, job control against the page's foreground group
//!   (`SIGTTIN`/`SIGTTOU`). It reads EOF once no master is left.
//! * The **master** reads what the slave wrote, raw. What it writes goes
//!   to the slave's input; under `ISIG` the `VINTR`/`VQUIT`/`VSUSP`
//!   characters become `SIGINT`/`SIGQUIT`/`SIGTSTP` to the foreground
//!   group right there — a slave program that computes and reads nothing
//!   still gets them. `TIOCSWINSZ` stores the size and sends `SIGWINCH`.
//!   The last master to close (counted by the input pipe's writers) sets
//!   the hangup flag and sends `SIGHUP` and `SIGCONT` to the foreground
//!   group.
//!
//! Differences from Linux, said plainly: echo happens when the slave
//! reads (there is no tty driver between the two); `/dev/pts/N` opens
//! only in a process that holds that PTY already; a session leader whose
//! standard input is a slave no session has claimed takes it as its
//! controlling terminal at birth (Linux needs `TIOCSCTTY` or an open).

use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::pipe::{PipeEnd, ReadEnd, WriteEnd};
use crate::stat::Stat;
use crate::table::OpenFile;
use crate::tty::{FeedOut, LineEditor, Termios, ICRNL, ISIG, VINTR, VQUIT, VSUSP};
use alloc::rc::Rc;
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering::*};

const PAGE: usize = 4096;
/// Where the state pages are mapped, one page a slot.
const STATE_VA: usize = 0x0000_3FB2_0000_0000;
const SLOTS: usize = 64;
static SLOTS_USED: AtomicU64 = AtomicU64::new(0);

// The state page.
const P_MAGIC: usize = 0;
const P_SEQ: usize = 4;
const P_FLAGS: usize = 12;
const P_SID: usize = 16;
const P_FG: usize = 24;
const P_ROWS: usize = 32;
const P_COLS: usize = 34;
const P_TERMIOS: usize = 64;
const MAGIC: u32 = 0x3159_5450; // "PTY1"
/// The last master closed.
const F_HANGUP: u32 = 1;
/// `unlockpt` was called.
const F_UNLOCKED: u32 = 2;

/// The `fd_map` row's kind word.
pub const KIND_MASTER: u8 = 1;
pub const KIND_SLAVE: u8 = 2;

/// A PTY as one process holds it: the state page, and whichever sides
/// it has open.
#[derive(Debug)]
pub struct PtyCore {
    /// The `/dev/pts/N` number: the state object's id (a PTY inside the
    /// process: a number of its own).
    pub n: u64,
    /// srv-exec's id of the state object (0 — a page of this process,
    /// no manager: the PTY cannot leave it).
    memfd: u64,
    page: usize,
    /// The slot of [`STATE_VA`] the page is mapped at.
    slot: Option<usize>,
    ino: u64,
    /// The master's ends: input's write end, output's read end.
    master: RefCell<Option<(WriteEnd, ReadEnd)>>,
    masters: Cell<usize>,
    /// The slave's ends: input's read end, output's write end.
    slave: RefCell<Option<(ReadEnd, WriteEnd)>>,
    slaves: Cell<usize>,
    editor: RefCell<LineEditor>,
}

static LOCAL_N: AtomicU64 = AtomicU64::new(1 << 32);

impl PtyCore {
    fn u32(&self, off: usize) -> &AtomicU32 {
        // SAFETY: the page is mapped (or allocated) for the core's life.
        unsafe { &*((self.page + off) as *const AtomicU32) }
    }

    fn u64(&self, off: usize) -> &AtomicU64 {
        unsafe { &*((self.page + off) as *const AtomicU64) }
    }

    fn u16(&self, off: usize) -> &AtomicU16 {
        unsafe { &*((self.page + off) as *const AtomicU16) }
    }

    fn u8(&self, off: usize) -> &AtomicU8 {
        unsafe { &*((self.page + off) as *const AtomicU8) }
    }

    /// The page: a shared object mapped at a free slot, or (no manager)
    /// a page of this process.
    fn page_for(cx: &mut Cx, memfd: u64) -> Result<(usize, Option<usize>), Errno> {
        if memfd == 0 {
            let page = alloc::boxed::Box::leak(alloc::boxed::Box::new([0u64; PAGE / 8]));
            return Ok((page.as_mut_ptr() as usize, None));
        }
        let slot = loop {
            let used = SLOTS_USED.load(Acquire);
            let free = (!used).trailing_zeros() as usize;
            if free >= SLOTS {
                return Err(Errno::MFile);
            }
            if SLOTS_USED.compare_exchange(used, used | 1 << free, AcqRel, Acquire).is_ok() {
                break free;
            }
        };
        let va = STATE_VA + slot * PAGE;
        let flags = permabi::PM_MEMFD_MAP_READ | permabi::PM_MEMFD_MAP_WRITE;
        if let Err(e) = cx.planes.task().memfd_map(memfd, flags, 0, va, 1) {
            SLOTS_USED.fetch_and(!(1 << slot), AcqRel);
            return Err(e);
        }
        Ok((va, Some(slot)))
    }

    /// `posix_openpt`: a new PTY, its master open here (one
    /// description), its slave ready for `/dev/pts/N`.
    pub fn create(cx: &mut Cx) -> Result<Rc<Self>, Errno> {
        let memfd = match cx.planes.task().memfd_create() {
            Ok(id) => {
                if let Err(e) = cx.planes.task().memfd_resize(id, PAGE as u64) {
                    let _ = cx.planes.task().memfd_close(id);
                    return Err(e);
                }
                id
            }
            Err(Errno::NoSys) => 0,
            Err(e) => return Err(e),
        };
        let (page, slot) = match Self::page_for(cx, memfd) {
            Ok(p) => p,
            Err(e) => {
                if memfd != 0 {
                    let _ = cx.planes.task().memfd_close(memfd);
                }
                return Err(e);
            }
        };
        let n = if memfd != 0 { memfd } else { LOCAL_N.fetch_add(1, Relaxed) };
        let ino = 0x5000_0000 | n;
        let (in_r, in_w) = crate::pipe::pipe(ino);
        let (out_r, out_w) = crate::pipe::pipe(ino);
        let core = Rc::new(Self {
            n,
            memfd,
            page,
            slot,
            ino,
            master: RefCell::new(Some((in_w, out_r))),
            masters: Cell::new(1),
            slave: RefCell::new(Some((in_r, out_w))),
            slaves: Cell::new(0),
            editor: RefCell::new(LineEditor::new()),
        });
        // Linux's line at birth: cooked, CR read as NL, 24x80.
        let mut t = Termios::cooked();
        t.c_iflag |= ICRNL;
        core.set_termios(&t);
        core.u16(P_ROWS).store(crate::tty::STUB_ROWS, Relaxed);
        core.u16(P_COLS).store(crate::tty::STUB_COLS, Relaxed);
        core.u32(P_MAGIC).store(MAGIC, Release);
        Ok(core)
    }

    /// A side a launcher handed on (the `fd_map`'s PTY row): `rx`/`tx`
    /// the side's two ring words, `memfd` the state object.
    pub fn adopt(
        cx: &mut Cx,
        memfd: u64,
        kind: u8,
        rx: crate::task::SharedPipe,
        rx_end: u64,
        tx: crate::task::SharedPipe,
        tx_end: u64,
    ) -> Result<Rc<Self>, Errno> {
        let (page, slot) = Self::page_for(cx, memfd)?;
        let ino = 0x5000_0000 | memfd;
        let core = Rc::new(Self {
            n: memfd,
            memfd,
            page,
            slot,
            ino,
            master: RefCell::new(None),
            masters: Cell::new(0),
            slave: RefCell::new(None),
            slaves: Cell::new(0),
            editor: RefCell::new(LineEditor::new()),
        });
        core.join(kind, rx, rx_end, tx, tx_end)?;
        if core.u32(P_MAGIC).load(Acquire) != MAGIC {
            return Err(Errno::Io);
        }
        Ok(core)
    }

    /// The other side of a PTY this process already holds arrives too.
    pub fn join(
        &self,
        kind: u8,
        rx: crate::task::SharedPipe,
        rx_end: u64,
        tx: crate::task::SharedPipe,
        tx_end: u64,
    ) -> Result<(), Errno> {
        let r = crate::pipe::adopted(self.ino, rx, rx_end).err().ok_or(Errno::Io)?;
        let w = crate::pipe::adopted(self.ino, tx, tx_end).ok().ok_or(Errno::Io)?;
        match kind {
            KIND_MASTER if self.master.borrow().is_none() => *self.master.borrow_mut() = Some((w, r)),
            KIND_SLAVE if self.slave.borrow().is_none() => *self.slave.borrow_mut() = Some((r, w)),
            _ => return Err(Errno::Io),
        }
        Ok(())
    }

    /// Whether this process holds the side.
    pub fn holds(&self, master: bool) -> bool {
        if master { self.master.borrow().is_some() } else { self.slave.borrow().is_some() }
    }

    /// One more description of a side.
    pub fn opened(&self, master: bool) {
        let c = if master { &self.masters } else { &self.slaves };
        c.set(c.get() + 1);
    }

    /// The state object's id (0 — the PTY cannot leave the process).
    pub fn memfd(&self) -> u64 {
        self.memfd
    }

    // -- the state page --------------------------------------------------

    pub fn termios(&self) -> Termios {
        loop {
            let s1 = self.u32(P_SEQ).load(Acquire);
            if s1 & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let mut b = [0u8; 60];
            for (i, byte) in b.iter_mut().enumerate() {
                *byte = self.u8(P_TERMIOS + i).load(Relaxed);
            }
            if self.u32(P_SEQ).load(Acquire) == s1 {
                return Termios::from_bytes(&b);
            }
        }
    }

    pub fn set_termios(&self, t: &Termios) {
        self.u32(P_SEQ).fetch_add(1, AcqRel);
        for (i, &byte) in t.to_bytes().iter().enumerate() {
            self.u8(P_TERMIOS + i).store(byte, Relaxed);
        }
        self.u32(P_SEQ).fetch_add(1, AcqRel);
    }

    /// The session (0 — no controlling process yet) and the foreground
    /// group.
    pub fn job_words(&self) -> (u64, u64) {
        (self.u64(P_SID).load(Acquire), self.u64(P_FG).load(Acquire))
    }

    /// Becomes the controlling terminal of `sid` (only if no session has
    /// it), its foreground `group`.
    pub fn claim(&self, sid: u64, group: u64) -> bool {
        if self.u64(P_SID).compare_exchange(0, sid, AcqRel, Acquire).is_err() {
            return false;
        }
        self.u64(P_FG).store(group, Release);
        true
    }

    /// Job control on the slave (`tcsetpgrp`'s `SIGTTOU`).
    pub(crate) fn job_gate(&self, cx: &mut Cx, sig: i32) -> Result<(), Errno> {
        crate::stdio::job_gate(&SlaveLine(self), cx, sig)
    }

    pub fn set_foreground(&self, group: u64) {
        self.u64(P_FG).store(group, Release);
    }

    pub fn winsize(&self) -> (u16, u16) {
        (self.u16(P_COLS).load(Relaxed), self.u16(P_ROWS).load(Relaxed))
    }

    /// `TIOCSWINSZ`: a new size sends `SIGWINCH` to the foreground group.
    pub fn set_winsize(&self, cx: &mut Cx, cols: u16, rows: u16) {
        let old = self.winsize();
        self.u16(P_COLS).store(cols, Relaxed);
        self.u16(P_ROWS).store(rows, Relaxed);
        let (_, fg) = self.job_words();
        if old != (cols, rows) && fg != 0 {
            let _ = cx.planes.task().signal_group(fg, crate::signal::SIGWINCH);
        }
    }

    pub fn unlock(&self) {
        self.u32(P_FLAGS).fetch_or(F_UNLOCKED, AcqRel);
    }

    pub fn unlocked(&self) -> bool {
        self.u32(P_FLAGS).load(Acquire) & F_UNLOCKED != 0
    }

    fn hung_up(&self) -> bool {
        self.u32(P_FLAGS).load(Acquire) & F_HANGUP != 0
    }

    /// `TCSAFLUSH`/`tcflush`: the slave's pending input here goes.
    pub fn flush_input(&self) {
        self.editor.borrow_mut().flush();
    }

    // -- closing -----------------------------------------------------------

    fn release(&self, cx: &mut Cx, master: bool) {
        let c = if master { &self.masters } else { &self.slaves };
        c.set(c.get().saturating_sub(1));
        if c.get() > 0 {
            return;
        }
        if master {
            if let Some((tx, rx)) = self.master.borrow_mut().take() {
                // The last master anywhere: the line hangs up. SIGHUP
                // goes first, the end of input after it (as Linux: the
                // slave's reader sees the signal pending before its EOF).
                if tx.last_writer() {
                    let (_, fg) = self.job_words();
                    if fg != 0 {
                        let _ = cx.planes.task().signal_group(fg, crate::signal::SIGHUP);
                        let _ = cx.planes.task().signal_group(fg, crate::signal::SIGCONT);
                    }
                    // The flag alone ends a read that begins now.
                    self.u32(P_FLAGS).fetch_or(F_HANGUP, AcqRel);
                }
                let _ = tx.close(cx);
                let _ = rx.close(cx);
            }
        } else if let Some((rx, tx)) = self.slave.borrow_mut().take() {
            let _ = rx.close(cx);
            let _ = tx.close(cx);
        }
        if self.masters.get() == 0 && self.slaves.get() == 0 {
            // Nothing here holds the PTY: a slave never opened goes too.
            if let Some((rx, tx)) = self.slave.borrow_mut().take() {
                let _ = rx.close(cx);
                let _ = tx.close(cx);
            }
            if let Some(slot) = self.slot {
                let _ = cx.planes.mem().unmap(self.page, PAGE);
                SLOTS_USED.fetch_and(!(1 << slot), AcqRel);
            }
            if self.memfd != 0 {
                let _ = cx.planes.task().memfd_close(self.memfd);
            }
        }
    }

    /// After a fork: the rings again (`adopt` maps a pipe once) and the
    /// page at the same address (the fork copied only private memory;
    /// srv-exec gave the child the references).
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn rebind_after_fork(
        &self,
        adopt: &mut dyn FnMut(u64) -> Result<crate::task::SharedPipe, Errno>,
        map: &mut dyn FnMut(u64, usize) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        if self.slot.is_some() {
            map(self.memfd, self.page)?;
        }
        if let Some((w, r)) = self.master.borrow().as_ref() {
            w.rebind_after_fork(adopt)?;
            r.rebind_after_fork(adopt)?;
        }
        if let Some((r, w)) = self.slave.borrow().as_ref() {
            r.rebind_after_fork(adopt)?;
            w.rebind_after_fork(adopt)?;
        }
        Ok(())
    }

    // -- the master's write: ISIG at the terminal --------------------------

    fn master_write(&self, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        let guard = self.master.borrow();
        let (tx, _) = guard.as_ref().ok_or(Errno::BadF)?;
        let t = self.termios();
        let push = |cx: &mut Cx, bytes: &[u8]| -> Result<usize, Errno> {
            match tx.write_bytes(cx, bytes) {
                Err(Errno::Pipe) => Err(Errno::Io),
                r => r,
            }
        };
        if t.c_lflag & ISIG == 0 {
            return push(cx, data);
        }
        let mut start = 0;
        for (i, &b) in data.iter().enumerate() {
            let sig = match b {
                0 => continue,
                b if b == t.c_cc[VINTR] => crate::signal::SIGINT,
                b if b == t.c_cc[VQUIT] => crate::signal::SIGQUIT,
                b if b == t.c_cc[VSUSP] => crate::signal::SIGTSTP,
                _ => continue,
            };
            if start < i {
                match push(cx, &data[start..i]) {
                    Ok(n) if n == i - start => {}
                    Ok(n) => return Ok(start + n),
                    Err(_) if start > 0 => return Ok(start),
                    Err(e) => return Err(e),
                }
            }
            let (_, fg) = self.job_words();
            if fg != 0 {
                let _ = cx.planes.task().signal_group(fg, sig);
            }
            start = i + 1;
        }
        if start == data.len() {
            return Ok(data.len());
        }
        match push(cx, &data[start..]) {
            Ok(n) => Ok(start + n),
            Err(_) if start > 0 => Ok(start),
            Err(e) => Err(e),
        }
    }
}

// -- the slave as a terminal line ------------------------------------------

struct SlaveLine<'a>(&'a PtyCore);

impl crate::stdio::LineDev for SlaveLine<'_> {
    fn raw_read(&self, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        let guard = self.0.slave.borrow();
        let (rx, _) = guard.as_ref().ok_or(Errno::BadF)?;
        rx.read_bytes(cx, buf)
    }

    fn raw_write(&self, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        let guard = self.0.slave.borrow();
        let (_, tx) = guard.as_ref().ok_or(Errno::BadF)?;
        match tx.write_bytes(cx, data) {
            // No master left to read: the line hung up.
            Err(Errno::Pipe) => Err(Errno::Io),
            Err(Errno::Again) => Err(cx.would_block()),
            r => r,
        }
    }

    fn partial(&self) -> bool {
        true
    }

    fn termios(&self, _cx: &mut Cx) -> Termios {
        self.0.termios()
    }

    fn job_words(&self, _cx: &mut Cx) -> Option<(u64, u64)> {
        Some(self.0.job_words())
    }

    fn hung_up(&self, _cx: &mut Cx) -> bool {
        self.0.hung_up()
    }

    fn feed(&self, _cx: &mut Cx, raw: &[u8], t: &Termios) -> FeedOut {
        self.0.editor.borrow_mut().feed(raw, t)
    }

    fn has_ready(&self, _cx: &mut Cx) -> bool {
        self.0.editor.borrow().has_ready()
    }

    fn take_ready(&self, _cx: &mut Cx, buf: &mut [u8]) -> usize {
        self.0.editor.borrow_mut().take_ready(buf)
    }

    fn take_eof(&self, _cx: &mut Cx) -> bool {
        self.0.editor.borrow_mut().take_eof()
    }
}

// -- the two sides as open files -------------------------------------------

/// The master side's description.
#[derive(Debug)]
pub struct Master(pub Rc<PtyCore>);

/// The slave side's description.
#[derive(Debug)]
pub struct Slave(pub Rc<PtyCore>);

fn pty_stat(core: &PtyCore, master: bool) -> Stat {
    // Linux's majors: 5:2 the ptmx, 136:N the slaves.
    if master { Stat::from_char(core.ino, 5 << 8 | 2) } else { Stat::from_char(core.ino | 1 << 40, 136 << 8 | (core.n & 0xff)) }
}

/// A side's `fd_map` words: (read ring, write ring | state id << 32).
fn side_words(core: &PtyCore, master: bool) -> Option<(u64, u64)> {
    if core.memfd == 0 || core.memfd >> 32 != 0 {
        return None;
    }
    let (r, w) = if master {
        let g = core.master.borrow();
        let (w, r) = g.as_ref()?;
        (r.inherit_handle()?, w.inherit_handle()?)
    } else {
        let g = core.slave.borrow();
        let (r, w) = g.as_ref()?;
        (r.inherit_handle()?, w.inherit_handle()?)
    };
    (w >> 32 == 0).then_some((r, w | core.memfd << 32))
}

fn share_side(core: &PtyCore, master: bool, cx: &mut Cx) -> Result<u64, Errno> {
    if core.memfd == 0 {
        return Err(Errno::NoSys);
    }
    if master {
        let g = core.master.borrow();
        let (w, r) = g.as_ref().ok_or(Errno::BadF)?;
        w.share(cx)?;
        r.share(cx)
    } else {
        let g = core.slave.borrow();
        let (r, w) = g.as_ref().ok_or(Errno::BadF)?;
        w.share(cx)?;
        r.share(cx)
    }
}

impl FileOps for Master {
    fn read(&self, _file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        let guard = self.0.master.borrow();
        let (_, rx) = guard.as_ref().ok_or(Errno::BadF)?;
        match rx.read_bytes(cx, buf) {
            // No slave left anywhere (Linux: EIO).
            Ok(0) if !buf.is_empty() => Err(Errno::Io),
            r => r,
        }
    }

    fn write(&self, _file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        match self.0.master_write(cx, data) {
            Err(Errno::Again) => Err(cx.would_block()),
            r => r,
        }
    }

    fn stat(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<Stat, Errno> {
        Ok(pty_stat(&self.0, true))
    }

    fn poll(&self, _file: &OpenFile, _cx: &mut Cx) -> Ready {
        let g = self.0.master.borrow();
        let Some((tx, rx)) = g.as_ref() else {
            return Ready { err: true, ..Ready::default() };
        };
        let r = rx.ready();
        let w = tx.ready();
        Ready { read: r.read || r.hup, write: w.write, hup: r.hup, err: w.err }
    }

    fn rings(&self, cx: &mut Cx) -> bool {
        let g = self.0.master.borrow();
        let Some((tx, rx)) = g.as_ref() else { return true };
        rx.arm(cx) && tx.arm(cx)
    }

    fn release(&self, cx: &mut Cx) -> Result<(), Errno> {
        self.0.release(cx, true);
        Ok(())
    }

    fn is_tty(&self, _cx: &mut Cx) -> bool {
        true
    }

    fn winsize(&self, _cx: &mut Cx) -> Option<(u16, u16)> {
        Some(self.0.winsize())
    }

    fn inherit_word(&self) -> Option<u8> {
        side_words(&self.0, true).map(|_| crate::task::PLANE_PTY)
    }

    fn inherit_handle(&self) -> Option<u64> {
        side_words(&self.0, true).map(|(r, _)| r)
    }

    fn inherit_cursor(&self) -> Option<u64> {
        side_words(&self.0, true).map(|(_, w)| w)
    }

    fn inherit_kind(&self) -> Option<u8> {
        Some(KIND_MASTER)
    }

    fn pipe_end(&self) -> Option<&dyn PipeEnd> {
        Some(self)
    }

    fn pty(&self) -> Option<(&Rc<PtyCore>, bool)> {
        Some((&self.0, true))
    }
}

impl FileOps for Slave {
    fn read(&self, _file: &OpenFile, cx: &mut Cx, buf: &mut [u8]) -> Result<usize, Errno> {
        crate::stdio::line_read(&SlaveLine(&self.0), cx, buf)
    }

    fn write(&self, _file: &OpenFile, cx: &mut Cx, data: &[u8]) -> Result<usize, Errno> {
        crate::stdio::line_write(&SlaveLine(&self.0), cx, data)
    }

    fn stat(&self, _file: &OpenFile, _cx: &mut Cx) -> Result<Stat, Errno> {
        Ok(pty_stat(&self.0, false))
    }

    fn poll(&self, _file: &OpenFile, cx: &mut Cx) -> Ready {
        let r = crate::stdio::line_poll(&SlaveLine(&self.0), cx);
        let g = self.0.slave.borrow();
        let w = g.as_ref().map(|(_, tx)| tx.ready()).unwrap_or_default();
        Ready { write: w.write, err: w.err, ..r }
    }

    fn rings(&self, cx: &mut Cx) -> bool {
        let g = self.0.slave.borrow();
        let Some((rx, tx)) = g.as_ref() else { return true };
        rx.arm(cx) && tx.arm(cx)
    }

    fn release(&self, cx: &mut Cx) -> Result<(), Errno> {
        self.0.release(cx, false);
        Ok(())
    }

    fn is_tty(&self, _cx: &mut Cx) -> bool {
        true
    }

    fn winsize(&self, _cx: &mut Cx) -> Option<(u16, u16)> {
        Some(self.0.winsize())
    }

    fn inherit_word(&self) -> Option<u8> {
        side_words(&self.0, false).map(|_| crate::task::PLANE_PTY)
    }

    fn inherit_handle(&self) -> Option<u64> {
        side_words(&self.0, false).map(|(r, _)| r)
    }

    fn inherit_cursor(&self) -> Option<u64> {
        side_words(&self.0, false).map(|(_, w)| w)
    }

    fn inherit_kind(&self) -> Option<u8> {
        Some(KIND_SLAVE)
    }

    fn pipe_end(&self) -> Option<&dyn PipeEnd> {
        Some(self)
    }

    fn pty(&self) -> Option<(&Rc<PtyCore>, bool)> {
        Some((&self.0, false))
    }
}

impl PipeEnd for Master {
    fn share_for_launch(&self, cx: &mut Cx) -> Result<u64, Errno> {
        share_side(&self.0, true, cx)
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn rebind_after_fork(&self, _adopt: &mut dyn FnMut(u64) -> Result<crate::task::SharedPipe, Errno>) -> Result<(), Errno> {
        // The core rebinds its page and all its rings at once
        // (`Posix::rebind_fork_ptys`).
        Ok(())
    }
}

impl PipeEnd for Slave {
    fn share_for_launch(&self, cx: &mut Cx) -> Result<u64, Errno> {
        share_side(&self.0, false, cx)
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn rebind_after_fork(&self, _adopt: &mut dyn FnMut(u64) -> Result<crate::task::SharedPipe, Errno>) -> Result<(), Errno> {
        Ok(())
    }
}

/// `ptsname`: the slave's path.
pub fn ptsname(n: u64) -> alloc::string::String {
    alloc::format!("/dev/pts/{n}")
}
