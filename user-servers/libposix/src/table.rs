//! The fd table — the process's own POSIX half, the kernel's
//! two-level shape (Linux fs/file.c: the fd table indexes the file
//! table; `dup`'s two descriptors share one file description — one
//! cursor, one append flag, one access mode). Here the slot holds the
//! shared [`OpenFile`] itself, and beside it the descriptor's own
//! `FD_CLOEXEC`.
//!
//! The allocation rule is Linux's `alloc_fd`: the **lowest free**
//! descriptor, always. Slots 0/1/2 are born **console slots** (the
//! stdio plane — see [`crate::stdio`]), but a console slot is a slot
//! like any other: `close(1)` frees it, `dup2(file, 1)` replaces it
//! (`cmd > file`), `dup(0)` copies it — the console rides whichever
//! index holds one, never a hard-coded `fd <= 2`.
//! The slots grow on demand up to [`FD_MAX`] (2026-12-09; it was a
//! fixed 64-slot array): a process pays for the descriptors it uses,
//! the ceiling is the `RLIMIT_NOFILE` word and `EMFILE` its refusal.

use crate::file::{Cx, FileOps, Ready};
use crate::stat::Stat;
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::Cell;

use crate::api::{O_ACCMODE, O_APPEND, O_RDONLY, O_WRONLY};

/// The plane a descriptor rides — which backend the row's words
/// reach (the fd table's own router: `Fs` is srv-fs's handle, the
/// rest are this library's own planes).
///
/// The `handle` word reads per plane: `Fs` — the server's fid;
/// `Dev`/`Proc` — a registry id (`Posix`'s own `paths`/`streams`
/// tables); `Sock` — the socket slot; `Object` and `Console` carry no
/// handle at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plane {
    /// srv-fs's own row (the `Vfs` seam's handle).
    Fs,
    /// A claimed device's stream session (`/dev/device/...`).
    Dev,
    /// A synthetic /proc node (generated at read time).
    Proc,
    /// A datagram-socket slot (the net plane).
    Sock,
    /// A kind that is already its own object ([`OpenFile::ops`]). When
    /// every kind is, this enum goes (ROADMAP B.4, step 2b).
    Object,
    /// The console alias (`/dev/console`, `/dev/tty` — the stdio
    /// plane's own session shared).
    Console,
}

/// The descriptor ceiling: Linux's default soft limit and the most the
/// table ever allows. The process's own wall (`RLIMIT_NOFILE`,
/// [`FdTable::rlimit`]) is at most this, and less when srv-fs gave its
/// session a smaller handle quota ([`FdTable::fit_handle_quota`]).
/// Slots are only spent as descriptors open.
pub const FD_MAX: usize = 1024;

/// Server handles the library keeps for itself beyond the descriptors:
/// the cwd, the walks of a path resolution, a spawn's conveyed rows.
pub const HANDLE_RESERVE: u64 = 16;

/// One open file description (POSIX's own word): what `dup`'s
/// descriptors share. The plain fields are fixed at the open; the
/// cells change under use, and every descriptor sees the change.
///
/// Cells, not a lock: the library is still one unlocked state. The
/// lock over the cursor comes with the split of that state (ROADMAP
/// B.4, step 4).
#[derive(Debug)]
pub struct OpenFile {
    /// The server-side handle (the fid the server minted at open) —
    /// or the plane's own row id (see [`Plane`]).
    pub handle: u64,
    /// `0` file, `1` dir, `2` symlink — the open's own answer (the
    /// synthetic planes add `3` char, `4` block).
    pub kind: u8,
    /// The plane the row rides ([`Plane`]).
    pub plane: Plane,
    /// What the file does ([`Plane::Object`]'s; the other planes hold
    /// [`Unmoved`] here and are still matched in the api).
    pub ops: Box<dyn FileOps>,
    /// The device word (the ECAM id the /dev planes' `S_IFCHR`/
    /// `S_IFBLK` rows report as `st_rdev`; 0 on the Fs plane).
    pub rdev: u64,
    /// The access direction the open asked for (the O_ACCMODE bits,
    /// client-side enforced: a write on an O_RDONLY fd is `EBADF`,
    /// POSIX's own word).
    pub writable: bool,
    pub readable: bool,
    /// The `O_*` row as passed to the open (the `F_GETFL` word's own
    /// source; `F_SETFL` mutates it).
    pub flags: Cell<i32>,
    /// The cursor (`read`/`write`'s implicit offset — `lseek`'s home).
    pub cursor: Cell<u64>,
    /// The size as this description last knew it (`SEEK_END`'s answer
    /// without a round trip; refreshed on every write and truncate).
    pub size: Cell<u64>,
    /// The getdents resume point (the readdir cookie — `READDIR_END`
    /// when the listing is spent; a dir description's own cursor).
    pub cookie: Cell<u64>,
}

impl OpenFile {
    /// A fresh description at offset 0; the access direction is the
    /// flags' own.
    pub fn new(plane: Plane, handle: u64, kind: u8, flags: i32) -> Self {
        let access = flags & O_ACCMODE;
        Self {
            handle,
            kind,
            plane,
            ops: Box::new(Unmoved),
            rdev: 0,
            writable: access != O_RDONLY,
            readable: access != O_WRONLY,
            flags: Cell::new(flags),
            cursor: Cell::new(0),
            size: Cell::new(0),
            cookie: Cell::new(0),
        }
    }

    /// A fresh description of a kind that is its own object.
    pub fn object(ops: impl FileOps + 'static, kind: u8, flags: i32) -> Self {
        Self { ops: Box::new(ops), ..Self::new(Plane::Object, 0, kind, flags) }
    }

    /// `O_APPEND` — every write lands at the end of the file.
    pub fn append(&self) -> bool {
        self.flags.get() & O_APPEND != 0
    }

    /// Moves the cursor past `n` transferred bytes.
    pub fn advance(&self, n: u64) {
        self.cursor.set(self.cursor.get() + n);
    }
}

/// The [`FileOps`] of a description whose plane the api still matches:
/// never asked.
#[derive(Debug)]
struct Unmoved;

impl FileOps for Unmoved {
    fn read(&self, _: &OpenFile, _: &mut Cx, _: &mut [u8]) -> Result<usize, crate::Errno> {
        Err(crate::Errno::BadF)
    }
    fn write(&self, _: &OpenFile, _: &mut Cx, _: &[u8]) -> Result<usize, crate::Errno> {
        Err(crate::Errno::BadF)
    }
    fn stat(&self) -> Stat {
        Stat::zeroed()
    }
    fn poll(&self) -> Ready {
        Ready::default()
    }
}

/// What a descriptor names: an open file description, the console
/// plane, or nothing. Two file slots are equal when they share one
/// description.
#[derive(Clone, Debug)]
pub enum Slot {
    /// An open file description (`dup`'s second descriptor holds the
    /// same one).
    File(Rc<OpenFile>),
    /// The console plane (slots 0/1/2 — the kernel log's stdin-less
    /// world; see [`crate::stdio`]).
    Console,
    /// Free.
    Free,
}

impl PartialEq for Slot {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Slot::File(a), Slot::File(b)) => Rc::ptr_eq(a, b),
            (Slot::Console, Slot::Console) | (Slot::Free, Slot::Free) => true,
            _ => false,
        }
    }
}

impl Eq for Slot {}

/// One descriptor: what it names and its own flag (`FD_CLOEXEC` is the
/// descriptor's, never the description's). Whatever fills or frees the
/// slot writes both.
#[derive(Debug)]
struct Fd {
    slot: Slot,
    cloexec: bool,
}

impl Fd {
    const fn new(slot: Slot) -> Self {
        Self { slot, cloexec: false }
    }
}

/// The table: up to [`FD_MAX`] descriptors, the stdio trio born
/// occupied, `open` allocating the lowest free index (a closed stdio
/// slot is free like any other — POSIX's own word).
#[derive(Debug)]
pub struct FdTable {
    fds: Vec<Fd>,
    /// `RLIMIT_NOFILE`: the soft wall new descriptors stop at, and the
    /// hard one the soft may rise to (both `<= FD_MAX`).
    soft: usize,
    hard: usize,
}

impl FdTable {
    /// The born state: 0/1/2 the console plane, the rest free.
    pub fn new() -> Self {
        let fds = (0..3).map(|_| Fd::new(Slot::Console)).collect();
        Self { fds, soft: FD_MAX, hard: FD_MAX }
    }

    /// Fits the walls to the session's handle quota (srv-fs's
    /// `FS_OP_SESSION_LIMITS`, read at birth): the quota less
    /// [`HANDLE_RESERVE`], never above `FD_MAX`, never below the stdio
    /// trio. A smaller quota means EMFILE here, before the server's own
    /// refusal.
    pub fn fit_handle_quota(&mut self, quota: u64) {
        let fit = quota.saturating_sub(HANDLE_RESERVE).clamp(3, FD_MAX as u64) as usize;
        self.soft = fit;
        self.hard = fit;
    }

    /// `getrlimit(RLIMIT_NOFILE)`: (soft, hard).
    pub fn rlimit(&self) -> (usize, usize) {
        (self.soft, self.hard)
    }

    /// `setrlimit(RLIMIT_NOFILE)`: the soft wall anywhere up to the
    /// hard one; the hard one may only come down (EPERM to raise it,
    /// EINVAL for soft above hard). Descriptors already above a lowered
    /// wall stay open; only new ones see it.
    pub fn set_rlimit(&mut self, soft: u64, hard: u64) -> Result<(), crate::Errno> {
        if soft > hard {
            return Err(crate::Errno::InVal);
        }
        if hard > self.hard as u64 {
            return Err(crate::Errno::Perm);
        }
        self.soft = soft as usize;
        self.hard = hard as usize;
        Ok(())
    }

    /// One past the highest slot ever touched (every fd `>=` this is
    /// free) — the bound for walks over the table.
    pub fn span(&self) -> usize {
        self.fds.len()
    }

    /// Puts `slot` at `fd` (grown into existence; `fd < FD_MAX`,
    /// checked by every caller) with `FD_CLOEXEC` clear, and answers
    /// the description that lost its last descriptor, if one did.
    fn put(&mut self, fd: usize, slot: Slot) -> Option<Rc<OpenFile>> {
        if fd >= self.fds.len() {
            self.fds.resize_with(fd + 1, || Fd::new(Slot::Free));
        }
        let old = core::mem::replace(&mut self.fds[fd], Fd::new(slot)).slot;
        let still_named = matches!(old, Slot::File(_)) && self.fds.iter().any(|f| f.slot == old);
        match old {
            Slot::File(file) if !still_named => Some(file),
            _ => None,
        }
    }

    /// The lowest free slot for a fresh description (Linux fs/file.c's
    /// `alloc_fd` rule) — `EMFILE` when the budget is spent.
    pub fn alloc(&mut self, file: OpenFile) -> Result<usize, crate::Errno> {
        let fd = self.free_from(0)?;
        self.put(fd, Slot::File(Rc::new(file)));
        Ok(fd)
    }

    /// The lowest free descriptor `>= min` below the ceiling.
    fn free_from(&self, min: usize) -> Result<usize, crate::Errno> {
        (min..self.soft).find(|&i| *self.slot(i) == Slot::Free).ok_or(crate::Errno::MFile)
    }

    /// `dup`'s slot: the lowest free index naming THE SAME description
    /// (the cursor is shared, POSIX's own word).
    pub fn dup(&mut self, fd: usize) -> Result<usize, crate::Errno> {
        self.dup_at(fd, 0)
    }

    /// `F_DUPFD`'s slot: the lowest free index `>= min` naming the
    /// same description (a console slot duplicates as a console slot).
    pub fn dup_at(&mut self, fd: usize, min: usize) -> Result<usize, crate::Errno> {
        let slot = self.open_slot(fd)?;
        let new = self.free_from(min)?;
        self.put(new, slot);
        Ok(new)
    }

    /// `dup2`'s slot: `new` names `fd`'s description — any index, the
    /// stdio trio included (`cmd > file` is `dup2(file, 1)`). The
    /// description `new` was the last descriptor of is returned: the
    /// caller closes its backend handle.
    pub fn dup2(&mut self, fd: usize, new: usize) -> Result<Option<Rc<OpenFile>>, crate::Errno> {
        let slot = self.open_slot(fd)?;
        if new == fd {
            return Ok(None);
        }
        if new >= self.soft {
            return Err(crate::Errno::BadF);
        }
        Ok(self.put(new, slot))
    }

    /// The slot an open descriptor holds (`EBADF` when free).
    fn open_slot(&self, fd: usize) -> Result<Slot, crate::Errno> {
        match self.slot(fd) {
            Slot::Free => Err(crate::Errno::BadF),
            slot => Ok(slot.clone()),
        }
    }

    /// What `fd` holds (`Free` past the table).
    pub fn slot(&self, fd: usize) -> &Slot {
        self.fds.get(fd).map_or(&Slot::Free, |f| &f.slot)
    }

    /// The descriptor's `FD_CLOEXEC` (a free one has none).
    pub fn cloexec(&self, fd: usize) -> bool {
        self.fds.get(fd).is_some_and(|f| f.cloexec)
    }

    /// Sets the descriptor's `FD_CLOEXEC` (`EBADF` when free).
    pub fn set_cloexec(&mut self, fd: usize, on: bool) -> Result<(), crate::Errno> {
        match self.fds.get_mut(fd) {
            Some(f) if f.slot != Slot::Free => {
                f.cloexec = on;
                Ok(())
            }
            _ => Err(crate::Errno::BadF),
        }
    }

    /// Makes `fd` a console slot (the birth's adoption of an inherited
    /// console row; a file row there retires).
    pub fn set_console(&mut self, fd: usize) -> Result<(), crate::Errno> {
        if fd >= FD_MAX {
            return Err(crate::Errno::BadF);
        }
        self.put(fd, Slot::Console);
        Ok(())
    }

    /// The description at `fd` (`EBADF` for a free or console slot).
    pub fn get(&self, fd: usize) -> Result<Rc<OpenFile>, crate::Errno> {
        match self.slot(fd) {
            Slot::File(file) => Ok(Rc::clone(file)),
            _ => Err(crate::Errno::BadF),
        }
    }

    /// The birth's adoption: a fresh description at a slot of the
    /// caller's choice, whatever it held.
    pub fn install(&mut self, fd: usize, file: OpenFile) -> Result<(), crate::Errno> {
        if fd >= FD_MAX {
            return Err(crate::Errno::BadF);
        }
        self.put(fd, Slot::File(Rc::new(file)));
        Ok(())
    }

    /// The spawn round's **Open-action resolution**: take the row OUT
    /// whole — the slot frees, the description passes to the caller
    /// (its handle rides the child's map; NO close cue: the parent
    /// never owns it again). Only the description's single descriptor
    /// gives it up: a `dup`'d one refuses `EBADF`.
    pub fn detach(&mut self, fd: usize) -> Result<Rc<OpenFile>, crate::Errno> {
        let file = self.get(fd)?;
        let same = |f: &&Fd| matches!(&f.slot, Slot::File(other) if Rc::ptr_eq(other, &file));
        if self.fds.iter().filter(same).count() != 1 {
            return Err(crate::Errno::BadF);
        }
        self.put(fd, Slot::Free);
        Ok(file)
    }

    /// The birth's adoption of a **Dup-action row**: `dst` names
    /// `src`'s description whole — one description, two descriptors,
    /// the cursor shared (POSIX's in-child dup2 word). A console
    /// `src` copies as a console slot.
    pub fn alias(&mut self, src: usize, dst: usize) -> Result<(), crate::Errno> {
        if dst >= FD_MAX {
            return Err(crate::Errno::BadF);
        }
        let slot = self.open_slot(src)?;
        self.put(dst, slot);
        Ok(())
    }

    /// `close`: free the slot. The description comes back when this was
    /// its LAST descriptor: the caller closes the backend handle.
    pub fn free(&mut self, fd: usize) -> Result<Option<Rc<OpenFile>>, crate::Errno> {
        self.open_slot(fd)?;
        Ok(self.put(fd, Slot::Free))
    }

    /// How many descriptors are open (the `/proc/self/status` page's
    /// own word — the facts view reads it).
    pub fn open_count(&self) -> usize {
        self.fds.iter().filter(|f| matches!(f.slot, Slot::File(_))).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(h: u64) -> OpenFile {
        OpenFile::new(Plane::Fs, h, 0, crate::api::O_RDWR)
    }

    /// The stdio trio is born occupied; open allocates from 3.
    #[test]
    fn the_stdio_trio_is_born_occupied() {
        let mut t = FdTable::new();
        assert!(t.get(0).is_err());
        let a = t.alloc(d(1)).unwrap();
        let b = t.alloc(d(2)).unwrap();
        assert_eq!((a, b), (3, 4));
    }

    /// The lowest-free rule: close the middle, the next alloc reuses
    /// it (Linux `alloc_fd`'s own discipline).
    #[test]
    fn close_frees_and_alloc_reuses_the_lowest() {
        let mut t = FdTable::new();
        assert_eq!(t.alloc(d(1)).unwrap(), 3);
        assert_eq!(t.alloc(d(2)).unwrap(), 4);
        assert_eq!(t.alloc(d(3)).unwrap(), 5);
        t.free(4).unwrap();
        assert_eq!(t.alloc(d(4)).unwrap(), 4);
    }

    /// EMFILE at the wall, and not before.
    #[test]
    fn the_budget_answers_emfile_at_the_wall() {
        let mut t = FdTable::new();
        for i in 0..FD_MAX - 3 {
            assert!(t.alloc(d(i as u64)).is_ok());
        }
        assert_eq!(t.alloc(d(99)).unwrap_err(), crate::Errno::MFile);
    }

    /// The session's handle quota sets the wall: quota less the
    /// library's reserve, capped at FD_MAX; setrlimit moves the soft
    /// wall under the hard one and may only lower the hard one.
    #[test]
    fn the_handle_quota_fits_the_wall_and_setrlimit_moves_it() {
        let mut t = FdTable::new();
        t.fit_handle_quota(4096);
        assert_eq!(t.rlimit(), (FD_MAX, FD_MAX));
        t.fit_handle_quota(HANDLE_RESERVE + 8);
        assert_eq!(t.rlimit(), (8, 8));
        for i in 0..5 {
            assert!(t.alloc(d(i)).is_ok());
        }
        assert_eq!(t.alloc(d(9)).unwrap_err(), crate::Errno::MFile);
        assert_eq!(t.dup2(3, 8).unwrap_err(), crate::Errno::BadF);
        assert_eq!(t.set_rlimit(9, 9).unwrap_err(), crate::Errno::Perm);
        assert_eq!(t.set_rlimit(8, 6).unwrap_err(), crate::Errno::InVal);
        t.set_rlimit(4, 8).unwrap();
        t.free(3).unwrap();
        assert_eq!(t.alloc(d(10)).unwrap(), 3);
        assert_eq!(t.alloc(d(11)).unwrap_err(), crate::Errno::MFile);
        // Never below the stdio trio.
        t.fit_handle_quota(0);
        assert_eq!(t.rlimit(), (3, 3));
    }

    /// dup: one row, two indexes — the cursor set through one is seen
    /// by the other (POSIX's shared file description).
    #[test]
    fn dup_shares_the_cursor_not_the_descriptor() {
        let mut t = FdTable::new();
        let fd = t.alloc(d(7)).unwrap();
        let fd2 = t.dup(fd).unwrap();
        assert_ne!(fd, fd2);
        t.get(fd).unwrap().cursor.set(123);
        assert_eq!(t.get(fd2).unwrap().cursor.get(), 123);
        // The last-alias rule: closing one keeps the row (no CLOSE
        // cue), closing both retires it (the cue carries the handle).
        assert!(t.free(fd).unwrap().is_none());
        assert_eq!(t.free(fd2).unwrap().unwrap().handle, 7);
    }

    /// dup2: the target closes silently, the row is shared, and
    /// dup2(fd, fd) is a plain success.
    #[test]
    fn dup2_replaces_the_target_silently() {
        let mut t = FdTable::new();
        let fd = t.alloc(d(7)).unwrap();
        let other = t.alloc(d(9)).unwrap();
        // Replacing an open descriptor: `other`'s row retires, the
        // slot names `fd`'s row now.
        assert_eq!(t.dup2(fd, other).unwrap().unwrap().handle, 9);
        t.get(fd).unwrap().cursor.set(5);
        assert_eq!(t.get(other).unwrap().cursor.get(), 5);
        // A stdio slot is a target like any other (`cmd > file`), and
        // the console slot moves whole (`2>&1`); out of range refuses.
        t.dup2(fd, 1).unwrap();
        assert_eq!(t.get(1).unwrap().handle, 7);
        t.dup2(0, 2).unwrap();
        assert_eq!(*t.slot(2), Slot::Console);
        assert_eq!(t.dup2(fd, FD_MAX).unwrap_err(), crate::Errno::BadF);
        // A closed console slot is free, and the lowest free index.
        assert!(t.free(0).unwrap().is_none());
        assert_eq!(t.dup2(0, 5).unwrap_err(), crate::Errno::BadF);
        assert_eq!(t.alloc(d(11)).unwrap(), 0);
        // dup2(fd, fd): success, nothing changed.
        t.dup2(fd, fd).unwrap();
        assert_eq!(t.get(fd).unwrap().handle, 7);
    }

    /// FD_CLOEXEC is the descriptor's: no copy carries it, and it dies
    /// with the descriptor, not with the number's next owner.
    #[test]
    fn cloexec_belongs_to_the_descriptor() {
        let mut t = FdTable::new();
        let fd = t.alloc(d(7)).unwrap();
        t.set_cloexec(fd, true).unwrap();
        let copy = t.dup(fd).unwrap();
        assert!(t.cloexec(fd) && !t.cloexec(copy));
        // dup2 onto itself changes nothing; onto another one clears.
        t.dup2(fd, fd).unwrap();
        assert!(t.cloexec(fd));
        t.dup2(copy, fd).unwrap();
        assert!(!t.cloexec(fd));
        t.set_cloexec(fd, true).unwrap();
        t.free(fd).unwrap();
        assert!(!t.cloexec(fd));
        assert_eq!(t.set_cloexec(fd, true).unwrap_err(), crate::Errno::BadF);
        assert_eq!(t.alloc(d(8)).unwrap(), fd);
        assert!(!t.cloexec(fd));
        t.set_cloexec(0, true).unwrap();
        assert!(t.cloexec(0), "a console slot has the flag too");
    }

    /// detach: the row leaves whole — the slot frees (the next alloc
    /// reuses the number), the description passes out, no close cue
    /// rides (the caller owns the handle now), and the CLOEXEC bit is
    /// the caller's own word to drop.
    #[test]
    fn detach_takes_the_row_out_whole() {
        let mut t = FdTable::new();
        let fd = t.alloc(d(21)).unwrap();
        assert_eq!(fd, 3);
        let row = t.detach(fd).unwrap();
        assert_eq!(row.handle, 21);
        assert_eq!(*t.slot(fd), Slot::Free);
        assert_eq!(t.detach(fd).unwrap_err(), crate::Errno::BadF);
        assert_eq!(t.alloc(d(9)).unwrap(), 3, "the freed number reuses");
        // A dup'd row keeps its aliases — detach is the fresh-open
        // row's own word (the shared description stays whole).
        let a = t.alloc(d(31)).unwrap();
        let b = t.dup(a).unwrap();
        assert_ne!(a, b);
        assert_eq!(t.detach(a).unwrap_err(), crate::Errno::BadF);
        assert_eq!(t.get(b).unwrap().handle, 31, "the sibling keeps it");
    }

    /// alias: the birth's Dup-action word — one description, two
    /// descriptors, the cursor shared (an in-child dup2), the
    /// replaced target retires silently.
    #[test]
    fn alias_shares_the_description_whole() {
        let mut t = FdTable::new();
        let fd = t.alloc(d(41)).unwrap();
        let other = t.alloc(d(43)).unwrap();
        t.alias(fd, other).unwrap();
        t.get(fd).unwrap().cursor.set(55);
        assert_eq!(t.get(other).unwrap().cursor.get(), 55, "one description");
        // The console src copies as a console slot.
        t.alias(0, 5).unwrap();
        assert_eq!(*t.slot(5), Slot::Console);
        assert_eq!(t.alias(9, 5), Err(crate::Errno::BadF));
        // A console dst retires the file row it replaces.
        t.alias(fd, 1).unwrap();
        assert_eq!(t.get(1).unwrap().handle, 41, "the console slot took the row");
    }
}
