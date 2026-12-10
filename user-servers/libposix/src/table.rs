//! The fd table — the process's own POSIX half, the kernel's
//! two-level shape (Linux fs/file.c: the fd table indexes the file
//! table; `dup`'s two descriptors share one file description — one
//! cursor, one append flag, one access mode).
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

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// The plane a descriptor rides — which backend the row's words
/// reach (the fd table's own router: `Fs` is srv-fs's handle, the
/// rest are this library's own planes).
///
/// The `handle` word reads per plane: `Fs` — the server's fid;
/// `Dev`/`Proc` — a registry id (`Posix`'s own `paths`/`streams`
/// tables); `PipeRead`/`PipeWrite` — the pipe id; `Sock` — the socket
/// slot; the fixed well words carry no handle at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plane {
    /// srv-fs's own row (the `Vfs` seam's handle).
    Fs,
    /// A claimed device's stream session (`/dev/device/...`).
    Dev,
    /// A synthetic /proc node (generated at read time).
    Proc,
    /// The pipe ring's read end.
    PipeRead,
    /// The pipe ring's write end.
    PipeWrite,
    /// A datagram-socket slot (the net plane).
    Sock,
    /// `/dev/null` — the sink.
    Null,
    /// `/dev/zero` — the well.
    Zero,
    /// `/dev/urandom` — the kernel CSPRNG well.
    Random,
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

/// One file description (POSIX's own word: the row `dup` shares —
/// the cursor's home, NOT the descriptor, which is just the table's
/// index).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Description {
    /// The server-side handle (the fid the server minted at open) —
    /// or the plane's own row id (see [`Plane`]).
    pub handle: u64,
    /// `0` file, `1` dir, `2` symlink — the open's own answer (the
    /// synthetic planes add `3` char, `4` block).
    pub kind: u8,
    /// The plane the row rides ([`Plane`]).
    pub plane: Plane,
    /// The `O_*` row as passed to the open (the `F_GETFL` word's own
    /// source; `F_SETFL` mutates it).
    pub flags: i32,
    /// The device word (the ECAM id the /dev planes' `S_IFCHR`/
    /// `S_IFBLK` rows report as `st_rdev`; 0 on the Fs plane).
    pub rdev: u64,
    /// The cursor (`read`/`write`'s implicit offset — `lseek`'s home;
    /// shared by every descriptor aliasing this description).
    pub cursor: u64,
    /// The size as this description last knew it (append's anchor,
    /// `SEEK_END`'s answer without a round trip; refreshed on every
    /// write and truncate).
    pub size: u64,
    /// `O_APPEND` — every write sets the cursor to the size first.
    pub append: bool,
    /// The access direction the open asked for (the O_ACCMODE bits,
    /// client-side enforced: a write on an O_RDONLY fd is `EBADF`,
    /// POSIX's own word).
    pub writable: bool,
    pub readable: bool,
    /// The getdents resume point (the readdir cookie — `READDIR_END`
    /// when the listing is spent; a dir description's own cursor).
    pub cookie: u64,
}

/// One descriptor slot: a description's id (the file-table row's
/// number — `dup`'s shared row), the console plane, or free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// An open file description's id (`dup`'s second descriptor names
    /// the same id — one row, two indexes).
    File(u64),
    /// The console plane (slots 0/1/2 — the kernel log's stdin-less
    /// world; see [`crate::stdio`]).
    Console,
    /// Free.
    Free,
}

/// The table: up to [`FD_MAX`] slots over a description map, the stdio trio
/// born occupied, `open` allocating the lowest free index (a closed
/// stdio slot is free like any other — POSIX's own word).
#[derive(Debug)]
pub struct FdTable {
    slots: Vec<Slot>,
    descs: BTreeMap<u64, Description>,
    next_desc: u64,
    /// `RLIMIT_NOFILE`: the soft wall new descriptors stop at, and the
    /// hard one the soft may rise to (both `<= FD_MAX`).
    soft: usize,
    hard: usize,
}

impl FdTable {
    /// The born state: 0/1/2 the console plane, the rest free, the
    /// description id counter at 1 (0 is never a description).
    pub fn new() -> Self {
        let slots = alloc::vec![Slot::Console; 3];
        Self { slots, descs: BTreeMap::new(), next_desc: 1, soft: FD_MAX, hard: FD_MAX }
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
        self.slots.len()
    }

    /// The slot `fd`, grown into existence (`fd < FD_MAX`, checked by
    /// every caller).
    fn at(&mut self, fd: usize) -> &mut Slot {
        if fd >= self.slots.len() {
            self.slots.resize(fd + 1, Slot::Free);
        }
        &mut self.slots[fd]
    }

    /// The lowest free slot for a fresh description (Linux fs/file.c's
    /// `alloc_fd` rule) — `EMFILE` when the budget is spent.
    pub fn alloc(&mut self, d: Description) -> Result<usize, crate::Errno> {
        let fd = self.lowest_free().ok_or(crate::Errno::MFile)?;
        let id = self.next_desc;
        self.next_desc += 1;
        self.descs.insert(id, d);
        *self.at(fd) = Slot::File(id);
        Ok(fd)
    }

    /// The lowest free descriptor (None = the budget is spent).
    fn lowest_free(&self) -> Option<usize> {
        self.free_from(0)
    }

    /// The lowest free descriptor `>= min` below the ceiling.
    fn free_from(&self, min: usize) -> Option<usize> {
        (min..self.soft).find(|&i| self.slot(i) == Slot::Free)
    }

    /// `dup`'s slot: the lowest free index naming THE SAME description
    /// (one row, two indexes — the cursor is shared, POSIX's own word).
    pub fn dup(&mut self, fd: usize) -> Result<usize, crate::Errno> {
        let slot = self.open_slot(fd)?;
        let new = self.lowest_free().ok_or(crate::Errno::MFile)?;
        *self.at(new) = slot;
        Ok(new)
    }

    /// `F_DUPFD`'s slot: the lowest free index `>= min` naming the
    /// same row (a console slot duplicates as a console slot).
    pub fn dup_at(&mut self, fd: usize, min: usize) -> Result<usize, crate::Errno> {
        let slot = self.open_slot(fd)?;
        let new = self.free_from(min).ok_or(crate::Errno::MFile)?;
        *self.at(new) = slot;
        Ok(new)
    }

    /// `dup2`'s slot: `new` names `fd`'s row — any index, the stdio
    /// trio included (`cmd > file` is `dup2(file, 1)`); if `new` was
    /// the last descriptor of its previous description, that retired
    /// `Description` is returned so the caller can close its backend
    /// handle.
    pub fn dup2(&mut self, fd: usize, new: usize) -> Result<Option<Description>, crate::Errno> {
        let slot = self.open_slot(fd)?;
        if new == fd {
            return Ok(None);
        }
        if new >= self.soft {
            return Err(crate::Errno::BadF);
        }
        let old = match self.slot(new) {
            Slot::File(old_id) => Some(old_id),
            _ => None,
        };
        *self.at(new) = slot;
        let retired = old.and_then(|old_id| self.gc_desc_row(old_id));
        Ok(retired)
    }

    /// The slot an open descriptor holds (`EBADF` when free).
    fn open_slot(&self, fd: usize) -> Result<Slot, crate::Errno> {
        match self.slots.get(fd) {
            Some(Slot::Free) | None => Err(crate::Errno::BadF),
            Some(s) => Ok(*s),
        }
    }

    /// What `fd` holds (`Free` past the table).
    pub fn slot(&self, fd: usize) -> Slot {
        self.slots.get(fd).copied().unwrap_or(Slot::Free)
    }

    /// Makes `fd` a console slot (the birth's adoption of an inherited
    /// console row; a file row there retires).
    pub fn set_console(&mut self, fd: usize) -> Result<(), crate::Errno> {
        if fd >= FD_MAX {
            return Err(crate::Errno::BadF);
        }
        if let Slot::File(old_id) = self.slot(fd) {
            self.slots[fd] = Slot::Free;
            let _ = self.gc_desc(old_id);
        }
        *self.at(fd) = Slot::Console;
        Ok(())
    }

    fn desc_id(&self, fd: usize) -> Result<u64, crate::Errno> {
        match self.slots.get(fd) {
            Some(Slot::File(id)) => Ok(*id),
            _ => Err(crate::Errno::BadF),
        }
    }

    /// A copy of the row at `fd`.
    pub fn get(&self, fd: usize) -> Result<Description, crate::Errno> {
        let id = self.desc_id(fd)?;
        Ok(*self.descs.get(&id).ok_or(crate::Errno::BadF)?)
    }

    /// Mutate the row at `fd` (the cursor's home — every descriptor
    /// aliasing the row sees the update, `dup`'s shared cursor).
    pub fn set(&mut self, fd: usize, d: Description) -> Result<(), crate::Errno> {
        let id = self.desc_id(fd)?;
        self.descs.insert(id, d);
        Ok(())
    }

    /// `adopt_birth_blob`'s install word (the 2026-12-06 fix): place
    /// a description into a slot the process was BORN with — the
    /// loader's conveyed handles adopt as open descriptors. The old
    /// path rode `set`, which honestly refused a free slot (EBADF —
    /// `desc_id`'s own word); adoption owns the slot outright: a
    /// fresh description row, the slot claimed (the console trio is
    /// never an adopt target).
    pub fn install(&mut self, fd: usize, d: Description) -> Result<(), crate::Errno> {
        if fd >= FD_MAX {
            return Err(crate::Errno::BadF);
        }
        if let Slot::File(old_id) = self.slot(fd) {
            self.slots[fd] = Slot::Free;
            let _ = self.gc_desc(old_id); // a re-adoption replaces
        }
        let id = self.next_desc;
        self.next_desc += 1;
        self.descs.insert(id, d);
        *self.at(fd) = Slot::File(id);
        Ok(())
    }

    /// The spawn round's **Open-action resolution**: take the row OUT
    /// whole — the slot frees (the fd number returns to the pool; the
    /// caller drops the per-fd CLOEXEC bit itself), the description
    /// passes to the caller (its handle rides the child's map; NO
    /// close cue: the parent never owns it again). The fresh-open
    /// row's own word — the row's LAST (only) alias: a `dup`'d row
    /// keeps the table (a shared description is the table's, never
    /// one caller's — the refusal is `EBADF`).
    pub fn detach(&mut self, fd: usize) -> Result<Description, crate::Errno> {
        let id = self.desc_id(fd)?;
        if self.slots.iter().filter(|s| **s == Slot::File(id)).count() != 1 {
            return Err(crate::Errno::BadF);
        }
        let d = self.descs.remove(&id).ok_or(crate::Errno::BadF)?;
        self.slots[fd] = Slot::Free;
        Ok(d)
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
        if let Slot::File(old_id) = self.slot(dst) {
            self.slots[dst] = Slot::Free;
            let _ = self.gc_desc(old_id); // the replaced row retires
        }
        *self.at(dst) = slot;
        Ok(())
    }

    /// `close`: free the slot; when this was the row's LAST descriptor,
    /// retire the description too — `Some(handle)` tells the caller to
    /// send the server CLOSE (the handle's last alias going away; a
    /// `dup`'d sibling keeps the handle alive, POSIX's unlink/un-close
    /// discipline in miniature).
    pub fn free(&mut self, fd: usize) -> Result<Option<u64>, crate::Errno> {
        if self.slot(fd) == Slot::Console {
            self.slots[fd] = Slot::Free;
            return Ok(None);
        }
        let id = self.desc_id(fd)?;
        self.slots[fd] = Slot::Free;
        Ok(self.gc_desc(id))
    }

    /// Retire description `id` if no slot names it (the caller's cue
    /// to send the CLOSE): its handle, or `None` if a `dup`'d sibling
    /// keeps the row alive.
    fn gc_desc(&mut self, id: u64) -> Option<u64> {
        self.gc_desc_row(id).map(|d| d.handle)
    }

    /// Retire description `id` if no slot names it, returning the whole
    /// retired `Description`.
    fn gc_desc_row(&mut self, id: u64) -> Option<Description> {
        if self.slots.iter().any(|s| *s == Slot::File(id)) {
            return None;
        }
        self.descs.remove(&id)
    }

    /// How many descriptors are open (the `/proc/self/status` page's
    /// own word — the facts view reads it).
    pub fn open_count(&self) -> usize {
        self.slots.iter().filter(|s| matches!(s, Slot::File(_))).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(h: u64) -> Description {
        Description {
            handle: h,
            kind: 0,
            plane: Plane::Fs,
            flags: 0,
            rdev: 0,
            cursor: 0,
            size: 0,
            append: false,
            writable: true,
            readable: true,
            cookie: 0,
        }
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
        let mut row = t.get(fd).unwrap();
        row.cursor = 123;
        t.set(fd, row).unwrap();
        assert_eq!(t.get(fd2).unwrap().cursor, 123);
        // The last-alias rule: closing one keeps the row (no CLOSE
        // cue), closing both retires it (the cue carries the handle).
        assert_eq!(t.free(fd).unwrap(), None);
        assert_eq!(t.free(fd2).unwrap(), Some(7));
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
        t.dup2(fd, other).unwrap();
        let mut row = t.get(fd).unwrap();
        row.cursor = 5;
        t.set(fd, row).unwrap();
        assert_eq!(t.get(other).unwrap().cursor, 5);
        // A stdio slot is a target like any other (`cmd > file`), and
        // the console slot moves whole (`2>&1`); out of range refuses.
        t.dup2(fd, 1).unwrap();
        assert_eq!(t.get(1).unwrap().handle, 7);
        t.dup2(0, 2).unwrap();
        assert_eq!(t.slot(2), Slot::Console);
        assert_eq!(t.dup2(fd, FD_MAX).unwrap_err(), crate::Errno::BadF);
        // A closed console slot is free, and the lowest free index.
        assert_eq!(t.free(0).unwrap(), None);
        assert_eq!(t.dup2(0, 5).unwrap_err(), crate::Errno::BadF);
        assert_eq!(t.alloc(d(11)).unwrap(), 0);
        // dup2(fd, fd): success, nothing changed.
        t.dup2(fd, fd).unwrap();
        assert_eq!(t.get(fd).unwrap().handle, 7);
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
        assert_eq!(t.slot(fd), Slot::Free);
        assert_eq!(t.detach(fd), Err(crate::Errno::BadF));
        assert_eq!(t.alloc(d(9)).unwrap(), 3, "the freed number reuses");
        // A dup'd row keeps its aliases — detach is the fresh-open
        // row's own word (the shared description stays whole).
        let a = t.alloc(d(31)).unwrap();
        let b = t.dup(a).unwrap();
        assert_ne!(a, b);
        assert_eq!(t.detach(a), Err(crate::Errno::BadF));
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
        let mut row = t.get(fd).unwrap();
        row.cursor = 55;
        t.set(fd, row).unwrap();
        assert_eq!(t.get(other).unwrap().cursor, 55, "one description");
        // The console src copies as a console slot.
        t.alias(0, 5).unwrap();
        assert_eq!(t.slot(5), Slot::Console);
        assert_eq!(t.alias(9, 5), Err(crate::Errno::BadF));
        // A console dst retires the file row it replaces.
        t.alias(fd, 1).unwrap();
        assert_eq!(t.get(1).unwrap().handle, 41, "the console slot took the row");
    }
}
