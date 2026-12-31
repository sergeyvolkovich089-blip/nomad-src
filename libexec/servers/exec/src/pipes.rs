//! Cross-process pipes (PM v11, ROADMAP B.3): the manager owns each
//! pipe — its page frame and its DATA and ROOM channels — and keeps the
//! list of holders (which process has which end). A pipe lives while
//! any process holds an end, whoever made it; the kernel revokes a
//! dead owner's references, so the owner is the manager, never the
//! creator.
//!
//! The holders move the bytes themselves (`pipeabi::ring`); the manager
//! only writes the live counts into the page, frees the write and read
//! locks of a process that died holding them, and rings both channels
//! when the counts change, so a waiting reader sees the end and a
//! waiting writer sees `EPIPE`.

extern crate alloc;

use alloc::vec::Vec;

use permabi::{PM_PIPES_MAX, PM_PIPES_PER_APP, PM_PIPE_READ, PM_PIPE_WRITE};
use pipeabi::ring::Ring;

/// What the manager holds for one pipe: the owned caps and its own
/// mapping of the frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipeObjs {
    pub frame: u64,
    pub data: u64,
    pub room: u64,
    /// The frame in the manager's space.
    pub va: usize,
    pub len: usize,
}

/// Which of a pipe's caps a grant names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipeCap {
    Frame,
    Data,
    Room,
}

/// The kernel effects pipes need.
pub trait PipeSeam {
    /// A fresh page frame (zeroed, mapped into the manager) and two
    /// channels, all the manager's own.
    fn pipe_alloc(&mut self) -> Result<PipeObjs, u64>;
    /// Unmaps and destroys what [`Self::pipe_alloc`] made (revoking
    /// every holder's references).
    fn pipe_free(&mut self, objs: &PipeObjs);
    /// A reference to `src` in the live app `proc`'s space: the frame
    /// READ|WRITE|MAP, a channel READ|WRITE. Returns its id there.
    fn pipe_give(&mut self, proc: u64, src: u64, cap: PipeCap) -> Result<u64, u64>;
    /// One word onto a channel, never waiting (a full channel already
    /// holds a wake).
    fn pipe_ring(&mut self, channel: u64, word: u64);
}

/// Why a pipe request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipeRefusal {
    /// The app holds [`PM_PIPES_PER_APP`] pipes, or the manager
    /// [`PM_PIPES_MAX`].
    Full,
    /// No such pipe, or not the ends the caller holds.
    NotHeld,
    /// A kernel step refused (the raw word).
    Kernel(u64),
}

struct Pipe {
    id: u64,
    objs: PipeObjs,
    /// (pid, ends) — one row per process.
    holders: Vec<(u64, u64)>,
}

impl Pipe {
    fn ring(&self) -> Ring {
        // SAFETY: the manager maps the frame for the pipe's lifetime.
        unsafe { Ring::new(self.objs.va as *mut u8, self.objs.len) }
    }

    fn ends_of(&self, pid: u64) -> u64 {
        self.holders.iter().find(|h| h.0 == pid).map_or(0, |h| h.1)
    }
}

/// The manager's pipes.
#[derive(Default)]
pub struct Pipes {
    list: Vec<Pipe>,
    next_id: u64,
}

impl Pipes {
    pub const fn new() -> Self {
        Self { list: Vec::new(), next_id: 1 }
    }

    fn held_by(&self, pid: u64) -> usize {
        self.list.iter().filter(|p| p.ends_of(pid) != 0).count()
    }

    fn find(&self, id: u64) -> Option<usize> {
        self.list.iter().position(|p| p.id == id)
    }

    /// The counts into the page, then a wake on both channels.
    fn publish(seam: &mut (impl PipeSeam + ?Sized), pipe: &Pipe) {
        let readers = pipe.holders.iter().filter(|h| h.1 & PM_PIPE_READ != 0).count() as u32;
        let writers = pipe.holders.iter().filter(|h| h.1 & PM_PIPE_WRITE != 0).count() as u32;
        pipe.ring().set_counts(readers, writers);
        seam.pipe_ring(pipe.objs.data, pipeabi::PIPE_WAKE_WORD);
        seam.pipe_ring(pipe.objs.room, pipeabi::PIPE_WAKE_WORD);
    }

    /// `PIPE_CREATE` for app `pid` (its proc cap `proc`): the pipe id
    /// and the frame's id in the app's space.
    pub fn create(&mut self, seam: &mut (impl PipeSeam + ?Sized), pid: u64, proc: u64) -> Result<(u64, u64), PipeRefusal> {
        if self.held_by(pid) >= PM_PIPES_PER_APP || self.list.len() >= PM_PIPES_MAX {
            return Err(PipeRefusal::Full);
        }
        let objs = seam.pipe_alloc().map_err(PipeRefusal::Kernel)?;
        let id = self.next_id;
        self.next_id += 1;
        let pipe = Pipe { id, objs, holders: alloc::vec![(pid, PM_PIPE_READ | PM_PIPE_WRITE)] };
        pipe.ring().init();
        pipe.ring().set_counts(1, 1);
        match seam.pipe_give(proc, objs.frame, PipeCap::Frame) {
            Ok(frame) => {
                self.list.push(pipe);
                Ok((id, frame))
            }
            Err(e) => {
                seam.pipe_free(&objs);
                Err(PipeRefusal::Kernel(e))
            }
        }
    }

    /// `PIPE_CAPS`: DATA and ROOM in the holder's space.
    pub fn caps(&self, seam: &mut (impl PipeSeam + ?Sized), pid: u64, proc: u64, id: u64) -> Result<(u64, u64), PipeRefusal> {
        let pipe = self.find(id).map(|i| &self.list[i]).filter(|p| p.ends_of(pid) != 0).ok_or(PipeRefusal::NotHeld)?;
        let data = seam.pipe_give(proc, pipe.objs.data, PipeCap::Data).map_err(PipeRefusal::Kernel)?;
        let room = seam.pipe_give(proc, pipe.objs.room, PipeCap::Room).map_err(PipeRefusal::Kernel)?;
        Ok((data, room))
    }

    /// `PIPE_CLOSE`: `pid` gives up `ends`.
    pub fn close(&mut self, seam: &mut (impl PipeSeam + ?Sized), pid: u64, id: u64, ends: u64) -> Result<(), PipeRefusal> {
        let i = self.find(id).ok_or(PipeRefusal::NotHeld)?;
        let pipe = &mut self.list[i];
        let Some(row) = pipe.holders.iter_mut().find(|h| h.0 == pid && h.1 & ends != 0) else {
            return Err(PipeRefusal::NotHeld);
        };
        row.1 &= !ends;
        pipe.holders.retain(|h| h.1 != 0);
        self.settle(seam, i);
        Ok(())
    }

    /// Whether `pid` holds all of `ends` of `id` (a `PIPE_PASS` check).
    pub fn holds(&self, pid: u64, id: u64, ends: u64) -> bool {
        ends != 0
            && ends & !(PM_PIPE_READ | PM_PIPE_WRITE) == 0
            && self.find(id).is_some_and(|i| self.list[i].ends_of(pid) & ends == ends)
    }

    pub(crate) fn inherited(&self, pid: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.list.iter().filter_map(move |pipe| {
            let ends = pipe.ends_of(pid);
            (ends != 0).then_some((pipe.id, ends))
        })
    }

    /// What a launch hands on for `ends` of `id`: the frame and both
    /// channels as descriptor grants (`aux` = `id << 8 | k`).
    pub fn grants(&self, id: u64, ends: u64) -> Option<[crate::launch::FdGrant; 3]> {
        use crate::launch::{FdCapKind, FdGrant};
        let pipe = &self.list[self.find(id)?];
        let one = |src, kind, k: u64| FdGrant { src, kind, badge: ends, aux: id << 8 | k };
        Some([
            one(pipe.objs.frame, FdCapKind::Frame, 0),
            one(pipe.objs.data, FdCapKind::Channel, 1),
            one(pipe.objs.room, FdCapKind::Channel, 2),
        ])
    }

    /// The launch succeeded: the child `pid` holds `ends` of `id`.
    pub fn adopt(&mut self, seam: &mut (impl PipeSeam + ?Sized), pid: u64, id: u64, ends: u64) {
        let Some(i) = self.find(id) else {
            return;
        };
        let pipe = &mut self.list[i];
        match pipe.holders.iter_mut().find(|h| h.0 == pid) {
            Some(row) => row.1 |= ends,
            None => pipe.holders.push((pid, ends)),
        }
        Self::publish(seam, &self.list[i]);
    }

    /// Process `pid` died: its ends and its locks go.
    pub fn on_death(&mut self, seam: &mut (impl PipeSeam + ?Sized), pid: u64) {
        let mut i = 0;
        while i < self.list.len() {
            let pipe = &mut self.list[i];
            if pipe.ends_of(pid) == 0 {
                i += 1;
                continue;
            }
            pipe.holders.retain(|h| h.0 != pid);
            pipe.ring().release_locks_of(pid as u32);
            if self.settle(seam, i) {
                i += 1;
            }
        }
    }

    /// `pid` replaced its image (`execve`): it keeps exactly the ends
    /// the new image was handed (`keep`); the rest (CLOEXEC ones) go as
    /// at a death, and the old image's locks fall.
    pub fn on_exec(&mut self, seam: &mut (impl PipeSeam + ?Sized), pid: u64, keep: &[(u64, u64)]) {
        let mut i = 0;
        while i < self.list.len() {
            let pipe = &mut self.list[i];
            let held = pipe.ends_of(pid);
            if held == 0 {
                i += 1;
                continue;
            }
            let kept = keep.iter().filter(|k| k.0 == pipe.id).fold(0, |a, k| a | k.1) & held;
            pipe.ring().release_locks_of(pid as u32);
            if kept == held {
                i += 1;
                continue;
            }
            match pipe.holders.iter_mut().find(|h| h.0 == pid) {
                Some(row) if kept != 0 => row.1 = kept,
                _ => pipe.holders.retain(|h| h.0 != pid),
            }
            if self.settle(seam, i) {
                i += 1;
            }
        }
    }

    /// After a change at `i`: free a pipe nobody holds (false), else
    /// publish the counts (true).
    fn settle(&mut self, seam: &mut (impl PipeSeam + ?Sized), i: usize) -> bool {
        if self.list[i].holders.is_empty() {
            let pipe = self.list.swap_remove(i);
            seam.pipe_free(&pipe.objs);
            false
        } else {
            Self::publish(seam, &self.list[i]);
            true
        }
    }

    /// Pipes alive (tests, `LIST`).
    pub fn len(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::vec;
    use pipeabi::ring::Fault;

    #[derive(Default)]
    struct World {
        pages: Vec<Vec<u64>>,
        freed: Vec<u64>,
        rings: Vec<u64>,
        given: Vec<(u64, u64)>,
        next: u64,
    }

    impl PipeSeam for World {
        fn pipe_alloc(&mut self) -> Result<PipeObjs, u64> {
            let mut page = vec![0u64; (4096 + 256) / 8];
            let va = page.as_mut_ptr() as usize;
            let len = page.len() * 8;
            self.pages.push(page);
            self.next += 3;
            Ok(PipeObjs { frame: self.next, data: self.next + 1, room: self.next + 2, va, len })
        }
        fn pipe_free(&mut self, objs: &PipeObjs) {
            self.freed.push(objs.frame);
        }
        fn pipe_give(&mut self, proc: u64, src: u64, _cap: PipeCap) -> Result<u64, u64> {
            self.given.push((proc, src));
            Ok(0x900 + src)
        }
        fn pipe_ring(&mut self, channel: u64, _word: u64) {
            self.rings.push(channel);
        }
    }

    fn ring_of(w: &World, i: usize) -> Ring {
        unsafe { Ring::new(w.pages[i].as_ptr() as *mut u8, w.pages[i].len() * 8) }
    }

    #[test]
    fn a_pipe_outlives_its_maker_while_a_child_holds_an_end() {
        let mut w = World::default();
        let mut p = Pipes::new();
        let (id, frame) = p.create(&mut w, 0x1000, 0xA).unwrap();
        assert_eq!(frame, 0x900 + 3);
        assert!(p.holds(0x1000, id, PM_PIPE_WRITE));
        assert!(!p.holds(0x1001, id, PM_PIPE_WRITE));
        // The parent hands the write end to a child, the read end to another.
        let g = p.grants(id, PM_PIPE_WRITE).unwrap();
        assert_eq!((g[0].src, g[1].src, g[2].src), (3, 4, 5));
        assert_eq!((g[1].badge, g[1].aux), (PM_PIPE_WRITE, id << 8 | 1));
        p.adopt(&mut w, 0x1001, id, PM_PIPE_WRITE);
        p.adopt(&mut w, 0x1002, id, PM_PIPE_READ);
        // The parent closes both ends and dies: the children go on.
        p.close(&mut w, 0x1000, id, PM_PIPE_READ | PM_PIPE_WRITE).unwrap();
        p.on_death(&mut w, 0x1000);
        assert_eq!(p.len(), 1);
        let r = ring_of(&w, 0);
        assert_eq!(r.write(b"hi", 0x1001).unwrap().bytes, 2);
        // The writer dies: the reader gets the rest, then the end.
        p.on_death(&mut w, 0x1001);
        let mut out = [0u8; 4];
        assert_eq!(r.read(&mut out, 0x1002).unwrap().bytes, 2);
        assert_eq!(r.read(&mut out, 0x1002).unwrap().bytes, 0);
        // The last holder dies: the pipe is freed.
        p.on_death(&mut w, 0x1002);
        assert!(p.is_empty());
        assert_eq!(w.freed, [3]);
    }

    #[test]
    fn a_reader_s_death_breaks_the_pipe_and_rings_the_writer() {
        let mut w = World::default();
        let mut p = Pipes::new();
        let (id, _) = p.create(&mut w, 0x1000, 0xA).unwrap();
        p.adopt(&mut w, 0x1002, id, PM_PIPE_READ);
        p.close(&mut w, 0x1000, id, PM_PIPE_READ).unwrap();
        w.rings.clear();
        p.on_death(&mut w, 0x1002);
        assert_eq!(w.rings, [4, 5]); // DATA and ROOM
        assert_eq!(ring_of(&w, 0).write(b"x", 0x1000), Err(Fault::Broken));
    }

    #[test]
    fn a_dead_holder_s_lock_falls() {
        let mut w = World::default();
        let mut p = Pipes::new();
        let (id, _) = p.create(&mut w, 0x1000, 0xA).unwrap();
        p.adopt(&mut w, 0x1001, id, PM_PIPE_WRITE);
        // 0x1001 dies inside a write: its lock word stays in the page.
        unsafe { *(w.pages[0].as_mut_ptr() as *mut u32).add(8) = 0x1001 };
        assert_eq!(ring_of(&w, 0).write(b"x", 0x1000), Err(Fault::Busy));
        p.on_death(&mut w, 0x1001);
        assert_eq!(ring_of(&w, 0).write(b"x", 0x1000).unwrap().bytes, 1);
    }

    #[test]
    fn an_exec_keeps_only_the_ends_it_was_handed() {
        let mut w = World::default();
        let mut p = Pipes::new();
        // Two pipes: stdout (handed on) and a CLOEXEC one (not).
        let (out, _) = p.create(&mut w, 0x1000, 0xA).unwrap();
        let (cloexec, _) = p.create(&mut w, 0x1000, 0xA).unwrap();
        p.adopt(&mut w, 0x1002, out, PM_PIPE_READ);
        p.adopt(&mut w, 0x1002, cloexec, PM_PIPE_READ);
        p.close(&mut w, 0x1000, out, PM_PIPE_READ).unwrap();
        p.close(&mut w, 0x1000, cloexec, PM_PIPE_READ).unwrap();
        // The old image holds the write lock of `out` as it goes.
        unsafe { *(w.pages[0].as_mut_ptr() as *mut u32).add(8) = 0x1000 };
        p.on_exec(&mut w, 0x1000, &[(out, PM_PIPE_WRITE)]);
        assert!(p.holds(0x1000, out, PM_PIPE_WRITE));
        assert!(!p.holds(0x1000, cloexec, PM_PIPE_WRITE));
        // The reader of the CLOEXEC pipe sees its end; `out` still writes.
        let mut buf = [0u8; 2];
        assert_eq!(ring_of(&w, 1).read(&mut buf, 0x1002).unwrap().bytes, 0);
        assert_eq!(ring_of(&w, 0).write(b"x", 0x1000).unwrap().bytes, 1);
    }

    #[test]
    fn limits_and_stranger_requests_refuse() {
        let mut w = World::default();
        let mut p = Pipes::new();
        for _ in 0..PM_PIPES_PER_APP {
            p.create(&mut w, 0x1000, 0xA).unwrap();
        }
        assert_eq!(p.create(&mut w, 0x1000, 0xA), Err(PipeRefusal::Full));
        assert!(p.create(&mut w, 0x1001, 0xB).is_ok());
        assert_eq!(p.close(&mut w, 0x1005, 1, PM_PIPE_READ), Err(PipeRefusal::NotHeld));
        assert_eq!(p.caps(&mut w, 0x1005, 0xC, 1), Err(PipeRefusal::NotHeld));
        assert!(!p.holds(0x1000, 1, 4)); // no such end
        assert!(!p.holds(0x1000, 1, 0));
    }
}
