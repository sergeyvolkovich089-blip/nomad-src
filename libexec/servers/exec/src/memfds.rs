//! Shared memory objects (PM v14, memfd): the manager owns each object's
//! frames and the list of processes holding it, as it owns pipes
//! ([`crate::pipes`]). A process holds an object by references it counts
//! itself (one per open description, one while it maps the object);
//! the object lives while any process holds a reference — freeing it
//! earlier would unmap it under a holder (the kernel sweeps every
//! mapping of a destroyed frame).
//!
//! The frames come from the pool of the app that grows the object, so
//! the memory is billed to it; a pool that is gone keeps its handed-out
//! frames alive until they are freed. The manager maps the frames into
//! the holder's space itself (`MEM_MAP_RANGE`); the app never holds a
//! frame, and the manager never maps one into its own space.

extern crate alloc;

use alloc::vec::Vec;

use permabi::{
    PM_MEMFDS_MAX, PM_MEMFDS_PER_APP, PM_MEMFD_FRAMES_MAX, PM_MEMFD_FRAMES_PER_APP, PM_MEMFD_FRAMES_PER_OBJECT,
    PM_MEMFD_MAX_PAGES,
};

/// The kernel effects objects need.
pub trait MemfdSeam {
    /// A zeroed frame of `1 << order` pages from `pool`, the manager's own.
    fn memfd_alloc(&mut self, pool: u64, order: u32) -> Result<u64, u64>;
    /// Destroys a frame of [`Self::memfd_alloc`] (its mappings go).
    fn memfd_free(&mut self, frame: u64);
    /// Maps `pages` pages of `frame` from page `first` at `va` in the
    /// space `proc` (writable when `write`).
    fn memfd_map(&mut self, proc: u64, frame: u64, first: u64, pages: u64, va: u64, write: bool) -> Result<(), u64>;
}

/// Why an object request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemfdRefusal {
    /// The app holds [`PM_MEMFDS_PER_APP`] objects, the manager
    /// [`PM_MEMFDS_MAX`], the size is past [`PM_MEMFD_MAX_PAGES`], or
    /// the growth would pass a frame budget (`PM_MEMFD_FRAMES_*`).
    Full,
    /// No such object, or the caller holds no reference to it.
    NotHeld,
    /// A bad span or word.
    Args,
    /// A kernel step refused (the raw word).
    Kernel(u64),
}

/// The largest frame order an object grows by: 1 MiB. Smaller orders
/// are tried when the pool has no run that long, down to
/// [`MIN_ORDER`] (16 KiB: an object of single pages would spend the
/// frame budget fast).
const MAX_ORDER: u32 = 8;
const MIN_ORDER: u32 = 2;

struct Memfd {
    id: u64,
    /// The size in bytes.
    size: u64,
    /// The frames in order: (frame, pages).
    frames: Vec<(u64, u64)>,
    /// (pid, references) — one row per process.
    holders: Vec<(u64, u64)>,
}

impl Memfd {
    fn pages(&self) -> u64 {
        self.frames.iter().map(|f| f.1).sum()
    }
    fn refs(&self, pid: u64) -> u64 {
        self.holders.iter().find(|h| h.0 == pid).map_or(0, |h| h.1)
    }
}

/// Every object the manager keeps.
pub struct Memfds {
    objs: Vec<Memfd>,
    next: u64,
}

impl Default for Memfds {
    fn default() -> Self {
        Self::new()
    }
}

impl Memfds {
    pub const fn new() -> Self {
        Self { objs: Vec::new(), next: 1 }
    }

    fn held_by(&self, pid: u64) -> usize {
        self.objs.iter().filter(|o| o.refs(pid) > 0).count()
    }

    fn find_held(&self, pid: u64, id: u64) -> Result<usize, MemfdRefusal> {
        self.objs.iter().position(|o| o.id == id && o.refs(pid) > 0).ok_or(MemfdRefusal::NotHeld)
    }

    /// A fresh id: 24 bits (the MAP word's field), never one in use.
    fn fresh_id(&mut self) -> u64 {
        loop {
            let id = self.next;
            self.next = if self.next >= 0xFF_FFFF { 1 } else { self.next + 1 };
            if !self.objs.iter().any(|o| o.id == id) {
                return id;
            }
        }
    }

    /// `MEMFD_CREATE`: an empty object `pid` holds once.
    pub fn create(&mut self, pid: u64) -> Result<u64, MemfdRefusal> {
        if self.objs.len() >= PM_MEMFDS_MAX || self.held_by(pid) >= PM_MEMFDS_PER_APP {
            return Err(MemfdRefusal::Full);
        }
        let id = self.fresh_id();
        self.objs.push(Memfd { id, size: 0, frames: Vec::new(), holders: alloc::vec![(pid, 1)] });
        Ok(id)
    }

    /// `MEMFD_RESIZE`: grows from `pool` (frames of the largest order
    /// that fits and the pool has), or records a smaller size.
    pub fn resize(
        &mut self,
        seam: &mut (impl MemfdSeam + ?Sized),
        pid: u64,
        pool: u64,
        id: u64,
        size: u64,
    ) -> Result<(), MemfdRefusal> {
        let i = self.find_held(pid, id)?;
        let want = size.div_ceil(4096);
        if want > PM_MEMFD_MAX_PAGES {
            return Err(MemfdRefusal::Full);
        }
        let total: usize = self.objs.iter().map(|o| o.frames.len()).sum();
        // The grower pays: its frames are the ones of the objects it made
        // grow; counted as every frame of the objects it holds.
        let mine: usize = self.objs.iter().filter(|o| o.refs(pid) > 0).map(|o| o.frames.len()).sum();
        let obj = &mut self.objs[i];
        let mut have = obj.pages();
        let mut added: Vec<(u64, u64)> = Vec::new();
        while have < want {
            let count = added.len();
            if obj.frames.len() + count >= PM_MEMFD_FRAMES_PER_OBJECT
                || mine + count >= PM_MEMFD_FRAMES_PER_APP
                || total + count >= PM_MEMFD_FRAMES_MAX
            {
                for (f, _) in added {
                    seam.memfd_free(f);
                }
                return Err(MemfdRefusal::Full);
            }
            let missing = want - have;
            let mut order = MAX_ORDER.min(63 - missing.leading_zeros()).max(MIN_ORDER);
            let frame = loop {
                match seam.memfd_alloc(pool, order) {
                    Ok(f) => break Ok(f),
                    Err(e) if order == MIN_ORDER => break Err(e),
                    Err(_) => order -= 1,
                }
            };
            match frame {
                Ok(f) => {
                    added.push((f, 1 << order));
                    have += 1 << order;
                }
                Err(e) => {
                    // All or nothing: the frames of this call go back.
                    for (f, _) in added {
                        seam.memfd_free(f);
                    }
                    return Err(MemfdRefusal::Kernel(e));
                }
            }
        }
        let obj = &mut self.objs[i];
        obj.frames.extend(added);
        obj.size = size;
        Ok(())
    }

    /// `MEMFD_SIZE`.
    pub fn size(&self, pid: u64, id: u64) -> Result<u64, MemfdRefusal> {
        Ok(self.objs[self.find_held(pid, id)?].size)
    }

    /// `MEMFD_MAP`: pages `[first, first + pages)` of the object at `va`
    /// in `proc`; the pages past the size stay unmapped. `take_ref` —
    /// the caller's first mapping: one more reference.
    #[allow(clippy::too_many_arguments)]
    pub fn map(
        &mut self,
        seam: &mut (impl MemfdSeam + ?Sized),
        pid: u64,
        proc: u64,
        id: u64,
        first: u64,
        pages: u64,
        va: u64,
        write: bool,
        take_ref: bool,
    ) -> Result<(), MemfdRefusal> {
        let i = self.find_held(pid, id)?;
        if va % 4096 != 0 || va == 0 || pages == 0 {
            return Err(MemfdRefusal::Args);
        }
        let obj = &self.objs[i];
        let end = (first + pages).min(obj.size.div_ceil(4096));
        let mut at = 0u64; // the first page of the frame in the object
        for &(frame, len) in &obj.frames {
            let (lo, hi) = (first.max(at), end.min(at + len));
            if lo < hi {
                seam.memfd_map(proc, frame, lo - at, hi - lo, va + (lo - first) * 4096, write)
                    .map_err(MemfdRefusal::Kernel)?;
            }
            at += len;
        }
        if take_ref {
            let obj = &mut self.objs[i];
            if let Some(h) = obj.holders.iter_mut().find(|h| h.0 == pid) {
                h.1 += 1;
            }
        }
        Ok(())
    }

    /// `MEMFD_CLOSE`: `pid` drops one reference.
    pub fn close(&mut self, seam: &mut (impl MemfdSeam + ?Sized), pid: u64, id: u64) -> Result<(), MemfdRefusal> {
        let i = self.find_held(pid, id)?;
        let obj = &mut self.objs[i];
        if let Some(h) = obj.holders.iter_mut().find(|h| h.0 == pid) {
            h.1 -= 1;
        }
        obj.holders.retain(|h| h.1 > 0);
        self.settle(seam, i);
        Ok(())
    }

    /// Whether `pid` holds `id`.
    pub fn holds(&self, pid: u64, id: u64) -> bool {
        self.find_held(pid, id).is_ok()
    }

    /// A launched child holds `id` once (the description it adopts).
    pub fn adopt(&mut self, pid: u64, id: u64) {
        if let Some(obj) = self.objs.iter_mut().find(|o| o.id == id) {
            match obj.holders.iter_mut().find(|h| h.0 == pid) {
                Some(h) => h.1 += 1,
                None => obj.holders.push((pid, 1)),
            }
        }
    }

    /// A forked child holds what the parent holds, with the same
    /// references (its descriptions and mappings are copies). `false` —
    /// the child would hold more than [`PM_MEMFDS_PER_APP`].
    pub fn fork(&mut self, parent: u64, child: u64) -> bool {
        if self.held_by(parent) > PM_MEMFDS_PER_APP {
            return false;
        }
        for obj in &mut self.objs {
            let refs = obj.refs(parent);
            if refs > 0 && obj.refs(child) == 0 {
                obj.holders.push((child, refs));
            }
        }
        true
    }

    /// `pid` replaced its image: it holds each object of `keep` once
    /// (the descriptions the new image adopts) and lets the rest go.
    pub fn on_exec(&mut self, seam: &mut (impl MemfdSeam + ?Sized), pid: u64, keep: &[u64]) {
        let mut i = 0;
        while i < self.objs.len() {
            let obj = &mut self.objs[i];
            if obj.refs(pid) > 0 {
                if keep.contains(&obj.id) {
                    if let Some(h) = obj.holders.iter_mut().find(|h| h.0 == pid) {
                        h.1 = 1;
                    }
                } else {
                    obj.holders.retain(|h| h.0 != pid);
                }
            }
            if !self.settle(seam, i) {
                i += 1;
            }
        }
    }

    /// `pid` died: it holds nothing.
    pub fn on_death(&mut self, seam: &mut (impl MemfdSeam + ?Sized), pid: u64) {
        let mut i = 0;
        while i < self.objs.len() {
            self.objs[i].holders.retain(|h| h.0 != pid);
            if !self.settle(seam, i) {
                i += 1;
            }
        }
    }

    /// Frees object `i` when nobody holds it; `true` — it went.
    fn settle(&mut self, seam: &mut (impl MemfdSeam + ?Sized), i: usize) -> bool {
        if !self.objs[i].holders.is_empty() {
            return false;
        }
        let obj = self.objs.swap_remove(i);
        for (f, _) in obj.frames {
            seam.memfd_free(f);
        }
        true
    }

    pub fn len(&self) -> usize {
        self.objs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.objs.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct World {
        next: u64,
        live: Vec<(u64, u32)>,
        freed: Vec<u64>,
        maps: Vec<(u64, u64, u64, u64, u64, bool)>,
        /// The largest order the pool still has.
        max_order: u32,
        dry: bool,
    }

    impl MemfdSeam for World {
        fn memfd_alloc(&mut self, _pool: u64, order: u32) -> Result<u64, u64> {
            if self.dry || order > self.max_order {
                return Err(12);
            }
            self.next += 1;
            self.live.push((self.next, order));
            Ok(self.next)
        }
        fn memfd_free(&mut self, frame: u64) {
            self.live.retain(|f| f.0 != frame);
            self.freed.push(frame);
        }
        fn memfd_map(&mut self, proc: u64, frame: u64, first: u64, pages: u64, va: u64, write: bool) -> Result<(), u64> {
            self.maps.push((proc, frame, first, pages, va, write));
            Ok(())
        }
    }

    fn world() -> World {
        World { max_order: MAX_ORDER, ..World::default() }
    }

    /// Growth adds frames (falling back to smaller orders), a map spans
    /// them at consecutive addresses, and the pages past the size stay
    /// unmapped.
    #[test]
    fn an_object_grows_by_frames_and_maps_across_them() {
        let (mut w, mut m) = (world(), Memfds::new());
        let id = m.create(7).unwrap();
        w.max_order = 3; // the pool has runs of eight pages at most
        m.resize(&mut w, 7, 0x90, id, 11 * 4096 + 1).unwrap();
        assert_eq!(w.live.iter().map(|f| f.1).collect::<Vec<_>>(), [3, 2], "8 + 4 pages: never below order 2");
        m.map(&mut w, 7, 0x70, id, 6, 8, 0x10_0000, true, true).unwrap();
        assert_eq!(w.maps, [(0x70, 1, 6, 2, 0x10_0000, true), (0x70, 2, 0, 4, 0x10_2000, true)]);
        m.resize(&mut w, 7, 0x90, id, 4096).unwrap();
        assert_eq!(w.live.len(), 2, "a shrink keeps the frames");
        assert_eq!(m.size(7, id), Ok(4096));
        w.dry = true;
        assert_eq!(m.resize(&mut w, 7, 0x90, id, 64 * 4096), Err(MemfdRefusal::Kernel(12)));
        assert_eq!(m.size(7, id), Ok(4096), "a refused growth changes nothing");
    }

    /// The object outlives its maker while another process holds it,
    /// and goes with the last reference.
    #[test]
    fn an_object_lives_while_anyone_holds_it() {
        let (mut w, mut m) = (world(), Memfds::new());
        let id = m.create(7).unwrap();
        m.resize(&mut w, 7, 0x90, id, 4096).unwrap();
        m.map(&mut w, 7, 0x70, id, 0, 1, 0x10_0000, true, true).unwrap();
        m.adopt(8, id);
        assert!(m.fork(7, 9));
        m.close(&mut w, 7, id).unwrap();
        assert!(w.freed.is_empty(), "the maker still maps it");
        m.on_death(&mut w, 7);
        m.on_exec(&mut w, 8, &[]);
        assert!(w.freed.is_empty(), "the forked child holds two");
        m.close(&mut w, 9, id).unwrap();
        m.close(&mut w, 9, id).unwrap();
        assert_eq!(w.freed, [1]);
        assert!(m.is_empty());
    }

    /// Strangers reach nothing; limits refuse.
    #[test]
    fn strangers_and_limits_refuse() {
        let (mut w, mut m) = (world(), Memfds::new());
        // A pool with short runs only: the frame budget stops the growth
        // and the frames of the call go back.
        let big = m.create(6).unwrap();
        w.max_order = MIN_ORDER;
        let pages = (PM_MEMFD_FRAMES_PER_OBJECT as u64 + 1) << MIN_ORDER;
        assert_eq!(m.resize(&mut w, 6, 0x90, big, pages * 4096), Err(MemfdRefusal::Full));
        assert!(w.live.is_empty() && m.size(6, big) == Ok(0));
        w.max_order = 1;
        assert_eq!(m.resize(&mut w, 6, 0x90, big, 4096), Err(MemfdRefusal::Kernel(12)), "never below order 2");
        w.max_order = MAX_ORDER;
        let id = m.create(7).unwrap();
        assert_eq!(m.size(8, id), Err(MemfdRefusal::NotHeld));
        assert_eq!(m.close(&mut w, 8, id), Err(MemfdRefusal::NotHeld));
        assert_eq!(m.map(&mut w, 8, 0x80, id, 0, 1, 0x10_0000, false, true), Err(MemfdRefusal::NotHeld));
        assert_eq!(m.resize(&mut w, 7, 0x90, id, (PM_MEMFD_MAX_PAGES + 1) * 4096), Err(MemfdRefusal::Full));
        for _ in 1..PM_MEMFDS_PER_APP {
            m.create(7).unwrap();
        }
        assert_eq!(m.create(7), Err(MemfdRefusal::Full));
        m.on_exec(&mut w, 7, &[id]);
        assert_eq!(m.len(), 2, "an exec keeps only what was passed (and 6's object stays)");
    }
}
