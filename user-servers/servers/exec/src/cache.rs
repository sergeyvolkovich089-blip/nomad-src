//! The programs kept in memory between launches. A program's file is read
//! and hashed once; every process that runs it has the same pages of it, and
//! the next launch need not read it again.
//!
//! The pages belong to the manager, not to who launched the program, so how
//! much of them there may be is bounded here ([`Cache::room`]). A program
//! there is no room for is loaded as if there was no cache: into memory of
//! its launcher.
//!
//! What is kept is found by the hash of its bytes or by a name the file
//! server gave them (`FS_OP_CONTENT`): the same name, the same bytes. The
//! gate's word is not kept. It is asked at every launch, for the hash and
//! that launch's own manifest.

use alloc::rc::Rc;
use alloc::vec::Vec;

pub type Digest = [u8; 32];

/// Programs kept at most: each has a window of its own ([`Cache::room`]).
pub const WINDOWS: usize = 256;
/// Names one program is known by: the same bytes in several places.
const NAMES: usize = 8;

struct Row<T> {
    image: Rc<T>,
    digest: Digest,
    /// The last is the newest.
    names: Vec<u64>,
    window: usize,
    pages: usize,
    /// When it was last launched.
    used: u64,
}

impl<T> Row<T> {
    /// Nobody runs it.
    fn idle(&self) -> bool {
        Rc::strong_count(&self.image) == 1
    }
}

pub struct Cache<T> {
    rows: Vec<Row<T>>,
    clock: u64,
    /// The pages all of them may take, and those nobody runs.
    most: usize,
    most_idle: usize,
}

impl<T> Cache<T> {
    /// For a machine with `memory` pages: a quarter of them, an eighth for
    /// programs nobody runs.
    pub fn new(memory: usize) -> Self {
        Self { rows: Vec::new(), clock: 0, most: memory / 4, most_idle: memory / 8 }
    }

    pub fn by_name(&mut self, name: u64) -> Option<(Rc<T>, Digest)> {
        let at = self.rows.iter().position(|row| row.names.contains(&name))?;
        Some(self.take(at))
    }

    fn take(&mut self, at: usize) -> (Rc<T>, Digest) {
        self.clock += 1;
        let row = &mut self.rows[at];
        row.used = self.clock;
        (row.image.clone(), row.digest)
    }

    /// Makes room for a program of `pages` and names the window that is free
    /// for it: programs nobody runs go, the one launched longest ago first.
    /// `None`: too many are running, or it is too big.
    pub fn room(&mut self, pages: usize) -> Option<usize> {
        if pages > self.most {
            return None;
        }
        while self.rows.len() >= WINDOWS || self.pages() + pages > self.most {
            self.drop_idle()?;
        }
        (0..WINDOWS).find(|window| self.rows.iter().all(|row| row.window != *window))
    }

    /// Keeps a program read into `window`. The same bytes may be here already,
    /// read from another place or before their name went: then `image` is
    /// dropped and the one that is here answers to `name` too.
    pub fn keep(&mut self, image: T, window: usize, pages: usize, digest: Digest, name: Option<u64>) -> Rc<T> {
        let at = self.rows.iter().position(|row| row.digest == digest).unwrap_or_else(|| {
            self.rows.push(Row { image: Rc::new(image), digest, names: Vec::new(), window, pages, used: 0 });
            self.rows.len() - 1
        });
        if let Some(name) = name {
            // A name stands for one content, so no other row has it.
            let names = &mut self.rows[at].names;
            if names.len() == NAMES {
                names.remove(0);
            }
            names.push(name);
        }
        self.take(at).0
    }

    /// Lets go of what nobody runs beyond its share, given the pages now
    /// `free`: of those it takes a quarter at most, the rest is for programs.
    pub fn trim(&mut self, free: usize) {
        // What goes is free then, so the bound rises with it.
        let mut free = free;
        loop {
            let idle: usize = self.rows.iter().filter(|row| row.idle()).map(|row| row.pages).sum();
            if idle <= self.most_idle.min(free / 4) {
                return;
            }
            match self.drop_idle() {
                Some(pages) => free += pages,
                None => return,
            }
        }
    }

    fn pages(&self) -> usize {
        self.rows.iter().map(|row| row.pages).sum()
    }

    /// The idle one launched longest ago goes: its pages.
    fn drop_idle(&mut self) -> Option<usize> {
        let idle = self.rows.iter().enumerate().filter(|(_, row)| row.idle());
        let at = idle.min_by_key(|(_, row)| row.used)?.0;
        Some(self.rows.swap_remove(at).pages)
    }
}

/// How a file of `pages` is laid out in frames: the order of the next one
/// with `left` pages to go, no bigger than `most`.
pub fn next_order(left: usize, most: usize) -> usize {
    (left.max(1).ilog2() as usize).min(most)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn digest(n: u8) -> Digest {
        [n; 32]
    }

    /// `memory` 800: 200 pages in all, 100 idle.
    fn cache() -> Cache<u8> {
        Cache::new(800)
    }

    fn keep(c: &mut Cache<u8>, n: u8, pages: usize) -> Rc<u8> {
        let window = c.room(pages).expect("room");
        c.keep(n, window, pages, digest(n), Some(n.into()))
    }

    #[test]
    fn a_name_finds_its_bytes_and_no_other_does() {
        let mut c = cache();
        keep(&mut c, 1, 10);
        keep(&mut c, 2, 10);
        assert_eq!(c.by_name(1), Some((Rc::new(1), digest(1))));
        assert_eq!(c.by_name(2), Some((Rc::new(2), digest(2))));
        assert_eq!(c.by_name(3), None);
    }

    #[test]
    fn the_same_bytes_are_kept_once() {
        let mut c = cache();
        let first = keep(&mut c, 1, 10);
        let window = c.room(10).unwrap();
        let again = c.keep(99, window, 10, digest(1), Some(50));
        assert!(Rc::ptr_eq(&first, &again), "the second copy went");
        assert_eq!((c.rows.len(), c.pages()), (1, 10));
        assert!(c.by_name(1).is_some() && c.by_name(50).is_some());
        // A file that changed while it was read has no name, only bytes.
        let window = c.room(10).unwrap();
        assert!(Rc::ptr_eq(&first, &c.keep(98, window, 10, digest(1), None)));
        // Names do not pile up: the oldest goes.
        for name in 100..100 + NAMES as u64 {
            c.keep(97, window, 10, digest(1), Some(name));
        }
        assert_eq!(c.rows[0].names.len(), NAMES);
        assert!(c.by_name(1).is_none() && c.by_name(100).is_some());
    }

    #[test]
    fn what_runs_is_never_let_go() {
        let mut c = cache();
        let running = [keep(&mut c, 1, 90), keep(&mut c, 2, 90)];
        assert_eq!(c.room(30), None, "over the bound, and nobody idle");
        assert_eq!(c.room(201), None, "never fits");
        c.trim(0);
        assert_eq!(c.rows.len(), 2);
        let [one, _two] = running;
        drop(one);
        let window = c.room(30).expect("the idle one gave way");
        assert!(c.by_name(1).is_none() && c.by_name(2).is_some());
        assert!(c.rows.iter().all(|row| row.window != window));
    }

    #[test]
    fn the_one_launched_longest_ago_goes_first() {
        let mut c = cache();
        for n in 1..=4 {
            keep(&mut c, n, 25);
        }
        c.by_name(1);
        c.trim(1 << 20);
        assert_eq!(c.rows.len(), 4, "a hundred idle pages may stay");
        // Little memory left: a quarter of the free, and what goes is free.
        c.trim(200);
        assert_eq!(c.rows.iter().map(|r| r.digest[0]).filter(|n| [2, 3].contains(n)).count(), 0);
        assert!(c.by_name(1).is_some() && c.by_name(4).is_some());
        c.trim(0);
        assert!(c.rows.is_empty(), "nothing free: nothing idle stays");
    }

    #[test]
    fn every_program_has_a_window_of_its_own() {
        let mut c = Cache::new(1 << 20);
        let mut running = vec![];
        for n in 0..WINDOWS {
            let window = c.room(1).unwrap();
            let mut digest = [0; 32];
            digest[..8].copy_from_slice(&n.to_le_bytes());
            running.push((window, c.keep(n, window, 1, digest, None)));
        }
        let mut windows: Vec<_> = running.iter().map(|(w, _)| *w).collect();
        windows.sort_unstable();
        windows.dedup();
        assert_eq!(windows.len(), WINDOWS);
        assert_eq!(c.room(1), None);
        let (freed, image) = running.swap_remove(77);
        drop(image);
        assert_eq!(c.room(1), Some(freed));
    }

    #[test]
    fn frames_cover_the_file_and_no_more() {
        for pages in [1, 2, 3, 15, 16, 511, 512, 513, 3000] {
            for most in [9, 4] {
                let mut left = pages;
                while left > 0 {
                    let order = next_order(left, most);
                    assert!(order <= most && 1 << order <= left);
                    left -= 1 << order;
                }
            }
        }
    }
}
