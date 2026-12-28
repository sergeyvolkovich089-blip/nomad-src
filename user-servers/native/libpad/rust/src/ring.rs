//! The program's half of the shared ring (proto/pad.nidl). Memory only,
//! so the tests run it on a heap buffer against a small console.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};
use padabi::*;

pub const FRAME: usize = 4096 << PAD_RING_ORDER;
const HEAD: usize = 16;
const TAIL: usize = 24;
const KICK: usize = 32;
const CLOSED: usize = 36;
const ROOM: usize = 40;
const ANSWER: usize = 44;
const CANCEL: usize = 48;
const RECORD: usize = 8;
pub const PAYLOAD: usize = PAD_RECORD_MAX - RECORD;

pub enum Put {
    /// Written; `kick` says the console must be told.
    Done { kick: bool },
    /// No room while the tail stays where it is.
    Full { tail: u64 },
    Closed,
}

/// What the console did with a question.
#[derive(Debug, PartialEq, Eq)]
pub enum Taken {
    Line(String),
    /// Escape.
    None,
}

pub struct Ring {
    base: *mut u8,
    capacity: u64,
}

// The frame is shared with another process in any case: every access to
// its words is atomic, and records are written by one thread at a time
// (the callers hold a lock).
unsafe impl Send for Ring {}
unsafe impl Sync for Ring {}

impl Ring {
    /// # Safety
    /// `base` maps [`FRAME`] writable bytes for the ring's life.
    pub unsafe fn new(base: *mut u8, capacity: u64) -> Option<Self> {
        let ring = Self { base, capacity };
        let version = ring.word32(8).load(Ordering::Relaxed);
        let stamped = ring.word64(0).load(Ordering::Acquire) == PAD_RING_MAGIC
            && version == PAD_VERSION as u32
            && ring.word32(12).load(Ordering::Relaxed) as u64 == capacity;
        let fits = capacity >= PAD_RECORD_MAX as u64
            && capacity % 8 == 0
            && capacity <= (FRAME - PAD_DATA_OFFSET) as u64;
        (stamped && fits).then_some(ring)
    }

    fn word32(&self, at: usize) -> &AtomicU32 {
        unsafe { AtomicU32::from_ptr(self.base.add(at).cast()) }
    }
    fn word64(&self, at: usize) -> &AtomicU64 {
        unsafe { AtomicU64::from_ptr(self.base.add(at).cast()) }
    }

    fn header(&self, pos: u64, len: usize, kind: u64, arg: u64) {
        let mut h = [0; RECORD];
        h[..4].copy_from_slice(&(len as u32).to_le_bytes());
        h[4..6].copy_from_slice(&(kind as u16).to_le_bytes());
        h[6..].copy_from_slice(&(arg as u16).to_le_bytes());
        self.store(pos, &h);
    }

    fn store(&self, pos: u64, bytes: &[u8]) {
        // `pos` is below the capacity and records do not straddle the end.
        unsafe {
            let at = self.base.add(PAD_DATA_OFFSET + pos as usize);
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), at, bytes.len());
        }
    }

    /// Appends one record. `payload` is at most [`PAYLOAD`] bytes.
    pub fn put(&self, kind: u64, arg: u64, payload: &[u8]) -> Put {
        if self.closed() {
            return Put::Closed;
        }
        assert!(payload.len() <= PAYLOAD);
        let len = RECORD + payload.len();
        let step = len.next_multiple_of(8) as u64;
        let mut head = self.word64(HEAD).load(Ordering::Relaxed);
        let tail = self.word64(TAIL).load(Ordering::Acquire);
        let mut pos = head % self.capacity;
        let skip = if pos + step > self.capacity { self.capacity - pos } else { 0 };
        let used = head.wrapping_sub(tail);
        if used > self.capacity || self.capacity - used < skip + step {
            return Put::Full { tail };
        }
        if skip != 0 {
            self.header(pos, RECORD, PAD_KIND_SKIP, 0);
            head += skip;
            pos = 0;
        }
        self.header(pos, len, kind, arg);
        self.store(pos + RECORD as u64, payload);
        self.store(pos + len as u64, &[0; 7][..step as usize - len]);
        self.word64(HEAD).store(head + step, Ordering::Release);
        Put::Done { kick: self.claim_kick() }
    }

    /// Whether this side has to wake the console now.
    pub fn claim_kick(&self) -> bool {
        self.word32(KICK).swap(1, Ordering::AcqRel) == 0
    }

    /// Asks for a word when room appears; returns the tail seen after.
    pub fn want_room(&self) -> u64 {
        self.word32(ROOM).store(1, Ordering::SeqCst);
        self.word64(TAIL).load(Ordering::SeqCst)
    }

    pub fn tail(&self) -> u64 {
        self.word64(TAIL).load(Ordering::Acquire)
    }

    pub fn closed(&self) -> bool {
        self.word32(CLOSED).load(Ordering::Acquire) != 0
    }

    /// How many times Ctrl+C was pressed in front of a child's pad.
    pub fn cancels(&self) -> u32 {
        self.word32(CANCEL).load(Ordering::Acquire)
    }

    /// Leaves a child's name for the console.
    pub fn name(&self, name: &str) {
        let name = &name.as_bytes()[..cut(name, PAD_NAME_MAX)];
        let area = unsafe { self.base.add(PAD_NAME_OFFSET) };
        for (i, byte) in name.iter().chain(&[0]).enumerate() {
            unsafe { area.add(i).write_volatile(*byte) };
        }
        fence(Ordering::Release);
    }

    /// The answer, wiped from the shared page.
    pub fn take_answer(&self) -> Option<Taken> {
        let word = self.word32(ANSWER).load(Ordering::Acquire);
        if word == 0 {
            return None;
        }
        let len = word as usize - 1;
        let mut line = [0u8; PAD_ANSWER_MAX];
        let area = unsafe { self.base.add(PAD_ANSWER_OFFSET) };
        for (i, byte) in line.iter_mut().enumerate().take(len.min(PAD_ANSWER_MAX)) {
            *byte = unsafe { area.add(i).read_volatile() };
        }
        for i in 0..PAD_ANSWER_MAX {
            unsafe { area.add(i).write_volatile(0) };
        }
        fence(Ordering::Release);
        self.word32(ANSWER).store(0, Ordering::Release);
        let given = word as u64 != PAD_ANSWER_NONE && len <= PAD_ANSWER_MAX;
        let taken = match given {
            true => Taken::Line(String::from_utf8_lossy(&line[..len]).into_owned()),
            false => Taken::None,
        };
        line.fill(0);
        core::hint::black_box(&line);
        Some(taken)
    }
}

/// The longest start of `s` that is at most `max` bytes of whole characters.
pub fn cut(s: &str, max: usize) -> usize {
    if s.len() <= max { s.len() } else { s.floor_char_boundary(max) }
}

/// The payloads of one line of text: control characters read as spaces,
/// a long line travels in several records.
pub fn lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.split('\n') {
        let clean: String = line.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        let mut rest = clean.as_str();
        loop {
            let (now, later) = rest.split_at(cut(rest, PAYLOAD));
            out.push(now.to_owned());
            rest = later;
            if rest.is_empty() {
                break;
            }
        }
    }
    out
}

/// A table row's payload: every cell closed by a NUL, cut to fit after
/// `prefix` bytes.
pub fn row(cells: &[&str], prefix: &[u8]) -> Vec<u8> {
    let room = PAYLOAD - prefix.len();
    let whole: usize = cells.iter().map(|c| c.len() + 1).sum();
    let limit = if whole <= room { usize::MAX } else { room / cells.len() - 1 };
    let mut out = prefix.to_vec();
    for cell in cells {
        out.extend(cell[..cut(cell, limit)].bytes().map(|b| if b < 0x20 || b == 0x7f { b' ' } else { b }));
        out.push(0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A console's side, in the words of native/libpad/src/wire.c.
    struct Console {
        frame: Vec<u64>,
        ring: Ring,
    }

    impl Console {
        fn new(capacity: u32) -> Self {
            let mut frame = vec![0u64; FRAME / 8];
            frame[0] = PAD_RING_MAGIC;
            frame[1] = PAD_VERSION | (capacity as u64) << 32;
            let ring = unsafe { Ring::new(frame.as_mut_ptr().cast(), capacity as u64) }.unwrap();
            Self { frame, ring }
        }
        fn take(&mut self) -> Option<(u16, u16, Vec<u8>)> {
            let base = self.frame.as_mut_ptr().cast::<u8>();
            self.ring.word32(KICK).store(0, Ordering::SeqCst);
            loop {
                let tail = self.ring.tail();
                if self.ring.word64(HEAD).load(Ordering::Acquire) == tail {
                    return None;
                }
                let pos = (tail % self.ring.capacity) as usize;
                let at = |n: usize| unsafe { base.add(PAD_DATA_OFFSET + pos + n).read() };
                let len = u32::from_le_bytes([at(0), at(1), at(2), at(3)]) as usize;
                let (kind, arg) = (u16::from_le_bytes([at(4), at(5)]), u16::from_le_bytes([at(6), at(7)]));
                let skip = kind as u64 == PAD_KIND_SKIP;
                let step = if skip { self.ring.capacity as usize - pos } else { len.next_multiple_of(8) };
                let payload = (RECORD..len).map(at).collect();
                self.ring.word64(TAIL).store(tail + step as u64, Ordering::Release);
                if !skip {
                    return Some((kind, arg, payload));
                }
            }
        }
    }

    #[test]
    fn records_survive_many_laps() {
        let mut c = Console::new(PAD_RECORD_MAX as u32);
        for i in 0..5000usize {
            let text = "x".repeat(i * 37 % 1500);
            loop {
                match c.ring.put(PAD_KIND_TEXT, 2, text.as_bytes()) {
                    Put::Done { .. } => break,
                    _ => panic!("no room for {} bytes in an empty ring", text.len()),
                }
            }
            assert_eq!(c.take(), Some((PAD_KIND_TEXT as u16, 2, text.into_bytes())));
        }
        assert_eq!(c.take(), None);
    }

    #[test]
    fn a_full_ring_refuses_and_a_drain_makes_room() {
        let mut c = Console::new(PAD_RECORD_MAX as u32);
        let line = [b'a'; 1000];
        let mut n = 0;
        let stalled = loop {
            match c.ring.put(PAD_KIND_TEXT, 0, &line) {
                Put::Done { kick } => assert_eq!(kick, n == 0),
                Put::Full { tail } => break tail,
                Put::Closed => panic!(),
            }
            n += 1;
        };
        assert_eq!((n, stalled), (4, 0));
        assert!(c.take().is_some());
        assert_ne!(c.ring.want_room(), stalled);
        c.ring.word32(CLOSED).store(1, Ordering::Release);
        assert!(matches!(c.ring.put(PAD_KIND_TEXT, 0, b""), Put::Closed));
    }

    #[test]
    fn answers_are_taken_once_and_wiped() {
        let c = Console::new(PAD_RECORD_MAX as u32);
        assert_eq!(c.ring.take_answer(), None);
        let text = "ключ";
        let area = unsafe { c.ring.base.add(PAD_ANSWER_OFFSET) };
        unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), area, text.len()) };
        c.ring.word32(ANSWER).store(text.len() as u32 + 1, Ordering::Release);
        assert_eq!(c.ring.take_answer(), Some(Taken::Line(text.into())));
        assert_eq!(c.ring.take_answer(), None);
        assert!((0..PAD_ANSWER_MAX).all(|i| unsafe { area.add(i).read() } == 0));
        for word in [PAD_ANSWER_NONE as u32, PAD_ANSWER_MAX as u32 + 2] {
            c.ring.word32(ANSWER).store(word, Ordering::Release);
            assert_eq!(c.ring.take_answer(), Some(Taken::None));
        }
    }

    #[test]
    fn a_childs_name_ends_in_its_place() {
        let c = Console::new(PAD_RECORD_MAX as u32);
        c.ring.name(&"ї".repeat(PAD_NAME_MAX));
        let area = |i| unsafe { c.ring.base.add(PAD_NAME_OFFSET + i).read() };
        assert_eq!((area(PAD_NAME_MAX - 2), area(PAD_NAME_MAX - 1), area(PAD_NAME_MAX)), ("ї".as_bytes()[1], 0, 0));
        c.ring.name("dyn");
        assert_eq!([area(0), area(1), area(2), area(3)], *b"dyn\0");
    }

    #[test]
    fn long_lines_are_cut_on_characters() {
        let text = format!("a\u{7}b\n{}", "ї".repeat(PAYLOAD));
        let got = lines(&text);
        assert_eq!(got[0], "a b");
        assert_eq!(got[1..].concat(), "ї".repeat(PAYLOAD));
        assert!(got.iter().all(|l| l.len() <= PAYLOAD));
        assert_eq!(lines(""), [""]);
    }

    #[test]
    fn a_wide_row_fits_one_record() {
        let wide = "щ".repeat(PAYLOAD);
        let packed = row(&["a\nb", &wide, "c"], &[0, 1, 0]);
        assert!(packed.len() <= PAYLOAD);
        assert_eq!(packed[..7], *b"\0\x01\0a b\0");
        assert_eq!(packed.iter().skip(3).filter(|b| **b == 0).count(), 3);
        assert!(core::str::from_utf8(&packed).is_ok());
    }
}
