use audioabi::*;
use srv_audio::core::{Card, Lost, Sound, World, AHEAD, PERIOD, PERIODS};
use srv_audio::mixer::{Corrupt, Frame, Source};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

/// What the outside sees.
#[derive(Default)]
struct Seen {
    rings: HashMap<u64, Ring>,
    next: u64,
    words: Vec<(u64, u64)>,
    dropped: Vec<u64>,
    /// The card's buffer, and how far it has come.
    buffer: Vec<Frame>,
    filled: u64,
    played: u64,
    /// Everything the card has played.
    heard: Vec<Frame>,
    no_card: bool,
    /// Whose programs were killed.
    dead_lanes: Vec<u64>,
    lost: bool,
    opened: u32,
    /// Calls to the driver.
    calls: u32,
}

#[derive(Default)]
struct Ring {
    bytes: VecDeque<u8>,
    closed: bool,
    wants: bool,
    broken: bool,
}

type Shared = Rc<RefCell<Seen>>;
struct End(Shared, u64);
struct Speaker(Shared);
struct Machine(Shared);

impl Source for End {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Corrupt> {
        let mut seen = self.0.borrow_mut();
        let ring = seen.rings.get_mut(&self.1).unwrap();
        if ring.broken {
            return Err(Corrupt);
        }
        let n = out.len().min(ring.bytes.len());
        out.iter_mut().zip(ring.bytes.drain(..n)).for_each(|(o, b)| *o = b);
        Ok(n)
    }
    fn waiting(&self) -> usize {
        let seen = self.0.borrow();
        let ring = &seen.rings[&self.1];
        if ring.broken { usize::MAX / 2 } else { ring.bytes.len() }
    }
    fn is_closed(&self) -> bool {
        self.0.borrow().rings[&self.1].closed
    }
    fn wants_space(&mut self) -> bool {
        std::mem::take(&mut self.0.borrow_mut().rings.get_mut(&self.1).unwrap().wants)
    }
}

impl Card for Speaker {
    fn jacks(&self) -> u64 {
        1
    }
    fn write(&mut self, position: u64, period: &[Frame]) {
        let mut seen = self.0.borrow_mut();
        assert!(position + PERIOD as u64 <= seen.played + (PERIODS * PERIOD) as u64, "over what is not played yet");
        let at = position as usize % (PERIODS * PERIOD);
        seen.buffer[at..at + PERIOD].copy_from_slice(period);
    }
    fn fill(&mut self, position: u64) -> Result<u64, Lost> {
        let mut seen = self.0.borrow_mut();
        assert!(position >= seen.filled);
        seen.filled = position;
        seen.calls += 1;
        if seen.lost { Err(Lost) } else { Ok(seen.played) }
    }
}

impl World for Machine {
    type Ring = End;
    type Card = Speaker;
    fn open_card(&mut self) -> Option<Speaker> {
        let mut seen = self.0.borrow_mut();
        if seen.no_card {
            return None;
        }
        seen.opened += 1;
        seen.buffer = vec![[0; 2]; PERIODS * PERIOD];
        (seen.filled, seen.played, seen.lost) = (0, 0, false);
        Some(Speaker(self.0.clone()))
    }
    fn drop_card(&mut self, _card: Speaker) {}
    fn open_ring(&mut self, frame: u64) -> Option<End> {
        let mut seen = self.0.borrow_mut();
        if frame != FRAME {
            seen.dropped.push(frame);
            return None;
        }
        seen.next += 1;
        let key = seen.next;
        seen.rings.insert(key, Ring::default());
        Some(End(self.0.clone(), key))
    }
    fn close_ring(&mut self, ring: End) {
        self.0.borrow_mut().rings.remove(&ring.1).unwrap();
    }
    fn wake(&mut self, lane: u64, word: u64) -> bool {
        let mut seen = self.0.borrow_mut();
        seen.words.push((lane, word));
        !seen.dead_lanes.contains(&lane)
    }
    fn drop_cap(&mut self, cap: u64) {
        self.0.borrow_mut().dropped.push(cap);
    }
}

/// A frame a ring fits in.
const FRAME: u64 = 1000;
const NONE: [u64; 4] = [VOID_CAP; 4];

struct Bench {
    seen: Shared,
    sound: Sound<Machine>,
}

impl Bench {
    fn new() -> Self {
        let seen = Shared::default();
        Bench { sound: Sound::new(Machine(seen.clone())), seen }
    }

    fn ask(&mut self, conn: u64, op: u64, a: u64, b: u64) -> [u64; 3] {
        let [tag, status, r0, r1] = self.sound.serve(conn, [op, 9, a, b], NONE);
        assert_eq!(tag, 9);
        [status, r0, r1]
    }

    /// Opens a stream whose events go to `lane`.
    fn open(&mut self, conn: u64, lane: u64) -> Result<u64, u64> {
        let data = self.sound.serve(conn, [AUDIO_OP_OPEN, 0, 0, 0], [lane, FRAME, VOID_CAP, VOID_CAP]);
        if data[1] == AUDIO_OK { Ok(data[2]) } else { Err(data[1]) }
    }

    fn write(&mut self, ring: u64, level: i16, frames: usize) {
        let bytes = level.to_le_bytes().repeat(2 * frames);
        self.seen.borrow_mut().rings.get_mut(&ring).unwrap().bytes.extend(bytes);
    }

    /// The card plays a period and says so, as the driver does. `false`:
    /// it has nothing and stands still.
    fn play(&mut self) -> bool {
        {
            let mut seen = self.seen.borrow_mut();
            if seen.filled < seen.played + PERIOD as u64 {
                return false;
            }
            let at = seen.played as usize % (PERIODS * PERIOD);
            let period = seen.buffer[at..at + PERIOD].to_vec();
            seen.heard.extend(period);
            seen.played += PERIOD as u64;
        }
        self.sound.pump();
        true
    }
}

#[test]
fn a_program_is_heard_to_its_last_frame() {
    let mut b = Bench::new();
    let stream = b.open(1, 70).unwrap();
    b.write(1, 5000, 10 * PERIOD);
    b.seen.borrow_mut().rings.get_mut(&1).unwrap().closed = true;
    assert_eq!(b.ask(1, AUDIO_OP_START, stream, 0)[0], AUDIO_OK);
    assert_eq!(b.seen.borrow().filled, AHEAD * PERIOD as u64, "the lead is there at once");
    for _ in 0..100 {
        if !b.play() {
            break;
        }
    }
    let seen = b.seen.borrow();
    let loud = seen.heard.iter().filter(|f| f[0] == 5000).count();
    assert!(loud > 9 * PERIOD, "{loud} frames at full level");
    let last = seen.heard.iter().rposition(|f| *f != [0; 2]).unwrap();
    let silent = (seen.heard.len() - last) / PERIOD;
    assert!((9..12).contains(&silent), "{silent} silent periods, and the card stands still");
    assert_eq!(seen.words, [(70, stream | AUDIO_EVENT_ENDED << 32)]);
}

#[test]
fn a_late_program_eats_the_lead_before_it_is_heard() {
    let mut b = Bench::new();
    let stream = b.open(1, 70).unwrap();
    b.write(1, 5000, 4 * PERIOD);
    b.ask(1, AUDIO_OP_START, stream, 0);
    assert!(b.play() && b.play());
    assert_eq!(b.ask(1, AUDIO_OP_POSITION, stream, 0), [AUDIO_OK, 4 * PERIOD as u64, 0], "nothing was mixed without it");
    b.write(1, 5000, 4 * PERIOD);
    for _ in 0..4 {
        b.play();
    }
    assert_eq!(b.ask(1, AUDIO_OP_POSITION, stream, 0)[2], 0);
    assert!(b.seen.borrow().heard[PERIOD..].iter().all(|f| *f == [5000; 2]), "no hole");
    // Now it is really gone: the others would go on, and it is counted.
    for _ in 0..8 {
        assert!(b.play(), "the card runs while a stream plays");
    }
    assert_eq!(b.ask(1, AUDIO_OP_POSITION, stream, 0)[2], 1);
}

#[test]
fn room_is_told_to_who_asked() {
    let mut b = Bench::new();
    let stream = b.open(1, 70).unwrap();
    b.write(1, 1, 20 * PERIOD);
    b.seen.borrow_mut().rings.get_mut(&1).unwrap().wants = true;
    b.ask(1, AUDIO_OP_START, stream, 0);
    b.play();
    assert_eq!(b.seen.borrow().words, [(70, stream | AUDIO_EVENT_SPACE << 32)]);
}

#[test]
fn a_stream_answers_to_its_own_connection() {
    let mut b = Bench::new();
    let stream = b.open(1, 70).unwrap();
    b.open(2, 71).unwrap();
    for op in [AUDIO_OP_START, AUDIO_OP_PAUSE, AUDIO_OP_GAIN, AUDIO_OP_POSITION, AUDIO_OP_CLOSE] {
        assert_eq!(b.ask(2, op, stream, 0), [AUDIO_E_NO_STREAM, 0, 0]);
    }
    b.sound.leave(1);
    assert_eq!(b.ask(1, AUDIO_OP_POSITION, stream, 0)[0], AUDIO_E_NO_STREAM);
    assert_eq!((b.seen.borrow().rings.len(), b.seen.borrow().dropped.as_slice()), (1, [70].as_slice()));
}

#[test]
fn a_connection_has_a_bounded_number_of_streams() {
    let mut b = Bench::new();
    for n in 0..AUDIO_STREAMS_MAX {
        b.open(1, 100 + n).unwrap();
    }
    assert_eq!(b.open(1, 70), Err(AUDIO_E_RESOURCES));
    assert_eq!(b.seen.borrow().dropped, [70, FRAME]);
    b.open(2, 71).unwrap();
}

#[test]
fn without_a_card_there_is_no_stream_until_one_comes() {
    let mut b = Bench::new();
    b.seen.borrow_mut().no_card = true;
    assert_eq!(b.ask(1, AUDIO_OP_INFO, 0, 0)[1], 0);
    assert_eq!(b.open(1, 70), Err(AUDIO_E_NO_CARD));
    b.seen.borrow_mut().no_card = false;
    assert_eq!(b.ask(1, AUDIO_OP_INFO, 0, 0)[1], 1);
    b.open(1, 71).unwrap();
    assert_eq!((b.seen.borrow().opened, b.seen.borrow().dropped.as_slice()), (1, [70, FRAME].as_slice()));
}

#[test]
fn a_lost_card_takes_its_streams_and_comes_back() {
    let mut b = Bench::new();
    let stream = b.open(1, 70).unwrap();
    b.write(1, 5000, 20 * PERIOD);
    b.ask(1, AUDIO_OP_START, stream, 0);
    b.seen.borrow_mut().lost = true;
    b.play();
    assert_eq!(b.seen.borrow().words, [(70, stream | AUDIO_EVENT_LOST << 32)]);
    assert!(b.seen.borrow().rings.is_empty());
    let again = b.open(1, 71).unwrap();
    b.write(2, 5000, 4 * PERIOD);
    b.ask(1, AUDIO_OP_START, again, 0);
    assert_eq!((b.seen.borrow().opened, b.seen.borrow().filled), (2, AHEAD * PERIOD as u64));
}

#[test]
fn a_broken_ring_costs_its_program_the_stream() {
    let mut b = Bench::new();
    let (bad, good) = (b.open(1, 70).unwrap(), b.open(2, 71).unwrap());
    b.seen.borrow_mut().rings.get_mut(&1).unwrap().broken = true;
    b.write(2, 5000, 8 * PERIOD);
    b.ask(2, AUDIO_OP_START, good, 0);
    b.ask(1, AUDIO_OP_START, bad, 0);
    b.play();
    assert_eq!(b.seen.borrow().words, [(70, bad | AUDIO_EVENT_LOST << 32)]);
    b.play();
    assert_eq!(b.seen.borrow().heard[PERIOD + 9], [5000; 2]);
}

#[test]
fn stray_caps_are_dropped() {
    let mut b = Bench::new();
    b.sound.serve(1, [AUDIO_OP_INFO, 0, 0, 0], [5, 6, VOID_CAP, VOID_CAP]);
    b.sound.serve(1, [AUDIO_OP_OPEN, 0, 0, 0], NONE);
    b.sound.serve(1, [99, 0, 0, 0], [7, VOID_CAP, VOID_CAP, VOID_CAP]);
    // No ring; not a frame for one; more than was asked for.
    b.sound.serve(1, [AUDIO_OP_OPEN, 0, 0, 0], [8, VOID_CAP, VOID_CAP, VOID_CAP]);
    b.sound.serve(1, [AUDIO_OP_OPEN, 0, 0, 0], [9, 10, VOID_CAP, VOID_CAP]);
    b.sound.serve(1, [AUDIO_OP_OPEN, 0, 0, 0], [11, FRAME, 12, VOID_CAP]);
    assert_eq!(b.seen.borrow().dropped, [5, 6, 7, 8, 10, 9, 12]);
}

#[test]
fn a_silent_program_does_not_thin_the_lead_of_the_others() {
    let mut b = Bench::new();
    let (silent, good) = (b.open(1, 70).unwrap(), b.open(2, 71).unwrap());
    b.ask(1, AUDIO_OP_START, silent, 0);
    b.write(2, 5000, 40 * PERIOD);
    b.ask(2, AUDIO_OP_START, good, 0);
    for _ in 0..10 {
        b.play();
        let seen = b.seen.borrow();
        assert_eq!(seen.filled - seen.played, AHEAD * PERIOD as u64);
    }
    // Half a period more is not worth a start yet.
    b.write(1, 5000, PERIOD / 2);
    b.play();
    assert_eq!(b.ask(1, AUDIO_OP_POSITION, silent, 0), [AUDIO_OK, 0, 0]);
}

#[test]
fn a_killed_program_is_forgotten_and_a_late_one_reminded() {
    let mut b = Bench::new();
    let streams = [b.open(1, 70).unwrap(), b.open(2, 71).unwrap()];
    b.ask(1, AUDIO_OP_START, streams[0], 0);
    b.ask(2, AUDIO_OP_START, streams[1], 0);
    b.seen.borrow_mut().dead_lanes.push(70);
    for _ in 0..110 {
        assert!(b.play());
    }
    let seen = b.seen.borrow();
    assert_eq!(seen.words, [70, 71].map(|lane| (lane, streams[lane as usize - 70] | AUDIO_EVENT_SPACE << 32)));
    assert_eq!((seen.rings.len(), seen.dropped.as_slice()), (1, [70].as_slice()));
}

#[test]
fn a_full_server_looks_for_the_killed_first() {
    let mut b = Bench::new();
    for conn in 0..8 {
        for _ in 0..AUDIO_STREAMS_MAX {
            b.open(conn, 100 + conn).unwrap();
        }
    }
    assert_eq!(b.open(9, 70), Err(AUDIO_E_RESOURCES));
    b.seen.borrow_mut().dead_lanes.push(103);
    b.open(9, 71).unwrap();
    assert_eq!(b.seen.borrow().rings.len(), 57);
}

#[test]
fn a_card_stopped_too_late_plays_silence_and_loses_nothing_of_the_next_sound() {
    let mut b = Bench::new();
    let stream = b.open(1, 70).unwrap();
    b.write(1, 5000, 30 * PERIOD);
    b.seen.borrow_mut().rings.get_mut(&1).unwrap().closed = true;
    b.ask(1, AUDIO_OP_START, stream, 0);
    while b.play() {}
    b.ask(1, AUDIO_OP_CLOSE, stream, 0);
    // Nobody stops it for nine periods and a half.
    {
        let mut seen = b.seen.borrow_mut();
        let from = seen.played as usize;
        for at in from..from + 9 * PERIOD + PERIOD / 2 {
            let frame = seen.buffer[at % (PERIODS * PERIOD)];
            assert_eq!(frame, [0; 2], "old sound, {} frames on", at - from);
        }
        seen.played += (9 * PERIOD + PERIOD / 2) as u64;
        seen.heard.clear();
    }
    let next = b.open(1, 71).unwrap();
    b.write(2, 4000, 6 * PERIOD);
    b.seen.borrow_mut().rings.get_mut(&2).unwrap().closed = true;
    b.ask(1, AUDIO_OP_START, next, 0);
    // The driver goes on with a whole period.
    let whole = b.seen.borrow().played.next_multiple_of(PERIOD as u64);
    b.seen.borrow_mut().played = whole;
    while b.play() {}
    let seen = b.seen.borrow();
    let loud = seen.heard.iter().filter(|f| f[0] == 4000).count();
    assert!(loud >= 5 * PERIOD, "all but the way up: {loud}");
}

#[test]
fn a_late_server_catches_up_in_two_calls_to_the_driver() {
    let mut b = Bench::new();
    let stream = b.open(1, 70).unwrap();
    b.write(1, 5000, 30 * PERIOD);
    b.ask(1, AUDIO_OP_START, stream, 0);
    assert!(b.play());
    // Three periods go by before the server gets a CPU.
    {
        let mut seen = b.seen.borrow_mut();
        seen.played += 3 * PERIOD as u64;
        seen.calls = 0;
    }
    b.sound.pump();
    let seen = b.seen.borrow();
    assert_eq!(seen.filled - seen.played, AHEAD * PERIOD as u64);
    assert_eq!(seen.calls, 2, "one for the position, one for the sound");
}
