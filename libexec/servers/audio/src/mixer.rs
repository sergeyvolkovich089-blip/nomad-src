//! Many streams into one.
//!
//! A step in the signal is heard as a click, so a gain never jumps: it
//! moves in a straight line over [`FADE`] frames, and a pause is a gain
//! that goes to zero. The sum is wide and is cut to 16 bits once, at the
//! end.

use alloc::vec::Vec;
use audioabi::AUDIO_GAIN_ONE;

/// A frame: left and right.
pub type Frame = [i16; 2];
pub const FRAME_BYTES: usize = audioabi::AUDIO_FRAME_BYTES as usize;

/// The frames a gain needs from nothing to one: a hundredth of a second.
pub const FADE: u32 = 480;
const STEP: u32 = (AUDIO_GAIN_ONE as u32).div_ceil(FADE);

/// The program broke its ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Corrupt;

/// Where a stream's sound comes from: the ring a program writes.
pub trait Source {
    /// Copies up to `out.len()` waiting bytes and returns how many.
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Corrupt>;
    /// How many bytes wait. A broken ring says it has plenty: the read
    /// finds out.
    fn waiting(&self) -> usize;
    /// No more bytes will come.
    fn is_closed(&self) -> bool;
    /// Whether the program waits for room. Asking clears it.
    fn wants_space(&mut self) -> bool;
}

/// What became of a stream in one round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It took nothing: it is paused.
    Idle,
    /// It took sound.
    Played,
    /// It plays, and has less than a round of sound.
    Dry,
    /// Its closed ring is empty.
    Ended,
    /// It must be dropped.
    Corrupt,
}

pub struct Stream<S> {
    pub source: S,
    /// What the program asked for.
    volume: u32,
    playing: bool,
    /// Where the gain is on its way.
    gain: u32,
    /// Bytes of a frame whose rest had not arrived.
    rest: Vec<u8>,
    frames: u64,
    gaps: u64,
    /// It ran out of sound, and waits for a whole round of it.
    dry: bool,
}

impl<S: Source> Stream<S> {
    pub fn new(source: S) -> Self {
        Stream {
            source,
            volume: AUDIO_GAIN_ONE as u32,
            playing: false,
            gain: 0,
            rest: Vec::new(),
            frames: 0,
            gaps: 0,
            dry: true,
        }
    }

    pub fn play(&mut self) {
        self.playing = true;
    }

    pub fn pause(&mut self) {
        self.playing = false;
    }

    /// `false`: louder than there is.
    pub fn set_volume(&mut self, volume: u64) -> bool {
        let fits = volume <= AUDIO_GAIN_ONE;
        if fits {
            self.volume = volume as u32;
        }
        fits
    }

    /// Whether the next round may take sound from it.
    pub fn is_active(&self) -> bool {
        self.playing || self.gain > 0
    }

    /// Whether the next round of `frames` leaves no hole in it.
    pub fn is_ready(&self, frames: usize) -> bool {
        !self.playing || self.dry || self.source.is_closed() || self.has(frames)
    }

    fn has(&self, frames: usize) -> bool {
        self.rest.len() + self.source.waiting() >= frames * FRAME_BYTES
    }

    /// `(frames taken, gaps)`.
    pub fn position(&self) -> (u64, u64) {
        (self.frames, self.gaps)
    }

    /// Adds this stream to `sum`. `bytes` is room for as many frames.
    fn add(&mut self, sum: &mut [[i32; 2]], bytes: &mut [u8]) -> Outcome {
        if !self.is_active() {
            return Outcome::Idle;
        }
        if self.dry && self.playing && !self.source.is_closed() && !self.has(sum.len()) {
            return Outcome::Dry;
        }
        let kept = self.rest.len();
        bytes[..kept].copy_from_slice(&self.rest);
        // Whether it was closed must be known before the read: what is
        // written between the two is then still found.
        let closed = self.source.is_closed();
        let Ok(read) = self.source.read(&mut bytes[kept..]) else { return Outcome::Corrupt };
        let (whole, rest) = bytes[..kept + read].split_at((kept + read) / FRAME_BYTES * FRAME_BYTES);
        self.rest.clear();
        self.rest.extend_from_slice(rest);

        let count = whole.len() / FRAME_BYTES;
        let target = if self.playing { self.volume } else { 0 };
        for (frame, out) in whole.chunks_exact(FRAME_BYTES).zip(sum.iter_mut()) {
            self.gain = approach(self.gain, target);
            for side in 0..2 {
                let sample = i16::from_le_bytes([frame[side * 2], frame[side * 2 + 1]]);
                out[side] += (sample as i64 * self.gain as i64 / AUDIO_GAIN_ONE as i64) as i32;
            }
        }
        self.frames += count as u64;
        if count == sum.len() {
            self.dry = false;
            return Outcome::Played;
        }
        // The ring ran out. What comes next starts from silence.
        self.gain = 0;
        if closed {
            self.playing = false;
            return Outcome::Ended;
        }
        self.gaps += self.playing as u64;
        self.dry = true;
        if count > 0 { Outcome::Played } else { Outcome::Dry }
    }
}

fn approach(gain: u32, target: u32) -> u32 {
    if gain < target { (gain + STEP).min(target) } else { gain.saturating_sub(STEP).max(target) }
}

/// The room one round needs, kept between the rounds.
#[derive(Default)]
pub struct Mixer {
    sum: Vec<[i32; 2]>,
    bytes: Vec<u8>,
}

impl Mixer {
    /// Mixes the next `out.len()` frames of every stream into `out` and
    /// tells `report` what became of each. `true`: there was any sound.
    pub fn mix<'a, S: Source + 'a, K>(
        &mut self,
        streams: impl Iterator<Item = (K, &'a mut Stream<S>)>,
        out: &mut [Frame],
        mut report: impl FnMut(K, Outcome),
    ) -> bool {
        self.sum.clear();
        self.sum.resize(out.len(), [0; 2]);
        self.bytes.resize(out.len() * FRAME_BYTES, 0);
        let mut heard = false;
        for (key, stream) in streams {
            let outcome = stream.add(&mut self.sum, &mut self.bytes);
            heard |= matches!(outcome, Outcome::Played | Outcome::Ended);
            report(key, outcome);
        }
        for (frame, sum) in out.iter_mut().zip(&self.sum) {
            *frame = sum.map(|s| s.clamp(i16::MIN as i32, i16::MAX as i32) as i16);
        }
        heard
    }
}
