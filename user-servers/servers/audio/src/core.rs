//! The programs' streams, and the card's buffer kept filled.
//!
//! The card takes a period every hundredth of a second and says so. Each
//! time the server mixes until [`AHEAD`] periods are waiting. A stream
//! that is late may use up that lead: only when less than [`LEAST`]
//! periods are left is the round mixed without it.

use crate::mixer::{Frame, Mixer, Outcome, Source, Stream, FRAME_BYTES};
use alloc::vec::Vec;
use audioabi::*;

/// The frames of a period: a hundredth of a second.
pub const PERIOD: usize = 480;
pub const PERIOD_BYTES: usize = PERIOD * FRAME_BYTES;
/// The periods in the card's buffer (30 KiB, one order-3 frame).
pub const PERIODS: usize = 16;
/// The periods mixed in advance: a late server is not heard for so long.
pub const AHEAD: u64 = 4;
const LEAST: u64 = 2;
/// The streams of all programs together.
const VOICES_MAX: usize = 64;

/// The card does not answer any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lost;

/// A sound card with its buffer. Positions are frames since it was
/// opened.
pub trait Card {
    /// JACK_* of its outputs.
    fn jacks(&self) -> u64;
    /// Puts one period into the buffer.
    fn write(&mut self, position: u64, period: &[Frame]);
    /// The sound is there up to `position`. Returns how far it has been
    /// played.
    fn fill(&mut self, position: u64) -> Result<u64, Lost>;
}

/// The kernel and srv-dev.
pub trait World {
    type Ring: Source;
    type Card: Card;
    /// Looks for a card. `None`: there is none now.
    fn open_card(&mut self) -> Option<Self::Card>;
    /// Gives a lost card up.
    fn drop_card(&mut self, card: Self::Card);
    /// A ring, and the reference to its frame for the program.
    fn open_ring(&mut self) -> Option<(Self::Ring, u64)>;
    fn close_ring(&mut self, ring: Self::Ring);
    /// The bytes of a ring's frame.
    fn ring_bytes(&self) -> u64;
    /// Sends a word without waiting.
    fn wake(&mut self, lane: u64, word: u64);
    fn drop_cap(&mut self, cap: u64);
}

struct Voice<R> {
    conn: u64,
    id: u32,
    lane: u64,
    stream: Stream<R>,
}

struct Playing<C> {
    card: C,
    filled: u64,
    played: u64,
}

pub struct Sound<W: World> {
    pub world: W,
    playing: Option<Playing<W::Card>>,
    voices: Vec<Voice<W::Ring>>,
    next_id: u32,
    mixer: Mixer,
    period: Vec<Frame>,
}

impl<W: World> Sound<W> {
    pub fn new(world: W) -> Self {
        Sound {
            world,
            playing: None,
            voices: Vec::new(),
            next_id: 1,
            mixer: Mixer::default(),
            period: alloc::vec![[0; 2]; PERIOD],
        }
    }

    /// One request of the connection `conn`: the words in, the reply's
    /// words and its cap out. Every cap of the request is used or
    /// dropped here.
    pub fn serve(&mut self, conn: u64, data: [u64; 4], mut caps: [u64; 4]) -> ([u64; 4], u64) {
        let [op, tag, a, b] = data;
        let lane = if op == AUDIO_OP_OPEN { ::core::mem::replace(&mut caps[0], VOID_CAP) } else { VOID_CAP };
        for stray in caps.into_iter().filter(|&c| c != VOID_CAP) {
            self.world.drop_cap(stray);
        }
        let result = match op {
            AUDIO_OP_INFO => Ok((self.jacks(), AHEAD * PERIOD as u64, VOID_CAP)),
            AUDIO_OP_OPEN => self.open(conn, lane),
            AUDIO_OP_START => self.voice(conn, a).map(|v| v.stream.play()).map(done),
            AUDIO_OP_PAUSE => self.voice(conn, a).map(|v| v.stream.pause()).map(done),
            AUDIO_OP_GAIN => self.voice(conn, a).and_then(|v| match v.stream.set_volume(b) {
                true => Ok(done(())),
                false => Err(AUDIO_E_BAD_ARG),
            }),
            AUDIO_OP_POSITION => self.voice(conn, a).map(|v| {
                let (frames, gaps) = v.stream.position();
                (frames, gaps, VOID_CAP)
            }),
            AUDIO_OP_CLOSE => self.voice(conn, a).map(|v| v.id).map(|id| done(self.close(|v| v.id == id))),
            _ => Err(AUDIO_E_BAD_OPCODE),
        };
        if op == AUDIO_OP_START {
            self.pump();
        }
        match result {
            Ok((r0, r1, cap)) => ([tag, AUDIO_OK, r0, r1], cap),
            Err(status) => ([tag, status, 0, 0], VOID_CAP),
        }
    }

    fn jacks(&mut self) -> u64 {
        self.find_card();
        self.playing.as_ref().map_or(0, |p| p.card.jacks())
    }

    fn find_card(&mut self) -> bool {
        if self.playing.is_none() {
            self.playing = self.world.open_card().map(|card| Playing { card, filled: 0, played: 0 });
        }
        self.playing.is_some()
    }

    fn voice(&mut self, conn: u64, id: u64) -> Result<&mut Voice<W::Ring>, u64> {
        self.voices.iter_mut().find(|v| v.conn == conn && v.id as u64 == id).ok_or(AUDIO_E_NO_STREAM)
    }

    fn open(&mut self, conn: u64, lane: u64) -> Result<(u64, u64, u64), u64> {
        if lane == VOID_CAP {
            return Err(AUDIO_E_BAD_ARG);
        }
        let mine = self.voices.iter().filter(|v| v.conn == conn).count() as u64;
        let refused = if mine >= AUDIO_STREAMS_MAX || self.voices.len() >= VOICES_MAX {
            AUDIO_E_RESOURCES
        } else if !self.find_card() {
            AUDIO_E_NO_CARD
        } else if let Some((ring, cap)) = self.world.open_ring() {
            let id = self.next_id;
            self.next_id = self.next_id.checked_add(1).unwrap_or(1);
            self.voices.push(Voice { conn, id, lane, stream: Stream::new(ring) });
            return Ok((id as u64, self.world.ring_bytes(), cap));
        } else {
            AUDIO_E_RESOURCES
        };
        self.world.drop_cap(lane);
        Err(refused)
    }

    /// Ends the streams `which` names.
    fn close(&mut self, which: impl Fn(&Voice<W::Ring>) -> bool) {
        for voice in self.voices.extract_if(.., |v| which(v)) {
            self.world.close_ring(voice.stream.source);
            self.world.drop_cap(voice.lane);
        }
    }

    /// A program's connection is gone.
    pub fn leave(&mut self, conn: u64) {
        self.close(|v| v.conn == conn);
    }

    /// The card has played a period, or somebody has pressed play:
    /// mixes what fits.
    pub fn pump(&mut self) {
        let Some(playing) = &mut self.playing else { return };
        let Ok(played) = playing.card.fill(playing.filled) else { return self.lose() };
        playing.played = played;
        loop {
            let Some(playing) = &mut self.playing else { return };
            // Behind the card only after it ran dry, which stops it.
            let waiting = playing.filled.saturating_sub(playing.played) / PERIOD as u64;
            let active = self.voices.iter().any(|v| v.stream.is_active());
            let ready = self.voices.iter().all(|v| v.stream.is_ready(PERIOD));
            if !active || waiting >= AHEAD || waiting >= LEAST && !ready {
                return;
            }
            let mut broken = false;
            let voices = self.voices.iter_mut().map(|v| ((v.lane, v.id), &mut v.stream));
            let world = &mut self.world;
            self.mixer.mix(voices, &mut self.period, |(lane, id), outcome| match outcome {
                Outcome::Ended => world.wake(lane, event(id, AUDIO_EVENT_ENDED)),
                Outcome::Corrupt => broken = true,
                Outcome::Idle | Outcome::Played => {}
            });
            playing.card.write(playing.filled, &self.period);
            playing.filled += PERIOD as u64;
            match playing.card.fill(playing.filled) {
                Ok(played) => playing.played = played,
                Err(Lost) => return self.lose(),
            }
            if broken {
                self.drop_broken();
            }
            for voice in &mut self.voices {
                if voice.stream.source.wants_space() {
                    self.world.wake(voice.lane, event(voice.id, AUDIO_EVENT_SPACE));
                }
            }
        }
    }

    fn drop_broken(&mut self) {
        for voice in self.voices.extract_if(.., |v| v.stream.is_broken()) {
            self.world.wake(voice.lane, event(voice.id, AUDIO_EVENT_LOST));
            self.world.close_ring(voice.stream.source);
            self.world.drop_cap(voice.lane);
        }
    }

    /// The card is gone, and every stream with it.
    pub fn lose(&mut self) {
        if let Some(playing) = self.playing.take() {
            self.world.drop_card(playing.card);
        }
        for voice in ::core::mem::take(&mut self.voices) {
            self.world.wake(voice.lane, event(voice.id, AUDIO_EVENT_LOST));
            self.world.close_ring(voice.stream.source);
            self.world.drop_cap(voice.lane);
        }
    }
}

fn done(_: ()) -> (u64, u64, u64) {
    (0, 0, VOID_CAP)
}

fn event(id: u32, event: u64) -> u64 {
    id as u64 | event << 32
}
