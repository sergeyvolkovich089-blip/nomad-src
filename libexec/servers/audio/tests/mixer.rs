use audioabi::AUDIO_GAIN_ONE;
use srv_audio::mixer::{Corrupt, Frame, Mixer, Outcome, Source, Stream, FADE};
use std::collections::VecDeque;

#[derive(Default)]
struct Pipe {
    bytes: VecDeque<u8>,
    closed: bool,
    broken: bool,
}

impl Source for Pipe {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, Corrupt> {
        if self.broken {
            return Err(Corrupt);
        }
        let n = out.len().min(self.bytes.len());
        out.iter_mut().zip(self.bytes.drain(..n)).for_each(|(o, b)| *o = b);
        Ok(n)
    }
    fn waiting(&self) -> usize {
        self.bytes.len()
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
    fn wants_space(&mut self) -> bool {
        false
    }
}

/// `frames` frames of the same left and right sample.
fn level(left: i16, right: i16, frames: usize) -> Stream<Pipe> {
    let bytes = [left.to_le_bytes(), right.to_le_bytes()].concat().repeat(frames);
    let mut stream = Stream::new(Pipe { bytes: bytes.into(), ..Pipe::default() });
    stream.play();
    stream
}

const PERIOD: usize = FADE as usize;

fn round(mixer: &mut Mixer, streams: &mut [Stream<Pipe>]) -> (Vec<Frame>, Vec<Outcome>, bool) {
    let (mut out, mut outcomes) = (vec![[0x55; 2]; PERIOD], Vec::new());
    let heard = mixer.mix(streams.iter_mut().enumerate(), &mut out, |_, o| outcomes.push(o));
    (out, outcomes, heard)
}

/// The largest step between two frames of one side.
fn step(frames: &[Frame]) -> i32 {
    frames.windows(2).map(|w| (w[0][0] as i32 - w[1][0] as i32).abs()).max().unwrap()
}

#[test]
fn silence_is_zero() {
    let (out, outcomes, heard) = round(&mut Mixer::default(), &mut [Stream::new(Pipe::default())]);
    assert_eq!((out, outcomes, heard), (vec![[0; 2]; PERIOD], vec![Outcome::Idle], false));
}

#[test]
fn a_stream_fades_in_and_then_passes_unchanged() {
    let (mut m, mut s) = (Mixer::default(), [level(20_000, -20_000, 3 * PERIOD)]);
    let (first, outcomes, heard) = round(&mut m, &mut s);
    assert_eq!((outcomes, heard), (vec![Outcome::Played], true));
    assert!(first[0][0].abs() < 100 && step(&first) < 100, "no click");
    assert_eq!(first[PERIOD - 1], [20_000, -20_000]);
    assert_eq!(round(&mut m, &mut s).0, vec![[20_000, -20_000]; PERIOD]);
}

#[test]
fn two_streams_add_up_and_a_sum_too_loud_is_cut() {
    let mut m = Mixer::default();
    let mut s = [level(10_000, 30_000, 2 * PERIOD), level(5_000, 30_000, 2 * PERIOD)];
    round(&mut m, &mut s);
    assert_eq!(round(&mut m, &mut s).0, vec![[15_000, i16::MAX]; PERIOD]);
}

#[test]
fn a_pause_fades_out_and_takes_nothing_more() {
    let (mut m, mut s) = (Mixer::default(), [level(20_000, 20_000, 9 * PERIOD)]);
    round(&mut m, &mut s);
    s[0].pause();
    let (fading, _, _) = round(&mut m, &mut s);
    assert!(step(&fading) < 100);
    assert_eq!(fading[PERIOD - 1], [0; 2]);
    let left = s[0].source.bytes.len();
    assert_eq!(round(&mut m, &mut s).1, [Outcome::Idle]);
    assert_eq!(s[0].source.bytes.len(), left);
    assert_eq!(s[0].position(), (2 * PERIOD as u64, 0));
}

#[test]
fn a_new_volume_is_reached_without_a_step() {
    let (mut m, mut s) = (Mixer::default(), [level(20_000, 20_000, 9 * PERIOD)]);
    round(&mut m, &mut s);
    assert!(s[0].set_volume(AUDIO_GAIN_ONE / 2));
    let (out, _, _) = round(&mut m, &mut s);
    assert!(step(&out) < 100);
    assert_eq!(out[PERIOD - 1], [10_000; 2]);
    assert!(!s[0].set_volume(AUDIO_GAIN_ONE + 1));
}

#[test]
fn a_late_program_is_counted_once_per_gap() {
    let (mut m, mut s) = (Mixer::default(), [level(20_000, 20_000, PERIOD + 7)]);
    round(&mut m, &mut s);
    let (out, outcomes, _) = round(&mut m, &mut s);
    assert_eq!((out[6], out[7], outcomes), ([20_000; 2], [0; 2], vec![Outcome::Played]));
    round(&mut m, &mut s);
    assert_eq!(s[0].position(), (PERIOD as u64 + 7, 1));
    // It fades in again when it goes on.
    s[0].source.bytes.extend(20_000i16.to_le_bytes().repeat(2 * PERIOD));
    assert!(step(&round(&mut m, &mut s).0) < 100);
}

#[test]
fn a_frame_may_arrive_in_pieces() {
    let (mut m, mut s) = (Mixer::default(), [level(1000, 2000, PERIOD)]);
    round(&mut m, &mut s);
    let frames: Vec<u8> = [1000i16.to_le_bytes(), 2000i16.to_le_bytes()].concat().repeat(2 * PERIOD);
    s[0].source.bytes.extend(&frames[..6]);
    round(&mut m, &mut s);
    s[0].source.bytes.extend(&frames[6..]);
    let (out, _, _) = round(&mut m, &mut s);
    assert!(out.iter().all(|f| (f[1] as i32 - 2 * f[0] as i32).abs() <= 1), "the sides stay apart");
}

#[test]
fn a_closed_ring_ends_after_its_last_frame() {
    let (mut m, mut s) = (Mixer::default(), [level(9, 9, PERIOD + 1)]);
    s[0].source.closed = true;
    assert_eq!(round(&mut m, &mut s).1, [Outcome::Played]);
    assert_eq!(round(&mut m, &mut s).1, [Outcome::Ended]);
    assert_eq!(round(&mut m, &mut s).1, [Outcome::Idle]);
}

#[test]
fn one_broken_ring_does_not_silence_the_others() {
    let (mut m, mut s) = (Mixer::default(), [level(5, 5, 2 * PERIOD), level(700, 700, 2 * PERIOD)]);
    s[0].source.broken = true;
    assert_eq!(round(&mut m, &mut s).1, [Outcome::Corrupt, Outcome::Played]);
    assert_eq!(round(&mut m, &mut s).0[9], [700; 2]);
}
