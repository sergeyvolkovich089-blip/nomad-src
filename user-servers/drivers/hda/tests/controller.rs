//! The controller against a small model of one.

mod common;

use common::{Model, BASE, INPUTS, OUT};
use drv_hda::codec::{Link, Silent};
use drv_hda::controller::{Bus, Controller, FORMAT, TAG};

const PERIOD: u32 = 1920;

#[test]
fn it_starts_and_finds_its_codec() {
    let c = Controller::start(Model::new()).unwrap();
    assert_eq!(c.codecs, 1);
    assert_eq!(c.bus.r32(0x08) & 1, 1, "out of reset");
    assert_eq!(c.bus.r32(0x20), 1 << 31 | 1 << INPUTS, "only the first output interrupts");
    assert_eq!((c.bus.r32(0x40), c.bus.r32(0x50)), (BASE as u32, BASE as u32 + 2048));
}

#[test]
fn verbs_come_back_in_order_past_the_ring_s_end() {
    let mut c = Controller::start(Model::new()).unwrap();
    c.bus.chatter = true;
    for i in 0..600 {
        assert_eq!(c.verb(0, 2, 0xF_0000 | i), Ok(i), "verb {i}");
    }
    c.bus.mute = true;
    assert_eq!(c.verb(0, 2, 1), Err(Silent));
}

#[test]
fn a_card_that_is_gone_does_not_start() {
    let mut gone = Model::new();
    gone.regs.fill(0xFF);
    assert_eq!(Controller::start(gone).err(), Some(Silent));
}

#[test]
fn the_first_output_stream_gets_the_buffer() {
    let mut c = Controller::start(Model::new()).unwrap();
    let mut p = c.play(0x10_0000, PERIOD, 4).unwrap();
    assert_eq!(c.bus.r8(OUT) & 2, 0, "nothing to play yet");
    assert!(p.fill(&mut c, PERIOD as u64));
    let entries: Vec<u32> = c.bus.memory[1024..1024 + 16].to_vec();
    for (n, e) in entries.chunks(4).enumerate() {
        assert_eq!(e, [0x10_0000 + n as u32 * PERIOD, 0, PERIOD, 1]);
    }
    assert_eq!((c.bus.r32(OUT + 8), c.bus.r16(OUT + 0xC), c.bus.r16(OUT + 0x12)), (4 * PERIOD, 3, FORMAT));
    assert_eq!(c.bus.r8(OUT + 2) >> 4, TAG);
    assert_eq!(c.bus.r8(OUT) & 2, 2);
}

#[test]
fn a_buffer_the_device_cannot_play_is_refused() {
    let mut c = Controller::start(Model::new()).unwrap();
    for (at, period, periods) in [(0x40, PERIOD, 4), (0x1000, 1000, 4), (0x1000, 0, 4), (0x1000, PERIOD, 1), (0x1000, PERIOD, 257)] {
        assert!(c.play(at, period, periods).is_err(), "{at:#x} {period} {periods}");
    }
    let mut narrow = Model::new();
    narrow.regs[0] &= !1;
    let mut c = Controller::start(narrow).unwrap();
    assert!(c.play(0xFFFF_F000, PERIOD, 4).is_err(), "past 4 GiB");
}

#[test]
fn the_stream_plays_what_is_there_and_stops() {
    let mut c = Controller::start(Model::new()).unwrap();
    let mut p = c.play(0x10_0000, PERIOD, 4).unwrap();
    assert!(p.fill(&mut c, PERIOD as u64 / 2));
    assert!(!p.is_running(), "less than a period");
    assert!(p.fill(&mut c, 3 * PERIOD as u64));
    assert!(p.is_running());

    c.bus.advance(PERIOD);
    assert!(p.interrupt(&mut c));
    c.bus.advance(PERIOD);
    assert!(p.interrupt(&mut c));
    assert_eq!((p.played(), p.is_running()), (2 * PERIOD as u64, true), "one full period is left");
    // Nobody fills any more.
    c.bus.advance(PERIOD);
    assert!(p.interrupt(&mut c));
    assert!(!p.is_running());
    assert_eq!(c.bus.r8(OUT) & 2, 0);

    // It goes on where it stopped, across the buffer's end.
    assert!(p.fill(&mut c, 6 * PERIOD as u64));
    assert_eq!((c.bus.reads_at(), p.played()), (0x10_0000 + 3 * PERIOD as u64, 3 * PERIOD as u64));
    c.bus.advance(2 * PERIOD);
    assert!(p.interrupt(&mut c));
    assert_eq!((c.bus.reads_at(), p.played()), (0x10_0000 + PERIOD as u64, 5 * PERIOD as u64));
}

#[test]
fn a_stream_that_stopped_within_a_period_goes_on_with_the_next() {
    let mut c = Controller::start(Model::new()).unwrap();
    let mut p = c.play(0x10_0000, PERIOD, 8).unwrap();
    for round in 0..20 {
        let from = p.played().div_ceil(PERIOD as u64);
        assert!(p.fill(&mut c, (from + 3) * PERIOD as u64), "round {round}");
        assert_eq!(p.played(), from * PERIOD as u64);
        assert_eq!(c.bus.reads_at(), 0x10_0000 + from % 8 * PERIOD as u64, "round {round}");
        // The interrupts come a little late.
        c.bus.advance(PERIOD + 40);
        assert!(p.interrupt(&mut c) && p.is_running());
        c.bus.advance(PERIOD + 8);
        assert!(p.interrupt(&mut c) && !p.is_running());
        assert_eq!(p.played(), (from + 2) * PERIOD as u64 + 48);
    }
}

#[test]
fn a_position_that_steps_back_is_no_round() {
    let mut c = Controller::start(Model::new()).unwrap();
    let mut p = c.play(0x10_0000, PERIOD, 8).unwrap();
    assert!(p.fill(&mut c, 6 * PERIOD as u64));
    c.bus.advance(PERIOD);
    p.look(&c);
    c.bus.put(OUT + 4, 4, PERIOD - 32);
    p.look(&c);
    assert_eq!(p.played(), PERIOD as u64);
    c.bus.put(OUT + 4, 4, PERIOD + 32);
    p.look(&c);
    assert_eq!(p.played(), PERIOD as u64 + 32);
}

#[test]
fn a_filler_cannot_go_back_or_overtake_the_buffer() {
    let mut c = Controller::start(Model::new()).unwrap();
    let mut p = c.play(0x10_0000, PERIOD, 4).unwrap();
    assert!(!p.fill(&mut c, 4 * PERIOD as u64 + 1));
    assert!(p.fill(&mut c, 4 * PERIOD as u64));
    assert!(!p.fill(&mut c, 3 * PERIOD as u64));
    assert!(!p.fill(&mut c, u64::MAX));
}

#[test]
fn an_interrupt_of_another_stream_is_not_ours() {
    let mut c = Controller::start(Model::new()).unwrap();
    let mut p = c.play(0x10_0000, PERIOD, 4).unwrap();
    c.bus.put(0x24, 4, 1 << 31 | 1);
    assert!(!p.interrupt(&mut c));
}
