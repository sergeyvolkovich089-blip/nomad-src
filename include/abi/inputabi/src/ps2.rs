//! The PS/2 keyboard's set-2 scancodes and their HID translation (D1).
//!
//! The i8042 with translation **off** (config bit 6 clear — the
//! driver turns it off) hands the driver set-2 makes and breaks: a lone byte, an `E0 xx` pair for the "grey keys", `F0 xx`
//! for the release half, and the one `E1` sequence — Pause. This
//! module is the wire's vocabulary: the plain ([`MAKE`]) and extended
//! ([`MAKE_E0`]) tables, and [`Decoder`], the byte-in step-out state
//! machine the future drv-ps2 rides. The numbers are the standard
//! MF II set (checked 2026-12-08 against the published tables); the
//! **hardware** speaks set 2 — nomad just refuses to inherit evdev
//! on top of it, the translation goes straight to HID usages.
//!
//! What is deliberately **not** here: the vendor soft-key block
//! (`E0 18` WWW favorites, `E0 21`.. media keys, the moon key) — no
//! standard defines it, keyboards disagree, and a real i8042 driver
//! adds its own device's rows once one is observed. The three keys
//! two independent tables agree on (mute, the volume pair) are in.
//!
//! # The odd ones
//!
//! * `E0 12` opens Print Screen (`E0 12 E0 7C`), so it is a prefix to
//!   swallow, not a key — it simply has no row in [`MAKE_E0`], and
//!   the sequence's `E0 7C` answers for the whole key.
//! * Pause has **no break**: the make is `E1 14 77`, the break
//!   `E1 F0 14 F0 77` exists in the tables but real keyboards never
//!   send it. The decoder stays byte-honest — synthesizing the
//!   release is the driver's policy.
//! * `0x00` is not a scancode: it is the keyboard reporting its own
//!   buffer overran ([`Step::Overrun`] — srv-input's
//!   `INPUT_FLAG_SYNC_LOST` word).
//! * The command responses (ACK, BAT) share the wire with the
//!   scancodes; they are the driver's words ([`resp`]), and it reads
//!   them before feeding the stream to the decoder.
//!
//! # Example
//!
//! ```
//! # use inputabi::ps2::{Decoder, Step};
//! let mut kbd = Decoder::new();
//! // 'a' down (0x1C), 'a' up (F0 1C), right arrow down (E0 74).
//! assert!(matches!(kbd.feed(0x1C), Some(Step::Key { down: true, .. })));
//! assert!(matches!(kbd.feed(0xF0), None));
//! assert!(matches!(kbd.feed(0x1C), Some(Step::Key { down: false, .. })));
//! assert!(matches!(kbd.feed(0xE0), None));
//! assert!(matches!(kbd.feed(0x74), Some(Step::Key { down: true, .. })));
//! ```

use crate::usage;

// ---------------------------------------------------------------------------
// The wire's marker bytes
// ---------------------------------------------------------------------------

/// The extended-scancode prefix (`E0 xx`) — the "grey keys".
pub const E0: u8 = 0xE0;
/// The break prefix (`F0 xx`) — the release half of every key.
pub const F0: u8 = 0xF0;
/// The pause prefix (`E1 14 77`) — the only key with its own lead.
pub const E1: u8 = 0xE1;
/// The keyboard's overrun word: its internal buffer filled and the
/// make/break stream is unreliable past this point.
pub const OVERRUN: u8 = 0x00;

/// The command responses the keyboard sends — the driver's words, not
/// scancodes (it consumes them before feeding [`Decoder`]).
pub mod resp {
    /// Command acknowledged (`0xFA`).
    pub const ACK: u8 = 0xFA;
    /// Resend requested (`0xFE`).
    pub const RESEND: u8 = 0xFE;
    /// The echo reply (`0xEE`).
    pub const ECHO: u8 = 0xEE;
    /// Basic assurance test passed (`0xAA`).
    pub const BAT_OK: u8 = 0xAA;
    /// Basic assurance test failed (`0xFC`, `0xFD`).
    pub const BAT_FAIL: u8 = 0xFC;
    /// A key detection or internal error (`0xFF`).
    pub const ERROR: u8 = 0xFF;
}

// ---------------------------------------------------------------------------
// The tables (D1: the right column is HID, never an OS's word)
// ---------------------------------------------------------------------------

/// A `(set-2 code, HID usage)` row.
type Row = (u8, u32);

/// The plain makes, sorted by code. Set 2, the standard MF II set: the
/// typewriter block, the function row, the numeric pad.
static MAKE: &[Row] = &[
    (0x01, usage::key::F9),
    (0x03, usage::key::F5),
    (0x04, usage::key::F3),
    (0x05, usage::key::F1),
    (0x06, usage::key::F2),
    (0x07, usage::key::F12),
    (0x09, usage::key::F10),
    (0x0A, usage::key::F8),
    (0x0B, usage::key::F6),
    (0x0C, usage::key::F4),
    (0x0D, usage::key::TAB),
    (0x0E, usage::key::GRAVE),
    (0x11, usage::key::LEFT_ALT),
    (0x12, usage::key::LEFT_SHIFT),
    (0x14, usage::key::LEFT_CTRL),
    (0x15, usage::key::Q),
    (0x16, usage::key::N1),
    (0x1A, usage::key::Z),
    (0x1B, usage::key::S),
    (0x1C, usage::key::A),
    (0x1D, usage::key::W),
    (0x1E, usage::key::N2),
    (0x21, usage::key::C),
    (0x22, usage::key::X),
    (0x23, usage::key::D),
    (0x24, usage::key::E),
    (0x25, usage::key::N4),
    (0x26, usage::key::N3),
    (0x29, usage::key::SPACE),
    (0x2A, usage::key::V),
    (0x2B, usage::key::F),
    (0x2C, usage::key::T),
    (0x2D, usage::key::R),
    (0x2E, usage::key::N5),
    (0x31, usage::key::N),
    (0x32, usage::key::B),
    (0x33, usage::key::H),
    (0x34, usage::key::G),
    (0x35, usage::key::Y),
    (0x36, usage::key::N6),
    (0x3A, usage::key::M),
    (0x3B, usage::key::J),
    (0x3C, usage::key::U),
    (0x3D, usage::key::N7),
    (0x3E, usage::key::N8),
    (0x41, usage::key::COMMA),
    (0x42, usage::key::K),
    (0x43, usage::key::I),
    (0x44, usage::key::O),
    (0x45, usage::key::N0),
    (0x46, usage::key::N9),
    (0x49, usage::key::DOT),
    (0x4A, usage::key::SLASH),
    (0x4B, usage::key::L),
    (0x4C, usage::key::SEMICOLON),
    (0x4D, usage::key::P),
    (0x4E, usage::key::MINUS),
    (0x52, usage::key::APOSTROPHE),
    (0x54, usage::key::LEFT_BRACE),
    (0x55, usage::key::EQUAL),
    (0x58, usage::key::CAPS_LOCK),
    (0x59, usage::key::RIGHT_SHIFT),
    (0x5A, usage::key::ENTER),
    (0x5B, usage::key::RIGHT_BRACE),
    (0x5D, usage::key::BACKSLASH),
    (0x66, usage::key::BACKSPACE),
    (0x69, usage::key::KP1),
    (0x6B, usage::key::KP4),
    (0x6C, usage::key::KP7),
    (0x70, usage::key::KP0),
    (0x71, usage::key::KP_DOT),
    (0x72, usage::key::KP2),
    (0x73, usage::key::KP5),
    (0x74, usage::key::KP6),
    (0x75, usage::key::KP8),
    (0x76, usage::key::ESC),
    (0x77, usage::key::NUM_LOCK),
    (0x78, usage::key::F11),
    (0x79, usage::key::KP_PLUS),
    (0x7A, usage::key::KP3),
    (0x7B, usage::key::KP_MINUS),
    (0x7C, usage::key::KP_ASTERISK),
    (0x7D, usage::key::KP9),
    (0x7E, usage::key::SCROLL_LOCK),
    (0x83, usage::key::F7),
];

/// Every usage the decoder can yield, once each (the plain table, the
/// extended table, Pause): a driver's descriptor names exactly these.
pub fn usages() -> impl Iterator<Item = u32> {
    let all = MAKE.iter().chain(MAKE_E0.iter()).map(|r| r.1).chain(core::iter::once(usage::key::PAUSE));
    let mut seen: [u32; 160] = [0; 160];
    let mut n = 0usize;
    all.filter(move |u| {
        if seen[..n].contains(u) || n == seen.len() {
            return false;
        }
        seen[n] = *u;
        n += 1;
        true
    })
}

/// The brand SRV.Sys.Init mints drv-ps2's door with when it hands the
/// door to SRV.Dev as a platform provider of the input class: the
/// input server's claimed session arrives under this badge.
pub const SOURCE_BRAND: u64 = u32::from_le_bytes(*b"ps2k") as u64;

/// The `E0`-prefixed makes, sorted by code: the grey block, the
/// media trio, the ACPI trio. `E0 12` (Print Screen's lead) and the
/// vendor soft-keys have no rows by design — see the module docs.
static MAKE_E0: &[Row] = &[
    (0x11, usage::key::RIGHT_ALT),
    (0x14, usage::key::RIGHT_CTRL),
    (0x1F, usage::key::LEFT_GUI),
    // The media trio — the only soft keys two independent tables
    // agree on (Mute, Volume Down, Volume Up).
    (0x20, usage::consumer::MUTE),
    (0x27, usage::key::RIGHT_GUI),
    (0x2E, usage::consumer::VOLUME_DOWN),
    (0x2F, usage::key::APPLICATION),
    (0x30, usage::consumer::VOLUME_UP),
    // The ACPI trio.
    (0x37, usage::key::POWER),
    (0x3F, usage::gd::SLEEP),
    (0x4A, usage::key::KP_SLASH),
    (0x5A, usage::key::KP_ENTER),
    (0x5E, usage::gd::WAKE_UP),
    (0x69, usage::key::END),
    (0x6B, usage::key::LEFT),
    (0x6C, usage::key::HOME),
    (0x70, usage::key::INSERT),
    (0x71, usage::key::DELETE),
    (0x72, usage::key::DOWN),
    (0x74, usage::key::RIGHT),
    (0x75, usage::key::UP),
    (0x7A, usage::key::PAGE_DOWN),
    (0x7C, usage::key::PRINT_SCREEN),
    (0x7D, usage::key::PAGE_UP),
];

// ---------------------------------------------------------------------------
// The decoder
// ---------------------------------------------------------------------------

/// One decoded step of the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// One usage changed state.
    Key {
        /// The HID usage word.
        usage: u32,
        /// Pressed (`true`) or released (`false`).
        down: bool,
    },
    /// The keyboard overran (`0x00`): the consumer must re-sync
    /// (`INPUT_FLAG_SYNC_LOST`).
    Overrun,
}

/// The set-2 decoder: feed it the bytes the i8042 delivers, one at a
/// time; each byte yields at most one [`Step`] (the prefixes and the
/// unknown codes yield `None`). Unknown codes are dropped honestly —
/// the descriptor never named them.
#[derive(Debug, Clone)]
pub struct Decoder {
    state: State,
}

/// The pause sequences after `E1`: the make, and the break the tables
/// define but the keyboards never send.
const PAUSE_MAKE: [u8; 2] = [0x14, 0x77];
const PAUSE_BREAK: [u8; 4] = [0xF0, 0x14, 0xF0, 0x77];

#[derive(Debug, Clone, Copy)]
enum State {
    /// Waiting for a full code.
    Ground,
    /// Saw `E0` — one extended code follows.
    Ext,
    /// Saw `E0 F0` — the extended release half follows.
    ExtBreak,
    /// Saw `F0` — the release half follows.
    Break,
    /// Inside an `E1` sequence: which of the two, and how far in.
    Pause { brk: bool, pos: usize },
}

impl Decoder {
    /// A decoder in the ground state.
    pub const fn new() -> Self {
        Decoder { state: State::Ground }
    }

    /// Feed one received byte; `None` for a prefix, an unknown code,
    /// or the swallowed `E0 12`.
    pub fn feed(&mut self, byte: u8) -> Option<Step> {
        match self.state {
            State::Ground => match byte {
                E0 => {
                    self.state = State::Ext;
                    None
                }
                F0 => {
                    self.state = State::Break;
                    None
                }
                E1 => {
                    self.state = State::Pause { brk: false, pos: 0 };
                    None
                }
                OVERRUN => Some(Step::Overrun),
                code => {
                    self.state = State::Ground;
                    table(MAKE, code).map(|u| Step::Key { usage: u, down: true })
                }
            },
            State::Ext => match byte {
                F0 => {
                    self.state = State::ExtBreak;
                    None
                }
                code => {
                    self.state = State::Ground;
                    table(MAKE_E0, code).map(|u| Step::Key { usage: u, down: true })
                }
            },
            State::ExtBreak => {
                self.state = State::Ground;
                table(MAKE_E0, byte).map(|u| Step::Key { usage: u, down: false })
            }
            State::Break => {
                self.state = State::Ground;
                table(MAKE, byte).map(|u| Step::Key { usage: u, down: false })
            }
            State::Pause { brk, pos } => {
                // The first byte picks the make or the break variant.
                let (brk, pos) = if pos == 0 && byte == F0 { (true, 0) } else { (brk, pos) };
                let want = if brk { PAUSE_BREAK[pos] } else { PAUSE_MAKE[pos] };
                if byte != want {
                    // A byte that does not belong — the sequence is
                    // lost; drop it with the sequence (re-reading it
                    // as a keystroke would invent a press the user
                    // never made).
                    self.state = State::Ground;
                    return None;
                }
                let done = if brk { pos + 1 == PAUSE_BREAK.len() } else { pos + 1 == PAUSE_MAKE.len() };
                if done {
                    self.state = State::Ground;
                    return Some(Step::Key { usage: usage::key::PAUSE, down: !brk });
                }
                self.state = State::Pause { brk, pos: pos + 1 };
                None
            }
        }
    }
}

/// Binary-search a `(code, usage)` table.
fn table(rows: &[Row], code: u8) -> Option<u32> {
    let mut lo = 0usize;
    let mut hi = rows.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        match rows[mid].0.cmp(&code) {
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
            core::cmp::Ordering::Equal => return Some(rows[mid].1),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage;

    #[test]
    fn usages_are_unique_and_cover_both_tables() {
        let all: alloc_free::Vec = usages().collect();
        for (i, u) in all.as_slice().iter().enumerate() {
            assert!(!all.as_slice()[..i].contains(u), "duplicate {u:#x}");
        }
        assert!(all.as_slice().contains(&usage::key::A));
        assert!(all.as_slice().contains(&usage::key::RIGHT_ALT));
        assert!(all.as_slice().contains(&usage::key::PAUSE));
        assert!(all.len() > 100);
    }

    mod alloc_free {
        pub struct Vec {
            buf: [u32; 200],
            n: usize,
        }
        impl Vec {
            pub fn as_slice(&self) -> &[u32] {
                &self.buf[..self.n]
            }
            pub fn len(&self) -> usize {
                self.n
            }
        }
        impl core::iter::FromIterator<u32> for Vec {
            fn from_iter<I: IntoIterator<Item = u32>>(it: I) -> Self {
                let mut v = Vec { buf: [0; 200], n: 0 };
                for u in it {
                    v.buf[v.n] = u;
                    v.n += 1;
                }
                v
            }
        }
    }

    fn press(kbd: &mut Decoder, code: u8, want: u32) {
        assert_eq!(
            kbd.feed(code),
            Some(Step::Key { usage: want, down: true })
        );
    }

    fn release(kbd: &mut Decoder, code: u8, want: u32) {
        assert_eq!(kbd.feed(F0), None);
        assert_eq!(
            kbd.feed(code),
            Some(Step::Key { usage: want, down: false })
        );
    }

    #[test]
    fn the_tables_are_sorted() {
        for w in MAKE.windows(2) {
            assert!(w[0].0 < w[1].0, "plain rows {w:?} are out of order");
        }
        for w in MAKE_E0.windows(2) {
            assert!(w[0].0 < w[1].0, "extended rows {w:?} are out of order");
        }
    }

    #[test]
    fn no_key_of_the_main_block_is_missing() {
        // A to F12 on the keyboard page (04 to 45), but for 32, which
        // shares its key with the backslash.
        for id in (0x04..=0x45).filter(|id| *id != 0x32) {
            let usage = usage::usage(0x07, id);
            let codes = MAKE.iter().filter(|row| row.1 == usage).count();
            assert_eq!(codes, 1, "usage {usage:#x}");
        }
    }

    #[test]
    fn the_pinned_rows() {
        // The standard MF II set, spot-checked against the published
        // tables (2026-12-08).
        let mut kbd = Decoder::new();
        press(&mut kbd, 0x15, usage::key::Q);
        press(&mut kbd, 0x1C, usage::key::A);
        press(&mut kbd, 0x5A, usage::key::ENTER);
        press(&mut kbd, 0x7E, usage::key::SCROLL_LOCK);
        press(&mut kbd, 0x83, usage::key::F7);
        press(&mut kbd, 0x0B, usage::key::F6);
        press(&mut kbd, 0x76, usage::key::ESC);
        // E0 is a prefix, never a press of its own.
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x75, usage::key::UP);
    }

    #[test]
    fn make_and_break() {
        let mut kbd = Decoder::new();
        press(&mut kbd, 0x1C, usage::key::A);
        release(&mut kbd, 0x1C, usage::key::A);
        press(&mut kbd, 0x16, usage::key::N1);
        release(&mut kbd, 0x16, usage::key::N1);
    }

    #[test]
    fn the_grey_block_and_acpi_trio() {
        let mut kbd = Decoder::new();
        // Right arrow: E0 74 down, E0 F0 74 up.
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x74, usage::key::RIGHT);
        assert_eq!(kbd.feed(E0), None);
        assert_eq!(kbd.feed(F0), None);
        assert_eq!(
            kbd.feed(0x74),
            Some(Step::Key { usage: usage::key::RIGHT, down: false })
        );
        // The ACPI trio and the media trio ride the same prefix.
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x37, usage::key::POWER);
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x3F, usage::gd::SLEEP);
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x5E, usage::gd::WAKE_UP);
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x20, usage::consumer::MUTE);
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x30, usage::consumer::VOLUME_UP);
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x2E, usage::consumer::VOLUME_DOWN);
        // The duplicate pads: KP enter is E0 5A, the top-row one 0x5A.
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x5A, usage::key::KP_ENTER);
        // Its release keeps the prefix: E0 F0 5A (F0 5A alone is the
        // top-row Enter's release).
        assert_eq!(kbd.feed(E0), None);
        assert_eq!(kbd.feed(F0), None);
        assert_eq!(
            kbd.feed(0x5A),
            Some(Step::Key { usage: usage::key::KP_ENTER, down: false })
        );
        // KP slash is E0 4A, the typewriter slash 0x4A.
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x4A, usage::key::KP_SLASH);
    }

    #[test]
    fn print_screen_swallows_its_prefix() {
        // E0 12 E0 7C: one make of Print Screen, nothing for the 12.
        let mut kbd = Decoder::new();
        assert_eq!(kbd.feed(E0), None);
        assert_eq!(kbd.feed(0x12), None, "the print-screen lead is swallowed");
        assert_eq!(kbd.feed(E0), None);
        press(&mut kbd, 0x7C, usage::key::PRINT_SCREEN);
    }

    #[test]
    fn the_pause_pair() {
        // The make: E1 14 77.
        let mut kbd = Decoder::new();
        assert_eq!(kbd.feed(E1), None);
        assert_eq!(kbd.feed(0x14), None);
        press(&mut kbd, 0x77, usage::key::PAUSE);
        // The break (real keyboards never send it): E1 F0 14 F0 77.
        assert_eq!(kbd.feed(E1), None);
        assert_eq!(kbd.feed(F0), None);
        assert_eq!(kbd.feed(0x14), None);
        assert_eq!(kbd.feed(F0), None);
        assert_eq!(
            kbd.feed(0x77),
            Some(Step::Key { usage: usage::key::PAUSE, down: false })
        );
        // A stray byte inside the sequence resets to the ground and
        // is dropped with it — never re-read as a fresh make.
        let mut kbd = Decoder::new();
        assert_eq!(kbd.feed(E1), None);
        assert_eq!(kbd.feed(0x14), None);
        assert_eq!(kbd.feed(0x1C), None, "0x1C is not 0x77 — dropped");
        press(&mut kbd, 0x15, usage::key::Q);
    }

    #[test]
    fn overrun_and_the_unknown() {
        let mut kbd = Decoder::new();
        assert_eq!(kbd.feed(OVERRUN), Some(Step::Overrun));
        // 0x1F has no plain row (only the E0 one); dropped honestly.
        assert_eq!(kbd.feed(0x1F), None);
        // A dangling E0 falls back to the ground: the next byte is
        // read as a fresh code.
        assert_eq!(kbd.feed(E0), None);
        assert_eq!(kbd.feed(0x13), None, "no E0 row, no plain read");
        press(&mut kbd, 0x1C, usage::key::A);
        // The command responses are not scancodes — dropped by the
        // table's absence (the driver reads them itself).
        assert_eq!(kbd.feed(resp::ACK), None);
        assert_eq!(kbd.feed(resp::BAT_OK), None);
    }
}
