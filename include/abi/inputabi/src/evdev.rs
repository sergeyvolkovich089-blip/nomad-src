//! Linux input codes (evdev) and their HID translation — both ways
//! (D1).
//!
//! virtio-input is evdev over virtio (its config and events are the
//! `EV_*`/`KEY_*` words verbatim), so the first driver translates on
//! the way in; a Wayland compositor translates back for
//! `wl_keyboard.key` and `wl_pointer.button` on the way out. The
//! numbers are `include/uapi/linux/input-event-codes.h`'s (checked
//! 2026-12-08); the mapping is `linux/drivers/hid/hid-input.c`'s own
//! vocabulary where one exists.
//!
//! What is deliberately **not** here: hat axes (two evdev axes are one
//! HID hat element — a synthesizing layer, not a table row), MSC_SCAN
//! (a scancode pass-through we do not model), and everything outside
//! the standard PC set the first drivers serve.
//!
//! # The specials
//!
//! Three evdev words are not usages and never reach a table: [`SYN_REPORT`]
//! and [`SYN_MT_REPORT`] end a frame ([`is_frame_end`]),
//! [`SYN_DROPPED`] marks a lost one ([`is_sync_lost`]), and
//! `ABS_MT_SLOT`'s value is the **slot** the following records of the
//! report belong to (protocol B) — [`is_slot`].

// ---------------------------------------------------------------------------
// The event types (input-event-codes.h)
// ---------------------------------------------------------------------------

/// A synchronization marker.
pub const EV_SYN: u16 = 0x00;
/// A key or button state change.
pub const EV_KEY: u16 = 0x01;
/// A relative axis delta.
pub const EV_REL: u16 = 0x02;
/// An absolute axis value.
pub const EV_ABS: u16 = 0x03;
/// A miscellaneous value (MSC_SCAN — not translated).
pub const EV_MSC: u16 = 0x04;
/// A binary switch state.
pub const EV_SW: u16 = 0x05;
/// An output (LED) change.
pub const EV_LED: u16 = 0x11;

/// The sync markers (EV_SYN codes).
pub const SYN_REPORT: u16 = 0;
/// Protocol A's per-contact marker (ends a frame too).
pub const SYN_MT_REPORT: u16 = 2;
/// The kernel dropped events — the consumer re-syncs.
pub const SYN_DROPPED: u16 = 3;

// ---------------------------------------------------------------------------
// The codes we translate (the standard PC set)
// ---------------------------------------------------------------------------

/// `KEY_*` 1..0x2FF and `BTN_*` (the same namespace: `BTN_*` are
/// `KEY_*` words above 0x100).
pub mod key {
    pub const ESC: u16 = 1;
    pub const N1: u16 = 2;
    pub const N2: u16 = 3;
    pub const N3: u16 = 4;
    pub const N4: u16 = 5;
    pub const N5: u16 = 6;
    pub const N6: u16 = 7;
    pub const N7: u16 = 8;
    pub const N8: u16 = 9;
    pub const N9: u16 = 10;
    pub const N0: u16 = 11;
    pub const MINUS: u16 = 12;
    pub const EQUAL: u16 = 13;
    pub const BACKSPACE: u16 = 14;
    pub const TAB: u16 = 15;
    pub const Q: u16 = 16;
    pub const W: u16 = 17;
    pub const E: u16 = 18;
    pub const R: u16 = 19;
    pub const T: u16 = 20;
    pub const Y: u16 = 21;
    pub const U: u16 = 22;
    pub const I: u16 = 23;
    pub const O: u16 = 24;
    pub const P: u16 = 25;
    pub const LEFTBRACE: u16 = 26;
    pub const RIGHTBRACE: u16 = 27;
    pub const ENTER: u16 = 28;
    pub const LEFTCTRL: u16 = 29;
    pub const A: u16 = 30;
    pub const S: u16 = 31;
    pub const D: u16 = 32;
    pub const F: u16 = 33;
    pub const G: u16 = 34;
    pub const H: u16 = 35;
    pub const J: u16 = 36;
    pub const K: u16 = 37;
    pub const L: u16 = 38;
    pub const SEMICOLON: u16 = 39;
    pub const APOSTROPHE: u16 = 40;
    pub const GRAVE: u16 = 41;
    pub const LEFTSHIFT: u16 = 42;
    pub const BACKSLASH: u16 = 43;
    pub const Z: u16 = 44;
    pub const X: u16 = 45;
    pub const C: u16 = 46;
    pub const V: u16 = 47;
    pub const B: u16 = 48;
    pub const N: u16 = 49;
    pub const M: u16 = 50;
    pub const COMMA: u16 = 51;
    pub const DOT: u16 = 52;
    pub const SLASH: u16 = 53;
    pub const RIGHTSHIFT: u16 = 54;
    pub const KPASTERISK: u16 = 55;
    pub const LEFTALT: u16 = 56;
    pub const SPACE: u16 = 57;
    pub const CAPSLOCK: u16 = 58;
    pub const F1: u16 = 59;
    pub const F2: u16 = 60;
    pub const F3: u16 = 61;
    pub const F4: u16 = 62;
    pub const F5: u16 = 63;
    pub const F6: u16 = 64;
    pub const F7: u16 = 65;
    pub const F8: u16 = 66;
    pub const F9: u16 = 67;
    pub const F10: u16 = 68;
    pub const NUMLOCK: u16 = 69;
    pub const SCROLLLOCK: u16 = 70;
    pub const KP7: u16 = 71;
    pub const KP8: u16 = 72;
    pub const KP9: u16 = 73;
    pub const KPMINUS: u16 = 74;
    pub const KP4: u16 = 75;
    pub const KP5: u16 = 76;
    pub const KP6: u16 = 77;
    pub const KPPLUS: u16 = 78;
    pub const KP1: u16 = 79;
    pub const KP2: u16 = 80;
    pub const KP3: u16 = 81;
    pub const KP0: u16 = 82;
    pub const KPDOT: u16 = 83;
    pub const _102ND: u16 = 86;
    pub const F11: u16 = 87;
    pub const F12: u16 = 88;
    pub const MUTE: u16 = 113;
    pub const VOLUMEDOWN: u16 = 114;
    pub const VOLUMEUP: u16 = 115;
    pub const POWER: u16 = 116;
    pub const KPEQUAL: u16 = 117;
    pub const SLEEP: u16 = 142;
    pub const WAKEUP: u16 = 143;
    pub const KPENTER: u16 = 96;
    pub const RIGHTCTRL: u16 = 97;
    pub const KPSLASH: u16 = 98;
    pub const SYSRQ: u16 = 99;
    pub const RIGHTALT: u16 = 100;
    pub const HOME: u16 = 102;
    pub const UP: u16 = 103;
    pub const PAGEUP: u16 = 104;
    pub const LEFT: u16 = 105;
    pub const RIGHT: u16 = 106;
    pub const END: u16 = 107;
    pub const DOWN: u16 = 108;
    pub const PAGEDOWN: u16 = 109;
    pub const INSERT: u16 = 110;
    pub const DELETE: u16 = 111;
    pub const LEFTMETA: u16 = 125;
    pub const RIGHTMETA: u16 = 126;
    pub const COMPOSE: u16 = 127;
    pub const F13: u16 = 183;
    pub const F14: u16 = 184;
    pub const F15: u16 = 185;
    pub const F16: u16 = 186;
    pub const F17: u16 = 187;
    pub const F18: u16 = 188;
    pub const F19: u16 = 189;
    pub const F20: u16 = 190;
    pub const F21: u16 = 191;
    pub const F22: u16 = 192;
    pub const F23: u16 = 193;
    pub const F24: u16 = 194;
    // BTN_* — the same namespace, above 0x100.
    pub const BTN_LEFT: u16 = 0x110;
    pub const BTN_RIGHT: u16 = 0x111;
    pub const BTN_MIDDLE: u16 = 0x112;
    pub const BTN_SIDE: u16 = 0x113;
    pub const BTN_EXTRA: u16 = 0x114;
    pub const BTN_FORWARD: u16 = 0x115;
    pub const BTN_BACK: u16 = 0x116;
    pub const BTN_TASK: u16 = 0x117;
    /// The first joystick/gamepad button (BTN_TRIGGER).
    pub const BTN_TRIGGER: u16 = 0x120;
    /// The last gamepad button (BTN_THUMBR).
    pub const BTN_THUMBR: u16 = 0x13E;
    pub const BTN_TOOL_PEN: u16 = 0x140;
    pub const BTN_TOOL_RUBBER: u16 = 0x141;
    pub const BTN_TOOL_FINGER: u16 = 0x145;
    pub const BTN_TOUCH: u16 = 0x14A;
    pub const BTN_STYLUS: u16 = 0x14B;
    pub const BTN_STYLUS2: u16 = 0x14C;
}

/// `REL_*` codes.
pub mod rel {
    pub const X: u16 = 0x00;
    pub const Y: u16 = 0x01;
    pub const Z: u16 = 0x02;
    pub const RX: u16 = 0x03;
    pub const RY: u16 = 0x04;
    pub const RZ: u16 = 0x05;
    /// The horizontal wheel.
    pub const HWHEEL: u16 = 0x06;
    pub const DIAL: u16 = 0x07;
    pub const WHEEL: u16 = 0x08;
}

/// `ABS_*` codes.
pub mod abs {
    pub const X: u16 = 0x00;
    pub const Y: u16 = 0x01;
    pub const Z: u16 = 0x02;
    pub const RX: u16 = 0x03;
    pub const RY: u16 = 0x04;
    pub const RZ: u16 = 0x05;
    pub const THROTTLE: u16 = 0x06;
    pub const RUDDER: u16 = 0x07;
    pub const WHEEL: u16 = 0x08;
    pub const PRESSURE: u16 = 0x18;
    pub const TILT_X: u16 = 0x1A;
    pub const TILT_Y: u16 = 0x1B;
    pub const TOOL_WIDTH: u16 = 0x1C;
    /// Protocol B's slot selector — a slot word, not a usage.
    pub const MT_SLOT: u16 = 0x2F;
    pub const MT_TOUCH_MAJOR: u16 = 0x30;
    pub const MT_POSITION_X: u16 = 0x35;
    pub const MT_POSITION_Y: u16 = 0x36;
    pub const MT_TOOL_TYPE: u16 = 0x37;
    pub const MT_TRACKING_ID: u16 = 0x39;
    pub const MT_PRESSURE: u16 = 0x3A;
}

/// `SW_*` codes.
pub mod sw {
    pub const LID: u16 = 0x00;
    pub const TABLET_MODE: u16 = 0x01;
}

/// `LED_*` codes.
pub mod led {
    pub const NUML: u16 = 0x00;
    pub const CAPSL: u16 = 0x01;
    pub const SCROLLL: u16 = 0x02;
    pub const COMPOSE: u16 = 0x03;
}

// ---------------------------------------------------------------------------
// The keyboard table (KEY_* and BTN_* -> usage), sorted by code
// ---------------------------------------------------------------------------

/// The evdev type the table row answers with: `KEY`, `REL`, `ABS`,
/// `SW` or `LED` — a reverse translation wants the pair back.
pub type Ev = (u16, u16);

/// One table row: an evdev `(type, code)` and its usage.
const fn row(t: u16, c: u16, u: u32) -> (u16, u16, u32) {
    (t, c, u)
}

// `usage::…` rows name the HID side; the bare names (`gd::X`) name
// the submodules evdev itself does not shadow (`key`/`led` are ours).
use crate::usage::{self, consumer, dg, gd, nomad, sim};

/// The whole translation, sorted by `(type, code)` — the tests pin the
/// order. Keyboard first (the big block), then buttons, switches and
/// LEDs; REL and ABS are below it in their own short rows.
static KEYS: &[(u16, u16, u32)] = &[
    // ---- the alphanumeric keyboard (KEY_* 1..0x7F) ----
    row(EV_KEY, key::ESC, usage::key::ESC),
    row(EV_KEY, key::N1, usage::key::N1),
    row(EV_KEY, key::N2, usage::key::N2),
    row(EV_KEY, key::N3, usage::key::N3),
    row(EV_KEY, key::N4, usage::key::N4),
    row(EV_KEY, key::N5, usage::key::N5),
    row(EV_KEY, key::N6, usage::key::N6),
    row(EV_KEY, key::N7, usage::key::N7),
    row(EV_KEY, key::N8, usage::key::N8),
    row(EV_KEY, key::N9, usage::key::N9),
    row(EV_KEY, key::N0, usage::key::N0),
    row(EV_KEY, key::MINUS, usage::key::MINUS),
    row(EV_KEY, key::EQUAL, usage::key::EQUAL),
    row(EV_KEY, key::BACKSPACE, usage::key::BACKSPACE),
    row(EV_KEY, key::TAB, usage::key::TAB),
    row(EV_KEY, key::Q, usage::key::Q),
    row(EV_KEY, key::W, usage::key::W),
    row(EV_KEY, key::E, usage::key::E),
    row(EV_KEY, key::R, usage::key::R),
    row(EV_KEY, key::T, usage::key::T),
    row(EV_KEY, key::Y, usage::key::Y),
    row(EV_KEY, key::U, usage::key::U),
    row(EV_KEY, key::I, usage::key::I),
    row(EV_KEY, key::O, usage::key::O),
    row(EV_KEY, key::P, usage::key::P),
    row(EV_KEY, key::LEFTBRACE, usage::key::LEFT_BRACE),
    row(EV_KEY, key::RIGHTBRACE, usage::key::RIGHT_BRACE),
    row(EV_KEY, key::ENTER, usage::key::ENTER),
    row(EV_KEY, key::LEFTCTRL, usage::key::LEFT_CTRL),
    row(EV_KEY, key::A, usage::key::A),
    row(EV_KEY, key::S, usage::key::S),
    row(EV_KEY, key::D, usage::key::D),
    row(EV_KEY, key::F, usage::key::F),
    row(EV_KEY, key::G, usage::key::G),
    row(EV_KEY, key::H, usage::key::H),
    row(EV_KEY, key::J, usage::key::J),
    row(EV_KEY, key::K, usage::key::K),
    row(EV_KEY, key::L, usage::key::L),
    row(EV_KEY, key::SEMICOLON, usage::key::SEMICOLON),
    row(EV_KEY, key::APOSTROPHE, usage::key::APOSTROPHE),
    row(EV_KEY, key::GRAVE, usage::key::GRAVE),
    row(EV_KEY, key::LEFTSHIFT, usage::key::LEFT_SHIFT),
    row(EV_KEY, key::BACKSLASH, usage::key::BACKSLASH),
    row(EV_KEY, key::Z, usage::key::Z),
    row(EV_KEY, key::X, usage::key::X),
    row(EV_KEY, key::C, usage::key::C),
    row(EV_KEY, key::V, usage::key::V),
    row(EV_KEY, key::B, usage::key::B),
    row(EV_KEY, key::N, usage::key::N),
    row(EV_KEY, key::M, usage::key::M),
    row(EV_KEY, key::COMMA, usage::key::COMMA),
    row(EV_KEY, key::DOT, usage::key::DOT),
    row(EV_KEY, key::SLASH, usage::key::SLASH),
    row(EV_KEY, key::RIGHTSHIFT, usage::key::RIGHT_SHIFT),
    row(EV_KEY, key::KPASTERISK, usage::key::KP_ASTERISK),
    row(EV_KEY, key::LEFTALT, usage::key::LEFT_ALT),
    row(EV_KEY, key::SPACE, usage::key::SPACE),
    row(EV_KEY, key::CAPSLOCK, usage::key::CAPS_LOCK),
    row(EV_KEY, key::F1, usage::key::F1),
    row(EV_KEY, key::F2, usage::key::F2),
    row(EV_KEY, key::F3, usage::key::F3),
    row(EV_KEY, key::F4, usage::key::F4),
    row(EV_KEY, key::F5, usage::key::F5),
    row(EV_KEY, key::F6, usage::key::F6),
    row(EV_KEY, key::F7, usage::key::F7),
    row(EV_KEY, key::F8, usage::key::F8),
    row(EV_KEY, key::F9, usage::key::F9),
    row(EV_KEY, key::F10, usage::key::F10),
    row(EV_KEY, key::NUMLOCK, usage::key::NUM_LOCK),
    row(EV_KEY, key::SCROLLLOCK, usage::key::SCROLL_LOCK),
    row(EV_KEY, key::KP7, usage::key::KP7),
    row(EV_KEY, key::KP8, usage::key::KP8),
    row(EV_KEY, key::KP9, usage::key::KP9),
    row(EV_KEY, key::KPMINUS, usage::key::KP_MINUS),
    row(EV_KEY, key::KP4, usage::key::KP4),
    row(EV_KEY, key::KP5, usage::key::KP5),
    row(EV_KEY, key::KP6, usage::key::KP6),
    row(EV_KEY, key::KPPLUS, usage::key::KP_PLUS),
    row(EV_KEY, key::KP1, usage::key::KP1),
    row(EV_KEY, key::KP2, usage::key::KP2),
    row(EV_KEY, key::KP3, usage::key::KP3),
    row(EV_KEY, key::KP0, usage::key::KP0),
    row(EV_KEY, key::KPDOT, usage::key::KP_DOT),
    row(EV_KEY, key::_102ND, usage::key::NON_US_BACKSLASH),
    row(EV_KEY, key::F11, usage::key::F11),
    row(EV_KEY, key::F12, usage::key::F12),
    row(EV_KEY, key::KPENTER, usage::key::KP_ENTER),
    row(EV_KEY, key::RIGHTCTRL, usage::key::RIGHT_CTRL),
    row(EV_KEY, key::KPSLASH, usage::key::KP_SLASH),
    row(EV_KEY, key::SYSRQ, usage::key::PRINT_SCREEN),
    row(EV_KEY, key::RIGHTALT, usage::key::RIGHT_ALT),
    row(EV_KEY, key::HOME, usage::key::HOME),
    row(EV_KEY, key::UP, usage::key::UP),
    row(EV_KEY, key::PAGEUP, usage::key::PAGE_UP),
    row(EV_KEY, key::LEFT, usage::key::LEFT),
    row(EV_KEY, key::RIGHT, usage::key::RIGHT),
    row(EV_KEY, key::END, usage::key::END),
    row(EV_KEY, key::DOWN, usage::key::DOWN),
    row(EV_KEY, key::PAGEDOWN, usage::key::PAGE_DOWN),
    row(EV_KEY, key::INSERT, usage::key::INSERT),
    row(EV_KEY, key::DELETE, usage::key::DELETE),
    row(EV_KEY, key::MUTE, consumer::MUTE),
    row(EV_KEY, key::VOLUMEDOWN, consumer::VOLUME_DOWN),
    row(EV_KEY, key::VOLUMEUP, consumer::VOLUME_UP),
    row(EV_KEY, key::POWER, usage::key::POWER),
    row(EV_KEY, key::KPEQUAL, usage::key::KP_EQUAL),
    row(EV_KEY, key::LEFTMETA, usage::key::LEFT_GUI),
    row(EV_KEY, key::RIGHTMETA, usage::key::RIGHT_GUI),
    row(EV_KEY, key::COMPOSE, usage::key::APPLICATION),
    row(EV_KEY, key::SLEEP, gd::SLEEP),
    row(EV_KEY, key::WAKEUP, gd::WAKE_UP),
    row(EV_KEY, key::F13, usage::key::F13),
    row(EV_KEY, key::F14, usage::key::F14),
    row(EV_KEY, key::F15, usage::key::F15),
    row(EV_KEY, key::F16, usage::key::F16),
    row(EV_KEY, key::F17, usage::key::F17),
    row(EV_KEY, key::F18, usage::key::F18),
    row(EV_KEY, key::F19, usage::key::F19),
    row(EV_KEY, key::F20, usage::key::F20),
    row(EV_KEY, key::F21, usage::key::F21),
    row(EV_KEY, key::F22, usage::key::F22),
    row(EV_KEY, key::F23, usage::key::F23),
    row(EV_KEY, key::F24, usage::key::F24),
    // ---- the mouse buttons (HID Button 1..8) ----
    row(EV_KEY, key::BTN_LEFT, usage::usage(0x09, 1)),
    row(EV_KEY, key::BTN_RIGHT, usage::usage(0x09, 2)),
    row(EV_KEY, key::BTN_MIDDLE, usage::usage(0x09, 3)),
    row(EV_KEY, key::BTN_SIDE, usage::usage(0x09, 4)),
    row(EV_KEY, key::BTN_EXTRA, usage::usage(0x09, 5)),
    row(EV_KEY, key::BTN_FORWARD, usage::usage(0x09, 6)),
    row(EV_KEY, key::BTN_BACK, usage::usage(0x09, 7)),
    row(EV_KEY, key::BTN_TASK, usage::usage(0x09, 8)),
    // ---- the joystick/gamepad buttons (Button 9.., in code order) ----
    row(EV_KEY, key::BTN_TRIGGER, usage::usage(0x09, 9)),
    row(EV_KEY, key::BTN_TRIGGER + 1, usage::usage(0x09, 10)),
    row(EV_KEY, key::BTN_TRIGGER + 2, usage::usage(0x09, 11)),
    row(EV_KEY, key::BTN_TRIGGER + 3, usage::usage(0x09, 12)),
    row(EV_KEY, key::BTN_TRIGGER + 4, usage::usage(0x09, 13)),
    row(EV_KEY, key::BTN_TRIGGER + 5, usage::usage(0x09, 14)),
    row(EV_KEY, key::BTN_TRIGGER + 6, usage::usage(0x09, 15)),
    row(EV_KEY, key::BTN_TRIGGER + 7, usage::usage(0x09, 16)),
    row(EV_KEY, key::BTN_TRIGGER + 8, usage::usage(0x09, 17)),
    row(EV_KEY, key::BTN_TRIGGER + 9, usage::usage(0x09, 18)),
    row(EV_KEY, key::BTN_TRIGGER + 10, usage::usage(0x09, 19)),
    row(EV_KEY, key::BTN_TRIGGER + 11, usage::usage(0x09, 20)),
    row(EV_KEY, key::BTN_TRIGGER + 12, usage::usage(0x09, 21)),
    row(EV_KEY, key::BTN_TRIGGER + 13, usage::usage(0x09, 22)),
    row(EV_KEY, key::BTN_TRIGGER + 14, usage::usage(0x09, 23)),
    row(EV_KEY, key::BTN_TRIGGER + 15, usage::usage(0x09, 24)),
    row(EV_KEY, key::BTN_TRIGGER + 16, usage::usage(0x09, 25)),
    row(EV_KEY, key::BTN_TRIGGER + 17, usage::usage(0x09, 26)),
    row(EV_KEY, key::BTN_TRIGGER + 18, usage::usage(0x09, 27)),
    row(EV_KEY, key::BTN_TRIGGER + 19, usage::usage(0x09, 28)),
    row(EV_KEY, key::BTN_TRIGGER + 20, usage::usage(0x09, 29)),
    row(EV_KEY, key::BTN_TRIGGER + 21, usage::usage(0x09, 30)),
    row(EV_KEY, key::BTN_TRIGGER + 22, usage::usage(0x09, 31)),
    row(EV_KEY, key::BTN_TRIGGER + 23, usage::usage(0x09, 32)),
    row(EV_KEY, key::BTN_TRIGGER + 24, usage::usage(0x09, 33)),
    row(EV_KEY, key::BTN_TRIGGER + 25, usage::usage(0x09, 34)),
    row(EV_KEY, key::BTN_TRIGGER + 26, usage::usage(0x09, 35)),
    row(EV_KEY, key::BTN_TRIGGER + 27, usage::usage(0x09, 36)),
    row(EV_KEY, key::BTN_TRIGGER + 28, usage::usage(0x09, 37)),
    row(EV_KEY, key::BTN_TRIGGER + 29, usage::usage(0x09, 38)),
    row(EV_KEY, key::BTN_TRIGGER + 30, usage::usage(0x09, 39)),
    // ---- the digitizer buttons ----
    row(EV_KEY, key::BTN_TOOL_PEN, nomad::TOOL_PEN),
    row(EV_KEY, key::BTN_TOOL_RUBBER, nomad::TOOL_ERASER),
    row(EV_KEY, key::BTN_TOOL_FINGER, nomad::TOOL_FINGER),
    row(EV_KEY, key::BTN_TOUCH, dg::TIP_SWITCH),
    row(EV_KEY, key::BTN_STYLUS, dg::BARREL_SWITCH),
    row(EV_KEY, key::BTN_STYLUS2, dg::BARREL_SWITCH2),
    // ---- the relative axes ----
    row(EV_REL, rel::X, gd::X),
    row(EV_REL, rel::Y, gd::Y),
    row(EV_REL, rel::Z, gd::Z),
    row(EV_REL, rel::RX, gd::RX),
    row(EV_REL, rel::RY, gd::RY),
    row(EV_REL, rel::RZ, gd::RZ),
    row(EV_REL, rel::HWHEEL, consumer::AC_PAN),
    row(EV_REL, rel::DIAL, gd::DIAL),
    row(EV_REL, rel::WHEEL, gd::WHEEL),
    // ---- the absolute axes ----
    row(EV_ABS, abs::X, gd::X),
    row(EV_ABS, abs::Y, gd::Y),
    row(EV_ABS, abs::Z, gd::Z),
    row(EV_ABS, abs::RX, gd::RX),
    row(EV_ABS, abs::RY, gd::RY),
    row(EV_ABS, abs::RZ, gd::RZ),
    row(EV_ABS, abs::THROTTLE, sim::THROTTLE),
    row(EV_ABS, abs::RUDDER, sim::RUDDER),
    row(EV_ABS, abs::WHEEL, gd::WHEEL),
    row(EV_ABS, abs::PRESSURE, dg::TIP_PRESSURE),
    row(EV_ABS, abs::TILT_X, dg::TILT_X),
    row(EV_ABS, abs::TILT_Y, dg::TILT_Y),
    row(EV_ABS, abs::TOOL_WIDTH, dg::WIDTH),
    row(EV_ABS, abs::MT_TOUCH_MAJOR, dg::WIDTH),
    row(EV_ABS, abs::MT_POSITION_X, gd::X),
    row(EV_ABS, abs::MT_POSITION_Y, gd::Y),
    row(EV_ABS, abs::MT_TOOL_TYPE, nomad::TOOL_TYPE),
    row(EV_ABS, abs::MT_TRACKING_ID, dg::CONTACT_ID),
    row(EV_ABS, abs::MT_PRESSURE, dg::TIP_PRESSURE),
    // ---- the switches ----
    row(EV_SW, sw::LID, nomad::LID),
    row(EV_SW, sw::TABLET_MODE, nomad::TABLET_MODE),
    // ---- the LEDs ----
    row(EV_LED, led::NUML, crate::usage::led::NUM_LOCK),
    row(EV_LED, led::CAPSL, crate::usage::led::CAPS_LOCK),
    row(EV_LED, led::SCROLLL, crate::usage::led::SCROLL_LOCK),
    row(EV_LED, led::COMPOSE, crate::usage::led::COMPOSE),
];

/// The evdev `(type, code)` of one usage word — the compositor's
/// direction. `None` for a usage the table does not carry (a nomad
/// vendor word, a page the first drivers do not serve).
pub fn hid_to_ev(word: u32) -> Option<Ev> {
    KEYS.iter().find(|&&(_, _, u)| u == word).map(|&(t, c, _)| (t, c))
}

/// The usage one evdev `(type, code)` translates to. `None` means the
/// word is a special ([`is_frame_end`], [`is_slot`]) or outside the
/// table (dropped honestly — the descriptor never named it).
pub fn ev_to_usage(ev_type: u16, code: u16) -> Option<u32> {
    let mut lo = 0usize;
    let mut hi = KEYS.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        match KEYS[mid].0.cmp(&ev_type).then(KEYS[mid].1.cmp(&code)) {
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
            core::cmp::Ordering::Equal => return Some(KEYS[mid].2),
        }
    }
    None
}

/// Whether the word ends a device report (`SYN_REPORT` or protocol
/// A's `SYN_MT_REPORT`).
pub const fn is_frame_end(ev_type: u16, code: u16) -> bool {
    ev_type == EV_SYN && (code == SYN_REPORT || code == SYN_MT_REPORT)
}

/// Whether the kernel reported lost events (`SYN_DROPPED`).
pub const fn is_sync_lost(ev_type: u16, code: u16) -> bool {
    ev_type == EV_SYN && code == SYN_DROPPED
}

/// Whether the word names the slot the rest of the report belongs to
/// (protocol B) — the record's `slot` field, never a usage.
pub const fn is_slot(ev_type: u16, code: u16) -> bool {
    ev_type == EV_ABS && code == abs::MT_SLOT
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage::{self, consumer, dg, gd, nomad};

    #[test]
    fn the_table_is_sorted() {
        for w in KEYS.windows(2) {
            assert!(
                (w[0].0, w[0].1) < (w[1].0, w[1].1),
                "rows {w:?} are out of order"
            );
        }
    }

    #[test]
    fn the_pinned_rows() {
        // Checked against input-event-codes.h and hid-input.c's own
        // vocabulary (2026-12-08).
        assert_eq!(ev_to_usage(EV_KEY, key::A), Some(usage::key::A));
        assert_eq!(ev_to_usage(EV_KEY, key::ENTER), Some(usage::key::ENTER));
        assert_eq!(ev_to_usage(EV_KEY, key::LEFTCTRL), Some(usage::key::LEFT_CTRL));
        assert_eq!(ev_to_usage(EV_KEY, key::DELETE), Some(usage::key::DELETE));
        assert_eq!(ev_to_usage(EV_KEY, key::MUTE), Some(consumer::MUTE));
        assert_eq!(ev_to_usage(EV_KEY, key::BTN_LEFT), Some(usage::usage(0x09, 1)));
        assert_eq!(ev_to_usage(EV_KEY, key::BTN_TOUCH), Some(dg::TIP_SWITCH));
        assert_eq!(ev_to_usage(EV_KEY, key::BTN_STYLUS), Some(dg::BARREL_SWITCH));
        assert_eq!(ev_to_usage(EV_REL, rel::WHEEL), Some(gd::WHEEL));
        assert_eq!(ev_to_usage(EV_REL, rel::HWHEEL), Some(consumer::AC_PAN));
        assert_eq!(ev_to_usage(EV_ABS, abs::MT_TRACKING_ID), Some(dg::CONTACT_ID));
        assert_eq!(ev_to_usage(EV_SW, sw::LID), Some(nomad::LID));
        assert_eq!(ev_to_usage(EV_LED, led::CAPSL), Some(crate::usage::led::CAPS_LOCK));
    }

    #[test]
    fn the_specials_are_not_usages() {
        assert!(is_frame_end(EV_SYN, SYN_REPORT));
        assert!(is_frame_end(EV_SYN, SYN_MT_REPORT));
        assert!(is_sync_lost(EV_SYN, SYN_DROPPED));
        assert!(is_slot(EV_ABS, abs::MT_SLOT));
        assert_eq!(ev_to_usage(EV_SYN, SYN_REPORT), None);
        assert_eq!(ev_to_usage(EV_ABS, abs::MT_SLOT), None);
        assert_eq!(ev_to_usage(EV_MSC, 0x04), None, "MSC_SCAN stays untranslated");
    }

    #[test]
    fn both_directions_agree() {
        for &(t, c, u) in KEYS {
            assert_eq!(ev_to_usage(t, c), Some(u), "row ({t},{c})");
            // Some usages answer to two rows (REL and ABS wheels); the
            // reverse answers with one of them — the *type* may differ,
            // so pin only that the usage is found and its row maps back.
            let (rt, rc) = hid_to_ev(u).expect("the reverse finds every row");
            assert_eq!(ev_to_usage(rt, rc), Some(u));
        }
        // The reverse of a keyboard word names its key code.
        assert_eq!(hid_to_ev(usage::key::Z), Some((EV_KEY, key::Z)));
        assert_eq!(hid_to_ev(consumer::AC_PAN), Some((EV_REL, rel::HWHEEL)));
        // The nomad vendor page is ours alone: it translates through
        // the table only where a row names it.
        assert_eq!(hid_to_ev(nomad::TOOL_TYPE), Some((EV_ABS, abs::MT_TOOL_TYPE)));
        assert_eq!(hid_to_ev(usage::usage(0xFF4E, 0x99)), None);
    }

    #[test]
    fn the_gamepad_block_is_contiguous() {
        // BTN_TRIGGER..BTN_THUMBR is one range of 31 buttons.
        assert_eq!(key::BTN_THUMBR - key::BTN_TRIGGER + 1, 31);
        for c in key::BTN_TRIGGER..=key::BTN_THUMBR {
            let button = (c - key::BTN_TRIGGER + 9) as u16;
            assert_eq!(ev_to_usage(EV_KEY, c), Some(usage::usage(0x09, button)));
        }
    }
}
