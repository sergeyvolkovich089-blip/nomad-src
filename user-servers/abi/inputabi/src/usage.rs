//! The HID usage vocabulary (D1): `page << 16 | id` is every code the
//! input world speaks.
//!
//! The named usages here are the ones the tables ([`crate::evdev`],
//! [`crate::ps2`]), the drivers and the consumers reference; anything
//! else composes through [`usage`]. The values are the USB-IF HID
//! Usage Tables 1.4 (the same words `linux/hid.h` and every desktop
//! stack carry); the **nomad vendor page** ([`VENDOR_NOMAD`]) names
//! what HID lacks — the lid, the tablet mode, tool selection.

// The submodules spell the combinator `super::usage(..)` — their
// parent's word.

/// The usage word: `page << 16 | id`.
pub const fn usage(page: u16, id: u16) -> u32 {
    ((page as u32) << 16) | id as u32
}

/// The page half of a usage word.
pub const fn page(usage: u32) -> u16 {
    (usage >> 16) as u16
}

/// The id half of a usage word.
pub const fn id(usage: u32) -> u16 {
    usage as u16
}

/// The pages the tables touch.
pub mod pages {
    /// Generic Desktop: axes, the wheel, the hat, the system buttons.
    pub const GENERIC_DESKTOP: u16 = 0x01;
    /// Simulation: throttle and rudder.
    pub const SIMULATION: u16 = 0x02;
    /// Keyboard/Keypad: every key (the physical position, never the
    /// character).
    pub const KEYBOARD: u16 = 0x07;
    /// LED: the output elements (Num/Caps/Scroll Lock).
    pub const LED: u16 = 0x08;
    /// Button: numbered buttons — mouse, gamepad, pen.
    pub const BUTTON: u16 = 0x09;
    /// Consumer: volume, mute, the horizontal wheel (AC Pan).
    pub const CONSUMER: u16 = 0x0C;
    /// Digitizers: pen, touch, multitouch.
    pub const DIGITIZER: u16 = 0x0D;
    /// Haptics: the vibration outputs.
    pub const HAPTIC: u16 = 0x0E;
    /// PID: force feedback.
    pub const PID: u16 = 0x0F;
    /// Sensors: later (the accelerometer, the light).
    pub const SENSORS: u16 = 0x20;
    /// The nomad vendor page (the project's own, `0xFF4E`).
    pub const VENDOR_NOMAD: u16 = 0xFF4E;
}

pub use pages::VENDOR_NOMAD;

/// Generic Desktop (`0x01`).
pub mod gd {
    /// X position.
    pub const X: u32 = super::usage(0x01, 0x30);
    /// Y position.
    pub const Y: u32 = super::usage(0x01, 0x31);
    /// Z position.
    pub const Z: u32 = super::usage(0x01, 0x32);
    /// X rotation.
    pub const RX: u32 = super::usage(0x01, 0x33);
    /// Y rotation.
    pub const RY: u32 = super::usage(0x01, 0x34);
    /// Z rotation.
    pub const RZ: u32 = super::usage(0x01, 0x35);
    /// A slider.
    pub const SLIDER: u32 = super::usage(0x01, 0x36);
    /// A dial.
    pub const DIAL: u32 = super::usage(0x01, 0x37);
    /// The (vertical) wheel — evdev's REL_WHEEL and ABS_WHEEL both.
    pub const WHEEL: u32 = super::usage(0x01, 0x38);
    /// The hat switch (a d-pad reported as one element).
    pub const HAT: u32 = super::usage(0x01, 0x39);
    /// System power down (the fixed-feature power button's word).
    pub const POWER_DOWN: u32 = super::usage(0x01, 0x81);
    /// System sleep.
    pub const SLEEP: u32 = super::usage(0x01, 0x82);
    /// System wake up.
    pub const WAKE_UP: u32 = super::usage(0x01, 0x83);
}

/// Keyboard/Keypad (`0x07`): the standard set, physical positions.
/// The value is the position — the *character* is libkeymap's word.
pub mod key {
    pub const A: u32 = super::usage(0x07, 0x04);
    pub const B: u32 = super::usage(0x07, 0x05);
    pub const C: u32 = super::usage(0x07, 0x06);
    pub const D: u32 = super::usage(0x07, 0x07);
    pub const E: u32 = super::usage(0x07, 0x08);
    pub const F: u32 = super::usage(0x07, 0x09);
    pub const G: u32 = super::usage(0x07, 0x0A);
    pub const H: u32 = super::usage(0x07, 0x0B);
    pub const I: u32 = super::usage(0x07, 0x0C);
    pub const J: u32 = super::usage(0x07, 0x0D);
    pub const K: u32 = super::usage(0x07, 0x0E);
    pub const L: u32 = super::usage(0x07, 0x0F);
    pub const M: u32 = super::usage(0x07, 0x10);
    pub const N: u32 = super::usage(0x07, 0x11);
    pub const O: u32 = super::usage(0x07, 0x12);
    pub const P: u32 = super::usage(0x07, 0x13);
    pub const Q: u32 = super::usage(0x07, 0x14);
    pub const R: u32 = super::usage(0x07, 0x15);
    pub const S: u32 = super::usage(0x07, 0x16);
    pub const T: u32 = super::usage(0x07, 0x17);
    pub const U: u32 = super::usage(0x07, 0x18);
    pub const V: u32 = super::usage(0x07, 0x19);
    pub const W: u32 = super::usage(0x07, 0x1A);
    pub const X: u32 = super::usage(0x07, 0x1B);
    pub const Y: u32 = super::usage(0x07, 0x1C);
    pub const Z: u32 = super::usage(0x07, 0x1D);
    /// `1` on the top row.
    pub const N1: u32 = super::usage(0x07, 0x1E);
    pub const N2: u32 = super::usage(0x07, 0x1F);
    pub const N3: u32 = super::usage(0x07, 0x20);
    pub const N4: u32 = super::usage(0x07, 0x21);
    pub const N5: u32 = super::usage(0x07, 0x22);
    pub const N6: u32 = super::usage(0x07, 0x23);
    pub const N7: u32 = super::usage(0x07, 0x24);
    pub const N8: u32 = super::usage(0x07, 0x25);
    pub const N9: u32 = super::usage(0x07, 0x26);
    /// `0` on the top row.
    pub const N0: u32 = super::usage(0x07, 0x27);
    pub const ENTER: u32 = super::usage(0x07, 0x28);
    pub const ESC: u32 = super::usage(0x07, 0x29);
    pub const BACKSPACE: u32 = super::usage(0x07, 0x2A);
    pub const TAB: u32 = super::usage(0x07, 0x2B);
    pub const SPACE: u32 = super::usage(0x07, 0x2C);
    pub const MINUS: u32 = super::usage(0x07, 0x2D);
    pub const EQUAL: u32 = super::usage(0x07, 0x2E);
    pub const LEFT_BRACE: u32 = super::usage(0x07, 0x2F);
    pub const RIGHT_BRACE: u32 = super::usage(0x07, 0x30);
    pub const BACKSLASH: u32 = super::usage(0x07, 0x31);
    /// Non-US `#`/`~` (no plain evdev code — absent from the tables).
    pub const HASH: u32 = super::usage(0x07, 0x32);
    pub const SEMICOLON: u32 = super::usage(0x07, 0x33);
    pub const APOSTROPHE: u32 = super::usage(0x07, 0x34);
    pub const GRAVE: u32 = super::usage(0x07, 0x35);
    pub const COMMA: u32 = super::usage(0x07, 0x36);
    pub const DOT: u32 = super::usage(0x07, 0x37);
    pub const SLASH: u32 = super::usage(0x07, 0x38);
    pub const CAPS_LOCK: u32 = super::usage(0x07, 0x39);
    pub const F1: u32 = super::usage(0x07, 0x3A);
    pub const F2: u32 = super::usage(0x07, 0x3B);
    pub const F3: u32 = super::usage(0x07, 0x3C);
    pub const F4: u32 = super::usage(0x07, 0x3D);
    pub const F5: u32 = super::usage(0x07, 0x3E);
    pub const F6: u32 = super::usage(0x07, 0x3F);
    pub const F7: u32 = super::usage(0x07, 0x40);
    pub const F8: u32 = super::usage(0x07, 0x41);
    pub const F9: u32 = super::usage(0x07, 0x42);
    pub const F10: u32 = super::usage(0x07, 0x43);
    pub const F11: u32 = super::usage(0x07, 0x44);
    pub const F12: u32 = super::usage(0x07, 0x45);
    pub const PRINT_SCREEN: u32 = super::usage(0x07, 0x46);
    pub const SCROLL_LOCK: u32 = super::usage(0x07, 0x47);
    pub const PAUSE: u32 = super::usage(0x07, 0x48);
    pub const INSERT: u32 = super::usage(0x07, 0x49);
    pub const HOME: u32 = super::usage(0x07, 0x4A);
    pub const PAGE_UP: u32 = super::usage(0x07, 0x4B);
    pub const DELETE: u32 = super::usage(0x07, 0x4C);
    pub const END: u32 = super::usage(0x07, 0x4D);
    pub const PAGE_DOWN: u32 = super::usage(0x07, 0x4E);
    pub const RIGHT: u32 = super::usage(0x07, 0x4F);
    pub const LEFT: u32 = super::usage(0x07, 0x50);
    pub const DOWN: u32 = super::usage(0x07, 0x51);
    pub const UP: u32 = super::usage(0x07, 0x52);
    pub const NUM_LOCK: u32 = super::usage(0x07, 0x53);
    pub const KP_SLASH: u32 = super::usage(0x07, 0x54);
    pub const KP_ASTERISK: u32 = super::usage(0x07, 0x55);
    pub const KP_MINUS: u32 = super::usage(0x07, 0x56);
    pub const KP_PLUS: u32 = super::usage(0x07, 0x57);
    pub const KP_ENTER: u32 = super::usage(0x07, 0x58);
    pub const KP1: u32 = super::usage(0x07, 0x59);
    pub const KP2: u32 = super::usage(0x07, 0x5A);
    pub const KP3: u32 = super::usage(0x07, 0x5B);
    pub const KP4: u32 = super::usage(0x07, 0x5C);
    pub const KP5: u32 = super::usage(0x07, 0x5D);
    pub const KP6: u32 = super::usage(0x07, 0x5E);
    pub const KP7: u32 = super::usage(0x07, 0x5F);
    pub const KP8: u32 = super::usage(0x07, 0x60);
    pub const KP9: u32 = super::usage(0x07, 0x61);
    pub const KP0: u32 = super::usage(0x07, 0x62);
    pub const KP_DOT: u32 = super::usage(0x07, 0x63);
    /// Non-US backslash/pipe (evdev's `KEY_102ND`).
    pub const NON_US_BACKSLASH: u32 = super::usage(0x07, 0x64);
    /// Application / compose / menu.
    pub const APPLICATION: u32 = super::usage(0x07, 0x65);
    /// Keyboard power.
    pub const POWER: u32 = super::usage(0x07, 0x66);
    pub const KP_EQUAL: u32 = super::usage(0x07, 0x67);
    pub const F13: u32 = super::usage(0x07, 0x68);
    pub const F14: u32 = super::usage(0x07, 0x69);
    pub const F15: u32 = super::usage(0x07, 0x6A);
    pub const F16: u32 = super::usage(0x07, 0x6B);
    pub const F17: u32 = super::usage(0x07, 0x6C);
    pub const F18: u32 = super::usage(0x07, 0x6D);
    pub const F19: u32 = super::usage(0x07, 0x6E);
    pub const F20: u32 = super::usage(0x07, 0x6F);
    pub const F21: u32 = super::usage(0x07, 0x70);
    pub const F22: u32 = super::usage(0x07, 0x71);
    pub const F23: u32 = super::usage(0x07, 0x72);
    pub const F24: u32 = super::usage(0x07, 0x73);
    // The modifiers — libkeymap's mask bits are these five.
    pub const LEFT_CTRL: u32 = super::usage(0x07, 0xE0);
    pub const LEFT_SHIFT: u32 = super::usage(0x07, 0xE1);
    pub const LEFT_ALT: u32 = super::usage(0x07, 0xE2);
    pub const LEFT_GUI: u32 = super::usage(0x07, 0xE3);
    pub const RIGHT_CTRL: u32 = super::usage(0x07, 0xE4);
    pub const RIGHT_SHIFT: u32 = super::usage(0x07, 0xE5);
    pub const RIGHT_ALT: u32 = super::usage(0x07, 0xE6);
    pub const RIGHT_GUI: u32 = super::usage(0x07, 0xE7);
}

/// Button (`0x09`): the pointer's and the gamepad's buttons. The
/// first three are the mouse's left/right/middle by universal habit.
pub mod button {
    /// The primary button (the mouse's left).
    pub const PRIMARY: u32 = super::usage(0x09, 0x01);
    /// The secondary button (the right).
    pub const SECONDARY: u32 = super::usage(0x09, 0x02);
    /// The tertiary button (the middle).
    pub const TERTIARY: u32 = super::usage(0x09, 0x03);
    /// A fourth button (the wheel-tilt left, the gamepad's extra).
    pub const B4: u32 = super::usage(0x09, 0x04);
    /// A fifth button (the wheel-tilt right).
    pub const B5: u32 = super::usage(0x09, 0x05);
}

/// LED (`0x08`): the standard output elements.
pub mod led {
    pub const NUM_LOCK: u32 = super::usage(0x08, 0x01);
    pub const CAPS_LOCK: u32 = super::usage(0x08, 0x02);
    pub const SCROLL_LOCK: u32 = super::usage(0x08, 0x03);
    pub const COMPOSE: u32 = super::usage(0x08, 0x04);
    pub const KANA: u32 = super::usage(0x08, 0x05);
}

/// Consumer (`0x0C`).
pub mod consumer {
    pub const MUTE: u32 = super::usage(0x0C, 0xE2);
    pub const VOLUME_UP: u32 = super::usage(0x0C, 0xE9);
    pub const VOLUME_DOWN: u32 = super::usage(0x0C, 0xEA);
    /// The horizontal wheel (AC Pan).
    pub const AC_PAN: u32 = super::usage(0x0C, 0x238);
}

/// Digitizer (`0x0D`).
pub mod dg {
    pub const PEN: u32 = super::usage(0x0D, 0x02);
    pub const TOUCH_SCREEN: u32 = super::usage(0x0D, 0x04);
    pub const TOUCH_PAD: u32 = super::usage(0x0D, 0x05);
    pub const STYLUS: u32 = super::usage(0x0D, 0x20);
    pub const FINGER: u32 = super::usage(0x0D, 0x22);
    pub const TIP_PRESSURE: u32 = super::usage(0x0D, 0x30);
    pub const BARREL_PRESSURE: u32 = super::usage(0x0D, 0x31);
    pub const IN_RANGE: u32 = super::usage(0x0D, 0x32);
    pub const TOUCH: u32 = super::usage(0x0D, 0x33);
    pub const TILT_X: u32 = super::usage(0x0D, 0x3D);
    pub const TILT_Y: u32 = super::usage(0x0D, 0x3E);
    pub const TIP_SWITCH: u32 = super::usage(0x0D, 0x42);
    pub const BARREL_SWITCH: u32 = super::usage(0x0D, 0x44);
    pub const ERASER: u32 = super::usage(0x0D, 0x45);
    pub const CONFIDENCE: u32 = super::usage(0x0D, 0x47);
    pub const WIDTH: u32 = super::usage(0x0D, 0x48);
    pub const HEIGHT: u32 = super::usage(0x0D, 0x49);
    pub const CONTACT_ID: u32 = super::usage(0x0D, 0x51);
    pub const CONTACT_COUNT: u32 = super::usage(0x0D, 0x54);
    pub const CONTACT_MAX: u32 = super::usage(0x0D, 0x55);
    pub const BARREL_SWITCH2: u32 = super::usage(0x0D, 0x5A);
}

/// Simulation (`0x02`).
pub mod sim {
    pub const RUDDER: u32 = super::usage(0x02, 0xBA);
    pub const THROTTLE: u32 = super::usage(0x02, 0xBB);
}

/// The nomad vendor page (`0xFF4E`): the lid, the tablet mode, tool
/// selection — what HID has no word for (INPUT.md §3).
pub mod nomad {
    pub const TOOL_PEN: u32 = super::usage(0xFF4E, 0x10);
    pub const TOOL_ERASER: u32 = super::usage(0xFF4E, 0x11);
    pub const TOOL_FINGER: u32 = super::usage(0xFF4E, 0x12);
    pub const TOOL_PALM: u32 = super::usage(0xFF4E, 0x13);
    /// An ABS_MT_TOOL_TYPE report (0 pen, 1 finger, 2 palm).
    pub const TOOL_TYPE: u32 = super::usage(0xFF4E, 0x14);
    /// The lid switch (`SW_LID`).
    pub const LID: u32 = super::usage(0xFF4E, 0x20);
    /// The tablet-mode switch (`SW_TABLET_MODE`).
    pub const TABLET_MODE: u32 = super::usage(0xFF4E, 0x21);
}

/// The **default SAS** (D4): Ctrl+Alt+Del.
pub const DEFAULT_SAS: [u32; 3] = [key::LEFT_CTRL, key::LEFT_ALT, key::DELETE];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_word_composes_and_splits() {
        for (page, id) in [(0x01, 0x30), (0x07, 0xE0), (0x0D, 0x51), (0xFF4E, 0x21), (0x0C, 0x238)] {
            let w = usage(page, id);
            assert_eq!((page_of(w), id_of(w)), (page, id));
        }
    }

    fn page_of(w: u32) -> u16 {
        page(w)
    }
    fn id_of(w: u32) -> u16 {
        id(w)
    }

    #[test]
    fn the_pinned_usages() {
        // The same words linux hid.h carries (checked 2026-12-08
        // against include/linux/hid.h).
        assert_eq!(gd::X, 0x0001_0030);
        assert_eq!(gd::WHEEL, 0x0001_0038);
        assert_eq!(gd::POWER_DOWN, 0x0001_0081);
        assert_eq!(key::A, 0x0007_0004);
        assert_eq!(key::DELETE, 0x0007_004C);
        assert_eq!(key::LEFT_CTRL, 0x0007_00E0);
        assert_eq!(consumer::AC_PAN, 0x000C_0238);
        assert_eq!(dg::TIP_SWITCH, 0x000D_0042);
        assert_eq!(dg::BARREL_SWITCH, 0x000D_0044);
        assert_eq!(dg::ERASER, 0x000D_0045);
        assert_eq!(dg::CONTACT_ID, 0x000D_0051);
        assert_eq!(dg::CONTACT_MAX, 0x000D_0055);
        assert_eq!(sim::RUDDER, 0x0002_00BA);
        assert_eq!(sim::THROTTLE, 0x0002_00BB);
        assert_eq!(DEFAULT_SAS, [0x0007_00E0, 0x0007_00E2, 0x0007_004C]);
    }
}
