//! DISPLAY_ABI — the SRV.Display protocol (DISPLAY.md, the schema
//! `include/proto/display.nidl`). The generated module carries the opcodes,
//! statuses, constants and typed messages. This file only adds the
//! packing of the protocol's composite words, shared by the server and
//! by Rust clients (the compositor).

#![no_std]

mod backend_proto;
mod proto;

pub use proto::*;

/// The private protocol between srv-display and a video card's driver
/// (`include/proto/display_backend.nidl`).
pub mod backend {
    pub use crate::backend_proto::*;
}

/// Bytes per pixel of every format this version knows.
pub const BYTES_PER_PIXEL: u64 = 4;

/// Whether `format` is one an output can show.
pub const fn format_known(format: u64) -> bool {
    format == DISPLAY_FORMAT_XRGB8888 || format == DISPLAY_FORMAT_XBGR8888
}

/// A size word: `width | height << 32`.
pub const fn size_word(width: u32, height: u32) -> u64 {
    width as u64 | (height as u64) << 32
}

/// The width and height of a size word.
pub const fn size_of_word(word: u64) -> (u32, u32) {
    (word as u32, (word >> 32) as u32)
}

/// A rectangle in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    /// The rectangle word: `x | y << 16 | w << 32 | h << 48`.
    pub const fn word(self) -> u64 {
        (self.x as u64 & 0xFFFF)
            | (self.y as u64 & 0xFFFF) << 16
            | (self.w as u64 & 0xFFFF) << 32
            | (self.h as u64 & 0xFFFF) << 48
    }

    /// A rectangle word, read back. Zero is the empty rectangle (the
    /// caller decides that it means "the whole buffer").
    pub const fn from_word(word: u64) -> Self {
        Rect {
            x: (word & 0xFFFF) as u32,
            y: (word >> 16 & 0xFFFF) as u32,
            w: (word >> 32 & 0xFFFF) as u32,
            h: (word >> 48 & 0xFFFF) as u32,
        }
    }

    /// The overlap of two rectangles (`None` when it is empty).
    pub fn intersect(self, other: Rect) -> Option<Rect> {
        let x0 = self.x.max(other.x);
        let y0 = self.y.max(other.y);
        let x1 = (self.x + self.w).min(other.x + other.w);
        let y1 = (self.y + self.h).min(other.y + other.h);
        (x1 > x0 && y1 > y0).then(|| Rect { x: x0, y: y0, w: x1 - x0, h: y1 - y0 })
    }
}

/// The GET_INFO `mode` word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeWord {
    pub width: u32,
    pub height: u32,
    pub format: u64,
    /// FEATURE_* bits.
    pub features: u64,
}

impl ModeWord {
    pub const fn word(self) -> u64 {
        (self.width as u64 & 0xFFFF)
            | (self.height as u64 & 0xFFFF) << 16
            | (self.format & 0xFF) << 32
            | (self.features & 0xFF_FFFF) << 40
    }

    pub const fn from_word(word: u64) -> Self {
        ModeWord {
            width: (word & 0xFFFF) as u32,
            height: (word >> 16 & 0xFFFF) as u32,
            format: word >> 32 & 0xFF,
            features: word >> 40,
        }
    }
}

/// The GET_INFO `revision` word: `generation << 32 | config_revision`.
pub const fn revision_word(generation: u32, config: u32) -> u64 {
    (generation as u64) << 32 | config as u64
}

/// The BUF_CREATE `layout` word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The row stride, in pixels.
    pub pitch: u32,
    /// How many pieces the buffer has.
    pub pieces: u16,
    /// A piece holds `1 << piece_order` pages.
    pub piece_order: u8,
}

impl Layout {
    pub const fn word(self) -> u64 {
        self.pitch as u64 | (self.pieces as u64) << 32 | (self.piece_order as u64) << 48
    }

    pub const fn from_word(word: u64) -> Self {
        Layout {
            pitch: word as u32,
            pieces: (word >> 32) as u16,
            piece_order: (word >> 48) as u8,
        }
    }

    /// The bytes between the starts of two pieces in the client's view.
    pub const fn piece_bytes(self) -> u64 {
        4096 << self.piece_order
    }
}

/// The PRESENT `target` word: `buffer | config_revision << 32`.
pub const fn target_word(buffer: u32, config: u32) -> u64 {
    buffer as u64 | (config as u64) << 32
}

/// The PRESENT_OUTPUT `place` word: `x | y << 14 | w << 28 | h << 42 |
/// output << 56`. 14 bits hold DIMENSION_MAX itself.
pub const fn place_word(output: u32, damage: Rect) -> u64 {
    const M: u64 = 0x3FFF;
    (damage.x as u64 & M)
        | (damage.y as u64 & M) << 14
        | (damage.w as u64 & M) << 28
        | (damage.h as u64 & M) << 42
        | (output as u64 & 0xFF) << 56
}

/// The output and the damage of a `place` word.
pub const fn place_of_word(word: u64) -> (u32, Rect) {
    const M: u64 = 0x3FFF;
    let damage = Rect {
        x: (word & M) as u32,
        y: (word >> 14 & M) as u32,
        w: (word >> 28 & M) as u32,
        h: (word >> 42 & M) as u32,
    };
    ((word >> 56) as u32, damage)
}

/// The CURSOR_SET words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub output: u32,
    /// Zero: no cursor.
    pub buffer: u32,
    /// The image's pixel that lies on the position.
    pub hot: (u32, u32),
    /// The position on the output.
    pub at: (u32, u32),
}

impl Cursor {
    pub const fn words(self) -> (u64, u64) {
        let image = self.buffer as u64
            | (self.output as u64 & 0xFF) << 32
            | (self.hot.0 as u64 & 0xFF) << 40
            | (self.hot.1 as u64 & 0xFF) << 48;
        (image, size_word(self.at.0, self.at.1))
    }

    pub const fn from_words(image: u64, position: u64) -> Self {
        Cursor {
            output: (image >> 32 & 0xFF) as u32,
            buffer: image as u32,
            hot: ((image >> 40 & 0xFF) as u32, (image >> 48 & 0xFF) as u32),
            at: size_of_word(position),
        }
    }
}

/// The PRESENT_STATE `finished` word: `sequence | outcome << 56`.
pub const fn finished_word(sequence: u64, outcome: u64) -> u64 {
    (sequence & (1 << 56) - 1) | outcome << 56
}

/// The sequence and the outcome of a `finished` word.
pub const fn finished_of_word(word: u64) -> (u64, u64) {
    (word & (1 << 56) - 1, word >> 56)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_holds_the_largest_rectangle() {
        let r = Rect { x: 0, y: 8191, w: 8192, h: 8192 };
        assert_eq!(place_of_word(place_word(255, r)), (255, r));
    }

    #[test]
    fn the_words_round_trip() {
        let r = Rect { x: 3, y: 4, w: 640, h: 480 };
        assert_eq!(Rect::from_word(r.word()), r);
        let m = ModeWord { width: 1920, height: 1080, format: 1, features: 3 };
        assert_eq!(ModeWord::from_word(m.word()), m);
        let l = Layout { pitch: 1920, pieces: 4, piece_order: 9 };
        assert_eq!(Layout::from_word(l.word()), l);
        assert_eq!(l.piece_bytes(), 2 << 20);
        assert_eq!(size_of_word(size_word(7, 9)), (7, 9));
        let c = Cursor { output: 8, buffer: 0xFFFF_FF3F, hot: (63, 1), at: (8191, 4000) };
        let (image, position) = c.words();
        assert_eq!(Cursor::from_words(image, position), c);
        assert_eq!(finished_of_word(finished_word(77, DISPLAY_E_DEVICE_LOST)), (77, DISPLAY_E_DEVICE_LOST));
    }

    #[test]
    fn the_brands_are_the_tags() {
        assert_eq!(DISPLAY_SERVICE_BRAND, u32::from_le_bytes(*b"dsrv") as u64);
        assert_eq!(DISPLAY_MASTER_BRAND, u32::from_le_bytes(*b"dmst") as u64);
    }

    #[test]
    fn rectangles_intersect() {
        let a = Rect { x: 0, y: 0, w: 10, h: 10 };
        assert_eq!(a.intersect(Rect { x: 5, y: 5, w: 10, h: 10 }), Some(Rect { x: 5, y: 5, w: 5, h: 5 }));
        assert_eq!(a.intersect(Rect { x: 10, y: 0, w: 1, h: 1 }), None);
    }
}
