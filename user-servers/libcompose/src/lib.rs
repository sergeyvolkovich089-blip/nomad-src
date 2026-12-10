//! libcompose — software composition for the compositor.
//!
//! The frame path on nomad is: a client's `wl_shm` buffer (mapped
//! pinned by the compositor) → this library → a `srv-display` buffer →
//! `PRESENT`. The library knows images, pixel formats, damage regions
//! and three operators:
//!
//! * [`fill`] — a solid color;
//! * [`copy`] — SRC: the source replaces the target, with format
//!   conversion when the two differ;
//! * [`over`] — premultiplied OVER, the Wayland blending rule
//!   (`ARGB8888` is premultiplied by protocol).
//!
//! [`compose`] runs a whole scene over a [`Region`]: the background, then
//! every layer bottom to top, each clipped to the damage.
//!
//! Images live in memory shared with other processes (a client may
//! write its buffer while we read it), so they are raw pointers, never
//! Rust references. Constructing one is the `unsafe` promise that the
//! memory covers `stride * height` pixels for as long as it is used.
//!
//! The pixel loops are scalar, two channels per 32-bit operation; the
//! compiler vectorizes the copy and conversion loops. A hand-written
//! SIMD path can replace [`over_row`] without touching the API.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod region;

pub use region::{Rect, Region};

/// A 32-bit pixel format. The names follow `wl_shm` (and DRM fourcc):
/// the letters list the channels from the most significant byte of the
/// little-endian 32-bit word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// `B, G, R, A` in memory; alpha premultiplied.
    Argb8888,
    /// `B, G, R, X` in memory; opaque.
    Xrgb8888,
    /// `R, G, B, A` in memory; alpha premultiplied.
    Abgr8888,
    /// `R, G, B, X` in memory; opaque.
    Xbgr8888,
}

impl Format {
    /// The `wl_shm.format` code (`argb8888` = 0, `xrgb8888` = 1, the
    /// rest are fourcc codes).
    pub const fn from_wl_shm(code: u32) -> Option<Format> {
        match code {
            0 => Some(Format::Argb8888),
            1 => Some(Format::Xrgb8888),
            0x3432_4241 => Some(Format::Abgr8888), // 'AB24'
            0x3432_4258 => Some(Format::Xbgr8888), // 'XB24'
            _ => None,
        }
    }

    /// The `srv-display` format word (DISPLAY_FORMAT_*): 1 = XRGB8888,
    /// 2 = XBGR8888.
    pub const fn from_display(word: u64) -> Option<Format> {
        match word {
            1 => Some(Format::Xrgb8888),
            2 => Some(Format::Xbgr8888),
            _ => None,
        }
    }

    /// Whether the format carries alpha.
    pub const fn has_alpha(self) -> bool {
        matches!(self, Format::Argb8888 | Format::Abgr8888)
    }

    /// Whether red sits in the low byte (the `*BGR*` order).
    const fn red_low(self) -> bool {
        matches!(self, Format::Abgr8888 | Format::Xbgr8888)
    }
}

/// A source image (read only).
#[derive(Clone, Copy, Debug)]
pub struct Image {
    base: *const u32,
    width: u32,
    height: u32,
    /// The row step, in pixels.
    stride: usize,
    format: Format,
}

/// A target image.
#[derive(Debug)]
pub struct ImageMut {
    base: *mut u32,
    width: u32,
    height: u32,
    stride: usize,
    format: Format,
}

impl Image {
    /// # Safety
    ///
    /// `base` must be 4-byte aligned and readable for `stride * height`
    /// pixels for as long as the image is used. Another process may
    /// write the memory meanwhile: the pixels read are then whatever
    /// was there, never undefined behaviour of this library.
    pub unsafe fn new(base: *const u32, width: u32, height: u32, stride: usize, format: Format) -> Option<Image> {
        (stride >= width as usize && !base.is_null()).then_some(Image { base, width, height, stride, format })
    }

    /// The image from a byte stride (as `wl_shm_pool.create_buffer`
    /// gives it); `None` if the stride is not a whole number of pixels.
    ///
    /// # Safety
    ///
    /// As for [`Image::new`].
    pub unsafe fn with_byte_stride(base: *const u8, width: u32, height: u32, stride: u32, format: Format) -> Option<Image> {
        if !stride.is_multiple_of(4) || !(base as usize).is_multiple_of(4) {
            return None;
        }
        // SAFETY: the caller's contract.
        unsafe { Image::new(base.cast(), width, height, stride as usize / 4, format) }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn format(&self) -> Format {
        self.format
    }

    fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width as i32, self.height as i32)
    }

    fn row(&self, y: u32) -> *const u32 {
        // SAFETY: callers pass y < height; the image covers the row.
        unsafe { self.base.add(y as usize * self.stride) }
    }
}

impl ImageMut {
    /// # Safety
    ///
    /// `base` must be 4-byte aligned and writable for `stride * height`
    /// pixels for as long as the image is used, and nothing else may
    /// write it meanwhile.
    pub unsafe fn new(base: *mut u32, width: u32, height: u32, stride: usize, format: Format) -> Option<ImageMut> {
        (stride >= width as usize && !base.is_null()).then_some(ImageMut { base, width, height, stride, format })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// The same memory as a source.
    pub fn as_image(&self) -> Image {
        Image { base: self.base, width: self.width, height: self.height, stride: self.stride, format: self.format }
    }

    fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width as i32, self.height as i32)
    }

    fn row(&mut self, y: u32) -> *mut u32 {
        // SAFETY: callers pass y < height; the image covers the row.
        unsafe { self.base.add(y as usize * self.stride) }
    }
}

/// A color as `0xAARRGGBB`, premultiplied.
pub type Argb = u32;

/// The pixel word of `color` in `format`.
pub const fn pixel(color: Argb, format: Format) -> u32 {
    let word = if format.red_low() { swap_rb(color) } else { color };
    if format.has_alpha() { word } else { word | 0xFF00_0000 }
}

/// Swaps the red and blue bytes.
#[inline(always)]
const fn swap_rb(p: u32) -> u32 {
    (p & 0xFF00_FF00) | (p >> 16 & 0xFF) | (p & 0xFF) << 16
}

/// `x / 255`, rounded, for `x <= 255 * 255`, on two 16-bit lanes at
/// once (the lanes are `0x00FF00FF`-masked channel products).
#[inline(always)]
const fn div255_pair(x: u32) -> u32 {
    let x = x.wrapping_add(0x0080_0080);
    ((x + (x >> 8 & 0x00FF_00FF)) >> 8) & 0x00FF_00FF
}

/// `src OVER dst` on one premultiplied pixel (the same channel order on
/// both sides).
#[inline(always)]
pub const fn over_pixel(src: u32, dst: u32) -> u32 {
    let inv = 255 - (src >> 24);
    if inv == 0 {
        return src;
    }
    let rb = div255_pair((dst & 0x00FF_00FF) * inv);
    let ag = div255_pair((dst >> 8 & 0x00FF_00FF) * inv);
    // Premultiplied channels never exceed alpha, so the sums fit a byte.
    src.wrapping_add(rb | ag << 8)
}

/// A source pixel in the target's channel order. An opaque source
/// gets alpha 0xFF, so OVER treats it as opaque.
#[inline(always)]
fn reorder(p: u32, from: Format, to: Format) -> u32 {
    let p = if from.red_low() != to.red_low() { swap_rb(p) } else { p };
    if !from.has_alpha() { p | 0xFF00_0000 } else { p }
}

/// A source pixel as SRC writes it: reordered, and with the X byte set
/// when the target has no alpha (the color stays premultiplied).
#[inline(always)]
fn convert(p: u32, from: Format, to: Format) -> u32 {
    let p = reorder(p, from, to);
    if !to.has_alpha() { p | 0xFF00_0000 } else { p }
}

/// One row of OVER: `n` pixels of `src` onto `dst`.
///
/// # Safety
///
/// Both pointers must cover `n` pixels.
#[inline]
pub unsafe fn over_row(dst: *mut u32, src: *const u32, n: usize, from: Format, to: Format) {
    for i in 0..n {
        // SAFETY: the caller's contract.
        unsafe {
            let s = reorder(src.add(i).read(), from, to);
            let a = s >> 24;
            if a == 0xFF {
                dst.add(i).write(s);
            } else if a != 0 || s != 0 {
                dst.add(i).write(over_pixel(s, dst.add(i).read()));
            }
        }
    }
}

/// Fills `rect` (clipped to the image) with `color`.
pub fn fill(dst: &mut ImageMut, rect: Rect, color: Argb) {
    let Some(r) = rect.intersect(dst.bounds()) else { return };
    let word = pixel(color, dst.format);
    for y in r.y..r.y + r.h {
        let row = dst.row(y as u32);
        for x in r.x..r.x + r.w {
            // SAFETY: (x, y) is inside the clipped rectangle.
            unsafe { row.add(x as usize).write(word) };
        }
    }
}

/// Where a source rectangle lands: the image's origin is placed at
/// `(dx, dy)` of the target and `src_rect` (image coordinates) picks the
/// part drawn; the result is clipped to both images and to `clip`.
/// Returns the target rectangle and the source pixel under its corner.
fn place(dst: Rect, src: &Image, src_rect: Rect, dx: i32, dy: i32, clip: Rect) -> Option<(Rect, i32, i32)> {
    let part = src_rect.intersect(src.bounds())?;
    let r = part.translate(dx, dy).intersect(dst)?.intersect(clip)?;
    Some((r, r.x - dx, r.y - dy))
}

/// SRC: copies `src_rect` of `src`, the image's origin at `(dx, dy)` of
/// `dst`, converting the format; only the part inside `clip` is written.
pub fn copy(dst: &mut ImageMut, dx: i32, dy: i32, src: &Image, src_rect: Rect, clip: Rect) {
    let Some((r, sx, sy)) = place(dst.bounds(), src, src_rect, dx, dy, clip) else { return };
    // The same channel order and opacity: a plain copy (an X byte is
    // copied as it is; nothing reads it).
    let same = src.format == dst.format;
    for row in 0..r.h {
        let d = dst.row((r.y + row) as u32);
        let s = src.row((sy + row) as u32);
        // SAFETY: `place` clipped both rows to their images.
        unsafe {
            let (d, s) = (d.add(r.x as usize), s.add(sx as usize));
            if same {
                core::ptr::copy_nonoverlapping(s, d, r.w as usize);
            } else {
                for i in 0..r.w as usize {
                    d.add(i).write(convert(s.add(i).read(), src.format, dst.format));
                }
            }
        }
    }
}

/// OVER: blends `src_rect` of `src`, the image's origin at `(dx, dy)`
/// of `dst`; only the part inside `clip` is written. An opaque source format is a [`copy`].
pub fn over(dst: &mut ImageMut, dx: i32, dy: i32, src: &Image, src_rect: Rect, clip: Rect) {
    if !src.format.has_alpha() {
        return copy(dst, dx, dy, src, src_rect, clip);
    }
    let Some((r, sx, sy)) = place(dst.bounds(), src, src_rect, dx, dy, clip) else { return };
    let (from, to) = (src.format, dst.format);
    for row in 0..r.h {
        let d = dst.row((r.y + row) as u32);
        let s = src.row((sy + row) as u32);
        // SAFETY: `place` clipped both rows to their images.
        unsafe { over_row(d.add(r.x as usize), s.add(sx as usize), r.w as usize, from, to) };
    }
}

/// One surface of a scene.
#[derive(Clone, Copy, Debug)]
pub struct Layer {
    pub image: Image,
    /// Where the image's top-left corner lands on the target.
    pub x: i32,
    pub y: i32,
    /// The client declared the whole surface opaque (`wl_surface.
    /// set_opaque_region`): blend as a copy.
    pub opaque: bool,
}

/// Composes a scene into the damaged part of `dst`: the background,
/// then the layers bottom to top. Pixels outside `damage` are left
/// untouched, so the caller presents exactly `damage`.
pub fn compose(dst: &mut ImageMut, damage: &Region, background: Argb, layers: &[Layer]) {
    for &clip in damage.rects() {
        fill(dst, clip, background);
        for layer in layers {
            let whole = layer.image.bounds();
            if layer.opaque {
                copy(dst, layer.x, layer.y, &layer.image, whole, clip);
            } else {
                over(dst, layer.x, layer.y, &layer.image, whole, clip);
            }
        }
    }
}

#[cfg(test)]
mod tests;
