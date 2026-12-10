extern crate std;

use super::*;
use std::vec;
use std::vec::Vec;

/// An owned test image.
struct Buf {
    px: Vec<u32>,
    w: u32,
    h: u32,
    stride: usize,
    format: Format,
}

impl Buf {
    fn new(w: u32, h: u32, stride: usize, format: Format, fill: u32) -> Buf {
        Buf { px: vec![fill; stride * h as usize], w, h, stride, format }
    }

    fn image(&self) -> Image {
        unsafe { Image::new(self.px.as_ptr(), self.w, self.h, self.stride, self.format) }.unwrap()
    }

    fn image_mut(&mut self) -> ImageMut {
        unsafe { ImageMut::new(self.px.as_mut_ptr(), self.w, self.h, self.stride, self.format) }.unwrap()
    }

    fn at(&self, x: usize, y: usize) -> u32 {
        self.px[y * self.stride + x]
    }
}

const ALL: Rect = Rect::new(i32::MIN / 2, i32::MIN / 2, i32::MAX, i32::MAX);

#[test]
fn over_matches_the_float_formula() {
    // Every alpha against a few destinations, premultiplied sources.
    for a in 0..=255u32 {
        for &d in &[0u32, 0xFF_80_40_20, 0xFF_FF_FF_FF, 0x80_40_20_10] {
            let c = a / 2; // a premultiplied channel (<= alpha)
            let s = a << 24 | c << 16 | c << 8 | c;
            let got = over_pixel(s, d);
            for shift in [0, 8, 16, 24] {
                let (sc, dc) = ((s >> shift & 0xFF) as f64, (d >> shift & 0xFF) as f64);
                let want = sc + dc * (255.0 - a as f64) / 255.0;
                let g = (got >> shift & 0xFF) as f64;
                assert!((g - want).abs() <= 1.0, "a={a} d={d:#x} shift={shift}: {g} vs {want}");
            }
        }
    }
    assert_eq!(over_pixel(0xFF_11_22_33, 0xFF_FF_FF_FF), 0xFF_11_22_33, "opaque replaces");
    assert_eq!(over_pixel(0, 0xFF_12_34_56), 0xFF_12_34_56, "transparent keeps");
}

#[test]
fn copy_converts_and_honours_strides_and_clips() {
    // An ABGR source (R in the low byte) onto an XRGB target.
    let mut src = Buf::new(4, 3, 6, Format::Abgr8888, 0);
    for y in 0..3 {
        for x in 0..4 {
            src.px[y * 6 + x] = 0x80_00_00_00 | (y * 4 + x) as u32; // red = index
        }
    }
    let mut dst = Buf::new(10, 8, 12, Format::Xrgb8888, 0xDEAD_BEEF);
    let mut d = dst.image_mut();
    copy(&mut d, 5, 6, &src.image(), Rect::new(0, 0, 4, 3), ALL);
    // Rows 6 and 7 only (the target is 8 tall), columns 5..9.
    assert_eq!(dst.at(5, 6), 0xFF_00_00_00, "red moved to the high byte, X set");
    assert_eq!(dst.at(6, 6), 0xFF_01_00_00);
    assert_eq!(dst.at(8, 7), 0xFF_07_00_00);
    assert_eq!(dst.at(9, 6), 0xDEAD_BEEF, "past the source's width");
    assert_eq!(dst.at(5, 5), 0xDEAD_BEEF, "above the placement");
    // A clip cuts it further; a sub-rectangle picks part of the image.
    let mut dst = Buf::new(10, 10, 10, Format::Abgr8888, 0);
    let mut d = dst.image_mut();
    copy(&mut d, 0, 0, &src.image(), Rect::new(1, 1, 2, 2), Rect::new(0, 0, 2, 10));
    assert_eq!(dst.at(1, 1), 0x80_00_00_05, "same order: a plain copy, alpha kept");
    assert_eq!(dst.at(2, 1), 0, "clipped at x = 2");
    assert_eq!(dst.at(0, 0), 0, "outside the source rectangle");
}

#[test]
fn over_blends_and_skips_transparent() {
    let mut src = Buf::new(2, 1, 2, Format::Argb8888, 0);
    src.px[0] = 0x80_40_00_00; // half-transparent dark red
    src.px[1] = 0; // fully transparent
    let mut dst = Buf::new(2, 1, 2, Format::Xrgb8888, 0xFF_00_00_FF);
    let mut d = dst.image_mut();
    over(&mut d, 0, 0, &src.image(), Rect::new(0, 0, 2, 1), ALL);
    assert_eq!(dst.at(0, 0), 0xFF_40_00_7F);
    assert_eq!(dst.at(1, 0), 0xFF_00_00_FF);
    // An opaque format never blends.
    let xsrc = Buf::new(1, 1, 1, Format::Xrgb8888, 0x00_11_22_33);
    over(&mut d, 0, 0, &xsrc.image(), Rect::new(0, 0, 1, 1), ALL);
    assert_eq!(dst.at(0, 0) & 0xFF_FF_FF, 0x11_22_33, "X to X: a copy, the X byte unspecified");
    // An opaque source onto an alpha target becomes opaque.
    let mut adst = Buf::new(1, 1, 1, Format::Abgr8888, 0);
    let mut d = adst.image_mut();
    over(&mut d, 0, 0, &xsrc.image(), Rect::new(0, 0, 1, 1), ALL);
    assert_eq!(adst.at(0, 0), 0xFF_33_22_11);
}

#[test]
fn negative_placements_clip() {
    let src = Buf::new(4, 4, 4, Format::Xrgb8888, 0xFF_00_FF_00);
    let mut dst = Buf::new(4, 4, 4, Format::Xrgb8888, 0);
    let mut d = dst.image_mut();
    copy(&mut d, -2, -3, &src.image(), Rect::new(0, 0, 4, 4), ALL);
    assert_eq!(dst.at(1, 0), 0xFF_00_FF_00);
    assert_eq!(dst.at(2, 0), 0);
    assert_eq!(dst.at(0, 1), 0);
}

#[test]
fn regions_stay_disjoint_and_cover_the_union() {
    let mut r = Region::new();
    r.add(Rect::new(0, 0, 10, 10));
    r.add(Rect::new(5, 5, 10, 10));
    r.add(Rect::new(2, 2, 3, 3)); // already covered
    assert_eq!(r.area(), 100 + 100 - 25);
    let rects = r.rects();
    for (i, a) in rects.iter().enumerate() {
        for b in &rects[i + 1..] {
            assert!(a.intersect(*b).is_none(), "{a:?} overlaps {b:?}");
        }
    }
    assert!(r.contains_point(14, 14) && !r.contains_point(14, 0));
    assert_eq!(r.bounds(), Rect::new(0, 0, 15, 15));
    // A big rectangle swallows the small pieces.
    r.add(Rect::new(-1, -1, 20, 20));
    assert_eq!(r.rects(), &[Rect::new(-1, -1, 20, 20)]);
    r.intersect_rect(Rect::new(0, 0, 4, 4));
    assert_eq!(r.rects(), &[Rect::new(0, 0, 4, 4)]);
}

#[test]
fn a_crowded_region_becomes_its_bounds() {
    let mut r = Region::new();
    for i in 0..(Region::MAX_RECTS as i32 + 1) {
        r.add(Rect::new(i * 3, 0, 1, 1));
    }
    assert_eq!(r.rects().len(), 1);
    assert_eq!(r.bounds(), Rect::new(0, 0, Region::MAX_RECTS as i32 * 3 + 1, 1));
}

#[test]
fn compose_touches_only_the_damage() {
    let mut out = Buf::new(8, 8, 8, Format::Xrgb8888, 0x1234_5678);
    let window = Buf::new(4, 4, 4, Format::Argb8888, 0xFF_FF_00_00);
    let glass = Buf::new(8, 1, 8, Format::Argb8888, 0x80_00_00_80);
    let layers = [
        Layer { image: window.image(), x: 2, y: 2, opaque: false },
        Layer { image: glass.image(), x: 0, y: 3, opaque: false },
    ];
    let damage = Region::from_rect(Rect::new(0, 0, 8, 4));
    let mut d = out.image_mut();
    compose(&mut d, &damage, 0xFF_00_00_00, &layers);
    assert_eq!(out.at(0, 0), 0xFF_00_00_00, "background");
    assert_eq!(out.at(2, 2), 0xFF_FF_00_00, "the window");
    assert_eq!(out.at(2, 3), over_pixel(0x80_00_00_80, 0xFF_FF_00_00), "glass over the window");
    assert_eq!(out.at(0, 3), 0xFF_00_00_80, "glass over the background");
    assert_eq!(out.at(2, 4), 0x1234_5678, "outside the damage");
}

#[test]
fn formats_map_from_the_protocols() {
    assert_eq!(Format::from_wl_shm(0), Some(Format::Argb8888));
    assert_eq!(Format::from_wl_shm(1), Some(Format::Xrgb8888));
    assert_eq!(Format::from_display(2), Some(Format::Xbgr8888));
    assert_eq!(pixel(0x00_11_22_33, Format::Xbgr8888), 0xFF_33_22_11);
    assert_eq!(Format::from_wl_shm(0x3432_5258), None, "XR24 is spelled 1 on wl_shm");
}
