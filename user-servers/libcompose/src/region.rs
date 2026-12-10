//! Rectangles and damage regions.
//!
//! A [`Region`] is a set of pixels kept as non-overlapping rectangles,
//! so composing over it touches every damaged pixel exactly once. It is
//! a damage tracker, not a general region algebra: past
//! [`Region::MAX_RECTS`] pieces it collapses to its bounding box, which
//! repaints a little more and never less.

use alloc::vec::Vec;

/// A rectangle in pixels; `w` and `h` are positive for a non-empty one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Rect {
        Rect { x, y, w, h }
    }

    pub const fn is_empty(&self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    const fn right(&self) -> i32 {
        self.x.saturating_add(self.w)
    }

    const fn bottom(&self) -> i32 {
        self.y.saturating_add(self.h)
    }

    /// The overlap, `None` when empty.
    pub fn intersect(self, other: Rect) -> Option<Rect> {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        let r = self.right().min(other.right());
        let b = self.bottom().min(other.bottom());
        (r > x && b > y && !self.is_empty() && !other.is_empty()).then(|| Rect::new(x, y, r - x, b - y))
    }

    /// The same rectangle moved by `(dx, dy)`.
    pub const fn translate(self, dx: i32, dy: i32) -> Rect {
        Rect::new(self.x.saturating_add(dx), self.y.saturating_add(dy), self.w, self.h)
    }

    /// The smallest rectangle holding both.
    pub fn union_bounds(self, other: Rect) -> Rect {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        Rect::new(x, y, self.right().max(other.right()) - x, self.bottom().max(other.bottom()) - y)
    }

    /// Whether `other` lies wholly inside.
    pub fn contains(&self, other: &Rect) -> bool {
        other.is_empty()
            || (other.x >= self.x && other.y >= self.y && other.right() <= self.right() && other.bottom() <= self.bottom())
    }

    /// `self` minus `cut`, as up to four rectangles (top, bottom, left,
    /// right bands).
    fn subtract(self, cut: Rect, out: &mut Vec<Rect>) {
        let Some(c) = self.intersect(cut) else {
            out.push(self);
            return;
        };
        let pieces = [
            Rect::new(self.x, self.y, self.w, c.y - self.y),
            Rect::new(self.x, c.bottom(), self.w, self.bottom() - c.bottom()),
            Rect::new(self.x, c.y, c.x - self.x, c.h),
            Rect::new(c.right(), c.y, self.right() - c.right(), c.h),
        ];
        out.extend(pieces.into_iter().filter(|p| !p.is_empty()));
    }
}

/// A set of pixels as non-overlapping rectangles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Region {
    rects: Vec<Rect>,
}

impl Region {
    /// Past this many pieces the region becomes its bounding box.
    pub const MAX_RECTS: usize = 32;

    pub const fn new() -> Region {
        Region { rects: Vec::new() }
    }

    /// One rectangle.
    pub fn from_rect(r: Rect) -> Region {
        let mut region = Region::new();
        region.add(r);
        region
    }

    pub fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    pub fn clear(&mut self) {
        self.rects.clear();
    }

    /// The pieces (non-overlapping).
    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    /// The bounding box (empty for an empty region).
    pub fn bounds(&self) -> Rect {
        self.rects.iter().fold(Rect::default(), |b, r| b.union_bounds(*r))
    }

    /// The pixel count.
    pub fn area(&self) -> u64 {
        self.rects.iter().map(|r| r.w as u64 * r.h as u64).sum()
    }

    /// Adds a rectangle: only its part not yet covered is stored.
    pub fn add(&mut self, r: Rect) {
        if r.is_empty() || self.rects.iter().any(|e| e.contains(&r)) {
            return;
        }
        // The pieces that swallow nothing new go; the new rectangle is
        // cut by the rest.
        self.rects.retain(|e| !r.contains(e));
        let mut fresh = alloc::vec![r];
        for e in &self.rects {
            let mut next = Vec::with_capacity(fresh.len() + 3);
            for piece in fresh {
                piece.subtract(*e, &mut next);
            }
            fresh = next;
            if fresh.is_empty() {
                return;
            }
        }
        self.rects.extend(fresh);
        if self.rects.len() > Self::MAX_RECTS {
            let b = self.bounds();
            self.rects.clear();
            self.rects.push(b);
        }
    }

    /// Adds every piece of another region.
    pub fn add_region(&mut self, other: &Region) {
        for &r in &other.rects {
            self.add(r);
        }
    }

    /// Keeps only the part inside `clip`.
    pub fn intersect_rect(&mut self, clip: Rect) {
        self.rects = self.rects.iter().filter_map(|r| r.intersect(clip)).collect();
    }

    /// The region moved by `(dx, dy)` (a surface's damage to output
    /// coordinates).
    pub fn translate(&mut self, dx: i32, dy: i32) {
        for r in &mut self.rects {
            *r = r.translate(dx, dy);
        }
    }

    /// Whether a point is inside.
    pub fn contains_point(&self, x: i32, y: i32) -> bool {
        self.rects.iter().any(|r| x >= r.x && y >= r.y && x < r.right() && y < r.bottom())
    }
}
