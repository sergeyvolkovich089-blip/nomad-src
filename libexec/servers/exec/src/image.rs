//! What a launch costs, worked out apart from the calls that spend it: the
//! pages of an image that need no copy, and a program's share of memory.

use core::ops::Range;

const PAGE: u64 = 4096;

/// The link addresses of a read-only segment's whole file pages: these go
/// into the child as they are, lent by the cache or given out of the read
/// buffer. The pages at its ends
/// hold a neighbour's bytes too and are copied. `None`: nothing to give.
pub fn whole_pages(seg: &elfobj::Segment) -> Option<Range<u64>> {
    if seg.kind == elfobj::KIND_RW || seg.vaddr % PAGE != seg.file_off % PAGE {
        return None;
    }
    let from = seg.vaddr.checked_next_multiple_of(PAGE)?;
    let end = seg.vaddr.checked_add(seg.filesz)? / PAGE * PAGE;
    (from < end).then_some(from..end)
}

/// What is left of `[0, len)` once `gone` was taken out, in order.
pub fn gaps(len: usize, gone: &mut [Range<usize>], mut each: impl FnMut(Range<usize>)) {
    gone.sort_unstable_by_key(|r| r.start);
    let mut at = 0;
    for r in gone.iter() {
        if at < r.start {
            each(at..r.start);
        }
        at = at.max(r.end);
    }
    if at < len {
        each(at..len);
    }
}

/// The pages a program gets when its manifest asks for nothing: 64 MiB.
pub const SHARE_PAGES: usize = 64 << 8;
const SHARE_MIN_PAGES: usize = 512;
/// What a launch always leaves the launcher: 4 MiB, so that a shell never
/// runs out of scratch pages.
const HEADROOM_PAGES: usize = 1024;

/// The most pages a program and all it starts may hold: `memory` is its
/// manifest's word (MiB, 0 — none). A desktop's ceiling is its launcher's.
pub fn most_pages(memory: u32, desktop: bool) -> usize {
    if desktop { usize::MAX } else { SHARE_PAGES.max((memory as usize) << 8) }
}

/// What a program leaves its launcher of the `left` pages there are, however
/// much it and those under it want: a 64th, 4 to 64 MiB. Each launch down the
/// line adds its own, so the shell outlives the compiler that took the rest.
/// `None`: the launcher is too poor to have others under it.
pub fn keep(left: usize) -> Option<usize> {
    (left >= HEADROOM_PAGES + SHARE_MIN_PAGES).then(|| (left / 64).clamp(HEADROOM_PAGES, 16 * HEADROOM_PAGES))
}

/// A desktop's program gets pages of its own of the `left`: up to `most`, and
/// never more than half. One window's compiler does not starve the others.
/// `None`: the launcher is too poor to split.
pub fn share(left: usize, most: usize) -> Option<usize> {
    let spare = left.saturating_sub(HEADROOM_PAGES);
    (spare >= SHARE_MIN_PAGES).then(|| (spare / 2).min(most).max(SHARE_MIN_PAGES))
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use alloc::vec::Vec;

    fn seg(kind: u64, file_off: u64, vaddr: u64, filesz: u64) -> elfobj::Segment {
        elfobj::Segment { file_off, vaddr, filesz, memsz: filesz, kind }
    }

    #[test]
    fn only_whole_read_only_pages_are_given() {
        let rx = elfobj::KIND_RX;
        assert_eq!(whole_pages(&seg(rx, 0x1000, 0x2000, 0x3000)), Some(0x2000..0x5000));
        assert_eq!(whole_pages(&seg(rx, 0x1234, 0x2234, 0x3000)), Some(0x3000..0x5000));
        assert_eq!(whole_pages(&seg(rx, 0x1000, 0x2000, 0x1fff)), Some(0x2000..0x3000));
        assert_eq!(whole_pages(&seg(rx, 0x1800, 0x2800, 0x1000)), None);
        assert_eq!(whole_pages(&seg(rx, 0x1000, 0x2010, 0x3000)), None, "not page for page");
        assert_eq!(whole_pages(&seg(elfobj::KIND_RW, 0x1000, 0x2000, 0x3000)), None);
        assert_eq!(whole_pages(&seg(rx, 0xfff, u64::MAX, 0x3000)), None);
    }

    #[test]
    fn gaps_are_what_was_not_given() {
        let left = |len, gone: &[Range<usize>]| {
            let mut out = Vec::new();
            gaps(len, &mut gone.to_vec(), |r| out.push((r.start, r.end)));
            out
        };
        assert_eq!(left(10, &[]), [(0, 10)]);
        assert_eq!(left(0, &[]), []);
        assert_eq!(left(10, &[6..8, 1..3]), [(0, 1), (3, 6), (8, 10)]);
        assert_eq!(left(10, &[0..4, 4..10]), []);
    }

    #[test]
    fn a_launcher_keeps_enough_to_go_on() {
        assert_eq!(keep(HEADROOM_PAGES + SHARE_MIN_PAGES - 1), None);
        assert_eq!(keep(HEADROOM_PAGES + SHARE_MIN_PAGES), Some(HEADROOM_PAGES));
        assert_eq!(keep(1 << 19), Some(1 << 13), "of 2 GiB, 32 MiB");
        assert_eq!(keep(usize::MAX), Some(16 * HEADROOM_PAGES));
    }

    #[test]
    fn a_share_is_half_at_most() {
        assert_eq!(share(HEADROOM_PAGES + SHARE_MIN_PAGES - 1, SHARE_PAGES), None);
        assert_eq!(share(1 << 20, most_pages(0, false)), Some(SHARE_PAGES));
        assert_eq!(share(1 << 20, most_pages(1024, false)), Some(1024 << 8));
        assert_eq!(share(1 << 18, most_pages(1024, false)), Some(((1 << 18) - HEADROOM_PAGES) / 2));
        assert_eq!(share(1 << 20, most_pages(1, false)), Some(SHARE_PAGES), "an ask only raises it");
        assert_eq!(share(1 << 20, most_pages(0, true)), Some(((1 << 20) - HEADROOM_PAGES) / 2));
    }
}
