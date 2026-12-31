//! The bookkeeping behind the C transport surface (`nomad_session_*`
//! in [`crate::real`], declared in `include/nomad/session.h`).
//!
//! A program in any language that can call C opens a session to a
//! server, then moves the four data words and four capability slots
//! the server's protocol defines; the generated protocol headers
//! (`include/nomad/proto/*.h`) build and read those words. This module
//! is the part of it that needs no kernel: the session table and the
//! reuse of ring address space, so it is tested on the host.

use alloc::vec::Vec;

use crate::errno::Errno;

/// The empty capability slot.
pub const VOID_CAP: u64 = u64::MAX;

/// The address span one session's ring takes.
pub const RING_SPAN: usize = nomad::wire::RING_PAGES * 0x1000;

/// Open sessions by handle, and the ring spans closed sessions left.
pub struct Sessions<S> {
    slots: Vec<Option<(S, usize)>>,
    free_rings: Vec<usize>,
}

impl<S> Default for Sessions<S> {
    fn default() -> Self {
        Self { slots: Vec::new(), free_rings: Vec::new() }
    }
}

impl<S> Sessions<S> {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn is_empty(&self) -> bool {
        self.slots.iter().all(Option::is_none)
    }

    /// Where the next ring goes: a span a closed session left, else
    /// `RING_SPAN` taken from `cursor`, refused past `ceiling`.
    pub fn ring_va(&mut self, cursor: &mut usize, ceiling: usize) -> Result<usize, Errno> {
        if let Some(va) = self.free_rings.pop() {
            return Ok(va);
        }
        let end = cursor.checked_add(RING_SPAN).ok_or(Errno::NoMem)?;
        if end > ceiling {
            return Err(Errno::NoMem);
        }
        let va = *cursor;
        *cursor = end;
        Ok(va)
    }

    /// Returns a span [`ring_va`](Self::ring_va) gave out but no
    /// session took (the connect failed).
    pub fn unused_ring(&mut self, va: usize) {
        self.free_rings.push(va);
    }

    /// Files a connected session; the handle is the lowest free one.
    pub fn insert(&mut self, session: S, ring_va: usize) -> i64 {
        let at = match self.slots.iter().position(Option::is_none) {
            Some(at) => at,
            None => {
                self.slots.push(None);
                self.slots.len() - 1
            }
        };
        self.slots[at] = Some((session, ring_va));
        at as i64
    }

    pub fn get(&mut self, handle: i64) -> Result<&mut S, Errno> {
        let at = usize::try_from(handle).map_err(|_| Errno::BadF)?;
        match self.slots.get_mut(at) {
            Some(Some((session, _))) => Ok(session),
            _ => Err(Errno::BadF),
        }
    }

    /// Takes a session out; its ring span becomes reusable once the
    /// caller has disconnected it.
    pub fn remove(&mut self, handle: i64) -> Result<S, Errno> {
        let at = usize::try_from(handle).map_err(|_| Errno::BadF)?;
        let (session, va) = self.slots.get_mut(at).and_then(Option::take).ok_or(Errno::BadF)?;
        self.free_rings.push(va);
        Ok(session)
    }
}

/// How many capabilities a request moves. They must be packed at the
/// front: the transport sends `caps[0..n]` and a hole would shift every
/// later slot, so `[VOID, x, ..]` is refused rather than reordered.
pub fn cap_count(caps: &[u64; 4]) -> Result<usize, Errno> {
    let n = caps.iter().take_while(|&&c| c != VOID_CAP).count();
    if caps[n..].iter().any(|&c| c != VOID_CAP) {
        return Err(Errno::InVal);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_and_ring_spans_are_reused_after_close() {
        let mut table = Sessions::default();
        let mut cursor = 0x1000_0000;
        let ceiling = cursor + 2 * RING_SPAN;
        let a = table.ring_va(&mut cursor, ceiling).unwrap();
        let b = table.ring_va(&mut cursor, ceiling).unwrap();
        assert_eq!(b, a + RING_SPAN);
        assert_eq!(table.ring_va(&mut cursor, ceiling), Err(Errno::NoMem));
        assert_eq!(table.insert('a', a), 0);
        assert_eq!(table.insert('b', b), 1);
        assert_eq!(table.remove(0), Ok('a'));
        assert_eq!(table.get(0), Err(Errno::BadF));
        assert_eq!(table.remove(0), Err(Errno::BadF));
        assert_eq!(table.get(-1), Err(Errno::BadF));
        let again = table.ring_va(&mut cursor, ceiling).unwrap();
        assert_eq!(again, a);
        assert_eq!(table.insert('c', again), 0);
        assert_eq!(*table.get(1).unwrap(), 'b');

        table.unused_ring(again);
        assert_eq!(table.ring_va(&mut cursor, ceiling), Ok(again));
    }

    #[test]
    fn capabilities_ride_packed_at_the_front() {
        assert_eq!(cap_count(&[VOID_CAP; 4]), Ok(0));
        assert_eq!(cap_count(&[5, 6, VOID_CAP, VOID_CAP]), Ok(2));
        assert_eq!(cap_count(&[5, 6, 7, 8]), Ok(4));
        assert_eq!(cap_count(&[VOID_CAP, 6, VOID_CAP, VOID_CAP]), Err(Errno::InVal));
        assert_eq!(cap_count(&[5, VOID_CAP, 7, VOID_CAP]), Err(Errno::InVal));
    }
}
