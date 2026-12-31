//! Capabilities that carry their own kind.
//!
//! The kernel addresses a cap by `(handle, kind)`: the owned table and
//! the reference table are separate, and **their index spaces overlap**
//! (an owned frame and a referenced frame can both be
//! `0x0003_0000_0000_0005`). A bare handle therefore does not say which
//! cap it is, and an oracle that guesses the kind from the number (the
//! old `owned_caps` registries in dev, fs and exec) picks the wrong
//! table whenever two numbers collide: the bug that sliced a pool page
//! instead of the ECAM window.
//!
//! [`Cap`] fixes the kind at the cap's birth and keeps it with the
//! handle:
//!
//! * a syscall that **creates** an object (`MEM_ALLOC`, `AS_CREATE`,
//!   `RESOURCE_CLAIM`, `DEVICE_REGISTER`, `TASK_CREATE`, …) returns an
//!   owned cap: [`Cap::owned`];
//! * a cap that **arrives** (a tranche entry, a reply's cap train, a
//!   `CAP_MINT` result) is a reference: [`Cap::reference`].
//!
//! A `Cap` is also a word ([`Cap::word`] / [`Cap::from_word`]): the
//! servers' seams speak `u64` cap words, and the kind rides inside the
//! word as [`OWNED_TAG`]: a bit no kernel handle uses (the kernel's
//! handle is `type << 48 | index`, with fewer than 16 types). An
//! untagged word is a reference: everything that arrives from outside
//! is one, so only the server's own births need tagging. The tag never
//! reaches the kernel: [`Cap::handle`] strips it.

use crate::abi::CapKind;
use crate::cap::CapHandle;

/// The userspace-only bit marking an owned cap inside a cap word.
pub const OWNED_TAG: u64 = 1 << 62;

/// The "no cap" word of every wire (`u64::MAX`), kept as-is.
pub const VOID: u64 = u64::MAX;

/// A capability with its kind: the handle plus the table it lives in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Cap(u64);

impl Cap {
    /// The void cap (no cap at all).
    pub const VOID: Cap = Cap(VOID);

    /// An owned cap: the handle a creating syscall returned.
    pub const fn owned(handle: usize) -> Cap {
        Cap((handle as u64 & !OWNED_TAG) | OWNED_TAG)
    }

    /// A reference: a handle that arrived (tranche, reply, mint).
    pub const fn reference(handle: usize) -> Cap {
        Cap(handle as u64 & !OWNED_TAG)
    }

    /// A cap with an explicit kind.
    pub const fn new(handle: usize, kind: CapKind) -> Cap {
        match kind {
            CapKind::Owned => Cap::owned(handle),
            CapKind::Ref => Cap::reference(handle),
        }
    }

    /// A cap word back into a cap (untagged words are references).
    pub const fn from_word(word: u64) -> Cap {
        Cap(word)
    }

    /// The cap as a seam/wire word (the kind rides in [`OWNED_TAG`]).
    pub const fn word(self) -> u64 {
        self.0
    }

    /// Whether this is the void cap.
    pub const fn is_void(self) -> bool {
        self.0 == VOID
    }

    /// The kernel handle (the tag stripped).
    pub const fn handle(self) -> CapHandle {
        if self.0 == VOID {
            return CapHandle(VOID as usize);
        }
        CapHandle((self.0 & !OWNED_TAG) as usize)
    }

    /// The raw kernel handle word (the tag stripped).
    pub const fn raw(self) -> u64 {
        self.handle().0 as u64
    }

    /// The table the kernel resolves this cap in.
    pub const fn kind(self) -> CapKind {
        if self.0 != VOID && self.0 & OWNED_TAG != 0 {
            CapKind::Owned
        } else {
            CapKind::Ref
        }
    }

    /// Whether the cap is owned (the creator's own record).
    pub const fn is_owned(self) -> bool {
        matches!(self.kind(), CapKind::Owned)
    }
}

impl Cap {
    /// The rights this cap actually holds, as the kernel reports them
    /// (`CAP_INFO`): an owned cap holds its type's whole set, a
    /// reference its own narrowing. `None` — the kernel does not know
    /// the cap (gone, or never ours). The way to mint "everything this
    /// cap can give" without restating the kernel's per-type sets.
    pub fn rights(self) -> Option<crate::cap::Rights> {
        if self.is_void() {
            return None;
        }
        let mut buf = [0u8; 32];
        match crate::cap::cap_info(self.handle(), self.kind(), buf.as_mut_ptr() as usize, buf.len()) {
            crate::SysResult::Ok(n) if n >= 16 => {}
            _ => return None,
        }
        let info = crate::cap::parse_cap_info(&buf);
        crate::cap::Rights::from_bits(info.rights_kind as u32)
    }
}

/// The kernel handle a cap word names (the tag stripped).
pub const fn handle_of(word: u64) -> CapHandle {
    Cap::from_word(word).handle()
}

/// The kind a cap word carries (untagged: a reference).
pub const fn kind_of(word: u64) -> CapKind {
    Cap::from_word(word).kind()
}

/// The word for an owned handle a creating syscall returned.
pub const fn owned_word(handle: usize) -> u64 {
    Cap::owned(handle).word()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colliding_numbers_stay_distinct_caps() {
        // The bug: an owned frame and a referenced frame with the same
        // kernel handle. Their caps differ, and each resolves in its
        // own table.
        let h = 0x0003_0000_0000_0005usize;
        let owned = Cap::owned(h);
        let reference = Cap::reference(h);
        assert_ne!(owned, reference);
        assert_eq!(owned.handle(), CapHandle(h));
        assert_eq!(reference.handle(), CapHandle(h));
        assert!(matches!(owned.kind(), CapKind::Owned));
        assert!(matches!(reference.kind(), CapKind::Ref));
    }

    #[test]
    fn words_round_trip_and_untagged_is_a_reference() {
        let h = 0x0007_0000_0000_0002usize;
        assert_eq!(Cap::from_word(Cap::owned(h).word()), Cap::owned(h));
        assert!(matches!(kind_of(h as u64), CapKind::Ref));
        assert!(matches!(kind_of(owned_word(h)), CapKind::Owned));
        assert_eq!(handle_of(owned_word(h)), CapHandle(h));
        // The tag never collides with a kernel handle's type field.
        assert_eq!(CapHandle::new(15, 0xFFFF).0 as u64 & OWNED_TAG, 0);
    }

    #[test]
    fn void_stays_void() {
        assert!(Cap::VOID.is_void());
        assert!(Cap::from_word(VOID).is_void());
        assert!(matches!(Cap::VOID.kind(), CapKind::Ref));
        assert_eq!(Cap::VOID.handle(), CapHandle(VOID as usize));
    }
}
