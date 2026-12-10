//! The environ store — `getenv`/`setenv`'s own home. There is no
//! environ plane anywhere in nomad (verified: the kernel carries no
//! envp word, the loader's `arg0` is the tranche page alone), so the
//! environment is the **process's own** block inside libposix, seeded
//! by the composition root (`posix_init_full`'s `envp` blob — a
//! C-style NUL-separated `NAME=VALUE` byte row, exactly the shape
//! `main(envp)` reads and `/proc/self/environ` renders back).
//!
//! The store's own honest word: it never reaches another process
//! (no fork/exec plane), never persists past `_exit` — one process,
//! one block, one library. The `envz` discipline (NUL-terminated
//! name, then value) is the glibc shape; the row here keeps it
//! simple and POSIX's own: entries are `NAME=VALUE` strings, the
//! render is NUL-separated pairs.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The process's environment: an ordered row of `NAME=VALUE` pairs
/// (the C world's `environ`'s own order — the first `NAME` a
/// `getenv` meets wins, exactly the POSIX word).
pub struct Environ {
    entries: Vec<String>,
}

impl Environ {
    /// The born store: empty (the composition root seeds it).
    pub fn new() -> Self {
        Environ { entries: Vec::new() }
    }

    /// The birth from a C-style blob: NUL-separated `NAME=VALUE`
    /// bytes (the trailing NUL optional — the parser's own mercy).
    pub fn from_blob(blob: &[u8]) -> Self {
        let mut entries = Vec::new();
        for part in blob.split(|&b| b == 0) {
            if part.is_empty() {
                continue;
            }
            if let Ok(s) = core::str::from_utf8(part) {
                entries.push(s.to_string());
            }
        }
        Environ { entries }
    }

    /// The store's index of `name` (the first match — the POSIX
    /// word: an earlier `NAME` wins).
    fn index_of(&self, name: &str) -> Option<usize> {
        let prefix_len = name.len();
        self.entries.iter().position(|e| {
            e.len() > prefix_len
                && e.as_bytes()[prefix_len] == b'='
                && &e.as_bytes()[..prefix_len] == name.as_bytes()
        })
    }

    /// The fork marker row ([`crate::task::FORK_MARK_ENV`] =
    /// `LIBPOSIX_FORK_PID=<parent pid>`): the fork relay's own
    /// protocol word. The child's birth parses and **strips** it (a
    /// protocol row, never user data — `getenv` never sees it), the
    /// marker arms the api layer's one-shot `fork()` latch. `None` =
    /// no marker (a plain birth, not a fork-child).
    pub fn take_fork_mark(&mut self) -> Option<u64> {
        let row = self.get(crate::task::FORK_MARK_ENV)?;
        let parent = row.parse::<u64>().ok()?;
        self.unset(crate::task::FORK_MARK_ENV);
        Some(parent)
    }

    /// `getenv(3)`: the value, or `None` (the C shim's own NULL).
    pub fn get(&self, name: &str) -> Option<&str> {
        let i = self.index_of(name)?;
        Some(&self.entries[i][name.len() + 1..])
    }

    /// `setenv(3)`: set (or overwrite) one pair. The name must not
    /// hold `=` or be empty (`EINVAL`'s own word — the caller
    /// translates).
    pub fn set(&mut self, name: &str, value: &str) -> Result<(), ()> {
        if name.is_empty() || name.contains('=') {
            return Err(());
        }
        let pair = format!("{name}={value}");
        match self.index_of(name) {
            Some(i) => self.entries[i] = pair,
            None => self.entries.push(pair),
        }
        Ok(())
    }

    /// `unsetenv(3)`: drop every `NAME=` pair (a missing name is a
    /// plain success — POSIX's own word).
    pub fn unset(&mut self, name: &str) {
        self.entries.retain(|e| {
            !e.as_bytes()
                .strip_prefix(name.as_bytes())
                .is_some_and(|rest| rest.starts_with(b"="))
        });
    }

    /// `putenv(3)`'s own discipline: the string IS the pair (`NAME=`
    /// prefix rules, the entry moved whole into the store).
    pub fn put(&mut self, pair: &str) -> Result<(), ()> {
        let Some(eq) = pair.find('=') else {
            return Err(());
        };
        if eq == 0 {
            return Err(());
        }
        let name = &pair[..eq];
        let owned = pair.to_string();
        match self.index_of(name) {
            Some(i) => self.entries[i] = owned,
            None => self.entries.push(owned),
        }
        Ok(())
    }

    /// `clearenv(3)`'s own word.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// The entries as owned rows (the spawn request's envp word — a
    /// fork relay's marker row rides with them until the child's
    /// birth strips it; the composition root's seed path).
    pub fn rows(&self) -> Vec<String> {
        self.entries.clone()
    }

    /// The render: NUL-separated pairs, no trailing NUL (the
    /// `environ`'s own row — `/proc/self/environ` appends the final
    /// NUL on its side).
    pub fn render(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for e in &self.entries {
            out.extend_from_slice(e.as_bytes());
            out.push(0);
        }
        out
    }

    /// The entries (the count `environ`'s caller reads).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// The empty word.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for Environ {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The blob birth and the render's round trip.
    #[test]
    fn the_blob_birthes_the_store() {
        let e = Environ::from_blob(b"HOME=/\0PATH=/bin\0");
        assert_eq!(e.get("HOME"), Some("/"));
        assert_eq!(e.get("PATH"), Some("/bin"));
        assert_eq!(e.get("NOPE"), None);
        assert_eq!(e.render(), b"HOME=/\0PATH=/bin\0".to_vec());
    }

    /// setenv overwrites, unsetenv drops, a missing unset is success,
    /// the bad names refuse.
    #[test]
    fn the_mutating_words() {
        let mut e = Environ::new();
        e.set("A", "1").unwrap();
        e.set("B", "2").unwrap();
        e.set("A", "3").unwrap();
        assert_eq!(e.get("A"), Some("3"));
        assert_eq!(e.len(), 2);
        assert!(e.set("", "x").is_err());
        assert!(e.set("x=y", "z").is_err());
        e.unset("A");
        assert_eq!(e.get("A"), None);
        e.unset("A"); // a plain success
        e.put("B=9").unwrap();
        assert_eq!(e.get("B"), Some("9"));
        assert!(e.put("noeq").is_err());
        e.clear();
        assert!(e.is_empty());
    }

    /// The fork marker row: parsed, stripped, armed — a plain birth
    /// answers None, a malformed row answers None and KEEPS the row
    /// (a broken protocol word is never silently eaten).
    #[test]
    fn the_fork_marker_row() {
        let mut e = Environ::from_blob(b"HOME=/\0LIBPOSIX_FORK_PID=42\0");
        assert_eq!(e.take_fork_mark(), Some(42));
        assert_eq!(e.get(crate::task::FORK_MARK_ENV), None); // stripped
        assert_eq!(e.get("HOME"), Some("/")); // the rest rides
        assert_eq!(e.take_fork_mark(), None); // once — the latch is one-shot
        let mut plain = Environ::from_blob(b"A=1\0");
        assert_eq!(plain.take_fork_mark(), None);
        let mut bad = Environ::from_blob(b"LIBPOSIX_FORK_PID=x\0");
        assert_eq!(bad.take_fork_mark(), None);
        assert_eq!(bad.get(crate::task::FORK_MARK_ENV), Some("x"));
    }
}
