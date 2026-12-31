//! The [`SharedSource`] seam: where an object's bytes come from.
//!
//! The caller's own authority — unlike SRV.Link's `ImageSource` (whose
//! caps arrive per request), a library lives *inside* the process: its
//! real adapter ([`crate::FsSharedSource`]) speaks the FS protocol with
//! the process's own endpoint cap and maps the file's own pages into a
//! private window (`READ_WINDOW`, docs/fs-abi-v2.md §6). The borrow is
//! the contract: the bytes live as long as the source is mutably
//! borrowed — a mapped window or a stored buffer both satisfy it.

use crate::SharedError;
use alloc::vec::Vec;

/// Where a shared object's bytes come from, by path.
pub trait SharedSource {
    /// Whether immutable file-backed pages can be mapped directly.
    fn shares_file_pages(&self) -> bool { false }

    /// Grant a page from the file most recently opened by `bytes`.
    fn shared_page(&mut self, _offset: u64, _prefix: u64, _len: u64, _execute: bool) -> Result<u64, SharedError> {
        Err(SharedError::Io)
    }

    /// The cap over the current object's file snapshot (byte 0 = file
    /// byte 0), for mapping whole runs of segment pages straight from
    /// it. `None` — no snapshot cap (page grants only).
    fn image_cap(&self) -> Option<u64> {
        None
    }

    /// The whole object at `path`. The borrow is the contract: the
    /// slice lives until the next `bytes`/release call on this source —
    /// the core consumes it fully inside one `open`.
    fn bytes(&mut self, path: &str) -> Result<&[u8], SharedError>;
}

/// The host mock: objects stored per path; an absent path is
/// [`SharedError::NotFound`], a path registered as broken is
/// [`SharedError::Io`] (the refusal mapping is part of the tested
/// surface).
#[derive(Default)]
pub struct TestSource {
    objects: Vec<(alloc::string::String, Vec<u8>)>,
    broken: Vec<alloc::string::String>,
}

impl TestSource {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an object under `path` (overwrites).
    pub fn put(&mut self, path: &str, bytes: &[u8]) {
        let key = alloc::string::String::from(path);
        match self.objects.iter_mut().find(|(p, _)| *p == key) {
            Some((_, buf)) => *buf = bytes.into(),
            None => self.objects.push((key, bytes.into())),
        }
    }

    /// Registers `path` as unresolvable-by-the-backing (`Io`).
    pub fn put_broken(&mut self, path: &str) {
        self.broken.push(alloc::string::String::from(path));
    }
}

impl SharedSource for TestSource {
    fn bytes(&mut self, path: &str) -> Result<&[u8], SharedError> {
        if self.broken.iter().any(|p| p == path) {
            return Err(SharedError::Io);
        }
        let (_, buf) = self
            .objects
            .iter()
            .find(|(p, _)| p == path)
            .ok_or(SharedError::NotFound)?;
        Ok(buf)
    }
}
