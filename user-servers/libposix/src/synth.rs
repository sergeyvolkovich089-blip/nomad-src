//! The directories of `/dev` and `/proc`: no server holds them, their
//! entries come from [`DevFs`] and [`ProcFs`].

use crate::devfs::DevFs;
use crate::errno::Errno;
use crate::file::{Cx, FileOps, Ready};
use crate::procfs::ProcFs;
use crate::stat::{S_IFDIR, Stat};
use crate::table::OpenFile;
use crate::vfs::{DirEntry, READDIR_END};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The entries of the directory at `abs`; `None` — no such directory.
/// An entry's cookie is the index of the next one.
pub fn listing(abs: &str, devfs: &DevFs) -> Option<Vec<DirEntry>> {
    let names = match abs.strip_prefix("/dev") {
        Some(rest) => devfs.dir(rest)?,
        None => ProcFs::dir(abs)?,
    };
    let entry = |(i, (name, kind))| DirEntry { name, kind, cookie: i as u64 + 1 };
    Some(names.into_iter().enumerate().map(entry).collect())
}

/// The record of the directory at `abs`: its size is its entry count,
/// srv-fs's own convention.
pub fn dir_stat(abs: &str, devfs: &DevFs) -> Option<Stat> {
    let count = listing(abs, devfs)?.len() as u64;
    Some(Stat::from_synth(S_IFDIR, ProcFs::ino_of(abs), 0, count))
}

/// An open directory of `/dev` or `/proc`.
#[derive(Debug)]
pub struct SynthDir {
    path: String,
}

impl SynthDir {
    /// A fresh description of the directory at `abs`.
    pub fn open(abs: &str, flags: i32) -> OpenFile {
        let dir = Self { path: abs.to_string() };
        OpenFile { writable: false, ..OpenFile::object(dir, fs::FS_KIND_DIR, flags) }
    }
}

impl FileOps for SynthDir {
    fn read(&self, _file: &OpenFile, _cx: &mut Cx, _buf: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::IsDir)
    }

    fn write(&self, _file: &OpenFile, _cx: &mut Cx, _data: &[u8]) -> Result<usize, Errno> {
        Err(Errno::BadF)
    }

    fn stat(&self, _file: &OpenFile, cx: &mut Cx) -> Result<Stat, Errno> {
        dir_stat(&self.path, cx.devfs).ok_or(Errno::NoEnt)
    }

    fn poll(&self, _file: &OpenFile, _cx: &mut Cx) -> Ready {
        Ready { read: true, ..Ready::default() }
    }

    fn seekable(&self) -> bool {
        true
    }

    fn readdir(&self, file: &OpenFile, cx: &mut Cx) -> Result<(Vec<DirEntry>, u64), Errno> {
        let mut entries = listing(&self.path, cx.devfs).ok_or(Errno::NoEnt)?;
        let from = entries.len().min(file.cookie.get() as usize);
        Ok((entries.split_off(from), READDIR_END))
    }
}
