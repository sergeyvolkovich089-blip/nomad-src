//! The repositories this system knows: where each is, the key it was added
//! with, and the last index that came from it.
//!
//! One file per repository, `/apps/.db/sources/<start of the key>`: the line
//! `url=`, the line `seen=`, then the index as it was signed. They are no part
//! of the generations: a rollback brings programs back, not the lists.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use npkg_format::index::{Index, index_signing_message, split_index};
use npkg_format::{FormatError, SOURCES_DIR, hex_encode};
use npkg_trust::{TrustOracle, verify_ed25519};

use crate::StoreError;
use crate::engine::StoreEngine;
use crate::fs::{FsError, PkgFs};
use crate::progress::Phase;

pub const SOURCES_MAX: usize = 16;
const URL_MAX: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub url: String,
    pub key: [u8; 32],
    pub name: String,
    pub about: String,
    pub serial: u64,
    /// When the index was made: seconds since 1970, as the repository says.
    pub time: u64,
    /// When this system last heard of it, in the clock of the receipts.
    pub seen_ns: u64,
    pub packages: usize,
    /// The index without its signature, which was good.
    pub body: Arc<str>,
}

impl Source {
    /// Reads an index and checks that `key` signed it.
    fn new(url: &str, key: Option<&[u8; 32]>, text: &[u8], seen_ns: u64) -> Result<Self, StoreError> {
        let (body, sig) = split_index(text)?;
        let index = Index::parse(body)?;
        if key.is_some_and(|key| *key != index.key) {
            return Err(StoreError::Conflict(format!("{url}: its key is another one")));
        }
        verify_ed25519(&index.key, &index_signing_message(body.as_bytes()), &sig)?;
        Ok(Self {
            url: url.into(),
            key: index.key,
            name: index.name,
            about: index.about,
            serial: index.serial,
            time: index.time,
            seen_ns,
            packages: index.entries.len(),
            body: body.into(),
        })
    }

    fn path(key: &[u8; 32]) -> String {
        format!("{SOURCES_DIR}/{}", hex_encode(&key[..16]))
    }
}

fn check_url(url: &str) -> Result<(), StoreError> {
    let known = ["http://", "https://", "/"].iter().any(|start| url.starts_with(start));
    if known && url.len() <= URL_MAX && !url.chars().any(|c| c.is_control() || c == ' ') {
        Ok(())
    } else {
        Err(FormatError::BadPath.into())
    }
}

impl<F: PkgFs, T: TrustOracle> StoreEngine<F, T> {
    /// The repositories by name, and what is wrong with files that are none.
    pub fn sources(&self) -> Result<(Vec<Source>, Vec<String>), StoreError> {
        let names = match self.fs.list_dir(SOURCES_DIR) {
            Err(FsError::NotFound) => Vec::new(),
            names => names?,
        };
        let (mut sources, mut faults) = (Vec::new(), Vec::new());
        for name in names.iter().filter(|name| !name.ends_with(".tmp")) {
            match self.read_source(&format!("{SOURCES_DIR}/{name}")) {
                Ok(source) => sources.push(source),
                Err(e) => faults.push(format!("{SOURCES_DIR}/{name}: {e}")),
            }
        }
        sources.sort_by(|a, b| (&a.name, a.key).cmp(&(&b.name, b.key)));
        Ok((sources, faults))
    }

    fn read_source(&self, path: &str) -> Result<Source, StoreError> {
        let file = self.fs.read_file(path)?;
        let corrupt = || StoreError::CorruptState(String::from("not a repository"));
        let mut parts = file.splitn(3, |b| *b == b'\n');
        let mut word = |key: &str| {
            let line = core::str::from_utf8(parts.next()?).ok()?;
            line.strip_prefix(key).map(String::from)
        };
        let url = word("url=").ok_or_else(corrupt)?;
        let seen = word("seen=").and_then(|n| n.parse().ok()).ok_or_else(corrupt)?;
        Source::new(&url, None, parts.next().ok_or_else(corrupt)?, seen)
    }

    /// Takes the index `text`, found at `url`, of the repository `key`: a new
    /// one, or a later edition of one that is known by this key. Gives it back
    /// as it is now.
    pub fn set_source(&mut self, url: &str, key: &[u8; 32], text: &[u8], now_ns: u64) -> Result<Source, StoreError> {
        self.course.enter(Phase::Check, 0)?;
        check_url(url)?;
        let source = Source::new(url, Some(key), text, now_ns)?;
        let (known, _) = self.sources()?;
        if known.iter().any(|s| s.url == url && s.key != *key) {
            return Err(StoreError::Conflict(format!("{url} is a repository with another key")));
        }
        match known.iter().find(|s| s.key == *key) {
            Some(old) if source.serial < old.serial || source.serial == old.serial && source.body != old.body => {
                return Err(StoreError::Conflict(format!(
                    "{url} shows the edition {}, and {} was here already",
                    source.serial, old.serial
                )));
            }
            None if known.len() >= SOURCES_MAX => return Err(FormatError::TooLarge.into()),
            _ => {}
        }
        self.course.enter(Phase::Store, 0)?;
        self.fs.mkdir_p(SOURCES_DIR)?;
        let mut file = format!("url={url}\nseen={now_ns}\n").into_bytes();
        file.extend_from_slice(text);
        self.write_atomic(&Source::path(key), &file)?;
        Ok(source)
    }

    pub fn remove_source(&mut self, key: &[u8; 32]) -> Result<(), StoreError> {
        let path = Source::path(key);
        match self.fs.remove_file(&path) {
            Err(FsError::NotFound) => Err(StoreError::NotFound(hex_encode(key))),
            done => Ok(done?),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use npkg_format::archive::PackageKind;
    use npkg_format::index::Entry;
    use npkg_trust::LocalTrustOracle;

    use super::*;
    use crate::fs::MemFs;

    fn index(seed: u8, serial: u64) -> (String, [u8; 32]) {
        let mut entry = Entry::new("paint", &serial.to_string(), PackageKind::App);
        entry.file = "paint.npk".into();
        let mut index = Index {
            name: format!("Repo {seed}"),
            about: String::new(),
            key: [0; 32],
            serial,
            time: 1,
            entries: Vec::from([entry]),
        };
        let text = index.sign(&[seed; 32]).unwrap();
        (text, index.key)
    }

    fn engine(fs: MemFs) -> StoreEngine<MemFs, LocalTrustOracle> {
        let mut engine = StoreEngine::new(fs, LocalTrustOracle::new(Vec::new(), false));
        engine.recover().unwrap();
        engine
    }

    #[test]
    fn a_repository_is_kept_and_renewed() {
        let mut e = engine(MemFs::new());
        assert_eq!(e.sources().unwrap(), Default::default());
        let (text, key) = index(1, 5);
        let first = e.set_source("http://a/x", &key, text.as_bytes(), 7).unwrap();
        assert_eq!((first.serial, first.packages, first.seen_ns), (5, 1, 7));
        // The same edition again, a later one, and from another place.
        e.set_source("http://a/x", &key, text.as_bytes(), 8).unwrap();
        let (text, _) = index(1, 6);
        e.set_source("/disk/x", &key, text.as_bytes(), 9).unwrap();
        let (other, other_key) = index(2, 1);
        e.set_source("http://a/x", &other_key, other.as_bytes(), 9).unwrap();
        // A recovery leaves them alone.
        let mut e = engine(e.fs.clone());
        let (sources, faults) = e.sources().unwrap();
        assert!(faults.is_empty());
        let seen: Vec<_> = sources.iter().map(|s| (s.name.as_str(), s.url.as_str(), s.serial)).collect();
        assert_eq!(seen, [("Repo 1", "/disk/x", 6), ("Repo 2", "http://a/x", 1)]);
        assert!(sources[0].body.contains("version=6"));

        e.remove_source(&key).unwrap();
        assert!(matches!(e.remove_source(&key), Err(StoreError::NotFound(_))));
        assert_eq!(e.sources().unwrap().0.len(), 1);
    }

    #[test]
    fn what_is_not_taken() {
        let mut e = engine(MemFs::new());
        let (text, key) = index(1, 5);
        let (other, other_key) = index(2, 9);
        let mut set = |url: &str, key: &[u8; 32], text: &str| e.set_source(url, key, text.as_bytes(), 0);
        assert!(matches!(set("http://a", &other_key, &text), Err(StoreError::Conflict(_))));
        assert!(matches!(set("http://a", &key, &text.replace("paint", "pwned")), Err(StoreError::Trust(_))));
        for url in ["ftp://a", "a/b", "http://a b", "http://a\n", ""] {
            assert!(matches!(set(url, &key, &text), Err(StoreError::Format(_))), "{url}");
        }
        set("http://a", &key, &text).unwrap();
        assert!(matches!(set("http://a", &other_key, &other), Err(StoreError::Conflict(_))));
        // An earlier edition, and another text by the same number.
        assert!(matches!(set("http://a", &key, &index(1, 4).0), Err(StoreError::Conflict(_))));
        let mut twin = Index::parse(split_index(text.as_bytes()).unwrap().0).unwrap();
        twin.about = "other".into();
        assert!(matches!(set("http://a", &key, &twin.sign(&[1; 32]).unwrap()), Err(StoreError::Conflict(_))));
        assert_eq!(e.sources().unwrap().0[0].serial, 5);
    }

    #[test]
    fn a_damaged_file_hides_only_itself() {
        let mut e = engine(MemFs::new());
        for seed in [1, 2] {
            let (text, key) = index(seed, 1);
            e.set_source(&format!("http://{seed}"), &key, text.as_bytes(), 0).unwrap();
        }
        let path = Source::path(&index(1, 1).1);
        let mut file = e.fs.read_file(&path).unwrap();
        let at = file.len() / 2;
        file[at] ^= 1;
        e.fs.write_file(&path, &file).unwrap();
        let (sources, faults) = e.sources().unwrap();
        assert_eq!((sources.len(), faults.len()), (1, 1));
        assert_eq!(sources[0].name, "Repo 2");
    }

    #[test]
    fn there_is_an_end_to_them() {
        let mut e = engine(MemFs::new());
        for seed in 0..=SOURCES_MAX as u8 {
            let (text, key) = index(seed + 1, 1);
            let done = e.set_source(&format!("http://{seed}"), &key, text.as_bytes(), 0);
            assert_eq!(done.is_ok(), usize::from(seed) < SOURCES_MAX);
        }
    }
}
