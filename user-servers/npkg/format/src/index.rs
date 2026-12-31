//! The index of a repository: what it offers, in one signed text.
//!
//! ```text
//! nomad-index 1
//! name=Nomad
//! about=Programs for Nomad
//! key=<64 hex digits: the Ed25519 key that signs it>
//! serial=17
//! time=1798500000
//!
//! [paint]
//! version=1.2
//! kind=app
//! file=packages/paint-1.2.npk
//! size=81234
//! sha256=<64 hex digits>
//! title=Paint
//! ...
//!
//! signature=<128 hex digits>
//! ```
//!
//! The signature covers everything before its line. A repository is known by
//! its key, so an index is of use to whoever has pinned that key; the packages
//! carry signatures of their own, which the index does not replace. Words that
//! are not known here are skipped, so later versions may add some.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::archive::PackageKind;
use crate::{FormatError, SIG_BYTES, hex_decode_lower, hex_encode, sha256, validate_pkg_name, validate_rel_path, validate_version};

pub const INDEX_DOMAIN: &[u8] = b"NOMAD-INDEX-V1\0";
pub const INDEX_MAX: usize = 1 << 20;
/// Packages in one index.
pub const ENTRIES_MAX: usize = 4096;
const HEAD: &str = "nomad-index 1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    /// The archive and the picture, from the folder of the index.
    pub file: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub icon: Option<(String, [u8; 32])>,
    /// For people.
    pub title: String,
    pub summary: String,
    /// `\n` between its paragraphs.
    pub description: String,
    pub developer: String,
    pub category: String,
    /// The services its programs ask for.
    pub grants: u64,
    /// Packages of the same index it does not work without.
    pub needs: Vec<String>,
    /// Shown first.
    pub featured: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Index {
    pub name: String,
    pub about: String,
    pub key: [u8; 32],
    /// Grows with every edition: an earlier one is never taken for news.
    pub serial: u64,
    /// Seconds since 1970.
    pub time: u64,
    pub entries: Vec<Entry>,
}

impl Entry {
    pub fn new(name: &str, version: &str, kind: PackageKind) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            kind,
            file: String::new(),
            size: 0,
            sha256: [0; 32],
            icon: None,
            title: String::new(),
            summary: String::new(),
            description: String::new(),
            developer: String::new(),
            category: String::new(),
            grants: 0,
            needs: Vec::new(),
            featured: false,
        }
    }

    fn check(&self) -> Result<(), FormatError> {
        validate_pkg_name(&self.name)?;
        validate_version(&self.version)?;
        validate_rel_path(&self.file)?;
        if let Some((path, _)) = &self.icon {
            validate_rel_path(path)?;
        }
        self.needs.iter().try_for_each(|name| validate_pkg_name(name))
    }

    fn set(&mut self, key: &str, value: &str) -> Result<(), FormatError> {
        let number = |v: &str| v.parse().map_err(|_| FormatError::BadManifest("a number of the index"));
        match key {
            "version" => self.version = value.into(),
            "kind" => self.kind = PackageKind::parse(value).ok_or(FormatError::BadPackageKind)?,
            "file" => self.file = value.into(),
            "size" => self.size = number(value)?,
            "sha256" => self.sha256 = hash(value)?,
            "icon" => {
                let (path, sum) = value.rsplit_once(' ').ok_or(FormatError::BadPath)?;
                self.icon = Some((path.into(), hash(sum)?));
            }
            "title" => self.title = value.into(),
            "summary" => self.summary = value.into(),
            "description" => self.description = value.replace("\\n", "\n"),
            "developer" => self.developer = value.into(),
            "category" => self.category = value.into(),
            "grants" => self.grants = number(value)?,
            "needs" => self.needs = value.split(' ').filter(|n| !n.is_empty()).map(String::from).collect(),
            "featured" => self.featured = value == "1",
            _ => {}
        }
        Ok(())
    }
}

fn hash(hex: &str) -> Result<[u8; 32], FormatError> {
    hex_decode_lower(hex).and_then(|b| b.try_into().ok()).ok_or(FormatError::BadDigest)
}

/// Which version is the later one: numbers count as numbers, `1.10` after `1.9`,
/// and what is longer comes after its beginning, except `-`: `2.0-rc1` is
/// before `2.0`.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        match (a.first(), b.first()) {
            (None, None) => return Ordering::Equal,
            (None, Some(c)) => return if *c == b'-' { Ordering::Greater } else { Ordering::Less },
            (Some(c), None) => return if *c == b'-' { Ordering::Less } else { Ordering::Greater },
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let (x, y) = (take_number(&mut a), take_number(&mut b));
                match x.len().cmp(&y.len()).then_with(|| x.cmp(y)) {
                    Ordering::Equal => {}
                    other => return other,
                }
            }
            (Some(x), Some(y)) if x == y => (a, b) = (&a[1..], &b[1..]),
            (Some(b'-'), _) => return Ordering::Less,
            (_, Some(b'-')) => return Ordering::Greater,
            (Some(x), Some(y)) => return x.cmp(y),
        }
    }
}

/// The digits `text` begins with, without the zeros before them.
fn take_number<'a>(text: &mut &'a [u8]) -> &'a [u8] {
    let end = text.iter().position(|c| !c.is_ascii_digit()).unwrap_or(text.len());
    let (number, rest) = text.split_at(end);
    *text = rest;
    &number[number.iter().position(|c| *c != b'0').unwrap_or(end)..]
}

/// What a signature of the index `body` is made over.
pub fn index_signing_message(body: &[u8]) -> [u8; 64] {
    let mut out = [0; 64];
    out[..32].copy_from_slice(&sha256(INDEX_DOMAIN));
    out[32..].copy_from_slice(&sha256(body));
    out
}

/// The part of `text` its signature covers, and the signature.
pub fn split_index(text: &[u8]) -> Result<(&str, [u8; SIG_BYTES]), FormatError> {
    if text.len() > INDEX_MAX {
        return Err(FormatError::TooLarge);
    }
    let text = core::str::from_utf8(text).map_err(|_| FormatError::BadMagic)?;
    let at = text.rfind("\nsignature=").ok_or(FormatError::BadSignature)? + 1;
    let hex = text[at + "signature=".len()..].strip_suffix('\n').ok_or(FormatError::Truncated)?;
    let sig = hex_decode_lower(hex).and_then(|b| b.try_into().ok()).ok_or(FormatError::BadSignature)?;
    Ok((&text[..at], sig))
}

impl Index {
    /// Reads a body ([`split_index`]). Who signed it is the caller's question.
    pub fn parse(body: &str) -> Result<Self, FormatError> {
        let mut lines = body.lines();
        if lines.next() != Some(HEAD) {
            return Err(FormatError::BadMagic);
        }
        let mut index = Self { name: String::new(), about: String::new(), key: [0; 32], serial: 0, time: 0, entries: Vec::new() };
        for line in lines {
            if line.chars().any(char::is_control) {
                return Err(FormatError::BadManifest("a control character in the index"));
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                if index.entries.len() >= ENTRIES_MAX {
                    return Err(FormatError::TooLarge);
                }
                index.entries.push(Entry::new(name, "", PackageKind::App));
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                if line.is_empty() {
                    continue;
                }
                return Err(FormatError::BadManifest("a line of the index"));
            };
            if let Some(entry) = index.entries.last_mut() {
                entry.set(key, value)?;
                continue;
            }
            let number = |v: &str| v.parse().map_err(|_| FormatError::BadManifest("a number of the index"));
            match key {
                "name" => index.name = value.into(),
                "about" => index.about = value.into(),
                "key" => index.key = hash(value)?,
                "serial" => index.serial = number(value)?,
                "time" => index.time = number(value)?,
                _ => {}
            }
        }
        index.check()?;
        Ok(index)
    }

    fn check(&self) -> Result<(), FormatError> {
        if self.name.is_empty() {
            return Err(FormatError::BadName);
        }
        self.entries.iter().try_for_each(Entry::check)?;
        let mut names: Vec<&str> = self.entries.iter().map(|e| e.name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(FormatError::DuplicatePath);
        }
        Ok(())
    }

    /// The body, without a signature.
    pub fn to_text(&self) -> Result<String, FormatError> {
        self.check()?;
        let mut out = format!("{HEAD}\n");
        let mut put = |key: &str, value: &str| {
            if !value.is_empty() {
                out.push_str(key);
                out.push('=');
                out.push_str(&value.replace('\n', "\\n").replace(char::is_control, " "));
                out.push('\n');
            }
        };
        put("name", &self.name);
        put("about", &self.about);
        put("key", &hex_encode(&self.key));
        put("serial", &self.serial.to_string());
        put("time", &self.time.to_string());
        for e in &self.entries {
            // A head has no key: it goes in by hand, between two entries.
            let icon = e.icon.as_ref().map_or(String::new(), |(path, sum)| format!("{path} {}", hex_encode(sum)));
            for (key, value) in [
                ("", e.name.as_str()),
                ("version", &e.version),
                ("kind", e.kind.as_str()),
                ("file", &e.file),
                ("size", &e.size.to_string()),
                ("sha256", &hex_encode(&e.sha256)),
                ("icon", &icon),
                ("title", &e.title),
                ("summary", &e.summary),
                ("description", &e.description),
                ("developer", &e.developer),
                ("category", &e.category),
                ("grants", &e.grants.to_string()),
                ("needs", &e.needs.join(" ")),
                ("featured", if e.featured { "1" } else { "" }),
            ] {
                put(key, value);
            }
        }
        // `=paint` is the head `[paint]`.
        let mut text = String::with_capacity(out.len() + 256);
        for line in out.lines() {
            match line.strip_prefix('=') {
                Some(name) => text.push_str(&format!("\n[{name}]\n")),
                None => {
                    text.push_str(line);
                    text.push('\n');
                }
            }
        }
        text.push('\n');
        Ok(text)
    }

    /// The whole text, signed with the key's seed; `key` becomes that key's.
    #[cfg(any(test, feature = "sign"))]
    pub fn sign(&mut self, seed: &[u8; 32]) -> Result<String, FormatError> {
        use ed25519_compact::{KeyPair, Seed};
        let pair = KeyPair::from_seed(Seed::new(*seed));
        self.key.copy_from_slice(&pair.pk[..]);
        let body = self.to_text()?;
        let sig = pair.sk.sign(index_signing_message(body.as_bytes()), None);
        Ok(format!("{body}signature={}\n", hex_encode(&sig[..])))
    }

    pub fn entry(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> Index {
        let mut paint = Entry::new("paint", "1.2", PackageKind::App);
        paint.file = "packages/paint-1.2.npk".into();
        (paint.size, paint.sha256, paint.grants) = (81_234, [7; 32], 65);
        paint.icon = Some(("icons/paint one.png".into(), [9; 32]));
        paint.title = "Фарби".into();
        paint.description = "Перший абзац.\nДругий, a=b [c].".into();
        paint.needs = Vec::from(["libpaint".into(), "base".into()]);
        paint.featured = true;
        let mut lib = Entry::new("libpaint", "3", PackageKind::Library);
        lib.file = "l.npk".into();
        Index { name: "Test".into(), about: "What there is".into(), key: [0; 32], serial: 17, time: 1_798_500_000, entries: Vec::from([paint, lib]) }
    }

    #[test]
    fn an_index_goes_there_and_back() {
        let mut index = index();
        let text = index.sign(&[5; 32]).unwrap();
        let (body, sig) = split_index(text.as_bytes()).unwrap();
        assert_eq!(Index::parse(body).unwrap(), index);
        let key = ed25519_compact::PublicKey::from_slice(&index.key).unwrap();
        let sig = ed25519_compact::Signature::from_slice(&sig).unwrap();
        assert!(key.verify(index_signing_message(body.as_bytes()), &sig).is_ok());
        assert!(key.verify(index_signing_message(body.replace("81234", "81235").as_bytes()), &sig).is_err());
        assert_eq!(index.entry("libpaint").unwrap().version, "3");
        assert!(index.entry("other").is_none());
    }

    #[test]
    fn versions_are_ordered_as_people_do() {
        let sorted = ["0.9", "1.0-rc1", "1.0-rc2", "1.0", "1.0.1", "1.2", "1.02.1", "1.10", "1.10a", "2", "10", "20260101"];
        for (i, a) in sorted.iter().enumerate() {
            for (j, b) in sorted.iter().enumerate() {
                assert_eq!(compare_versions(a, b), i.cmp(&j), "{a} {b}");
            }
        }
        assert_eq!(compare_versions("1.0", "1.00"), Ordering::Equal);
    }

    #[test]
    fn what_a_repository_may_not_say() {
        let body = index().to_text().unwrap();
        for (from, to) in [
            ("nomad-index 1", "nomad-index 2"),
            ("name=Test\n", ""),
            ("packages/paint-1.2.npk", "../paint.npk"),
            ("packages/paint-1.2.npk", "/etc/paint.npk"),
            ("icons/paint one.png", "/icons/x.png"),
            ("[libpaint]", "[paint]"),
            ("[libpaint]", "[Lib Paint]"),
            ("version=1.2", "version=1/2"),
            ("needs=libpaint", "needs=lib/paint"),
            ("size=81234", "size=-1"),
            ("kind=library", "kind=system"),
            ("title=", "title"),
            ("title=", "title=\u{1b}"),
        ] {
            assert!(body.contains(from), "{from}");
            assert!(Index::parse(&body.replacen(from, to, 1)).is_err(), "{from} -> {to}");
        }
        // A later version's words.
        assert_eq!(Index::parse(&body.replacen("size=", "colour=red\nsize=", 1)).unwrap(), index());
    }

    #[test]
    fn a_text_without_its_end_is_none() {
        let text = index().sign(&[5; 32]).unwrap();
        for n in [0, 5, text.len() / 2, text.len() - 1] {
            assert!(split_index(&text.as_bytes()[..n]).is_err(), "{n}");
        }
        assert!(split_index(format!("{text}more\n").as_bytes()).is_err());
        assert_eq!(split_index(&[b'a'; INDEX_MAX + 1]), Err(FormatError::TooLarge));
    }
}
