//! What a client does with the repositories: gets their files, over HTTP or
//! from a folder, and finds out what an installation needs.
//!
//! Nothing that arrives is believed: the index is checked by the server,
//! against the key it was added with, and an archive here, against the index.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use npkg_format::archive::PackageKind;
use npkg_format::hex_encode;
use npkg_format::index::{Entry, INDEX_MAX, Index, compare_versions};
use npkg_format::sha256;

const WAIT: Duration = Duration::from_secs(15);
const REDIRECTS: usize = 5;
const HEAD_MAX: usize = 32 << 10;

/// A repository as the server tells of it (`PKG_OP_SOURCES`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub key: String,
    pub serial: u64,
    pub packages: u64,
    pub url: String,
    pub name: String,
}

pub fn parse_sources(text: &str) -> Vec<Source> {
    let line = |line: &str| {
        let [key, serial, _, _, packages, url, name, _] = line.split('\t').collect::<Vec<_>>()[..] else { return None };
        Some(Source {
            key: key.into(),
            serial: serial.parse().ok()?,
            packages: packages.parse().ok()?,
            url: url.into(),
            name: name.into(),
        })
    };
    text.lines().filter_map(line).collect()
}

/// The address of `file` in the repository at `url`.
pub fn address(url: &str, file: &str) -> String {
    let folder = url.trim_end_matches('/');
    if folder.starts_with('/') {
        return format!("{folder}/{file}");
    }
    let mut out = format!("{folder}/");
    for byte in file.bytes() {
        let plain = byte.is_ascii_alphanumeric() || b"-._~/+".contains(&byte);
        if plain { out.push(byte.into()) } else { out.push_str(&format!("%{byte:02X}")) }
    }
    out
}

/// The whole file at `address`, a path or an http address, `limit` bytes at most.
pub fn fetch(address: &str, limit: u64) -> Result<Vec<u8>, String> {
    let mut address = address.to_string();
    for _ in 0..=REDIRECTS {
        if address.starts_with('/') {
            let size = fs::metadata(&address).map_err(|e| format!("{address}: {}", e.kind()))?.len();
            if size > limit {
                return Err(format!("{address}: larger than it may be"));
            }
            return fs::read(&address).map_err(|e| format!("{address}: {}", e.kind()));
        }
        let rest = address.strip_prefix("http://").ok_or_else(|| format!("{address}: neither http:// nor a folder"))?;
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let to = if host.contains(':') { host.to_string() } else { format!("{host}:80") };
        let fault = |e: std::io::Error| format!("{address}: {e}");
        let mut stream = TcpStream::connect(to).map_err(fault)?;
        stream.set_read_timeout(Some(WAIT)).map_err(fault)?;
        // Version 1.0: the body comes as it is and ends with the connection.
        write!(stream, "GET /{path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: npkg\r\n\r\n").map_err(fault)?;
        match read_answer(&mut stream, limit).map_err(|e| format!("{address}: {e}"))? {
            Answer::Body(body) => return Ok(body),
            Answer::Moved(to) if to.starts_with("http://") => address = to,
            Answer::Moved(to) if to.starts_with('/') => address = format!("http://{host}{to}"),
            Answer::Moved(to) => return Err(format!("{address}: moved to {to}")),
        }
    }
    Err(format!("{address}: moved too often"))
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Body(Vec<u8>),
    Moved(String),
}

fn read_answer(stream: &mut impl Read, limit: u64) -> Result<Answer, String> {
    let (mut bytes, mut chunk) = (Vec::new(), vec![0; 64 << 10]);
    let mut more = |bytes: &mut Vec<u8>| {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        bytes.extend_from_slice(&chunk[..n]);
        Ok::<_, String>(n)
    };
    let end = loop {
        if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        if bytes.len() > HEAD_MAX || more(&mut bytes)? == 0 {
            return Err("no answer of a web server".into());
        }
    };
    let mut body = bytes.split_off(end + 4);
    let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
    let header = |name: &str| {
        let mut fields = head.lines().skip(1).filter_map(|line| line.split_once(':'));
        fields.find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.trim().to_string())
    };
    let status = head.split(' ').nth(1).unwrap_or("");
    match status {
        "200" => {}
        "301" | "302" | "303" | "307" | "308" => return header("location").map(Answer::Moved).ok_or_else(|| status.into()),
        "404" => return Err("not there".into()),
        _ => return Err(format!("the server answers {status}")),
    }
    let length = header("content-length").and_then(|n| n.parse::<u64>().ok());
    while length != Some(body.len() as u64) {
        if body.len() as u64 > length.unwrap_or(limit).min(limit) {
            return Err("larger than it may be".into());
        }
        if more(&mut body)? == 0 {
            break;
        }
    }
    match length {
        Some(length) if length != body.len() as u64 => Err("it ended too early".into()),
        _ if body.len() as u64 > limit => Err("larger than it may be".into()),
        _ => Ok(Answer::Body(body)),
    }
}

/// The index at `url`, as it came, and the key that it says is its own.
pub fn fetch_index(url: &str) -> Result<(Vec<u8>, Index), String> {
    let text = fetch(&address(url, "index"), INDEX_MAX as u64)?;
    let fault = |e| format!("{url}: no repository: {e}");
    let index = npkg_format::index::split_index(&text).and_then(|(body, _)| Index::parse(body)).map_err(fault)?;
    Ok((text, index))
}

/// The archive of a package, checked.
pub fn fetch_archive(url: &str, entry: &Entry) -> Result<Vec<u8>, String> {
    let bytes = fetch(&address(url, &entry.file), entry.size)?;
    if bytes.len() as u64 != entry.size || sha256(&bytes) != entry.sha256 {
        return Err(format!("{}: {} is not what the index says", entry.name, entry.file));
    }
    Ok(bytes)
}

/// All that is on offer: the latest version of each package and the place of
/// its repository in the list it was given.
pub struct Offers(BTreeMap<String, (usize, Entry)>);

impl Offers {
    pub fn new(indexes: Vec<Index>) -> Self {
        let mut all: BTreeMap<String, (usize, Entry)> = BTreeMap::new();
        for (at, index) in indexes.into_iter().enumerate() {
            for entry in index.entries {
                match all.get(&entry.name) {
                    Some((_, known)) if compare_versions(&known.version, &entry.version) != Ordering::Less => {}
                    _ => _ = all.insert(entry.name.clone(), (at, entry)),
                }
            }
        }
        Self(all)
    }

    pub fn iter(&self) -> impl Iterator<Item = &(usize, Entry)> {
        self.0.values()
    }

    /// Whether `words` are all in what is said about a package.
    pub fn search(&self, words: &[&str]) -> Vec<&(usize, Entry)> {
        let words: Vec<String> = words.iter().map(|w| w.to_lowercase()).collect();
        let about = |e: &Entry| [&e.name, &e.title, &e.summary, &e.category, &e.developer].map(|s| s.to_lowercase()).join("\n");
        self.iter().filter(|(_, e)| words.iter().all(|w| about(e).contains(w))).collect()
    }

    /// What to fetch to have `names`, what they need first. `installed`: names
    /// and versions, which are left alone unless named.
    pub fn plan(&self, names: &[&str], installed: &BTreeMap<String, String>) -> Result<Vec<&(usize, Entry)>, String> {
        let mut out: Vec<&(usize, Entry)> = Vec::new();
        // A package is in `out` only after everything it needs.
        let mut open: Vec<(&str, bool)> = names.iter().rev().map(|name| (*name, false)).collect();
        let mut seen: Vec<&str> = Vec::new();
        while let Some((name, ready)) = open.pop() {
            let offer = self.0.get(name).ok_or_else(|| format!("{name}: no repository has it"))?;
            if ready {
                out.push(offer);
            } else if !seen.contains(&name) {
                seen.push(name);
                open.push((&offer.1.name, true));
                let needs = offer.1.needs.iter().filter(|need| self.missing(need, installed));
                open.extend(needs.map(|need| (need.as_str(), false)));
            }
        }
        Ok(out)
    }

    /// A library of another version is another library: a program is tied to
    /// one by its hash.
    fn missing(&self, name: &str, installed: &BTreeMap<String, String>) -> bool {
        let other = |e: &Entry, version: &String| e.kind == PackageKind::Library && e.version != *version;
        installed.get(name).is_none_or(|version| self.0.get(name).is_some_and(|(_, e)| other(e, version)))
    }

    /// The installed packages that have a later version here. A library is not
    /// among them: its new version comes with a program that wants it.
    pub fn updates(&self, installed: &BTreeMap<String, String>) -> Vec<&(usize, Entry)> {
        let later = |e: &Entry| e.kind != PackageKind::Library && installed.get(&e.name).is_some_and(|v| compare_versions(v, &e.version) == Ordering::Less);
        self.iter().filter(|(_, e)| later(e)).collect()
    }
}

/// Names and versions of `PKG_OP_LIST`.
pub fn parse_installed(text: &str) -> BTreeMap<String, String> {
    let pair = |line: &str| {
        let mut words = line.split('\t').map(String::from);
        words.next().zip(words.next())
    };
    text.lines().filter_map(pair).collect()
}

/// A key as people compare it: `1a2b 3c4d ...`, the first half of its hash.
pub fn fingerprint(key: &[u8; 32]) -> String {
    let hex = hex_encode(&sha256(key)[..16]);
    hex.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ")
}

/// Whether `said` is that key, in whole or as its fingerprint without spaces.
pub fn is_key(key: &[u8; 32], said: &str) -> bool {
    said == hex_encode(key) || said == fingerprint(key).replace(' ', "")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(entries: &[(&str, &str, &[&str])]) -> Index {
        let entry = |(name, version, needs): &(&str, &str, &[&str])| {
            let kind = if *name == "lib" { PackageKind::Library } else { PackageKind::App };
            let mut entry = Entry::new(name, version, kind);
            entry.needs = needs.iter().map(|n| n.to_string()).collect();
            entry.title = name.to_uppercase();
            entry
        };
        Index { name: "t".into(), about: String::new(), key: [0; 32], serial: 1, time: 0, entries: entries.iter().map(entry).collect() }
    }

    fn installed(list: &[(&str, &str)]) -> BTreeMap<String, String> {
        list.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()
    }

    #[test]
    fn what_a_package_needs_comes_before_it() {
        let offers = Offers::new(vec![
            index(&[("app", "1", &["lib", "base"]), ("lib", "2", &["base"]), ("base", "1", &[]), ("loop", "1", &["pool"])]),
            index(&[("app", "1.1", &["lib"]), ("base", "0.9", &[]), ("pool", "1", &["loop"])]),
        ]);
        let names = |plan: Result<Vec<&(usize, Entry)>, String>| -> Vec<(usize, String)> {
            plan.unwrap().iter().map(|(at, e)| (*at, format!("{}-{}", e.name, e.version))).collect()
        };
        let want = |list: &[(usize, &str)]| list.iter().map(|(at, n)| (*at, n.to_string())).collect::<Vec<_>>();
        assert_eq!(names(offers.plan(&["app"], &installed(&[]))), want(&[(0, "base-1"), (0, "lib-2"), (1, "app-1.1")]));
        // Another edition of a library is fetched, the same one is not.
        assert_eq!(names(offers.plan(&["app"], &installed(&[("lib", "2")]))), want(&[(1, "app-1.1")]));
        assert_eq!(names(offers.plan(&["app"], &installed(&[("lib", "1"), ("base", "1")]))), want(&[(0, "lib-2"), (1, "app-1.1")]));
        // One that is no library may be of any version.
        assert_eq!(names(offers.plan(&["lib"], &installed(&[("base", "0.1")]))), want(&[(0, "lib-2")]));
        // Two that need each other.
        assert_eq!(offers.plan(&["loop", "pool", "loop"], &installed(&[])).unwrap().len(), 2);
        assert!(offers.plan(&["none"], &installed(&[])).is_err());

        let later = offers.updates(&installed(&[("app", "1.0"), ("lib", "1"), ("other", "1")]));
        assert_eq!(later.iter().map(|(_, e)| e.name.as_str()).collect::<Vec<_>>(), ["app"]);
        assert_eq!(offers.search(&["AP"]).len(), 1);
        assert_eq!(offers.search(&["p", "l"]).len(), 2);
    }

    #[test]
    fn answers_of_web_servers() {
        let read = |text: &[u8]| read_answer(&mut &text[..], 10);
        assert_eq!(read(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabcd"), Err("larger than it may be".into()));
        assert_eq!(read(b"HTTP/1.0 200 OK\r\ncontent-length: 3\r\n\r\nabc"), Ok(Answer::Body(b"abc".to_vec())));
        assert_eq!(read(b"HTTP/1.1 200 OK\r\n\r\nabc"), Ok(Answer::Body(b"abc".to_vec())));
        assert_eq!(read(b"HTTP/1.1 302 x\r\nLocation: http://b/c\r\n\r\n"), Ok(Answer::Moved("http://b/c".into())));
        for bad in [
            &b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nabc"[..],
            b"HTTP/1.0 200 OK\r\nContent-Length: 11\r\n\r\nabcdefghijk",
            b"HTTP/1.0 200 OK\r\n\r\nabcdefghijk",
            b"HTTP/1.0 404 no\r\n\r\n",
            b"HTTP/1.0 500 no\r\n\r\n",
            b"nonsense",
            b"",
        ] {
            assert!(read(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn addresses_of_files() {
        assert_eq!(address("http://h/r/", "a b/c.npk"), "http://h/r/a%20b/c.npk");
        assert_eq!(address("/disk/r", "a b/c.npk"), "/disk/r/a b/c.npk");
        assert_eq!(fingerprint(&[0; 32]), "6668 7aad f862 bd77 6c8f c18b 8e9f 8e20");
        assert!(is_key(&[0; 32], "66687aadf862bd776c8fc18b8e9f8e20") && is_key(&[0; 32], &"0".repeat(64)));
        assert!(!is_key(&[0; 32], "66687aad") && !is_key(&[0; 32], "") && !is_key(&[1; 32], &"0".repeat(64)));
    }

    #[test]
    fn the_servers_list_is_understood() {
        let line = "ab\t3\t5\t7\t100\thttp://h\tName here\tabout\n";
        let source = Source { key: "ab".into(), serial: 3, packages: 100, url: "http://h".into(), name: "Name here".into() };
        assert_eq!(parse_sources(line), [source]);
        assert_eq!(parse_installed("a\t1\tapp\tid\n"), installed(&[("a", "1")]));
    }
}
