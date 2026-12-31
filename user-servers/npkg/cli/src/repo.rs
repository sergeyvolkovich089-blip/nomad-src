//! `npkg repo`: makes the index of a folder of packages, which is a repository
//! from then on, for any web server or as it is.
//!
//! What people read comes from the packages, and `about/<package>.txt` beside
//! them goes before it: lines `title=`, `summary=`, `developer=`, `category=`,
//! `icon=` (a file of the folder), `featured=1`, `description=` (a paragraph
//! each).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use npkg_format::archive::{FileKind, PackageArchive};
use npkg_format::desktop::DesktopMeta;
use npkg_format::index::{Entry, Index, compare_versions, split_index};
use npkg_format::manifest::{parse_manifest, split_sidecar};
use npkg_format::{GIRAFFA_MANIFEST_FORK, hex_encode, sha256};

const ICONS: [&str; 2] = ["png", "svg"];

struct Package {
    entry: Entry,
    /// The hashes of the libraries it has and of those its programs need.
    has: Vec<[u8; 32]>,
    wants: Vec<[u8; 32]>,
}

pub fn build(dir: &Path, seed: &[u8; 32], name: Option<String>, about: Option<String>) -> Result<String, String> {
    let mut packages: BTreeMap<String, Package> = BTreeMap::new();
    let mut paths = Vec::new();
    collect(dir, &mut paths)?;
    for path in paths {
        let package = read(dir, &path)?;
        match packages.get(&package.entry.name) {
            Some(other) if compare_versions(&other.entry.version, &package.entry.version) != Ordering::Less => {}
            _ => _ = packages.insert(package.entry.name.clone(), package),
        }
    }
    let owners: BTreeMap<[u8; 32], String> =
        packages.values().flat_map(|p| p.has.iter().map(|sum| (*sum, p.entry.name.clone()))).collect();
    for package in packages.values_mut() {
        let own = package.entry.name.clone();
        let needs = package.wants.iter().filter_map(|sum| owners.get(sum)).filter(|name| **name != own);
        package.entry.needs.extend(needs.cloned());
        package.entry.needs.sort();
        package.entry.needs.dedup();
        describe(dir, &mut package.entry)?;
    }

    let path = dir.join("index");
    let old = fs::read(&path).ok().and_then(|text| Index::parse(split_index(&text).ok()?.0).ok());
    let word = |new: Option<String>, old: fn(&Index) -> &String, from: &Option<Index>| {
        new.or_else(|| from.as_ref().map(|index| old(index).clone()))
    };
    let mut index = Index {
        name: word(name, |i| &i.name, &old).ok_or("a new repository needs --name")?,
        about: word(about, |i| &i.about, &old).unwrap_or_default(),
        key: [0; 32],
        serial: old.map_or(1, |index| index.serial + 1),
        time: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        entries: packages.into_values().map(|p| p.entry).collect(),
    };
    let text = index.sign(seed).map_err(|e| format!("the index: {e}"))?;
    // Whole or not at all: somebody may be reading it.
    let beside = dir.join("index.new");
    fs::write(&beside, text).and_then(|()| fs::rename(&beside, &path)).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(format!(
        "{}: {} packages, edition {}\nkey: {}",
        path.display(),
        index.entries.len(),
        index.serial,
        hex_encode(&index.key)
    ))
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "npk") {
            out.push(path);
        }
    }
    out.sort();
    Ok(())
}

fn read(dir: &Path, path: &Path) -> Result<Package, String> {
    let fault = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let bytes = fs::read(path).map_err(|e| fault(&e))?;
    let archive = PackageArchive::decode(&bytes).map_err(|e| fault(&e))?;
    let meta = &archive.meta;
    let mut entry = Entry::new(&meta.name, &meta.version, meta.kind);
    entry.file = path.strip_prefix(dir).ok().and_then(Path::to_str).ok_or_else(|| fault(&"not a name for an index"))?.into();
    (entry.size, entry.sha256) = (bytes.len() as u64, sha256(&bytes));
    entry.summary = meta.description.clone();
    entry.needs = meta.deps.iter().map(|d| d.name.clone()).collect();
    let (mut has, mut wants) = (Vec::new(), Vec::new());
    for file in &archive.files {
        if file.kind == FileKind::SharedLib {
            has.push(file.sha256);
        }
        if let Some(sidecar) = &file.manifest_sidecar {
            let manifest = split_sidecar(sidecar).and_then(|(text, _)| parse_manifest(text)).map_err(|e| fault(&e))?;
            entry.grants |= manifest.rights;
            wants.extend(manifest.libs.iter().map(|lib| lib.pin));
        }
        let desktop = file.extra_forks.iter().find(|(name, _)| name == GIRAFFA_MANIFEST_FORK);
        let desktop = desktop.and_then(|(_, text)| DesktopMeta::parse(std::str::from_utf8(text).ok()?));
        if let Some(desktop) = desktop.filter(|_| entry.title.is_empty()) {
            (entry.title, entry.category) = (desktop.name, desktop.category);
        }
    }
    // A picture that came with the package is shown before it is installed.
    for ext in ICONS {
        if let Some(icon) = archive.files.iter().find(|f| f.rel_path == format!("res/icon.{ext}")) {
            let to = dir.join("icons");
            fs::create_dir_all(&to).and_then(|()| fs::write(to.join(format!("{}.{ext}", meta.name)), &icon.data)).map_err(|e| fault(&e))?;
        }
    }
    Ok(Package { entry, has, wants })
}

fn describe(dir: &Path, entry: &mut Entry) -> Result<(), String> {
    let path = dir.join(format!("about/{}.txt", entry.name));
    let mut icon = ICONS.map(|ext| format!("icons/{}.{ext}", entry.name)).into_iter().find(|p| dir.join(p).is_file());
    if let Ok(text) = fs::read_to_string(&path) {
        let mut paragraphs = Vec::new();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let (key, value) = line.split_once('=').ok_or_else(|| format!("{}: {line}", path.display()))?;
            let value = value.trim().to_string();
            match key.trim() {
                "title" => entry.title = value,
                "summary" => entry.summary = value,
                "developer" => entry.developer = value,
                "category" => entry.category = value,
                "icon" => icon = Some(value),
                "featured" => entry.featured = value == "1",
                "description" => paragraphs.push(value),
                other => return Err(format!("{}: no such word: {other}", path.display())),
            }
        }
        entry.description = paragraphs.join("\n");
    }
    if entry.title.is_empty() {
        entry.title = entry.name.clone();
    }
    if let Some(icon) = icon {
        let bytes = fs::read(dir.join(&icon)).map_err(|e| format!("{icon}: {e}"))?;
        entry.icon = Some((icon, sha256(&bytes)));
    }
    Ok(())
}
