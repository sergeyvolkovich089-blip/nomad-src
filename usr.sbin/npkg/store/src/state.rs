//! Persistent state codecs for `/apps/.db/state.db`, generations, and app profiles.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use npkg_format::archive::PackageKind;
use npkg_format::{FormatError, Reader, Writer};

const STATE_MAGIC: [u8; 4] = *b"NDB1";
/// 3 added `oldest_generation`; a database of version 2 is still read.
const STATE_VERSION: u16 = 3;
const GEN_MAGIC: [u8; 5] = *b"NGEN1";
const GEN_VERSION: u16 = 2;
const PROFILE_MAGIC: [u8; 5] = *b"NPRF1";
const PROFILE_VERSION: u16 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvidedLib {
    pub soname: String,
    pub rel_path: String,
    pub sha256: [u8; 32],
}

/// Indexed GiraffaDesktop metadata extracted from `file.mf` during install.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DesktopRecord {
    pub app_id: String,
    pub display_name: String,
    pub category: String,
    pub accepts: Vec<String>,
    pub is_widget: bool,
    pub slots: Vec<String>,
    pub has_settings: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreRecord {
    pub store_id: String,
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    pub description: String,
    pub package_digest: [u8; 32],
    /// Direct & resolved store-id dependencies.
    pub deps: Vec<String>,
    /// Shared libraries provided by this derivation (for `Library` packages).
    pub provided_libs: Vec<ProvidedLib>,
    /// Executable relative paths inside `files/`.
    pub executables: Vec<String>,
    /// Materialized library closure: `(soname, source_store_id, sha256)`.
    pub pinned_closure: Vec<(String, String, [u8; 32])>,
    /// All files in the derivation: `(rel_path, sha256)`.
    pub file_hashes: Vec<(String, [u8; 32])>,
    /// Flat fork names attached to each file: `(rel_path, [fork_name...])`.
    pub file_forks: Vec<(String, Vec<String>)>,
    /// Optional GiraffaDesktop metadata parsed from `file.mf`.
    pub desktop: Option<DesktopRecord>,
    /// Plugin filenames materialized into `/apps/.datatypes/`.
    pub datatype_plugins: Vec<String>,
    /// Theme directory name materialized into `/apps/.themes/<name>/`.
    pub theme_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveApp {
    pub app_name: String,
    pub store_id: String,
    pub version: String,
    pub generation: u64,
    pub lib_closure: Vec<(String, String, [u8; 32])>,
    pub executables: Vec<String>,
}

impl ActiveApp {
    pub fn encode_profile(&self) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        w.put_bytes(&PROFILE_MAGIC);
        w.put_u16(PROFILE_VERSION);
        w.put_str(&self.app_name)?;
        w.put_str(&self.store_id)?;
        w.put_str(&self.version)?;
        w.put_u64(self.generation);
        let lcount = u16::try_from(self.lib_closure.len()).map_err(|_| FormatError::TooLarge)?;
        w.put_u16(lcount);
        for (soname, sid, hash) in &self.lib_closure {
            w.put_str(soname)?;
            w.put_str(sid)?;
            w.put_bytes(hash);
        }
        let ecount = u16::try_from(self.executables.len()).map_err(|_| FormatError::TooLarge)?;
        w.put_u16(ecount);
        for exe in &self.executables {
            w.put_str(exe)?;
        }
        Ok(w.into_vec())
    }

    pub fn decode_profile(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        if r.take_array::<5>()? != PROFILE_MAGIC {
            return Err(FormatError::BadMagic);
        }
        if r.take_u16()? != PROFILE_VERSION {
            return Err(FormatError::UnsupportedVersion);
        }
        let app_name = String::from(r.take_str()?);
        let store_id = String::from(r.take_str()?);
        let version = String::from(r.take_str()?);
        let generation = r.take_u64()?;
        let lcount = r.take_u16()? as usize;
        if lcount > 256 {
            return Err(FormatError::TooLarge);
        }
        let mut lib_closure = Vec::with_capacity(lcount);
        for _ in 0..lcount {
            let s = String::from(r.take_str()?);
            let sid = String::from(r.take_str()?);
            let h = r.take_array::<32>()?;
            lib_closure.push((s, sid, h));
        }
        let ecount = r.take_u16()? as usize;
        if ecount > 256 {
            return Err(FormatError::TooLarge);
        }
        let mut executables = Vec::with_capacity(ecount);
        for _ in 0..ecount {
            executables.push(String::from(r.take_str()?));
        }
        r.finish()?;
        Ok(Self {
            app_name,
            store_id,
            version,
            generation,
            lib_closure,
            executables,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationSnapshot {
    pub generation: u64,
    pub created_at_ns: u64,
    pub note: String,
    /// Maps `app_or_widget_name -> store_id`.
    pub active_apps: BTreeMap<String, String>,
    /// Maps `datatype_pkg_name -> store_id`.
    pub active_datatypes: BTreeMap<String, String>,
    /// Maps `theme_name -> store_id`.
    pub active_themes: BTreeMap<String, String>,
}

impl GenerationSnapshot {
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        w.put_bytes(&GEN_MAGIC);
        w.put_u16(GEN_VERSION);
        w.put_u64(self.generation);
        w.put_u64(self.created_at_ns);
        w.put_str(&self.note)?;
        write_str_map(&mut w, &self.active_apps)?;
        write_str_map(&mut w, &self.active_datatypes)?;
        write_str_map(&mut w, &self.active_themes)?;
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        if r.take_array::<5>()? != GEN_MAGIC {
            return Err(FormatError::BadMagic);
        }
        if r.take_u16()? != GEN_VERSION {
            return Err(FormatError::UnsupportedVersion);
        }
        let generation = r.take_u64()?;
        let created_at_ns = r.take_u64()?;
        let note = String::from(r.take_str()?);
        let active_apps = read_str_map(&mut r)?;
        let active_datatypes = read_str_map(&mut r)?;
        let active_themes = read_str_map(&mut r)?;
        r.finish()?;
        Ok(Self {
            generation,
            created_at_ns,
            note,
            active_apps,
            active_datatypes,
            active_themes,
        })
    }
}

fn write_str_map(w: &mut Writer, map: &BTreeMap<String, String>) -> Result<(), FormatError> {
    let count = u32::try_from(map.len()).map_err(|_| FormatError::TooLarge)?;
    w.put_u32(count);
    for (k, v) in map {
        w.put_str(k)?;
        w.put_str(v)?;
    }
    Ok(())
}

fn read_str_map(r: &mut Reader<'_>) -> Result<BTreeMap<String, String>, FormatError> {
    let count = r.take_u32()? as usize;
    if count > 10_000 {
        return Err(FormatError::TooLarge);
    }
    let mut map = BTreeMap::new();
    for _ in 0..count {
        let k = String::from(r.take_str()?);
        let v = String::from(r.take_str()?);
        map.insert(k, v);
    }
    Ok(map)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreState {
    pub current_generation: u64,
    pub next_generation: u64,
    /// Generations before this one are collected.
    pub oldest_generation: u64,
    pub store: BTreeMap<String, StoreRecord>,
    pub active_apps: BTreeMap<String, ActiveApp>,
    pub active_datatypes: BTreeMap<String, String>,
    pub active_themes: BTreeMap<String, String>,
}

impl Default for StoreState {
    fn default() -> Self {
        Self::new()
    }
}

impl StoreState {
    pub fn new() -> Self {
        Self {
            current_generation: 0,
            next_generation: 1,
            oldest_generation: 0,
            store: BTreeMap::new(),
            active_apps: BTreeMap::new(),
            active_datatypes: BTreeMap::new(),
            active_themes: BTreeMap::new(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        w.put_bytes(&STATE_MAGIC);
        w.put_u16(STATE_VERSION);
        w.put_u64(self.current_generation);
        w.put_u64(self.next_generation);
        w.put_u64(self.oldest_generation);

        let scount = u32::try_from(self.store.len()).map_err(|_| FormatError::TooLarge)?;
        w.put_u32(scount);
        for rec in self.store.values() {
            w.put_str(&rec.store_id)?;
            w.put_str(&rec.name)?;
            w.put_str(&rec.version)?;
            w.put_u8(rec.kind as u8);
            w.put_str(&rec.description)?;
            w.put_bytes(&rec.package_digest);

            w.put_u16(u16::try_from(rec.deps.len()).map_err(|_| FormatError::TooLarge)?);
            for d in &rec.deps {
                w.put_str(d)?;
            }
            w.put_u16(u16::try_from(rec.provided_libs.len()).map_err(|_| FormatError::TooLarge)?);
            for l in &rec.provided_libs {
                w.put_str(&l.soname)?;
                w.put_str(&l.rel_path)?;
                w.put_bytes(&l.sha256);
            }
            w.put_u16(u16::try_from(rec.executables.len()).map_err(|_| FormatError::TooLarge)?);
            for e in &rec.executables {
                w.put_str(e)?;
            }
            w.put_u16(u16::try_from(rec.pinned_closure.len()).map_err(|_| FormatError::TooLarge)?);
            for (soname, sid, h) in &rec.pinned_closure {
                w.put_str(soname)?;
                w.put_str(sid)?;
                w.put_bytes(h);
            }
            w.put_u32(u32::try_from(rec.file_hashes.len()).map_err(|_| FormatError::TooLarge)?);
            for (rel, h) in &rec.file_hashes {
                w.put_str(rel)?;
                w.put_bytes(h);
            }
            w.put_u32(u32::try_from(rec.file_forks.len()).map_err(|_| FormatError::TooLarge)?);
            for (rel, forks) in &rec.file_forks {
                w.put_str(rel)?;
                w.put_u16(u16::try_from(forks.len()).map_err(|_| FormatError::TooLarge)?);
                for fn_ in forks {
                    w.put_str(fn_)?;
                }
            }
            match &rec.desktop {
                Some(d) => {
                    w.put_u8(1);
                    w.put_str(&d.app_id)?;
                    w.put_str(&d.display_name)?;
                    w.put_str(&d.category)?;
                    w.put_u16(u16::try_from(d.accepts.len()).map_err(|_| FormatError::TooLarge)?);
                    for a in &d.accepts {
                        w.put_str(a)?;
                    }
                    w.put_u8(u8::from(d.is_widget));
                    w.put_u16(u16::try_from(d.slots.len()).map_err(|_| FormatError::TooLarge)?);
                    for s in &d.slots {
                        w.put_str(s)?;
                    }
                    w.put_u8(u8::from(d.has_settings));
                }
                None => w.put_u8(0),
            }
            w.put_u16(u16::try_from(rec.datatype_plugins.len()).map_err(|_| FormatError::TooLarge)?);
            for p in &rec.datatype_plugins {
                w.put_str(p)?;
            }
            match &rec.theme_name {
                Some(t) => {
                    w.put_u8(1);
                    w.put_str(t)?;
                }
                None => w.put_u8(0),
            }
        }

        let acount = u32::try_from(self.active_apps.len()).map_err(|_| FormatError::TooLarge)?;
        w.put_u32(acount);
        for app in self.active_apps.values() {
            w.put_str(&app.app_name)?;
            w.put_str(&app.store_id)?;
            w.put_str(&app.version)?;
            w.put_u64(app.generation);
            w.put_u16(u16::try_from(app.lib_closure.len()).map_err(|_| FormatError::TooLarge)?);
            for (s, sid, h) in &app.lib_closure {
                w.put_str(s)?;
                w.put_str(sid)?;
                w.put_bytes(h);
            }
            w.put_u16(u16::try_from(app.executables.len()).map_err(|_| FormatError::TooLarge)?);
            for e in &app.executables {
                w.put_str(e)?;
            }
        }
        write_str_map(&mut w, &self.active_datatypes)?;
        write_str_map(&mut w, &self.active_themes)?;
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        if r.take_array::<4>()? != STATE_MAGIC {
            return Err(FormatError::BadMagic);
        }
        let version = r.take_u16()?;
        if !(2..=STATE_VERSION).contains(&version) {
            return Err(FormatError::UnsupportedVersion);
        }
        let current_generation = r.take_u64()?;
        let next_generation = r.take_u64()?;
        let oldest_generation = if version >= 3 { r.take_u64()? } else { 0 };

        let scount = r.take_u32()? as usize;
        if scount > 50_000 {
            return Err(FormatError::TooLarge);
        }
        let mut store = BTreeMap::new();
        for _ in 0..scount {
            let store_id = String::from(r.take_str()?);
            let name = String::from(r.take_str()?);
            let version = String::from(r.take_str()?);
            let kind = PackageKind::from_u8(r.take_u8()?)?;
            let description = String::from(r.take_str()?);
            let package_digest = r.take_array::<32>()?;

            let dc = r.take_u16()? as usize;
            let mut deps = Vec::with_capacity(dc);
            for _ in 0..dc {
                deps.push(String::from(r.take_str()?));
            }
            let lc = r.take_u16()? as usize;
            let mut provided_libs = Vec::with_capacity(lc);
            for _ in 0..lc {
                provided_libs.push(ProvidedLib {
                    soname: String::from(r.take_str()?),
                    rel_path: String::from(r.take_str()?),
                    sha256: r.take_array::<32>()?,
                });
            }
            let ec = r.take_u16()? as usize;
            let mut executables = Vec::with_capacity(ec);
            for _ in 0..ec {
                executables.push(String::from(r.take_str()?));
            }
            let cc = r.take_u16()? as usize;
            let mut pinned_closure = Vec::with_capacity(cc);
            for _ in 0..cc {
                pinned_closure.push((
                    String::from(r.take_str()?),
                    String::from(r.take_str()?),
                    r.take_array::<32>()?,
                ));
            }
            let fc = r.take_u32()? as usize;
            let mut file_hashes = Vec::with_capacity(fc);
            for _ in 0..fc {
                file_hashes.push((String::from(r.take_str()?), r.take_array::<32>()?));
            }
            let fkc = r.take_u32()? as usize;
            let mut file_forks = Vec::with_capacity(fkc);
            for _ in 0..fkc {
                let rel = String::from(r.take_str()?);
                let nc = r.take_u16()? as usize;
                let mut fnames = Vec::with_capacity(nc);
                for _ in 0..nc {
                    fnames.push(String::from(r.take_str()?));
                }
                file_forks.push((rel, fnames));
            }
            let desktop = match r.take_u8()? {
                0 => None,
                1 => {
                    let app_id = String::from(r.take_str()?);
                    let display_name = String::from(r.take_str()?);
                    let category = String::from(r.take_str()?);
                    let ac = r.take_u16()? as usize;
                    let mut accepts = Vec::with_capacity(ac);
                    for _ in 0..ac {
                        accepts.push(String::from(r.take_str()?));
                    }
                    let is_widget = r.take_u8()? != 0;
                    let slc = r.take_u16()? as usize;
                    let mut slots = Vec::with_capacity(slc);
                    for _ in 0..slc {
                        slots.push(String::from(r.take_str()?));
                    }
                    let has_settings = r.take_u8()? != 0;
                    Some(DesktopRecord {
                        app_id,
                        display_name,
                        category,
                        accepts,
                        is_widget,
                        slots,
                        has_settings,
                    })
                }
                _ => return Err(FormatError::BadFileKind),
            };
            let dpc = r.take_u16()? as usize;
            let mut datatype_plugins = Vec::with_capacity(dpc);
            for _ in 0..dpc {
                datatype_plugins.push(String::from(r.take_str()?));
            }
            let theme_name = match r.take_u8()? {
                0 => None,
                1 => Some(String::from(r.take_str()?)),
                _ => return Err(FormatError::BadFileKind),
            };

            store.insert(
                store_id.clone(),
                StoreRecord {
                    store_id,
                    name,
                    version,
                    kind,
                    description,
                    package_digest,
                    deps,
                    provided_libs,
                    executables,
                    pinned_closure,
                    file_hashes,
                    file_forks,
                    desktop,
                    datatype_plugins,
                    theme_name,
                },
            );
        }

        let acount = r.take_u32()? as usize;
        if acount > 50_000 {
            return Err(FormatError::TooLarge);
        }
        let mut active_apps = BTreeMap::new();
        for _ in 0..acount {
            let app_name = String::from(r.take_str()?);
            let store_id = String::from(r.take_str()?);
            let version = String::from(r.take_str()?);
            let generation = r.take_u64()?;
            let cc = r.take_u16()? as usize;
            let mut lib_closure = Vec::with_capacity(cc);
            for _ in 0..cc {
                lib_closure.push((
                    String::from(r.take_str()?),
                    String::from(r.take_str()?),
                    r.take_array::<32>()?,
                ));
            }
            let ec = r.take_u16()? as usize;
            let mut executables = Vec::with_capacity(ec);
            for _ in 0..ec {
                executables.push(String::from(r.take_str()?));
            }
            active_apps.insert(
                app_name.clone(),
                ActiveApp {
                    app_name,
                    store_id,
                    version,
                    generation,
                    lib_closure,
                    executables,
                },
            );
        }
        let active_datatypes = read_str_map(&mut r)?;
        let active_themes = read_str_map(&mut r)?;
        r.finish()?;
        Ok(Self {
            current_generation,
            next_generation,
            oldest_generation,
            store,
            active_apps,
            active_datatypes,
            active_themes,
        })
    }
}
