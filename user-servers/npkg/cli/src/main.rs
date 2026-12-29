//! `npkg` — host CLI tool for Nomad OS Nix-like + RPM-ergonomic package management under `/apps`.

mod host_fs;
mod host_launcher;
mod repo;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_compact::{KeyPair, Seed};
use npkg_format::archive::{
    ArchiveFile, FileKind, PackageArchive, PackageKind, PackageMeta, PackageSignature,
};
use npkg_format::desktop::DesktopMeta;
use npkg_format::elf::{inspect_elf64, is_elf};
use npkg_format::manifest::{LibPin, Manifest, parse_manifest, service_names, service_right, sign_sidecar};
use npkg_format::{
    ALG_ED25519, CERT_LEN, GIRAFFA_MANIFEST_FORK, hex_decode_lower, hex_encode, sha256,
    unix_secs_to_1601_ns,
};
use npkg_store::{InstallOptions, StoreEngine, TxnAction, TxnOptions};
use npkg_trust::{Anchor, Cert, KeyId, LocalTrustOracle, pubkey_of_seed, purpose};

use host_fs::HostFs;
use host_launcher::HostLauncher;

const DEFAULT_TRUST_DB: &str = "/apps/.db/trust.db";

fn now_1601_ns() -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    unix_secs_to_1601_ns(secs)
}

fn read_seed(path: &str) -> Result<[u8; 32], String> {
    let s = fs::read_to_string(path).map_err(|e| format!("cannot read key '{path}': {e}"))?;
    let bytes = hex_decode_lower(s.trim())
        .ok_or_else(|| format!("key '{path}' must be lowercase hex"))?;
    bytes
        .try_into()
        .map_err(|_| format!("key '{path}' must be exactly 32 bytes (64 hex chars)"))
}

fn random_seed() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    Ok(seed)
}

fn parse_purposes(list: &str) -> Result<u32, String> {
    let mut mask = 0u32;
    for item in list.split(',') {
        match item.trim() {
            "app-sign" => mask |= purpose::APP_SIGN,
            "token-issue" => mask |= purpose::TOKEN_ISSUE,
            "fs-wrap" => mask |= purpose::FS_WRAP,
            "ca" => mask |= purpose::CA,
            "dev" => mask |= purpose::DEV,
            "key-rotate" => mask |= purpose::KEY_ROTATE,
            "license-issue" => mask |= purpose::LICENSE_ISSUE,
            other => return Err(format!("unknown purpose '{other}'")),
        }
    }
    Ok(mask)
}

fn parse_pkg_kind(s: &str) -> Result<PackageKind, String> {
    match s {
        "app" => Ok(PackageKind::App),
        "library" | "lib" => Ok(PackageKind::Library),
        "widget" => Ok(PackageKind::Widget),
        "datatype" => Ok(PackageKind::Datatype),
        "theme" => Ok(PackageKind::Theme),
        other => Err(format!(
            "invalid --kind '{other}' (expected app, library, widget, datatype, or theme)"
        )),
    }
}

fn parse_hex32(s: &str, label: &str) -> Result<[u8; 32], String> {
    hex_decode_lower(s.trim())
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| format!("{label} must be 64 lowercase hex chars"))
}

fn trust_db_path(root: &str, custom: Option<&str>) -> PathBuf {
    match custom {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(root).join(&DEFAULT_TRUST_DB[1..]),
    }
}

fn load_trust(root: &str, custom: Option<&str>) -> Result<LocalTrustOracle, String> {
    let path = trust_db_path(root, custom);
    if !path.exists() {
        return Ok(LocalTrustOracle::new(Vec::new(), false));
    }
    let bytes = fs::read(&path).map_err(|e| format!("read trust db {}: {e}", path.display()))?;
    LocalTrustOracle::decode(&bytes).map_err(|e| format!("decode trust db: {e}"))
}

fn save_trust(root: &str, custom: Option<&str>, oracle: &LocalTrustOracle) -> Result<(), String> {
    let path = trust_db_path(root, custom);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create trust db dir: {e}"))?;
    }
    let bytes = oracle.encode().map_err(|e| format!("encode trust db: {e}"))?;
    fs::write(&path, bytes).map_err(|e| format!("write trust db {}: {e}", path.display()))
}

fn usage() {
    eprintln!(
        "npkg — Nomad OS Nix-like + RPM-ergonomic package manager (strictly under /apps)\n\
         Global options:\n\
           --root <dir>        Host root directory containing apps/ (default: .)\n\
           --trust-db <file>   Path to trust store (default: <root>/apps/.db/trust.db)\n\
         Build & sign:\n\
           keygen <out.key>\n\
           cert-issue --issuer <key> --subject-pub <hex64> --purposes <csv> --days <n> --path-len <n> --out <cert>\n\
           sign-exe --key <key> --manifest <xml> --exe <bin> --out <mf>\n\
           pack --kind <app|library|widget|datatype|theme> --name <n> --version <v> [--desc <s>] --key <key> [--cert <c>]... [--file <kind:rel=host>]... [--sidecar <rel=mf>]... [--fork <rel:fork=host>]... --out <pkg.npk>\n\
           build <spec.toml> --key <key> [--cert <c>]... [--lib-dir <dir>]... --out <pkg.npk>\n\
         Trust:\n\
           trust init [--dev-mode on|off]\n\
           trust add-anchor --pub <hex64> --purposes <csv> --path-len <n>\n\
           trust revoke --key-id <hex64>\n\
           trust devmode <on|off>\n\
           trust status\n\
         Manage & query (RPM-style):\n\
           inspect <pkg.npk>\n\
           install <pkg1.npk> [pkg2.npk ...] [--test] [--user <name>] [--allow-dev] [--audit-key <key>] [--no-compat-mf]\n\
           remove <name>\n\
           list [--store]\n\
           info <name|store-id>\n\
           files <name|store-id>\n\
           owner <path>\n\
           provides <soname|mime:T|slot:S|datatype:D|theme:T>\n\
           requires <name|store-id>\n\
           whatrequires <soname|lib|store-id>\n\
           sig <name|store-id>\n\
           generations\n\
           run <app>[/<exe>] [args...]\n\
           rollback <gen>\n\
           gc [--keep <n>]\n\
           verify [app]\n\
           audit"
    );
}

fn take_opt<'a>(args: &'a [String], i: &mut usize) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(|s| s.as_str())
        .ok_or_else(|| format!("missing value for {}", args[*i - 1]))
}

fn parse_ini_list(raw: &str) -> Vec<String> {
    let t = raw.trim();
    let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        if t.is_empty() {
            return Vec::new();
        }
        return vec![strip_quotes(t).to_string()];
    };
    inner
        .split(',')
        .map(|s| strip_quotes(s.trim()).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn strip_quotes(s: &str) -> &str {
    s.trim()
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or_else(|| s.trim())
}

fn cmd_repo(rest: &[String]) -> Result<(), String> {
    let dir = rest.first().ok_or("usage: repo <dir> --key <key> [--name <name>] [--about <text>]")?;
    let (mut key, mut name, mut about) = (None, None, None);
    let mut j = 1;
    while j < rest.len() {
        let to = match rest[j].as_str() {
            "--key" => &mut key,
            "--name" => &mut name,
            "--about" => &mut about,
            other => return Err(format!("unknown option '{other}'")),
        };
        *to = Some(take_opt(rest, &mut j)?.to_string());
        j += 1;
    }
    let seed = read_seed(&key.ok_or("missing --key")?)?;
    println!("{}", repo::build(Path::new(dir), &seed, name, about)?);
    Ok(())
}

fn cmd_build(rest: &[String]) -> Result<(), String> {
    let spec_path = rest.first().ok_or("usage: build <spec> --key <key> [--cert <c>]... [--lib-dir <dir>]... --out <pkg.npk>")?;
    let mut key = None;
    let mut out = None;
    let mut certs: Vec<[u8; CERT_LEN]> = Vec::new();
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut j = 1;
    while j < rest.len() {
        match rest[j].as_str() {
            "--key" => key = Some(take_opt(rest, &mut j)?.to_string()),
            "--out" => out = Some(take_opt(rest, &mut j)?.to_string()),
            "--cert" => {
                let cp = take_opt(rest, &mut j)?;
                let cb = fs::read(cp).map_err(|e| format!("read cert '{cp}': {e}"))?;
                certs.push(cb.try_into().map_err(|_| format!("cert '{cp}' must be {CERT_LEN} bytes"))?);
            }
            "--lib-dir" => lib_dirs.push(PathBuf::from(take_opt(rest, &mut j)?)),
            other => return Err(format!("unknown option '{other}'")),
        }
        j += 1;
    }

    let seed = read_seed(&key.ok_or("missing --key")?)?;
    let out_path = out.ok_or("missing --out")?;
    let spec_file = Path::new(spec_path);
    let base_dir = spec_file.parent().unwrap_or_else(|| Path::new("."));
    let spec_text = fs::read_to_string(spec_file).map_err(|e| format!("read spec '{spec_path}': {e}"))?;

    let (mut name, mut version, mut kind, mut desc) =
        (String::new(), String::new(), PackageKind::App, String::new());
    let (mut rights, mut fs_handles, mut posix_root) = (0u64, 0u32, false);
    let mut plugin_dirs: Vec<String> = Vec::new();
    let mut desktop = DesktopMeta {
        category: String::from("Utilities"),
        ..DesktopMeta::default()
    };
    let mut has_desktop = false;
    let mut file_specs: Vec<(FileKind, String, PathBuf)> = Vec::new();
    let mut fork_specs: Vec<(String, String, PathBuf)> = Vec::new();

    let mut section = "";
    for raw in spec_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = inner.trim();
            if section == "desktop" {
                has_desktop = true;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key_s = k.trim();
        let val_s = v.trim();
        match section {
            "package" => match key_s {
                "name" => name = strip_quotes(val_s).to_string(),
                "version" => version = strip_quotes(val_s).to_string(),
                "kind" => kind = parse_pkg_kind(strip_quotes(val_s))?,
                "description" | "desc" => desc = strip_quotes(val_s).to_string(),
                _ => {}
            },
            "capabilities" => match key_s {
                "grants" => {
                    for g in parse_ini_list(val_s) {
                        rights |= service_right(&g)
                            .ok_or_else(|| format!("unknown capability grant '{g}'"))?;
                    }
                }
                "fs_handles" => {
                    fs_handles = strip_quotes(val_s)
                        .parse()
                        .map_err(|_| "invalid fs_handles")?;
                }
                "posix_root" => posix_root = matches!(strip_quotes(val_s), "true" | "1" | "yes"),
                "plugin_dirs" => plugin_dirs = parse_ini_list(val_s),
                _ => {}
            },
            "desktop" => {
                has_desktop = true;
                match key_s {
                    "id" => desktop.id = strip_quotes(val_s).to_string(),
                    "name" => desktop.name = strip_quotes(val_s).to_string(),
                    "icon" => desktop.icon = strip_quotes(val_s).to_string(),
                    "category" => desktop.category = strip_quotes(val_s).to_string(),
                    "accepts" => desktop.accepts = parse_ini_list(val_s),
                    "role" => desktop.is_widget = strip_quotes(val_s) == "widget",
                    "slots" => desktop.slots = parse_ini_list(val_s),
                    "size" => desktop.widget_size = strip_quotes(val_s).to_string(),
                    "state_persistence" => {
                        desktop.state_persistence = matches!(strip_quotes(val_s), "true" | "1" | "yes")
                    }
                    "settings" => {
                        desktop.has_settings = matches!(strip_quotes(val_s), "true" | "1" | "yes")
                    }
                    _ => {}
                }
            }
            "files" => {
                let (fk_s, rel) = key_s
                    .split_once(':')
                    .ok_or_else(|| format!("[files] key must be <exe|lib|asset|plugin>:<rel_path>, got '{key_s}'"))?;
                let fkind = match fk_s {
                    "exe" | "executable" => FileKind::Executable,
                    "lib" | "shared" => FileKind::SharedLib,
                    "asset" => FileKind::Asset,
                    "plugin" => FileKind::Plugin,
                    other => return Err(format!("unknown file kind '{other}'")),
                };
                let p = PathBuf::from(strip_quotes(val_s));
                let full = if p.is_absolute() { p } else { base_dir.join(p) };
                file_specs.push((fkind, rel.to_string(), full));
            }
            "forks" => {
                let (rel, fname) = key_s
                    .split_once(':')
                    .ok_or_else(|| format!("[forks] key must be <rel_path>:<fork_name>, got '{key_s}'"))?;
                let p = PathBuf::from(strip_quotes(val_s));
                let full = if p.is_absolute() { p } else { base_dir.join(p) };
                fork_specs.push((rel.to_string(), fname.to_string(), full));
            }
            _ => {}
        }
    }

    if name.is_empty() || version.is_empty() {
        return Err("spec requires [package] name and version".into());
    }
    if kind == PackageKind::Widget {
        desktop.is_widget = true;
    }

    // Index available libraries from --lib-dir for automatic DT_NEEDED -> SHA-256 pinning.
    let mut lib_hashes = std::collections::BTreeMap::<String, ([u8; 32], Vec<String>)>::new();
    for dir in &lib_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            return Err(format!("cannot read --lib-dir '{}'", dir.display()));
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else { continue };
            let hash = sha256(&bytes);
            let fname = entry.file_name().to_string_lossy().into_owned();
            let (soname, needed) = if is_elf(&bytes) {
                if let Ok(info) = inspect_elf64(&bytes) {
                    (info.soname.unwrap_or(fname), info.needed)
                } else {
                    (fname, Vec::new())
                }
            } else {
                (fname, Vec::new())
            };
            lib_hashes.insert(soname, (hash, needed));
        }
    }

    let mut files = Vec::new();
    let mut first_exe = true;
    for (fkind, rel, host_path) in file_specs {
        let data = fs::read(&host_path).map_err(|e| format!("read '{}': {e}", host_path.display()))?;
        let mut extra_forks = Vec::new();
        for (frel, fname, fpath) in &fork_specs {
            if frel == &rel {
                let fb = fs::read(fpath).map_err(|e| format!("read fork '{}': {e}", fpath.display()))?;
                extra_forks.push((fname.clone(), fb));
            }
        }
        let manifest_sidecar = if fkind == FileKind::Executable {
            // Compute transitive DT_NEEDED closure pins automatically.
            let mut pins = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            let mut queue = Vec::new();
            if is_elf(&data) {
                let info = inspect_elf64(&data).map_err(|e| format!("{e}"))?;
                queue.extend(info.needed);
            }
            while let Some(need) = queue.pop() {
                if !seen.insert(need.clone()) {
                    continue;
                }
                let Some((h, sub)) = lib_hashes.get(&need) else {
                    return Err(format!("could not resolve DT_NEEDED '{need}' in --lib-dir"));
                };
                pins.push(LibPin { name: need, pin: *h });
                queue.extend(sub.clone());
            }
            let mf = Manifest {
                name: name.clone(),
                rights,
                fs_handles,
                posix_root,
                libs: pins,
                plugin_dirs: plugin_dirs.clone(),
            };
            let xml = mf.to_xml().map_err(|e| format!("{e}"))?;
            let sc = sign_sidecar(&data, &xml, &seed).map_err(|e| format!("{e}"))?;
            if first_exe && has_desktop && !extra_forks.iter().any(|(k, _)| k == GIRAFFA_MANIFEST_FORK) {
                if desktop.id.is_empty() {
                    desktop.id = name.clone();
                }
                extra_forks.push((String::from(GIRAFFA_MANIFEST_FORK), desktop.to_ini().into_bytes()));
            }
            first_exe = false;
            Some(sc)
        } else {
            None
        };
        files.push(ArchiveFile {
            rel_path: rel,
            kind: fkind,
            sha256: sha256(&data),
            data,
            manifest_sidecar,
            extra_forks,
        });
    }

    let mut archive = PackageArchive {
        meta: PackageMeta { name, version, kind, description: desc, deps: Vec::new() },
        files,
        signature: PackageSignature {
            alg: ALG_ED25519,
            signer_key_id: [0; 32],
            sig: [0; 64],
            certs,
        },
    };
    let digest = archive.sign(&seed, archive.signature.certs.clone()).map_err(|e| format!("{e}"))?;
    let encoded = archive.encode().map_err(|e| format!("{e}"))?;
    fs::write(&out_path, &encoded).map_err(|e| format!("write '{out_path}': {e}"))?;
    println!("built:    {out_path} ({} B)", encoded.len());
    println!("store_id: {}", archive.store_id().map_err(|e| format!("{e}"))?);
    println!("digest:   {}", hex_encode(&digest));
    Ok(())
}

fn open_engine(root: &str, trust_db: Option<&str>) -> Result<StoreEngine<HostFs, LocalTrustOracle>, String> {
    let hfs = HostFs::new(root).map_err(|e| format!("{e}"))?;
    let oracle = load_trust(root, trust_db)?;
    let mut engine = StoreEngine::new(hfs, oracle);
    engine.init().map_err(|e| format!("{e}"))?;
    Ok(engine)
}

fn run(os_args: &[OsString]) -> Result<(), String> {
    let raw_args: Vec<String> = os_args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    let mut root = String::from(".");
    let mut trust_db: Option<String> = None;
    let mut i = 1;

    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--root" => {
                root = String::from(take_opt(&raw_args, &mut i)?);
                i += 1;
            }
            "--trust-db" => {
                trust_db = Some(String::from(take_opt(&raw_args, &mut i)?));
                i += 1;
            }
            _ => break,
        }
    }

    let Some(cmd) = raw_args.get(i).map(|s| s.as_str()) else {
        usage();
        process::exit(2);
    };
    let rest = &raw_args[i + 1..];

    match cmd {
        "help" | "-h" | "--help" => {
            usage();
            Ok(())
        }
        "keygen" => {
            let out = rest.first().ok_or("usage: keygen <out.key>")?;
            let seed = random_seed()?;
            let kp = KeyPair::from_seed(Seed::new(seed));
            let key_id = KeyId::of(ALG_ED25519, kp.pk[..].try_into().unwrap());
            fs::write(out, format!("{}\n", hex_encode(&seed)))
                .map_err(|e| format!("write key '{out}': {e}"))?;
            println!("key:    {out}");
            println!("pubkey: {}", hex_encode(&kp.pk[..]));
            println!("key_id: {}", hex_encode(&key_id.0));
            Ok(())
        }
        "cert-issue" => {
            let (mut issuer, mut subj_hex, mut purposes_s, mut days, mut path_len, mut out) =
                (None, None, None, 365u64, 0u8, None);
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--issuer" => issuer = Some(take_opt(rest, &mut j)?.to_string()),
                    "--subject-pub" => subj_hex = Some(take_opt(rest, &mut j)?.to_string()),
                    "--purposes" => purposes_s = Some(take_opt(rest, &mut j)?.to_string()),
                    "--days" => {
                        days = take_opt(rest, &mut j)?.parse().map_err(|_| "invalid --days")?;
                    }
                    "--path-len" => {
                        path_len = take_opt(rest, &mut j)?.parse().map_err(|_| "invalid --path-len")?;
                    }
                    "--out" => out = Some(take_opt(rest, &mut j)?.to_string()),
                    other => return Err(format!("unknown option '{other}'")),
                }
                j += 1;
            }
            let issuer_seed = read_seed(&issuer.ok_or("missing --issuer")?)?;
            let issuer_id = KeyId::of(ALG_ED25519, &pubkey_of_seed(&issuer_seed));
            let subj_pk = parse_hex32(&subj_hex.ok_or("missing --subject-pub")?, "--subject-pub")?;
            let purposes = parse_purposes(&purposes_s.ok_or("missing --purposes")?)?;
            let out_path = out.ok_or("missing --out")?;
            let now = now_1601_ns();
            let mut cert = Cert::unsigned(
                issuer_id,
                subj_pk,
                purposes,
                now.saturating_sub(60 * 1_000_000_000),
                now.saturating_add(days * 86_400 * 1_000_000_000),
                path_len,
            );
            cert.sign(&issuer_seed);
            fs::write(&out_path, cert.to_bytes()).map_err(|e| format!("write cert '{out_path}': {e}"))?;
            println!("cert:       {out_path} ({CERT_LEN} B)");
            println!("issuer_id:  {}", hex_encode(&cert.issuer_id.0));
            println!("subject_id: {}", hex_encode(&cert.subject_id.0));
            Ok(())
        }
        "sign-exe" => {
            let (mut key, mut mf, mut exe, mut out) = (None, None, None, None);
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--key" => key = Some(take_opt(rest, &mut j)?.to_string()),
                    "--manifest" => mf = Some(take_opt(rest, &mut j)?.to_string()),
                    "--exe" => exe = Some(take_opt(rest, &mut j)?.to_string()),
                    "--out" => out = Some(take_opt(rest, &mut j)?.to_string()),
                    other => return Err(format!("unknown option '{other}'")),
                }
                j += 1;
            }
            let seed = read_seed(&key.ok_or("missing --key")?)?;
            let mf_path = mf.ok_or("missing --manifest")?;
            let exe_path = exe.ok_or("missing --exe")?;
            let out_path = out.unwrap_or_else(|| format!("{exe_path}.mf"));
            let mf_bytes = fs::read(&mf_path).map_err(|e| format!("read manifest: {e}"))?;
            let exe_bytes = fs::read(&exe_path).map_err(|e| format!("read exe: {e}"))?;
            let _ = parse_manifest(&mf_bytes).map_err(|e| format!("{e}"))?;
            let sidecar = sign_sidecar(&exe_bytes, &mf_bytes, &seed).map_err(|e| format!("{e}"))?;
            fs::write(&out_path, &sidecar).map_err(|e| format!("write sidecar: {e}"))?;
            println!("{out_path}: {} B ({} B manifest + 64 B sig)", sidecar.len(), mf_bytes.len());
            Ok(())
        }
        "build" => cmd_build(rest),
        "repo" => cmd_repo(rest),
        "pack" => {
            let (mut kind_s, mut name, mut ver, mut desc, mut key, mut out) =
                (None, None, None, String::new(), None, None);
            let mut certs: Vec<[u8; CERT_LEN]> = Vec::new();
            let mut files_spec: Vec<String> = Vec::new();
            let mut sidecars_spec: Vec<(String, String)> = Vec::new();
            let mut forks_spec: Vec<(String, String, String)> = Vec::new();
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--kind" => kind_s = Some(take_opt(rest, &mut j)?.to_string()),
                    "--name" => name = Some(take_opt(rest, &mut j)?.to_string()),
                    "--version" => ver = Some(take_opt(rest, &mut j)?.to_string()),
                    "--desc" => desc = take_opt(rest, &mut j)?.to_string(),
                    "--key" => key = Some(take_opt(rest, &mut j)?.to_string()),
                    "--cert" => {
                        let cp = take_opt(rest, &mut j)?;
                        let cb = fs::read(cp).map_err(|e| format!("read cert '{cp}': {e}"))?;
                        certs.push(cb.try_into().map_err(|_| format!("cert '{cp}' must be {CERT_LEN} bytes"))?);
                    }
                    "--file" => files_spec.push(take_opt(rest, &mut j)?.to_string()),
                    "--sidecar" => {
                        let s = take_opt(rest, &mut j)?;
                        let (rel, path) = s.split_once('=').ok_or("--sidecar must be <rel=path>")?;
                        sidecars_spec.push((rel.into(), path.into()));
                    }
                    "--fork" => {
                        let s = take_opt(rest, &mut j)?;
                        let (lhs, path) = s.split_once('=').ok_or("--fork must be <rel:fork=host>")?;
                        let (rel, fname) = lhs.split_once(':').ok_or("--fork must be <rel:fork=host>")?;
                        forks_spec.push((rel.into(), fname.into(), path.into()));
                    }
                    "--out" => out = Some(take_opt(rest, &mut j)?.to_string()),
                    other => return Err(format!("unknown option '{other}'")),
                }
                j += 1;
            }
            let kind = parse_pkg_kind(&kind_s.ok_or("missing --kind")?)?;
            let seed = read_seed(&key.ok_or("missing --key")?)?;
            let out_path = out.ok_or("missing --out")?;
            let mut files = Vec::new();
            for spec in files_spec {
                let (kind_tag, rhs) = spec.split_once(':').ok_or("--file must be <kind:rel=host>")?;
                let (rel_path, host_path) = rhs.split_once('=').ok_or("--file must be <kind:rel=host>")?;
                let fkind = match kind_tag {
                    "exe" | "executable" => FileKind::Executable,
                    "lib" | "shared" => FileKind::SharedLib,
                    "asset" => FileKind::Asset,
                    "plugin" => FileKind::Plugin,
                    other => return Err(format!("unknown file kind '{other}'")),
                };
                let data = fs::read(host_path).map_err(|e| format!("read '{host_path}': {e}"))?;
                let manifest_sidecar = if let Some((_, sp)) = sidecars_spec.iter().find(|(r, _)| r == rel_path) {
                    Some(fs::read(sp).map_err(|e| format!("read sidecar '{sp}': {e}"))?)
                } else {
                    None
                };
                let mut extra_forks = Vec::new();
                for (fr, fn_, fp) in &forks_spec {
                    if fr == rel_path {
                        extra_forks.push((fn_.clone(), fs::read(fp).map_err(|e| format!("read fork '{fp}': {e}"))?));
                    }
                }
                files.push(ArchiveFile {
                    rel_path: rel_path.into(),
                    kind: fkind,
                    sha256: sha256(&data),
                    data,
                    manifest_sidecar,
                    extra_forks,
                });
            }
            let mut archive = PackageArchive {
                meta: PackageMeta { name: name.ok_or("missing --name")?, version: ver.ok_or("missing --version")?, kind, description: desc, deps: Vec::new() },
                files,
                signature: PackageSignature { alg: ALG_ED25519, signer_key_id: [0; 32], sig: [0; 64], certs },
            };
            let digest = archive.sign(&seed, archive.signature.certs.clone()).map_err(|e| format!("{e}"))?;
            let encoded = archive.encode().map_err(|e| format!("{e}"))?;
            fs::write(&out_path, &encoded).map_err(|e| format!("write '{out_path}': {e}"))?;
            println!("packed:   {out_path} ({} B)", encoded.len());
            println!("store_id: {}", archive.store_id().map_err(|e| format!("{e}"))?);
            println!("digest:   {}", hex_encode(&digest));
            Ok(())
        }
        "trust" => {
            let sub = rest.first().map(|s| s.as_str()).ok_or("usage: trust <init|add-anchor|revoke|devmode|status>")?;
            let targs = &rest[1..];
            match sub {
                "init" => {
                    let mut oracle = LocalTrustOracle::new(Vec::new(), false);
                    let mut j = 0;
                    while j < targs.len() {
                        match targs[j].as_str() {
                            "--dev-mode" => oracle.set_dev_mode(match take_opt(targs, &mut j)? {
                                "on" => true,
                                "off" => false,
                                _ => return Err("--dev-mode expects on|off".into()),
                            }),
                            other => return Err(format!("unknown option '{other}'")),
                        }
                        j += 1;
                    }
                    save_trust(&root, trust_db.as_deref(), &oracle)?;
                    println!("trust db initialized (epoch={}, dev_mode={})", oracle.epoch, oracle.dev_mode);
                    Ok(())
                }
                "add-anchor" => {
                    let (mut pub_hex, mut purposes_s, mut path_len) = (None, String::from("app-sign,ca"), 2u8);
                    let mut j = 0;
                    while j < targs.len() {
                        match targs[j].as_str() {
                            "--pub" => pub_hex = Some(take_opt(targs, &mut j)?.to_string()),
                            "--purposes" => purposes_s = take_opt(targs, &mut j)?.to_string(),
                            "--path-len" => path_len = take_opt(targs, &mut j)?.parse().map_err(|_| "invalid --path-len")?,
                            other => return Err(format!("unknown option '{other}'")),
                        }
                        j += 1;
                    }
                    let mut oracle = load_trust(&root, trust_db.as_deref())?;
                    let anchor = Anchor::new(parse_hex32(&pub_hex.ok_or("missing --pub")?, "--pub")?, parse_purposes(&purposes_s)?, 0, path_len);
                    let id = anchor.key_id;
                    oracle.add_anchor(anchor);
                    save_trust(&root, trust_db.as_deref(), &oracle)?;
                    println!("added anchor {} (epoch={})", hex_encode(&id.0), oracle.epoch);
                    Ok(())
                }
                "revoke" => {
                    let mut key_id_hex = None;
                    let mut j = 0;
                    while j < targs.len() {
                        match targs[j].as_str() {
                            "--key-id" => key_id_hex = Some(take_opt(targs, &mut j)?.to_string()),
                            other => return Err(format!("unknown option '{other}'")),
                        }
                        j += 1;
                    }
                    let mut oracle = load_trust(&root, trust_db.as_deref())?;
                    let id = KeyId(parse_hex32(&key_id_hex.ok_or("missing --key-id")?, "--key-id")?);
                    oracle.revoke(id);
                    save_trust(&root, trust_db.as_deref(), &oracle)?;
                    println!("revoked {} (epoch={})", hex_encode(&id.0), oracle.epoch);
                    Ok(())
                }
                "devmode" => {
                    let mode = targs.first().map(|s| s.as_str()).ok_or("usage: trust devmode <on|off>")?;
                    let mut oracle = load_trust(&root, trust_db.as_deref())?;
                    oracle.set_dev_mode(match mode {
                        "on" => true,
                        "off" => false,
                        _ => return Err("usage: trust devmode <on|off>".into()),
                    });
                    save_trust(&root, trust_db.as_deref(), &oracle)?;
                    println!("dev_mode={} (epoch={})", oracle.dev_mode, oracle.epoch);
                    Ok(())
                }
                "status" => {
                    let oracle = load_trust(&root, trust_db.as_deref())?;
                    println!("epoch:    {}", oracle.epoch);
                    println!("dev_mode: {}", oracle.dev_mode);
                    println!("anchors:  {}", oracle.anchors.len());
                    for a in &oracle.anchors {
                        println!("  - {} purposes=0x{:x} path_len={}", hex_encode(&a.key_id.0), a.purpose, a.path_len);
                    }
                    println!("revoked:  {}", oracle.revoked.len());
                    for r in &oracle.revoked {
                        println!("  - {}", hex_encode(&r.0));
                    }
                    Ok(())
                }
                other => Err(format!("unknown trust subcommand '{other}'")),
            }
        }
        "inspect" => {
            let pkg_path = rest.first().ok_or("usage: inspect <pkg.npk>")?;
            let bytes = fs::read(pkg_path).map_err(|e| format!("read '{pkg_path}': {e}"))?;
            let engine = open_engine(&root, trust_db.as_deref())?;
            let report = engine.inspect(&bytes, Some(now_1601_ns())).map_err(|e| format!("{e}"))?;
            println!("store_id: {}", report.store_id);
            println!("package:  {} {} ({})", report.name, report.version, report.kind.as_str());
            println!("signer:   {} (via_dev={}, epoch={})", hex_encode(&report.signer_key_id.0), report.via_dev, report.verified_epoch);
            for exe in &report.executables {
                println!("exe:      {} grants={:?} fs_handles={} pins={}", exe.rel_path, service_names(exe.rights_mask), exe.fs_handles, exe.lib_pins.len());
            }
            if let Some(d) = &report.desktop {
                println!("desktop:  id={} name={} category={} accepts={:?} widget={} slots={:?}", d.app_id, d.display_name, d.category, d.accepts, d.is_widget, d.slots);
            }
            for lib in &report.provided_libs {
                println!("lib:      {} sha256={}", lib.soname, hex_encode(&lib.sha256));
            }
            Ok(())
        }
        "install" => {
            let mut pkg_paths = Vec::new();
            let mut dry_run = false;
            let mut opts = InstallOptions {
                now_ns: Some(now_1601_ns()),
                installed_by: String::from("host"),
                write_compat_mf: true,
                allow_dev_signed: false,
                audit_sign_seed: None,
            };
            let mut j = 0;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--test" | "--dry-run" => dry_run = true,
                    "--user" => opts.installed_by = take_opt(rest, &mut j)?.to_string(),
                    "--allow-dev" => opts.allow_dev_signed = true,
                    "--no-compat-mf" => opts.write_compat_mf = false,
                    "--audit-key" => opts.audit_sign_seed = Some(read_seed(take_opt(rest, &mut j)?)?),
                    other if other.starts_with("--") => return Err(format!("unknown option '{other}'")),
                    path => pkg_paths.push(path.to_string()),
                }
                j += 1;
            }
            if pkg_paths.is_empty() {
                return Err("usage: install <pkg1.npk> [pkg2.npk ...] [--test]".into());
            }
            let mut actions = Vec::with_capacity(pkg_paths.len());
            for p in &pkg_paths {
                actions.push(TxnAction::Install(fs::read(p).map_err(|e| format!("read '{p}': {e}"))?));
            }
            let mut engine = open_engine(&root, trust_db.as_deref())?;
            let rep = engine
                .execute_txn(&actions, &TxnOptions { install: opts, dry_run })
                .map_err(|e| format!("{e}"))?;
            if rep.dry_run {
                println!("dry-run OK: {} package(s)", rep.installed.len());
                for (app, mask) in &rep.planned_capabilities {
                    println!("  cap {app}: {:?}", service_names(*mask));
                }
            } else {
                for r in &rep.installed {
                    println!("installed: {} ({}) [{}] epoch={}", r.store_id, r.kind.as_str(), r.verdict.as_str(), r.verified_epoch);
                }
                if let Some(g) = rep.generation {
                    println!("generation: gen-{g}");
                }
            }
            Ok(())
        }
        "list" => {
            let show_store = rest.iter().any(|a| a == "--store");
            let engine = open_engine(&root, trust_db.as_deref())?;
            if show_store {
                for rec in engine.list_store() {
                    println!("{}  {:<8}  {} {}", rec.store_id, rec.kind.as_str(), rec.name, rec.version);
                }
            } else {
                for app in engine.list_apps() {
                    println!("{:<20}  {:<12}  gen={}  store={}", app.app_name, app.version, app.generation, app.store_id);
                }
                for (name, sid) in engine.active_datatypes() {
                    println!("{:<20}  datatype      store={sid}", name);
                }
                for (name, sid) in engine.active_themes() {
                    println!("{:<20}  theme         store={sid}", name);
                }
            }
            Ok(())
        }
        "info" => {
            let target = rest.first().ok_or("usage: info <name|store-id>")?;
            let engine = open_engine(&root, trust_db.as_deref())?;
            let rec = engine.info(target).ok_or_else(|| format!("not found: {target}"))?;
            println!("store_id: {}", rec.store_id);
            println!("name:     {}", rec.name);
            println!("version:  {}", rec.version);
            println!("kind:     {}", rec.kind.as_str());
            println!("digest:   {}", hex_encode(&rec.package_digest));
            if let Some(d) = &rec.desktop {
                println!("desktop:  id={} name={} category={} accepts={:?}", d.app_id, d.display_name, d.category, d.accepts);
            }
            if !rec.pinned_closure.is_empty() {
                println!("isolated libs (/apps/{}/lib):", rec.name);
                for (soname, sid, hash) in &rec.pinned_closure {
                    println!("  - {soname} <- {sid} ({})", hex_encode(&hash[..8]));
                }
            }
            Ok(())
        }
        "files" => {
            let target = rest.first().ok_or("usage: files <name|store-id>")?;
            let engine = open_engine(&root, trust_db.as_deref())?;
            for f in engine.query_files(target).map_err(|e| format!("{e}"))? {
                println!(
                    "{:<32}  {}  forks={:?}  active={}",
                    f.rel_path,
                    hex_encode(&f.sha256[..8]),
                    f.forks,
                    f.active_path.as_deref().unwrap_or("-")
                );
            }
            Ok(())
        }
        "owner" => {
            let path = rest.first().ok_or("usage: owner <path>")?;
            let engine = open_engine(&root, trust_db.as_deref())?;
            match engine.query_owner(path).map_err(|e| format!("{e}"))? {
                Some(o) => println!("{}  {}  {} {}", o.store_id, o.kind.as_str(), o.name, o.version),
                None => {
                    eprintln!("not owned by any installed package: {path}");
                    process::exit(1);
                }
            }
            Ok(())
        }
        "provides" => {
            let cap = rest.first().ok_or("usage: provides <capability>")?;
            let engine = open_engine(&root, trust_db.as_deref())?;
            for m in engine.query_provides(cap) {
                println!("{}  {:<8}  {} {}  cap={}  active={}", m.store_id, m.kind.as_str(), m.name, m.version, m.capability, m.active);
            }
            Ok(())
        }
        "requires" => {
            let target = rest.first().ok_or("usage: requires <name|store-id>")?;
            let engine = open_engine(&root, trust_db.as_deref())?;
            for r in engine.query_requires(target).map_err(|e| format!("{e}"))? {
                println!("{}  -> {}", r.soname_or_dep, r.resolved_store_id);
            }
            Ok(())
        }
        "whatrequires" => {
            let target = rest.first().ok_or("usage: whatrequires <target>")?;
            let engine = open_engine(&root, trust_db.as_deref())?;
            for app in engine.query_whatrequires(target) {
                println!("{app}");
            }
            Ok(())
        }
        "sig" => {
            let target = rest.first().ok_or("usage: sig <name|store-id>")?;
            let engine = open_engine(&root, trust_db.as_deref())?;
            let r = engine.receipt(target).map_err(|e| format!("{e}"))?;
            println!("store_id:     {}", r.store_id);
            println!("verdict:      {}", r.verdict.as_str());
            println!("via_dev:      {}", r.via_dev);
            println!("epoch:        {}", r.verified_epoch);
            println!("installed_by: {}", r.installed_by);
            println!("signer:       {}", hex_encode(&r.signer_key_id));
            println!("short_key_id: 0x{:016x}", r.short_key_id);
            println!("purpose_mask: 0x{:x}", r.purpose_mask);
            println!("chain_len:    {}", r.cert_chain_ids.len());
            for (idx, cid) in r.cert_chain_ids.iter().enumerate() {
                println!("  [{idx}] {}", hex_encode(cid));
            }
            for exe in &r.executables {
                println!("exe:          {} [{}] grants={:?} handles={} posix_root={} pins={}", exe.rel_path, exe.verdict.as_str(), service_names(exe.rights_mask), exe.fs_handles, exe.posix_root, exe.lib_pins.len());
            }
            Ok(())
        }
        "remove" => {
            let name = rest.first().ok_or("usage: remove <name>")?;
            let mut engine = open_engine(&root, trust_db.as_deref())?;
            engine.remove(name, Some(now_1601_ns())).map_err(|e| format!("{e}"))?;
            println!("removed {name}");
            Ok(())
        }
        "generations" => {
            let engine = open_engine(&root, trust_db.as_deref())?;
            let cur = engine.state().current_generation;
            for g in engine.generations().map_err(|e| format!("{e}"))? {
                let mark = if g.generation == cur { "*" } else { " " };
                println!("{mark} gen-{:<4} apps={}  {}", g.generation, g.active_apps.len(), g.note);
            }
            Ok(())
        }
        "run" => {
            let target = rest.first().ok_or("usage: run <app>[/<exe>] [args...]")?;
            let (app, exe) = match target.split_once('/') {
                Some((app, exe)) => (app, Some(exe)),
                None => (target.as_str(), None),
            };
            let engine = open_engine(&root, trust_db.as_deref())?;
            // The program's arguments go to it byte for byte: file names need not be UTF-8.
            let mut launcher = HostLauncher::new(&root, engine.state(), &os_args[i + 2..]);
            engine
                .run(&mut launcher, app, exe, Vec::new(), Vec::new(), String::new(), Some(now_1601_ns()))
                .map(drop)
                .map_err(|e| format!("{e}"))
        }
        "rollback" => {
            let target: u64 = rest.first().ok_or("usage: rollback <gen>")?.parse().map_err(|_| "invalid generation")?;
            let mut engine = open_engine(&root, trust_db.as_deref())?;
            let new_gen = engine.rollback(target, Some(now_1601_ns())).map_err(|e| format!("{e}"))?;
            println!("rolled back to gen-{target} (now gen-{new_gen})");
            Ok(())
        }
        "gc" => {
            let mut keep = 5usize;
            if let Some(pos) = rest.iter().position(|a| a == "--keep") {
                keep = rest.get(pos + 1).ok_or("missing value for --keep")?.parse().map_err(|_| "invalid --keep")?;
            }
            let mut engine = open_engine(&root, trust_db.as_deref())?;
            let rep = engine.gc(keep).map_err(|e| format!("{e}"))?;
            println!("gc removed {} derivation(s), kept {}", rep.removed_store_ids.len(), rep.kept_store_ids);
            Ok(())
        }
        "verify" => {
            let filter = rest.first().map(|s| s.as_str());
            let engine = open_engine(&root, trust_db.as_deref())?;
            let rep = engine.verify(filter).map_err(|e| format!("{e}"))?;
            println!("checked {} file(s), {} failure(s)", rep.checked_files, rep.failures.len());
            for fail in &rep.failures {
                eprintln!("  FAIL: {fail}");
            }
            if !rep.is_ok() {
                process::exit(1);
            }
            Ok(())
        }
        "audit" => {
            let engine = open_engine(&root, trust_db.as_deref())?;
            let rep = engine.audit(Some(now_1601_ns())).map_err(|e| format!("{e}"))?;
            println!("audit: live_epoch={} dev_mode={} entries={}", rep.live_epoch, rep.dev_mode, rep.entries.len());
            for e in &rep.entries {
                println!("  [{:<11}] {} ({}) epoch={}/{} via_dev={} -- {}", e.state.as_str(), e.store_id, e.kind.as_str(), e.installed_epoch, e.live_epoch, e.via_dev, e.detail);
            }
            if rep.has_critical_issues() {
                process::exit(1);
            }
            Ok(())
        }
        other => Err(format!("unknown command '{other}'")),
    }
}

fn main() {
    let args: Vec<OsString> = env::args_os().collect();
    if let Err(err) = run(&args) {
        eprintln!("npkg error: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use npkg_store::PkgFs;

    #[test]
    fn host_fs_emulates_forks_and_atomic_rename() {
        let dir = std::env::temp_dir().join(format!("npkg-hostfs-test-{}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut hfs = HostFs::new(&dir).unwrap();
        hfs.mkdir_p("/apps/demo/bin").unwrap();
        hfs.write_file("/apps/demo/bin/app", b"hello").unwrap();
        hfs.xset("/apps/demo/bin/app", "nomad.manifest", b"mf").unwrap();
        assert_eq!(hfs.xget("/apps/demo/bin/app", "nomad.manifest").unwrap(), b"mf");
        assert_eq!(hfs.xlist("/apps/demo/bin/app").unwrap(), vec!["nomad.manifest"]);
        assert_eq!(hfs.list_dir("/apps/demo/bin").unwrap(), vec!["app"]);

        hfs.rename("/apps/demo/bin/app", "/apps/demo/bin/app2").unwrap();
        assert_eq!(hfs.xget("/apps/demo/bin/app2", "nomad.manifest").unwrap(), b"mf");
        let _ = fs::remove_dir_all(&dir);
    }
}
