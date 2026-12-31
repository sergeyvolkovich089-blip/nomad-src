//! build-bundle — the format steps of a boot image. Each subcommand
//! turns named input files into one output file; what goes into which
//! image is `profiles/*.toml`, the order of the steps is the graph
//! `build/configure.py` writes (scripts/README.md).
//!
//! ```text
//! flatten  ELF OUT                      the loader's flat memory image
//! trim     ELF OUT                      an ELF without its unloaded tail
//! manifest OUT NAME [--grant S]... [--lib FILE]... [--fs-root posix] [--memory MIB] [--plugin-dir DIR]...
//!                                       an app's (unsigned) sidecar
//! sign     KEY IMAGE TEXT OUT           a driver's signed manifest
//! net-profile TEXT OUT                  netcfg's profile as a facts page
//! facts    OUT [--key KEY] [--fs-file PATH=FILE]... [--str NAME=FILE]... [TEXT]...
//!                                       a facts page, entries in this order
//! pack     PLAN OUT [NAME=FILE]...      boot.pak: the plan and all it names
//! ```
//!
//! A facts TEXT holds one fact per line, `#` comments:
//!
//! ```text
//! u64  <name> <value>            # a u64 fact
//! str  <name> <value>            # a string fact (no spaces)
//! ```

use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: nomad-bundle manifest OUT.mf NAME [--grant SERVICE]... [--memory MIB], or flatten|trim|sign|net-profile|facts|pack (src/main.rs)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("nomad-bundle: {why}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[&str]) -> Result<(), String> {
    match args {
        ["flatten", elf, out] => write(out, &flatten_memory_image(&read(elf)?).map_err(|e| format!("{elf}: {e}"))?),
        ["trim", elf, out] => write(out, &trim_elf(&read(elf)?).map_err(|e| format!("{elf}: {e}"))?),
        ["manifest", out, name, rest @ ..] => write(out, &app_manifest(name, rest)?),
        ["sign", key, image, text, out] => write(out, &sign_driver(&driver_key(key)?, &read(image)?, &read(text)?)?),
        ["net-profile", text, out] => {
            let facts = parse_net_profile(&read_text(text)?).map_err(|e| format!("{text}: {e}"))?;
            write(out, &var_table_of(&facts))
        }
        ["facts", out, rest @ ..] => {
            let page = var_table_of(&collect_facts(rest)?);
            // init and the servers map one page. SRV.FS maps as many as its
            // table of boot files takes.
            if page.len() > 4096 && !rest.contains(&"--fs-file") {
                return Err(format!("{out}: the facts outgrow their page ({} bytes)", page.len()));
            }
            write(out, &page)
        }
        ["pack", plan, out, files @ ..] => write(out, &boot_pack(&read_text(plan)?, files)?),
        _ => Err(USAGE.into()),
    }
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("read {path}: {e}"))
}

fn read_text(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))
}

fn write(path: &str, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("write {path}: {e}"))
}

fn pair(word: &str) -> Result<(&str, &str), String> {
    word.split_once('=').ok_or_else(|| format!("{word}: expected NAME=FILE"))
}

/// The name for the manifest of the program at `path`. srv-exec takes 31
/// letters of `[a-z0-9._-]` and starts nothing under another name.
fn app_name(path: &str) -> Result<String, String> {
    let file = Path::new(path).file_name().and_then(|n| n.to_str()).ok_or_else(|| format!("{path:?}: not a program's name"))?;
    let letter = |c: char| match c.to_ascii_lowercase() {
        c @ ('a'..='z' | '0'..='9' | '.' | '_' | '-') => c,
        _ => '-',
    };
    Ok(file.chars().take(31).map(letter).collect())
}

/// An app manifest with an empty signature (the stand's development
/// gate: `perm.signcheck off`). A library is pinned by the hash of the
/// file the image serves.
fn app_manifest(name: &str, options: &[&str]) -> Result<Vec<u8>, String> {
    use sha2::{Digest, Sha256};
    let name = app_name(name)?;
    let mut grants = String::new();
    let mut libs = String::new();
    let mut root = "";
    let mut memory = String::new();
    let mut plugins = String::new();
    for option in options.chunks(2) {
        match option {
            // "fs history=read": the service, then its attributes.
            ["--grant", words] => {
                let mut words = words.split_whitespace();
                grants += &format!("<grant service=\"{}\"", words.next().ok_or("a grant without a service")?);
                for word in words {
                    let (name, value) = pair(word)?;
                    grants += &format!(" {name}=\"{value}\"");
                }
                grants += "/>";
            }
            ["--fs-root", "posix"] if root.is_empty() => root = " fs-root=\"posix\"",
            ["--memory", mib] if memory.is_empty() && mib.parse::<u32>().is_ok_and(|n| n > 0) => {
                memory = format!(" memory=\"{mib}\"");
            }
            ["--plugin-dir", dir] => plugins += &format!("<plugin dir=\"{dir}\"/>"),
            ["--lib", file] => {
                let hex: String = Sha256::digest(read(file)?).iter().map(|b| format!("{b:02x}")).collect();
                let name = Path::new(file).file_name().and_then(|n| n.to_str()).ok_or("a library without a name")?;
                libs += &format!("<lib name=\"{name}\" pin=\"{hex}\"/>");
            }
            _ => return Err(USAGE.into()),
        }
    }
    let mut manifest = format!("<app name=\"{name}\"{root}{memory}>{grants}{libs}{plugins}</app>").into_bytes();
    manifest.extend([0; 64]);
    Ok(manifest)
}

/// The boot pack: the plan, then every image, facts page and boot file
/// its lines name (grammar: srv_init::facts::parse_plan_line), once each.
fn boot_pack(plan: &str, files: &[&str]) -> Result<Vec<u8>, String> {
    let sources: HashMap<&str, &str> = files.iter().map(|f| pair(f)).collect::<Result<_, _>>()?;
    let mut packed: Vec<(&str, Vec<u8>)> = vec![(bootpak::PLAN, plan.as_bytes().to_vec())];
    for line in plan.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (Some(image), options) = (words.get(3), words.get(4..).unwrap_or(&[])) else {
            return Err(format!("a short plan line: {line}"));
        };
        let mut names = vec![*image];
        for option in options {
            if let Some(page) = option.strip_prefix("facts=") {
                names.push(page);
            } else if let Some(list) = option.strip_prefix("modules=") {
                names.extend(list.split(',').filter(|m| !m.is_empty()));
            } else if let Some(disk) = option.strip_prefix("disk=") {
                names.push(disk);
            } else if !option.starts_with("doors=") { // `doors=` names no file
                return Err(format!("{option}: an unknown plan option"));
            }
        }
        for name in names {
            if packed.iter().any(|(n, _)| *n == name) {
                continue;
            }
            let path = sources.get(name).ok_or_else(|| format!("the plan names {name}, no file was given"))?;
            packed.push((name, read(path)?));
        }
    }
    let refs: Vec<(&str, &[u8])> = packed.iter().map(|(n, b)| (*n, b.as_slice())).collect();
    bootpak::write(&refs).map_err(|e| format!("boot pack: {e:?}"))
}

/// The facts of one page, in the order of the arguments.
fn collect_facts(args: &[&str]) -> Result<Vec<Fact>, String> {
    let mut facts = Vec::new();
    let mut files = 0;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().copied().ok_or_else(|| format!("{arg} needs a value"));
        match *arg {
            // The key srv-dev admits driver manifests by.
            "--key" => {
                for (i, word) in driver_key(value()?)?.pk[..].chunks_exact(8).enumerate() {
                    facts.push(Fact::U64(format!("dev.key.w{i}"), rd_u64(word, 0)));
                }
            }
            // The next file SRV.FS serves from the boot pack.
            "--fs-file" => {
                let (served, file) = pair(value()?)?;
                facts.push(Fact::Str(format!("fs.file.{files}"), served.into()));
                facts.push(Fact::U64(format!("fs.len.{files}"), read(file)?.len() as u64));
                files += 1;
            }
            "--str" => {
                let (name, file) = pair(value()?)?;
                facts.push(Fact::Str(name.into(), read_text(file)?.trim().into()));
            }
            text => facts.extend(parse_facts(&read_text(text)?).map_err(|e| format!("{text}: {e}"))?),
        }
    }
    agreeing(&facts)?;
    Ok(facts)
}

/// A profile adds its facts to those of the one it inherits from, and a
/// reader takes the first of a name: two values are somebody's mistake.
fn agreeing(facts: &[Fact]) -> Result<(), String> {
    for (i, fact) in facts.iter().enumerate() {
        if facts[..i].iter().any(|f| name_of(f) == name_of(fact) && f != fact) {
            return Err(format!("{} has two values", name_of(fact)));
        }
    }
    Ok(())
}

/// The driver signing key: 32 bytes in hex (`sign/driver.key`, kept
/// out of git; the build makes one, production images bring the owner's).
fn driver_key(path: &str) -> Result<ed25519_compact::KeyPair, String> {
    use ed25519_compact::{KeyPair, Seed};
    let text = read_text(path)?;
    let hex = text.trim().as_bytes();
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let bytes: Option<Vec<u8>> = hex.chunks(2)
        .map(|p| Some(digit(*p.first()?)? << 4 | digit(*p.get(1)?)?))
        .collect();
    let seed = bytes.and_then(|b| Seed::from_slice(&b).ok()).ok_or_else(|| format!("{path}: not a 32-byte hex seed"))?;
    Ok(KeyPair::from_seed(seed))
}

/// A signed driver manifest: the text, NUL-padded, then the Ed25519
/// signature of `SHA-256(image) ‖ SHA-256(text)` — `mimoza-sign
/// app-sidecar`'s page, srv-dev's `admit_signed`.
fn sign_driver(key: &ed25519_compact::KeyPair, image: &[u8], text: &[u8]) -> Result<Vec<u8>, String> {
    use sha2::Digest;
    if text.len() > 4096 - 64 || text.contains(&0) {
        return Err("a driver manifest fits its page and holds no NUL".into());
    }
    let mut msg = [0u8; 64];
    msg[..32].copy_from_slice(&sha2::Sha256::digest(image));
    msg[32..].copy_from_slice(&sha2::Sha256::digest(text));
    let mut page = vec![0u8; 4096];
    page[..text.len()].copy_from_slice(text);
    page[4096 - 64..].copy_from_slice(&key.sk.sign(msg, None)[..]);
    Ok(page)
}

// ---------------------------------------------------------------------------
// The ELF → flat memory image step (the loader's own image contract)
// ---------------------------------------------------------------------------

/// The page size the loader/planner speak (segments' page grid).
const PAGE: u64 = 4096;

/// One program header, the fields the flatten step needs.
struct Phdr64 {
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(w)
}

/// The kernel starts a thread only at an address divisible by 16: a program
/// that breaks this would be refused on the machine, not here.
fn aligned_entry(elf: &[u8]) -> Result<(), String> {
    match rd_u64(elf, 24) {
        entry if entry % 16 == 0 => Ok(()),
        entry => Err(format!("the entry {entry:#x} is not aligned to 16")),
    }
}

/// Turns cargo's static-PIE ELF into the loader's flat memory image:
/// every `PT_LOAD`'s file bytes land at its link-time `p_vaddr`, the
/// `.bss` tails and the inter-segment gaps are zero, the length is
/// `max(vaddr + memsz)` rounded up to a page. The ELF header and the
/// phdr table ride along inside the first (vaddr 0) segment — the
/// image stays a parseable ELF for the loader's `PT_DYNAMIC` walk
/// (in a flat image a VA *is* a file offset).
///
/// Refuses, loudly, everything the loader would refuse downstream:
/// non-ELF, non-x86_64, non-ET_DYN. A `PT_TLS` rides along
/// (2026-12-07): its `.tdata` lies inside a `PT_LOAD`, so the flat
/// image already holds the template at its VA, and the plan parser
/// records it for the loader (`nomad::tls`).
fn flatten_memory_image(raw: &[u8]) -> Result<Vec<u8>, String> {
    const PT_LOAD: u32 = 1;
    if raw.len() < 64 {
        return Err("shorter than an ELF header".into());
    }
    if &raw[0..4] != b"\x7fELF" {
        return Err("not an ELF".into());
    }
    if raw[4] != 2 || raw[5] != 1 {
        return Err("not ELF64 little-endian".into());
    }
    let etype = rd_u16(raw, 16);
    let machine = rd_u16(raw, 18);
    if machine != 0x3E {
        return Err(format!("not x86-64 (e_machine={machine:#x})"));
    }
    if etype != 3 {
        return Err(format!("not ET_DYN/PIE (e_type={etype}; the loader builds from PIE only)"));
    }
    let phoff = rd_u64(raw, 32) as usize;
    let phentsize = rd_u16(raw, 54) as usize;
    let phnum = rd_u16(raw, 56) as usize;
    if phentsize != 56 || phnum == 0 || phnum > 64 {
        return Err(format!("bad phdr table (entsize={phentsize}, num={phnum})"));
    }
    aligned_entry(raw)?;
    let mut loads: Vec<Phdr64> = Vec::new();
    for i in 0..phnum {
        let p = phoff + i * phentsize;
        if p + 56 > raw.len() {
            return Err("phdr table overruns the file".into());
        }
        let ptype = rd_u32(raw, p);
        if ptype != PT_LOAD {
            continue;
        }
        loads.push(Phdr64 {
            offset: rd_u64(raw, p + 8),
            vaddr: rd_u64(raw, p + 16),
            filesz: rd_u64(raw, p + 32),
            memsz: rd_u64(raw, p + 40),
        });
    }
    if loads.is_empty() {
        return Err("no PT_LOAD".into());
    }
    // The image length: every segment's memory end, page-rounded up.
    let mut image_end: u64 = 0;
    for ph in &loads {
        let end = ph
            .vaddr
            .checked_add(ph.memsz)
            .ok_or_else(|| "vaddr+memsz wraps".to_string())?;
        image_end = image_end.max(end);
    }
    let len = ((image_end + PAGE - 1) / PAGE) * PAGE;
    let mut flat = vec![0u8; len as usize];
    // The ELF header + the phdr table ride first (a PT_LOAD at vaddr 0
    // normally covers them; the explicit copy keeps the image parseable
    // even for odd layouts — the same bytes, written twice at worst).
    let ehdr_len = 64 + phnum * phentsize;
    if phoff + ehdr_len <= raw.len() {
        let take = ehdr_len.min(len as usize);
        flat[..take].copy_from_slice(&raw[..take]);
    }
    for ph in &loads {
        let src = ph.offset as usize;
        let take = ph.filesz as usize;
        let dst = ph.vaddr as usize;
        if src + take > raw.len() {
            return Err(format!(
                "PT_LOAD file span [{:#x}..{:#x}) overruns the file ({:#x})",
                src,
                src + take,
                raw.len()
            ));
        }
        if dst + take > flat.len() {
            return Err(format!(
                "PT_LOAD memory span [{:#x}..{:#x}) overruns the image ({:#x})",
                dst,
                dst + take,
                flat.len()
            ));
        }
        flat[dst..dst + take].copy_from_slice(&raw[src..src + take]);
    }
    Ok(flat)
}

/// Trims a raw ELF to its loadable bytes: everything past the last
/// `PT_LOAD`'s (and `PT_DYNAMIC`'s) file bytes — the section headers,
/// the symbols, the debug info — goes, and the header's section-table
/// words are zeroed (a loader walks program headers only). The FS
/// serves the result; SRV.Dev parses and relocates it.
fn trim_elf(raw: &[u8]) -> Result<Vec<u8>, String> {
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    if raw.len() < 64 || &raw[0..4] != b"\x7fELF" || raw[4] != 2 || raw[5] != 1 {
        return Err("not a little-endian ELF64".into());
    }
    let phoff = rd_u64(raw, 32) as usize;
    let phentsize = rd_u16(raw, 54) as usize;
    let phnum = rd_u16(raw, 56) as usize;
    if phentsize != 56 || phoff + phnum * 56 > raw.len() {
        return Err("program headers outside the file".into());
    }
    aligned_entry(raw)?;
    let mut end = phoff + phnum * 56;
    for i in 0..phnum {
        let p = phoff + i * 56;
        let kind = rd_u32(raw, p);
        if kind == PT_LOAD || kind == PT_DYNAMIC {
            let off = rd_u64(raw, p + 8) as usize;
            let filesz = rd_u64(raw, p + 32) as usize;
            end = end.max(off + filesz);
        }
    }
    if end > raw.len() {
        return Err("a segment runs past the file".into());
    }
    let mut out = raw[..end].to_vec();
    out[40..48].copy_from_slice(&0u64.to_le_bytes()); // e_shoff
    out[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum
    out[62..64].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx
    Ok(out)
}

// ---------------------------------------------------------------------------
// The VarTable page generator (the frozen format's own writer)
// ---------------------------------------------------------------------------

/// One manifest fact.
#[derive(PartialEq)]
enum Fact {
    U64(String, u64),
    Str(String, String),
}

/// netcfg's portable profile. An empty fact set explicitly selects DHCP.
fn parse_net_profile(text: &str) -> Result<Vec<Fact>, &'static str> {
    let mut words = text.split_ascii_whitespace();
    match words.next() {
        Some("dhcp") if words.next().is_none() => return Ok(Vec::new()),
        Some("static") => {}
        _ => return Err("expected dhcp or static IPv4/PREFIX GATEWAY DNS"),
    }
    let (address, prefix) = words.next().and_then(|word| word.split_once('/'))
        .ok_or("expected an address with a prefix")?;
    let ip = |text: &str| {
        text.parse::<Ipv4Addr>().ok().filter(|addr| (1..=223).contains(&addr.octets()[0]))
            .map(|addr| u64::from(u32::from(addr))).ok_or("invalid unicast IPv4 address")
    };
    let prefix = prefix.parse::<u64>().ok()
        .filter(|n| *n <= 32 && n.to_string() == prefix).ok_or("invalid prefix")?;
    let mut facts = vec![
        Fact::U64("net.ip".into(), ip(address)?),
        Fact::U64("net.prefix".into(), prefix),
    ];
    for name in ["net.gw", "net.dns"] {
        let value = words.next().ok_or("expected gateway and DNS, use - to omit either")?;
        if value != "-" {
            facts.push(Fact::U64(name.into(), ip(value)?));
        }
    }
    if words.next().is_some() {
        return Err("unexpected profile field");
    }
    Ok(facts)
}

/// Parses a readable facts file.
fn parse_facts(text: &str) -> Result<Vec<Fact>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        out.push(match words[..] {
            ["u64", name, value] => Fact::U64(name.into(), value.parse().map_err(|_| format!("{line}: not a u64"))?),
            ["str", name, value] => Fact::Str(name.into(), value.into()),
            _ => return Err(format!("{line}: expected `u64|str NAME VALUE`")),
        });
    }
    Ok(out)
}

/// The FNV-1a over the name (the loader's frozen lookup's own word).
fn var_id(name: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// The entry kinds (the frozen table's own words).
const KIND_U64: u64 = 1;
const KIND_STRING: u64 = 2;
/// The frozen VarTable format version (the reader's own word — pinned
/// by every facts test).
const VAR_FORMAT_VERSION: u64 = 5;

/// Builds one page-aligned VarTable.
///
/// The layout (the reader's own frozen shape, restated):
/// `+0` version (u64), `+8` count, `+16` entries_off (40),
/// `+24` strings_off, `+32` strings_len, then `count` entries of 40
/// bytes (`id`, `kind`, `value` | `offset`, `len`), then the strings.
fn var_table_of(facts: &[Fact]) -> Vec<u8> {
    let count = facts.len() as u64;
    let entries_off = 40usize;
    let strings_off = entries_off + facts.len() * 40;
    let mut strings: Vec<u8> = Vec::new();
    let mut entries: Vec<u8> = Vec::new();
    for fact in facts {
        entries.extend_from_slice(&var_id(name_of(fact)).to_le_bytes());
        match fact {
            Fact::U64(_, v) => {
                entries.extend_from_slice(&KIND_U64.to_le_bytes());
                entries.extend_from_slice(&v.to_le_bytes());
                entries.extend_from_slice(&0u64.to_le_bytes());
                entries.extend_from_slice(&0u64.to_le_bytes());
            }
            Fact::Str(_, s) => {
                entries.extend_from_slice(&KIND_STRING.to_le_bytes());
                entries.extend_from_slice(&0u64.to_le_bytes());
                entries.extend_from_slice(&strings.len().to_le_bytes());
                strings.extend_from_slice(s.as_bytes());
                strings.push(0);
                entries.extend_from_slice(&(s.len() as u64).to_le_bytes());
            }
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(&VAR_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(entries_off as u64).to_le_bytes());
    out.extend_from_slice(&(strings_off as u64).to_le_bytes());
    out.extend_from_slice(&(strings.len() as u64).to_le_bytes());
    out.extend_from_slice(&entries);
    out.extend_from_slice(&strings);
    // The page alignment (the init's embedding discipline: whole
    // pages, the facts' own budget).
    while out.len() % 4096 != 0 {
        out.push(0);
    }
    out
}

fn name_of(fact: &Fact) -> &str {
    match fact {
        Fact::U64(n, _) | Fact::Str(n, _) => n,
    }
}

/// The writers against the crates that read them at boot.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_profile_round_trips() {
        assert!(parse_net_profile("dhcp\n").unwrap().is_empty());
        let page = var_table_of(&parse_net_profile("static 10.0.2.20/24 - 10.0.2.3\n").unwrap());
        let vars = boot_protocol::vars::VarWindow::open(&page).unwrap();
        assert_eq!(vars.u64_var(var_id("net.ip")).unwrap(), 0x0a000214);
        assert_eq!(vars.u64_var(var_id("net.prefix")).unwrap(), 24);
        assert!(vars.u64_var(var_id("net.gw")).is_err());
        assert_eq!(vars.u64_var(var_id("net.dns")).unwrap(), 0x0a000203);
        for bad in ["", "dhcp extra", "static 10.0.2.20/33 - -", "static 239.0.0.1/24 - -",
                    "static 10.0.2.20/24 10.0.2.2", "static 10.0.2.20/24 - x"] {
            assert!(parse_net_profile(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_fact_has_one_value() {
        let facts = |text| parse_facts(text).unwrap();
        assert!(agreeing(&facts("u64 a 1\nstr b x\nu64 a 1\n")).is_ok());
        assert!(agreeing(&facts("u64 a 1\nu64 a 2\n")).is_err());
        assert!(agreeing(&facts("u64 a 1\nstr a 1\n")).is_err());
    }

    /// Only the table of boot files may take several pages: every other
    /// reader maps one.
    #[test]
    fn a_table_of_files_outgrows_a_page() {
        let dir = std::env::temp_dir().join(format!("nomad-bundle-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        let (file, text, out) = (at("file"), at("text"), at("out"));
        fs::write(&file, "four").unwrap();
        let served: Vec<String> = (0..60).map(|n| format!("/system/bin/program-{n}={file}")).collect();
        let mut args = vec!["facts", &out];
        served.iter().for_each(|f| args.extend(["--fs-file", f.as_str()]));
        run(&args).unwrap();
        let table = fs::read(&out).unwrap();
        assert_eq!(table.len(), 8192);
        let vars = boot_protocol::vars::VarWindow::open(&table).unwrap();
        assert_eq!(vars.str_var(var_id("fs.file.59")), Ok("/system/bin/program-59"));
        assert_eq!(vars.u64_var(var_id("fs.len.59")), Ok(4));

        fs::write(&text, (0..120).map(|n| format!("u64 probe.{n} {n}\n")).collect::<String>()).unwrap();
        assert!(run(&["facts", &out, &text]).unwrap_err().contains("outgrow"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_facts_page_round_trips() {
        let facts = parse_facts("# the probe\nu64 probe.one 7\nstr probe.word kerberos # a comment\n").unwrap();
        let page = var_table_of(&facts);
        assert_eq!(page.len() % 4096, 0, "the page's own alignment");

        // The frozen header (the reader's own shape).
        let h = |at: usize| rd_u64(&page, at);
        assert_eq!(h(0), VAR_FORMAT_VERSION);
        assert_eq!(h(8), 2);
        assert_eq!(h(16), 40);
        assert_eq!(h(24), 40 + 2 * 40);

        let w = boot_protocol::vars::VarWindow::open(&page).expect("the frozen reader opens");
        assert_eq!(w.u64_var(var_id("probe.one")), Ok(7));
        assert_eq!(w.str_var(var_id("probe.word")), Ok("kerberos"));
        for bad in ["u64 probe.one seven", "i64 probe.one 7", "str probe.word two words", "u64 probe.one"] {
            assert!(parse_facts(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_pack_holds_what_the_plan_names() {
        let file = |name: &str, bytes: &[u8]| {
            let path = std::env::temp_dir().join(format!("build-bundle-{}-{name}", std::process::id()));
            fs::write(&path, bytes).unwrap();
            path.to_str().unwrap().to_string()
        };
        let (image, page) = (file("image", b"image"), file("page", b"page"));
        let given = [format!("srv-x={image}"), format!("facts-x.bin={page}"), format!("unused={page}")];
        let given: Vec<&str> = given.iter().map(String::as_str).collect();
        let pack = boot_pack("# plan\nx x 1 srv-x facts=facts-x.bin\ny y 1 srv-x\n", &given).unwrap();
        let holds = |needle: &[u8]| pack.windows(needle.len()).any(|w| w == needle);
        assert!(holds(b"facts-x.bin") && !holds(b"unused"));
        assert!(boot_pack("x x 1 srv-x doors=install\n", &given).is_ok(), "doors name no file");
        assert!(boot_pack("x x 1 srv-y\n", &given).unwrap_err().contains("srv-y"));
        assert!(boot_pack("x x 1\n", &given).is_err());
        assert!(boot_pack("x x 1 srv-x fact=facts-x.bin\n", &given).is_err());
        let _ = (fs::remove_file(image), fs::remove_file(page));
    }

    #[test]
    fn a_program_starts_at_an_aligned_address() {
        let mut elf = [0u8; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        (elf[32], elf[54]) = (64, 56); // e_phoff, e_phentsize
        elf[24..26].copy_from_slice(&0x70e8u16.to_le_bytes());
        assert!(trim_elf(&elf).unwrap_err().contains("0x70e8"));
        elf[24] = 0xf0;
        assert!(trim_elf(&elf).is_ok());
    }

    #[test]
    fn an_app_manifest_lists_its_grants() {
        let text = app_manifest("lynx", &["--grant", "fs handles=64 history=read", "--grant", "net"]).unwrap();
        let (xml, signature) = text.split_at(text.len() - 64);
        assert_eq!(xml, b"<app name=\"lynx\"><grant service=\"fs\" handles=\"64\" history=\"read\"/><grant service=\"net\"/></app>");
        assert_eq!(signature, [0; 64]);
        let text = app_manifest("cc", &["--memory", "1024", "--fs-root", "posix"]).unwrap();
        assert!(text.starts_with(b"<app name=\"cc\" fs-root=\"posix\" memory=\"1024\"></app>"));
        assert!(app_manifest("cc", &["--memory", "0"]).is_err());
        let text = app_manifest("target/debug/My App+1", &[]).unwrap();
        assert!(text.starts_with(b"<app name=\"my-app-1\"></app>"));
        assert_eq!(app_name(&"x".repeat(40)).unwrap().len(), 31);
        assert!(app_manifest("", &[]).is_err());
        assert!(app_manifest("lynx", &["--grant", ""]).is_err());
        assert!(app_manifest("lynx", &["--grant", "fs history"]).is_err());
    }
}
