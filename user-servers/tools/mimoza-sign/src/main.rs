//! mimoza-sign — the ESP inventory signer (docs/loader.md, the signed
//! manifest) **and the application sidecar signer** (docs/servers.md
//! §14, SRV.Perm's signature gate): the loader refuses unsigned code,
//! so the ESP's payloads ride a SHA-256 inventory (`manifest.json`)
//! with a detached Ed25519 signature (`manifest.sig`), the public key
//! compiled into the loader. The dev seed lives at `sign/dev.key`
//! (hex, 64 chars) — reproducible test loop; production keys are the
//! owner's.
//!
//! ```text
//! mimoza-sign generate             a fresh dev keypair (seed → stdout)
//! mimoza-sign refresh              esp/mimoza → manifest.json
//! mimoza-sign sign                 manifest.json + sign/dev.key → manifest.sig
//! mimoza-sign app-keygen           a fresh app keypair (seed → sign/app.key,
//!                                  the pubkey → stdout for perm.key.w0..w3)
//! mimoza-sign app-sidecar <mf> <elf>
//!                                  the manifest text + the image's digest,
//!                                  signed with sign/app.key → <elf>.mf
//!                                  (text, NUL pad, 64-byte signature tail)
//! mimoza-sign key-pub <seed-file>  the seed's public key (hex)
//! mimoza-sign key-id <pubkey-hex>  the key's libtrust fingerprint (hex)
//! mimoza-sign cert-issue <issuer-seed-file> <subject-pubkey-hex>
//!                        <purposes> <days> <path_len> <out>
//!                                  a libtrust certificate (KEYS.md §2.2);
//!                                  purposes: comma list of app-sign,
//!                                  token-issue,fs-wrap,ca,dev,key-rotate,
//!                                  license-issue
//! mimoza-sign devmode-stmt <signer-seed-file> <device-id-hex>
//!                        <on|off> <hours> <nonce> <out>
//!                                  the root-signed developer-mode
//!                                  statement (KEYS.md §3)
//! ```

use ed25519_compact::{KeyPair, Seed};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

/// The dev key's home (the repo root's `sign/dev.key`, hex seed).
const KEY_PATH: &str = "sign/dev.key";
/// The app key's home (the repo root's `sign/app.key`, hex seed —
/// SRV.Perm's signature gate's dev identity; the pubkey rides the
/// boot config's `perm.key.w0..w3` facts).
const APP_KEY_PATH: &str = "sign/app.key";
/// The ESP's payload directory (repo-relative).
const ESP_DIR: &str = "esp/mimoza";

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    match mode.as_str() {
        "generate" => generate(),
        "refresh" => refresh(),
        "sign" => sign(),
        "app-keygen" => app_keygen(),
        "app-sidecar" => {
            let mf = std::env::args().nth(2).expect("usage: app-sidecar <manifest> <image>");
            let elf = std::env::args().nth(3).expect("usage: app-sidecar <manifest> <image>");
            app_sidecar(&mf, &elf);
        }
        "key-pub" | "key-id" | "cert-issue" | "devmode-stmt" => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            trust_command(&mode, &args);
        }
        _ => {
            eprintln!("usage: mimoza-sign {{generate|refresh|sign|app-keygen|app-sidecar|key-pub|key-id|cert-issue|devmode-stmt}}");
            eprintln!("  generate      a fresh dev keypair (the pubkey goes into the loader)");
            eprintln!("  refresh       walk {ESP_DIR}, emit manifest.json");
            eprintln!("  sign          manifest.json + sign/dev.key → manifest.sig");
            eprintln!("  app-keygen    a fresh app keypair (seed → sign/app.key, the perm.key.* words)");
            eprintln!("  app-sidecar   <manifest> <image> → the signed sidecar <image>.mf");
            eprintln!("  key-pub       <seed-file> → public key (hex)");
            eprintln!("  key-id        <pubkey-hex> → libtrust fingerprint (hex)");
            eprintln!("  cert-issue    <issuer-seed> <subject-pubkey> <purposes> <days> <path_len> <out>");
            eprintln!("  devmode-stmt  <signer-seed> <device-id> <on|off> <hours> <nonce> <out>");
            std::process::exit(2);
        }
    }
}

/// `generate`: a fresh keypair — the seed printed to copy into
/// `sign/dev.key`, the pubkey to paste into the loader's
/// `MANIFEST_PUBKEY` (the pair is the dev loop's identity).
fn generate() {
    let mut seed_bytes = [0u8; 32];
    // SAFETY of the read: /dev/urandom is infinite — one read is the
    // documented use (the file never ends).
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .expect("urandom")
        .read_exact(&mut seed_bytes)
        .expect("urandom read");
    let kp = KeyPair::from_seed(Seed::from_slice(&seed_bytes).expect("32 bytes"));
    let seed = kp.sk.seed();
    println!("// sign/dev.key (hex seed — keep this file, it IS the dev identity):");
    println!("{}", hex(&seed[..]));
    println!("// loader MANIFEST_PUBKEY (verify.rs):");
    println!("{}", hex(&kp.pk[..]));
}

/// The inventory's kind: the JSON declares, the ELF decides — the
/// name decides here (the loader re-checks against the real ELF).
fn kind_of(path: &str) -> &'static str {
    if path.ends_with("kernel.elf") {
        "kernel"
    } else if path.ends_with(".elf") {
        "server"
    } else {
        "asset"
    }
}

/// `refresh`: walks `esp/mimoza` (files only, sorted — deterministic
/// output), hashes each payload, emits `manifest.json`. The loader's
/// inventory cap is 24 entries — the tool refuses a 25th.
fn refresh() {
    let esp = Path::new(ESP_DIR);
    let mut entries: Vec<(PathBuf, String)> = Vec::new();
    for p in fs::read_dir(esp).expect("esp/mimoza exists") {
        let p = p.expect("dirent").path();
        if p.is_file() {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            // The inventory never lists itself (the cap is 16).
            if name == "manifest.json" || name == "manifest.sig" {
                continue;
            }
            entries.push((p.clone(), name));
        }
    }
    entries.sort_by(|a, b| a.1.cmp(&b.1));
    if entries.len() > 24 {
        eprintln!("the loader's inventory cap is 24 — {} files", entries.len());
        std::process::exit(1);
    }
    let mut json = String::from("{\n  \"version\": 1,\n  \"files\": [\n");
    for (i, (p, name)) in entries.iter().enumerate() {
        let bytes = fs::read(p).expect("readable");
        let hash = Sha256::digest(&bytes);
        // The ESP-relative path (the loader's inventory vocabulary:
        // `mimoza/…` — the volume root is the ESP).
        let rel = format!("mimoza/{name}");
        json.push_str(&format!(
            "    {{ \"path\": \"{}\", \"kind\": \"{}\", \"sha256\": \"{}\", \"size\": {} }}{}\n",
            rel,
            kind_of(&rel),
            hex(&hash),
            bytes.len(),
            if i + 1 == entries.len() { "" } else { "," },
        ));
    }
    json.push_str("  ],\n  \"policy\": { \"allow_unsigned\": false }\n}\n");
    fs::write("esp/mimoza/manifest.json", json).expect("write");
    println!("manifest.json: {} file(s)", entries.len());
}

/// `sign`: the detached Ed25519 signature over the EXACT
/// `manifest.json` bytes with the dev seed.
fn sign() {
    let seed_hex = fs::read_to_string(KEY_PATH).expect("sign/dev.key (hex seed)");
    let seed = unhex(seed_hex.trim());
    let kp = KeyPair::from_seed(Seed::from_slice(&seed).expect("32-byte seed"));
    let manifest = fs::read("esp/mimoza/manifest.json").expect("manifest.json");
    let sig = kp.sk.sign(&manifest, None);
    let bytes: &[u8] = &sig[..];
    fs::write("esp/mimoza/manifest.sig", bytes).expect("write");
    println!("manifest.sig: {} bytes", bytes.len());
}

/// `app-keygen`: a fresh application keypair — the seed written to
/// `sign/app.key` (gitignored like the dev seed), the pubkey printed
/// as the four `perm.key.w0..w3` fact words (u64 little-endian) for
/// the boot config. A fresh key invalidates every signed sidecar —
/// re-sign them all; that is what rotating an identity means.
fn app_keygen() {
    let mut seed_bytes = [0u8; 32];
    // SAFETY of the read: /dev/urandom is infinite — one read is the
    // documented use (the file never ends).
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .expect("urandom")
        .read_exact(&mut seed_bytes)
        .expect("urandom read");
    let kp = KeyPair::from_seed(Seed::from_slice(&seed_bytes).expect("32 bytes"));
    fs::create_dir_all("sign").expect("sign/ dir");
    fs::write(APP_KEY_PATH, hex(&kp.sk.seed()[..])).expect("write app.key");
    println!("// sign/app.key (hex seed — keep this file, it IS the app identity):");
    println!("{}", hex(&kp.sk.seed()[..]));
    println!("// the boot config's perm.key.* words (config.json vars, u64 LE):");
    let pk = kp.pk[..].to_vec();
    for (i, word) in pk.chunks_exact(8).enumerate() {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(word);
        println!("  {{ \"name\": \"perm.key.w{}\", \"u64\": {} }}", i, u64::from_le_bytes(buf));
    }
}

/// `app-sidecar <manifest> <image>`: builds the signed sidecar —
/// `SHA-256(image bytes) ‖ SHA-256(manifest text)` signed with the
/// app key, the output page = the manifest text, NUL-padded to
/// 4096−64, then the raw 64-byte signature. Written next to the
/// image as `<image>.mf`.
fn app_sidecar(mf_path: &str, elf_path: &str) {
    let seed_hex = fs::read_to_string(APP_KEY_PATH)
        .unwrap_or_else(|_| panic!("{APP_KEY_PATH} (hex seed) — run app-keygen first"));
    let seed = unhex(seed_hex.trim());
    let kp = KeyPair::from_seed(Seed::from_slice(&seed).expect("32-byte seed"));
    let text = fs::read(mf_path).expect("the manifest text file");
    let image = fs::read(elf_path).expect("the image file");
    // The signed message: the image's digest ‖ the manifest's digest
    // (the program AND its permission declaration — a swapped
    // manifest breaks the signature).
    let mut msg = [0u8; 64];
    msg[..32].copy_from_slice(&Sha256::digest(&image));
    msg[32..].copy_from_slice(&Sha256::digest(&text));
    let sig = kp.sk.sign(&msg, None);
    // The sidecar page: the text, NUL-padded to (4096 − 64), then the
    // signature tail — SRV.Perm's `split` reads exactly this shape.
    let mut page = vec![0u8; 4096];
    let text_len = text.len().min(4096 - 64);
    page[..text_len].copy_from_slice(&text[..text_len]);
    page[4096 - 64..].copy_from_slice(&sig[..]);
    let out = format!("{elf_path}.mf");
    fs::write(&out, &page).expect("write the sidecar");
    println!("{out}: {text_len} B text + 64 B signature");
}

/// Nanoseconds since the 1601 anchor (the libtrust clock).
fn now_1601_ns() -> u64 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs();
    (unix + 11_644_473_600) * 1_000_000_000
}

fn seed_file_keypair(path: &str) -> KeyPair {
    let seed_hex = fs::read_to_string(path).unwrap_or_else(|_| panic!("{path} (hex seed)"));
    KeyPair::from_seed(Seed::from_slice(&unhex(seed_hex.trim())).expect("32-byte seed"))
}

fn hex32(s: &str) -> [u8; 32] {
    unhex(s.trim()).try_into().expect("32 bytes (64 hex chars)")
}

fn parse_purposes(list: &str) -> u32 {
    use libtrust::purpose;
    list.split(',')
        .map(|name| match name.trim() {
            "app-sign" => purpose::APP_SIGN,
            "token-issue" => purpose::TOKEN_ISSUE,
            "fs-wrap" => purpose::FS_WRAP,
            "ca" => purpose::CA,
            "dev" => purpose::DEV,
            "key-rotate" => purpose::KEY_ROTATE,
            "license-issue" => purpose::LICENSE_ISSUE,
            other => panic!("unknown purpose `{other}`"),
        })
        .fold(0, |a, b| a | b)
}

/// The libtrust commands (KEYS.md): key fingerprints, certificates
/// and the developer-mode statement.
fn trust_command(mode: &str, args: &[String]) {
    use libtrust::{Cert, DevModeStatement, KeyId, ALG_ED25519};
    let need = |n: usize| {
        if args.len() != n {
            eprintln!("mimoza-sign {mode}: expects {n} argument(s), got {}", args.len());
            std::process::exit(2);
        }
    };
    match mode {
        "key-pub" => {
            need(1);
            println!("{}", hex(&seed_file_keypair(&args[0]).pk[..]));
        }
        "key-id" => {
            need(1);
            println!("{}", hex(&KeyId::of(ALG_ED25519, &hex32(&args[0])).0));
        }
        "cert-issue" => {
            need(6);
            let issuer = seed_file_keypair(&args[0]);
            let subject = hex32(&args[1]);
            let purposes = parse_purposes(&args[2]);
            let days: u64 = args[3].parse().expect("days");
            let path_len: u8 = args[4].parse().expect("path_len 0..=255");
            let now = now_1601_ns();
            let mut cert = Cert::unsigned(
                KeyId::of(ALG_ED25519, &issuer.pk),
                subject,
                purposes,
                now,
                now + days * 86_400 * 1_000_000_000,
                path_len,
            );
            cert.sign(&issuer.sk);
            fs::write(&args[5], cert.to_bytes()).expect("write the certificate");
            println!("{}: {} B, subject {}", args[5], libtrust::CERT_LEN, hex(&cert.subject_id.0));
        }
        "devmode-stmt" => {
            need(6);
            let signer = seed_file_keypair(&args[0]);
            let device = KeyId(hex32(&args[1]));
            let on = match args[2].as_str() {
                "on" => true,
                "off" => false,
                other => panic!("`{other}`: on or off"),
            };
            let hours: u64 = args[3].parse().expect("hours");
            let nonce: u64 = args[4].parse().expect("nonce");
            let stmt = DevModeStatement::sign(
                &signer.sk,
                KeyId::of(ALG_ED25519, &signer.pk),
                device,
                on,
                now_1601_ns() + hours * 3_600 * 1_000_000_000,
                nonce,
            );
            fs::write(&args[5], stmt.to_bytes()).expect("write the statement");
            println!("{}: {} B, devmode {} nonce {nonce}", args[5], libtrust::STMT_LEN, args[2]);
        }
        _ => unreachable!(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect()
}
