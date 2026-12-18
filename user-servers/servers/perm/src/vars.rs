//! The module window's `VarTable` reader — the `perm.*` facts (the
//! same frozen-reader discipline every server's facts module keeps).
//!
//! * `perm.signcheck` — the closed dictionary `on`/`off` (default
//!   `on`): the signature gate's mode. An unknown word refuses (the
//!   loader and the server disagreeing — never a guess).
//! * `perm.key.w0..w3` — the verifying key's four u64 words
//!   (little-endian across the four facts = the 32-byte Ed25519
//!   public key). Absent: the compiled-in dev key.

use boot_protocol::vars::VarWindow;
use boot_protocol::VarError;

use permabi::{VAR_CRASHTEST_MS, VAR_KEY_W0, VAR_KEY_W1, VAR_KEY_W2, VAR_KEY_W3, VAR_SIGNCHECK};

use permgate::DEV_PUBKEY;

/// The facts the bring-up reads: the gate's mode and key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermVars {
    /// `perm.signcheck`'s world (`true` = the checking mode).
    pub checking: bool,
    /// The verifying key (the facts' words or the dev key).
    pub key: [u8; 32],
    /// `perm.crashtest_ms` (stand only): see permabi.
    pub crashtest_ms: Option<u64>,
}

/// The lookup: the two facts the bring-up reads, as one record.
/// Missing facts fall to the documented defaults (`on`, the dev
/// key); an unknown dictionary word is a refusal.
pub fn perm_vars(window: &VarWindow<'_>) -> Result<PermVars, VarError> {
    let checking = match window.str_var(boot_protocol::var_id(VAR_SIGNCHECK)) {
        Err(VarError::NotFound) => true,
        Err(e) => return Err(e),
        Ok(word) => match word {
            permabi::SIGNCHECK_ON => true,
            permabi::SIGNCHECK_OFF => false,
            _ => return Err(VarError::NotFound),
        },
    };
    let word = |name: &str| -> Result<Option<u64>, VarError> {
        match window.u64_var(boot_protocol::var_id(name)) {
            Err(VarError::NotFound) => Ok(None),
            Err(e) => Err(e),
            Ok(v) => Ok(Some(v)),
        }
    };
    let words = [word(VAR_KEY_W0)?, word(VAR_KEY_W1)?, word(VAR_KEY_W2)?, word(VAR_KEY_W3)?];
    let key = if words.iter().all(|w| w.is_some()) {
        let mut key = [0u8; 32];
        for (i, w) in words.iter().map(|w| w.unwrap()).enumerate() {
            key[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
        key
    } else {
        // Absent (or partial — the key travels as the whole quad or
        // not at all): the compiled-in dev key.
        DEV_PUBKEY
    };
    let crashtest_ms = word(VAR_CRASHTEST_MS)?;
    Ok(PermVars { checking, key, crashtest_ms })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    /// The module-form VarTable builder (the same frozen entry shape
    /// every facts reader's test builder uses).
    fn window_of(vars: &[(u64, u64, Option<u64>, Option<&str>)]) -> Vec<u8> {
        let count = vars.len() as u64;
        let entries_off = 40usize;
        let strings_off = entries_off + vars.len() * 40;
        let mut strings: Vec<u8> = Vec::new();
        let mut entries: Vec<u8> = Vec::new();
        for &(id, kind, u64v, strv) in vars {
            entries.extend_from_slice(&id.to_le_bytes());
            entries.extend_from_slice(&kind.to_le_bytes());
            match (u64v, strv) {
                (Some(v), _) => {
                    entries.extend_from_slice(&v.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                }
                (None, Some(s)) => {
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&strings.len().to_le_bytes());
                    strings.extend_from_slice(s.as_bytes());
                    strings.push(0);
                    entries.extend_from_slice(&(s.len() as u64).to_le_bytes());
                }
                _ => {
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes());
                }
            }
        }
        let mut out = Vec::new();
        out.extend_from_slice(&boot_protocol::VAR_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&(entries_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings.len() as u64).to_le_bytes());
        out.extend_from_slice(&entries);
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn an_empty_window_is_the_default_gate() {
        let bytes = window_of(&[]);
        let w = VarWindow::open(&bytes).unwrap();
        let vars = perm_vars(&w).unwrap();
        assert!(vars.checking, "the checking mode is the default");
        assert_eq!(vars.key, DEV_PUBKEY);
    }

    #[test]
    fn the_key_reads_as_the_four_words() {
        let words: [u64; 4] = [1, 2, 3, 4];
        let bytes = window_of(&[
            (boot_protocol::var_id(VAR_KEY_W0), boot_protocol::VAR_KIND_U64, Some(words[0]), None),
            (boot_protocol::var_id(VAR_KEY_W1), boot_protocol::VAR_KIND_U64, Some(words[1]), None),
            (boot_protocol::var_id(VAR_KEY_W2), boot_protocol::VAR_KIND_U64, Some(words[2]), None),
            (boot_protocol::var_id(VAR_KEY_W3), boot_protocol::VAR_KIND_U64, Some(words[3]), None),
            (
                boot_protocol::var_id(VAR_SIGNCHECK),
                boot_protocol::VAR_KIND_STRING,
                None,
                Some("off"),
            ),
        ]);
        let w = VarWindow::open(&bytes).unwrap();
        let vars = perm_vars(&w).unwrap();
        assert!(!vars.checking);
        let mut key = [0u8; 32];
        for (i, word) in words.iter().enumerate() {
            key[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        assert_eq!(vars.key, key);
    }

    #[test]
    fn a_partial_key_quad_falls_to_the_dev_key_and_a_bad_word_refuses() {
        // One word of the quad: not a key at all — the dev key.
        let bytes = window_of(&[(boot_protocol::var_id(VAR_KEY_W0), boot_protocol::VAR_KIND_U64, Some(9), None)]);
        let w = VarWindow::open(&bytes).unwrap();
        assert_eq!(perm_vars(&w).unwrap().key, DEV_PUBKEY);
        // An unknown signcheck word: the closed dictionary refuses.
        let bytes = window_of(&[(
            boot_protocol::var_id(VAR_SIGNCHECK),
            boot_protocol::VAR_KIND_STRING,
            None,
            Some("sometimes"),
        )]);
        let w = VarWindow::open(&bytes).unwrap();
        assert!(perm_vars(&w).is_err());
    }
}

// ---------------------------------------------------------------------------
// The composition's config-window read (the boot bin's gate path)
// ---------------------------------------------------------------------------
//
// Host-compiled (this module is the host-only facts reader) and
// target-run: the boot bin maps the tranche's `ROLE_CONFIG` frame and
// reads the gate's two facts through this helper. A `Result` — the
// exit vocabulary is the composition root's, never a process kill
// buried in a library.

/// Why the config-window read refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateFactsError {
    /// The tranche carries no `ROLE_CONFIG` entry (the birthright
    /// contract's refusal).
    NoWindow,
    /// The read-only mapping refused (the kernel's code rides along).
    Map(u32),
    /// The window's own shape refused, or the closed dictionary's
    /// word (an unknown `perm.signcheck`) — the loader and the server
    /// disagreeing.
    Window,
}

/// Where the config VarTable window maps (below the server's own
/// window arena, above the loader's fixed area).
pub const CONFIG_WINDOW: u64 = 0x0000_0002_1000_0000;

/// Reads the gate's facts out of the tranche's `ROLE_CONFIG` frame:
/// map read-only, read the frozen table, unmap (the dev server's
/// discipline).
pub fn gate_from_config(
    tranche: &nomad::tranche::Tranche<'_>,
    as_cap: nomad::cap::CapHandle,
) -> Result<PermVars, GateFactsError> {
    use nomad::cap::{CapKind, Rights};
    use nomad::SysResult;

    let Some(config) = tranche.first(nomad::tranche::ROLE_CONFIG) else {
        return Err(GateFactsError::NoWindow);
    };
    let pages = config.aux.max(1);
    if let SysResult::Err(c) = nomad::mem::mem_map(
        nomad::cap::CapHandle(config.handle as usize),
        CapKind::Ref,
        as_cap,
        CapKind::Ref,
        CONFIG_WINDOW as usize,
        Rights::READ,
    ) {
        return Err(GateFactsError::Map(c));
    }
    // SAFETY: the window covers exactly the granted frames (the
    // loader's table — the saturating size keeps a lying `aux` word
    // from driving the length); the read below stays inside it.
    let bytes: &'static [u8] = unsafe {
        core::slice::from_raw_parts(CONFIG_WINDOW as *const u8, pages.saturating_mul(4096) as usize)
    };
    let shape_err = |_| GateFactsError::Window;
    let window = VarWindow::open(bytes).map_err(shape_err)?;
    let vars = perm_vars(&window).map_err(shape_err)?;
    // The window goes away; the facts stay.
    let _ = nomad::mem::mem_unmap_kind(
        as_cap,
        CapKind::Ref,
        CONFIG_WINDOW as usize,
        pages.saturating_mul(4096) as usize,
    );
    Ok(vars)
}
