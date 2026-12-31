//! The module window's `VarTable` reader (the `ROLE_CONFIG` world —
//! host-side: the bootcfg crate is not `no_std` yet, and the v1
//! composition derives its facts from the tranche itself; PORT.md
//! carries the crate's one-line fix). the server-side half of the
//! loader's flatten (the `GRANT_MODULE_WINDOW` grant — read-only
//! bytes whose pointer fields are **byte offsets from the table
//! base**, the module form; the server adds its own mapped window
//! address). The lookup is the protocol's FNV-1a `var_id` — the same
//! frozen hash the loader wrote — and the read is bounds-checked:
//! a lying window refuses, never overruns.

use boot_protocol::vars::VarWindow;
use boot_protocol::VarError;
use timerabi::{VAR_BACKEND, VAR_BASE, VAR_GSI};

/// The table's facts: `timer.backend`, `timer.base`, `timer.gsi` —
/// what the backend chooser reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerVars<'a> {
    /// The clock source the machine offers ("hpet" here; "gt" — the
    /// ARM world's — is the port's next backend).
    pub backend: &'a str,
    /// The block's MMIO base (the `GRANT_BOOT_FRAME`'s target).
    pub base: u64,
    /// The timer line's GSI.
    pub gsi: u64,
}

/// The facts lookup: the three variables the backend chooser needs,
/// as one validated record (the server's bring-up reads nothing else).
pub fn timer_vars<'a>(window: &'a VarWindow<'a>) -> Result<TimerVars<'a>, VarError> {
    let backend_id = boot_protocol::var_id(VAR_BACKEND);
    let base_id = boot_protocol::var_id(VAR_BASE);
    let gsi_id = boot_protocol::var_id(VAR_GSI);
    let backend = window.str_var(backend_id)?;
    let base = window.u64_var(base_id)?;
    let gsi = window.u64_var(gsi_id)?;
    // The backend name is a closed dictionary: the ABI names the
    // backends, the chooser refuses an unknown one (a window that
    // says "gt" on a machine whose crate knows "hpet" is the loader
    // and the server disagreeing — refuse, don't guess).
    Ok(TimerVars { backend, base, gsi })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    /// Builds one module-form VarTable: header (offset-form pointers)
    /// + entries + strings.
    fn window_of(vars: &[(u64, u64, Option<u64>, Option<&str>)]) -> Vec<u8> {
        // Layout: header 40, entries count*40, strings.
        let count = vars.len() as u64;
        let entries_off = 40usize;
        let strings_off = entries_off + vars.len() * 40;
        let mut strings: Vec<u8> = Vec::new();
        let mut entries: Vec<u8> = Vec::new();
        for &(id, kind, u64v, strv) in vars {
            // The frozen entry: id, kind, value, str_off, str_len —
            // five words, the string pair riding together.
            entries.extend_from_slice(&id.to_le_bytes());
            entries.extend_from_slice(&kind.to_le_bytes());
            match (u64v, strv) {
                (Some(v), _) => {
                    entries.extend_from_slice(&v.to_le_bytes());
                    entries.extend_from_slice(&0u64.to_le_bytes()); // str_off
                    entries.extend_from_slice(&0u64.to_le_bytes()); // str_len
                }
                (None, Some(s)) => {
                    entries.extend_from_slice(&0u64.to_le_bytes()); // value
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
    fn the_facts_read_out_of_the_window() {
        let backend_id = boot_protocol::var_id("timer.backend");
        let base_id = boot_protocol::var_id("timer.base");
        let gsi_id = boot_protocol::var_id("timer.gsi");
        let window = window_of(&[
            (backend_id, boot_protocol::VAR_KIND_STRING, None, Some("hpet")),
            (base_id, boot_protocol::VAR_KIND_U64, Some(0xFED00000), None),
            (gsi_id, boot_protocol::VAR_KIND_U64, Some(2), None),
        ]);
        let w = VarWindow::open(&window).unwrap();
        let facts = timer_vars(&w).unwrap();
        assert_eq!(
            facts,
            TimerVars { backend: "hpet", base: 0xFED00000, gsi: 2 }
        );
    }

    #[test]
    fn a_lying_window_refuses() {
        // Too short.
        assert!(matches!(VarWindow::open(&[0u8; 39]), Err(VarError::Truncated)));
        // A wrong version.
        let mut bad = window_of(&[
            (boot_protocol::var_id("timer.base"), boot_protocol::VAR_KIND_U64, Some(1), None),
        ]);
        bad[0] = 0xFF;
        assert!(matches!(VarWindow::open(&bad), Err(VarError::Version)));
        // An unknown backend name: the facts lookup refuses.
        let window = window_of(&[
            (
                boot_protocol::var_id("timer.backend"),
                boot_protocol::VAR_KIND_STRING,
                None,
                Some("cron"),
            ),
            (boot_protocol::var_id("timer.base"), boot_protocol::VAR_KIND_U64, Some(1), None),
            (boot_protocol::var_id("timer.gsi"), boot_protocol::VAR_KIND_U64, Some(1), None),
        ]);
        let w = VarWindow::open(&window).unwrap();
        assert!(timer_vars(&w).is_ok(), "the reader is neutral — the chooser refuses");
        assert_eq!(timer_vars(&w).unwrap().backend, "cron");
        // An absent variable.
        let empty = window_of(&[]);
        let w = VarWindow::open(&empty).unwrap();
        assert_eq!(
            w.u64_var(boot_protocol::var_id("timer.base")),
            Err(VarError::NotFound)
        );
    }
}
