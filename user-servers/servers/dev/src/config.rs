//! The config channel: the module window's `VarTable` (the loader's
//! flatten, read back through the shared v5 reader) → the manifest
//! paths and the IRQ routing facts Dev installs at bring-up.
//!
//! The paths ride as `dev.manifest.N` string variables — dense
//! indices from 0, the loader wrote them from the config — read until
//! the first absent index. The manifest **content** is not the
//! channel's business: the paths resolve through Dev's own FS client
//! (`read_file`), so a channel naming a file the FS cannot serve
//! refuses that one manifest and the rest install anyway.
//!
//! The routing facts ride as `dev.route.N` strings — the machine's
//! INTx policy as data (the loader owns the ACPI/MADT knowledge on
//! real hardware, the config states the smoke's map): one function,
//! one pin, one GSI each. A line the parser cannot read is skipped —
//! the same rule the manifest paths obey: a bad fact must not brick
//! the manager, the manifests that claim the missing route say so at
//! spawn time.

use core::fmt::Write as _;

use boot_protocol::vars::VarWindow;
use crate::manifest::RouteFact;

/// The indexed-path prefix (the config's vocabulary; the `dev.*`
/// namespace names Dev's own channel facts).
pub const DEV_MANIFEST_PREFIX: &str = "dev.manifest.";

/// The indexed routing-fact prefix (`bb:dd.f:pin:gsi` values).
pub const DEV_ROUTE_PREFIX: &str = "dev.route.";

/// The DEV_LOAD door's brand gate: the one brand (a u64 fact) that may
/// install manifests at runtime — Init's. Absent — the shut door (a
/// machine whose policy has not been stated installs nothing at
/// runtime; the boot channel's `dev.manifest.N` installs are the
/// config's own, not this door's).
pub const DEV_LOAD_BRAND: &str = "dev.load.brand";

/// The CLAIM door's brand-table prefix (`dev.claim.brand.N`, u64
/// facts, dense from 0): the brands that may claim a device at
/// runtime. An empty table — the shut door.
pub const DEV_CLAIM_BRAND_PREFIX: &str = "dev.claim.brand";

/// The RELEASE door's supervisor-half prefix (`dev.release.brand.N`,
/// u64 facts, dense from 0): the brands that may release any device
/// (the other half is the device's own claimer). An empty table — the
/// claimers-only door.
pub const DEV_RELEASE_BRAND_PREFIX: &str = "dev.release.brand";

/// The drain handshake's deadline (`dev.drain.deadline_ms`, a u64
/// fact): RELEASE's best-effort quiesce word to the driver before the
/// kill — the timer bounds the whole handshake. Absent/0 — off (the
/// kill path alone, today's behavior); the word is the opt-in.
pub const DEV_DRAIN_DEADLINE_MS: &str = "dev.drain.deadline_ms";

/// The scheduled re-walk's period (`dev.rewalk.ms`, a u64 fact, C3):
/// a periodic bus scan — arrivals table `Present` (never claimable:
/// the loader's grant map is a boot fact), departures leave with a
/// ledger event. Absent/0 — off (the boot-only enumeration, today's
/// behavior); the word is the opt-in (off by default for the same
/// rendezvous reason the drain is: the timer's expiry SEND parks on
/// the manager's endpoint until its next park).
pub const DEV_REWALK_MS: &str = "dev.rewalk.ms";

/// The LOAD door's brand, when the config states one.
pub fn load_brand(window: &VarWindow<'_>) -> Option<u64> {
    window.u64_var(boot_protocol::var_id(DEV_LOAD_BRAND)).ok()
}

/// The drain deadline, when the config states one (0 — off).
pub fn drain_deadline_ms(window: &VarWindow<'_>) -> u64 {
    window
        .u64_var(boot_protocol::var_id(DEV_DRAIN_DEADLINE_MS))
        .unwrap_or(0)
}

/// The re-walk period, when the config states one (0 — off).
pub fn rewalk_ms(window: &VarWindow<'_>) -> u64 {
    window
        .u64_var(boot_protocol::var_id(DEV_REWALK_MS))
        .unwrap_or(0)
}

/// One door's brand table: `<prefix>.N` u64 facts until the first
/// absent index (dense — the loader writes them that way; a gap ends
/// the scan, a lying index is just absent). The two doors share the
/// shape; only the prefix differs.
fn brand_table<const N: usize>(window: &VarWindow<'_>, prefix: &str) -> heapless::Vec<u64, N> {
    let mut brands = heapless::Vec::new();
    for index in 0.. {
        let mut name: heapless::String<24> = heapless::String::new();
        // SAFETY: none — the name is a small formatted constant.
        let _ = core::write!(&mut name, "{prefix}.{index}");
        match window.u64_var(boot_protocol::var_id(name.as_str())) {
            Ok(brand) => {
                if brands.push(brand).is_err() {
                    break; // the room the caller sized is the contract
                }
            }
            Err(_) => break,
        }
    }
    brands
}

/// The CLAIM door's brand table out of the config channel.
pub fn claim_brands<const N: usize>(window: &VarWindow<'_>) -> heapless::Vec<u64, N> {
    brand_table::<N>(window, DEV_CLAIM_BRAND_PREFIX)
}

/// The RELEASE door's supervisor brands out of the config channel.
pub fn release_brands<const N: usize>(window: &VarWindow<'_>) -> heapless::Vec<u64, N> {
    brand_table::<N>(window, DEV_RELEASE_BRAND_PREFIX)
}

/// The manifest paths out of the config channel: `dev.manifest.N`
/// until the first absent index (dense — the loader writes them that
/// way; a gap stops the scan, a lying index is just absent).
pub fn manifest_paths<'a, const N: usize>(window: &'a VarWindow<'a>) -> heapless::Vec<&'a str, N> {
    let mut paths = heapless::Vec::new();
    for index in 0.. {
        let mut name: heapless::String<24> = heapless::String::new();
        // SAFETY: none — the name is a small formatted constant.
        let _ = core::write!(&mut name, "{DEV_MANIFEST_PREFIX}{index}");
        match window.str_var(boot_protocol::var_id(name.as_str())) {
            Ok(path) => {
                if paths.push(path).is_err() {
                    break; // the room the caller sized is the contract
                }
            }
            Err(_) => break,
        }
    }
    paths
}

/// The configured names: `dev.alias.N` (the name, a string),
/// `dev.alias.class.N` (the class word) and `dev.alias.index.N` (the
/// instance index within the class), until the first absent name. A
/// name whose class or index is missing is skipped. `console = stream
/// instance 0` is three facts:
/// `dev.alias.0="console"`, `dev.alias.class.0=1`, `dev.alias.index.0=0`.
pub fn aliases<const N: usize>(window: &VarWindow<'_>) -> heapless::Vec<crate::registry::Alias, N> {
    let mut out = heapless::Vec::new();
    for index in 0.. {
        let mut key: heapless::String<32> = heapless::String::new();
        let _ = core::write!(&mut key, "dev.alias.{index}");
        let Ok(name) = window.str_var(boot_protocol::var_id(key.as_str())) else {
            break;
        };
        key.clear();
        let _ = core::write!(&mut key, "dev.alias.class.{index}");
        let class = window.u64_var(boot_protocol::var_id(key.as_str()));
        key.clear();
        let _ = core::write!(&mut key, "dev.alias.index.{index}");
        let inst = window.u64_var(boot_protocol::var_id(key.as_str()));
        if let (Ok(class), Ok(inst)) = (class, inst) {
            let alias = crate::registry::Alias {
                hash: devabi::dev_name_hash(name.as_bytes()),
                class: class as u32,
                index: inst,
            };
            if out.push(alias).is_err() {
                break;
            }
        }
    }
    out
}

/// The routing facts out of the config channel: `dev.route.N` until
/// the first absent index, each parsed strict (`bb:dd.f:pin:gsi` —
/// the PCI address in `lspci`-style hex, the pin `inta`…`intd`, the
/// GSI decimal, the radixes the sidecars use). A value that does not
/// parse is skipped, never fatal.
pub fn route_facts<'a, const N: usize>(window: &'a VarWindow<'a>) -> heapless::Vec<RouteFact, N> {
    let mut facts = heapless::Vec::new();
    for index in 0.. {
        let mut name: heapless::String<24> = heapless::String::new();
        // SAFETY: none — the name is a small formatted constant.
        let _ = core::write!(&mut name, "{DEV_ROUTE_PREFIX}{index}");
        let Ok(text) = window.str_var(boot_protocol::var_id(name.as_str())) else {
            break;
        };
        match parse_fact(text) {
            Some(fact) => {
                if facts.push(fact).is_err() {
                    break; // the room the caller sized is the contract
                }
            }
            None => continue, // a bad line is skipped, the dense scan reads on
        }
    }
    facts
}

/// One fact's strict parse: `bb:dd.f:intx:gsi`. `None` on any
/// deviation — the caller decides what a bad line means (skip).
fn parse_fact(text: &str) -> Option<RouteFact> {
    let mut parts = text.split(':');
    let bus = parse_hex8(parts.next()?, 2)?;
    let place = parts.next()?;
    let pin = match parts.next()? {
        "inta" => 0,
        "intb" => 1,
        "intc" => 2,
        "intd" => 3,
        _ => return None,
    };
    let gsi = parse_u32(parts.next()?)?;
    parts.next().is_none().then_some(())?;
    // `dd.f` — the device and function words of the PCI notation.
    let mut place = place.split('.');
    let device = parse_hex8(place.next()?, 2)?;
    let function = parse_hex8(place.next()?, 1)?;
    place.next().is_none().then_some(())?;
    if device > 0x1F || function > 7 {
        return None;
    }
    Some(RouteFact {
        ecam: ((bus as u64) << 8) | ((device as u64) << 3) | function as u64,
        pin,
        gsi,
    })
}

/// A strict hex word of exactly `want` digits.
fn parse_hex8(text: &str, want: usize) -> Option<u8> {
    if text.len() != want {
        return None;
    }
    let mut n = 0u8;
    for b in text.bytes() {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        n = n.checked_mul(16)?.checked_add(d)?;
    }
    Some(n)
}

/// A strict decimal word (the GSI; the manifest's own radix).
fn parse_u32(text: &str) -> Option<u32> {
    if text.is_empty() || text.len() > 8 {
        return None;
    }
    let mut n: u32 = 0;
    for b in text.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add((b - b'0').into())?;
    }
    Some(n)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// The loader's window shape (shared reader tests build the same).
    fn window_of(vars: &[(u64, u64, Option<u64>, Option<&str>)]) -> std::vec::Vec<u8> {
        // The identical builder the reader's own tests use — a local
        // twin keeps this module's tests self-contained.
        let count = vars.len() as u64;
        let entries_off = 40usize;
        let strings_off = entries_off + vars.len() * 40;
        let mut strings: std::vec::Vec<u8> = std::vec::Vec::new();
        let mut entries: std::vec::Vec<u8> = std::vec::Vec::new();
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
                    entries.extend_from_slice(&(strings.len() as u64).to_le_bytes());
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
        let mut out = std::vec::Vec::new();
        out.extend_from_slice(&boot_protocol::VAR_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&(entries_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings_off as u64).to_le_bytes());
        out.extend_from_slice(&(strings.len() as u64).to_le_bytes());
        out.extend_from_slice(&entries);
        out.extend_from_slice(&strings);
        out
    }

    fn named<'a>(name: &'a str, value: &'a str) -> (u64, u64, Option<u64>, Option<&'a str>) {
        (
            boot_protocol::var_id(name),
            boot_protocol::VAR_KIND_STRING,
            None,
            Some(value),
        )
    }

    /// A u64 fact (the brand tables' shape — the loader's `u64` vars).
    fn word(name: &str, value: u64) -> (u64, u64, Option<u64>, Option<&str>) {
        (boot_protocol::var_id(name), boot_protocol::VAR_KIND_U64, Some(value), None)
    }

    #[test]
    fn the_manifest_paths_read_in_index_order_until_the_gap() {
        let window = window_of(&[
            named("dev.manifest.0", "/pci-serial.drv"),
            named("dev.manifest.1", "/ahci.drv"),
            // A decoy from another namespace: never read.
            named("timer.backend", "hpet"),
        ]);
        let w = VarWindow::open(&window).unwrap();
        let paths = manifest_paths::<8>(&w);
        assert_eq!(paths.as_slice(), &["/pci-serial.drv", "/ahci.drv"]);
    }

    #[test]
    fn the_routing_facts_parse_strict_and_skip_the_bad_lines() {
        let window = window_of(&[
            named("dev.route.0", "00:03.0:inta:19"),
            named("dev.route.1", "00:1f.2:inta:23"),
            // A malformed line: skipped, the dense scan reads on.
            named("dev.route.2", "not:a:fact"),
            named("dev.route.3", "00:04.0:intd:4"),
            // A decoy from another namespace: never read.
            named("net.device", "24"),
        ]);
        let w = VarWindow::open(&window).unwrap();
        let facts = route_facts::<8>(&w);
        assert_eq!(
            facts.as_slice(),
            &[
                RouteFact { ecam: 0x18, pin: 0, gsi: 19 },
                RouteFact { ecam: 0xFA, pin: 0, gsi: 23 },
                RouteFact { ecam: 0x20, pin: 3, gsi: 4 },
            ],
            "00:03.0 = 0x18, 00:1f.2 = (31 << 3) | 2 = 0xFA, the bad line skipped"
        );

        // A channel without facts: no routes, no error.
        let window = window_of(&[named("dev.manifest.0", "/a.drv")]);
        let w = VarWindow::open(&window).unwrap();
        assert!(route_facts::<8>(&w).is_empty());
    }

    #[test]
    fn a_fact_with_a_wrong_shape_is_skipped_not_guessed() {
        for bad in [
            "00:03.0:inta",          // no GSI
            "00:03.0:inta:19:x",     // a trailing word
            "0:03.0:inta:19",        // a one-digit bus
            "000:03.0:inta:19",      // a three-digit bus
            "00:3.0:inta:19",        // a one-digit device
            "00:03.0:inte:19",       // a fifth pin
            "00:03:0:inta:19",       // a misplaced colon
            "00:03.0:inta:1f",       // a hex GSI
            "00:1f.9:inta:19",       // a nine function
            "",                      // empty
        ] {
            assert_eq!(parse_fact(bad), None, "the shape {bad:?} refuses");
        }
    }

    #[test]
    fn a_channel_without_manifests_is_empty_not_an_error() {
        // The loader granted a window with no `dev.manifest.*` at all
        // (a Dev config without sidecars): an empty install — the
        // manager still serves DEV_LOAD.
        let window = window_of(&[named("dev.other", "x")]);
        let w = VarWindow::open(&window).unwrap();
        assert!(manifest_paths::<8>(&w).is_empty());
    }

    #[test]
    fn the_room_the_caller_sized_is_the_cap() {
        let window = window_of(&[
            named("dev.manifest.0", "/a.drv"),
            named("dev.manifest.1", "/b.drv"),
            named("dev.manifest.2", "/c.drv"),
        ]);
        let w = VarWindow::open(&window).unwrap();
        // Two slots: the scan stops when the books fill (dense up to
        // the caller's bound — never a silent drop past it).
        let paths = manifest_paths::<2>(&w);
        assert_eq!(paths.as_slice(), &["/a.drv", "/b.drv"]);
    }

    #[test]
    fn the_brand_tables_read_dense_and_stop_at_the_gap() {
        let window = window_of(&[
            word("dev.claim.brand.0", 0x7376_6564), // "devs", srv-net's
            word("dev.claim.brand.1", 0x6473_6B64), // a second claimer
            word("dev.release.brand.0", 0x696E_6974), // the supervisor
            // A decoy from another namespace: never read.
            named("dev.load.brand", "not-a-u64-fact"),
        ]);
        let w = VarWindow::open(&window).unwrap();
        assert_eq!(
            claim_brands::<8>(&w).as_slice(),
            &[0x7376_6564, 0x6473_6B64],
            "dense from 0, the release prefix never leaks in"
        );
        assert_eq!(
            release_brands::<8>(&w).as_slice(),
            &[0x696E_6974],
            "the supervisor half reads its own prefix only"
        );

        // A channel without tables: the doors stay shut / claimers-only
        // — an empty read, never an error.
        let window = window_of(&[named("dev.manifest.0", "/a.drv")]);
        let w = VarWindow::open(&window).unwrap();
        assert!(claim_brands::<8>(&w).is_empty());
        assert!(release_brands::<8>(&w).is_empty());

        // A gap ends the scan: index 2 is absent, so it and 3 never
        // serve — a lying sparse table is just a shorter one.
        let window = window_of(&[
            word("dev.claim.brand.0", 1),
            word("dev.claim.brand.2", 3),
        ]);
        let w = VarWindow::open(&window).unwrap();
        assert_eq!(claim_brands::<8>(&w).as_slice(), &[1]);
    }
}
