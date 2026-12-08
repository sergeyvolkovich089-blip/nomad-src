//! The root's own facts: the `init.*` policy reader and the **boot
//! set** — the servers the root raises at boot.
//!
//! ## The boot bundle (v1 — the honest shape)
//!
//! On the old kernel the root discovered the other servers as **boot
//! modules** (`SYS_CAP_ENUM` over seeded module frames). Nomad seeds
//! only module 0's own segments into the root's table — the servers'
//! images are the root's own data, a **build-time bundle**: the
//! bundle step links each server for the loader's arena
//! (`loader::layout::IMAGE_BASE`) and embeds its image here
//! (`include_bytes!`-style, the [`BootEntry::image`] slot). v1 ships
//! the table with empty images — the spawn path refuses an empty image
//! loudly (the log names the entry) — so the bundle step is the one
//! build-system change between this tree and a booting machine. The
//! per-entry **grants** (the birthright the root conveys) are derived
//! from the discovered seed caps at composition (`main.rs`).
//!
//! ## Startup capabilities
//!
//! Module 0 looks up its owned seed caps with BOOT_CAP_LOOKUP using the
//! resource descriptor's key. Enumeration order and cap slots can differ.

// ---------------------------------------------------------------------------
// The `init.*` policy reader (the config window's world)
// ---------------------------------------------------------------------------
// Host-side: the reader stays host-pinned (the facts window is the
// coordinator round's conveyance — v1 boots on the default policy);
// the bootcfg crate is not `no_std` yet, so the target build compiles
// this half out (PORT.md: the crate's one-line fix).
#[cfg(not(target_os = "none"))]
pub mod vars {
    use boot_protocol::vars::VarWindow;
    use boot_protocol::VarError;

    use crate::keeper::Policy;

    /// The `init.*` variable names the loader publishes.
    pub const VAR_RESTART: &str = "init.restart";
    pub const VAR_RESTART_BUDGET: &str = "init.restart.budget";

    /// The closed dictionary's words.
    pub const RESTART_ON: &str = "on";
    pub const RESTART_OFF: &str = "off";

    /// The policy read out of a config window. Missing facts fall to
    /// the documented defaults; an unknown `init.restart` word is a
    /// refusal.
    pub fn policy(window: &VarWindow<'_>) -> Result<Policy, VarError> {
        let restart = match window.str_var(boot_protocol::var_id(VAR_RESTART)) {
            Err(VarError::NotFound) => true,
            Err(e) => return Err(e),
            Ok(word) => match word {
                RESTART_ON => true,
                RESTART_OFF => false,
                // The closed dictionary: an unknown world is the loader
                // and the root disagreeing — refuse, don't guess.
                _ => return Err(VarError::NotFound),
            },
        };
        let budget = match window.u64_var(boot_protocol::var_id(VAR_RESTART_BUDGET)) {
            Err(VarError::NotFound) => 3,
            Err(e) => return Err(e),
            Ok(v) => v.min(255) as u8,
        };
        Ok(Policy { restart, budget })
    }
}

#[cfg(not(target_os = "none"))]
#[cfg(test)]
mod vars_tests {
    extern crate std;

    use super::vars::*;
    use crate::keeper::Policy;
    use boot_protocol::vars::VarWindow;
    use std::vec::Vec;

    /// Builds one module-form VarTable: header (offset-form pointers),
    /// entries and strings (the same frozen entry shape every facts
    /// reader's test builder uses).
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
    fn an_empty_window_is_the_default_policy() {
        let bytes = window_of(&[]);
        let w = VarWindow::open(&bytes).unwrap();
        assert_eq!(policy(&w).unwrap(), Policy::default());
    }

    #[test]
    fn the_facts_read_out_of_the_window() {
        let bytes = window_of(&[
            (
                boot_protocol::var_id(VAR_RESTART),
                boot_protocol::VAR_KIND_STRING,
                None,
                Some("off"),
            ),
            (
                boot_protocol::var_id(VAR_RESTART_BUDGET),
                boot_protocol::VAR_KIND_U64,
                Some(7),
                None,
            ),
        ]);
        let w = VarWindow::open(&bytes).unwrap();
        assert_eq!(policy(&w).unwrap(), Policy { restart: false, budget: 7 });
    }

    #[test]
    fn the_budget_clamps_and_the_dictionary_refuses() {
        // A budget past the u8 word clamps, not refuses (a count is
        // data; the dictionary word is policy).
        let bytes = window_of(&[(
            boot_protocol::var_id(VAR_RESTART_BUDGET),
            boot_protocol::VAR_KIND_U64,
            Some(9_999),
            None,
        )]);
        let w = VarWindow::open(&bytes).unwrap();
        assert_eq!(policy(&w).unwrap().budget, 255);
        // An unknown restart word refuses — the closed dictionary.
        let bytes = window_of(&[(
            boot_protocol::var_id(VAR_RESTART),
            boot_protocol::VAR_KIND_STRING,
            None,
            Some("sometimes"),
        )]);
        let w = VarWindow::open(&bytes).unwrap();
        assert!(policy(&w).is_err(), "the closed dictionary refuses, never guesses");
    }
}

// ---------------------------------------------------------------------------
// The boot set (the bundle's table)
// ---------------------------------------------------------------------------

/// Which server a boot-set entry raises — the discriminator the
/// composition's discovery fills with caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootRole {
    /// SRV.Timer: the HPET block (the `badge::HPET` seed span) and,
    /// under legacy replacement, the PIT line's MADT-routed IRQ.
    Timer,
    /// SRV.Dev: the device manager — the whole ECAM window (the
    /// tranche's `ROLE_MMIO`[0]: the walk, `DEVICE_REGISTER` and every
    /// driver's function page), the root task group (`ROLE_GROUP`:
    /// `RESOURCE_CLAIM` of the BARs and INTx lines, the drivers'
    /// `AS_CREATE`), the FS door (`devf` — the manifests and driver
    /// images), the timer door (`tsrv`, optional) and the config page
    /// (`dev.manifest.N`, `dev.claim.brand.N`). The PCI drivers are its
    /// children, spawned on the first claim.
    Dev,
    /// SRV.Net: the module facts page (`net.*`), the timer door
    /// (`tsrv`) and SRV.Dev's door (`devs`) — `CLAIM_CLASS(net)`
    /// spawns the NIC driver and answers with its service cap.
    SrvNet,
    /// SRV.Auth: the config facts page (`auth.*` — the remote-source
    /// round's words) plus the `nsrv`-branded connect grant to
    /// srv-net's door.
    SrvAuth,
    /// SRV.FS: the service spine's file server — the tranche carries
    /// the timer door (`tsrv`, optional — the synthetic tick degrades),
    /// the config page naming the boot files (`fs.file.N`/`fs.len.N`)
    /// and one module window per file ([`BootEntry::modules`], in the
    /// same order): the PCI drivers' images and manifests SRV.Dev
    /// reads (`/drv/*`). The `/tmp` scratch RamFs carries the writable
    /// POSIX plane; the disk grant stays absent (no disk on the stand).
    SrvFs,
    /// USB stand: PCI xHCI and the FS media notification sender.
    #[cfg(feature = "guest-usb")]
    Usb,
    /// SRV.Perm: the authorization server — the config facts page
    /// (`perm.signcheck` — the gate's own words; the page is required,
    /// the tranche's ROLE_CONFIG).
    SrvPerm,
    /// SRV.Exec: the application loader (the exec-split round's own
    /// server) — the pool, the root task-group cap (ROLE_GROUP — the
    /// children's `AS_CREATE` authority) and SRV.Perm's door under the
    /// gate's `pgsv` brand.
    SrvExec,
    /// The reference AUTHR server (guest B): the same net-wing shape
    /// on port 8899 — the users' facts ride its config page.
    Authrem,
    /// The reference Kerberos KDC (the Kerberos stand's own guest):
    /// the net wing on port 88, the Kerberos triple on the config
    /// page. (Not in either stand's guest list — the role rides the
    /// table for the Kerberos round's own stand.)
    Kdcref,
    /// The smoke client: the `asrv` door (srv-auth) and SRV.Dev's door
    /// (`devs` — `CLAIM_CLASS(stream)` raises the serial driver, the
    /// verdict marker's own road); the platform roles' doors (`rtcs`,
    /// `pwrs`) when the machine has them.
    SmokeAuth,
    /// The C runtime's smoke (libc/tests/c-smoke.c): the FS door
    /// (`fses`) alone — crt1.o + libc.a + libmalloc.a, the C world's
    /// whole birth on the stand. The verdict rides the log:
    /// `C-SMOKE-OK` / `C-SMOKE-FAIL`.
    CSmoke,
    #[cfg(feature = "toolchain-smoke")]
    ZigSmoke,
    #[cfg(feature = "toolchain-smoke")]
    RustSmoke,
    #[cfg(feature = "toolchain-smoke")]
    RustStdSmoke,
    /// srv-input: SRV.Dev's door (`devs`) — CLAIM_CLASS(input) walks
    /// the input-class providers (the PS/2 keyboard, the USB HID).
    SrvInput,
    /// lwsyslogin, the low-level console login: the boot framebuffer
    /// (`ROLE_DISPLAY`), srv-input's door under the seat-admin badge
    /// plus two owner caps (one moves with SEAT_ASSIGN, one opens the
    /// seat), srv-auth's (`asrv`) and the timer's (`tsrv`).
    Console,
    /// A platform device's driver, matched by PnP-ID (the EISA word
    /// ACPI's `_HID` uses — `boot::plat::*`), never by address: the
    /// tranche carries every resource record of the device (windows,
    /// lines), each with its extra word in `aux` bits 48..64. A machine
    /// without the device skips the entry.
    Platform { hid: u32 },
}

/// One boot-set entry: what to raise and what image to raise it from.
#[derive(Clone, Copy, Debug)]
pub struct BootEntry {
    /// The server's name (the log's word for it).
    pub name: &'static str,
    /// Which birthright the composition conveys.
    pub role: BootRole,
    /// The main thread's priority (the carbon band, 0..=2^20-1).
    pub prio: usize,
    /// The bundled image, linked for `loader::layout::IMAGE_BASE`.
    /// **Empty in the default build** — the bundle step's slot (see
    /// the module docs); an empty image is a loud refusal, never a
    /// guess. Under the guest features the images are the
    /// `build-bundle` step's files (`servers/init/images/<guest>/`).
    pub image: &'static [u8],
    /// The facts page the composition conveys (drawn into a fresh
    /// frame, minted READ into the child's tranche — the srv-fs
    /// discipline): `None` — the entry's server reads no facts.
    pub facts: Option<&'static [u8]>,
    /// The boot files the composition conveys as `ROLE_MODULE` windows
    /// (each drawn into fresh frames, minted READ|MAP — the srv-fs
    /// mode-1 world; the facts page names them in this order). Empty
    /// for every role but SRV.FS.
    pub modules: &'static [&'static [u8]],
}

/// The boot set: the servers the root raises before the keeper loop
/// parks. The order is the boot order (the log's `spawn:` lines) —
/// the service doors ride it (srv-net before its clients, drv-serial
/// before the smoke).
///
/// The default build ships the service spine with empty images (the
/// bundle step's slots — an empty image is a loud refusal, never a
/// guess): timer, serial, and the FS chain the POSIX world rides —
/// fs, perm, exec, link (the device-bound roles — drv-net, devreg,
/// srv-net, the auth stand — are the guest features' own tables,
/// `build-bundle`'s words). The guest features (`guest-a`/`guest-b`)
/// ship the stand's tables with the bundled images and facts pages.
#[cfg(not(any(feature = "guest-a", feature = "guest-b", feature = "guest-usb", feature = "guest-console")))]
pub const BOOT_SET: [BootEntry; 5] = [
    BootEntry {
        name: "timer",
        role: BootRole::Timer,
        prio: 120,
        image: &[],
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "fs",
        role: BootRole::SrvFs,
        prio: 96,
        image: &[],
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "dev",
        role: BootRole::Dev,
        prio: 94,
        image: &[],
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "perm",
        role: BootRole::SrvPerm,
        prio: 92,
        image: &[],
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "exec",
        role: BootRole::SrvExec,
        prio: 88,
        image: &[],
        facts: None,
        modules: &[],
    },
];

/// Guest A's SRV.FS boot files, in `facts-fs.bin`'s order: the PCI
/// drivers' images and their manifests (`build-bundle` writes them —
/// the raw ELF trimmed to its loadable bytes, the sidecars verbatim).
#[cfg(feature = "guest-a")]
pub const FS_MODULES_A: [&[u8]; 6] = [
    include_bytes!("../images/a/fs/net.elf"),
    include_bytes!("../images/a/fs/net.drv"),
    include_bytes!("../images/a/fs/serial.elf"),
    include_bytes!("../images/a/fs/pci-serial.drv"),
    include_bytes!("../images/a/fs/usb.elf"),
    include_bytes!("../images/a/fs/usb.drv"),
];

/// Guest A's stand (the AUTHR smoke + the POSIX service spine): init,
/// drv-rtc, srv-timer, srv-fs [the drivers' files], srv-dev [the PCI
/// drivers on demand], drv-power, srv-net [CLAIM_CLASS(net) at Dev's
/// door], srv-perm, srv-exec, srv-auth[`auth.source=authr`],
/// smoke-auth [CLAIM_CLASS(stream) at Dev's door]. The order is the
/// doors': fs before dev (the manifests and images), dev before its
/// claimers.
#[cfg(feature = "guest-a")]
pub const BOOT_SET: &[BootEntry] = &[
    BootEntry {
        name: "rtc",
        role: BootRole::Platform { hid: nomad::boot::plat::RTC_CMOS },
        prio: 125,
        image: include_bytes!("../images/a/drv-rtc"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "timer",
        role: BootRole::Timer,
        prio: 120,
        image: include_bytes!("../images/a/srv-timer"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "fs",
        role: BootRole::SrvFs,
        prio: 110,
        image: include_bytes!("../images/a/srv-fs"),
        facts: Some(include_bytes!("../images/a/facts-fs.bin")),
        modules: &FS_MODULES_A,
    },
    BootEntry {
        name: "power",
        role: BootRole::Platform { hid: nomad::boot::plat::ACPI_POWER },
        prio: 97,
        image: include_bytes!("../images/a/drv-power"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "dev",
        role: BootRole::Dev,
        prio: 105,
        image: include_bytes!("../images/a/srv-dev"),
        facts: Some(include_bytes!("../images/a/facts-dev.bin")),
        modules: &[],
    },
    BootEntry {
        name: "srv-net",
        role: BootRole::SrvNet,
        prio: 90,
        image: include_bytes!("../images/a/srv-net"),
        facts: Some(include_bytes!("../images/a/facts-net.bin")),
        modules: &[],
    },
    BootEntry {
        name: "perm",
        role: BootRole::SrvPerm,
        prio: 82,
        image: include_bytes!("../images/a/srv-perm"),
        facts: Some(include_bytes!("../images/a/facts-perm.bin")),
        modules: &[],
    },
    BootEntry {
        name: "exec",
        role: BootRole::SrvExec,
        prio: 80,
        image: include_bytes!("../images/a/srv-exec"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "srv-auth",
        role: BootRole::SrvAuth,
        prio: 74,
        image: include_bytes!("../images/a/srv-auth"),
        facts: Some(include_bytes!("../images/a/facts-auth.bin")),
        modules: &[],
    },
    BootEntry {
        name: "smoke-auth",
        role: BootRole::SmokeAuth,
        prio: 70,
        image: include_bytes!("../images/a/smoke-auth"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "c-smoke",
        role: BootRole::CSmoke,
        prio: 60,
        image: include_bytes!("../images/a/c-smoke"),
        facts: None,
        modules: &[],
    },
    #[cfg(feature = "toolchain-smoke")]
    BootEntry {
        name: "zig-smoke",
        role: BootRole::ZigSmoke,
        prio: 60,
        image: include_bytes!("../images/a/zig-smoke"),
        facts: None,
        modules: &[],
    },
    #[cfg(feature = "toolchain-smoke")]
    BootEntry {
        name: "rust-smoke",
        role: BootRole::RustSmoke,
        prio: 60,
        image: include_bytes!("../images/a/rust-smoke"),
        facts: None,
        modules: &[],
    },
    #[cfg(feature = "toolchain-smoke")]
    BootEntry {
        name: "rust-std-smoke",
        role: BootRole::RustStdSmoke,
        prio: 60,
        image: include_bytes!("../images/a/rust-std-smoke"),
        facts: None,
        modules: &[],
    },
];

/// Guest B's SRV.FS boot files, in `facts-fs.bin`'s order: the PCI
/// drivers' images and their manifests (`build-bundle` writes them —
/// the raw ELF trimmed to its loadable bytes, the sidecars verbatim).
#[cfg(feature = "guest-b")]
pub const FS_MODULES_B: [&[u8]; 6] = [
    include_bytes!("../images/b/fs/net.elf"),
    include_bytes!("../images/b/fs/net.drv"),
    include_bytes!("../images/b/fs/serial.elf"),
    include_bytes!("../images/b/fs/pci-serial.drv"),
    include_bytes!("../images/b/fs/usb.elf"),
    include_bytes!("../images/b/fs/usb.drv"),
];

/// Guest B's stand (the AUTHR reference side + the POSIX service
/// spine): init, drv-rtc, srv-timer, srv-fs, srv-dev, drv-power,
/// srv-net, srv-perm, srv-exec, authrem (port 8899).
#[cfg(feature = "guest-b")]
pub const BOOT_SET: [BootEntry; 9] = [
    BootEntry {
        name: "rtc",
        role: BootRole::Platform { hid: nomad::boot::plat::RTC_CMOS },
        prio: 125,
        image: include_bytes!("../images/b/drv-rtc"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "timer",
        role: BootRole::Timer,
        prio: 120,
        image: include_bytes!("../images/b/srv-timer"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "fs",
        role: BootRole::SrvFs,
        prio: 110,
        image: include_bytes!("../images/b/srv-fs"),
        facts: Some(include_bytes!("../images/b/facts-fs.bin")),
        modules: &FS_MODULES_B,
    },
    BootEntry {
        name: "power",
        role: BootRole::Platform { hid: nomad::boot::plat::ACPI_POWER },
        prio: 97,
        image: include_bytes!("../images/b/drv-power"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "dev",
        role: BootRole::Dev,
        prio: 105,
        image: include_bytes!("../images/b/srv-dev"),
        facts: Some(include_bytes!("../images/b/facts-dev.bin")),
        modules: &[],
    },
    BootEntry {
        name: "srv-net",
        role: BootRole::SrvNet,
        prio: 90,
        image: include_bytes!("../images/b/srv-net"),
        facts: Some(include_bytes!("../images/b/facts-net.bin")),
        modules: &[],
    },
    BootEntry {
        name: "perm",
        role: BootRole::SrvPerm,
        prio: 82,
        image: include_bytes!("../images/b/srv-perm"),
        facts: Some(include_bytes!("../images/b/facts-perm.bin")),
        modules: &[],
    },
    BootEntry {
        name: "exec",
        role: BootRole::SrvExec,
        prio: 80,
        image: include_bytes!("../images/b/srv-exec"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "authrem",
        role: BootRole::Authrem,
        prio: 74,
        image: include_bytes!("../images/b/authrem"),
        facts: Some(include_bytes!("../images/b/facts-authrem.bin")),
        modules: &[],
    },
];

/// The console guest's SRV.FS boot files: only the drivers on the way
/// to the root volume (the stick's xHCI among them). Commands, games
/// and the rest live on the root volume (scripts/disk.py).
#[cfg(feature = "guest-console")]
pub const FS_MODULES_CONSOLE: [&[u8]; 6] = [
    include_bytes!("../images/console/fs/net.elf"),
    include_bytes!("../images/console/fs/net.drv"),
    include_bytes!("../images/console/fs/serial.elf"),
    include_bytes!("../images/console/fs/pci-serial.drv"),
    include_bytes!("../images/console/fs/usb.elf"),
    include_bytes!("../images/console/fs/usb.drv"),
];

/// The console guest (stage 6, 2026-12-08): one machine, no network —
/// the platform drivers, the FS and device spine, the PS/2 keyboard
/// through srv-input's seat0, srv-auth over its local user store, and
/// lwsyslogin on the boot framebuffer. The order is the doors': ps2
/// before dev (dev serves it as an input provider), dev before input,
/// input and auth before the console.
#[cfg(feature = "guest-console")]
pub const BOOT_SET: &[BootEntry] = &[
    BootEntry {
        name: "rtc",
        role: BootRole::Platform { hid: nomad::boot::plat::RTC_CMOS },
        prio: 125,
        image: include_bytes!("../images/console/drv-rtc"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "timer",
        role: BootRole::Timer,
        prio: 120,
        image: include_bytes!("../images/console/srv-timer"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "fs",
        role: BootRole::SrvFs,
        prio: 110,
        image: include_bytes!("../images/console/srv-fs"),
        facts: Some(include_bytes!("../images/console/facts-fs.bin")),
        modules: &FS_MODULES_CONSOLE,
    },
    BootEntry {
        name: "power",
        role: BootRole::Platform { hid: nomad::boot::plat::ACPI_POWER },
        prio: 97,
        image: include_bytes!("../images/console/drv-power"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "ps2",
        role: BootRole::Platform { hid: nomad::boot::plat::PS2_KBD },
        prio: 115,
        image: include_bytes!("../images/console/drv-ps2"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "dev",
        role: BootRole::Dev,
        prio: 105,
        image: include_bytes!("../images/console/srv-dev"),
        facts: Some(include_bytes!("../images/console/facts-dev.bin")),
        modules: &[],
    },
    BootEntry {
        name: "input",
        role: BootRole::SrvInput,
        prio: 112,
        image: include_bytes!("../images/console/srv-input"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "srv-auth",
        role: BootRole::SrvAuth,
        prio: 74,
        image: include_bytes!("../images/console/srv-auth"),
        facts: Some(include_bytes!("../images/console/facts-auth.bin")),
        modules: &[],
    },
    BootEntry {
        name: "perm",
        role: BootRole::SrvPerm,
        prio: 82,
        image: include_bytes!("../images/console/srv-perm"),
        facts: Some(include_bytes!("../images/console/facts-perm.bin")),
        modules: &[],
    },
    BootEntry {
        name: "exec",
        role: BootRole::SrvExec,
        prio: 80,
        image: include_bytes!("../images/console/srv-exec"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "lwsyslogin",
        role: BootRole::Console,
        prio: 100,
        image: include_bytes!("../images/console/lwsyslogin"),
        facts: None,
        modules: &[],
    },
];

#[cfg(feature = "guest-usb")]
pub const BOOT_SET: [BootEntry; 2] = [
    BootEntry {
        name: "fs",
        role: BootRole::SrvFs,
        prio: 110,
        image: include_bytes!("../images/usb/srv-fs"),
        facts: None,
        modules: &[],
    },
    BootEntry {
        name: "usb",
        role: BootRole::Usb,
        prio: 105,
        image: include_bytes!("../images/usb/drv-usb"),
        facts: None,
        modules: &[],
    },
];

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    

    #[test]
    fn the_boot_set_is_the_spine_with_empty_v1_images() {
        // The default build's spine (the guest features' tables are
        // the bundle step's own words — target-only): timer, the FS
        // chain's server, the device manager (the PCI drivers are its
        // children), then perm and exec.
        assert_eq!(BOOT_SET.len(), 5);
        assert_eq!(BOOT_SET[0].role, BootRole::Timer);
        assert_eq!(BOOT_SET[1].role, BootRole::SrvFs);
        assert_eq!(BOOT_SET[2].role, BootRole::Dev);
        assert_eq!(BOOT_SET[3].role, BootRole::SrvPerm);
        assert_eq!(BOOT_SET[4].role, BootRole::SrvExec);
        // v1: no bundled images — the bundle step's slot (the module
        // docs' honest edge).
        for entry in BOOT_SET.iter() {
            assert!(entry.image.is_empty(), "{} ships no v1 image", entry.name);
            assert!(entry.modules.is_empty(), "{} conveys no boot files", entry.name);
            assert!(entry.prio > 0 && entry.prio < (1 << 20));
        }
    }

    /// The stands' own roles: the closed role dictionary the
    /// composition's grants switch on (BRIEF-5 §4's BOOT_SET growth,
    /// BRIEF-6's devreg row).
    #[test]
    fn the_role_dictionary_is_the_stands_own() {
        // Every stand role exists (the grants switch's own words).
        let all = [
            BootRole::Timer,
            BootRole::Dev,
            BootRole::SrvNet,
            BootRole::SrvAuth,
            BootRole::SrvFs,
            BootRole::SrvPerm,
            BootRole::SrvExec,
            BootRole::Authrem,
            BootRole::Kdcref,
            BootRole::SmokeAuth,
            BootRole::CSmoke,
            BootRole::SrvInput,
            BootRole::Console,
            #[cfg(feature = "toolchain-smoke")]
            BootRole::ZigSmoke,
            #[cfg(feature = "toolchain-smoke")]
            BootRole::RustSmoke,
            #[cfg(feature = "toolchain-smoke")]
            BootRole::RustStdSmoke,
            BootRole::Platform { hid: nomad::boot::plat::RTC_CMOS },
        ];
        assert_eq!(all.len(), if cfg!(feature = "toolchain-smoke") { 17 } else { 14 }, "the closed dictionary");
        // Platform roles differ by PnP-ID — two devices, two doors.
        assert_ne!(
            BootRole::Platform { hid: nomad::boot::plat::RTC_CMOS },
            BootRole::Platform { hid: nomad::boot::plat::ACPI_POWER }
        );
    }

    /// The service brands the composition mints for the spine's doors
    /// (the FS chain's own wiring words — the same discipline the
    /// stands' brands carry, pinned for the composition's own rule).
    #[test]
    fn the_spine_brands_are_the_wires_own() {
        // The FS door: `fses` (libposix's own word — real.rs's
        // FS_SERVICE_BRAND, the FS round's ABI constant now).
        assert_eq!(fs::FS_SERVICE_BRAND, u32::from_le_bytes(*b"fses") as u64);
        // The perm gate: `pgsv` (permabi's own word).
        assert_eq!(permabi::PM_GATE_BRAND, u32::from_le_bytes(*b"pgsv") as u64);
    }

    /// The service brands the composition mints for the stand's
    /// doors (the clients' connect grants): the words the children's
    /// tranches carry — the brands themselves are the wire crates'
    /// own (the cross-crate constants agree by construction, pinned
    /// here for the wiring's own discipline).
    #[test]
    fn the_stand_brands_are_the_wires_own() {
        // srv-net's service door: `nsrv` (netsockabi's word).
        assert_eq!(netsockabi::NET_SERVICE_BRAND, u32::from_le_bytes(*b"nsrv") as u64);
        // srv-auth's: `asrv`; drv-serial's: `gio\0`; the timer's:
        // `tsrv` (the wires' own words — see their crates).
        assert_eq!(authabi::AUTH_SERVICE_BRAND, u32::from_le_bytes(*b"asrv") as u64);
        assert_eq!(timerabi::TIMER_SERVICE_BRAND, u32::from_le_bytes(*b"tsrv") as u64);
        assert_eq!(gio::GIO_SERVICE_BRAND, u32::from_le_bytes(*b"gio\0") as u64);
        // BRIEF-6's claim-plane words: the registry's door under
        // `devs`, the driver doors under `drvs` (devabi's own
        // vocabulary — the deep wire's mints).
        assert_eq!(devabi::DEV_BRAND_SERVICE, u32::from_le_bytes(*b"devs") as u64);
        assert_eq!(devabi::DRIVER_EP_BRAND, u32::from_le_bytes(*b"drvs") as u64);
        // The registry's table words: the NIC row's identity and its
        // class (conveyed with the discovered driver's door).
        assert_eq!(devabi::ecam_id(0, 3, 0), 0x18);
        assert_eq!(devabi::DEV_CLASS_NET, 3);
    }
}
