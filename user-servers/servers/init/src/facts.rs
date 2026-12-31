//! The root's own facts: the `init.*` policy reader and the **boot
//! set** — the servers the root raises at boot.
//!
//! ## The boot set comes from the boot pack
//!
//! init embeds no server. The loader reads `/nomad/boot.pak` from the
//! ESP (`mimoza-bootpak`), the kernel seeds init one cap over it
//! (`BOOT_CAP_PACK`), and the pack's `boot.plan` file names what to
//! raise, in order ([`parse_plan_line`]). The images, facts pages and
//! srv-fs's boot files are pack files named by the plan. What init
//! keeps in code is the part that is policy about authority: the
//! roles ([`BootRole`]) and the grants each role gets (`main.rs`).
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
// The boot set: roles in code, the list in the pack's plan
// ---------------------------------------------------------------------------

/// Which server a boot-set entry raises — the discriminator the
/// composition's discovery fills with caps. The plan names a role by
/// its word ([`BootRole::from_word`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootRole {
    /// SRV.Timer: the HPET block (the `badge::HPET` seed span) and,
    /// under legacy replacement, the PIT line's MADT-routed IRQ.
    Timer,
    /// SRV.Dev: the device manager — the whole ECAM window, the root
    /// task group, the FS door (`devf`), the timer door and the config
    /// page. The PCI drivers are its children, spawned on claim.
    Dev,
    /// SRV.Net: the module facts page (`net.*`), the timer door and
    /// SRV.Dev's door (`devs`) — `CLAIM_CLASS(net)` raises the NIC.
    SrvNet,
    /// SRV.Auth: the config facts page plus srv-net's door when the
    /// stand has one.
    SrvAuth,
    /// SRV.FS: the timer door, the config page naming the boot files
    /// (`fs.file.N`/`fs.len.N`) and one module window per file, in the
    /// plan's `modules=` order.
    SrvFs,
    /// The USB stand: PCI xHCI and the FS media notification sender.
    Usb,
    /// SRV.Perm: the authorization server (its config page is required).
    SrvPerm,
    /// SRV.Keys (KEYS.md): the keyring server. Reads the same `perm.*`
    /// facts page as SRV.Perm and, when a stand runs it, answers the
    /// loader's gate consult in perm's place (exec gets this door
    /// under `pgsv`).
    SrvKeys,
    /// SRV.Pkg: the one that installs programs. The FS door of its own
    /// (`fspk`), SRV.Keys' door and the mint over its own.
    SrvPkg,
    /// SRV.Exec: the application loader — the pool, the root task
    /// group and the gate's door (SRV.Keys' or SRV.Perm's) under `pgsv`.
    SrvExec,
    /// The reference AUTHR server (guest B).
    Authrem,
    /// The reference Kerberos KDC.
    Kdcref,
    /// The smoke client: srv-auth's door, SRV.Dev's door, the platform
    /// roles' doors when present.
    SmokeAuth,
    /// The C runtime's smoke: the FS door alone.
    CSmoke,
    /// The toolchain smokes (`build-bundle toolchain`).
    ZigSmoke,
    RustSmoke,
    RustStdSmoke,
    /// srv-input: SRV.Dev's door — CLAIM_CLASS(input).
    SrvInput,
    /// srv-display (DISPLAY.md): the boot framebuffer and the door mint.
    SrvDisplay,
    /// The sound server (AUDIO.md).
    SrvAudio,
    /// The display smoke: the master door of srv-display (a stand's
    /// stand-in for the compositor).
    DisplaySmoke,
    /// A compositor without a login (a stand's): the master door of
    /// srv-display and the owner door of seat0.
    Compositor,
    /// The graphical login (DISPLAY.md §11): the keeper of the screen and
    /// of seat0, which starts the user's desktop and lends it both.
    Login,
    /// lwsyslogin, the low-level console login.
    Console,
    /// srv-acpi: the pool alone; the firmware's ports and memory come one
    /// window at a time over the parent lane (`platabi::window`).
    Acpi,
    /// srv-log: the kernel's log ring, and srv-fs to write it to the stick.
    Log,
    /// A platform device's driver, matched by PnP-ID (`platform:PNP0B00`
    /// in the plan). A machine without the device skips the entry.
    Platform { hid: u32 },
}

impl BootRole {
    /// The plan's word for a role. Closed: an unknown word is a typo,
    /// and the plan line refuses.
    pub fn from_word(word: &str) -> Option<Self> {
        if let Some(id) = word.strip_prefix("platform:") {
            let id: &[u8; 7] = id.as_bytes().try_into().ok()?;
            return nomad::boot::eisa_id(id).map(|hid| BootRole::Platform { hid });
        }
        Some(match word {
            "timer" => BootRole::Timer,
            "dev" => BootRole::Dev,
            "net" => BootRole::SrvNet,
            "auth" => BootRole::SrvAuth,
            "fs" => BootRole::SrvFs,
            "usb" => BootRole::Usb,
            "perm" => BootRole::SrvPerm,
            "keys" => BootRole::SrvKeys,
            "pkg" => BootRole::SrvPkg,
            "exec" => BootRole::SrvExec,
            "authrem" => BootRole::Authrem,
            "kdcref" => BootRole::Kdcref,
            "smoke-auth" => BootRole::SmokeAuth,
            "c-smoke" => BootRole::CSmoke,
            "zig-smoke" => BootRole::ZigSmoke,
            "rust-smoke" => BootRole::RustSmoke,
            "rust-std-smoke" => BootRole::RustStdSmoke,
            "input" => BootRole::SrvInput,
            "display" => BootRole::SrvDisplay,
            "audio" => BootRole::SrvAudio,
            "display-smoke" => BootRole::DisplaySmoke,
            "compositor" => BootRole::Compositor,
            "login" => BootRole::Login,
            "console" => BootRole::Console,
            "acpi" => BootRole::Acpi,
            "log" => BootRole::Log,
            _ => return None,
        })
    }
}

/// How many entries a plan may hold (the doors and the keeper's
/// registry are static tables of this size).
pub const PLAN_MAX: usize = 32;

/// One plan line, parsed. Names refer to boot-pack files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanLine<'a> {
    pub name: &'a str,
    pub role: BootRole,
    pub prio: usize,
    pub image: &'a str,
    pub facts: Option<&'a str>,
    /// Comma-separated pack files (SRV.FS's boot files); may be empty.
    pub modules: &'a str,
    /// A disk image in the pack (SRV.FS keeps it in memory).
    pub disk: Option<&'a str>,
    /// SRV.Exec also hands out the `install` service (`doors=install`).
    pub install: bool,
}

/// Why a plan line refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Fewer than the four positional words.
    Short,
    UnknownRole,
    BadPriority,
    /// An option other than `facts=`/`modules=`/`disk=`/`doors=`, one given
    /// twice, or doors nobody knows.
    BadOption,
}

/// Parses one `boot.plan` line:
///
/// ```text
/// # comment
/// <name> <role> <prio> <image> [facts=<file>] [modules=<file>,<file>…] [disk=<file>] [doors=install]
/// fs     fs     110    srv-fs  facts=facts-fs.bin modules=net.elf,net.drv
/// rtc    platform:PNP0B00 125 drv-rtc
/// ```
///
/// `Ok(None)` for a blank or comment line.
pub fn parse_plan_line(line: &str) -> Result<Option<PlanLine<'_>>, PlanError> {
    let line = line.split('#').next().unwrap_or("").trim();
    if line.is_empty() {
        return Ok(None);
    }
    let mut words = line.split_ascii_whitespace();
    let (Some(name), Some(role), Some(prio), Some(image)) = (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(PlanError::Short);
    };
    let role = BootRole::from_word(role).ok_or(PlanError::UnknownRole)?;
    let prio: usize = prio.parse().map_err(|_| PlanError::BadPriority)?;
    if prio == 0 || prio >= 1 << 20 {
        return Err(PlanError::BadPriority);
    }
    let (mut facts, mut modules, mut disk) = (None, None, None);
    let mut install = false;
    for word in words {
        if let Some(v) = word.strip_prefix("facts=") {
            if facts.replace(v).is_some() || v.is_empty() {
                return Err(PlanError::BadOption);
            }
        } else if let Some(v) = word.strip_prefix("modules=") {
            if modules.replace(v).is_some() {
                return Err(PlanError::BadOption);
            }
        } else if let Some(v) = word.strip_prefix("disk=") {
            if disk.replace(v).is_some() || v.is_empty() {
                return Err(PlanError::BadOption);
            }
        } else if word == "doors=install" && role == BootRole::SrvExec && !install {
            install = true;
        } else {
            return Err(PlanError::BadOption);
        }
    }
    Ok(Some(PlanLine { name, role, prio, image, facts, modules: modules.unwrap_or(""), disk, install }))
}

/// One boot-set entry, resolved against the mapped pack (the slices
/// live as long as init: the pack mapping is never taken down).
#[derive(Clone, Copy, Debug)]
pub struct BootEntry {
    /// The server's name (the log's word for it).
    pub name: &'static str,
    pub role: BootRole,
    /// The main thread's priority (the carbon band, 0..=2^20-1).
    pub prio: usize,
    /// The image, a flat memory image linked for
    /// `loader::layout::IMAGE_BASE`.
    pub image: &'static [u8],
    /// The facts page the composition conveys, if any.
    pub facts: Option<&'static [u8]>,
    /// SRV.FS's boot files: pack file names, comma-separated, resolved
    /// at grant time (in order — the facts page names them so).
    pub modules: &'static str,
    /// SRV.FS's disk in memory: a disk image in the pack.
    pub disk: Option<&'static [u8]>,
    /// SRV.Exec's: the door to the installer's plane of SRV.FS.
    pub install: bool,
}

impl BootEntry {
    pub const EMPTY: Self =
        Self { name: "", role: BootRole::Timer, prio: 0, image: &[], facts: None, modules: "", disk: None, install: false };
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn plan_lines_parse_and_refuse() {
        assert_eq!(parse_plan_line("  # only a comment"), Ok(None));
        assert_eq!(parse_plan_line(""), Ok(None));
        let l = parse_plan_line("fs fs 110 srv-fs facts=facts-fs.bin modules=net.elf,net.drv # spine").unwrap().unwrap();
        assert_eq!(l.name, "fs");
        assert_eq!(l.role, BootRole::SrvFs);
        assert_eq!(l.prio, 110);
        assert_eq!(l.image, "srv-fs");
        assert_eq!(l.facts, Some("facts-fs.bin"));
        assert_eq!(l.modules, "net.elf,net.drv");
        assert_eq!(l.disk, None);
        let l = parse_plan_line("fs fs 110 srv-fs disk=root.img").unwrap().unwrap();
        assert_eq!(l.disk, Some("root.img"));
        assert_eq!(parse_plan_line("fs fs 110 srv-fs disk="), Err(PlanError::BadOption));
        assert!(!l.install);
        assert!(parse_plan_line("exec exec 80 srv-exec doors=install").unwrap().unwrap().install);
        for bad in ["exec exec 80 srv-exec doors=all", "exec exec 80 srv-exec doors=install doors=install", "fs fs 110 srv-fs doors=install"] {
            assert_eq!(parse_plan_line(bad), Err(PlanError::BadOption), "{bad}");
        }
        let l = parse_plan_line("rtc platform:PNP0B00 125 drv-rtc").unwrap().unwrap();
        assert_eq!(l.role, BootRole::Platform { hid: nomad::boot::plat::RTC_CMOS });
        assert_eq!(l.facts, None);
        assert_eq!(l.modules, "");
        assert_eq!(parse_plan_line("x timer 10"), Err(PlanError::Short));
        assert_eq!(parse_plan_line("x tymer 10 img"), Err(PlanError::UnknownRole));
        assert_eq!(parse_plan_line("x platform:PNP0B0 10 img"), Err(PlanError::UnknownRole));
        assert_eq!(parse_plan_line("x timer ten img"), Err(PlanError::BadPriority));
        assert_eq!(parse_plan_line("x timer 0 img"), Err(PlanError::BadPriority));
        assert_eq!(parse_plan_line("x timer 10 img bogus=1"), Err(PlanError::BadOption));
        assert_eq!(parse_plan_line("x timer 10 img facts=a facts=b"), Err(PlanError::BadOption));
    }

    /// Every role has a word, and the words round-trip.
    #[test]
    fn the_role_words_are_closed_and_distinct() {
        let words = [
            "timer", "dev", "net", "auth", "fs", "usb", "perm", "exec", "authrem", "kdcref", "smoke-auth",
            "c-smoke", "zig-smoke", "rust-smoke", "rust-std-smoke", "input", "display", "display-smoke", "console",
            "platform:PNP0B00", "platform:NMD0001", "platform:PNP0303", "keys",
            "compositor", "login", "pkg", "audio",
        ];
        let roles: std::vec::Vec<BootRole> = words.iter().map(|w| BootRole::from_word(w).unwrap()).collect();
        for (i, a) in roles.iter().enumerate() {
            for b in &roles[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(roles[20], BootRole::Platform { hid: nomad::boot::plat::ACPI_POWER });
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
        // srv-net hears the manager's holder words on permabi's door brand.
        assert_eq!(netsockabi::NET_MANAGER_BRAND, permabi::PM_NET_BRAND);
        assert_eq!(netsockabi::NET_APP_TAG, permabi::NET_APP_TAG);
        assert_eq!(netsockabi::net_config_badge(0x1234), permabi::net_config_brand(0x1234));
        assert_eq!(netsockabi::net_app_badge(0x1234), permabi::net_app_brand(0x1234));
        // srv-pkg reads its clients' rights in the tags the manager mints.
        for admin in [false, true] {
            assert_eq!(pkgabi::app_badge(0x1234, admin), permabi::pkg_app_brand(0x1234, admin));
        }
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
