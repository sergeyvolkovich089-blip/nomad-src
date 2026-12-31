//! The launch's plan before anything maps: the **grant plan** — the
//! manifest ∩ the conveyed caps (the signature gate itself consults
//! SRV.Perm through the [`permgate`] oracle; the old in-process half
//! of this module moved there).
//!
//! [`GrantPlan`] — the manifest ∩ the conveyed caps: the manifest
//! only narrows, a declared service whose slot was void refuses
//! `PM_E_NO_SERVICE` (the session cannot grant what it does not
//! hold), and the plan's slots are the birthright's grant order.

use permabi::{Request, VOID_CAP};

use crate::manifest::Manifest;

/// The launch's grant plan: which conveyed caps the app's endowment
/// derives from, in the birthright's order. The manifest only narrows
/// — the plan is the intersection, and a declared-but-void slot is
/// the honest refusal (never a silent grant-drop: the session owner
/// asked for an app the session cannot arm).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantPlan {
    /// The planned grants, birthright order: `(service word, the
    /// conveyed cap the derivation mints from)`.
    pub grants: [(Option<&'static str>, u64); permabi::SERVICE_COUNT],
    /// How many of `grants` are live.
    pub len: usize,
    /// The granted-services mask (the reply's audit word).
    pub mask: u64,
}

/// The manager's own service doors (`0` — Init granted none, or, for
/// `wayland`, the launcher runs in no desktop): the grants that ride no
/// cap of the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Doors {
    pub auth: u64,
    pub media: u64,
    pub net: u64,
    pub devices: u64,
    pub wayland: u64,
    pub pkg: u64,
    /// srv-audio's, for `audio`; 0 on a system without sound.
    pub audio: u64,
    pub install: u64,
}

/// Why a plan refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// The manifest declared a service whose conveyance slot was
    /// void — the session cannot grant what it does not hold.
    NoService(&'static str),
}

impl GrantPlan {
    /// Plans the launch: the manifest's declared services against the
    /// request's conveyed caps. `fs` rides the request's caps[0] (the
    /// very cap the reads used — the app's `fs` grant shares the
    /// session's per-brand FS table); `net`/`timer` ride caps[2]/[3].
    /// `auth` rides the manager's own SRV.Auth door (`auth_door`, `0`
    /// when Init granted none — then the declared service refuses);
    /// `media` likewise rides `media_door`, the manager's FS door, and
    /// `net` rides `net_door` when the request conveys no net cap;
    /// `devices` rides `doors.devices`, the manager's SRV.Dev door.
    ///
    /// `pkg` and `install` ride `doors.pkg` and `doors.install`, and alone
    /// of all may be missing (`permabi::service_optional`): the shell has
    /// them for what it starts, and must start on a system without.
    ///
    /// What the parent withholds (`withhold`, `RIGHT_*` bits) is left out
    /// first: the child starts without it, so whether this system runs
    /// such a server at all does not matter.
    pub fn plan(manifest: &Manifest, req: &Request, doors: Doors, withhold: u64) -> Result<Self, PlanError> {
        let mut grants = [(None, VOID_CAP); permabi::SERVICE_COUNT];
        let mut len = 0usize;
        let mut mask = 0u64;
        let desktop = req.opcode == permabi::PM_OP_LAUNCH_DESKTOP;
        for word in manifest.services() {
            let Some(word) = word else { continue };
            // By the account's other rights (`grant_by_account`).
            if matches!(word, permabi::SERVICE_NETCONF | permabi::SERVICE_ACCOUNTS | permabi::SERVICE_AUDIO) {
                continue;
            }
            let right = permabi::service_right(word).unwrap_or(0);
            if right & withhold != 0 {
                continue;
            }
            let slot = permabi::service_slot(word).unwrap_or(usize::MAX);
            let cap = if word == permabi::SERVICE_AUTH {
                doors.auth
            } else if word == permabi::SERVICE_MEDIA {
                doors.media
            } else if word == permabi::SERVICE_DEVICES {
                doors.devices
            } else if word == permabi::SERVICE_PKG {
                doors.pkg
            } else if word == permabi::SERVICE_INSTALL {
                doors.install
            } else if word == permabi::SERVICE_WAYLAND && desktop {
                // The desktop's door is made with it. The word is here for
                // the ceiling of what the desktop starts.
                req.caps[2]
            } else if word == permabi::SERVICE_WAYLAND {
                doors.wayland
            } else if (permabi::console_launch(req.opcode) && slot == 2) || (desktop && slot >= 2) {
                // The slot carries something else than a service.
                VOID_CAP
            } else {
                req.caps.get(slot).copied().unwrap_or(VOID_CAP)
            };
            let cap = if cap == VOID_CAP && word == permabi::SERVICE_NET && doors.net != 0 {
                doors.net
            } else {
                cap
            };
            if cap == VOID_CAP || cap == 0 {
                if permabi::service_optional(word) {
                    continue;
                }
                return Err(PlanError::NoService(word));
            }
            grants[len] = (Some(word), cap);
            len += 1;
            mask |= right;
        }
        Ok(Self { grants, len, mask })
    }

    /// Adds the services no account holds by name, once the account's
    /// `rights` are known: `netconf` for an administrator, `accounts` for
    /// whoever may reach SRV.Auth, `audio` for whoever has files. Over the manager's own doors, for a
    /// manifest that lists them and a parent (`ceiling`) that has them to give.
    pub fn grant_by_account(&mut self, manifest: &Manifest, doors: Doors, withhold: u64, ceiling: u64, rights: u64) {
        for (service, right, needs, door) in [
            (permabi::SERVICE_NETCONF, permabi::RIGHT_NETCONF, authabi::users::USERS_RIGHT_USERS, doors.net),
            (permabi::SERVICE_ACCOUNTS, permabi::RIGHT_ACCOUNTS, permabi::RIGHT_AUTH, doors.auth),
            (permabi::SERVICE_AUDIO, permabi::RIGHT_AUDIO, permabi::RIGHT_FS, doors.audio),
        ] {
            if rights & needs != 0 && manifest.rights & ceiling & !withhold & right != 0 && door != 0 {
                self.grants[self.len] = (Some(service), door);
                self.len += 1;
                self.mask |= right;
            }
        }
    }
}

/// The rights word the reply audits against the dictionary (a
/// sanity pin the dispatcher tests hold: the plan's mask and the
/// manifest's rights agree).
pub const fn plan_mask_is_coherent(plan: &GrantPlan, manifest: &Manifest) -> bool {
    plan.mask == manifest.rights
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::manifest::parse;
    use permabi::{PM_OP_LAUNCH, RIGHT_FS, RIGHT_TIMER, VOID_CAP};

    fn request(caps: [u64; 4]) -> Request {
        Request { opcode: PM_OP_LAUNCH, tag: 1, arg: 7, arg2: 9, caps }
    }

    fn manifest_of(text: &[u8]) -> Manifest {
        parse(text).unwrap()
    }

    #[test]
    fn the_plan_is_the_intersection_in_birthright_order() {
        // fs + timer declared, fs/net/timer conveyed: fs and timer
        // granted, in the birthright's order (fs first, timer last).
        let m = manifest_of(
            b"<app name=\"a\"><grant service=\"timer\"/><grant service=\"fs\"/></app>",
        );
        let req = request([0x40, 0x51, 0x62, 0x73]);
        let plan = GrantPlan::plan(&m, &req, Doors::default(), 0).unwrap();
        assert_eq!(plan.len, 2);
        assert_eq!(plan.grants[0], (Some(permabi::SERVICE_FS), 0x40));
        assert_eq!(plan.grants[1], (Some(permabi::SERVICE_TIMER), 0x73));
        assert_eq!(plan.mask, RIGHT_FS | RIGHT_TIMER);
        assert!(plan_mask_is_coherent(&plan, &m));
    }

    #[test]
    fn the_manifest_only_narrows() {
        // The session conveyed fs and timer; the manifest declares
        // only fs: the app gets fs alone (a service the manifest does
        // not declare never reaches it — narrowing is the manifest's
        // only power).
        let m = manifest_of(b"<app name=\"a\"><grant service=\"fs\"/></app>");
        let req = request([0x40, 0x51, VOID_CAP, 0x73]);
        let plan = GrantPlan::plan(&m, &req, Doors::default(), 0).unwrap();
        assert_eq!(plan.len, 1);
        assert_eq!(plan.grants[0], (Some(permabi::SERVICE_FS), 0x40));
        assert_eq!(plan.mask, RIGHT_FS);
    }

    #[test]
    fn a_declared_service_with_a_void_slot_refuses_honestly() {
        // The manifest declares net; the session conveyed no net cap:
        // the whole launch refuses (the session cannot grant what it
        // does not hold — never a silent grant-drop).
        let m = manifest_of(b"<app name=\"a\"><grant service=\"net\"/></app>");
        let req = request([0x40, 0x51, VOID_CAP, VOID_CAP]);
        assert_eq!(GrantPlan::plan(&m, &req, Doors::default(), 0), Err(PlanError::NoService(permabi::SERVICE_NET)));
        // `fs` rides caps[0] — the reads' own authority — so it is
        // always conveyable when the session can read the sidecar at
        // all; a void fs cap is the request-shape's own refusal.
    }

    #[test]
    fn a_withheld_service_needs_no_door() {
        // A desktop without SRV.Auth starts the shell with `auth` withheld.
        let m = manifest_of(b"<app name=\"nsh\"><grant service=\"fs\"/><grant service=\"auth\"/></app>");
        let req = request([0x40, 0x51, VOID_CAP, VOID_CAP]);
        let auth = permabi::service_right(permabi::SERVICE_AUTH).unwrap();
        let plan = GrantPlan::plan(&m, &req, Doors::default(), auth).unwrap();
        assert_eq!((plan.len, plan.mask), (1, RIGHT_FS));
        assert_eq!(plan.grants[1], (None, VOID_CAP));
        // A door that is there is left out as well; another service still needs its own.
        let doors = Doors { auth: 0x77, ..Doors::default() };
        assert_eq!(GrantPlan::plan(&m, &req, doors, auth).unwrap().mask, RIGHT_FS);
        assert_eq!(
            GrantPlan::plan(&m, &req, Doors::default(), RIGHT_FS),
            Err(PlanError::NoService(permabi::SERVICE_AUTH))
        );
    }

    #[test]
    fn some_services_wait_for_the_accounts_rights() {
        let m = manifest_of(b"<app name=\"set\"><grant service=\"fs\"/><grant service=\"netconf\"/></app>");
        let req = request([0x40, 0x51, VOID_CAP, VOID_CAP]);
        let doors = Doors { net: 0x77, ..Doors::default() };
        let (netconf, all) = (permabi::RIGHT_NETCONF, u64::MAX);
        let plan = GrantPlan::plan(&m, &req, doors, 0).unwrap();
        assert_eq!((plan.len, plan.mask), (1, RIGHT_FS), "left out, not refused");
        let users = authabi::users::USERS_RIGHT_USERS;
        let granted = |doors, withhold, ceiling| {
            let mut plan = plan;
            plan.grant_by_account(&m, doors, withhold, ceiling, users);
            (plan.len, plan.mask, plan.grants[1])
        };
        assert_eq!(granted(doors, 0, all), (2, RIGHT_FS | netconf, (Some(permabi::SERVICE_NETCONF), 0x77)));
        let without = (1, RIGHT_FS, (None, VOID_CAP));
        assert_eq!(granted(Doors::default(), 0, all), without);
        assert_eq!(granted(doors, netconf, all), without);
        assert_eq!(granted(doors, 0, all & !netconf), without);
        let after = |manifest: &Manifest, rights| {
            let mut plan = GrantPlan::plan(manifest, &req, doors, 0).unwrap();
            plan.grant_by_account(manifest, Doors { auth: 0x88, ..doors }, 0, all, rights);
            (plan.mask, plan.grants[plan.len - 1])
        };
        let plain = manifest_of(b"<app name=\"a\"><grant service=\"fs\"/></app>");
        assert_eq!(after(&plain, all).0, RIGHT_FS);

        // `accounts` goes to whoever may reach SRV.Auth, over its door, and
        // brings no `auth`; the bit itself is no account's.
        let both = manifest_of(b"<app name=\"s\"><grant service=\"fs\"/><grant service=\"netconf\"/><grant service=\"accounts\"/></app>");
        let accounts = permabi::RIGHT_ACCOUNTS;
        let door = (Some(permabi::SERVICE_ACCOUNTS), 0x88);
        assert_eq!(after(&both, permabi::RIGHT_AUTH), (RIGHT_FS | accounts, door));
        assert_eq!(after(&both, permabi::RIGHT_AUTH | users), (RIGHT_FS | netconf | accounts, door));
        assert_eq!(after(&both, accounts | netconf).0, RIGHT_FS);
    }

    #[test]
    fn auth_rides_the_managers_own_door() {
        let m = manifest_of(b"<app name=\"usr\"><grant service=\"fs\"/><grant service=\"auth\"/></app>");
        let req = request([0x40, 0x51, VOID_CAP, VOID_CAP]);
        // Init granted the manager no SRV.Auth door: the launch refuses.
        assert_eq!(GrantPlan::plan(&m, &req, Doors::default(), 0), Err(PlanError::NoService(permabi::SERVICE_AUTH)));
        let plan = GrantPlan::plan(&m, &req, Doors { auth: 0x77, ..Doors::default() }, 0).unwrap();
        assert_eq!(plan.len, 2);
        assert_eq!(plan.grants[1], (Some(permabi::SERVICE_AUTH), 0x77));
        assert_eq!(plan.mask, RIGHT_FS | permabi::RIGHT_AUTH);
        assert_ne!(permabi::auth_app_brand(0x1000), permabi::auth_app_brand(0x1001));
    }

    #[test]
    fn media_rides_the_managers_fs_door() {
        let m = manifest_of(b"<app name=\"invol\"><grant service=\"media\"/></app>");
        let req = request([0x40, 0x51, VOID_CAP, VOID_CAP]);
        assert_eq!(GrantPlan::plan(&m, &req, Doors { auth: 0x77, ..Doors::default() }, 0), Err(PlanError::NoService(permabi::SERVICE_MEDIA)));
        let plan = GrantPlan::plan(&m, &req, Doors { media: 0x88, ..Doors::default() }, 0).unwrap();
        assert_eq!((plan.len, plan.grants[0]), (1, (Some(permabi::SERVICE_MEDIA), 0x88)));
        assert_eq!(plan.mask, permabi::RIGHT_MEDIA);
        assert_eq!(permabi::media_app_brand(7) >> 48, 28006);
    }


    #[test]
    fn devices_rides_the_managers_dev_door() {
        let m = parse(b"<app name=\"devtree\"><grant service=\"devices\"/></app>").unwrap();
        let req = request([VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(
            GrantPlan::plan(&m, &req, Doors::default(), 0),
            Err(PlanError::NoService(permabi::SERVICE_DEVICES))
        );
        let plan = GrantPlan::plan(&m, &req, Doors { devices: 0x99, ..Doors::default() }, 0).unwrap();
        assert_eq!((plan.len, plan.grants[0]), (1, (Some(permabi::SERVICE_DEVICES), 0x99)));
        assert_eq!(plan.mask, permabi::RIGHT_DEVICES);
        assert_eq!(permabi::devices_app_brand(7) >> 48, u16::from_le_bytes(*b"dv") as u64);
    }


    #[test]
    fn sound_goes_to_every_account_with_files() {
        let m = manifest_of(b"<app name=\"player\"><grant service=\"fs\"/><grant service=\"audio\"/></app>");
        let req = request([0x40, VOID_CAP, VOID_CAP, VOID_CAP]);
        let (audio, all) = (permabi::RIGHT_AUDIO, u64::MAX);
        let granted = |door, withhold, ceiling, rights| {
            let doors = Doors { audio: door, ..Doors::default() };
            let mut plan = GrantPlan::plan(&m, &req, doors, withhold).unwrap();
            assert_eq!(plan.mask, RIGHT_FS, "not before the account is known");
            plan.grant_by_account(&m, doors, withhold, ceiling, rights);
            (plan.mask & audio != 0).then(|| plan.grants[1])
        };
        assert_eq!(granted(0x77, 0, all, RIGHT_FS), Some((Some(permabi::SERVICE_AUDIO), 0x77)));
        // No srv-audio; withheld; a parent without it; an account without files.
        assert_eq!(granted(0, 0, all, RIGHT_FS), None);
        assert_eq!(granted(0x77, audio, all, RIGHT_FS), None);
        assert_eq!(granted(0x77, 0, all & !audio, RIGHT_FS), None);
        assert_eq!(granted(0x77, 0, all, RIGHT_TIMER), None);
    }

    #[test]
    fn a_system_without_packages_leaves_the_service_out() {
        let m = manifest_of(b"<app name=\"nsh\"><grant service=\"fs\"/><grant service=\"pkg\"/></app>");
        let req = request([0x40, VOID_CAP, VOID_CAP, VOID_CAP]);
        let plan = GrantPlan::plan(&m, &req, Doors { pkg: 0x99, ..Doors::default() }, 0).unwrap();
        assert_eq!(plan.grants[..2], [(Some(permabi::SERVICE_FS), 0x40), (Some(permabi::SERVICE_PKG), 0x99)]);
        assert_eq!(plan.mask, RIGHT_FS | permabi::RIGHT_PKG);
        // No SRV.Pkg, or a parent that keeps it to itself.
        for (door, withhold) in [(0, 0), (0x99, permabi::RIGHT_PKG)] {
            let plan = GrantPlan::plan(&m, &req, Doors { pkg: door, ..Doors::default() }, withhold).unwrap();
            assert_eq!((plan.len, plan.mask), (1, RIGHT_FS));
        }
    }

    /// Only an installer's image has the door; a desktop lists the service
    /// everywhere, for the installer it starts there.
    #[test]
    fn installing_takes_the_door_an_installers_image_has() {
        let m = manifest_of(b"<app name=\"installer\"><grant service=\"fs\"/><grant service=\"install\"/></app>");
        let req = request([0x40, VOID_CAP, VOID_CAP, VOID_CAP]);
        let plan = GrantPlan::plan(&m, &req, Doors { install: 0x99, ..Doors::default() }, 0).unwrap();
        assert_eq!(plan.grants[..2], [(Some(permabi::SERVICE_FS), 0x40), (Some(permabi::SERVICE_INSTALL), 0x99)]);
        assert_eq!(plan.mask, RIGHT_FS | permabi::RIGHT_INSTALL);
        // The media door does not stand in for it.
        let plan = GrantPlan::plan(&m, &req, Doors { media: 0x88, ..Doors::default() }, 0).unwrap();
        assert_eq!((plan.len, plan.mask), (1, RIGHT_FS));
        assert_eq!(permabi::install_app_brand(7) >> 48, u16::from_le_bytes(*b"fi") as u64);
    }
}
