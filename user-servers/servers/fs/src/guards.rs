//! The protected places of the root volume.
//!
//! The volume holds whole releases of the system, `/releases/<n>`, and the
//! boot pack names the one it belongs to: `/system` is that folder. An update
//! puts a new release beside it, so nobody ever writes to the running one.
//! What the system's servers keep between boots lies apart, in `/state`.
//! Installed programs are in `/apps`: everybody reads them, srv-pkg alone
//! changes them.
//!
//! The rules hold for every session, whatever its rights, and go by the place
//! in the volume, never by a path: the volume's media name, a MOUNT and the
//! POSIX view lead to the same place. No link leads there either. A hard link
//! is made with the rights of its target ([`crate::server::Vfs::link`]), and
//! no file system a root volume can have knows symbolic ones.

use alloc::string::String;
use alloc::vec::Vec;

use crate::server::{R_READ, within};

pub(crate) const SYSTEM: &str = "/system";
/// Where the loader looks for a library: the release's folder of them, until a
/// program is started with its package's own bound there.
pub(crate) const LIB: &str = "/lib";
const RELEASES: &str = "/releases";
const STATE: &str = "/state";
const NET: &str = "/state/net";
const APPS: &str = "/apps";

/// The folder of a release in the root volume.
pub(crate) fn release_dir(release: u64) -> String {
    alloc::format!("{RELEASES}/{release}")
}

struct Guard {
    root: String,
    /// The most any session may do there; nothing at all hides the place.
    rights: u32,
    /// The one session (a brand) this does not hold for.
    keeper: Option<u64>,
}

/// The rules of the volume that serves `//`. Empty until there is one.
#[derive(Default)]
pub(crate) struct Guards {
    backend: Option<usize>,
    rows: Vec<Guard>,
}

impl Guards {
    pub(crate) fn of(backend: usize, release: Option<u64>) -> Self {
        let row = |root: &str, rights, keeper| Guard { root: String::from(root), rights, keeper };
        let mut rows = alloc::vec![
            row(RELEASES, 0, None),
            row(STATE, 0, None),
            row("/state/auth", 0, Some(fs::FS_AUTH_BRAND)),
            row(NET, 0, Some(fs::FS_NET_BRAND)),
            row(APPS, R_READ, Some(fs::FS_PKG_BRAND)),
        ];
        rows.extend(release.map(|n| row(&release_dir(n), R_READ, None)));
        Guards { backend: Some(backend), rows }
    }

    /// The rights the innermost protected place around `local` leaves to the
    /// session `brand`.
    pub(crate) fn limit(&self, brand: u64, backend: usize, local: &str) -> u32 {
        // This one is confined, wherever it looks and whatever is mounted.
        if brand == fs::FS_NET_BRAND && !(self.backend == Some(backend) && within(local, NET)) {
            return 0;
        }
        if self.backend != Some(backend) {
            return u32::MAX;
        }
        let around = self.rows.iter().filter(|g| within(local, &g.root)).max_by_key(|g| g.root.len());
        around.map_or(u32::MAX, |g| if g.keeper == Some(brand) { u32::MAX } else { g.rights })
    }

    /// Whether the entry `local` is a protected place or holds one. Its name
    /// is fixed: with `/state` moved away a server would start from nothing.
    pub(crate) fn fixed(&self, backend: usize, local: &str) -> bool {
        self.backend == Some(backend) && self.rows.iter().any(|g| within(&g.root, local))
    }
}
