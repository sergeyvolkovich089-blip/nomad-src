//! The AUTH plane — SRV.Auth's words behind the PAM module's verbs:
//! the [`AuthPlane`] seam (the host battery's scripted world and the
//! target's real transport ride the same trait), the status row's
//! PAM mapping (module's own half lives there), and the client-side
//! contract of the LOGON credential frame (the NUL-trimmed secret,
//! [`authabi::CRED_MAX`] bounded).

use authabi::{self, AUTH_E_BAD_CREDENTIAL, AUTH_E_BAD_SESSION, AUTH_E_NO_MEMORY, AUTH_E_NO_SESSION, AUTH_E_REFUSED};

use crate::codes::*;

/// The client's own transport-dead word — a refused dialogue the
/// plane surfaced itself (the tag mismatch, the dead session): the
/// honest `PAM_AUTHINFO_UNAVAIL`'s own cause, never a server word.
pub const TRANSPORT_DEAD: u64 = 0xE001;

/// One successful LOGON's row (the session id and the bundle's
/// length — the caps the session may mint).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogonRow {
    pub session: u64,
    pub bundle_len: u64,
}

/// The AUTH plane — SRV.Auth's own words behind the seam:
///
/// * [`logon`](AuthPlane::logon): `AUTH_OP_LOGON` — the name (empty
///   = the store's default principal) and the NUL-trimmed secret in
///   the conveyed frame;
/// * [`whoami`](AuthPlane::whoami): `AUTH_OP_WHOAMI` — the calling
///   brand's principal projection (uid, gid);
/// * [`rights`](AuthPlane::rights): `AUTH_OP_RIGHTS` — the rights mask;
/// * [`logoff`](AuthPlane::logoff): `AUTH_OP_LOGOFF` — the standing
///   session's retirement (the bundle's minted caps die with it).
///
/// The plane owns the session's identity: `logon` binds it, `logoff`
/// retires the LAST bound one (the brand's own session — the server
/// scopes by the delivered brand, the client never carries the word).
pub trait AuthPlane {
    /// The LOGON verdict: the row, or the `AUTH_E_*` refusal word
    /// (or the seam's own [`TRANSPORT_DEAD`]).
    fn logon(&mut self, name: &[u8], secret: &[u8]) -> Result<LogonRow, u64>;
    /// The WHOAMI projection: `(uid, gid)`.
    fn whoami(&mut self) -> Result<(u64, u64), u64>;
    /// The rights mask.
    fn rights(&mut self) -> Result<u64, u64>;
    /// The standing session's LOGOFF.
    fn logoff(&mut self) -> Result<(), u64>;
}

/// The AUTH status row onto the PAM row — the module's own
/// translation (the authenticate verb's half; the session verbs spell
/// their own in the module).
///
/// The store's `AUTH_E_REFUSED` carries BOTH the unknown principal and
/// the policy refusal (authcore's own folding — `NoSuchPrincipal` and
/// `Refused` share the wire word): the module answers
/// `PAM_USER_UNKNOWN`, the dominant cause of a login refusal; the
/// split word is the server's own round, spelled here so the choice
/// is a documented one, never a silent one.
pub fn auth_status_to_pam(status: u64) -> i32 {
    match status {
        AUTH_E_BAD_CREDENTIAL => PAM_AUTH_ERR,
        AUTH_E_REFUSED => PAM_USER_UNKNOWN,
        AUTH_E_NO_MEMORY => PAM_BUF_ERR,
        TRANSPORT_DEAD => PAM_AUTHINFO_UNAVAIL,
        // NO_SESSION / BAD_SESSION on a LOGON: the mode's own word
        // (never a bound projection) — the honest transport row.
        AUTH_E_NO_SESSION | AUTH_E_BAD_SESSION => PAM_AUTHINFO_UNAVAIL,
        _ => PAM_AUTHINFO_UNAVAIL,
    }
}

// ---------------------------------------------------------------------------
// The fake plane (the host battery's scripted world)
// ---------------------------------------------------------------------------

/// The scripted AUTH world: a fixed principal table, the empty name
/// answering the default (index 0), the LOGON verdicts by the table,
/// and the counters the battery's assertions read (the logons, the
/// logoffs — the plane's own honest observability).
pub struct FakeAuth {
    /// The principal rows: `(name, secret, uid, gid, rights)` — the
    /// first row the empty name's own default.
    pub principals: [(&'static [u8], &'static [u8], u64, u64, u64); 4],
    /// How many rows are live (1..=4).
    pub live: usize,
    /// The bound session word (`None` — no session; a new LOGON bumps
    /// the counter).
    pub session: Option<u64>,
    /// The logon counter (the battery's own word).
    pub logons: usize,
    /// The logoff counter.
    pub logoffs: usize,
    /// The dead-transport mode: every verb answers `TRANSPORT_DEAD`
    /// (the battery's refusal row).
    pub dead: bool,
}

impl FakeAuth {
    /// One principal row's world (the first row the default).
    pub fn one(
        name: &'static [u8],
        secret: &'static [u8],
        uid: u64,
        gid: u64,
        rights: u64,
    ) -> Self {
        Self {
            principals: [(name, secret, uid, gid, rights), (b"", b"", 0, 0, 0), (b"", b"", 0, 0, 0), (b"", b"", 0, 0, 0)],
            live: 1,
            session: None,
            logons: 0,
            logoffs: 0,
            dead: false,
        }
    }

    fn row_of(&self, name: &[u8]) -> Option<(&'static [u8], &'static [u8], u64, u64, u64)> {
        let name = if name.is_empty() {
            self.principals[0].0
        } else {
            name
        };
        self.principals[..self.live]
            .iter()
            .find(|(n, _, _, _, _)| *n == name)
            .copied()
    }
}

impl AuthPlane for FakeAuth {
    fn logon(&mut self, name: &[u8], secret: &[u8]) -> Result<LogonRow, u64> {
        if self.dead {
            return Err(TRANSPORT_DEAD);
        }
        let Some((_, stored, _, _, _)) = self.row_of(name) else {
            return Err(AUTH_E_REFUSED); // NoSuchPrincipal's own word
        };
        if stored != secret {
            return Err(AUTH_E_BAD_CREDENTIAL);
        }
        self.logons += 1;
        let session = 0x1000 + self.logons as u64;
        self.session = Some(session);
        Ok(LogonRow { session, bundle_len: 2 })
    }

    fn whoami(&mut self) -> Result<(u64, u64), u64> {
        if self.dead {
            return Err(TRANSPORT_DEAD);
        }
        match self.session {
            Some(_) => Ok((self.principals[0].2, self.principals[0].3)),
            None => Err(AUTH_E_NO_SESSION),
        }
    }

    fn rights(&mut self) -> Result<u64, u64> {
        if self.dead {
            return Err(TRANSPORT_DEAD);
        }
        match self.session {
            Some(_) => Ok(self.principals[0].4),
            None => Err(AUTH_E_NO_SESSION),
        }
    }

    fn logoff(&mut self) -> Result<(), u64> {
        if self.dead {
            return Err(TRANSPORT_DEAD);
        }
        match self.session.take() {
            Some(_) => {
                self.logoffs += 1;
                Ok(())
            }
            None => Err(AUTH_E_BAD_SESSION),
        }
    }
}

// ---------------------------------------------------------------------------
// The real plane (the target's transport — a ClientSession to the
// conveyed asrv door)
// ---------------------------------------------------------------------------

/// The real AUTH plane: one session ring to SRV.Auth's door, one
/// scratch frame for the LOGON secret (mapped RW once, the NUL-
/// trimmed secret written per call, a fresh transferable reference
/// minted per call — the srv-perm read discipline's own shape).
pub struct RealAuth {
    session: nomad::session::ClientSession,
    frame: nomad::cap::CapHandle,
    frame_va: usize,
    tag: u64,
}

impl RealAuth {
    /// Arms the plane over the conveyed auth-service cap: one ring
    /// (`ring_va` — the caller's VA budget's own span), one pool frame
    /// mapped RW at `frame_va`. `None` — the wiring refused (the
    /// caller's honest `PAM_AUTHINFO_UNAVAIL` world).
    pub fn connect(
        auth_service: nomad::cap::CapHandle,
        pool: nomad::cap::CapHandle,
        as_cap: nomad::cap::CapHandle,
        ring_va: usize,
        frame_va: usize,
    ) -> Option<Self> {
        use nomad::cap::{CapKind, Rights};
        use nomad::SysResult;
        let session = nomad::session::ClientSession::connect_conveyed(
            auth_service,
            CapKind::Ref,
            pool,
            as_cap,
            ring_va,
        )
        .ok()?;
        let frame = match nomad::mem::mem_alloc_kind(pool, CapKind::Ref, 0) {
            SysResult::Ok(h) => nomad::cap::CapHandle(h),
            SysResult::Err(_) => return None,
        };
        if let SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Owned,
            as_cap,
            CapKind::Ref,
            frame_va,
            Rights::READ.union(Rights::WRITE),
        ) {
            return None;
        }
        Some(Self { session, frame, frame_va, tag: 1 })
    }

    /// One dialogue: `[op, tag, ...]` with the cap train; the reply
    /// checked (the tag echoed), the row decoded. `None` — the
    /// transport died (the tag mismatch rides the same word).
    fn call(
        &mut self,
        op: u64,
        w2: u64,
        w3: u64,
        caps: [nomad::cap::CapHandle; 4],
    ) -> Result<authabi::Reply, u64> {
        use nomad::cap::CapHandle;
        let tag = self.tag;
        self.tag = tag.wrapping_add(1);
        let mut msg = nomad::MsgRegs::ZEROED;
        msg.r[1] = op;
        msg.r[2] = tag;
        msg.r[3] = w2;
        msg.r[4] = w3;
        let void = CapHandle(nomad::wire::VOID_CAP as usize);
        let mut reply_caps = [void; 4];
        if self.session.call(&mut msg, &caps, &mut reply_caps).is_err() {
            return Err(TRANSPORT_DEAD);
        }
        let reply = authabi::Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]]);
        if reply.tag != tag {
            return Err(TRANSPORT_DEAD);
        }
        Ok(reply)
    }

    fn voids() -> [nomad::cap::CapHandle; 4] {
        [nomad::cap::CapHandle(nomad::wire::VOID_CAP as usize); 4]
    }
}

impl AuthPlane for RealAuth {
    fn logon(&mut self, name: &[u8], secret: &[u8]) -> Result<LogonRow, u64> {
        use nomad::cap::{CapHandle, CapKind, Rights};
        use nomad::SysResult;
        // The inline name (≤ NAME_MAX; a longer or non-UTF-8 name is
        // the caller's own lie — the store's REFUSED word answers).
        let Some(name) = core::str::from_utf8(name).ok().and_then(authabi::name_to_words) else {
            return Err(AUTH_E_REFUSED);
        };
        // The secret: NUL-trimmed into the scratch frame (the store's
        // own budget; a longer secret can never match a stored one).
        if secret.len() > authabi::CRED_MAX {
            return Err(AUTH_E_BAD_CREDENTIAL);
        }
        // SAFETY: the window covers exactly the plane's own frame; the
        // single-threaded dialogue is the mapping's only user.
        unsafe {
            let page = core::slice::from_raw_parts_mut(self.frame_va as *mut u8, 4096);
            page[..secret.len()].copy_from_slice(secret);
            page[secret.len()] = 0; // the NUL the reader trims at
        }
        // The ride: a minted transferable reference (an owned handle
        // cannot ride the channel itself) — fresh per call.
        let ride = match nomad::cap::cap_mint(
            self.frame,
            CapKind::Owned,
            Rights::READ.union(Rights::TRANSFER),
            0,
        ) {
            SysResult::Ok(h) => CapHandle(h),
            SysResult::Err(_) => return Err(TRANSPORT_DEAD),
        };
        let caps = [ride, Self::voids()[0], Self::voids()[1], Self::voids()[2]];
        let reply = self.call(authabi::AUTH_OP_LOGON, name.0, name.1, caps)?;
        if reply.status != authabi::AUTH_OK {
            return Err(reply.status);
        }
        Ok(LogonRow { session: reply.word0, bundle_len: reply.word1 })
    }

    fn whoami(&mut self) -> Result<(u64, u64), u64> {
        let reply = self.call(authabi::AUTH_OP_WHOAMI, 0, 0, Self::voids())?;
        if reply.status != authabi::AUTH_OK {
            return Err(reply.status);
        }
        Ok((reply.word0, reply.word1))
    }

    fn rights(&mut self) -> Result<u64, u64> {
        let reply = self.call(authabi::AUTH_OP_RIGHTS, 0, 0, Self::voids())?;
        if reply.status != authabi::AUTH_OK {
            return Err(reply.status);
        }
        Ok(reply.word0)
    }

    fn logoff(&mut self) -> Result<(), u64> {
        // The standing session's word rides the plane's own book —
        // the brand's session, the server scopes by the delivery.
        let reply = self.call(authabi::AUTH_OP_LOGOFF, 0, 0, Self::voids())?;
        if reply.status != authabi::AUTH_OK {
            return Err(reply.status);
        }
        Ok(())
    }
}
