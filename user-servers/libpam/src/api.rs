//! The OpenPAM API surface — the `pam_*` verb row over the [`Pam`]
//! handle: the items, the conversation record, the session word, and
//! each verb's own honest refusal spelled (the row OpenPAM's
//! `libpam` owns; this is the no_std twin the apps link instead).
//!
//! The handle borrows the AUTH plane (`&mut` — the verbs drive it);
//! the conversation record rides whole (the C-shaped contract, the
//! `module`'s own half). The verbs:
//!
//! ```text
//! Pam::start(service, user?, conv, plane)   → the handle (or the arg's own refusal)
//! pam_authenticate(flags)                    → LOGON through the module
//! pam_acct_mgmt(flags)                      → WHOAMI through the module
//! pam_setcred(flags)                        → RIGHTS (flags inert, spelled)
//! pam_open_session / pam_close_session      → the standing session's echo / LOGOFF
//! pam_chauthtok(flags)                      → PAM_SERVICE_ERR (the store's change round is the protected-store round's word)
//! pam_set_item / pam_get_item / pam_get_user / pam_end / pam_strerror
//! ```

use crate::client::AuthPlane;
use crate::codes::*;
use crate::module::{self, PamConv};

/// The service name's budget.
pub const SERVICE_MAX: usize = 31;
/// The user name's budget (AUTH_ABI's own inline word — the machine's
/// LOGON budget, `NAME_MAX`; the divergence is the library's own,
/// spelled in the crate docs).
pub const USER_MAX: usize = authabi::NAME_MAX;
/// The tty / rhost rows' budget.
pub const TTY_MAX: usize = 63;
/// The ruser / user-prompt rows' budget.
pub const RUSER_MAX: usize = 31;
/// The authtok's budget (the store's own `CRED_MAX`).
pub const AUTHTOK_MAX: usize = authabi::CRED_MAX;

/// The PAM handle — OpenPAM's `pam_handle_t` in this world's shape:
/// the borrowed AUTH plane, the item rows, the conversation record,
/// and the session word the verbs keep.
pub struct Pam<'a, A: AuthPlane> {
    /// The AUTH plane (the target's ClientSession world or the host
    /// battery's scripted one — the seam's own word).
    plane: &'a mut A,
    service: [u8; SERVICE_MAX],
    service_len: usize,
    user: [u8; USER_MAX],
    user_len: usize,
    user_known: bool,
    tty: [u8; TTY_MAX],
    tty_len: usize,
    rhost: [u8; TTY_MAX],
    rhost_len: usize,
    ruser: [u8; RUSER_MAX],
    ruser_len: usize,
    user_prompt: [u8; RUSER_MAX],
    user_prompt_len: usize,
    authtok: [u8; AUTHTOK_MAX],
    authtok_len: usize,
    authtok_set: bool,
    conv: PamConv,
    /// The bound session's row (the LOGON's own answer — the
    /// open/close verbs' word).
    session: Option<crate::client::LogonRow>,
    /// The last setcred answer (the rights mask — the audit word).
    pub rights: Option<u64>,
}

impl<'a, A: AuthPlane> Pam<'a, A> {
    /// `pam_start`: the service name (≤ [`SERVICE_MAX`]), the user
    /// (optional — `pam_get_user` will ask), the conversation record,
    /// and the armed AUTH plane. Refusals: a malformed service or
    /// user name answers `PAM_SYSTEM_ERR` (OpenPAM's own word for the
    /// bad-argument row); the policy itself is the compiled-in
    /// single-module stack (every service resolves — the `other`
    /// row's world, `module`'s own spelling).
    pub fn start(
        service: &[u8],
        user: Option<&[u8]>,
        conv: PamConv,
        plane: &'a mut A,
    ) -> Result<Self, i32> {
        if service.is_empty() || service.len() > SERVICE_MAX {
            return Err(PAM_SYSTEM_ERR);
        }
        let mut handle = Self {
            plane,
            service: [0; SERVICE_MAX],
            service_len: service.len(),
            user: [0; USER_MAX],
            user_len: 0,
            user_known: false,
            tty: [0; TTY_MAX],
            tty_len: 0,
            rhost: [0; TTY_MAX],
            rhost_len: 0,
            ruser: [0; RUSER_MAX],
            ruser_len: 0,
            user_prompt: [0; RUSER_MAX],
            user_prompt_len: 0,
            authtok: [0; AUTHTOK_MAX],
            authtok_len: 0,
            authtok_set: false,
            conv,
            session: None,
            rights: None,
        };
        handle.service[..service.len()].copy_from_slice(service);
        if let Some(user) = user {
            if user.len() > USER_MAX {
                return Err(PAM_SYSTEM_ERR);
            }
            handle.user[..user.len()].copy_from_slice(user);
            handle.user_len = user.len();
            handle.user_known = true;
        }
        Ok(handle)
    }

    /// `pam_authenticate`: the module's verb (the authtok — the
    /// preset item or the conversation's `PAM_PROMPT_ECHO_OFF`
    /// answer — into the plane's LOGON). A success binds the session
    /// row (the AUTH plane's own birth, the open-session divergence's
    /// own word); a refusal answers the module's mapped code.
    pub fn pam_authenticate(&mut self, flags: i32) -> i32 {
        // The user's local copy (the plane's call borrows the handle's
        // other rows; the name's bytes are the module's own argument).
        let mut user = [0u8; USER_MAX];
        let name_len = self.user_len.min(USER_MAX);
        user[..name_len].copy_from_slice(&self.user[..name_len]);
        let preset = if self.authtok_set {
            let mut tok = [0u8; AUTHTOK_MAX];
            tok[..self.authtok_len].copy_from_slice(&self.authtok[..self.authtok_len]);
            Some(tok)
        } else {
            None
        };
        let conv = self.conv;
        match module::authenticate(
            self.plane,
            &conv,
            &user[..name_len],
            preset.as_ref().map(|t| &t[..self.authtok_len]),
            flags,
        ) {
            Ok(row) => {
                self.session = Some(row);
                PAM_SUCCESS
            }
            Err(code) => code,
        }
    }

    /// `pam_acct_mgmt`: the bound session's projection (the module's
    /// WHOAMI row).
    pub fn pam_acct_mgmt(&mut self, _flags: i32) -> i32 {
        match module::acct_mgmt(self.plane) {
            Ok(_) => PAM_SUCCESS,
            Err(code) => code,
        }
    }

    /// `pam_setcred`: the principal's rights mask (the flags
    /// accepted-inert — `PAM_SILENT` and the `*_CRED` words ride the
    /// vocabulary whole; the mask is the answer, the cache is the
    /// cred round's own word).
    pub fn pam_setcred(&mut self, _flags: i32) -> i32 {
        match module::setcred(self.plane) {
            Ok(mask) => {
                self.rights = Some(mask);
                PAM_SUCCESS
            }
            Err(code) => code,
        }
    }

    /// `pam_open_session`: the standing session's echo — the AUTH
    /// plane's LOGON **is** the session's birth (the module's own
    /// spelled divergence; OpenPAM may re-authenticate here, this
    /// world demands the authenticate's binding): a live session
    /// answers `PAM_SUCCESS`, none answers `PAM_SESSION_ERR`.
    pub fn pam_open_session(&mut self, _flags: i32) -> i32 {
        match self.session {
            Some(_) => PAM_SUCCESS,
            None => PAM_SESSION_ERR,
        }
    }

    /// `pam_close_session`: the standing session's LOGOFF (the
    /// bundle's minted caps die with it — the verb's whole point).
    pub fn pam_close_session(&mut self, _flags: i32) -> i32 {
        match module::close_session(self.plane) {
            Ok(()) => {
                self.session = None;
                PAM_SUCCESS
            }
            Err(code) => code,
        }
    }

    /// `pam_chauthtok`: the honest refusal — `PAM_SERVICE_ERR`, the
    /// store's change-tok round is the protected-store round's word
    /// (never pretended; the flags ride whole, refused the same).
    pub fn pam_chauthtok(&mut self, _flags: i32) -> i32 {
        PAM_SERVICE_ERR
    }

    /// `pam_set_item`: the byte-carried rows — SERVICE, USER, TTY,
    /// RHOST, RUSER, USER_PROMPT, AUTHTOK. `None` clears the row
    /// (OpenPAM's own null semantics). A USER change clears the
    /// session word (the bound session belongs to the logged-on
    /// name; the new name must authenticate — the honest divergence,
    /// spelled). The other items answer `PAM_BAD_ITEM` (the conv is a
    /// struct riding the handle, the change round is refused — each
    /// refusal the row's own word).
    pub fn pam_set_item(&mut self, item: i32, value: Option<&[u8]>) -> i32 {
        // The USER row's own effect: the bound session dies with the
        // old name (the new name must authenticate — the honest
        // divergence, spelled in the row's doc).
        let clear_session = item == PAM_USER;
        // The row's budget (the item's own bound).
        let budget = match item {
            PAM_SERVICE => SERVICE_MAX,
            PAM_USER => USER_MAX,
            PAM_TTY | PAM_RHOST => TTY_MAX,
            PAM_RUSER | PAM_USER_PROMPT => RUSER_MAX,
            PAM_AUTHTOK => AUTHTOK_MAX,
            _ => return PAM_BAD_ITEM,
        };
        match value {
            None => {
                // OpenPAM's null semantics: the row clears.
                match item {
                    PAM_SERVICE => self.service_len = 0,
                    PAM_USER => {
                        self.user_len = 0;
                        self.user_known = false;
                    }
                    PAM_TTY => self.tty_len = 0,
                    PAM_RHOST => self.rhost_len = 0,
                    PAM_RUSER => self.ruser_len = 0,
                    PAM_USER_PROMPT => self.user_prompt_len = 0,
                    PAM_AUTHTOK => {
                        self.authtok_len = 0;
                        self.authtok_set = false;
                    }
                    _ => unreachable!(),
                }
                if clear_session {
                    self.session = None;
                }
                PAM_SUCCESS
            }
            Some(bytes) => {
                if bytes.len() > budget {
                    return PAM_BUF_ERR;
                }
                match item {
                    PAM_SERVICE => {
                        self.service[..bytes.len()].copy_from_slice(bytes);
                        self.service_len = bytes.len();
                    }
                    PAM_USER => {
                        self.user[..bytes.len()].copy_from_slice(bytes);
                        self.user_len = bytes.len();
                        self.user_known = true;
                    }
                    PAM_TTY => {
                        self.tty[..bytes.len()].copy_from_slice(bytes);
                        self.tty_len = bytes.len();
                    }
                    PAM_RHOST => {
                        self.rhost[..bytes.len()].copy_from_slice(bytes);
                        self.rhost_len = bytes.len();
                    }
                    PAM_RUSER => {
                        self.ruser[..bytes.len()].copy_from_slice(bytes);
                        self.ruser_len = bytes.len();
                    }
                    PAM_USER_PROMPT => {
                        self.user_prompt[..bytes.len()].copy_from_slice(bytes);
                        self.user_prompt_len = bytes.len();
                    }
                    PAM_AUTHTOK => {
                        self.authtok[..bytes.len()].copy_from_slice(bytes);
                        self.authtok_len = bytes.len();
                        self.authtok_set = true;
                    }
                    _ => unreachable!(),
                }
                if clear_session {
                    self.session = None;
                }
                PAM_SUCCESS
            }
        }
    }

    /// `pam_get_item`: the byte-carried rows into the caller's buffer
    /// (the row's live length back). `PAM_CONV` answers `PAM_BAD_ITEM`
    /// (the conv is the handle's own struct, not bytes the row
    /// carries — the divergence, spelled); the tokens' rows answer
    /// their own emptiness with a zero length, never a refusal.
    pub fn pam_get_item(&self, item: i32, out: &mut [u8]) -> Result<usize, i32> {
        let (src, len): (&[u8], usize) = match item {
            PAM_SERVICE => (&self.service[..], self.service_len),
            PAM_USER => (&self.user[..], self.user_len),
            PAM_TTY => (&self.tty[..], self.tty_len),
            PAM_RHOST => (&self.rhost[..], self.rhost_len),
            PAM_RUSER => (&self.ruser[..], self.ruser_len),
            PAM_USER_PROMPT => (&self.user_prompt[..], self.user_prompt_len),
            PAM_AUTHTOK => (&self.authtok[..], self.authtok_len),
            _ => return Err(PAM_BAD_ITEM),
        };
        if len > out.len() {
            return Err(PAM_BUF_ERR);
        }
        out[..len].copy_from_slice(&src[..len]);
        Ok(len)
    }

    /// `pam_get_user`: the known row copied out; the unknown row
    /// asked through the conversation (`PAM_PROMPT_ECHO_ON`, the
    /// prompt argument or the USER_PROMPT row or the "login: "
    /// default — OpenPAM's own cascade) and set.
    pub fn pam_get_user(&mut self, prompt: Option<&[u8]>, out: &mut [u8]) -> Result<usize, i32> {
        if self.user_known {
            if self.user_len > out.len() {
                return Err(PAM_BUF_ERR);
            }
            out[..self.user_len].copy_from_slice(&self.user[..self.user_len]);
            return Ok(self.user_len);
        }
        let mut text = [0u8; RUSER_MAX];
        let text_len = if let Some(p) = prompt {
            if p.is_empty() || p.len() > text.len() {
                return Err(PAM_BUF_ERR);
            }
            text[..p.len()].copy_from_slice(p);
            p.len()
        } else if self.user_prompt_len > 0 {
            text[..self.user_prompt_len].copy_from_slice(&self.user_prompt[..self.user_prompt_len]);
            self.user_prompt_len
        } else {
            text[..7].copy_from_slice(b"login: ");
            7
        };
        let mut answer = [0u8; USER_MAX];
        let conv = self.conv;
        let n = module::ask(&conv, PAM_PROMPT_ECHO_ON, &text[..text_len], &mut answer)?;
        if n > out.len() {
            return Err(PAM_BUF_ERR);
        }
        out[..n].copy_from_slice(&answer[..n]);
        self.user[..n].copy_from_slice(&answer[..n]);
        self.user_len = n;
        self.user_known = true;
        Ok(n)
    }

    /// `pam_end`: the hygiene verb — the standing session's LOGOFF
    /// (best-effort; the server's refusal never fails the end), the
    /// handle's rows die with the scope. The status argument is
    /// accepted-inert (OpenPAM passes it to the modules' cleanups;
    /// the module's rows hold nothing to clean).
    pub fn pam_end(&mut self, _status: i32) -> i32 {
        if self.session.is_some() {
            let _ = module::close_session(self.plane);
            self.session = None;
        }
        PAM_SUCCESS
    }

    /// The bound session's row (the audit surface — the battery's own
    /// word; never a PAM row).
    pub fn session(&self) -> Option<crate::client::LogonRow> {
        self.session
    }
}

/// `pam_strerror`: the return code's own one-liner (OpenPAM's own
/// strings, kept close; the unknown code answers the generic row —
/// never a panic).
pub fn pam_strerror(errnum: i32) -> &'static str {
    match errnum {
        PAM_SUCCESS => "success",
        PAM_OPEN_ERR => "failed to load module",
        PAM_SYMBOL_ERR => "symbol not found",
        PAM_SERVICE_ERR => "error in service module",
        PAM_SYSTEM_ERR => "system error",
        PAM_BUF_ERR => "memory buffer error",
        PAM_CONV_ERR => "conversation error",
        PAM_PERM_DENIED => "permission denied",
        PAM_MAXTRIES => "maximum number of tries exceeded",
        PAM_AUTH_ERR => "authentication error",
        PAM_NEW_AUTHTOK_REQD => "new authentication token required",
        PAM_CRED_INSUFFICIENT => "insufficient credentials",
        PAM_AUTHINFO_UNAVAIL => "authentication information cannot be retrieved",
        PAM_USER_UNKNOWN => "user unknown",
        PAM_CRED_UNAVAIL => "credentials unavailable",
        PAM_CRED_EXPIRED => "credentials expired",
        PAM_CRED_ERR => "credentials failure",
        PAM_ACCT_EXPIRED => "account expired",
        PAM_AUTHTOK_EXPIRED => "authentication token expired",
        PAM_SESSION_ERR => "session failure",
        PAM_AUTHTOK_ERR => "authentication token manipulation error",
        PAM_AUTHTOK_RECOVERY_ERR => "authentication token recovery error",
        PAM_AUTHTOK_LOCK_BUSY => "authentication token lock busy",
        PAM_AUTHTOK_DISABLE_AGING => "authentication token aging disabled",
        PAM_NO_MODULE_DATA => "no module data",
        PAM_IGNORE => "ignore this module",
        PAM_ABORT => "general failure",
        PAM_TRY_AGAIN => "try again",
        PAM_MODULE_UNKNOWN => "module unknown",
        PAM_DOMAIN_UNKNOWN => "domain unknown",
        PAM_BAD_HANDLE => "bad handle",
        PAM_BAD_ITEM => "bad item",
        PAM_BAD_FEATURE => "bad feature",
        PAM_BAD_CONSTANT => "bad constant",
        _ => "unknown PAM error",
    }
}
