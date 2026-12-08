//! pam_auth — the one module the compiled-in policy runs (OpenPAM's
//! **`other` row**: every service name resolves to this stack; the
//! per-service `pam.d` rows are the config round's word — no file
//! plane rides this library yet, and the single-module world is the
//! honest v1, spelled).
//!
//! The module's verbs ride SRV.Auth's own words (the [`AuthPlane`]
//! seam — the client module never mints a capability, never sees a
//! path; the caller's conveyed `asrv` door is the whole authority):
//!
//! | the module's verb | the AUTH plane's word |
//! |---|---|
//! | `pam_sm_authenticate` | `LOGON` — the user + the authtok (the conversation's `PAM_PROMPT_ECHO_OFF` answer, or the preset `PAM_AUTHTOK` item) in the conveyed frame |
//! | `pam_sm_acct_mgmt` | `WHOAMI` — the bound session's projection |
//! | `pam_sm_setcred` | `RIGHTS` — the principal's rights mask |
//! | `pam_sm_open_session` | the LOGON's own binding (the session IS the LOGON — the honest divergence, below) |
//! | `pam_sm_close_session` | `LOGOFF` — the bundle's minted caps die with the session |
//!
//! **The open-session divergence, spelled**: OpenPAM's
//! `pam_open_session` may re-authenticate through the stack; the
//! AUTH plane's `LOGON` already IS the session's birth (the verb
//! that verified is the verb that bound) — so the module's
//! `open_session` is the standing session's echo (`PAM_SUCCESS`
//! when a session lives, `PAM_SESSION_ERR` when none does — the
//! authenticate must come first, the honest word).
//!
//! **The conversation's storage, spelled**: the response's `resp`
//! points at the CALLBACK's own NUL-terminated storage, borrowed for
//! the call's duration — OpenPAM's malloc'd response is the heap
//! world's shape; the module copies into its bounded buffer and
//! never frees (the no_std contract, the one deliberate divergence
//! the battery pins).

use crate::client::{auth_status_to_pam, AuthPlane, LogonRow};
use crate::codes::*;

// ---------------------------------------------------------------------------
// The C-shaped conversation contract (the app's side of the module)
// ---------------------------------------------------------------------------

/// One conversation message — `struct pam_message` (XSSO 5.1): the
/// style word and the NUL-terminated text.
#[repr(C)]
pub struct PamMessage {
    pub msg_style: i32,
    pub msg: *const u8,
}

/// One conversation response — `struct pam_response`: the
/// NUL-terminated answer (the CALLBACK's own storage, borrowed for
/// the call's duration — the module copies, never frees) and the
/// per-message return word.
#[repr(C)]
pub struct PamResponse {
    pub resp: *mut u8,
    pub resp_retcode: i32,
}

/// The conversation function's C shape (XSSO 5.1): one message per
/// call in this world (the module asks one at a time; `num_msg` is 1,
/// pinned by the caller's discipline).
pub type PamConvFn =
    extern "C" fn(num_msg: i32, msg: *const PamMessage, resp: *mut PamResponse, appdata_ptr: usize) -> i32;

/// The conversation record — `struct pam_conv`: the function and the
/// application's own `appdata_ptr` word (passed through whole, never
/// read by the module).
#[derive(Clone, Copy)]
pub struct PamConv {
    pub conv: Option<PamConvFn>,
    pub appdata_ptr: usize,
}

impl PamConv {
    /// The null conversation (OpenPAM's own nullconv — every prompt
    /// refuses `PAM_CONV_ERR`, the honest row for batch callers that
    /// preset their `PAM_AUTHTOK`).
    pub const fn null() -> Self {
        Self { conv: None, appdata_ptr: 0 }
    }
}

/// Asks one question, one style, one text — the module's whole use
/// of the conversation. The answer lands in `out` (the caller's
/// bounded buffer), NUL-trimmed; the retcode word rides the refusal.
pub fn ask(conv: &PamConv, style: i32, text: &[u8], out: &mut [u8]) -> Result<usize, i32> {
    // The prompt must fit its own budget, NUL included.
    if text.len() >= 128 {
        return Err(PAM_BUF_ERR);
    }
    let mut buf = [0u8; 128];
    buf[..text.len()].copy_from_slice(text);
    let Some(function) = conv.conv else {
        return Err(PAM_CONV_ERR); // the null conversation's row
    };
    let msg = PamMessage { msg_style: style, msg: buf.as_ptr() };
    let mut resp = PamResponse { resp: core::ptr::null_mut(), resp_retcode: 0 };
    // SAFETY: the contract's own word — the callback fills the
    // response record; the `resp` pointer it leaves names the
    // callback's own NUL-terminated storage (the borrowed-response
    // divergence, spelled in the module's docs: the module copies
    // within this call and never dereferences the pointer again).
    let rc = unsafe { function(1, &msg, &mut resp, conv.appdata_ptr) };
    if rc != PAM_SUCCESS {
        return Err(PAM_CONV_ERR);
    }
    if resp.resp_retcode != 0 {
        return Err(PAM_CONV_ERR);
    }
    if resp.resp.is_null() {
        return Err(PAM_CONV_ERR); // no answer is the conv's own failure
    }
    // SAFETY: the callback's storage is NUL-terminated (the
    // contract's own law); the copy is bounded by `out`'s length and
    // stops at the NUL or the buffer's end, whichever first.
    let n = unsafe {
        let mut n = 0usize;
        while n < out.len() {
            let byte = *resp.resp.add(n);
            if byte == 0 {
                break;
            }
            out[n] = byte;
            n += 1;
        }
        n
    };
    Ok(n)
}

// ---------------------------------------------------------------------------
// The module's verbs (pam_auth's own row)
// ---------------------------------------------------------------------------

/// The policy row: every service name resolves to the one stack —
/// this module (OpenPAM's `other` discipline; the closed answer is
/// the whole policy).
pub fn stack_is_pam_auth(_service: &[u8]) -> bool {
    true
}

/// `pam_sm_authenticate`: the authtok (the preset item, or the
/// conversation's `PAM_PROMPT_ECHO_OFF` answer — "Password:"), then
/// the plane's LOGON. `PAM_DISALLOW_NULL_AUTHTOK` refuses an empty
/// token outright (never the gate's round — the flag's own word).
pub fn authenticate<A: AuthPlane>(
    plane: &mut A,
    conv: &PamConv,
    user: &[u8],
    preset: Option<&[u8]>,
    flags: i32,
) -> Result<LogonRow, i32> {
    // The secret's own budget: a longer preset can never match a
    // stored one — the store's word, refused before the plane.
    let mut secret = [0u8; authabi::CRED_MAX];
    let len = match preset {
        Some(bytes) => {
            if bytes.len() > authabi::CRED_MAX {
                return Err(PAM_AUTHTOK_ERR);
            }
            secret[..bytes.len()].copy_from_slice(bytes);
            bytes.len()
        }
        None => match ask(conv, PAM_PROMPT_ECHO_OFF, b"Password: ", &mut secret) {
            Ok(len) => len,
            Err(code) => return Err(code),
        },
    };
    if len == 0 && flags & PAM_DISALLOW_NULL_AUTHTOK != 0 {
        return Err(PAM_AUTH_ERR); // the null token's own refusal
    }
    match plane.logon(user, &secret[..len]) {
        Ok(row) => Ok(row),
        Err(status) => Err(auth_status_to_pam(status)),
    }
}

/// `pam_sm_acct_mgmt`: the bound session's projection (the WHOAMI
/// row — an unbound brand answers `PAM_USER_UNKNOWN`, the honest
/// word for a session nobody's principal rides).
pub fn acct_mgmt<A: AuthPlane>(plane: &mut A) -> Result<(u64, u64), i32> {
    match plane.whoami() {
        Ok((uid, gid)) => Ok((uid, gid)),
        Err(authabi::AUTH_E_NO_SESSION) | Err(authabi::AUTH_E_BAD_SESSION) => Err(PAM_USER_UNKNOWN),
        Err(authabi::AUTH_E_REFUSED) => Err(PAM_PERM_DENIED),
        Err(_) => Err(PAM_AUTHINFO_UNAVAIL),
    }
}

/// `pam_sm_setcred`: the principal's rights mask (the flags are
/// accepted-inert — the cred-cache distinctions are the cred round's
/// own word; the mask is the answer).
pub fn setcred<A: AuthPlane>(plane: &mut A) -> Result<u64, i32> {
    match plane.rights() {
        Ok(mask) => Ok(mask),
        Err(authabi::AUTH_E_NO_SESSION) | Err(authabi::AUTH_E_BAD_SESSION) => Err(PAM_CRED_UNAVAIL),
        Err(authabi::AUTH_E_REFUSED) => Err(PAM_PERM_DENIED),
        Err(_) => Err(PAM_CRED_ERR),
    }
}

/// `pam_sm_close_session`: the standing session's LOGOFF (the
/// bundle's minted caps die with it — the whole point of the verb).
pub fn close_session<A: AuthPlane>(plane: &mut A) -> Result<(), i32> {
    match plane.logoff() {
        Ok(()) => Ok(()),
        Err(_) => Err(PAM_SESSION_ERR),
    }
}
