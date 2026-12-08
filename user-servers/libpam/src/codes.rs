//! The OpenPAM/XSSO constants, **verbatim** (FreeBSD's
//! `contrib/openpam/include/security/pam_constants.h` — the numbering
//! OpenPAM itself speaks; a Linux-PAM consumer would hear a different
//! row and this library is the OpenPAM one, the round's own brief).
//!
//! Every block below carries its XSSO section number — the spec's
//! own organization, kept so the drift is impossible to miss.

// XSSO 5.2 — the return codes. Never renumber; never extend past
// PAM_BAD_CONSTANT without a protocol round's word.
/// Successful completion.
pub const PAM_SUCCESS: i32 = 0;
/// Open failed.
pub const PAM_OPEN_ERR: i32 = 1;
/// Symbol not found.
pub const PAM_SYMBOL_ERR: i32 = 2;
/// Service error.
pub const PAM_SERVICE_ERR: i32 = 3;
/// System error.
pub const PAM_SYSTEM_ERR: i32 = 4;
/// Memory buffer error.
pub const PAM_BUF_ERR: i32 = 5;
/// Conversation error.
pub const PAM_CONV_ERR: i32 = 6;
/// Permission denied.
pub const PAM_PERM_DENIED: i32 = 7;
/// Maximum number of tries exceeded.
pub const PAM_MAXTRIES: i32 = 8;
/// Authentication failure.
pub const PAM_AUTH_ERR: i32 = 9;
/// New authentication token needed.
pub const PAM_NEW_AUTHTOK_REQD: i32 = 10;
/// Insufficient credentials.
pub const PAM_CRED_INSUFFICIENT: i32 = 11;
/// Authentication information unavailable.
pub const PAM_AUTHINFO_UNAVAIL: i32 = 12;
/// User unknown.
pub const PAM_USER_UNKNOWN: i32 = 13;
/// Credentials unavailable.
pub const PAM_CRED_UNAVAIL: i32 = 14;
/// Credentials expired.
pub const PAM_CRED_EXPIRED: i32 = 15;
/// Credentials failure.
pub const PAM_CRED_ERR: i32 = 16;
/// Account expired.
pub const PAM_ACCT_EXPIRED: i32 = 17;
/// Authentication token expired.
pub const PAM_AUTHTOK_EXPIRED: i32 = 18;
/// Session failure.
pub const PAM_SESSION_ERR: i32 = 19;
/// Authentication token manipulation error.
pub const PAM_AUTHTOK_ERR: i32 = 20;
/// Authentication token recovery error.
pub const PAM_AUTHTOK_RECOVERY_ERR: i32 = 21;
/// Authentication token lock busy.
pub const PAM_AUTHTOK_LOCK_BUSY: i32 = 22;
/// Authentication token aging disabled.
pub const PAM_AUTHTOK_DISABLE_AGING: i32 = 23;
/// No module data.
pub const PAM_NO_MODULE_DATA: i32 = 24;
/// Ignore this module.
pub const PAM_IGNORE: i32 = 25;
/// General PAM failure.
pub const PAM_ABORT: i32 = 26;
/// Try again.
pub const PAM_TRY_AGAIN: i32 = 27;
/// Module unknown.
pub const PAM_MODULE_UNKNOWN: i32 = 28;
/// Domain unknown.
pub const PAM_DOMAIN_UNKNOWN: i32 = 29;
/// Bad handle (OpenPAM extension).
pub const PAM_BAD_HANDLE: i32 = 30;
/// Bad item (OpenPAM extension).
pub const PAM_BAD_ITEM: i32 = 31;
/// Bad feature (OpenPAM extension).
pub const PAM_BAD_FEATURE: i32 = 32;
/// Bad constant (OpenPAM extension).
pub const PAM_BAD_CONSTANT: i32 = 33;

// XSSO 5.3 — the conversation message styles and budgets.
/// Prompt for a secret, the echo off (the password's own style).
pub const PAM_PROMPT_ECHO_OFF: i32 = 1;
/// Prompt for data, the echo on (the user name's own style).
pub const PAM_PROMPT_ECHO_ON: i32 = 2;
/// An error message to the applicant.
pub const PAM_ERROR_MSG: i32 = 3;
/// An informational message to the applicant.
pub const PAM_TEXT_INFO: i32 = 4;
/// The conversation's message budget (OpenPAM's own bound).
pub const PAM_MAX_NUM_MSG: usize = 32;
/// One message's text budget.
pub const PAM_MAX_MSG_SIZE: usize = 512;
/// One response's text budget.
pub const PAM_MAX_RESP_SIZE: usize = 512;

// XSSO 5.4 — the flags. PAM_SILENT is the INT_MIN word (OpenPAM's
// own spelling: "some compilers promote 0x8000000 to long").
/// Stay quiet (accepted-inert here: the log plane is the kernel's
/// ring — nothing to silence; the word rides the vocabulary whole).
pub const PAM_SILENT: i32 = -0x7fff_ffff - 1;
/// Disallow a null authentication token (honored: an empty authtok
/// refuses the authenticate verb outright, never the gate's round).
pub const PAM_DISALLOW_NULL_AUTHTOK: i32 = 0x1;
/// Establish the credentials (`pam_setcred`'s word — inert here: the
/// rights word is the answer, the cache is the cred round's own).
pub const PAM_ESTABLISH_CRED: i32 = 0x1;
/// Delete the credentials (setcred's word, inert likewise).
pub const PAM_DELETE_CRED: i32 = 0x2;
/// Reinitialize the credentials (inert).
pub const PAM_REINITIALIZE_CRED: i32 = 0x4;
/// Refresh the credentials (inert).
pub const PAM_REFRESH_CRED: i32 = 0x8;
/// The password-change round's preliminary check (chauthtok's word —
/// the verb refuses PAM_SERVICE_ERR, honestly).
pub const PAM_PRELIM_CHECK: i32 = 0x1;
/// The password-change round's update word (the same refusal).
pub const PAM_UPDATE_AUTHTOK: i32 = 0x2;
/// Change only an expired token (the same refusal).
pub const PAM_CHANGE_EXPIRED_AUTHTOK: i32 = 0x4;

// XSSO 5.5 — the item types.
/// The service name (the policy row's key).
pub const PAM_SERVICE: i32 = 1;
/// The user name (the principal the verbs act on).
pub const PAM_USER: i32 = 2;
/// The controlling terminal.
pub const PAM_TTY: i32 = 3;
/// The remote host.
pub const PAM_RHOST: i32 = 4;
/// The conversation function.
pub const PAM_CONV: i32 = 5;
/// The authentication token (the secret — module-visible in the
/// stack's world; presettable through the item row here, the
/// one-module world's own trade, spelled in the library's docs).
pub const PAM_AUTHTOK: i32 = 6;
/// The old authentication token (chauthtok's word — refused with the
/// verb it rides).
pub const PAM_OLDAUTHTOK: i32 = 7;
/// The applicant's name.
pub const PAM_RUSER: i32 = 8;
/// The user-name prompt (the get_user row's own word).
pub const PAM_USER_PROMPT: i32 = 9;
/// The authentication repository (the protected-store round's word).
pub const PAM_REPOSITORY: i32 = 10;
/// The authtok prompt (OpenPAM extension).
pub const PAM_AUTHTOK_PROMPT: i32 = 11;
/// The old-authtok prompt (OpenPAM extension).
pub const PAM_OLDAUTHTOK_PROMPT: i32 = 12;
/// The machine's hostname (OpenPAM extension).
pub const PAM_HOST: i32 = 13;

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// The constants are OpenPAM's own row, pinned number for number
    /// (XSSO 5.2).
    #[test]
    fn the_return_codes_are_openpams_own_row() {
        assert_eq!(PAM_SUCCESS, 0);
        assert_eq!(PAM_OPEN_ERR, 1);
        assert_eq!(PAM_SYMBOL_ERR, 2);
        assert_eq!(PAM_SERVICE_ERR, 3);
        assert_eq!(PAM_SYSTEM_ERR, 4);
        assert_eq!(PAM_BUF_ERR, 5);
        assert_eq!(PAM_CONV_ERR, 6);
        assert_eq!(PAM_PERM_DENIED, 7);
        assert_eq!(PAM_MAXTRIES, 8);
        assert_eq!(PAM_AUTH_ERR, 9);
        assert_eq!(PAM_NEW_AUTHTOK_REQD, 10);
        assert_eq!(PAM_CRED_INSUFFICIENT, 11);
        assert_eq!(PAM_AUTHINFO_UNAVAIL, 12);
        assert_eq!(PAM_USER_UNKNOWN, 13);
        assert_eq!(PAM_CRED_UNAVAIL, 14);
        assert_eq!(PAM_CRED_EXPIRED, 15);
        assert_eq!(PAM_CRED_ERR, 16);
        assert_eq!(PAM_ACCT_EXPIRED, 17);
        assert_eq!(PAM_AUTHTOK_EXPIRED, 18);
        assert_eq!(PAM_SESSION_ERR, 19);
        assert_eq!(PAM_AUTHTOK_ERR, 20);
        assert_eq!(PAM_AUTHTOK_RECOVERY_ERR, 21);
        assert_eq!(PAM_AUTHTOK_LOCK_BUSY, 22);
        assert_eq!(PAM_AUTHTOK_DISABLE_AGING, 23);
        assert_eq!(PAM_NO_MODULE_DATA, 24);
        assert_eq!(PAM_IGNORE, 25);
        assert_eq!(PAM_ABORT, 26);
        assert_eq!(PAM_TRY_AGAIN, 27);
        assert_eq!(PAM_MODULE_UNKNOWN, 28);
        assert_eq!(PAM_DOMAIN_UNKNOWN, 29);
        assert_eq!(PAM_BAD_HANDLE, 30);
        assert_eq!(PAM_BAD_ITEM, 31);
        assert_eq!(PAM_BAD_FEATURE, 32);
        assert_eq!(PAM_BAD_CONSTANT, 33);
    }

    /// XSSO 5.3 / 5.4 / 5.5 — the styles, the flags, the items.
    #[test]
    fn the_styles_flags_and_items_are_openpams_own_row() {
        assert_eq!(PAM_PROMPT_ECHO_OFF, 1);
        assert_eq!(PAM_PROMPT_ECHO_ON, 2);
        assert_eq!(PAM_ERROR_MSG, 3);
        assert_eq!(PAM_TEXT_INFO, 4);
        assert_eq!(PAM_MAX_NUM_MSG, 32);
        assert_eq!(PAM_MAX_MSG_SIZE, 512);
        assert_eq!(PAM_MAX_RESP_SIZE, 512);
        assert_eq!(PAM_SILENT, i32::MIN, "OpenPAM's own spelling of the word");
        assert_eq!(PAM_DISALLOW_NULL_AUTHTOK, 0x1);
        assert_eq!(PAM_ESTABLISH_CRED, 0x1);
        assert_eq!(PAM_DELETE_CRED, 0x2);
        assert_eq!(PAM_REINITIALIZE_CRED, 0x4);
        assert_eq!(PAM_REFRESH_CRED, 0x8);
        assert_eq!(PAM_PRELIM_CHECK, 0x1);
        assert_eq!(PAM_UPDATE_AUTHTOK, 0x2);
        assert_eq!(PAM_CHANGE_EXPIRED_AUTHTOK, 0x4);
        assert_eq!(PAM_SERVICE, 1);
        assert_eq!(PAM_USER, 2);
        assert_eq!(PAM_TTY, 3);
        assert_eq!(PAM_RHOST, 4);
        assert_eq!(PAM_CONV, 5);
        assert_eq!(PAM_AUTHTOK, 6);
        assert_eq!(PAM_OLDAUTHTOK, 7);
        assert_eq!(PAM_RUSER, 8);
        assert_eq!(PAM_USER_PROMPT, 9);
        assert_eq!(PAM_REPOSITORY, 10);
        assert_eq!(PAM_AUTHTOK_PROMPT, 11);
        assert_eq!(PAM_OLDAUTHTOK_PROMPT, 12);
        assert_eq!(PAM_HOST, 13);
    }
}
