//! The pam_auth battery — the OpenPAM-shaped row over the scripted
//! AUTH plane: the full login walk, every verb's refusal word, the
//! items' round trip, the conversation contract, the null
//! conversation, and the constants' own pins (the codes module's
//! tests carry those).
//!
//! The scripted conversations answer from `'static` storage (the
//! borrowed-response contract's own law — the callback's storage is
//! borrowed for the call's duration; the module copies, never frees),
//! one callback per answer so the parallel test threads never share a
//! mutable word.

use libpam::api::{pam_strerror, Pam};
use libpam::client::{FakeAuth, LogonRow};
use libpam::codes::*;
use libpam::module::{PamConv, PamMessage, PamResponse};

/// The scripted conversation: "swordfish" (the right secret).
extern "C" fn conv_swordfish(
    num_msg: i32,
    _msg: *const PamMessage,
    resp: *mut PamResponse,
    _appdata: usize,
) -> i32 {
    assert_eq!(num_msg, 1, "the module asks one message at a time");
    static TEXT: &[u8] = b"swordfish";
    // SAFETY: the contract's own word — the response record is the
    // caller's stack, the storage the callback's own 'static span.
    unsafe {
        (*resp).resp = TEXT.as_ptr() as *mut u8;
        (*resp).resp_retcode = 0;
    }
    PAM_SUCCESS
}

/// The scripted conversation: "wrong" (the bad secret).
extern "C" fn conv_wrong(
    _num_msg: i32,
    _msg: *const PamMessage,
    resp: *mut PamResponse,
    _appdata: usize,
) -> i32 {
    static TEXT: &[u8] = b"wrong";
    // SAFETY: the same contract.
    unsafe {
        (*resp).resp = TEXT.as_ptr() as *mut u8;
        (*resp).resp_retcode = 0;
    }
    PAM_SUCCESS
}

/// The failing conversation: the retcode word refuses.
extern "C" fn conv_refuses(
    _num_msg: i32,
    _msg: *const PamMessage,
    _resp: *mut PamResponse,
    _appdata: usize,
) -> i32 {
    PAM_CONV_ERR
}

/// The user-name conversation: "user" (the get_user row's answer).
extern "C" fn conv_user(
    _num_msg: i32,
    msg: *const PamMessage,
    resp: *mut PamResponse,
    _appdata: usize,
) -> i32 {
    // The ECHO_ON style is the user row's own.
    // SAFETY: the message record is the caller's stack.
    unsafe {
        assert_eq!((*msg).msg_style, PAM_PROMPT_ECHO_ON);
        static TEXT: &[u8] = b"user";
        (*resp).resp = TEXT.as_ptr() as *mut u8;
        (*resp).resp_retcode = 0;
    }
    PAM_SUCCESS
}

fn conv_of(fn_ptr: libpam::module::PamConvFn) -> PamConv {
    PamConv { conv: Some(fn_ptr), appdata_ptr: 0 }
}

/// One principal's world: "user" / "swordfish", uid 1000, the whole
/// rights dictionary (the BETA owner's own row).
fn world() -> FakeAuth {
    FakeAuth::one(b"user", b"swordfish", 1000, 1000, 0xFFFF_FFFF)
}

#[test]
fn the_full_login_row_walks_every_verb() {
    let mut plane = world();
    let mut pam = Pam::start(b"login", Some(b"user"), conv_of(conv_swordfish), &mut plane)
        .expect("the start arms");
    // The authenticate: the conversation supplied the secret; the
    // plane saw one LOGON and bound the session.
    assert_eq!(pam.pam_authenticate(0), PAM_SUCCESS);
    assert_eq!(plane.logons, 1, "one LOGON — the module's only ask");
    let LogonRow { session, bundle_len } = pam.session().expect("the session bound");
    assert!(session != 0);
    assert_eq!(bundle_len, 2);
    // The account row: the bound session's projection.
    assert_eq!(pam.pam_acct_mgmt(0), PAM_SUCCESS);
    // The cred row: the rights mask (the audit word).
    assert_eq!(pam.pam_setcred(PAM_SILENT | PAM_ESTABLISH_CRED), PAM_SUCCESS);
    assert_eq!(pam.rights, Some(0xFFFF_FFFF));
    // The open-session echo: the LOGON IS the birth (the module's own
    // spelled divergence); close retires through LOGOFF.
    assert_eq!(pam.pam_open_session(0), PAM_SUCCESS);
    assert_eq!(pam.pam_close_session(0), PAM_SUCCESS);
    assert_eq!(plane.logoffs, 1);
    // The end: nothing left to retire — still PAM_SUCCESS.
    assert_eq!(pam.pam_end(PAM_SUCCESS), PAM_SUCCESS);
}

#[test]
fn a_wrong_secret_is_auth_err_and_a_dead_plane_is_authinfo_unavail() {
    let mut plane = world();
    // The wrong secret: the store's BAD_CREDENTIAL → PAM_AUTH_ERR.
    {
        let mut pam =
            Pam::start(b"login", Some(b"user"), conv_of(conv_wrong), &mut plane).unwrap();
        assert_eq!(pam.pam_authenticate(0), PAM_AUTH_ERR);
        assert_eq!(pam.session(), None, "nothing bound on a refusal");
    }
    // The dead plane: the transport's own word → AUTHINFO_UNAVAIL.
    plane.dead = true;
    {
        let mut pam2 =
            Pam::start(b"login", Some(b"user"), conv_of(conv_swordfish), &mut plane).unwrap();
        assert_eq!(pam2.pam_authenticate(0), PAM_AUTHINFO_UNAVAIL);
    }
    // A preset authtok rides instead of the conversation: the same
    // verdict, the plane never asked.
    plane.dead = false;
    let mut pam3 = Pam::start(b"login", Some(b"user"), PamConv::null(), &mut plane).unwrap();
    assert_eq!(pam3.pam_set_item(PAM_AUTHTOK, Some(b"swordfish")), PAM_SUCCESS);
    assert_eq!(pam3.pam_authenticate(0), PAM_SUCCESS);
}

#[test]
fn the_null_token_is_disallowed_before_the_plane() {
    let mut plane = world();
    // A null authtok with the DISALLOW flag: the module refuses
    // outright — the plane is never asked (the flag's own word).
    {
        let mut pam = Pam::start(b"login", Some(b"user"), PamConv::null(), &mut plane).unwrap();
        assert_eq!(pam.pam_set_item(PAM_AUTHTOK, Some(b"")), PAM_SUCCESS);
        assert_eq!(pam.pam_authenticate(PAM_DISALLOW_NULL_AUTHTOK), PAM_AUTH_ERR);
    }
    // The failing conversation: the conv's own word.
    {
        let mut pam2 =
            Pam::start(b"login", Some(b"user"), conv_of(conv_refuses), &mut plane).unwrap();
        assert_eq!(pam2.pam_authenticate(0), PAM_CONV_ERR);
    }
    // The null conversation (no function): the honest row.
    {
        let mut pam3 = Pam::start(b"login", Some(b"user"), PamConv::null(), &mut plane).unwrap();
        assert_eq!(pam3.pam_authenticate(0), PAM_CONV_ERR);
    }
    // An overlong authtok: the store's own budget refuses.
    let long = [b'x'; 65];
    let mut pam4 = Pam::start(b"login", Some(b"user"), PamConv::null(), &mut plane).unwrap();
    assert_eq!(pam4.pam_set_item(PAM_AUTHTOK, Some(&long)), PAM_BUF_ERR);
    // The flag refused before the LOGON — the counter's own word.
    assert_eq!(plane.logons, 0);
}

#[test]
fn an_unknown_user_is_user_unknown_and_unbound_rows_refuse_their_own_words() {
    // The store's REFUSED word carries the unknown principal (the
    // authcore folding, spelled in the client module): the module
    // answers PAM_USER_UNKNOWN.
    let mut plane = world();
    let mut pam = Pam::start(b"login", Some(b"nobody"), conv_of(conv_swordfish), &mut plane).unwrap();
    assert_eq!(pam.pam_authenticate(0), PAM_USER_UNKNOWN);
    // The account/cred rows with NO session bound: their own words
    // (USER_UNKNOWN / CRED_UNAVAIL — the honest rows).
    let mut plane2 = world();
    let mut pam2 = Pam::start(b"login", Some(b"user"), conv_of(conv_swordfish), &mut plane2).unwrap();
    assert_eq!(pam2.pam_acct_mgmt(0), PAM_USER_UNKNOWN);
    assert_eq!(pam2.pam_setcred(0), PAM_CRED_UNAVAIL);
    // The open-session echo without a binding: SESSION_ERR.
    assert_eq!(pam2.pam_open_session(0), PAM_SESSION_ERR);
    // The change-token verb: the honest SERVICE_ERR.
    assert_eq!(pam2.pam_chauthtok(PAM_UPDATE_AUTHTOK), PAM_SERVICE_ERR);
}

#[test]
fn the_items_round_trip_and_the_conv_row_refuses() {
    let mut plane = world();
    let mut pam = Pam::start(b"login", Some(b"user"), PamConv::null(), &mut plane).unwrap();
    // The rows set and read back.
    assert_eq!(pam.pam_set_item(PAM_TTY, Some(b"tty1")), PAM_SUCCESS);
    assert_eq!(pam.pam_set_item(PAM_RHOST, Some(b"10.0.0.9")), PAM_SUCCESS);
    assert_eq!(pam.pam_set_item(PAM_RUSER, Some(b"guest")), PAM_SUCCESS);
    let mut buf = [0u8; 64];
    assert_eq!(pam.pam_get_item(PAM_TTY, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"tty1");
    assert_eq!(pam.pam_get_item(PAM_RHOST, &mut buf).unwrap(), 7);
    assert_eq!(&buf[..7], b"10.0.0.9");
    assert_eq!(pam.pam_get_item(PAM_USER, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"user");
    // The service row.
    assert_eq!(pam.pam_get_item(PAM_SERVICE, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"login");
    // The clear semantics.
    assert_eq!(pam.pam_set_item(PAM_TTY, None), PAM_SUCCESS);
    assert_eq!(pam.pam_get_item(PAM_TTY, &mut buf).unwrap(), 0);
    // The refused rows: the conv is the handle's own struct, the
    // change round is refused with its verb, the repository is the
    // protected-store round's word.
    assert_eq!(pam.pam_set_item(PAM_CONV, None), PAM_BAD_ITEM);
    assert_eq!(pam.pam_get_item(PAM_CONV, &mut buf), Err(PAM_BAD_ITEM));
    assert_eq!(pam.pam_set_item(PAM_OLDAUTHTOK, Some(b"x")), PAM_BAD_ITEM);
    assert_eq!(pam.pam_set_item(PAM_REPOSITORY, None), PAM_BAD_ITEM);
    // A USER change clears the standing session (the logged-on name's
    // own word — the divergence, pinned here).
    assert_eq!(pam.pam_set_item(PAM_AUTHTOK, Some(b"swordfish")), PAM_SUCCESS);
    assert_eq!(pam.pam_authenticate(0), PAM_SUCCESS);
    assert!(pam.session().is_some());
    assert_eq!(pam.pam_set_item(PAM_USER, Some(b"other")), PAM_SUCCESS);
    assert!(pam.session().is_none(), "the binding died with the old name");
}

#[test]
fn get_user_asks_through_the_conversation_when_the_row_is_unknown() {
    let mut plane = world();
    // No user at start: the get_user row asks (the ECHO_ON style, the
    // default "login: " prompt), sets the row, and the next call
    // copies without asking.
    let mut pam = Pam::start(b"login", None, conv_of(conv_user), &mut plane).unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(pam.pam_get_user(None, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"user");
    // The known row: no conversation needed.
    assert_eq!(pam.pam_get_user(None, &mut buf).unwrap(), 4);
    // A custom prompt row.
    assert_eq!(pam.pam_set_item(PAM_USER_PROMPT, Some(b"Who: ")), PAM_SUCCESS);
    let mut pam2 = Pam::start(b"login", None, conv_of(conv_user), &mut plane).unwrap();
    assert_eq!(pam2.pam_get_user(Some(b"Name: "), &mut buf).unwrap(), 4);
}

#[test]
fn the_strerror_row_names_the_codes() {
    assert_eq!(pam_strerror(PAM_SUCCESS), "success");
    assert_eq!(pam_strerror(PAM_AUTH_ERR), "authentication error");
    assert_eq!(pam_strerror(PAM_USER_UNKNOWN), "user unknown");
    assert_eq!(pam_strerror(PAM_SESSION_ERR), "session failure");
    assert_eq!(pam_strerror(PAM_BAD_ITEM), "bad item");
    assert_eq!(pam_strerror(-1), "unknown PAM error", "the unknown row, never a panic");
}

#[test]
fn malformed_start_arguments_refuse_system_err() {
    // A service too long / empty, a user past the LOGON budget: the
    // bad-argument row's own word.
    let mut plane = world();
    let long_service = [b's'; 33];
    assert_eq!(
        Pam::start(&long_service, None, PamConv::null(), &mut plane).unwrap_err(),
        PAM_SYSTEM_ERR
    );
    assert_eq!(Pam::start(b"", None, PamConv::null(), &mut plane).unwrap_err(), PAM_SYSTEM_ERR);
    let long_user = [b'u'; 16];
    assert_eq!(
        Pam::start(b"login", Some(&long_user), PamConv::null(), &mut plane).unwrap_err(),
        PAM_SYSTEM_ERR
    );
    // The service row resolves for every name (the `other` row's
    // world) — the policy's own pin.
    assert!(libpam::module::stack_is_pam_auth(b"anything"));
}
