//! The `PM_OP_AUTHORIZE` dispatcher — the authorization server's one
//! word (the loader split's round). One pure function from a decoded
//! request to the reply: the conveyed permgate frame through the
//! read-only window seam, the local gate's verdict over the record,
//! the verdict word on the wire. No kernel effects of the gate's own
//! — the seam carries the frame read, so the host tests cover the
//! whole consult surface.

use permabi::{
    PM_AUTH_REFUSED, PM_AUTH_UNSIGNED, PM_AUTH_VERIFIED, PM_E_BAD_FRAME, PM_E_BAD_HANDLE,
    PM_E_BAD_OPCODE, PM_OP_AUTHORIZE, Reply, Request,
};
use permgate::{Admit, GATE_FRAME_LEN, LocalGate, parse_frame};

/// The gate server's whole state the dispatcher runs on: the local
/// verdict machinery (the key and the `perm.signcheck` mode — the
/// composition's own facts).
pub struct Perm<'a> {
    /// The verdict's authority — the local gate (pergate's own
    /// machinery; the loader's consult is the only caller).
    pub gate: &'a LocalGate,
}

/// The frame-read seam: the conveyed cap's first page through a
/// read-only window (the target's `CAP_INFO` shape check + `MEM_MAP`
/// + copy + `MEM_UNMAP` — the srv-auth credential-read discipline;
/// the host tests script the world). `false` — the frame refused
/// (a wrong object, a refused map): the honest `PM_E_BAD_HANDLE`.
pub trait FrameSeam {
    fn read_frame(&mut self, cap: u64, out: &mut [u8; GATE_FRAME_LEN]) -> bool;
}

/// Serves one request. `brand` is the delivered CALL's word — the
/// gate never scopes by it (the loader's consult is the only caller
/// and its authority is the conveyance itself: the frame's bytes).
pub fn serve(state: &mut Perm<'_>, seam: &mut dyn FrameSeam, req: Request) -> Reply {
    if !req.known_opcode() {
        return Reply::err(req.tag, PM_E_BAD_OPCODE);
    }
    match req.opcode {
        PM_OP_AUTHORIZE => {
            // The frame must live (a void slot is the request that
            // never armed the consult).
            if req.caps[0] == permabi::VOID_CAP {
                return Reply::err_detail(req.tag, PM_E_BAD_FRAME, 0);
            }
            let mut frame = [0u8; GATE_FRAME_LEN];
            if !seam.read_frame(req.caps[0], &mut frame) {
                // A wrong object, a refused map — the kernel's code
                // rides the detail word (fail-closed, never a pass).
                return Reply::err_detail(req.tag, PM_E_BAD_HANDLE, 0);
            }
            let Some(record) = parse_frame(&frame) else {
                return Reply::err_detail(req.tag, PM_E_BAD_FRAME, 0);
            };
            // The verdict: the local gate over the record's three
            // words — the authorization decision itself.
            let admit =
                state
                    .gate
                    .verdict(&record.image_digest, &record.manifest_digest, &record.sig);
            let word = match admit {
                Admit::Admitted => PM_AUTH_VERIFIED,
                Admit::Unsigned => PM_AUTH_UNSIGNED,
                Admit::Refused => PM_AUTH_REFUSED,
            };
            Reply::status(req.tag, word, 0)
        }
        _ => Reply::err(req.tag, PM_E_BAD_OPCODE),
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use ed25519_compact::{KeyPair, Seed};
    use permabi::{PM_OK, PM_OP_LAUNCH, VOID_CAP};
    use sha2::{Digest, Sha256};
    use std::vec::Vec;

    /// The scripted frame seam: the pages keyed by cap id.
    struct FakeFrames {
        pages: Vec<(u64, Vec<u8>)>,
    }

    impl FrameSeam for FakeFrames {
        fn read_frame(&mut self, cap: u64, out: &mut [u8; GATE_FRAME_LEN]) -> bool {
            match self.pages.iter().find(|(h, _)| *h == cap) {
                // A page shorter than the record's own budget is the
                // world's lie — the refused frame's own word.
                Some((_, page)) if page.len() >= GATE_FRAME_LEN => {
                    out.copy_from_slice(&page[..GATE_FRAME_LEN]);
                    true
                }
                _ => false,
            }
        }
    }

    /// One gate identity + one signed record over a manifest and image.
    fn signed(seed: [u8; 32], image: &[u8], text: &[u8]) -> (LocalGate, [u8; 4096]) {
        let kp = KeyPair::from_seed(Seed::new(seed));
        let mut msg = [0u8; 64];
        msg[..32].copy_from_slice(&Sha256::digest(image));
        msg[32..].copy_from_slice(&Sha256::digest(text));
        let sig = kp.sk.sign(&msg, None);
        let mut page = [0u8; 4096];
        permgate::write_frame(
            &mut page,
            &permgate::GateFrame {
                image_digest: Sha256::digest(image).into(),
                manifest_digest: Sha256::digest(text).into(),
                sig: sig[..].try_into().unwrap(),
            },
        );
        let key: [u8; 32] = kp.pk[..].try_into().unwrap();
        (LocalGate::new(key, true), page)
    }

    fn authorize(cap: u64) -> Request {
        Request {
            opcode: PM_OP_AUTHORIZE,
            tag: 7,
            arg: 0,
            arg2: 0,
            caps: [cap, VOID_CAP, VOID_CAP, VOID_CAP],
        }
    }

    #[test]
    fn a_signed_record_verifies_over_the_wire() {
        let (gate, page) = signed([7u8; 32], b"the image", b"<app name=\"a\"/>");
        let mut seam = FakeFrames { pages: Vec::new() };
        seam.pages.push((0x40, page.to_vec()));
        let mut state = Perm { gate: &gate };
        let reply = serve(&mut state, &mut seam, authorize(0x40));
        assert_eq!(reply.status, PM_OK);
        assert_eq!(reply.word0, PM_AUTH_VERIFIED);
    }

    #[test]
    fn a_tampered_record_refuses_and_the_off_gate_signs_nothing() {
        let (gate, mut page) = signed([7u8; 32], b"the image", b"<app/>");
        // A tampered tail: the verdict refuses.
        page[64] ^= 0xFF;
        let mut seam = FakeFrames { pages: Vec::new() };
        seam.pages.push((0x40, page.to_vec()));
        let mut state = Perm { gate: &gate };
        assert_eq!(
            serve(&mut state, &mut seam, authorize(0x40)).word0,
            PM_AUTH_REFUSED
        );
        // The off gate: every verdict unsigned, nothing refused.
        let off = LocalGate::new([0u8; 32], false);
        let (_, plain) = signed([7u8; 32], b"the image", b"<app/>");
        let mut seam = FakeFrames { pages: Vec::new() };
        seam.pages.push((0x41, plain.to_vec()));
        let mut state = Perm { gate: &off };
        assert_eq!(
            serve(&mut state, &mut seam, authorize(0x41)).word0,
            PM_AUTH_UNSIGNED
        );
    }

    #[test]
    fn a_refused_or_void_frame_is_a_refusal_never_a_pass() {
        let (gate, page) = signed([7u8; 32], b"the image", b"<app/>");
        // A void frame cap: the request never armed the consult.
        let mut seam = FakeFrames { pages: Vec::new() };
        let mut state = Perm { gate: &gate };
        assert_eq!(
            serve(&mut state, &mut seam, authorize(VOID_CAP)).status,
            PM_E_BAD_FRAME
        );
        // A cap the world does not know: the read refused — the honest
        // BAD_HANDLE, fail-closed.
        assert_eq!(
            serve(&mut state, &mut seam, authorize(0x99)).status,
            PM_E_BAD_HANDLE
        );
        // A page too short to hold the record: the read's own refusal
        // (the fake's defensive word — the real seam's page is a page).
        let mut seam = FakeFrames { pages: Vec::new() };
        seam.pages.push((0x40, std::vec![0u8; 64]));
        let mut state = Perm { gate: &gate };
        let _ = page; // the full page's twin answered above
        assert_eq!(
            serve(&mut state, &mut seam, authorize(0x40)).status,
            PM_E_BAD_HANDLE
        );
    }

    #[test]
    fn the_process_words_are_the_loader_s_lane_now() {
        // PM_ABI's process words (LAUNCH among them) are SRV.Exec's
        // since the split — the gate answers the closed dictionary's
        // own refusal, never a silent success.
        let (gate, _) = signed([7u8; 32], b"the image", b"<app/>");
        let mut seam = FakeFrames { pages: Vec::new() };
        let mut state = Perm { gate: &gate };
        let req = Request {
            opcode: PM_OP_LAUNCH,
            tag: 1,
            arg: 7,
            arg2: 9,
            caps: [VOID_CAP; 4],
        };
        assert_eq!(serve(&mut state, &mut seam, req).status, PM_E_BAD_OPCODE);
    }
}
