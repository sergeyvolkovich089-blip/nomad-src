//! The remote gates' composition glue — srv-auth's third-source
//! wiring (AUTH-REMOTE-DESIGN.md §4): any `Gate`-shaped remote
//! authority plugs into the FSM without the FSM knowing. The AUTHR
//! client and the Kerberos client both walk under it; the fallback
//! gate answers the brief's degrade clause — KDC/AUTHR-server
//! unreachable → the local FixedStore path (fail-closed, "degrades,
//! never dies").
//!
//! The FSM is untouched (authcore's own house rule): the gates are
//! just other `Gate`s; the brand/session mint stays the core's own
//! machinery. [`FallbackGate`] is generic over both halves — the
//! AUTHR composition (`FallbackGate<RemoteGate<NsTransport>,
//! FixedStore>`) and the Kerberos one (`FallbackGate<KdcGate,
//! FixedStore>`) are the same shape, one word of glue each.

use nomad::log;

use authcore::{Gate, GateError, Projection};
use crate::authr::E_UNREACHABLE;

use crate::authr::{AuthrTransport, AuthrClient};

/// The remote gate over any AUTHR transport: one `logon` walks the
/// whole handshake inside the FSM's single flight. The client rides
/// a `RefCell` — the FSM serializes its callers (one LOGON in
/// flight, the core's own single-threaded discipline), so the borrow
/// never collides.
pub struct RemoteGate<T: AuthrTransport> {
    client: core::cell::RefCell<AuthrClient<T>>,
    /// The server's ML-KEM ek (the `auth.pqek` fact): `Some` — the
    /// PQ walk (`logon_pq`: the session word rides wrapped); `None`
    /// — the classical walk (the absent fact's honest degrade).
    pq: Option<crate::pq::PqPublic>,
}

impl<T: AuthrTransport> RemoteGate<T> {
    /// A gate over a transport; `tag` — the correlation word (the
    /// classical walk — the absent-PQ degrade's own constructor).
    pub fn new(transport: T, tag: u64) -> Self {
        Self {
            client: core::cell::RefCell::new(AuthrClient::new(transport, tag)),
            pq: None,
        }
    }

    /// The PQ gate: the transport plus the server's ek (the facts
    /// page's channel binding — the composition's constructor when
    /// `auth.pqek` is present).
    pub fn with_pq(transport: T, tag: u64, pq: crate::pq::PqPublic) -> Self {
        Self {
            client: core::cell::RefCell::new(AuthrClient::new(transport, tag)),
            pq: Some(pq),
        }
    }
}

impl<T: AuthrTransport> Gate for RemoteGate<T> {
    fn logon(
        &self,
        name: Option<&[u8]>,
        credential: Option<&[u8]>,
    ) -> Result<Projection, GateError> {
        // The FSM's own contract: both words, or the honest refusal.
        let (Some(principal), Some(password)) = (name, credential) else {
            return Err(GateError::Refused);
        };
        // One logon, one handshake (the FSM serializes its callers):
        // the PQ walk when the composition armed the ek, the
        // classical walk otherwise — both halves are the same gate.
        let mut client = self.client.borrow_mut();
        let walked = match &self.pq {
            Some(pq) => client.logon_pq(principal, password, pq),
            None => client.logon(principal, password),
        };
        match walked {
            Ok(id) => Ok(id.into()),
            Err(E_UNREACHABLE) => Err(GateError::Refused),
            Err(authrabi::E_NO_PRINCIPAL) => Err(GateError::NoSuchPrincipal),
            Err(_) => Err(GateError::BadCredential),
        }
    }

    fn default_projection(&self) -> Result<Projection, GateError> {
        Err(GateError::Refused) // remote domains never default — logon or nothing
    }
}

/// The degrade gate: remote first, local when the remote is
/// unreachable (the brief's fail-closed clause — the local path
/// answers only a DEAD remote, never a refused credential: a working
/// server's refusal is the answer). Generic over both halves — the
/// AUTHR and Kerberos compositions are one shape.
///
/// The degrade's own log word rides with the composition (the log
/// ring's line: `auth: kdc down, local path` under `kerberos+local`,
/// the AUTHR sibling under `authr`) — the operator's honest cue,
/// written the moment the local path takes over.
pub struct FallbackGate<R: Gate, L: Gate> {
    pub remote: R,
    pub local: L,
    /// The degrade's log word (the composition's own — written to
    /// the log ring when the local path answers a dead remote).
    pub degrade_msg: &'static [u8],
}

impl<R: Gate, L: Gate> FallbackGate<R, L> {
    /// The composition's one-word constructor (the log line is the
    /// caller's own vocabulary).
    pub fn new(remote: R, local: L, degrade_msg: &'static [u8]) -> Self {
        Self { remote, local, degrade_msg }
    }
}

impl<R: Gate, L: Gate> Gate for FallbackGate<R, L> {
    fn logon(
        &self,
        name: Option<&[u8]>,
        credential: Option<&[u8]>,
    ) -> Result<Projection, GateError> {
        match self.remote.logon(name, credential) {
            Err(GateError::Refused) => {
                // The unreachable word is the degrade's own trigger:
                // Refused maps only from the transport's dead word in
                // the remote gates (a working server's refusal stays
                // itself). The log ring carries the operator's cue.
                log::log(self.degrade_msg);
                self.local.logon(name, credential)
            }
            answer => answer,
        }
    }

    fn default_projection(&self) -> Result<Projection, GateError> {
        self.local.default_projection()
    }
}

/// The documented degrade words (the composition's own vocabulary —
/// the log ring's honest cue lines).
pub mod degrade {
    /// The AUTHR sibling's word.
    pub const AUTHR: &[u8] = b"auth: authr down, local path";
    /// The KDC composition's own word (the brief's §2 table).
    pub const KDC: &[u8] = b"auth: kdc down, local path";
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::authrem::AuthremServer;
    use authcore::FixedStore;

    /// The in-memory transport pair (the smoke's wire).
    struct Pair {
        server: AuthremServer,
        now: u64,
        unreachable: bool,
    }

    impl AuthrTransport for Pair {
        fn roundtrip(&mut self, out: &[u8], in_buf: &mut [u8]) -> Result<usize, u64> {
            
            if self.unreachable {
                return Err(0xE0);
            }
            let word = authrabi::Word::decode(out).ok_or(1u64)?;
            let reply = self.server.handle(&word, self.now);
            let mut buf = [0u8; authrabi::DGRAM_MAX];
            let n = reply.encode(&mut buf).ok_or(1u64)?;
            in_buf[..n].copy_from_slice(&buf[..n]);
            Ok(n)
        }
        fn now_ms(&self) -> u64 {
            self.now
        }
    }

    fn remote() -> RemoteGate<Pair> {
        let mut server = AuthremServer::new([1u8; 32]);
        server.add(b"sergey", b"s3cret", 1000, 100, 0x1FF).expect("add");
        RemoteGate::new(Pair { server, now: 10_000, unreachable: false }, 1)
    }

    fn local() -> FixedStore {
        FixedStore::single_admin(b"sergey", 1000, 100, 0x1FF, Some(b"s3cret"))
            .expect("the store's own shape")
    }

    #[test]
    fn the_remote_gate_answers_the_fsms_contract() {
        let gate = remote();
        // The FSM's credential bytes ride the wire's proof: the
        // projection is the BIND answer.
        let p = gate
            .logon(Some(b"sergey"), Some(b"s3cret"))
            .expect("the remote answers");
        assert_eq!(p, Projection { uid: 1000, gid: 100, rights: 0x1FF });
        // No name/credential: the honest refusal, never a guess.
        assert_eq!(gate.logon(None, Some(b"x")).unwrap_err(), GateError::Refused);
        assert_eq!(gate.logon(Some(b"x"), None).unwrap_err(), GateError::Refused);
        // A wrong password: the credential refusal (no local rescue
        // in the pure remote gate).
        assert_eq!(
            gate.logon(Some(b"sergey"), Some(b"wrong")).unwrap_err(),
            GateError::BadCredential
        );
        // A stranger: no such principal.
        assert_eq!(
            gate.logon(Some(b"nobody"), Some(b"x")).unwrap_err(),
            GateError::NoSuchPrincipal
        );
        // The remote domain never defaults.
        assert_eq!(gate.default_projection().unwrap_err(), GateError::Refused);
    }

    #[test]
    fn the_fallback_gate_degrades_only_a_dead_remote() {
        let gate = FallbackGate::new(remote(), local(), degrade::AUTHR);
        // The remote path answers first.
        let p = gate.logon(Some(b"sergey"), Some(b"s3cret")).expect("remote");
        assert_eq!(p.uid, 1000);
        // The remote dies: the local path answers the same principal
        // (the degrade, "never dies").
        gate.remote.client.borrow_mut().transport().unreachable = true;
        let p = gate.logon(Some(b"sergey"), Some(b"s3cret")).expect("local");
        assert_eq!(p.uid, 1000);
        // A refused credential on a LIVE remote stays refused (the
        // local path never rescues a wrong password).
        gate.remote.client.borrow_mut().transport().unreachable = false;
        assert_eq!(
            gate.logon(Some(b"sergey"), Some(b"wrong")).unwrap_err(),
            GateError::BadCredential
        );
        // The local default survives (the composition's own word).
        assert!(gate.default_projection().is_ok());
    }

    /// The Kerberos composition's own degrade test (the brief's §2
    /// table's `kerberos+local` row): the KDC gate over the
    /// reference pair, the local store behind it — a dead KDC
    /// degrades to the local path; a working KDC's refusal stays.
    #[test]
    fn the_kdc_fallback_degrades_a_dead_kdc() {
        use crate::crypto::KEY_LEN;
        use crate::kdc::{KdcGate, KdcTransport};
        use crate::kdcref::KdcrefServer;
        use std::cell::{Cell, RefCell};
        use std::rc::Rc;

        const HOSTKEY: [u8; KEY_LEN] = [0x42u8; KEY_LEN];
        let kdc = Rc::new(RefCell::new({
            let mut kdc = KdcrefServer::new([7u8; 32], b"MIMOZA", &HOSTKEY);
            kdc.add(b"sergey", b"s3cret", 1000, 100, 0x1FF).expect("add");
            kdc
        }));
        // The dead-lane word the test flips from outside (the
        // transport's own share — the gate holds a clone).
        let dead = Rc::new(Cell::new(false));

        #[derive(Clone)]
        struct KdcPair {
            server: Rc<RefCell<KdcrefServer>>,
            dead: Rc<Cell<bool>>,
            now: u64,
        }
        impl KdcTransport for KdcPair {
            fn roundtrip(&mut self, out: &[u8], in_buf: &mut [u8]) -> Result<usize, u64> {
                if self.dead.get() {
                    return Err(0xE0);
                }
                let reply = self.server.borrow_mut().handle(out, self.now);
                in_buf[..reply.len()].copy_from_slice(&reply);
                Ok(reply.len())
            }
            fn now_ms(&self) -> u64 {
                self.now
            }
        }

        // The local store's own sergey — the degrade's answer.
        let local = FixedStore::single_admin(b"sergey", 1000, 100, 0x1FF, Some(b"local-pw"))
            .expect("the store's own shape");

        let gate = KdcGate::new(
            KdcPair { server: kdc.clone(), dead: dead.clone(), now: 1_000_000 },
            1,
            b"MIMOZA",
            &HOSTKEY,
        );
        let gate = FallbackGate::new(gate, local, degrade::KDC);
        // The working KDC answers the walk (the KDC's own password).
        let p = gate.logon(Some(b"sergey"), Some(b"s3cret")).expect("the KDC walk");
        assert_eq!(p.uid, 1000);
        // A wrong password on a LIVE KDC stays refused (no local
        // rescue — a working authority's refusal is the answer).
        assert_eq!(
            gate.logon(Some(b"sergey"), Some(b"wrong")).unwrap_err(),
            GateError::BadCredential
        );
        // The KDC dies: the local path answers the same principal
        // (the degrade — and the log ring carries the word). The
        // local store's own credential is the word that logs on.
        dead.set(true);
        let p = gate.logon(Some(b"sergey"), Some(b"local-pw")).expect("the local degrade");
        assert_eq!(p.uid, 1000);
    }
}
