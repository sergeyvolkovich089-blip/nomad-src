//! The entry shim: the server loop binding, the invocation unpacking —
//! the same split the disk and link servers use (the loop and the
//! register-file plumbing live here, the decidable logic in
//! [`serve`], host-tested above the fakes).
//!
//! ## The port's entry contract (the birthright tranche)
//!
//! The loader bakes the server's birthright into one page (the boot
//! tranche, `arg0`): the `ROLE_SELF_AS` and `ROLE_DOORBELL` entries
//! are this server's whole authority. The message round trip is the
//! port's hybrid transport: the request frame rides the session's
//! shared ring (the doorbell word announces it, the caps ride the
//! train), the reply overwrites the request's in-out slot and the
//! DONE word carries it home — a successful `ENUM`/`CLAIM` carries
//! its minted page cap in the reply's train (cap id `0` is a real
//! id, never a "no cap" marker; `VOID_CAP` marks the empty slots).
//! The loop itself is [`nomad::server::ServerLoop`] — shared with
//! every ported server, one park point, no per-server drift.
//!
//! ## The notification branches
//!
//! The old loop's three delivery kinds survive as the generic loop's
//! `notify` branch, keyed by the sender cap's **badge**:
//!
//! * [`DEV_BRAND_DEATH`] — a driver's death report (`data[0]` = the
//!   dead task's id, the old `r2` slot): the branch runs the
//!   supervision verdict's full half ([`Dev::on_death_notification`]
//!   — the stop sequence, the budget, the ledger event, and the
//!   respawn a restartable death deserves).
//! * [`DEV_BRAND_TICK`] — the scheduled re-walk's expiry word (C3):
//!   [`Dev::on_tick`] scans, merges and re-arms.
//!
//! The old `OPC_FAULT` branch (a kept child's fault) rides the same
//! keeper plane whose nomad delivery is a PORT.md gap — the spawn
//! path arms no keeper, the branch's verdict (`on_kept_fault`) stays
//! for the day the demux worker lands.
//!
//! ## The kernel-gap honesty
//!
//! Both notification planes (death, tick) need a word to arrive on
//! the doorbell from a *non-session* sender; the generic loop's
//! protocol accepts session-established senders only, and the demux
//! worker that would forward the words is v2 (PORT.md's gap table).
//! The branches are wired and host-tested through
//! [`Dev::on_death_notification`]/[`Dev::on_tick`]; on the target the
//! watch arming refuses by name (the ledger's `WATCH_FAILED` event —
//! the documented watchless degradation) and the tick's arming
//! refuses at the doorbell mint (the conveyed doorbell is
//! READ-narrowed — `arm_rewalk`'s own "the tick must not become
//! noise" rule silences the period).

use devabi::{Request, VOID_CAP, DEV_BRAND_DEATH, DEV_BRAND_TICK};

use crate::serve::Dev;
use crate::transport::{CallTransport, KernelSeam};

/// The invocation marker of an asynchronous notification (the old
/// kernel IPC layer's `OPC_NOTIFY` — the same value the libdrv runtime
/// pins; kept as the wire's historical vocabulary: the port's loop
/// keys notifications by badge instead).
pub const OPC_NOTIFY: u64 = 6;

/// The invocation marker of a CALL (the old kernel's `SYS_CALL`
/// opcode — the steal reuses the opcode space; kept for the wire's
/// historical vocabulary).
pub const OPC_CALL: u64 = 1;

/// The invocation marker of a kept child's fault (the old kernel IPC
/// layer's `OPC_FAULT`): `r2` = the fault code, `r3` = the faulting
/// address, `r5` = the faulted task's id, `r10` = the one-shot fault
/// resume capability. The keeper plane's nomad delivery is a PORT.md
/// gap (the demux worker); the branch's verdict stays.
pub const OPC_FAULT: u64 = 5;

/// The invocation message the server sees, unpacked into the
/// protocol's payload shapes (the disk and link shims' twin).
pub struct Invocation {
    /// The caller's brand (the doorbell badge — the raw return word of
    /// the old blocking call; not part of `MsgRegs`, which spans
    /// `r1..r10`).
    pub brand: u64,
    /// The resume capability id (`r10`) — the old reply route; the
    /// port's reply lane is the session's channel, so this rides as
    /// `0` (the disk shim's twin).
    pub resume_cap: u64,
    /// The request's four data slots (`r2..r5`).
    pub data: [u64; 4],
    /// The request's four capability ids in the server's space
    /// (`r6..r9` — the train moved them; `VOID_CAP` marks empties).
    pub caps: [u64; 4],
}

impl Invocation {
    /// Unpacks a delivered register file (`m.r` — logical `r1..r10`).
    pub fn unpack(regs: &[u64; 10], brand: u64) -> Self {
        Self {
            brand,
            resume_cap: regs[9],
            data: [regs[1], regs[2], regs[3], regs[4]],
            caps: [regs[5], regs[6], regs[7], regs[8]],
        }
    }

    /// Decodes the DEV request from the payload.
    pub fn request(&self) -> Request {
        Request::decode(&self.data, &self.caps)
    }
}

impl<C: CallTransport, K: KernelSeam> Dev<C, K> {
    /// Serves one delivered invocation: decode, dispatch, encode.
    /// Host-tested — this is the whole server behavior minus the
    /// loop plumbing.
    pub fn handle(&mut self, invocation: &Invocation) -> ([u64; 4], [u64; 4]) {
        let reply = self.serve(invocation.request(), invocation.brand);
        let (mut data, mut caps) = ([0u64; 4], [VOID_CAP; 4]);
        reply.encode(&mut data, &mut caps);
        (data, caps)
    }

    /// The run loop: the generic [`nomad::server::ServerLoop`] over
    /// the birthright doorbell, this server's [`nomad::server::Handler`]
    /// below it — one park point, DEV_ABI in, replies home. Returns
    /// the loop's exit word as the process exit code (the
    /// supervisor's cue: a dead doorbell or a kernel refusal).
    pub fn run(&mut self, doorbell: u64, as_cap: u64) -> u32 {
        // The death watches' and the tick's landing channel: the same
        // doorbell the loop parks on (a notification arriving between
        // requests queues on it; one parked wait serves both kinds).
        self.auth.service_ep = doorbell;
        let Ok(mut server) = nomad::server::ServerLoop::bind_conveyed(
            nomad::caps::handle_of(doorbell as u64),
            nomad::caps::handle_of(as_cap as u64),
        ) else {
            return 0x200;
        };
        // C3: the first tick — if the config armed a period (the
        // arming's own refusal silences it, the documented rule).
        self.arm_rewalk(doorbell);
        match server.run(self) {
            nomad::server::LoopError::Kernel(c) => 0x100 + c,
            nomad::server::LoopError::Window(_) => 0x200,
            nomad::server::LoopError::Protocol => 0x201,
            nomad::server::LoopError::Closed => 0x202,
        }
    }
}

/// A devabi reply on the wire: every cap Dev answers with was minted
/// for this reply, so it moves (see `request`).
fn encode_transfer(reply: devabi::Reply) -> nomad::server::Reply {
    let (mut data, mut caps) = ([0u64; 4], [VOID_CAP; 4]);
    reply.encode(&mut data, &mut caps);
    nomad::server::Reply::Transfer { r0: 0, data, caps }
}

impl<C: CallTransport, K: KernelSeam> nomad::server::Handler for Dev<C, K> {
    fn request(
        &mut self,
        badge: u64,
        data: [u64; 4],
        caps: [u64; 4],
    ) -> nomad::server::Reply {
        // The arrival's anatomy on the log ring (the old loop's
        // discipline, kept): the first words of the request.
        let mut t1: [u8; 32] = *b"d: r1=XXXXXXXX r2=XXXXXXXXXXXXXX";
        crate::fsread::hex_into(&mut t1[5..13], data[0]);
        crate::fsread::hex_into(&mut t1[18..26], data[1]);
        nomad::log::log(&t1);
        let invocation = Invocation {
            brand: badge,
            resume_cap: 0, // the reply lane is the session's channel
            data,
            caps,
        };
        let (data, caps) = self.handle(&invocation);
        // A void out-cap slot is a real id on this wire — only
        // `VOID_CAP` marks the empty slots, exactly the old encode's
        // rule (the reply codec already spoke it).
        // Every cap Dev answers with was minted for this reply (the
        // self-mints of the claim and window paths): moved, not copied
        // — Dev keeps no leftover reference, and the minted cap needs
        // no MINT right (a copy demands one).
        nomad::server::Reply::Transfer { r0: 0, data, caps }
    }

    fn request_token(
        &mut self,
        token: nomad::server::ReplyToken,
        badge: u64,
        data: [u64; 4],
        caps: [u64; 4],
    ) -> nomad::server::Reply {
        let mut t1: [u8; 32] = *b"d: r1=XXXXXXXX r2=XXXXXXXXXXXXXX";
        crate::fsread::hex_into(&mut t1[5..13], data[0]);
        crate::fsread::hex_into(&mut t1[18..26], data[1]);
        nomad::log::log(&t1);
        let invocation = Invocation { brand: badge, resume_cap: 0, data, caps };
        // A CLAIM that needs a spawn is answered when the worker is
        // done (`take_completed`); the loop serves others meanwhile.
        match self.serve_deferrable(token, invocation.request(), badge) {
            Some(reply) => encode_transfer(reply),
            None => nomad::server::Reply::Deferred,
        }
    }

    fn take_completed(&mut self) -> Option<(nomad::server::ReplyToken, nomad::server::Reply)> {
        self.take_finished().map(|(token, reply)| (token, encode_transfer(reply)))
    }

    fn undelivered(&mut self, reply: nomad::server::Reply) {
        // The claimer left before its driver came up: the service cap
        // minted for it goes nowhere — drop it (the driver keeps
        // running for the next claimer).
        if let nomad::server::Reply::Transfer { caps, .. } = reply {
            for cap in caps.into_iter().filter(|c| *c != VOID_CAP && *c != 0) {
                self.drop_cap(cap);
            }
        }
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], _caps: [u64; 4]) {
        // The death branch: the dead task's id rides `data[0]` (the
        // old `r2` slot's position — the branch's shape survives).
        if badge == DEV_BRAND_DEATH {
            self.on_death_notification(data[0]);
            return;
        }
        // The re-walk tick (C3): the timer's expiry word under
        // [`DEV_BRAND_TICK`] — the scheduled bus scan's cue when the
        // config armed one; `on_tick` re-arms the next period.
        if badge == DEV_BRAND_TICK {
            let doorbell = self.auth.service_ep;
            self.on_tick(doorbell);
        }
        // A foreign notification is not ours to serve — park again.
    }

    fn irq(&mut self, line: u64) {
        // The IRQ plane: the demux worker's word (v2 — the port's
        // drivers poll on request boundaries; the line's badge rides
        // along for the day the worker lands).
        let _ = line;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use nomad::MsgRegs;
    use alloc::boxed::Box;
    use crate::transport::fake::{FakeCalls, FakeKernel};
    use devabi::{DEV_E_BAD_OPCODE, DEV_OP_ENUM, DEV_OK};

    #[test]
    fn the_invocation_unpacks_the_register_file() {
        let mut regs = MsgRegs::ZEROED;
        regs.r[1] = DEV_OP_ENUM; // r2 (data[0])
        regs.r[2] = 0x7A6; // r3 (data[1], the tag)
        regs.r[9] = 0x999; // r10 (the resume cap)
        let inv = Invocation::unpack(&regs.r, 0xBEEF);
        assert_eq!(inv.brand, 0xBEEF);
        assert_eq!(inv.resume_cap, 0x999);
        assert_eq!(inv.data, [DEV_OP_ENUM, 0x7A6, 0, 0]);
        assert_eq!(inv.caps, [0, 0, 0, 0]);
        assert_eq!(inv.request().fs_cap, VOID_CAP, "a zero slot decodes as the void cap");
    }

    #[test]
    fn handle_answers_the_stable_codes_through_the_payload() {
        // A minimal world: no devices — an unknown opcode answers
        // through the payload, not the raw word.
        let mut dev = Dev::new(
            crate::fsread::FsClient::new(FakeCalls::new(), FakeKernel::new(), 1, 2),
            crate::serve::Authority::default(),
        );
        let inv = Invocation {
            brand: 1,
            resume_cap: 0x999,
            data: [99, 5, 0, 0],
            caps: [0, 0, 0, 0],
        };
        let (data, caps) = dev.handle(&inv);
        assert_eq!(data, [5, DEV_E_BAD_OPCODE, 0, 0]);
        assert_eq!(caps, [VOID_CAP; 4]);

        // An ENUM over the empty world: zero devices, no frame.
        let inv = Invocation {
            brand: 1,
            resume_cap: 0x999,
            data: [DEV_OP_ENUM, 6, 0, 0],
            caps: [0, 0, 0, 0],
        };
        let (data, _) = dev.handle(&inv);
        assert_eq!(data, [6, DEV_OK, 0, 0]);
    }

    #[test]
    fn the_notify_marker_is_the_kernels_and_the_death_brand_is_devs() {
        // The loop's branch words: the old kernel IPC layer's notify
        // marker and devabi's death brand. Pinned here so the loop and
        // the vocabulary cannot drift apart silently.
        assert_eq!(OPC_NOTIFY, 6, "the old kernel ipc layer's OPC_NOTIFY");
        assert_eq!(DEV_BRAND_DEATH, u32::from_le_bytes(*b"devd") as u64);
    }

    #[test]
    fn a_death_notification_maps_the_dead_task_to_its_device() {
        // The notify branch's decidable half (the run loop only routes
        // the register file): a claimed device's task id → the verdict;
        // a foreign id → Unknown, and the manager lives on.
        let (_table, _window, mut dev) = dev_world();
        script_spawn(&mut dev);
        let r = dev.serve(
            devabi::Request {
                opcode: devabi::DEV_OP_CLAIM,
                tag: 1,
                key: devabi::ecam_id(1, 2, 0),
                aux: 0,
                fs_cap: VOID_CAP,
            },
            1,
        );
        assert_eq!(r.status, devabi::DEV_OK);
        assert_eq!(
            dev.note_task_death(7),
            crate::registry::DeathOutcome::Restartable
        );
        assert_eq!(
            dev.note_task_death(0x4242),
            crate::registry::DeathOutcome::Unknown
        );
    }

    /// The house world of the shim tests (the serve module's twin,
    /// reachable without importing its private harness).
    fn dev_world() -> (
        std::vec::Vec<u8>,
        std::vec::Vec<u8>,
        Dev<crate::transport::fake::FakeCalls, crate::transport::fake::FakeKernel>,
    ) {
        use crate::manifest::Manifest;
        use crate::pci::{enumerate, EcamImage};
        use crate::registry::Registry;
        use crate::transport::fake::FakeCalls;

        let mut img = EcamImage::new();
        img.add_function(0, 1, 0, 0x1B36, 0x0008, 0x0604_00);
        img.set_bridge(0, 1, 1, 1);
        img.add_function(1, 2, 0, 0x1AF4, 0x1001, 0x0100_02);
        let found = enumerate(&img);
        let registry =
            Registry::from_enumeration(found, |id| (id == devabi::ecam_id(1, 2, 0)).then_some(0x40), 3);
        let fs = crate::fsread::FsClient::new(
            FakeCalls::new(),
            crate::transport::fake::FakeKernel::new(),
            0x777,
            0x888,
        );
        let mut dev = Dev::new(fs, crate::serve::Authority::default());
        dev.registry = registry;
        // The house policy names the claimer brand the test speaks (the
        // CLAIM door's default is shut — see the serve module's door
        // tests for the refusal shapes).
        dev.claim_brands = std::vec![1];
        dev.registry.install(
            Manifest::parse(
                b"<driver name=\"virtio-blk\" exec=\"/drv/virtio_blk.elf\" rank=\"100\"><match bus=\"pci\" id=\"1af4:1001\"/><irq line=\"32\"/><dma pages=\"64\"/></driver>",
            )
            .unwrap(),
        );
        let table = std::vec![0u8; 4096];
        let window = std::vec![0u8; 8192];
        dev.set_table_window(table.as_ptr() as u64);
        dev.fs.set_window(window.as_ptr() as u64);
        // Both vecs ride along: the server's windows point into them —
        // dropping either would dangle the pointer (the FS open's
        // staging writes through it).
        (table, window, dev)
    }

    /// Scripts the exec-open + load + close dialogue for a successful
    /// spawn (task 7, proc 0xA001).
    fn script_spawn(
        dev: &mut Dev<crate::transport::fake::FakeCalls, crate::transport::fake::FakeKernel>,
    ) {
        dev.fs.calls.reply(fs::FS_OK, 5, 0x1000, VOID_CAP);
        // The suspended load's handback (the in-process loader's seam).
        dev.load = Box::new(crate::transport::fake::FakeLoad::new().ok(7, 0x1000, 0xA001, 0x11000));
        dev.fs.calls.reply(fs::FS_OK, 0, 0, VOID_CAP);
    }
}
