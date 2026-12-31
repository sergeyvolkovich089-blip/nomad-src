//! The INPUT_ABI dispatcher: one delivered request (the four data
//! words and four cap words the [`nomad::server::Handler`] passes)
//! decoded through the generated protocol, answered over the core —
//! the host-tested body between the transport and
//! [`crate::core::InputCore`].
//!
//! # The world seam
//!
//! Every frame and ring effect is one trait,
//! [`World`](World): it *is* the composition — the target's adapter
//! maps conveyed frames, adopts the event rings, fills the reply
//! frames and relays the outputs over the real transport; the tests
//! answer from scripts. The core's own seams
//! ([`Sinks`](crate::core::Sinks) included) are the same object, so
//! the dispatcher threads one `&mut W` through every op.
//!
//! # The kick lane, honestly
//!
//! The client rings carry the [`nomad::ring`] notify word, but v1
//! sends no doorbell: the consumers **poll** their rings (the console
//! drains on its wake cadence; INPUT.md's srv-dm round). The lane —
//! an OPEN_SEAT conveying a notify-channel ref, the timer's SLEEP
//! pattern — is a future opcode, and versions only add opcodes.
//!
//! # The reply convention
//!
//! The reply's four data words are `[tag, status, r2, r3]` (the
//! generated pair's `encode`), the cap words the reply frames ride in
//! — the same shape every nidl server speaks. `r0` of the channel
//! word stays 0; a refused *request* (an unknown opcode, a short
//! word set) is `[tag, E_BAD_OPCODE, 0, 0]`.

use alloc::vec::Vec;
use inputabi::msg::*;
use inputabi::{DeviceDescriptor, DeviceState, Event, SasCombo};
// The statuses, opcodes and the VOID word, as generated.
use inputabi::*;

use crate::core::InputCore;

// ---------------------------------------------------------------------------
// The world seam
// ---------------------------------------------------------------------------

/// The composition: every frame, ring and relay effect the dispatcher
/// needs. One object, threaded through every op — the core's delivery
/// seams included (it is the [`Sinks`](crate::core::Sinks)).
pub trait World: crate::core::Sinks + crate::core::Clock + crate::core::Outputs {
    /// Decode the descriptor a conveyed frame carries (REGISTER,
    /// CREATE_VIRTUAL). `None` — the frame is short, lying or unmapped
    /// (`E_BAD_FRAME`).
    fn read_descriptor(&mut self, cap: u64) -> Option<DeviceDescriptor>;
    /// Decode the SAS combo a conveyed frame carries (SET_SAS).
    fn read_combo(&mut self, cap: u64) -> Option<SasCombo>;
    /// The badge a conveyed cap carries (SEAT_ASSIGN's owner cap,
    /// MINT_OBSERVER's observer cap), which this spends. `None` — the
    /// cap is void or unknown (`E_BAD_FRAME`).
    fn badge_of(&mut self, cap: u64) -> Option<u64>;
    /// Map and **stamp** a conveyed client ring, registered under
    /// `badge` (the server is the stream's producer —
    /// [`nomad::ring::EventFrame::init`]). Replacing an earlier ring
    /// of the same badge is the caller's own open-again.
    fn adopt_client_ring(&mut self, badge: u64, cap: u64) -> Result<(), u64>;
    /// Drop a badge's client ring (its subscription died).
    fn drop_client_ring(&mut self, badge: u64);
    /// Install a badge's wake lane (SET_WAKE): a send-only channel ref,
    /// kicked after records land in its ring. `Err` — no open ring
    /// (the cap is burnt either way).
    fn set_client_wake(&mut self, badge: u64, cap: u64) -> Result<(), u64>;
    /// Map and **attach** a conveyed source ring under `device`
    /// (the producer stamped it — [`nomad::ring::EventFrame::attach`]).
    fn adopt_source_ring(&mut self, device: u32, cap: u64) -> Result<(), u64>;
    /// Drop a device's source ring (UNREGISTER).
    fn drop_source_ring(&mut self, device: u32);
    /// Drain a device's source ring into `out`; `false` — no such
    /// ring stands (a lying kick is dropped whole: the NOTIFY shape
    /// has no refusal lane).
    fn drain_source(&mut self, device: u32, out: &mut Vec<Event>) -> bool;
    /// Fill and convey a `LIST_DEVICES` reply frame; the reply cap
    /// word (`VOID_CAP` — the server is out of frames).
    fn reply_list(&mut self, ids: &[u32]) -> u64;
    /// Fill and convey a `DESCRIBE` reply frame.
    fn reply_descriptor(&mut self, desc: &DeviceDescriptor) -> u64;
    /// Fill and convey a `QUERY_STATE` reply frame.
    fn reply_state(&mut self, state: &DeviceState) -> u64;
}

// ---------------------------------------------------------------------------
// The dispatcher
// ---------------------------------------------------------------------------

/// Why a dispatch produced no reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// The answer rides the reply lane: `[tag, status, r2, r3]` and
    /// up to four cap words.
    Reply([u64; 4], [u64; 4]),
    /// A NOTIFY (EVENT_KICK, INJECT_KICK): no reply.
    Silent,
}

/// The input server: the core plus the kick drain buffer.
pub struct InputServer {
    /// The registry, the seat, the router.
    pub core: InputCore,
    /// The one kick's drain buffer (reused; a kick's records are
    /// bounded by the ring's capacity, the buffer grows to the worst
    /// device and stays).
    pending: Vec<Event>,
}

impl Default for InputServer {
    fn default() -> Self {
        Self::new()
    }
}

const VOID: u64 = VOID_CAP;

impl InputServer {
    pub fn new() -> Self {
        InputServer { core: InputCore::new(), pending: Vec::new() }
    }

    /// One delivered request. `badge` names the caller; the NOTIFY ops
    /// answer [`Flow::Silent`] (no reply lane to speak of).
    pub fn dispatch<W: World>(&mut self, badge: u64, data: &[u64; 4], caps: &[u64; 4], world: &mut W) -> Flow {
        let tag = data[1];
        match data[0] {
            INPUT_OP_OPEN_SEAT => {
                let Some(req) = OpenSeatRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                if req.ring == VOID {
                    return self.reply(OpenSeatReply { tag, status: INPUT_E_REFUSED, epoch: 0 });
                }
                // The ring first: the ENTER frame (if one waits)
                // delivers through it inside the core's open.
                if let Err(code) = world.adopt_client_ring(badge, req.ring) {
                    return self.reply(OpenSeatReply { tag, status: code, epoch: 0 });
                }
                match self.core.open_seat(badge, req.seat, world) {
                    Ok(epoch) => {
                        let r = OpenSeatReply { tag, status: INPUT_OK, epoch };
                        self.reply(r)
                    }
                    Err(code) => {
                        // The open refused: the adopted ring is not
                        // this badge's to keep.
                        world.drop_client_ring(badge);
                        self.reply(OpenSeatReply { tag, status: code, epoch: 0 })
                    }
                }
            }
            INPUT_OP_LIST_DEVICES => {
                let Some(_) = ListDevicesRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                match self.core.list_devices(badge) {
                    Ok(ids) => {
                        let cap = world.reply_list(&ids);
                        if cap == VOID {
                            return self.reply(ListDevicesReply { tag, status: INPUT_E_NO_MEMORY, count: 0, list: VOID });
                        }
                        self.reply(ListDevicesReply { tag, status: INPUT_OK, count: ids.len() as u64, list: cap })
                    }
                    Err(code) => self.reply(ListDevicesReply { tag, status: code, count: 0, list: VOID }),
                }
            }
            INPUT_OP_DESCRIBE => {
                let Some(req) = DescribeRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                match self.core.describe(badge, req.device as u32) {
                    Ok(desc) => {
                        let cap = world.reply_descriptor(desc);
                        if cap == VOID {
                            return self.reply(DescribeReply { tag, status: INPUT_E_NO_MEMORY, descriptor: VOID });
                        }
                        self.reply(DescribeReply { tag, status: INPUT_OK, descriptor: cap })
                    }
                    Err(code) => self.reply(DescribeReply { tag, status: code, descriptor: VOID }),
                }
            }
            INPUT_OP_QUERY_STATE => {
                let Some(req) = QueryStateRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                match self.core.query_state(badge, req.device as u32) {
                    Ok(state) => {
                        let cap = world.reply_state(&state);
                        if cap == VOID {
                            return self.reply(QueryStateReply { tag, status: INPUT_E_NO_MEMORY, state: VOID });
                        }
                        self.reply(QueryStateReply { tag, status: INPUT_OK, state: cap })
                    }
                    Err(code) => self.reply(QueryStateReply { tag, status: code, state: VOID }),
                }
            }
            INPUT_OP_SET_OUTPUT => {
                let Some(req) = SetOutputRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                let device = (req.device_element >> 32) as u32;
                let element = req.device_element as u16;
                let code = self
                    .core
                    .set_output(badge, device, element, req.value as i32, world)
                    .err()
                    .unwrap_or(INPUT_OK);
                self.reply(SetOutputReply { tag, status: code })
            }
            INPUT_OP_GRAB => {
                let Some(req) = GrabRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                let code = self.core.grab(badge, req.device as u32).err().unwrap_or(INPUT_OK);
                self.reply(GrabReply { tag, status: code })
            }
            INPUT_OP_UNGRAB => {
                let Some(req) = UngrabRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                let code = self.core.ungrab(badge, req.device as u32).err().unwrap_or(INPUT_OK);
                self.reply(UngrabReply { tag, status: code })
            }
            INPUT_OP_CREATE_VIRTUAL => {
                let Some(req) = CreateVirtualRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                let Some(desc) = world.read_descriptor(req.descriptor) else {
                    return self.reply(CreateVirtualReply { tag, status: INPUT_E_BAD_FRAME, device: 0 });
                };
                if req.ring == VOID {
                    return self.reply(CreateVirtualReply { tag, status: INPUT_E_REFUSED, device: 0 });
                }
                match self.core.create_virtual(badge, desc) {
                    Ok(id) => {
                        if let Err(code) = world.adopt_source_ring(id, req.ring) {
                            // The device never had its stream: retire
                            // it whole.
                            let _ = self.core.unregister(badge, id, world);
                            return self.reply(CreateVirtualReply { tag, status: code, device: 0 });
                        }
                        self.reply(CreateVirtualReply { tag, status: INPUT_OK, device: id as u64 })
                    }
                    Err(code) => self.reply(CreateVirtualReply { tag, status: code, device: 0 }),
                }
            }
            INPUT_OP_INJECT_KICK => {
                let Some(req) = InjectKickRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                self.kick(badge, req.device as u32, world);
                Flow::Silent
            }
            INPUT_OP_SET_WAKE => {
                let Some(req) = SetWakeRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                let status = match world.set_client_wake(badge, req.wake) {
                    Ok(()) => INPUT_OK,
                    Err(code) => code,
                };
                self.reply(SetWakeReply { tag, status })
            }
            INPUT_OP_SEAT_ASSIGN => {
                let Some(req) = SeatAssignRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                let Some(owner) = world.badge_of(req.owner) else {
                    return self.reply(SeatAssignReply { tag, status: INPUT_E_BAD_FRAME, previous: 0 });
                };
                match self.core.seat_assign(badge, owner, world) {
                    Ok(previous) => self.reply(SeatAssignReply { tag, status: INPUT_OK, previous }),
                    Err(code) => self.reply(SeatAssignReply { tag, status: code, previous: 0 }),
                }
            }
            INPUT_OP_MINT_OBSERVER => {
                let Some(req) = MintObserverRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                let Some(observer) = world.badge_of(req.observer) else {
                    return self.reply(MintObserverReply { tag, status: INPUT_E_BAD_FRAME });
                };
                let code = self
                    .core
                    .mint_observer(badge, req.pages, observer)
                    .err()
                    .unwrap_or(INPUT_OK);
                self.reply(MintObserverReply { tag, status: code })
            }
            INPUT_OP_DEVICE_ENABLE => {
                let Some(req) = DeviceEnableRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                let code = self
                    .core
                    .device_enable(badge, req.device as u32, req.enable, world)
                    .err()
                    .unwrap_or(INPUT_OK);
                self.reply(DeviceEnableReply { tag, status: code })
            }
            INPUT_OP_SET_SAS => {
                let Some(req) = SetSasRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                let Some(combo) = world.read_combo(req.combo) else {
                    return self.reply(SetSasReply { tag, status: INPUT_E_BAD_FRAME });
                };
                let code = self.core.set_sas(badge, combo, world).err().unwrap_or(INPUT_OK);
                self.reply(SetSasReply { tag, status: code })
            }
            INPUT_OP_REGISTER => {
                let Some(req) = RegisterRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                let Some(desc) = world.read_descriptor(req.descriptor) else {
                    return self.reply(RegisterReply { tag, status: INPUT_E_BAD_FRAME, device: 0 });
                };
                if req.ring == VOID {
                    return self.reply(RegisterReply { tag, status: INPUT_E_REFUSED, device: 0 });
                }
                match self.core.register(badge, desc) {
                    Ok(id) => {
                        if let Err(code) = world.adopt_source_ring(id, req.ring) {
                            // The stream never stood: the device goes
                            // back whole (its viewers saw nothing yet).
                            let _ = self.core.unregister(badge, id, world);
                            return self.reply(RegisterReply { tag, status: code, device: 0 });
                        }
                        self.reply(RegisterReply { tag, status: INPUT_OK, device: id as u64 })
                    }
                    Err(code) => self.reply(RegisterReply { tag, status: code, device: 0 }),
                }
            }
            INPUT_OP_UNREGISTER => {
                let Some(req) = UnregisterRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                match self.core.unregister(badge, req.device as u32, world) {
                    Ok(()) => {
                        world.drop_source_ring(req.device as u32);
                        self.reply(UnregisterReply { tag, status: INPUT_OK })
                    }
                    Err(code) => self.reply(UnregisterReply { tag, status: code }),
                }
            }
            INPUT_OP_EVENT_KICK => {
                let Some(req) = EventKickRequest::decode(data, caps) else {
                    return Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]);
                };
                self.kick(badge, req.device as u32, world);
                Flow::Silent
            }
            _ => Flow::Reply([tag, INPUT_E_BAD_OPCODE, 0, 0], [VOID; 4]),
        }
    }

    /// The kick's body: drain the device's source ring, fold and route
    /// every record. A lying device word (no ring stands) drops whole —
    /// the NOTIFY shape has no refusal lane.
    fn kick<W: World>(&mut self, badge: u64, device: u32, world: &mut W) {
        self.pending.clear();
        if !world.drain_source(device, &mut self.pending) {
            return;
        }
        for ev in self.pending.drain(..) {
            self.core.event(badge, device, ev, world);
        }
    }

    /// Encode a reply into the four data words and the cap words (the
    /// frame-carrying replies fill their own cap fields).
    fn reply<R: ReplyEncode>(&self, r: R) -> Flow {
        let mut data = [0u64; 4];
        let mut caps = [VOID; 4];
        r.encode(&mut data, &mut caps);
        Flow::Reply(data, caps)
    }
}

/// The generated replies' common shape (the dispatcher's glue word).
trait ReplyEncode {
    fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]);
}

macro_rules! reply_encode {
    ($($t:ty),* $(,)?) => {
        $(impl ReplyEncode for $t {
            fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
                <$t>::encode(self, data, caps)
            }
        })*
    };
}

reply_encode!(
    OpenSeatReply,
    SetWakeReply,
    ListDevicesReply,
    DescribeReply,
    QueryStateReply,
    SetOutputReply,
    GrabReply,
    UngrabReply,
    CreateVirtualReply,
    SeatAssignReply,
    MintObserverReply,
    DeviceEnableReply,
    SetSasReply,
    RegisterReply,
    UnregisterReply,
    OutputReply,
);

// ---------------------------------------------------------------------------
// The handler (the nomad ServerLoop's shape)
// ---------------------------------------------------------------------------

/// The [`nomad::server::Handler`] adapter: one request in, the
/// dispatcher's answer out. The composition (main) parks this under
/// [`nomad::server::ServerLoop`].
pub struct InputHandler<'a, W: World> {
    pub server: &'a mut InputServer,
    pub world: &'a mut W,
}

impl<W: World> nomad::server::Handler for InputHandler<'_, W> {
    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> nomad::server::Reply {
        match self.server.dispatch(badge, &data, &caps, self.world) {
            Flow::Reply(data, caps) => nomad::server::Reply::Sync { r0: 0, data, caps },
            Flow::Silent => nomad::server::Reply::None,
        }
    }

    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        let _ = self.server.dispatch(badge, &data, &caps, self.world);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::core::{Role, Sinks};
    use alloc::vec;

    use inputabi::{
        INPUT_CLASS_KEYBOARD as CLASS_KEYBOARD, INPUT_FLAG_FRAME_END as FLAG_FRAME_END,
        INPUT_KIND_KEY as KIND_KEY, INPUT_KIND_OUTPUT as KIND_OUTPUT, INPUT_ROLE_SAS as ROLE_SAS,
        INPUT_ROLE_SEAT_ADMIN as ROLE_SEAT_ADMIN, INPUT_SEAT0 as SEAT0,
    };

    /// The scripted world: frames keyed by cap words, the adopted rings
    /// recorded, the deliveries taped. The host's honest stand-in for
    /// the composition.
    #[derive(Default)]
    struct Fake {
        /// The descriptors `read_descriptor` answers, by cap word.
        descriptors: Vec<(u64, DeviceDescriptor)>,
        /// The SAS combos, by cap word.
        combos: Vec<(u64, SasCombo)>,
        /// The badges `badge_of` answers, by cap word.
        badges: Vec<(u64, u64)>,
        /// The client rings that stood (badge, cap), in order.
        client_rings: Vec<(u64, u64)>,
        wakes: Vec<(u64, u64)>,
        /// The source rings that stood (device, cap).
        source_rings: Vec<(u32, u64)>,
        /// The devices a drain answers for: (device, records).
        sources: Vec<(u32, Vec<Event>)>,
        /// The reply frames filled (the cap words' contents, in order).
        replies: Vec<&'static str>,
        /// The taped deliveries (badge, record).
        words: Vec<(u64, Event)>,
        /// The relayed outputs.
        outs: Vec<(u64, u32, u16, i32)>,
        now: u64,
    }

    impl crate::core::Sinks for Fake {
        fn deliver(&mut self, badge: u64, ev: &Event) -> bool {
            self.words.push((badge, *ev));
            true
        }
    }

    impl crate::core::Clock for Fake {
        fn now_ns(&mut self) -> u64 {
            self.now += 1_000;
            self.now
        }
    }

    impl crate::core::Outputs for Fake {
        fn output(&mut self, source: u64, device: u32, element: u16, value: i32) {
            self.outs.push((source, device, element, value));
        }
    }

    impl World for Fake {
        fn read_descriptor(&mut self, cap: u64) -> Option<DeviceDescriptor> {
            self.descriptors.iter().find(|(c, _)| *c == cap).map(|(_, d)| *d)
        }
        fn read_combo(&mut self, cap: u64) -> Option<SasCombo> {
            self.combos.iter().find(|(c, _)| *c == cap).map(|(_, d)| *d)
        }
        fn badge_of(&mut self, cap: u64) -> Option<u64> {
            self.badges.iter().find(|(c, _)| *c == cap).map(|(_, b)| *b)
        }
        fn adopt_client_ring(&mut self, badge: u64, cap: u64) -> Result<(), u64> {
            self.client_rings.retain(|(b, _)| *b != badge);
            self.client_rings.push((badge, cap));
            Ok(())
        }
        fn drop_client_ring(&mut self, badge: u64) {
            self.client_rings.retain(|(b, _)| *b != badge);
        }
        fn set_client_wake(&mut self, badge: u64, cap: u64) -> Result<(), u64> {
            if !self.client_rings.iter().any(|(b, _)| *b == badge) {
                return Err(INPUT_E_REFUSED);
            }
            self.wakes.retain(|(b, _)| *b != badge);
            self.wakes.push((badge, cap));
            Ok(())
        }
        fn adopt_source_ring(&mut self, device: u32, cap: u64) -> Result<(), u64> {
            self.source_rings.retain(|(d, _)| *d != device);
            self.source_rings.push((device, cap));
            Ok(())
        }
        fn drop_source_ring(&mut self, device: u32) {
            self.source_rings.retain(|(d, _)| *d != device);
        }
        fn drain_source(&mut self, device: u32, out: &mut Vec<Event>) -> bool {
            match self.sources.iter_mut().find(|(d, _)| *d == device) {
                Some((_, recs)) => {
                    out.append(recs);
                    true
                }
                None => false,
            }
        }
        fn reply_list(&mut self, ids: &[u32]) -> u64 {
            self.replies.push(if ids.is_empty() { "list:empty" } else { "list:ids" });
            0x4000 + self.replies.len() as u64
        }
        fn reply_descriptor(&mut self, _desc: &DeviceDescriptor) -> u64 {
            self.replies.push("describe");
            0x4000 + self.replies.len() as u64
        }
        fn reply_state(&mut self, _state: &DeviceState) -> u64 {
            self.replies.push("state");
            0x4000 + self.replies.len() as u64
        }
    }

    const SRC: u64 = 0x5A5A_0001;
    const ADMIN: u64 = ROLE_SEAT_ADMIN;

    fn kbd_desc() -> DeviceDescriptor {
        let mut d = DeviceDescriptor::ZERO;
        d.classes = CLASS_KEYBOARD as u32;
        d.elements[0] = Element {
            usage: inputabi::usage::key::A,
            kind: KIND_KEY as u32,
            min: 0,
            max: 1,
            resolution: 0,
            unit: 0,
            slots: 0,
        };
        d.count = 1;
        d.name[..1].copy_from_slice(b"k");
        d
    }

    fn req(op: u64, tag: u64, a: u64, b: u64, caps: [u64; 4]) -> ([u64; 4], [u64; 4]) {
        ([op, tag, a, b], caps)
    }

    fn dispatch(
        server: &mut InputServer,
        world: &mut Fake,
        badge: u64,
        op: u64,
        tag: u64,
        a: u64,
        b: u64,
        caps: [u64; 4],
    ) -> ([u64; 4], [u64; 4]) {
        match server.dispatch(badge, &req(op, tag, a, b, caps).0, &caps, world) {
            Flow::Reply(data, caps) => (data, caps),
            Flow::Silent => panic!("a silent dispatch for op {op}"),
        }
    }

    fn register(server: &mut InputServer, world: &mut Fake) -> u32 {
        world.descriptors.push((0x91, kbd_desc()));
        let (data, _) = dispatch(
            server, world, SRC, INPUT_OP_REGISTER, 7, 0, 0, [0x91, 0x92, VOID, VOID],
        );
        assert_eq!(data, [7, INPUT_OK, 1, 0], "the first device is id 1");
        1
    }

    #[test]
    fn a_request_round_trips_through_the_generated_shapes() {
        let mut server = InputServer::new();
        let mut world = Fake::default();
        let id = register(&mut server, &mut world);
        // SEAT_ASSIGN: the conveyed owner cap's badge is adopted.
        world.badges.push((0x777, 0xBEEF));
        let (data, _) = dispatch(
            &mut server, &mut world, ADMIN, INPUT_OP_SEAT_ASSIGN, 9, 0, 0, [0x777, VOID, VOID, VOID],
        );
        assert_eq!(data, [9, INPUT_OK, 0, 0], "previous = none");
        // OPEN_SEAT on the owner badge (0xBEEF) with a ring cap.
        let (data, caps) = dispatch(
            &mut server, &mut world, 0xBEEF, INPUT_OP_OPEN_SEAT, 10, SEAT0, 0, [0x333, VOID, VOID, VOID],
        );
        assert_eq!(data, [10, INPUT_OK, 1, 0], "the epoch after one assign");
        assert_eq!(caps, [VOID, VOID, VOID, VOID]);
        assert!(world.client_rings.contains(&(0xBEEF, 0x333)));
        // SET_WAKE (2026-12-08): the open ring's badge installs its lane.
        let (data, caps) = req(INPUT_OP_SET_WAKE, 11, 0, 0, [0x444, VOID, VOID, VOID]);
        assert!(matches!(
            server.dispatch(0xBEEF, &data, &caps, &mut world),
            Flow::Reply([11, INPUT_OK, _, _], _)
        ));
        assert!(world.wakes.contains(&(0xBEEF, 0x444)));
        // A badge without a ring is refused.
        let (data, caps) = req(INPUT_OP_SET_WAKE, 12, 0, 0, [0x445, VOID, VOID, VOID]);
        assert!(matches!(
            server.dispatch(0xF00D, &data, &caps, &mut world),
            Flow::Reply([12, INPUT_E_REFUSED, _, _], _)
        ));
        // A kick: the source ring's records route to the owner's ring.
        world.sources.push((
            id,
            vec![Event {
                time_ns: 42,
                device: id,
                usage: inputabi::usage::key::A,
                value: 1,
                element: 0,
                slot: 0,
                flags: FLAG_FRAME_END as u32,
                seq: 0,
            }],
        ));
        let _ = server.dispatch(
            SRC,
            &req(INPUT_OP_EVENT_KICK, 0, id as u64, 0, [VOID; 4]).0,
            &[VOID; 4],
            &mut world,
        );
        assert_eq!(world.words.len(), 1);
        assert_eq!(world.words[0], (0xBEEF, Event {
            time_ns: 42,
            device: id,
            usage: inputabi::usage::key::A,
            value: 1,
            element: 0,
            slot: 0,
            flags: FLAG_FRAME_END as u32,
            seq: 1,
        }));
    }

    #[test]
    fn frameless_and_lied_requests_refuse() {
        let mut server = InputServer::new();
        let mut world = Fake::default();
        // An unknown op is E_BAD_OPCODE.
        let (data, _) = dispatch(&mut server, &mut world, 0xBEEF, 99, 3, 0, 0, [VOID; 4]);
        assert_eq!(data, [3, INPUT_E_BAD_OPCODE, 0, 0]);
        // OPEN_SEAT without a ring cap refuses.
        let (data, _) = dispatch(
            &mut server, &mut world, ROLE_SAS, INPUT_OP_OPEN_SEAT, 4, SEAT0, 0, [VOID; 4],
        );
        assert_eq!(data, [4, INPUT_E_REFUSED, 0, 0]);
        // A REGISTER whose descriptor frame lies.
        world.descriptors.push((0x91, kbd_desc()));
        let (data, _) = dispatch(
            &mut server, &mut world, SRC, INPUT_OP_REGISTER, 5, 0, 0, [0x99, 0x92, VOID, VOID],
        );
        assert_eq!(data, [5, INPUT_E_BAD_FRAME, 0, 0]);
        // A REGISTER without a ring cap.
        let (data, _) = dispatch(
            &mut server, &mut world, SRC, INPUT_OP_REGISTER, 6, 0, 0, [0x91, VOID, VOID, VOID],
        );
        assert_eq!(data, [6, INPUT_E_REFUSED, 0, 0]);
        // A SEAT_ASSIGN with a void cap.
        let (data, _) = dispatch(
            &mut server, &mut world, ADMIN, INPUT_OP_SEAT_ASSIGN, 7, 0, 0, [VOID; 4],
        );
        assert_eq!(data, [7, INPUT_E_BAD_FRAME, 0, 0]);
        // A lying kick (no source ring): dropped whole, no reply.
        assert_eq!(
            server.dispatch(
                SRC,
                &req(INPUT_OP_EVENT_KICK, 0, 9, 0, [VOID; 4]).0,
                &[VOID; 4],
                &mut world,
            ),
            Flow::Silent
        );
    }

    #[test]
    fn the_reply_frames_ride_the_cap_words() {
        let mut server = InputServer::new();
        let mut world = Fake::default();
        let id = register(&mut server, &mut world);
        world.badges.push((0x777, 0xBEEF));
        dispatch(&mut server, &mut world, ADMIN, INPUT_OP_SEAT_ASSIGN, 1, 0, 0, [0x777, VOID, VOID, VOID]);
        dispatch(
            &mut server, &mut world, 0xBEEF, INPUT_OP_OPEN_SEAT, 2, SEAT0, 0, [0x333, VOID, VOID, VOID],
        );
        // LIST: the count in words, the frame in caps[0].
        let (data, caps) = dispatch(
            &mut server, &mut world, 0xBEEF, INPUT_OP_LIST_DEVICES, 3, 0, 0, [VOID; 4],
        );
        assert_eq!(data, [3, INPUT_OK, 1, 0]);
        assert_ne!(caps[0], VOID);
        assert_eq!(world.replies.last().copied(), Some("list:ids"));
        // DESCRIBE and QUERY_STATE ride the same lane.
        let (data, caps) = dispatch(
            &mut server, &mut world, 0xBEEF, INPUT_OP_DESCRIBE, 4, id as u64, 0, [VOID; 4],
        );
        assert_eq!(data, [4, INPUT_OK, 0, 0]);
        assert_ne!(caps[0], VOID);
        let (data, caps) = dispatch(
            &mut server, &mut world, 0xBEEF, INPUT_OP_QUERY_STATE, 5, id as u64, 0, [VOID; 4],
        );
        assert_eq!(data, [5, INPUT_OK, 0, 0]);
        assert_ne!(caps[0], VOID);
        assert_eq!(world.replies.last().copied(), Some("state"));
    }

    #[test]
    fn set_output_and_kicks_route_through_the_core() {
        let mut server = InputServer::new();
        let mut world = Fake::default();
        // A keyboard with an LED element.
        let mut desc = kbd_desc();
        desc.count = 2;
        desc.elements[1] = Element {
            usage: inputabi::usage::led::CAPS_LOCK,
            kind: KIND_OUTPUT as u32,
            min: 0,
            max: 1,
            resolution: 0,
            unit: 0,
            slots: 0,
        };
        world.descriptors.push((0x91, desc));
        let (data, _) = dispatch(
            &mut server, &mut world, SRC, INPUT_OP_REGISTER, 7, 0, 0, [0x91, 0x92, VOID, VOID],
        );
        assert_eq!(data, [7, INPUT_OK, 1, 0]);
        let id = 1u32;
        world.badges.push((0x777, 0xBEEF));
        dispatch(&mut server, &mut world, ADMIN, INPUT_OP_SEAT_ASSIGN, 1, 0, 0, [0x777, VOID, VOID, VOID]);
        dispatch(
            &mut server, &mut world, 0xBEEF, INPUT_OP_OPEN_SEAT, 2, SEAT0, 0, [0x333, VOID, VOID, VOID],
        );
        // SET_OUTPUT: device<<32 | element.
        let word = ((id as u64) << 32) | 1;
        let (data, _) = dispatch(
            &mut server, &mut world, 0xBEEF, INPUT_OP_SET_OUTPUT, 3, word, 1, [VOID; 4],
        );
        assert_eq!(data, [3, INPUT_OK, 0, 0]);
        assert_eq!(world.outs, vec![(SRC, id, 1, 1)]);
        // SET_SAS through the combo frame.
        let mut combo = SasCombo::ZERO;
        combo.count = 1;
        combo.usages[0] = inputabi::usage::key::A;
        world.combos.push((0x55, combo));
        let (data, _) = dispatch(
            &mut server, &mut world, ADMIN, INPUT_OP_SET_SAS, 4, 0, 0, [0x55, VOID, VOID, VOID],
        );
        assert_eq!(data, [4, INPUT_OK, 0, 0]);
        // The kick now routes the reserved usage to the SAS holder.
        dispatch(
            &mut server, &mut world, ROLE_SAS, INPUT_OP_OPEN_SEAT, 5, SEAT0, 0, [0x44, VOID, VOID, VOID],
        );
        world.sources.push((
            id,
            vec![Event {
                time_ns: 1,
                device: id,
                usage: inputabi::usage::key::A,
                value: 1,
                element: 0,
                slot: 0,
                flags: FLAG_FRAME_END as u32,
                seq: 0,
            }],
        ));
        let _ = server.dispatch(
            SRC,
            &req(INPUT_OP_EVENT_KICK, 0, id as u64, 0, [VOID; 4]).0,
            &[VOID; 4],
            &mut world,
        );
        assert_eq!(world.words.len(), 1);
        assert_eq!(world.words[0].0, ROLE_SAS, "the reserved usage reached the holder only");
    }

    #[test]
    fn a_failed_open_returns_the_ring() {
        let mut server = InputServer::new();
        let mut world = Fake::default();
        // A stranger's OPEN_SEAT: the ring is adopted, then refused —
        // and dropped again.
        let (data, _) = dispatch(
            &mut server, &mut world, 0x1234, INPUT_OP_OPEN_SEAT, 8, SEAT0, 0, [0x333, VOID, VOID, VOID],
        );
        assert_eq!(data, [8, INPUT_E_PERM, 0, 0]);
        assert!(world.client_rings.is_empty(), "the refused open leaves no ring behind");
    }

    #[test]
    fn the_handler_shape_matches_the_loop() {
        use nomad::server::Handler;
        let mut server = InputServer::new();
        let mut world = Fake::default();
        {
            let mut handler = InputHandler { server: &mut server, world: &mut world };
            let reply = Handler::request(&mut handler, ADMIN, [INPUT_OP_LIST_DEVICES, 2, 0, 0], [VOID; 4]);
            // The admin is not a subscriber: E_PERM rides the words.
            match reply {
                nomad::server::Reply::Sync { r0, data, .. } => {
                    assert_eq!(r0, 0);
                    assert_eq!(data, [2, INPUT_E_PERM, 0, 0]);
                }
                other => panic!("a sync reply, not {other:?}"),
            }
        }
        // The notify branch eats a kick silently.
        let mut handler = InputHandler { server: &mut server, world: &mut world };
        Handler::notify(&mut handler, SRC, [INPUT_OP_EVENT_KICK, 0, 5, 0], [VOID; 4]);
    }
}
