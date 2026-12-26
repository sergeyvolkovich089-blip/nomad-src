//! The input server's core (INPUT.md §3–§6): the device registry, the
//! pressed-state bookkeeping, the router — owner, masked observers, the
//! SAS holder, exclusive grabs — the never-wait overflow discipline
//! and the seat hand-over frames. Every kernel effect sits behind three
//! seams ([`Sinks`], [`Clock`], [`Outputs`]), so the whole machine is
//! host-tested over recording fakes; the composition (the `boot`
//! feature's `main`) instantiates them over the real transport.
//!
//! # The routing rule, in one breath
//!
//! An event's usage is first matched against the **SAS combination**.
//! The SAS holder gets every press and release of the usages the combo
//! names. The press that *completes* the combo is **withheld**: it and
//! its release reach only the SAS holder, never the owner, an observer
//! or a grab (the user who presses the combination is guaranteed to
//! reach the real login screen, not a forgery). Pressed apart, the same
//! keys are ordinary: a desktop needs Ctrl, Alt and Delete. Everything
//! not withheld reaches the **grab holder** of the device, if one
//! stands (and then nobody else); otherwise the **owner** of the seat
//! and, in parallel, every **observer** whose pages mask admits the
//! usage's page. The keyboard and digitizer pages are never maskable in
//! (INPUT.md §5): an observer cannot watch a password being typed.
//!
//! # The stream number
//!
//! Every record the core delivers carries the device's own `seq` —
//! one number per incoming record, shared by every routed copy (it is
//! the *device's* stream, not the subscriber's). A consumer sees gaps
//! only when its own ring dropped, and the dropped record's shadow
//! arrives as [`FLAG_SYNC_LOST`] on the next one it lands.
//!
//! # The overflow discipline (never wait, D6)
//!
//! The server never blocks on a slow consumer. A full client ring
//! drops the record whole; the subscription is marked and the **next**
//! record it lands carries [`FLAG_SYNC_LOST`] — the consumer's cue to
//! re-sync through `QUERY_STATE`. A full *source* ring is the driver's
//! word: it stamps its own records [`FLAG_SYNC_LOST`], and the relay
//! forwards the flag to every routed copy.
//!
//! # The hand-over frames
//!
//! `SEAT_ASSIGN` gives the old owner one `FLAG_LEAVE` frame — a
//! synthetic release of every key it saw pressed, then the sentinel
//! record (device 0, usage 0, `LEAVE | FRAME_END`): the unmistakable
//! "the seat is gone" word, so a consumer with nothing pressed still
//! learns it left. The releases correct the *old owner's view* only —
//! the physical keys stay pressed in the state, and the new owner's
//! `OPEN_SEAT` answers with the seat's epoch and then delivers the
//! `FLAG_ENTER` frame: the pressed snapshot, one record per pressed
//! element, the last of each device closing its frame. No consumer
//! ever holds ghost presses; no new owner starts blind.
//!
//! # Identity is a badge
//!
//! The caller's cap badge names it (the transport's one rule). The
//! ABI pins the role words init mints the role caps with —
//! [`ROLE_SEAT_ADMIN`], [`ROLE_SAS`], [`ROLE_INJECT`] — while the
//! owner and the observers are table words: `SEAT_ASSIGN` adopts the
//! conveyed owner cap's badge, `MINT_OBSERVER` blesses the conveyed
//! cap's badge with a pages mask. A badge is exactly one role; the
//! reserved words are refused at mint time (a confused deputy cannot
//! forge a role by choosing a badge), and a *source* badge (the one
//! `OPEN_SOURCE`'s conveyed ref carries) is none of them — a driver
//! registers devices, it never subscribes to them.

use alloc::vec::Vec;
use inputabi::usage;

// The schema's INPUT_-prefixed words, under the names the design doc
// and this module speak (one alias block, not a thousand rewrites).
use inputabi::{
    INPUT_DEVICES_MAX as DEVICES_MAX,
    INPUT_FLAG_ENTER as FLAG_ENTER, INPUT_FLAG_FRAME_END as FLAG_FRAME_END,
    INPUT_FLAG_LEAVE as FLAG_LEAVE, INPUT_FLAG_SYNC_LOST as FLAG_SYNC_LOST,
    INPUT_FLAG_SYNTHETIC as FLAG_SYNTHETIC, INPUT_KIND_ABS as KIND_ABS, INPUT_KIND_KEY as KIND_KEY,
    INPUT_KIND_OUTPUT as KIND_OUTPUT, INPUT_KIND_SWITCH as KIND_SWITCH,
    INPUT_OBSERVERS_MAX as OBSERVERS_MAX, INPUT_OBSERVER_PAGE_NOMAD as OBSERVER_PAGE_NOMAD,
    INPUT_OBSERVER_PAGES_DEFAULT as OBSERVER_PAGES_DEFAULT, INPUT_ROLE_INJECT as ROLE_INJECT,
    INPUT_ROLE_OWNER as ROLE_OWNER, INPUT_ROLE_SAS as ROLE_SAS,
    INPUT_ROLE_SEAT_ADMIN as ROLE_SEAT_ADMIN, INPUT_SEAT0 as SEAT0, INPUT_VIRTUAL_MAX as VIRTUAL_MAX,
};
use inputabi::{DeviceDescriptor, DeviceState, Element, Event, SasCombo, StateValue};
// The statuses, opcodes and the VOID word, as generated.
use inputabi::*;

// The ops below take one `ctx` — the composition object, which is
// the sinks, the clock and the outputs relay all at once (the tests'
// fakes bundle the same way). A trait's worth of effects per call,
// never two borrows of one world.

// ---------------------------------------------------------------------------
// The seams
// ---------------------------------------------------------------------------

/// Where the routed events go: one record written into one
/// subscription's client ring, by the subscriber's badge. The core
/// never touches a frame — the composition writes the mapped
/// [`nomad::ring::EventFrame`]s, the tests record the words.
pub trait Sinks {
    /// Publish one record to `badge`'s ring. `false` means the ring was
    /// full — the event is dropped whole and the subscription is
    /// marked for a `FLAG_SYNC_LOST` on its next record.
    fn deliver(&mut self, badge: u64, ev: &Event) -> bool;
}

/// The clock that stamps synthetic records (ENTER/LEAVE frames,
/// releases).
pub trait Clock {
    fn now_ns(&mut self) -> u64;
}

/// The driver-plane relay for `SET_OUTPUT` (LEDs, vibration): the
/// composition sends the `OUTPUT` NOTIFY on the source's claimed
/// driver. Virtual devices have no driver — the core refuses before
/// the seam is asked.
pub trait Outputs {
    fn output(&mut self, source: u64, device: u32, element: u16, value: i32);
}

// ---------------------------------------------------------------------------
// The registry
// ---------------------------------------------------------------------------

/// One element record's capacity: the descriptor's own table size.
const ELEMENTS_MAX: usize = 160;
/// The `QUERY_STATE` frame's value-pair capacity.
const VALUES_MAX: usize = 128;

/// One registered device: the descriptor, the source that leads it, and
/// the live state the snapshots answer from.
pub struct DeviceRec {
    /// The server-assigned id (monotonic, never reused — INPUT.md §3).
    pub id: u32,
    /// The descriptor as the clients see it (`id` and `source` are the
    /// server's own words, never the registering driver's).
    pub desc: DeviceDescriptor,
    /// The leading source's badge — the conveyed ref `OPEN_SOURCE`
    /// minted, or the injector's role word for a virtual device.
    pub source: u64,
    /// A virtual source's device (CREATE_VIRTUAL): its events are
    /// stamped FLAG_SYNTHETIC on relay and it has no driver behind
    /// `SET_OUTPUT`.
    pub virtual_source: bool,
    /// `DEVICE_ENABLE`'s word: a disabled device's events are dropped
    /// at the door.
    pub enabled: bool,
    /// The pressed-keys bitmap over the descriptor's element indexes
    /// (KEY/BUTTON elements only).
    keys: [u8; ELEMENTS_MAX / 8],
    /// The pressed keys whose press completed the SAS combination: only
    /// the SAS holder knows of them (a subset of `keys`).
    withheld: [u8; ELEMENTS_MAX / 8],
    /// The ABS/SWITCH snapshot (one entry per value-holding element
    /// and slot; REL and OUTPUT elements hold no state).
    values: Vec<StateValue>,
    /// The device's stream number — every record the core delivers
    /// carries the next one.
    pub seq: u32,
}

impl DeviceRec {
    fn new(id: u32, desc: DeviceDescriptor, source: u64, virtual_source: bool) -> Self {
        let n = desc.count as usize;
        let mut values = Vec::new();
        for (i, e) in desc.elements[..n].iter().enumerate() {
            if e.kind as u64 != KIND_ABS && e.kind as u64 != KIND_SWITCH {
                continue;
            }
            let slots = e.slots.max(1) as usize;
            for slot in 0..slots {
                values.push(StateValue { element: i as u16, slot: slot as u16, value: e.min });
            }
        }
        DeviceRec {
            id,
            desc,
            source,
            virtual_source,
            enabled: true,
            keys: [0; ELEMENTS_MAX / 8],
            withheld: [0; ELEMENTS_MAX / 8],
            values,
            seq: 0,
        }
    }

    /// The element an index names, if it is one the descriptor has.
    fn element(&self, index: u16) -> Option<&Element> {
        let i = index as usize;
        if i < self.desc.count as usize {
            self.desc.elements.get(i)
        } else {
            None
        }
    }

    fn key_is_set(&self, index: usize) -> bool {
        self.keys[index / 8] & (1 << (index % 8)) != 0
    }

    fn set_key(&mut self, index: usize, down: bool) {
        if down {
            self.keys[index / 8] |= 1 << (index % 8);
        } else {
            self.keys[index / 8] &= !(1 << (index % 8));
            self.withheld[index / 8] &= !(1 << (index % 8));
        }
    }

    fn is_withheld(&self, index: usize) -> bool {
        self.withheld[index / 8] & (1 << (index % 8)) != 0
    }

    /// One event folded into the live state. Unknown element indexes
    /// and wrong-kind elements change nothing (the descriptor, not the
    /// driver, is the truth of what a device has).
    fn fold(&mut self, ev: &Event) {
        let Some(e) = self.element(ev.element) else { return };
        match e.kind as u64 {
            KIND_KEY => self.set_key(ev.element as usize, ev.value != 0),
            KIND_ABS | KIND_SWITCH => {
                if let Some(v) = self
                    .values
                    .iter_mut()
                    .find(|v| v.element == ev.element && v.slot == ev.slot)
                {
                    v.value = ev.value;
                }
            }
            _ => {}
        }
    }

    /// The `QUERY_STATE` record: the pressed bitmap over the
    /// descriptor's KEY/BUTTON element indexes and the ABS/SWITCH
    /// values. It says what the event stream says and no more: `admits`
    /// is the caller's mask by usage, and a withheld key is not told.
    pub fn state(&self, admits: impl Fn(u32) -> bool) -> DeviceState {
        let mut st = DeviceState::ZERO;
        st.device = self.id;
        st.key_bytes = (self.desc.count as usize).div_ceil(8) as u32;
        for (usage, element) in self.seen_pressed() {
            if admits(usage) {
                st.keys[element as usize / 8] |= 1 << (element % 8);
            }
        }
        let told = self.values.iter().filter(|v| admits(self.desc.elements[v.element as usize].usage));
        for (at, value) in told.take(VALUES_MAX).enumerate() {
            st.values[at] = *value;
            st.count = at as u32 + 1;
        }
        st
    }

    /// The pressed elements, `(usage, element)` in descriptor order.
    fn pressed(&self) -> impl Iterator<Item = (u32, u16)> + '_ {
        (0..self.desc.count as usize)
            .filter(move |&i| self.key_is_set(i))
            .map(move |i| (self.desc.elements[i].usage, i as u16))
    }

    /// The pressed elements the seat's viewers know of (the LEAVE and
    /// ENTER frames' material): all but the withheld ones.
    fn seen_pressed(&self) -> Vec<(u32, u16)> {
        self.pressed().filter(|&(_, i)| !self.is_withheld(i as usize)).collect()
    }
}

// ---------------------------------------------------------------------------
// The seat
// ---------------------------------------------------------------------------

/// What a subscriber is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The seat's owner: every routed event, the outputs' right, the
    /// grab right (v1: the right rides the owner's cap — INPUT.md §5).
    Owner,
    /// A masked observer: read-only events of the admitted pages only.
    Observer { pages: u64 },
    /// The SAS holder: only the usages of the secure combination.
    Sas,
}

/// One live client subscription (the badge is the identity; the ring
/// lives behind the [`Sinks`] seam).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subscription {
    pub badge: u64,
    pub role: Role,
    /// A record was dropped into this subscriber's ring; the next one
    /// it lands carries `FLAG_SYNC_LOST`.
    pub sync_lost: bool,
}

/// The one seat of v1 (D7: the word travels with the model).
pub struct Seat {
    /// `SEAT0`.
    pub word: u64,
    /// The assigned owner's badge (0 = none assigned yet).
    pub owner: u64,
    /// The owner-change counter — `OPEN_SEAT`'s reply word.
    pub epoch: u64,
    /// The new owner's ENTER frame waits for its OPEN_SEAT.
    pub pending_enter: bool,
    /// The blessed observer caps: badge -> pages mask (the mask is
    /// already server-sanitized: keyboard and digitizer pages never in).
    pub observers: Vec<(u64, u64)>,
    /// The standing exclusive grab.
    pub grab: Option<Grab>,
}

/// One standing exclusive grab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grab {
    /// The grabbed device.
    pub device: u32,
    /// The grabbing subscriber's badge.
    pub holder: u64,
}

// ---------------------------------------------------------------------------
// The core
// ---------------------------------------------------------------------------

/// The input server, entire: the registry, the seat, the SAS
/// combination. Constructed from the ABI's defaults; every op below is
/// one client/admin/driver-plane word, effects through the seams.
pub struct InputCore {
    /// The registry, in id order.
    pub devices: Vec<DeviceRec>,
    /// The next device id (monotonic, never reused).
    next_id: u32,
    /// The seat's model.
    pub seat: Seat,
    /// The SAS combination: the usages that must be down together.
    pub sas: Vec<u32>,
    /// The live subscriptions.
    pub subs: Vec<Subscription>,
}

/// Whether the badge is one of the seat owners' doors init mints: the
/// login screen's `iown`, and the desktop's with a word in the high half.
/// A door that lost the seat stays an owner's door: its holder is neither
/// a driver nor an observer.
const fn is_owner_door(badge: u64) -> bool {
    badge & 0xFFFF_FFFF == ROLE_OWNER
}

impl Default for InputCore {
    fn default() -> Self {
        Self::new()
    }
}

impl InputCore {
    /// The v1 world: one seat, the default SAS (Ctrl+Alt+Del, D4).
    pub fn new() -> Self {
        InputCore {
            devices: Vec::new(),
            next_id: 1,
            seat: Seat {
                word: SEAT0,
                owner: 0,
                epoch: 0,
                pending_enter: false,
                observers: Vec::new(),
                grab: None,
            },
            sas: usage::DEFAULT_SAS.to_vec(),
            subs: Vec::new(),
        }
    }

    // -- the identity resolution --------------------------------------

    /// What a caller's badge is. The pinned role words are recognized
    /// directly (init mints them per the ABI); the owner and the
    /// observers come from the tables. `None` is the admin or a
    /// stranger — the planes' own checks decide them.
    pub fn role_of(&self, badge: u64) -> Option<Role> {
        if badge == ROLE_SEAT_ADMIN {
            return None;
        }
        if badge == ROLE_SAS {
            return Some(Role::Sas);
        }
        if badge == self.seat.owner {
            return Some(Role::Owner);
        }
        self.seat
            .observers
            .iter()
            .find(|(b, _)| *b == badge)
            .map(|(_, pages)| Role::Observer { pages: *pages })
    }

    fn is_admin(&self, badge: u64) -> bool {
        badge == ROLE_SEAT_ADMIN
    }

    /// A source badge: a driver-plane identity only (never a client,
    /// never the admin — a source cannot subscribe to itself).
    fn is_source(&self, badge: u64) -> bool {
        badge != 0
            && badge != ROLE_SEAT_ADMIN
            && badge != ROLE_SAS
            && badge != ROLE_INJECT
            && !is_owner_door(badge)
            && self.role_of(badge).is_none()
    }

    fn is_subscribed(&self, badge: u64) -> bool {
        self.subs.iter().any(|s| s.badge == badge)
    }

    fn device(&self, id: u32) -> Option<&DeviceRec> {
        self.devices.iter().find(|d| d.id == id)
    }

    /// Whether a usage belongs to the SAS combination.
    fn in_sas(&self, u: u32) -> bool {
        self.sas.contains(&u)
    }

    /// Whether every usage of the SAS combination is down, on whatever
    /// devices.
    fn sas_complete(&self) -> bool {
        self.sas.iter().all(|&u| self.any_pressed(u))
    }

    /// The pages mask admits a usage's page (bit 63 is the nomad vendor
    /// page).
    fn pages_admit(mask: u64, u: u32) -> bool {
        let page = u >> 16;
        if page == u32::from(usage::VENDOR_NOMAD) {
            mask & OBSERVER_PAGE_NOMAD != 0
        } else {
            page < 63 && mask & (1 << page) != 0
        }
    }

    // -- the client plane ----------------------------------------------

    /// `OPEN_SEAT`: adopt the caller's ring as a subscription. The
    /// composition validates and maps the conveyed frame **before**
    /// this call — on `Ok` the ring behind the [`Sinks`] seam is the
    /// caller's delivery lane. A re-open replaces the caller's earlier
    /// subscription (a client that reopens after a `SEAT_ASSIGN` reads
    /// the epoch and knows it is a fresh world); the first owner-open
    /// after an assign delivers the ENTER frame.
    ///
    /// A seat nobody was assigned yet goes to the first holder of the
    /// `ROLE_OWNER` badge that opens it: only init mints that badge, so
    /// its holder is already init's choice. A session without a seat
    /// admin (the compositor's) needs no SEAT_ASSIGN.
    pub fn open_seat<Ctx: Sinks + Clock>(
        &mut self,
        badge: u64,
        seat: u64,
        ctx: &mut Ctx,
    ) -> Result<u64, u64> {
        if seat != self.seat.word {
            return Err(INPUT_E_NO_INSTANCE);
        }
        if self.seat.owner == 0 && badge == ROLE_OWNER {
            self.seat.owner = badge;
            self.seat.epoch += 1;
            self.seat.pending_enter = true;
        }
        let role = self.role_of(badge).ok_or(INPUT_E_PERM)?;
        self.subs.retain(|s| s.badge != badge);
        self.subs.push(Subscription { badge, role, sync_lost: false });
        let epoch = self.seat.epoch;
        if role == Role::Owner && self.seat.pending_enter {
            self.seat.pending_enter = false;
            self.enter_frame(badge, ctx);
        }
        Ok(epoch)
    }

    /// `LIST_DEVICES`: the caller's visible devices. The owner and the
    /// observers see the registry; the SAS holder sees nothing (its
    /// stream is the combination alone).
    pub fn list_devices(&self, badge: u64) -> Result<Vec<u32>, u64> {
        match self.role_of(badge) {
            Some(Role::Owner) | Some(Role::Observer { .. }) => Ok(self.devices.iter().map(|d| d.id).collect()),
            Some(Role::Sas) => Ok(Vec::new()),
            None => Err(INPUT_E_PERM),
        }
    }

    /// `DESCRIBE`: one device's descriptor.
    pub fn describe(&self, badge: u64, device: u32) -> Result<&DeviceDescriptor, u64> {
        match self.role_of(badge) {
            Some(Role::Owner) | Some(Role::Observer { .. }) => {}
            _ => return Err(INPUT_E_PERM),
        }
        self.device(device).map(|d| &d.desc).ok_or(INPUT_E_NO_INSTANCE)
    }

    /// `QUERY_STATE`: one device's pressed snapshot. The owner, an
    /// observer and the standing grab holder may read (it is how a
    /// `SYNC_LOST` consumer re-syncs).
    pub fn query_state(&self, badge: u64, device: u32) -> Result<DeviceState, u64> {
        // An observer learns here what its stream would have told it:
        // the keyboard must not be readable by asking again and again.
        let pages = match self.role_of(badge) {
            Some(Role::Owner) => None,
            Some(Role::Observer { pages }) => Some(pages),
            Some(Role::Sas) => return Err(INPUT_E_PERM),
            None if self.seat.grab.is_some_and(|g| g.device == device && g.holder == badge) => None,
            None => return Err(INPUT_E_PERM),
        };
        self.device(device)
            .map(|d| d.state(|usage| pages.is_none_or(|mask| Self::pages_admit(mask, usage))))
            .ok_or(INPUT_E_NO_INSTANCE)
    }

    /// `SET_OUTPUT` (LED, vibration): the owner or the standing grab
    /// holder of the device, on an OUTPUT-kind element. Virtual
    /// devices refuse (no driver behind them).
    pub fn set_output<O: Outputs>(
        &mut self,
        badge: u64,
        device: u32,
        element: u16,
        value: i32,
        outputs: &mut O,
    ) -> Result<(), u64> {
        let owner_ok = self.seat.owner == badge;
        let grab_ok = self
            .seat
            .grab
            .map(|g| g.device == device && g.holder == badge)
            .unwrap_or(false);
        if !owner_ok && !grab_ok {
            return Err(INPUT_E_PERM);
        }
        let rec = self.device(device).ok_or(INPUT_E_NO_INSTANCE)?;
        if rec.virtual_source {
            return Err(INPUT_E_REFUSED);
        }
        if rec.element(element).map(|e| e.kind as u64 != KIND_OUTPUT).unwrap_or(true) {
            return Err(INPUT_E_PERM);
        }
        let source = rec.source;
        outputs.output(source, device, element, value);
        Ok(())
    }

    /// `GRAB`: the owner claims one device's events exclusively. While
    /// the grab stands the device is the grabber's alone (observers
    /// lose it); the SAS reservation preempts the grab.
    pub fn grab(&mut self, badge: u64, device: u32) -> Result<(), u64> {
        if self.seat.owner != badge {
            return Err(INPUT_E_PERM);
        }
        if self.device(device).is_none() {
            return Err(INPUT_E_NO_INSTANCE);
        }
        if self.seat.grab.is_some() {
            return Err(INPUT_E_BUSY);
        }
        if !self.is_subscribed(badge) {
            return Err(INPUT_E_REFUSED);
        }
        self.seat.grab = Some(Grab { device, holder: badge });
        Ok(())
    }

    /// `UNGRAB`: the standing grab releases.
    pub fn ungrab(&mut self, badge: u64, device: u32) -> Result<(), u64> {
        match self.seat.grab {
            Some(g) if g.device == device && g.holder == badge => {
                self.seat.grab = None;
                Ok(())
            }
            Some(g) if g.device == device => Err(INPUT_E_PERM),
            _ => Err(INPUT_E_NO_INSTANCE),
        }
    }

    /// `CREATE_VIRTUAL` (INJECT): register a descriptor the injector
    /// leads. The injector's ring rides behind the seam as its own
    /// source ring (the composition attaches it before this call);
    /// the core records the device and holds the per-injector budget.
    pub fn create_virtual(&mut self, badge: u64, desc: DeviceDescriptor) -> Result<u32, u64> {
        if badge != ROLE_INJECT {
            return Err(INPUT_E_PERM);
        }
        if desc.id != 0 || desc.source != 0 {
            return Err(INPUT_E_BAD_FRAME);
        }
        self.validate_descriptor(&desc)?;
        let mine = self.devices.iter().filter(|d| d.source == badge).count();
        if mine >= VIRTUAL_MAX as usize {
            return Err(INPUT_E_LIMIT);
        }
        let (id, rec) = self.adopt(desc, badge, true);
        self.devices.push(rec);
        Ok(id)
    }

    /// The descriptor checks shared by REGISTER and CREATE_VIRTUAL:
    /// the count is in range, the name is NUL-terminated inside its
    /// field, the kinds are the known vocabulary and the ABS/SWITCH
    /// elements fit the state frame's 128 value pairs.
    fn validate_descriptor(&self, desc: &DeviceDescriptor) -> Result<(), u64> {
        let n = desc.count as usize;
        if n == 0 || n > ELEMENTS_MAX {
            return Err(INPUT_E_BAD_FRAME);
        }
        if desc.name.iter().all(|&b| b != 0) {
            return Err(INPUT_E_BAD_FRAME);
        }
        let mut pairs = 0usize;
        for e in &desc.elements[..n] {
            if e.kind as u64 > KIND_OUTPUT {
                return Err(INPUT_E_BAD_FRAME);
            }
            if e.kind as u64 == KIND_ABS || e.kind as u64 == KIND_SWITCH {
                pairs = pairs
                    .checked_add(e.slots.max(1) as usize)
                    .ok_or(INPUT_E_BAD_FRAME)?;
            }
        }
        if pairs > VALUES_MAX {
            return Err(INPUT_E_BAD_FRAME);
        }
        Ok(())
    }

    /// Assign the id, stamp the server's words into the descriptor.
    fn adopt(&mut self, mut desc: DeviceDescriptor, source: u64, virtual_source: bool) -> (u32, DeviceRec) {
        let id = self.next_id;
        self.next_id += 1;
        desc.id = id;
        desc.source = source;
        (id, DeviceRec::new(id, desc, source, virtual_source))
    }

    // -- the admin plane ------------------------------------------------

    /// `SEAT_ASSIGN`: hand the seat to the conveyed owner cap's badge.
    /// The old owner gets its LEAVE frame (releases plus the
    /// sentinel); the new owner's ENTER frame waits for its OPEN_SEAT.
    pub fn seat_assign<Ctx: Sinks + Clock>(
        &mut self,
        badge: u64,
        new_owner: u64,
        ctx: &mut Ctx,
    ) -> Result<u64, u64> {
        if !self.is_admin(badge) {
            return Err(INPUT_E_PERM);
        }
        if new_owner == 0 || new_owner == ROLE_SEAT_ADMIN || new_owner == ROLE_SAS || new_owner == ROLE_INJECT {
            return Err(INPUT_E_BAD_FRAME);
        }
        if self.seat.observers.iter().any(|(b, _)| *b == new_owner) {
            return Err(INPUT_E_BUSY);
        }
        let previous = self.seat.owner;
        if previous != 0 && self.is_subscribed(previous) {
            self.leave_frame(previous, ctx);
        }
        self.seat.owner = new_owner;
        self.seat.epoch += 1;
        self.seat.pending_enter = true;
        // The grab dies with the seat (INPUT.md §5: the right rides the
        // owner's cap) — the new owner starts with a free hand, never a
        // standing grab it cannot release.
        self.seat.grab = None;
        // The old owner's subscription dies with the seat: the ring
        // behind the seam is the composition's to reclaim.
        if previous != 0 {
            self.subs.retain(|s| s.badge != previous);
        }
        Ok(previous)
    }

    /// `MINT_OBSERVER`: bless the conveyed cap's badge with a pages
    /// mask. The reserved words are refused; the keyboard and
    /// digitizer pages are cleared from every mask, asked or not.
    pub fn mint_observer(&mut self, badge: u64, pages: u64, observer: u64) -> Result<u64, u64> {
        if !self.is_admin(badge) {
            return Err(INPUT_E_PERM);
        }
        if observer == 0
            || observer == ROLE_SEAT_ADMIN
            || observer == ROLE_SAS
            || observer == ROLE_INJECT
            || is_owner_door(observer)
            || observer == self.seat.owner
        {
            return Err(INPUT_E_BAD_FRAME);
        }
        if self.seat.observers.iter().any(|(b, _)| *b == observer) {
            return Err(INPUT_E_BUSY);
        }
        if self.seat.observers.len() >= OBSERVERS_MAX as usize {
            return Err(INPUT_E_LIMIT);
        }
        let mut mask = if pages == 0 { OBSERVER_PAGES_DEFAULT } else { pages };
        // The never-observable pages: keyboard (0x07) and digitizers
        // (0x0D) — cleared even when the admin asks for them.
        mask &= !(1 << u64::from(usage::pages::KEYBOARD));
        mask &= !(1 << u64::from(usage::pages::DIGITIZER));
        self.seat.observers.push((observer, mask));
        Ok(mask)
    }

    /// `DEVICE_ENABLE`: an admin drops or restores a device's stream.
    /// Disabling releases what the viewers saw pressed (synthetic,
    /// framed — no ghost presses outlive a mute).
    pub fn device_enable<Ctx: Sinks + Clock>(
        &mut self,
        badge: u64,
        device: u32,
        enable: u64,
        ctx: &mut Ctx,
    ) -> Result<(), u64> {
        if !self.is_admin(badge) {
            return Err(INPUT_E_PERM);
        }
        if self.device(device).is_none() {
            return Err(INPUT_E_NO_INSTANCE);
        }
        let enable = enable != 0;
        let rec = self.devices.iter_mut().find(|d| d.id == device).unwrap();
        let was = rec.enabled;
        rec.enabled = enable;
        if was && !enable {
            self.release_frame(device, ctx);
        }
        Ok(())
    }

    /// `SET_SAS`: change the reserved combination. Usages leaving the
    /// reservation while pressed get a synthetic release to the SAS
    /// holder (it saw the presses); usages entering it mid-press are
    /// documented honesty — the holder meets the release without the
    /// press (the combination match re-derives on the next full set).
    pub fn set_sas<Ctx: Sinks + Clock>(
        &mut self,
        badge: u64,
        combo: SasCombo,
        ctx: &mut Ctx,
    ) -> Result<(), u64> {
        if !self.is_admin(badge) {
            return Err(INPUT_E_PERM);
        }
        let n = combo.count as usize;
        if n == 0 || n > combo.usages.len() {
            return Err(INPUT_E_BAD_FRAME);
        }
        let usages = &combo.usages[..n];
        if usages.iter().any(|&u| u == 0) || usages.iter().any(|u| usages.iter().filter(|&&x| x == *u).count() > 1) {
            return Err(INPUT_E_BAD_FRAME);
        }
        // The leaving usages that are still pressed: release them to
        // the SAS holder before the reservation lifts. The state keeps
        // them pressed (the keys are physically down) — the owner that
        // never saw the press may later see an unbalanced release,
        // which the consumers' rule (a release of an unpressed key is
        // a no-op) already covers.
        if self.is_subscribed(ROLE_SAS) {
            let leaving: Vec<u32> = self
                .sas
                .iter()
                .copied()
                .filter(|&u| !usages.contains(&u) && self.any_pressed(u))
                .collect();
            for u in leaving {
                let (device, element) = self.holder_of(u).unwrap();
                self.synthetic(ROLE_SAS, device, u, 0, element, FLAG_FRAME_END, ctx);
            }
        }
        self.sas = usages.to_vec();
        Ok(())
    }

    // -- the driver plane ------------------------------------------------

    /// `REGISTER` (the driver plane, on the conveyed source ref): one
    /// device, its descriptor and source ring. The badge is the
    /// source's own (minted at `OPEN_SOURCE`).
    pub fn register(&mut self, badge: u64, desc: DeviceDescriptor) -> Result<u32, u64> {
        if !self.is_source(badge) {
            return Err(INPUT_E_PERM);
        }
        if desc.id != 0 || desc.source != 0 {
            return Err(INPUT_E_BAD_FRAME);
        }
        self.validate_descriptor(&desc)?;
        if self.devices.len() >= DEVICES_MAX as usize {
            return Err(INPUT_E_NO_MEMORY);
        }
        let (id, rec) = self.adopt(desc, badge, false);
        self.devices.push(rec);
        Ok(id)
    }

    /// `UNREGISTER` (the driver plane; an injector retires its own
    /// virtual devices the same way): the device is gone — its viewers
    /// get synthetic releases, its stream stops, a standing grab on it
    /// dies with it.
    pub fn unregister<Ctx: Sinks + Clock>(
        &mut self,
        badge: u64,
        device: u32,
        ctx: &mut Ctx,
    ) -> Result<(), u64> {
        let source = self.device(device).map(|d| d.source).ok_or(INPUT_E_NO_INSTANCE)?;
        if source != badge {
            return Err(INPUT_E_PERM);
        }
        self.release_frame(device, ctx);
        if let Some(g) = self.seat.grab {
            if g.device == device {
                self.seat.grab = None;
            }
        }
        self.devices.retain(|d| d.id != device);
        Ok(())
    }

    /// `EVENT_KICK` (driver) / `INJECT_KICK` (injector): records landed
    /// in the device's source ring. The composition drained them and
    /// hands them over one by one; the core folds, stamps and routes.
    /// A wrong badge's kick is a no-op (the honest NOTIFY answer —
    /// there is no reply lane to refuse on).
    pub fn event<Ctx: Sinks>(&mut self, badge: u64, device: u32, mut ev: Event, ctx: &mut Ctx) {
        let Some(rec) = self.devices.iter_mut().find(|d| d.id == device && d.source == badge) else {
            return;
        };
        if !rec.enabled {
            return;
        }
        // The descriptor, not the record's usage word, names the usage:
        // a driver cannot steer a record past an observer's mask or
        // into the SAS reservation by misnaming an element it never
        // registered. An element the descriptor does not have drops
        // the record whole (it is not a word the device can say).
        let Some(e) = rec.element(ev.element) else {
            return;
        };
        let usage = e.usage;
        if rec.virtual_source {
            // The server owns the SYNTHETIC word: the injector cannot
            // forge its events to look physical.
            ev.flags |= FLAG_SYNTHETIC as u32;
        }
        let key = ev.element as usize;
        let was_down = rec.key_is_set(key);
        let was_withheld = rec.is_withheld(key);
        rec.fold(&ev);
        let went_down = !was_down && rec.key_is_set(key);
        rec.seq = rec.seq.wrapping_add(1);
        // The record's own words (every routed copy shares them; only
        // the SYNC_LOST shadow is per subscription).
        let (value, element, slot, time, seq, flags) =
            (ev.value, ev.element, ev.slot, ev.time_ns, rec.seq, ev.flags);

        // The SAS first: its holder follows every usage of the combo.
        // The press that completes the combo, and all that key says
        // until it is up again, stops there: the grab, the owner and
        // the observers never learn of it.
        let mut withheld = was_withheld;
        if self.in_sas(usage) {
            self.deliver(ROLE_SAS, device, usage, value, element, slot, time, seq, flags, ctx);
            if went_down && self.sas_complete() {
                withheld = true;
                if let Some(rec) = self.devices.iter_mut().find(|d| d.id == device) {
                    rec.withheld[key / 8] |= 1 << (key % 8);
                }
            }
        }
        if withheld {
            return;
        }
        // The grab: the device is the grabber's alone.
        if let Some(g) = self.seat.grab {
            if g.device == device {
                self.deliver(g.holder, device, usage, value, element, slot, time, seq, flags, ctx);
                return;
            }
        }
        // The owner, then the observers.
        if self.seat.owner != 0 {
            self.deliver(self.seat.owner, device, usage, value, element, slot, time, seq, flags, ctx);
        }
        let observers: Vec<(u64, u64)> = self
            .subs
            .iter()
            .filter_map(|s| match s.role {
                Role::Observer { pages } if Self::pages_admit(pages, usage) => Some((s.badge, pages)),
                _ => None,
            })
            .collect();
        for (badge, _) in observers {
            self.deliver(badge, device, usage, value, element, slot, time, seq, flags, ctx);
        }
    }

    // -- the delivery lanes ----------------------------------------------

    /// One routed record: the incoming flags ride through (FRAME_END,
    /// SYNTHETIC, a source-side SYNC_LOST) with the per-subscription
    /// SYNC_LOST shadow added — then the sink. The seq comes with the
    /// record (one number per incoming event, every routed copy the
    /// same).
    #[allow(clippy::too_many_arguments)]
    fn deliver<Ctx: Sinks>(
        &mut self,
        badge: u64,
        device: u32,
        usage: u32,
        value: i32,
        element: u16,
        slot: u16,
        time: u64,
        seq: u32,
        flags_in: u32,
        ctx: &mut Ctx,
    ) {
        let Some(sub_ix) = self.subs.iter().position(|s| s.badge == badge) else {
            return;
        };
        let mut flags = flags_in;
        if self.subs[sub_ix].sync_lost {
            self.subs[sub_ix].sync_lost = false;
            flags |= FLAG_SYNC_LOST as u32;
        }
        let ev = Event { time_ns: time, device, usage, value, element, slot, flags, seq };
        if !ctx.deliver(badge, &ev) {
            self.subs[sub_ix].sync_lost = true;
        }
    }

    /// One synthetic record (ENTER/LEAVE frames, releases): the
    /// SYNTHETIC flag always rides, the seq is the device's own next.
    #[allow(clippy::too_many_arguments)]
    fn synthetic<Ctx: Sinks + Clock>(
        &mut self,
        badge: u64,
        device: u32,
        usage: u32,
        value: i32,
        element: u16,
        extra_flags: u64,
        ctx: &mut Ctx,
    ) {
        let time = ctx.now_ns();
        let seq = self
            .devices
            .iter_mut()
            .find(|d| d.id == device)
            .map(|d| {
                let s = d.seq.wrapping_add(1);
                d.seq = s;
                s
            })
            .unwrap_or(0);
        let ev = Event {
            time_ns: time,
            device,
            usage,
            value,
            element,
            slot: 0,
            flags: (FLAG_SYNTHETIC | extra_flags) as u32,
            seq,
        };
        if let Some(sub) = self.subs.iter_mut().find(|s| s.badge == badge) {
            if !ctx.deliver(badge, &ev) {
                sub.sync_lost = true;
            }
        }
    }

    /// The LEAVE frame: a synthetic release of every key the old owner
    /// saw (a withheld one never reached it), one device frame
    /// each, then the sentinel record (device 0, usage 0,
    /// `LEAVE | FRAME_END`) — the "the seat is gone" word. The
    /// releases correct the leaving owner's *view*; the state keeps
    /// the keys pressed for the entering owner's snapshot.
    fn leave_frame<Ctx: Sinks + Clock>(&mut self, owner: u64, ctx: &mut Ctx) {
        let snapshot: Vec<(u32, Vec<(u32, u16)>)> =
            self.devices.iter().map(|d| (d.id, d.seen_pressed())).collect();
        for (device, pressed) in snapshot {
            let total = pressed.len();
            for (at, (usage, element)) in pressed.into_iter().enumerate() {
                let extra = if at + 1 == total { FLAG_FRAME_END } else { 0 };
                self.synthetic(owner, device, usage, 0, element, FLAG_LEAVE | extra, ctx);
            }
        }
        // The sentinel: device 0, usage 0 — unmistakably not a device
        // record; the frame the leaving owner can wait for.
        let ev = Event {
            time_ns: ctx.now_ns(),
            device: 0,
            usage: 0,
            value: 0,
            element: 0,
            slot: 0,
            flags: (FLAG_SYNTHETIC | FLAG_LEAVE | FLAG_FRAME_END) as u32,
            seq: 0,
        };
        ctx.deliver(owner, &ev);
    }

    /// The ENTER frame: the pressed snapshot — one record per pressed
    /// element of each device the owner sees (a grabbed device is the
    /// grabber's; a withheld key is the SAS holder's), each
    /// device's last record closing its frame.
    fn enter_frame<Ctx: Sinks + Clock>(&mut self, owner: u64, ctx: &mut Ctx) {
        let grabbed = self.seat.grab.map(|g| g.device);
        let snapshot: Vec<(u32, Vec<(u32, u16)>)> = self
            .devices
            .iter()
            .filter(|d| Some(d.id) != grabbed)
            .map(|d| (d.id, d.seen_pressed()))
            .collect();
        for (device, pressed) in snapshot {
            let total = pressed.len();
            for (at, (usage, element)) in pressed.into_iter().enumerate() {
                let extra = if at + 1 == total { FLAG_FRAME_END } else { 0 };
                self.synthetic(owner, device, usage, 1, element, FLAG_ENTER | extra, ctx);
            }
        }
    }

    /// The releases of one device's pressed keys to everyone who saw
    /// them pressed (UNREGISTER, DEVICE_ENABLE 0): the same targets
    /// the routing would pick, each target's last record closing its
    /// frame — and the state clears (the device will never release
    /// them itself).
    fn release_frame<Ctx: Sinks + Clock>(&mut self, device: u32, ctx: &mut Ctx) {
        let Some(rec) = self.device(device) else { return };
        let pressed: Vec<(u32, u16)> = rec.pressed().collect();
        let seen = rec.seen_pressed();
        let mut frames: Vec<(u64, Vec<(u32, u16)>)> = Vec::new();
        frames.push((ROLE_SAS, pressed.iter().copied().filter(|&(u, _)| self.in_sas(u)).collect()));
        match self.seat.grab {
            Some(g) if g.device == device => frames.push((g.holder, seen)),
            _ => {
                for sub in &self.subs {
                    if let Role::Observer { pages } = sub.role {
                        frames.push((sub.badge, seen.iter().copied().filter(|&(u, _)| Self::pages_admit(pages, u)).collect()));
                    }
                }
                frames.push((self.seat.owner, seen));
            }
        }
        frames.retain(|(badge, _)| self.is_subscribed(*badge));
        for (badge, keys) in frames {
            for (at, &(usage, element)) in keys.iter().enumerate() {
                let extra = if at + 1 == keys.len() { FLAG_FRAME_END } else { 0 };
                self.synthetic(badge, device, usage, 0, element, extra, ctx);
            }
        }
        if let Some(rec) = self.devices.iter_mut().find(|d| d.id == device) {
            for (_, element) in pressed {
                rec.set_key(element as usize, false);
            }
        }
    }

    /// The device and element that holds a usage pressed, if any (the
    /// SET_SAS edge's material).
    fn holder_of(&self, usage: u32) -> Option<(u32, u16)> {
        for d in &self.devices {
            for i in 0..d.desc.count as usize {
                if d.key_is_set(i) && d.desc.elements[i].usage == usage {
                    return Some((d.id, i as u16));
                }
            }
        }
        None
    }

    /// Whether any device holds a usage pressed.
    fn any_pressed(&self, usage: u32) -> bool {
        self.holder_of(usage).is_some()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec;

    use inputabi::{
        INPUT_CLASS_KEYBOARD as CLASS_KEYBOARD, INPUT_CLASS_POINTER as CLASS_POINTER,
        INPUT_CLASS_TOUCHSCREEN as CLASS_TOUCHSCREEN, INPUT_KIND_REL as KIND_REL,
    };

    /// A keyboard-ish descriptor: Left Ctrl, Left Alt, Delete, A, and
    /// a relative X axis.
    fn kbd() -> DeviceDescriptor {
        let mut d = DeviceDescriptor::ZERO;
        d.classes = CLASS_KEYBOARD as u32;
        let rows: [(u32, u64); 5] = [
            (usage::key::LEFT_CTRL, KIND_KEY),
            (usage::key::LEFT_ALT, KIND_KEY),
            (usage::key::DELETE, KIND_KEY),
            (usage::key::A, KIND_KEY),
            (usage::gd::X, KIND_REL),
        ];
        for (i, (u, k)) in rows.iter().enumerate() {
            d.elements[i] = Element {
                usage: *u,
                kind: *k as u32,
                min: 0,
                max: 1,
                resolution: 0,
                unit: 0,
                slots: 0,
            };
        }
        d.count = rows.len() as u32;
        d.name[..7].copy_from_slice(b"test-kb");
        d
    }

    /// A pointer-ish descriptor: a button and two absolute axes.
    fn ptr() -> DeviceDescriptor {
        let mut d = DeviceDescriptor::ZERO;
        d.classes = CLASS_POINTER as u32;
        let rows: [(u32, u64); 3] = [
            (usage::button::PRIMARY, KIND_KEY),
            (usage::gd::X, KIND_ABS),
            (usage::gd::Y, KIND_ABS),
        ];
        for (i, (u, k)) in rows.iter().enumerate() {
            d.elements[i] = Element {
                usage: *u,
                kind: *k as u32,
                min: 0,
                max: if *k == KIND_ABS { 1023 } else { 1 },
                resolution: 0,
                unit: 0,
                slots: 0,
            };
        }
        d.count = rows.len() as u32;
        d.name[..7].copy_from_slice(b"test-ms");
        d
    }

    /// The bundled fake: the clock, the delivery tape and the outputs
    /// relay in one object (the composition's own shape).
    #[derive(Default)]
    struct World {
        words: Vec<(u64, Event)>,
        full_for: Vec<u64>,
        outs: Vec<(u64, u32, u16, i32)>,
        now: u64,
    }

    impl Sinks for World {
        fn deliver(&mut self, badge: u64, ev: &Event) -> bool {
            if self.full_for.contains(&badge) {
                return false;
            }
            self.words.push((badge, *ev));
            true
        }
    }

    impl Clock for World {
        fn now_ns(&mut self) -> u64 {
            self.now += 1_000;
            self.now
        }
    }

    impl Outputs for World {
        fn output(&mut self, source: u64, device: u32, element: u16, value: i32) {
            self.outs.push((source, device, element, value));
        }
    }

    impl World {
        fn of(&self, badge: u64) -> Vec<Event> {
            self.words.iter().filter(|(b, _)| *b == badge).map(|(_, e)| *e).collect()
        }

        /// What a subscriber heard, as `(element, value)`.
        fn said(&self, badge: u64) -> Vec<(u16, i32)> {
            self.of(badge).iter().map(|e| (e.element, e.value)).collect()
        }
    }

    const SRC: u64 = 0x5A5A_0001;
    const ADMIN: u64 = ROLE_SEAT_ADMIN;

    fn world() -> (InputCore, World) {
        (InputCore::new(), World::default())
    }

    fn ev(device: u32, element: u16, value: i32, end: bool) -> Event {
        Event {
            time_ns: 5,
            device,
            usage: 0,
            value,
            element,
            slot: 0,
            flags: if end { FLAG_FRAME_END as u32 } else { 0 },
            seq: 0,
        }
    }

    fn open(core: &mut InputCore, world: &mut World, badge: u64) {
        core.open_seat(badge, SEAT0, world).expect("open");
    }

    #[test]
    fn the_registration_pipeline() {
        let (mut core, mut world) = world();
        // The source registers its keyboard.
        let id = core.register(SRC, kbd()).expect("register");
        assert_eq!(id, 1, "ids start at 1");
        assert!(core.describe(SRC, id).is_err(), "a source badge is no client identity");
        // The injector cannot pose as a driver source (its events would
        // not be stamped SYNTHETIC).
        assert_eq!(core.register(ROLE_INJECT, kbd()), Err(INPUT_E_PERM));
        // The owner path: assign, open, describe.
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).expect("assign");
        open(&mut core, &mut world, ROLE_OWNER);
        let desc = core.describe(ROLE_OWNER, id).expect("describe");
        assert_eq!(desc.id, id);
        assert_eq!(desc.source, SRC, "the server stamped its source word");
        // A bad descriptor is refused whole.
        let mut bad = kbd();
        bad.count = 161;
        assert_eq!(core.register(SRC + 1, bad), Err(INPUT_E_BAD_FRAME));
        let mut no_nul = kbd();
        no_nul.name = [0x41; 64];
        assert_eq!(core.register(SRC + 1, no_nul), Err(INPUT_E_BAD_FRAME));
    }

    #[test]
    fn a_vacant_seat_goes_to_the_owner_badge_and_an_assigned_one_does_not() {
        let (mut core, mut world) = world();
        // A stranger and the SAS holder never become the owner.
        assert_eq!(core.open_seat(0xBEEF, SEAT0, &mut world), Err(INPUT_E_PERM));
        open(&mut core, &mut world, ROLE_SAS);
        assert_eq!(core.seat.owner, 0);
        assert_eq!(core.open_seat(ROLE_OWNER, SEAT0, &mut world), Ok(1));
        let id = core.register(SRC, kbd()).unwrap();
        core.event(SRC, id, ev(id, 3, 1, true), &mut world);
        assert!(world.of(ROLE_OWNER).iter().any(|e| e.value == 1));
        // The admin moves the seat: the badge alone does not take it back.
        core.seat_assign(ADMIN, 0xBEEF, &mut world).unwrap();
        assert_eq!(core.open_seat(ROLE_OWNER, SEAT0, &mut world), Err(INPUT_E_PERM));
    }

    #[test]
    fn the_owner_sees_the_stream_and_the_seq_advances() {
        let (mut core, mut world) = world();
        let id = core.register(SRC, kbd()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        // 'A' down, 'A' up (element 3).
        core.event(SRC, id, ev(id, 3, 1, false), &mut world);
        core.event(SRC, id, ev(id, 3, 0, true), &mut world);
        let got = world.of(ROLE_OWNER);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].value, 1);
        assert_eq!(got[0].seq, 1, "the server's own stream numbering");
        assert_eq!(got[1].seq, 2);
        assert_ne!(got[1].flags & FLAG_FRAME_END as u32, 0);
        // The state folded: QUERY_STATE says 'A' is not pressed.
        let st = core.query_state(ROLE_OWNER, id).unwrap();
        assert_eq!(st.device, id);
        assert_eq!(st.keys[3 / 8] >> (3 % 8) & 1, 0, "'A' released");
    }

    #[test]
    fn the_press_that_completes_the_sas_reaches_its_holder_only() {
        let (mut core, mut world) = world();
        let id = core.register(SRC, kbd()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        open(&mut core, &mut world, ROLE_SAS);
        // The whole combo: Left Ctrl (0), Left Alt (1), Delete (2).
        for e in [0, 1, 2] {
            core.event(SRC, id, ev(id, e, 1, false), &mut world);
        }
        core.event(SRC, id, ev(id, 3, 1, true), &mut world); // 'A'
        // The owner saw everything but Delete, and cannot ask for it
        // either; the SAS holder saw the combo and nothing else.
        assert_eq!(world.said(ROLE_OWNER), [(0, 1), (1, 1), (3, 1)]);
        assert_eq!(world.said(ROLE_SAS), [(0, 1), (1, 1), (2, 1)]);
        assert_eq!(core.query_state(ROLE_OWNER, id).unwrap().keys[0], 0b1011);
        // A repeated press and the release of the withheld key stay
        // withheld; the keys the owner saw go up for it.
        world.words.clear();
        for (e, value) in [(2, 1), (2, 0), (0, 0), (1, 0)] {
            core.event(SRC, id, ev(id, e, value, true), &mut world);
        }
        assert_eq!(world.said(ROLE_OWNER), [(0, 0), (1, 0)]);
        assert_eq!(world.said(ROLE_SAS), [(2, 1), (2, 0), (0, 0), (1, 0)]);
    }

    #[test]
    fn the_keys_of_the_sas_are_ordinary_apart() {
        let (mut core, mut world) = world();
        let id = core.register(SRC, kbd()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        // Ctrl+A, then Delete, then Ctrl+Delete: a desktop's shortcuts.
        let typed = [(0, 1), (3, 1), (3, 0), (0, 0), (2, 1), (2, 0), (0, 1), (2, 1), (2, 0), (0, 0)];
        for (e, value) in typed {
            core.event(SRC, id, ev(id, e, value, true), &mut world);
        }
        assert_eq!(world.said(ROLE_OWNER), typed);
    }

    #[test]
    fn the_sas_completes_in_any_order_and_across_keyboards() {
        let (mut core, mut world) = world();
        let one = core.register(SRC, kbd()).unwrap();
        let two = core.register(SRC + 1, kbd()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        // Delete first, on the other keyboard; Left Alt completes.
        core.event(SRC + 1, two, ev(two, 2, 1, true), &mut world);
        core.event(SRC, one, ev(one, 0, 1, true), &mut world);
        core.event(SRC, one, ev(one, 1, 1, true), &mut world);
        // Delete repeats while the combo is down: the owner saw it go
        // down, so it hears the rest of it.
        core.event(SRC + 1, two, ev(two, 2, 1, true), &mut world);
        core.event(SRC + 1, two, ev(two, 2, 0, true), &mut world);
        assert_eq!(world.said(ROLE_OWNER), [(2, 1), (0, 1), (2, 1), (2, 0)]);
        // The next Delete completes the combo again.
        core.event(SRC + 1, two, ev(two, 2, 1, true), &mut world);
        assert_eq!(world.of(ROLE_OWNER).len(), 4);
        // Unplugged with both in hand: the owner is told of Ctrl, not of
        // the Alt it never saw.
        world.words.clear();
        core.unregister(SRC, one, &mut world).unwrap();
        assert_eq!(world.said(ROLE_OWNER), [(0, 0)]);
    }

    #[test]
    fn an_observer_cannot_ask_for_what_it_may_not_see() {
        let (mut core, mut world) = world();
        let kbd_id = core.register(SRC, kbd()).unwrap();
        let ptr_id = core.register(SRC + 1, ptr()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        core.mint_observer(ADMIN, 1 << 9 /* Button page */, 0x9001).unwrap();
        core.event(SRC, kbd_id, ev(kbd_id, 3, 1, true), &mut world);
        core.event(SRC + 1, ptr_id, ev(ptr_id, 0, 1, true), &mut world);
        core.event(SRC + 1, ptr_id, ev(ptr_id, 1, 700, true), &mut world);
        assert_eq!(core.query_state(ROLE_OWNER, kbd_id).unwrap().keys[0], 0b1000);
        assert_eq!(core.query_state(0x9001, kbd_id).unwrap().keys[0], 0, "no password by asking");
        let seen = core.query_state(0x9001, ptr_id).unwrap();
        assert_eq!((seen.keys[0], seen.count), (1, 0), "the button, not the axes");
        assert_eq!(core.query_state(ROLE_OWNER, ptr_id).unwrap().count, 2);
    }

    #[test]
    fn observers_are_masked_and_never_see_keyboards() {
        let (mut core, mut world) = world();
        let kbd_id = core.register(SRC, kbd()).unwrap();
        let ptr_id = core.register(SRC + 1, ptr()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        // The admin blesses an observer asking for everything.
        let mask = core.mint_observer(ADMIN, u64::MAX, 0x9001).unwrap();
        assert_eq!(mask & (1 << u64::from(usage::pages::KEYBOARD)), 0, "the keyboard page is cleared");
        assert_eq!(mask & (1 << u64::from(usage::pages::DIGITIZER)), 0, "the digitizer page is cleared");
        assert_ne!(mask & (1 << 1), 0, "the asked-for GD page stands");
        assert_ne!(mask & (1 << 9), 0, "the asked-for Button page stands");
        open(&mut core, &mut world, 0x9001);
        // A key press on the keyboard: the owner sees it, the observer
        // does not.
        core.event(SRC, kbd_id, ev(kbd_id, 3, 1, true), &mut world);
        assert_eq!(world.of(0x9001).len(), 0, "the keyboard page never reaches observers");
        assert_eq!(world.of(ROLE_OWNER).len(), 1);
        // A pointer button (Button page 0x09): both see it.
        core.event(SRC + 1, ptr_id, ev(ptr_id, 0, 1, true), &mut world);
        assert_eq!(world.of(0x9001).len(), 1, "the button page passes the mask");
        // The default mask: system + consumer + the nomad page — the
        // pointer's buttons do not pass it.
        let def = core.mint_observer(ADMIN, 0, 0x9002).unwrap();
        assert_eq!(def, OBSERVER_PAGES_DEFAULT);
        // The device list is the owner's and the observer's; the SAS
        // holder's is empty.
        let ids = core.list_devices(0x9001).unwrap();
        assert_eq!(ids, vec![kbd_id, ptr_id]);
        assert!(core.list_devices(ROLE_SAS).unwrap().is_empty());
        // The reserved words are not mintable.
        assert_eq!(core.mint_observer(ADMIN, 0, ROLE_SAS), Err(INPUT_E_BAD_FRAME));
        assert_eq!(core.mint_observer(ADMIN, 0, ROLE_OWNER), Err(INPUT_E_BAD_FRAME));
    }

    /// The login screen (`iown`) lends the seat to a desktop
    /// (`iown | 1 << 32`) and takes it back.
    #[test]
    fn a_desktop_that_lost_the_seat_has_nothing_left() {
        const DESKTOP: u64 = ROLE_OWNER | 1 << 32;
        let (mut core, mut world) = world();
        let id = core.register(SRC, kbd()).unwrap();
        // The seat is nobody's yet: only the login screen may take it.
        assert_eq!(core.open_seat(DESKTOP, SEAT0, &mut world), Err(INPUT_E_PERM));
        open(&mut core, &mut world, ROLE_OWNER);
        assert_eq!(core.seat_assign(DESKTOP, DESKTOP, &mut world), Err(INPUT_E_PERM));
        core.seat_assign(ADMIN, DESKTOP, &mut world).unwrap();
        open(&mut core, &mut world, DESKTOP);
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        world.words.clear();
        core.event(SRC, id, ev(id, 3, 1, true), &mut world);
        assert_eq!((world.of(DESKTOP).len(), world.of(ROLE_OWNER).len()), (0, 1), "the password's keys");
        assert_eq!(core.open_seat(DESKTOP, SEAT0, &mut world), Err(INPUT_E_PERM));
        assert!(core.query_state(DESKTOP, id).is_err());
        assert!(core.describe(DESKTOP, id).is_err());
        // Its door is no way to type into the login screen, nor to listen.
        assert_eq!(core.register(DESKTOP, kbd()), Err(INPUT_E_PERM));
        assert_eq!(core.mint_observer(ADMIN, 0, DESKTOP), Err(INPUT_E_BAD_FRAME));
    }

    #[test]
    fn the_seat_handover_frames() {
        let (mut core, mut world) = world();
        let id = core.register(SRC, kbd()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        // Hold Left Ctrl and 'A'.
        core.event(SRC, id, ev(id, 0, 1, false), &mut world);
        core.event(SRC, id, ev(id, 3, 1, true), &mut world);
        world.words.clear();
        // The hand-over: the old owner gets LEAVE releases + sentinel;
        // the new badge (0x77) opens and gets ENTER.
        core.seat_assign(ADMIN, 0x77, &mut world).unwrap();
        let leave = world.of(ROLE_OWNER);
        // Both are released, the sentinel comes last.
        assert_eq!(leave.len(), 3, "two releases + the sentinel");
        assert_eq!((leave[0].usage, leave[0].value), (usage::key::LEFT_CTRL, 0));
        assert_eq!((leave[1].usage, leave[1].value), (usage::key::A, 0));
        assert_ne!(leave[0].flags & FLAG_LEAVE as u32, 0);
        assert_eq!(leave[0].flags & FLAG_FRAME_END as u32, 0);
        assert_ne!(leave[1].flags & FLAG_FRAME_END as u32, 0, "the last release closes the frame");
        let sentinel = leave[2];
        assert_eq!((sentinel.device, sentinel.usage), (0, 0));
        assert_eq!(
            sentinel.flags & (FLAG_LEAVE | FLAG_FRAME_END) as u32,
            (FLAG_LEAVE | FLAG_FRAME_END) as u32
        );
        // The new owner opens: the epoch bumped, the ENTER frame rides.
        let epoch = core.open_seat(0x77, SEAT0, &mut world).unwrap();
        assert_eq!(epoch, 2, "one assign since the boot one");
        // The grab died with the seat: the new owner's grab stands.
        core.grab(0x77, id).expect("the grab right travelled with the seat");
        core.ungrab(0x77, id).unwrap();
        let enter = world.of(0x77);
        assert_eq!(enter.len(), 2);
        assert_eq!((enter[0].usage, enter[0].value), (usage::key::LEFT_CTRL, 1));
        assert_eq!((enter[1].usage, enter[1].value), (usage::key::A, 1));
        assert_ne!(enter[1].flags & FLAG_ENTER as u32, 0);
        assert_ne!(enter[1].flags & FLAG_FRAME_END as u32, 0);
        // The physical keys stayed pressed in the state: the release
        // event for 'A' still routes to the new owner.
        world.words.clear();
        core.event(SRC, id, ev(id, 3, 0, true), &mut world);
        assert_eq!(world.of(ROLE_OWNER).len(), 0, "the old owner's subscription is gone");
        assert_eq!(world.of(0x77).len(), 1);
    }

    #[test]
    fn a_full_ring_drops_whole_and_marks_sync_lost() {
        let (mut core, mut world) = world();
        let id = core.register(SRC, kbd()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        world.full_for.push(ROLE_OWNER);
        // Dropped whole: no record, no half-write.
        core.event(SRC, id, ev(id, 3, 1, true), &mut world);
        assert_eq!(world.of(ROLE_OWNER).len(), 0);
        // The next one lands with SYNC_LOST.
        world.full_for.clear();
        core.event(SRC, id, ev(id, 3, 0, true), &mut world);
        let got = world.of(ROLE_OWNER);
        assert_eq!(got.len(), 1);
        assert_ne!(got[0].flags & FLAG_SYNC_LOST as u32, 0, "the dropped record's shadow");
        // A source-side SYNC_LOST (the driver's word) relays through.
        core.event(
            SRC,
            id,
            Event { flags: FLAG_SYNC_LOST as u32 | FLAG_FRAME_END as u32, ..ev(id, 3, 0, true) },
            &mut world,
        );
        assert_ne!(world.of(ROLE_OWNER).last().unwrap().flags & FLAG_SYNC_LOST as u32, 0);
    }

    #[test]
    fn the_grab_is_exclusive_for_observers() {
        let (mut core, mut world) = world();
        let ptr_id = core.register(SRC, ptr()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        core.mint_observer(ADMIN, 1 << 9 /* Button page */, 0x9001).unwrap();
        open(&mut core, &mut world, 0x9001);
        // The owner grabs the pointer.
        core.grab(ROLE_OWNER, ptr_id).unwrap();
        // The observer cannot see the grabbed device's events...
        core.event(SRC, ptr_id, ev(ptr_id, 0, 1, true), &mut world);
        assert_eq!(world.of(0x9001).len(), 0, "exclusivity");
        assert_eq!(world.of(ROLE_OWNER).len(), 1, "the grabber still sees its stream");
        // ... and the SAS preempts a grab: Delete, the key that
        // completes the combo, does not reach the grabber.
        open(&mut core, &mut world, ROLE_SAS);
        let kbd_id = core.register(SRC + 5, kbd()).unwrap();
        core.ungrab(ROLE_OWNER, ptr_id).unwrap();
        core.grab(ROLE_OWNER, kbd_id).unwrap();
        for e in [0, 1, 2] {
            core.event(SRC + 5, kbd_id, ev(kbd_id, e, 1, true), &mut world);
        }
        assert_eq!(world.of(ROLE_OWNER).len(), 3, "the button, Ctrl and Alt");
        assert_eq!(world.of(ROLE_SAS).len(), 3);
        core.ungrab(ROLE_OWNER, kbd_id).unwrap();
        core.grab(ROLE_OWNER, ptr_id).unwrap();
        // A second grab refuses; a spent grab cannot release again.
        assert_eq!(core.grab(ROLE_OWNER, kbd_id), Err(INPUT_E_BUSY));
        core.ungrab(ROLE_OWNER, ptr_id).unwrap();
        assert_eq!(core.ungrab(ROLE_OWNER, ptr_id), Err(INPUT_E_NO_INSTANCE));
        // Ungrabbed: the observer sees the pointer's button again (the
        // mask admits the Button page only — the X axis stays the
        // owner's).
        core.event(SRC, ptr_id, ev(ptr_id, 0, 1, true), &mut world);
        assert_eq!(world.of(0x9001).len(), 1);
    }

    #[test]
    fn virtual_sources_are_synthetic_and_budgeted() {
        let (mut core, mut world) = world();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        // Only the injector role may create.
        assert_eq!(core.create_virtual(0x1234, kbd()), Err(INPUT_E_PERM));
        let v = core.create_virtual(ROLE_INJECT, kbd()).unwrap();
        // The virtual device's events reach the owner, SYNTHETIC — the
        // injector cannot forge the flag off.
        core.event(ROLE_INJECT, v, ev(v, 3, 1, true), &mut world);
        let got = world.of(ROLE_OWNER);
        assert_eq!(got.len(), 1);
        assert_ne!(got[0].flags & FLAG_SYNTHETIC as u32, 0, "the server owns the SYNTHETIC word");
        // The injector's device is listed for the owner; the
        // per-injector budget holds.
        assert_eq!(core.list_devices(ROLE_OWNER).unwrap(), vec![v]);
        let first_id = v;
        for _ in 1..VIRTUAL_MAX {
            core.create_virtual(ROLE_INJECT, kbd()).unwrap();
        }
        assert_eq!(core.create_virtual(ROLE_INJECT, kbd()), Err(INPUT_E_LIMIT));
        // The injector retires its own device (UNREGISTER's symmetric
        // lane) — the releases ride to the owner.
        core.event(ROLE_INJECT, first_id, ev(first_id, 3, 1, true), &mut world);
        world.words.clear();
        core.unregister(ROLE_INJECT, first_id, &mut world).unwrap();
        let out = world.of(ROLE_OWNER);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].usage, usage::key::A);
        assert_eq!(out[0].value, 0);
        // A stranger cannot retire it.
        assert_eq!(core.unregister(0x1234, v, &mut world), Err(INPUT_E_NO_INSTANCE));
    }

    #[test]
    fn outputs_reach_the_driver_and_refuse_for_virtual() {
        let (mut core, mut world) = world();
        let kbd_id = core.register(SRC, kbd()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        // The descriptor has no OUTPUT element: refused.
        assert_eq!(core.set_output(ROLE_OWNER, kbd_id, 0, 1, &mut world), Err(INPUT_E_PERM));
        // An LED element, a real source: the relay fires.
        let mut desc = kbd();
        desc.count = 6;
        desc.elements[5] = Element {
            usage: usage::led::CAPS_LOCK,
            kind: KIND_OUTPUT as u32,
            min: 0,
            max: 1,
            resolution: 0,
            unit: 0,
            slots: 0,
        };
        let led_id = core.register(SRC + 2, desc).unwrap();
        let mut outs = World::default();
        core.set_output(ROLE_OWNER, led_id, 5, 1, &mut outs).unwrap();
        assert_eq!(outs.outs, vec![(SRC + 2, led_id, 5, 1)]);
        // A virtual device: no driver behind it, refused.
        let v = core.create_virtual(ROLE_INJECT, kbd()).unwrap();
        assert_eq!(core.set_output(ROLE_INJECT, v, 3, 1, &mut world), Err(INPUT_E_PERM));
        // An observer cannot set outputs.
        core.mint_observer(ADMIN, 1 << 8 /* LED page */, 0x9001).unwrap();
        assert_eq!(core.set_output(0x9001, led_id, 5, 1, &mut world), Err(INPUT_E_PERM));
    }

    #[test]
    fn unregister_and_disable_release_the_pressed() {
        let (mut core, mut world) = world();
        let id = core.register(SRC, kbd()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        core.event(SRC, id, ev(id, 3, 1, true), &mut world);
        // A wrong source cannot unregister.
        assert_eq!(core.unregister(SRC + 9, id, &mut world), Err(INPUT_E_PERM));
        // Disable: the releases ride, then silence.
        core.device_enable(ADMIN, id, 0, &mut world).unwrap();
        let last = world.of(ROLE_OWNER).last().unwrap().clone();
        assert_eq!(last.usage, usage::key::A);
        assert_eq!(last.value, 0);
        assert_ne!(last.flags & FLAG_FRAME_END as u32, 0);
        world.words.clear();
        core.event(SRC, id, ev(id, 3, 1, true), &mut world);
        assert_eq!(world.of(ROLE_OWNER).len(), 0, "a disabled device's events drop at the door");
        core.device_enable(ADMIN, id, 1, &mut world).unwrap();
        // Unregister: the releases ride again, the device is gone.
        core.event(SRC, id, ev(id, 3, 1, true), &mut world);
        core.unregister(SRC, id, &mut world).unwrap();
        assert_eq!(core.describe(ROLE_OWNER, id), Err(INPUT_E_NO_INSTANCE));
        assert_eq!(core.list_devices(ROLE_OWNER).unwrap(), Vec::<u32>::new());
        // The id is never reused.
        let again = core.register(SRC, kbd()).unwrap();
        assert_eq!(again, id + 1);
    }

    #[test]
    fn set_sas_changes_the_reservation() {
        let (mut core, mut world) = world();
        let id = core.register(SRC, kbd()).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        open(&mut core, &mut world, ROLE_SAS);
        // Reserve 'A' alone.
        let mut combo = SasCombo::ZERO;
        combo.count = 1;
        combo.usages[0] = usage::key::A;
        core.set_sas(ADMIN, combo, &mut world).unwrap();
        // 'A' is now reserved: the owner does not see it.
        core.event(SRC, id, ev(id, 3, 1, true), &mut world);
        assert_eq!(world.of(ROLE_OWNER).len(), 0);
        assert_eq!(world.of(ROLE_SAS).len(), 1);
        // A malformed combo is refused.
        combo.usages[0] = 0;
        assert_eq!(core.set_sas(ADMIN, combo, &mut world), Err(INPUT_E_BAD_FRAME));
    }

    #[test]
    fn role_words_are_the_only_tags_that_open() {
        let (mut core, mut world) = world();
        // An unknown badge cannot open, list or describe.
        assert_eq!(core.open_seat(0x1234, SEAT0, &mut world), Err(INPUT_E_PERM));
        assert_eq!(core.list_devices(0x1234), Err(INPUT_E_PERM));
        assert_eq!(core.describe(0x1234, 1), Err(INPUT_E_PERM));
        // The SAS holder opens on its pinned word.
        open(&mut core, &mut world, ROLE_SAS);
        assert_eq!(core.list_devices(ROLE_SAS).unwrap(), Vec::<u32>::new());
        // The admin is not a subscriber.
        assert_eq!(core.open_seat(ADMIN, SEAT0, &mut world), Err(INPUT_E_PERM));
        // The wrong seat word refuses.
        assert_eq!(core.open_seat(ROLE_SAS, 99, &mut world), Err(INPUT_E_NO_INSTANCE));
        // Only the admin mints and assigns.
        assert_eq!(core.mint_observer(0x1234, 0, 0x9001), Err(INPUT_E_PERM));
        assert_eq!(core.seat_assign(0x1234, 0x77, &mut world), Err(INPUT_E_PERM));
    }

    #[test]
    fn multitouch_slots_and_axes_fold_into_state() {
        let (mut core, mut world) = world();
        // A multitouch digitizer: two slots, X/Y per slot, a tip
        // switch.
        let mut d = DeviceDescriptor::ZERO;
        d.classes = CLASS_TOUCHSCREEN as u32;
        let rows: [(u32, u64, u16); 3] = [
            (usage::dg::TIP_SWITCH, KIND_KEY, 0),
            (usage::dg::CONTACT_ID, KIND_ABS, 0),
            (usage::gd::X, KIND_ABS, 2),
        ];
        for (i, (u, k, slots)) in rows.iter().enumerate() {
            d.elements[i] = Element {
                usage: *u,
                kind: *k as u32,
                min: 0,
                max: 4095,
                resolution: 0,
                unit: 0,
                slots: *slots,
            };
        }
        d.count = 3;
        d.name[..4].copy_from_slice(b"tch0");
        let id = core.register(SRC, d).unwrap();
        core.seat_assign(ADMIN, ROLE_OWNER, &mut world).unwrap();
        open(&mut core, &mut world, ROLE_OWNER);
        // Slot 1's X lands and folds into its own value pair.
        core.event(SRC, id, Event { slot: 1, ..ev(id, 2, 1500, true) }, &mut world);
        let st = core.query_state(ROLE_OWNER, id).unwrap();
        assert_eq!(st.count, 3, "one tip, one contact id, two X slots");
        assert_eq!(
            st.values.iter().find(|v| v.element == 2 && v.slot == 1).unwrap().value,
            1500
        );
        // The digitizer page is not owner-reserved — the owner sees it.
        assert_eq!(world.of(ROLE_OWNER).len(), 1);
    }
}
