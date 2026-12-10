//! The input source plane (INPUT.md §6): a task-form driver as a
//! provider of the `input` class (drv-usb's HID interfaces, drv-ps2's
//! i8042 ports). Moved here from drv-usb on 2026-12-08 so every input
//! driver shares one implementation.
//!
//! ```text
//! PROVIDE(input v1)   srv-dev's catalog learns this driver's door; the
//!                     input server's CLAIM_CLASS gets a session to it,
//!                     badged [`SOURCE_BADGE`]
//! OPEN_SOURCE         the input server's NOTIFY conveying its badged
//!                     ref: this side connects a session over it
//! REGISTER            one per HID interface: a descriptor page and a
//!                     64 KiB event ring this side stamps as producer
//! EVENT_KICK          a NOTIFY when the ring's kick flag was clear
//! OUTPUT              the server relays SET_OUTPUT (LEDs) back here
//! ```
//!
//! The source plane never blocks the USB side on the server: events go
//! into the ring; a full ring drops them and the next record carries
//! `SYNC_LOST`. The only calls are REGISTER/UNREGISTER, on device
//! arrival and departure.

use alloc::vec::Vec;

use inputabi::{
    DeviceDescriptor, Element, Event, INPUT_CLIENT_RING_ORDER, INPUT_FLAG_FRAME_END,
    INPUT_FLAG_SYNC_LOST, INPUT_OK, INPUT_OP_EVENT_KICK, INPUT_OP_REGISTER, INPUT_OP_UNREGISTER,
    VOID_CAP,
};
use nomad::{
    CapHandle, CapKind, MsgRegs, Rights, SysResult,
    cap::{cap_destroy, cap_destroy_owned, cap_mint},
    mem,
    ring::EventFrame,
    session::ClientSession,
};

/// The USB bus word in the descriptor (Linux `BUS_USB`).
pub const BUS_USB: u16 = 0x03;
/// The i8042 bus word (Linux `BUS_I8042`).
pub const BUS_I8042: u16 = 0x11;
const PAGE: usize = 4096;
const RING_BYTES: usize = PAGE << INPUT_CLIENT_RING_ORDER;

/// Where the plane maps its frames: the session ring, one descriptor
/// scratch page, then one ring slot per source.
pub struct Layout {
    pub session_va: usize,
    pub scratch_va: usize,
    pub rings_va: usize,
    pub rings: usize,
}

/// A device's key, the driver's own words: drv-usb uses the USB device
/// id and the HID interface index, drv-ps2 the port.
pub type Key = (usize, usize);

struct Source {
    key: Key,
    device: u32,
    slot: usize,
    frame: CapHandle,
    ring: EventFrame,
    seq: u32,
    lost: bool,
}

pub struct InputPlane {
    pool: CapHandle,
    as_cap: CapHandle,
    layout: Layout,
    session: Option<ClientSession>,
    sources: Vec<Source>,
    slots: Vec<bool>,
}

impl InputPlane {
    pub fn new(pool: CapHandle, as_cap: CapHandle, layout: Layout) -> Self {
        let slots = alloc::vec![false; layout.rings];
        Self { pool, as_cap, layout, session: None, sources: Vec::new(), slots }
    }

    /// Announces the driver's door to the catalog as an `input` provider;
    /// the input server's claimed session arrives under `badge`.
    /// `false`: the catalog refused.
    pub fn provide(dev: &mut ClientSession, door: CapHandle, badge: u64) -> bool {
        let Some(ep) = cap_ok(cap_mint(door, CapKind::Owned,
            Rights::WRITE.union(Rights::TRANSFER).union(Rights::MINT), 0)) else { return false };
        let req = devabi::Request {
            opcode: devabi::DEV_OP_PROVIDE,
            tag: 0,
            key: devabi::dev_class_key(devabi::DEV_CLASS_INPUT, 1),
            aux: badge,
            fs_cap: ep as u64,
        };
        let (mut data, mut caps) = ([0u64; 4], [VOID_CAP; 4]);
        req.encode(&mut data, &mut caps);
        let mut msg = MsgRegs::ZEROED;
        msg.r[1..5].copy_from_slice(&data);
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        let sent = caps.map(|c| CapHandle(c as usize));
        if dev.call(&mut msg, &sent, &mut reply_caps).is_err() {
            let _ = cap_destroy(CapHandle(ep));
            return false;
        }
        for c in reply_caps.iter().filter(|c| c.0 != VOID_CAP as usize) {
            let _ = cap_destroy(*c);
        }
        let reply = devabi::Reply::decode(&[msg.r[1], msg.r[2], msg.r[3], msg.r[4]], &[VOID_CAP; 4]);
        reply.status == devabi::DEV_OK
    }

    /// OPEN_SOURCE arrived: connect back over the conveyed ref. A second
    /// OPEN_SOURCE (the server restarted) replaces the session; the
    /// sources the old one knew are registered again by the caller.
    pub fn open(&mut self, badged: u64) -> bool {
        if let Some(old) = self.session.take() {
            old.disconnect(self.as_cap, CapKind::Ref);
        }
        for s in core::mem::take(&mut self.sources) {
            self.release(s);
        }
        let session = ClientSession::connect_conveyed(
            CapHandle(badged as usize), CapKind::Ref, self.pool, self.as_cap, self.layout.session_va,
        );
        if let Err(e) = &session {
            let mut buf = [0u8; 64];
            struct W<'a>(&'a mut [u8], usize);
            impl core::fmt::Write for W<'_> {
                fn write_str(&mut self, s: &str) -> core::fmt::Result {
                    let b = s.as_bytes();
                    let n = b.len().min(self.0.len() - self.1);
                    self.0[self.1..self.1 + n].copy_from_slice(&b[..n]);
                    self.1 += n;
                    Ok(())
                }
            }
            use core::fmt::Write;
            let mut w = W(&mut buf, 0);
            let _ = write!(w, "inputsrc: open({:#x}) err: {:?}", badged, e);
            let len = w.1;
            nomad::log::log(&buf[..len]);
        }
        self.session = session.ok();
        self.session.is_some()
    }

    pub fn is_open(&self) -> bool {
        self.session.is_some()
    }

    pub fn has(&self, key: Key) -> bool {
        self.sources.iter().any(|s| s.key == key)
    }

    /// The source of a server device id (OUTPUT relay).
    pub fn key_of(&self, device: u32) -> Option<Key> {
        self.sources.iter().find(|s| s.device == device).map(|s| s.key)
    }

    /// REGISTERs one device (`bus`: BUS_USB, BUS_I8042, ...). `false`:
    /// no session, no memory, or the server refused.
    pub fn register(&mut self, key: Key, name: &str, bus: u16, ids: (u16, u16), classes: u32, elements: &[Element]) -> bool {
        if self.session.is_none() || self.has(key) || elements.is_empty() {
            return false;
        }
        let Some(slot) = self.slots.iter().position(|used| !used) else { return false };
        let mut desc = DeviceDescriptor::ZERO;
        desc.classes = classes;
        desc.bus = bus;
        desc.vendor = ids.0;
        desc.product = ids.1;
        let n = name.len().min(desc.name.len() - 1);
        desc.name[..n].copy_from_slice(&name.as_bytes()[..n]);
        let count = elements.len().min(desc.elements.len());
        desc.count = count as u32;
        desc.elements[..count].copy_from_slice(&elements[..count]);

        // The descriptor page: written through the scratch window, then
        // conveyed as a read-only ref; the owned frame is dropped once
        // the server has read it.
        let Some(page) = self.alloc(0) else { return false };
        let rw = Rights::READ.union(Rights::WRITE);
        if !self.map(page, self.layout.scratch_va, rw) {
            let _ = cap_destroy_owned(page);
            return false;
        }
        // SAFETY: the scratch window maps exactly this one page.
        let bytes = unsafe { core::slice::from_raw_parts_mut(self.layout.scratch_va as *mut u8, PAGE) };
        let encoded = desc.encode_into(bytes).is_some();
        let _ = mem::mem_unmap_kind(self.as_cap, CapKind::Ref, self.layout.scratch_va, PAGE);
        let desc_ref = cap_ok(cap_mint(page, CapKind::Owned,
            Rights::READ.union(Rights::MAP).union(Rights::TRANSFER), 0));

        // The ring: stamped here (the producer), kept mapped.
        let ring_va = self.layout.rings_va + slot * RING_BYTES;
        let ring_frame = self.alloc(INPUT_CLIENT_RING_ORDER as usize);
        let ring = ring_frame.filter(|&f| self.map(f, ring_va, rw)).and_then(|_| {
            // SAFETY: freshly mapped, zeroed, page-aligned, stays mapped
            // while the source lives.
            unsafe { EventFrame::init(ring_va as *mut u8, RING_BYTES, INPUT_CLIENT_RING_ORDER as u32) }.ok()
        });
        let ring_ref = ring.as_ref().and(ring_frame).and_then(|f| cap_ok(cap_mint(f, CapKind::Owned,
            Rights::READ.union(Rights::WRITE).union(Rights::MAP).union(Rights::TRANSFER), 0)));

        let device = match (encoded, desc_ref, ring_ref) {
            (true, Some(d), Some(r)) => self.call(INPUT_OP_REGISTER, 0, [d as u64, r as u64]),
            (_, d_opt, r_opt) => {
                if let Some(d) = d_opt {
                    let _ = cap_destroy(CapHandle(d));
                }
                if let Some(r) = r_opt {
                    let _ = cap_destroy(CapHandle(r));
                }
                None
            }
        };
        let _ = cap_destroy_owned(page);
        match (device, ring, ring_frame) {
            (Some(device), Some(ring), Some(frame)) => {
                self.slots[slot] = true;
                self.sources.push(Source { key, device: device as u32, slot, frame, ring, seq: 0, lost: false });
                true
            }
            (_, ring, frame) => {
                if ring.is_some() {
                    let _ = mem::mem_unmap_kind(self.as_cap, CapKind::Ref, ring_va, RING_BYTES);
                }
                if let Some(f) = frame {
                    let _ = cap_destroy_owned(f);
                }
                false
            }
        }
    }

    /// UNREGISTERs every source whose key starts with `id` (a USB device
    /// that left, every interface of it).
    pub fn unregister_device(&mut self, usb_id: usize) {
        let (gone, kept): (Vec<_>, Vec<_>) =
            core::mem::take(&mut self.sources).into_iter().partition(|s| s.key.0 == usb_id);
        self.sources = kept;
        for s in gone {
            let _ = self.call(INPUT_OP_UNREGISTER, u64::from(s.device), [VOID_CAP; 2]);
            self.release(s);
        }
    }

    /// One report's changes into the source ring, the last record
    /// closing the frame; kicks the server when its flag was clear.
    pub fn emit(&mut self, key: Key, time_ns: u64, changes: &[(u16, u32, i32)]) {
        let Some(s) = self.sources.iter_mut().find(|s| s.key == key) else { return };
        if changes.is_empty() {
            return;
        }
        let ring = s.ring.ring();
        for (i, &(element, usage, value)) in changes.iter().enumerate() {
            let mut flags = 0u64;
            if i + 1 == changes.len() {
                flags |= INPUT_FLAG_FRAME_END;
            }
            if s.lost {
                flags |= INPUT_FLAG_SYNC_LOST;
            }
            let ev = Event { time_ns, device: s.device, usage, value, element, slot: 0, flags: flags as u32, seq: s.seq };
            let mut rec = [0u8; Event::LEN];
            let _ = ev.encode_into(&mut rec);
            s.seq = s.seq.wrapping_add(1);
            s.lost = !matches!(ring.write_record(&rec), Ok(true));
        }
        if ring.arm() {
            let device = u64::from(s.device);
            let mut msg = MsgRegs::ZEROED;
            msg.r[1] = INPUT_OP_EVENT_KICK;
            msg.r[3] = device;
            let sent = match self.session.as_mut() {
                Some(session) => session.try_send(&msg, &[CapHandle(VOID_CAP as usize); 4]).is_ok(),
                None => false,
            };
            if !sent {
                ring.disarm_from_producer();
            }
        }
    }

    fn release(&mut self, s: Source) {
        let va = self.layout.rings_va + s.slot * RING_BYTES;
        // The ring view is plain words over the mapping: unmapping ends it.
        let _ = mem::mem_unmap_kind(self.as_cap, CapKind::Ref, va, RING_BYTES);
        let _ = cap_destroy_owned(s.frame);
        self.slots[s.slot] = false;
    }

    /// One driver-plane call; `Some(result)` on `INPUT_OK` (REGISTER's
    /// device id, UNREGISTER's 0).
    fn call(&mut self, op: u64, a: u64, caps: [u64; 2]) -> Option<u64> {
        let session = self.session.as_mut()?;
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = op;
        msg.r[3] = a;
        let sent = [caps[0], caps[1], VOID_CAP, VOID_CAP].map(|c| CapHandle(c as usize));
        let mut reply_caps = [CapHandle(VOID_CAP as usize); 4];
        let res = session.call(&mut msg, &sent, &mut reply_caps);
        for c in reply_caps.iter().filter(|c| c.0 != VOID_CAP as usize) {
            let _ = cap_destroy(*c);
        }
        res.ok()?;
        // The reply words: [tag, status, device, 0].
        (msg.r[2] == INPUT_OK).then_some(msg.r[3])
    }

    fn alloc(&self, order: usize) -> Option<CapHandle> {
        match mem::mem_alloc_kind(self.pool, CapKind::Ref, order) {
            SysResult::Ok(h) => Some(CapHandle(h)),
            SysResult::Err(_) => None,
        }
    }

    fn map(&self, frame: CapHandle, va: usize, rights: Rights) -> bool {
        matches!(mem::mem_map(frame, CapKind::Owned, self.as_cap, CapKind::Ref, va, rights), SysResult::Ok(_))
    }
}

fn cap_ok(r: SysResult) -> Option<usize> {
    match r {
        SysResult::Ok(h) => Some(h),
        SysResult::Err(_) => None,
    }
}
