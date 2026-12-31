#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod dma_pool;
mod input;
mod locks;
mod msix;
mod xhci;

use alloc::{boxed::Box, rc::Rc, vec::Vec};
use core::{
    alloc::{GlobalAlloc, Layout},
    cell::{RefCell, UnsafeCell},
    ptr::{self, NonNull},
    time::Duration,
};
use crab_usb::{EventHandler, USBHost};
use dma_api::{DeviceDma, DmaCoherency, DmaConstraints, DmaDeviceInfo, DmaDomainId};
use drv_usb::hid as hid_changes;
use drv_usb::{
    Probe, ScsiDisk, SharedBot,
    bot::{Bot, Error, TransferError},
};
use ioserver_disk::{frame::FrameResolverReal, server::Volume, shim};
use nomad::{
    CapHandle, CapKind, MsgRegs, Rights, SysResult,
    cap::{cap_destroy, cap_mint},
    dma, ipc, mem,
    demux::{self, DemuxLine, RealDemuxSys, SpawnPlan, Tick},
    server::{Handler, Reply, ServerLoop},
    session::ClientSession,
    task, time,
    tranche::{self, Tranche},
};
use talc::{TalcCell, base::{Talc, binning::Binning}, source::Source};

const MMIO_VA: usize = 0x0000_6000_0000_0000;
const CONFIG_VA: usize = MMIO_VA - 4096;
/// The whole bus walk (every port, hubs behind hubs, their power-on and
/// debounce waits) — far longer on real hardware than one transfer.
/// Past it the driver ends itself, so it allows for several devices that
/// never answer (crab-usb gives each request 5 s).
const PROBE_LIMIT: core::time::Duration = core::time::Duration::from_secs(120);
/// Opening one enumerated device: a dozen control transfers.
const CLAIM_LIMIT: core::time::Duration = core::time::Duration::from_secs(60);
const FS_RING_VA: usize = MMIO_VA + 0x1_0000_0000;
const NAME_VA: usize = FS_RING_VA + 0x1_0000;
/// The input plane: the Dev catalog session, the input server's
/// session, one descriptor scratch page, then the source rings.
const DEV_RING_VA: usize = FS_RING_VA + 0x2_0000;
const INPUT_RING_VA: usize = FS_RING_VA + 0x3_0000;
const INPUT_SCRATCH_VA: usize = FS_RING_VA + 0x4_0000;
const INPUT_RINGS_VA: usize = FS_RING_VA + 0x10_0000;
/// Source rings (one per HID interface).
const INPUT_SOURCES: usize = 16;
const FRAME_BASE: u64 = ioserver_disk::frame::FRAME_WINDOW;
const FRAME_CEILING: u64 = FRAME_BASE + 0x1000_0000;

/// The heap grows by mapping pool frames one after another here.
const HEAP_VA: usize = 0x0000_5800_0000_0000;
const HEAP_LIMIT: usize = 64 * 1024 * 1024;
/// Smallest growth step: 256 pages.
const HEAP_STEP_ORDER: u32 = 8;

/// A talc source that draws frames from the task's pool on demand.
#[derive(Debug)]
struct PoolHeap {
    pool: CapHandle,
    as_cap: CapHandle,
    /// The top of the mapped heap; the next frame maps here.
    top: usize,
    end: Option<NonNull<u8>>,
}

// SAFETY: `acquire` uses system calls only and never allocates.
unsafe impl Source for PoolHeap {
    fn acquire<B: Binning>(talc: &mut Talc<Self, B>, layout: Layout) -> Result<(), ()> {
        let source = &mut talc.source;
        // Room for the request plus talc's chunk overhead.
        let pages = (layout.size() + layout.align() + 64).div_ceil(4096);
        let order = pages.next_power_of_two().trailing_zeros().max(HEAP_STEP_ORDER);
        let bytes = 4096usize << order;
        if source.top + bytes > HEAP_VA + HEAP_LIMIT {
            return Err(());
        }
        let frame = match mem::mem_alloc_kind(source.pool, CapKind::Ref, order as usize) {
            SysResult::Ok(frame) => frame,
            SysResult::Err(code) => {
                log(format_args!("usb: heap alloc order {order} refused ({code})"));
                return Err(());
            }
        };
        let mapped = mem::mem_map(CapHandle(frame), CapKind::Owned, source.as_cap, CapKind::Ref,
            source.top, Rights::READ.union(Rights::WRITE));
        if let SysResult::Err(code) = mapped {
            log(format_args!("usb: heap map refused ({code})"));
            let _ = cap_destroy(CapHandle(frame));
            return Err(());
        }
        let base = source.top as *mut u8;
        source.top += bytes;
        let top = source.top as *mut u8;
        // SAFETY: `[base, top)` is freshly mapped, writable and ours alone.
        talc.source.end = unsafe {
            match talc.source.end {
                Some(end) if end.as_ptr() <= base => Some(talc.extend(end, top)),
                _ => talc.claim(base, bytes),
            }
        };
        talc.source.end.map(|_| ()).ok_or(())
    }
}

type Allocator = TalcCell<PoolHeap>;
struct Heap(UnsafeCell<Option<Allocator>>);
// The driver has one thread, including while polling CrabUSB completions.
unsafe impl Sync for Heap {}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { (&*self.0.get()).as_ref().map_or(ptr::null_mut(), |heap| heap.alloc(layout)) }
    }

    unsafe fn dealloc(&self, address: *mut u8, layout: Layout) {
        unsafe { (&*self.0.get()).as_ref().unwrap().dealloc(address, layout) };
    }
}

#[global_allocator]
static ALLOC: Heap = Heap(UnsafeCell::new(None));

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    log(format_args!("usb: {info}"));
    task::task_exit(1);
}

/// This controller's PCI device ID (`43d5`, `145f`…): every line says
/// `usbXXXX:` once it is known, so two controllers' logs stay apart.
static DEVICE_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// crab-usb's `log` records: warnings and errors always, the hub and
/// enumeration progress (`info`) too — on real hardware that is where a
/// stuck device shows. Debug stays off.
struct CrabLog;

impl ::log::Log for CrabLog {
    fn enabled(&self, meta: &::log::Metadata<'_>) -> bool {
        meta.level() <= ::log::Level::Warn
            || (meta.level() == ::log::Level::Info
                && (meta.target().contains("hub") || meta.target().contains("kcore")))
    }
    fn log(&self, record: &::log::Record<'_>) {
        if self.enabled(record.metadata()) {
            log(format_args!("usb: {}", record.args()));
        }
    }
    fn flush(&self) {}
}

/// Formats one line and logs it (a fixed buffer, so
/// logging works even when the heap is exhausted). Long lines continue
/// in `usb+` records (a system log record holds 31 bytes).
fn log(args: core::fmt::Arguments<'_>) {
    struct Line {
        bytes: [u8; 192],
        len: usize,
    }
    impl core::fmt::Write for Line {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            let take = text.len().min(self.bytes.len() - self.len);
            self.bytes[self.len..self.len + take].copy_from_slice(&text.as_bytes()[..take]);
            self.len += take;
            Ok(())
        }
    }
    let mut line = Line { bytes: [0; 192], len: 0 };
    let id = DEVICE_ID.load(core::sync::atomic::Ordering::Relaxed);
    if id != 0 {
        // "usb: …" → "usb43d5: …".
        let mut body = Line { bytes: [0; 192], len: 0 };
        let _ = core::fmt::Write::write_fmt(&mut body, args);
        let rest = body.bytes[..body.len].strip_prefix(b"usb:").unwrap_or(&body.bytes[..body.len]);
        let _ = core::fmt::Write::write_fmt(&mut line, format_args!("usb{id:04x}:"));
        let take = rest.len().min(line.bytes.len() - line.len);
        line.bytes[line.len..line.len + take].copy_from_slice(&rest[..take]);
        line.len += take;
    } else {
        let _ = core::fmt::Write::write_fmt(&mut line, args);
    }
    // A log record holds `LINE - 1` bytes; continue long lines in more,
    // marked `usb+` so a reader filtering on the prefix keeps them.
    let first = (nomad::log::LINE - 1).min(line.len);
    nomad::log::log(&line.bytes[..first]);
    for chunk in line.bytes[first..line.len].chunks(nomad::log::LINE - 1 - 4) {
        let mut cont = [0u8; nomad::log::LINE];
        cont[..4].copy_from_slice(b"usb+");
        cont[4..4 + chunk.len()].copy_from_slice(chunk);
        nomad::log::log(&cont[..4 + chunk.len()]);
    }
}

fn fail(reason: &str) -> ! {
    log(format_args!("usb: {reason}"));
    task::task_exit(1)
}

fn checked(result: SysResult, operation: &str) -> usize {
    match result {
        SysResult::Ok(value) => value,
        SysResult::Err(code) => {
            log(format_args!("usb: {operation}: {code}"));
            task::task_exit(1)
        }
    }
}

/// Mount names handed to FS: `usb`, `usb1`, … `usb7`. Each name has its
/// own frame, written once, because FS reads it after the NOTIFY lands.
const MAX_MEDIA: usize = 8;
/// How often a LUN without a ready medium (an empty card slot, a disk
/// still spinning up) is asked again.
const REPROBE: Duration = Duration::from_secs(1);

struct Names {
    pool: CapHandle,
    as_cap: CapHandle,
    frames: [Option<CapHandle>; MAX_MEDIA],
    used: [bool; MAX_MEDIA],
}

impl Names {
    fn take(&mut self) -> Option<usize> {
        let slot = self.used.iter().position(|used| !used)?;
        self.used[slot] = true;
        Some(slot)
    }

    fn release(&mut self, slot: usize) {
        self.used[slot] = false;
    }

    /// A transferable read-only reference to the slot's name frame, with the
    /// maker's name of the disk that takes the slot.
    fn frame(&mut self, slot: usize, model: &str) -> usize {
        let frame = *self.frames[slot].get_or_insert_with(|| {
            CapHandle(checked(mem::mem_alloc_kind(self.pool, CapKind::Ref, 0), "allocate mount name"))
        });
        checked(mem::mem_map(frame, CapKind::Owned, self.as_cap, CapKind::Ref, NAME_VA,
            Rights::READ.union(Rights::WRITE)), "map mount name");
        let mut label = [0; 64];
        label[..3].copy_from_slice(b"usb");
        let at = if slot > 0 {
            label[3] = b'0' + slot as u8;
            5
        } else {
            4
        };
        // INQUIRY gives 24 characters at most.
        let n = model.len().min(label.len() - at - 1);
        label[at..at + n].copy_from_slice(&model.as_bytes()[..n]);
        // SAFETY: the label points into our own writable one-page mapping.
        unsafe { ptr::copy_nonoverlapping(label.as_ptr(), NAME_VA as *mut u8, label.len()) };
        checked(mem::mem_unmap_kind(self.as_cap, CapKind::Ref, NAME_VA, 4096), "unmap mount name");
        checked(cap_mint(frame, CapKind::Owned,
            Rights::READ.union(Rights::MAP).union(Rights::TRANSFER), 0), "mint mount name")
    }
}

/// Line words the demux worker forwards to [`Driver::irq`].
const LINE_MSI: u64 = 1;
const LINE_TICK: u64 = 2;
/// With MSI-X the controller wakes the driver itself; the tick only
/// paces media polling and is a safety net for missed port changes.
const TICK_MSI: Duration = Duration::from_secs(1);
/// Without an interrupt the tick also drains the event ring.
const TICK_POLL: Duration = Duration::from_millis(100);

type Bulk = xhci::Bulk<'static>;

struct Medium {
    generation: u64,
    slot: usize,
    volume: Volume<ScsiDisk<Bulk>>,
}

enum State {
    /// Probe again: no medium yet, or not ready.
    Waiting,
    Mounted(Medium),
    /// Not a disk, or the probe failed; retried after a replug.
    Idle,
}

/// One logical unit of a claimed BOT interface.
struct Lun {
    usb_id: usize,
    lun: u8,
    bot: SharedBot<Bulk>,
    state: State,
}

struct Driver {
    host: USBHost,
    events: &'static EventHandler,
    clock: &'static xhci::Clock,
    fs: ClientSession,
    media: Media,
    /// HID devices by USB id; their interfaces are the input sources.
    hid: Vec<(usize, xhci::HidPort<'static>)>,
    input: input::InputPlane,
    changes: Vec<hid_changes::Change>,
    luns: Vec<Lun>,
    resolver: FrameResolverReal,
    /// The MSI-X line, acknowledged after each delivery.
    msi: Option<CapHandle>,
    last_reprobe: u64,
}

impl Driver {
    /// Ports, media and periodic checks. Runs on every interrupt and tick,
    /// never inside a GIO request, so FS is not waiting on the driver
    /// while it is notified.
    fn service(&mut self, periodic: bool) {
        self.poll_hid();
        self.withdraw_lost();
        let first_new = self.luns.len();
        if xhci::take_port_change() || periodic {
            self.probe_ports();
        }
        let reprobe = periodic && self.clock.elapsed(self.last_reprobe, REPROBE);
        if reprobe {
            self.last_reprobe = self.clock.ticks();
        }
        for index in 0..self.luns.len() {
            match &mut self.luns[index].state {
                State::Waiting if reprobe || index >= first_new => {
                    self.luns[index].state = self.media.try_mount(&mut self.fs, &self.luns[index]);
                }
                State::Mounted(medium) if reprobe => medium.volume.device_mut().check_medium(),
                _ => {}
            }
        }
        self.withdraw_lost();
    }

    /// A request or a media check found the medium gone or swapped:
    /// withdraw it so FS stops using it, and look for a medium again.
    fn withdraw_lost(&mut self) {
        for lun in &mut self.luns {
            let lost = match &mut lun.state {
                State::Mounted(medium) => medium.volume.device_mut().medium_lost(),
                _ => false,
            };
            if lost {
                let State::Mounted(medium) = core::mem::replace(&mut lun.state, State::Waiting) else {
                    unreachable!()
                };
                self.media.withdraw(&mut self.fs, medium);
            }
        }
    }

    fn probe_ports(&mut self) {
        let changes = match xhci::drive_for(self.host.probe_devices(), self.events, self.clock, "probe", PROBE_LIMIT) {
            Ok(changes) => changes,
            Err(error) => {
                log(format_args!("usb: probe: {error}"));
                return;
            }
        };
        for &gone in &changes.disconnected {
            if self.hid.iter().any(|(id, _)| *id == gone) {
                self.drop_hid(gone);
                log(format_args!("usb: HID device {gone} left"));
            }
        }
        if !changes.disconnected.is_empty() {
            let (gone, kept) = core::mem::take(&mut self.luns).into_iter()
                .partition::<Vec<_>, _>(|lun| changes.disconnected.contains(&lun.usb_id));
            self.luns = kept;
            let mut released = None;
            for lun in gone {
                // The LUNs of one device are neighbours and share its bot.
                if released != Some(lun.usb_id) {
                    released = Some(lun.usb_id);
                    if !lun.bot.borrow_mut().transport_mut().release() {
                        core::mem::forget(lun.bot.clone());
                    }
                }
                if let State::Mounted(medium) = lun.state {
                    self.media.withdraw(&mut self.fs, medium);
                }
            }
        }
        for info in changes.connected.iter().filter_map(|dev| dev.as_device_info()) {
            let claim = xhci::Bulk::claim(&mut self.host, info, self.events, self.clock);
            let bulk = match xhci::drive_for(claim, self.events, self.clock, "claim", CLAIM_LIMIT) {
                Ok(Some(bulk)) => bulk,
                Ok(None) => {
                    self.claim_hid(info);
                    continue;
                }
                Err(error) => {
                    log(format_args!("usb: claim: {error}"));
                    continue;
                }
            };
            let bot = Rc::new(RefCell::new(Bot::new(bulk)));
            let max_lun = bot.borrow_mut().max_lun().unwrap_or_else(|error| {
                log(format_args!("usb: device {}: GET MAX LUN: {error:?}", info.id()));
                0
            });
            for lun in 0..=max_lun {
                self.luns.push(Lun { usb_id: info.id(), lun, bot: bot.clone(), state: State::Waiting });
            }
        }
    }
}

impl Driver {
    /// Opens a HID device and registers its interfaces when the input
    /// server is listening (otherwise at its OPEN_SOURCE).
    fn claim_hid(&mut self, info: &crab_usb::DeviceInfo) {
        let claim = xhci::HidPort::claim(&mut self.host, info, self.events, self.clock);
        match xhci::drive_for(claim, self.events, self.clock, "HID claim", CLAIM_LIMIT) {
            Ok(Some(port)) => {
                let (vendor, product) = port.vendor_product();
                log(format_args!("usb: HID device {} ({vendor:04x}:{product:04x}), {} interface(s)",
                    info.id(), port.interfaces.len()));
                self.hid.push((info.id(), port));
                self.register_hid();
            }
            Ok(None) => {}
            Err(error) => log(format_args!("usb: HID claim: {error}")),
        }
    }

    /// REGISTERs every HID interface the input server does not know yet.
    fn register_hid(&mut self) {
        if !self.input.is_open() {
            return;
        }
        for (id, port) in &mut self.hid {
            let ids = port.vendor_product();
            for index in 0..port.interfaces.len() {
                if self.input.has((*id, index)) {
                    continue;
                }
                let iface = &port.interfaces[index];
                let mut name = [0u8; 48];
                let mut w = Cursor { buf: &mut name, len: 0 };
                let _ = core::fmt::Write::write_fmt(&mut w, format_args!("usb-hid {:04x}:{:04x}/{}",
                    ids.0, ids.1, iface.interface));
                let len = w.len;
                let name = core::str::from_utf8(&name[..len]).unwrap_or("usb-hid");
                if !self.input.register((*id, index), name, input::BUS_USB, ids, iface.hid.classes(), iface.hid.elements()) {
                    log(format_args!("usb: input REGISTER refused for {name}"));
                }
                // Push the initial LED state (all off) to the device.
                port.send_leds(index);
            }
        }
    }

    /// Collects completed reports, keeps one transfer in flight per
    /// interface, and forwards the changes to the input plane.
    fn poll_hid(&mut self) {
        let now = self.now_ns();
        let mut gone = Vec::new();
        for (id, port) in &mut self.hid {
            for index in 0..port.interfaces.len() {
                let changes = &mut self.changes;
                let mut left = false;
                port.poll(index, |hid, report| match report {
                    xhci::Report::Data(bytes) => hid.process(bytes, changes),
                    xhci::Report::Gone => left = true,
                });
                if left {
                    gone.push(*id);
                    break;
                }
                if !self.changes.is_empty() {
                    self.input.emit((*id, index), now, &self.changes);
                    self.changes.clear();
                }
            }
        }
        for id in gone {
            self.drop_hid(id);
        }
    }

    fn drop_hid(&mut self, id: usize) {
        self.input.unregister_device(id);
        if let Some(at) = self.hid.iter().position(|(i, _)| *i == id) {
            self.hid.remove(at).1.release();
        }
    }

    fn now_ns(&self) -> u64 {
        let ticks = u128::from(self.clock.ticks());
        (ticks * 1_000_000_000 / u128::from(self.clock.frequency.max(1))) as u64
    }

    /// The input server's words on the source session.
    fn input_word(&mut self, data: [u64; 4], caps: [u64; 4]) {
        match data[0] {
            inputabi::INPUT_OP_OPEN_SOURCE => {
                let badged = caps[0];
                for &cap in &caps[1..] {
                    if cap != inputabi::VOID_CAP && cap != 0 && cap != badged {
                        let _ = cap_destroy(CapHandle(cap as usize));
                    }
                }
                if badged == inputabi::VOID_CAP || !self.input.open(badged) {
                    log(format_args!("usb: input OPEN_SOURCE: cannot connect"));
                    return;
                }
                log(format_args!("usb: input server attached"));
                self.register_hid();
            }
            inputabi::INPUT_OP_OUTPUT => {
                let (device, element) = ((data[2] >> 32) as u32, data[2] as u16);
                let Some((id, index)) = self.input.key_of(device) else { return };
                if let Some((_, port)) = self.hid.iter_mut().find(|(i, _)| *i == id) {
                    let changed = port.interfaces.get_mut(index)
                        .is_some_and(|iface| iface.hid.set_output(element, data[3] != 0));
                    if changed {
                        port.send_leds(index);
                    }
                }
            }
            _ => {}
        }
    }
}

/// A fixed-buffer `fmt::Write` (device names without the heap).
struct Cursor<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl core::fmt::Write for Cursor<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let take = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

impl Handler for Driver {
    fn notify(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) {
        if badge == input::SOURCE_BADGE {
            self.input_word(data, caps);
        } else {
            for cap in caps {
                if cap != gio::VOID_CAP && cap != 0 {
                    let _ = cap_destroy(CapHandle(cap as usize));
                }
            }
        }
    }

    fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Reply {
        if badge == input::SOURCE_BADGE {
            // The source plane has no calls toward the driver.
            self.input_word(data, caps);
            let mut words = [0; 4];
            words[0] = data[1];
            words[1] = inputabi::INPUT_E_BAD_OPCODE;
            return Reply::ok(words);
        }
        let inv = shim::Invocation { brand: badge, resume_cap: 0, data, caps };
        let medium = self.luns.iter_mut().find_map(|lun| match &mut lun.state {
            State::Mounted(medium) if medium.generation == badge => Some(medium),
            _ => None,
        });
        let response = match medium {
            Some(medium) => shim::handle(&mut medium.volume, &mut self.resolver, &inv),
            None => {
                let mut words = [0; 4];
                gio::Reply::err(inv.request().tag, gio::GIO_E_REFUSED).encode(&mut words);
                words
            }
        };
        for cap in caps {
            if cap != gio::VOID_CAP && cap != 0 {
                let _ = cap_destroy(CapHandle(cap as usize));
            }
        }
        Reply::ok(response)
    }

    fn irq(&mut self, line: u64) {
        match line {
            LINE_MSI => {
                xhci::pump(self.events);
                if let Some(msi) = self.msi {
                    let _ = nomad::sleep::irq_ack(msi, CapKind::Owned);
                }
                self.service(false);
            }
            LINE_TICK => {
                xhci::pump(self.events);
                self.service(true);
            }
            _ => {}
        }
    }
}

fn media_notice(fs: &mut ClientSession, op: u64, id: u64, flags: u64, caps: [u64; 4]) {
    let msg = MsgRegs::invocation(0, [op, id, id, flags], caps);
    fs.send(&msg, &caps.map(|cap| CapHandle(cap as usize)))
        .unwrap_or_else(|_| fail("media notification"));
}

struct Media {
    door: CapHandle,
    names: Names,
    generation: u64,
}

impl Media {
    /// Probes a waiting LUN and announces a ready medium to FS.
    fn try_mount(&mut self, fs: &mut ClientSession, lun: &Lun) -> State {
        let scsi = match ScsiDisk::probe(&lun.bot, lun.lun) {
            Ok(Probe::Ready(scsi)) => scsi,
            Ok(Probe::NoMedium | Probe::NotReady) => return State::Waiting,
            Ok(Probe::Absent) => return State::Idle,
            // The port change arrives with the next probe of the bus.
            Err(Error::Transfer(TransferError::Disconnected)) => return State::Waiting,
            Err(error) => {
                log(format_args!("usb: device {} LUN {}: SCSI probe: {error:?}", lun.usb_id, lun.lun));
                return State::Idle;
            }
        };
        let model = alloc::string::String::from(scsi.model());
        let Ok(volume) = Volume::new(scsi) else {
            log(format_args!("usb: device {} LUN {}: invalid geometry", lun.usb_id, lun.lun));
            return State::Idle;
        };
        let Some(slot) = self.names.take() else {
            log(format_args!("usb: device {} LUN {}: no free mount name", lun.usb_id, lun.lun));
            return State::Waiting;
        };
        self.generation = self.generation.checked_add(1).unwrap_or_else(|| fail("media generation exhausted"));
        let endpoint = checked(cap_mint(self.door, CapKind::Owned,
            Rights::WRITE.union(Rights::TRANSFER), self.generation as usize), "mint GIO sender");
        let name = self.names.frame(slot, &model);
        media_notice(fs, fs::FS_OP_MEDIA_ARRIVE, self.generation, fs::FS_MEDIA_WHOLE,
            [endpoint as u64, name as u64, fs::VOID_CAP, fs::VOID_CAP]);
        log(format_args!("usb: medium {} announced (device {} LUN {}, {} blocks of {}{})",
            slot, lun.usb_id, lun.lun, volume.info().lba_count, volume.info().block_size,
            if volume.info().media_ro { ", read-only" } else { "" }));
        State::Mounted(Medium { generation: self.generation, slot, volume })
    }

    /// Withdraws a medium that left (or whose device left) from FS.
    fn withdraw(&mut self, fs: &mut ClientSession, medium: Medium) {
        media_notice(fs, fs::FS_OP_MEDIA_REMOVE, medium.generation, 0, [fs::VOID_CAP; 4]);
        self.names.release(medium.slot);
        log(format_args!("usb: medium {} removed", medium.slot));
    }
}


#[unsafe(no_mangle)]
extern "C" fn _start(tranche_va: usize, _: usize) -> ! {
    if tranche_va == 0 || !tranche_va.is_multiple_of(4096) {
        fail("invalid birth page");
    }
    // The loader maps this page read-only for the task's lifetime.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    let tranche = Tranche::parse(page).unwrap_or_else(|| fail("invalid birth page"));
    let first = |role| tranche.first(role).unwrap_or_else(|| fail("missing birthright"));
    // Two pools when the manifest splits them (`<memory pages>`): the
    // heap's and the DMA fund; one pool serves both otherwise.
    let pool = CapHandle(tranche.heap_pool().unwrap_or_else(|| fail("missing birthright")).handle as usize);
    let dma_fund = CapHandle(tranche.dma_pool().unwrap_or_else(|| fail("missing birthright")).handle as usize);
    let as_cap = CapHandle(first(tranche::ROLE_SELF_AS).handle as usize);
    // SAFETY: initialization is once at startup, before heap use.
    unsafe { *ALLOC.0.get() = Some(TalcCell::new(PoolHeap { pool, as_cap, top: HEAP_VA, end: None })) };
    let _ = ::log::set_logger(&CrabLog);
    ::log::set_max_level(::log::LevelFilter::Info);
    // Two birth shapes: SRV.Dev's driver contract (the function's ECAM
    // slice first, then the BAR windows — devabi's layout v3) and the
    // USB stand's init grant (BAR0, then the config page).
    let mmio: Vec<tranche::Entry> = tranche.all(tranche::ROLE_MMIO).collect();
    let (bar, config) = match mmio.as_slice() {
        [config, bar, ..] if config.ecam_is_slice() => (*bar, *config),
        [bar, config, ..] => (*bar, *config),
        _ => fail("missing xHCI BAR or PCI function page"),
    };
    let bar_bytes = bar.span() as usize * 4096;
    let fs_ep = tranche.all(tranche::ROLE_SERVICE)
        .find(|entry| entry.badge == fs::FS_MEDIA_BRAND)
        .unwrap_or_else(|| fail("missing FS media endpoint"));
    // The Dev catalog door (optional): with it the driver offers its
    // HID interfaces as an `input`-class provider.
    let dev_ep = tranche.all(tranche::ROLE_SERVICE).find(|entry| entry.badge == devabi::DEV_BRAND_SERVICE);
    let clock = Box::leak(Box::new(xhci::Clock {
        frequency: checked(time::time_freq(), "clock frequency") as u64,
    }));

    let bar_cap = CapHandle(bar.handle as usize);
    checked(mem::mem_map(bar_cap, CapKind::Ref, as_cap, CapKind::Ref, MMIO_VA,
        Rights::READ.union(Rights::WRITE)), "xHCI BAR map");
    let device_entry = first(tranche::ROLE_DEVICE);
    let device = CapHandle(device_entry.handle as usize);
    checked(dma::dma_attach_bits(device, CapKind::Ref, device_entry.aux as u8), "attach xHCI DMA");
    let slabs = dma_pool::DmaPool::new(dma_fund.0 as u64, as_cap.0 as u64, device.0 as u64)
        .unwrap_or_else(|code| fail(&alloc::format!("allocate xHCI DMA memory: {code}")));
    let dma = DeviceDma::new(
        DmaDeviceInfo::new(DmaDomainId::Direct, DmaCoherency::Coherent, DmaConstraints::new(u64::MAX)),
        Box::leak(Box::new(slabs)),
    );
    checked(mem::mem_map(CapHandle(config.handle as usize), CapKind::Ref, as_cap, CapKind::Ref,
        CONFIG_VA, Rights::READ.union(Rights::WRITE)), "map xHCI PCI function page");
    // SAFETY: the function's configuration page was mapped just above.
    let device_id = unsafe { ((CONFIG_VA + 2) as *const u16).read_volatile() };
    DEVICE_ID.store(u32::from(device_id), core::sync::atomic::Ordering::Relaxed);
    // SAFETY: the mapped function's 16-bit PCI command register. A
    // narrow write avoids touching the adjacent W1C status bits.
    unsafe {
        let command = (CONFIG_VA + 4) as *mut u16;
        command.write_volatile(command.read_volatile() | 0x0406);
    }
    let mut host = USBHost::new_xhci(NonNull::new(MMIO_VA as *mut u8).unwrap(), dma, clock)
        .unwrap_or_else(|error| {
            log(format_args!("usb: xHCI construct: {error}"));
            task::task_exit(1)
        });
    let events: &'static EventHandler = Box::leak(Box::new(host.create_event_handler()));
    xhci::drive(host.init(), events, clock).unwrap_or_else(|error| {
        log(format_args!("usb: xHCI start: {error}"));
        task::task_exit(1)
    });
    host.disable_irq().unwrap_or_else(|_| fail("disable xHCI interrupt delivery"));
    // SAFETY: both mappings were made above: the function's configuration
    // page and BAR0, writable and uncached.
    let msi = match unsafe { msix::arm(CONFIG_VA, MMIO_VA, bar_bytes, device) } {
        Ok(line) => Some(line),
        Err(reason) => {
            log(format_args!("usb: no MSI-X ({reason}), polling"));
            None
        }
    };

    let door = CapHandle(checked(ipc::ipc_channel_create(64), "create GIO doorbell"));
    let mut server = ServerLoop::new(door, as_cap).unwrap_or_else(|_| fail("bind GIO doorbell"));
    let fs = ClientSession::connect_conveyed(
        CapHandle(fs_ep.handle as usize), CapKind::Ref, pool, as_cap, FS_RING_VA,
    ).unwrap_or_else(|_| fail("connect to FS media service"));
    let mut driver = Driver {
        host,
        events,
        clock,
        fs,
        media: Media {
            door,
            names: Names { pool, as_cap, frames: [None; MAX_MEDIA], used: [false; MAX_MEDIA] },
            generation: clock.ticks(),
        },
        luns: Vec::new(),
        hid: Vec::new(),
        input: input::InputPlane::new(pool, as_cap, input::Layout {
            session_va: INPUT_RING_VA,
            scratch_va: INPUT_SCRATCH_VA,
            rings_va: INPUT_RINGS_VA,
            rings: INPUT_SOURCES,
        }),
        changes: Vec::new(),
        resolver: FrameResolverReal::with_window(as_cap, FRAME_BASE, FRAME_CEILING),
        msi,
        last_reprobe: clock.ticks().wrapping_sub(clock.frequency),
    };

    // A second context parks on the MSI-X line and a deadline, and turns
    // both into doorbell words; the loop below then blocks in IPC_RECV.
    let lines = msi.map(|cap| [DemuxLine { cap, kind: CapKind::Owned, line: LINE_MSI }]);
    let period = if msi.is_some() { TICK_MSI } else { TICK_POLL };
    let plan = SpawnPlan {
        as_cap,
        as_kind: CapKind::Ref,
        doorbell: door,
        doorbell_kind: CapKind::Owned,
        lines: lines.as_ref().map_or(&[], |lines| lines.as_slice()),
        prio: demux::DEFAULT_PRIO,
        tick: Some(Tick { period: clock.ticks_in(period), line: LINE_TICK }),
    };
    let worker = demux::spawn(&mut RealDemuxSys, &plan);
    if worker.is_ok() && msi.is_some() {
        driver.host.enable_irq().unwrap_or_else(|_| fail("enable xHCI interrupt delivery"));
    }
    log(format_args!("usb: xHCI ready ({})", match (&worker, msi) {
        (Ok(_), Some(_)) => "MSI-X",
        (Ok(_), None) => "polled by tick",
        (Err(_), _) => "busy polling",
    }));
    if let Some(dev_ep) = dev_ep {
        match ClientSession::connect_conveyed(CapHandle(dev_ep.handle as usize), CapKind::Ref, pool, as_cap, DEV_RING_VA) {
            Ok(mut dev) => {
                if input::InputPlane::provide(&mut dev, door, input::SOURCE_BADGE) {
                    log(format_args!("usb: offered as an input provider"));
                } else {
                    log(format_args!("usb: Dev catalog refused the input provider"));
                }
            }
            Err(_) => log(format_args!("usb: cannot connect to the Dev catalog")),
        }
    }
    driver.service(true);

    if worker.is_ok() {
        let error = server.run(&mut driver);
        log(format_args!("usb: GIO loop ended: {error:?}"));
        task::task_exit(1);
    }
    // Last resort: no second context. Poll requests and pace the tick here.
    let mut last_tick = clock.ticks();
    loop {
        server.poll_once(&mut driver).unwrap_or_else(|_| fail("poll GIO"));
        if clock.elapsed(last_tick, TICK_POLL) {
            last_tick = clock.ticks();
            driver.irq(LINE_TICK);
        } else {
            let _ = task::task_yield();
        }
    }
}
