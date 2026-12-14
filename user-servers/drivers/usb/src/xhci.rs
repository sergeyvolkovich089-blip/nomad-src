//! CrabUSB transport for one USB Mass Storage Bulk-Only interface.

use core::{
    future::Future,
    pin::pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll, Waker},
    time::Duration,
};

use crab_usb::{
    Device, DeviceInfo, EndpointHandle, Event, EventHandler, InterfaceSession, KernelOp, USBHost,
    usb_if::{
        descriptor::EndpointType,
        endpoint::{TransferRequest, TransferStatus},
        err::{TransferError as UsbTransferError, USBError},
        host::ControlSetup,
        transfer::{Recipient, Request, RequestType},
    },
};
use drv_usb::bot::{BulkTransport, TransferError};
use nomad::{SysResult, cap::{CapHandle, CapKind}, sleep, task, time};

pub struct Clock {
    pub frequency: u64,
}

impl Clock {
    pub fn ticks(&self) -> u64 {
        match time::time_now() {
            SysResult::Ok(ticks) => ticks as u64,
            SysResult::Err(_) => crate::fail("clock"),
        }
    }

    /// `duration` in clock ticks.
    pub fn ticks_in(&self, duration: Duration) -> u64 {
        (duration.as_nanos() * u128::from(self.frequency) / 1_000_000_000) as u64
    }

    pub fn elapsed(&self, since: u64, duration: Duration) -> bool {
        let ticks = u128::from(self.ticks().wrapping_sub(since));
        ticks * 1_000_000_000 >= duration.as_nanos() * u128::from(self.frequency)
    }
}

impl Clock {
    /// Waits a little inside a loop that began at `since`. The first
    /// [`SPIN`] only yield (a transfer usually completes in
    /// microseconds); after that the driver sleeps [`NAP`] at a time.
    /// `TASK_YIELD` hands the CPU only to tasks of the same or higher
    /// priority — a driver spinning on it through a long bus walk
    /// starved every lower task (the login screen froze on real
    /// hardware, 2026-12-11).
    pub fn pause(&self, since: u64) {
        if !self.elapsed(since, SPIN) {
            let _ = task::task_yield();
            return;
        }
        self.sleep_until(self.ticks().wrapping_add(self.ticks_in(NAP)));
    }

    /// Sleeps until the clock reads `deadline` (no wake-up source but
    /// the deadline itself).
    fn sleep_until(&self, deadline: u64) {
        let handle = match NAP_HANDLE.load(Ordering::Relaxed) {
            0 => match sleep::sleep_handle_create() {
                SysResult::Ok(handle) => {
                    NAP_HANDLE.store(handle, Ordering::Relaxed);
                    handle
                }
                SysResult::Err(_) => {
                    let _ = task::task_yield();
                    return;
                }
            },
            handle => handle,
        };
        let _ = sleep::sleep_wait_until(CapHandle(handle), CapKind::Owned, deadline as usize);
    }
}

/// How long a wait only yields before it starts to sleep.
const SPIN: Duration = Duration::from_micros(200);
/// One sleep of a longer wait.
const NAP: Duration = Duration::from_millis(1);
/// This task's sleep handle (created on first use; 0 = none yet).
static NAP_HANDLE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

impl KernelOp for Clock {
    fn now(&self) -> Option<Duration> {
        let nanos = u128::from(self.ticks()) * 1_000_000_000 / u128::from(self.frequency.max(1));
        Some(Duration::from_nanos(nanos as u64))
    }

    fn delay(&self, duration: Duration) {
        let start = self.ticks();
        if duration > SPIN {
            // Port power-on and debounce waits: tens to hundreds of ms.
            self.sleep_until(start.wrapping_add(self.ticks_in(duration)));
        }
        while !self.elapsed(start, duration) {
            let _ = task::task_yield();
        }
    }
}

/// A root-hub port changed since the driver last looked. Set by
/// [`pump`], including inside a transfer, and consumed by the port probe.
static PORT_CHANGED: AtomicBool = AtomicBool::new(false);

/// Drains the event ring until it is empty, noting port changes.
pub fn pump(events: &EventHandler) {
    loop {
        match events.handle_event() {
            Event::Nothing => return,
            Event::PortChange { .. } => PORT_CHANGED.store(true, Ordering::Relaxed),
            Event::TransferActivity { .. } | Event::Stopped => {}
        }
    }
}

/// Whether a port changed since the last call.
pub fn take_port_change() -> bool {
    PORT_CHANGED.swap(false, Ordering::Relaxed)
}

pub fn drive<F: Future>(future: F, events: &EventHandler, clock: &Clock) -> F::Output {
    drive_for(future, events, clock, "controller or transfer", Duration::from_secs(5))
}

/// [`drive`] with a named operation and its own time limit.
pub fn drive_for<F: Future>(future: F, events: &EventHandler, clock: &Clock, what: &str, limit: Duration) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    let start = clock.ticks();
    loop {
        pump(events);
        if let Poll::Ready(result) = future.as_mut().poll(&mut cx) {
            return result;
        }
        if clock.elapsed(start, limit) {
            // Requests can retain pointers into the caller's frame. Task teardown
            // revokes its IOMMU mappings before its memory can be recycled.
            crate::fail(&alloc::format!("{what} timed out"));
        }
        clock.pause(start);
    }
}

/// One bulk transfer's limit. A stick may hold a write this long while it
/// erases flash (Linux gives a SCSI command 30 s).
const BULK_LIMIT: Duration = Duration::from_secs(30);

/// Gives the device's slot and endpoints back to the controller. `false`:
/// the controller refused, and the device's memory must not be reused.
fn release(device: &mut Device, events: &EventHandler, clock: &Clock) -> bool {
    match drive_for(device.disconnect(), events, clock, "device release", RELEASE_LIMIT) {
        Ok(()) => true,
        Err(error) => {
            crate::log(format_args!("usb: device release: {error}"));
            false
        }
    }
}

const RELEASE_LIMIT: Duration = Duration::from_secs(10);
/// crab-usb gives a control transfer up after 5 s by itself; this one
/// ends the driver, so it leaves room for the recovery.
const CONTROL_LIMIT: Duration = Duration::from_secs(10);

/// After a failed claim.
async fn give_up(mut device: Device) {
    if device.disconnect().await.is_err() {
        core::mem::forget(device);
    }
}

pub struct Bulk<'a> {
    device: Device,
    _claimed: InterfaceSession,
    interface: u8,
    input: EndpointHandle,
    output: EndpointHandle,
    events: &'a EventHandler,
    clock: &'a Clock,
}

impl<'a> Bulk<'a> {
    pub async fn claim(
        host: &mut USBHost,
        info: &DeviceInfo,
        events: &'a EventHandler,
        clock: &'a Clock,
    ) -> Result<Option<Self>, USBError> {
        let selection = info.configurations().iter().find_map(|config| {
            config.interfaces.iter().flat_map(|interface| &interface.alt_settings).find_map(|alt| {
                if (alt.class, alt.subclass, alt.protocol) != (0x08, 0x06, 0x50) {
                    return None;
                }
                let bulk = |input| {
                    alt.endpoints.iter()
                        .find(|ep| ep.transfer_type == EndpointType::Bulk && (ep.address & 0x80 != 0) == input)
                        .map(|ep| ep.address)
                };
                Some((config.configuration_value, alt.interface_number, alt.alternate_setting, bulk(true)?, bulk(false)?))
            })
        });
        let Some((config, interface, alternate, input, output)) = selection else {
            return Ok(None);
        };

        let mut device = host.open_device(info).await?;
        let opened = async {
            device.set_configuration(config).await?;
            let claimed = device.claim_interface(interface, alternate).await?;
            Ok((claimed.endpoint(input)?, claimed.endpoint(output)?, claimed))
        }.await;
        match opened {
            Ok((input, output, claimed)) => Ok(Some(Self {
                input,
                output,
                device,
                _claimed: claimed,
                interface,
                events,
                clock,
            })),
            Err(error) => {
                give_up(device).await;
                Err(error)
            }
        }
    }

    /// See [`release`]: the device left the bus.
    pub fn release(&mut self) -> bool {
        release(&mut self.device, self.events, self.clock)
    }

    fn transfer(&self, endpoint: &EndpointHandle, request: TransferRequest) -> Result<usize, TransferError> {
        let id = endpoint.submit(request).map_err(transfer_error)?;
        let start = self.clock.ticks();
        let result = loop {
            pump(self.events);
            if let Some(result) = endpoint.reclaim(id).map_err(transfer_error)? {
                break result;
            }
            if self.clock.elapsed(start, BULK_LIMIT) {
                crate::log(format_args!("usb: bulk transfer timed out"));
                match drive(endpoint.abort(id), self.events, self.clock) {
                    Some(Ok(result)) => break result,
                    _ => return Err(TransferError::Io),
                }
            }
            self.clock.pause(start);
        };
        match result.status {
            TransferStatus::Completed => Ok(result.actual_length),
            TransferStatus::Stalled => Err(TransferError::Stall),
            _ => Err(TransferError::Io),
        }
    }

    fn control(&mut self, setup: ControlSetup) -> Result<(), TransferError> {
        drive_for(self.device.control_out(setup, &[]), self.events, self.clock, "control transfer", CONTROL_LIMIT)
            .map(|_| ())
            .map_err(transfer_error)
    }
}

impl BulkTransport for Bulk<'_> {
    fn bulk_out(&mut self, bytes: &[u8]) -> Result<usize, TransferError> {
        self.transfer(&self.output, TransferRequest::bulk_out(bytes))
    }

    fn bulk_in(&mut self, bytes: &mut [u8]) -> Result<usize, TransferError> {
        self.transfer(&self.input, TransferRequest::bulk_in(bytes))
    }

    fn clear_halt(&mut self, input: bool) -> Result<(), TransferError> {
        let endpoint = if input { self.input.clone() } else { self.output.clone() };
        self.control(ControlSetup {
            request_type: RequestType::Standard,
            recipient: Recipient::Endpoint,
            request: Request::ClearFeature,
            value: 0, // ENDPOINT_HALT
            index: u16::from(endpoint.info().address.raw()),
        })?;
        drive(endpoint.reset(), self.events, self.clock).map_err(transfer_error)
    }

    fn reset(&mut self) -> Result<(), TransferError> {
        self.control(ControlSetup {
            request_type: RequestType::Class,
            recipient: Recipient::Interface,
            request: Request::Other(0xff), // Bulk-Only Mass Storage Reset
            value: 0,
            index: u16::from(self.interface),
        })
    }

    fn max_lun(&mut self) -> Result<u8, TransferError> {
        let mut lun = [0];
        let setup = ControlSetup {
            request_type: RequestType::Class,
            recipient: Recipient::Interface,
            request: Request::Other(0xfe), // Get Max LUN
            value: 0,
            index: u16::from(self.interface),
        };
        match drive_for(self.device.control_in(setup, &mut lun), self.events, self.clock, "control transfer", CONTROL_LIMIT) {
            Ok(1) => Ok(lun[0]),
            Ok(_) => Ok(0),
            Err(error) => Err(transfer_error(error)),
        }
    }
}

fn transfer_error(error: UsbTransferError) -> TransferError {
    match error {
        UsbTransferError::Disconnected | UsbTransferError::NoDevice => TransferError::Disconnected,
        UsbTransferError::Stall => TransferError::Stall,
        _ => TransferError::Io,
    }
}

/// HID class requests (HID 1.11 §7.2).
const HID_SET_REPORT: u8 = 0x09;
const HID_SET_IDLE: u8 = 0x0A;
const HID_SET_PROTOCOL: u8 = 0x0B;
/// The class descriptor type of a report descriptor.
const HID_REPORT_DESCRIPTOR: u16 = 0x22;
/// The longest report descriptor read (the request returns what the
/// device has; real ones are a few hundred bytes).
const REPORT_DESCRIPTOR_MAX: usize = 4096;

/// One HID interface: the parsed device, its interrupt IN endpoint and
/// the report transfer kept in flight between interrupts.
pub struct HidInterface {
    _claimed: InterfaceSession,
    pub interface: u8,
    pub hid: drv_usb::hid::HidDevice,
    input: EndpointHandle,
    /// The report buffer; the controller writes it while `pending` is
    /// set, so it lives (and does not move) as long as the interface.
    buffer: alloc::boxed::Box<[u8]>,
    pending: Option<crab_usb::usb_if::endpoint::RequestId>,
    /// Failed transfers in a row.
    errors: u8,
}

/// After this many failures in a row an interface is left alone (an
/// unplugged device fails until its port reports the disconnect).
const HID_MAX_ERRORS: u8 = 10;

/// Every HID interface of one device (a keyboard with a media-key
/// interface, a combo receiver).
pub struct HidPort<'a> {
    device: Device,
    pub interfaces: alloc::vec::Vec<HidInterface>,
    events: &'a EventHandler,
    clock: &'a Clock,
}

/// What [`HidPort::poll`] found on one interface.
pub enum Report<'r> {
    Data(&'r [u8]),
    /// The device left.
    Gone,
}

impl<'a> HidPort<'a> {
    /// Opens `info` if it has HID interfaces with an interrupt IN
    /// endpoint: report protocol, no idle repeat, descriptor parsed.
    /// `Ok(None)` — not a HID device (or nothing the driver can read).
    pub async fn claim(
        host: &mut USBHost,
        info: &DeviceInfo,
        events: &'a EventHandler,
        clock: &'a Clock,
    ) -> Result<Option<Self>, USBError> {
        let Some(config) = info.configurations().first() else { return Ok(None) };
        let candidates: alloc::vec::Vec<(u8, u8, u8, u8, usize)> = config.interfaces.iter()
            .filter_map(|interface| interface.alt_settings.first())
            .filter(|alt| alt.class == 0x03)
            .filter_map(|alt| {
                let ep = alt.endpoints.iter().find(|ep| {
                    ep.transfer_type == EndpointType::Interrupt && ep.address & 0x80 != 0
                })?;
                Some((alt.interface_number, alt.alternate_setting, alt.subclass, ep.address,
                    usize::from(ep.max_packet_size).max(8)))
            })
            .collect();
        if candidates.is_empty() {
            return Ok(None);
        }
        let mut device = host.open_device(info).await?;
        let interfaces = match Self::open(&mut device, config.configuration_value, candidates).await {
            Ok(interfaces) if !interfaces.is_empty() => interfaces,
            other => {
                give_up(device).await;
                return other.map(|_| None);
            }
        };
        Ok(Some(Self { device, interfaces, events, clock }))
    }

    /// The interfaces that the driver can read, one by one: a refusal of
    /// one does not hide the others.
    async fn open(
        device: &mut Device,
        configuration: u8,
        candidates: alloc::vec::Vec<(u8, u8, u8, u8, usize)>,
    ) -> Result<alloc::vec::Vec<HidInterface>, USBError> {
        device.set_configuration(configuration).await?;
        let mut interfaces = alloc::vec::Vec::new();
        for (number, alternate, subclass, address, packet) in candidates {
            let claimed = match device.claim_interface(number, alternate).await {
                Ok(claimed) => claimed,
                Err(error) => {
                    crate::log(format_args!("usb: HID interface {number}: {error}"));
                    continue;
                }
            };
            let class_out = |request, value| ControlSetup {
                request_type: RequestType::Class,
                recipient: Recipient::Interface,
                request: Request::Other(request),
                value,
                index: u16::from(number),
            };
            // A boot-subclass device starts in whatever protocol the
            // firmware left; the report protocol is what the descriptor
            // describes. Devices that refuse are told nothing more.
            if subclass == 1 {
                let _ = device.control_out(class_out(HID_SET_PROTOCOL, 1), &[]).await;
            }
            // Idle 0: report on change only (no repeats from the device;
            // autorepeat is the consumer's policy — INPUT.md D3).
            let _ = device.control_out(class_out(HID_SET_IDLE, 0), &[]).await;
            let mut descriptor = alloc::vec![0u8; REPORT_DESCRIPTOR_MAX];
            let setup = ControlSetup {
                request_type: RequestType::Standard,
                recipient: Recipient::Interface,
                request: Request::GetDescriptor,
                value: HID_REPORT_DESCRIPTOR << 8,
                index: u16::from(number),
            };
            let length = match device.control_in(setup, &mut descriptor).await {
                Ok(length) => length,
                Err(_) => continue,
            };
            let Ok(hid) = drv_usb::hid::HidDevice::new(&descriptor[..length]) else { continue };
            interfaces.push(HidInterface {
                input: claimed.endpoint(address)?,
                _claimed: claimed,
                interface: number,
                hid,
                buffer: alloc::vec![0u8; packet].into_boxed_slice(),
                pending: None,
                errors: 0,
            });
        }
        Ok(interfaces)
    }

    /// See [`release`]: the device left the bus.
    pub fn release(mut self) {
        if !release(&mut self.device, self.events, self.clock) {
            core::mem::forget(self);
        }
    }

    pub fn vendor_product(&self) -> (u16, u16) {
        (self.device.vendor_id(), self.device.product_id())
    }

    /// Keeps one report transfer in flight on interface `index` and
    /// hands a completed one to `sink`. Never blocks.
    pub fn poll(&mut self, index: usize, mut sink: impl FnMut(&mut drv_usb::hid::HidDevice, Report<'_>)) {
        let Some(i) = self.interfaces.get_mut(index) else { return };
        let mut failed = false;
        if let Some(id) = i.pending {
            match i.input.reclaim(id) {
                Ok(None) => return,
                Ok(Some(done)) => {
                    i.pending = None;
                    match done.status {
                        TransferStatus::Completed => {
                            i.errors = 0;
                            let n = done.actual_length.min(i.buffer.len());
                            sink(&mut i.hid, Report::Data(&i.buffer[..n]));
                        }
                        _ => failed = true,
                    }
                }
                Err(UsbTransferError::Disconnected | UsbTransferError::NoDevice) => {
                    i.pending = None;
                    sink(&mut i.hid, Report::Gone);
                    return;
                }
                Err(_) => {
                    i.pending = None;
                    failed = true;
                }
            }
        }
        if failed {
            i.errors = i.errors.saturating_add(1);
            if i.errors < HID_MAX_ERRORS {
                // The controller halted the pipe: clear the device's halt,
                // then the controller's, or no report ever comes again.
                let setup = ControlSetup {
                    request_type: RequestType::Standard,
                    recipient: Recipient::Endpoint,
                    request: Request::ClearFeature,
                    value: 0, // ENDPOINT_HALT
                    index: u16::from(i.input.info().address.raw()),
                };
                let _ = drive_for(self.device.control_out(setup, &[]), self.events, self.clock, "control transfer", CONTROL_LIMIT);
                let _ = drive(i.input.reset(), self.events, self.clock);
            }
        }
        if i.errors >= HID_MAX_ERRORS {
            return;
        }
        match i.input.submit(TransferRequest::interrupt_in(&mut i.buffer)) {
            Ok(id) => i.pending = Some(id),
            Err(UsbTransferError::Disconnected | UsbTransferError::NoDevice) => sink(&mut i.hid, Report::Gone),
            Err(_) => {}
        }
    }

    /// Sends interface `index`'s LED report (SET_REPORT, output type).
    pub fn send_leds(&mut self, index: usize) {
        let Some(i) = self.interfaces.get(index) else { return };
        let Some((id, bytes)) = i.hid.led_report() else { return };
        let setup = ControlSetup {
            request_type: RequestType::Class,
            recipient: Recipient::Interface,
            request: Request::Other(HID_SET_REPORT),
            value: 0x0200 | u16::from(id), // report type 2 = output
            index: u16::from(i.interface),
        };
        let _ = drive_for(self.device.control_out(setup, &bytes), self.events, self.clock, "control transfer", CONTROL_LIMIT);
    }
}
