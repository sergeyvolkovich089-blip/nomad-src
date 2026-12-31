use alloc::{
    boxed::Box,
    collections::{VecDeque, btree_map::BTreeMap},
    vec,
    vec::Vec,
};

use futures::{
    FutureExt,
    future::{BoxFuture, LocalBoxFuture},
};
use usb_if::{
    descriptor::{ConfigurationDescriptor, DeviceDescriptor},
    err::USBError,
};

use super::osal::Kernel;
use crate::{
    DeviceAddressInfo,
    backend::{
        BackendOp,
        kmod::hub::{Hub, HubDevice, HubId, HubInfo, HubOp, PortChangeInfo, PortEvent},
        ty::{DeviceInfoOp, DeviceOp, EventHandlerOp, ProbeChangesOp, ProbedDeviceInfoOp},
    },
};

pub trait CoreOp: Send + 'static {
    /// Prepares and starts the controller while keeping its IRQ source masked.
    fn prepare_controller<'a>(&'a mut self) -> BoxFuture<'a, Result<(), USBError>>;

    fn root_hub(&mut self) -> Box<dyn HubOp>;

    fn new_addressed_device<'a>(
        &'a mut self,
        addr: DeviceAddressInfo,
    ) -> BoxFuture<'a, Result<Box<dyn DeviceOp>, USBError>>;

    fn create_event_handler(&mut self) -> Box<dyn EventHandlerOp>;

    fn enable_irq(&mut self) -> Result<(), USBError>;

    fn disable_irq(&mut self) -> Result<(), USBError>;

    fn dwc2_transfer_stats(&self) -> Option<crate::Dwc2TransferStats> {
        None
    }

    fn reset_dwc2_transfer_stats(&self) {}

    fn kernel(&self) -> &Kernel;
}

pub struct Core {
    pub(crate) backend: Box<dyn CoreOp>,
    hubs: BTreeMap<HubId, Hub>,
    root_hub: Option<HubId>,
    pending_root_hub: Option<Box<dyn HubOp>>,
    topology: BTreeMap<(HubId, u8), TopologyDevice>,
    inited_devices: BTreeMap<usize, Box<dyn DeviceOp>>,
    next_hub_id: usize,
    next_device_id: usize,
}

#[derive(Clone, Copy)]
struct TopologyDevice {
    device_id: usize,
    child_hub: Option<HubId>,
}

impl Core {
    pub(crate) fn new(backend: impl CoreOp) -> Self {
        Self {
            root_hub: None,
            pending_root_hub: None,
            backend: Box::new(backend),
            hubs: BTreeMap::new(),
            topology: BTreeMap::new(),
            inited_devices: BTreeMap::new(),
            next_hub_id: 1,
            next_device_id: 1,
        }
    }

    fn hub_infos(&self) -> BTreeMap<HubId, HubInfo> {
        self.hubs
            .iter()
            .map(|(id, hub)| (*id, hub.info.clone()))
            .collect()
    }

    fn allocate_hub_id(&mut self) -> HubId {
        let id = HubId::new(self.next_hub_id);
        self.next_hub_id += 1;
        id
    }

    fn allocate_device_id(&mut self) -> usize {
        let id = self.next_device_id;
        self.next_device_id += 1;
        id
    }

    /// Nomad patch: walks every hub, new ones included. A port, a device
    /// or a hub that fails is logged and left for the next pass; it never
    /// hides the rest of the bus.
    async fn probe_devices(&mut self) -> Result<ProbeChangesOp, USBError> {
        let mut connected: Vec<ProbedDeviceInfoOp> = Vec::new();
        let mut disconnected = Vec::new();

        for hub in self.hubs.values_mut() {
            hub.backend.start_pass();
        }
        let mut queue = self.hubs.keys().copied().collect::<VecDeque<_>>();
        while let Some(id) = queue.pop_front() {
            // The hub may have left with a parent handled before it.
            while let Some(hub) = self.hubs.get_mut(&id) {
                let events = match hub.backend.changed_ports().await {
                    Ok(events) => {
                        hub.failures = 0;
                        events
                    }
                    Err(error) => {
                        disconnected.extend(self.hub_failed(id, error).await);
                        break;
                    }
                };
                // An external hub hands out one new device at a time.
                let more = events
                    .iter()
                    .any(|event| matches!(event, PortEvent::Connected(_)));
                for event in events {
                    match event {
                        PortEvent::Connected(info) => {
                            let port_id = info.port_id;
                            match self.connect_port(id, info).await {
                                Ok((device, new_hub)) => {
                                    connected.push(device);
                                    queue.extend(new_hub);
                                }
                                Err(error) => {
                                    warn!("{id:?} port {port_id}: device not enumerated: {error}");
                                    if let Some(hub) = self.hubs.get_mut(&id) {
                                        hub.backend.fail_port(port_id).await;
                                    }
                                }
                            }
                        }
                        PortEvent::Disconnected { port_id } => {
                            disconnected.extend(self.disconnect_port(id, port_id).await);
                        }
                    }
                }
                if !more {
                    break;
                }
            }
        }

        // Came and went within this pass.
        connected.retain(|device| {
            let (ProbedDeviceInfoOp::Device(info) | ProbedDeviceInfoOp::Hub(info)) = device;
            !disconnected.contains(&info.id())
        });
        Ok(ProbeChangesOp {
            connected,
            disconnected,
        })
    }

    /// A hub did not answer. Three passes in a row, and it is enumerated
    /// anew, with everything behind it.
    async fn hub_failed(&mut self, id: HubId, error: USBError) -> Vec<usize> {
        const MAX_FAILURES: u8 = 3;
        let Some(hub) = self.hubs.get_mut(&id) else {
            return Vec::new();
        };
        hub.failures = hub.failures.saturating_add(1);
        warn!("{id:?} does not answer ({}): {error}", hub.failures);
        let (failures, port_id) = (hub.failures, hub.info.port_id);
        let Some(parent) = hub.info.parent else {
            return Vec::new();
        };
        if failures < MAX_FAILURES {
            return Vec::new();
        }
        let gone = self.disconnect_port(parent, port_id).await;
        if let Some(parent) = self.hubs.get_mut(&parent) {
            parent.backend.fail_port(port_id).await;
        }
        gone
    }

    async fn connect_port(
        &mut self,
        parent_hub: HubId,
        address: PortChangeInfo,
    ) -> Result<(ProbedDeviceInfoOp, Option<HubId>), USBError> {
        if self.topology.contains_key(&(parent_hub, address.port_id)) {
            return Err(USBError::InterfaceBroken);
        }
        let parent_slot_id = self
            .hubs
            .get(&parent_hub)
            .ok_or(USBError::NotFound)?
            .backend
            .slot_id();
        let device = self
            .backend
            .new_addressed_device(DeviceAddressInfo {
                root_port_id: address.root_port_id,
                port_speed: address.port_speed,
                parent_hub: Some(parent_hub),
                port_id: address.port_id,
                infos: self.hub_infos(),
            })
            .await?;
        let device_id = self.allocate_device_id();
        let desc = device.descriptor().clone();
        let configs = device.configuration_descriptors().to_vec();

        if let Some(settings) =
            HubDevice::is_hub(device.descriptor(), device.configuration_descriptors())
        {
            let hub_device = HubDevice::new(
                device.into(),
                settings,
                address.root_port_id,
                parent_slot_id,
                self.backend.kernel(),
            )
            .await?;
            let mut hub = Hub::new(
                Box::new(hub_device),
                &self.hub_infos(),
                address.port_id,
                Some(parent_hub),
            );
            hub.info = match hub.backend.init(hub.info.clone()).await {
                Ok(info) => info,
                Err(error) => {
                    if let Err(left) = hub.backend.disconnect().await {
                        warn!("failed hub not released: {left}");
                    }
                    return Err(error);
                }
            };
            let hub_id = self.allocate_hub_id();
            self.hubs.insert(hub_id, hub);
            self.topology.insert(
                (parent_hub, address.port_id),
                TopologyDevice {
                    device_id,
                    child_hub: Some(hub_id),
                },
            );
            info!(
                "Added USB hub {hub_id:?} on {parent_hub:?}:{}",
                address.port_id
            );
            Ok((
                ProbedDeviceInfoOp::Hub(Box::new(DeviceInfo::new(device_id, desc, &configs))),
                Some(hub_id),
            ))
        } else {
            self.inited_devices.insert(device_id, device);
            self.topology.insert(
                (parent_hub, address.port_id),
                TopologyDevice {
                    device_id,
                    child_hub: None,
                },
            );
            Ok((
                ProbedDeviceInfoOp::Device(Box::new(DeviceInfo::new(device_id, desc, &configs))),
                None,
            ))
        }
    }

    async fn disconnect_port(
        &mut self,
        parent_hub: HubId,
        port_id: u8,
    ) -> Vec<usize> {
        let Some(root) = self.topology.remove(&(parent_hub, port_id)) else {
            return Vec::new();
        };
        let mut devices = vec![root];
        let mut hub_queue = root.child_hub.into_iter().collect::<Vec<_>>();
        let mut hubs = Vec::new();
        while let Some(hub_id) = hub_queue.pop() {
            hubs.push(hub_id);
            let ports = self
                .topology
                .keys()
                .filter_map(|(owner, port)| (*owner == hub_id).then_some(*port))
                .collect::<Vec<_>>();
            for port in ports {
                if let Some(device) = self.topology.remove(&(hub_id, port)) {
                    hub_queue.extend(device.child_hub);
                    devices.push(device);
                }
            }
        }

        for hub_id in hubs.into_iter().rev() {
            if let Some(mut hub) = self.hubs.remove(&hub_id) {
                if let Err(error) = hub.backend.disconnect().await {
                    warn!("{hub_id:?} not released: {error}");
                }
            }
        }
        for device in &devices {
            if let Some(mut unopened) = self.inited_devices.remove(&device.device_id) {
                if let Err(error) = unopened.disconnect().await {
                    warn!("device {} not released: {error}", device.device_id);
                }
            }
        }
        devices.into_iter().map(|device| device.device_id).collect()
    }

}

impl BackendOp for Core {
    fn init<'a>(&'a mut self) -> BoxFuture<'a, Result<(), USBError>> {
        async {
            self.backend.prepare_controller().await?;
            if let Err(error) = self.backend.enable_irq() {
                let _rollback_result = self.backend.disable_irq();
                return Err(error);
            }

            let root_hub_backend = self
                .pending_root_hub
                .take()
                .unwrap_or_else(|| self.backend.root_hub());
            let mut root_hub = Hub::new(root_hub_backend, &self.hub_infos(), 0, None);
            let info = match root_hub.backend.init(root_hub.info.clone()).await {
                Ok(info) => info,
                Err(error) => {
                    self.pending_root_hub = Some(root_hub.backend);
                    let _rollback_result = self.backend.disable_irq();
                    return Err(error);
                }
            };
            root_hub.info = info;

            let id = self.allocate_hub_id();
            self.hubs.insert(id, root_hub);
            self.root_hub = Some(id);
            Ok(())
        }
        .boxed()
    }

    fn device_list<'a>(&'a mut self) -> BoxFuture<'a, Result<ProbeChangesOp, USBError>> {
        self.probe_devices().boxed()
    }

    fn open_device<'a>(
        &'a mut self,
        dev: &'a dyn crate::backend::ty::DeviceInfoOp,
    ) -> LocalBoxFuture<'a, Result<Box<dyn DeviceOp>, USBError>> {
        async {
            self.inited_devices
                .remove(&dev.id())
                .ok_or(USBError::NotFound)
        }
        .boxed()
    }

    fn create_event_handler(&mut self) -> Box<dyn EventHandlerOp> {
        self.backend.create_event_handler()
    }

    fn enable_irq(&mut self) -> Result<(), USBError> {
        self.backend.enable_irq()
    }

    fn disable_irq(&mut self) -> Result<(), USBError> {
        self.backend.disable_irq()
    }

    fn dwc2_transfer_stats(&self) -> Option<crate::Dwc2TransferStats> {
        self.backend.dwc2_transfer_stats()
    }

    fn reset_dwc2_transfer_stats(&self) {
        self.backend.reset_dwc2_transfer_stats();
    }
}

#[derive(Debug, Clone)]
pub struct DeviceInfo {
    id: usize,
    desc: DeviceDescriptor,
    config_desc: Vec<ConfigurationDescriptor>,
}

impl DeviceInfo {
    pub fn new(id: usize, desc: DeviceDescriptor, config_desc: &[ConfigurationDescriptor]) -> Self {
        Self {
            id,
            desc,
            config_desc: config_desc.to_vec(),
        }
    }
}

impl DeviceInfoOp for DeviceInfo {
    fn id(&self) -> usize {
        self.id
    }

    fn backend_name(&self) -> &str {
        "kernel"
    }

    fn descriptor(&self) -> &DeviceDescriptor {
        &self.desc
    }

    fn configuration_descriptors(&self) -> &[ConfigurationDescriptor] {
        &self.config_desc
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::{sync::Arc, vec, vec::Vec};
    use core::{
        future::Future,
        pin::Pin,
        ptr,
        task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    };
    use std::sync::Mutex;

    use futures::FutureExt;

    use super::*;
    use crate::backend::ty::{Event, EventHandlerOp};

    struct TestCore {
        calls: Arc<Mutex<Vec<&'static str>>>,
        fail_root_hub: bool,
    }

    impl CoreOp for TestCore {
        fn prepare_controller<'a>(&'a mut self) -> BoxFuture<'a, Result<(), USBError>> {
            self.calls.lock().unwrap().push("prepare");
            async { Ok(()) }.boxed()
        }

        fn root_hub(&mut self) -> Box<dyn HubOp> {
            Box::new(TestRootHub {
                calls: self.calls.clone(),
                fail_init: self.fail_root_hub,
            })
        }

        fn new_addressed_device<'a>(
            &'a mut self,
            _addr: DeviceAddressInfo,
        ) -> BoxFuture<'a, Result<Box<dyn DeviceOp>, USBError>> {
            async { Err(USBError::NotSupported) }.boxed()
        }

        fn create_event_handler(&mut self) -> Box<dyn EventHandlerOp> {
            Box::new(TestEventHandler)
        }

        fn enable_irq(&mut self) -> Result<(), USBError> {
            self.calls.lock().unwrap().push("enable");
            Ok(())
        }

        fn disable_irq(&mut self) -> Result<(), USBError> {
            self.calls.lock().unwrap().push("disable");
            Ok(())
        }

        fn kernel(&self) -> &Kernel {
            unreachable!("the lifecycle test does not probe devices")
        }
    }

    struct TestRootHub {
        calls: Arc<Mutex<Vec<&'static str>>>,
        fail_init: bool,
    }

    impl HubOp for TestRootHub {
        fn init<'a>(&'a mut self, info: HubInfo) -> BoxFuture<'a, Result<HubInfo, USBError>> {
            self.calls.lock().unwrap().push("root-hub-init");
            async move {
                if self.fail_init {
                    Err(USBError::NotInitialized)
                } else {
                    Ok(info)
                }
            }
            .boxed()
        }

        fn changed_ports<'a>(&'a mut self) -> BoxFuture<'a, Result<Vec<PortEvent>, USBError>> {
            async { Ok(Vec::new()) }.boxed()
        }

        fn slot_id(&self) -> u8 {
            0
        }
    }

    struct TestEventHandler;

    impl EventHandlerOp for TestEventHandler {
        fn acknowledge_irq(&self) -> bool {
            false
        }

        fn drain_event(&self) -> Event {
            Event::Nothing
        }

        fn rearm_irq(&self) {}
    }

    fn block_on_ready<F: Future>(mut future: F) -> F::Output {
        let waker = noop_waker();
        let mut context = Context::from_waker(&waker);
        match unsafe { Pin::new_unchecked(&mut future) }.poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("test future unexpectedly pending"),
        }
    }

    fn noop_waker() -> Waker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(ptr::null(), &VTABLE)
        }
        unsafe fn wake(_: *const ()) {}
        unsafe fn wake_by_ref(_: *const ()) {}
        unsafe fn drop(_: *const ()) {}

        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);

        unsafe { Waker::from_raw(RawWaker::new(ptr::null(), &VTABLE)) }
    }

    #[test]
    fn core_arms_irq_before_root_hub_commands() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut core = Core::new(TestCore {
            calls: calls.clone(),
            fail_root_hub: false,
        });

        block_on_ready(core.init()).unwrap();

        assert_eq!(
            *calls.lock().unwrap(),
            vec!["prepare", "enable", "root-hub-init"]
        );
    }

    #[test]
    fn root_hub_failure_masks_controller_once() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut core = Core::new(TestCore {
            calls: calls.clone(),
            fail_root_hub: true,
        });

        assert!(block_on_ready(core.init()).is_err());

        assert_eq!(
            *calls.lock().unwrap(),
            vec!["prepare", "enable", "root-hub-init", "disable"]
        );
    }

    // ---- Nomad patch: a bus with an external hub -----------------------

    use usb_if::{
        endpoint::{EndpointInfo, RequestId, TransferCompletion, TransferRequest, TransferStatus},
        err::TransferError,
        host::hub::Speed,
        transfer::{Recipient, Request, RequestType},
    };

    use crate::{
        backend::ty::{
            HubParams,
            ep::{EndpointHandle, EndpointOp},
        },
        osal::KernelOp,
    };

    /// A port of the modelled high speed hub.
    #[derive(Clone, Copy, Default)]
    struct BusPort {
        connected: bool,
        enabled: bool,
        /// Has an address of its own.
        addressed: bool,
        change: u16,
        /// Enumerations that fail before one succeeds.
        failures: usize,
        tries: usize,
    }

    /// One hub on the root port; a device's number is its port's.
    struct Bus {
        ports: [BusPort; 4],
        hub_dead: bool,
        hub_present: bool,
        released: Vec<usize>,
    }

    type SharedBus = Arc<Mutex<Bus>>;

    struct BusCore(SharedBus, Kernel);
    struct BusRoot(SharedBus, bool);
    struct BusDevice {
        bus: SharedBus,
        number: usize,
        desc: DeviceDescriptor,
        configs: Vec<ConfigurationDescriptor>,
        ctrl: EndpointHandle,
    }
    /// The hub's control endpoint.
    struct HubPipe(SharedBus, Option<Result<usize, TransferError>>);

    impl EndpointOp for HubPipe {
        fn submit_request(&mut self, request: TransferRequest) -> Result<RequestId, TransferError> {
            let TransferRequest::Control { setup, buffer, .. } = request else {
                unreachable!()
            };
            let mut bus = self.0.lock().unwrap();
            let mut answer = Vec::new();
            let port = usize::from(setup.index).wrapping_sub(1);
            if bus.hub_dead {
                self.1 = Some(Err(TransferError::Stall));
                return Ok(RequestId::new(1));
            }
            assert!(matches!(setup.request_type, RequestType::Class));
            match (setup.request, setup.recipient) {
                (Request::GetDescriptor, _) => answer = vec![9, 0x29, 4, 0, 0, 50, 0, 0, 0xff],
                (Request::GetStatus, Recipient::Device) => answer = vec![0; 4],
                (Request::GetStatus, _) => {
                    let p = bus.ports[port];
                    let status = u16::from(p.connected) | u16::from(p.enabled) << 1 | 0x0500;
                    answer.extend(status.to_le_bytes());
                    answer.extend(p.change.to_le_bytes());
                }
                (Request::SetFeature, _) if setup.value == 4 => {
                    // The rule under test: two devices never share address 0.
                    assert!(
                        !bus.ports.iter().enumerate().any(|(other, p)| other != port
                            && p.connected
                            && p.enabled
                            && !p.addressed),
                        "port {} reset while another device is at address 0",
                        port + 1
                    );
                    let p = &mut bus.ports[port];
                    p.enabled = true;
                    p.addressed = false;
                    p.change |= 1 << 4;
                }
                (Request::SetFeature, _) => {}
                (Request::ClearFeature, _) => {
                    let p = &mut bus.ports[port];
                    match setup.value {
                        1 => p.enabled = false,
                        16 => p.change &= !1,
                        20 => p.change &= !(1 << 4),
                        _ => {}
                    }
                }
                other => unreachable!("{other:?}"),
            }
            if let Some(buffer) = buffer {
                let length = answer.len().min(buffer.len);
                // SAFETY: the request's buffer outlives the transfer.
                unsafe { ptr::copy_nonoverlapping(answer.as_ptr(), buffer.ptr.as_ptr(), length) };
            }
            self.1 = Some(Ok(answer.len()));
            Ok(RequestId::new(1))
        }

        fn reclaim_request(
            &mut self,
            id: RequestId,
        ) -> Option<Result<TransferCompletion, TransferError>> {
            self.1.take().map(|result| {
                result.map(|actual_length| TransferCompletion {
                    request_id: id,
                    status: TransferStatus::Completed,
                    actual_length,
                    iso_packets: Vec::new(),
                })
            })
        }

        fn register_waker(&self, _id: RequestId, _cx: &mut Context<'_>) {}
    }

    impl DeviceOp for BusDevice {
        fn id(&self) -> usize {
            self.number
        }
        fn backend_name(&self) -> &str {
            "bus"
        }
        fn descriptor(&self) -> &DeviceDescriptor {
            &self.desc
        }
        fn configuration_descriptors(&self) -> &[ConfigurationDescriptor] {
            &self.configs
        }
        fn ctrl_ep_ref(&self) -> &EndpointHandle {
            &self.ctrl
        }
        fn ctrl_ep_mut(&mut self) -> &mut EndpointHandle {
            &mut self.ctrl
        }
        fn claim_interface<'a>(
            &'a mut self,
            _interface: u8,
            _alternate: u8,
        ) -> BoxFuture<'a, Result<BTreeMap<u8, EndpointHandle>, USBError>> {
            async { Err(USBError::NotSupported) }.boxed()
        }
        fn release_interface<'a>(&'a mut self, _: u8) -> BoxFuture<'a, Result<(), USBError>> {
            async { Ok(()) }.boxed()
        }
        fn set_configuration<'a>(&'a mut self, _: u8) -> BoxFuture<'a, Result<(), USBError>> {
            async { Ok(()) }.boxed()
        }
        fn disconnect(&mut self) -> BoxFuture<'_, Result<(), USBError>> {
            self.bus.lock().unwrap().released.push(self.number);
            async { Ok(()) }.boxed()
        }
        fn update_hub(&mut self, _: HubParams) -> BoxFuture<'_, Result<(), USBError>> {
            async { Ok(()) }.boxed()
        }
    }

    impl HubOp for BusRoot {
        fn init<'a>(&'a mut self, info: HubInfo) -> BoxFuture<'a, Result<HubInfo, USBError>> {
            async { Ok(info) }.boxed()
        }
        fn changed_ports<'a>(&'a mut self) -> BoxFuture<'a, Result<Vec<PortEvent>, USBError>> {
            let present = self.0.lock().unwrap().hub_present;
            let events = match (self.1, present) {
                (false, true) => vec![PortEvent::Connected(PortChangeInfo {
                    root_port_id: 6,
                    port_id: 6,
                    port_speed: Speed::High,
                })],
                (true, false) => vec![PortEvent::Disconnected { port_id: 6 }],
                _ => Vec::new(),
            };
            self.1 = present;
            async { Ok(events) }.boxed()
        }
        fn slot_id(&self) -> u8 {
            0
        }
    }

    impl CoreOp for BusCore {
        fn prepare_controller<'a>(&'a mut self) -> BoxFuture<'a, Result<(), USBError>> {
            async { Ok(()) }.boxed()
        }
        fn root_hub(&mut self) -> Box<dyn HubOp> {
            Box::new(BusRoot(self.0.clone(), false))
        }
        fn new_addressed_device<'a>(
            &'a mut self,
            addr: DeviceAddressInfo,
        ) -> BoxFuture<'a, Result<Box<dyn DeviceOp>, USBError>> {
            let is_hub = addr.port_id == 6;
            if !is_hub {
                let mut bus = self.0.lock().unwrap();
                let port = &mut bus.ports[usize::from(addr.port_id) - 1];
                port.tries += 1;
                if port.failures > 0 {
                    port.failures -= 1;
                    return async { Err(USBError::Timeout) }.boxed();
                }
                port.addressed = true;
            }
            let class = if is_hub { 9 } else { 0 };
            let raw = [18, 1, 0, 2, class, 0, u8::from(is_hub), 64, 0x4b, 0x21, 0x50, 0x72, 0, 1, 0, 0, 0, 1];
            let config = [
                9, 2, 25, 0, 1, 1, 0, 0xe0, 50, //
                9, 4, 0, 0, 1, 9, 0, 0, 0, //
                7, 5, 0x81, 3, 1, 0, 12,
            ];
            let device = BusDevice {
                bus: self.0.clone(),
                number: usize::from(addr.port_id),
                desc: DeviceDescriptor::parse(&raw).unwrap(),
                configs: vec![ConfigurationDescriptor::parse(&config).unwrap()],
                ctrl: EndpointHandle::new(EndpointInfo::control(), HubPipe(self.0.clone(), None)),
            };
            async move { Ok(Box::new(device) as Box<dyn DeviceOp>) }.boxed()
        }
        fn create_event_handler(&mut self) -> Box<dyn EventHandlerOp> {
            Box::new(TestEventHandler)
        }
        fn enable_irq(&mut self) -> Result<(), USBError> {
            Ok(())
        }
        fn disable_irq(&mut self) -> Result<(), USBError> {
            Ok(())
        }
        fn kernel(&self) -> &Kernel {
            &self.1
        }
    }

    struct NoDelay;
    impl KernelOp for NoDelay {
        fn delay(&self, _: core::time::Duration) {}
    }

    /// The user's hub: an audio adapter on port 3, a stick on port 4.
    fn bus(audio_failures: usize) -> (SharedBus, Core) {
        let mut ports = [BusPort::default(); 4];
        for port in &mut ports[2..] {
            port.connected = true;
            port.change = 1;
        }
        ports[2].failures = audio_failures;
        let bus = Arc::new(Mutex::new(Bus {
            ports,
            hub_dead: false,
            hub_present: true,
            released: Vec::new(),
        }));
        let kernel = crate::backend::kmod::xhci::test_kernel_with(&NoDelay);
        let mut core = Core::new(BusCore(bus.clone(), kernel));
        block_on_ready(core.init()).unwrap();
        (bus, core)
    }

    /// Runs one pass; the numbers of plain devices found, and the ids gone.
    fn pass(core: &mut Core) -> (Vec<usize>, Vec<usize>) {
        let changes = block_on_ready(core.probe_devices()).unwrap();
        let found = changes
            .connected
            .iter()
            .filter_map(|device| match device {
                ProbedDeviceInfoOp::Device(info) => Some(core.inited_devices[&info.id()].id()),
                ProbedDeviceInfoOp::Hub(_) => None,
            })
            .collect();
        (found, changes.disconnected)
    }

    #[test]
    fn devices_behind_a_hub_are_addressed_one_at_a_time() {
        let (_bus, mut core) = bus(0);
        assert_eq!(pass(&mut core).0, [3, 4]);
        assert_eq!(pass(&mut core).0, []);
    }

    #[test]
    fn a_failing_neighbour_does_not_hide_the_stick_and_is_retried() {
        let (_bus, mut core) = bus(1);
        assert_eq!(pass(&mut core).0, [4]);
        assert_eq!(pass(&mut core).0, [3]);
    }

    #[test]
    fn a_broken_device_is_left_alone_until_its_replug() {
        let (bus, mut core) = bus(usize::MAX);
        for _ in 0..20 {
            pass(&mut core);
        }
        let tries = bus.lock().unwrap().ports[2].tries;
        assert_eq!(tries, usize::from(super::super::hub::MAX_PORT_ATTEMPTS));
        bus.lock().unwrap().ports[2].change |= 1;
        bus.lock().unwrap().ports[2].failures = 0;
        assert_eq!(pass(&mut core).0, [3]);
    }

    #[test]
    fn a_quick_replug_is_a_new_device() {
        let (bus, mut core) = bus(0);
        pass(&mut core);
        {
            let mut bus = bus.lock().unwrap();
            bus.ports[3].enabled = false;
            bus.ports[3].change |= 1;
        }
        let (found, gone) = pass(&mut core);
        assert_eq!((found.as_slice(), gone.len()), ([4].as_slice(), 1));
        assert_eq!(bus.lock().unwrap().released, [4]);
    }

    #[test]
    fn a_leaving_hub_takes_its_devices_along() {
        let (bus, mut core) = bus(0);
        pass(&mut core);
        bus.lock().unwrap().hub_present = false;
        assert_eq!(pass(&mut core).1.len(), 3);
        assert_eq!(bus.lock().unwrap().released.len(), 3);
        assert_eq!(core.hubs.len(), 1);
    }

    #[test]
    fn a_silent_hub_is_enumerated_anew() {
        let (bus, mut core) = bus(0);
        pass(&mut core);
        bus.lock().unwrap().hub_dead = true;
        assert!(pass(&mut core).1.is_empty());
        assert!(pass(&mut core).1.is_empty());
        assert_eq!(pass(&mut core).1.len(), 3);
    }
}
