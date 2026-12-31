//! xHCI Root Hub 实现
//!
//! 实现 xHCI 控制器的 Root Hub 功能，遵循 xHCI 规范第 4.19 章。

use alloc::{sync::Arc, vec::Vec};
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, Ordering},
};

use futures::{FutureExt, future::BoxFuture, task::AtomicWaker};
use usb_if::{err::USBError, host::hub::Speed};

use super::reg::{MemMapper, PortStatusRegisters, XhciRegisters};
use crate::backend::kmod::hub::{
    HubInfo, HubOp, MAX_PORT_ATTEMPTS, PortChangeInfo, PortEvent, PortState,
};

pub struct PortChangeWaker {
    ports: Arc<UnsafeCell<Vec<Port>>>,
}

unsafe impl Send for PortChangeWaker {}
unsafe impl Sync for PortChangeWaker {}

impl PortChangeWaker {
    #[allow(clippy::arc_with_non_send_sync)]
    pub fn new(port_num: u8) -> Self {
        let mut ports = Vec::with_capacity(port_num as usize);
        for i in 0..port_num {
            ports.push(Port {
                port_id: i + 1,
                change_waker: AtomicWaker::new(),
                changed: AtomicBool::new(false),
                state: PortState::Uninit,
                attempts: 0,
                skip: false,
            });
        }
        Self {
            ports: Arc::new(UnsafeCell::new(ports)),
        }
    }

    pub fn set_port_changed(&self, port_id: u8) {
        let ports = unsafe { &*self.ports.get() };
        let idx = (port_id - 1) as usize;
        debug!("Setting port {} changed", port_id);
        ports[idx].changed.store(true, Ordering::Release);
        ports[idx].change_waker.wake();
    }
}

pub struct Port {
    port_id: u8,
    change_waker: AtomicWaker,
    changed: AtomicBool,
    state: PortState,
    /// Nomad patch: enumerations since the last physical connect.
    attempts: u8,
    /// Nomad patch: failed in this pass.
    skip: bool,
}

/// xHCI Root Hub
///
/// Root Hub 是集成在 xHCI 控制器中的虚拟 Hub。
pub struct XhciRootHub {
    portsc: PortStatusRegisters<MemMapper>,

    ports: Arc<UnsafeCell<Vec<Port>>>,
}

unsafe impl Send for XhciRootHub {}

impl XhciRootHub {
    fn ports(&self) -> &[Port] {
        unsafe { &*self.ports.get() }
    }

    fn ports_mut(&mut self) -> &mut [Port] {
        unsafe { &mut *self.ports.get() }
    }
}

impl HubOp for XhciRootHub {
    fn changed_ports(&mut self) -> BoxFuture<'_, Result<Vec<PortEvent>, USBError>> {
        self._changed_ports().boxed()
    }

    fn init(&mut self, info: HubInfo) -> BoxFuture<'_, Result<HubInfo, USBError>> {
        async {
            let mut info = info;
            info.speed = Speed::SuperSpeedPlus;
            debug!("Resetting all ports of xHCI Root Hub");

            for idx in 0..self.portsc.len() {
                self.portsc.update_volatile_at(idx, |portsc| {
                    if !portsc.port_power() {
                        trace!("Powering on port {}", idx + 1);
                        portsc.set_port_power();
                    }
                });
            }

            for idx in 0..self.portsc.len() {
                self.portsc.update_volatile_at(idx, |portsc| {
                    portsc.set_0_port_enabled_disabled();
                    portsc.set_port_reset();
                });
            }

            Ok(info)
        }
        .boxed()
    }

    fn slot_id(&self) -> u8 {
        0
    }

    fn start_pass(&mut self) {
        for port in self.ports_mut() {
            port.skip = false;
        }
    }

    fn fail_port(&mut self, port_id: u8) -> BoxFuture<'_, ()> {
        let index = usize::from(port_id - 1);
        // Back to the default state for the next attempt.
        self.portsc.update_volatile_at(index, |portsc| {
            portsc.set_0_port_enabled_disabled();
            portsc.set_port_reset();
        });
        let port = &mut self.ports_mut()[index];
        port.state = PortState::Uninit;
        port.skip = true;
        async {}.boxed()
    }
}

impl XhciRootHub {
    /// 创建新的 xHCI Root Hub
    pub fn new(reg: XhciRegisters) -> Result<Self, USBError> {
        let portsc = reg.port_status_registers();
        let port_num = portsc.len();
        let ports = PortChangeWaker::new(port_num as _).ports.clone();

        Ok(Self { portsc, ports })
    }

    pub fn waker(&self) -> PortChangeWaker {
        PortChangeWaker {
            ports: self.ports.clone(),
        }
    }

    async fn _changed_ports(&mut self) -> Result<Vec<PortEvent>, USBError> {
        let mut events = self.handle_disconnected();
        self.handle_uninit().await?;
        events.extend(
            self.handle_reseted()
                .await?
                .into_iter()
                .map(PortEvent::Connected),
        );
        Ok(events)
    }

    /// Nomad patch: clears the port's change bits and tells whether the
    /// connection changed. The controller reports a port again only after
    /// all of them are clear (xHCI 4.19.2), and a quick replug is visible
    /// in nothing else.
    fn acknowledge_changes(&mut self, index: usize) -> bool {
        let status = self.portsc.read_volatile_at(index);
        if status.port_reset() {
            // Writing PR back would restart the reset; its end comes as
            // another change.
            return false;
        }
        let connection = status.connect_status_change();
        if connection
            || status.port_enabled_disabled_change()
            || status.warm_port_reset_change()
            || status.over_current_change()
            || status.port_reset_change()
            || status.port_link_state_change()
            || status.port_config_error_change()
        {
            // Write-one-to-clear: the ones just read go back.
            self.portsc.update_volatile_at(index, |portsc| {
                portsc.set_0_port_enabled_disabled();
            });
        }
        connection
    }

    fn handle_disconnected(&mut self) -> Vec<PortEvent> {
        let mut disconnected = Vec::new();
        for index in 0..self.portsc.len() {
            let status = self.portsc.read_volatile_at(index);
            let replugged = self.acknowledge_changes(index);
            let port = &mut self.ports_mut()[index];
            if replugged {
                port.attempts = 0;
                port.skip = false;
            }
            if matches!(port.state, PortState::Probed)
                && (replugged
                    || !status.current_connect_status()
                    || !status.port_enabled_disabled())
            {
                port.state = PortState::Uninit;
                disconnected.push(port.port_id);
            }
        }
        disconnected
            .into_iter()
            .map(|port_id| PortEvent::Disconnected { port_id })
            .collect()
    }

    async fn handle_uninit(&mut self) -> Result<(), USBError> {
        let uninited = self
            .ports()
            .iter()
            .filter(|port| matches!(port.state, PortState::Uninit))
            .map(|p| p.port_id)
            .collect::<Vec<_>>();

        for &id in &uninited {
            debug!("Waiting for port {id} reset ...");
            let i = (id - 1) as usize;

            let port = self.portsc.read_volatile_at(i);

            if port.port_reset() {
                continue;
            }

            debug!(
                "Port {} reset complete, enable={}, connect={}",
                id,
                port.port_enabled_disabled(),
                port.current_connect_status()
            );

            self.ports_mut()[i].state = PortState::Reseted;
        }

        Ok(())
    }

    async fn handle_reseted(&mut self) -> Result<Vec<PortChangeInfo>, USBError> {
        let reseted = self
            .ports()
            .iter()
            .filter(|port| matches!(port.state, PortState::Reseted))
            .filter(|port| !port.skip && port.attempts < MAX_PORT_ATTEMPTS)
            .map(|p| p.port_id)
            .collect::<Vec<_>>();

        let mut out = Vec::new();

        for &id in &reseted {
            let i = (id - 1) as usize;
            let portsc = self.portsc.read_volatile_at(i);
            if !portsc.current_connect_status() {
                // Nomad patch: a dead SuperSpeed link (SS.Inactive,
                // Compliance) comes back only after a warm reset.
                if matches!(portsc.port_link_state(), 6 | 10) && !portsc.port_reset() {
                    self.portsc.update_volatile_at(i, |portsc| {
                        portsc.set_0_port_enabled_disabled();
                        portsc.set_warm_port_reset();
                    });
                    let port = &mut self.ports_mut()[i];
                    port.state = PortState::Uninit;
                    port.attempts += 1;
                }
                continue;
            }
            if !portsc.port_enabled_disabled() {
                // Nomad patch: a device that connected after the init's
                // one reset (a USB 2 device re-attaches ~100 ms after the
                // controller reset; a hot-plugged one any time) is
                // connected but not enabled — USB 2 ports enable only
                // through a port reset. Reset it now; the next probe
                // finds it enabled. (USB 3 ports enable on their own.)
                if !portsc.port_reset() {
                    debug!("Port {} connected but not enabled: resetting", id);
                    self.portsc.update_volatile_at(i, |portsc| {
                        portsc.set_0_port_enabled_disabled();
                        portsc.set_port_reset();
                    });
                    self.ports_mut()[i].state = PortState::Uninit;
                }
                continue;
            }
            let speed_raw = portsc.port_speed();
            let speed = Speed::from_xhci_portsc(speed_raw);
            debug!("Port {} device connected at speed {:?}", id, speed);
            debug!("Port {} : \r\n {:?}", id, portsc);
            // The connect being handled is not a replug.
            self.acknowledge_changes(i);
            let port = &mut self.ports_mut()[i];
            port.state = PortState::Probed;
            port.attempts += 1;

            out.push(PortChangeInfo {
                root_port_id: id,
                port_id: id,
                port_speed: speed,
            });
        }

        Ok(out)
    }
}
