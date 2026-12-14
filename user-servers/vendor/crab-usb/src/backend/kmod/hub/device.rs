//! Hub 设备
//!
//! 表示一个 Hub 设备（Root Hub 或 External Hub），管理端口状态和设备枚举。

use alloc::{boxed::Box, vec, vec::Vec};
use core::time::Duration;

use futures::{FutureExt, future::BoxFuture};
use usb_if::{
    descriptor::{Class, ConfigurationDescriptor, DeviceDescriptor, EndpointType},
    err::USBError,
    host::{
        ControlSetup,
        hub::{PortFeature, Speed},
    },
    transfer::{Recipient, Request, RequestType},
};

use super::{HubOp, MAX_PORT_ATTEMPTS, PortEvent};
use crate::{
    Device, InterfaceSession,
    backend::kmod::hub::{HubInfo, PortChangeInfo},
    osal::Kernel,
};

// Hub 枚举常量 (参照 Linux 内核)

/// 防抖动超时 (2秒)
const HUB_DEBOUNCE_TIMEOUT: u64 = 2000;

/// 防抖动检查间隔 (25ms)
const HUB_DEBOUNCE_STEP: u64 = 25;

/// 防抖动稳定时间 (100ms)
const HUB_DEBOUNCE_STABLE: u64 = 100;

/// The longest port reset, and how often its end is checked, ms.
const HUB_RESET_TIMEOUT: u64 = 800;
const HUB_RESET_STEP: u64 = 10;

// Nomad patch: wPortChange bits (USB 2.0 table 11-22, USB 3.2 table 10-14)
// and the features that clear them.
const C_PORT_CONNECTION: u16 = 1 << 0;
const C_PORT_RESET: u16 = 1 << 4;
const C_PORT_BH_RESET: u16 = 1 << 5;
/// SetPortFeature(BH_PORT_RESET): a SuperSpeed warm reset.
const PORT_BH_RESET: u16 = 28;
const USB2_CHANGE_FEATURES: &[(u16, u16)] = &[
    (C_PORT_CONNECTION, PortFeature::CConnection as u16),
    (1 << 1, PortFeature::CEnable as u16),
    (1 << 2, PortFeature::CSuspend as u16),
    (1 << 3, PortFeature::COverCurrent as u16),
    (C_PORT_RESET, PortFeature::CReset as u16),
];
const SS_CHANGE_FEATURES: &[(u16, u16)] = &[
    (C_PORT_CONNECTION, PortFeature::CConnection as u16),
    (1 << 3, PortFeature::COverCurrent as u16),
    (C_PORT_RESET, PortFeature::CReset as u16),
    (C_PORT_BH_RESET, 29),
    (1 << 6, 25), // link state
    (1 << 7, 26), // config error
];

/// A port's status, from either layout of wPortStatus (nomad patch:
/// SuperSpeed hubs keep the link state in bits 5-8, the power in bit 9
/// and the speed in bits 10-12; read as USB 2, every device looked low
/// speed).
#[derive(Clone, Copy, Debug)]
struct PortView {
    connected: bool,
    enabled: bool,
    resetting: bool,
    speed: Speed,
    /// SS.Inactive or Compliance: only a warm reset revives the link.
    link_dead: bool,
    change: u16,
}

impl PortView {
    fn parse(superspeed: bool, status: u16, change: u16) -> Self {
        let link_state = (status >> 5) & 0xf;
        Self {
            connected: status & 0x0001 != 0,
            enabled: status & 0x0002 != 0,
            resetting: status & 0x0010 != 0,
            speed: if superspeed {
                Speed::SuperSpeed
            } else {
                Speed::from_usb2_hub_status(status)
            },
            link_dead: superspeed && matches!(link_state, 6 | 10),
            change,
        }
    }

    fn changed(&self, bit: u16) -> bool {
        self.change & bit != 0
    }
}

/// The fields of a hub descriptor that the driver uses.
struct HubDescriptor {
    num_ports: u8,
    characteristics: u16,
    power_good: Duration,
}

// Hub Device descriptor
// USB Hub class device protocols
const HUB_PR_FS: u8 = 0; /* Full speed hub */
const HUB_PR_HS_SINGLE_TT: u8 = 1; /* Hi-speed hub with single TT */
const HUB_PR_HS_MULTI_TT: u8 = 2; /* Hi-speed hub with multiple TT */
const HUB_PR_SS: u8 = 3; /* Super speed hub */

/// Hub 设备
///
/// 表示一个 Hub 设备（Root Hub 或 External Hub）。
pub struct HubDevice {
    settings: HubSettings,
    data: Box<Inner>,
    kernel: Kernel,
}

struct Inner {
    /// Hub 状态
    pub state: HubState,

    /// 端口数量
    pub num_ports: u8,

    /// 端口列表
    pub ports: Vec<Port>,

    pub dev: Device,

    pub interface_session: Option<InterfaceSession>,

    pub parent_hub_slot_id: u8,

    /// Root Hub 端口 ID（如果这是外部 Hub）
    pub root_port_id: u8,
}

pub struct HubSettings {
    pub config_value: u8,
    pub interface_number: u8,
    pub alt_setting: u8,
}

impl HubOp for HubDevice {
    fn slot_id(&self) -> u8 {
        self.data.dev.slot_id()
    }

    fn init(&mut self, info: HubInfo) -> BoxFuture<'_, Result<HubInfo, USBError>> {
        self.configure(info).boxed()
    }

    fn changed_ports<'a>(&'a mut self) -> BoxFuture<'a, Result<Vec<PortEvent>, USBError>> {
        self.changed_ports().boxed()
    }

    fn start_pass(&mut self) {
        for port in &mut self.data.ports {
            port.skip = false;
        }
    }

    fn fail_port(&mut self, port_id: u8) -> BoxFuture<'_, ()> {
        self.fail_port(port_id).boxed()
    }

    fn disconnect(&mut self) -> BoxFuture<'_, Result<(), USBError>> {
        self.data.dev.disconnect().boxed()
    }
}

impl HubDevice {
    /// returns (config_value, interface_number) if the device is a hub
    pub fn is_hub(
        desc: &DeviceDescriptor,
        configs: &[ConfigurationDescriptor],
    ) -> Option<HubSettings> {
        if !matches!(desc.class(), Class::Hub(_)) {
            return None;
        }
        let Some(config) = configs.first() else {
            warn!("Hub device has no configurations");
            return None;
        };

        for interface in &config.interfaces {
            for alt in &interface.alt_settings {
                if alt.subclass != 0x00 && alt.protocol != 0x00 {
                    continue;
                }

                if alt.num_endpoints != 1 {
                    continue;
                }

                if alt.endpoints[0].transfer_type != EndpointType::Interrupt
                    || alt.endpoints[0].direction != usb_if::transfer::Direction::In
                {
                    continue;
                }

                return Some(HubSettings {
                    config_value: config.configuration_value,
                    interface_number: interface.interface_number,
                    alt_setting: alt.alternate_setting,
                });
            }
        }

        None
    }

    /// 创建新的 Hub 设备
    pub async fn new(
        dev: Device,
        settings: HubSettings,
        root_port_id: u8,
        parent_hub_slot_id: u8,
        kernel: &Kernel,
    ) -> Result<Self, USBError> {
        Ok(Self {
            settings,
            data: Box::new(Inner {
                state: HubState::Uninitialized,
                num_ports: 0,
                ports: vec![],
                dev,
                interface_session: None,
                parent_hub_slot_id,
                root_port_id,
            }),
            kernel: kernel.clone(),
        })
    }

    /// Disconnects, and at most one new device: every device answers at
    /// address 0 after its port's reset, so the caller gives each one its
    /// address before the next port is reset (nomad patch). Call again
    /// while a device is reported.
    pub async fn changed_ports(&mut self) -> Result<Vec<PortEvent>, USBError> {
        let mut events = vec![];
        for index in 0..self.data.ports.len() {
            let port_id = self.data.ports[index].id;
            let status = match self.read_port(port_id).await {
                Ok(status) => status,
                // What was seen so far must not be lost; the error comes
                // back with the next pass.
                Err(_) if !events.is_empty() => return Ok(events),
                Err(error) => return Err(error),
            };
            let port = &mut self.data.ports[index];
            let replugged = status.changed(C_PORT_CONNECTION);
            if replugged {
                port.attempts = 0;
                port.skip = false;
            }
            if port.state == PortState::Probed {
                if status.connected && status.enabled && !replugged {
                    continue;
                }
                info!("Port {port_id}: device left (connected={})", status.connected);
                port.state = PortState::Uninit;
                events.push(PortEvent::Disconnected { port_id });
            }
            if !(status.connected || status.link_dead)
                || port.skip
                || port.attempts >= MAX_PORT_ATTEMPTS
            {
                continue;
            }
            port.attempts += 1;
            match self.handle_port_connection(port_id, &status).await {
                Ok(info) => {
                    self.data.ports[index].state = PortState::Probed;
                    events.push(PortEvent::Connected(info));
                    return Ok(events);
                }
                Err(error) => {
                    warn!("Port {port_id}: no usable device: {error}");
                    self.fail_port(port_id).await;
                }
            }
        }
        Ok(events)
    }

    /// Takes the port's device off the bus until the next pass.
    async fn fail_port(&mut self, port_id: u8) {
        // A device left enabled without an address would answer in place
        // of the next one. (SuperSpeed packets are routed: no conflict,
        // and no such request.)
        if !self.is_superspeed()
            && let Err(error) = self.clear_port_feature(port_id, PortFeature::Enable as u16).await
        {
            warn!("Port {port_id} not disabled: {error}");
        }
        if let Some(port) = self.data.ports.iter_mut().find(|port| port.id == port_id) {
            port.state = PortState::Uninit;
            port.skip = true;
        }
    }

    pub fn is_superspeed(&self) -> bool {
        self.data.dev.descriptor().protocol == 3
    }

    pub async fn configure(&mut self, info: HubInfo) -> Result<HubInfo, USBError> {
        // 第二阶段：获取 Hub 描述符（带重试）
        debug!("Configuring hub device, depth={}...", info.hub_depth);
        let mut info = info;

        trace!(
            "settings: config_value={}, interface_number={}, alt_setting={}",
            self.settings.config_value, self.settings.interface_number, self.settings.alt_setting
        );

        // The route string has five tiers (nomad patch: an error, not an
        // assertion).
        if info.hub_depth >= 5 {
            return Err(USBError::from("too many hubs in a chain"));
        }
        let descriptor = self.get_hub_descriptor().await?;
        self.data.num_ports = descriptor.num_ports;

        // 解析 Hub 特性和配置参数（参考 U-Boot usb_hub_configure）
        let characteristics = descriptor.characteristics;

        // 解析 TT 思考时间（Bits[6:5]，参考 USB 2.0 规范）
        let ttt_bits = (characteristics >> 5) & 0x03;
        info.tt.think_time_ns = match ttt_bits {
            // Nomad patch: USB 2.0 table 11-13 counts from 8 bit times.
            0 => 666,     // 8 FS bit times
            1 => 666 * 2, // 16 FS bit times
            2 => 666 * 3, // 24 FS bit times
            3 => 666 * 4, // 32 FS bit times
            _ => unreachable!(),
        };

        // 判断 Multi-TT（参考 U-Boot）
        // protocol = 0: Full Speed Hub (no TT)
        // protocol = 1: High Speed Single TT
        // protocol = 2: High Speed Multi TT
        // protocol = 3: SuperSpeed Hub (no TT)
        let device_protocol = self.data.dev.descriptor().protocol;

        match device_protocol {
            HUB_PR_FS => {
                info.speed = Speed::Full;
            }
            HUB_PR_HS_SINGLE_TT => {
                info.speed = Speed::High;
                debug!("Hub is High Speed with Single TT");
            }
            HUB_PR_HS_MULTI_TT => {
                info.speed = Speed::High;
                debug!("Hub is High Speed with Multiple TTs");
                match self.data.dev.claim_interface(self.settings.interface_number, 1).await {
                    Ok(session) => {
                        self.data.interface_session = Some(session);
                        debug!("TT per port");
                        info.tt.multi = true;
                    }
                    Err(e) => {
                        debug!("Using single TT due to claim interface failure: {e}");
                    }
                }
            }
            HUB_PR_SS => {
                info.speed = Speed::SuperSpeed;
            }
            _ => {
                warn!("Unknown hub protocol: {}", device_protocol);
            }
        }

        debug!(
            "Hub parameters: ports={}, protocol={}, multi_tt={}, tt_think_time={}ns",
            self.data.num_ports, device_protocol, info.tt.multi, info.tt.think_time_ns
        );

        let status = self.get_hub_status().await?;

        debug!(
            "local power source: {}",
            if status.local_power_source() {
                "lost (inactive)"
            } else {
                "good"
            }
        );

        debug!(
            "over current condition exists: {}",
            if status.over_current() { "" } else { "no " }
        );

        // 构造 HubParams
        let params = crate::backend::ty::HubParams {
            num_ports: self.data.num_ports,
            multi_tt: info.tt.multi,
            tt_think_time_ns: info.tt.think_time_ns as _,
            parent_hub_slot_id: self.data.parent_hub_slot_id,
            root_hub_port_number: self.data.root_port_id,
        };

        // 更新 xHCI Slot Context（如果后端支持）
        self.data.dev.update_hub(params).await?;

        if info.hub_depth > -1 && self.is_superspeed() {
            // 外部 SuperSpeed Hub 需要设置 Hub 深度
            self.set_hub_depth(info.hub_depth as _).await?;
            debug!("Set hub depth to {}", info.hub_depth);
        }

        // 第三阶段：初始化端口状态（参考 Linux hub_activate）
        // 初始化所有端口为 Disconnected 状态
        self.data.ports = (1..=self.data.num_ports).map(Port::new).collect();

        self.hub_power_on(descriptor.power_good).await?;

        // 标记 Hub 为运行状态
        self.data.state = HubState::Running;
        debug!("Hub initialized with {} ports", self.data.num_ports);
        Ok(info)
    }

    async fn set_hub_depth(&mut self, depth: u8) -> Result<(), USBError> {
        self.data
            .dev
            .ctrl_ep_mut()
            .control_out(
                ControlSetup {
                    request_type: RequestType::Class,
                    recipient: Recipient::Device,
                    request: Request::Other(0x0c),
                    value: depth as _,
                    index: 0,
                },
                &[],
            )
            .await?;
        Ok(())
    }

    /// The hub descriptor (nomad patch: read once at full size and parsed
    /// by field; the copy through a packed struct read past the buffer).
    async fn get_hub_descriptor(&mut self) -> Result<HubDescriptor, USBError> {
        const DT_HUB: u16 = 0x29;
        const DT_SS_HUB: u16 = 0x2a;
        let (kind, size) = if self.is_superspeed() {
            (DT_SS_HUB, 12)
        } else {
            (DT_HUB, 7 + 2 * 32)
        };
        let mut data = vec![0u8; size];
        let length = self
            .data
            .dev
            .ctrl_ep_mut()
            .control_in(
                ControlSetup {
                    request_type: RequestType::Class,
                    recipient: Recipient::Device,
                    request: Request::GetDescriptor,
                    value: kind << 8,
                    index: 0,
                },
                &mut data,
            )
            .await?;
        if length < 7 || u16::from(data[1]) != kind || data[2] == 0 {
            return Err(USBError::from("invalid hub descriptor"));
        }
        Ok(HubDescriptor {
            num_ports: data[2],
            characteristics: u16::from_le_bytes([data[3], data[4]]),
            power_good: Duration::from_millis(u64::from(data[5]) * 2),
        })
    }

    async fn hub_power_on(&mut self, power_good: Duration) -> Result<(), USBError> {
        for port_id in 1..=self.data.num_ports {
            self.set_port_feature(port_id, PortFeature::Power as u16).await?;
            debug!("Powered on port {}", port_id);
        }

        self.kernel
            .delay(power_good.max(Duration::from_millis(100)));
        Ok(())
    }

    async fn get_hub_status(&mut self) -> Result<HubStatus, USBError> {
        let mut buffer = vec![0u8; size_of::<HubStatus>()];

        self.data
            .dev
            .ctrl_ep_mut()
            .control_in(
                ControlSetup {
                    request_type: RequestType::Class,
                    recipient: Recipient::Device,
                    request: Request::GetStatus,
                    value: 0,
                    index: 0,
                },
                &mut buffer,
            )
            .await?;

        let status = u16::from_le_bytes([buffer[0], buffer[1]]);
        let change = u16::from_le_bytes([buffer[2], buffer[3]]);
        trace!("Hub raw status: 0x{:04x}, change: 0x{:04x}", status, change);
        Ok(HubStatus { status, change })
    }

    // ========== 端口状态获取方法 ==========

    /// GET_STATUS of a port.
    async fn get_port_status(&mut self, port_id: u8) -> Result<PortView, USBError> {
        let mut buffer = vec![0u8; 4];
        let length = self
            .data
            .dev
            .ctrl_ep_mut()
            .control_in(
                ControlSetup {
                    request_type: RequestType::Class,
                    recipient: Recipient::Other, // Port
                    request: Request::GetStatus,
                    value: 0,
                    index: port_id as u16,
                },
                &mut buffer,
            )
            .await?;
        if length < buffer.len() {
            return Err(USBError::from("short port status"));
        }
        let status = u16::from_le_bytes([buffer[0], buffer[1]]);
        let change = u16::from_le_bytes([buffer[2], buffer[3]]);
        trace!("Port {port_id} raw status: 0x{status:04x}, change: 0x{change:04x}");
        Ok(PortView::parse(self.is_superspeed(), status, change))
    }

    /// The port's status, with its change bits acknowledged.
    async fn read_port(&mut self, port_id: u8) -> Result<PortView, USBError> {
        let status = self.get_port_status(port_id).await?;
        let features = if self.is_superspeed() {
            SS_CHANGE_FEATURES
        } else {
            USB2_CHANGE_FEATURES
        };
        for &(bit, feature) in features {
            if status.changed(bit) {
                self.clear_port_feature(port_id, feature).await?;
            }
        }
        Ok(status)
    }

    /// 设置端口特性
    async fn set_port_feature(
        &mut self,
        port_index: u8,
        feature: u16,
    ) -> Result<(), USBError> {
        self.data
            .dev
            .ctrl_ep_mut()
            .control_out(
                ControlSetup {
                    request_type: RequestType::Class,
                    recipient: Recipient::Other,
                    request: Request::SetFeature,
                    value: feature,
                    index: port_index as u16,
                },
                &[],
            )
            .await
            .map_err(USBError::from)?;
        Ok(())
    }

    /// 清除端口特性
    async fn clear_port_feature(
        &mut self,
        port_id: u8,
        feature: u16,
    ) -> Result<(), USBError> {
        self.data
            .dev
            .ctrl_ep_mut()
            .control_out(
                ControlSetup {
                    request_type: RequestType::Class,
                    recipient: Recipient::Other,
                    request: Request::ClearFeature,
                    value: feature,
                    index: port_id as u16,
                },
                &[],
            )
            .await
            .map_err(USBError::from)?;
        Ok(())
    }

    // ========== 防抖动机制 ==========

    /// 防抖动检测 (参照 Linux hub_port_debounce_be_stable)
    ///
    /// 确保端口连接状态稳定，避免抖动导致误判。
    ///
    /// # 参数
    /// - `port_index`: 端口号（1-based）
    /// - `must_be_connected`: 期望的连接状态
    ///
    /// # 返回
    /// 稳定后的端口状态
    async fn debounce_port(
        &mut self,
        port_index: u8,
        must_be_connected: bool,
    ) -> Result<PortView, USBError> {
        let mut stable_count = 0u8;
        let required_stable = (HUB_DEBOUNCE_STABLE / HUB_DEBOUNCE_STEP) as u8;
        let max_attempts = (HUB_DEBOUNCE_TIMEOUT / HUB_DEBOUNCE_STEP) as u8;

        debug!(
            "Starting debounce on port {} (expected_connected: {})",
            port_index, must_be_connected
        );

        for attempt in 0..max_attempts {
            // 等待检查间隔（25ms）
            self.kernel
                .delay(core::time::Duration::from_millis(HUB_DEBOUNCE_STEP));

            // 获取当前状态
            let status = self.get_port_status(port_index).await?;

            // 验证连接状态是否符合期望
            if status.connected == must_be_connected {
                stable_count = stable_count.saturating_add(1);
                debug!(
                    "Port {} debounce stable: {}/{} (attempt {})",
                    port_index, stable_count, required_stable, attempt
                );

                if stable_count >= required_stable {
                    debug!(
                        "Port {} debounce stable (connected: {})",
                        port_index, status.connected
                    );
                    return Ok(status);
                }
            } else {
                // 状态不稳定，重置计数
                stable_count = 0;
                debug!(
                    "Port {} debounce unstable, current_connected: {}, expected: {}",
                    port_index, status.connected, must_be_connected
                );
            }
        }

        // 超时
        warn!(
            "Port {} debounce timeout after {} attempts ({}ms)",
            port_index, max_attempts, HUB_DEBOUNCE_TIMEOUT
        );
        Err(USBError::Timeout)
    }

    // ========== 设备枚举核心方法 ==========

    /// Resets the port and waits for the end of the reset; a dead
    /// SuperSpeed link gets a warm reset.
    async fn reset_port(&mut self, port_id: u8, warm: bool) -> Result<(), USBError> {
        debug!("Resetting port {port_id}, warm={warm}");
        let (feature, done) = if warm {
            (PORT_BH_RESET, C_PORT_BH_RESET)
        } else {
            (PortFeature::Reset as u16, C_PORT_RESET)
        };
        // A stale "reset complete" must not pass for this one's.
        self.read_port(port_id).await?;
        self.set_port_feature(port_id, feature).await?;
        for _ in 0..HUB_RESET_TIMEOUT / HUB_RESET_STEP {
            self.kernel.delay(Duration::from_millis(HUB_RESET_STEP));
            let status = self.get_port_status(port_id).await?;
            if status.changed(done) && !status.resetting {
                // Also drops the connect change a reset may cause.
                self.read_port(port_id).await?;
                return Ok(());
            }
        }
        Err(USBError::Timeout)
    }

    /// 处理端口连接事件（参考 xHCI Root Hub 状态机）
    ///
    /// 三阶段验证流程：
    /// 1. 防抖动检测 - 确保连接稳定
    /// 2. 端口复位 - 复位设备到默认状态
    /// 3. 等待启用 - 等待端口启用并验证速度
    async fn handle_port_connection(
        &mut self,
        port_id: u8,
        initial_status: &PortView,
    ) -> Result<PortChangeInfo, USBError> {
        debug!(
            "Handling connection on port {}, speed: {:?}",
            port_id, initial_status.speed
        );

        if initial_status.link_dead {
            self.reset_port(port_id, true).await?;
        }

        // 阶段 1: 防抖动检测（确保连接稳定）
        self.debounce_port(port_id, true).await?;

        // 阶段 2: 端口复位
        self.reset_port(port_id, false).await?;

        // 阶段 3: 等待端口启用（最多等待 500ms）
        let enabled_status = self.wait_for_port_enabled(port_id).await?;

        // 阶段 4: 验证并生成 DeviceAddressInfo
        let port_speed = enabled_status.speed;

        debug!(
            "Port {} device ready: speed={:?}, enabled={}",
            port_id, port_speed, enabled_status.enabled
        );

        Ok(PortChangeInfo {
            root_port_id: self.root_port_id(),
            port_id,
            port_speed,
        })
    }

    /// 等待端口启用（参照 xHCI Root Hub 的 handle_reseted）
    async fn wait_for_port_enabled(&mut self, port_id: u8) -> Result<PortView, USBError> {
        const MAX_WAIT_MS: u64 = 500;
        const CHECK_INTERVAL_MS: u64 = 10;
        let max_attempts = MAX_WAIT_MS / CHECK_INTERVAL_MS;

        for attempt in 0..max_attempts {
            let status = self.get_port_status(port_id).await?;

            if status.enabled && status.connected {
                debug!("Port {} enabled after {} checks", port_id, attempt + 1);
                return Ok(status);
            }

            if !status.connected {
                return Err(USBError::from("Device disconnected during enable wait"));
            }

            self.kernel.delay(Duration::from_millis(CHECK_INTERVAL_MS));
        }

        warn!("Port {} enable timeout after {}ms", port_id, MAX_WAIT_MS);
        Err(USBError::Timeout)
    }

    /// 获取 Hub 的 root_port_id
    pub fn root_port_id(&self) -> u8 {
        self.data.root_port_id
    }
}

/// Hub 状态
#[derive(Debug)]
pub enum HubState {
    /// 未初始化
    Uninitialized,

    /// 运行中
    Running,
}

/// A port of an external hub.
pub struct Port {
    /// From 1.
    pub id: u8,
    pub state: PortState,
    /// Enumerations since the last physical connect.
    attempts: u8,
    /// Failed in this pass.
    skip: bool,
}

impl Port {
    pub fn new(id: u8) -> Self {
        Self {
            id,
            state: PortState::Uninit,
            attempts: 0,
            skip: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PortState {
    #[default]
    Uninit,
    Reseted,
    Probed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
struct HubStatus {
    status: u16,
    change: u16,
}

impl HubStatus {
    #[allow(dead_code)]
    fn local_power_source(&self) -> bool {
        (self.status & 0x0001) != 0
    }

    #[allow(dead_code)]
    fn over_current(&self) -> bool {
        (self.status & 0x0002) != 0
    }
}

#[cfg(test)]
mod tests {
    use usb_if::host::hub::Speed;

    use super::PortView;

    #[test]
    fn superspeed_port_status_has_its_own_layout() {
        // Connected, enabled, U0, powered (bit 9): not "low speed".
        let port = PortView::parse(true, 0x0203, 0);
        assert!(port.connected && port.enabled && !port.link_dead);
        assert_eq!(port.speed, Speed::SuperSpeed);
        // SS.Inactive: only a warm reset helps.
        assert!(PortView::parse(true, 0x02c0, 0).link_dead);
        // USB 2: the same bits mean a low speed device, and no link state.
        assert_eq!(PortView::parse(false, 0x0303, 0).speed, Speed::Low);
        assert_eq!(PortView::parse(false, 0x0503, 0).speed, Speed::High);
        assert!(!PortView::parse(false, 0x00c0, 0).link_dead);
    }
}
