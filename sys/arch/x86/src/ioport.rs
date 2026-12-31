//! Порты ввода-вывода: реализация [`PortIo`] над `x86_64::instructions::port`.
//!
//! Ядро (arch-нейтральная часть) выполняет только проверку капабилити
//! [`system_types::kobject::IOPortKObj`]; механика `in/out` — здесь
//! (решение пользователя 2026-11-22: сид — только проверка).
//! Выравнивание порта не проверяется: x86 `in/out` его не требует.

use system_types::traits::ioport::PortIo;
use x86_64::instructions::port::{Port, PortGeneric, ReadWriteAccess};

/// Исполнитель портного доступа. Без состояния; глобальный экземпляр
/// [`PORT_IO`] живёт рядом с сидом ядра.
pub struct X86PortIo;

type RwPort<T> = PortGeneric<T, ReadWriteAccess>;

#[inline]
fn mk_port<T>(addr: u16) -> RwPort<T> {
    Port::new(addr)
}

impl PortIo for X86PortIo {
    #[inline]
    fn in8(&self, port: u16) -> u8 {
        unsafe { mk_port::<u8>(port).read() }
    }

    #[inline]
    fn in16(&self, port: u16) -> u16 {
        unsafe { mk_port::<u16>(port).read() }
    }

    #[inline]
    fn in32(&self, port: u16) -> u32 {
        unsafe { mk_port::<u32>(port).read() }
    }

    #[inline]
    fn out8(&self, port: u16, value: u8) {
        unsafe { mk_port::<u8>(port).write(value) }
    }

    #[inline]
    fn out16(&self, port: u16, value: u16) {
        unsafe { mk_port::<u16>(port).write(value) }
    }

    #[inline]
    fn out32(&self, port: u16, value: u32) {
        unsafe { mk_port::<u32>(port).write(value) }
    }
}

/// Глобальный исполнитель портного доступа (сид ядра его выдаёт драйверам
/// рядом с капой [`system_types::kobject::IOPortKObj`]).
pub static PORT_IO: X86PortIo = X86PortIo;

/// A dword of PCI configuration space (segment 0, the first 256 bytes)
/// through the port pair every PC still has.
///
/// # Safety
/// Boot only, one CPU, no driver yet: the address and the data are two
/// accesses, and nothing keeps another reader from coming between them.
pub unsafe fn pci_config_read32(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    let address = 1 << 31
        | u32::from(bus) << 16
        | u32::from(device & 31) << 11
        | u32::from(function & 7) << 8
        | u32::from(offset & !3);
    PORT_IO.out32(0xCF8, address);
    PORT_IO.in32(0xCFC)
}

/// The same dword is written.
///
/// # Safety
/// As [`pci_config_read32`]; and the function must take the value.
pub unsafe fn pci_config_write32(bus: u8, device: u8, function: u8, offset: u8, value: u32) {
    // SAFETY: the caller's contract. The read leaves the address behind.
    unsafe { pci_config_read32(bus, device, function, offset) };
    PORT_IO.out32(0xCFC, value);
}

/// Configuration space through the port pair, for the boot.
pub struct BootConfig(());

impl BootConfig {
    /// # Safety
    /// As [`pci_config_read32`], for as long as the value lives.
    pub unsafe fn new() -> Self {
        Self(())
    }
}

impl crate::faults::PciConfig for BootConfig {
    fn read(&self, id: u16, offset: u8) -> u32 {
        // SAFETY: the contract of `new`.
        unsafe { pci_config_read32((id >> 8) as u8, (id >> 3) as u8 & 31, id as u8 & 7, offset) }
    }

    fn write(&self, id: u16, offset: u8, value: u32) {
        // SAFETY: as above.
        unsafe { pci_config_write32((id >> 8) as u8, (id >> 3) as u8 & 31, id as u8 & 7, offset, value) }
    }
}
