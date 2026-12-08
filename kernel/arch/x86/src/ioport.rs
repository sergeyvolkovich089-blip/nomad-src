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
