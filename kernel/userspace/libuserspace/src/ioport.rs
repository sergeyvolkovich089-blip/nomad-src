//! Доступ по смещению внутри капабилити диапазона I/O-портов: байтовый
//! (`read8`/`write8`) и шириной 1/2/4 (`read`/`write`).

use crate::cap::{CapHandle, CapKind};
use crate::syscall::{syscall3, syscall4, syscall5};
use crate::{SysResult, abi};

/// Прочитать один байт. Нужен кап диапазона с правом READ.
pub fn read8(range: CapHandle, kind: CapKind, offset: u16) -> SysResult {
    syscall3(abi::SYS_IOPORT_READ8, range.0, kind.to_arg(), usize::from(offset))
}

/// Записать один байт. Нужен кап диапазона с правом WRITE.
pub fn write8(range: CapHandle, kind: CapKind, offset: u16, value: u8) -> SysResult {
    syscall4(
        abi::SYS_IOPORT_WRITE8,
        range.0,
        kind.to_arg(),
        usize::from(offset),
        usize::from(value),
    )
}

/// Прочитать `width` (1/2/4) байт. Весь доступ обязан лежать в окне капа.
pub fn read(range: CapHandle, kind: CapKind, offset: u16, width: u8) -> SysResult {
    syscall4(
        abi::SYS_IOPORT_READ,
        range.0,
        kind.to_arg(),
        usize::from(offset),
        usize::from(width),
    )
}

/// Записать `width` (1/2/4) байт; `value` обязан помещаться в ширину.
pub fn write(range: CapHandle, kind: CapKind, offset: u16, value: u32, width: u8) -> SysResult {
    syscall5(
        abi::SYS_IOPORT_WRITE,
        range.0,
        kind.to_arg(),
        usize::from(offset),
        value as usize,
        usize::from(width),
    )
}

/// Derive a REF capability to a nonempty subwindow. The source needs MINT.
pub fn slice(range: CapHandle, kind: CapKind, offset: u16, ports: u32) -> SysResult {
    syscall4(abi::SYS_IOPORT_SLICE, range.0, kind.to_arg(), offset as usize, ports as usize)
}
