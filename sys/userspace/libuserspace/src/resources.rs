//! Resource registration by the boot root-group authority.
use crate::cap::{CapHandle, CapKind};
use crate::{SysResult, abi};

pub fn claim(
    authority: CapHandle,
    kind: CapKind,
    resource: u64,
    base: u64,
    len: u64,
    flags: u64,
) -> SysResult {
    crate::syscall::syscall6(
        abi::SYS_RESOURCE_CLAIM,
        authority.0,
        kind.to_arg(),
        resource as usize,
        base as usize,
        len as usize,
        flags as usize,
    )
}

/// The store the kernel does first when it dies, before it draws the panic
/// text into the boot framebuffer: the one that takes the screen back from
/// a video driver (virtio-vga: 0 into `device_status`). `range` is an owned
/// range of device memory, `offset` counts from its start and is aligned by
/// `size` (1, 2, 4 or 8). One record for the machine: the last one wins.
pub fn panic_write(range: CapHandle, offset: usize, size: usize, value: u64) -> SysResult {
    crate::syscall::syscall5(abi::SYS_PANIC_WRITE, range.0, CapKind::Owned.to_arg(), offset, size, value as usize)
}

/// Forgets the record if it lies in `range`: the device there has left.
pub fn panic_write_forget(range: CapHandle) -> SysResult {
    crate::syscall::syscall5(abi::SYS_PANIC_WRITE, range.0, CapKind::Owned.to_arg(), 0, 0, 0)
}
