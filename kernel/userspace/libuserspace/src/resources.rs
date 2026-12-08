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
