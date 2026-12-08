//! Ядерный CSPRNG (2026-12-08): `SYS_RANDOM` / `SYS_RANDOM_ADD`.

use crate::abi;
use crate::cap::CapHandle;
use crate::abi::CapKind;
use crate::syscall::{syscall2, syscall4};
use crate::SysResult;

/// Наибольший запрос одного сисколла (байт).
pub const MAX_REQUEST: usize = 256;

/// `RANDOM(ptr, len) -> len` — один сисколл, `len <= MAX_REQUEST`.
pub fn random(buf: &mut [u8]) -> SysResult {
    syscall2(abi::SYS_RANDOM, buf.as_mut_ptr() as usize, buf.len())
}

/// Заполнить буфер любой длины кусками по [`MAX_REQUEST`]. `Err(code)` —
/// генератор не засеян (`UNAVAILABLE`) или отказ копии; буфер тогда
/// может быть заполнен частично — не используйте его.
pub fn fill(buf: &mut [u8]) -> Result<(), u32> {
    for chunk in buf.chunks_mut(MAX_REQUEST) {
        if let SysResult::Err(c) = random(chunk) {
            return Err(c);
        }
    }
    Ok(())
}

/// Случайное слово.
pub fn u64() -> Result<u64, u32> {
    let mut b = [0u8; 8];
    fill(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

/// `RANDOM_ADD(device, kind, ptr, len) -> кредит_бит` — подмешать энтропию
/// источника (кап устройства с `WRITE`; `len <= MAX_REQUEST`).
pub fn random_add(device: CapHandle, kind: CapKind, buf: &[u8]) -> SysResult {
    syscall4(abi::SYS_RANDOM_ADD, device.0, kind.to_arg(), buf.as_ptr() as usize, buf.len())
}
