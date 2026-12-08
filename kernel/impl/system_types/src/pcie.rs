//! Firmware PCI configuration aperture, consumed after the loader handoff.
use crate::boot::{RES_CACHE_UC, RES_MMIO, RES_R, RES_W, ResDesc, badge};

/// The current DMA ABI has a 16-bit requester ID, so bootstrap serves segment zero.
/// Physical ECAM windows are normalized to the first covered bus.
pub fn mcfg_window(bytes: &[u8]) -> Result<Option<ResDesc>, &'static str> {
    if bytes.len() < 44 || &bytes[..4] != b"MCFG" {
        return Err("invalid MCFG header");
    }
    let length = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    if length != bytes.len()
        || (length - 44) % 16 != 0
        || bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0
    {
        return Err("invalid MCFG length or checksum");
    }
    let mut result = None;
    for entry in bytes[44..].chunks_exact(16) {
        let segment = u16::from_le_bytes(entry[8..10].try_into().unwrap());
        if segment != 0 {
            continue;
        }
        if result.is_some() {
            return Err("multiple segment-zero ECAM windows unsupported");
        }
        let origin = u64::from_le_bytes(entry[..8].try_into().unwrap());
        let (lo, hi) = (entry[10], entry[11]);
        if origin == 0 || origin & ((1 << 20) - 1) != 0 || lo > hi {
            return Err("invalid ECAM aperture");
        }
        let base = origin
            .checked_add((lo as u64) << 20)
            .ok_or("ECAM address overflow")?;
        let len = ((hi as u64) - lo as u64 + 1) << 20;
        if base
            .checked_add(len)
            .filter(|end| *end <= 1u64 << 52)
            .is_none()
        {
            return Err("ECAM outside physical address space");
        }
        result = Some(ResDesc {
            kind: RES_MMIO,
            phys: base,
            len,
            flags: RES_R | RES_W | RES_CACHE_UC | ((lo as u64) << 48) | ((hi as u64) << 56),
            devid: 0,
            badge: badge::ECAM as u64,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn table(lo: u8, hi: u8) -> [u8; 60] {
        let mut bytes = [0; 60];
        bytes[..4].copy_from_slice(b"MCFG");
        bytes[4..8].copy_from_slice(&60u32.to_le_bytes());
        bytes[44..52].copy_from_slice(&0xe000_0000u64.to_le_bytes());
        bytes[54] = lo;
        bytes[55] = hi;
        bytes[9] = 0u8.wrapping_sub(bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)));
        bytes
    }
    #[test]
    fn decodes_nonzero_bus_start_and_checks_integrity() {
        let descriptor = mcfg_window(&table(0x10, 0x1f)).unwrap().unwrap();
        assert_eq!((descriptor.phys, descriptor.len), (0xe100_0000, 16 << 20));
        assert_eq!(descriptor.ecam_bus_range(), Some((0x10, 0x1f)));
        assert!(mcfg_window(&table(2, 1)).is_err());
        let mut bad = table(0, 0);
        bad[9] ^= 1;
        assert!(mcfg_window(&bad).is_err());
        assert!(mcfg_window(&bad[..43]).is_err());
    }
}
