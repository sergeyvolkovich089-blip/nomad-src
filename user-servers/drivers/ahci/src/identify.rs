//! What a disk says about itself (IDENTIFY DEVICE, ACS-3 §7.12).

use alloc::string::String;

/// The part of the answer the driver works by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// Serial number and model as sent: the disk's name.
    name: [u8; 60],
    pub sectors: u64,
    /// The logical sector, 512 to 4096 bytes.
    pub sector_bytes: u32,
    /// FLUSH CACHE EXT works. Without it no write can be made safe.
    pub flush: bool,
}

/// Why a device is no disk for this driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    /// The answer is not one: wrong checksum, or no ATA device.
    Garbled,
    /// No 48-bit addresses or no DMA: older than SATA itself.
    TooOld,
    SectorSize(u64),
    Empty,
}

impl Identity {
    pub fn parse(raw: &[u8; 512]) -> Result<Self, Unfit> {
        let word = |i: usize| u16::from_le_bytes([raw[2 * i], raw[2 * i + 1]]);
        // Words 83 and 106 are valid when their top bits read 01.
        let checked = |i: usize| if word(i) >> 14 == 1 { word(i) } else { 0 };
        let sum = raw.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        if word(0) >> 15 != 0 || (raw[510] == 0xa5 && sum != 0) || raw.iter().all(|&b| b == raw[0]) {
            return Err(Unfit::Garbled);
        }
        if checked(83) & 1 << 10 == 0 || word(49) & 1 << 8 == 0 {
            return Err(Unfit::TooOld);
        }
        let sector_bytes = if checked(106) & 1 << 12 == 0 {
            512
        } else {
            2 * (u64::from(word(117)) | u64::from(word(118)) << 16)
        };
        if !sector_bytes.is_power_of_two() || !(512..=4096).contains(&sector_bytes) {
            return Err(Unfit::SectorSize(sector_bytes));
        }
        let sectors = (0..4).fold(0, |all, i| all | u64::from(word(100 + i)) << (16 * i));
        if sectors == 0 || sectors > 1 << 48 {
            return Err(Unfit::Empty);
        }
        let mut name = [0; 60];
        name[..20].copy_from_slice(&raw[20..40]);
        name[20..].copy_from_slice(&raw[54..94]);
        Ok(Self { name, sectors, sector_bytes: sector_bytes as u32, flush: checked(83) & 1 << 13 != 0 })
    }

    /// The model, readable: ATA strings swap the bytes of each word.
    pub fn model(&self) -> String {
        let text: String = self.name[20..].chunks(2).flat_map(|pair| [pair[1], pair[0]])
            .map(|byte| if (0x20..0x7f).contains(&byte) { char::from(byte) } else { ' ' })
            .collect();
        text.trim().into()
    }
}
