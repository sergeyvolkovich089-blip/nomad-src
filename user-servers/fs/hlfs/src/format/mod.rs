//! Внутренние форматы диска. Все разборщики fail-closed (НФТ-5):
//! магия, версия, CRC, самоссылка, резервы-нули, границы и лимиты
//! проверяются до какого-либо использования полей.

pub mod agtree;
pub mod cluster;
pub mod dead;
pub mod dir;
pub mod extent;
pub mod head;
pub mod journal;
pub mod kv;
pub mod ledger;
pub mod log;
pub mod objects;
pub mod superblock;
pub mod version;

use crate::crc32c::crc32c;

/// Little-endian доступ к байтам.
#[inline]
pub fn get_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
#[inline]
pub fn get_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
pub fn get_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}

#[inline]
pub fn put_u16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn put_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// Записать CRC структуры: поле crc32c — последние 4 байта буфера,
/// считается по всему буферу с обнулённым полем (§4.1).
pub fn seal_crc(buf: &mut [u8]) {
    let c = crc32c(&buf[..buf.len() - 4]);
    put_u32(buf, buf.len() - 4, c);
}

/// Проверить CRC структуры (последние 4 байта).
pub fn check_crc(buf: &[u8]) -> bool {
    crc32c(&buf[..buf.len() - 4]) == get_u32(buf, buf.len() - 4)
}

/// Резервные байты обязаны быть нулями (fail-closed, §4.1).
pub fn check_zero(b: &[u8], what: &'static str) -> crate::err::HlfsResult<()> {
    if b.iter().any(|&x| x != 0) {
        return Err(crate::err::HlfsError::Corrupt(alloc::format!(
            "reserved bytes not zero in {what}"
        )));
    }
    Ok(())
}
