//! resproto — runtime-протокол раздачи ресурсов (п.21, фаза В).
//!
//! «Один дескриптор, два транспорта» (план 4.1/4.8): BootResourceTable
//! при boot (массив в BootInfo, читается `boot::query_into`) и ТЕ ЖЕ
//! дескрипторы в запросах-ответах IPC после старта:
//!
//! ```text
//! сервер  --- ResRequest  { selector } ------------> init
//! сервер  <-- ResResponse { status, count, desc[] }- init
//! ```
//!
//! init (кассир) держит сид-капы; сервер просит ресурс res_desc'ом —
//! init mint'ит REF из своего капа (POВСЕЧЕНИЕ прав — attenuation)
//! и передаёт хендл. Ядро — нотариус: mint/revoke-механика без политики;
//! ПОЛИТИКУ (кому можно) решает init (план 3.1).
//!
//! Транспорт-агностизм: кодек чистый (байтовые буферы), транспорт
//! (Channel/URPC п.11/п.12) подключается трейтом. Хост-тесты гоняют
//! кодек без ядра.

use crate::boot::{ResDesc, RES_DESC_SIZE};

/// Заголовок сообщения протокола (repr(C) — тот же стиль, что res_desc).
pub const REQ_MAGIC: u64 = 0x5245_5155_4553_5431; // "REQUEST1"
/// Заголовок ответа.
pub const RSP_MAGIC: u64 = 0x5253_5052_5350_4E31; // "RSPNS001"

/// Максимальное число дескрипторов в одном ответе (буфер фиксированной
/// длины — no_alloc протокол).
pub const MAX_DESCS: usize = 16;

/// Статусы ответа init'а.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum ResStatus {
    /// Ресурс выдан (дескрипторы приложены).
    Granted = 0,
    /// Нет такого ресурса (бейдж/BDF не найден).
    NotFound = 1,
    /// Права сужены: выдан поднабор (attenuation, plan 3.2).
    Attenuated = 2,
    /// Отказ политики (init-кассир решил «нельзя»).
    Denied = 3,
    /// Переполнение буфера ответа — повторить меньшей порцией.
    Overflow = 4,
}

/// Запрос сервера: селектор (бейдж вида или индекс) + предел прав.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ResRequest {
    pub magic: u64,
    /// Селектор как в BOOT_INFO_QUERY (< badge::COUNT — вид; иначе индекс).
    pub selector: u64,
    /// Права READ|WRITE (RES_R|RES_W) — потолок, init сузит дальше.
    pub rights: u64,
}

/// Ответ init'а: статус + счётчик + дескрипторы.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ResResponse {
    pub magic: u64,
    pub status: u64,
    /// Число дескрипторов в ответе (0 при отказе).
    pub count: u64,
    /// Зарезервировано (выравнивание/версия протокола).
    pub reserved: u64,
    pub descs: [ResDesc; MAX_DESCS],
}

impl ResRequest {
    /// Собрать запрос.
    pub const fn new(selector: u64, rights: u64) -> Self {
        Self {
            magic: REQ_MAGIC,
            selector,
            rights,
        }
    }

    /// Кодировать в буфер (36 байт: 3 поля u64).
    pub fn encode(&self, buf: &mut [u8]) -> Option<usize> {
        if buf.len() < 24 {
            return None;
        }
        for (i, w) in [self.magic, self.selector, self.rights].into_iter().enumerate() {
            buf[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        Some(24)
    }

    /// Декодировать из буфера.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 24 {
            return None;
        }
        let mut words = [0u64; 3];
        for i in 0..3 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[i * 8..i * 8 + 8]);
            words[i] = u64::from_le_bytes(b);
        }
        if words[0] != REQ_MAGIC {
            return None;
        }
        Some(Self {
            magic: words[0],
            selector: words[1],
            rights: words[2],
        })
    }
}

impl ResResponse {
    /// Пустой ответ со статусом.
    pub const fn with_status(status: ResStatus) -> Self {
        Self {
            magic: RSP_MAGIC,
            status: status as u64,
            count: 0,
            reserved: 0,
            descs: [ResDesc {
                kind: 0,
                phys: 0,
                len: 0,
                flags: 0,
                devid: 0,
                badge: 0,
            }; MAX_DESCS],
        }
    }

    /// Ответ с дескрипторами (отказ, если не влезают).
    pub fn with_descs(status: ResStatus, descs: &[ResDesc]) -> Option<Self> {
        if descs.len() > MAX_DESCS {
            return None;
        }
        let mut r = Self::with_status(status);
        r.count = descs.len() as u64;
        r.descs[..descs.len()].copy_from_slice(descs);
        Some(r)
    }

    /// Дескрипторы ответа (пустой срез при отказе).
    pub fn descs(&self) -> &[ResDesc] {
        let n = (self.count as usize).min(MAX_DESCS);
        &self.descs[..n]
    }

    /// Кодировать в буфер (32 + count*48 байт).
    pub fn encode(&self, buf: &mut [u8]) -> Option<usize> {
        let n = (self.count as usize).min(MAX_DESCS);
        let total = 32 + n * RES_DESC_SIZE;
        if buf.len() < total {
            return None;
        }
        for (i, w) in [self.magic, self.status, self.count, self.reserved].into_iter().enumerate() {
            buf[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        for (j, d) in self.descs[..n].iter().enumerate() {
            let off = 32 + j * RES_DESC_SIZE;
            for (i, w) in [d.kind, d.phys, d.len, d.flags, d.devid, d.badge].into_iter().enumerate()
            {
                buf[off + i * 8..off + i * 8 + 8].copy_from_slice(&w.to_le_bytes());
            }
        }
        Some(total)
    }

    /// Декодировать из буфера.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 32 {
            return None;
        }
        let mut head = [0u64; 4];
        for i in 0..4 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[i * 8..i * 8 + 8]);
            head[i] = u64::from_le_bytes(b);
        }
        if head[0] != RSP_MAGIC {
            return None;
        }
        let n = (head[2] as usize).min(MAX_DESCS);
        if buf.len() < 32 + n * RES_DESC_SIZE {
            return None;
        }
        let mut descs = [ResDesc {
            kind: 0,
            phys: 0,
            len: 0,
            flags: 0,
            devid: 0,
            badge: 0,
        }; MAX_DESCS];
        for j in 0..n {
            let off = 32 + j * RES_DESC_SIZE;
            let mut w = [0u64; 6];
            for i in 0..6 {
                let mut b = [0u8; 8];
                b.copy_from_slice(&buf[off + i * 8..off + i * 8 + 8]);
                w[i] = u64::from_le_bytes(b);
            }
            descs[j] = ResDesc {
                kind: w[0],
                phys: w[1],
                len: w[2],
                flags: w[3],
                devid: w[4],
                badge: w[5],
            };
        }
        Some(Self {
            magic: head[0],
            status: head[1],
            count: head[2],
            reserved: head[3],
            descs,
        })
    }
}

/// Транспорт протокола (фаза В): Channel/URPC (п.11/п.12) подключается
/// здесь; хост-тесты подставляют очередь в памяти.
pub trait ResTransport {
    /// Отправить запрос (init — получатель).
    fn send_request(&mut self, req: &ResRequest) -> bool;
    /// Принять ответ.
    fn recv_response(&mut self) -> Option<ResResponse>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::{RES_MMIO, RES_R, RES_W, RES_CACHE_UC};

    fn lapic_desc() -> ResDesc {
        ResDesc {
            kind: RES_MMIO,
            phys: 0xFEE0_0000,
            len: 4096,
            flags: RES_R | RES_W | RES_CACHE_UC,
            devid: 0,
            badge: crate::boot::badge::LAPIC,
        }
    }

    #[test]
    fn request_roundtrip() {
        let req = ResRequest::new(crate::boot::badge::LAPIC, RES_R | RES_W);
        let mut buf = [0u8; 32];
        let n = req.encode(&mut buf).unwrap();
        assert_eq!(n, 24);
        let back = ResRequest::decode(&buf[..n]).unwrap();
        assert_eq!(back.selector, req.selector);
        assert_eq!(back.rights, req.rights);
        // Битая магия — None.
        buf[0] ^= 0xFF;
        assert!(ResRequest::decode(&buf[..n]).is_none());
    }

    #[test]
    fn response_roundtrip_with_descs() {
        let rsp = ResResponse::with_descs(ResStatus::Attenuated, &[lapic_desc()]).unwrap();
        let mut buf = [0u8; 512];
        let n = rsp.encode(&mut buf).unwrap();
        assert_eq!(n, 32 + 48);
        let back = ResResponse::decode(&buf[..n]).unwrap();
        assert_eq!(back.status, ResStatus::Attenuated as u64);
        assert_eq!(back.descs().len(), 1);
        assert_eq!(back.descs()[0].phys, 0xFEE0_0000);
        assert_eq!(back.descs()[0].cache(), RES_CACHE_UC);
    }

    #[test]
    fn response_rejects_short_buffers_and_overflows() {
        let mut tiny = [0u8; 8];
        let rsp = ResResponse::with_status(ResStatus::Denied);
        assert_eq!(rsp.encode(&mut tiny), None);
        let many = [lapic_desc(); MAX_DESCS + 1];
        assert!(ResResponse::with_descs(ResStatus::Granted, &many).is_none());
        // MAX_DESCS — влезает.
        let ok = [lapic_desc(); MAX_DESCS];
        assert!(ResResponse::with_descs(ResStatus::Granted, &ok).is_some());
    }

    #[test]
    fn sizes_are_stable() {
        // Заголовок ответа — 4 × u64; запрос — 3 × u64.
        assert_eq!(core::mem::size_of::<ResRequest>(), 24);
        assert_eq!(core::mem::size_of::<ResResponse>(), 32 + MAX_DESCS * RES_DESC_SIZE);
    }
}
