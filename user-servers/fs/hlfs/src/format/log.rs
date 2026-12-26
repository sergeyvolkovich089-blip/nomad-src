//! Транзакция журнала-лога (§4.9, 0.5). Одна транзакция — один сплошной
//! (по кольцу) кусок:
//!
//! ```text
//! [HLJT: заголовок + начало потока записей][остаток потока…][образы…]
//! ```
//!
//! ```text
//! см.  поле
//! 0    magic `HLJT`, 4 fmt, 6 kind (1 — правки, 2 — checkpoint)
//! 8    txn:u64 — номер, подряд
//! 16   blocks:u32 — блоков в транзакции вместе с заголовком
//! 20   images:u32 — образов
//! 24   stream:u32 — байт потока записей
//! 28   prev:u32 — CRC заголовка предыдущей транзакции: оставшийся в
//!      кольце старый кусок не продолжит новую цепочку, даже если номер
//!      и место совпали
//! 32   oid_next:u64, 40 obj_root:u64
//! 48   uuid тома — журнал другого тома на том же месте не свой
//! 64   body:u64 — SipHash-1-3 всех блоков после заголовка, ключ — UUID
//! 72   salt:u32 — от того, что лежало на этом месте при монтировании: новая
//!      транзакция не бывает копией прежней, и цепочка за той не оживает
//! 76   поток записей (первые [`LOG_FIRST`] байт)
//! 4092 crc32c заголовка
//! ```
//!
//! Тело проверяет не CRC32C: блок метаданных кончается собственным CRC32C,
//! а сумма «данные и их же CRC» — константа. Над образами такая проверка
//! сошлась бы при любом содержимом, лишь бы каждый блок был цел сам по
//! себе, — например, с прошлым кругом кольца вместо недописанных.
//!
//! Записи потока (байты подряд, числа little-endian; `Image` — в порядке
//! образов):
//!
//! | вид | поля |
//! | --- | --- |
//! | 1 объект | oid:u64, lba:u64, gen:u32, kind:u8, slot:u8 |
//! | 2 объекта нет | oid:u64 |
//! | 3 прогон занят | lba:u64, n:u32 |
//! | 4 прогон свободен | lba:u64, n:u32 |
//! | 5 образ блока | lba:u64 |
//! | 6 группа (0.6) | lba:u64, живых страниц:u16 (0 — записи о ней нет) |
//! | 7 байты файла (0.6) | oid:u64, off:u64, mtime:u64, записей:u32, n:u32, n байт |
//! | 8 байты на месте (0.6) | oid:u64 — записи 7 о нём, что были раньше, не нужны |
//! | 9 книга истории (0.6) | [`Ledger`] — вся, не разница |

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::ledger::Ledger;
use crate::format::objects::ObjEntry;
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};
use crate::sip::siphash13;
use alloc::vec::Vec;

pub const LOG_HDR: usize = 76;
/// Байт потока, что помещаются в заголовок.
pub const LOG_FIRST: usize = BLK - 4 - LOG_HDR;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxnKind {
    /// Правки поверх состояния предыдущих транзакций.
    Changes = 1,
    /// Образы деревьев аллокатора и листьев таблицы объектов: записи об
    /// объектах и прогонах до неё уже внесены в них.
    Checkpoint = 2,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    Object(ObjEntry),
    Gone(u64),
    Taken { lba: u64, n: u64 },
    Freed { lba: u64, n: u64 },
    Image(u64),
    /// Сколько страниц группы осталось живыми — само число, не разница.
    Group { lba: u64, live: u16 },
    /// Байты, которые записала программа: на своё место в файле они лягут
    /// позже. `writes` — сколько записей ждёт у файла вместе с этой.
    Bytes { oid: u64, off: u64, time: u64, writes: u32, data: Vec<u8> },
    /// Всё, что записано в файл до этой транзакции, — на диске.
    Settled(u64),
    /// Возраст тома и место истории после этой транзакции; одна на неё.
    Ledger(Ledger),
}

/// Верхняя граница размера записи в потоке, кроме [`Record::Bytes`] и
/// [`Record::Ledger`].
pub const RECORD_MAX: usize = 23;
/// То же для неё, без самих байт.
pub const BYTES_HDR: usize = 33;
pub const LEDGER_REC: usize = 1 + Ledger::LEN;

impl Record {
    pub fn pack(&self, out: &mut Vec<u8>) {
        match self {
            Record::Object(e) => {
                out.push(1);
                out.extend_from_slice(&e.oid.to_le_bytes());
                out.extend_from_slice(&e.lba.to_le_bytes());
                out.extend_from_slice(&e.gen.to_le_bytes());
                out.extend_from_slice(&[e.kind_byte(), e.slot]);
            }
            Record::Gone(oid) => {
                out.push(2);
                out.extend_from_slice(&oid.to_le_bytes());
            }
            Record::Taken { lba, n } | Record::Freed { lba, n } => {
                // AG не длиннее 2³² блоков: прогон — тем более.
                out.push(if matches!(self, Record::Taken { .. }) { 3 } else { 4 });
                out.extend_from_slice(&lba.to_le_bytes());
                out.extend_from_slice(&(*n as u32).to_le_bytes());
            }
            Record::Image(lba) => {
                out.push(5);
                out.extend_from_slice(&lba.to_le_bytes());
            }
            Record::Group { lba, live } => {
                out.push(6);
                out.extend_from_slice(&lba.to_le_bytes());
                out.extend_from_slice(&live.to_le_bytes());
            }
            Record::Bytes { oid, off, time, writes, data } => {
                out.push(7);
                [oid, off, time].iter().for_each(|v| out.extend_from_slice(&v.to_le_bytes()));
                out.extend_from_slice(&writes.to_le_bytes());
                out.extend_from_slice(&(data.len() as u32).to_le_bytes());
                out.extend_from_slice(data);
            }
            Record::Settled(oid) => {
                out.push(8);
                out.extend_from_slice(&oid.to_le_bytes());
            }
            Record::Ledger(ledger) => {
                out.push(9);
                out.extend_from_slice(&ledger.pack());
            }
        }
    }

    fn parse(buf: &[u8]) -> Option<(Record, usize)> {
        let u64_at = |at: usize| buf.get(at..at + 8).map(|b| get_u64(b, 0));
        let u32_at = |at: usize| buf.get(at..at + 4).map(|b| get_u32(b, 0));
        Some(match *buf.first()? {
            1 => {
                let (kind, dropping) = ObjEntry::split_kind(*buf.get(21)?);
                let e = ObjEntry { oid: u64_at(1)?, lba: u64_at(9)?, gen: u32_at(17)?, kind, dropping, slot: *buf.get(22)? };
                (Record::Object(e), 23)
            }
            2 => (Record::Gone(u64_at(1)?), 9),
            3 => (Record::Taken { lba: u64_at(1)?, n: u32_at(9)?.into() }, 13),
            4 => (Record::Freed { lba: u64_at(1)?, n: u32_at(9)?.into() }, 13),
            5 => (Record::Image(u64_at(1)?), 9),
            6 => (Record::Group { lba: u64_at(1)?, live: buf.get(9..11).map(|b| get_u16(b, 0))? }, 11),
            7 => {
                let (off, n) = (u64_at(9)?, u32_at(29)? as usize);
                let data = buf.get(BYTES_HDR..BYTES_HDR.checked_add(n)?).filter(|d| !d.is_empty())?.to_vec();
                off.checked_add(n as u64).filter(|&end| end <= MAX_FILE_BYTES)?;
                (Record::Bytes { oid: u64_at(1)?, off, time: u64_at(17)?, writes: u32_at(25)?, data }, BYTES_HDR + n)
            }
            8 => (Record::Settled(u64_at(1)?), 9),
            9 => (Record::Ledger(Ledger::parse(buf.get(1..LEDGER_REC)?)), LEDGER_REC),
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct TxnHeader {
    pub kind: TxnKind,
    pub txn: u64,
    pub blocks: u32,
    pub images: u32,
    pub stream: u32,
    pub body: u64,
    pub oid_next: u64,
    pub obj_root: u64,
    pub uuid: [u8; 16],
    pub prev: u32,
    pub salt: u32,
}

/// Блоков транзакции с потоком и образами такого размера.
pub fn txn_blocks(stream: usize, images: usize) -> u64 {
    (1 + stream.saturating_sub(LOG_FIRST).div_ceil(BLK) + images) as u64
}

/// Блок потока начинался бы с магии заголовка: в кольце, которое читают по
/// блокам, байты программы не должны быть на неё похожи.
pub fn poses(stream: &[u8]) -> bool {
    stream.get(LOG_FIRST..).is_some_and(|rest| rest.chunks(BLK).any(|c| c.starts_with(&MAGIC_HLJT.to_le_bytes())))
}

/// Транзакция целиком, блок за блоком. `blocks`, `images`, `stream` и
/// `body` заголовка считаются здесь.
pub fn build<'a>(mut h: TxnHeader, stream: &[u8], images: impl ExactSizeIterator<Item = &'a [u8; BLK]>) -> Vec<u8> {
    let blocks = txn_blocks(stream.len(), images.len());
    h.blocks = blocks as u32;
    h.images = images.len() as u32;
    h.stream = stream.len() as u32;
    let mut out = alloc::vec![0u8; blocks as usize * BLK];
    let (first, rest) = stream.split_at(stream.len().min(LOG_FIRST));
    out[LOG_HDR..LOG_HDR + first.len()].copy_from_slice(first);
    out[BLK..BLK + rest.len()].copy_from_slice(rest);
    let at = (blocks as usize - images.len()) * BLK;
    for (chunk, image) in out[at..].chunks_exact_mut(BLK).zip(images) {
        chunk.copy_from_slice(image);
    }
    h.body = siphash13(&h.uuid, &out[BLK..]);
    let head: &mut [u8; BLK] = (&mut out[..BLK]).try_into().expect("первый блок");
    put_u32(head, 0, MAGIC_HLJT);
    put_u16(head, 4, FMT);
    put_u16(head, 6, h.kind as u16);
    put_u64(head, 8, h.txn);
    put_u32(head, 16, h.blocks);
    put_u32(head, 20, h.images);
    put_u32(head, 24, h.stream);
    put_u32(head, 28, h.prev);
    put_u64(head, 32, h.oid_next);
    put_u64(head, 40, h.obj_root);
    head[48..64].copy_from_slice(&h.uuid);
    put_u64(head, 64, h.body);
    put_u32(head, 72, h.salt);
    seal_crc(head);
    out
}

impl TxnHeader {
    /// `None` — здесь нет транзакции `txn` этого тома, идущей за
    /// заголовком с CRC `prev`: чужой, старый или недописанный блок. Конец
    /// журнала выглядит именно так.
    pub fn parse(buf: &[u8; BLK], uuid: &[u8; 16], txn: u64, prev: u32) -> Option<TxnHeader> {
        if get_u32(buf, 0) != MAGIC_HLJT || get_u16(buf, 4) != FMT || !check_crc(buf) {
            return None;
        }
        if get_u64(buf, 8) != txn || buf[48..64] != uuid[..] || get_u32(buf, 28) != prev {
            return None;
        }
        let kind = match get_u16(buf, 6) {
            1 => TxnKind::Changes,
            2 => TxnKind::Checkpoint,
            _ => return None,
        };
        let h = TxnHeader {
            kind,
            txn,
            blocks: get_u32(buf, 16),
            images: get_u32(buf, 20),
            stream: get_u32(buf, 24),
            body: get_u64(buf, 64),
            oid_next: get_u64(buf, 32),
            obj_root: get_u64(buf, 40),
            uuid: *uuid,
            prev,
            salt: get_u32(buf, 72),
        };
        (h.blocks as u64 == txn_blocks(h.stream as usize, h.images as usize)).then_some(h)
    }

    /// Тело — то самое, что записали.
    pub fn covers(&self, body: &[u8]) -> bool {
        siphash13(&self.uuid, body) == self.body
    }

    /// Записи транзакции: `head` — её первый блок, `body` — остальные
    /// (уже сверены). Байты, которых запись не объясняет, — порча.
    pub fn records(&self, head: &[u8; BLK], body: &[u8]) -> HlfsResult<Vec<Record>> {
        let len = self.stream as usize;
        let first = len.min(LOG_FIRST);
        let mut stream = Vec::with_capacity(len);
        stream.extend_from_slice(&head[LOG_HDR..LOG_HDR + first]);
        stream.extend_from_slice(&body[..len - first]);
        check_zero(&head[LOG_HDR + first..BLK - 4], "log: header tail")?;
        let mut out = Vec::new();
        let mut at = 0;
        while at < len {
            let (r, n) = Record::parse(&stream[at..])
                .ok_or_else(|| HlfsError::Corrupt(alloc::format!("log txn {}: record @{at}", self.txn)))?;
            out.push(r);
            at += n;
        }
        let images = out.iter().filter(|r| matches!(r, Record::Image(_))).count();
        if images != self.images as usize {
            return Err(HlfsError::Corrupt(alloc::format!("log txn {}: {images} targets, {} images", self.txn, self.images)));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(kind: TxnKind) -> TxnHeader {
        TxnHeader { kind, txn: 7, blocks: 0, images: 0, stream: 0, body: 0, oid_next: 9, obj_root: 11, uuid: [3; 16], prev: 5, salt: 6 }
    }

    #[test]
    fn records_of_any_length_come_back() {
        let entry = ObjEntry { oid: 9, lba: 0x1234, slot: 3, gen: 5, kind: 1, dropping: true };
        for n in [0usize, 1, 170, 172, 400, 1000] {
            let mut want = Vec::new();
            for i in 0..n as u64 {
                want.push(Record::Object(ObjEntry { oid: i, ..entry.clone() }));
                want.push(Record::Taken { lba: i, n: i + 1 });
                want.push(Record::Freed { lba: i * 3, n: 1 });
                want.push(Record::Gone(i));
                want.push(Record::Group { lba: i * 7, live: i as u16 });
                want.push(Record::Settled(i));
                let data = alloc::vec![i as u8; 1 + i as usize * 37 % 5000];
                want.push(Record::Bytes { oid: i, off: i * 11, time: i + 5, writes: i as u32, data });
            }
            want.push(Record::Ledger(Ledger { age: 1, wall: 2, kept: 3, pinned: 4 }));
            want.extend([Record::Image(40), Record::Image(41)]);
            let mut stream = Vec::new();
            want.iter().for_each(|r| r.pack(&mut stream));
            let images = [[1u8; BLK], [2u8; BLK]];
            let raw = build(header(TxnKind::Changes), &stream, images.iter());
            let head: &[u8; BLK] = raw[..BLK].try_into().unwrap();
            let h = TxnHeader::parse(head, &[3; 16], 7, 5).unwrap();
            assert_eq!(h.blocks as usize * BLK, raw.len());
            assert!(h.covers(&raw[BLK..]));
            assert_eq!(h.records(head, &raw[BLK..]).unwrap(), want);
            assert_eq!(raw[raw.len() - 1], 2, "образы — в конце");
        }
    }

    /// Длина и место байт — в пределах потока и файла.
    #[test]
    fn bytes_past_the_end_are_refused() {
        let mut raw = Vec::new();
        Record::Bytes { oid: 9, off: 5, time: 1, writes: 1, data: alloc::vec![7; 10] }.pack(&mut raw);
        assert_eq!(raw.len(), BYTES_HDR + 10);
        assert!(Record::parse(&raw).is_some());
        assert!(Record::parse(&raw[..raw.len() - 1]).is_none());
        for (at, value) in [(9, MAX_FILE_BYTES - 9), (9, u64::MAX - 3)] {
            let mut bad = raw.clone();
            bad[at..at + 8].copy_from_slice(&value.to_le_bytes());
            assert!(Record::parse(&bad).is_none(), "{value:#x}");
        }
        raw[29..33].fill(0);
        assert!(Record::parse(&raw).is_none(), "пустая запись");
    }

    /// Блок потока, похожий на заголовок, виден до записи в кольцо.
    #[test]
    fn a_block_that_begins_like_a_header_is_noticed() {
        let mut stream = alloc::vec![0; LOG_FIRST + 3 * BLK];
        assert!(!poses(&stream) && !poses(&stream[..100]));
        for (at, seen) in [(LOG_FIRST + BLK, true), (LOG_FIRST, true), (LOG_FIRST + 1, false), (0, false)] {
            stream[at..at + 4].copy_from_slice(&MAGIC_HLJT.to_le_bytes());
            assert_eq!(poses(&stream), seen, "@{at}");
            stream[at..at + 4].fill(0);
        }
    }

    /// Образы запечатаны своими CRC32C: чужой, но целый блок на месте
    /// образа обязан быть замечен.
    #[test]
    fn a_stale_block_in_the_body_is_noticed() {
        let block = |n: u8| {
            let mut b = [n; BLK];
            seal_crc(&mut b);
            b
        };
        let raw = build(header(TxnKind::Changes), &[], [block(1), block(2)].iter());
        let h = TxnHeader::parse(raw[..BLK].try_into().unwrap(), &[3; 16], 7, 5).unwrap();
        let mut body = raw[BLK..].to_vec();
        assert!(h.covers(&body));
        body[BLK..].copy_from_slice(&block(3));
        assert!(!h.covers(&body));
    }

    #[test]
    fn another_number_or_volume_is_the_end_of_the_log() {
        let raw = build(header(TxnKind::Checkpoint), &[], core::iter::empty::<&[u8; BLK]>());
        let head: &[u8; BLK] = raw[..].try_into().unwrap();
        assert_eq!(TxnHeader::parse(head, &[3; 16], 7, 5).unwrap().kind, TxnKind::Checkpoint);
        assert!(TxnHeader::parse(head, &[3; 16], 8, 5).is_none());
        assert!(TxnHeader::parse(head, &[4; 16], 7, 5).is_none());
        assert!(TxnHeader::parse(head, &[3; 16], 7, 6).is_none(), "чужая цепочка");
        let mut bad = *head;
        bad[100] ^= 1;
        assert!(TxnHeader::parse(&bad, &[3; 16], 7, 5).is_none());
    }
}
