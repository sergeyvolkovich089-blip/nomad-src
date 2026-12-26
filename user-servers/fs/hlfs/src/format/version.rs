//! Записи дерева истории (§4.6, 0.6): прежние состояния файлов и объекты,
//! у которых больше нет имени.
//!
//! У каждой два времени: `time` — часы, для людей, `age` — возраст тома
//! ([`crate::format::ledger`]), по которому история стареет.

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::{get_u32, get_u64, put_u32, put_u64};
use alloc::vec::Vec;

fn words<const N: usize>(values: [u64; N]) -> impl Iterator<Item = u8> {
    values.into_iter().flat_map(u64::to_le_bytes)
}

/// Версия: ключ — объект и номер, сама она — голова `HLH1` в блоке `lba`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRec {
    /// Когда её сменило следующее состояние.
    pub time: u64,
    pub age: u64,
    pub mtime: u64,
    pub size: u64,
    pub lba: u64,
    pub gen: u32,
    pub flags: u32,
}

impl VersionRec {
    const LEN: usize = 48;

    pub fn pack(&self) -> [u8; Self::LEN] {
        let mut buf = [0; Self::LEN];
        [self.time, self.age, self.mtime, self.size, self.lba].iter().enumerate().for_each(|(i, v)| put_u64(&mut buf, i * 8, *v));
        put_u32(&mut buf, 40, self.gen);
        put_u32(&mut buf, 44, self.flags);
        buf
    }

    pub fn parse(buf: &[u8]) -> HlfsResult<VersionRec> {
        if buf.len() != Self::LEN || get_u32(buf, 44) & !(VER_PINNED | VER_DYING) != 0 {
            return Err(HlfsError::Corrupt("запись о версии".into()));
        }
        let at = |i: usize| get_u64(buf, i * 8);
        Ok(VersionRec { time: at(0), age: at(1), mtime: at(2), size: at(3), lba: at(4), gen: get_u32(buf, 40), flags: get_u32(buf, 44) })
    }
}

/// Объект в корзине: ключ — каталог, где он был, и он сам. Вместе с ним там
/// все его версии и прежние файлы его линии.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoneRec {
    pub time: u64,
    pub age: u64,
    /// Блоков у содержимого ([`crate::volume::Volume::blocks_of`]).
    pub blocks: u64,
    pub kind: u8,
    /// Среди прежних состояний есть закреплённое ([`Head::holds`]): объект ждёт
    /// своего срока, а место не отдаёт.
    ///
    /// [`Head::holds`]: super::head::Head::holds
    pub held: bool,
    pub name: Vec<u8>,
}

impl GoneRec {
    pub fn pack(&self) -> Vec<u8> {
        words([self.time, self.age, self.blocks]).chain([self.kind, self.held.into()]).chain(self.name.iter().copied()).collect()
    }

    pub fn parse(buf: &[u8]) -> HlfsResult<GoneRec> {
        let no = || HlfsError::Corrupt("запись корзины".into());
        let (head, name) = buf.split_at_checked(26).ok_or_else(no)?;
        let (kind, held) = (head[24], head[25]);
        if !(KIND_FILE..=KIND_DIR).contains(&kind.into()) || held > 1 || !(1..=MAX_NAME).contains(&name.len()) {
            return Err(no());
        }
        let at = |i: usize| get_u64(head, i * 8);
        Ok(GoneRec { time: at(0), age: at(1), blocks: at(2), kind, held: held == 1, name: name.to_vec() })
    }
}

/// Прежний файл документа: ключ — линия и номер, под которым его содержимое
/// числится в документе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineRec {
    pub oid: u64,
    /// Когда поверх него лёг следующий.
    pub time: u64,
    pub age: u64,
    pub blocks: u64,
}

impl LineRec {
    pub fn pack(&self) -> Vec<u8> {
        words([self.oid, self.time, self.age, self.blocks]).collect()
    }

    pub fn parse(buf: &[u8]) -> HlfsResult<LineRec> {
        if buf.len() != 32 {
            return Err(HlfsError::Corrupt("запись линии".into()));
        }
        Ok(LineRec { oid: get_u64(buf, 0), time: get_u64(buf, 8), age: get_u64(buf, 16), blocks: get_u64(buf, 24) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_reads_back_and_an_unknown_one_does_not() {
        let rec = VersionRec { time: 1, age: 2, mtime: 3, size: 4, lba: 5, gen: 6, flags: VER_PINNED };
        let buf = rec.pack();
        assert_eq!(VersionRec::parse(&buf).unwrap(), rec);
        assert!(VersionRec::parse(&buf[..47]).is_err());
        let mut odd = buf;
        odd[44] |= 1 << 7;
        assert!(VersionRec::parse(&odd).is_err());

        let rec = GoneRec { time: 1, age: 2, blocks: 3, kind: KIND_DIR as u8, held: true, name: "звіт".into() };
        let buf = rec.pack();
        assert_eq!(GoneRec::parse(&buf).unwrap(), rec);
        assert!(GoneRec::parse(&buf[..26]).is_err() && GoneRec::parse(&buf[..20]).is_err());
        for (at, byte) in [(24, KIND_DYING as u8), (25, 2)] {
            let mut odd = buf.clone();
            odd[at] = byte;
            assert!(GoneRec::parse(&odd).is_err());
        }

        let rec = LineRec { oid: 1, time: 2, age: 3, blocks: 4 };
        assert_eq!(LineRec::parse(&rec.pack()).unwrap(), rec);
        assert!(LineRec::parse(&rec.pack()[1..]).is_err());
    }
}
