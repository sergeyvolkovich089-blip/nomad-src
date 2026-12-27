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
    /// Метка, данная человеком ([`valid_label`]); пусто — её нет.
    pub label: Vec<u8>,
}

/// Метка стоит в имени после `;` ([`crate::versions`]), поэтому не похожа ни
/// на номер, ни на другое имя.
pub fn valid_label(label: &[u8]) -> bool {
    let odd = |c: char| matches!(c, ';' | '/' | '*') || c.is_control() || c.is_whitespace();
    let text = core::str::from_utf8(label).unwrap_or("");
    (1..=MAX_LABEL).contains(&text.len()) && !text.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '-' | '+' | '.')) && !text.contains(odd)
}

impl VersionRec {
    const LEN: usize = 48;

    pub fn pack(&self) -> Vec<u8> {
        let mut buf = alloc::vec![0; Self::LEN];
        [self.time, self.age, self.mtime, self.size, self.lba].iter().enumerate().for_each(|(i, v)| put_u64(&mut buf, i * 8, *v));
        put_u32(&mut buf, 40, self.gen);
        put_u32(&mut buf, 44, self.flags);
        buf.extend_from_slice(&self.label);
        buf
    }

    pub fn parse(buf: &[u8]) -> HlfsResult<VersionRec> {
        let (buf, label) = buf.split_at_checked(Self::LEN).unwrap_or((&[], &[]));
        let sound = !buf.is_empty() && get_u32(buf, 44) & !(VER_PINNED | VER_DYING) == 0;
        if !sound || !(label.is_empty() || valid_label(label)) {
            return Err(HlfsError::Corrupt("запись о версии".into()));
        }
        let at = |i: usize| get_u64(buf, i * 8);
        Ok(VersionRec { time: at(0), age: at(1), mtime: at(2), size: at(3), lba: at(4), gen: get_u32(buf, 40), flags: get_u32(buf, 44), label: label.to_vec() })
    }
}

/// Объект в корзине: ключ — каталог, где он был, и он сам. Вместе с ним там
/// все его версии и прежние файлы его линии, а у каталога — и всё, что в нём
/// лежит.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoneRec {
    pub time: u64,
    pub age: u64,
    /// Блоков у содержимого, вместе со всем, что в каталоге, и с форками
    /// ([`crate::volume::Volume::tree_cost`]).
    pub blocks: u64,
    /// Дом форков объекта ([`crate::tree`]): каталог, потерявший имя вместе с
    /// ним; 0 — форков не было.
    pub forks: u64,
    pub kind: u8,
    /// Среди прежних состояний есть закреплённое ([`Head::holds`]): объект ждёт
    /// своего срока, а место не отдаёт.
    ///
    /// [`Head::holds`]: super::head::Head::holds
    pub held: bool,
    /// Дерево ещё не посчитано: `blocks` — только у самого каталога, а
    /// вытеснять его рано.
    pub uncounted: bool,
    /// Истории там, где он лежал, не вели ([`GONE_LOOSE`]).
    pub loose: bool,
    pub name: Vec<u8>,
}

impl GoneRec {
    const LEN: usize = 34;

    /// Блоков, которые он не уступит: внутри закреплённое — или может быть.
    pub fn pinned(&self) -> u64 {
        if self.held || self.uncounted { self.blocks } else { 0 }
    }

    pub fn pack(&self) -> Vec<u8> {
        let flags = u8::from(self.held) * GONE_HELD | u8::from(self.uncounted) * GONE_UNCOUNTED | u8::from(self.loose) * GONE_LOOSE;
        words([self.time, self.age, self.blocks, self.forks]).chain([self.kind, flags]).chain(self.name.iter().copied()).collect()
    }

    pub fn parse(buf: &[u8]) -> HlfsResult<GoneRec> {
        let no = || HlfsError::Corrupt("запись корзины".into());
        let (head, name) = buf.split_at_checked(Self::LEN).ok_or_else(no)?;
        let (kind, flags) = (head[32], head[33]);
        let known = (KIND_FILE..=KIND_DIR).contains(&kind.into()) && flags & !(GONE_HELD | GONE_UNCOUNTED | GONE_LOOSE) == 0;
        if !known || !(1..=MAX_NAME).contains(&name.len()) {
            return Err(no());
        }
        let at = |i: usize| get_u64(head, i * 8);
        Ok(GoneRec {
            time: at(0),
            age: at(1),
            blocks: at(2),
            forks: at(3),
            kind,
            held: flags & GONE_HELD != 0,
            uncounted: flags & GONE_UNCOUNTED != 0,
            loose: flags & GONE_LOOSE != 0,
            name: name.to_vec(),
        })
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
        let rec = VersionRec { time: 1, age: 2, mtime: 3, size: 4, lba: 5, gen: 6, flags: VER_PINNED, label: "здано".into() };
        let buf = rec.pack();
        assert_eq!(VersionRec::parse(&buf).unwrap(), rec);
        assert_eq!(VersionRec::parse(&buf[..48]).unwrap(), VersionRec { label: Vec::new(), ..rec });
        assert!(VersionRec::parse(&buf[..47]).is_err() && VersionRec::parse(&[]).is_err());
        for (at, byte) in [(44, 1 << 7), (48, b'7')] {
            let mut odd = buf.clone();
            odd[at] = byte;
            assert!(VersionRec::parse(&odd).is_err());
        }

        let rec = GoneRec { time: 1, age: 2, blocks: 3, forks: 4, kind: KIND_DIR as u8, held: true, uncounted: true, loose: true, name: "звіт".into() };
        let buf = rec.pack();
        assert_eq!(GoneRec::parse(&buf).unwrap(), rec);
        assert!(GoneRec::parse(&buf[..34]).is_err() && GoneRec::parse(&buf[..20]).is_err());
        for (at, byte) in [(32, KIND_DYING as u8), (33, 8)] {
            let mut odd = buf.clone();
            odd[at] = byte;
            assert!(GoneRec::parse(&odd).is_err());
        }

        let rec = LineRec { oid: 1, time: 2, age: 3, blocks: 4 };
        assert_eq!(LineRec::parse(&rec.pack()).unwrap(), rec);
        assert!(LineRec::parse(&rec.pack()[1..]).is_err());
    }
    #[test]
    fn a_label_is_never_taken_for_a_number_or_a_path() {
        for good in ["здано", "v1", "release-2.0", "я"] {
            assert!(valid_label(good.as_bytes()), "{good}");
        }
        for bad in ["", "3", "-1", "+1", ".", "*", "a*", "a;b", "a/b", "a b", "a\0", "a\n", &"x".repeat(MAX_LABEL + 1)] {
            assert!(!valid_label(bad.as_bytes()), "{bad:?}");
        }
        assert!(!valid_label(&[0xFF, b'a']));
    }
}
