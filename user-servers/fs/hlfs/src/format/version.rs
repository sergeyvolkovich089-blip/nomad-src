//! Запись дерева истории о версии файла (§4.6, 0.6). Ключ — объект и номер
//! версии; сама она — голова `HLH1` в блоке `lba`.

use crate::consts::{VER_DYING, VER_PINNED};
use crate::err::{HlfsError, HlfsResult};
use crate::format::{get_u32, get_u64, put_u32, put_u64};

const LEN: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRec {
    /// Когда её сменило следующее состояние.
    pub time: u64,
    pub mtime: u64,
    pub size: u64,
    pub lba: u64,
    pub gen: u32,
    pub flags: u32,
}

impl VersionRec {
    pub fn pack(&self) -> [u8; LEN] {
        let mut buf = [0; LEN];
        [self.time, self.mtime, self.size, self.lba].iter().enumerate().for_each(|(i, v)| put_u64(&mut buf, i * 8, *v));
        put_u32(&mut buf, 32, self.gen);
        put_u32(&mut buf, 36, self.flags);
        buf
    }

    pub fn parse(buf: &[u8]) -> HlfsResult<VersionRec> {
        if buf.len() != LEN || get_u32(buf, 36) & !(VER_PINNED | VER_DYING) != 0 {
            return Err(HlfsError::Corrupt("запись о версии".into()));
        }
        let at = |i: usize| get_u64(buf, i * 8);
        Ok(VersionRec { time: at(0), mtime: at(1), size: at(2), lba: at(3), gen: get_u32(buf, 32), flags: get_u32(buf, 36) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_reads_back_and_an_unknown_one_does_not() {
        let rec = VersionRec { time: 1, mtime: 2, size: 3, lba: 4, gen: 5, flags: VER_PINNED };
        let buf = rec.pack();
        assert_eq!(VersionRec::parse(&buf).unwrap(), rec);
        assert!(VersionRec::parse(&buf[..LEN - 1]).is_err());
        let mut odd = buf;
        odd[36] |= 1 << 7;
        assert!(VersionRec::parse(&odd).is_err());
    }
}
