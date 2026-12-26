//! Прогоны, которых у состояния файла уже нет, а прежняя версия их держит
//! (§4.6, 0.6). Первые — в голове этого состояния, остальные — в цепочке
//! узлов `HLX1` вида DEAD, новейший узел первым.

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::extent::{Extent, Place, EXT_LEN};
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};
use alloc::vec::Vec;

const HDR: usize = 48;
/// Прогонов в узле.
pub const DEAD_MAX: usize = (BLK - 4 - HDR) / EXT_LEN;
/// Прогонов в голове.
pub const DEAD_INLINE: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dead {
    /// Страницы группы.
    Pages(Extent),
    /// Узел карты.
    Node { lba: u64, born: u32 },
}

impl Dead {
    /// Состояние, при котором прогон записан.
    pub fn born(&self) -> u32 {
        match self {
            Dead::Pages(e) => e.born,
            Dead::Node { born, .. } => *born,
        }
    }

    pub fn blocks(&self) -> u64 {
        match self {
            Dead::Pages(e) => e.pages.into(),
            Dead::Node { .. } => 1,
        }
    }

    pub fn pack(&self, buf: &mut [u8]) {
        match self {
            Dead::Pages(e) => e.pack(buf),
            Dead::Node { lba, born } => {
                put_u64(buf, 0, *lba);
                put_u32(buf, 8, 1);
                put_u16(buf, 14, EXT_NODE as u16);
                put_u32(buf, 20, *born);
            }
        }
    }

    /// Разбор без границ тома: их сверяет [`Self::validate`].
    pub fn parse(buf: &[u8]) -> HlfsResult<Dead> {
        if u32::from(get_u16(buf, 14)) != EXT_NODE {
            return Extent::parse(buf).map(Dead::Pages);
        }
        if (get_u32(buf, 8), get_u16(buf, 12), get_u32(buf, 16)) != (1, 0, 0) {
            return Err(HlfsError::Corrupt("dead node: fields".into()));
        }
        Ok(Dead::Node { lba: get_u64(buf, 0), born: get_u32(buf, 20) })
    }

    pub fn validate(&self, vol_blocks: u64) -> HlfsResult<()> {
        match self {
            Dead::Pages(e) if e.place != Place::Hole => e.validate(vol_blocks),
            Dead::Node { lba, born } if (1..vol_blocks).contains(lba) && *born != 0 => Ok(()),
            _ => Err(HlfsError::Corrupt(alloc::format!("dead run {self:?}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeadNode {
    pub self_lba: u64,
    pub oid: u64,
    /// Следующий узел, записанный раньше; 0 — нет.
    pub next: u64,
    pub list: Vec<Dead>,
}

impl DeadNode {
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLX1);
        put_u16(buf, 4, FMT_PAGED);
        put_u16(buf, 6, KIND_NODE_DEAD);
        put_u64(buf, 8, self.self_lba);
        put_u64(buf, 16, self.oid);
        put_u16(buf, 30, self.list.len() as u16);
        put_u64(buf, 32, self.next);
        self.list.iter().zip(buf[HDR..BLK - 4].chunks_exact_mut(EXT_LEN)).for_each(|(d, rec)| d.pack(rec));
        seal_crc(buf);
    }

    pub fn parse(buf: &[u8; BLK], at_lba: u64, oid: u64, vol_blocks: u64) -> HlfsResult<DeadNode> {
        let bad = |what: &str| HlfsError::Corrupt(alloc::format!("HLX1 @{at_lba} (dead): {what}"));
        if (get_u32(buf, 0), get_u16(buf, 4), get_u16(buf, 6)) != (MAGIC_HLX1, FMT_PAGED, KIND_NODE_DEAD) {
            return Err(bad("bad magic"));
        }
        if !check_crc(buf) {
            return Err(bad("CRC"));
        }
        if get_u64(buf, 8) != at_lba || get_u64(buf, 16) != oid {
            return Err(bad("another node's block"));
        }
        check_zero(&buf[24..30], "HLX1 dead rsv")?;
        check_zero(&buf[40..HDR], "HLX1 dead rsv")?;
        let (count, next) = (usize::from(get_u16(buf, 30)), get_u64(buf, 32));
        if !(1..=DEAD_MAX).contains(&count) || next >= vol_blocks || next == at_lba {
            return Err(bad("count or next"));
        }
        let mut list = Vec::with_capacity(count);
        for rec in buf[HDR..BLK - 4].chunks_exact(EXT_LEN).take(count) {
            let dead = Dead::parse(rec)?;
            dead.validate(vol_blocks)?;
            list.push(dead);
        }
        check_zero(&buf[HDR + count * EXT_LEN..BLK - 4], "HLX1 dead tail")?;
        Ok(DeadNode { self_lba: at_lba, oid, next, list })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pages(at: u64, first: u16) -> Dead {
        Dead::Pages(Extent { pages: 3, born: 2, place: Place::Group { lba: 100, at, first, total: 40 } })
    }

    #[test]
    fn a_node_reads_back_and_a_broken_one_does_not() {
        // Страницы за заголовком, порознь с ним и узел карты.
        let list = alloc::vec![pages(106, 5), pages(300, 9), Dead::Node { lba: 77, born: 4 }];
        let node = DeadNode { self_lba: 50, oid: 9, next: 51, list };
        let sealed = |change: &dyn Fn(&mut [u8; BLK])| {
            let mut buf = [0; BLK];
            node.pack_into(&mut buf);
            change(&mut buf);
            seal_crc(&mut buf);
            DeadNode::parse(&buf, 50, 9, 1000)
        };
        assert_eq!(sealed(&|_| ()).unwrap(), node);
        let third = HDR + 2 * EXT_LEN;
        let changes: [&dyn Fn(&mut [u8; BLK]); 10] = [
            &|b| b[8] = 51,
            &|b| b[16] = 8,
            &|b| b[24] = 1,
            &|b| b[30] = 2,
            &|b| b[30] = 4,
            &|b| put_u64(b, 32, 50),
            &|b| put_u64(b, 32, 1000),
            &|b| b[third + 8] = 2,
            &|b| b[third + 20] = 0,
            &|b| put_u16(b, HDR + 14, EXT_HOLE as u16),
        ];
        for (i, change) in changes.iter().enumerate() {
            assert!(sealed(change).is_err(), "change {i}");
        }
    }
}
