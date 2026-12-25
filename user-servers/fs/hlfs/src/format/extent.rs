//! Экстенты в страницах и узел их дерева `HLX1` (§4.3, 0.6).
//!
//! Экстент — прогон страниц файла: дыра или часть группы `HLG1`. Место в
//! файле не хранится, оно выводится накоплением: от начала файла в голове,
//! от `first` в листе дерева. Правка режет экстент, и обе части смотрят в
//! прежнюю группу.

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};
use alloc::string::String;
use alloc::vec::Vec;

pub const EXT_LEN: usize = 24;
/// Страниц в группе: столько CRC рядом с одной записью кластера помещается
/// в её заголовок.
pub const GROUP_PAGES_MAX: usize = (BLK - 4 - 42 - 28) / 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub pages: u32,
    /// Номер состояния объекта, при котором экстент записан (§4.6).
    pub born: u32,
    pub place: Place,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Нули; на носителе ничего нет.
    Hole,
    Group {
        /// Заголовок `HLG1`.
        lba: u64,
        /// Первая страница экстента: где лежит и какая она в группе.
        at: u64,
        first: u16,
        /// Страниц в группе всего.
        total: u16,
    },
}

/// Файл описан целиком: страниц в карте столько, сколько занимает размер.
pub fn check_layout(extents: &[Extent], size: u64) -> Result<(), String> {
    let pages: u64 = extents.iter().map(|e| u64::from(e.pages)).sum();
    if pages != pages_of(size) {
        return Err(alloc::format!("экстенты покрывают {pages} страниц, размер файла {size} байт"));
    }
    Ok(())
}

/// Страниц под `size` байт.
pub fn pages_of(size: u64) -> u64 {
    size.div_ceil(BLK as u64)
}

impl Extent {
    /// Заголовок группы; 0 — дыра.
    pub fn lba(&self) -> u64 {
        match self.place {
            Place::Hole => 0,
            Place::Group { lba, .. } => lba,
        }
    }

    pub fn is_hole(&self) -> bool {
        self.place == Place::Hole
    }

    /// Дыра в `pages` страниц — экстентами не длиннее 2³²−1.
    pub fn holes(mut pages: u64, born: u32) -> impl Iterator<Item = Extent> {
        core::iter::from_fn(move || {
            let n = pages.min(u32::MAX.into()) as u32;
            pages -= u64::from(n);
            (n > 0).then_some(Extent { pages: n, born, place: Place::Hole })
        })
    }

    /// Страницы экстента с `from` длиной `n`: место в группе сдвигается
    /// вместе с ними.
    pub fn part(&self, from: u32, n: u32) -> Extent {
        debug_assert!(n > 0 && from.checked_add(n).is_some_and(|end| end <= self.pages));
        let place = match self.place {
            Place::Hole => Place::Hole,
            Place::Group { lba, at, first, total } => Place::Group { lba, at: at + u64::from(from), first: first + from as u16, total },
        };
        Extent { pages: n, born: self.born, place }
    }

    /// Добавить к списку; продолжение последнего экстента сливается с ним.
    pub fn push(self, list: &mut Vec<Extent>) {
        if let Some(last) = list.last_mut() {
            let continues = match (last.place, self.place) {
                (Place::Hole, Place::Hole) => true,
                (Place::Group { lba, at, first, .. }, Place::Group { lba: next, at: to, first: from, .. }) => {
                    let n = last.pages;
                    lba == next && at + u64::from(n) == to && u32::from(first) + n == u32::from(from) && last.born == self.born
                }
                _ => false,
            };
            if let Some(sum) = last.pages.checked_add(self.pages).filter(|_| continues) {
                last.pages = sum;
                last.born = last.born.max(self.born);
                return;
            }
        }
        list.push(self);
    }

    pub fn pack(&self, buf: &mut [u8]) {
        let (lba, first, total, flags) = match self.place {
            Place::Hole => (0, 0, 0, EXT_HOLE),
            Place::Group { lba, at, first, total } if at == lba + 1 + u64::from(first) => (lba, first, total, EXT_GROUPED),
            Place::Group { lba, at, first, total } => {
                put_u64(buf, 0, at | lba << 48);
                put_u32(buf, 8, (lba >> 16) as u32);
                put_u16(buf, 18, self.pages as u16);
                (0, first, total, EXT_APART)
            }
        };
        if flags != EXT_APART {
            put_u64(buf, 0, lba);
            put_u32(buf, 8, self.pages);
            put_u16(buf, 18, 0);
        }
        put_u16(buf, 12, first);
        put_u16(buf, 14, flags as u16);
        put_u16(buf, 16, total);
        put_u32(buf, 20, self.born);
    }

    /// Разбор без границ тома: их сверяет [`Self::validate`].
    pub fn parse(buf: &[u8]) -> HlfsResult<Extent> {
        let (lba, pages, last) = (get_u64(buf, 0), get_u32(buf, 8), get_u16(buf, 18));
        let (first, total) = (get_u16(buf, 12), get_u16(buf, 16));
        let (pages, place) = match (u32::from(get_u16(buf, 14)), last) {
            (EXT_HOLE, 0) if (lba, first, total) == (0, 0, 0) => (pages, Place::Hole),
            (EXT_GROUPED, 0) => {
                let at = lba.checked_add(1 + u64::from(first)).ok_or(HlfsError::Corrupt("extent: address".into()))?;
                (pages, Place::Group { lba, at, first, total })
            }
            (EXT_APART, n) => {
                let (at, lba) = (lba & ((1 << 48) - 1), lba >> 48 | u64::from(pages) << 16);
                (n.into(), Place::Group { lba, at, first, total })
            }
            (flags, last) => return Err(HlfsError::Corrupt(alloc::format!("extent: flags {flags:#x}, reserved {last:#x}"))),
        };
        Ok(Extent { pages, born: get_u32(buf, 20), place })
    }

    /// fail-closed: длина, место внутри группы, страницы и заголовок
    /// внутри тома.
    pub fn validate(&self, vol_blocks: u64) -> HlfsResult<()> {
        if self.pages == 0 || self.born == 0 {
            return Err(HlfsError::Corrupt("extent: empty".into()));
        }
        if let Place::Group { lba, at, first, total } = self.place {
            let fits = u64::from(first) + u64::from(self.pages) <= u64::from(total) && usize::from(total) <= GROUP_PAGES_MAX;
            if !fits {
                return Err(HlfsError::Corrupt(alloc::format!("extent: pages {first}+{} of a group of {total}", self.pages)));
            }
            let end = at.checked_add(self.pages.into()).filter(|&end| end <= vol_blocks);
            if lba == 0 || lba >= vol_blocks || at == 0 || end.is_none_or(|end| (at..end).contains(&lba)) {
                return Err(HlfsError::Corrupt(alloc::format!("extent: pages {at}+{} of group {lba}", self.pages)));
            }
        }
        Ok(())
    }
}

// ---- HLX1 --------------------------------------------------------------------

const NODE_HDR: usize = 48;
const INNER_LEN: usize = 16;
/// Экстентов в листе: (4092 − 48) / 24.
pub const HLX1_LEAF_MAX: usize = (BLK - 4 - NODE_HDR) / EXT_LEN;
/// Потомков во внутреннем узле: (4092 − 48) / 16.
pub const HLX1_INNER_MAX: usize = (BLK - 4 - NODE_HDR) / INNER_LEN;
/// Уровней над листьями: 2³⁴ страниц файла при полупустых узлах — пять.
pub const HLX1_LEVEL_MAX: u16 = 8;

/// Узел дерева экстентов: страницы файла с `first`.
#[derive(Debug, Clone, PartialEq)]
pub struct ExtNode {
    pub self_lba: u64,
    pub oid: u64,
    pub born: u32,
    /// 0 — лист.
    pub level: u16,
    pub first: u64,
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    Leaf(Vec<Extent>),
    /// (первая страница потомка, его блок).
    Inner(Vec<(u64, u64)>),
}

impl ExtNode {
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLX1);
        put_u16(buf, 4, FMT_PAGED);
        put_u64(buf, 8, self.self_lba);
        put_u64(buf, 16, self.oid);
        put_u32(buf, 24, self.born);
        put_u16(buf, 28, self.level);
        put_u64(buf, 32, self.first);
        let (kind, count) = match &self.body {
            Body::Leaf(extents) => {
                for (e, rec) in extents.iter().zip(buf[NODE_HDR..BLK - 4].chunks_exact_mut(EXT_LEN)) {
                    e.pack(rec);
                }
                (KIND_NODE_LEAF, extents.len())
            }
            Body::Inner(kids) => {
                for (&(first, lba), rec) in kids.iter().zip(buf[NODE_HDR..BLK - 4].chunks_exact_mut(INNER_LEN)) {
                    put_u64(rec, 0, first);
                    put_u64(rec, 8, lba);
                }
                (KIND_NODE_INTERNAL, kids.len())
            }
        };
        put_u16(buf, 6, kind);
        put_u16(buf, 30, count as u16);
        seal_crc(buf);
    }

    /// Разобрать узел объекта `oid`: форма, самоссылка, порядок потомков,
    /// каждый экстент. Место узла в дереве сверяет тот, кто спускается.
    pub fn parse(buf: &[u8; BLK], at_lba: u64, oid: u64, vol_blocks: u64) -> HlfsResult<ExtNode> {
        let bad = |what: &str| HlfsError::Corrupt(alloc::format!("HLX1 @{at_lba}: {what}"));
        if get_u32(buf, 0) != MAGIC_HLX1 || get_u16(buf, 4) != FMT_PAGED {
            return Err(bad("bad magic"));
        }
        if !check_crc(buf) {
            return Err(bad("CRC"));
        }
        if get_u64(buf, 8) != at_lba || get_u64(buf, 16) != oid {
            return Err(bad("another node's block"));
        }
        check_zero(&buf[40..NODE_HDR], "HLX1 rsv")?;
        let (level, count, first) = (get_u16(buf, 28), usize::from(get_u16(buf, 30)), get_u64(buf, 32));
        let records = &buf[NODE_HDR..BLK - 4];
        let body = match get_u16(buf, 6) {
            KIND_NODE_LEAF if level == 0 && (1..=HLX1_LEAF_MAX).contains(&count) => {
                let mut extents = Vec::with_capacity(count);
                for rec in records.chunks_exact(EXT_LEN).take(count) {
                    let e = Extent::parse(rec)?;
                    e.validate(vol_blocks)?;
                    extents.push(e);
                }
                Body::Leaf(extents)
            }
            KIND_NODE_INTERNAL if (1..=HLX1_LEVEL_MAX).contains(&level) && (1..=HLX1_INNER_MAX).contains(&count) => {
                let kids: Vec<(u64, u64)> =
                    records.chunks_exact(INNER_LEN).take(count).map(|r| (get_u64(r, 0), get_u64(r, 8))).collect();
                if kids[0].0 != first || kids.windows(2).any(|w| w[0].0 >= w[1].0) {
                    return Err(bad("children out of order"));
                }
                if kids.iter().any(|&(_, lba)| lba == 0 || lba >= vol_blocks) {
                    return Err(bad("child past vol"));
                }
                Body::Inner(kids)
            }
            _ => return Err(bad("kind, level or count")),
        };
        Ok(ExtNode { self_lba: at_lba, oid, born: get_u32(buf, 24), level, first, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(lba: u64, first: u16, pages: u32) -> Extent {
        Extent { pages, born: 1, place: Place::Group { lba, at: lba + 1 + u64::from(first), first, total: 900 } }
    }

    fn apart(lba: u64, at: u64, first: u16, pages: u32) -> Extent {
        Extent { pages, born: 7, place: Place::Group { lba, at, first, total: 900 } }
    }

    #[test]
    fn an_extent_comes_back_from_its_24_bytes() {
        let hole = Extent { pages: u32::MAX, born: 9, place: Place::Hole };
        for e in [group(77, 3, 500), hole, apart(900, 77, 3, 500), apart(3, 5, 0, 1), apart(999, 4, 899, 1)] {
            let mut raw = [0xff; EXT_LEN];
            e.pack(&mut raw);
            assert_eq!(Extent::parse(&raw).unwrap(), e);
            e.validate(1000).unwrap();
        }
        let far = apart((1 << 48) - 1, (1 << 48) - 3, 5, 1);
        let mut raw = [0; EXT_LEN];
        far.pack(&mut raw);
        assert_eq!(Extent::parse(&raw).unwrap(), far);
        assert!(group(996, 0, 5).validate(1000).is_err(), "past the volume");
        assert!(apart(1000, 5, 0, 5).validate(1000).is_err(), "the header is past the volume");
        assert!(apart(8, 5, 0, 5).validate(1000).is_err(), "the header is among the pages");
        assert!(apart(8, 0, 0, 5).validate(1000).is_err());
        assert!(apart(0, 5, 0, 5).validate(1000).is_err());
        assert!(group(77, 500, 401).validate(1000).is_err(), "past the group");
        assert!(group(77, 500, 0).validate(1000).is_err());
        let mut hole = [0; EXT_LEN];
        Extent { pages: 1, born: 1, place: Place::Hole }.pack(&mut hole);
        hole[0] = 5;
        assert!(Extent::parse(&hole).is_err(), "a hole with an address");
    }

    #[test]
    fn what_was_cut_joins_again() {
        let whole = group(77, 3, 500);
        let mut list = Vec::new();
        for (from, n) in [(0, 10), (10, 1), (11, 489)] {
            whole.part(from, n).push(&mut list);
        }
        assert_eq!(list, [whole]);
        group(77, 504, 1).push(&mut list);
        assert_eq!(list.len(), 2, "a page is missing between them");
        let mut list = alloc::vec![apart(900, 77, 3, 5)];
        apart(900, 82, 8, 2).push(&mut list);
        assert_eq!(list, [apart(900, 77, 3, 7)]);
        apart(900, 85, 10, 2).push(&mut list);
        assert_eq!(list.len(), 2, "next in the group, but not on the disk");
        let holes: Vec<Extent> = Extent::holes((1 << 34) + 5, 1).collect();
        assert_eq!(holes.len(), 5);
        assert_eq!(holes.iter().map(|e| u64::from(e.pages)).sum::<u64>(), (1 << 34) + 5);
        let mut list = Vec::new();
        holes.iter().for_each(|h| h.push(&mut list));
        assert_eq!(list.len(), 5, "their sum does not fit an extent");
        assert_eq!(Extent::holes(0, 1).count(), 0);
    }

    #[test]
    fn a_node_is_refused_unless_all_of_it_is_right() {
        let leaf = ExtNode { self_lba: 50, oid: 9, born: 1, level: 0, first: 7, body: Body::Leaf(alloc::vec![group(60, 0, 4); HLX1_LEAF_MAX]) };
        let kids = (0..HLX1_INNER_MAX as u64).map(|i| (7 + i, 100 + i)).collect();
        let inner = ExtNode { level: 3, body: Body::Inner(kids), ..leaf.clone() };
        let mut buf = [0u8; BLK];
        for node in [&leaf, &inner] {
            node.pack_into(&mut buf);
            assert_eq!(&ExtNode::parse(&buf, 50, 9, 1000).unwrap(), node);
            assert!(ExtNode::parse(&buf, 51, 9, 1000).is_err());
            assert!(ExtNode::parse(&buf, 50, 8, 1000).is_err());
            assert!(ExtNode::parse(&buf, 50, 9, 61).is_err(), "past the volume");
        }
        let swapped = ExtNode { body: Body::Inner(alloc::vec![(7, 100), (7, 101)]), ..inner.clone() };
        swapped.pack_into(&mut buf);
        assert!(ExtNode::parse(&buf, 50, 9, 1000).is_err());
        for (at, value) in [(28, 1u16), (30, 0), (30, 169), (6, 3)] {
            leaf.pack_into(&mut buf);
            put_u16(&mut buf, at, value);
            seal_crc(&mut buf);
            assert!(ExtNode::parse(&buf, 50, 9, 1000).is_err(), "{value} @{at}");
        }
    }
}
