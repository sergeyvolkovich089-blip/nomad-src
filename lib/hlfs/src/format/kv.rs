//! Узел `HLK1` дерева истории (§4.6, 0.6): записи «ключ → значение» по
//! порядку ключей. Дерево на том одно, а чьи в нём записи, говорит первый
//! байт ключа.

use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::{check_crc, check_zero, get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, seal_crc};
use alloc::vec::Vec;

const HDR: usize = 32;
/// Байт под записи в узле.
pub const KV_ROOM: usize = BLK - 4 - HDR;
const KEY_LEN: usize = 17;
/// Запись без значения; у внутреннего узла за ключом — блок потомка.
const LEAF_REC: usize = KEY_LEN + 2;
const INNER_REC: usize = KEY_LEN + 8;
/// Самое длинное значение: после деления узла каждая половина помещается.
pub const KV_VALUE_MAX: usize = 512;
pub const KV_LEVEL_MAX: u16 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub kind: u8,
    pub a: u64,
    pub seq: u64,
}

impl Key {
    pub const MIN: Key = Key { kind: 0, a: 0, seq: 0 };

    /// Следующий ключ; у последнего его нет.
    pub fn next(self) -> Option<Key> {
        let (seq, wraps) = self.seq.overflowing_add(1);
        let (a, wraps) = self.a.overflowing_add(wraps.into());
        Some(Key { kind: self.kind.checked_add(wraps.into())?, a, seq })
    }

    fn pack(&self, buf: &mut [u8]) {
        buf[0] = self.kind;
        put_u64(buf, 1, self.a);
        put_u64(buf, 9, self.seq);
    }

    fn parse(buf: &[u8]) -> Key {
        Key { kind: buf[0], a: get_u64(buf, 1), seq: get_u64(buf, 9) }
    }
}

/// Ключи узла: с `low`, раньше `high` (`None` — до конца).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Span {
    pub low: Key,
    pub high: Option<Key>,
}

impl Span {
    pub const ALL: Span = Span { low: Key::MIN, high: None };

    pub fn holds(&self, key: Key) -> bool {
        key >= self.low && self.high.is_none_or(|high| key < high)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum KvBody {
    Leaf(Vec<(Key, Vec<u8>)>),
    /// (ключ, блок потомка): у потомка ключи от своего до следующего, а у
    /// первого — от начала узла, каким бы ни был его ключ.
    Inner(Vec<(Key, u64)>),
}

impl KvBody {
    pub fn len(&self) -> usize {
        match self {
            KvBody::Leaf(l) => l.len(),
            KvBody::Inner(k) => k.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Байт в узле.
    pub fn size(&self) -> usize {
        match self {
            KvBody::Leaf(l) => l.iter().map(leaf_size).sum(),
            KvBody::Inner(k) => k.len() * INNER_REC,
        }
    }
}

pub fn leaf_size((_, value): &(Key, Vec<u8>)) -> usize {
    LEAF_REC + value.len()
}

#[derive(Debug, Clone, PartialEq)]
pub struct KvNode {
    pub self_lba: u64,
    /// 0 — лист.
    pub level: u16,
    pub body: KvBody,
}

impl KvNode {
    pub fn pack_into(&self, buf: &mut [u8; BLK]) {
        buf.fill(0);
        put_u32(buf, 0, MAGIC_HLK1);
        put_u16(buf, 4, FMT_PAGED);
        put_u16(buf, 6, if self.level == 0 { KIND_NODE_LEAF } else { KIND_NODE_INTERNAL });
        put_u64(buf, 8, self.self_lba);
        put_u16(buf, 16, self.level);
        put_u16(buf, 18, self.body.len() as u16);
        put_u16(buf, 20, self.body.size() as u16);
        let mut at = HDR;
        match &self.body {
            KvBody::Leaf(records) => {
                for (key, value) in records {
                    key.pack(&mut buf[at..]);
                    put_u16(buf, at + KEY_LEN, value.len() as u16);
                    buf[at + LEAF_REC..][..value.len()].copy_from_slice(value);
                    at += LEAF_REC + value.len();
                }
            }
            KvBody::Inner(kids) => {
                for (key, lba) in kids {
                    key.pack(&mut buf[at..]);
                    put_u64(buf, at + KEY_LEN, *lba);
                    at += INNER_REC;
                }
            }
        }
        seal_crc(buf);
    }

    /// Разобрать узел: форма, самоссылка, порядок ключей и то, что все они —
    /// из промежутка `span`, который отвёл узлу родитель. Пустым бывает
    /// только корень.
    pub fn parse(buf: &[u8; BLK], at_lba: u64, span: &Span, vol_blocks: u64) -> HlfsResult<KvNode> {
        let bad = |what: &str| HlfsError::Corrupt(alloc::format!("HLK1 @{at_lba}: {what}"));
        if get_u32(buf, 0) != MAGIC_HLK1 || get_u16(buf, 4) != FMT_PAGED {
            return Err(bad("bad magic"));
        }
        if !check_crc(buf) {
            return Err(bad("CRC"));
        }
        if get_u64(buf, 8) != at_lba {
            return Err(bad("another node's block"));
        }
        let (level, count, used) = (get_u16(buf, 16), usize::from(get_u16(buf, 18)), usize::from(get_u16(buf, 20)));
        let kind = if level == 0 { KIND_NODE_LEAF } else { KIND_NODE_INTERNAL };
        if get_u16(buf, 6) != kind || level > KV_LEVEL_MAX || used > KV_ROOM {
            return Err(bad("shape"));
        }
        check_zero(&buf[22..HDR], "HLK1 rsv")?;
        check_zero(&buf[HDR + used..BLK - 4], "HLK1 tail")?;
        let mut rest = &buf[HDR..HDR + used];
        let mut take = |n: usize| {
            let (head, tail) = rest.split_at_checked(n).ok_or_else(|| bad("a record cut short"))?;
            rest = tail;
            Ok::<_, HlfsError>(head)
        };
        let mut last: Option<Key> = None;
        let mut in_order = |key: Key| {
            let fits = span.holds(key) && last.is_none_or(|last| last < key);
            last = Some(key);
            if fits { Ok(key) } else { Err(bad("key out of order")) }
        };
        let body = if level == 0 {
            let mut records = Vec::with_capacity(count);
            for _ in 0..count {
                let head = take(LEAF_REC)?;
                let len = usize::from(get_u16(head, KEY_LEN));
                if len > KV_VALUE_MAX {
                    return Err(bad("value too long"));
                }
                records.push((in_order(Key::parse(head))?, take(len)?.to_vec()));
            }
            KvBody::Leaf(records)
        } else {
            let mut kids = Vec::with_capacity(count);
            for _ in 0..count {
                let rec = take(INNER_REC)?;
                let lba = get_u64(rec, KEY_LEN);
                if lba == 0 || lba >= vol_blocks || lba == at_lba {
                    return Err(bad("child outside the volume"));
                }
                kids.push((in_order(Key::parse(rec))?, lba));
            }
            if kids.is_empty() {
                return Err(bad("no children"));
            }
            KvBody::Inner(kids)
        };
        if !rest.is_empty() {
            return Err(bad("more bytes than records"));
        }
        Ok(KvNode { self_lba: at_lba, level, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(level: u16) -> KvNode {
        let key = |i: u64| Key { kind: 1, a: 7, seq: i };
        let body = match level {
            0 => KvBody::Leaf((0..40).map(|i| (key(i), alloc::vec![i as u8; i as usize])).collect()),
            _ => KvBody::Inner((0..40).map(|i| (if i == 0 { Key::MIN } else { key(i) }, 100 + i)).collect()),
        };
        KvNode { self_lba: 9, level, body }
    }

    fn sealed(level: u16, change: impl FnOnce(&mut [u8; BLK])) -> [u8; BLK] {
        let mut buf = [0; BLK];
        node(level).pack_into(&mut buf);
        change(&mut buf);
        seal_crc(&mut buf);
        buf
    }

    #[test]
    fn a_node_reads_back() {
        for level in [0, 1] {
            let buf = sealed(level, |_| ());
            assert_eq!(KvNode::parse(&buf, 9, &Span::ALL, 1000).unwrap(), node(level));
        }
    }

    #[test]
    fn what_a_node_must_not_be_is_refused() {
        let refused = |level, span: Span, change: &dyn Fn(&mut [u8; BLK])| KvNode::parse(&sealed(level, change), 9, &span, 130).is_err();
        assert!(refused(1, Span::ALL, &|_| ()), "a child beyond the volume");
        let low = Span { low: Key { kind: 1, a: 7, seq: 1 }, high: None };
        assert!(refused(0, low, &|_| ()), "a key before the node");
        assert!(refused(0, Span { high: Some(Key { kind: 1, a: 7, seq: 39 }), ..Span::ALL }, &|_| ()), "a key after it");
        assert!(refused(0, Span::ALL, &|b| b[8] = 10), "another block");
        assert!(refused(0, Span::ALL, &|b| b[18] = 39), "fewer records than bytes");
        assert!(refused(0, Span::ALL, &|b| b[18] = 41), "more records than bytes");
        assert!(refused(0, Span::ALL, &|b| b[25] = 1), "a reserved byte");
        assert!(refused(0, Span::ALL, &|b| b[BLK - 5] = 1), "a byte after the records");
        assert!(refused(0, Span::ALL, &|b| b[6] = 2), "a leaf that says it is not one");
        assert!(refused(0, Span::ALL, &|b| b.copy_within(HDR + LEAF_REC..HDR + LEAF_REC + 17, HDR)), "the same key twice");
        assert!(!refused(0, Span::ALL, &|_| ()));
    }

    #[test]
    fn keys_follow_each_other() {
        let key = |kind, a, seq| Key { kind, a, seq };
        assert_eq!(key(1, 2, 3).next(), Some(key(1, 2, 4)));
        assert_eq!(key(1, 2, u64::MAX).next(), Some(key(1, 3, 0)));
        assert_eq!(key(1, u64::MAX, u64::MAX).next(), Some(key(2, 0, 0)));
        assert_eq!(key(255, u64::MAX, u64::MAX).next(), None);
        assert!(key(1, 256, 0) > key(1, 1, 9), "by value, not by bytes");
    }
}
