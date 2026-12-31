//! Дерево истории: B+tree «ключ → значение», одно на том (§4.6, 0.6).
//!
//! Корень живёт в одном и том же блоке: переполненный отдаёт содержимое
//! потомкам, а единственный потомок поднимается в него. Адрес корня — в
//! голове корневого каталога, и правка дерева её не трогает: операция,
//! которая держит копию этой головы, не вернёт на место прежний адрес.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::kv::{leaf_size, Key, KvBody, KvNode, Span, KV_LEVEL_MAX, KV_VALUE_MAX};
use crate::volume::{HeadRef, Volume};
use alloc::boxed::Box;
use alloc::vec::Vec;

impl<D: BlockDevice> Volume<D> {
    /// Блок корня; 0 — истории на томе ещё не было.
    pub(crate) fn kv_root(&mut self) -> HlfsResult<u64> {
        let oe = self.entry_of(OID_ROOT)?;
        match &*self.load_head(&oe)? {
            HeadRef::Full(h) => Ok(h.vlog_root),
            HeadRef::Mini(_) => Ok(0),
        }
    }

    /// Завести дерево: дальше `kv_put` не отказывает из-за него. Том
    /// становится непонятным прежнему коду, поэтому признак — раньше правок.
    pub(crate) fn kv_create(&mut self) -> HlfsResult<()> {
        if self.kv_root()? != 0 {
            return Ok(());
        }
        if self.grouped {
            return Err(HlfsError::Inval("история включается не в группе".into()));
        }
        self.writable()?;
        self.declare(INCOMPAT_HISTORY)?;
        self.mutate(|v| {
            let mut head = v.head_for_write(OID_ROOT)?;
            head.vlog_root = v.take_run(head.self_lba, 1)?;
            v.kv_write(head.vlog_root, 0, KvBody::Leaf(Vec::new()));
            v.put_head(&mut head)
        })
    }

    pub(crate) fn kv_get(&mut self, key: Key) -> HlfsResult<Option<Vec<u8>>> {
        Ok(self.kv_range(key, key.next(), 1)?.pop().map(|(_, value)| value))
    }

    /// Записи с ключами от `from` до `to` (`None` — до конца), первые `most`.
    pub(crate) fn kv_range(&mut self, from: Key, to: Option<Key>, most: usize) -> HlfsResult<Vec<(Key, Vec<u8>)>> {
        let mut out = Vec::new();
        let root = self.kv_root()?;
        if root != 0 {
            self.kv_collect(root, None, Span::ALL, &Span { low: from, high: to }, most, &mut out)?;
        }
        Ok(out)
    }

    fn kv_collect(&mut self, lba: u64, level: Option<u16>, span: Span, want: &Span, most: usize, out: &mut Vec<(Key, Vec<u8>)>) -> HlfsResult<()> {
        let node = self.kv_node(lba, level, &span)?;
        match node.body {
            KvBody::Leaf(records) => {
                let room = most - out.len();
                out.extend(records.into_iter().filter(|(key, _)| want.holds(*key)).take(room));
            }
            KvBody::Inner(kids) => {
                for (kid, span) in under(&kids, span) {
                    if want.high.is_some_and(|high| span.low >= high) || out.len() == most {
                        break;
                    }
                    if span.high.is_none_or(|high| high > want.low) {
                        self.kv_collect(kid, Some(node.level - 1), span, want, most, out)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Записать значение; возвращает прежнее.
    pub(crate) fn kv_put(&mut self, key: Key, value: &[u8]) -> HlfsResult<Option<Vec<u8>>> {
        if value.len() > KV_VALUE_MAX {
            return Err(HlfsError::Inval("запись истории слишком длинна".into()));
        }
        self.kv_edit(key, Some(value))
    }

    /// Убрать запись; возвращает её значение.
    pub(crate) fn kv_remove(&mut self, key: Key) -> HlfsResult<Option<Vec<u8>>> {
        self.kv_edit(key, None)
    }

    fn kv_edit(&mut self, key: Key, value: Option<&[u8]>) -> HlfsResult<Option<Vec<u8>>> {
        let root = self.kv_root()?;
        if root == 0 {
            return match value {
                Some(_) => Err(HlfsError::Inval("истории на томе нет".into())),
                None => Ok(None),
            };
        }
        let mut node = self.kv_node(root, None, &Span::ALL)?;
        let old = self.kv_change(&mut node, Span::ALL, key, value)?;
        if value.is_none() && old.is_none() {
            return Ok(None);
        }
        if node.body.size() > self.kv_room {
            // Корень остаётся на месте: содержимое — потомкам.
            if node.level == KV_LEVEL_MAX {
                return Err(HlfsError::Inval("дерево истории слишком высоко".into()));
            }
            let at = self.take_run(root, 1)?;
            let kids = self.kv_split(at, node.level, Key::MIN, node.body, key)?;
            node = KvNode { self_lba: root, level: node.level + 1, body: KvBody::Inner(kids) };
        }
        while let KvBody::Inner(kids) = &node.body {
            let &[(_, only)] = &kids[..] else { break };
            let kid = self.kv_node(only, Some(node.level - 1), &Span::ALL)?;
            self.drop_run(only, 1);
            node = KvNode { self_lba: root, ..kid };
        }
        self.kv_write(root, node.level, node.body);
        Ok(old)
    }

    /// Правка в поддереве узла `node`; сам он ещё не записан и может быть
    /// переполнен.
    fn kv_change(&mut self, node: &mut KvNode, span: Span, key: Key, value: Option<&[u8]>) -> HlfsResult<Option<Vec<u8>>> {
        let kids = match &mut node.body {
            KvBody::Leaf(records) => {
                let new = value.map(|value| (key, value.to_vec()));
                return Ok(match (records.binary_search_by_key(&key, |r| r.0), new) {
                    (Ok(at), Some(new)) => Some(core::mem::replace(&mut records[at], new).1),
                    (Ok(at), None) => Some(records.remove(at).1),
                    (Err(at), Some(new)) => {
                        records.insert(at, new);
                        None
                    }
                    (Err(_), None) => None,
                });
            }
            KvBody::Inner(kids) => kids,
        };
        let level = node.level - 1;
        let at = kids.partition_point(|kid| kid.0 <= key).max(1) - 1;
        let (lba, inside) = under(kids, span).nth(at).expect("потомок этого ключа");
        let mut kid = self.kv_node(lba, Some(level), &inside)?;
        let old = self.kv_change(&mut kid, inside, key, value)?;
        if value.is_none() && old.is_none() {
            return Ok(None);
        }
        // Мало осталось — вместе с соседом, если тому не станет тесно.
        if value.is_none() && kid.body.size() < self.kv_room / 4 {
            for left in [Some(at), at.checked_sub(1)].into_iter().flatten().filter(|left| left + 1 < kids.len()) {
                let other = if left == at { at + 1 } else { left };
                let (lba, inside) = under(kids, span).nth(other).expect("сосед");
                let near = self.kv_node(lba, Some(level), &inside)?;
                if near.body.size() + kid.body.size() > self.kv_room / 4 * 3 {
                    continue;
                }
                let (into, from) = if left == at { (kid.body, near.body) } else { (near.body, kid.body) };
                let body = match (into, from) {
                    (KvBody::Leaf(mut a), KvBody::Leaf(b)) => {
                        a.extend(b);
                        KvBody::Leaf(a)
                    }
                    (KvBody::Inner(mut a), KvBody::Inner(mut b)) => {
                        // Первый потомок отвечал за всё от начала узла.
                        if let Some(first) = b.first_mut() {
                            first.0 = kids[left + 1].0;
                        }
                        a.extend(b);
                        KvBody::Inner(a)
                    }
                    _ => unreachable!("узлы одного уровня"),
                };
                self.drop_run(kids[left + 1].1, 1);
                self.kv_write(kids[left].1, level, body);
                kids.remove(left + 1);
                return Ok(old);
            }
        }
        if kid.body.is_empty() {
            // Сосед полон: ключи пустого узла теперь его.
            self.drop_run(lba, 1);
            kids.remove(at);
        } else {
            let parts = self.kv_split(lba, level, inside.low, kid.body, key)?;
            kids.splice(at..=at, parts);
        }
        Ok(old)
    }

    /// Записать узел в блок `lba`; переполненный — двумя. `key` — что в нём
    /// правили: записи, которые идут подряд, заполняют узлы доверху.
    fn kv_split(&mut self, lba: u64, level: u16, low: Key, body: KvBody, key: Key) -> HlfsResult<Vec<(Key, u64)>> {
        if body.size() <= self.kv_room {
            self.kv_write(lba, level, body);
            return Ok(alloc::vec![(low, lba)]);
        }
        let more = self.take_run(lba, 1)?;
        let (left, right, middle) = match body {
            KvBody::Leaf(mut records) => {
                let total: usize = records.iter().map(leaf_size).sum();
                let mut sum = 0;
                let half = records.iter().position(|r| {
                    sum += leaf_size(r);
                    sum * 2 >= total
                });
                let grows = records.last().is_some_and(|r| r.0 == key);
                let right = records.split_off(if grows { records.len() - 1 } else { half.map_or(1, |at| at + 1) });
                let middle = right[0].0;
                (KvBody::Leaf(records), KvBody::Leaf(right), middle)
            }
            KvBody::Inner(mut kids) => {
                let right = kids.split_off(kids.len() / 2);
                let middle = right[0].0;
                (KvBody::Inner(kids), KvBody::Inner(right), middle)
            }
        };
        self.kv_write(lba, level, left);
        self.kv_write(more, level, right);
        Ok(alloc::vec![(low, lba), (middle, more)])
    }

    fn kv_write(&mut self, lba: u64, level: u16, body: KvBody) {
        let mut buf = Box::new([0u8; BLK]);
        KvNode { self_lba: lba, level, body }.pack_into(&mut buf);
        self.put_block(lba, buf);
    }

    fn kv_node(&mut self, lba: u64, level: Option<u16>, span: &Span) -> HlfsResult<KvNode> {
        let mut buf = [0u8; BLK];
        self.read_meta(lba, &mut buf)?;
        let node = KvNode::parse(&buf, lba, span, self.sb.vol_blocks)?;
        if level.is_some_and(|level| level != node.level || node.body.is_empty()) {
            return Err(HlfsError::Corrupt(alloc::format!("HLK1 @{lba}: не тот узел, что у родителя")));
        }
        Ok(node)
    }

    /// Блоки дерева; каждая запись — в `visit` (fsck).
    pub(crate) fn kv_walk(&mut self, mut visit: impl FnMut(Key, Vec<u8>)) -> HlfsResult<Vec<u64>> {
        let mut blocks = Vec::new();
        let mut left = alloc::vec![(self.kv_root()?, None, Span::ALL)];
        while let Some((lba, level, span)) = left.pop().filter(|next| next.0 != 0) {
            let node = self.kv_node(lba, level, &span)?;
            blocks.push(lba);
            match node.body {
                KvBody::Leaf(records) => records.into_iter().for_each(|(key, value)| visit(key, value)),
                KvBody::Inner(kids) => left.extend(under(&kids, span).rev().map(|(lba, span)| (lba, Some(node.level - 1), span))),
            }
        }
        Ok(blocks)
    }
}

/// Потомки с промежутками их ключей.
fn under(kids: &[(Key, u64)], span: Span) -> impl DoubleEndedIterator<Item = (u64, Span)> + '_ {
    kids.iter().enumerate().map(move |(i, &(low, lba))| {
        let low = if i == 0 { span.low } else { low };
        let high = kids.get(i + 1).map_or(span.high, |next| Some(next.0));
        (lba, Span { low, high })
    })
}
