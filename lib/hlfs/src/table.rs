//! Листья таблицы объектов на носителе (§4.2). Вся таблица — в памяти
//! (`Volume::objs`, по возрастанию OID), а правка между checkpoint живёт в
//! журнале записью в два десятка байт; лист пишется на checkpoint и только
//! если изменился. OID растут и не повторяются, поэтому таблица растёт
//! с конца, а середина лишь редеет: полупустые соседи сливаются.

use crate::allocator::{Allocator, Place};
use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::objects::{Hlt1Leaf, ObjEntry};
use crate::format::superblock::Superblock;
use crate::log::Block;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;

#[derive(Debug, Clone)]
struct Leaf {
    /// Лист владеет OID от этого до начала следующего.
    first: u64,
    /// 0 — ещё не выделен.
    lba: u64,
    /// `next_lba` в последнем образе.
    next: u64,
    dirty: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Table {
    leaves: Vec<Leaf>,
}

impl Table {
    pub(crate) fn load<D: BlockDevice>(dev: &mut D, sb: &Superblock) -> HlfsResult<(Table, Vec<ObjEntry>)> {
        let mut table = Table::default();
        let mut objs: Vec<ObjEntry> = Vec::new();
        let mut buf = [0u8; BLK];
        let mut lba = sb.obj_root;
        while lba != 0 {
            if lba >= sb.vol_blocks {
                return Err(HlfsError::Corrupt(alloc::format!("object table node {lba} out of range")));
            }
            if table.leaves.len() as u64 > sb.vol_blocks {
                return Err(HlfsError::Corrupt("object table: chain loops".into()));
            }
            dev.read_block(lba, &mut buf)?;
            let node = Hlt1Leaf::parse(&buf, lba)?;
            let first = if table.leaves.is_empty() { 0 } else { node.entries.first().map_or(u64::MAX, |e| e.oid) };
            table.leaves.push(Leaf { first, lba, next: node.next_lba, dirty: false });
            lba = node.next_lba;
            objs.extend(node.entries);
        }
        if objs.len() as u64 > MAX_OBJECTS {
            return Err(HlfsError::Corrupt("object table: too many objects".into()));
        }
        if objs.windows(2).any(|w| w[0].oid >= w[1].oid) {
            return Err(HlfsError::Corrupt("object table: not sorted".into()));
        }
        Ok((table, objs))
    }

    pub(crate) fn root(&self) -> u64 {
        self.leaves.first().map_or(0, |l| l.lba)
    }

    pub(crate) fn blocks(&self) -> impl Iterator<Item = u64> + '_ {
        self.leaves.iter().map(|l| l.lba)
    }

    /// Запись объекта изменилась, появилась или исчезла.
    pub(crate) fn touch(&mut self, oid: u64) {
        let at = self.leaves.partition_point(|l| l.first <= oid).saturating_sub(1);
        if let Some(l) = self.leaves.get_mut(at) {
            l.dirty = true;
        }
    }

    /// Новых листьев на ближайшем checkpoint, если записей станет ещё на
    /// `more` больше (верхняя граница). Новые OID — всегда в конце.
    pub(crate) fn growth(&self, objs: &[ObjEntry], more: usize) -> u64 {
        let last = self.leaves.last().map_or(0, |l| l.first);
        let tail = objs.len() - objs.partition_point(|e| e.oid < last) + more;
        (tail.div_ceil(HLT1_ENTRIES) as u64).saturating_sub(1)
    }

    /// Ближайший checkpoint, если до него поправят ещё `more` записей:
    /// образов листьев и выделений с освобождениями под них (верхние
    /// границы). Меняются правленые, новые и соседи с новым `next`.
    pub(crate) fn bounds(&self, objs: &[ObjEntry], more: usize) -> (u64, u64) {
        let edited = (self.leaves.iter().filter(|l| l.dirty).count() + more) as u64;
        let (all, new) = (self.leaves.len() as u64, self.growth(objs, more));
        let merged = if all > 1 { edited.min(all) } else { 0 };
        ((2 * edited).min(all) + 2 * new, new + merged)
    }

    /// Собрать изменённые листья. Блоки — прямо из аллокатора: зовёт
    /// только checkpoint, и образы идут через кольцо.
    pub(crate) fn pack(&mut self, objs: &[ObjEntry], alloc: &mut Allocator) -> HlfsResult<Vec<(u64, Block)>> {
        let hint = self.root();
        let old = core::mem::take(&mut self.leaves);
        let mut out: Vec<(Leaf, Range<usize>)> = Vec::with_capacity(old.len());
        for (i, leaf) in old.iter().enumerate() {
            let lo = if i == 0 { 0 } else { objs.partition_point(|e| e.oid < leaf.first) };
            let hi = old.get(i + 1).map_or(objs.len(), |n| objs.partition_point(|e| e.oid < n.first));
            if !leaf.dirty {
                out.push((leaf.clone(), lo..hi));
                continue;
            }
            if let Some((prev, range)) = out.last_mut() {
                // Опустевший — тоже сюда: сосед просто не меняется.
                if hi - range.start <= HLT1_ENTRIES / 2 || lo == hi {
                    prev.dirty |= lo < hi;
                    range.end = hi;
                    alloc.free_run(leaf.lba, 1);
                    continue;
                }
            }
            let mut lba = leaf.lba;
            let mut at = lo;
            loop {
                let end = hi.min(at + HLT1_ENTRIES);
                let first = if at == lo { leaf.first } else { objs[at].oid };
                out.push((Leaf { first, lba, next: leaf.next, dirty: true }, at..end));
                (lba, at) = (0, end);
                if at >= hi {
                    break;
                }
            }
        }
        if objs.is_empty() || out.is_empty() {
            return Err(HlfsError::Corrupt("object table: empty".into()));
        }
        for (leaf, _) in out.iter_mut().filter(|(l, _)| l.lba == 0) {
            leaf.lba = alloc.alloc_meta(&Place::Head(hint))?;
        }
        let mut next = 0;
        for (leaf, _) in out.iter_mut().rev() {
            leaf.dirty |= leaf.next != next;
            leaf.next = next;
            next = leaf.lba;
        }
        let mut images = Vec::new();
        for (leaf, range) in out.iter_mut().filter(|(l, _)| l.dirty) {
            let node = Hlt1Leaf { self_lba: leaf.lba, next_lba: leaf.next, entries: objs[range.clone()].to_vec() };
            let mut buf = Box::new([0u8; BLK]);
            node.pack_into(&mut buf);
            images.push((leaf.lba, buf));
            leaf.dirty = false;
        }
        self.leaves = out.into_iter().map(|(l, _)| l).collect();
        Ok(images)
    }
}
