//! Анонимная память адресного пространства (`MEM_ANON`, `MEM_MOVE`;
//! правка 2026-12-08).
//!
//! # Зачем
//!
//! До этой правки единственный путь получить память был `MEM_ALLOC`:
//! один кап на диапазон `2^order` физически смежных кадров (не больше
//! 4 МиБ). Кучи и загрузчики брали по капу на страницу или на кусок —
//! кап-таблица процесса (256) кончалась раньше пула, а каждый диапазон
//! занимал слот `FrameTable`. Анонимная память не имеет капа вовсе:
//! страницы принадлежат адресному пространству, в которое они
//! отображены, и возвращаются пулу, когда их отображение снимают
//! (`MEM_UNMAP`) или когда AS разбирается kill-путём.
//!
//! # Почему учёт живёт в процессе, а не в реестре AS
//!
//! Запись `AddressSpaceTable` снимается, когда умирает держатель капа
//! AS (загрузчик), а сам процесс и его таблицы страниц живут дальше.
//! Учёт, привязанный к object id AS, потерял бы страницы живого
//! процесса. Карта лежит в [`crate::task::Process`] рядом с его VM:
//! кто владеет таблицами, тот владеет и анонимными страницами в них.
//!
//! # Инварианты
//!
//! * Экстенты не пересекаются (VM не даёт двум отображениям лечь на
//!   один адрес — `AlreadyMapped`).
//! * Каждая страница экстента отображена ровно одним 4К-листом; её
//!   физадрес — в PTE (отдельный список кадров не нужен).
//! * Права меняются только `MEM_PROTECT`, физадрес — никогда: учёт и
//!   PTE не расходятся.

use alloc::vec::Vec;
use crate::traits::vm::MapError;
use crate::fallible::reserve as grow;

/// Кому вернуть страницу: пул (бюджет кадров) и группа задач, которой
/// страница заряжена (`TG_QUOTA_MEM`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnonOwner {
    /// Object id пула, из которого списан бюджет.
    pub pool: usize,
    /// Object id группы, которой заряжены страницы (`None` — процесс
    /// вне группового учёта).
    pub group: Option<usize>,
}

/// Кусок анонимного экстента: `[va, va + len)` и его владелец.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnonPiece {
    pub va: usize,
    pub len: usize,
    pub owner: AnonOwner,
}

/// Sorted, disjoint extents. Growth is prepared before changing PTEs.
#[derive(Default)]
pub struct AnonMap {
    extents: Vec<AnonPiece>,
}

impl AnonMap {
    pub const fn new() -> Self {
        Self { extents: Vec::new() }
    }

    /// VM mapping and metadata insertion run under the same process lock.
    pub(crate) fn prepare_insert(&mut self, va: usize, len: usize, owner: AnonOwner) -> Result<(), MapError> {
        let end = va.checked_add(len).ok_or(MapError::OutOfRegion)?;
        let pos = self.extents.partition_point(|p| p.va < va);
        let left = pos > 0 && self.extents[pos - 1].va + self.extents[pos - 1].len == va
            && self.extents[pos - 1].owner == owner;
        let right = self.extents.get(pos).is_some_and(|p| p.va == end && p.owner == owner);
        if len != 0 && !left && !right {
            grow(&mut self.extents, 1)?;
        }
        Ok(())
    }

    /// Reserve worst-case growth for a multi-extent transfer before
    /// the VM commits it. Each inserted extent grows the array by at
    /// most one; a source cut in the same map can add one more.
    pub(crate) fn prepare_move_growth(&mut self, extents: usize) -> Result<(), MapError> {
        grow(&mut self.extents, extents)
    }

    /// Adjacent extents with the same owner merge, without allocating.
    pub(crate) fn insert_prepared(&mut self, va: usize, len: usize, owner: AnonOwner) {
        if len == 0 {
            return;
        }
        let mut p = AnonPiece { va, len, owner };
        let mut pos = self.extents.partition_point(|old| old.va < p.va);
        if pos > 0 && self.extents[pos - 1].va + self.extents[pos - 1].len == p.va
            && self.extents[pos - 1].owner == p.owner
        {
            pos -= 1;
            let left = self.extents.remove(pos);
            p.va = left.va;
            p.len += left.len;
        }
        if self.extents.get(pos).is_some_and(|old| old.va == p.va + p.len && old.owner == p.owner) {
            p.len += self.extents.remove(pos).len;
        }
        debug_assert!(self.extents.capacity() > self.extents.len());
        self.extents.insert(pos, p);
    }

    #[cfg(test)]
    fn insert(&mut self, va: usize, len: usize, owner: AnonOwner) {
        self.prepare_insert(va, len, owner).unwrap();
        self.insert_prepared(va, len, owner);
    }

    pub fn first_piece(&self, va: usize, len: usize) -> Option<AnonPiece> {
        self.pieces_iter(va, len).next()
    }

    pub fn pieces_iter(&self, va: usize, len: usize) -> impl Iterator<Item = AnonPiece> + '_ {
        let hi = va.checked_add(len).unwrap_or(va);
        let first = self.extents.partition_point(|p| p.va + p.len <= va);
        self.extents[first..].iter().take_while(move |p| p.va < hi).filter_map(move |p| {
            let (lo, top) = (p.va.max(va), (p.va + p.len).min(hi));
            (lo < top).then_some(AnonPiece { va: lo, len: top.saturating_sub(lo), owner: p.owner })
        })
    }

    pub fn covers(&self, va: usize, len: usize) -> bool {
        let Some(hi) = va.checked_add(len) else { return false };
        let mut cursor = va;
        for piece in self.pieces_iter(va, len) {
            if piece.va != cursor {
                return false;
            }
            cursor = piece.va + piece.len;
        }
        cursor >= hi && len != 0
    }

    /// Only a cut strictly inside one extent can increase the count.
    pub(crate) fn prepare_remove(&mut self, va: usize, len: usize) -> Result<(), MapError> {
        let hi = va.checked_add(len).ok_or(MapError::OutOfRegion)?;
        let first = self.extents.partition_point(|p| p.va + p.len <= va);
        if len != 0 && self.extents.get(first).is_some_and(|p| p.va < va && p.va + p.len > hi) {
            grow(&mut self.extents, 1)?;
        }
        Ok(())
    }

    /// Remove after a successful VM unmap; capacity was prepared above.
    pub(crate) fn remove_prepared(&mut self, va: usize, len: usize) {
        let Some(hi) = va.checked_add(len) else { return };
        if len == 0 { return; }
        let first = self.extents.partition_point(|p| p.va + p.len <= va);
        let end = self.extents.partition_point(|p| p.va < hi);
        if first >= end { return; }
        let left = self.extents[first];
        let right = self.extents[end - 1];
        self.extents.drain(first..end);
        let mut pos = first;
        if left.va < va {
            self.extents.insert(pos, AnonPiece { len: va - left.va, ..left });
            pos += 1;
        }
        if right.va + right.len > hi {
            debug_assert!(self.extents.capacity() > self.extents.len());
            self.extents.insert(pos, AnonPiece { va: hi, len: right.va + right.len - hi, ..right });
        }
    }

    #[cfg(test)]
    fn remove(&mut self, va: usize, len: usize) {
        self.prepare_remove(va, len).unwrap();
        self.remove_prepared(va, len);
    }

    pub fn drain_iter(&mut self) -> impl Iterator<Item = AnonPiece> {
        core::mem::take(&mut self.extents).into_iter()
    }

    pub fn bytes(&self) -> usize {
        self.extents.iter().map(|p| p.len).sum()
    }

    pub fn extents(&self) -> usize {
        self.extents.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: AnonOwner = AnonOwner { pool: 1, group: Some(7) };
    const B: AnonOwner = AnonOwner { pool: 2, group: None };
    const P: usize = 0x1000;

    #[test]
    fn failed_growth_does_not_modify_extents() {
        let mut m = AnonMap::new();
        crate::fallible::fail_next_growth();
        assert_eq!(m.prepare_insert(10 * P, 3 * P, A), Err(MapError::OutOfMemory));
        assert_eq!(m.extents(), 0);
        m.extents = alloc::vec![AnonPiece { va: 10 * P, len: 3 * P, owner: A }];
        let original = m.extents.clone();
        crate::fallible::fail_next_growth();
        assert_eq!(m.prepare_remove(11 * P, P), Err(MapError::OutOfMemory));
        assert_eq!(m.extents, original);
        m.remove(11 * P, P);
        assert_eq!(m.extents(), 2);
    }

    #[test]
    fn adjacent_extents_of_one_owner_merge() {
        let mut m = AnonMap::new();
        m.insert(0x10 * P, 2 * P, A);
        m.insert(0x12 * P, 3 * P, A);
        m.insert(0x0e * P, 2 * P, A);
        assert_eq!(m.extents(), 1);
        assert!(m.covers(0x0e * P, 7 * P));
        m.insert(0x15 * P, P, B);
        assert_eq!(m.extents(), 2, "чужой владелец не сливается");
    }

    #[test]
    fn remove_splits_and_pieces_clip() {
        let mut m = AnonMap::new();
        m.insert(0x10 * P, 8 * P, A);
        assert_eq!(
            m.pieces_iter(0x0f * P, 3 * P).collect::<Vec<_>>(),
            alloc::vec![AnonPiece { va: 0x10 * P, len: 2 * P, owner: A }]
        );
        m.remove(0x12 * P, 2 * P);
        assert_eq!(m.extents(), 2);
        assert_eq!(m.bytes(), 6 * P);
        assert!(!m.covers(0x10 * P, 8 * P), "дыра посередине");
        assert!(m.covers(0x14 * P, 4 * P));
        m.remove(0, 0x100 * P);
        assert_eq!(m.extents(), 0);
    }

    #[test]
    fn covers_needs_every_page() {
        let mut m = AnonMap::new();
        m.insert(0x10 * P, P, A);
        m.insert(0x11 * P, P, B);
        assert!(m.covers(0x10 * P, 2 * P), "разные владельцы, но без дыр");
        assert!(!m.covers(0x10 * P, 3 * P));
        assert!(!m.covers(0x10 * P, 0));
    }

    #[test]
    fn drain_empties() {
        let mut m = AnonMap::new();
        m.insert(0x10 * P, P, A);
        m.insert(0x20 * P, P, B);
        let mut drained = m.drain_iter();
        assert_eq!(drained.next(), Some(AnonPiece { va: 0x10 * P, len: P, owner: A }));
        assert_eq!(drained.next(), Some(AnonPiece { va: 0x20 * P, len: P, owner: B }));
        assert_eq!(drained.next(), None);
        drop(drained);
        assert_eq!(m.bytes(), 0);
    }
}
