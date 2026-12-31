//! Резерв адресов без памяти (`MEM_RESERVE`, PLAN 5.4, 2026-12-12).
//!
//! # Зачем
//!
//! Куча Go/JVM (`MAP_NORESERVE`), главный стек с ростом вниз, стеки
//! потоков: программа берёт большой интервал адресов, а трогает малую
//! часть. Резерв записывает интервал, пул (кому платить) и права; кадр
//! появляется при первом касании — #PF без страницы внутри резерва
//! коммитит страницу из пула с зарядом квоты группы, и инструкция
//! повторяется.
//!
//! # Почему в ядре
//!
//! Коммит в обработчике upcall (5.3) был бы неверным, а не только
//! медленным: поток уже в обработчике (upcall закрыт), поток без upcall
//! (серверы), кадр upcall, который сам ложится на некоммиченную
//! страницу стека, — все три уходят в kill. Ядро же видит фолт всегда.
//! Guard-страницы и `PAGE_GUARD` Win32 сюда НЕ входят: это просто
//! адреса вне резерва, фолт по ним — upcall и политика библиотеки.
//!
//! # Инварианты
//!
//! * Резервы не пересекаются друг с другом.
//! * Внутри резерва присутствующая страница — всегда закоммиченная
//!   анонимная (отображения капов и `MEM_ANON` в резерв не пускаются).
//!   Поэтому снятие резерва снимает ровно анонимные куски внутри него.
//! * Резерв ничего не стоит: заряд пула и группы — при коммите, возврат
//!   — при снятии страницы (`MEM_UNMAP`, `MEM_UNRESERVE`, разбор AS).

use alloc::vec::Vec;

use crate::anon::AnonOwner;
use crate::capability::Rights;
use crate::traits::vm::MapError;
use crate::fallible::reserve as grow;

/// Один резерв: кому платить за коммит и с какими правами отображать.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reserve {
    pub owner: AnonOwner,
    /// Серийный номер пула `owner.pool` на момент резерва: коммит
    /// платит только тому же пулу (ячейки пулов переиспользуются).
    pub pool_serial: u64,
    pub rights: Rights,
}

/// Потолок резервов процесса: запись ничего не стоит, так что без него
/// процесс раздувал бы кучу ядра (тысячи несмежных однострочных
/// резервов, «дырявление» одного большого). Смежные резервы одного
/// пула и прав сливаются — потолка хватает с запасом.
pub const MAX_RESERVES: usize = 4096;

/// Кусок резерва: `[va, va + len)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservePiece {
    pub va: usize,
    pub len: usize,
    pub reserve: Reserve,
}

/// Sorted, disjoint intervals. The bounded directory uses fallible growth;
/// each retiring piece also has capacity reserved for its rollback in spans.
#[derive(Default, Debug)]
pub struct ReserveMap {
    spans: Vec<ReservePiece>,
    retiring: Vec<(usize, usize)>,
}

impl ReserveMap {
    pub const fn new() -> Self {
        Self { spans: Vec::new(), retiring: Vec::new() }
    }

    pub fn pieces_iter(&self, va: usize, len: usize) -> impl Iterator<Item = ReservePiece> + '_ {
        let hi = va.checked_add(len).unwrap_or(va);
        let first = self.spans.partition_point(|p| p.va + p.len <= va);
        self.spans[first..].iter().take_while(move |p| p.va < hi).filter_map(move |p| {
            let lo = p.va.max(va);
            let top = (p.va + p.len).min(hi);
            (lo < top).then_some(ReservePiece { va: lo, len: top.saturating_sub(lo), reserve: p.reserve })
        })
    }

    fn try_pieces(&self, va: usize, len: usize) -> Result<Vec<ReservePiece>, MapError> {
        let mut out = Vec::new();
        for piece in self.pieces_iter(va, len) {
            grow(&mut out, 1)?;
            out.push(piece);
        }
        Ok(out)
    }

    pub fn overlaps(&self, va: usize, len: usize) -> bool {
        self.retiring_overlaps(va, len) || self.pieces_iter(va, len).next().is_some()
    }

    fn retiring_overlaps(&self, va: usize, len: usize) -> bool {
        let Some(end) = va.checked_add(len) else { return false };
        let i = self.retiring.partition_point(|&(start, _)| start < end);
        len != 0 && i > 0 && self.retiring[i - 1].0 + self.retiring[i - 1].1 > va
    }

    /// Reserve capacity for interval tails and for restoring every
    /// outstanding retired interval, even after other syscalls run.
    fn reserve_tails(&mut self, tails: usize) -> Result<(), MapError> {
        grow(&mut self.spans, self.retiring.len() + tails)
    }

    fn tails(&self, pieces: &[ReservePiece]) -> usize {
        let left = pieces.first().is_some_and(|p| self.at(p.va).unwrap().va < p.va);
        let right = pieces.last().is_some_and(|p| {
            let old = self.at(p.va).unwrap();
            old.va + old.len > p.va + p.len
        });
        usize::from(left) + usize::from(right)
    }

    pub fn begin_remove(
        &mut self, va: usize, len: usize,
    ) -> Result<Option<Vec<ReservePiece>>, MapError> {
        if self.retiring_overlaps(va, len) {
            return Ok(None);
        }
        let hit = self.try_pieces(va, len)?;
        if self.len() + self.remove_growth(va, len) > MAX_RESERVES
            || self.retiring.len() + hit.len() > MAX_RESERVES
        {
            return Err(MapError::OutOfMemory);
        }
        // All allocations precede the first mutation. A cut may require
        // one or two surviving tails plus a reserved slot for restoration.
        self.reserve_tails(self.tails(&hit))?;
        grow(&mut self.retiring, hit.len())?;
        self.remove_pieces(&hit);
        for p in &hit {
            let pos = self.retiring.partition_point(|&(start, _)| start < p.va);
            self.retiring.insert(pos, (p.va, p.len));
        }
        debug_assert!(self.spans.capacity() >= self.occupied_count());
        Ok(Some(hit))
    }

    pub fn finish_remove(&mut self, pieces: &[ReservePiece], restore: bool) {
        for piece in pieces {
            let pos = self.retiring.binary_search_by_key(&piece.va, |p| p.0)
                .expect("retiring interval");
            self.retiring.remove(pos);
            if restore {
                self.insert_prepared(*piece);
            }
        }
    }

    pub fn at(&self, addr: usize) -> Option<ReservePiece> {
        let i = self.spans.partition_point(|p| p.va <= addr);
        let p = *self.spans.get(i.checked_sub(1)?)?;
        (addr < p.va + p.len).then_some(p)
    }

    /// Insert an interval only after storage has been secured. Merging
    /// neighbouring intervals does not need growth.
    pub fn insert(&mut self, va: usize, len: usize, reserve: Reserve) -> Result<bool, MapError> {
        let Some(end) = va.checked_add(len) else { return Ok(false) };
        if len == 0 || self.overlaps(va, len) {
            return Ok(false);
        }
        let pos = self.spans.partition_point(|p| p.va < va);
        let left = pos > 0 && self.spans[pos - 1].va + self.spans[pos - 1].len == va
            && self.spans[pos - 1].reserve == reserve;
        let right = self.spans.get(pos).is_some_and(|p| p.va == end && p.reserve == reserve);
        if !left && !right {
            self.reserve_tails(1)?;
        }
        self.insert_prepared(ReservePiece { va, len, reserve });
        Ok(true)
    }

    /// Caller reserved capacity or the operation merges old intervals.
    fn insert_prepared(&mut self, mut p: ReservePiece) {
        let mut pos = self.spans.partition_point(|old| old.va < p.va);
        if pos > 0 && self.spans[pos - 1].va + self.spans[pos - 1].len == p.va
            && self.spans[pos - 1].reserve == p.reserve
        {
            pos -= 1;
            let left = self.spans.remove(pos);
            p.va = left.va;
            p.len += left.len;
        }
        if self.spans.get(pos).is_some_and(|old| old.va == p.va + p.len && old.reserve == p.reserve) {
            p.len += self.spans.remove(pos).len;
        }
        debug_assert!(self.spans.capacity() > self.spans.len());
        self.spans.insert(pos, p);
    }

    /// Plan the metadata change and reserve capacity before touching PTEs.
    pub fn plan_protect(
        &mut self, va: usize, len: usize, rights: Rights,
    ) -> Result<Vec<ReservePiece>, MapError> {
        va.checked_add(len).ok_or(MapError::OutOfRegion)?;
        if self.retiring_overlaps(va, len) {
            return Err(MapError::NotMapped);
        }
        let mut pieces = self.try_pieces(va, len)?;
        pieces.retain(|p| p.reserve.rights != rights);
        let tails = self.tails(&pieces);
        if self.occupied_count() + tails > MAX_RESERVES {
            return Err(MapError::OutOfMemory);
        }
        self.reserve_tails(tails)?;
        Ok(pieces)
    }

    pub fn apply_protect(&mut self, pieces: &[ReservePiece], rights: Rights) {
        self.remove_pieces(pieces);
        for piece in pieces {
            self.insert_prepared(ReservePiece {
                reserve: Reserve { rights, ..piece.reserve },
                ..*piece
            });
        }
    }

    pub fn remove_growth(&self, va: usize, len: usize) -> usize {
        let Some(hi) = va.checked_add(len) else { return 0 };
        match self.at(va) {
            Some(p) if p.va < va && p.va + p.len > hi => 1,
            _ => 0,
        }
    }

    fn remove_pieces(&mut self, pieces: &[ReservePiece]) {
        for cut in pieces {
            let pos = self.spans.partition_point(|p| p.va <= cut.va) - 1;
            let old = self.spans.remove(pos);
            let mut next = pos;
            if old.va < cut.va {
                self.spans.insert(next, ReservePiece { len: cut.va - old.va, ..old });
                next += 1;
            }
            let end = cut.va + cut.len;
            if old.va + old.len > end {
                self.spans.insert(next, ReservePiece { va: end, len: old.va + old.len - end, ..old });
            }
        }
    }

    pub fn len(&self) -> usize { self.spans.len() }
    pub fn is_empty(&self) -> bool { self.spans.is_empty() && self.retiring.is_empty() }
    pub fn occupied_count(&self) -> usize { self.len() + self.retiring.len() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: usize = 0x1000;
    const A: Reserve = Reserve { owner: AnonOwner { pool: 1, group: Some(7) }, pool_serial: 1, rights: Rights::READ };
    const B: Reserve = Reserve { owner: AnonOwner { pool: 2, group: None }, pool_serial: 2, rights: Rights::READ };

    #[test]
    fn failing_each_remove_allocation_preserves_intervals() {
        for n in 0..3 {
            let mut m = ReserveMap::new();
            m.spans = alloc::vec![ReservePiece { va: 10 * P, len: 3 * P, reserve: A }];
            let original = m.spans.clone();
            crate::fallible::fail_growth_after(n);
            assert_eq!(m.begin_remove(11 * P, P), Err(MapError::OutOfMemory));
            assert_eq!(m.spans, original);
            assert!(m.retiring.is_empty());
            let taken = m.begin_remove(11 * P, P).unwrap().unwrap();
            m.finish_remove(&taken, true);
            assert_eq!(m.spans, original);
        }
    }

    #[test]
    fn failed_insert_and_protect_leave_metadata_unchanged() {
        let mut m = ReserveMap::new();
        crate::fallible::fail_next_growth();
        assert_eq!(m.insert(10 * P, 3 * P, A), Err(MapError::OutOfMemory));
        assert!(m.is_empty());
        m.spans = alloc::vec![ReservePiece { va: 10 * P, len: 3 * P, reserve: A }];
        let original = m.spans.clone();
        crate::fallible::fail_growth_after(1);
        assert_eq!(m.plan_protect(11 * P, P, Rights::WRITE), Err(MapError::OutOfMemory));
        assert_eq!(m.spans, original);
        assert!(m.retiring.is_empty());
    }

    #[test]
    fn restoring_reserve_after_other_insert_never_grows() {
        let mut m = ReserveMap::new();
        m.insert(10 * P, 3 * P, A).unwrap();
        let taken = m.begin_remove(11 * P, P).unwrap().unwrap();
        for i in 0..8 {
            m.insert((20 + 2 * i) * P, P, B).unwrap();
        }
        let capacity = m.spans.capacity();
        m.finish_remove(&taken, true);
        assert_eq!(m.spans.capacity(), capacity);
        assert_eq!(m.at(11 * P), Some(ReservePiece { va: 10 * P, len: 3 * P, reserve: A }));
        assert_eq!(m.len(), 9);
        assert!(m.retiring.is_empty());
    }

    #[test]
    fn reserves_never_overlap_and_neighbours_merge() {
        let mut m = ReserveMap::new();
        assert!(m.insert(0x10 * P, 4 * P, A).unwrap());
        assert!(!m.insert(0x13 * P, 2 * P, A).unwrap(), "пересечение — отказ");
        assert!(!m.insert(0x0f * P, 2 * P, B).unwrap(), "пересечение слева — отказ");
        assert!(m.insert(0x14 * P, 2 * P, A).unwrap());
        assert!(m.insert(0x0e * P, 2 * P, A).unwrap());
        assert_eq!(m.len(), 1, "смежные одного владельца — один резерв");
        assert!(m.insert(0x16 * P, P, B).unwrap());
        assert_eq!(m.len(), 2, "чужой владелец не сливается");
        assert!(!m.insert(0x20 * P, 0, A).unwrap(), "пустой — отказ");
    }

    #[test]
    fn at_finds_the_owner_of_an_address() {
        let mut m = ReserveMap::new();
        m.insert(0x10 * P, 4 * P, A).unwrap();
        assert_eq!(m.at(0x10 * P).map(|p| p.va), Some(0x10 * P));
        assert_eq!(m.at(0x13 * P + 0xfff).map(|p| p.len), Some(4 * P));
        assert!(m.at(0x14 * P).is_none(), "конец — не внутри");
        assert!(m.at(0x0f * P).is_none());
    }

    #[test]
    fn remove_splits_and_reports_what_it_took() {
        let mut m = ReserveMap::new();
        m.insert(0x10 * P, 8 * P, A).unwrap();
        let took = m.begin_remove(0x12 * P, 2 * P).unwrap().unwrap();
        assert_eq!(took, alloc::vec![ReservePiece { va: 0x12 * P, len: 2 * P, reserve: A }]);
        assert_eq!(m.len(), 2);
        assert!(m.at(0x12 * P).is_none());
        assert!(m.at(0x11 * P).is_some() && m.at(0x14 * P).is_some());
        assert!(m.overlaps(0x12 * P, 2 * P));
        assert!(m.begin_remove(0x12 * P, P).unwrap().is_none());
        m.finish_remove(&took, false);
        assert!(!m.overlaps(0x12 * P, 2 * P));
        assert_eq!(m.remove_growth(0x11 * P, P), 0, "край — без роста");
        assert_eq!(m.remove_growth(0x15 * P, P), 1, "середина — +1");
        let took = m.begin_remove(0, 0x100 * P).unwrap().unwrap();
        assert_eq!(took.iter().map(|p| p.len).sum::<usize>(), 6 * P);
        m.finish_remove(&took, false);
        assert!(m.is_empty());
    }

    #[test]
    fn protect_plan_respects_limit_and_preserves_owner() {
        let mut m = ReserveMap::new();
        assert!(m.insert(10 * P, 3 * P, A).unwrap());
        for i in 1..MAX_RESERVES {
            assert!(m.insert((20 + i * 2) * P, P, B).unwrap());
        }
        let rw = Rights::READ | Rights::WRITE;
        assert_eq!(m.plan_protect(11 * P, P, rw), Err(crate::traits::vm::MapError::OutOfMemory));
        assert_eq!(m.at(11 * P).unwrap().reserve, A);
        let plan = m.plan_protect(10 * P, 3 * P, rw).unwrap();
        m.apply_protect(&plan, rw);
        assert_eq!(m.at(11 * P).unwrap().reserve, Reserve { rights: rw, ..A });
        assert_eq!(m.occupied_count(), MAX_RESERVES);
    }
}
