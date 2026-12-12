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

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::anon::AnonOwner;
use crate::capability::Rights;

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

/// Резервы адресного пространства: `va -> (len, резерв)`.
#[derive(Default, Debug)]
pub struct ReserveMap {
    spans: BTreeMap<usize, (usize, Reserve)>,
    // Retired from lookup immediately, kept occupied until their PTEs
    // have been detached and the last batch has passed its TLB barrier.
    retiring: BTreeMap<usize, usize>,
}

impl ReserveMap {
    pub const fn new() -> Self {
        Self { spans: BTreeMap::new(), retiring: BTreeMap::new() }
    }

    /// Куски, пересекающие `[va, va + len)`, обрезанные по нему.
    pub fn pieces(&self, va: usize, len: usize) -> Vec<ReservePiece> {
        let mut out = Vec::new();
        let Some(hi) = va.checked_add(len) else { return out };
        let first = self.spans.range(..=va).next_back().map_or(va, |(&s, _)| s);
        for (&s, &(l, reserve)) in self.spans.range(first..hi) {
            let (lo, top) = (s.max(va), (s + l).min(hi));
            if lo < top {
                out.push(ReservePiece { va: lo, len: top - lo, reserve });
            }
        }
        out
    }

    /// Задевает ли `[va, va + len)` хоть один резерв.
    pub fn overlaps(&self, va: usize, len: usize) -> bool {
        if self.retiring_overlaps(va, len) {
            return true;
        }
        let Some(end) = va.checked_add(len) else { return false };
        len != 0 && self.spans.range(..end).next_back().is_some_and(|(&s, &(n, _))| s + n > va)
    }

    fn retiring_overlaps(&self, va: usize, len: usize) -> bool {
        let Some(end) = va.checked_add(len) else { return false };
        len != 0 && self.retiring.range(..end).next_back().is_some_and(|(&s, &n)| s + n > va)
    }

    /// Claim the affected pieces for removal, or return `None` when an
    /// overlapping operation is still detaching its pages.
    pub fn begin_remove(
        &mut self,
        va: usize,
        len: usize,
    ) -> Result<Option<Vec<ReservePiece>>, crate::traits::vm::MapError> {
        use crate::traits::vm::MapError;

        if self.retiring_overlaps(va, len) {
            return Ok(None);
        }
        let hit = self.pieces(va, len);
        if self.len() + self.remove_growth(va, len) > MAX_RESERVES
            || self.retiring.len() + hit.len() > MAX_RESERVES
        {
            return Err(MapError::OutOfMemory);
        }
        self.remove_pieces(&hit);
        for piece in &hit {
            self.retiring.insert(piece.va, piece.len);
        }
        Ok(Some(hit))
    }

    pub fn finish_remove(&mut self, pieces: &[ReservePiece], restore: bool) {
        for piece in pieces {
            self.retiring.remove(&piece.va);
            if restore {
                let restored = self.insert(piece.va, piece.len, piece.reserve);
                debug_assert!(restored);
            }
        }
    }

    /// Резерв, которому принадлежит адрес.
    pub fn at(&self, addr: usize) -> Option<ReservePiece> {
        let (&s, &(l, reserve)) = self.spans.range(..=addr).next_back()?;
        (addr < s + l).then_some(ReservePiece { va: s, len: l, reserve })
    }

    /// Записать резерв. Пересечение с другим — отказ (`false`), карта не
    /// меняется. Смежные резервы с тем же владельцем и правами сливаются.
    pub fn insert(&mut self, va: usize, len: usize, reserve: Reserve) -> bool {
        let Some(hi) = va.checked_add(len) else { return false };
        if len == 0 || self.overlaps(va, len) {
            return false;
        }
        let (mut start, mut end) = (va, hi);
        if let Some((&lva, &(llen, l))) = self.spans.range(..va).next_back()
            && lva + llen == va
            && l == reserve
        {
            self.spans.remove(&lva);
            start = lva;
        }
        if let Some(&(rlen, r)) = self.spans.get(&hi)
            && r == reserve
        {
            self.spans.remove(&hi);
            end += rlen;
        }
        self.spans.insert(start, (end - start, reserve));
        true
    }

    /// На сколько записей вырастет карта после [`Self::remove`]: +1,
    /// когда интервал вырезается из середины одного резерва.
    pub fn remove_growth(&self, va: usize, len: usize) -> usize {
        let Some(hi) = va.checked_add(len) else { return 0 };
        match self.at(va) {
            Some(p) if p.va < va && p.va + p.len > hi => 1,
            _ => 0,
        }
    }

    fn remove_pieces(&mut self, pieces: &[ReservePiece]) {
        for cut in pieces {
            let old = self.at(cut.va).expect("piece was selected from this map");
            self.spans.remove(&old.va);
            if old.va < cut.va {
                self.spans.insert(old.va, (cut.va - old.va, old.reserve));
            }
            let end = cut.va + cut.len;
            if old.va + old.len > end {
                self.spans.insert(end, (old.va + old.len - end, old.reserve));
            }
        }
    }

    /// Число резервов (диагностика, тесты).
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty() && self.retiring.is_empty()
    }

    pub fn occupied_count(&self) -> usize {
        self.len() + self.retiring.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: usize = 0x1000;
    const A: Reserve = Reserve { owner: AnonOwner { pool: 1, group: Some(7) }, pool_serial: 1, rights: Rights::READ };
    const B: Reserve = Reserve { owner: AnonOwner { pool: 2, group: None }, pool_serial: 2, rights: Rights::READ };

    #[test]
    fn reserves_never_overlap_and_neighbours_merge() {
        let mut m = ReserveMap::new();
        assert!(m.insert(0x10 * P, 4 * P, A));
        assert!(!m.insert(0x13 * P, 2 * P, A), "пересечение — отказ");
        assert!(!m.insert(0x0f * P, 2 * P, B), "пересечение слева — отказ");
        assert!(m.insert(0x14 * P, 2 * P, A));
        assert!(m.insert(0x0e * P, 2 * P, A));
        assert_eq!(m.len(), 1, "смежные одного владельца — один резерв");
        assert!(m.insert(0x16 * P, P, B));
        assert_eq!(m.len(), 2, "чужой владелец не сливается");
        assert!(!m.insert(0x20 * P, 0, A), "пустой — отказ");
    }

    #[test]
    fn at_finds_the_owner_of_an_address() {
        let mut m = ReserveMap::new();
        m.insert(0x10 * P, 4 * P, A);
        assert_eq!(m.at(0x10 * P).map(|p| p.va), Some(0x10 * P));
        assert_eq!(m.at(0x13 * P + 0xfff).map(|p| p.len), Some(4 * P));
        assert!(m.at(0x14 * P).is_none(), "конец — не внутри");
        assert!(m.at(0x0f * P).is_none());
    }

    #[test]
    fn remove_splits_and_reports_what_it_took() {
        let mut m = ReserveMap::new();
        m.insert(0x10 * P, 8 * P, A);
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
}
