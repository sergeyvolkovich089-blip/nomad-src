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

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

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

/// Интервальная карта анонимных экстентов: va -> (длина, владелец).
#[derive(Default)]
pub struct AnonMap {
    extents: BTreeMap<usize, (usize, AnonOwner)>,
}

impl AnonMap {
    /// Пустая карта.
    pub const fn new() -> Self {
        Self { extents: BTreeMap::new() }
    }

    /// Записать экстент. Соседние экстенты того же владельца сливаются —
    /// карта растёт с числом разрывов, а не с числом вызовов.
    pub fn insert(&mut self, va: usize, len: usize, owner: AnonOwner) {
        if len == 0 {
            return;
        }
        let (mut start, mut end) = (va, va + len);
        if let Some((&lva, &(llen, lowner))) = self.extents.range(..va).next_back()
            && lva + llen == va
            && lowner == owner
        {
            self.extents.remove(&lva);
            start = lva;
        }
        if let Some(&(rlen, rowner)) = self.extents.get(&end)
            && rowner == owner
        {
            self.extents.remove(&end);
            end += rlen;
        }
        self.extents.insert(start, (end - start, owner));
    }

    /// Куски экстентов, пересекающие `[va, va + len)`, обрезанные по нему.
    pub fn pieces(&self, va: usize, len: usize) -> Vec<AnonPiece> {
        self.pieces_iter(va, len).collect()
    }

    pub fn first_piece(&self, va: usize, len: usize) -> Option<AnonPiece> {
        self.pieces_iter(va, len).next()
    }

    fn pieces_iter(&self, va: usize, len: usize) -> impl Iterator<Item = AnonPiece> + '_ {
        let hi = va.checked_add(len).unwrap_or(va);
        // Экстент слева от va может заходить внутрь интервала.
        let first = self
            .extents
            .range(..=va)
            .next_back()
            .map_or(va, |(&s, _)| s);
        self.extents.range(first..hi).filter_map(move |(&s, &(l, owner))| {
            let (lo, top) = (s.max(va), (s + l).min(hi));
            (lo < top).then(|| AnonPiece { va: lo, len: top - lo, owner })
        })
    }

    /// Покрыт ли `[va, va + len)` анонимными экстентами целиком.
    pub fn covers(&self, va: usize, len: usize) -> bool {
        let Some(hi) = va.checked_add(len) else { return false };
        let mut cursor = va;
        for piece in self.pieces(va, len) {
            if piece.va != cursor {
                return false;
            }
            cursor = piece.va + piece.len;
        }
        cursor >= hi && len != 0
    }

    /// Вычеркнуть `[va, va + len)`: задетые экстенты расщепляются, остатки
    /// слева и справа остаются с точными длинами.
    pub fn remove(&mut self, va: usize, len: usize) {
        let Some(hi) = va.checked_add(len) else { return };
        let hit: Vec<(usize, usize, AnonOwner)> = {
            let first = self
                .extents
                .range(..=va)
                .next_back()
                .map_or(va, |(&s, _)| s);
            self.extents
                .range(first..hi)
                .filter(|&(&s, &(l, _))| s + l > va)
                .map(|(&s, &(l, o))| (s, l, o))
                .collect()
        };
        for (s, l, owner) in hit {
            self.extents.remove(&s);
            if s < va {
                self.extents.insert(s, (va - s, owner));
            }
            if s + l > hi {
                self.extents.insert(hi, (s + l - hi, owner));
            }
        }
    }

    /// Изъять все экстенты (разбор AS).
    pub fn drain(&mut self) -> Vec<AnonPiece> {
        let all = core::mem::take(&mut self.extents);
        all.into_iter()
            .map(|(va, (len, owner))| AnonPiece { va, len, owner })
            .collect()
    }

    /// Сумма длин в байтах (диагностика, тесты).
    pub fn bytes(&self) -> usize {
        self.extents.values().map(|&(l, _)| l).sum()
    }

    /// Число экстентов (диагностика, тесты).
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
            m.pieces(0x0f * P, 3 * P),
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
        assert_eq!(m.drain().len(), 2);
        assert_eq!(m.bytes(), 0);
    }
}
