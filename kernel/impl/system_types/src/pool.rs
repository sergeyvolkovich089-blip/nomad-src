//! Реестр пулов физических кадров (`MemoryPoolKObj`).
//!
//! Пул — это квота, а не отдельный набор кадров: все пулы черпают из одного
//! аллокатора системы, но каждый ограничен числом страниц и потолком `order`.
//! Так процесс-нарушитель исчерпывает СВОЙ бюджет и получает `Quota`, а не
//! отнимает память у соседей и не утягивает за собой ядро.
//!
//! Учёт ведётся в страницах 4К. Ядерная куча из пользовательских бюджетов не
//! финансируется: её резерв держит `UserFrames` (watermark) в
//! `memory_allocator`.
//!
//! # Кто дёргает `charge` и `refund`
//!
//! Только `crate::frames::FrameTable`: `alloc` списывает квоту до обращения к
//! аллокатору и возвращает её при отказе, `release` возвращает после
//! освобождения кадров. Сисколл-слой в эту пару не вмешивается — иначе
//! инвариант пришлось бы повторять на каждом пути уничтожения капа, и
//! забытый `refund` молча урезал бы бюджет навсегда.
//!
//! # Порядок локов
//!
//! Ячейка пула -> ячейка диапазона. Обратный порядок запрещён.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use ksync::Mutex;

use crate::capability::{
    decode_object_index, decode_object_type, encode_object_id, KernelObjectIndex,
};
use crate::frames::{check_order, MAX_ORDER};
use crate::kobject::MemoryPoolKObj;

/// Отказ реестра пулов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    /// Исчерпан `max_pools`: индекс монотонен и не перевыдаётся.
    Exhausted,
    /// Нет такого пула: чужой тип объекта, индекс за счётчиком или пул закрыт.
    NoSuchPool(usize),
    /// Запрошено больше страниц, чем осталось в бюджете.
    Quota { requested: usize, available: usize },
    /// `order` выше потолка пула либо выше [`MAX_ORDER`].
    OrderTooLarge(usize),
}

/// Ячейка одного пула.
struct PoolSlot {
    /// Остаток бюджета в страницах 4К.
    budget_pages: usize,
    /// Исходный бюджет: потолок для `refund`.
    total_pages: usize,
    /// Наибольший `order`, который этому пулу разрешено запрашивать.
    max_order: u8,
}

/// Реестр пулов физических кадров.
///
/// Как и `FrameTable`, говорит наружу через `object_id`: тег типа проверяется
/// на каждом обращении.
pub struct PoolTable {
    slots: Vec<Mutex<Option<PoolSlot>>>,
    allocated: AtomicUsize,
}

impl PoolTable {
    /// Таблица на `max_pools` пулов за всё время жизни ядра.
    pub fn new(max_pools: usize) -> Self {
        Self {
            slots: (0..max_pools).map(|_| Mutex::new(None)).collect(),
            allocated: AtomicUsize::new(0),
        }
    }

    /// Object id пула для владельческой записи процесса
    /// (`Process::insert_owned::<MemoryPoolKObj>`).
    pub const fn pool_object_id(index: usize) -> usize {
        encode_object_id(MemoryPoolKObj::OBJID, index)
    }

    /// Обратная проекция: object id из капа -> индекс, если это `MemoryPoolKObj`.
    pub fn pool_from_object_id(object_id: usize) -> Option<usize> {
        (decode_object_type(object_id) == MemoryPoolKObj::OBJID)
            .then(|| decode_object_index(object_id))
    }

    /// Число выданных индексов.
    pub fn allocated(&self) -> usize {
        self.allocated.load(Ordering::Acquire)
    }

    /// Создать пул с бюджетом в страницах 4К и потолком `order`.
    ///
    /// `max_order` выше [`MAX_ORDER`] отвергается сразу: иначе потолок пула
    /// обещал бы то, что аллокатор всё равно не выдаст.
    pub fn create(&self, budget_pages: usize, max_order: u8) -> Result<usize, PoolError> {
        if max_order > MAX_ORDER {
            return Err(PoolError::OrderTooLarge(max_order as usize));
        }
        let (index, cell) = self.claim()?;
        *cell.lock() = Some(PoolSlot {
            budget_pages,
            total_pages: budget_pages,
            max_order,
        });
        Ok(Self::pool_object_id(index))
    }

    /// Остаток бюджета пула в страницах 4К.
    pub fn available(&self, object_id: usize) -> Option<usize> {
        let cell = self.slot(object_id).ok()?;
        cell.lock().as_ref().map(|s| s.budget_pages)
    }

    /// Потолок `order` пула.
    pub fn max_order(&self, object_id: usize) -> Option<u8> {
        let cell = self.slot(object_id).ok()?;
        cell.lock().as_ref().map(|s| s.max_order)
    }

    /// Списать `2^order` страниц под одно выделение.
    pub fn charge(&self, object_id: usize, order: usize) -> Result<(), PoolError> {
        let cell = self.slot(object_id)?;
        let mut guard = cell.lock();
        let slot = guard.as_mut().ok_or(PoolError::NoSuchPool(object_id))?;
        // Проверка самая дешёвая первой: потолок пула до сравнения с бюджетом.
        let order_u8 = check_order(order).map_err(|_| PoolError::OrderTooLarge(order))?;
        if order_u8 > slot.max_order {
            return Err(PoolError::OrderTooLarge(order));
        }
        let pages = 1usize << order;
        if slot.budget_pages < pages {
            return Err(PoolError::Quota {
                requested: pages,
                available: slot.budget_pages,
            });
        }
        slot.budget_pages -= pages;
        Ok(())
    }

    /// Списать `pages` страниц 4К под анонимную память (`MEM_ANON`):
    /// кадры по одному, потолок `order` пула не участвует.
    pub fn charge_pages(&self, object_id: usize, pages: usize) -> Result<(), PoolError> {
        let cell = self.slot(object_id)?;
        let mut guard = cell.lock();
        let slot = guard.as_mut().ok_or(PoolError::NoSuchPool(object_id))?;
        if slot.budget_pages < pages {
            return Err(PoolError::Quota {
                requested: pages,
                available: slot.budget_pages,
            });
        }
        slot.budget_pages -= pages;
        Ok(())
    }

    /// Вернуть `pages` страниц в бюджет (пара [`Self::charge_pages`];
    /// потолок `total_pages` — как у [`Self::refund`]).
    pub fn refund_pages(&self, object_id: usize, pages: usize) {
        let Ok(cell) = self.slot(object_id) else {
            return;
        };
        let mut guard = cell.lock();
        if let Some(slot) = guard.as_mut() {
            slot.budget_pages = slot.budget_pages.saturating_add(pages).min(slot.total_pages);
        }
    }

    /// Вернуть `2^order` страниц в бюджет.
    ///
    /// Возврат упирается в `total_pages`: без этого потолок ошибка вызывающего
    /// (двойной `refund`, чужой `order`) превращалась бы в бесплатную память.
    /// Ошибки не возвращаются — возврат идёт на путях отката, где исходный сбой
    /// уже сообщён вызывающему.
    pub fn refund(&self, object_id: usize, order: usize) {
        if check_order(order).is_err() {
            return;
        }
        let Ok(cell) = self.slot(object_id) else {
            return;
        };
        let mut guard = cell.lock();
        let Some(slot) = guard.as_mut() else {
            return;
        };
        slot.budget_pages = slot
            .budget_pages
            .saturating_add(1usize << order)
            .min(slot.total_pages);
    }

    fn claim(&self) -> Result<(usize, &Mutex<Option<PoolSlot>>), PoolError> {
        loop {
            let n = self.allocated.load(Ordering::Relaxed);
            let Some(cell) = self.slots.get(n) else {
                return Err(PoolError::Exhausted);
            };
            if self
                .allocated
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Ok((n, cell));
            }
        }
    }

    fn slot(&self, object_id: usize) -> Result<&Mutex<Option<PoolSlot>>, PoolError> {
        let index =
            Self::pool_from_object_id(object_id).ok_or(PoolError::NoSuchPool(object_id))?;
        if index >= self.allocated.load(Ordering::Acquire) {
            return Err(PoolError::NoSuchPool(object_id));
        }
        self.slots
            .get(index)
            .ok_or(PoolError::NoSuchPool(object_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::encode_object_id;
    use crate::kobject::SyncKObj;

    fn setup(budget: usize, max_order: u8) -> (PoolTable, usize) {
        let t = PoolTable::new(4);
        let id = t.create(budget, max_order).unwrap();
        (t, id)
    }

    #[test]
    fn charge_deducts_budget_in_pages() {
        let (t, id) = setup(16, 4);
        assert_eq!(t.available(id), Some(16));
        assert_eq!(t.max_order(id), Some(4));
        assert!(t.charge(id, 2).is_ok(), "order 2 — четыре страницы");
        assert_eq!(t.available(id), Some(12));
        assert!(t.charge(id, 0).is_ok());
        assert_eq!(t.available(id), Some(11));
    }

    #[test]
    fn charge_refuses_order_above_pool_ceiling() {
        let (t, id) = setup(1 << 12, 2);
        assert_eq!(t.charge(id, 3), Err(PoolError::OrderTooLarge(3)));
        assert_eq!(
            t.available(id),
            Some(1 << 12),
            "отказ не должен списывать бюджет"
        );
    }

    #[test]
    fn order_ceiling_is_bounded_globally() {
        assert_eq!(
            PoolTable::new(2).create(8, MAX_ORDER + 1),
            Err(PoolError::OrderTooLarge(MAX_ORDER as usize + 1))
        );
        let (t, id) = setup(1 << 12, MAX_ORDER);
        assert_eq!(
            t.charge(id, MAX_ORDER as usize + 1),
            Err(PoolError::OrderTooLarge(MAX_ORDER as usize + 1))
        );
        assert_eq!(
            t.charge(id, usize::MAX),
            Err(PoolError::OrderTooLarge(usize::MAX)),
            "order обязан конвертироваться в u8 без усечения"
        );
    }

    #[test]
    fn charge_reports_quota_with_available_remainder() {
        let (t, id) = setup(4, 4);
        assert!(t.charge(id, 2).is_ok());
        assert_eq!(t.available(id), Some(0));
        assert_eq!(
            t.charge(id, 0),
            Err(PoolError::Quota {
                requested: 1,
                available: 0
            }),
            "исчерпание бюджета — честный отказ, а не память соседей"
        );
        assert_eq!(t.available(id), Some(0));
    }

    #[test]
    fn refund_never_lifts_budget_above_total() {
        let (t, id) = setup(4, 4);
        assert!(t.charge(id, 2).is_ok());
        t.refund(id, 2);
        assert_eq!(t.available(id), Some(4));
        t.refund(id, 2);
        assert_eq!(
            t.available(id),
            Some(4),
            "двойной возврат не должен создавать бесплатную память"
        );
        t.refund(id, MAX_ORDER as usize);
        assert_eq!(t.available(id), Some(4));
    }

    #[test]
    fn refund_ignores_bad_arguments_instead_of_panicking() {
        let (t, id) = setup(4, 4);
        let foreign = encode_object_id(SyncKObj::OBJID, 0);
        t.refund(foreign, 0);
        t.refund(id, usize::MAX);
        t.refund(id, MAX_ORDER as usize + 1);
        assert_eq!(t.available(id), Some(4));
        assert_eq!(t.available(foreign), None);
    }

    #[test]
    fn pool_object_id_roundtrips_and_rejects_foreign_type() {
        let foreign = encode_object_id(SyncKObj::OBJID, 3);
        assert_eq!(PoolTable::pool_from_object_id(foreign), None);
        let frame = encode_object_id(crate::kobject::FrameRangeKObj::OBJID, 3);
        assert_eq!(
            PoolTable::pool_from_object_id(frame),
            None,
            "диапазон кадров не должен приниматься за пул"
        );
        assert_eq!(PoolTable::pool_from_object_id(PoolTable::pool_object_id(7)), Some(7));
        let t = PoolTable::new(1);
        assert_eq!(t.charge(foreign, 0), Err(PoolError::NoSuchPool(foreign)));
    }

    #[test]
    fn pool_indices_are_monotonic_and_exhaustion_is_honest() {
        let t = PoolTable::new(2);
        let a = t.create(8, 2).unwrap();
        let b = t.create(8, 2).unwrap();
        assert_ne!(a, b);
        assert_eq!(t.allocated(), 2);
        assert_eq!(t.create(8, 2), Err(PoolError::Exhausted));
        assert_eq!(PoolTable::pool_from_object_id(b), Some(1));
    }
}
