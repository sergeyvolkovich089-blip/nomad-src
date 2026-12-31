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
//! # Два вида субпулов
//!
//! * [`PoolTable::subdivide`] отрезает страницы от родителя сразу: они
//!   обещаны ребёнку, даже если он их не займёт.
//! * [`PoolTable::subdivide_ceiling`] не отрезает ничего. Это потолок:
//!   каждая страница ребёнка списывается и с него, и со всех, кто над ним,
//!   вплоть до первого пула с собственными страницами. Соседи делят то, что
//!   свободно, а ветка целиком не выходит за потолок своего корня.
//!   `keep` - сколько страниц ребёнок и все под ним обязаны оставить
//!   родителю: кто ниже, тому отказывают раньше, и запускающий переживает
//!   запущенных.
//!
//! Незанятый потолок не держит у родителя ни страницы, поэтому родитель
//! считает ячейки своих детей (`children`), и ячейка уничтоженного пула
//! освобождается, только когда нет ни их, ни выданных страниц: иначе
//! сироты платили бы из чужого пула, занявшего ту же ячейку. Уничтоженный
//! предок сирот не бросает: он ведёт счёт и передаёт заряд выше, не выпуская
//! ветку за свой прежний бюджет.
//!
//! # Порядок локов
//!
//! Ячейка пула -> ячейка диапазона. Обратный порядок запрещён. Ячейки
//! пулов берутся по одной: заряд идёт вверх шаг за шагом и при отказе
//! возвращается тем, у кого уже взят (как в `TaskGroupTable`).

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
    /// Исходный бюджет (или остаток ещё живых выданных кадров после `destroy`):
    /// потолок для `refund`.
    total_pages: usize,
    /// Исходный бюджет, и после `destroy` тоже: столько, самое большее,
    /// держит вся ветка пула.
    limit_pages: usize,
    /// Наибольший `order`, который этому пулу разрешено запрашивать.
    max_order: u8,
    /// Родительский пул (для субпулов `POOL_SPLIT`): остаток возвращается туда
    /// при уничтожении/ревокации субпула и при позднем освобождении его кадров.
    parent: Option<usize>,
    /// `Some(keep)` - потолок: бюджет не отрезан от родителя, и у того
    /// всегда остаётся `keep` страниц.
    ceiling: Option<usize>,
    /// Занятые ячейки, чей родитель - этот пул.
    children: usize,
    /// Потолков в цепочке до корня: заряд проходит их все.
    depth: u8,
    /// Субпул уничтожен: сам он больше не платит, возвраты и заряды сирот
    /// проходят сквозь него к родителю, а ячейка освобождается, когда
    /// `total_pages == 0` и `children == 0`.
    destroyed: bool,
    /// Серийный номер пула (PLAN 5.4): ячейка освобождается и
    /// переиспользуется, а резерв `MEM_RESERVE` хранит пул по object id
    /// и не держит его живым. Коммит сверяет серийник — новый пул в той
    /// же ячейке не платит за чужой резерв.
    serial: u64,
}

/// Самая длинная цепочка потолков.
const MAX_DEPTH: u8 = 64;

impl PoolSlot {
    fn root(budget_pages: usize, max_order: u8) -> Self {
        Self {
            budget_pages,
            total_pages: budget_pages,
            limit_pages: budget_pages,
            max_order,
            parent: None,
            ceiling: None,
            children: 0,
            depth: 0,
            destroyed: false,
            serial: next_serial(),
        }
    }

    /// Берёт `pages` страниц для пула ниже, оставляя `keep`. `Ok` - кто
    /// платит дальше: родитель и сколько оставить ему.
    fn pass(&mut self, pages: usize, keep: usize) -> Result<Option<(usize, usize)>, usize> {
        if self.destroyed {
            let room = self.limit_pages.saturating_sub(self.total_pages);
            return match self.parent {
                Some(parent) if pages <= room => {
                    self.total_pages += pages;
                    Ok(Some((parent, keep)))
                }
                Some(_) => Err(room),
                None => Err(0),
            };
        }
        let room = self.budget_pages.saturating_sub(keep);
        if pages > room {
            return Err(room);
        }
        self.budget_pages -= pages;
        Ok(self.above(keep))
    }

    /// Родитель, который платит вместе с живым пулом, и сколько ему оставить.
    fn above(&self, keep: usize) -> Option<(usize, usize)> {
        Some((self.parent?, keep.saturating_add(self.ceiling?)))
    }
}

/// Следующий серийный номер пула (0 не выдаётся).
static NEXT_SERIAL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

fn next_serial() -> u64 {
    NEXT_SERIAL.fetch_add(1, Ordering::Relaxed)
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
        self.install_slot(PoolSlot::root(budget_pages, max_order)).map(Self::pool_object_id)
    }

    /// Создать дочерний субпул с квотой `pages` страниц 4К из `parent_id`.
    /// Бюджет списывается из родителя; `max_order` не превышает потолок
    /// родителя и [`MAX_ORDER`].
    pub fn subdivide(
        &self,
        parent_id: usize,
        pages: usize,
        max_order: Option<u8>,
    ) -> Result<usize, PoolError> {
        self.charge_pages(parent_id, pages)?;
        self.adopt(parent_id, pages, max_order, None).inspect_err(|_| self.refund_pages(parent_id, pages))
    }

    /// Создать потолок: субпул, который займёт не больше `pages` страниц из
    /// тех, что есть у `parent_id` в эту минуту, и всегда оставит ему
    /// `keep`. Сейчас не списывается ничего; `pages` может быть и больше,
    /// чем есть у родителя.
    pub fn subdivide_ceiling(
        &self,
        parent_id: usize,
        pages: usize,
        max_order: Option<u8>,
        keep: usize,
    ) -> Result<usize, PoolError> {
        self.adopt(parent_id, pages, max_order, Some(keep))
    }

    /// Новый субпул `parent_id`: бюджет `pages`, `order` не выше
    /// родительского.
    fn adopt(
        &self,
        parent_id: usize,
        pages: usize,
        max_order: Option<u8>,
        ceiling: Option<usize>,
    ) -> Result<usize, PoolError> {
        if pages == 0 {
            return Err(PoolError::Quota { requested: 0, available: 0 });
        }
        let slot_val = {
            let mut guard = self.slot(parent_id)?.lock();
            let parent = guard.as_mut().filter(|s| !s.destroyed).ok_or(PoolError::NoSuchPool(parent_id))?;
            let order = max_order.unwrap_or(parent.max_order);
            if order > parent.max_order {
                return Err(PoolError::OrderTooLarge(order as usize));
            }
            let depth = parent.depth.saturating_add(1);
            if ceiling.is_some() && depth > MAX_DEPTH {
                return Err(PoolError::Exhausted);
            }
            // Ребёнок посчитан раньше, чем появился: с этой минуты ячейка
            // родителя не освободится.
            parent.children += 1;
            PoolSlot { parent: Some(parent_id), ceiling, depth, ..PoolSlot::root(pages, order) }
        };
        self.install_slot(slot_val).map(Self::pool_object_id).inspect_err(|_| self.give_back(parent_id, 0, true, None))
    }

    /// Уничтожить пул (при `CAP_DESTROY_OWNED` / `CAP_REVOKE` владельца):
    /// неиспользованный остаток бюджета сразу возвращается родительскому пулу;
    /// если из пула ещё живы кадры у других процессов, ячейка остаётся в
    /// состоянии `destroyed = true` (не переиспользуется!) и пробрасывает
    /// поздние `refund` родителю вплоть до `total_pages == 0`.
    pub fn destroy(&self, object_id: usize) {
        let Ok(cell) = self.slot(object_id) else {
            return;
        };
        let mut above = None;
        {
            let mut guard = cell.lock();
            if let Some(slot) = guard.as_mut()
                && !slot.destroyed
            {
                slot.destroyed = true;
                let unused = core::mem::take(&mut slot.budget_pages);
                slot.total_pages = slot.total_pages.saturating_sub(unused);
                // У потолка неизрасходованное ничьё: возвращать нечего.
                let back = if slot.ceiling.is_none() { unused } else { 0 };
                let (parent, left) = (slot.parent, Self::bury(&mut guard));
                above = parent.map(|parent| (parent, back, left));
            }
        }
        if let Some((parent, pages, left)) = above {
            self.give_back(parent, pages, left, None);
        }
    }

    /// Освобождает ячейку уничтоженного пула, если он больше никому не
    /// нужен. `true` - у родителя стало ребёнком меньше.
    fn bury(cell: &mut Option<PoolSlot>) -> bool {
        match cell {
            Some(slot) if slot.destroyed && slot.total_pages == 0 && slot.children == 0 => {
                *cell = None;
                true
            }
            _ => false,
        }
    }

    /// Сколько страниц 4К пул может списать прямо сейчас. У потолка это
    /// снимок, а не обещание: свободное делят соседи.
    pub fn available(&self, object_id: usize) -> Option<usize> {
        let (mut left, mut above) = {
            let guard = self.slot(object_id).ok()?.lock();
            let slot = guard.as_ref().filter(|s| !s.destroyed)?;
            (slot.budget_pages, slot.above(0))
        };
        while let Some((pool, keep)) = above {
            let guard = self.slot(pool).ok()?.lock();
            let slot = guard.as_ref()?;
            let room = if slot.destroyed {
                above = slot.parent.map(|parent| (parent, keep));
                if above.is_some() { slot.limit_pages.saturating_sub(slot.total_pages) } else { 0 }
            } else {
                above = slot.above(keep);
                slot.budget_pages.saturating_sub(keep)
            };
            left = left.min(room);
        }
        Some(left)
    }

    /// Потолок `order` пула.
    pub fn max_order(&self, object_id: usize) -> Option<u8> {
        let cell = self.slot(object_id).ok()?;
        cell.lock()
            .as_ref()
            .filter(|s| !s.destroyed)
            .map(|s| s.max_order)
    }

    /// Списать `2^order` страниц под одно выделение.
    pub fn charge(&self, object_id: usize, order: usize) -> Result<(), PoolError> {
        // Живость пула проверяется первой, потолок `order` - до бюджета.
        let max_order = self.max_order(object_id).ok_or(PoolError::NoSuchPool(object_id))?;
        let order_u8 = check_order(order).map_err(|_| PoolError::OrderTooLarge(order))?;
        if order_u8 > max_order {
            return Err(PoolError::OrderTooLarge(order));
        }
        self.take(object_id, None, 1usize << order)
    }

    /// Серийный номер живого пула (см. `PoolSlot::serial`).
    pub fn serial(&self, object_id: usize) -> Option<u64> {
        let cell = self.slot(object_id).ok()?;
        cell.lock().as_ref().filter(|s| !s.destroyed).map(|s| s.serial)
    }

    /// [`Self::charge_pages`], если в ячейке всё тот же пул `serial`.
    pub fn charge_pages_of(&self, object_id: usize, serial: u64, pages: usize) -> Result<(), PoolError> {
        self.take(object_id, Some(serial), pages)
    }

    /// Списать `pages` страниц 4К под анонимную память (`MEM_ANON`):
    /// кадры по одному, потолок `order` пула не участвует.
    pub fn charge_pages(&self, object_id: usize, pages: usize) -> Result<(), PoolError> {
        self.take(object_id, None, pages)
    }

    /// Все списания: с пула и, если он потолок, со всех над ним до первого
    /// с собственными страницами. Отказ на любом шаге возвращает взятое.
    fn take(&self, object_id: usize, serial: Option<u64>, pages: usize) -> Result<(), PoolError> {
        let mut above = {
            let mut guard = self.slot(object_id)?.lock();
            let slot = guard
                .as_mut()
                .filter(|s| !s.destroyed && serial.is_none_or(|n| n == s.serial))
                .ok_or(PoolError::NoSuchPool(object_id))?;
            slot.pass(pages, 0).map_err(|available| PoolError::Quota { requested: pages, available })?
        };
        while let Some((pool, keep)) = above {
            let next = match self.slot(pool)?.lock().as_mut() {
                Some(slot) => slot.pass(pages, keep),
                None => Err(0),
            };
            above = match next {
                Ok(next) => next,
                Err(available) => {
                    self.give_back(object_id, pages, false, Some(pool));
                    return Err(PoolError::Quota { requested: pages, available });
                }
            };
        }
        Ok(())
    }

    /// Вернуть `pages` страниц в бюджет (пара [`Self::charge_pages`];
    /// потолок `total_pages` - как у [`Self::refund`]). Уничтоженный пул и
    /// потолок передают возврат родителю.
    pub fn refund_pages(&self, object_id: usize, pages: usize) {
        self.give_back(object_id, pages, false, None);
    }

    /// Путь возврата вверх, по одному локу: `pages` страниц каждому, кто за
    /// них платил, не доходя до `stop`; `gone` - у первого пула исчез
    /// ребёнок. Опустевшие ячейки уничтоженных пулов освобождаются
    /// по дороге.
    fn give_back(&self, object_id: usize, mut pages: usize, mut gone: bool, stop: Option<usize>) {
        let mut current = Some(object_id);
        while let Some(pool) = current {
            if stop == Some(pool) {
                pages = 0;
            }
            if pages == 0 && !gone {
                return;
            }
            let Ok(cell) = self.slot(pool) else {
                return;
            };
            let mut guard = cell.lock();
            let Some(slot) = guard.as_mut() else {
                return;
            };
            slot.children = slot.children.saturating_sub(usize::from(gone));
            if slot.destroyed {
                pages = pages.min(slot.total_pages);
                slot.total_pages -= pages;
            } else {
                slot.budget_pages = slot.budget_pages.saturating_add(pages).min(slot.total_pages);
                if slot.ceiling.is_none() {
                    return;
                }
            }
            current = slot.parent;
            gone = Self::bury(&mut guard);
        }
    }

    /// Вернуть `2^order` страниц в бюджет.
    pub fn refund(&self, object_id: usize, order: usize) {
        if check_order(order).is_err() {
            return;
        }
        self.refund_pages(object_id, 1usize << order);
    }

    /// Атомарно устанавливает `slot_val` в новую или полностью освободившуюся
    /// (`None`) ячейку под её собственным локом.
    fn install_slot(&self, slot_val: PoolSlot) -> Result<usize, PoolError> {
        while let Ok((index, cell)) = self.claim() {
            // Счётчик виден раньше содержимого: пустую ячейку мог занять
            // обход ниже у соседа.
            let mut guard = cell.lock();
            if guard.is_none() {
                *guard = Some(slot_val);
                return Ok(index);
            }
        }
        let n = self.allocated.load(Ordering::Acquire).min(self.slots.len());
        for (i, cell) in self.slots[..n].iter().enumerate() {
            let mut guard = cell.lock();
            if guard.is_none() {
                *guard = Some(slot_val);
                return Ok(i);
            }
        }
        Err(PoolError::Exhausted)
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
    /// Ячейки, занятые сейчас.
    fn occupied(t: &PoolTable) -> usize {
        t.slots.iter().filter(|cell| cell.lock().is_some()).count()
    }

    #[test]
    fn a_ceiling_takes_nothing_until_it_is_used() {
        let t = PoolTable::new(8);
        let root = t.create(1000, 4).unwrap();
        let a = t.subdivide_ceiling(root, 700, None, 0).unwrap();
        let b = t.subdivide_ceiling(root, 700, None, 0).unwrap();
        let below = t.subdivide_ceiling(a, 5000, None, 0).unwrap();
        assert_eq!(t.available(root), Some(1000));
        assert_eq!(t.available(below), Some(700), "не больше, чем у всей ветки");
        t.charge_pages(below, 600).unwrap();
        assert_eq!([root, a, b, below].map(|p| t.available(p).unwrap()), [400, 100, 400, 100]);
        assert_eq!(t.charge_pages(b, 401), Err(PoolError::Quota { requested: 401, available: 400 }));
        assert_eq!(t.charge_pages(below, 101), Err(PoolError::Quota { requested: 101, available: 100 }));
        assert_eq!([root, a, b, below].map(|p| t.available(p).unwrap()), [400, 100, 400, 100], "отказ не оставил следов");
        t.charge(b, 4).unwrap();
        t.refund(b, 4);
        t.refund_pages(below, 600);
        assert_eq!([root, a, b, below].map(|p| t.available(p).unwrap()), [1000, 700, 700, 700]);
    }

    #[test]
    fn who_is_below_is_refused_first() {
        let t = PoolTable::new(8);
        let root = t.create(1000, 4).unwrap();
        let shell = t.subdivide_ceiling(root, 10_000, None, 100).unwrap();
        let tool = t.subdivide_ceiling(shell, 10_000, None, 50).unwrap();
        let other = t.subdivide_ceiling(shell, 10_000, None, 50).unwrap();
        t.charge_pages(tool, 500).unwrap();
        assert_eq!(t.available(other), Some(350), "двое вместе запас не тронут");
        t.charge_pages(other, 350).unwrap();
        for child in [tool, other] {
            assert_eq!(t.charge_pages(child, 1), Err(PoolError::Quota { requested: 1, available: 0 }));
        }
        t.charge_pages(shell, 50).unwrap();
        assert!(t.charge_pages(shell, 1).is_err());
        t.charge_pages(root, 100).unwrap();
        assert_eq!(t.available(root), Some(0));
    }

    #[test]
    fn an_orphan_lives_on_what_its_line_had() {
        let t = PoolTable::new(8);
        let root = t.create(1000, 4).unwrap();
        let launcher = t.subdivide_ceiling(root, 300, None, 0).unwrap();
        let orphan = t.subdivide_ceiling(launcher, 900, None, 10).unwrap();
        // Ребёнок ещё ничего не занял: ячейка запускающего не чужая.
        t.destroy(launcher);
        assert_eq!(t.available(launcher), None);
        assert!(t.charge_pages(launcher, 1).is_err());
        assert!(t.subdivide_ceiling(launcher, 1, None, 0).is_err());
        let stranger = t.create(50, 4).unwrap();
        assert_ne!(stranger, launcher);
        t.charge_pages(orphan, 290).unwrap();
        assert_eq!((t.available(root), t.available(stranger)), (Some(710), Some(50)));
        assert_eq!(t.charge_pages(orphan, 11), Err(PoolError::Quota { requested: 11, available: 10 }));
        // Ушёл и сам, а страницы его ещё живы: обе ячейки ждут их.
        t.destroy(orphan);
        assert_eq!((occupied(&t), t.available(root)), (4, Some(710)));
        t.refund_pages(orphan, 290);
        assert_eq!((occupied(&t), t.available(root)), (2, Some(1000)));
    }

    #[test]
    fn a_ceiling_over_and_under_pages_of_its_own() {
        let t = PoolTable::new(8);
        let root = t.create(1000, 4).unwrap();
        let ceiling = t.subdivide_ceiling(root, 600, None, 0).unwrap();
        let own = t.subdivide(ceiling, 400, None).unwrap();
        assert_eq!((t.available(root), t.available(ceiling)), (Some(600), Some(200)));
        let below = t.subdivide_ceiling(own, 500, None, 0).unwrap();
        t.charge_pages(below, 100).unwrap();
        assert_eq!((t.available(root), t.available(own)), (Some(600), Some(300)), "платит только свой пул");
        t.destroy(own);
        assert_eq!((t.available(root), t.available(ceiling)), (Some(900), Some(500)));
        t.charge_pages(below, 300).unwrap();
        assert!(t.charge_pages(below, 1).is_err(), "ветка держит не больше прежних четырёхсот");
        t.destroy(below);
        t.refund_pages(below, 400);
        t.destroy(ceiling);
        assert_eq!((occupied(&t), t.available(root)), (1, Some(1000)));
    }

    #[test]
    fn launches_in_a_row_take_no_slots() {
        let t = PoolTable::new(8);
        let root = t.create(1000, 4).unwrap();
        let mut last = t.subdivide_ceiling(root, 500, None, 1).unwrap();
        for _ in 0..500 {
            let next = t.subdivide_ceiling(root, 500, None, 1).unwrap();
            t.charge_pages(next, 100).unwrap();
            t.destroy(last);
            t.refund_pages(next, 100);
            last = next;
        }
        assert_eq!((occupied(&t), t.available(root)), (2, Some(1000)));
        // Таблица полна: отказ не оставляет у родителя ребёнка.
        while t.subdivide_ceiling(last, 1, None, 0).is_ok() {}
        assert_eq!(t.subdivide_ceiling(root, 1, None, 0), Err(PoolError::Exhausted));
        let children = t.slot(root).unwrap().lock().as_ref().unwrap().children;
        assert_eq!(children, 1);
    }

    #[test]
    fn the_chain_of_ceilings_is_bounded() {
        let t = PoolTable::new(200);
        let mut last = t.create(1000, 4).unwrap();
        for _ in 0..MAX_DEPTH {
            last = t.subdivide_ceiling(last, 1000, None, 1).unwrap();
        }
        assert_eq!(t.subdivide_ceiling(last, 1000, None, 1), Err(PoolError::Exhausted));
        assert_eq!(t.available(last), Some(1000 - MAX_DEPTH as usize));
        let own = t.subdivide(last, 10, None).unwrap();
        assert_eq!(t.available(own), Some(10));
    }

    /// Случайное дерево против счёта с нуля: что держит каждый пул, видно из
    /// живых заявок под ним.
    #[test]
    fn random_trees_add_up() {
        struct Node {
            id: usize,
            parent: Option<usize>,
            ceiling: Option<usize>,
            limit: usize,
            alive: bool,
            own: usize,
        }
        // Занято в пуле n: свои страницы и то, что взяли прямо под ним.
        fn used(nodes: &[Node], n: usize) -> usize {
            let under = nodes.iter().enumerate().filter(|(_, c)| c.parent == Some(n)).map(|(i, c)| {
                if c.ceiling.is_none() && c.alive { c.limit } else { used(nodes, i) }
            });
            nodes[n].own + under.sum::<usize>()
        }
        fn needed(nodes: &[Node], n: usize) -> bool {
            nodes[n].alive || used(nodes, n) != 0
                || (0..nodes.len()).any(|c| nodes[c].parent == Some(n) && needed(nodes, c))
        }
        for seed in 1..40u64 {
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut next = |most: usize| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 20) as usize % most
            };
            let t = PoolTable::new(24);
            let root = t.create(4000, 4).unwrap();
            let mut nodes = alloc::vec![Node { id: root, parent: None, ceiling: None, limit: 4000, alive: true, own: 0 }];
            for _ in 0..400 {
                let n = next(nodes.len());
                match next(8) {
                    0 | 1 if nodes[n].alive => {
                        let limit = 1 + next(3000);
                        let ceiling = (next(3) != 0).then(|| next(60));
                        let made = match ceiling {
                            Some(keep) => t.subdivide_ceiling(nodes[n].id, limit, None, keep),
                            None => t.subdivide(nodes[n].id, limit, None),
                        };
                        if let Ok(id) = made {
                            nodes.push(Node { id, parent: Some(n), ceiling, limit, alive: true, own: 0 });
                        }
                    }
                    2 if n != 0 && nodes[n].alive => {
                        t.destroy(nodes[n].id);
                        nodes[n].alive = false;
                    }
                    3 | 4 if nodes[n].own != 0 => {
                        let pages = 1 + next(nodes[n].own);
                        nodes[n].own -= pages;
                        t.refund_pages(nodes[n].id, pages);
                    }
                    _ if nodes[n].alive => {
                        let (left, pages) = (t.available(nodes[n].id).unwrap(), 1 + next(900));
                        let taken = t.charge_pages(nodes[n].id, pages);
                        assert_eq!(taken.is_ok(), pages <= left, "seed {seed}: {pages} из {left}: {taken:?}");
                        nodes[n].own += if taken.is_ok() { pages } else { 0 };
                    }
                    _ => {}
                }
                for (i, node) in nodes.iter().enumerate() {
                    let used = used(&nodes, i);
                    assert!(used <= node.limit, "seed {seed}: ветка вышла за потолок");
                    if node.alive {
                        let budget = t.slot(node.id).unwrap().lock().as_ref().unwrap().budget_pages;
                        assert_eq!(budget, node.limit - used, "seed {seed}");
                    }
                }
                let held = (0..nodes.len()).filter(|&i| needed(&nodes, i)).count();
                assert_eq!(occupied(&t), held, "seed {seed}");
            }
            for node in nodes.iter().skip(1).filter(|n| n.alive) {
                t.destroy(node.id);
            }
            for node in &nodes {
                t.refund_pages(node.id, node.own);
            }
            assert_eq!((occupied(&t), t.available(root)), (1, Some(4000)), "seed {seed}");
        }
    }

    #[test]
    fn neighbours_at_once_leave_everything_as_it_was() {
        extern crate std;
        let t = PoolTable::new(64);
        let root = t.create(300, 4).unwrap();
        let shell = t.subdivide_ceiling(root, 250, None, 20).unwrap();
        std::thread::scope(|scope| {
            for n in 0..8usize {
                let t = &t;
                scope.spawn(move || {
                    for turn in 0..3000 {
                        let Ok(tool) = t.subdivide_ceiling(shell, 200, None, 10) else { panic!("нет ячейки") };
                        let Ok(below) = t.subdivide_ceiling(tool, 100, None, 5) else { panic!("нет ячейки") };
                        let pages = 1 + (n * 7 + turn) % 60;
                        let taken = [tool, below].map(|pool| t.charge_pages(pool, pages).is_ok());
                        assert!(t.available(root).unwrap() >= 30, "запас цел");
                        // Порядок смерти любой.
                        if turn % 2 == 0 {
                            t.destroy(tool);
                        }
                        if turn % 3 == 0 {
                            t.destroy(below);
                        }
                        for (pool, taken) in [tool, below].into_iter().zip(taken) {
                            t.refund_pages(pool, if taken { pages } else { 0 });
                        }
                        // Ячейка уничтоженного могла уже достаться соседу.
                        if turn % 2 != 0 {
                            t.destroy(tool);
                        }
                        if turn % 3 != 0 {
                            t.destroy(below);
                        }
                    }
                });
            }
        });
        assert_eq!((occupied(&t), t.available(root), t.available(shell)), (2, Some(300), Some(250)));
    }
}
