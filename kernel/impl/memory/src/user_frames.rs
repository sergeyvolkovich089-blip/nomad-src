//! Пользовательский пул физических кадров.
//!
//! Отдельный потребитель того же `SystemPager`, что кормит кучу ядра, но со
//! своим бюджетом: `watermark` кадров ядру гарантированы, и пользовательский
//! аллокатор отказывает раньше, чем их съест. Изоляция учётная, а не
//! физическая — фрагментация общая, поэтому запрос кучи на крупный чанк может
//! не пройти даже при свободных кадрах. Это осознанный обмен на отсутствие
//! второго llfree и второго мета-региона под него.
//!
//! Кадры выдаются ОБНУЛЁННЫМИ (`alloc_zeroed`): данные прошлого владельца не
//! должны дожить до переиспользования (CWE-226). `scrub` делает то же при
//! возврате, чтобы следующий получатель не зависел от добросовестности прошлого.

use core::sync::atomic::{AtomicUsize, Ordering};

use system_types::traits::vm::{MapError, PhysicalAddress, SystemPageAllocator};

use crate::page_manager::{SystemPager, order::Order};

/// Учёт пользовательского бюджета кадров.
///
/// Вынесено из [`UserFrames`] намеренно: `SystemPager` нельзя построить в
/// юнит-тесте (нужны настоящая физическая память и HHDM), а гонка за бюджет —
/// единственное содержательное место в этом модуле, и оно должно тестироваться.
#[derive(Debug)]
pub struct FrameBudget {
    /// Остаток в кадрах; ниже нуля не уходит никогда.
    budget: AtomicUsize,
}

impl FrameBudget {
    /// `watermark` кадров остаются ядру и не выдаются никому.
    pub fn new(total_frames: usize, watermark_frames: usize) -> Self {
        Self {
            budget: AtomicUsize::new(total_frames.saturating_sub(watermark_frames)),
        }
    }

    /// Текущий остаток.
    pub fn available(&self) -> usize {
        self.budget.load(Ordering::Acquire)
    }

    /// Списать `frames`; false — бюджет не позволяет, списания не было.
    pub fn charge(&self, frames: usize) -> bool {
        loop {
            let cur = self.budget.load(Ordering::Acquire);
            if cur < frames {
                return false;
            }
            match self.budget.compare_exchange_weak(
                cur,
                cur - frames,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                // spurious failure слабой операции — просто перечитать счётчик
                Err(_) => continue,
            }
        }
    }

    /// Вернуть `frames` в бюджет.
    pub fn refund(&self, frames: usize) {
        self.budget.fetch_add(frames, Ordering::AcqRel);
    }
}

/// Пользовательский пул кадров: реализация [`SystemPageAllocator`] поверх
/// общего пейджера с бюджетом [`FrameBudget`].
pub struct UserFrames {
    pager: &'static SystemPager,
    budget: FrameBudget,
    /// Весь пользовательский бюджет на старте (CPU_STATS: память).
    total: usize,
}

impl UserFrames {
    /// `watermark_frames` — неснижаемый остаток, зарезервированный за кучей ядра.
    pub fn new(pager: &'static SystemPager, watermark_frames: usize) -> Self {
        let total = pager.usable_frames().saturating_sub(watermark_frames);
        let budget = FrameBudget::new(pager.usable_frames(), watermark_frames);
        Self { pager, budget, total }
    }

    /// Остаток пользовательского бюджета в кадрах.
    pub fn available(&self) -> usize {
        self.budget.available()
    }

    /// Весь пользовательский бюджет (кадры): `available` от него — занятое.
    pub fn total(&self) -> usize {
        self.total
    }
}

/// `order` из аргумента сискола в `Order`: значение больше `u8` и больше
/// `Order::MAX` отвергается, а не усекается.
fn parse_order(order: usize) -> Result<Order, MapError> {
    let small = u8::try_from(order).map_err(|_| MapError::UnsupportedSize)?;
    Order::new(small).map_err(|_| MapError::UnsupportedSize)
}

impl SystemPageAllocator for UserFrames {
    fn alloc_range(&self, order: usize) -> Result<PhysicalAddress, MapError> {
        let order = parse_order(order)?;
        let frames = order.frames();
        if !self.budget.charge(frames) {
            return Err(MapError::OutOfMemory);
        }
        // Обнуление обязательно: кадр мог принадлежать убитому процессу.
        match self.pager.alloc_zeroed(order) {
            // leak() отдаёт физадрес и снимает с нас обязанность освободить
            // блок: владение переходит к FrameTable, а оттуда — к капу.
            Ok(block) => Ok(PhysicalAddress::new(block.leak())),
            Err(_) => {
                self.budget.refund(frames);
                Err(MapError::OutOfMemory)
            }
        }
    }

    fn free_range(&self, phys: PhysicalAddress, order: usize) -> Result<(), MapError> {
        let order = parse_order(order)?;
        self.pager
            .free_block_at(phys.as_usize(), order)
            .map_err(|_| MapError::NotAligned)?;
        self.budget.refund(order.frames());
        Ok(())
    }

    fn scrub(&self, phys: PhysicalAddress, order: usize) {
        let Ok(order) = parse_order(order) else {
            return;
        };
        let len = order.bytes();
        // SAFETY: кадр выдан этим пулом и покрыт HHDM; диапазон больше никому
        // не принадлежит, поэтому запись в него не задевает чужих данных.
        unsafe { core::ptr::write_bytes(self.pager.virt(phys.as_usize()), 0, len) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_leaves_watermark_to_the_kernel() {
        let b = FrameBudget::new(1000, 100);
        assert_eq!(b.available(), 900);
    }

    #[test]
    fn budget_saturates_when_watermark_exceeds_total() {
        let b = FrameBudget::new(50, 100);
        assert_eq!(b.available(), 0, "отрицательного бюджета не бывает");
        assert!(!b.charge(1));
    }

    #[test]
    fn charge_is_exact_and_refuses_to_oversubscribe() {
        let b = FrameBudget::new(16, 0);
        assert!(b.charge(16));
        assert_eq!(b.available(), 0);
        assert!(!b.charge(1), "сверх бюджета не выдаём");
        assert_eq!(b.available(), 0, "отказ не списывает");
        b.refund(4);
        assert_eq!(b.available(), 4);
        assert!(b.charge(4));
        assert!(!b.charge(1));
    }

    #[test]
    fn concurrent_charges_never_oversubscribe() {
        // ровно столько успешных списаний, сколько кадров в бюджете
        const TOTAL: usize = 500;
        let b = std::sync::Arc::new(FrameBudget::new(TOTAL, 0));
        let ok = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        std::thread::scope(|s| {
            for _ in 0..8 {
                let b = std::sync::Arc::clone(&b);
                let ok = std::sync::Arc::clone(&ok);
                s.spawn(move || {
                    for _ in 0..TOTAL {
                        if b.charge(1) {
                            ok.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!(ok.load(Ordering::Relaxed), TOTAL, "CAS-цикл не должен выдавать лишнее");
        assert_eq!(b.available(), 0);
    }

    #[test]
    fn parse_order_rejects_out_of_range() {
        assert!(parse_order(0).is_ok());
        assert!(parse_order(Order::MAX.get() as usize).is_ok());
        assert!(parse_order(Order::MAX.get() as usize + 1).is_err());
        assert!(parse_order(usize::MAX).is_err(), "усечение в u8 недопустимо");
    }
}
