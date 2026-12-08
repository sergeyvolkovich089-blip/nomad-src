//! Слоты с поколением: реестр объектов ядра, переиспользующий слоты.
//!
//! Правка 2026-12-08. Раньше реестры (кадры, адресные пространства,
//! каналы, очереди) выдавали индексы монотонно и не перевыдавали их:
//! уцелевший кап не должен был начать означать чужой объект (CWE-672).
//! Цена — исчерпание таблицы за время жизни системы (4096 диапазонов
//! кадров на всё время работы).
//!
//! Здесь та же гарантия держится поколением: индекс объекта в
//! `object_id` = слот (младшие [`SLOT_BITS`]) | поколение слота (следующие
//! 24 бита; весь индекс укладывается в 48 бит `object_id`). Освобождение
//! слота поднимает поколение под локом слота, поэтому id прежнего
//! поколения разрешается в отказ — и до, и после того как слот выдан
//! снова.
//!
//! Освобождение автоматическое: [`GenGuard`] запоминает, был ли слот
//! занят, когда его заперли; если при отпускании значение стало `None`,
//! поколение растёт, слот уходит в список свободных. Код реестров
//! пишет `*guard = None`, как и раньше.
//!
//! # Порядок локов
//!
//! Ячейка слота -> список свободных (лист). `claim` берёт список
//! свободных и отпускает его ДО лока ячейки.

use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicUsize, Ordering};

use ksync::{Mutex, MutexGuard};

/// Бит слота в индексе объекта.
pub const SLOT_BITS: u32 = 24;
const SLOT_MASK: usize = (1 << SLOT_BITS) - 1;
/// Маска поколения (24 бита).
pub const GENERATION_MASK: u32 = (1 << 24) - 1;

/// Индекс объекта: слот + поколение.
pub const fn compose(slot: usize, generation: u32) -> usize {
    (slot & SLOT_MASK) | (((generation & GENERATION_MASK) as usize) << SLOT_BITS)
}

/// Слот индекса объекта.
pub const fn slot_of(index: usize) -> usize {
    index & SLOT_MASK
}

/// Поколение индекса объекта.
pub const fn generation_of(index: usize) -> u32 {
    ((index >> SLOT_BITS) as u32) & GENERATION_MASK
}

struct Cell<T> {
    generation: u32,
    value: Option<T>,
}

/// Реестр слотов с поколением.
pub struct GenSlots<T> {
    cells: Vec<Mutex<Cell<T>>>,
    /// Фронтир: сколько слотов когда-либо выдано.
    frontier: AtomicUsize,
    /// Освобождённые слоты (их поколение уже поднято).
    free: Mutex<Vec<usize>>,
}

/// Запертый слот. Разыменовывается в `Option<T>`; освобождение —
/// записать `None` (см. доку модуля).
pub struct GenGuard<'a, T> {
    table: &'a GenSlots<T>,
    slot: usize,
    was_live: bool,
    cell: MutexGuard<'a, Cell<T>>,
}

impl<T> GenGuard<'_, T> {
    /// Индекс объекта слота в ТЕКУЩЕМ поколении.
    pub fn index(&self) -> usize {
        compose(self.slot, self.cell.generation)
    }
}

impl<T> Deref for GenGuard<'_, T> {
    type Target = Option<T>;
    fn deref(&self) -> &Option<T> {
        &self.cell.value
    }
}

impl<T> DerefMut for GenGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Option<T> {
        &mut self.cell.value
    }
}

impl<T> Drop for GenGuard<'_, T> {
    fn drop(&mut self) {
        if self.was_live && self.cell.value.is_none() {
            self.cell.generation = self.cell.generation.wrapping_add(1) & GENERATION_MASK;
            // Лист: список свободных под локом ячейки (порядок модуля).
            // Нет памяти под запись — слот теряется (не алиасинг).
            let mut free = self.table.free.lock();
            if free.try_reserve(1).is_ok() {
                free.push(self.slot);
            }
        }
    }
}

impl<T> GenSlots<T> {
    /// Реестр на `max` одновременно занятых слотов.
    pub fn new(max: usize) -> Self {
        Self {
            cells: (0..max.min(SLOT_MASK + 1))
                .map(|_| Mutex::new(Cell { generation: 0, value: None }))
                .collect(),
            frontier: AtomicUsize::new(0),
            free: Mutex::new(Vec::new()),
        }
    }

    /// Занять свободный слот и запереть его (значение `None`): вызывающий
    /// пишет значение; id — [`GenGuard::index`]. Оставленный пустым слот
    /// просто остаётся свободным... но вне списка: вызывающий обязан
    /// заполнить его.
    pub fn claim(&self) -> Option<GenGuard<'_, T>> {
        let popped = self.free.lock().pop();
        let slot = match popped {
            Some(slot) => slot,
            None => loop {
                let n = self.frontier.load(Ordering::Relaxed);
                if n >= self.cells.len() {
                    return None;
                }
                if self
                    .frontier
                    .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    break n;
                }
            },
        };
        let cell = self.cells[slot].lock();
        debug_assert!(cell.value.is_none(), "выданный слот занят");
        // `was_live = true`: если вызывающий так и не заполнит слот,
        // отпускание вернёт его в список свободных (в новом поколении).
        Some(GenGuard { table: self, slot, was_live: true, cell })
    }

    /// Запереть слот объекта `index`, если его поколение текущее.
    /// Пустой слот текущего поколения тоже отдаётся (значение `None`).
    pub fn lock(&self, index: usize) -> Option<GenGuard<'_, T>> {
        let slot = slot_of(index);
        if slot >= self.frontier.load(Ordering::Acquire) {
            return None;
        }
        let cell = self.cells.get(slot)?.lock();
        if cell.generation != generation_of(index) {
            return None;
        }
        let was_live = cell.value.is_some();
        Some(GenGuard { table: self, slot, was_live, cell })
    }

    /// Обойти занятые слоты (по одному локу за раз).
    pub fn for_each_live(&self, mut f: impl FnMut(&mut GenGuard<'_, T>)) {
        let n = self.frontier.load(Ordering::Acquire);
        for slot in 0..n {
            let cell = self.cells[slot].lock();
            if cell.value.is_none() {
                continue;
            }
            let mut guard = GenGuard { table: self, slot, was_live: true, cell };
            f(&mut guard);
        }
    }

    /// Фронтир (сколько слотов когда-либо выдано).
    pub fn frontier(&self) -> usize {
        self.frontier.load(Ordering::Acquire)
    }

    /// Сколько слотов занято сейчас.
    pub fn live(&self) -> usize {
        self.frontier() - self.free.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vacated_slot_returns_under_a_new_generation() {
        let t: GenSlots<u32> = GenSlots::new(1);
        let old = {
            let mut g = t.claim().unwrap();
            *g = Some(7);
            g.index()
        };
        assert!(t.claim().is_none(), "один слот");
        assert_eq!(*t.lock(old).unwrap(), Some(7));
        *t.lock(old).unwrap() = None;
        assert!(t.lock(old).is_none(), "старое поколение гаснет");
        assert_eq!(t.live(), 0);
        let new = {
            let mut g = t.claim().unwrap();
            *g = Some(9);
            g.index()
        };
        assert_eq!(slot_of(new), slot_of(old));
        assert_ne!(new, old);
        assert!(t.lock(old).is_none(), "старый id не видит нового объекта");
        assert_eq!(*t.lock(new).unwrap(), Some(9));
    }

    #[test]
    fn an_unfilled_claim_frees_the_slot() {
        let t: GenSlots<u32> = GenSlots::new(1);
        drop(t.claim().unwrap());
        assert!(t.claim().is_some(), "слот вернулся");
    }

    #[test]
    fn for_each_live_skips_empty_and_can_vacate() {
        let t: GenSlots<u32> = GenSlots::new(3);
        for v in [1, 2, 3] {
            *t.claim().unwrap() = Some(v);
        }
        t.for_each_live(|g| {
            if **g == Some(2) {
                **g = None;
            }
        });
        let mut seen = Vec::new();
        t.for_each_live(|g| seen.push(g.unwrap()));
        assert_eq!(seen, alloc::vec![1, 3]);
        assert_eq!(t.live(), 2);
    }
}
