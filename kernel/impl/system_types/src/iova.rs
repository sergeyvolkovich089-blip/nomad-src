//! Аллокатор IOVA — шинных адресов устройства за IOMMU.
//!
//! Арена привязана к домену (по одной на устройство: кривой драйвер
//! не может отобрать диапазон у соседа, исчерпание арены одного
//! устройства не мешает другим). Политика — first-fit снизу вверх:
//! младшие адреса уходят первыми (совместимость с 32-битными
//! устройствами), при `free` соседние свободные диапазоны склеиваются,
//! поэтому фрагментация не накапливается при цикле map/unmap.
//!
//! Домену IOMMU передаются готовые адреса — выделение диапазонов это
//! уровень DMA-менеджера ядра (см. `traits::iommu::IommuDomain`).
//!
//! # Память
//!
//! Обе карты — отсортированные массивы. `new`, `reserve` и `alloc`
//! растят их с отказом (`OutOfMemory`) до первого изменения; `free`
//! памяти не просит: место под возвращаемый диапазон занято ещё при его
//! выдаче, поэтому разрыв DMA-мапы не может отказать.

use alloc::vec::Vec;

use crate::fallible;
use crate::traits::iommu::{DmaAddress, IommuError};

/// Арена шинных адресов одного домена IOMMU.
///
/// Инварианты:
/// - `free` — отсортированные попарно непересекающиеся диапазоны
///   `(база, длина)`, соседние склеены;
/// - `live` — выданные диапазоны, тоже по возрастанию базы; не
///   пересекаются ни со `free`, ни между собой;
/// - точка окна `[base, base + len)`, не покрытая ни одним из них,
///   исключена из выдачи ([`Self::reserve`]);
/// - ёмкость `free` не меньше `free.len() + live.len()`: каждый живой
///   диапазон, возвращаясь, добавляет не больше одной записи.
pub struct IovaArena {
    base: u64,
    len: u64,
    free: Vec<(u64, u64)>,
    live: Vec<(u64, u64)>,
}

/// `[base, base + len)` as a pair of ends (the window's own check rules
/// out an overflow for every range the arena holds).
fn end_of((base, len): (u64, u64)) -> u64 {
    base + len
}

fn grow<T>(list: &mut Vec<T>, additional: usize) -> Result<(), IommuError> {
    fallible::reserve(list, additional).map_err(|_| IommuError::OutOfMemory)
}

impl IovaArena {
    /// Арена над окном `[base, base + len)`. Весь окно свободно.
    pub fn new(base: u64, len: u64) -> Result<Self, IommuError> {
        base.checked_add(len).ok_or(IommuError::OutOfRegion)?;
        let mut free = Vec::new();
        if len > 0 {
            grow(&mut free, 1)?;
            free.push((base, len));
        }
        Ok(Self { base, len, free, live: Vec::new() })
    }

    /// Окно арены: (база, размер).
    pub fn window(&self) -> (u64, u64) {
        (self.base, self.len)
    }

    /// Исключить диапазон из выдачи: прошивочный DMA (RMRR, IVMD) или
    /// адреса, которые IOMMU не транслирует. Часть вне окна арены
    /// пропускается — устройство с узкой шиной туда и не дотянется.
    /// Повторяющиеся и пересекающиеся резервирования допустимы: DMAR
    /// может перечислять несколько PCI scopes для одного региона.
    pub fn reserve(&mut self, base: u64, len: u64) -> Result<(), IommuError> {
        let start = base.max(self.base);
        let end = base.saturating_add(len).min(end_of((self.base, self.len)));
        if start >= end {
            return Ok(());
        }
        if self.live.iter().any(|&r| start < end_of(r) && r.0 < end) {
            return Err(IommuError::AlreadyMapped);
        }
        // Один свободный диапазон может распасться на два, остальные
        // только укорачиваются или исчезают.
        let room = self.live.len() + 1;
        grow(&mut self.free, room)?;
        let mut at = self.free.partition_point(|&r| end_of(r) <= start);
        while let Some(&range) = self.free.get(at).filter(|r| r.0 < end) {
            let (first, stop) = (range.0, end_of(range));
            let left = (first < start).then(|| (first, start - first));
            let right = (end < stop).then(|| (end, stop - end));
            match (left, right) {
                (Some(l), Some(r)) => {
                    self.free[at] = l;
                    self.free.insert(at + 1, r);
                    break;
                }
                (Some(l), None) => {
                    self.free[at] = l;
                    at += 1;
                }
                (None, Some(r)) => {
                    self.free[at] = r;
                    break;
                }
                (None, None) => {
                    self.free.remove(at);
                }
            }
        }
        Ok(())
    }

    /// Выдать диапазон длины `len` с выравниванием `align`
    /// (степень двойки). First-fit по возрастанию базы.
    ///
    /// Ошибки: `InvalidLength` (len == 0), `NotAligned` (align не
    /// степень двойки), `OutOfMemory` (в арене нет подходящего
    /// диапазона либо нет памяти под запись о нём — видимый отказ, не
    /// переиспользование чужого; арена не изменилась).
    pub fn alloc(&mut self, len: u64, align: u64) -> Result<DmaAddress, IommuError> {
        if len == 0 {
            return Err(IommuError::InvalidLength);
        }
        if align == 0 || !align.is_power_of_two() {
            return Err(IommuError::NotAligned);
        }

        // Первый свободный диапазон, где выровненное начало + len
        // помещается целиком. Переполнение адресной арифметики
        // трактуется как «диапазон не подходит».
        let (at, start) = self
            .free
            .iter()
            .enumerate()
            .find_map(|(at, &range)| {
                let start = range.0.checked_add(align - 1)? & !(align - 1);
                let stop = start.checked_add(len)?;
                (stop <= end_of(range)).then_some((at, start))
            })
            .ok_or(IommuError::OutOfMemory)?;

        // Память — до первого изменения: запись о выданном, хвост при
        // распиле и место, которое займёт возврат каждого живого.
        grow(&mut self.live, 1)?;
        let room = self.live.len() + 2;
        grow(&mut self.free, room)?;

        // Распил выбранного диапазона: хвост и (при выравнивании)
        // голова остаются свободными.
        let range = self.free[at];
        let (stop, end) = (start + len, end_of(range));
        let head = (start > range.0).then(|| (range.0, start - range.0));
        let tail = (stop < end).then(|| (stop, end - stop));
        match (head, tail) {
            (Some(h), Some(t)) => {
                self.free[at] = h;
                self.free.insert(at + 1, t);
            }
            (Some(one), None) | (None, Some(one)) => self.free[at] = one,
            (None, None) => {
                self.free.remove(at);
            }
        }
        let pos = self.live.partition_point(|r| r.0 < start);
        self.live.insert(pos, (start, len));
        Ok(DmaAddress::new(start as usize))
    }

    /// Вернуть диапазон в арену. Длина восстанавливается по карте
    /// живых диапазонов: double-free и free чужого адреса —
    /// `NotMapped`, состояние арены не портится. Памяти не просит.
    pub fn free(&mut self, addr: DmaAddress) -> Result<(), IommuError> {
        let base = addr.as_usize() as u64;
        let at = self
            .live
            .binary_search_by_key(&base, |r| r.0)
            .map_err(|_| IommuError::NotMapped)?;
        let (_, len) = self.live.remove(at);

        // Склейка с левым соседом (кончается на base) и правым
        // (начинается на base + len).
        let next = self.free.partition_point(|r| r.0 < base);
        let left = next > 0 && end_of(self.free[next - 1]) == base;
        let right = self.free.get(next).filter(|r| r.0 == base + len).map(|r| r.1);
        match (left, right) {
            (true, Some(more)) => {
                self.free[next - 1].1 += len + more;
                self.free.remove(next);
            }
            (true, None) => self.free[next - 1].1 += len,
            (false, Some(more)) => self.free[next] = (base, len + more),
            (false, None) => {
                debug_assert!(self.free.len() < self.free.capacity());
                self.free.insert(next, (base, len));
            }
        }
        Ok(())
    }

    /// Байт выдано сейчас (наблюдаемость).
    pub fn allocated_bytes(&self) -> u64 {
        self.live.iter().map(|r| r.1).sum()
    }

    /// Живых диапазонов (наблюдаемость).
    pub fn live_ranges(&self) -> usize {
        self.live.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KB: u64 = 1024;

    #[test]
    fn reserved_firmware_iova_is_never_allocated() {
        let mut arena = IovaArena::new(0x1000, 0x8000).unwrap();
        arena.reserve(0x3000, 0x2000).unwrap();
        arena.reserve(0x4000, 0x1000).unwrap();
        assert_eq!(arena.alloc(0x2000, 0x1000).unwrap().as_usize(), 0x1000);
        assert_eq!(arena.alloc(0x4000, 0x1000).unwrap().as_usize(), 0x5000);
        assert_eq!(arena.alloc(0x1000, 0x1000), Err(IommuError::OutOfMemory));
    }

    /// A narrow device sees only part of what the platform reserves:
    /// the rest lies beyond its reach and is no reason to refuse it.
    #[test]
    fn a_reservation_is_clipped_to_the_window() {
        let mut arena = IovaArena::new(0x1000, 0x8000).unwrap();
        arena.reserve(0, 0x2000).unwrap();
        arena.reserve(0x8000, 0x10_0000).unwrap();
        arena.reserve(0x20_0000, 0x1000).unwrap();
        arena.reserve(u64::MAX - 0xFFF, 0x1000).unwrap();
        arena.reserve(0x3000, 0).unwrap();
        assert_eq!(arena.free, [(0x2000, 0x6000)]);
        let x = arena.alloc(0x1000, 0x1000).unwrap();
        assert_eq!(arena.reserve(0x2000, 0x800), Err(IommuError::AlreadyMapped));
        arena.free(x).unwrap();
        arena.reserve(0x2000, 0x800).unwrap();
        assert_eq!(arena.free, [(0x2800, 0x5800)]);
    }

    /// Mapping gigabytes walks past the x86 interrupt window: no range
    /// may cover it, whatever its size and alignment.
    #[test]
    fn large_mappings_step_over_the_interrupt_window() {
        const GIB: u64 = 1 << 30;
        const MSI: (u64, u64) = (0xFEE0_0000, 0x10_0000);
        let mut arena = IovaArena::new(0x1000, 1 << 40).unwrap();
        arena.reserve(MSI.0, MSI.1).unwrap();
        for _ in 0..8 {
            let at = arena.alloc(GIB, GIB).unwrap().as_usize() as u64;
            assert!(at + GIB <= MSI.0 || at >= MSI.0 + MSI.1, "{at:#x}");
        }
        // The rest of the fourth gigabyte is still used, up to the window.
        let near = arena.alloc(0x20_0000, 0x20_0000).unwrap().as_usize() as u64;
        assert!(near < MSI.0);
    }

    /// Against a plain model: random allocations, frees and reserves.
    /// Returning a range never asks for memory.
    #[test]
    fn random_operations_agree_with_a_page_map() {
        const PAGES: usize = 256;
        const PAGE: u64 = 0x1000;
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut rnd = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for _ in 0..200 {
            let mut arena = IovaArena::new(PAGE, PAGES as u64 * PAGE).unwrap();
            // Owner of every page: 0 free, 1 reserved, else the range's id.
            let mut map = [0u32; PAGES];
            let mut live: Vec<(u64, usize, usize)> = Vec::new();
            for step in 0..200u32 {
                match rnd(8) {
                    0 => {
                        let (at, n) = (rnd(PAGES as u64) as usize, rnd(6) as usize + 1);
                        let n = n.min(PAGES - at);
                        let busy = map[at..at + n].iter().any(|&o| o > 1);
                        let r = arena.reserve(PAGE + at as u64 * PAGE, n as u64 * PAGE);
                        assert_eq!(r.is_err(), busy);
                        if !busy {
                            map[at..at + n].fill(1);
                        }
                    }
                    1..=4 => {
                        let (n, align) = (rnd(9) as usize + 1, 1usize << rnd(4));
                        // Bus pages count from 1: the window starts there.
                        let want = (0..PAGES).find(|&at| {
                            (at + 1) % align == 0
                                && at + n <= PAGES
                                && map[at..at + n].iter().all(|&o| o == 0)
                        });
                        let got = arena.alloc(n as u64 * PAGE, align as u64 * PAGE);
                        match want {
                            None => assert_eq!(got, Err(IommuError::OutOfMemory)),
                            Some(at) => {
                                let base = got.unwrap().as_usize() as u64;
                                assert_eq!(base, PAGE + at as u64 * PAGE, "first fit");
                                map[at..at + n].fill(step + 2);
                                live.push((base, at, n));
                            }
                        }
                    }
                    _ if live.is_empty() => {}
                    _ => {
                        let (base, at, n) = live.swap_remove(rnd(live.len() as u64) as usize);
                        let room = arena.free.capacity();
                        arena.free(DmaAddress::new(base as usize)).unwrap();
                        assert_eq!(arena.free.capacity(), room, "free must not allocate");
                        map[at..at + n].fill(0);
                    }
                }
                let idle = map.iter().filter(|&&o| o == 0).count() as u64;
                assert_eq!(arena.free.iter().map(|r| r.1).sum::<u64>(), idle * PAGE);
                assert!(arena.free.windows(2).all(|w| end_of(w[0]) < w[1].0), "sorted and merged");
            }
        }
    }

    /// No memory for the bookkeeping is a refusal that changes nothing.
    #[test]
    fn a_refused_allocation_leaves_the_arena_alone() {
        for successes in 0..4 {
            let mut arena = IovaArena::new(0x1000, 0x10_0000).unwrap();
            fallible::fail_growth_after(successes);
            // The arrays grow several entries at a time: until one has to.
            let mut n = 0;
            while arena.alloc(0x1000, 0x1000).is_ok() {
                n += 1;
            }
            assert!(n < 32, "the refusal came from the bookkeeping");
            assert_eq!((arena.live_ranges(), arena.free.len()), (n, 1));
            assert_eq!(arena.free[0].0, (n as u64 + 1) * 0x1000);
            assert_eq!(arena.alloc(0x1000, 0x1000).unwrap().as_usize(), (n + 1) * 0x1000);
        }
    }

    #[test]
    fn alloc_free_roundtrip_restores_window() {
        let mut a = IovaArena::new(0x1000, 64 * KB).unwrap();
        let x = a.alloc(16 * KB, KB).expect("alloc");
        assert_eq!(x.as_usize(), 0x1000);
        assert_eq!(a.allocated_bytes(), 16 * KB);
        a.free(x).expect("free");
        assert_eq!(a.allocated_bytes(), 0);
        // Вся арена снова одним куском: максимальный запрос проходит
        let whole = a.alloc(64 * KB, KB).expect("coalesced back");
        assert_eq!(whole.as_usize(), 0x1000);
    }

    #[test]
    fn alignment_and_split_keep_remainders() {
        // База 0x1000 не выровнена на 8 KiB: запрос поднимет начало
        let mut a = IovaArena::new(0x1000, 16 * KB).unwrap();
        let x = a.alloc(3 * KB, 8 * KB).expect("alloc");
        assert_eq!(x.as_usize(), 0x2000);
        // Головная дырка [0x1000, 0x2000), хвост [0x2C00, 0x5000)
        let y = a.alloc(KB, KB).expect("head hole reused");
        assert_eq!(y.as_usize(), 0x1000);
        let z = a.alloc(KB, KB).expect("head hole remainder");
        assert_eq!(z.as_usize(), 0x1400);
        assert_eq!(a.live_ranges(), 3);
        for addr in [x, y, z] {
            a.free(addr).expect("free");
        }
        assert_eq!(a.live_ranges(), 0);
        assert_eq!(a.free.len(), 1, "всё склеилось обратно в окно");
        let whole = a.alloc(16 * KB, KB).expect("no fragmentation");
        assert_eq!(whole.as_usize(), 0x1000);
    }

    #[test]
    fn coalescing_merges_neighbors_in_any_order() {
        let mut a = IovaArena::new(0x1000, 12 * KB).unwrap();
        let x = a.alloc(4 * KB, KB).expect("x");
        let y = a.alloc(4 * KB, KB).expect("y");
        let z = a.alloc(4 * KB, KB).expect("z");
        // Крайние, потом средний: склейка должна собрать всё окно
        a.free(x).expect("free x");
        a.free(z).expect("free z");
        a.free(y).expect("free y");
        assert_eq!(a.free.len(), 1, "соседи склеены в один диапазон");
        let whole = a.alloc(12 * KB, KB).expect("no fragmentation");
        assert_eq!(whole.as_usize(), 0x1000);
    }

    #[test]
    fn double_free_and_foreign_free_rejected() {
        let mut a = IovaArena::new(0x1000, 8 * KB).unwrap();
        let x = a.alloc(4 * KB, KB).expect("x");
        a.free(x).expect("first free");
        assert_eq!(a.free(x), Err(IommuError::NotMapped), "double free");
        assert_eq!(
            a.free(DmaAddress::new(0x4000)),
            Err(IommuError::NotMapped),
            "чужой/невыданный адрес"
        );
        // Состояние не испорчено: полный объём доступен
        let whole = a.alloc(8 * KB, KB).expect("arena intact");
        assert_eq!(whole.as_usize(), 0x1000);
    }

    #[test]
    fn exhaustion_is_visible_not_silent() {
        let mut a = IovaArena::new(0x1000, 4 * KB).unwrap();
        let x = a.alloc(4 * KB, KB).expect("exact fit");
        assert_eq!(a.alloc(KB, KB), Err(IommuError::OutOfMemory));
        assert_eq!(a.alloc(0, KB), Err(IommuError::InvalidLength));
        assert_eq!(a.alloc(KB, 0), Err(IommuError::NotAligned));
        assert_eq!(a.alloc(KB, 3), Err(IommuError::NotAligned));
        a.free(x).expect("free");
        assert!(a.alloc(KB, KB).is_ok());
    }

    #[test]
    fn first_fit_takes_lowest_suitable_range() {
        // Окно [0x1000, 0x3400): 9 KiB
        let mut a = IovaArena::new(0x1000, 9 * KB).unwrap();
        let x = a.alloc(2 * KB, KB).expect("x");
        let y = a.alloc(2 * KB, KB).expect("y");
        let z = a.alloc(2 * KB, KB).expect("z");
        assert_eq!(x.as_usize(), 0x1000);
        a.free(x).expect("free x"); // дырка [0x1000, 0x1800)
        a.free(z).expect("free z"); // дырка [0x2000, 0x2800)
        // 2 KiB входят в обе — first-fit берёт младшую
        let s = a.alloc(2 * KB, KB).expect("small");
        assert_eq!(s.as_usize(), 0x1000);
        // 3 KiB: младшая дырка занята s, средняя [0x2000, 0x2800) при
        // free(z) склеилась с хвостом [0x2800, 0x3400) → единый 3 KiB
        let m = a.alloc(3 * KB, KB).expect("medium");
        assert_eq!(m.as_usize(), 0x2000);
        let _ = y;
    }

    #[test]
    fn overflow_request_is_rejected_not_panic() {
        // Окно при самом крае адресного пространства, выровненное:
        // [u64::MAX - KB + 1, u64::MAX)
        let mut a = IovaArena::new(u64::MAX - KB + 1, KB - 1).unwrap();
        // Запрос с переполнением суммы — отказ, не паника
        assert_eq!(
            a.alloc(u64::MAX, 2),
            Err(IommuError::OutOfMemory),
            "len перекрывает всё"
        );
        let tail = a.alloc(KB - 1, 2).expect("хвост у края окна");
        assert_eq!(tail.as_usize() as u64, u64::MAX - KB + 1);
    }
}
