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

use alloc::collections::BTreeMap;

use crate::traits::iommu::{DmaAddress, IommuError};

/// Арена шинных адресов одного домена IOMMU.
///
/// Инварианты:
/// - `free` — отсортированные попарно непересекающиеся диапазоны
///   (база → длина), соседние склеены;
/// - `live` — выданные диапазоны, не пересекающиеся ни со `free`,
///   ни между собой;
/// - каждая точка окна `[base, base + len)` покрыта ровно одним
///   диапазоном одного из двух отображений.
pub struct IovaArena {
    base: u64,
    len: u64,
    free: BTreeMap<u64, u64>,
    live: BTreeMap<u64, u64>,
}

impl IovaArena {
    /// Арена над окном `[base, base + len)`. Весь окно свободно.
    pub fn new(base: u64, len: u64) -> Self {
        let mut free = BTreeMap::new();
        if len > 0 {
            free.insert(base, len);
        }
        Self {
            base,
            len,
            free,
            live: BTreeMap::new(),
        }
    }

    /// Окно арены: (база, размер).
    pub fn window(&self) -> (u64, u64) {
        (self.base, self.len)
    }

    /// Исключить прошивочный DMA-диапазон из обычной выдачи IOVA.
    /// Повторяющиеся и пересекающиеся резервирования допустимы: DMAR
    /// может перечислять несколько PCI scopes для одного региона.
    pub fn reserve(&mut self, base: u64, len: u64) -> Result<(), IommuError> {
        let end = base.checked_add(len).ok_or(IommuError::OutOfRegion)?;
        let window_end = self.base.checked_add(self.len).ok_or(IommuError::OutOfRegion)?;
        if len == 0 || base < self.base || end > window_end {
            return Err(IommuError::OutOfRegion);
        }
        if self.live.iter().any(|(&start, &size)| base < start + size && start < end) {
            return Err(IommuError::AlreadyMapped);
        }
        let overlaps: alloc::vec::Vec<(u64, u64)> = self.free
            .range(..end)
            .filter_map(|(&start, &size)| (base < start + size).then_some((start, size)))
            .collect();
        for (start, size) in overlaps {
            self.free.remove(&start);
            let stop = start + size;
            if start < base {
                self.free.insert(start, base - start);
            }
            if end < stop {
                self.free.insert(end, stop - end);
            }
        }
        Ok(())
    }

    /// Выдать диапазон длины `len` с выравниванием `align`
    /// (степень двойки). First-fit по возрастанию базы.
    ///
    /// Ошибки: `InvalidLength` (len == 0), `NotAligned` (align не
    /// степень двойки), `OutOfMemory` (в арене нет подходящего
    /// диапазона — видимый отказ, не переиспользование чужого).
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
        let mut chosen: Option<(u64, u64, u64)> = None; // (fbase, flen, start)
        for (&fbase, &flen) in self.free.iter() {
            let end = match fbase.checked_add(flen) {
                Some(e) => e,
                None => continue,
            };
            let start = match fbase.checked_add(align - 1) {
                Some(s) => s & !(align - 1),
                None => continue,
            };
            let stop = match start.checked_add(len) {
                Some(s) => s,
                None => continue,
            };
            if start >= fbase && stop <= end {
                chosen = Some((fbase, flen, start));
                break;
            }
        }
        let Some((fbase, flen, start)) = chosen else {
            return Err(IommuError::OutOfMemory);
        };

        // Распил выбранного диапазона: хвост и (при выравнивании)
        // голова возвращаются в free.
        self.free.remove(&fbase);
        let end = fbase + flen;
        let stop = start + len;
        if stop < end {
            self.free.insert(stop, end - stop);
        }
        if start > fbase {
            self.free.insert(fbase, start - fbase);
        }
        self.live.insert(start, len);
        Ok(DmaAddress::new(start as usize))
    }

    /// Вернуть диапазон в арену. Длина восстанавливается по карте
    /// живых диапазонов: double-free и free чужого адреса —
    /// `NotMapped`, состояние арены не портится.
    pub fn free(&mut self, addr: DmaAddress) -> Result<(), IommuError> {
        let base = addr.as_usize() as u64;
        let Some(len) = self.live.remove(&base) else {
            return Err(IommuError::NotMapped);
        };

        // Склейка с левым соседом (кончается на base) и правым
        // (начинается на base + len).
        let (mut new_base, mut new_len) = (base, len);
        if let Some((&pb, &pl)) = self.free.range(..new_base).next_back()
            && pb.checked_add(pl) == Some(new_base)
        {
            new_base = pb;
            new_len += pl;
            self.free.remove(&pb);
        }
        if let Some((&nb, &nl)) = self.free.range(new_base + new_len..).next()
            && new_base.checked_add(new_len) == Some(nb)
        {
            new_len += nl;
            self.free.remove(&nb);
        }
        self.free.insert(new_base, new_len);
        Ok(())
    }

    /// Байт выдано сейчас (наблюдаемость).
    pub fn allocated_bytes(&self) -> u64 {
        self.live.values().sum()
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
        let mut arena = IovaArena::new(0x1000, 0x8000);
        arena.reserve(0x3000, 0x2000).unwrap();
        arena.reserve(0x4000, 0x1000).unwrap();
        assert_eq!(arena.alloc(0x2000, 0x1000).unwrap().as_usize(), 0x1000);
        assert_eq!(arena.alloc(0x4000, 0x1000).unwrap().as_usize(), 0x5000);
        assert_eq!(arena.alloc(0x1000, 0x1000), Err(IommuError::OutOfMemory));
    }

    #[test]
    fn alloc_free_roundtrip_restores_window() {
        let mut a = IovaArena::new(0x1000, 64 * KB);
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
        let mut a = IovaArena::new(0x1000, 16 * KB);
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
        let mut a = IovaArena::new(0x1000, 12 * KB);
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
        let mut a = IovaArena::new(0x1000, 8 * KB);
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
        let mut a = IovaArena::new(0x1000, 4 * KB);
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
        let mut a = IovaArena::new(0x1000, 9 * KB);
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
        let mut a = IovaArena::new(u64::MAX - KB + 1, KB - 1);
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
