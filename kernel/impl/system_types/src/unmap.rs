//! Unmap-реестр производных отображений (план §3.3, шаг 14).
//!
//! Реестр отвечает на единственный вопрос ревокации: **куда легли
//! отображения, производные от капа диапазона кадров**. `MEM_MAP`
//! записывает место (AS, va, len) за object id диапазона; отзыв
//! владения живому процессу — `CAP_REVOKE` — снимает все записи
//! диапазона и вырывает отображения из чужих vspace ДО возврата
//! кадров пулу. Без реестра отзыв возвращал в пул кадры, которые
//! чужие адресные пространства всё ещё держали в PTE: доступ к
//! освобожденной памяти после `free` (та же катастрофа, что
//! CWE-401, только на уровне MMU).
//!
//! # Почему реестр — плоский, а не дерево дериваций
//!
//! CDT исключён из модели (решение 2026-12-01, план 3.3): глубина
//! делегации ≤ 2 вырождает дерево в звезду «init → держатели», и
//! глобальный sweep по object id покрывает её целиком. Реестр
//! хранит ровно то, что нужно sweep'у: места отображений — без
//! родителей, бейджей и прав (права уже проверены в момент map,
//! «enforcement — в MMU, не в сисколлах», план 3.6.1).
//!
//! # Атомарность против ревокации
//!
//! Запись (`record`) и дренаж (`drain_frame`) вызываются под
//! серий-локом деривации `DERIVATION_LOCK` (system_impl): `MEM_MAP`
//! держит лок вокруг пары «map → record», `CAP_REVOKE` — вокруг
//! «drain → unmap». Поэтому между materialизацией производной и её
//! учётом нет окна, в котором revoke мог бы пропустить отображение.
//! Сам реестр лочит только собственный `Mutex` (листовой лок): порядок
//! «DERIVATION_LOCK → ячейка процесса → реестр» инверсий не даёт.
//!
//! # Гигиена
//!
//! * `MEM_UNMAP` вычёркивает/расщепляет записи подinterval'а
//!   (`forget`) — реестр не накапливает мёртвые места.
//! * Teardown AS (kill-каскад) роняет ведро пространства целиком
//!   (`forget_space`): таблицы владельца разобраны — отображениям
//!   некому жить, и sweep не будет искать мёртвые AS.
//! * Отображения, производные от капа, живущего в другом процессе
//!   (REF держателя), переживают смерть держателя капа — их снимает
//!   собственный kill-path держателя или отзыв владельца диапазона.
//!
//! Индексы (object id диапазона, object id AS) несут поколение слота
//! (см. [`crate::gen_slots`]): переиспользованный слот получает новый
//! id, поэтому числовые ключи не могут начать означать чужой объект.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use ksync::Mutex;
use crate::capability::Rights;

/// Место производного отображения: куда диапазон лёг.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappingSite {
    /// Object id AS, в котором лежит отображение.
    pub space: usize,
    /// Виртуальный адрес начала (выровнен на гранулярность map'а).
    pub va: usize,
    /// Длина отображения в байтах (кратна ей же).
    pub len: usize,
}

/// Реестр производных отображений: object id диапазона → места.
///
/// Внутреннее представление — два вложенных `BTreeMap`
/// «space → va → (frame, len)»: прямая проекция «одно место на
/// (AS, va)» следует из `MapError::AlreadyMapped` (VM не даёт
/// двум отображениям пересечься), а расщепление при частичном
/// unmap'е сохраняет точный интервал каждой живой записи.
pub struct UnmapRegistry {
    /// AS → (va → (object id диапазона, длина, права кадра)).
    entries: Mutex<BTreeMap<usize, BTreeMap<usize, (usize, usize, Rights)>>>,
}

impl UnmapRegistry {
    /// Пустой реестр.
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Записать производное отображение (после успешного `MEM_MAP`).
    ///
    /// Коллизия по (space, va) означает нарушение инварианта VM
    /// (`AlreadyMapped`): запись замещается, реестр остаётся
    /// консистентным с таблицами страниц.
    pub fn record(&self, frame: usize, space: usize, va: usize, len: usize, rights: Rights) {
        let mut map = self.entries.lock();
        map.entry(space).or_default().insert(va, (frame, len, rights));
    }

    /// Every page in the range must be backed by a live mapping whose
    /// original frame capability allowed the requested permissions.
    pub fn permits(&self, space: usize, va: usize, len: usize, rights: Rights) -> bool {
        let Some(end) = va.checked_add(len) else { return false };
        let map = self.entries.lock();
        let Some(bucket) = map.get(&space) else { return false };
        let mut cursor = va;
        while cursor < end {
            let Some((&start, &(_, mapped_len, allowed))) = bucket.range(..=cursor).next_back() else {
                return false;
            };
            if start + mapped_len <= cursor || !allowed.contains(rights) {
                return false;
            }
            cursor = start + mapped_len;
        }
        true
    }

    /// Запись кадрового отображения, накрывающая адрес `at` в `space`:
    /// `(начало, длина, права капа кадра)`. Нужна `MEM_PROTECT` для
    /// диапазонов, где кадровые отображения чередуются с анонимной
    /// памятью (её учёт — в процессе, [`crate::anon`]).
    pub fn covering(&self, space: usize, at: usize) -> Option<(usize, usize, Rights)> {
        let map = self.entries.lock();
        let (&start, &(_, len, rights)) = map.get(&space)?.range(..=at).next_back()?;
        (start + len > at).then_some((start, len, rights))
    }

    /// Вычеркнуть отображения, пересекающие `[va, va + len)` (после
    /// успешного `MEM_UNMAP`).
    ///
    /// Частичный unmap расщепляет задетые записи: остатки слева/справа
    /// от вырванного интервала остаются в реестре с точными длинами —
    /// sweep владельца диапазона позже вырвет именно их, а не диапазон,
    /// которого в таблицах уже нет.
    ///
    /// Пересечение «ноль длины» ничего не вычёркивает; неизвестное
    /// пространство/адрес — no-op.
    pub fn forget(&self, space: usize, va: usize, len: usize) {
        if len == 0 {
            return;
        }
        let mut map = self.entries.lock();
        let Some(bucket) = map.get_mut(&space) else { return };
        let lo = va;
        let hi = va.saturating_add(len);
        // Снимок записей: интервалы сравниваются по значению, а не по
        // заимствованиям из того же ведра, которое предстоит мутировать.
        let recs: Vec<(usize, usize)> = bucket.iter().map(|(&v, &(_, l, _))| (v, l)).collect();
        for (rva, rlen) in recs {
            let rhi = rva.saturating_add(rlen);
            // Ноль пересечения — запись не задета.
            if rva >= hi || lo >= rhi {
                continue;
            }
            let Some((frame, _, rights)) = bucket.remove(&rva) else { continue };
            // Остаток слева: [rva, min(rhi, lo))
            let left_end = rhi.min(lo);
            if rva < left_end {
                bucket.insert(rva, (frame, left_end - rva, rights));
            }
            // Остаток справа: [max(rva, hi), rva+rlen)
            let begin = rva.max(hi);
            if begin < rhi {
                bucket.insert(begin, (frame, rhi - begin, rights));
            }
        }
        if bucket.is_empty() {
            map.remove(&space);
        }
    }

    /// Ронять все записи данного AS (teardown kill-каскадом).
    ///
    /// Идемпотентен: повтор для уже очищенного пространства — no-op.
    /// Вызывается ПОСЛЕ `VirtualMemory::teardown`: таблиц владельца
    /// больше нет, записи о его местах — мусор.
    pub fn forget_space(&self, space: usize) {
        self.entries.lock().remove(&space);
    }

    /// Изъять ВСЕ места производных отображений диапазона (sweep
    /// ревокации). Вызывающий вырывает их из vspace и возвращает
    /// кадры пулу только после.
    ///
    /// Полный проход по реестру — цена отсутствия дерева дериваций
    /// (план 3.3): revoke редок, «дорого, но редко — и это
    /// единственный способ вернуть ресурс, который уже отдали».
    pub fn drain_frame(&self, frame: usize) -> Vec<MappingSite> {
        let mut map = self.entries.lock();
        let mut sites = Vec::new();
        for (space, bucket) in map.iter_mut() {
            let hit: Vec<usize> = bucket
                .iter()
                .filter(|&(_, &(f, _, _))| f == frame)
                .map(|(va, _)| *va)
                .collect();
            for va in hit {
                let Some(&(_, len, _)) = bucket.get(&va) else { continue };
                bucket.remove(&va);
                sites.push(MappingSite {
                    space: *space,
                    va,
                    len,
                });
            }
        }
        map.retain(|_, b| !b.is_empty());
        sites
    }

    /// Снимок мест производных отображений диапазона (диагностика
    /// и тесты; sweep не делает — для него есть `drain_frame`).
    pub fn sites_of(&self, frame: usize) -> Vec<MappingSite> {
        let map = self.entries.lock();
        let mut sites = Vec::new();
        for (space, bucket) in map.iter() {
            for (va, &(f, len, _)) in bucket.iter() {
                if f == frame {
                    sites.push(MappingSite {
                        space: *space,
                        va: *va,
                        len,
                    });
                }
            }
        }
        sites
    }

    /// Общее число записей (квота-диагностика).
    pub fn total(&self) -> usize {
        self.entries
            .lock()
            .values()
            .map(|b| b.len())
            .sum()
    }

    /// Число зарегистрированных AS (диагностика).
    pub fn spaces(&self) -> usize {
        self.entries.lock().len()
    }
}

impl Default for UnmapRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn protecting_a_shared_frame_preserves_its_capability_rights() {
        let reg = UnmapRegistry::new();
        let read = Rights::READ;
        let write = read.union(Rights::WRITE);
        let execute = read.union(Rights::EXEC);
        reg.record(1, 2, 0x1000, 0x3000, execute);
        assert!(reg.permits(2, 0x1000, 0x3000, read));
        assert!(reg.permits(2, 0x1000, 0x3000, execute));
        assert!(!reg.permits(2, 0x1000, 0x3000, write));
        reg.forget(2, 0x2000, 0x1000);
        assert!(!reg.permits(2, 0x1000, 0x3000, read));
        assert!(!reg.permits(2, 0x3000, 0x1000, write));
        reg.record(2, 2, 0x2000, 0x1000, write);
        assert!(reg.permits(2, 0x1000, 0x3000, read));
        assert!(!reg.permits(2, 0x1000, 0x3000, execute));
    }


    const FRAME: usize = 0x6000_0001;
    const OTHER: usize = 0x6000_0002;
    const SPACE: usize = 0x7000_0001;
    const SPACE2: usize = 0x7000_0002;

    #[test]
    fn record_then_drain_returns_site_and_empties() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 8192, Rights::READ);
        reg.record(OTHER, SPACE, 0x5000_0000, 4096, Rights::READ);
        assert_eq!(reg.total(), 2);
        assert_eq!(
            reg.sites_of(FRAME),
            vec![MappingSite {
                space: SPACE,
                va: 0x4000_0000,
                len: 8192
            }]
        );
        assert_eq!(
            reg.drain_frame(FRAME),
            vec![MappingSite {
                space: SPACE,
                va: 0x4000_0000,
                len: 8192
            }],
            "drain снимает ровно записи диапазона, чужие не трогает"
        );
        assert!(reg.sites_of(FRAME).is_empty(), "повторный drain пуст");
        assert_eq!(reg.total(), 1, "запись чужого диапазона жива");
    }

    #[test]
    fn record_colliding_site_replaces() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 4096, Rights::READ);
        reg.record(OTHER, SPACE, 0x4000_0000, 8192, Rights::READ);
        assert_eq!(
            reg.sites_of(OTHER),
            vec![MappingSite {
                space: SPACE,
                va: 0x4000_0000,
                len: 8192
            }],
            "коллизия (AS, va) замещается последней записью"
        );
        assert_eq!(reg.total(), 1);
    }

    #[test]
    fn forget_exact_range_removes_record() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 16384, Rights::READ);
        reg.forget(SPACE, 0x4000_0000, 16384);
        assert_eq!(reg.total(), 0);
        assert!(reg.sites_of(FRAME).is_empty());
    }

    #[test]
    fn forget_partial_range_splits_remainders() {
        let reg = UnmapRegistry::new();
        // Запись [0x4000_0000, +0x8000). Вырываем середину [0x4000_1000, +0x4000).
        reg.record(FRAME, SPACE, 0x4000_0000, 0x8000, Rights::READ);
        reg.forget(SPACE, 0x4000_1000, 0x4000);
        let sites = reg.sites_of(FRAME);
        assert_eq!(sites.len(), 2, "левый и правый остатки живут отдельно");
        // Левый: [0x4000_0000, 0x4000_1000)
        assert_eq!(
            sites[0],
            MappingSite {
                space: SPACE,
                va: 0x4000_0000,
                len: 0x1000
            }
        );
        // Правый: [0x4000_5000, 0x4000_8000)
        assert_eq!(
            sites[1],
            MappingSite {
                space: SPACE,
                va: 0x4000_5000,
                len: 0x3000
            }
        );
    }

    #[test]
    fn forget_unmapped_or_foreign_space_is_noop() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 4096, Rights::READ);
        // Чужое пространство/несоседний интервал/нулевая длина — тишина.
        reg.forget(SPACE2, 0x4000_0000, 4096);
        reg.forget(SPACE, 0x6000_0000, 4096);
        reg.forget(SPACE, 0x4000_0000, 0);
        assert_eq!(reg.total(), 1);
        // Касание краем (ноль пересечения) не вычёркивает.
        reg.forget(SPACE, 0x4000_1000, 4096);
        assert_eq!(reg.total(), 1, "интервалы с нулевым пересечением не задеты");
    }

    #[test]
    fn forget_covering_range_drops_all_splits() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 4096, Rights::READ);
        reg.record(OTHER, SPACE, 0x4000_1000, 4096, Rights::READ);
        reg.forget(SPACE, 0x4000_0000, 0x2000);
        assert_eq!(reg.total(), 0, "накрывающий интервал вычёркивает оба места");
    }

    #[test]
    fn forget_space_drops_whole_bucket_only() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 4096, Rights::READ);
        reg.record(FRAME, SPACE2, 0x4000_0000, 4096, Rights::READ);
        reg.forget_space(SPACE);
        assert_eq!(reg.spaces(), 1);
        assert_eq!(
            reg.sites_of(FRAME),
            vec![MappingSite {
                space: SPACE2,
                va: 0x4000_0000,
                len: 4096
            }]
        );
        reg.forget_space(SPACE);
        assert_eq!(reg.spaces(), 1, "идемпотентен: повтор — no-op");
    }

    #[test]
    fn drain_frame_spans_spaces_and_clears_buckets() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 4096, Rights::READ);
        reg.record(FRAME, SPACE2, 0x5000_0000, 8192, Rights::READ);
        let drained = reg.drain_frame(FRAME);
        assert_eq!(drained.len(), 2);
        assert!(drained.iter().any(|s| s.space == SPACE && s.va == 0x4000_0000));
        assert!(drained.iter().any(|s| s.space == SPACE2 && s.va == 0x5000_0000));
        assert_eq!(reg.total(), 0);
        assert_eq!(reg.spaces(), 0, "пустые вёдра не живут");
    }
}
