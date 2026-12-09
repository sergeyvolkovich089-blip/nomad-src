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

/// One recorded mapping: the range it came from, its length, the
/// frame cap's rights, and whether the mapper pinned it (`MAP_PIN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rec {
    frame: usize,
    len: usize,
    rights: Rights,
    pinned: bool,
}

/// A frame range whose owner is gone (revoked, destroyed or dead) but
/// whose memory still backs mappings that outlived it. It goes back to
/// its pool — and its pages to `group`'s memory quota — when the last
/// of those mappings is unmapped ([`UnmapRegistry::forget`] /
/// [`UnmapRegistry::forget_space`] hand it back to the caller).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Orphan {
    /// Object id of the range.
    pub frame: usize,
    /// The owner's task group, to refund `pages` to (`None`: none).
    pub group: Option<usize>,
    /// Pages the owner's group was charged for the range (`None`: a
    /// seeded range nobody was charged for).
    pub pages: Option<u64>,
}

/// Which mappings outlive the owner's end of a range ([`UnmapRegistry::sweep`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    /// Revoke and destroy: pinned mappings stay, the rest are torn out.
    Pinned,
    /// The owner died: every mapping still recorded stays (its own
    /// address spaces are already forgotten). Mappers keep what they
    /// mapped; the memory goes back when they unmap it or die.
    All,
}

/// What [`UnmapRegistry::sweep`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct Sweep {
    /// Sites taken out of the registry: the caller unmaps them.
    pub torn: Vec<MappingSite>,
    /// Mappings remain: the range is an orphan, the caller must not
    /// release it now.
    pub orphaned: bool,
}

struct Inner {
    /// AS → (va → record).
    spaces: BTreeMap<usize, BTreeMap<usize, Rec>>,
    /// Ranges waiting for their last mapping to go.
    orphans: BTreeMap<usize, Orphan>,
}

impl Inner {
    fn has_sites(&self, frame: usize) -> bool {
        self.spaces.values().any(|b| b.values().any(|r| r.frame == frame))
    }

    /// The orphans among `touched` that no mapping backs any more,
    /// removed from the orphan set.
    fn settle(&mut self, touched: &mut Vec<usize>) -> Vec<Orphan> {
        let mut done = Vec::new();
        if self.orphans.is_empty() {
            return done;
        }
        touched.sort_unstable();
        touched.dedup();
        for &frame in touched.iter() {
            if self.orphans.contains_key(&frame) && !self.has_sites(frame) {
                if let Some(o) = self.orphans.remove(&frame) {
                    done.push(o);
                }
            }
        }
        done
    }
}

/// Реестр производных отображений: object id диапазона → места.
///
/// Внутреннее представление — два вложенных `BTreeMap`
/// «space → va → запись»: прямая проекция «одно место на
/// (AS, va)» следует из `MapError::AlreadyMapped` (VM не даёт
/// двум отображениям пересечься), а расщепление при частичном
/// unmap'е сохраняет точный интервал каждой живой записи.
///
/// Pinned mappings (`MAP_PIN`, 2026-12-09): a server maps a client's
/// session ring once and reads it on every request. If the client's
/// revoke tore that mapping out, the server would fault on its next
/// access — one client could kill any server. A pinned mapping is kept
/// instead; the range becomes an [`Orphan`] and returns to its pool
/// when the mapper unmaps it (session end) or dies.
pub struct UnmapRegistry {
    inner: Mutex<Inner>,
}

impl UnmapRegistry {
    /// Пустой реестр.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                spaces: BTreeMap::new(),
                orphans: BTreeMap::new(),
            }),
        }
    }

    /// Записать производное отображение (после успешного `MEM_MAP`).
    ///
    /// Коллизия по (space, va) означает нарушение инварианта VM
    /// (`AlreadyMapped`): запись замещается, реестр остаётся
    /// консистентным с таблицами страниц.
    pub fn record(&self, frame: usize, space: usize, va: usize, len: usize, rights: Rights) {
        self.record_with(frame, space, va, len, rights, false);
    }

    /// [`Self::record`] with the `MAP_PIN` flag.
    pub fn record_with(
        &self,
        frame: usize,
        space: usize,
        va: usize,
        len: usize,
        rights: Rights,
        pinned: bool,
    ) {
        let mut inner = self.inner.lock();
        inner
            .spaces
            .entry(space)
            .or_default()
            .insert(va, Rec { frame, len, rights, pinned });
    }

    /// Every page in the range must be backed by a live mapping whose
    /// original frame capability allowed the requested permissions.
    pub fn permits(&self, space: usize, va: usize, len: usize, rights: Rights) -> bool {
        let Some(end) = va.checked_add(len) else { return false };
        let inner = self.inner.lock();
        let Some(bucket) = inner.spaces.get(&space) else { return false };
        let mut cursor = va;
        while cursor < end {
            let Some((&start, rec)) = bucket.range(..=cursor).next_back() else {
                return false;
            };
            if start + rec.len <= cursor || !rec.rights.contains(rights) {
                return false;
            }
            cursor = start + rec.len;
        }
        true
    }

    /// Запись кадрового отображения, накрывающая адрес `at` в `space`:
    /// `(начало, длина, права капа кадра)`. Нужна `MEM_PROTECT` для
    /// диапазонов, где кадровые отображения чередуются с анонимной
    /// памятью (её учёт — в процессе, [`crate::anon`]).
    pub fn covering(&self, space: usize, at: usize) -> Option<(usize, usize, Rights)> {
        let inner = self.inner.lock();
        let (&start, rec) = inner.spaces.get(&space)?.range(..=at).next_back()?;
        (start + rec.len > at).then_some((start, rec.len, rec.rights))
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
    ///
    /// Returns the orphans whose last mapping this was: the caller
    /// releases them once the unmap's TLB barrier is confirmed.
    pub fn forget(&self, space: usize, va: usize, len: usize) -> Vec<Orphan> {
        if len == 0 {
            return Vec::new();
        }
        let mut inner = self.inner.lock();
        let Some(bucket) = inner.spaces.get_mut(&space) else { return Vec::new() };
        let lo = va;
        let hi = va.saturating_add(len);
        let mut hit: Vec<(usize, Rec)> = Vec::new();
        // Every record starting below `hi` is checked (no early stop at
        // the first one ending before `lo`): records are disjoint while
        // the VM invariant holds, but a stale overlap must still go.
        for (&rva, rec) in bucket.range(..hi) {
            if rva.saturating_add(rec.len) > lo {
                hit.push((rva, *rec));
            }
        }
        let mut touched = Vec::with_capacity(hit.len());
        for (rva, rec) in hit {
            let rhi = rva.saturating_add(rec.len);
            bucket.remove(&rva);
            touched.push(rec.frame);
            // Остаток слева: [rva, min(rhi, lo))
            let left_end = rhi.min(lo);
            if rva < left_end {
                bucket.insert(rva, Rec { len: left_end - rva, ..rec });
            }
            // Остаток справа: [max(rva, hi), rva+rlen)
            let begin = rva.max(hi);
            if begin < rhi {
                bucket.insert(begin, Rec { len: rhi - begin, ..rec });
            }
        }
        if bucket.is_empty() {
            inner.spaces.remove(&space);
        }
        inner.settle(&mut touched)
    }

    /// Ронять все записи данного AS (teardown kill-каскадом).
    ///
    /// Идемпотентен: повтор для уже очищенного пространства — no-op.
    /// Вызывается ПОСЛЕ `VirtualMemory::teardown`: таблиц владельца
    /// больше нет, записи о его местах — мусор. Returns the orphans
    /// this space was the last to map.
    pub fn forget_space(&self, space: usize) -> Vec<Orphan> {
        let mut inner = self.inner.lock();
        let Some(bucket) = inner.spaces.remove(&space) else { return Vec::new() };
        let mut touched: Vec<usize> = bucket.values().map(|r| r.frame).collect();
        inner.settle(&mut touched)
    }

    /// Изъять ВСЕ места производных отображений диапазона (sweep
    /// ревокации без учёта закрепления). Вызывающий вырывает их из
    /// vspace и возвращает кадры пулу только после.
    pub fn drain_frame(&self, frame: usize) -> Vec<MappingSite> {
        let mut inner = self.inner.lock();
        Self::take(&mut inner, frame, |_| true)
    }

    /// The owner's end of a range (revoke, destroy, death): takes out
    /// the sites `keep` does not protect and, when any remain, records
    /// the range as `orphan` — atomically, so an unmap racing the sweep
    /// cannot slip between "pins remain" and "orphan recorded".
    pub fn sweep(&self, frame: usize, keep: Keep, orphan: Orphan) -> Sweep {
        let mut inner = self.inner.lock();
        let torn = match keep {
            Keep::Pinned => Self::take(&mut inner, frame, |r| !r.pinned),
            Keep::All => Vec::new(),
        };
        let orphaned = inner.has_sites(frame);
        if orphaned {
            inner.orphans.insert(frame, Orphan { frame, ..orphan });
        }
        Sweep { torn, orphaned }
    }

    fn take(inner: &mut Inner, frame: usize, pick: impl Fn(&Rec) -> bool) -> Vec<MappingSite> {
        let mut sites = Vec::new();
        for (space, bucket) in inner.spaces.iter_mut() {
            let hit: Vec<(usize, usize)> = bucket
                .iter()
                .filter(|&(_, r)| r.frame == frame && pick(r))
                .map(|(va, r)| (*va, r.len))
                .collect();
            for (va, len) in hit {
                bucket.remove(&va);
                sites.push(MappingSite { space: *space, va, len });
            }
        }
        inner.spaces.retain(|_, b| !b.is_empty());
        sites
    }

    /// Снимок мест производных отображений диапазона (диагностика
    /// и тесты; sweep не делает — для него есть `drain_frame`).
    pub fn sites_of(&self, frame: usize) -> Vec<MappingSite> {
        let inner = self.inner.lock();
        let mut sites = Vec::new();
        for (space, bucket) in inner.spaces.iter() {
            for (va, rec) in bucket.iter() {
                if rec.frame == frame {
                    sites.push(MappingSite { space: *space, va: *va, len: rec.len });
                }
            }
        }
        sites
    }

    /// Is the range waiting for its last mapping to go?
    pub fn is_orphan(&self, frame: usize) -> bool {
        self.inner.lock().orphans.contains_key(&frame)
    }

    /// Общее число записей (квота-диагностика).
    pub fn total(&self) -> usize {
        self.inner.lock().spaces.values().map(|b| b.len()).sum()
    }

    /// Число зарегистрированных AS (диагностика).
    pub fn spaces(&self) -> usize {
        self.inner.lock().spaces.len()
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

    const ORPHAN: Orphan = Orphan { frame: 0, group: Some(5), pages: Some(2) };

    #[test]
    fn sweep_keeps_pinned_sites_and_orphans_the_range() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 8192, Rights::READ);
        reg.record_with(FRAME, SPACE2, 0x5000_0000, 8192, Rights::READ, true);
        let s = reg.sweep(FRAME, Keep::Pinned, ORPHAN);
        assert_eq!(s.torn, vec![MappingSite { space: SPACE, va: 0x4000_0000, len: 8192 }]);
        assert!(s.orphaned);
        assert!(reg.is_orphan(FRAME));
        // A partial unmap leaves a pinned remainder: still an orphan.
        assert!(reg.forget(SPACE2, 0x5000_0000, 4096).is_empty());
        // The last of it goes: the orphan comes back, with the right frame.
        let done = reg.forget(SPACE2, 0x5000_1000, 4096);
        assert_eq!(done, vec![Orphan { frame: FRAME, group: Some(5), pages: Some(2) }]);
        assert!(!reg.is_orphan(FRAME));
        assert_eq!(reg.total(), 0);
    }

    #[test]
    fn sweep_without_pins_is_a_plain_drain() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 4096, Rights::READ);
        let s = reg.sweep(FRAME, Keep::Pinned, ORPHAN);
        assert_eq!(s.torn.len(), 1);
        assert!(!s.orphaned);
        assert!(!reg.is_orphan(FRAME));
    }

    #[test]
    fn dead_owner_keeps_every_mapping_until_the_mapper_dies() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 4096, Rights::READ);
        reg.record(OTHER, SPACE, 0x4000_1000, 4096, Rights::READ);
        let s = reg.sweep(FRAME, Keep::All, ORPHAN);
        assert!(s.torn.is_empty());
        assert!(s.orphaned);
        let done = reg.forget_space(SPACE);
        assert_eq!(done.len(), 1, "only the orphan comes back, not OTHER");
        assert_eq!(done[0].frame, FRAME);
        // Nothing mapped at all: the range is released at once.
        let s = reg.sweep(OTHER, Keep::All, ORPHAN);
        assert!(!s.orphaned);
        assert!(!reg.is_orphan(OTHER));
    }

    #[test]
    fn forget_visits_only_overlapping_records() {
        let reg = UnmapRegistry::new();
        for i in 0..8usize {
            reg.record(FRAME, SPACE, 0x4000_0000 + i * 0x2000, 0x1000, Rights::READ);
        }
        // Hits records 2 and 3 (0x4000_4000, 0x4000_6000) only.
        reg.forget(SPACE, 0x4000_4000, 0x3000);
        assert_eq!(reg.total(), 6);
        assert!(reg.covering(SPACE, 0x4000_4000).is_none());
        assert!(reg.covering(SPACE, 0x4000_6000).is_none());
        assert!(reg.covering(SPACE, 0x4000_2000).is_some());
        assert!(reg.covering(SPACE, 0x4000_8000).is_some());
    }
}
