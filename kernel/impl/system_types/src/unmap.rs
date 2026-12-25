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
//! `MEM_MAP` holds the range's object lock ([`crate::objlock`]; until
//! 2026-12-09 one global `DERIVATION_LOCK`) around "resolve → map →
//! record"; the owner's end of the range (revoke, destroy, death)
//! takes the same lock while it makes the range unresolvable (owner
//! record and references gone) and only then sweeps. Поэтому между
//! materialизацией производной и её учётом нет окна, в котором revoke
//! мог бы пропустить отображение. The registry's own locks are shards
//! (see [`UnmapRegistry`]), leaf locks: order "object locks → process
//! cell → space shard → frame shard".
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

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use ksync::Mutex;
use crate::capability::Rights;
use crate::traits::vm::MapError;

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

/// Records of one address space. They live in the kernel's heap and nobody
/// is charged for them: without a limit a program with one frame could map
/// it again and again until the heap is empty for everybody.
pub const MAX_SITES: usize = 65_536;

/// Shards of the per-space record maps and of the per-frame index
/// (powers of two). Map/unmap of different address spaces and frames
/// take different shard locks (2026-12-09: the registry had one lock,
/// taken by every MEM_MAP, MEM_UNMAP batch and MEM_PROTECT run).
const SPACE_SHARDS: usize = 32;
const FRAME_SHARDS: usize = 32;

/// AS → (va → record).
type Spaces = BTreeMap<usize, BTreeMap<usize, Rec>>;

/// The per-frame index: where the range is mapped, and its orphan
/// record once its owner is gone.
#[derive(Default)]
struct FrameEntry {
    /// `(space, va)` of every record of the range.
    sites: BTreeSet<(usize, usize)>,
    /// Set while the range waits for its last mapping to go.
    orphan: Option<Orphan>,
}

type Frames = BTreeMap<usize, FrameEntry>;

#[repr(align(64))]
struct SpaceShard(Mutex<Spaces>);

#[repr(align(64))]
struct FrameShard(Mutex<Frames>);

fn shard_of(id: usize, shards: usize) -> usize {
    let h = (id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (h >> (64 - shards.trailing_zeros())) as usize
}

/// Реестр производных отображений: object id диапазона → места.
///
/// Внутреннее представление — «space → va → запись» (прямая проекция
/// «одно место на (AS, va)» следует из `MapError::AlreadyMapped`: VM
/// не даёт двум отображениям пересечься; расщепление при частичном
/// unmap'е сохраняет точный интервал каждой живой записи), sharded by
/// space, plus an index «frame → sites + orphan», sharded by frame.
/// A revoke reads its range's sites from the index instead of scanning
/// every record of every address space.
///
/// # Locking
///
/// Order: space shard → frame shard (never the reverse). Every change
/// of a space's records updates the index while the space shard is
/// still held, so anyone holding a space shard sees records and index
/// agree for that space. A sweep reads the index, drops it, then takes
/// the space shards one at a time and re-checks each record; the
/// orphan decision is made under the frame shard, where unmaps
/// decrement — so "pins remain → orphan recorded" and "last pin
/// unmapped → orphan returned" cannot both miss each other.
///
/// Atomicity against concurrent maps of the SAME range is not the
/// registry's job: callers hold the range's object lock
/// ([`crate::objlock`]) around "map → record" and around the owner's
/// end of the range.
///
/// Pinned mappings (`MAP_PIN`, 2026-12-09): a server maps a client's
/// session ring once and reads it on every request. If the client's
/// revoke tore that mapping out, the server would fault on its next
/// access — one client could kill any server. A pinned mapping is kept
/// instead; the range becomes an [`Orphan`] and returns to its pool
/// when the mapper unmaps it (session end) or dies.
pub struct UnmapRegistry {
    spaces: [SpaceShard; SPACE_SHARDS],
    frames: [FrameShard; FRAME_SHARDS],
}

impl UnmapRegistry {
    /// Пустой реестр.
    pub fn new() -> Self {
        Self {
            spaces: core::array::from_fn(|_| SpaceShard(Mutex::new(BTreeMap::new()))),
            frames: core::array::from_fn(|_| FrameShard(Mutex::new(BTreeMap::new()))),
        }
    }

    fn space_shard(&self, space: usize) -> &Mutex<Spaces> {
        &self.spaces[shard_of(space, SPACE_SHARDS)].0
    }

    fn frame_shard(&self, frame: usize) -> &Mutex<Frames> {
        &self.frames[shard_of(frame, FRAME_SHARDS)].0
    }

    /// Index: `(space, va)` now holds a record of `frame`.
    fn index_add(&self, frame: usize, space: usize, va: usize) {
        self.frame_shard(frame).lock().entry(frame).or_default().sites.insert((space, va));
    }

    /// Index: `(space, va)` no longer holds a record of `frame`. With
    /// `settle`, an orphan left without sites is taken out and returned;
    /// without, it stays (the sweep decides it itself).
    fn index_remove(&self, frame: usize, space: usize, va: usize, settle: bool) -> Option<Orphan> {
        let mut shard = self.frame_shard(frame).lock();
        let entry = shard.get_mut(&frame)?;
        entry.sites.remove(&(space, va));
        if !entry.sites.is_empty() {
            return None;
        }
        if entry.orphan.is_some() && !settle {
            return None;
        }
        shard.remove(&frame).and_then(|e| e.orphan)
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
        let mut spaces = self.space_shard(space).lock();
        let old = spaces
            .entry(space)
            .or_default()
            .insert(va, Rec { frame, len, rights, pinned });
        if let Some(old) = old {
            // An orphan whose only site this was stays an orphan: the
            // collision is a VM invariant violation, keep it visible.
            let _ = self.index_remove(old.frame, space, va, false);
        }
        self.index_add(frame, space, va);
    }

    /// Frame-backed runs overlapping a loader-selected snapshot interval.
    /// Bound the work and scratch space as the shard is walked, not after
    /// an infallible collect. The registry is unchanged on any refusal.
    pub fn snapshot_runs(
        &self, space: usize, start: usize, end: usize, max_bytes: usize,
    ) -> Result<Vec<(usize, usize, usize)>, MapError> {
        let mut runs = Vec::new();
        if start >= end {
            return Ok(runs);
        }
        let spaces = self.space_shard(space).lock();
        let Some(bucket) = spaces.get(&space) else { return Ok(runs) };
        let first = bucket.range(..=start).next_back().map_or(start, |(&va, _)| va);
        let mut bytes = 0usize;
        for (&va, rec) in bucket.range(first..end) {
            let lo = start.max(va);
            let hi = end.min(va.saturating_add(rec.len));
            if lo >= hi {
                continue;
            }
            bytes = bytes.checked_add(hi - lo).filter(|n| *n <= max_bytes)
                .ok_or(MapError::OutOfMemory)?;
            crate::fallible::reserve(&mut runs, 1)?;
            runs.push((lo, hi, rec.frame));
        }
        Ok(runs)
    }

    pub fn snapshot_frame_is(&self, space: usize, va: usize, frame: usize) -> bool {
        let spaces = self.space_shard(space).lock();
        spaces.get(&space).and_then(|bucket| bucket.range(..=va).next_back())
            .is_some_and(|(&start, rec)| rec.frame == frame && va < start + rec.len)
    }

    /// Every page in the range must be backed by a live mapping whose
    /// original frame capability allowed the requested permissions.
    pub fn permits(&self, space: usize, va: usize, len: usize, rights: Rights) -> bool {
        let Some(end) = va.checked_add(len) else { return false };
        let spaces = self.space_shard(space).lock();
        let Some(bucket) = spaces.get(&space) else { return false };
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

    /// Room for one more record in `space`?
    pub fn may_map(&self, space: usize) -> bool {
        self.space_shard(space).lock().get(&space).is_none_or(|bucket| bucket.len() < MAX_SITES)
    }

    /// May `[va, va + len)` be unmapped: a hole inside one record makes two
    /// of it.
    pub fn may_unmap(&self, space: usize, va: usize, len: usize) -> bool {
        self.space_shard(space).lock().get(&space).is_none_or(|bucket| {
            bucket.len() < MAX_SITES
                || bucket.range(..va).next_back().is_none_or(|(&start, rec)| start + rec.len <= va.saturating_add(len))
        })
    }

    /// Allocation-free defensive check used before transferring
    /// anonymous pages: they must never have capability-map records.
    pub fn overlaps(&self, space: usize, va: usize, len: usize) -> bool {
        let Some(end) = va.checked_add(len) else { return true };
        if len == 0 { return false; }
        let spaces = self.space_shard(space).lock();
        spaces.get(&space).is_some_and(|bucket| {
            bucket.range(..end).any(|(&start, rec)| start.saturating_add(rec.len) > va)
        })
    }

    /// Запись кадрового отображения, накрывающая адрес `at` в `space`:
    /// `(начало, длина, права капа кадра)`. Нужна `MEM_PROTECT` для
    /// диапазонов, где кадровые отображения чередуются с анонимной
    /// памятью (её учёт — в процессе, [`crate::anon`]).
    pub fn covering(&self, space: usize, at: usize) -> Option<(usize, usize, Rights)> {
        let spaces = self.space_shard(space).lock();
        let (&start, rec) = spaces.get(&space)?.range(..=at).next_back()?;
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
        let mut done = Vec::new();
        if len == 0 {
            return done;
        }
        let mut spaces = self.space_shard(space).lock();
        let Some(bucket) = spaces.get_mut(&space) else { return done };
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
        for (rva, rec) in hit {
            let rhi = rva.saturating_add(rec.len);
            bucket.remove(&rva);
            // Remainders are indexed before the old site goes: the
            // range never looks unmapped while part of it still is.
            // Остаток слева: [rva, min(rhi, lo)) — keeps the key `rva`.
            let left_end = rhi.min(lo);
            let left = rva < left_end;
            if left {
                bucket.insert(rva, Rec { len: left_end - rva, ..rec });
            }
            // Остаток справа: [max(rva, hi), rva+rlen)
            let begin = rva.max(hi);
            if begin < rhi {
                let stale = bucket.insert(begin, Rec { len: rhi - begin, ..rec });
                if let Some(stale) = stale {
                    // Only with overlapping records (a VM invariant
                    // violation): the overwritten one leaves the index.
                    done.extend(self.index_remove(stale.frame, space, begin, true));
                }
                self.index_add(rec.frame, space, begin);
            }
            if !left {
                done.extend(self.index_remove(rec.frame, space, rva, true));
            }
        }
        if bucket.is_empty() {
            spaces.remove(&space);
        }
        done
    }

    /// Drops the one record that starts at exactly `(space, va)`; returns
    /// the orphan if this was the range's last mapping. For mappings that
    /// are only ever removed whole (a device's DMA mapping): asks for no
    /// memory.
    pub fn forget_site(&self, space: usize, va: usize) -> Option<Orphan> {
        let mut spaces = self.space_shard(space).lock();
        let bucket = spaces.get_mut(&space)?;
        let rec = bucket.remove(&va)?;
        if bucket.is_empty() {
            spaces.remove(&space);
        }
        self.index_remove(rec.frame, space, va, true)
    }

    /// Ронять все записи данного AS (teardown kill-каскадом).
    ///
    /// Идемпотентен: повтор для уже очищенного пространства — no-op.
    /// Вызывается ПОСЛЕ `VirtualMemory::teardown`: таблиц владельца
    /// больше нет, записи о его местах — мусор. Returns the orphans
    /// this space was the last to map.
    pub fn forget_space(&self, space: usize) -> Vec<Orphan> {
        let mut done = Vec::new();
        self.forget_space_with(space, |orphan| done.push(orphan));
        done
    }

    /// Allocation-free teardown. The caller has retired the AS and
    /// synchronized with mapping operations, so no new records can appear.
    /// Remove one record together with its reverse-index entry under the
    /// shard lock; deliver a settled orphan only after both locks are gone.
    pub fn forget_space_with(&self, space: usize, mut settle: impl FnMut(Orphan)) {
        loop {
            let orphan = {
                let mut spaces = self.space_shard(space).lock();
                let Some(bucket) = spaces.get_mut(&space) else { return };
                let Some((va, rec)) = bucket.pop_first() else {
                    spaces.remove(&space);
                    return;
                };
                if bucket.is_empty() {
                    spaces.remove(&space);
                }
                self.index_remove(rec.frame, space, va, true)
            };
            if let Some(orphan) = orphan {
                settle(orphan);
            }
        }
    }

    /// Изъять ВСЕ места производных отображений диапазона (sweep
    /// ревокации без учёта закрепления). Вызывающий вырывает их из
    /// vspace и возвращает кадры пулу только после.
    pub fn drain_frame(&self, frame: usize) -> Vec<MappingSite> {
        self.take(frame, |_| true)
    }

    /// The owner's end of a range (revoke, destroy, death): takes out
    /// the sites `keep` does not protect and, when any remain, records
    /// the range as `orphan` — so an unmap racing the sweep cannot slip
    /// between "pins remain" and "orphan recorded" (both decide under
    /// the range's frame shard).
    ///
    /// The caller holds the range's object lock, or has made the range
    /// unresolvable (no owner record, no references): no new site of
    /// it can appear during the sweep.
    pub fn sweep(&self, frame: usize, keep: Keep, orphan: Orphan) -> Sweep {
        let torn = match keep {
            Keep::Pinned => self.take(frame, |r| !r.pinned),
            Keep::All => Vec::new(),
        };
        let mut shard = self.frame_shard(frame).lock();
        let orphaned = shard.get(&frame).is_some_and(|e| !e.sites.is_empty());
        if orphaned {
            if let Some(e) = shard.get_mut(&frame) {
                e.orphan = Some(Orphan { frame, ..orphan });
            }
        } else {
            shard.remove(&frame);
        }
        Sweep { torn, orphaned }
    }

    /// Take out the records of `frame` that `pick` selects: the index
    /// names the candidates, each is re-checked under its space shard.
    fn take(&self, frame: usize, pick: impl Fn(&Rec) -> bool) -> Vec<MappingSite> {
        let candidates: Vec<(usize, usize)> = match self.frame_shard(frame).lock().get(&frame) {
            Some(e) => e.sites.iter().copied().collect(),
            None => return Vec::new(),
        };
        let mut sites = Vec::new();
        for (space, va) in candidates {
            let mut spaces = self.space_shard(space).lock();
            let Some(bucket) = spaces.get_mut(&space) else { continue };
            match bucket.get(&va) {
                Some(rec) if rec.frame == frame && pick(rec) => {
                    let len = rec.len;
                    bucket.remove(&va);
                    // The orphan decision is the sweep's own.
                    let _ = self.index_remove(frame, space, va, false);
                    sites.push(MappingSite { space, va, len });
                }
                _ => {}
            }
            if bucket.is_empty() {
                spaces.remove(&space);
            }
        }
        sites
    }

    /// Снимок мест производных отображений диапазона (диагностика
    /// и тесты; sweep не делает — для него есть `drain_frame`).
    pub fn sites_of(&self, frame: usize) -> Vec<MappingSite> {
        let candidates: Vec<(usize, usize)> = match self.frame_shard(frame).lock().get(&frame) {
            Some(e) => e.sites.iter().copied().collect(),
            None => return Vec::new(),
        };
        let mut sites = Vec::new();
        for (space, va) in candidates {
            let spaces = self.space_shard(space).lock();
            if let Some(rec) = spaces.get(&space).and_then(|b| b.get(&va))
                && rec.frame == frame
            {
                sites.push(MappingSite { space, va, len: rec.len });
            }
        }
        sites
    }

    /// How many records the range has (live mappings; split pieces
    /// count apart): one index lookup, no scan.
    pub fn site_count(&self, frame: usize) -> usize {
        self.frame_shard(frame).lock().get(&frame).map_or(0, |e| e.sites.len())
    }

    /// Is the range waiting for its last mapping to go?
    pub fn is_orphan(&self, frame: usize) -> bool {
        self.frame_shard(frame).lock().get(&frame).is_some_and(|e| e.orphan.is_some())
    }

    /// Общее число записей (квота-диагностика).
    pub fn total(&self) -> usize {
        self.spaces
            .iter()
            .map(|s| s.0.lock().values().map(|b| b.len()).sum::<usize>())
            .sum()
    }

    /// Число зарегистрированных AS (диагностика).
    pub fn spaces(&self) -> usize {
        self.spaces.iter().map(|s| s.0.lock().len()).sum()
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
    fn a_space_has_room_for_so_many_records() {
        let reg = UnmapRegistry::new();
        for i in 0..MAX_SITES {
            assert!(reg.may_map(1));
            reg.record(7, 1, i * 0x10000, 0x4000, Rights::READ);
        }
        assert!(!reg.may_map(1) && reg.may_map(2), "each space for itself");
        // A hole would make two records of one; cutting an end or taking
        // whole records does not.
        assert!(!reg.may_unmap(1, 0x1000, 0x1000));
        assert!(reg.may_unmap(1, 0x1000, 0x3000));
        assert!(reg.may_unmap(1, 0, 0x1000));
        assert!(reg.may_unmap(1, 0x10000, 0x30000));
        reg.forget(1, 0, 0x4000);
        assert!(reg.may_map(1) && reg.may_unmap(1, 0x11000, 0x1000));
    }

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
    fn snapshot_runs_are_clipped_bounded_and_fallible() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x1000, 0x3000, Rights::READ);
        reg.record(OTHER, SPACE, 0x5000, 0x2000, Rights::READ);
        let expected = vec![(0x2000, 0x4000, FRAME), (0x5000, 0x6000, OTHER)];
        assert_eq!(reg.snapshot_runs(SPACE, 0x2000, 0x6000, 0x2000), Err(MapError::OutOfMemory));
        crate::fallible::fail_next_growth();
        assert_eq!(reg.snapshot_runs(SPACE, 0x2000, 0x6000, 0x3000), Err(MapError::OutOfMemory));
        assert_eq!(reg.total(), 2);
        assert_eq!(reg.snapshot_runs(SPACE, 0x2000, 0x6000, 0x3000).unwrap(), expected);
        assert!(reg.snapshot_runs(SPACE2, 0x1000, 0x6000, 0).unwrap().is_empty());
        assert!(reg.snapshot_runs(SPACE, 0x6000, 0x6000, 0).unwrap().is_empty());
    }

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

    /// One site out of several: the orphan comes with the last of them.
    #[test]
    fn forget_site_settles_the_last_mapping() {
        let reg = UnmapRegistry::new();
        reg.record_with(FRAME, SPACE, 0x1000, 0x2000, Rights::READ, true);
        reg.record_with(FRAME, SPACE2, 0x1000, 0x2000, Rights::READ, true);
        reg.record_with(OTHER, SPACE, 0x3000, 0x1000, Rights::READ, true);
        let orphan = Orphan { frame: FRAME, group: Some(7), pages: Some(2) };
        assert!(reg.sweep(FRAME, Keep::All, orphan).orphaned);
        assert_eq!(reg.forget_site(SPACE, 0x2000), None, "only a record's own start names it");
        assert_eq!(reg.forget_site(SPACE, 0x1000), None);
        assert_eq!(reg.forget_site(SPACE, 0x1000), None, "gone already");
        assert_eq!(reg.forget_site(SPACE2, 0x1000), Some(orphan));
        assert_eq!(reg.forget_site(SPACE, 0x3000), None, "its owner lives");
        assert_eq!((reg.total(), reg.spaces()), (0, 0));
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
    fn stream_dead_space_settles_last_orphan_once_outside_locks() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 4096, Rights::READ);
        reg.record(FRAME, SPACE, 0x4000_1000, 4096, Rights::READ);
        reg.record(OTHER, SPACE, 0x4000_2000, 4096, Rights::READ);
        reg.record(OTHER, SPACE + 1, 0x4000_2000, 4096, Rights::READ);
        assert!(reg.sweep(FRAME, Keep::All, ORPHAN).orphaned);
        assert!(reg.sweep(OTHER, Keep::All, ORPHAN).orphaned);
        let mut calls = 0;
        reg.forget_space_with(SPACE, |o| {
            assert_eq!(o.frame, FRAME);
            // Reenter both indexes: callback must not hold a shard lock.
            assert_eq!(reg.site_count(FRAME), 0);
            assert!(!reg.is_orphan(FRAME));
            assert_eq!(reg.total(), 2);
            calls += 1;
        });
        assert_eq!(calls, 1);
        reg.forget_space_with(SPACE, |_| panic!("already retired"));
        assert_eq!(reg.site_count(OTHER), 1);
        reg.forget_space_with(SPACE + 1, |o| { assert_eq!(o.frame, OTHER); calls += 1; });
        assert_eq!(calls, 2);
        assert_eq!(reg.total(), 0);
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

    #[test]
    fn site_count_follows_splits_and_sweeps() {
        let reg = UnmapRegistry::new();
        reg.record(FRAME, SPACE, 0x4000_0000, 0x8000, Rights::READ);
        reg.record(FRAME, SPACE2, 0x4000_0000, 0x1000, Rights::READ);
        assert_eq!(reg.site_count(FRAME), 2);
        reg.forget(SPACE, 0x4000_1000, 0x1000);
        assert_eq!(reg.site_count(FRAME), 3, "a hole splits one record in two");
        assert_eq!(reg.sites_of(FRAME).len(), 3);
        reg.forget(SPACE, 0x4000_0000, 0x1000);
        assert_eq!(reg.site_count(FRAME), 2);
        let s = reg.sweep(FRAME, Keep::Pinned, ORPHAN);
        assert_eq!(s.torn.len(), 2);
        assert_eq!(reg.site_count(FRAME), 0);
        assert_eq!(reg.total(), 0);
    }

    /// Threads map and unmap in their own spaces, sharing frames: the
    /// index and the records agree at the end (nothing lost, nothing
    /// stale).
    #[test]
    fn concurrent_maps_and_unmaps_keep_the_index_exact() {
        use std::sync::Arc;
        let reg = Arc::new(UnmapRegistry::new());
        let threads: Vec<_> = (0..8usize)
            .map(|t| {
                let reg = Arc::clone(&reg);
                std::thread::spawn(move || {
                    let space = 0x7000_0000 + t;
                    for round in 0..2_000usize {
                        let frame = 0x6000_0000 + (round % 5);
                        let va = 0x4000_0000 + (round % 64) * 0x10_000;
                        reg.record(frame, space, va, 0x4000, Rights::READ);
                        if round % 3 == 0 {
                            // Partial unmap: split, then the rest.
                            reg.forget(space, va + 0x1000, 0x1000);
                        }
                        if round % 2 == 0 {
                            reg.forget(space, va, 0x4000);
                        }
                    }
                    for i in 0..64usize {
                        if i % 2 == 1 {
                            reg.forget(space, 0x4000_0000 + i * 0x10_000, 0x4000);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let indexed: usize = (0..5).map(|f| reg.site_count(0x6000_0000 + f)).sum();
        assert_eq!(indexed, reg.total(), "index and records agree");
        assert_eq!(reg.total(), 0, "every mapping was unmapped");
    }

    /// The owner's sweep races the mapper's unmap of the last pinned
    /// mapping: the range is released exactly once — by the sweep (not
    /// orphaned) or by the unmap (orphan returned), never both, never
    /// neither.
    #[test]
    fn sweep_racing_the_last_unmap_releases_exactly_once() {
        use std::sync::{Arc, Barrier};
        for round in 0..2_000usize {
            let reg = Arc::new(UnmapRegistry::new());
            let frame = 0x6000_0000 + round;
            reg.record_with(frame, SPACE, 0x4000_0000, 0x2000, Rights::READ, true);
            reg.record_with(frame, SPACE2, 0x5000_0000, 0x1000, Rights::READ, true);
            let go = Arc::new(Barrier::new(2));
            let unmapper = {
                let (reg, go) = (Arc::clone(&reg), Arc::clone(&go));
                std::thread::spawn(move || {
                    go.wait();
                    let mut back = reg.forget(SPACE, 0x4000_0000, 0x1000);
                    back.extend(reg.forget(SPACE2, 0x5000_0000, 0x1000));
                    back.extend(reg.forget(SPACE, 0x4000_1000, 0x1000));
                    back
                })
            };
            go.wait();
            let s = reg.sweep(frame, Keep::Pinned, ORPHAN);
            let back = unmapper.join().unwrap();
            assert!(s.torn.is_empty(), "pinned sites are never torn");
            let released = usize::from(!s.orphaned) + back.len();
            assert_eq!(released, 1, "round {round}: orphaned={} back={back:?}", s.orphaned);
            assert!(back.iter().all(|o| o.frame == frame));
            assert!(!reg.is_orphan(frame));
            assert_eq!(reg.total(), 0);
        }
    }
}
