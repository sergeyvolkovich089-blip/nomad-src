//! Реестр диапазонов физических кадров (`FrameRangeKObj`).
//!
//! Таблица живёт в `system_types`, а не в `memory_allocator`: сисколл-слой
//! работает с кадрами через трейт [`SystemPageAllocator`], поэтому тесты
//! `system_impl` подставляют свой аллокатор и не линкуют чужой
//! `#[global_allocator]`.
//!
//! # Индексы под поколением
//!
//! До 2026-12-08 индексы выдавались монотонно и не перевыдавались: при
//! переиспользовании индекса владельческий кап, переживший `release`, начал
//! бы указывать на чужие кадры (CWE-672). Цена была — 4096 `MEM_ALLOC` за
//! всё время жизни ядра. Теперь слоты переиспользуются под поколением
//! ([`crate::gen_slots`]): индекс объекта = слот | поколение, `release`
//! поднимает поколение, и id прежнего поколения отказывает
//! (`NoSuchFrame`). `max_ranges` ограничивает лишь число ОДНОВРЕМЕННО
//! живых диапазонов; анонимная память (`MEM_ANON`) слотов не занимает.
//!
//! # Квота пула списывается здесь
//!
//! `alloc` сам вызывает [`PoolTable::charge`], а `release` — [`PoolTable::refund`].
//! Разнести их по сисколл-слою значило бы продублировать инвариант в двух
//! местах: забывчивый `refund` на пути уничтожения капа молча урезал бы бюджет
//! пула навсегда, и это не лечится ни тестом, ни типом. Здесь пара
//! «списал/вернул» одна и разойтись не может.
//!
//! # Порядок локов
//!
//! Ячейка пула -> ячейка диапазона. Обратный порядок запрещён. Аллокатор кадров
//! вызывается ВНЕ обеих ячеек: до `claim` (в `alloc`) и после снятия записи (в
//! `release`), поэтому его работа не держит лок и два ядра не циклятся.
//!
//! # Карантин кадров до подтверждения TLB (правка 2026-12-07)
//!
//! Кадры, у которых могли остаться записи TLB на других ядрах (снятые
//! отображения, прямое отображение после возврата типа WB), отдаются
//! пулу только после того, как каждое ядро подтвердило инвалидацию.
//! Подтверждение — [`Fence`]: `Done` — все ядра подтвердили; `Pending(n)` —
//! барьер вышел по бюджету, ждём поколение shootdown `n`
//! ([`DirectMap::confirmed`]). Пока поколение не подтверждено, диапазон
//! лежит в отложенном списке: запись снята, квота пула списана, кадры
//! никому не выдаются. [`FrameTable::drain_deferred`] возвращает в пул
//! всё, что подтвердилось. Отложенный лок — лист: под ним только
//! проверка поколения (атомики), `free_range` — после.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use ksync::Mutex;

use crate::capability::{
    decode_object_index, decode_object_type, encode_object_id, KernelObjectIndex,
};
use crate::gen_slots::{GenGuard, GenSlots};
use crate::kobject::FrameRangeKObj;
use crate::pool::{PoolError, PoolTable};
use crate::traits::vm::{MapError, PhysicalAddress, SystemPageAllocator};

/// Потолок `order` для диапазонов из пула: 2^10 кадров по 4К = 4 МиБ.
/// Тот же предел, что у LLFree-обёртки в `memory_allocator`.
pub const MAX_ORDER: u8 = 10;

/// Отказ реестра диапазонов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Исчерпан `max_ranges`: индекс монотонен и не перевыдаётся.
    Exhausted,
    /// Нет такого диапазона: чужой тип объекта, индекс за счётчиком или
    /// диапазон уже освобождён.
    NoSuchFrame(usize),
    /// `order` не представим в `u8` либо больше [`MAX_ORDER`].
    OrderTooLarge(usize),
    /// Нулевая длина диапазона.
    Empty,
    /// Диапазон посеян извне (память bootloader'а) и в пул не возвращается.
    Immortal,
    /// Отказал аллокатор кадров.
    Allocator(MapError),
    /// Отказал реестр пулов: нет такого пула, `order` выше его потолка или
    /// бюджет исчерпан.
    Pool(PoolError),
    /// The range's memory type is being changed, or it cannot change
    /// now (it is still mapped somewhere): try again later.
    Busy,
}

/// Cache-атрибут диапазона кадров (v3, из res_desc): форсируется при map —
/// «enforcement — в MMU, не в сисколлах» (план 3.6.1).
///
/// Ordered from the weakest to the strongest: `Wb < Wc < Uc`. A mapping
/// may ask for a stronger type than its range carries (a driver mapping
/// pool memory write-combined for a GPU), never a weaker one (registers
/// must not become cacheable or write-combined).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CacheAttr {
    /// Кэшируемая память (writeback): обычные кадры и RAM-виды (RSDP/DTB).
    Wb,
    /// Write-combining: prefetchable MMIO (frame buffers, apertures) and
    /// pool memory a device streams from.
    Wc,
    /// Uncacheable (регистры устройств/обвязка).
    Uc,
}

impl CacheAttr {
    /// Из битов cache-атрибута res_desc (RES_CACHE_MASK).
    pub fn from_desc(flags: u64) -> Self {
        match flags & crate::boot::RES_CACHE_MASK {
            crate::boot::RES_CACHE_WC => Self::Wc,
            crate::boot::RES_CACHE_UC => Self::Uc,
            _ => Self::Wb,
        }
    }

    /// The page flags this type maps with.
    pub const fn flags(self) -> crate::traits::vm::MemoryFlags {
        use crate::traits::vm::MemoryFlags;
        match self {
            Self::Wb => MemoryFlags::empty(),
            Self::Wc => MemoryFlags::WRITE_COMBINE,
            Self::Uc => MemoryFlags::NO_CACHE,
        }
    }

    /// The type a mapping gets when it asks for `requested` (`None`:
    /// whatever the range carries). `None` back means the request is
    /// weaker than the range allows.
    pub fn effective(self, requested: Option<Self>) -> Option<Self> {
        match requested {
            None => Some(self),
            Some(asked) if asked >= self => Some(asked),
            Some(_) => None,
        }
    }
}

/// The kernel's direct map of RAM, as the frame table needs it to give
/// pool memory a memory type other than writeback (see
/// [`FrameTable::begin_retype`]). The system call layer implements it
/// over the architecture.
pub trait DirectMap {
    /// Gives the direct map over the range the type `cache` and waits
    /// until every CPU uses it (TLB flush and barrier included). The
    /// fence says whether every CPU confirmed: `Pending` — the barrier
    /// ran out of budget and stale entries may still live elsewhere.
    /// On failure the range is still writeback for whatever was not
    /// done.
    fn retype(&self, phys: PhysicalAddress, len: usize, cache: CacheAttr) -> Result<Fence, MapError>;
    /// Evicts the range's cache lines (after a retype away from writeback).
    fn clean(&self, phys: PhysicalAddress, len: usize);
    /// Whether every CPU has confirmed the shootdown generation `epoch`
    /// by now. Takes no locks (called under the deferred list's lock).
    fn confirmed(&self, _epoch: usize) -> bool {
        true
    }
}

/// Подтверждение TLB-инвалидации, после которого кадры можно отдать
/// пулу (см. док-блок модуля, «Карантин»).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fence {
    /// Все ядра подтвердили.
    Done,
    /// Барьер вышел по бюджету: ждать подтверждения поколения shootdown.
    Pending(usize),
}

impl Fence {
    /// Оба условия сразу: поколения монотонны, старшее покрывает младшее.
    pub fn join(self, other: Fence) -> Fence {
        match (self, other) {
            (Fence::Done, f) | (f, Fence::Done) => f,
            (Fence::Pending(a), Fence::Pending(b)) => Fence::Pending(a.max(b)),
        }
    }

    /// Поколение для хранения в слоте (0 — ждать нечего; поколение
    /// запроса всегда чётное и больше нуля).
    const fn epoch(self) -> usize {
        match self {
            Fence::Done => 0,
            Fence::Pending(e) => e,
        }
    }

    const fn from_epoch(epoch: usize) -> Fence {
        if epoch == 0 { Fence::Done } else { Fence::Pending(epoch) }
    }
}

/// A direct map that needs nothing: no alias to keep in step (tests,
/// paths that never retype).
pub struct NoDirectMap;

impl DirectMap for NoDirectMap {
    fn retype(&self, _: PhysicalAddress, _: usize, _: CacheAttr) -> Result<Fence, MapError> {
        Ok(Fence::Done)
    }
    fn clean(&self, _: PhysicalAddress, _: usize) {}
}

/// What a mapping of a range gets (see [`FrameTable::map_type`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapType {
    /// Map with this type now.
    Ready(CacheAttr),
    /// Pool memory asked for another type than its direct map has: the
    /// range must be retyped first.
    Retype(CacheAttr),
    /// The request is weaker than a device range allows.
    Weaker,
}

/// Ячейка одного диапазона.
enum FrameSlot {
    /// Диапазон из пула: возвращается и в аллокатор, и в бюджет пула.
    Pooled {
        range: FrameRangeKObj,
        order: u8,
        /// Object id пула, из которого списана квота.
        pool: usize,
        /// The memory type of the range everywhere: its user mappings
        /// and the kernel's direct map alike.
        ram: CacheAttr,
        /// A retype is under way (between `begin_retype` and `finish_retype`).
        retyping: bool,
    },
    /// Released while a retype was under way: the retype's owner frees
    /// it once the direct map is writeback again. Invisible otherwise.
    Dying {
        range: FrameRangeKObj,
        order: u8,
        pool: usize,
        /// Поколение shootdown, которого ждут кадры ([`Fence::epoch`];
        /// 0 — ничего): отложенный `release_after` посреди retype.
        after: usize,
    },
    /// Память bootloader'а: не принадлежит пулу и не возвращается никуда.
    /// v3: MMIO-спаны таблицы ресурсов несут cache-атрибут дескриптора.
    Seeded(FrameRangeKObj, CacheAttr),
}

impl FrameSlot {
    /// The slot as a live range (`None` for a dying one).
    fn live(this: &Option<Self>) -> Option<&Self> {
        this.as_ref().filter(|s| !matches!(s, Self::Dying { .. }))
    }

    const fn range(&self) -> &FrameRangeKObj {
        match self {
            Self::Pooled { range, .. } | Self::Dying { range, .. } => range,
            Self::Seeded(range, _) => range,
        }
    }

    /// Cache-атрибут диапазона: у сид-диапазонов — из res_desc, у пуловых — текущий тип.
    const fn cache(&self) -> CacheAttr {
        match self {
            Self::Pooled { ram, .. } => *ram,
            Self::Dying { .. } => CacheAttr::Wb,
            Self::Seeded(_, c) => *c,
        }
    }
}

/// Реестр диапазонов физических кадров.
///
/// Все публичные методы говорят на языке `object_id` — ровно то, что лежит в
/// `CapabilityData`. Индекс слота наружу не выходит: тег типа в старших битах
/// проверяется на каждом обращении, поэтому кап чужого типа не может быть
/// принят за диапазон кадров.
pub struct FrameTable {
    /// Слоты под поколением (правка 2026-12-08): освобождённый слот
    /// выдаётся снова, id прежнего поколения не разрешается.
    slots: GenSlots<FrameSlot>,
    /// Карантин: снятые с записи кадры, ждущие подтверждения TLB.
    deferred: Mutex<Vec<Deferred>>,
    /// Длина `deferred` (быстрый путь `drain_deferred` без лока).
    deferred_len: AtomicUsize,
}

/// Кадры в карантине: всё, что нужно `retire`-хвосту.
#[derive(Debug, Clone, Copy)]
struct Deferred {
    phys: PhysicalAddress,
    order: u8,
    pool: usize,
    epoch: usize,
}

impl FrameTable {
    /// Таблица на `max_ranges` одновременно живых диапазонов.
    pub fn new(max_ranges: usize) -> Self {
        Self {
            slots: GenSlots::new(max_ranges),
            deferred: Mutex::new(Vec::with_capacity(max_ranges)),
            deferred_len: AtomicUsize::new(0),
        }
    }

    /// Object id диапазона для владельческой записи процесса
    /// (`Process::insert_owned::<FrameRangeKObj>`).
    pub const fn frame_object_id(index: usize) -> usize {
        encode_object_id(FrameRangeKObj::OBJID, index)
    }

    /// Обратная проекция: object id из капа -> индекс, если это `FrameRangeKObj`.
    /// Права (`MAP`/`SHARE`) проверяет сисколл-слой, не мы.
    pub fn frame_from_object_id(object_id: usize) -> Option<usize> {
        (decode_object_type(object_id) == FrameRangeKObj::OBJID)
            .then(|| decode_object_index(object_id))
    }

    /// Сколько слотов когда-либо выдано (фронтир; освобождённые слоты
    /// переиспользуются и его не двигают).
    pub fn allocated(&self) -> usize {
        self.slots.frontier()
    }

    /// Сколько диапазонов живо сейчас.
    pub fn live(&self) -> usize {
        self.slots.live()
    }

    /// Списать квоту пула, выделить `2^order` кадров и зарегистрировать диапазон.
    ///
    /// Возвращает object id для `FrameRangeKObj`. Кадры приходят уже
    /// обнулёнными: это обязанность аллокатора (`UserFrames::alloc_range` берёт
    /// их через `alloc_zeroed`), а не таблицы.
    ///
    /// Откат обязателен на каждом шаге: без него отказ аллокатора или
    /// исчерпание таблицы оставили бы бюджет пула списанным под память, которой
    /// никто не получил.
    pub fn alloc(
        &self,
        pools: &PoolTable,
        frames: &dyn SystemPageAllocator,
        pool: usize,
        order: usize,
    ) -> Result<usize, FrameError> {
        // Самая дешёвая проверка первой: свой потолок до чужого реестра.
        let order_u8 = check_order(order)?;
        pools.charge(pool, order).map_err(FrameError::Pool)?;
        let phys = match frames.alloc_range(order) {
            Ok(phys) => phys,
            Err(e) => {
                pools.refund(pool, order);
                return Err(FrameError::Allocator(e));
            }
        };
        let Some(mut guard) = self.slots.claim() else {
            let _ = frames.free_range(phys, order);
            pools.refund(pool, order);
            return Err(FrameError::Exhausted);
        };
        let index = guard.index();
        *guard = Some(FrameSlot::Pooled {
            range: FrameRangeKObj::new(phys, 1 << order),
            order: order_u8,
            pool,
            ram: CacheAttr::Wb,
            retyping: false,
        });
        Ok(Self::frame_object_id(index))
    }

    /// Зарегистрировать диапазон, не принадлежащий пулу: сегменты bootloader'а
    /// (кадровый буфер, initrd) не кратны степени двойки и никогда не
    /// возвращаются в аллокатор. Cache-атрибут — WB (обычная RAM).
    pub fn seed(&self, phys: PhysicalAddress, pages: usize) -> Result<usize, FrameError> {
        self.seed_with_cache(phys, pages, CacheAttr::Wb)
    }

    /// v3 (п.19): MMIO-спан из BootResourceTable — immortal-диапазон с
    /// cache-атрибутом res_desc (UC/WC форсируются при map; возврат
    /// в пул исключён как у всякого Seeded).
    pub fn seed_mmio(
        &self,
        phys: PhysicalAddress,
        pages: usize,
        cache: CacheAttr,
    ) -> Result<usize, FrameError> {
        self.seed_with_cache(phys, pages, cache)
    }

    fn seed_with_cache(
        &self,
        phys: PhysicalAddress,
        pages: usize,
        cache: CacheAttr,
    ) -> Result<usize, FrameError> {
        if pages == 0 {
            return Err(FrameError::Empty);
        }
        let mut guard = self.slots.claim().ok_or(FrameError::Exhausted)?;
        let index = guard.index();
        *guard = Some(FrameSlot::Seeded(FrameRangeKObj::new(phys, pages), cache));
        Ok(Self::frame_object_id(index))
    }

    /// Roll back a resource seed whose capability could not be inserted.
    pub fn discard_seed(&self, object_id: usize) -> Result<(), FrameError> {
        let mut slot = self.slot(object_id)?;
        if !matches!(*slot, Some(FrameSlot::Seeded(..))) { return Err(FrameError::Immortal); }
        *slot = None;
        Ok(())
    }

    /// Физический адрес и число страниц 4К диапазона.
    pub fn phys_pages(&self, object_id: usize) -> Option<(PhysicalAddress, usize)> {
        let guard = self.slot(object_id).ok()?;
        FrameSlot::live(&guard).map(|s| (s.range().phys(), s.range().pages()))
    }

    /// Физадрес, число страниц и cache-атрибут диапазона (v3): map берёт
    /// отсюда атрибут для форсирования NO_CACHE (enforcement — в MMU).
    pub fn range_info(&self, object_id: usize) -> Option<(PhysicalAddress, usize, CacheAttr)> {
        let guard = self.slot(object_id).ok()?;
        FrameSlot::live(&guard).map(|s| (s.range().phys(), s.range().pages(), s.cache()))
    }

    /// Device memory: a seeded range that is not cached. Never RAM — a
    /// pool's range is not seeded, a firmware table is write-back — and it
    /// never becomes RAM: seeded ranges do not go back to a pool.
    pub fn is_device(&self, object_id: usize) -> bool {
        self.slot(object_id)
            .is_ok_and(|slot| matches!(&*slot, Some(FrameSlot::Seeded(_, cache)) if *cache != CacheAttr::Wb))
    }

    /// Snapshotting can read pooled write-back RAM through the direct map.
    /// Seeded and device-backed frames have no such allocator invariant.
    pub fn snapshot_ram(&self, object_id: usize) -> Option<(usize, usize)> {
        let slot = self.slot(object_id).ok()?;
        match &*slot {
            Some(FrameSlot::Pooled { range, ram: CacheAttr::Wb, retyping: false, .. }) => {
                let start = range.phys().as_usize();
                Some((start, start + range.pages() * crate::traits::vm::PageSize::Kb4.bytes()))
            }
            _ => None,
        }
    }

    /// The type a new mapping of the range gets when it asks for
    /// `requested` (`None`: the range's own).
    ///
    /// A device range keeps its type or takes a stronger one. Pool
    /// memory has one type at a time, shared by every mapping and by
    /// the kernel's direct map (two types for one frame are undefined
    /// behaviour on x86): another type means a retype first. A range
    /// in the middle of a retype refuses with `Busy`.
    pub fn map_type(&self, object_id: usize, requested: Option<CacheAttr>) -> Result<MapType, FrameError> {
        let guard = self.slot(object_id)?;
        match FrameSlot::live(&guard).ok_or(FrameError::NoSuchFrame(object_id))? {
            FrameSlot::Seeded(_, cache) => Ok(cache.effective(requested).map_or(MapType::Weaker, MapType::Ready)),
            FrameSlot::Pooled { retyping: true, .. } => Err(FrameError::Busy),
            FrameSlot::Pooled { ram, .. } => Ok(match requested {
                Some(to) if to != *ram => MapType::Retype(to),
                _ => MapType::Ready(*ram),
            }),
            FrameSlot::Dying { .. } => unreachable!("filtered by live"),
        }
    }

    /// Starts retyping pool memory to `to`: maps of the range refuse
    /// with `Busy` until [`Self::finish_retype`]. The caller checks
    /// under the same serialization as its maps that the range is not
    /// mapped anywhere, then calls `finish_retype` outside its locks
    /// (the retype waits for every CPU). Returns the whole range.
    pub fn begin_retype(&self, object_id: usize, to: CacheAttr) -> Result<(PhysicalAddress, usize), FrameError> {
        let mut guard = self.slot(object_id)?;
        match guard.as_mut() {
            Some(FrameSlot::Pooled { range, retyping, ram, .. }) if !*retyping && *ram != to => {
                *retyping = true;
                Ok((range.phys(), range.pages()))
            }
            Some(FrameSlot::Pooled { .. }) => Err(FrameError::Busy),
            Some(FrameSlot::Seeded(..)) => Err(FrameError::Immortal),
            Some(FrameSlot::Dying { .. }) | None => Err(FrameError::NoSuchFrame(object_id)),
        }
    }

    /// Does the retype [`Self::begin_retype`] started: the direct map
    /// takes the type, every CPU sees it, the old writeback lines are
    /// evicted, and the range records its new type. On failure the
    /// range keeps its recorded type. Only the first retype away from
    /// writeback can fail (it splits the direct map's large pages and
    /// may run out of frames before any type bit changes); every later
    /// one finds 4 KiB leaves and allocates nothing.
    ///
    /// The range may be released meanwhile: then its direct map goes
    /// back to writeback and it returns to the pool here.
    pub fn finish_retype(
        &self,
        pools: &PoolTable,
        frames: &dyn SystemPageAllocator,
        direct: &dyn DirectMap,
        object_id: usize,
        to: CacheAttr,
    ) -> Result<(), FrameError> {
        let (phys, pages, from) = {
            let mut guard = self.slot(object_id)?;
            match guard.as_ref() {
                Some(FrameSlot::Pooled { range, ram, retyping: true, .. }) => (range.phys(), range.pages(), *ram),
                Some(FrameSlot::Dying { range, order, pool, after }) => {
                    // Released before the retype began: nothing changed yet.
                    let (phys, order, pool, after) = (range.phys(), *order, *pool, *after);
                    *guard = None;
                    drop(guard);
                    return self.retire(pools, frames, direct, phys, order, pool, CacheAttr::Wb, Fence::from_epoch(after));
                }
                _ => return Err(FrameError::NoSuchFrame(object_id)),
            }
        };
        let len = pages * crate::traits::vm::PageSize::Kb4.bytes();
        // A `Pending` fence here leaves another CPU on the old type of
        // the direct-map alias until it confirms: a memory-type
        // mismatch on a kernel alias, not a use of freed memory (the
        // range stays allocated). The type is recorded as written —
        // the entries already say `to`.
        let done = direct.retype(phys, len, to).map(|_| ());
        if done.is_ok() && from == CacheAttr::Wb {
            direct.clean(phys, len);
        }
        let failed = done.is_err();
        let dying = {
            let mut guard = self.slot(object_id)?;
            match guard.as_mut() {
                Some(FrameSlot::Pooled { ram, retyping, .. }) => {
                    if !failed {
                        *ram = to;
                    }
                    *retyping = false;
                    None
                }
                Some(FrameSlot::Dying { range, order, pool, after }) => {
                    let taken = (range.phys(), *order, *pool, *after);
                    *guard = None;
                    Some(taken)
                }
                _ => None,
            }
        };
        if let Some((phys, order, pool, after)) = dying {
            self.retire(pools, frames, direct, phys, order, pool, to, Fence::from_epoch(after))?;
            return Ok(());
        }
        done.map_err(FrameError::Allocator)
    }

    /// Вернуть диапазон в пул: снять запись, освободить кадры, вернуть
    /// квоту.
    ///
    /// Запись снимается ПОД локом ячейки, поэтому два одновременных `release`
    /// не освободят одни кадры дважды — второй получит `NoSuchFrame`.
    ///
    /// Порядок `free_range` -> `refund` обязателен: бюджет возвращается
    /// только за действительно освобождённую память. Данные прошлого
    /// владельца стирает выдача ([`SystemPageAllocator::alloc_range`]).
    ///
    /// Отказ `free_range` означает сбой аллокатора, а не ошибку вызывающего:
    /// запись к этому моменту снята, физика утекает, квота НЕ возвращается
    /// (память в самом деле занята), повторный `release` даст `NoSuchFrame`.
    ///
    /// Pool memory of another type than writeback gets its direct map
    /// back to writeback first (`direct`). A range in the middle of a
    /// retype is left to the retype, which frees it when done.
    pub fn release(
        &self,
        pools: &PoolTable,
        frames: &dyn SystemPageAllocator,
        direct: &dyn DirectMap,
        object_id: usize,
    ) -> Result<(), FrameError> {
        self.release_after(pools, frames, direct, object_id, Fence::Done)
    }

    /// [`Self::release`] после снятия отображений диапазона: `after` —
    /// подтверждение их TLB-инвалидации. `Pending` — кадры уходят в
    /// карантин (запись снята сразу, кадры и квота пула — после
    /// подтверждения, [`Self::drain_deferred`]).
    pub fn release_after(
        &self,
        pools: &PoolTable,
        frames: &dyn SystemPageAllocator,
        direct: &dyn DirectMap,
        object_id: usize,
        after: Fence,
    ) -> Result<(), FrameError> {
        let (phys, order, pool, ram) = {
            let mut guard = self.slot(object_id)?;
            let slot = FrameSlot::live(&guard).ok_or(FrameError::NoSuchFrame(object_id))?;
            let FrameSlot::Pooled {
                range,
                order,
                pool,
                ram,
                retyping,
            } = slot
            else {
                return Err(FrameError::Immortal);
            };
            let taken = (range.phys(), *order, *pool, *ram);
            *guard = if *retyping {
                Some(FrameSlot::Dying {
                    range: FrameRangeKObj::new(range.phys(), range.pages()),
                    order: *order,
                    pool: *pool,
                    after: after.epoch(),
                })
            } else {
                None
            };
            if guard.is_some() {
                return Ok(()); // finish_retype frees it
            }
            taken
        };
        self.retire(pools, frames, direct, phys, order, pool, ram, after)
    }

    /// Вернуть пулу анонимные страницы (`MEM_ANON`, правка 2026-12-08)
    /// после снятия их отображений: `after` — подтверждение TLB-инвалидации
    /// (`Pending` — в карантин, как у диапазонов). Слотов у анонимных
    /// страниц нет: каждая — кадр order 0, writeback, из пула `pool`.
    /// Возврат — сколько страниц не вернулось (сбой аллокатора или нет
    /// памяти под карантин: страница утекает, бюджет пула остаётся
    /// списанным — лучше потерять кадр, чем отдать его при живой TLB).
    pub fn release_pages_after(
        &self,
        pools: &PoolTable,
        frames: &dyn SystemPageAllocator,
        direct: &dyn DirectMap,
        pages: &[(PhysicalAddress, usize)],
        after: Fence,
    ) -> usize {
        pages
            .iter()
            .filter(|&&(phys, pool)| {
                self.retire(pools, frames, direct, phys, 0, pool, CacheAttr::Wb, after).is_err()
            })
            .count()
    }

    /// Returns a range taken out of its slot to the pool: writeback
    /// direct map, free, refund — or, while a TLB shootdown the
    /// frames depend on is unconfirmed (`after`, or the writeback
    /// retype's own barrier), the quarantine.
    #[allow(clippy::too_many_arguments)]
    fn retire(
        &self,
        pools: &PoolTable,
        frames: &dyn SystemPageAllocator,
        direct: &dyn DirectMap,
        phys: PhysicalAddress,
        order: u8,
        pool: usize,
        ram: CacheAttr,
        after: Fence,
    ) -> Result<(), FrameError> {
        let mut fence = after;
        if ram != CacheAttr::Wb {
            let len = (1usize << order) * crate::traits::vm::PageSize::Kb4.bytes();
            match direct.retype(phys, len, CacheAttr::Wb) {
                Ok(f) => fence = fence.join(f),
                // The frames cannot go back to a pool that maps them
                // writeback while the direct map says otherwise: leak
                // them (the quota stays charged) rather than alias.
                Err(e) => return Err(FrameError::Allocator(e)),
            }
        }
        if let Fence::Pending(epoch) = fence
            && !direct.confirmed(epoch)
        {
            let d = Deferred { phys, order, pool, epoch };
            if self.defer(d).is_ok() {
                return Ok(());
            }
            // Under memory pressure first reclaim confirmed entries;
            // their slots may be reused, without growing the quarantine.
            self.drain_deferred(pools, frames, direct);
            if direct.confirmed(epoch) {
                return Self::free_to_pool(pools, frames, phys, order, pool);
            }
            return self.defer(d);
        }
        Self::free_to_pool(pools, frames, phys, order, pool)
    }

    /// Хвост `retire`: free -> refund (порядок — см. `release`).
    fn free_to_pool(
        pools: &PoolTable,
        frames: &dyn SystemPageAllocator,
        phys: PhysicalAddress,
        order: u8,
        pool: usize,
    ) -> Result<(), FrameError> {
        frames
            .free_range(phys, order as usize)
            .map_err(FrameError::Allocator)?;
        pools.refund(pool, order as usize);
        Ok(())
    }

    /// Положить кадры в карантин. Нет памяти под запись списка — кадры
    /// утекают (квота пула остаётся списанной): лучше потерять память,
    /// чем отдать её при живой чужой записи TLB.
    fn defer(&self, d: Deferred) -> Result<(), FrameError> {
        let mut q = self.deferred.lock();
        if q.try_reserve(1).is_err() {
            return Err(FrameError::Allocator(MapError::OutOfMemory));
        }
        q.push(d);
        self.deferred_len.store(q.len(), Ordering::Release);
        Ok(())
    }

    /// Вернуть в пул кадры карантина, чьё поколение shootdown уже
    /// подтверждено всеми ядрами. Возврат — сколько диапазонов
    /// вернулось. Быстрый путь (карантин пуст) — одно атомарное
    /// чтение; звать можно часто (сисколл-слой: перед `MEM_ALLOC` и
    /// после освобождений).
    pub fn drain_deferred(
        &self,
        pools: &PoolTable,
        frames: &dyn SystemPageAllocator,
        direct: &dyn DirectMap,
    ) -> usize {
        if self.deferred_len.load(Ordering::Acquire) == 0 {
            return 0;
        }
        // Bounded stack batch: return confirmed ranges outside the
        // quarantine lock even when the heap is exhausted.
        const BATCH: usize = 16;
        let mut freed = 0;
        let mut budget = self.deferred_len.load(Ordering::Acquire);
        while budget != 0 {
            let mut ready = [None; BATCH];
            let count = {
                let mut q = self.deferred.lock();
                let mut count = 0;
                let mut i = 0;
                while i < q.len() && count < BATCH {
                    if direct.confirmed(q[i].epoch) {
                        ready[count] = Some(q.swap_remove(i));
                        count += 1;
                    } else {
                        i += 1;
                    }
                }
                self.deferred_len.store(q.len(), Ordering::Release);
                count
            };
            for d in ready.into_iter().flatten() {
                if Self::free_to_pool(pools, frames, d.phys, d.order, d.pool).is_ok() {
                    freed += 1;
                }
            }
            if count < BATCH {
                break;
            }
            budget = budget.saturating_sub(count);
        }
        freed
    }

    /// Диапазонов в карантине (диагностика, тесты).
    pub fn deferred(&self) -> usize {
        self.deferred_len.load(Ordering::Acquire)
    }

    /// Запертый слот по object id: тег типа, фронтир, поколение.
    fn slot(&self, object_id: usize) -> Result<GenGuard<'_, FrameSlot>, FrameError> {
        let index =
            Self::frame_from_object_id(object_id).ok_or(FrameError::NoSuchFrame(object_id))?;
        self.slots.lock(index).ok_or(FrameError::NoSuchFrame(object_id))
    }
}

/// `order` в `u8` без усечения и не выше [`MAX_ORDER`].
pub(crate) fn check_order(order: usize) -> Result<u8, FrameError> {
    match u8::try_from(order) {
        Ok(o) if o <= MAX_ORDER => Ok(o),
        _ => Err(FrameError::OrderTooLarge(order)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mapping_may_strengthen_its_memory_type_never_weaken_it() {
        use CacheAttr::*;
        assert_eq!(Wb.effective(None), Some(Wb));
        assert_eq!(Wb.effective(Some(Wc)), Some(Wc));
        assert_eq!(Wb.effective(Some(Uc)), Some(Uc));
        assert_eq!(Wc.effective(Some(Uc)), Some(Uc));
        assert_eq!(Wc.effective(None), Some(Wc));
        assert_eq!(Uc.effective(Some(Wc)), None);
        assert_eq!(Uc.effective(Some(Wb)), None);
        assert_eq!(Wc.effective(Some(Wb)), None);
        assert_eq!(Wc.flags(), crate::traits::vm::MemoryFlags::WRITE_COMBINE);
        assert_eq!(Uc.flags(), crate::traits::vm::MemoryFlags::NO_CACHE);
        assert!(Wb.flags().is_empty());
    }
    use crate::capability::encode_object_id;
    use crate::kobject::SyncKObj;
    use crate::mock::{MockAllocState, MockPageAllocator};
    use alloc::sync::Arc;
    use std::sync::Mutex;

    /// Обе таблицы вместе: `FrameTable` не работает без реестра пулов.
    struct Env {
        frames: FrameTable,
        pools: PoolTable,
        pool: usize,
        a: MockPageAllocator,
        st: Arc<Mutex<MockAllocState>>,
    }

    /// 1024 страницы пула и 1024 страницы у аллокатора — пределом в тестах
    /// выступает то, что проверяется, а не ёмкость.
    fn setup(max_ranges: usize, budget_pages: usize) -> Env {
        let (a, st) = MockPageAllocator::new(1024);
        let pools = PoolTable::new(4);
        let pool = pools.create(budget_pages, MAX_ORDER).unwrap();
        Env {
            frames: FrameTable::new(max_ranges),
            pools,
            pool,
            a,
            st,
        }
    }

    impl Env {
        fn alloc(&self, order: usize) -> Result<usize, FrameError> {
            self.frames.alloc(&self.pools, &self.a, self.pool, order)
        }

        fn release(&self, id: usize) -> Result<(), FrameError> {
            self.frames.release(&self.pools, &self.a, &NoDirectMap, id)
        }

        fn budget(&self) -> usize {
            self.pools.available(self.pool).unwrap()
        }
    }

    /// A direct map that logs and can fail.
    #[derive(Default)]
    struct LogMap {
        log: Mutex<alloc::vec::Vec<(usize, CacheAttr)>>,
        fail: bool,
    }

    impl DirectMap for LogMap {
        fn retype(&self, phys: PhysicalAddress, _len: usize, cache: CacheAttr) -> Result<Fence, MapError> {
            if self.fail {
                return Err(MapError::OutOfMemory);
            }
            self.log.lock().unwrap().push((phys.as_usize(), cache));
            Ok(Fence::Done)
        }
        fn clean(&self, _: PhysicalAddress, _: usize) {}
    }

    /// Барьеры, которые не дождались всех ядер: retype отдаёт
    /// `Pending(retype_epoch)`, подтверждено всё до `upto`.
    struct FenceMap {
        retype_epoch: usize,
        upto: AtomicUsize,
    }

    impl FenceMap {
        fn new(retype_epoch: usize) -> Self {
            Self { retype_epoch, upto: AtomicUsize::new(0) }
        }
        fn confirm(&self, epoch: usize) {
            self.upto.store(epoch, Ordering::Release);
        }
    }

    impl DirectMap for FenceMap {
        fn retype(&self, _: PhysicalAddress, _: usize, _: CacheAttr) -> Result<Fence, MapError> {
            Ok(Fence::from_epoch(self.retype_epoch))
        }
        fn clean(&self, _: PhysicalAddress, _: usize) {}
        fn confirmed(&self, epoch: usize) -> bool {
            self.upto.load(Ordering::Acquire) >= epoch
        }
    }

    #[test]
    fn fences_join_to_the_later_generation() {
        assert_eq!(Fence::Done.join(Fence::Done), Fence::Done);
        assert_eq!(Fence::Done.join(Fence::Pending(4)), Fence::Pending(4));
        assert_eq!(Fence::Pending(8).join(Fence::Pending(4)), Fence::Pending(8));
        assert_eq!(Fence::from_epoch(Fence::Pending(6).epoch()), Fence::Pending(6));
        assert_eq!(Fence::from_epoch(Fence::Done.epoch()), Fence::Done);
    }

    #[test]
    fn deferred_drain_crosses_batches_without_growing_quarantine() {
        let e = setup(40, 1024);
        let dm = FenceMap::new(0);
        let initial_capacity = e.frames.deferred.lock().capacity();
        for i in 0..37 {
            let id = e.alloc(0).unwrap();
            let epoch = if i == 0 { 8 } else { 4 };
            e.frames.release_after(&e.pools, &e.a, &dm, id, Fence::Pending(epoch)).unwrap();
        }
        assert_eq!(e.frames.deferred(), 37);
        assert_eq!(e.frames.deferred.lock().capacity(), initial_capacity);
        dm.confirm(4);
        assert_eq!(e.frames.drain_deferred(&e.pools, &e.a, &dm), 36);
        assert_eq!(e.frames.deferred(), 1);
        assert_eq!(e.budget(), 1023);
        dm.confirm(8);
        assert_eq!(e.frames.drain_deferred(&e.pools, &e.a, &dm), 1);
        assert_eq!(e.budget(), 1024);
        assert_eq!(e.frames.deferred.lock().capacity(), initial_capacity);
    }

    /// Снятые отображения не подтверждены: запись снята, но кадры и
    /// квота ждут в карантине до подтверждения поколения.
    #[test]
    fn unconfirmed_unmaps_keep_the_frames_out_of_the_pool() {
        let e = setup(8, 1024);
        let id = e.alloc(0).unwrap();
        let dm = FenceMap::new(0);
        e.frames.release_after(&e.pools, &e.a, &dm, id, Fence::Pending(4)).unwrap();
        assert!(e.frames.range_info(id).is_none(), "the record is gone at once");
        assert_eq!(e.frames.release(&e.pools, &e.a, &dm, id), Err(FrameError::NoSuchFrame(id)));
        assert_eq!(e.frames.deferred(), 1);
        assert_eq!(e.budget(), 1023, "quota stays charged");
        assert_eq!(e.st.lock().unwrap().live.len(), 1, "frames not freed");

        dm.confirm(2);
        assert_eq!(e.frames.drain_deferred(&e.pools, &e.a, &dm), 0, "an older generation is not enough");
        assert_eq!(e.frames.deferred(), 1);

        dm.confirm(4);
        assert_eq!(e.frames.drain_deferred(&e.pools, &e.a, &dm), 1);
        assert_eq!(e.frames.deferred(), 0);
        assert_eq!(e.budget(), 1024);
        assert!(e.st.lock().unwrap().live.is_empty());
        assert_eq!(e.frames.drain_deferred(&e.pools, &e.a, &dm), 0, "empty: fast path");
    }

    /// Подтверждение пришло, пока release ещё шёл (барьер вышел по
    /// бюджету, а ядро успело ответить): карантин не нужен.
    #[test]
    fn a_fence_confirmed_by_release_time_frees_at_once() {
        let e = setup(8, 1024);
        let id = e.alloc(0).unwrap();
        let dm = FenceMap::new(0);
        dm.confirm(4);
        e.frames.release_after(&e.pools, &e.a, &dm, id, Fence::Pending(4)).unwrap();
        assert_eq!(e.frames.deferred(), 0);
        assert_eq!(e.budget(), 1024);
    }

    /// Возврат WC-диапазона: барьер retype к WB не дождался всех ядер —
    /// кадры ждут его поколения.
    #[test]
    fn an_unconfirmed_writeback_retype_quarantines_the_frames() {
        let e = setup(8, 1024);
        let id = e.alloc(0).unwrap();
        e.frames.begin_retype(id, CacheAttr::Wc).unwrap();
        e.frames.finish_retype(&e.pools, &e.a, &NoDirectMap, id, CacheAttr::Wc).unwrap();
        let dm = FenceMap::new(6);
        e.frames.release(&e.pools, &e.a, &dm, id).unwrap();
        assert_eq!(e.frames.deferred(), 1);
        assert_eq!(e.budget(), 1023);
        dm.confirm(6);
        assert_eq!(e.frames.drain_deferred(&e.pools, &e.a, &dm), 1);
        assert_eq!(e.budget(), 1024);
    }

    /// Отложенный release посреди retype: поколение едет в слоте `Dying`,
    /// и retype, освобождая кадры, ставит их в карантин.
    #[test]
    fn a_fence_given_mid_retype_reaches_the_retype_that_frees() {
        let e = setup(8, 1024);
        let id = e.alloc(0).unwrap();
        e.frames.begin_retype(id, CacheAttr::Wc).unwrap();
        let dm = FenceMap::new(0);
        e.frames.release_after(&e.pools, &e.a, &dm, id, Fence::Pending(8)).unwrap();
        assert_eq!(e.frames.deferred(), 0, "the retype owns it");
        e.frames.finish_retype(&e.pools, &e.a, &dm, id, CacheAttr::Wc).unwrap();
        assert_eq!(e.frames.deferred(), 1, "freed by the retype into quarantine");
        assert_eq!(e.budget(), 1023);
        dm.confirm(8);
        assert_eq!(e.frames.drain_deferred(&e.pools, &e.a, &dm), 1);
        assert_eq!(e.budget(), 1024);
        assert!(e.st.lock().unwrap().live.is_empty());
    }

    #[test]
    fn pool_memory_has_one_type_and_retypes_one_at_a_time() {
        let e = setup(8, 1024);
        let id = e.alloc(0).unwrap();
        let dm = LogMap::default();
        assert_eq!(e.frames.map_type(id, None), Ok(MapType::Ready(CacheAttr::Wb)));
        assert_eq!(e.frames.map_type(id, Some(CacheAttr::Wc)), Ok(MapType::Retype(CacheAttr::Wc)));
        let (phys, pages) = e.frames.begin_retype(id, CacheAttr::Wc).unwrap();
        assert_eq!(pages, 1);
        assert_eq!(e.frames.map_type(id, None), Err(FrameError::Busy), "no map mid-retype");
        assert_eq!(e.frames.begin_retype(id, CacheAttr::Uc), Err(FrameError::Busy));
        e.frames.finish_retype(&e.pools, &e.a, &dm, id, CacheAttr::Wc).unwrap();
        assert_eq!(e.frames.map_type(id, None), Ok(MapType::Ready(CacheAttr::Wc)));
        assert_eq!(e.frames.map_type(id, Some(CacheAttr::Wc)), Ok(MapType::Ready(CacheAttr::Wc)));
        assert_eq!(e.frames.range_info(id).unwrap().2, CacheAttr::Wc);
        // Release puts the direct map back to writeback before the pool gets it.
        e.frames.release(&e.pools, &e.a, &dm, id).unwrap();
        assert_eq!(*dm.log.lock().unwrap(), alloc::vec![(phys.as_usize(), CacheAttr::Wc), (phys.as_usize(), CacheAttr::Wb)]);
        assert_eq!(e.budget(), 1024);
    }

    /// Releases the range from inside the retype: the window where the
    /// retype waits for the other CPUs.
    struct ReleasingMap<'a> {
        env: &'a Env,
        id: usize,
        log: LogMap,
    }

    impl DirectMap for ReleasingMap<'_> {
        fn retype(&self, phys: PhysicalAddress, len: usize, cache: CacheAttr) -> Result<Fence, MapError> {
            if cache != CacheAttr::Wb {
                self.env.frames.release(&self.env.pools, &self.env.a, &NoDirectMap, self.id).unwrap();
                assert_eq!(self.env.budget(), 1023, "still out: the retype owns it");
                assert!(self.env.frames.range_info(self.id).is_none(), "gone for everyone else");
            }
            self.log.retype(phys, len, cache)
        }
        fn clean(&self, _: PhysicalAddress, _: usize) {}
    }

    #[test]
    fn a_range_released_mid_retype_is_freed_by_the_retype() {
        let e = setup(8, 1024);
        let id = e.alloc(0).unwrap();
        let (phys, _) = e.frames.begin_retype(id, CacheAttr::Wc).unwrap();
        let dm = ReleasingMap { env: &e, id, log: LogMap::default() };
        e.frames.finish_retype(&e.pools, &e.a, &dm, id, CacheAttr::Wc).unwrap();
        assert_eq!(
            *dm.log.log.lock().unwrap(),
            alloc::vec![(phys.as_usize(), CacheAttr::Wc), (phys.as_usize(), CacheAttr::Wb)],
            "writeback again before the pool gets it"
        );
        assert_eq!(e.budget(), 1024);
        assert!(e.st.lock().unwrap().live.is_empty());
        assert_eq!(e.frames.release(&e.pools, &e.a, &NoDirectMap, id), Err(FrameError::NoSuchFrame(id)));
    }

    #[test]
    fn a_range_released_before_its_retype_runs_is_freed_untouched() {
        let e = setup(8, 1024);
        let id = e.alloc(0).unwrap();
        let dm = LogMap::default();
        e.frames.begin_retype(id, CacheAttr::Wc).unwrap();
        e.frames.release(&e.pools, &e.a, &dm, id).unwrap();
        assert_eq!(e.budget(), 1023);
        e.frames.finish_retype(&e.pools, &e.a, &dm, id, CacheAttr::Wc).unwrap();
        assert!(dm.log.lock().unwrap().is_empty(), "the direct map never changed");
        assert_eq!(e.budget(), 1024);
    }

    #[test]
    fn a_failed_retype_keeps_the_type_and_device_ranges_never_retype() {
        let e = setup(8, 1024);
        let id = e.alloc(0).unwrap();
        e.frames.begin_retype(id, CacheAttr::Wc).unwrap();
        let failing = LogMap { fail: true, ..Default::default() };
        assert_eq!(
            e.frames.finish_retype(&e.pools, &e.a, &failing, id, CacheAttr::Wc),
            Err(FrameError::Allocator(MapError::OutOfMemory))
        );
        assert_eq!(e.frames.map_type(id, None), Ok(MapType::Ready(CacheAttr::Wb)));
        let regs = e.frames.seed_mmio(PhysicalAddress::new(0xFE00_0000), 1, CacheAttr::Uc).unwrap();
        assert_eq!(e.frames.map_type(regs, Some(CacheAttr::Wc)), Ok(MapType::Weaker));
        assert_eq!(e.frames.map_type(regs, None), Ok(MapType::Ready(CacheAttr::Uc)));
        assert_eq!(e.frames.begin_retype(regs, CacheAttr::Wc), Err(FrameError::Immortal));
    }

    #[test]
    fn only_a_seeded_uncached_range_is_a_device() {
        let e = setup(8, 1024);
        let seed = |cache| e.frames.seed_mmio(PhysicalAddress::new(0xFE00_0000), 1, cache).unwrap();
        assert!(e.frames.is_device(seed(CacheAttr::Uc)) && e.frames.is_device(seed(CacheAttr::Wc)));
        assert!(!e.frames.is_device(seed(CacheAttr::Wb)), "a firmware table");
        // Pool memory that a device streams from is still memory.
        let ram = e.alloc(0).unwrap();
        assert!(!e.frames.is_device(ram));
        e.frames.begin_retype(ram, CacheAttr::Uc).unwrap();
        assert!(!e.frames.is_device(ram));
    }

    #[test]
    fn alloc_registers_range_and_object_id_roundtrips() {
        let e = setup(8, 1024);
        let id = e.alloc(2).unwrap();
        assert_eq!(decode_object_type(id), FrameRangeKObj::OBJID);
        let index = FrameTable::frame_from_object_id(id).unwrap();
        assert_eq!(FrameTable::frame_object_id(index), id);
        let (phys, pages) = e.frames.phys_pages(id).unwrap();
        assert_eq!(pages, 4, "order 2 — четыре страницы 4К");
        assert_eq!(
            phys.as_usize() % (4 << 12),
            0,
            "диапазон выровнен на свой размер"
        );
        assert_eq!(e.st.lock().unwrap().live.len(), 1);
        assert_eq!(e.budget(), 1020, "квота списана вместе с выделением");
    }

    #[test]
    fn alloc_checks_order_before_touching_anything() {
        let e = setup(8, 1024);
        assert_eq!(
            e.alloc(MAX_ORDER as usize + 1),
            Err(FrameError::OrderTooLarge(MAX_ORDER as usize + 1))
        );
        assert_eq!(
            e.alloc(usize::MAX),
            Err(FrameError::OrderTooLarge(usize::MAX)),
            "order обязан конвертироваться в u8 без усечения"
        );
        assert_eq!(e.frames.allocated(), 0);
        assert_eq!(e.st.lock().unwrap().alloc_calls, 0);
        assert_eq!(e.budget(), 1024, "отказ не должен списывать бюджет");
    }

    #[test]
    fn exhausted_pool_is_reported_before_allocator() {
        let e = setup(8, 2);
        assert_eq!(
            e.alloc(2),
            Err(FrameError::Pool(PoolError::Quota {
                requested: 4,
                available: 2
            })),
            "квота проверяется до обращения к аллокатору"
        );
        assert_eq!(e.st.lock().unwrap().alloc_calls, 0);
        assert_eq!(e.frames.allocated(), 0);
    }

    #[test]
    fn allocator_failure_returns_quota() {
        let e = setup(8, 1024);
        e.st.lock().unwrap().fail_alloc = true;
        assert_eq!(
            e.alloc(0),
            Err(FrameError::Allocator(MapError::OutOfMemory))
        );
        assert_eq!(e.budget(), 1024, "невзятая память оплачена быть не должна");
        assert_eq!(
            e.frames.allocated(),
            0,
            "отказ аллокатора не сжигает монотонный индекс"
        );
        e.st.lock().unwrap().fail_alloc = false;
        let id = e.alloc(0).unwrap();
        assert_eq!(FrameTable::frame_from_object_id(id), Some(0));
    }

    #[test]
    fn full_table_returns_both_frames_and_quota() {
        // max_ranges = 0: claim отказывает, хотя аллокатор память дал
        let (a, st) = MockPageAllocator::new(1024);
        let pools = PoolTable::new(4);
        let pool = pools.create(1024, MAX_ORDER).unwrap();
        let frames = FrameTable::new(0);
        assert_eq!(
            frames.alloc(&pools, &a, pool, 0),
            Err(FrameError::Exhausted)
        );
        let s = st.lock().unwrap();
        assert_eq!(s.free_calls, 1, "взятые кадры возвращены");
        assert!(s.live.is_empty());
        drop(s);
        assert_eq!(pools.available(pool), Some(1024), "квота возвращена");
    }

    #[test]
    fn release_frees_refunds_and_blocks_double_release() {
        let e = setup(8, 1024);
        let id = e.alloc(3).unwrap();
        assert_eq!(e.budget(), 1024 - 8);
        assert!(e.release(id).is_ok());
        {
            let s = e.st.lock().unwrap();
            assert_eq!(s.free_calls, 1);
            assert!(s.live.is_empty());
        }
        assert_eq!(e.budget(), 1024, "квота вернулась вместе с кадрами");
        assert_eq!(e.frames.phys_pages(id), None);
        assert_eq!(
            e.release(id),
            Err(FrameError::NoSuchFrame(id)),
            "двойное освобождение одних кадров невозможно"
        );
        assert_eq!(
            e.budget(),
            1024,
            "повторный release не должен возвращать квоту второй раз"
        );
    }

    #[test]
    fn seed_registers_boot_segment_verbatim_and_is_immortal() {
        let e = setup(8, 1024);
        // Сегменты bootloader'а не кратны степени двойки
        let id = e.frames.seed(PhysicalAddress::new(0x8000_1000), 3).unwrap();
        assert_eq!(
            e.frames.phys_pages(id),
            Some((PhysicalAddress::new(0x8000_1000), 3))
        );
        assert_eq!(e.release(id), Err(FrameError::Immortal));
        assert_eq!(e.st.lock().unwrap().free_calls, 0);
        assert_eq!(
            e.budget(),
            1024,
            "чужая память не оплачивается из бюджета пула"
        );
        assert_eq!(
            e.frames.seed(PhysicalAddress::new(0x1000), 0),
            Err(FrameError::Empty)
        );
    }

    #[test]
    fn a_freed_slot_returns_under_a_new_generation() {
        let e = setup(1, 1024);
        let first = e.alloc(0).unwrap();
        assert!(e.release(first).is_ok());
        // Одного слота хватает на сколько угодно alloc/release подряд:
        // таблица ограничивает живые диапазоны, а не историю.
        for _ in 0..64 {
            let next = e.alloc(0).unwrap();
            assert_ne!(
                first, next,
                "старое поколение не алиасит новый диапазон (CWE-672)"
            );
            assert_eq!(e.frames.range_info(first), None, "id прежнего поколения мёртв");
            assert!(e.frames.range_info(next).is_some());
            assert!(e.release(next).is_ok());
        }
        assert_eq!(e.frames.allocated(), 1, "фронтир не вырос");
        assert_eq!(e.frames.live(), 0);
    }

    #[test]
    fn exhaustion_is_honest_error() {
        let e = setup(1, 1024);
        assert!(e.alloc(0).is_ok());
        assert_eq!(e.alloc(0), Err(FrameError::Exhausted));
    }

    #[test]
    fn foreign_type_and_ahead_of_counter_are_not_frames() {
        let e = setup(8, 1024);
        let _ = e.alloc(0).unwrap();
        let foreign = encode_object_id(SyncKObj::OBJID, 0);
        assert_eq!(FrameTable::frame_from_object_id(foreign), None);
        for bogus in [foreign, FrameTable::frame_object_id(5)] {
            assert_eq!(e.frames.phys_pages(bogus), None);
            assert_eq!(e.release(bogus), Err(FrameError::NoSuchFrame(bogus)));
        }
    }
}
