//! Группа памяти: выделение кадров из пула, отображение в адресное
//! пространство, снятие отображения, завод пустого адресного пространства
//! (нового процесса — `AS_CREATE`, конвейер загрузки исполняемого кода
//! из юзерспейса).
//!
//! Ядро не копирует данные: оно связывает кап диапазона кадров с капом
//! адресного пространства. Но с шага 14 (план §3.3) оно ВЕДЁТ unmap-реестр
//! производных отображений ([`system_types::unmap::UnmapRegistry`]):
//! `MEM_MAP` записывает место (AS, va, len) за object id диапазона,
//! `MEM_UNMAP` вычёркивает/расщепляет записи, а ревокация владения
//! (`CAP_REVOKE`/`CAP_DESTROY_OWNED` на диапазоне) sweep'ом вырывает
//! производные из чужих vspace ДО возврата кадров пулу — иначе pooled-кадры
//! оставались бы замаплены в живых процессах (доступ к освобожденной
//! памяти на уровне MMU). Единственная политика, которую слой добавляет
//! к уже существующим проверкам, — запрошенные права обязаны быть
//! поднабором прав капа кадра, иначе отчеканенная с одним `READ`
//! ссылка смогла бы отобразить кадр на запись.
//!
//! `MEM_PROTECT` меняет PTE на месте, без окна «unmap + map»; для
//! ленивых резервов также меняются права, используемые при будущем коммите.
//!
//! # Порядок локов
//!
//! Ячейка процесса вызывающего (резолв капов, не более одной) -> [ОТПУСТИТЬ] ->
//! ячейка пула -> ячейка диапазона -> [ОТПУСТИТЬ] -> ячейка процесса-владельца
//! AS. Две процессные ячейки одновременно не удерживаются никогда: резолв
//! возвращает числа, а не заимствования.
//!
//! `MEM_MAP` дополнительно держит серий-лок деривации (`OBJECT_LOCKS`)
//! вокруг пары «map → запись в реестр»: параллельный `CAP_REVOKE` на другом
//! ядре под тем же локом изымает и кап, и записи реестра — материализация
//! производной и её учёт не расходятся во времени. Порядок «серий-лок →
//! ячейка процесса» — как у всех операций деривации (`crate::cap`).
//!
//! Правка 2026-12-07: под `OBJECT_LOCKS` запрещено ждать TLB-барьер —
//! сисколл-тело исполняется с IF=0 (SFMASK), и ядро, спинящее на локе,
//! не ответит на shootdown-IPI. Отзыв (revoke/`mem_release_frame`)
//! захватывает записи реестра под локом, а вырывание отображений,
//! барьер и возврат кадров делает после его отпускания (`unmap_sites`,
//! `unmap_derived`).
//!
//! Правка 2026-12-07 (2): спин на ядерном локе (`ksync`) и сам барьер
//! теперь обслуживают shootdown — правило выше остаётся практикой
//! (не держать лок на время барьера), а не защитой от дедлока.

use system_types::capability::{CapError, CapabilityData, Rights};
use system_types::frames::{FrameError, FrameTable};
use system_types::traits::vm::SystemPageAllocator;
use system_types::kobject::{AddressSpaceKObj, FrameRangeKObj, MemoryPoolKObj};
use system_types::task::{cap_handle_index, CapId, Process};
use system_types::traits::arch::Arch;
use system_types::traits::vm::{MapError, MemoryFlags, PageSize, PhysicalAddress, VirtualAddress, VirtualMemory};
use alloc::vec::Vec;

use crate::abi::CapKind;
use crate::cap::{resolve_in_process, resolve_with_rights, rights_from_arg, OBJECT_LOCKS};
use crate::dispatch::{Syscall, SyscallCtx};
use crate::syserr::SysError;
use task_manager::ReadyQueueOps;
use system_types::kobject::TaskGroupKObj;
use system_types::task_group::{TG_QUOTA_MEM, TG_QUOTA_PROCS};
use system_types::unmap::Keep;

/// `MEM_MAP`'s rights word, split.
#[derive(Clone, Copy)]
struct MapWord {
    rights: Rights,
    /// The memory type the caller asks for (`None`: the range's own).
    cache: Option<system_types::frames::CacheAttr>,
    /// [`crate::abi::MAP_PIN`].
    pinned: bool,
}

/// Splits `MEM_MAP`'s rights word.
fn map_word(word: usize) -> Result<MapWord, SysError> {
    use crate::abi::{MAP_CACHE_DEFAULT, MAP_CACHE_MASK, MAP_CACHE_SHIFT, MAP_CACHE_UC, MAP_CACHE_WC, MAP_PIN};
    use system_types::frames::CacheAttr;
    let known = u32::MAX as usize | MAP_CACHE_MASK << MAP_CACHE_SHIFT | MAP_PIN;
    if word & !known != 0 {
        return Err(SysError::BadArgument);
    }
    let rights = rights_from_arg(word & u32::MAX as usize)?;
    let cache = match (word >> MAP_CACHE_SHIFT) & MAP_CACHE_MASK {
        MAP_CACHE_DEFAULT => None,
        MAP_CACHE_WC => Some(CacheAttr::Wc),
        MAP_CACHE_UC => Some(CacheAttr::Uc),
        _ => return Err(SysError::BadArgument),
    };
    Ok(MapWord { rights, cache, pinned: word & MAP_PIN != 0 })
}

/// Returns an orphaned range to its pool once nothing maps it
/// (`after`: the TLB barrier of its last unmap) and its pages to the
/// owner's group. A free function: the kill path has no `Syscall`.
pub fn release_orphan<A: system_types::traits::arch::Arch>(
    frames: &FrameTable,
    pools: &system_types::pool::PoolTable,
    pages: &dyn SystemPageAllocator,
    groups: Option<&system_types::task_group::TaskGroupTable>,
    orphan: &system_types::unmap::Orphan,
    after: system_types::frames::Fence,
) {
    let direct = crate::ArchDirectMap::<A>::NEW;
    let released = frames.release_after(pools, pages, &direct, orphan.frame, after);
    frames.drain_deferred(pools, pages, &direct);
    if released.is_ok()
        && let (Some(groups), Some(group), Some(n)) = (groups, orphan.group, orphan.pages)
    {
        groups.refund(group, TG_QUOTA_MEM, n);
    }
}

/// Гранулярность, в которой живут и кадры, и квоты пулов.
const PAGE_BYTES: usize = PageSize::Kb4.bytes();

/// Пакет анонимной памяти (страниц): столько кадров `MEM_ANON` берёт и
/// `MEM_UNMAP` возвращает за один заход под локом ячейки (2 МиБ).
pub(crate) const ANON_BATCH: usize = 512;
/// Pages zeroed or copied between two openings for interrupts.
pub(crate) const BREATH_PAGES: usize = 64;

/// The span of a large leaf the arch pager may use (x86: 2 MiB); the
/// batches of [`Syscall::unmap_range`] align to it.
const LEAF_SPAN: usize = 2 << 20;

/// `kinds`-слово `MEM_ANON`/`MEM_MOVE`: род первого капа (биты 0..8),
/// род второго (8..16), остаток (16..).
fn split_kinds(word: usize) -> Result<(CapKind, CapKind, usize), SysError> {
    let a = CapKind::from_arg(word & 0xff).ok_or(SysError::BadArgument)?;
    let b = CapKind::from_arg((word >> 8) & 0xff).ok_or(SysError::BadArgument)?;
    Ok((a, b, word >> 16))
}

/// Число страниц интервала: ненулевой, выровненный, без переполнения.
fn page_count(va: usize, len: usize) -> Result<usize, SysError> {
    if len == 0 || len % PAGE_BYTES != 0 {
        return Err(SysError::Map(MapError::InvalidLength));
    }
    if va % PAGE_BYTES != 0 {
        return Err(SysError::Map(MapError::NotAligned));
    }
    va.checked_add(len).ok_or(SysError::Map(MapError::OutOfRegion))?;
    Ok(len / PAGE_BYTES)
}

impl<'a, A: Arch> Syscall<'a, A> {
    pub(crate) fn frame_range(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        kind: CapKind,
        need: Rights,
    ) -> Result<
        (
            usize,
            PhysicalAddress,
            usize,
            system_types::frames::CacheAttr,
            Rights,
        ),
        SysError,
    > {
        self.procs.with_process_ref(ctx.proc, |p| {
            let (object, rights) = resolve_with_rights::<A, FrameRangeKObj>(p, handle, kind, need)?;
            let (phys, pages, cache) = self
                .frames
                .range_info(object)
                .ok_or(SysError::BadCapHandle(handle))?;
            let bounds = match kind {
                CapKind::Owned => None,
                CapKind::Ref => p
                    .ref_cap::<FrameRangeKObj>(system_types::task::CapId::new(
                        system_types::task::cap_handle_index(handle),
                    ))
                    .and_then(|reference| reference.range_bounds()),
            };
            let (base, len) = bounds.unwrap_or((phys.as_usize(), pages * PAGE_BYTES));
            Ok((
                object,
                PhysicalAddress::new(base),
                len / PAGE_BYTES,
                cache,
                rights,
            ))
        })?
    }

    pub(crate) fn mem_slice(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        if args[3] == 0 || args[2] % PAGE_BYTES != 0 || args[3] % PAGE_BYTES != 0 {
            return Err(SysError::BadArgument);
        }
        let (frame_obj, phys, pages, _, rights) = self.frame_range(ctx, args[0], kind, Rights::MINT)?;
        let end = args[2].checked_add(args[3]).ok_or(SysError::BadArgument)?;
        let limit = phys
            .as_usize()
            .checked_add(pages * PAGE_BYTES)
            .ok_or(SysError::BadArgument)?;
        if args[2] < phys.as_usize() || end > limit {
            return Err(SysError::BadArgument);
        }
        let handle = self.cap_mint(ctx, &[args[0], args[1], rights.bits() as usize, 0, 0, 0])?;
        let _object = OBJECT_LOCKS.lock(frame_obj);
        self.procs.with_process(ctx.proc, |p| {
            p.restrict_range_reference(
                system_types::task::CapId::<FrameRangeKObj>::new(system_types::task::cap_handle_index(
                    handle,
                )),
                args[2],
                args[3],
            )
        })??;
        Ok(handle)
    }

    /// `MEM_ALLOC(pool_handle, pool_kind, order) -> frame_handle`.
    ///
    /// Квоту пула списывает и возвращает сам `FrameTable`; здесь остаётся
    /// откат на случай, когда кап не встал в таблицу вызывающего. Шаг 22:
    /// страницы диапазона заряжаются группе ВЫЗЫВАЮЩЕГО (владельца капа
    /// диапазона) — возврат при снятии капа (`mem_release_frame`) и
    /// ревокации.
    pub fn mem_alloc(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let pool = self.resolve_cap_object::<MemoryPoolKObj>(ctx, args[0], kind, Rights::ALLOC)?;
        // Лок ячейки отпущен resolve_cap_object: дальше пул и кадры.
        // Карантин (правка 2026-12-07): подтверждённые кадры — обратно в
        // пул до выдачи новых (быстрый путь — одно атомарное чтение).
        self.frames
            .drain_deferred(self.pools, self.pages, &crate::ArchDirectMap::<A>::NEW);
        let object_id = self.frames.alloc(self.pools, self.pages, pool, args[2])?;
        // Шаг 22: страниц диапазона — группе вызывающего ДО вставки капа
        // (deny — без следов в таблицах вызывающего). Число страниц — из
        // записи диапазона (order уже валидирован frames.alloc).
        let pages = self
            .frames
            .range_info(object_id)
            .map(|(_, pages, _)| pages as u64)
            .ok_or(SysError::Frame(FrameError::NoSuchFrame(object_id)))?;
        if let Err(e) = self.group_charge_of_proc(ctx.proc, TG_QUOTA_MEM, pages) {
            let _ = self.frames.release(self.pools, self.pages, &crate::ArchDirectMap::<A>::NEW, object_id);
            return Err(e);
        }
        let inserted = self.procs.with_process(ctx.proc, |p| {
            p.insert_owned::<FrameRangeKObj>(CapabilityData::new(object_id))
        });
        match inserted {
            Ok(Ok(id)) => Ok(id.handle()),
            // Кап не встал на место: кадры обязаны вернуться в пул вместе с
            // квотами (пула И группы), иначе отказ сисколла стоил бы процессу
            // памяти.
            Ok(Err(e)) => {
                let _ = self.frames.release(self.pools, self.pages, &crate::ArchDirectMap::<A>::NEW, object_id);
                self.group_refund_of_proc(ctx.proc, TG_QUOTA_MEM, pages);
                Err(SysError::Cap(e))
            }
            Err(e) => {
                let _ = self.frames.release(self.pools, self.pages, &crate::ArchDirectMap::<A>::NEW, object_id);
                self.group_refund_of_proc(ctx.proc, TG_QUOTA_MEM, pages);
                Err(SysError::Process(e))
            }
        }
    }

    /// `MEM_MAP(frame_handle, frame_kind, as_handle, as_kind, va, rights_bits)`.
    ///
    /// Отображается ВЕСЬ диапазон кадра: длины в ABI нет, она берётся из
    /// реестра диапазонов. AS может принадлежать другому процессу — это и есть
    /// право посредника положить общее кольцо URPC в адресное пространство
    /// клиента; полномочием служит сам кап AS с правом `MAP`.
    ///
    /// v3 (п.19): cache-атрибут диапазона (UC/WC из res_desc сид-мап)
    /// форсируется в PTE — writeback-мап UC-диапазона недопустим
    /// (план 3.6.5); у пуловых кадров атрибут WB — поведение прежнее.
    ///
    /// Шаг 14: успешный map фиксируется в unmap-реестре — место (AS, va,
    /// len) за object id диапазона. Пара «map → запись» идёт под
    /// серий-локом деривации: параллельный revoke на другом ядре под тем
    /// же локом изымает и кап (фаза 2), и записи реестра (фаза 2.5) —
    /// между материализацией отображения и его учётом нет окна.
    ///
    /// Правка 2026-12-07 (барьер вне OBJECT_LOCKS): путь revoke больше
    /// НЕ ждёт TLB-барьер под серий-локом. Тело сисколла исполняется с
    /// IF=0 (SFMASK гасит IF на входе в syscall), и ядро, спинящее на
    /// `OBJECT_LOCKS` в чужом сисколле, не ответило бы на shootdown-IPI
    /// — барьер выходил бы по бюджету (~0,5 с) без этого ядра. Теперь
    /// ждущие барьер куски (sweep `unmap_derived`-хвост, retype псевдонима)
    /// разнесены за отпирание лока; лок держит только поиск+захват
    /// записей реестра, тянуть его через барьер некому.
    pub fn mem_map(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        self.mem_map_window(ctx, args, None)
    }

    /// `MEM_MAP_RANGE(frame, kinds, as, va, word, range)` — `MEM_MAP` of
    /// pages `[first, first + n)` of the cap's own window
    /// (`range = first | n << 32`).
    pub fn mem_map_range(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let (_, _, rest) = split_kinds(args[1])?;
        if rest != 0 {
            return Err(SysError::BadArgument);
        }
        let first = args[5] & 0xFFFF_FFFF;
        let n = args[5] >> 32;
        if n == 0 {
            return Err(SysError::Map(MapError::InvalidLength));
        }
        let plain = [args[0], args[1] & 0xff, args[2], (args[1] >> 8) & 0xff, args[3], args[4]];
        self.mem_map_window(ctx, &plain, Some((first, n)))
    }

    /// `MEM_SLICE_AT(frame, kind, byte_off, len)` — `MEM_SLICE` with the
    /// offset counted from the cap's own window.
    pub(crate) fn mem_slice_at(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (_, phys, _, _, _) = self.frame_range(ctx, args[0], kind, Rights::MINT)?;
        let base = phys.as_usize().checked_add(args[2]).ok_or(SysError::BadArgument)?;
        self.mem_slice(ctx, &[args[0], args[1], base, args[3], 0, 0])
    }

    /// `POOL_QUERY(pool, kind)` — the pages the caller can still draw
    /// from `pool`: the pool's own remainder, capped by the caller's
    /// task-group memory headroom (every MEM_ALLOC/MEM_ANON pays both).
    pub(crate) fn pool_query(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let pool = self.resolve_cap_object::<MemoryPoolKObj>(ctx, args[0], kind, Rights::ALLOC)?;
        let left = self
            .pools
            .available(pool)
            .ok_or(SysError::Pool(system_types::pool::PoolError::NoSuchPool(pool)))?;
        let group = self.procs.with_process_ref(ctx.proc, |p| p.group()).map_err(SysError::Process)?;
        let headroom = match (self.groups, group) {
            (Some(groups), Some(g)) => groups.headroom(g, TG_QUOTA_MEM).unwrap_or(0),
            _ => u64::MAX,
        };
        Ok(left.min(usize::try_from(headroom).unwrap_or(usize::MAX)))
    }

    /// `POOL_SPLIT(parent_pool, kind | flags, pages, max_order, keep) -> owned_subpool`.
    pub(crate) fn pool_split(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1] & !crate::abi::POOL_CEILING).ok_or(SysError::BadArgument)?;
        let ceiling = args[1] & crate::abi::POOL_CEILING != 0;
        let pages = args[2];
        if pages == 0 {
            return Err(SysError::BadArgument);
        }
        let max_order = if args[3] == usize::MAX {
            None
        } else {
            Some(u8::try_from(args[3]).map_err(|_| SysError::BadArgument)?)
        };
        let parent = self.resolve_cap_object::<MemoryPoolKObj>(ctx, args[0], kind, Rights::ALLOC)?;
        let sub_obj = if ceiling {
            self.pools.subdivide_ceiling(parent, pages, max_order, args[4])
        } else {
            self.pools.subdivide(parent, pages, max_order)
        }
        .map_err(SysError::Pool)?;
        match self.procs.with_process(ctx.proc, |p| {
            p.insert_owned::<MemoryPoolKObj>(CapabilityData::new(sub_obj))
        }) {
            Ok(Ok(cap)) => Ok(cap.handle()),
            Ok(Err(e)) => {
                self.pools.destroy(sub_obj);
                Err(SysError::Cap(e))
            }
            Err(e) => {
                self.pools.destroy(sub_obj);
                Err(SysError::Process(e))
            }
        }
    }

    fn mem_map_window(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        window: Option<(usize, usize)>,
    ) -> Result<usize, SysError> {
        // Самые дешёвые проверки первыми, до взятия локов.
        let frame_kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let space_kind = CapKind::from_arg(args[3]).ok_or(SysError::BadArgument)?;
        let word = map_word(args[5])?;
        // A retype of pool memory waits for every CPU, so it runs outside
        // every lock and the map starts over afterwards. Once: a range
        // retyped again in between is someone else's race to win.
        let mut retyped = false;
        loop {
            // The ids the two handles name now; locked, then resolved
            // again under the locks (a reused slot starts over).
            let expect = self.procs.with_process_ref(ctx.proc, |p| {
                let frame = resolve_with_rights::<A, FrameRangeKObj>(p, args[0], frame_kind, Rights::MAP)?.0;
                let space = resolve_in_process::<A, AddressSpaceKObj>(p, args[2], space_kind, Rights::MAP)?;
                Ok::<_, SysError>((frame, space))
            })??;
            let (frame_obj, to) = {
                // The frame range's and the space's locks: «map → record»
                // is atomic against revoke/destroy of the range (sweep
                // under the range's lock) and against unmap/protect of
                // the space. It also makes «not mapped anywhere →
                // begin_retype» atomic against other maps of the range.
                let _objects = OBJECT_LOCKS.lock_two(expect.0, expect.1);
                match self.map_locked(ctx, args, word, frame_kind, space_kind, window, expect)? {
                    MapStep::Mapped => return Ok(0),
                    MapStep::Moved => continue,
                    MapStep::Retype(..) if retyped => return Err(SysError::Frame(FrameError::Busy)),
                    MapStep::Retype(frame, to) => (frame, to),
                }
            };
            self.frames
                .finish_retype(self.pools, self.pages, &crate::ArchDirectMap::<A>::NEW, frame_obj, to)?;
            retyped = true;
        }
    }

    /// `MEM_MAP` under `OBJECT_LOCKS`: maps and records the mapping
    /// (`None`), or, when pool memory asks for another memory type than
    /// it has, starts the retype and returns what to finish outside the
    /// lock. A range mapped anywhere keeps its type: its mappings were
    /// made for it.
    fn map_locked(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        word: MapWord,
        frame_kind: CapKind,
        space_kind: CapKind,
        window: Option<(usize, usize)>,
        expect: (usize, usize),
    ) -> Result<MapStep, SysError> {
        use system_types::frames::MapType;
        let (rights, requested) = (word.rights, word.cache);
        // Оба капа принадлежат вызывающему — резолвятся под ОДНИМ локом ячейки.
        let (frame_obj, phys, pages, _, frame_rights) = self.frame_range(ctx, args[0], frame_kind, Rights::MAP)?;
        // A part of the cap's window (MEM_MAP_RANGE): pages from its start.
        let (phys, pages) = match window {
            None => (phys, pages),
            Some((first, n)) => {
                let end = first.checked_add(n).ok_or(SysError::Map(MapError::InvalidLength))?;
                if n == 0 || end > pages {
                    return Err(SysError::Map(MapError::InvalidLength));
                }
                (PhysicalAddress::new(phys.as_usize() + first * PAGE_BYTES), n)
            }
        };
        let space_obj = self.procs.with_process_ref(ctx.proc, |p| {
            resolve_in_process::<A, AddressSpaceKObj>(p, args[2], space_kind, Rights::MAP)
        })??;
        if (frame_obj, space_obj) != expect {
            return Ok(MapStep::Moved);
        }
        if !frame_rights.contains(rights) {
            return Err(SysError::Cap(CapError::RightsMismatch));
        }
        // A device range takes a stronger type than its own, never a
        // weaker one (registers must not become cacheable); pool memory
        // takes any type, one at a time.
        let effective = match self.frames.map_type(frame_obj, requested)? {
            MapType::Ready(cache) => cache,
            MapType::Weaker => return Err(SysError::BadArgument),
            MapType::Retype(to) => {
                if self.unmap.site_count(frame_obj) != 0 {
                    return Err(SysError::Frame(FrameError::Busy));
                }
                self.frames.begin_retype(frame_obj, to)?;
                return Ok(MapStep::Retype(frame_obj, to));
            }
        };
        let owner = self
            .spaces
            .owner_of(space_obj)
            .ok_or(SysError::BadCapHandle(args[2]))?;
        if !self.unmap.may_map(space_obj) {
            return Err(SysError::Map(MapError::OutOfMemory));
        }
        // Переполнение дало бы короткое отображение вместо ошибки.
        let len = pages
            .checked_mul(PAGE_BYTES)
            .ok_or(SysError::Map(MapError::InvalidLength))?;
        // `MAP` — это полномочие отобразить, а не флаг страницы, и оно уже
        // проверено на капе кадра. `Process::map_user` требует его в наборе
        // прав, поэтому ядро добавляет бит само: W^X решает `for_rights`,
        // который на `MAP` не смотрит.
        //
        // Владелец AS может быть мёртв — `with_process` вернёт `Unknown`
        // (вторая линия обороны; чужие REF-капы на AS гасит kill-sweep
        // шага 12, но между destroy и sweep окно остаётся).
        self.procs.with_process(owner, |p| {
            p.map_user_attr(
                VirtualAddress::new(args[4]),
                phys,
                len,
                PageSize::Kb4,
                rights.union(Rights::MAP),
                effective,
            )
        })??;
        // Реестр (шаг 14): производная материализована — фиксируем место.
        // Ревокация снимет его sweep'ом из ЖИВОГО vspace держателя.
        self.unmap.record_with(frame_obj, space_obj, args[4], len, frame_rights, word.pinned);
        Ok(MapStep::Mapped)
    }

    /// `MEM_UNMAP(as_handle, as_kind, va, len)`.
    ///
    /// Кадры при этом НЕ освобождаются: диапазон продолжает жить за своим
    /// капом и может быть отображен снова. Возврат памяти — это
    /// `CAP_DESTROY_OWNED` на капе диапазона.
    ///
    /// Шаг 14: записи unmap-реестра для вырванного интервала
    /// вычёркиваются (частичный unmap расщепляет задетые записи)
    /// — ревокация позже не будет искать того, чего в таблицах уже нет.
    pub fn mem_unmap(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let space_obj =
            self.resolve_cap_object::<AddressSpaceKObj>(ctx, args[0], kind, Rights::MAP)?;
        let owner = self
            .spaces
            .owner_of(space_obj)
            .ok_or(SysError::BadCapHandle(args[0]))?;
        self.unmap_range(owner, space_obj, args[2], args[3], queue)?;
        Ok(0)
    }

    /// Снять `[va, va + len)` в AS `space_obj` (владелец `owner`) и
    /// вернуть пулу анонимные страницы интервала (правка 2026-12-08).
    ///
    /// Пакетами по [`ANON_BATCH`] страниц: список снятых анонимных
    /// кадров в куче ядра ограничен, а лок ячейки процесса не держится
    /// через весь гигабайт. Интервал длиннее пакета сначала проверяется
    /// целиком (всё отображено) — отказ без мутаций, как раньше. Каждый
    /// пакет: под `OBJECT_LOCKS` — unmap + сбор анонимных кадров +
    /// вычерк из реестра; ВНЕ локов — барьер shootdown, затем кадры
    /// пулу (`Pending` — в карантин) и возврат заряда группам.
    ///
    /// Шаг 15: барьер — вне локов; чужие ядра с этим AS в CR3 обязаны
    /// потерять записи до возврата (семантика unmap: доступ фолит).
    /// Кадры капов не освобождаются: они живут за своими капами.
    pub(crate) fn unmap_range(
        &self,
        owner: system_types::task::ProcessId,
        space_obj: usize,
        va: usize,
        len: usize,
        queue: &mut impl ReadyQueueOps,
    ) -> Result<(), SysError> {
        if len == 0 || len % PAGE_BYTES != 0 || va % PAGE_BYTES != 0 {
            return Err(SysError::Map(MapError::InvalidLength));
        }
        let end = va.checked_add(len).ok_or(SysError::Map(MapError::OutOfRegion))?;
        let batch_bytes = ANON_BATCH * PAGE_BYTES;
        // More than one batch (the batches end on 2 MiB boundaries, so a
        // short range across one is two): check the whole range first,
        // a refusal must come before any batch is gone. A split refused
        // for want of a frame (a 2 MiB leaf cut at either end) can still
        // stop a later batch: the earlier ones stay unmapped, the
        // registry agrees, the caller sees `OutOfMemory`.
        if len > batch_bytes || va / LEAF_SPAN != (end - 1) / LEAF_SPAN {
            let mapped = self.procs.with_process_ref(owner, |p| p.range_mapped(va, len))?;
            if !mapped {
                return Err(SysError::Map(MapError::NotMapped));
            }
        }
        let mut freed = Vec::new();
        let mut at = va;
        while at < end {
            // Batches end on a 2 MiB VA boundary, so none cuts a large
            // leaf the range covers whole (a cut would split it: a table
            // frame for nothing, and a refusal without one).
            let cut = at.saturating_add(batch_bytes) & !(LEAF_SPAN - 1);
            let n = if cut > at { cut.min(end) - at } else { (end - at).min(batch_bytes) };
            let orphans = {
                let _space = OBJECT_LOCKS.lock(space_obj);
                if !self.unmap.may_unmap(space_obj, at, n) {
                    return Err(SysError::Map(MapError::OutOfMemory));
                }
                self.procs.with_process(owner, |p| {
                    p.unmap_user_collect(VirtualAddress::new(at), n, &mut freed)
                })??;
                self.unmap.forget(space_obj, at, n)
            };
            let fence = crate::flush_barrier();
            self.release_anon(&freed, fence);
            // The last mapping of a range whose owner is gone: its
            // memory goes back now (`MAP_PIN`).
            for o in &orphans {
                release_orphan::<A>(self.frames, self.pools, self.pages, self.groups, o, fence);
            }
            freed.clear();
            at += n;
            if at < end {
                queue.breathe();
            }
        }
        Ok(())
    }

    /// Вернуть снятые анонимные страницы пулу (после их TLB-инвалидации,
    /// `fence`) и заряд их группам.
    pub(crate) fn release_anon(
        &self,
        freed: &[(PhysicalAddress, system_types::anon::AnonOwner)],
        fence: system_types::frames::Fence,
    ) {
        if freed.is_empty() {
            return;
        }
        let direct = crate::ArchDirectMap::<A>::NEW;
        for (phys, owner) in freed {
            let _ = self.frames.release_pages_after(
                self.pools,
                self.pages,
                &direct,
                &[(*phys, owner.pool)],
                fence,
            );
        }
        self.refund_anon_groups(freed.iter().map(|(_, o)| o.group));
        self.frames.drain_deferred(self.pools, self.pages, &direct);
    }

    /// Возврат `TG_QUOTA_MEM` группам по одной странице на элемент
    /// (подряд идущие одинаковые группы — одним вызовом).
    fn refund_anon_groups(&self, groups: impl Iterator<Item = Option<usize>>) {
        let Some(table) = self.groups else { return };
        let mut run: Option<(usize, u64)> = None;
        for group in groups.flatten() {
            match run {
                Some((g, n)) if g == group => run = Some((g, n + 1)),
                Some((g, n)) => {
                    table.refund(g, TG_QUOTA_MEM, n);
                    run = Some((group, 1));
                }
                None => run = Some((group, 1)),
            }
        }
        if let Some((g, n)) = run {
            table.refund(g, TG_QUOTA_MEM, n);
        }
    }

    /// Группа процесса-владельца AS (кому заряжать анонимную память).
    fn group_of(&self, owner: system_types::task::ProcessId) -> Result<Option<usize>, SysError> {
        Ok(self.procs.with_process_ref(owner, |p| p.group())?)
    }

    /// `MEM_ANON(pool, kinds, as, va, len, rights_bits)` — см.
    /// [`crate::abi::SYS_MEM_ANON`].
    ///
    /// Пакетами по [`ANON_BATCH`] страниц: заряд пула и группы, кадры
    /// order 0 из аллокатора (обнулены), отображение под локом ячейки
    /// владельца AS. Отказ пакета — его кадры и заряды назад, уже
    /// отображённые пакеты снимаются ([`Self::unmap_range`]).
    pub fn mem_anon(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let (pool_kind, space_kind, rest) = split_kinds(args[1])?;
        if rest != 0 {
            return Err(SysError::BadArgument);
        }
        let rights = rights_from_arg(args[5])?;
        // W^X и кодировка прав — до всякого ресурса.
        MemoryFlags::for_rights(rights.union(Rights::MAP))?;
        let (va, len) = (args[3], args[4]);
        let pages = page_count(va, len)?;
        let pool = self.resolve_cap_object::<MemoryPoolKObj>(ctx, args[0], pool_kind, Rights::ALLOC)?;
        let space_obj =
            self.resolve_cap_object::<AddressSpaceKObj>(ctx, args[2], space_kind, Rights::MAP)?;
        let owner = self
            .spaces
            .owner_of(space_obj)
            .ok_or(SysError::BadCapHandle(args[2]))?;
        let who = system_types::anon::AnonOwner { pool, group: self.group_of(owner)? };
        self.frames
            .drain_deferred(self.pools, self.pages, &crate::ArchDirectMap::<A>::NEW);
        let mut done = 0;
        while done < pages {
            let n = (pages - done).min(ANON_BATCH);
            if let Err(e) = self.anon_batch(owner, va + done * PAGE_BYTES, n, rights, who, queue) {
                if done > 0 {
                    let _ = self.unmap_range(owner, space_obj, va, done * PAGE_BYTES, queue);
                }
                return Err(e);
            }
            done += n;
            if done < pages {
                queue.breathe();
            }
        }
        Ok(0)
    }

    /// `MEM_RESERVE(pool, kinds, as, va, len, rights_bits)` — см.
    /// [`crate::abi::SYS_MEM_RESERVE`]. Ничего не заряжает: только
    /// запись резерва в процессе-владельце AS.
    pub fn mem_reserve(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let (pool_kind, space_kind, rest) = split_kinds(args[1])?;
        if rest != 0 {
            return Err(SysError::BadArgument);
        }
        let rights = rights_from_arg(args[5])?;
        MemoryFlags::for_rights(rights.union(Rights::MAP))?;
        let (va, len) = (args[3], args[4]);
        page_count(va, len)?;
        let pool = self.resolve_cap_object::<MemoryPoolKObj>(ctx, args[0], pool_kind, Rights::ALLOC)?;
        let space_obj =
            self.resolve_cap_object::<AddressSpaceKObj>(ctx, args[2], space_kind, Rights::MAP)?;
        let owner = self
            .spaces
            .owner_of(space_obj)
            .ok_or(SysError::BadCapHandle(args[2]))?;
        let who = system_types::anon::AnonOwner { pool, group: self.group_of(owner)? };
        let serial = self.pools.serial(pool).ok_or(SysError::BadCapHandle(args[0]))?;
        self.procs
            .with_process(owner, |p| p.reserve(va, len, rights, who, serial))?
            .map_err(SysError::Map)?;
        Ok(0)
    }

    /// Retire the reservation before detaching pages. Its addresses stay
    /// occupied until every batch has been detached and flushed.
    pub fn mem_unreserve(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (va, len) = (args[2], args[3]);
        page_count(va, len)?;
        let space_obj = self.resolve_cap_object::<AddressSpaceKObj>(ctx, args[0], kind, Rights::MAP)?;
        let owner = self
            .spaces
            .owner_of(space_obj)
            .ok_or(SysError::BadCapHandle(args[0]))?;
        let pieces = loop {
            if let Some(pieces) = self.procs.with_process(owner, |p| p.begin_unreserve(va, len))?? {
                break pieces;
            }
            // An overlapping removal is already in progress. Its TLB
            // barrier must be able to reach us while we wait with IF=0.
            ksync::service();
            core::hint::spin_loop();
        };
        let result = (|| -> Result<(), SysError> {
            let mut freed = Vec::new();
            for piece in &pieces {
                while self.procs.with_process(owner, |p| {
                    p.unreserve_batch(piece.va, piece.len, ANON_BATCH * PAGE_BYTES, &mut freed)
                })?? {
                    self.release_anon(&freed, crate::flush_barrier());
                    freed.clear();
                    queue.breathe();
                }
            }
            Ok(())
        })();
        let finished = self.procs.with_process(owner, |p| p.finish_unreserve(&pieces, result.is_err()));
        result?;
        finished?;
        Ok(0)
    }

    /// Коммит страницы резерва по #PF (PLAN 5.4): `addr` — адрес фолта
    /// в AS процесса `owner`, `write`/`exec` — род доступа. `true` —
    /// страница на месте (закоммичена этим вызовом или другим потоком),
    /// инструкцию можно повторить; `false` — адрес вне резерва, права
    /// резерва не пускают такой доступ или нет бюджета: фолт идёт
    /// обычным путём. Зовётся с IF=0 вне всяких локов (#PF из
    /// пользовательского режима, upcall-путь).
    pub fn commit_reserved(
        &self,
        owner: system_types::task::ProcessId,
        addr: usize,
        write: bool,
        exec: bool,
    ) -> bool {
        let va = addr & !(PAGE_BYTES - 1);
        self.frames
            .drain_deferred(self.pools, self.pages, &crate::ArchDirectMap::<A>::NEW);
        // The process lock pins the reservation from lookup to PTE install
        // and serializes first touches before either can charge a quota.
        self.procs.with_process(owner, |p| {
            let Some(piece) = p.reserve_at(va) else { return false };
            let reserve = piece.reserve;
            let rights = reserve.rights;
            if (write && !rights.contains(Rights::WRITE))
                || (exec && !rights.contains(Rights::EXEC))
                || (!write && !exec && !rights.contains(Rights::READ))
            {
                return false;
            }
            if p.range_mapped(va, PAGE_BYTES) {
                return true;
            }

            let who = reserve.owner;
            if self.pools.charge_pages_of(who.pool, reserve.pool_serial, 1).is_err() {
                return false;
            }
            let group = who.group.zip(self.groups);
            if let Some((g, table)) = group
                && table.charge(g, TG_QUOTA_MEM, 1).is_err()
            {
                self.pools.refund_pages(who.pool, 1);
                return false;
            }
            if let Ok(phys) = self.pages.alloc_range(0) {
                if p.commit_anon(va, phys, reserve).is_ok() {
                    return true;
                }
                let _ = self.pages.free_range(phys, 0);
            }
            self.pools.refund_pages(who.pool, 1);
            if let Some((g, table)) = group {
                table.refund(g, TG_QUOTA_MEM, 1);
            }
            false
        }).unwrap_or(false)
    }

    /// Буфер сисколла `[ptr, ptr + len)` в резерве: закоммитить его
    /// страницы до копии (копии ядра идут под локом ячейки процесса, где
    /// коммит невозможен). Вне резерва и для уже отображённых страниц —
    /// ничего; отказ коммита оставляет копии её обычный отказ. Лимит
    /// ограничивает подготовку страниц, длину копии определяет сисколл.
    pub(crate) fn commit_user(&self, owner: system_types::task::ProcessId, ptr: usize, len: usize, write: bool) {
        const MAX_PAGES: usize = 16;
        if len == 0 {
            return;
        }
        let Some(end) = ptr.checked_add(len) else { return };
        let mut va = ptr & !(PAGE_BYTES - 1);
        let mut n = 0;
        while va < end && n < MAX_PAGES {
            let _ = self.commit_reserved(owner, va, write, false);
            let Some(next) = va.checked_add(PAGE_BYTES) else { break };
            va = next;
            n += 1;
        }
    }

    /// Один пакет `MEM_ANON`: `n` страниц с `va`.
    fn anon_batch(
        &self,
        owner: system_types::task::ProcessId,
        va: usize,
        n: usize,
        rights: Rights,
        who: system_types::anon::AnonOwner,
        queue: &mut impl ReadyQueueOps,
    ) -> Result<(), SysError> {
        self.pools.charge_pages(who.pool, n).map_err(SysError::Pool)?;
        if let (Some(g), Some(table)) = (who.group, self.groups)
            && let Err(e) = table.charge(g, TG_QUOTA_MEM, n as u64)
        {
            self.pools.refund_pages(who.pool, n);
            return Err(SysError::TaskGroup(e));
        }
        let undo = |phys: &[PhysicalAddress]| {
            for p in phys {
                let _ = self.pages.free_range(*p, 0);
            }
            self.pools.refund_pages(who.pool, n);
            if let (Some(g), Some(table)) = (who.group, self.groups) {
                table.refund(g, TG_QUOTA_MEM, n as u64);
            }
        };
        let mut phys = Vec::new();
        if phys.try_reserve_exact(n).is_err() {
            undo(&[]);
            return Err(SysError::Map(MapError::OutOfMemory));
        }
        for i in 1..=n {
            // Zeroing takes most of the call; nothing is locked yet.
            if i % BREATH_PAGES == 0 {
                queue.breathe();
            }
            match self.pages.alloc_range(0) {
                Ok(p) => phys.push(p),
                Err(e) => {
                    undo(&phys);
                    return Err(SysError::Map(e));
                }
            }
        }
        let mapped = self
            .procs
            .with_process(owner, |p| p.map_anon(VirtualAddress::new(va), &phys, rights, who));
        match mapped {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                // The first pages may have been mapped before the refusal,
                // and a thread on another CPU may still write to them:
                // they go back like unmapped ones, after its confirmation.
                let fence = crate::flush_barrier();
                let direct = crate::ArchDirectMap::<A>::NEW;
                for p in &phys {
                    let _ = self
                        .frames
                        .release_pages_after(self.pools, self.pages, &direct, &[(*p, who.pool)], fence);
                }
                self.refund_anon_groups(phys.iter().map(|_| who.group));
                Err(SysError::Map(e))
            }
            Err(e) => {
                undo(&phys);
                Err(SysError::Process(e))
            }
        }
    }

    /// Transfer anonymous pages with one transaction across both VMs.
    /// The VM prepares every page-table allocation before clearing the
    /// source; the extent maps and destination quota are also prepared
    /// before commit. No fallible remap/rollback after source removal.
    pub fn mem_move(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let (src_kind, dst_kind, rights_bits) = split_kinds(args[1])?;
        let rights = rights_from_arg(rights_bits)?;
        MemoryFlags::for_rights(rights.union(Rights::MAP))?;
        let (src_va, dst_va, len) = (args[3], args[4], args[5]);
        let pages = page_count(src_va, len)?;
        page_count(dst_va, len)?;
        if pages > crate::abi::MEM_MOVE_MAX_PAGES {
            return Err(SysError::BadArgument);
        }
        let src_obj = self.resolve_cap_object::<AddressSpaceKObj>(ctx, args[0], src_kind, Rights::MAP)?;
        let dst_obj = self.resolve_cap_object::<AddressSpaceKObj>(ctx, args[2], dst_kind, Rights::MAP)?;
        let _spaces = OBJECT_LOCKS.lock_two(src_obj, dst_obj);
        let src = self.spaces.owner_of(src_obj).ok_or(SysError::BadCapHandle(args[0]))?;
        let dst = self.spaces.owner_of(dst_obj).ok_or(SysError::BadCapHandle(args[2]))?;
        if src == dst && src_va < dst_va + len && dst_va < src_va + len {
            return Err(SysError::BadArgument);
        }
        let dst_group = self.group_of(dst)?;

        // Anonymous pages cannot legitimately have a capability mapping
        // record. Reject an inconsistency before moving anything, rather
        // than a post-commit forget() that might allocate or lose an orphan.
        if self.unmap.overlaps(src_obj, src_va, len) {
            return Err(SysError::Map(MapError::NotMapped));
        }
        if self.unmap.overlaps(dst_obj, dst_va, len) {
            return Err(SysError::Map(MapError::AlreadyMapped));
        }
        let mut charged = 0;
        let charge = |pieces: &[system_types::anon::AnonPiece]| -> Result<(), SysError> {
            // Moving within a group does not require headroom for a
            // second copy. Charge only pages changing their group.
            if let (Some(g), Some(table)) = (dst_group, self.groups) {
                let count = pieces.iter().filter(|p| p.owner.group != dst_group)
                    .map(|p| (p.len / PAGE_BYTES) as u64).sum::<u64>();
                if count != 0 {
                    table.charge(g, TG_QUOTA_MEM, count).map_err(SysError::TaskGroup)?;
                    charged = count;
                }
            }
            Ok(())
        };

        // Process locks, not just object locks, keep both VM owners alive
        // across preflight and commit (also serializing #PF lazy commit).
        let moved = if src == dst {
            self.procs.with_process(src, |p| p.move_anon_to(None, src_va, dst_va, len, rights, charge))?
        } else {
            self.procs.with_two_processes(src, dst, |p, q| p.move_anon_to(Some(q), src_va, dst_va, len, rights, charge))?
        };
        let pieces = match moved {
            Ok(pieces) => pieces,
            Err(e) => {
                if let (Some(g), Some(table)) = (dst_group, self.groups) {
                    table.refund(g, TG_QUOTA_MEM, charged);
                }
                return Err(e);
            }
        };
        drop(_spaces);
        if let Some(table) = self.groups {
            for piece in pieces {
                if let Some(group) = piece.owner.group
                    && Some(group) != dst_group
                {
                    table.refund(group, TG_QUOTA_MEM, (piece.len / PAGE_BYTES) as u64);
                }
            }
        }
        Ok(0)
    }

    /// `MEM_PROTECT(as_handle, as_kind, va, len, rights_bits)` — №35
    /// (шаг 24): смена прав отображения НА МЕСТЕ.
    ///
    /// Путь «unmap + map» не используется сознательно: окно без
    /// отображения давало бы соседнему потоку того же процесса фолт
    /// посреди перехода (главные клиенты — CoW-расщепление и W^X).
    /// Шов `VirtualMemory::protect` переписывает листовые PTE на месте
    /// и делает инвалидацию (локальную + shootdown); подтверждающий
    /// барьер — здесь, ВНЕ локов. Запрошенные права проходят W^X
    /// (`MemoryFlags::for_rights` — единственная точка перевода).
    pub fn mem_protect(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let rights = rights_from_arg(args[4])?;
        let space_obj =
            self.resolve_cap_object::<AddressSpaceKObj>(ctx, args[0], kind, Rights::MAP)?;
        let owner = self
            .spaces
            .owner_of(space_obj)
            .ok_or(SysError::BadCapHandle(args[0]))?;
        // W^X — до проверок отображений (WRITE|EXEC — PermissionDenied
        // при любом состоянии таблиц).
        MemoryFlags::for_rights(rights.union(Rights::MAP))?;
        page_count(args[2], args[3])?;
        {
            let _space = OBJECT_LOCKS.lock(space_obj);
            self.procs.with_process(owner, |p| {
                self.protect_allowed(p, space_obj, args[2], args[3], rights)?;
                p.protect_user(VirtualAddress::new(args[2]), args[3], rights)
                    .map_err(SysError::Map)
            })??;
        }
        // Барьер shootdown — ВНЕ локов (как MEM_UNMAP): чужие ядра с
        // этим AS в CR3 обязаны применить новые права до возврата.
        let _ = crate::flush_barrier();
        Ok(0)
    }

    /// Каждая страница `[va, va + len)` — анонимная память или живой
    /// резерв AS (права с W^X: она своя) либо кадровое отображение, чей
    /// кап кадра разрешал `rights`. Дыра вне резервов — `NotMapped`, кадр без
    /// нужных прав — `RightsMismatch`. Под `OBJECT_LOCKS` и ячейкой
    /// владельца (реестр — листовой лок).
    fn protect_allowed(
        &self,
        p: &system_types::task::Process<A>,
        space_obj: usize,
        va: usize,
        len: usize,
        rights: Rights,
    ) -> Result<(), SysError> {
        let end = va.checked_add(len).ok_or(SysError::Map(MapError::OutOfRegion))?;
        let mut cursor = va;
        while cursor < end {
            if let Some(piece) = p.reserve_at(cursor) {
                cursor = piece.va + piece.len;
                continue;
            }
            if let Some(piece) = p.anon().first_piece(cursor, end - cursor)
                && piece.va == cursor
            {
                cursor += piece.len;
                continue;
            }
            match self.unmap.covering(space_obj, cursor) {
                Some((start, l, allowed)) if allowed.contains(rights) => cursor = start + l,
                Some(_) => return Err(SysError::Cap(CapError::RightsMismatch)),
                None => return Err(SysError::Map(MapError::NotMapped)),
            }
        }
        Ok(())
    }

    /// `AS_CREATE(group_handle, group_kind) -> as_handle` — завести пустое
    /// адресное пространство (новый процесс) и отдать кап вызывающему.
    ///
    /// Конвейер загрузки исполняемого кода (полный ABI — в
    /// [`crate::abi::SYS_AS_CREATE`]): до этого сисколла новый процесс
    /// мог завести только boot, и юзерспейс-загрузчик упирался в
    /// отсутствие AS-капа нового процесса — `MEM_MAP` в его vspace и
    /// `TASK_CREATE` были недостижимы.
    ///
    /// Шаг 22: новый процесс заводится В ГРУППЕ (Fuchsia-семантика job →
    /// process: группа — ЯВНЫЙ аргумент с правом `WRITE`, а не молчаливое
    /// наследование группы создателя — загрузчик с капом подгруппы
    /// сервиса кладёт процессы именно в неё). Заряд `TG_QUOTA_PROCS`
    /// списывается группе-аргументу (walk-up: лимит проверяется на всей
    /// цепочке к корню), а `TG_QUOTA_CAPS` группы наследуется кап-таблицами
    /// нового процесса. Возврат заряда — kill-путь последней задачи
    /// процесса (по полю группы умершего).
    ///
    /// Порядок шагов — «ресурсы до реестров»: каждый отказ обязан
    /// откатить ровно то, что уже создано, и не разбирать чужих локов.
    /// 0. гейт и заряд группы (PROCS) — ДО всего (deny ничего не создаёт);
    /// 1. пустое AS арх-клея ([`Arch::try_new_vm`]: отказ вместо паники
    ///    при OOM корня таблиц — сисколл не роняет ядро);
    /// 2. запись `ProcessTable` (группа + наследованная квота кап-таблиц,
    ///    счётчик задач 0 — контексты заведёт `TASK_CTX_CREATE` и поднимет
    ///    его сам);
    /// 3. запись `AddressSpaceTable`: владелец — НОВЫЙ процесс (запись
    ///    снимает kill-путь по владельцу записи, а не по капу — кап-то
    ///    у загрузчика);
    /// 4. владельческий кап `AddressSpaceKObj` — ВЫЗЫВАЮЩЕМУ: создатель
    ///    держит управление (mint/grant передадут право дальше).
    ///
    /// # Порядок локов
    ///
    /// Ячейка вызывающего (резолв капа группы) -> [ОТПУСТИТЬ] -> слоты
    /// групп (заряд PROCS, walk-up) -> [ОТПУСТИТЬ] -> директория процессов
    /// (create) -> [ОТПУСТИТЬ] -> слот реестра AS (register) -> [ОТПУСТИТЬ]
    /// -> ячейка вызывающего (insert_owned). Ячейки процессов не
    /// вкладываются; групповые локи не пересекаются с процессными.
    pub fn as_create(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        // 0. Гейт и заряд группы: право WRITE на капе группы + PROCS-заряд
        // её цепочке (отказ — ничего не создано, отката не нужно).
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let group = self.resolve_cap_object::<TaskGroupKObj>(ctx, args[0], kind, Rights::WRITE)?;
        let caps = self.group_caps_quota(group)?;
        self.groups
            .ok_or(SysError::Unavailable)?
            .charge(group, TG_QUOTA_PROCS, 1)
            .map_err(SysError::TaskGroup)?;
        // 1. Пустое AS до реестров: отказ не разбирает ничего.
        let vm = match A::try_new_vm() {
            Ok(vm) => vm,
            Err(e) => {
                self.refund_group_procs(group);
                return Err(SysError::Map(e));
            }
        };
        // 2. Процесс: группа + наследованная квота кап-таблиц.
        let process = match Process::try_with_vm_group_quota(vm, group, caps) {
            Ok(process) => process,
            Err(e) => {
                self.refund_group_procs(group);
                return Err(SysError::Map(e));
            }
        };
        let pid = match self.procs.create(process) {
            Ok(pid) => pid,
            Err(e) => {
                self.refund_group_procs(group);
                return Err(SysError::Process(e));
            }
        };
        // 3. AS-запись: владелец — новый процесс. Отказ (Exhausted) —
        //    откат процесса целиком (реестровых следов нет).
        let space_oid = match self.spaces.register(pid) {
            Ok(oid) => oid,
            Err(e) => {
                self.rollback_as_create(pid, group);
                return Err(SysError::Space(e));
            }
        };
        // 4. Кап — вызывающему (загрузчику). Квота его кап-таблиц —
        //    откат записи AS, процесса и заряда группы.
        match self.procs.with_process(ctx.proc, |p| {
            p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(space_oid))
        }) {
            Ok(Ok(id)) => Ok(id.handle()),
            Ok(Err(e)) => {
                let _ = self.spaces.release(space_oid);
                self.rollback_as_create(pid, group);
                Err(SysError::Cap(e))
            }
            Err(e) => {
                let _ = self.spaces.release(space_oid);
                self.rollback_as_create(pid, group);
                Err(SysError::Process(e))
            }
        }
    }

    fn rollback_as_create(&self, pid: system_types::task::ProcessId, group: usize) {
        if let Ok(mut process) = self.procs.destroy(pid) {
            process.teardown_vm();
        }
        self.refund_group_procs(group);
    }

    /// Откат заряда `TG_QUOTA_PROCS` группы нового процесса (шаг 22):
    /// возврат молчалив (пути отката — исходный сбой уже сообщён).
    fn refund_group_procs(&self, group: usize) {
        if let Some(groups) = self.groups {
            groups.refund(group, TG_QUOTA_PROCS, 1);
        }
    }

    /// Снятие владельческого капа диапазона: кадры возвращаются в пул, квота —
    /// в бюджет. Вызывается из `CAP_DESTROY_OWNED`, отдельного номера нет.
    ///
    /// Порядок «сначала кап, потом память» обязателен:
    /// `remove_owned_capability` отказывает, пока на диапазон живы ссылки, а
    /// обратный порядок вернул бы в пул кадры, которые чужие отображения ещё
    /// используют. Отката нет — кап уже снят, и отказ `release` означает сбой
    /// аллокатора, а не отказ вызывающему.
    ///
    /// Шаг 14: между снятием капа и возвратом кадров sweep вырывает из
    /// vspace производные отображения (свои own-мапы владельца; чужих
    /// ссылок нет — `remove_owned_capability` уже отказал бы при живых).
    /// Инлайн-флаш TLB — контракт `unmap_user`.
    ///
    /// Шаг 22: страницы диапазона возвращаются группе владельца капа
    /// (вызывающего) — симметрично заряду в `mem_alloc`.
    ///
    /// Правка 2026-12-07 (барьер вне OBJECT_LOCKS): sweep снимаемых
    /// отображений и возврат кадров идут под серий-локом деривации, но
    /// БЕЗ ожидания TLB-барьера: `unmap_derived` разнесён на «захват
    /// записей» (drain) под локом и «вырывание + барьер» после его
    /// отпускания, а `frames.release` (возврат псевдонима WB в прямом
    /// отображении ждёт барьер в `DirectMap::retype`) зовётся тоже вне
    /// лока. Иначе: тело сисколла всегда с IF=0 (SFMASK), ядро, ждущее
    /// `OBJECT_LOCKS` в MEM_MAP/MINT, не отвечало бы на shootdown-IPI,
    /// и барьер выходил бы по бюджету (~0,5 с). Владельческой записи уже
    /// нет, поэтому MEM_MAP между отпиранием лока и release переходит в
    /// Busy — вырванные адреса не вернутся.
    pub(crate) fn mem_release_frame(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
    ) -> Result<usize, SysError> {
        let id = CapId::<FrameRangeKObj>::new(cap_handle_index(handle));
        let (removed, object_id, pages, sweep) = {
            // Сериал деривации: захват записей реестра атомарен против
            // «map → запись» (MEM_MAP под тем же локом). Барьера внутри
            // нет — см. док-блок.
            let (_object, object_id, removed) = self.with_owned_locked::<FrameRangeKObj, _>(
                ctx.proc,
                id,
                |p| {
                    let removed = p.remove_owned_capability::<FrameRangeKObj>(id)?;
                    // Живая DMA-мапа — тоже ссылка: устройство пишет в кадр,
                    // пул не должен получить его обратно (аудит 2026-12-19).
                    if self.dma.as_ref().is_some_and(|d| d.mappings.maps_frame(removed.object_id())) {
                        p.restore_owned_capability::<FrameRangeKObj>(id, removed);
                        return Err(CapError::HasReferences);
                    }
                    Ok(removed)
                },
            )?;
            let removed = removed?;
            // Число страниц — ДО возврата кадров (запись реестра умирает).
            let pages = self.frames.range_info(object_id).map(|(_, p, _)| p as u64);
            // Sweep производных отображений ДО возврата кадров пулу:
            // записи изымаются здесь, вырывание и барьер — вне лока.
            // Pinned mappings stay: the range is then an orphan.
            let sweep = self.unmap.sweep(object_id, Keep::Pinned, self.orphan_of(ctx, object_id, pages));
            (removed, object_id, pages, sweep)
        };
        let _ = removed;
        // Вырывание захваченных мест из живых vspace + барьер shootdown
        // ВНЕ серий-лока деривации — держать его через барьер нельзя.
        let (_unmapped, fence) = self.unmap_sites(object_id, &sweep.torn);
        if sweep.orphaned {
            // Released (and refunded) with its last pinned mapping.
            return Ok(0);
        }
        // Память bootloader'а в пул не возвращается по определению, но
        // владение снято — для вызывающего это успех (`release_swept`).
        self.release_swept(object_id, fence).map_err(SysError::Frame)?;
        // Сид-диапазоны (immortal) группой не заряжались — их возврат
        // сатурируется в ноль, но не заряженных страниц не считаем.
        if let Some(pages) = pages {
            self.group_refund_of_proc(ctx.proc, TG_QUOTA_MEM, pages);
        }
        Ok(0)
    }


    /// The [`Orphan`](system_types::unmap::Orphan) record of a range the
    /// caller is giving up: its pages go back to the caller's group.
    pub(crate) fn orphan_of(
        &self,
        ctx: &SyscallCtx<'a>,
        object_id: usize,
        pages: Option<u64>,
    ) -> system_types::unmap::Orphan {
        let group = self.procs.with_process_ref(ctx.proc, |p| p.group()).ok().flatten();
        system_types::unmap::Orphan { frame: object_id, group, pages }
    }

    /// Вернуть диапазон в пул после sweep'а его отображений (revoke,
    /// `mem_release_frame`). `after` — подтверждение их инвалидации:
    /// `Pending` — кадры в карантин до подтверждения поколения
    /// (`FrameTable::release_after`), а не в пул при живой чужой записи
    /// TLB. Попутно возвращает в пул подтвердившийся карантин.
    /// Seed-диапазон (immortal) — успех: владение снято.
    pub(crate) fn release_swept(
        &self,
        object_id: usize,
        after: system_types::frames::Fence,
    ) -> Result<(), FrameError> {
        let direct = crate::ArchDirectMap::<A>::NEW;
        let released = self
            .frames
            .release_after(self.pools, self.pages, &direct, object_id, after);
        self.frames.drain_deferred(self.pools, self.pages, &direct);
        match released {
            Err(FrameError::Immortal) => Ok(()),
            other => other,
        }
    }

    /// Вырывание уже захваченных мест sweep'а из ЖИВЫХ vspace +
    /// барьер shootdown. ВНЕ серий-лока деривации и прочих локов
    /// (sweep `UnmapRegistry::sweep`); мёртвый владелец AS и `NotMapped`
    /// — молча. Возврат — число снятых отображений (диагностика) и
    /// подтверждение барьера: `Pending` — кадры только в карантин.
    pub(crate) fn unmap_sites(
        &self,
        frame: usize,
        sites: &[system_types::unmap::MappingSite],
    ) -> (usize, system_types::frames::Fence) {
        let mut unmapped = 0;
        // The swept records are gone from the registry, so between the
        // sweep and here the holder may have unmapped a site and mapped
        // something else at the same va (2026-12-09 bug: revoke tore that
        // newer mapping out). Only pages that still map THIS range's
        // memory are torn — checked and unmapped under the holder's cell
        // lock, which every map of its space takes. No other cap can map
        // this range's pages any more (owner taken, refs swept), so a
        // page backed by them belongs to the swept mapping.
        let range = self
            .frames
            .range_info(frame)
            .map(|(base, pages, _)| (base.as_usize(), base.as_usize() + pages * PAGE_BYTES));
        for site in sites {
            let Some((lo, hi)) = range else {
                break;
            };
            let Some(owner) = self.spaces.owner_of(site.space) else {
                continue;
            };
            unmapped += self
                .procs
                .with_process(owner, |p| unmap_backed_by(p, site.va, site.len, lo, hi))
                .unwrap_or(0);
        }
        // Шаг 15: барьер shootdown — ВНЕ локов: все запрошенные
        // инвалидации применены чужими ядрами ДО возврата кадров пулу
        // (вызывающий зовёт frames.release сразу после — переиспользование
        // кадра чужой записью TLB = доступ к освобождённой памяти).
        // Барьер вышел по бюджету — `Pending`: вызывающий отдаёт кадры
        // в карантин, а не в пул (правка 2026-12-07).
        let fence = crate::flush_barrier();
        (unmapped, fence)
    }
}

/// What one `map_locked` attempt did.
enum MapStep {
    /// Mapped and recorded.
    Mapped,
    /// A handle names another object than the one locked: start over.
    Moved,
    /// Pool memory needs another memory type: finish the retype of the
    /// range outside the locks, then map again.
    Retype(usize, system_types::frames::CacheAttr),
}

/// Unmaps the runs of `[va, va + len)` whose pages are backed by
/// physical memory in `[lo, hi)`; other pages (unmapped, or a newer
/// mapping of other memory) stay. Returns the number of runs torn.
fn unmap_backed_by<A: Arch>(p: &mut Process<A>, va: usize, len: usize, lo: usize, hi: usize) -> usize {
    let end = va.saturating_add(len);
    let mut torn = 0;
    let mut run: Option<usize> = None;
    let mut at = va;
    loop {
        let ours = at < end
            && p
                .vm()
                .translate(VirtualAddress::new(at))
                .is_some_and(|(pa, _)| (lo..hi).contains(&pa.as_usize()));
        match (ours, run) {
            (true, None) => run = Some(at),
            (false, Some(start)) => {
                // Covering: a revoked range must not stay mapped for want
                // of a frame to split a 2 MiB leaf (one leaf is one
                // mapping of one range, so the whole leaf is ours).
                if p.unmap_user_covering(VirtualAddress::new(start), at - start).is_ok() {
                    torn += 1;
                }
                run = None;
            }
            _ => {}
        }
        if at >= end {
            break;
        }
        at += PAGE_BYTES;
    }
    torn
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi;
    use crate::mock::{call, err, ok, setup, Ctx};
    use crate::syserr::code;
    use alloc::vec;
    use alloc::vec::Vec;
    use system_types::frames::CacheAttr;
    use system_types::capability::{KernelObjectIndex, TypeRights};
    use system_types::frames::MAX_ORDER;
    use system_types::task::{cap_handle_type, Process, ProcessId};
    use system_types::task_group::TG_QUOTA_MEM;

    const VA: usize = 0x4000_0000;

    /// Владельческий кап в процессе вызывающего; вернуть хендл.
    fn seed_owned<O: KernelObjectIndex>(c: &Ctx, object_id: usize) -> usize {
        c.env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<O>(CapabilityData::new(object_id))
                    .unwrap()
                    .handle()
            })
            .unwrap()
    }

    /// Пул на `budget` страниц и кап владения на него: (object id, хендл).
    fn new_pool(c: &Ctx, budget: usize) -> (usize, usize) {
        let obj = c.env.seed_pool(budget, MAX_ORDER);
        (obj, seed_owned::<MemoryPoolKObj>(c, obj))
    }

    /// Пул и уже выделенный из него диапазон: (object id пула, хендл кадра).
    fn alloc_frame(c: &Ctx, budget: usize, order: usize) -> (usize, usize) {
        let (pool_obj, pool) = new_pool(c, budget);
        let frame = ok(
            c,
            abi::SYS_MEM_ALLOC,
            [pool, abi::CAP_KIND_OWNED, order, 0, 0, 0],
        );
        (pool_obj, frame)
    }

    fn frame_object_of(c: &Ctx, handle: usize) -> usize {
        let id = CapId::<FrameRangeKObj>::new(cap_handle_index(handle));
        c.env
            .procs
            .with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().object_id())
            .unwrap()
    }

    fn bits(r: Rights) -> usize {
        r.bits() as usize
    }

    /// Права читаемо-пишущего отображения, как их передал бы userspace.
    fn rw() -> usize {
        bits(Rights::READ.union(Rights::WRITE))
    }

    fn len_of(order: usize) -> usize {
        (1 << order) << 12
    }

    // ---------- MEM_ALLOC ----------

    #[test]
    fn mem_alloc_returns_frame_cap_and_charges_pool() {
        let c = setup();
        let (pool_obj, frame) = alloc_frame(&c, 1024, 2);
        assert_eq!(cap_handle_type(frame), FrameRangeKObj::OBJID);
        assert_eq!(
            ok(&c, abi::SYS_CAP_RIGHTS, [frame, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            FrameRangeKObj::RIGHTS.bits() as usize,
            "владельческий кап несёт весь набор прав типа"
        );
        let obj = frame_object_of(&c, frame);
        assert_eq!(
            c.env.frames.phys_pages(obj).map(|(_, p)| p),
            Some(4),
            "order 2 — четыре страницы"
        );
        assert_eq!(
            c.env.pools.available(pool_obj),
            Some(1020),
            "квота списана вместе с выделением"
        );
    }

    #[test]
    fn mem_alloc_requires_alloc_right_on_pool() {
        let c = setup();
        let (_pool_obj, pool) = new_pool(&c, 1024);
        let read_only = ok(
            &c,
            abi::SYS_CAP_MINT,
            [pool, abi::CAP_KIND_OWNED, bits(Rights::TRANSFER), 0, 0, 0],
        );
        assert_eq!(
            err(&c, abi::SYS_MEM_ALLOC, [read_only, abi::CAP_KIND_REF, 0, 0, 0, 0]),
            code::CAP_RIGHTS_MISMATCH
        );
    }

    #[test]
    fn mem_alloc_reports_exhausted_quota_not_allocator_failure() {
        let c = setup();
        let (_pool_obj, pool) = new_pool(&c, 2);
        assert_eq!(
            err(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 2, 0, 0, 0]),
            code::POOL_QUOTA,
            "исчерпание СВОЕГО бюджета не должно выглядеть как нехватка памяти"
        );
        assert_eq!(c.env.pages_state.lock().alloc_calls, 0);
    }

    #[test]
    fn mem_alloc_rejects_order_above_ceiling() {
        let c = setup();
        let (_pool_obj, pool) = new_pool(&c, 1 << 12);
        assert_eq!(
            err(
                &c,
                abi::SYS_MEM_ALLOC,
                [pool, abi::CAP_KIND_OWNED, MAX_ORDER as usize + 1, 0, 0, 0]
            ),
            code::FRAME_ORDER_TOO_LARGE
        );
    }

    #[test]
    fn mem_alloc_rejects_foreign_cap_type() {
        let c = setup();
        // AS-кап вызывающего в слоте пула
        assert_eq!(
            err(&c, abi::SYS_MEM_ALLOC, [c.aspace, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::BAD_CAP_TYPE
        );
    }

    // ---------- MEM_MAP ----------

    #[test]
    fn frame_slices_bound_mapping_and_remain_subject_to_root_revoke() {
        let c = setup();
        let (_, root) = alloc_frame(&c, 1024, 2);
        let phys = c
            .env
            .frames
            .phys_pages(frame_object_of(&c, root))
            .unwrap()
            .0
            .as_usize();
        let slice = ok(
            &c,
            abi::SYS_MEM_SLICE,
            [
                root,
                abi::CAP_KIND_OWNED,
                phys + PAGE_BYTES,
                PAGE_BYTES,
                0,
                0,
            ],
        );
        let copy = ok(
            &c,
            abi::SYS_CAP_MINT,
            [
                slice,
                abi::CAP_KIND_REF,
                bits(Rights::READ.union(Rights::MAP)),
                0,
                0,
                0,
            ],
        );
        ok(
            &c,
            abi::SYS_MEM_MAP,
            [
                copy,
                abi::CAP_KIND_REF,
                c.aspace,
                abi::CAP_KIND_OWNED,
                VA,
                bits(Rights::READ),
            ],
        );
        {
            let state = c.vm.lock();
            assert_eq!(
                (state.entries[0].1, state.entries[0].2),
                (PAGE_BYTES, phys + PAGE_BYTES)
            );
        }
        assert_eq!(
            err(
                &c,
                abi::SYS_MEM_SLICE,
                [slice, abi::CAP_KIND_REF, phys, PAGE_BYTES, 0, 0]
            ),
            code::BAD_ARGUMENT
        );
        ok(&c, abi::SYS_CAP_REVOKE, [root, 0, 0, 0, 0, 0]);
        assert!(c.vm.lock().entries.is_empty());
    }

    // ---------- Анонимная память (MEM_ANON / MEM_MOVE, 2026-12-08) ----------

    const PAGE: usize = 4096;

    fn kinds(a: usize, b: usize) -> usize {
        a | (b << 8)
    }

    fn anon(c: &Ctx, pool: usize, va: usize, pages: usize, rights: usize) -> usize {
        call(
            c,
            abi::SYS_MEM_ANON,
            [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, va, pages * PAGE, rights],
        )
    }

    fn group_mem(c: &Ctx) -> u64 {
        c.env.groups.record_of(c.env.root_group).unwrap().usage[TG_QUOTA_MEM]
    }

    fn anon_bytes(c: &Ctx, pid: system_types::task::ProcessId) -> usize {
        c.env.procs.with_process_ref(pid, |p| p.anon().bytes()).unwrap()
    }

    // ---------- Резерв без памяти (MEM_RESERVE, PLAN 5.4) ----------

    fn reserve(c: &Ctx, pool: usize, va: usize, pages: usize, rights: usize) -> usize {
        call(
            c,
            abi::SYS_MEM_RESERVE,
            [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, va, pages * PAGE, rights],
        )
    }

    fn touch(c: &Ctx, addr: usize, write: bool) -> bool {
        c.env.syscall().commit_reserved(c.pid, addr, write, false)
    }

    /// Резерв ничего не стоит; касание коммитит ровно одну страницу с
    /// зарядом пула и группы; повторное касание (другой поток успел) —
    /// «повторить», без второго заряда.
    #[test]
    fn a_reserve_costs_nothing_until_a_page_is_touched() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 8);
        let mem_before = group_mem(&c);
        assert_eq!(reserve(&c, pool, VA, 1 << 18, rw()), 0, "гигабайт резерва из пула в 8 страниц");
        assert_eq!(c.env.pools.available(pool_obj), Some(8));
        assert!(c.vm.lock().entries.is_empty());
        assert!(touch(&c, VA + 5 * PAGE + 123, true));
        assert_eq!(c.env.pools.available(pool_obj), Some(7));
        assert_eq!(group_mem(&c), mem_before + 1);
        assert_eq!(anon_bytes(&c, c.pid), PAGE);
        assert!(touch(&c, VA + 5 * PAGE, false), "страница уже есть — повторить");
        assert_eq!(c.env.pools.available(pool_obj), Some(7), "без второго заряда");
        assert!(!touch(&c, VA - PAGE, true), "вне резерва — обычный фолт");
        assert!(!touch(&c, VA + (1 << 18) * PAGE, true), "за концом — обычный фолт");
    }

    #[test]
    fn a_touch_the_reserve_does_not_allow_is_a_fault() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 4);
        assert_eq!(reserve(&c, pool, VA, 4, bits(Rights::READ)), 0);
        assert!(!touch(&c, VA, true), "запись в read-only резерв");
        assert!(!c.env.syscall().commit_reserved(c.pid, VA, false, true), "исполнение");
        assert_eq!(c.env.pools.available(pool_obj), Some(4));
        assert!(touch(&c, VA, false));
        assert!(!touch(&c, VA, true), "a present page still needs the requested access");
    }

    #[test]
    fn a_reserve_cannot_cover_an_existing_cap_mapping() {
        let c = setup();
        let (_, pool) = new_pool(&c, 8);
        let (_, frame) = alloc_frame(&c, 8, 2);
        let owned = abi::CAP_KIND_OWNED;
        assert_eq!(ok(&c, abi::SYS_MEM_MAP, [frame, owned, c.aspace, owned, VA, rw()]), 0);
        assert_eq!(
            crate::syserr::decode_error(reserve(&c, pool, VA + PAGE, 1, rw())),
            Some(code::MAP_ALREADY_MAPPED),
        );
        assert_eq!(reserve(&c, pool, VA + 4 * PAGE, 1, rw()), 0);
        assert_eq!(
            ok(&c, abi::SYS_MEM_PROTECT, [c.aspace, owned, VA, 4 * PAGE, bits(Rights::READ), 0]),
            0,
        );
    }

    #[test]
    fn concurrent_first_touches_share_the_last_page_of_quota() {
        use std::sync::mpsc;
        use std::time::Duration;

        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 1);
        let mem_before = group_mem(&c);
        assert_eq!(reserve(&c, pool, VA, 1, rw()), 0);
        let alloc = c.env.pages_state.lock();
        std::thread::scope(|s| {
            let first = s.spawn(|| touch(&c, VA, true));
            // The mock allocator is paused after admission, with the only
            // page of quota charged and no PTE installed yet.
            while c.env.pools.available(pool_obj) == Some(1) {
                std::thread::yield_now();
            }
            let (finished, result) = mpsc::channel();
            let c = &c;
            let second = s.spawn(move || finished.send(touch(c, VA, true)).unwrap());
            let early = result.recv_timeout(Duration::from_millis(50));
            drop(alloc);
            assert!(first.join().unwrap());
            assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
            assert!(result.recv().unwrap());
            second.join().unwrap();
        });
        assert_eq!(c.env.pages_state.lock().alloc_calls, 1);
        assert_eq!(c.env.pools.available(pool_obj), Some(0));
        assert_eq!(group_mem(&c), mem_before + 1);
    }

    #[test]
    fn replacing_a_reserve_waits_for_its_charged_commit() {
        use std::sync::mpsc;
        use std::time::Duration;

        let c = setup();
        let (old_obj, old_pool) = new_pool(&c, 1);
        let (new_obj, new_pool) = new_pool(&c, 1);
        let mem_before = group_mem(&c);
        assert_eq!(reserve(&c, old_pool, VA, 1, rw()), 0);
        let alloc = c.env.pages_state.lock();
        std::thread::scope(|s| {
            let first = s.spawn(|| touch(&c, VA, true));
            while c.env.pools.available(old_obj) == Some(1) {
                std::thread::yield_now();
            }
            let (unreserved, result) = mpsc::channel();
            let c = &c;
            let replace = s.spawn(move || {
                let owned = abi::CAP_KIND_OWNED;
                let ret = call(c, abi::SYS_MEM_UNRESERVE, [c.aspace, owned, VA, PAGE, 0, 0]);
                unreserved.send(ret).unwrap();
                if ret == 0 {
                    assert_eq!(reserve(c, new_pool, VA, 1, rw()), 0);
                    assert!(touch(c, VA, true));
                }
            });
            let early = result.recv_timeout(Duration::from_millis(50));
            drop(alloc);
            assert!(first.join().unwrap());
            assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
            assert_eq!(result.recv().unwrap(), 0);
            replace.join().unwrap();
        });
        assert_eq!(c.env.pools.available(old_obj), Some(1));
        assert_eq!(c.env.pools.available(new_obj), Some(0));
        assert_eq!(group_mem(&c), mem_before + 1);
    }

    #[test]
    fn an_empty_budget_leaves_the_fault_to_the_program() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 1);
        let mem_before = group_mem(&c);
        assert_eq!(reserve(&c, pool, VA, 16, rw()), 0);
        assert!(touch(&c, VA, true));
        assert!(!touch(&c, VA + PAGE, true), "пул пуст");
        assert_eq!(c.env.pools.available(pool_obj), Some(0));
        assert_eq!(group_mem(&c), mem_before + 1, "заряд группы откатился");
        assert_eq!(anon_bytes(&c, c.pid), PAGE);
    }

    #[test]
    fn failed_pte_install_returns_the_commits_frame_and_both_charges() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 1);
        let mem_before = group_mem(&c);
        assert_eq!(reserve(&c, pool, VA, 1, rw()), 0);
        c.vm.lock().fail_on_call = 1;
        assert!(!touch(&c, VA, true));
        assert!(c.env.pages_state.lock().live.is_empty());
        assert_eq!(c.env.pools.available(pool_obj), Some(1));
        assert_eq!(group_mem(&c), mem_before);
        assert!(touch(&c, VA, true));
    }

    /// Внутри резерва — только коммит: `MEM_ANON` туда не ложится;
    /// `MEM_PROTECT` меняет права, но не отображает новые страницы.
    /// Резервы не пересекаются; W^X — как у `MEM_ANON`.
    #[test]
    fn nothing_but_a_commit_lands_inside_a_reserve() {
        let c = setup();
        let (_pool_obj, pool) = new_pool(&c, 8);
        let wx = bits(Rights::WRITE.union(Rights::EXEC));
        assert_eq!(err(&c, abi::SYS_MEM_RESERVE, [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, VA, PAGE, wx]), code::MAP_PERMISSION_DENIED);
        assert_eq!(reserve(&c, pool, VA, 4, rw()), 0);
        assert_eq!(err(&c, abi::SYS_MEM_RESERVE, [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, VA + 3 * PAGE, 2 * PAGE, rw()]), code::MAP_ALREADY_MAPPED);
        assert_eq!(err(&c, abi::SYS_MEM_ANON, [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, VA + PAGE, PAGE, rw()]), code::MAP_ALREADY_MAPPED);
        assert!(touch(&c, VA, true));
        assert_eq!(ok(&c, abi::SYS_MEM_PROTECT, [c.aspace, abi::CAP_KIND_OWNED, VA, 2 * PAGE, bits(Rights::READ), 0]), 0);
        assert!(!touch(&c, VA + PAGE, true));
        assert!(touch(&c, VA + PAGE, false));
        // Анонимная память уже на месте — резерв поверх неё нельзя.
        assert_eq!(anon(&c, pool, VA + 8 * PAGE, 1, rw()), 0);
        assert_eq!(err(&c, abi::SYS_MEM_RESERVE, [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, VA + 8 * PAGE, PAGE, rw()]), code::MAP_ALREADY_MAPPED);
    }

    /// Записи резервов ничего не стоят — их число ограничено; вырез из
    /// середины (+1 запись) на потолке — отказ без изменений.
    #[test]
    fn reserves_are_bounded_per_process() {
        use system_types::reserve::MAX_RESERVES;
        let c = setup();
        let (_pool_obj, pool) = new_pool(&c, 4);
        for i in 0..MAX_RESERVES {
            // Через страницу: соседние слились бы.
            assert_eq!(reserve(&c, pool, VA + 2 * i * PAGE, 1, rw()), 0, "резерв {i}");
        }
        let past = VA + 2 * MAX_RESERVES * PAGE;
        assert_eq!(err(&c, abi::SYS_MEM_RESERVE, [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, past, PAGE, rw()]), code::MAP_OUT_OF_MEMORY);
        // Слить два соседа в один большой — запись освободилась; дырка в
        // его середине снова упирается в потолок.
        assert_eq!(ok(&c, abi::SYS_MEM_UNRESERVE, [c.aspace, abi::CAP_KIND_OWNED, VA, 2 * PAGE, 0, 0]), 0);
        assert_eq!(reserve(&c, pool, past, 3, rw()), 0);
        assert_eq!(err(&c, abi::SYS_MEM_UNRESERVE, [c.aspace, abi::CAP_KIND_OWNED, past + PAGE, PAGE, 0, 0]), code::MAP_OUT_OF_MEMORY);
        assert_eq!(ok(&c, abi::SYS_MEM_UNRESERVE, [c.aspace, abi::CAP_KIND_OWNED, past, PAGE, 0, 0]), 0, "край — без роста");
    }

    /// Пул уничтожен, его ячейку занял другой: резерв не платит чужим.
    #[test]
    fn a_reserve_never_charges_a_pool_that_reused_its_slot() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 4);
        assert_eq!(reserve(&c, pool, VA, 4, rw()), 0);
        let serial = c.env.pools.serial(pool_obj).unwrap();
        c.env.pools.destroy(pool_obj);
        assert!(c.env.pools.serial(pool_obj).is_none());
        assert!(!touch(&c, VA, true), "пула нет — обычный фолт");
        let again = c.env.pools.create(4, 0).unwrap();
        if again == pool_obj {
            assert_ne!(c.env.pools.serial(again), Some(serial));
        }
        assert!(!touch(&c, VA, true), "новый пул в той же ячейке — не платит");
        assert_eq!(c.env.pools.available(again), Some(4));
    }

    /// `MEM_UNMAP` закоммиченной страницы возвращает её пулу, резерв
    /// живёт (следующее касание — свежая); `MEM_UNRESERVE` снимает резерв
    /// и все закоммиченные в нём страницы, после него касание — фолт.
    /// Буфер сисколла в резерве: RANDOM пишет в некоммиченную страницу.
    #[test]
    fn a_syscall_buffer_in_a_reserve_is_committed_before_the_copy() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 4);
        assert_eq!(reserve(&c, pool, VA, 4, rw()), 0);
        c.env.syscall().commit_user(c.pid, VA + PAGE - 8, 16, true);
        assert_eq!(c.env.pools.available(pool_obj), Some(2), "буфер через границу — две страницы");
        c.env.syscall().commit_user(c.pid, VA, 8, true);
        assert_eq!(c.env.pools.available(pool_obj), Some(2), "уже есть — без заряда");
        assert_eq!(reserve(&c, pool, VA + 4 * PAGE, 2, bits(Rights::READ)), 0);
        c.env.syscall().commit_user(c.pid, VA + 5 * PAGE - 8, 16, true);
        assert_eq!(c.env.pools.available(pool_obj), Some(2));
        c.env.syscall().commit_user(c.pid, VA + 5 * PAGE - 8, 16, false);
        assert_eq!(c.env.pools.available(pool_obj), Some(0));
    }

    #[test]
    fn preparation_counts_pages_touched_by_an_unaligned_syscall_buffer() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 20);
        assert_eq!(reserve(&c, pool, VA, 20, rw()), 0);
        c.env.syscall().commit_user(c.pid, VA + PAGE - 1, 16 * PAGE, true);
        assert_eq!(c.env.pools.available(pool_obj), Some(4));
        assert!(c.env.procs.with_process_ref(c.pid, |p| p.range_mapped(VA, 16 * PAGE)).unwrap());
        assert!(!c.env.procs.with_process_ref(c.pid, |p| p.range_mapped(VA + 16 * PAGE, PAGE)).unwrap());
    }

    #[test]
    fn retiring_reserve_survives_a_concurrent_unmap_without_touching_a_replacement() {
        let c = setup();
        let (old_obj, old_pool) = new_pool(&c, 4);
        let (new_obj, new_pool) = new_pool(&c, 4);
        let mem_before = group_mem(&c);
        assert_eq!(reserve(&c, old_pool, VA, 4, rw()), 0);
        for va in [VA, VA + PAGE, VA + 3 * PAGE] {
            assert!(touch(&c, va, true));
        }
        let pieces = c.env.procs.with_process(c.pid, |p| {
            p.begin_unreserve(VA, 4 * PAGE).unwrap().unwrap()
        }).unwrap();
        let sc = c.env.syscall();
        let mut freed = Vec::new();
        let batch = |freed: &mut Vec<_>| c.env.procs.with_process(c.pid, |p| {
            p.unreserve_batch(VA, 4 * PAGE, PAGE, freed).unwrap()
        }).unwrap();
        assert!(batch(&mut freed));
        sc.release_anon(&freed, crate::flush_barrier());
        freed.clear();

        let owned = abi::CAP_KIND_OWNED;
        assert_eq!(ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, owned, VA + PAGE, PAGE, 0, 0]), 0);
        assert!(!touch(&c, VA, true));
        assert_eq!(
            crate::syserr::decode_error(reserve(&c, new_pool, VA, 1, rw())),
            Some(code::MAP_ALREADY_MAPPED),
        );
        assert_eq!(
            crate::syserr::decode_error(anon(&c, new_pool, VA, 1, rw())),
            Some(code::MAP_ALREADY_MAPPED),
        );
        assert!(batch(&mut freed));
        sc.release_anon(&freed, crate::flush_barrier());
        freed.clear();
        assert!(!batch(&mut freed));
        c.env.procs.with_process(c.pid, |p| p.finish_unreserve(&pieces, false)).unwrap();

        assert_eq!(c.env.pools.available(old_obj), Some(4));
        assert_eq!(group_mem(&c), mem_before);
        assert_eq!(reserve(&c, new_pool, VA, 1, rw()), 0);
        assert!(touch(&c, VA, true));
        assert_eq!(c.env.pools.available(new_obj), Some(3));
        assert_eq!(group_mem(&c), mem_before + 1);
    }

    #[test]
    fn unreserve_returns_every_committed_page() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 8);
        let mem_before = group_mem(&c);
        assert_eq!(reserve(&c, pool, VA, 64, rw()), 0);
        for i in [0, 1, 7, 40] {
            assert!(touch(&c, VA + i * PAGE, true));
        }
        assert_eq!(c.env.pools.available(pool_obj), Some(4));
        assert_eq!(ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA + 7 * PAGE, PAGE, 0, 0]), 0);
        assert_eq!(c.env.pools.available(pool_obj), Some(5));
        assert!(touch(&c, VA + 7 * PAGE, true), "резерв на месте — свежая страница");
        // Снять середину: края резерва живут.
        assert_eq!(ok(&c, abi::SYS_MEM_UNRESERVE, [c.aspace, abi::CAP_KIND_OWNED, VA + PAGE, 32 * PAGE, 0, 0]), 0);
        assert_eq!(c.env.pools.available(pool_obj), Some(6), "страницы 1 и 7 вернулись");
        assert!(!touch(&c, VA + 2 * PAGE, true), "снятый кусок — обычный фолт");
        assert_eq!(ok(&c, abi::SYS_MEM_UNRESERVE, [c.aspace, abi::CAP_KIND_OWNED, VA, 64 * PAGE, 0, 0]), 0);
        assert_eq!(c.env.pools.available(pool_obj), Some(8), "бюджет пула вернулся целиком");
        assert_eq!(group_mem(&c), mem_before);
        assert_eq!(anon_bytes(&c, c.pid), 0);
        assert!(c.env.procs.with_process_ref(c.pid, |p| p.reserves().is_empty()).unwrap());
    }

    #[test]
    fn mem_anon_maps_any_page_count_without_a_capability() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 64);
        let caps_before = c.env.procs.with_process_ref(c.pid, |p| p.owned_object_ids::<FrameRangeKObj>().len()).unwrap();
        let mem_before = group_mem(&c);
        assert_eq!(anon(&c, pool, VA, 3, rw()), 0, "три страницы — не степень двойки");
        assert_eq!(c.env.pools.available(pool_obj), Some(61));
        assert_eq!(group_mem(&c), mem_before + 3, "заряд группе владельца AS");
        assert_eq!(anon_bytes(&c, c.pid), 3 * PAGE);
        assert_eq!(
            c.env.procs.with_process_ref(c.pid, |p| p.owned_object_ids::<FrameRangeKObj>().len()).unwrap(),
            caps_before,
            "ни одного капа на память"
        );
        assert_eq!(c.env.frames.live(), 0, "слоты FrameTable не заняты");
        let st = c.vm.lock();
        let mapped: usize = st.entries.iter().filter(|e| e.0 >= VA && e.0 < VA + 3 * PAGE).map(|e| e.1).sum();
        assert_eq!(mapped, 3 * PAGE);
        assert!(st.entries.iter().all(|e| !e.3.allows_exec()));
    }

    /// Long calls open for interrupts, and hold nothing meanwhile that an
    /// interrupt or another CPU could want.
    #[test]
    fn long_memory_calls_breathe_without_locks() {
        /// Counts the openings; each takes the locks of these spaces.
        struct Breaths<'a>(&'a Ctx, usize, Vec<usize>);
        impl ReadyQueueOps for Breaths<'_> {
            fn enqueue_wake(
                &mut self,
                _reg: &task_manager::registry::TaskRegistry<impl Arch>,
                _cpu: system_types::traits::irq::CpuId,
                _id: system_types::task::TaskId,
            ) -> Result<(), task_manager::ready_queue::EnqueueError> {
                unreachable!()
            }
            fn breathe(&mut self) {
                self.1 += 1;
                for &space in &self.2 {
                    let object = as_object_of(self.0, space);
                    drop(OBJECT_LOCKS.lock(object));
                    let owner = self.0.env.spaces.owner_of(object).unwrap();
                    self.0.env.procs.with_process(owner, |_| ()).unwrap();
                }
            }
        }
        let c = setup();
        let pages = ANON_BATCH * 2 + 7;
        let (_, pool) = new_pool(&c, pages + 16);
        let kinds = abi::CAP_KIND_OWNED | (abi::CAP_KIND_OWNED << 8);
        let (sc, ctx) = (c.env.syscall(), c.env.ctx(c.task, c.pid));
        let mut queue = Breaths(&c, 0, alloc::vec![c.aspace]);
        sc.mem_anon(&ctx, &[pool, kinds, c.aspace, VA, pages * PAGE, rw()], &mut queue).unwrap();
        assert!(queue.1 >= pages / BREATH_PAGES);
        queue.1 = 0;
        sc.mem_unmap(&ctx, &[c.aspace, abi::CAP_KIND_OWNED, VA, pages * PAGE, 0, 0], &mut queue).unwrap();
        assert!(queue.1 >= 2);
        assert_eq!(anon_bytes(&c, c.pid), 0);

        ok(&c, abi::SYS_MEM_RESERVE, [pool, kinds, c.aspace, VA, pages * PAGE, rw()]);
        for page in 0..pages {
            assert!(sc.commit_reserved(c.pid, VA + page * PAGE, true, false));
        }
        queue.1 = 0;
        sc.mem_unreserve(&ctx, &[c.aspace, abi::CAP_KIND_OWNED, VA, pages * PAGE, 0, 0], &mut queue).unwrap();
        assert!(queue.1 >= 2);
        assert_eq!(anon_bytes(&c, c.pid), 0);

        let (source, target) = (new_aspace(&c), new_aspace(&c));
        let pages = BREATH_PAGES * 3;
        ok(&c, abi::SYS_MEM_ANON, [pool, kinds, source, VA, pages * PAGE, rw()]);
        let mut queue = Breaths(&c, 0, alloc::vec![c.aspace, source, target]);
        let args = [source, target, pool, abi::CAP_KIND_OWNED, 0, 0];
        assert_eq!(sc.as_snapshot(&ctx, &args, false, &mut queue).unwrap(), pages);
        assert_eq!(queue.1, 3);
    }

    #[test]
    fn mem_unmap_returns_anonymous_pages_piece_by_piece() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 64);
        let mem_before = group_mem(&c);
        assert_eq!(anon(&c, pool, VA, 4, rw()), 0);
        let live = c.env.pages_state.lock().live.len();
        // Середина: две страницы назад, края живут.
        assert_eq!(ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA + PAGE, 2 * PAGE, 0, 0]), 0);
        assert_eq!(c.env.pools.available(pool_obj), Some(62));
        assert_eq!(c.env.pages_state.lock().live.len(), live - 2);
        assert_eq!(anon_bytes(&c, c.pid), 2 * PAGE);
        assert_eq!(group_mem(&c), mem_before + 2);
        for va in [VA, VA + 3 * PAGE] {
            assert_eq!(ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, va, PAGE, 0, 0]), 0);
        }
        assert_eq!(c.env.pools.available(pool_obj), Some(64), "бюджет пула вернулся целиком");
        assert_eq!(group_mem(&c), mem_before);
        assert_eq!(anon_bytes(&c, c.pid), 0);
    }

    /// A short unmap across a 2 MiB boundary runs as two batches: a hole
    /// in the second is refused before the first goes.
    #[test]
    fn mem_unmap_across_a_batch_boundary_is_all_or_nothing() {
        let c = setup();
        let (_pool_obj, pool) = new_pool(&c, 4);
        let at = VA + LEAF_SPAN - PAGE;
        assert_eq!(anon(&c, pool, at, 1, rw()), 0);
        assert_eq!(err(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, at, 2 * PAGE, 0, 0]), code::MAP_NOT_MAPPED);
        assert_eq!(anon_bytes(&c, c.pid), PAGE, "the first batch's page is still there");
        assert_eq!(anon(&c, pool, at + PAGE, 1, rw()), 0);
        assert_eq!(ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, at, 2 * PAGE, 0, 0]), 0);
        assert_eq!(anon_bytes(&c, c.pid), 0);
    }

    #[test]
    fn mem_anon_spans_several_batches_and_unmaps_them_all() {
        let c = setup();
        let pages = ANON_BATCH * 2 + 7;
        let (pool_obj, pool) = new_pool(&c, pages + 16);
        assert_eq!(anon(&c, pool, VA, pages, rw()), 0);
        assert_eq!(c.env.pools.available(pool_obj), Some(16));
        assert_eq!(anon_bytes(&c, c.pid), pages * PAGE);
        assert_eq!(
            ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA, pages * PAGE, 0, 0]),
            0
        );
        assert_eq!(c.env.pools.available(pool_obj), Some(pages + 16));
        assert_eq!(anon_bytes(&c, c.pid), 0);
    }

    #[test]
    fn mem_anon_refusals_leave_no_trace() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 2);
        let wx = bits(Rights::WRITE.union(Rights::EXEC));
        assert_eq!(err(&c, abi::SYS_MEM_ANON, [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, VA, PAGE, wx]), code::MAP_PERMISSION_DENIED);
        assert_eq!(err(&c, abi::SYS_MEM_ANON, [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, VA, 3 * PAGE, rw()]), code::POOL_QUOTA);
        assert_eq!(err(&c, abi::SYS_MEM_ANON, [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, VA, 100, rw()]), code::MAP_INVALID_LENGTH);
        assert_eq!(c.env.pools.available(pool_obj), Some(2));
        assert!(c.vm.lock().entries.is_empty());
        // Занятое место: второй MEM_ANON поверх — отказ, бюджет цел.
        assert_eq!(anon(&c, pool, VA, 1, rw()), 0);
        assert_eq!(err(&c, abi::SYS_MEM_ANON, [pool, kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED), c.aspace, VA, PAGE, rw()]), code::MAP_ALREADY_MAPPED);
        assert_eq!(c.env.pools.available(pool_obj), Some(1));
        assert_eq!(anon_bytes(&c, c.pid), PAGE);
    }

    #[test]
    fn mem_protect_works_on_anonymous_memory() {
        let c = setup();
        let (_, pool) = new_pool(&c, 8);
        assert_eq!(anon(&c, pool, VA, 2, rw()), 0);
        let rx = bits(Rights::READ.union(Rights::EXEC));
        assert_eq!(ok(&c, abi::SYS_MEM_PROTECT, [c.aspace, abi::CAP_KIND_OWNED, VA, 2 * PAGE, rx, 0]), 0);
        assert!(c.vm.lock().entries.iter().all(|e| e.3.allows_exec() && !e.3.allows_write()));
    }

    #[test]
    fn mem_move_hands_pages_to_a_child_without_copying() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 16);
        let child_as = new_aspace(&c);
        let child = c.env.spaces.owner_of(as_object_of(&c, child_as)).unwrap();
        assert_eq!(anon(&c, pool, VA, 2, rw()), 0);
        let phys = c.vm.lock().entries.iter().find(|e| e.0 == VA).unwrap().2;
        let rx = bits(Rights::READ.union(Rights::EXEC));
        let k = kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED) | (rx << 16);
        const DST: usize = 0x40_0000;
        assert_eq!(ok(&c, abi::SYS_MEM_MOVE, [c.aspace, k, child_as, VA, DST, 2 * PAGE]), 0);
        assert_eq!(anon_bytes(&c, c.pid), 0, "у загрузчика страниц больше нет");
        assert!(c.vm.lock().entries.is_empty());
        assert_eq!(anon_bytes(&c, child), 2 * PAGE);
        let moved = c.env.procs.with_process_ref(child, |p| system_types::traits::vm::VirtualMemory::translate(p.vm(), VirtualAddress::new(DST))).unwrap().unwrap();
        assert_eq!(moved.0.as_usize(), phys, "тот же кадр — без копии");
        assert!(moved.1.allows_exec());
        assert_eq!(c.env.pools.available(pool_obj), Some(14), "бюджет по-прежнему списан");
        // Источник пуст — NotMapped; занятое место назначения — AlreadyMapped.
        assert_eq!(err(&c, abi::SYS_MEM_MOVE, [c.aspace, k, child_as, VA, DST, 2 * PAGE]), code::MAP_NOT_MAPPED);
        assert_eq!(anon(&c, pool, VA, 1, rw()), 0);
        assert_eq!(err(&c, abi::SYS_MEM_MOVE, [c.aspace, k, child_as, VA, DST, PAGE]), code::MAP_ALREADY_MAPPED);
        assert_eq!(anon_bytes(&c, c.pid), PAGE, "отказ вернул всё на место");
        // W^X и потолок вызова.
        let wx = bits(Rights::WRITE.union(Rights::EXEC));
        let kwx = kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED) | (wx << 16);
        assert_eq!(err(&c, abi::SYS_MEM_MOVE, [c.aspace, kwx, child_as, VA, 0x80_0000, PAGE]), code::MAP_PERMISSION_DENIED);
        assert_eq!(
            err(&c, abi::SYS_MEM_MOVE, [c.aspace, k, child_as, VA, 0x80_0000, (abi::MEM_MOVE_MAX_PAGES + 1) * PAGE]),
            code::BAD_ARGUMENT
        );
    }

    #[test]
    fn mem_move_oom_on_second_run_preserves_frames_rights_and_quota() {
        let c = setup();
        let (pool_a, a) = new_pool(&c, 16);
        let (pool_b, b) = new_pool(&c, 16);
        let group = ok(&c, abi::SYS_TASK_GROUP_CREATE, [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let child_as = ok(&c, abi::SYS_AS_CREATE, [group, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let child = c.env.spaces.owner_of(as_object_of(&c, child_as)).unwrap();
        let (child_group, child_vm) = c.env.procs.with_process_ref(child, |p| (p.group().unwrap(), p.vm().state.clone())).unwrap();
        let rx = bits(Rights::READ.union(Rights::EXEC));
        assert_eq!(anon(&c, a, VA, 1, rx), 0);
        assert_eq!(anon(&c, b, VA + PAGE, 1, rw()), 0);
        let before = c.vm.lock().entries.clone();
        let flushed = c.vm.lock().flushes.clone();
        let root_usage = group_mem(&c);
        let child_usage = c.env.groups.record_of(child_group).unwrap().usage[TG_QUOTA_MEM];
        child_vm.lock().fail_on_call = 2;
        let k = kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED) | (rx << 16);
        const DST: usize = 0x40_0000;
        assert_eq!(err(&c, abi::SYS_MEM_MOVE, [c.aspace, k, child_as, VA, DST, 2 * PAGE]), code::MAP_OUT_OF_MEMORY);
        assert_eq!(c.vm.lock().entries, before);
        assert_eq!(c.vm.lock().flushes, flushed);
        assert!(child_vm.lock().entries.is_empty());
        assert_eq!(anon_bytes(&c, c.pid), 2 * PAGE);
        assert_eq!(anon_bytes(&c, child), 0);
        assert_eq!(group_mem(&c), root_usage);
        assert_eq!(c.env.groups.record_of(child_group).unwrap().usage[TG_QUOTA_MEM], child_usage);
        assert_eq!(c.env.pools.available(pool_a), Some(15));
        assert_eq!(c.env.pools.available(pool_b), Some(15));

        child_vm.lock().fail_on_call = 0;
        assert_eq!(ok(&c, abi::SYS_MEM_MOVE, [c.aspace, k, child_as, VA, DST, 2 * PAGE]), 0);
        assert_eq!(anon_bytes(&c, c.pid), 0);
        assert_eq!(anon_bytes(&c, child), 2 * PAGE);
        assert_eq!(group_mem(&c), root_usage);
        assert_eq!(c.env.groups.record_of(child_group).unwrap().usage[TG_QUOTA_MEM], child_usage + 2);
        let target = child_vm.lock();
        for (i, entry) in before.iter().enumerate() {
            assert_eq!(target.entries[i].2, entry.2);
            assert!(target.entries[i].3.allows_exec());
        }
    }

    #[test]
    fn mem_move_in_same_as_needs_no_extra_group_headroom() {
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 16);
        assert_eq!(anon(&c, pool, VA, 3, rw()), 0);
        let before = group_mem(&c);
        c.env.groups.set_limit(c.env.root_group, TG_QUOTA_MEM, before).unwrap();
        let phys = c.vm.lock().entries[0].2;
        let rx = bits(Rights::READ.union(Rights::EXEC));
        let k = kinds(abi::CAP_KIND_OWNED, abi::CAP_KIND_OWNED) | (rx << 16);
        const DST: usize = 0x40_0000;
        assert_eq!(ok(&c, abi::SYS_MEM_MOVE, [c.aspace, k, c.aspace, VA + PAGE, DST, PAGE]), 0);
        assert_eq!(anon_bytes(&c, c.pid), 3 * PAGE);
        assert_eq!(group_mem(&c), before);
        assert_eq!(c.env.pools.available(pool_obj), Some(13));
        let vm = c.vm.lock();
        assert_eq!(vm.entries.len(), 3);
        assert!(vm.entries.iter().any(|e| e.0 == VA && e.2 == phys && e.3.allows_write()));
        assert!(vm.entries.iter().any(|e| e.0 == VA + 2 * PAGE && e.2 == phys + 2 * PAGE && e.3.allows_write()));
        assert!(vm.entries.iter().any(|e| e.0 == DST && e.2 == phys + PAGE && e.3.allows_exec() && !e.3.allows_write()));
    }

    #[test]
    fn mem_map_puts_whole_range_into_page_tables() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 2);
        let obj = frame_object_of(&c, frame);
        let phys = c.env.frames.phys_pages(obj).unwrap().0;
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rw()]),
            0
        );
        let st = c.vm.lock();
        assert_eq!(st.entries.len(), 1);
        let (va, len, mapped, flags) = st.entries[0];
        assert_eq!(va, VA);
        assert_eq!(len, len_of(2), "отображается весь диапазон, длина из реестра");
        assert_eq!(mapped, phys.as_usize());
        assert!(flags.allows_write());
        assert!(!flags.allows_exec());
        assert!(
            !flags.contains(system_types::traits::vm::MemoryFlags::SUPERVISOR),
            "пользовательское отображение не может быть supervisor"
        );
    }

    #[test]
    fn mem_map_range_maps_a_part_of_the_window_by_page_offset() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 2); // 4 pages
        let obj = frame_object_of(&c, frame);
        let phys = c.env.frames.phys_pages(obj).unwrap().0.as_usize();
        let kinds = abi::CAP_KIND_OWNED | abi::CAP_KIND_OWNED << 8;
        // Pages 1..3 of the range at VA.
        assert_eq!(ok(&c, abi::SYS_MEM_MAP_RANGE, [frame, kinds, c.aspace, VA, rw(), 1 | 2 << 32]), 0);
        {
            let st = c.vm.lock();
            let (va, len, mapped, _) = st.entries[0];
            assert_eq!((va, len, mapped), (VA, len_of(1), phys + PAGE_BYTES), "the part, not the whole");
        }
        // Past the window, or empty: refused, nothing mapped.
        let before = c.vm.lock().entries.len();
        err(&c, abi::SYS_MEM_MAP_RANGE, [frame, kinds, c.aspace, VA + 0x10_0000, rw(), 3 | 2 << 32]);
        err(&c, abi::SYS_MEM_MAP_RANGE, [frame, kinds, c.aspace, VA + 0x10_0000, rw(), 0]);
        assert_eq!(c.vm.lock().entries.len(), before);
    }

    #[test]
    fn pool_query_answers_the_remainder_and_follows_allocations() {
        let c = setup();
        let (_pool_obj, pool) = new_pool(&c, 1024);
        let frame = ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 2, 0, 0, 0]); // 4 pages
        let left = ok(&c, abi::SYS_POOL_QUERY, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(left, 1024 - 4);
        ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(ok(&c, abi::SYS_POOL_QUERY, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), left - 1);
        // A frame is not a pool: the query refuses it.
        err(&c, abi::SYS_POOL_QUERY, [frame, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
    }

    #[test]
    fn mem_slice_at_counts_from_the_window_not_physical_memory() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 2); // 4 pages
        let slice = ok(&c, abi::SYS_MEM_SLICE_AT, [frame, abi::CAP_KIND_OWNED, PAGE_BYTES, PAGE_BYTES, 0, 0]);
        let obj = frame_object_of(&c, frame);
        let phys = c.env.frames.phys_pages(obj).unwrap().0.as_usize();
        // The slice maps exactly page 1.
        assert_eq!(ok(&c, abi::SYS_MEM_MAP, [slice, abi::CAP_KIND_REF, c.aspace, abi::CAP_KIND_OWNED, VA, rw()]), 0);
        let (_, len, mapped, _) = c.vm.lock().entries[0];
        assert_eq!((len, mapped), (PAGE_BYTES, phys + PAGE_BYTES));
        // A slice of the slice is relative to the slice; past it refuses.
        err(&c, abi::SYS_MEM_SLICE_AT, [slice, abi::CAP_KIND_REF, PAGE_BYTES, PAGE_BYTES, 0, 0]);
    }

    fn seed_range(c: &Ctx, phys: usize, pages: usize, cache: u64) -> usize {
        let oid = c
            .env
            .frames
            .seed_mmio(
                PhysicalAddress::new(phys),
                pages,
                CacheAttr::from_desc(system_types::boot::RES_R | system_types::boot::RES_W | cache),
            )
            .unwrap();
        c.env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<system_types::kobject::FrameRangeKObj>(
                    system_types::capability::CapabilityData::new(oid),
                )
                .unwrap()
                .handle()
            })
            .unwrap()
    }

    fn with_cache(rights: usize, cache: usize) -> usize {
        rights | cache << abi::MAP_CACHE_SHIFT
    }

    #[test]
    fn pool_memory_changes_type_with_its_direct_map_only_while_unmapped() {
        use crate::mock::{direct_map_events, DirectMapEvent::*};
        use system_types::traits::vm::MemoryFlags;
        let c = setup();
        let _ = direct_map_events();
        let (_pool, frame) = alloc_frame(&c, 1024, 1);
        let phys = c.env.frames.phys_pages(frame_object_of(&c, frame)).unwrap().0.as_usize();
        let len = len_of(1);
        let map = |va, word| [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, va, word];
        let types = || -> Vec<MemoryFlags> {
            c.vm.lock()
                .entries
                .iter()
                .map(|e| e.3 & (MemoryFlags::NO_CACHE | MemoryFlags::WRITE_COMBINE))
                .collect()
        };

        // Mapped writeback: another type would alias it.
        ok(&c, abi::SYS_MEM_MAP, map(VA, rw()));
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, map(VA + 0x10_0000, with_cache(rw(), abi::MAP_CACHE_WC))),
            code::FRAME_BUSY,
            "a mapped range keeps its type"
        );
        assert!(direct_map_events().is_empty());
        ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA, len, 0, 0]);

        // Unmapped: the direct map turns write-combined, its old lines
        // are evicted, then the mapping is made.
        ok(&c, abi::SYS_MEM_MAP, map(VA, with_cache(rw(), abi::MAP_CACHE_WC)));
        assert_eq!(direct_map_events(), vec![Retype(phys, len, CacheAttr::Wc), Clean(phys, len)]);
        // The default is now the range's type; nothing changes again.
        ok(&c, abi::SYS_MEM_MAP, map(VA + 0x10_0000, rw()));
        assert_eq!(types(), vec![MemoryFlags::WRITE_COMBINE, MemoryFlags::WRITE_COMBINE]);
        assert!(direct_map_events().is_empty());
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, map(VA + 0x20_0000, with_cache(rw(), abi::MAP_CACHE_UC))),
            code::FRAME_BUSY
        );

        // Back to the pool: writeback first, no clean needed (nothing
        // cached the range while it was write-combined).
        ok(&c, abi::SYS_CAP_DESTROY_OWNED, [frame, 0, 0, 0, 0, 0]);
        assert_eq!(direct_map_events(), vec![Retype(phys, len, CacheAttr::Wb)]);
    }

    #[test]
    fn a_failed_retype_leaves_the_range_writeback_and_retryable() {
        use crate::mock::{direct_map_events, DirectMapEvent::*, DIRECT_MAP};
        let c = setup();
        let _ = direct_map_events();
        let (_pool, frame) = alloc_frame(&c, 1024, 0);
        let phys = c.env.frames.phys_pages(frame_object_of(&c, frame)).unwrap().0.as_usize();
        let map = |va, word| [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, va, word];

        DIRECT_MAP.with(|d| d.borrow_mut().fail_retype = true);
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, map(VA, with_cache(rw(), abi::MAP_CACHE_WC))),
            code::MAP_OUT_OF_MEMORY
        );
        assert!(c.vm.lock().entries.is_empty(), "nothing mapped");
        DIRECT_MAP.with(|d| d.borrow_mut().fail_retype = false);
        ok(&c, abi::SYS_MEM_MAP, map(VA, with_cache(rw(), abi::MAP_CACHE_UC)));
        assert_eq!(direct_map_events(), vec![Retype(phys, len_of(0), CacheAttr::Uc), Clean(phys, len_of(0))]);
    }

    #[test]
    fn a_device_range_keeps_its_type_or_gets_a_stronger_one() {
        use system_types::traits::vm::MemoryFlags;
        let c = setup();
        let _ = crate::mock::direct_map_events();
        let regs = seed_range(&c, 0xFE00_0000, 1, system_types::boot::RES_CACHE_UC);
        let aperture = seed_range(&c, 0xE000_0000, 4, system_types::boot::RES_CACHE_WC);
        let map = |frame, va, word| [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, va, word];

        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, map(regs, VA, with_cache(rw(), abi::MAP_CACHE_WC))),
            code::BAD_ARGUMENT,
            "registers never become write-combined"
        );
        ok(&c, abi::SYS_MEM_MAP, map(regs, VA, rw()));
        ok(&c, abi::SYS_MEM_MAP, map(aperture, VA + 0x10_0000, rw()));
        ok(&c, abi::SYS_MEM_MAP, map(aperture, VA + 0x20_0000, with_cache(rw(), abi::MAP_CACHE_UC)));
        let st = c.vm.lock();
        let types: Vec<MemoryFlags> = st
            .entries
            .iter()
            .map(|e| e.3 & (MemoryFlags::NO_CACHE | MemoryFlags::WRITE_COMBINE))
            .collect();
        assert_eq!(types, vec![MemoryFlags::NO_CACHE, MemoryFlags::WRITE_COMBINE, MemoryFlags::NO_CACHE]);
        assert!(crate::mock::direct_map_events().is_empty(), "device memory has no direct-map alias to retype");
    }

    #[test]
    fn unknown_memory_type_bits_are_refused() {
        let c = setup();
        let (_pool, frame) = alloc_frame(&c, 1024, 0);
        for word in [with_cache(rw(), 3), rw() | 1 << 40] {
            assert_eq!(
                err(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, word]),
                code::BAD_ARGUMENT
            );
        }
        assert!(c.vm.lock().entries.is_empty());
    }

    #[test]
    fn mem_map_enforces_write_xor_exec() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 0);
        let rwx = bits(Rights::READ.union(Rights::WRITE).union(Rights::EXEC));
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rwx]),
            code::MAP_PERMISSION_DENIED
        );
        assert!(c.vm.lock().entries.is_empty(), "отказ не должен ничего отобразить");
    }

    #[test]
    fn mem_map_narrows_requested_rights_to_cap_rights() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 0);
        // Ссылка только на чтение: WRITE в запрошенных правах обязан отклониться.
        let read_only = ok(
            &c,
            abi::SYS_CAP_MINT,
            [
                frame,
                abi::CAP_KIND_OWNED,
                bits(Rights::READ.union(Rights::MAP)),
                0,
                0,
                0,
            ],
        );
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, [read_only, abi::CAP_KIND_REF, c.aspace, abi::CAP_KIND_OWNED, VA, rw()]),
            code::CAP_RIGHTS_MISMATCH,
            "узкая ссылка не должна расширяться запрошенными правами"
        );
        // А то, что кап разрешает, отображается.
        assert_eq!(
            ok(
                &c,
                abi::SYS_MEM_MAP,
                [read_only, abi::CAP_KIND_REF, c.aspace, abi::CAP_KIND_OWNED, VA, bits(Rights::READ)]
            ),
            0
        );
        let flags = c.vm.lock().entries[0].3;
        assert!(!flags.allows_write(), "read-only кап отобразился на чтение");
    }

    #[test]
    fn mem_map_requires_map_right_on_aspace_cap() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 0);
        let no_map = ok(
            &c,
            abi::SYS_CAP_MINT,
            [c.aspace, abi::CAP_KIND_OWNED, bits(Rights::TRANSFER), 0, 0, 0],
        );
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, no_map, abi::CAP_KIND_REF, VA, rw()]),
            code::CAP_RIGHTS_MISMATCH
        );
    }

    #[test]
    fn mem_map_rejects_swapped_handles() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 0);
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, [c.aspace, abi::CAP_KIND_OWNED, frame, abi::CAP_KIND_OWNED, VA, rw()]),
            code::BAD_CAP_TYPE,
            "AS-кап в слоте диапазона не должен приниматься"
        );
    }

    /// Посредник отображает общее кольцо в ЧУЖОЕ адресное пространство.
    #[test]
    fn mem_map_reaches_foreign_aspace_through_granted_cap() {
        let c = setup();
        let (other_vm, other_as_handle) = {
            let (vm, state) = crate::mock::MockVm::new(0);
            let other: ProcessId = c.env.procs.create(Process::with_vm(vm)).unwrap();
            let obj = c.env.register_aspace(other);
            let handle = seed_owned::<AddressSpaceKObj>(&c, obj);
            (state, handle)
        };
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 1);
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, other_as_handle, abi::CAP_KIND_OWNED, VA, rw()]),
            0
        );
        assert_eq!(
            other_vm.lock().entries.len(),
            1,
            "отображение легло в адресное пространство клиента"
        );
        assert!(
            c.vm.lock().entries.is_empty(),
            "своё AS посредника не тронуто"
        );
    }

    #[test]
    fn mem_map_into_dead_owner_reports_unknown_process() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 0);
        // AS зарегистрирован на процесс, которого нет
        let other = c.env.procs.create(Process::new()).unwrap();
        let obj = c.env.register_aspace(other);
        c.env.procs.destroy(other).unwrap();
        let dead = seed_owned::<AddressSpaceKObj>(&c, obj);
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, dead, abi::CAP_KIND_OWNED, VA, rw()]),
            code::PROC_UNKNOWN,
            "устаревший владелец AS обязан отклоняться, а не отображаться"
        );
    }

    // ---------- MEM_UNMAP ----------

    #[test]
    fn mem_unmap_removes_mapping_and_flushes() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 2);
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rw()]),
            0
        );
        assert_eq!(
            ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA, len_of(2), 0, 0]),
            0
        );
        let st = c.vm.lock();
        assert!(st.entries.is_empty());
        assert_eq!(st.flushes, vec![(VA, len_of(2))], "unmap инвалидирует TLB");
    }

    #[test]
    fn mem_unmap_keeps_frames_alive_for_remap() {
        let c = setup();
        let (pool_obj, frame) = alloc_frame(&c, 1024, 0);
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rw()]),
            0
        );
        assert_eq!(
            ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA, len_of(0), 0, 0]),
            0
        );
        assert_eq!(
            c.env.pools.available(pool_obj),
            Some(1023),
            "unmap не возвращает ни кадры, ни квоту"
        );
        assert_eq!(c.env.pages_state.lock().free_calls, 0);
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rw()]),
            0,
            "тот же диапазон отображается повторно"
        );
    }

    #[test]
    fn mem_unmap_of_absent_range_reports_not_mapped() {
        let c = setup();
        assert_eq!(
            err(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA, 4096, 0, 0]),
            code::MAP_NOT_MAPPED
        );
    }

    // ---------- Возврат памяти через CAP_DESTROY_OWNED ----------

    #[test]
    fn destroy_owned_frame_returns_frames_and_quota() {
        let c = setup();
        let (pool_obj, frame) = alloc_frame(&c, 1024, 2);
        assert_eq!(c.env.pools.available(pool_obj), Some(1020));
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY_OWNED, [frame, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            c.env.pools.available(pool_obj),
            Some(1024),
            "квота вернулась вместе с кадрами"
        );
        let st = c.env.pages_state.lock();
        assert_eq!(st.free_calls, 1);
        assert!(st.live.is_empty());
    }

    #[test]
    fn destroy_owned_frame_refused_while_references_outstanding() {
        let c = setup();
        let (pool_obj, frame) = alloc_frame(&c, 1024, 2);
        let _r = ok(
            &c,
            abi::SYS_CAP_MINT,
            [frame, abi::CAP_KIND_OWNED, bits(Rights::MAP), 0, 0, 0],
        );
        assert_eq!(
            err(&c, abi::SYS_CAP_DESTROY_OWNED, [frame, 0, 0, 0, 0, 0]),
            code::CAP_HAS_REFERENCES,
            "нельзя вернуть в пул память, на которую живы ссылки"
        );
        assert_eq!(c.env.pools.available(pool_obj), Some(1020));
        assert_eq!(c.env.pages_state.lock().free_calls, 0);
        // после закрытия ссылки снятие проходит
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY, [_r, abi::CAP_KIND_REF, 0, 0, 0, 0]), 0);
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY_OWNED, [frame, 0, 0, 0, 0, 0]), 0);
        assert_eq!(c.env.pools.available(pool_obj), Some(1024));
    }

    #[test]
    fn destroy_owned_seeded_frame_succeeds_without_returning_memory() {
        let c = setup();
        // Память bootloader'а: кап снимается, но кадры в пул не возвращаются
        let obj = c
            .env
            .frames
            .seed(system_types::traits::vm::PhysicalAddress::new(0x8000_0000), 3)
            .unwrap();
        let frame = seed_owned::<FrameRangeKObj>(&c, obj);
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY_OWNED, [frame, 0, 0, 0, 0, 0]), 0);
        let st = c.env.pages_state.lock();
        assert_eq!(st.free_calls, 0, "чужая память в пул не возвращается");
        assert_eq!(
            c.env.frames.phys_pages(obj).map(|(_, p)| p),
            Some(3),
            "диапазон жив: он не принадлежал пулу"
        );
    }

    // ---------- Unmap-реестр (шаг 14) ----------

    #[test]
    fn mem_map_records_site_and_unmap_forgets_it() {
        let c = setup();
        let (pool_obj, frame) = alloc_frame(&c, 1024, 1);
        let obj = frame_object_of(&c, frame);
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rw()]),
            0
        );
        let sites = c.env.unmap.sites_of(obj);
        assert_eq!(sites.len(), 1, "производная зафиксирована в реестре");
        assert_eq!(sites[0].va, VA);
        assert_eq!(sites[0].len, len_of(1));
        assert_eq!(
            ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA, len_of(1), 0, 0]),
            0
        );
        assert_eq!(c.env.unmap.total(), 0, "unmap вычеркнул запись реестра");
        assert_eq!(c.env.pools.available(pool_obj), Some(1022), "память не тронута");
    }

    /// Частичный unmap расщепляет запись реестра: остатки живут с точными
    /// длинами — ревокация вырвет именно их.
    #[test]
    fn mem_unmap_partial_splits_registry_record() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 2);
        let obj = frame_object_of(&c, frame);
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rw()]),
            0
        );
        // Вырвать первую страницу из четырёх.
        assert_eq!(
            ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA, len_of(0), 0, 0]),
            0
        );
        let sites = c.env.unmap.sites_of(obj);
        assert_eq!(sites.len(), 1, "остаток один");
        assert_eq!(sites[0].va, VA + len_of(0));
        assert_eq!(sites[0].len, len_of(2) - len_of(0));
        assert_eq!(c.vm.lock().entries.len(), 1, "в таблицах тоже остаток");
    }

    /// Bug 2026-12-09: revoke's teardown runs after the sweep took the
    /// records, outside every lock. A holder that unmapped the site and
    /// mapped other memory at the same va in between lost that newer
    /// mapping. Only pages still backed by the swept range are torn.
    #[test]
    fn revoke_teardown_spares_a_newer_mapping_at_the_same_va() {
        let c = setup();
        let (_, first) = alloc_frame(&c, 1024, 1);
        let (_, second) = alloc_frame(&c, 1024, 1);
        let obj = frame_object_of(&c, first);
        let map = |frame| {
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rw()])
        };
        map(first);
        let orphan = system_types::unmap::Orphan { frame: obj, group: None, pages: None };
        let sweep = c.env.unmap.sweep(obj, Keep::Pinned, orphan);
        assert_eq!(sweep.torn.len(), 1);
        // The holder races the teardown: unmap, then map other memory.
        ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA, len_of(1), 0, 0]);
        map(second);
        let newer = c.vm.lock().entries.clone();
        let (torn, _) = c.env.syscall().unmap_sites(obj, &sweep.torn);
        assert_eq!(torn, 0);
        assert_eq!(c.vm.lock().entries, newer, "the newer mapping survives");
        // Without the race the swept mapping is torn.
        ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, VA, len_of(1), 0, 0]);
        map(first);
        let sweep = c.env.unmap.sweep(obj, Keep::Pinned, orphan);
        let (torn, _) = c.env.syscall().unmap_sites(obj, &sweep.torn);
        assert_eq!(torn, 1);
        assert!(c.vm.lock().entries.is_empty());
    }

    /// OBJECT_LOCKS (2026-12-09): MEM_MAP racing CAP_REVOKE of the same
    /// range on two threads. The map either lands before the sweep (and
    /// is torn) or finds the cap gone — never a mapping or a registry
    /// record left behind after the revoke.
    #[test]
    fn mem_map_racing_revoke_leaves_nothing_behind() {
        let c = setup();
        let (_, pool) = new_pool(&c, 4096);
        for round in 0..300 {
            let frame = ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
            let va = VA + round * len_of(4);
            std::thread::scope(|s| {
                s.spawn(|| {
                    let sc = c.env.syscall();
                    let ctx = c.env.ctx(c.task, c.pid);
                    let _ = sc.mem_map(&ctx, &[frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, va, rw()]);
                });
                s.spawn(|| {
                    let sc = c.env.syscall();
                    let ctx = c.env.ctx(c.task, c.pid);
                    let mut q = c.env.queue.lock();
                    sc.cap_revoke(&ctx, &[frame, 0, 0, 0, 0, 0], &mut *q).unwrap();
                });
            });
            assert_eq!(c.env.unmap.total(), 0, "round {round}: no record outlives the revoke");
            assert!(c.vm.lock().entries.is_empty(), "round {round}: no mapping outlives the revoke");
        }
    }

    /// OBJECT_LOCKS: maps and unmaps in one space from two threads keep
    /// the registry in step with the page tables.
    #[test]
    fn concurrent_map_and_unmap_in_one_space_stay_consistent() {
        let c = setup();
        let (_, pool) = new_pool(&c, 64);
        let frames: Vec<usize> =
            (0..4).map(|_| ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0])).collect();
        std::thread::scope(|s| {
            for (t, &frame) in frames.iter().enumerate() {
                let c = &c;
                s.spawn(move || {
                    let sc = c.env.syscall();
                    let ctx = c.env.ctx(c.task, c.pid);
                    let va = VA + t * len_of(4);
                    for _ in 0..200 {
                        sc.mem_map(&ctx, &[frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, va, rw()])
                            .unwrap();
                        sc.mem_unmap(&ctx, &[c.aspace, abi::CAP_KIND_OWNED, va, len_of(0), 0, 0], &mut crate::mock::NoQueue).unwrap();
                    }
                });
            }
        });
        assert_eq!(c.env.unmap.total(), 0);
        assert!(c.vm.lock().entries.is_empty());
    }

    /// CAP_DESTROY_OWNED при своих собственных мапах: sweep вырывает их
    /// из vspace ДО возврата кадров пулу — иначе pooled-кадры остались бы
    /// замаплены в живом процессе.
    #[test]
    fn destroy_owned_sweeps_own_derived_mappings() {
        let c = setup();
        let (pool_obj, frame) = alloc_frame(&c, 1024, 1);
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rw()]),
            0
        );
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY_OWNED, [frame, 0, 0, 0, 0, 0]), 0);
        let st = c.vm.lock();
        assert!(st.entries.is_empty(), "own-мапа вырвана при снятии владения");
        assert_eq!(st.flushes, vec![(VA, len_of(1))], "TLB инвалидирован");
        drop(st);
        assert_eq!(c.env.unmap.total(), 0);
        assert_eq!(c.env.pools.available(pool_obj), Some(1024), "кадры и квота вернулись");
    }

    /// Шов shootdown для тестов: состояние — на поток теста (шов
    /// глобален и ставится один раз; у прочих тестов поток «чистый» —
    /// барьер `Done`, как без шва).
    mod fence_seam {
        use std::cell::Cell;

        std::thread_local! {
            /// Барьер выходит по бюджету.
            pub static TIMEOUT: Cell<bool> = const { Cell::new(false) };
            /// Подтверждено всё до этого поколения.
            pub static CONFIRMED: Cell<usize> = const { Cell::new(usize::MAX) };
        }

        /// Опубликованное поколение (как у arch: чётное, растёт).
        pub const EPOCH: usize = 42;

        pub fn install() {
            crate::SHOOTDOWN.call_once(|| crate::ShootdownSeam {
                barrier: || !TIMEOUT.with(Cell::get),
                epoch: || EPOCH,
                confirmed: |epoch| CONFIRMED.with(Cell::get) >= epoch,
            });
        }
    }

    /// Правка 2026-12-07: барьер sweep'а вышел по бюджету — кадры не
    /// возвращаются в пул, пока все ядра не подтвердят поколение;
    /// подтвердилось — следующий `MEM_ALLOC` забирает их из карантина.
    #[test]
    fn unconfirmed_sweep_quarantines_frames_until_the_generation_is_confirmed() {
        use std::cell::Cell;
        fence_seam::install();
        fence_seam::TIMEOUT.with(|t| t.set(true));
        fence_seam::CONFIRMED.with(|c| c.set(0));

        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 1024);
        let frame = ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 1, 0, 0, 0]);
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rw()]),
            0
        );
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY_OWNED, [frame, 0, 0, 0, 0, 0]), 0, "владение снято — успех");
        assert!(c.vm.lock().entries.is_empty(), "отображение вырвано сразу");
        assert_eq!(c.env.frames.deferred(), 1, "кадры в карантине");
        assert_eq!(c.env.pools.available(pool_obj), Some(1022), "квота пула ждёт кадры");

        // Ещё не подтверждено: MEM_ALLOC карантин не трогает.
        fence_seam::TIMEOUT.with(|t| t.set(false));
        let second = ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(c.env.frames.deferred(), 1);
        assert_eq!(c.env.pools.available(pool_obj), Some(1021));

        // Все ядра подтвердили — карантин уходит в пул на следующем MEM_ALLOC.
        fence_seam::CONFIRMED.with(|c| c.set(fence_seam::EPOCH));
        let third = ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        assert_eq!(c.env.frames.deferred(), 0);
        assert_eq!(c.env.pools.available(pool_obj), Some(1022), "2 страницы вернулись, 1 выдана");

        let _ = (second, third);
        fence_seam::TIMEOUT.with(|t| t.set(false));
        fence_seam::CONFIRMED.with(|c: &Cell<usize>| c.set(usize::MAX));
    }

    /// A refused `MEM_ANON` may have mapped its first pages for a moment,
    /// and a thread on another CPU may have touched them (2026-12-24: the
    /// frames went back to the pool without waiting for that CPU).
    #[test]
    fn a_refused_anon_keeps_frames_another_cpu_may_still_write() {
        fence_seam::install();
        let c = setup();
        let (pool_obj, pool) = new_pool(&c, 16);
        let frame = ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let map = [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA + PAGE, rw()];
        assert_eq!(ok(&c, abi::SYS_MEM_MAP, map), 0);
        let charged = group_mem(&c);
        c.env.pages_state.lock().gap = 1;

        fence_seam::TIMEOUT.with(|t| t.set(true));
        fence_seam::CONFIRMED.with(|c| c.set(0));
        assert_eq!(crate::syserr::decode_error(anon(&c, pool, VA, 2, rw())), Some(code::MAP_ALREADY_MAPPED));
        assert_eq!(c.vm.lock().flushes, vec![(VA, PAGE)], "the first page was mapped and taken back");
        assert_eq!(c.env.frames.deferred(), 2, "nobody else may have them yet");
        assert_eq!(c.env.pools.available(pool_obj), Some(13));
        assert_eq!(group_mem(&c), charged);

        // Every CPU has dropped the page: the next call returns them.
        fence_seam::TIMEOUT.with(|t| t.set(false));
        fence_seam::CONFIRMED.with(|c| c.set(fence_seam::EPOCH));
        assert_eq!(anon(&c, pool, VA, 1, rw()), 0);
        assert_eq!(c.env.frames.deferred(), 0);
        assert_eq!(c.env.pools.available(pool_obj), Some(14));
        fence_seam::CONFIRMED.with(|c| c.set(usize::MAX));
    }

    /// Реестр переживает отказ map'а: записи нет — нечего ни sweep'ить,
    /// ни забывать.
    #[test]
    fn failed_map_leaves_no_registry_trace() {
        let c = setup();
        let (_pool_obj, frame) = alloc_frame(&c, 1024, 0);
        let rwx = bits(Rights::READ.union(Rights::WRITE).union(Rights::EXEC));
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, VA, rwx]),
            code::MAP_PERMISSION_DENIED
        );
        assert_eq!(c.env.unmap.total(), 0, "отказ не попал в реестр");
    }

    // ---------- AS_CREATE: новое адресное пространство (новый процесс) ----------

    /// Виртуальные адреса конвейера загрузки (окно и код — разные VA
    /// одного диапазона кадров в двух разных AS).
    const WINDOW_VA: usize = 0x6000_0000;
    const CODE_VA: usize = 0x4000_0000;
    const STACK_VA: usize = 0x7ffe_f000;

    /// Object id владельческого AS-капа по хендлу.
    fn as_object_of(c: &Ctx, handle: usize) -> usize {
        let id = CapId::<AddressSpaceKObj>::new(cap_handle_index(handle));
        c.env
            .procs
            .with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().object_id())
            .unwrap()
    }

    /// Завести новый процесс конвейером AS_CREATE: вернуть хендл его AS-капа.
    /// Шаг 22: группа нового процесса — корневая (кап у вызывающего).
    fn new_aspace(c: &Ctx) -> usize {
        ok(c, abi::SYS_AS_CREATE, [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0])
    }

    #[test]
    fn snapshot_rebases_reservations_preserves_permissions_and_charges_child_pool() {
        let c = setup();
        let source = new_aspace(&c);
        let target = new_aspace(&c);
        let (_, src_pool) = new_pool(&c, 16);
        let (dst_pool_id, dst_pool) = new_pool(&c, 16);
        let src = c.env.spaces.owner_of(as_object_of(&c, source)).unwrap();
        let dst = c.env.spaces.owner_of(as_object_of(&c, target)).unwrap();
        let kinds = abi::CAP_KIND_OWNED | (abi::CAP_KIND_OWNED << 8);
        let rx = bits(Rights::READ.union(Rights::EXEC));
        ok(&c, abi::SYS_MEM_ANON, [src_pool, kinds, source, VA, PAGE, rx]);
        ok(&c, abi::SYS_MEM_ANON, [src_pool, kinds, source, VA + PAGE, PAGE, rw()]);
        ok(&c, abi::SYS_MEM_RESERVE, [src_pool, kinds, source, VA + 2 * PAGE, 2 * PAGE, rw()]);
        let args = [source, target, dst_pool, abi::CAP_KIND_OWNED, VA + PAGE, 0];
        assert_eq!(ok(&c, abi::SYS_AS_SNAPSHOT, args), 1);
        assert_eq!(c.env.pools.available(dst_pool_id), Some(15));
        let source_phys = c.env.procs.with_process_ref(src, |p| p.vm().translate(VirtualAddress::new(VA)).unwrap().0).unwrap();
        c.env.procs.with_process_ref(dst, |p| {
            let (phys, rights) = p.vm().translate(VirtualAddress::new(VA)).unwrap();
            assert_ne!(source_phys, phys);
            assert!(rights.allows_exec() && !rights.allows_write());
            assert!(p.range_unmapped(VA + PAGE, 3 * PAGE));
            assert_eq!(p.reserve_at(VA + 2 * PAGE).unwrap().reserve.owner.pool, dst_pool_id);
        }).unwrap();
        err(&c, abi::SYS_AS_SNAPSHOT, args);
        assert_eq!(c.env.pools.available(dst_pool_id), Some(15));
    }

    #[test]
    fn snapshot_late_map_oom_refunds_every_frame_and_keeps_source() {
        let c = setup();
        let source = new_aspace(&c);
        let target = new_aspace(&c);
        let (src_pool_id, src_pool) = new_pool(&c, 16);
        let (dst_pool_id, dst_pool) = new_pool(&c, 16);
        let src = c.env.spaces.owner_of(as_object_of(&c, source)).unwrap();
        let dst = c.env.spaces.owner_of(as_object_of(&c, target)).unwrap();
        let kinds = abi::CAP_KIND_OWNED | (abi::CAP_KIND_OWNED << 8);
        let rx = bits(Rights::READ.union(Rights::EXEC));
        ok(&c, abi::SYS_MEM_ANON, [src_pool, kinds, source, VA, PAGE, rx]);
        ok(&c, abi::SYS_MEM_ANON, [src_pool, kinds, source, VA + PAGE, 2 * PAGE, rw()]);
        ok(&c, abi::SYS_MEM_RESERVE, [src_pool, kinds, source, VA + 3 * PAGE, PAGE, rw()]);
        let src_vm = c.env.procs.with_process_ref(src, |p| p.vm().state.clone()).unwrap();
        let dst_vm = c.env.procs.with_process_ref(dst, |p| p.vm().state.clone()).unwrap();
        let before = src_vm.lock().entries.clone();
        let live = c.env.pages_state.lock().live.clone();
        let group = group_mem(&c);
        dst_vm.lock().fail_on_call = 3;
        let args = [source, target, dst_pool, abi::CAP_KIND_OWNED, 0, 0];
        assert_eq!(err(&c, abi::SYS_AS_SNAPSHOT, args), code::MAP_OUT_OF_MEMORY);
        assert_eq!(src_vm.lock().entries, before);
        assert!(dst_vm.lock().entries.is_empty());
        assert_eq!(anon_bytes(&c, src), 3 * PAGE);
        assert_eq!(anon_bytes(&c, dst), 0);
        assert!(c.env.procs.with_process_ref(dst, |p| p.reserves().is_empty()).unwrap());
        assert_eq!(c.env.pages_state.lock().live, live);
        assert_eq!(c.env.pools.available(src_pool_id), Some(13));
        assert_eq!(c.env.pools.available(dst_pool_id), Some(16));
        assert_eq!(group_mem(&c), group);
        dst_vm.lock().fail_on_call = 0;
        assert_eq!(ok(&c, abi::SYS_AS_SNAPSHOT, args), 3);
        assert_eq!(anon_bytes(&c, dst), 3 * PAGE);
        assert_eq!(c.env.pools.available(dst_pool_id), Some(13));
        assert_eq!(group_mem(&c), group + 3);
    }

    #[test]
    fn snapshot_can_include_selected_pooled_image_pages() {
        let c = setup();
        let source = new_aspace(&c);
        let target = new_aspace(&c);
        let (_, frame) = alloc_frame(&c, 16, 0);
        let (pool_id, pool) = new_pool(&c, 16);
        let dst = c.env.spaces.owner_of(as_object_of(&c, target)).unwrap();
        let rx = bits(Rights::READ.union(Rights::EXEC));
        ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, source, abi::CAP_KIND_OWNED, VA, rx]);
        let args = [source, target, pool, abi::CAP_KIND_OWNED, VA, VA + PAGE];
        assert_eq!(ok(&c, abi::SYS_AS_SNAPSHOT_RANGE, args), 1);
        c.env.procs.with_process_ref(dst, |p| {
            let (_, flags) = p.vm().translate(VirtualAddress::new(VA)).unwrap();
            assert!(flags.allows_exec() && !flags.allows_write());
            assert!(p.anon_covers(VA, PAGE));
        }).unwrap();
        assert_eq!(c.env.pools.available(pool_id), Some(15));
    }

    #[test]
    fn as_create_registers_new_process_and_mints_cap_to_caller() {
        let c = setup();
        let handle = new_aspace(&c);
        // Кап — владельческий AddressSpaceKObj с полным набором прав типа.
        assert_eq!(cap_handle_type(handle), AddressSpaceKObj::OBJID);
        assert_eq!(
            ok(&c, abi::SYS_CAP_RIGHTS, [handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            AddressSpaceKObj::RIGHTS.bits() as usize
        );
        // Запись AS: владелец — НОВЫЙ процесс, не вызывающий.
        let obj = as_object_of(&c, handle);
        let owner = c.env.spaces.owner_of(obj).expect("запись AS жива");
        assert_ne!(owner, c.pid, "AS принадлежит новому процессу");
        assert!(c.env.procs.alive(owner));
        // Новый процесс пуст: ни задач, ни капов (память ему даст загрузчик).
        assert_eq!(
            c.env
                .procs
                .with_process_ref(owner, |p| p.tasks_alive())
                .unwrap(),
            0
        );
        // AS_CREATE не создаёт задач и не трогает очередь планировщика.
        assert_eq!(c.env.queue.lock().approx_len(), 0);
    }

    #[test]
    fn dropping_an_as_cap_retires_only_taskless_processes() {
        let c = setup();
        let sc = c.env.syscall().with_process_teardown(|sc, pid, mut process, _| {
            assert_eq!(process.tasks_alive(), 0);
            assert_eq!(sc.spaces.release_owned_by(pid).len(), 1);
            process.teardown_vm();
            sc.groups.unwrap().refund(process.group().unwrap(), TG_QUOTA_PROCS, 1);
        });
        let ctx = c.env.ctx(c.task, c.pid);
        for revoke in [false, true] {
            for (attached, live) in [(false, false), (true, true), (true, false)] {
                let cap = new_aspace(&c);
                let object = as_object_of(&c, cap);
                let pid = c.env.spaces.owner_of(object).unwrap();
                if attached {
                    c.env.procs.with_process(pid, |p| {
                        p.tasks_inc();
                        if !live {
                            p.tasks_dec();
                        }
                    }).unwrap();
                }
                let args = [cap, 0, 0, 0, 0, 0];
                let mut queue = c.env.queue.lock();
                if revoke {
                    sc.cap_revoke(&ctx, &args, &mut *queue).unwrap();
                } else {
                    sc.cap_destroy_owned(&ctx, &args, &mut *queue).unwrap();
                }
                assert_eq!(c.env.procs.alive(pid), attached);
                assert_eq!(c.env.spaces.owner_of(object), attached.then_some(pid));
            }
        }
    }

    /// Конвейер загрузки исполняемого кода ЦЕЛИКОМ (шаг 21): vmap-диапазон
    /// → окно RW в СВОЁМ AS → тот же диапазон RX в НОВОМ AS → код и стек
    /// в новом процессе → TCB → контекст → регистры → TLS → START.
    ///
    /// До AS_CREATE этот конвейер упирался в отсутствие AS-капа нового
    /// процесса: MEM_MAP в его vspace и TASK_CREATE были недостижимы.
    #[test]
    fn as_create_enables_full_loader_pipeline() {
        let c = setup();
        // 1. Новый процесс и его AS-кап у загрузчика (вызывающего).
        let prog_as = new_aspace(&c);
        let prog_pid = c.env.spaces.owner_of(as_object_of(&c, prog_as)).unwrap();
        // 2. Память кода: диапазон кадров из пула («vmap»).
        let (_pool_obj, code_frame) = alloc_frame(&c, 1024, 1);
        // 3. Окно загрузки в СВОЁМ AS: RW (W^X действует на ОДНО отображение).
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [code_frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, WINDOW_VA, rw()]),
            0
        );
        assert_eq!(c.vm.lock().entries.len(), 1, "окно загрузки в своём AS");
        // 4. Код в НОВОМ процессе: RX — то же железо, чужое отображение.
        let rx = bits(Rights::READ.union(Rights::EXEC));
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [code_frame, abi::CAP_KIND_OWNED, prog_as, abi::CAP_KIND_OWNED, CODE_VA, rx]),
            0
        );
        // 5. Загрузчик пишет код через окно (mock-сторы) и снимать окно
        //    не обязан, но аккуратный загрузчик снимает.
        assert_eq!(
            ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, WINDOW_VA, len_of(1), 0, 0]),
            0
        );
        assert!(c.vm.lock().entries.is_empty(), "окно снято после загрузки");
        // 6. Стек программы: ещё диапазон, отображённый в НОВОЕ AS (RW).
        let (_stack_pool, stack_frame) = alloc_frame(&c, 1024, 0);
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [stack_frame, abi::CAP_KIND_OWNED, prog_as, abi::CAP_KIND_OWNED, STACK_VA, rw()]),
            0
        );
        // 7. TCB программы в НОВОМ процессе (полномочие — его AS-кап).
        let tcb = ok(&c, abi::SYS_TASK_CREATE, [prog_as, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let tcb_obj = {
            let id = system_types::task::CapId::<system_types::kobject::TcbKObj>::new(
                cap_handle_index(tcb),
            );
            c.env
                .procs
                .with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().object_id())
                .unwrap()
        };
        let rec = c.env.tcbs.record_of(tcb_obj).expect("запись TCB жива");
        assert_eq!(rec.owner, prog_pid, "программа принадлежит новому процессу");
        // 8. Контекст: kernel-стек + запись реестра в Init (без регистров).
        let ctx = ok(&c, abi::SYS_TASK_CTX_CREATE, [tcb, abi::CAP_KIND_OWNED, 128, 0, 0, 0]);
        // 9. Регистры: вход/стек сообщает ЗАГРУЗЧИК (ядро ELF не парсит).
        assert_eq!(
            ok(&c, abi::SYS_TASK_CTX_REGS, [ctx, abi::CAP_KIND_OWNED, CODE_VA, STACK_VA + 0x1000 - 16, 7, 42]),
            0
        );
        // 10. TLS: страница в AS НОВОГО процесса (общая память программы).
        assert_eq!(
            ok(&c, abi::SYS_TASK_TLS, [ctx, abi::CAP_KIND_OWNED, STACK_VA, 0, 0, 0]),
            0
        );
        // 11. Старт: Init -> Ready, очередь видит контекст.
        assert_eq!(ok(&c, abi::SYS_TASK_START, [ctx, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
        assert_eq!(
            c.env.queue.lock().approx_len(),
            1,
            "контекст встал в ready-очередь"
        );
        // Счётчик задач НОВОГО процесса поднят (kill-путь п.7).
        assert_eq!(
            c.env
                .procs
                .with_process_ref(prog_pid, |p| p.tasks_alive())
                .unwrap(),
            1
        );
        // Отображения нового процесса: код RX (исполняем, не записываем),
        // стек RW — W^X соблюден в КАЖДОМ отображении.
        let entries = c
            .env
            .procs
            .with_process_ref(prog_pid, |p| p.vm().state.lock().entries.clone())
            .unwrap();
        assert_eq!(entries.len(), 2, "код и стек в новом AS");
        let code = entries
            .iter()
            .find(|(va, ..)| *va == CODE_VA)
            .expect("код отображён в новом процессе");
        assert!(!code.3.allows_write(), "код не записываем");
        assert!(code.3.allows_exec(), "код исполняем");
        let stack = entries
            .iter()
            .find(|(va, ..)| *va == STACK_VA)
            .expect("стек отображён в новом процессе");
        assert!(stack.3.allows_write(), "стек записываем");
        assert!(!stack.3.allows_exec(), "стек не исполняем");
    }

    /// Отказ квоты кап-таблиц вызывающего — полный откат: запись AS снята,
    /// процесс возвращён в таблицу (слот не сгорел).
    #[test]
    fn as_create_rolls_back_on_cap_quota_and_retries() {
        let c = setup();
        c.env
            .procs
            .with_process(c.pid, |p| p.set_cap_quota(0))
            .unwrap();
        assert_eq!(
            err(&c, abi::SYS_AS_CREATE, [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::CAP_LIMIT
        );
        // Откат: повтор после снятия квоты работает, объект живой.
        c.env
            .procs
            .with_process(c.pid, |p| p.set_cap_quota(256))
            .unwrap();
        let handle = new_aspace(&c);
        let obj = as_object_of(&c, handle);
        let owner = c.env.spaces.owner_of(obj).expect("запись AS жива");
        assert_ne!(owner, c.pid);
        // Слот ProcessTable не сгорел: живут двое (вызывающий + новый
        // процесс), свободно 6 — сгоревший слот дал бы отказ раньше.
        for _ in 0..6 {
            assert!(c.env.procs.create(Process::new()).is_ok());
        }
        assert!(matches!(
            c.env.procs.create(Process::new()),
            Err(system_types::process_table::ProcessError::Exhausted)
        ));
    }

    /// Исчерпание ProcessTable — отказ до всех реестров: записей AS не
    /// прибавилось (регистрация не дошла).
    #[test]
    fn as_create_fails_when_process_table_is_full() {
        let c = setup();
        let before = c.env.spaces.allocated();
        for _ in 0..7 {
            c.env.procs.create(Process::new()).unwrap(); // 8/8 (вызывающий уже есть)
        }
        assert_eq!(
            err(&c, abi::SYS_AS_CREATE, [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::PROC_EXHAUSTED
        );
        assert_eq!(
            c.env.spaces.allocated(),
            before,
            "отказ до регистрации: записи AS не добавилось"
        );
    }

    /// Исчерпание AddressSpaceTable — отказ с откатом процесса: слот
    /// ProcessTable возвращён (проба create), записей сверх предела нет.
    #[test]
    fn as_create_rolls_back_on_space_exhaustion() {
        let c = setup();
        // Занять оставшиеся AS-записи (предел мока — 8; одна у вызывающего)
        // БЕЗ создания процессов — чтобы процессная таблица осталась свободна.
        let filler = c.env.procs.create(Process::new()).unwrap();
        for _ in 0..7 {
            c.env.register_aspace(filler);
        }
        assert_eq!(c.env.spaces.allocated(), 8);
        assert_eq!(
            err(&c, abi::SYS_AS_CREATE, [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::SPACE_EXHAUSTED
        );
        // Откат процесса: вызывающий + filler = 2, ещё 6 create проходят,
        // 7-й — отказ. Сгоревший слот дал бы отказ на 5-м.
        for _ in 0..6 {
            assert!(c.env.procs.create(Process::new()).is_ok());
        }
        assert!(matches!(
            c.env.procs.create(Process::new()),
            Err(system_types::process_table::ProcessError::Exhausted)
        ));
        assert_eq!(
            c.env.spaces.allocated(),
            8,
            "записей сверх предела не появилось"
        );
    }
}
