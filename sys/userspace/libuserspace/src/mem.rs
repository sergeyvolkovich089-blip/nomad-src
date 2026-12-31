//! MEM-группа: аллокация диапазонов из пула, отображения и завод нового
//! адресного пространства (нового процесса) для загрузки кода.

use crate::abi::{self, CapKind};
use crate::cap::{CapHandle, Rights};
use crate::syscall::{syscall4, syscall6};
use crate::SysResult;

/// `AS_CREATE(group, group_kind) -> as_handle` — пустое адресное
/// пространство (новый процесс) В ГРУППЕ (шаг 22: кап группы с правом
/// WRITE — явное полномочие, Fuchsia-семантика job → process);
/// результат — владельческий кап `AddressSpaceKObj` (MAP|TRANSFER) у
/// вызывающего.
///
/// Первый шаг конвейера загрузки исполняемого кода в новый процесс
/// (загрузчик юзерспейса):
///
/// 1. [`as_create`] — новый процесс в группе, его AS-кап у загрузчика;
/// 2. [`mem_alloc`] — диапазон кадров («vmap» — память будущего кода);
/// 3. [`mem_map`] диапазона в СВОЁ AS с `READ|WRITE` — окно загрузки
///    (W^X действует на одно отображение: те же кадры вправе лежать
///    RX в другом AS);
/// 4. [`mem_map`] того же диапазона в НОВОЕ AS с `READ|EXEC` — код;
/// 5. запись кода через окно, при желании [`mem_unmap`] окна;
/// 6. стек/TLS теми же [`mem_alloc`]+[`mem_map`] в новое AS;
/// 7. [`crate::task::task_create`] → [`crate::task::task_ctx_create`] →
///    [`crate::task::task_ctx_regs`] → [`crate::task::task_tls`] →
///    [`crate::task::task_start`].
///
/// Отказы: `MAP_OUT_OF_MEMORY` (кадр под корень таблиц), `PROC_EXHAUSTED`,
/// `SPACE_EXHAUSTED`, `CAP_LIMIT` (квота кап-таблиц вызывающего) и
/// `TASK_GROUP_QUOTA` (лимит `TG_QUOTA_PROCS` группы — walk-up).
pub fn as_create(group: CapHandle, group_kind: CapKind) -> SysResult {
    syscall2(abi::SYS_AS_CREATE, group.0, group_kind.to_arg())
}

/// Snapshot private pages into a suspended child using the loader's owned AS caps.
pub fn as_snapshot(
    source: CapHandle,
    destination: CapHandle,
    pool: CapHandle,
    pool_kind: CapKind,
    skip_page: usize,
) -> SysResult {
    crate::syscall::syscall6(
        crate::abi::SYS_AS_SNAPSHOT,
        source.0,
        destination.0,
        pool.0,
        pool_kind.to_arg(),
        skip_page,
        0,
    )
}

/// Copy pooled RAM mappings in the loader's library or TLS interval.
pub fn as_snapshot_range(
    source: CapHandle,
    destination: CapHandle,
    pool: CapHandle,
    pool_kind: CapKind,
    start: usize,
    end: usize,
) -> SysResult {
    syscall6(abi::SYS_AS_SNAPSHOT_RANGE, source.0, destination.0, pool.0, pool_kind.to_arg(), start, end)
}

/// `MEM_ALLOC(pool_handle, pool_kind, order) -> frame_handle`.
///
/// Результат — владельческий кап `FrameRangeKObj` (2^order кадров 4К);
/// квота пула списывается внутри выделения, страницы заряжаются
/// группе вызывающего (`TG_QUOTA_MEM`, шаг 22).
pub fn mem_alloc(pool: CapHandle, order: usize) -> SysResult {
    syscall3_unused(abi::SYS_MEM_ALLOC, pool, order)
}

/// `MEM_ALLOC` с родом пула явным. Заведомо-Ref пул — форма каждого
/// порождённого сервера (mint не переносит владение через процессы —
/// tranche `ROLE_POOL`); [`mem_alloc`] с жёстким `Owned` — форма
/// модуля 0 (init). Ядро принимает род аргументом (без фолбэка), так
/// что обёртка не меняет контракт — только exposes его.
pub fn mem_alloc_kind(pool: CapHandle, pool_kind: CapKind, order: usize) -> SysResult {
    crate::syscall::syscall3(abi::SYS_MEM_ALLOC, pool.0, pool_kind.to_arg(), order)
}

/// `MEM_MAP(frame_handle, frame_kind, as_handle, as_kind, va, rights_bits)`.
///
/// Отображается ВЕСЬ диапазон кадра; AS может быть чужим (право
/// посредника — URPC-кольца). Cache-атрибут сид-диапазонов (UC/WC из
/// res_desc) форсируется ядром при map.
pub fn mem_map(
    frame: CapHandle,
    frame_kind: CapKind,
    aspace: CapHandle,
    as_kind: CapKind,
    va: usize,
    rights: Rights,
) -> SysResult {
    syscall6(
        abi::SYS_MEM_MAP,
        frame.0,
        frame_kind.to_arg(),
        aspace.0,
        as_kind.to_arg(),
        va,
        rights.bits(),
    )
}

/// [`mem_map`] pinned (`MAP_PIN`): the mapping outlives the frame
/// owner's revoke or death — the frames stay until this side unmaps it.
/// For a server's long-lived view of a client's frame (a session's
/// data area).
pub fn mem_map_pinned(
    frame: CapHandle,
    frame_kind: CapKind,
    aspace: CapHandle,
    as_kind: CapKind,
    va: usize,
    rights: Rights,
) -> SysResult {
    syscall6(
        abi::SYS_MEM_MAP,
        frame.0,
        frame_kind.to_arg(),
        aspace.0,
        as_kind.to_arg(),
        va,
        rights.bits() | abi::MAP_PIN,
    )
}

/// The memory type of a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapCache {
    /// The range's own: writeback for pool memory, the resource
    /// table's attribute for a device range.
    Default,
    /// Write-combining: uncached reads, merged writes. For frame
    /// buffers, GPU apertures and buffers a device streams from.
    WriteCombine,
    /// Uncacheable.
    Uncached,
}

impl MapCache {
    const fn word(self) -> usize {
        match self {
            Self::Default => abi::MAP_CACHE_DEFAULT,
            Self::WriteCombine => abi::MAP_CACHE_WC,
            Self::Uncached => abi::MAP_CACHE_UC,
        }
    }
}

/// [`mem_map`] with an explicit memory type. The kernel refuses a type
/// weaker than the range's (`BAD_ARGUMENT`: registers never become
/// cacheable or write-combined) and cleans the kernel's cached alias
/// of pool memory before mapping it with another type.
pub fn mem_map_cache(
    frame: CapHandle,
    frame_kind: CapKind,
    aspace: CapHandle,
    as_kind: CapKind,
    va: usize,
    rights: Rights,
    cache: MapCache,
) -> SysResult {
    syscall6(
        abi::SYS_MEM_MAP,
        frame.0,
        frame_kind.to_arg(),
        aspace.0,
        as_kind.to_arg(),
        va,
        rights.bits() | cache.word() << abi::MAP_CACHE_SHIFT,
    )
}

/// `MEM_UNMAP(as_handle, as_kind, va, len)`.
pub fn mem_unmap(aspace: CapHandle, va: usize, len: usize) -> SysResult {
    syscall4(abi::SYS_MEM_UNMAP, aspace.0, abi::CAP_KIND_OWNED, va, len)
}

/// `MEM_UNMAP` с родом AS-капа явным (Ref для conveyed-серверов —
/// tranche `ROLE_SELF_AS`; [`mem_unmap`] с жёстким `Owned` — форма
/// модуля 0). Ядро принимает род аргументом (ABI
/// `MEM_UNMAP(as, as_kind, …)`), так что обёртка не меняет контракт —
/// только exposes его.
pub fn mem_unmap_kind(aspace: CapHandle, as_kind: CapKind, va: usize, len: usize) -> SysResult {
    syscall4(abi::SYS_MEM_UNMAP, aspace.0, as_kind.to_arg(), va, len)
}

/// `MEM_ANON` (2026-12-08): `len / 4096` обнулённых страниц из пула
/// `pool`, отображённых подряд с `va` в AS `aspace` с правами `rights`
/// (W^X). Любое число страниц, ни одного капа: память принадлежит AS и
/// возвращается пулу при [`mem_unmap`] любого поддиапазона или смерти
/// процесса. Заряд `TG_QUOTA_MEM` — группе владельца AS.
pub fn mem_anon(
    pool: CapHandle,
    pool_kind: CapKind,
    aspace: CapHandle,
    as_kind: CapKind,
    va: usize,
    len: usize,
    rights: Rights,
) -> SysResult {
    syscall6(
        abi::SYS_MEM_ANON,
        pool.0,
        pool_kind.to_arg() | (as_kind.to_arg() << 8),
        aspace.0,
        va,
        len,
        rights.bits(),
    )
}

/// `MEM_RESERVE` (PLAN 5.4): резерв `[va, va + len)` в AS `aspace` без
/// памяти. Страница коммитится обнулённой из `pool` (с зарядом квоты) при
/// первом касании с правами `rights`; нет бюджета — обычный фолт.
/// Закоммиченные страницы — анонимные: [`mem_unmap`] возвращает их пулу,
/// резерв остаётся. Ядро коммитит страницы кадра upcall и до 16
/// страниц буфера сисколла: на запись для BOOT_INFO_QUERY, CAP_INFO,
/// TASK_FAULT_INFO, RANDOM и капов IPC_RECV/IPC_TRY_RECV; на чтение
/// для RANDOM_ADD и FUTEX_WAIT. Действуют права резерва и квоты.
/// Для прочих копий и страниц за лимитом подготовьте память заранее.
pub fn mem_reserve(
    pool: CapHandle,
    pool_kind: CapKind,
    aspace: CapHandle,
    as_kind: CapKind,
    va: usize,
    len: usize,
    rights: Rights,
) -> SysResult {
    syscall6(
        abi::SYS_MEM_RESERVE,
        pool.0,
        pool_kind.to_arg() | (as_kind.to_arg() << 8),
        aspace.0,
        va,
        len,
        rights.bits(),
    )
}

/// `MEM_UNRESERVE` (PLAN 5.4): снять резервы в `[va, va + len)` и вернуть
/// пулу закоммиченные в них страницы.
pub fn mem_unreserve(aspace: CapHandle, as_kind: CapKind, va: usize, len: usize) -> SysResult {
    syscall4(abi::SYS_MEM_UNRESERVE, aspace.0, as_kind.to_arg(), va, len)
}

/// `MEM_MOVE` (2026-12-08): перенести анонимные страницы
/// `[src_va, +len)` из `src` в `dst` по `dst_va` с правами `rights`, без
/// копии. Источник — целиком анонимная память, место назначения —
/// целиком свободно. За вызов не больше [`abi::MEM_MOVE_MAX_PAGES`]
/// страниц; [`mem_move_all`] режет длинный перенос сам. Отказ отдельного
/// вызова сохраняет исходные страницы и права, в том числе при OOM
/// и таймауте подтверждения TLB (`UNAVAILABLE`).
pub fn mem_move(
    src: CapHandle,
    src_kind: CapKind,
    dst: CapHandle,
    dst_kind: CapKind,
    src_va: usize,
    dst_va: usize,
    len: usize,
    rights: Rights,
) -> SysResult {
    syscall6(
        abi::SYS_MEM_MOVE,
        src.0,
        src_kind.to_arg() | (dst_kind.to_arg() << 8) | (rights.bits() << 16),
        dst.0,
        src_va,
        dst_va,
        len,
    )
}

/// [`mem_move`] любой длины: кусками по [`abi::MEM_MOVE_MAX_PAGES`].
/// Отказ куска оставляет перенесённые раньше куски в `dst`.
pub fn mem_move_all(
    src: CapHandle,
    src_kind: CapKind,
    dst: CapHandle,
    dst_kind: CapKind,
    src_va: usize,
    dst_va: usize,
    len: usize,
    rights: Rights,
) -> SysResult {
    let step = abi::MEM_MOVE_MAX_PAGES * 4096;
    let mut done = 0;
    while done < len {
        let n = (len - done).min(step);
        match mem_move(src, src_kind, dst, dst_kind, src_va + done, dst_va + done, n, rights) {
            SysResult::Ok(_) => done += n,
            failed => return failed,
        }
    }
    SysResult::Ok(0)
}

/// `MEM_PROTECT(as_handle, as_kind, va, len, rights_bits)` — №35
/// (шаг 24): смена прав отображения НА МЕСТЕ (CoW-расщепление,
/// W^X-переход; окно без отображения не возникает). W^X действует:
/// WRITE|EXEC — `MAP_PERMISSION_DENIED`. Для живых резервов права
/// обновляются и для будущих коммитов, без выделения новых страниц.
pub fn mem_protect(
    aspace: CapHandle,
    va: usize,
    len: usize,
    rights: Rights,
) -> SysResult {
    mem_protect_kind(aspace, CapKind::Owned, va, len, rights)
}

/// Change mapping rights through an owned or conveyed address-space capability.
pub fn mem_protect_kind(
    aspace: CapHandle,
    kind: CapKind,
    va: usize,
    len: usize,
    rights: Rights,
) -> SysResult {
    crate::syscall::syscall5(
        abi::SYS_MEM_PROTECT,
        aspace.0,
        kind.to_arg(),
        va,
        len,
        rights.bits(),
    )
}

fn syscall3_unused(nr: usize, pool: CapHandle, order: usize) -> SysResult {
    crate::syscall::syscall3(nr, pool.0, abi::CAP_KIND_OWNED, order)
}

/// `syscall` с 2 аргументами (локальный хелпер as_create).
fn syscall2(nr: usize, a0: usize, a1: usize) -> SysResult {
    crate::syscall::syscall2(nr, a0, a1)
}

/// `MEM_MAP_RANGE` (2026-12-08): maps `pages` pages of the cap's own
/// window from page `first` at `va` (no physical address needed).
pub fn mem_map_range(
    frame: CapHandle,
    frame_kind: CapKind,
    aspace: CapHandle,
    as_kind: CapKind,
    va: usize,
    rights: Rights,
    first: usize,
    pages: usize,
) -> SysResult {
    syscall6(
        abi::SYS_MEM_MAP_RANGE,
        frame.0,
        frame_kind.to_arg() | as_kind.to_arg() << 8,
        aspace.0,
        va,
        rights.bits(),
        (first & 0xFFFF_FFFF) | pages << 32,
    )
}

/// [`mem_map_range`] pinned (`MAP_PIN`, see [`mem_map_pinned`]).
pub fn mem_map_range_pinned(
    frame: CapHandle,
    frame_kind: CapKind,
    aspace: CapHandle,
    as_kind: CapKind,
    va: usize,
    rights: Rights,
    first: usize,
    pages: usize,
) -> SysResult {
    syscall6(
        abi::SYS_MEM_MAP_RANGE,
        frame.0,
        frame_kind.to_arg() | as_kind.to_arg() << 8,
        aspace.0,
        va,
        rights.bits() | abi::MAP_PIN,
        (first & 0xFFFF_FFFF) | pages << 32,
    )
}

/// `MEM_SLICE_AT` (2026-12-08): a REF confined to `[byte_off, byte_off +
/// len)` of the cap's own window (page-aligned).
pub fn mem_slice_at(frame: CapHandle, kind: CapKind, byte_off: usize, len: usize) -> SysResult {
    crate::syscall::syscall4(abi::SYS_MEM_SLICE_AT, frame.0, kind.to_arg(), byte_off, len)
}

/// `POOL_QUERY` (2026-12-09): the 4 KiB pages the caller can still draw
/// from `pool` — a snapshot (a concurrent draw may take part of it).
pub fn pool_query(pool: CapHandle, kind: CapKind) -> SysResult {
    crate::syscall::syscall2(abi::SYS_POOL_QUERY, pool.0, kind.to_arg())
}

/// Carves a bounded sub-pool (`pages` 4 KiB pages) out of `pool`.
/// Pass `usize::MAX` for `max_order` to inherit the parent's max order.
pub fn pool_split(pool: CapHandle, kind: CapKind, pages: usize, max_order: usize) -> SysResult {
    crate::syscall::syscall4(abi::SYS_POOL_SPLIT, pool.0, kind.to_arg(), pages, max_order)
}

/// A sub-pool that may draw up to `pages` from `pool` and takes nothing
/// beforehand; whatever it and those under it do, `pool` keeps `keep`
/// pages for itself.
pub fn pool_ceiling(pool: CapHandle, kind: CapKind, pages: usize, keep: usize) -> SysResult {
    crate::syscall::syscall5(abi::SYS_POOL_SPLIT, pool.0, kind.to_arg() | abi::POOL_CEILING, pages, usize::MAX, keep)
}

/// Derive a REF confined to a page-aligned physical subrange of the source.
pub fn mem_slice(
    frame: crate::cap::CapHandle,
    kind: crate::cap::CapKind,
    base: usize,
    len: usize,
) -> crate::SysResult {
    crate::syscall::syscall4(crate::abi::SYS_MEM_SLICE, frame.0, kind.to_arg(), base, len)
}
