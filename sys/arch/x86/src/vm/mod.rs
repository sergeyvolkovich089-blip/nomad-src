//! Адресные пространства x86-64: [`X86Vm`] — реализация [`VirtualMemory`]
//! над 4-уровневыми таблицами (типизированные структуры крейта `x86_64`),
//! HHDM — доступ к таблицам по физическому адресу.
//!
//! # Дизайн
//!
//! * Гранула вызывающего — 4К (`PageSize::Kb4`): весь user-путь ядра
//!   (`map_user`, `SYS_MEM_MAP`) оперирует страницами 4К. Листы — 2 МиБ
//!   там, где VA, кадр и длина выровнены на 2 МиБ и слот PD пуст
//!   (2026-12-09: framebuffer и крупные буферы — одна запись на 2 МиБ
//!   вместо таблицы); иначе 4К. `unmap`/`protect` части 2 МиБ-листа
//!   сначала расщепляют его (таблица с теми же трансляциями); нет кадра —
//!   отказ без изменений (`unmap_covering` снимает лист целиком). 1Г-листы
//!   (только от bootloader'а) `translate` читает, мутации отвергают.
//! * [`map`](VirtualMemory::map) атомарен в три прохода: проверить, что
//!   все цели свободны, и посчитать недостающие таблицы; взять кадры под
//!   них (несвязанными: отказ — вернуть, никто их не видел); записать.
//!   Отказ любого прохода не меняет таблиц (2026-12-09: прежний
//!   однопроходный откат оставлял листы в уже существовавших таблицах).
//! * Промежуточные таблицы при unmap НЕ освобождаются (пустые безвредны),
//!   но УЧТЕНЫ (`tables`) и возвращаются пулу разом — [`X86Vm::teardown`]
//!   из kill-каскада (п.10, шаг 11): kernel-стек и XSAVE-кадр задачи
//!   возвращаются kill-путём же; PT-кадры — teardown'ом AS.
//! * `Drop` намеренно нет (см. [`X86Vm`]): разрушение AS — явный
//!   `teardown` kill-каскада (шаг 11); листовые кадры данных юзера при
//!   этом живут за капами диапазонов (seL4-модель: unmap кадры не
//!   освобождает).
//!
//! # Границы пользователя и ядра
//!
//! Отображать разрешено только нижнюю каноническую половину
//! (`[0, USER_VA_LIMIT)` = 2^47; дыра [2^47, KERNEL_VA_BASE) запрещена):
//! `map_user` — единственный вызывающий, но проверка дублируется здесь —
//! это часть unsafe-контракта trait'а, а не политика сисколл-слоя.
//!
//! # Параллельность
//!
//! Мутации AS идут под локом его процесса (`ProcessTable`); читатели
//! (`translate` для валидации user-буферов) живут в том же контексте
//! сисколла. TLB-инвалидация локальная (`invlpg`); межъядерный shootdown —
//! с шагом отзыва производных в чужих vspace (wake-IPI-арсенал готов).

use alloc::vec::Vec;

use system_types::traits::vm::{
    MapError, MemoryFlags, PageSize, PhysicalAddress, VirtualAddress, VirtualMemory,
};
use x86_64::structures::paging::{PageTable, PageTableFlags, PageTableIndex};
use x86_64::VirtAddr;

use crate::state;

pub mod direct;

/// Начало ядра в виртуальном пространстве (верхняя половина): маппинги
/// ядра и HHDM лежат выше — отображать туда нельзя.
pub const KERNEL_VA_BASE: usize = 0xFFFF_8000_0000_0000;

/// Граница юзерских VA: верх нижней (канонической) половины = 2^47.
/// Диапазон [USER_VA_LIMIT, KERNEL_VA_BASE) — неканоническая дыра:
/// VirtAddr::new на ней ПАНИКУЕТ (x86_64 0.15.5), поэтому всякий
/// user-controlled адрес отсекается этой константой ДО конструирования
/// (аудит P1-1: MEM_MAP с VA в дыре был DoS).
///
/// Последняя страница перед 2^47 не отображается: `syscall` в её
/// последних двух байтах вернулся бы на неканонический 2^47, а
/// `sysretq` на Intel даёт тогда #GP в CPL0 со стеком пользователя.
pub const USER_VA_LIMIT: usize = 0x0000_8000_0000_0000 - 4096;

// ---------- Перевод флагов ----------
//
// `MemoryFlags` — отрицательная кодировка (нет READ_ONLY = запись разрешена),
// PTE — положительная. Единственные две точки перевода.

fn to_pte_flags(f: MemoryFlags) -> PageTableFlags {
    let mut flags = PageTableFlags::PRESENT;
    if !f.contains(MemoryFlags::READ_ONLY) {
        flags |= PageTableFlags::WRITABLE;
    }
    if f.contains(MemoryFlags::NO_EXEC) {
        flags |= PageTableFlags::NO_EXECUTE;
    }
    if !f.contains(MemoryFlags::SUPERVISOR) {
        flags |= PageTableFlags::USER_ACCESSIBLE;
    }
    // Memory type through the PAT index (crate::pat): PCD|PWT is UC,
    // PWT alone is WC once every CPU holds the kernel's table. Without
    // it WC degrades to UC, never to a cacheable type.
    if f.contains(MemoryFlags::NO_CACHE) || (f.contains(MemoryFlags::WRITE_COMBINE) && !crate::pat::wc_ready()) {
        flags |= PageTableFlags::NO_CACHE | PageTableFlags::WRITE_THROUGH;
    } else if f.contains(MemoryFlags::WRITE_COMBINE) {
        flags |= PageTableFlags::WRITE_THROUGH;
    }
    flags
}

fn from_pte_flags(flags: PageTableFlags) -> MemoryFlags {
    let mut f = MemoryFlags::empty();
    if !flags.contains(PageTableFlags::WRITABLE) {
        f |= MemoryFlags::READ_ONLY;
    }
    if flags.contains(PageTableFlags::NO_EXECUTE) {
        f |= MemoryFlags::NO_EXEC;
    }
    if !flags.contains(PageTableFlags::USER_ACCESSIBLE) {
        f |= MemoryFlags::SUPERVISOR;
    }
    let pcd = flags.contains(PageTableFlags::NO_CACHE);
    let pwt = flags.contains(PageTableFlags::WRITE_THROUGH);
    if pwt && !pcd && crate::pat::wc_ready() {
        f |= MemoryFlags::WRITE_COMBINE;
    } else if pcd || pwt {
        f |= MemoryFlags::NO_CACHE;
    }
    f
}

/// Флаги промежуточных таблиц: контроль прав — на листе; родители пропускают
/// user-доступ, чтобы user-листья были досягаемы.
const PARENT_FLAGS: PageTableFlags = PageTableFlags::PRESENT
    .union(PageTableFlags::WRITABLE)
    .union(PageTableFlags::USER_ACCESSIBLE);

// ---------- Обходчик ----------

/// Таблица по физическому адресу через HHDM.
///
/// # Safety
/// `phys` обязан быть выделенным кадром (из аллокатора состояния либо
/// усыновлённым корнем boot-таблицы).
unsafe fn table_at(phys: usize) -> *mut PageTable {
    // SAFETY: контракт вызывающего (выделенный кадр, покрытый HHDM).
    unsafe { state::get().hhdm.ptr(phys).cast::<PageTable>() }
}

// ---------- Raw entries ----------
//
// The walker reads and writes entries as raw words: one 8-byte store per
// entry, so the MMU never sees half of one; and a 2 MiB leaf keeps its
// PAT bit at 12, where the `x86_64` crate's address accessor would count
// it as part of the frame.

/// Present.
const E_PRESENT: u64 = 1;
/// PS on a PDPT/PD entry: the entry is a leaf (1 GiB / 2 MiB).
const E_HUGE: u64 = 1 << 7;
/// PAT on a 4 KiB leaf (the same bit as PS one level up).
const E_PAT_4K: u64 = 1 << 7;
/// PAT on a 2 MiB / 1 GiB leaf.
const E_PAT_HUGE: u64 = 1 << 12;
/// The memory-type bits of a 4 KiB leaf: PWT, PCD, PAT.
const E_TYPE_4K: u64 = (1 << 3) | (1 << 4) | E_PAT_4K;
/// Frame of a table or a 4 KiB leaf.
const ADDR_4K: u64 = 0x000F_FFFF_FFFF_F000;
/// Frame of a 2 MiB leaf.
const ADDR_2M: u64 = 0x000F_FFFF_FFE0_0000;
/// Frame of a 1 GiB leaf.
const ADDR_1G: u64 = 0x000F_FFFF_C000_0000;

/// A 2 MiB leaf's span (one PD entry).
pub const LARGE: usize = 1 << 21;
const SMALL: usize = 1 << 12;

/// Whether `map` may use 2 MiB leaves. On by default; a switch so the
/// cost of the 4 KiB-only layout can be measured on the same build.
pub static LARGE_LEAVES: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// Index of `va` in the table of `level` (0 = PML4 .. 3 = PT).
const fn ix(va: usize, level: usize) -> usize {
    (va >> (39 - 9 * level)) & 511
}

/// The end of the 2 MiB chunk that holds `va`, capped at `end`.
fn chunk_end(va: usize, end: usize) -> usize {
    ((va | (LARGE - 1)) + 1).min(end)
}

/// Whether `[va, next)` is one whole 2 MiB chunk.
fn whole_chunk(va: usize, next: usize) -> bool {
    va.is_multiple_of(LARGE) && next - va == LARGE
}

/// Entry `i` of the table at `table`.
///
/// # Safety
/// `table` is a live table frame (see [`table_at`]).
unsafe fn get(table: usize, i: usize) -> u64 {
    // SAFETY: caller's contract; the index is < 512.
    unsafe { table_at(table).cast::<u64>().add(i).read_volatile() }
}

/// Writes entry `i` of the table at `table` (one 8-byte store).
///
/// # Safety
/// `table` is a live table frame of this address space, written by its
/// owner (mutations run under the process lock).
unsafe fn set(table: usize, i: usize, value: u64) {
    // SAFETY: caller's contract; the index is < 512.
    unsafe { table_at(table).cast::<u64>().add(i).write_volatile(value) }
}

/// The attributes of a 4 KiB leaf (`attrs`: its non-address bits) on a
/// 2 MiB leaf: PS set, the PAT bit moved from bit 7 to bit 12.
const fn large_attrs(attrs: u64) -> u64 {
    let pat = if attrs & E_PAT_4K != 0 { E_PAT_HUGE } else { 0 };
    (attrs & !E_PAT_4K) | E_HUGE | pat
}

/// The inverse of [`large_attrs`]: a large leaf's attributes (its bits
/// outside the frame) as a 4 KiB leaf's.
const fn small_attrs(attrs: u64) -> u64 {
    let pat = if attrs & E_PAT_HUGE != 0 { E_PAT_4K } else { 0 };
    (attrs & !(E_HUGE | E_PAT_HUGE)) | pat
}

/// A protect's new leaf attributes: rights from `new` (a 4 KiB leaf's
/// bits), the memory type kept from `old`. The type belongs to the
/// frame range and was settled at map time (the direct-map alias was
/// retyped to match); a rights change never makes registers or a
/// write-combined buffer cacheable.
const fn reprotect(old: u64, new: u64) -> u64 {
    (new & !E_TYPE_4K) | (old & E_TYPE_4K)
}

/// What sits at a 2 MiB chunk of the user half.
#[derive(Clone, Copy)]
enum Chunk {
    /// No PD on the path yet (`pdpt_missing`: no PDPT either).
    NoPd { pdpt_missing: bool },
    /// A 1 GiB leaf covers it.
    Giant,
    /// The PD at `pd`; its entry for the chunk is `pde`.
    Pd { pd: usize, pde: u64 },
}

/// Finds the PD entry for `va` under `root` without changing anything.
///
/// # Safety
/// `root` is a live root; `va` is below [`USER_VA_LIMIT`].
unsafe fn chunk_at(root: usize, va: usize) -> Chunk {
    // SAFETY: tables on the path are live frames (caller's contract).
    unsafe {
        let l4 = get(root, ix(va, 0));
        if l4 & E_PRESENT == 0 {
            return Chunk::NoPd { pdpt_missing: true };
        }
        let l3 = get((l4 & ADDR_4K) as usize, ix(va, 1));
        if l3 & E_PRESENT == 0 {
            return Chunk::NoPd { pdpt_missing: false };
        }
        if l3 & E_HUGE != 0 {
            return Chunk::Giant;
        }
        let pd = (l3 & ADDR_4K) as usize;
        Chunk::Pd { pd, pde: get(pd, ix(va, 2)) }
    }
}

/// What one `map` did (the boot trace of large mappings, tests).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapStats {
    /// 2 MiB leaves written.
    pub large: usize,
    /// 4 KiB leaves written.
    pub small: usize,
    /// Page-table frames the map took from the pool.
    pub tables: usize,
}

/// Validates a mapping range: 4 KiB granular, non-empty,
/// inside the user half. Returns its end.
fn user_range(virt: VirtualAddress, len: usize) -> Result<usize, MapError> {
    if len == 0 || !len.is_multiple_of(SMALL) {
        return Err(MapError::InvalidLength);
    }
    if !virt.as_usize().is_multiple_of(SMALL) {
        return Err(MapError::NotAligned);
    }
    let end = virt.as_usize().checked_add(len).ok_or(MapError::OutOfRegion)?;
    if end > USER_VA_LIMIT {
        return Err(MapError::OutOfRegion);
    }
    Ok(end)
}

/// Fresh zeroed table frames from the pool, `n` of them, all or none.
fn take_frames(n: usize) -> Result<Vec<usize>, MapError> {
    let mut frames = Vec::new();
    frames.try_reserve_exact(n).map_err(|_| MapError::OutOfMemory)?;
    for _ in 0..n {
        match state::get().page_alloc.alloc_range(0) {
            Ok(f) => {
                // SAFETY: the frame left the pool just now, HHDM covers it,
                // nobody else holds it.
                unsafe { (*table_at(f.as_usize())).zero() };
                frames.push(f.as_usize());
            }
            Err(_) => {
                for f in frames {
                    // Never linked: no walker can have cached it.
                    let _ = state::get().page_alloc.free_range(PhysicalAddress::new(f), 0);
                }
                return Err(MapError::OutOfMemory);
            }
        }
    }
    // The zeroing stores come before any store that links a frame.
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    Ok(frames)
}

/// How [`X86Vm::unmap_range`] treats a 2 MiB leaf it covers in part
/// when there is no frame to split it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Partial {
    /// Refuse the whole unmap (`OutOfMemory`), nothing changed.
    Refuse,
    /// Drop the whole leaf: more goes than asked, never less.
    Widen,
}

// ---------- VM ----------

/// Адресное пространство x86-64.
///
/// `adopted = true` — корень усыновлён (bootloader / `vm_from_cr3`), ядро
/// не владеет им и teardown НЕ возвращает его (таблицы под ним — только
/// те, что выделил наш map — возвращаются); `false` — корень выделен из
/// аллокатора состояния. `Drop` намеренно нет (порядок разрушения —
/// kill-каскад п.7/п.10 через [`X86Vm::teardown`]): неявный Drop не умеет
/// ни «сначала уйти с этого CR3», ни отказа пулу при сбое.
pub struct X86Vm {
    root: usize,
    adopted: bool,
    /// Учёт PT-кадров (п.10): промежуточные таблицы, выделенные ИЗ ПУЛА
    /// ВЫЗЫВАЮЩЕГО этим VM (map_page → alloc_range). Освобождаются только
    /// teardown'ом — неявного повторного входа нет (Drain) — double-free
    /// невозможен; unmap таблицы НЕ возвращает (пустые безвредны, запись
    /// в учёте остаётся).
    tables: Vec<usize>,
    /// TLB identity (PCID slots, shootdown generations): never reused,
    /// so a root freed and taken again starts with no stale entries.
    tlb: crate::pcid::AsTlb,
}

impl X86Vm {
    /// Корень, выделенный и обнулённый из аллокатора состояния; верхняя
    /// половина PML4 копируется из kernel-root (донор): ядро и HHDM
    /// досягаемы из любого AS. OOM — честная паника (конвенция ядра:
    /// деградировать на старте некуда). Сисколл-слой (AS_CREATE) зовёт
    /// fallible [`Self::try_empty`]: отказ юзеру, не паника ядра.
    pub fn empty() -> Self {
        Self::try_empty().expect("arch: нет кадра под корень таблиц (OOM ядра)")
    }

    /// `empty` с честным отказом: кадр под корень таблиц взять неоткуда —
    /// `MapError::OutOfMemory` вызывающему (`AS_CREATE` из юзерспейса).
    ///
    /// Содержимое — как у [`Self::empty`]: корень обнулён, верхняя половина
    /// (ядро + HHDM) — копия kernel-root; юзерская половина пуста.
    pub fn try_empty() -> Result<Self, MapError> {
        let st = state::get();
        let root = st.page_alloc.alloc_range(0)?;
        // SAFETY: кадр снят с пула, покрыт HHDM, ещё никому не отдан;
        // donor — kernel-root от boot-цепочки (см. `state::init`).
        unsafe {
            let table = &mut *table_at(root.as_usize());
            table.zero();
            let donor = &*table_at(st.kernel_root);
            for i in 256..512usize {
                table[PageTableIndex::new(i as u16)] = donor[PageTableIndex::new(i as u16)].clone();
            }
        }
        Ok(Self {
            root: root.as_usize(),
            adopted: false,
            tables: Vec::new(),
            tlb: crate::pcid::AsTlb::new(),
        })
    }

    /// Корень, усыновлённый от bootloader'а (claim_current / vm_from_cr3).
    /// Учёт таблиц пуст: под усыновлённым корнем наши таблицы появятся
    /// только через map (см. [`Self::teardown`]).
    pub fn adopted(cr3: usize) -> Self {
        Self {
            root: cr3,
            adopted: true,
            tables: Vec::new(),
            tlb: crate::pcid::AsTlb::new(),
        }
    }

    /// Текущий CR3 (в тестовой арене — недостижимое значение: корень
    /// VM — смещение в арене, «активного» CR3 не бывает).
    #[cfg(not(test))]
    fn current_cr3() -> usize {
        crate::regs::read_cr3()
    }

    #[cfg(test)]
    fn current_cr3() -> usize {
        usize::MAX
    }

    /// Разрушение AS (п.10, шаг 11): вернуть служебные кадры пулу.
    ///
    /// Порядок (и почему это безопасно прямо в kill-пути, пока мы на
    /// стеке задачи и в ЕЁ AS):
    ///
    /// 1. Если корень — текущий CR3 (умирающий процесс — последний на
    ///    этом CPU): уйти на корень ядра. Верхняя половина у всех AS
    ///    идентична (копия донора при `empty`) — ядро продолжает исполняться
    ///    безопасно; TLB-флаш на CR3-свитче безвреден (записи — те же).
    /// 2. Юзерская половина корня обнуляется — умершие таблицы недостижимы
    ///    из PML4 (пустые таблицы безвредны, но «стена» — гарантирует,
    ///    что переиспользованные кадры не читаются как таблицы).
    /// 3. Учтённые таблицы (только выделенные ЭТИМ VM) — пулу. Кадры,
    ///    оставшиеся в дереве от bootloader'а (adopted-корень), не наши —
    ///    их в учёте нет.
    /// 4. Корень — пулу, если он выделен (не усыновлён).
    ///
    /// Листовые кадры ДАННЫХ юзера НЕ возвращаются: они принадлежат капам
    /// диапазонов (seL4-модель: unmap отображения кадры не освобождает,
    /// освобождает только снятие капа).
    ///
    /// Возврат — число кадров, отданных пулу (диагностика kill-пути).
    /// Повторный вызов безопасен (учёт опустошён): возвращает 0.
    pub fn teardown(&mut self) -> usize {
        if self.root == 0 {
            return 0; // уже разобран (повторный вход валиден — no-op)
        }
        // 1. Активен ли наш корень на этом CPU.
        if Self::current_cr3() == self.root {
            // SAFETY: kernel_root — валидный вечный корень (boot-протокол);
            // верхняя половина идентична нашей — ядро продолжает исполнение.
            unsafe { crate::pcid::load_kernel(state::get().kernel_root) };
        }
        // This CPU's PCID slot is free again; other CPUs recycle theirs
        // with a flush (the id never comes back).
        crate::pcid::forget(&self.tlb);
        // 2. Юзерская половина корня в ноль (записи [0..256)).
        // SAFETY: корень — живой кадр этого VM; пишет владелец AS
        // (контракт: мутации под локом процесса — kill-путь и есть он).
        unsafe {
            let table = &mut *table_at(self.root);
            for i in 0..256usize {
                table[PageTableIndex::new(i as u16)].set_unused();
            }
        }
        // 3. Tables and the root (if ours) go back to the pool once no
        //    CPU can walk them (2026-12-09): another CPU may still have
        //    this root in CR3 (mid-switch, or a thread of this process
        //    in the kernel). Nobody waits: the frames wait for the
        //    holders to leave (crate::tlb::retire_root).
        // Move the existing backing allocation, and keep the root frame
        // separate: even a never-used AS can be torn down under heap OOM.
        let frames = core::mem::take(&mut self.tables);
        let free_root = !self.adopted;
        let freed = frames.len() + usize::from(free_root);
        crate::tlb::retire_root(self.root as u64, frames, free_root, free_table_frame);
        // VM мёртв: root=0 — маркер (root_phys() больше недействителен),
        // дальнейшие входы teardown — no-op, double-free невозможен.
        self.root = 0;
        self.adopted = true;
        freed
    }

    /// Физический корень (для диагностики; CR3 грузит `set_as_current`).
    pub const fn root_phys(&self) -> usize {
        self.root
    }

    /// Page-table frames this VM took from the pool (diagnostics, tests).
    pub fn table_frames(&self) -> usize {
        self.tables.len()
    }

    /// Links the table under entry `i` of `table`, taking a frame from
    /// `fresh` when there is none yet. Returns the child table.
    ///
    /// # Safety
    /// `table` is a live table of this VM; `fresh` holds zeroed frames;
    /// `self.tables` has room reserved for every frame of `fresh`.
    unsafe fn descend(&mut self, table: usize, i: usize, fresh: &mut Vec<usize>) -> usize {
        // SAFETY: caller's contract.
        let e = unsafe { get(table, i) };
        if e & E_PRESENT != 0 {
            return (e & ADDR_4K) as usize;
        }
        let frame = fresh.pop().expect("map: the count pass undercounted tables");
        // SAFETY: as above; the frame is zeroed and ours.
        unsafe { set(table, i, frame as u64 | PARENT_FLAGS.bits()) };
        self.tables.push(frame);
        frame
    }

    /// Maps `[virt, virt + len)` onto `phys..` with leaf attributes
    /// `pte` (a 4 KiB leaf's bits). With `large`, where the VA, the
    /// frame and the length line up on 2 MiB and the PD slot is empty,
    /// one 2 MiB leaf goes in place of a page table; elsewhere 4 KiB
    /// leaves. A slot that holds a page table (even an empty one) keeps
    /// it: a re-map there needs no memory (MEM_MOVE's rollback relies on
    /// that).
    ///
    /// Three passes, so a failure changes nothing: check every target
    /// is free and count the tables to make; take that many frames
    /// (out of memory: hand them back, never linked); write. The old
    /// one-pass map wrote leaves as it went and on a late failure
    /// (`AlreadyMapped` at the tail) took back only the tables it had
    /// made: leaves written into tables that existed before stayed,
    /// mapped but never recorded by the caller (a use-after-free once
    /// the frames went back to the pool). Its rollback also freed
    /// linked tables without a TLB flush.
    /// Validate empty leaves and count the unlinked tables required.
    fn count_map_tables(&self, virt: usize, end: usize, eligible: impl Fn(usize, usize) -> bool) -> Result<usize, MapError> {
        // Pass 1: everything free, tables counted.
        let mut need = 0usize;
        let (mut last_pdpt, mut last_pd) = (usize::MAX, usize::MAX);
        let mut va = virt;
        while va < end {
            let next = chunk_end(va, end);
            // SAFETY: root is live; va < USER_VA_LIMIT (checked by `map`).
            match unsafe { chunk_at(self.root, va) } {
                Chunk::Giant => return Err(MapError::AlreadyMapped),
                Chunk::NoPd { pdpt_missing } => {
                    if pdpt_missing && last_pdpt != va >> 39 {
                        last_pdpt = va >> 39;
                        need += 1;
                    }
                    if last_pd != va >> 30 {
                        last_pd = va >> 30;
                        need += 1;
                    }
                    if !eligible(va, next) {
                        need += 1;
                    }
                }
                Chunk::Pd { pde, .. } if pde & E_PRESENT == 0 => {
                    if !eligible(va, next) {
                        need += 1;
                    }
                }
                Chunk::Pd { pde, .. } if pde & E_HUGE != 0 => return Err(MapError::AlreadyMapped),
                Chunk::Pd { pde, .. } => {
                    let pt = (pde & ADDR_4K) as usize;
                    for a in (va..next).step_by(SMALL) {
                        // SAFETY: the PT is live.
                        if unsafe { get(pt, ix(a, 3)) } != 0 {
                            return Err(MapError::AlreadyMapped);
                        }
                    }
                }
            }
            va = next;
        }
        Ok(need)
    }

    fn map_range(&mut self, virt: usize, phys: usize, len: usize, pte: u64, large: bool) -> Result<MapStats, MapError> {
        let end = virt + len;
        let eligible = |va: usize, next: usize| large && whole_chunk(va, next) && (phys + (va - virt)).is_multiple_of(LARGE);
        let need = self.count_map_tables(virt, end, eligible)?;
        // Pass 2: the frames, and room to account them.
        self.tables.try_reserve(need).map_err(|_| MapError::OutOfMemory)?;
        let mut fresh = take_frames(need)?;
        // Pass 3: write. Nothing here can fail.
        let mut stats = MapStats { tables: need, ..MapStats::default() };
        let mut va = virt;
        while va < end {
            let next = chunk_end(va, end);
            let pa = phys + (va - virt);
            // SAFETY: pass 1 saw no large leaf and only free targets; the
            // tables are ours.
            unsafe {
                let pdpt = self.descend(self.root, ix(va, 0), &mut fresh);
                let pd = self.descend(pdpt, ix(va, 1), &mut fresh);
                let i2 = ix(va, 2);
                if eligible(va, next) && get(pd, i2) & E_PRESENT == 0 {
                    set(pd, i2, pa as u64 | large_attrs(pte));
                    stats.large += 1;
                } else {
                    let pt = self.descend(pd, i2, &mut fresh);
                    let mut a = va;
                    while a < next {
                        set(pt, ix(a, 3), (pa + (a - va)) as u64 | pte);
                        a += SMALL;
                    }
                    stats.small += (next - va) / SMALL;
                }
            }
            va = next;
        }
        debug_assert!(fresh.is_empty(), "map: the count pass overcounted tables");
        Ok(stats)
    }

    /// Pass 1 of unmap/protect: reject holes unless sparse was requested;
    /// reject 1 GiB leaves. Returns the number of partial 2 MiB leaves
    /// (each needs a page table to split into) and the first present
    /// page's frame, if any.
    fn covered(&self, virt: usize, end: usize, sparse: bool) -> Result<(usize, Option<usize>), MapError> {
        let mut splits = 0;
        let mut first = None;
        let mut va = virt;
        while va < end {
            let next = chunk_end(va, end);
            // SAFETY: root is live; va < USER_VA_LIMIT (`user_range`).
            match unsafe { chunk_at(self.root, va) } {
                Chunk::NoPd { pdpt_missing } if sparse => {
                    let span = if pdpt_missing { 1usize << 39 } else { 1usize << 30 };
                    va = (va | (span - 1)) + 1;
                    continue;
                }
                Chunk::NoPd { .. } => return Err(MapError::NotMapped),
                Chunk::Giant => return Err(MapError::UnsupportedSize),
                Chunk::Pd { pde, .. } if pde & E_PRESENT == 0 => {
                    if !sparse { return Err(MapError::NotMapped); }
                }
                Chunk::Pd { pde, .. } if pde & E_HUGE != 0 => {
                    if !whole_chunk(va, next) {
                        splits += 1;
                    }
                    first.get_or_insert((pde & ADDR_2M) as usize + (va & (LARGE - 1)));
                }
                Chunk::Pd { pde, .. } => {
                    let pt = (pde & ADDR_4K) as usize;
                    for a in (va..next).step_by(SMALL) {
                        // SAFETY: the PT is live.
                        let e = unsafe { get(pt, ix(a, 3)) };
                        if e & E_PRESENT == 0 {
                            if sparse { continue; }
                            return Err(MapError::NotMapped);
                        }
                        first.get_or_insert((e & ADDR_4K) as usize);
                    }
                }
            }
            va = next;
        }
        Ok((splits, first))
    }

    /// Replaces the 2 MiB leaf `pde` at entry `i2` of `pd` with the page
    /// table `frame` holding the same 512 translations, attributes and
    /// all, so a CPU still holding the 2 MiB entry and one walking the
    /// new table agree on every address.
    ///
    /// The split window: until the caller's flush (an `invlpg` of any
    /// address inside drops the whole 2 MiB entry) a CPU may hold the
    /// old large entry and fetch 4 KiB entries from the new table for
    /// the same addresses. Intel allows that while the translations
    /// agree (SDM vol. 3A §4.10.2.3), which they do here up to the
    /// pages the caller then clears or reprotects. AMD erratum 383
    /// (family 10h) raised a machine check for exactly such a pair of
    /// sizes; the strict order (clear the PDE, flush everywhere, then
    /// link the table) would avoid it at the price of faults on the
    /// rest of the leaf meanwhile, which a live thread of the process
    /// would take as fatal. Kept as is; revisit if that family matters.
    ///
    /// # Safety
    /// `pd` is a live PD of this VM, `frame` a zeroed frame of the pool;
    /// `self.tables` has room reserved for it.
    unsafe fn split(&mut self, pd: usize, i2: usize, pde: u64, frame: usize) -> usize {
        let base = pde & ADDR_2M;
        let attrs = small_attrs(pde & !ADDR_2M);
        // SAFETY: caller's contract.
        unsafe {
            for i in 0..512usize {
                set(frame, i, (base + (i * SMALL) as u64) | attrs);
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            set(pd, i2, frame as u64 | PARENT_FLAGS.bits());
        }
        self.tables.push(frame);
        frame
    }

    /// `unmap` proper; `partial` says what a 2 MiB leaf covered in part
    /// does when there is no frame to split it.
    fn unmap_range(&mut self, virt: VirtualAddress, len: usize, partial: Partial) -> Result<PhysicalAddress, MapError> {
        let end = user_range(virt, len)?;
        let virt = virt.as_usize();
        let (splits, first) = self.covered(virt, end, false)?;
        let mut fresh = match self.tables.try_reserve(splits).map_err(|_| MapError::OutOfMemory).and_then(|()| take_frames(splits)) {
            Ok(f) => f,
            Err(e) if partial == Partial::Refuse => return Err(e),
            Err(_) => Vec::new(),
        };
        self.clear_covered(virt, end, &mut fresh, None);
        Ok(PhysicalAddress::new(first.expect("covered range is non-empty")))
    }

    /// Commit a validated unmap with all split frames already secured.
    /// An empty split buffer is allowed only for the covering revoke.
    fn clear_covered(&mut self, virt: usize, end: usize, fresh: &mut Vec<usize>, mut undo: Option<&mut Vec<(usize, usize, u64)>>) {
        let mut va = virt;
        while va < end {
            let next = chunk_end(va, end);
            // SAFETY: pass 1 walked this path; the tables are ours.
            unsafe {
                let Chunk::Pd { pd, pde } = chunk_at(self.root, va) else { unreachable!("checked by covered") };
                let i2 = ix(va, 2);
                let pt = if pde & E_HUGE == 0 {
                    Some((pde & ADDR_4K) as usize)
                } else if whole_chunk(va, next) {
                    None
                } else {
                    fresh.pop().map(|f| self.split(pd, i2, pde, f))
                };
                match pt {
                    Some(pt) => {
                        for a in (va..next).step_by(SMALL) {
                            let i = ix(a, 3);
                            if let Some(log) = undo.as_deref_mut() {
                                log.push((pt, i, get(pt, i)));
                            }
                            set(pt, i, 0);
                        }
                    }
                    // The whole leaf goes (covered, or `Partial::Widen`).
                    None => {
                        if let Some(log) = undo.as_deref_mut() {
                            log.push((pd, i2, pde));
                        }
                        set(pd, i2, 0);
                    }
                }
            }
            va = next;
        }
    }

    /// Install a non-contiguous list of frames in a prechecked empty
    /// range. Every needed table frame and accounting slot is reserved.
    fn install_moved_pages(&mut self, va: usize, phys: &[PhysicalAddress], pte: u64, fresh: &mut Vec<usize>) {
        let mut offset = 0;
        while offset < phys.len() {
            let at = va + offset * SMALL;
            let count = ((LARGE - (at & (LARGE - 1))) / SMALL).min(phys.len() - offset);
            // SAFETY: count_map_tables verified the complete destination;
            // all intermediate tables and their accounting were reserved.
            unsafe {
                let pdpt = self.descend(self.root, ix(at, 0), fresh);
                let pd = self.descend(pdpt, ix(at, 1), fresh);
                let pt = self.descend(pd, ix(at, 2), fresh);
                for i in 0..count {
                    set(pt, ix(at + i * SMALL, 3), phys[offset + i].as_usize() as u64 | pte);
                }
            }
            offset += count;
        }
    }

    fn move_pages_transaction(
        &mut self,
        mut dst: Option<&mut Self>,
        src_va: VirtualAddress,
        dst_va: VirtualAddress,
        len: usize,
        flags: MemoryFlags,
        confirm: impl FnOnce() -> bool,
    ) -> Result<(), MapError> {
        let src_end = user_range(src_va, len)?;
        let dst_end = user_range(dst_va, len)?;
        let src_start = src_va.as_usize();
        let dst_start = dst_va.as_usize();
        if dst.is_none() && src_start < dst_end && dst_start < src_end {
            return Err(MapError::AlreadyMapped);
        }
        let (splits, _) = self.covered(src_start, src_end, false)?;
        // Prefer 4 KiB destination leaves: source frames need not be
        // physically contiguous. The counting pass does not link tables.
        let need = dst.as_deref().unwrap_or(self).count_map_tables(dst_start, dst_end, |_, _| false)?;
        let mut phys = Vec::new();
        phys.try_reserve_exact(len / SMALL).map_err(|_| MapError::OutOfMemory)?;
        for at in (src_start..src_end).step_by(SMALL) {
            let (frame, _) = self.translate(VirtualAddress::new(at)).ok_or(MapError::NotMapped)?;
            phys.push(frame);
        }

        // A bounded leaf journal permits a no-allocation rollback if
        // a CPU fails to acknowledge the source invalidation.
        let mut undo = Vec::new();
        undo.try_reserve_exact(len / SMALL).map_err(|_| MapError::OutOfMemory)?;

        // Secure both VMs' bookkeeping before touching their PTEs. For
        // a same-VM move the combined count must fit the one array.
        let total = splits.checked_add(need).ok_or(MapError::OutOfMemory)?;
        if let Some(target) = dst.as_deref_mut() {
            self.tables.try_reserve(splits).map_err(|_| MapError::OutOfMemory)?;
            target.tables.try_reserve(need).map_err(|_| MapError::OutOfMemory)?;
        } else {
            self.tables.try_reserve(total).map_err(|_| MapError::OutOfMemory)?;
        }
        // Single all-or-nothing pool allocation: even if the final
        // frame fails, every earlier frame is still unlinked and freed.
        let mut fresh = take_frames(total)?;

        // Break before make: source TLB entries must be gone before
        // another address space can access the same physical frames.
        self.clear_covered(src_start, src_end, &mut fresh, Some(&mut undo));
        debug_assert_eq!(fresh.len(), need);
        self.flush(src_va, len);
        // The bounded barrier services pending requests itself; CPUs
        // spinning on our locks service them through ksync's relax hook.
        if !confirm() {
            for (table, index, entry) in undo {
                // SAFETY: the source tables remain owned and live, with
                // precisely these leaves cleared. Partial huge leaves
                // can stay split, with the original translations.
                unsafe { set(table, index, entry) };
            }
            self.flush(src_va, len);
            for frame in fresh {
                free_table_frame(frame);
            }
            return Err(MapError::ShootdownTimeout);
        }
        let target = dst.unwrap_or(self);
        target.install_moved_pages(dst_start, &phys, to_pte_flags(flags).bits(), &mut fresh);
        debug_assert!(fresh.is_empty());
        Ok(())
    }

    fn protect_pages(
        &mut self,
        virt: VirtualAddress,
        len: usize,
        flags: MemoryFlags,
        sparse: bool,
    ) -> Result<(), MapError> {
        let end = user_range(virt, len)?;
        let start = virt.as_usize();
        let (splits, first) = self.covered(start, end, sparse)?;
        if first.is_none() {
            return Ok(());
        }
        self.tables.try_reserve(splits).map_err(|_| MapError::OutOfMemory)?;
        let mut fresh = take_frames(splits)?;
        let new = to_pte_flags(flags).bits();
        let mut va = start;
        while va < end {
            let next = chunk_end(va, end);
            // SAFETY: pass 1 walked this path; the tables are ours.
            unsafe {
                let (pd, pde) = match chunk_at(self.root, va) {
                    Chunk::NoPd { pdpt_missing } if sparse => {
                        let span = if pdpt_missing { 1usize << 39 } else { 1usize << 30 };
                        va = (va | (span - 1)) + 1;
                        continue;
                    }
                    Chunk::Pd { pde, .. } if sparse && pde & E_PRESENT == 0 => {
                        va = next;
                        continue;
                    }
                    Chunk::Pd { pd, pde } => (pd, pde),
                    _ => unreachable!("checked by covered"),
                };
                let i2 = ix(va, 2);
                let pt = if pde & E_HUGE == 0 {
                    (pde & ADDR_4K) as usize
                } else if whole_chunk(va, next) {
                    let old = small_attrs(pde & !ADDR_2M);
                    set(pd, i2, (pde & ADDR_2M) | large_attrs(reprotect(old, new)));
                    va = next;
                    continue;
                } else {
                    let f = fresh.pop().expect("protect: a frame for every split");
                    self.split(pd, i2, pde, f)
                };
                for a in (va..next).step_by(SMALL) {
                    let i = ix(a, 3);
                    let e = get(pt, i);
                    if sparse && e & E_PRESENT == 0 { continue; }
                    set(pt, i, (e & ADDR_4K) | reprotect(e & !ADDR_4K, new));
                }
            }
            va = next;
        }
        self.flush(virt, len);
        Ok(())
    }

    /// Трансляция с признаком крупного листа. Внутренний механизм
    /// `translate` и тестов.
    fn probe(
        &self,
        virt: VirtualAddress,
    ) -> Result<(PhysicalAddress, MemoryFlags, bool), MapError> {
        // Неканонические и ядерные адреса отсекаем ДО обхода (probe
        // достигает translate/userptr — user-controlled; P1-1).
        if virt.as_usize() >= USER_VA_LIMIT {
            return Err(MapError::OutOfRegion);
        }
        walk(self.root, virt)
    }
}

/// Translates a canonical address (either half: the direct map uses it
/// on the kernel root) through the tables under `root`; the third value
/// says whether the leaf is a large page.
fn walk(root: usize, virt: VirtualAddress) -> Result<(PhysicalAddress, MemoryFlags, bool), MapError> {
    let va = virt.as_usize();
    if VirtAddr::try_new(va as u64).is_err() {
        return Err(MapError::OutOfRegion);
    }
    let attrs = |a: u64| from_pte_flags(PageTableFlags::from_bits_truncate(a));
    // SAFETY: root and the tables on the path are live frames.
    unsafe {
        let l4 = get(root, ix(va, 0));
        if l4 & E_PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        let l3 = get((l4 & ADDR_4K) as usize, ix(va, 1));
        if l3 & E_PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        if l3 & E_HUGE != 0 {
            let phys = (l3 & ADDR_1G) as usize + (va & ((1 << 30) - 1));
            return Ok((PhysicalAddress::new(phys), attrs(small_attrs(l3 & !ADDR_1G)), true));
        }
        let l2 = get((l3 & ADDR_4K) as usize, ix(va, 2));
        if l2 & E_PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        if l2 & E_HUGE != 0 {
            let phys = (l2 & ADDR_2M) as usize + (va & (LARGE - 1));
            return Ok((PhysicalAddress::new(phys), attrs(small_attrs(l2 & !ADDR_2M)), true));
        }
        let l1 = get((l2 & ADDR_4K) as usize, ix(va, 3));
        if l1 & E_PRESENT == 0 {
            return Err(MapError::NotMapped);
        }
        let phys = (l1 & ADDR_4K) as usize + (va & (SMALL - 1));
        Ok((PhysicalAddress::new(phys), attrs(l1 & !ADDR_4K), false))
    }
}

/// Large mappings traced at boot (the first few: the framebuffer and
/// the big buffers): leaves, tables and the cost of the map.
#[cfg(not(test))]
fn trace_large_map(virt: usize, len: usize, stats: &MapStats, cycles: u64) {
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicUsize, Ordering};
    static TRACED: AtomicUsize = AtomicUsize::new(0);
    if TRACED.fetch_add(1, Ordering::Relaxed) >= 16 {
        return;
    }
    let mut sink = crate::debug::SerialSink;
    let _ = writeln!(
        sink,
        "vm: map {:#x}+{:#x}: {} x 2M + {} x 4K leaves, +{} tables, {} cycles",
        virt, len, stats.large, stats.small, stats.tables, cycles
    );
}

/// # Safety
/// Мутации через HHDM-указатели; параллельность ограничена контрактом
/// владельца (см. модульную доку): мутации под локом процесса, TLB —
/// локальный, межъядерный shootdown — уровень задач.
unsafe impl VirtualMemory for X86Vm {
    fn check_unmapped_user(&self, virt: VirtualAddress, len: usize) -> Result<(), MapError> {
        let end = user_range(virt, len)?;
        let mut va = virt.as_usize();
        while va < end {
            // SAFETY: the process lock protects the live page-table root.
            let span = match unsafe { chunk_at(self.root, va) } {
                Chunk::NoPd { pdpt_missing: true } => 1 << 39,
                Chunk::NoPd { pdpt_missing: false } => 1 << 30,
                Chunk::Giant => return Err(MapError::AlreadyMapped),
                Chunk::Pd { pde, .. } if pde & E_PRESENT == 0 => LARGE,
                Chunk::Pd { pde, .. } if pde & E_HUGE != 0 => {
                    return Err(MapError::AlreadyMapped);
                }
                Chunk::Pd { pde, .. } => {
                    let pt = (pde & ADDR_4K) as usize;
                    for addr in (va..chunk_end(va, end)).step_by(SMALL) {
                        // SAFETY: the present PDE points to a live page table.
                        if unsafe { get(pt, ix(addr, 3)) } & E_PRESENT != 0 {
                            return Err(MapError::AlreadyMapped);
                        }
                    }
                    LARGE
                }
            };
            va = (va | (span - 1)) + 1;
        }
        Ok(())
    }

    /// `page` is the granule the caller works in (4 KiB only); the
    /// leaves may be larger where the range allows (see
    /// [`X86Vm::map_range`]).
    fn map(
        &mut self,
        virt: VirtualAddress,
        phys: PhysicalAddress,
        len: usize,
        page: PageSize,
        flags: MemoryFlags,
    ) -> Result<(), MapError> {
        if page != PageSize::Kb4 {
            return Err(MapError::UnsupportedSize);
        }
        user_range(virt, len)?;
        if !phys.as_usize().is_multiple_of(SMALL) {
            return Err(MapError::NotAligned);
        }
        phys.as_usize().checked_add(len).ok_or(MapError::OutOfRegion)?;
        let large = LARGE_LEAVES.load(core::sync::atomic::Ordering::Relaxed);
        #[cfg(not(test))]
        let t0 = crate::regs::read_tsc();
        let stats = self.map_range(virt.as_usize(), phys.as_usize(), len, to_pte_flags(flags).bits(), large)?;
        #[cfg(not(test))]
        if len >= LARGE {
            trace_large_map(virt.as_usize(), len, &stats, crate::regs::read_tsc().wrapping_sub(t0));
        }
        let _ = stats;
        Ok(())
    }

    fn move_pages(
        &mut self,
        dst: Option<&mut Self>,
        src_va: VirtualAddress,
        dst_va: VirtualAddress,
        len: usize,
        flags: MemoryFlags,
    ) -> Result<(), MapError> {
        self.move_pages_transaction(dst, src_va, dst_va, len, flags, crate::tlb::shootdown_barrier)
    }

    /// A 2 MiB leaf the range covers in part is split first (one page
    /// table each, at most two per call); without a frame for that the
    /// unmap refuses, `OutOfMemory`, and nothing changes.
    fn unmap(&mut self, virt: VirtualAddress, len: usize) -> Result<PhysicalAddress, MapError> {
        self.unmap_range(virt, len, Partial::Refuse)
    }

    /// Never refuses for want of a split frame: the leaf goes whole.
    fn unmap_covering(&mut self, virt: VirtualAddress, len: usize) -> Result<PhysicalAddress, MapError> {
        self.unmap_range(virt, len, Partial::Widen)
    }

    fn translate(&self, virt: VirtualAddress) -> Option<(PhysicalAddress, MemoryFlags)> {
        self.probe(virt).ok().map(|(phys, flags, _)| (phys, flags))
    }

    /// Шаг 15: flush — ПОЛНАЯ инвалидация: локальная + межпроцессорный
    /// shootdown (запрос в слот + IPI вектором [`crate::tlb::TLB_VECTOR`]
    /// ядрам с этим корнем; барьер подтверждений — отдельно, ВНЕ локов,
    /// см. `system_impl::FLUSH_BARRIER` и `crate::tlb::shootdown_barrier`).
    /// Ожидание чужих применений здесь НЕ делается: flush вызывается под
    /// ячейкой процесса-владельца, а барьер под локом — потенциал дедлока
    /// (приёмник с IF=0 в чужом спине). Контракт trait'а обновлён
    /// (`VirtualMemory::flush`).
    ///
    /// The local invalidation is `broadcast_flush`'s own (2026-12-09:
    /// a second `invlpg` loop here ran every unmap's local pass twice).
    /// A 2 MiB leaf leaves the TLB on an `invlpg` of any address inside
    /// it, so the walk over the range covers large leaves too.
    fn flush(&mut self, virt: VirtualAddress, len: usize) {
        crate::tlb::broadcast_flush(self.root as u64, &self.tlb, virt.as_usize(), len);
    }

    fn set_as_current(&self) {
        // SAFETY: корень принадлежит этому VM; переключение — точка свитча
        // диспетчера, другого исполняющегося AS на CPU в этот момент нет.
        // PCID (2026-12-09): a fresh slot of this AS loads without a flush.
        unsafe { crate::pcid::load_user(self.root, &self.tlb) };
    }

    /// Шаг 24 (MEM_PROTECT, номер 35): смена прав НА МЕСТЕ. Предпроверка
    /// (весь диапазон жив, без мутаций), кадры под расщепление 2 МиБ-
    /// листов, задетых частично (нет кадра — отказ без изменений), затем
    /// переписывание прав листов (адрес остаётся тем же — окно без
    /// отображения не возникает, соседний поток не фолит), затем
    /// инвалидация (`flush`); подтверждающий барьер — сисколл-слой, ВНЕ
    /// локов. Тип памяти (PWT/PCD/PAT) остаётся тем, с которым диапазон
    /// отображён ([`reprotect`]; до 2026-12-09 protect сбрасывал WC/UC в WB).
    fn protect(
        &mut self, virt: VirtualAddress, len: usize, flags: MemoryFlags,
    ) -> Result<(), MapError> {
        self.protect_pages(virt, len, flags, false)
    }

    fn protect_sparse(
        &mut self, virt: VirtualAddress, len: usize, flags: MemoryFlags,
    ) -> Result<(), MapError> {
        self.protect_pages(virt, len, flags, true)
    }

    /// п.10 (шаг 11): разрушение AS — учёт и возврат PT-кадров пулу
    /// (см. [`X86Vm::teardown`]).
    fn teardown(&mut self) -> usize {
        X86Vm::teardown(self)
    }
}

// ---------- Тесты (host): арена вместо физпамяти, см. test_support ----------

/// Frees one page-table frame (a retired address space's root or table).
fn free_table_frame(f: usize) {
    // SAFETY: the frame came from this pool (empty/map_page) and no CPU
    // can walk it any more (crate::tlb::retire_root).
    let _ = state::get().page_alloc.free_range(PhysicalAddress::new(f), 0);
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::Ordering;

    use super::*;
    use x86_64::structures::paging::{Page, Size4KiB};
    use x86_64::PhysAddr;
    use system_types::traits::vm::SystemPageAllocator;
    use crate::test_support::{alloc, setup, va_base};

    const KB4: usize = PageSize::Kb4.bytes();

    fn flags_user_ro() -> MemoryFlags {
        MemoryFlags::READ_ONLY | MemoryFlags::NO_EXEC
    }

    /// The memory type rides the PAT index: PWT alone is WC once the
    /// table is programmed, UC before; UC is PCD|PWT either way.
    #[test]
    fn write_combining_selects_pat_entry_one() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let wc = flags_user_ro() | MemoryFlags::WRITE_COMBINE;
        let uc = flags_user_ro() | MemoryFlags::NO_CACHE;
        let type_bits = |f: PageTableFlags| f & (PageTableFlags::NO_CACHE | PageTableFlags::WRITE_THROUGH);

        crate::pat::set_wc_ready_for_tests(false);
        assert_eq!(type_bits(to_pte_flags(wc)), PageTableFlags::NO_CACHE | PageTableFlags::WRITE_THROUGH);
        assert_eq!(from_pte_flags(to_pte_flags(wc)), uc, "without the table WC is UC, never cacheable");

        crate::pat::set_wc_ready_for_tests(true);
        assert_eq!(type_bits(to_pte_flags(wc)), PageTableFlags::WRITE_THROUGH);
        assert_eq!(type_bits(to_pte_flags(uc)), PageTableFlags::NO_CACHE | PageTableFlags::WRITE_THROUGH);
        assert_eq!(type_bits(to_pte_flags(flags_user_ro())), PageTableFlags::empty());

        let base = va_base(40);
        let mut vm = X86Vm::empty();
        let phys = PhysicalAddress::new(0x3456_0000);
        vm.map(VirtualAddress::new(base), phys, 2 * KB4, PageSize::Kb4, wc).unwrap();
        vm.map(VirtualAddress::new(base + 2 * KB4), phys, KB4, PageSize::Kb4, uc).unwrap();
        assert_eq!(vm.translate(VirtualAddress::new(base + KB4)).unwrap().1, wc);
        assert_eq!(vm.translate(VirtualAddress::new(base + 2 * KB4)).unwrap().1, uc);
        crate::pat::set_wc_ready_for_tests(false);
    }

    /// map -> translate -> unmap -> translate: полный круг 4К-страницы.
    #[test]
    fn map_translate_unmap_roundtrip() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(1);
        let mut vm = X86Vm::empty();
        let phys = PhysicalAddress::new(0x1234_0000);
        vm.map(
            VirtualAddress::new(base + KB4),
            phys,
            3 * KB4,
            PageSize::Kb4,
            flags_user_ro(),
        )
        .expect("map обязан пройти");

        for i in 0..3usize {
            let (got, flags) = vm
                .translate(VirtualAddress::new(base + KB4 + i * KB4 + 0x123))
                .expect("страница обязана транслироваться");
            assert_eq!(got.as_usize(), phys.as_usize() + i * KB4 + 0x123);
            assert_eq!(flags, flags_user_ro());
        }

        let unmapped = vm
            .unmap(VirtualAddress::new(base + KB4), 3 * KB4)
            .expect("unmap обязан пройти");
        assert_eq!(unmapped.as_usize(), phys.as_usize());
        assert_eq!(
            vm.translate(VirtualAddress::new(base + KB4)),
            None,
            "после unmap трансляции нет"
        );
    }

    /// Повторный map на живой диапазон — AlreadyMapped, диапазон не расширен.
    #[test]
    fn map_overlap_is_rejected() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(2);
        let mut vm = X86Vm::empty();
        vm.map(
            VirtualAddress::new(base),
            PhysicalAddress::new(0x2000_0000),
            2 * KB4,
            PageSize::Kb4,
            flags_user_ro(),
        )
        .unwrap();
        assert_eq!(
            vm.map(
                VirtualAddress::new(base + KB4),
                PhysicalAddress::new(0x2000_1000),
                2 * KB4,
                PageSize::Kb4,
                flags_user_ro()
            ),
            Err(MapError::AlreadyMapped)
        );
        // Замапленные страницы живы, новые не появились.
        assert!(vm.translate(VirtualAddress::new(base + KB4)).is_some());
        assert!(vm.translate(VirtualAddress::new(base + 2 * KB4)).is_none());
    }

    /// A map whose tail overlaps a live page fails with nothing changed:
    /// the pages before the overlap, in a page table that already
    /// existed, stay unmapped (the old one-pass map left them mapped and
    /// unrecorded), and no table frame is taken.
    #[test]
    fn map_overlap_at_tail_leaves_no_leaves() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(12);
        let mut vm = X86Vm::empty();
        vm.map(VirtualAddress::new(base + 2 * KB4), PhysicalAddress::new(0xB000_0000), KB4, PageSize::Kb4, flags_user_ro())
            .unwrap();
        let tables = vm.table_frames();
        let issued = alloc().issued_frames();
        assert_eq!(
            vm.map(VirtualAddress::new(base), PhysicalAddress::new(0xC000_0000), 3 * KB4, PageSize::Kb4, flags_user_ro()),
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(vm.translate(VirtualAddress::new(base)), None, "no leaf before the overlap");
        assert_eq!(vm.translate(VirtualAddress::new(base + KB4)), None);
        assert_eq!(vm.translate(VirtualAddress::new(base + 2 * KB4)).unwrap().0.as_usize(), 0xB000_0000);
        assert_eq!(vm.table_frames(), tables);
        assert_eq!(alloc().issued_frames(), issued, "a refused map takes no frame");
        // Overlap in a later 2 MiB chunk whose path is missing: the
        // earlier chunks stay clean too.
        vm.map(VirtualAddress::new(base + LARGE + KB4), PhysicalAddress::new(0xB010_0000), KB4, PageSize::Kb4, flags_user_ro())
            .unwrap();
        assert_eq!(
            vm.map(VirtualAddress::new(base + 3 * KB4), PhysicalAddress::new(0xC000_0000), LARGE, PageSize::Kb4, flags_user_ro()),
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(vm.translate(VirtualAddress::new(base + 3 * KB4)), None);
        assert_eq!(vm.translate(VirtualAddress::new(base + LARGE)), None);
    }

    /// MEM_PROTECT changes rights only: a write-combined or uncached
    /// mapping keeps its memory type (it used to fall back to WB).
    #[test]
    fn sparse_protect_preserves_holes_and_frames() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(12);
        let mut vm = X86Vm::empty();
        let rw = MemoryFlags::NO_EXEC;
        for (off, phys) in [(0, 0xB000_0000), (2 * KB4, 0xB000_2000), (LARGE + KB4, 0xB020_1000)] {
            vm.map(VirtualAddress::new(base + off), PhysicalAddress::new(phys),
                KB4, PageSize::Kb4, rw).unwrap();
        }
        let tables = vm.table_frames();
        let len = LARGE + 2 * KB4;
        let ro = rw | MemoryFlags::READ_ONLY;
        assert_eq!(vm.protect(VirtualAddress::new(base), len, ro), Err(MapError::NotMapped));
        assert_eq!(vm.translate(VirtualAddress::new(base)).unwrap().1, rw);
        vm.protect_sparse(VirtualAddress::new(base), len, ro).unwrap();
        for (off, phys) in [(0, 0xB000_0000), (2 * KB4, 0xB000_2000), (LARGE + KB4, 0xB020_1000)] {
            assert_eq!(vm.translate(VirtualAddress::new(base + off)), Some((PhysicalAddress::new(phys), ro)));
        }
        for off in [KB4, 3 * KB4, LARGE] {
            assert_eq!(vm.translate(VirtualAddress::new(base + off)), None);
        }
        assert_eq!(vm.table_frames(), tables);
        vm.protect_sparse(VirtualAddress::new(base + 2 * LARGE), LARGE, ro).unwrap();
        assert_eq!(vm.table_frames(), tables);
    }

    #[test]
    fn protect_keeps_memory_type() {
        setup();
        let _arena = crate::test_support::arena_lock();
        crate::pat::set_wc_ready_for_tests(true);
        let base = va_base(13);
        let mut vm = X86Vm::empty();
        let wc = MemoryFlags::NO_EXEC | MemoryFlags::WRITE_COMBINE;
        let uc = MemoryFlags::NO_EXEC | MemoryFlags::NO_CACHE;
        vm.map(VirtualAddress::new(base), PhysicalAddress::new(0xD000_0000), 2 * KB4, PageSize::Kb4, wc).unwrap();
        vm.map(VirtualAddress::new(base + 2 * KB4), PhysicalAddress::new(0xD100_0000), KB4, PageSize::Kb4, uc).unwrap();
        vm.protect(VirtualAddress::new(base), 3 * KB4, flags_user_ro()).unwrap();
        let wc_ro = flags_user_ro() | MemoryFlags::WRITE_COMBINE;
        let uc_ro = flags_user_ro() | MemoryFlags::NO_CACHE;
        assert_eq!(vm.translate(VirtualAddress::new(base + KB4)).unwrap(), (PhysicalAddress::new(0xD000_1000), wc_ro));
        assert_eq!(vm.translate(VirtualAddress::new(base + 2 * KB4)).unwrap(), (PhysicalAddress::new(0xD100_0000), uc_ro));
        // A cache flag in the request does not change the type either.
        vm.protect(VirtualAddress::new(base), KB4, MemoryFlags::NO_EXEC | MemoryFlags::NO_CACHE).unwrap();
        assert_eq!(vm.translate(VirtualAddress::new(base)).unwrap().1, MemoryFlags::NO_EXEC | MemoryFlags::WRITE_COMBINE);
        crate::pat::set_wc_ready_for_tests(false);
    }

    /// Отказ аллокатора посреди map откатывает созданные уровни: после
    /// сбоя ни одного нового отображения, повторный map проходит.
    #[test]
    fn map_oom_rolls_back_created_tables() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(3);
        let mut vm = X86Vm::empty();
        let a = alloc();

        // Свежий путь PML4-записи: map двух страниц требует уровни
        // PML4/PDPT/PD/PT — три выделения. Сбиваем аллокатор так, чтобы
        // ТРЕТЬЕ выделение отказало: два уровня созданы, третий нет.
        let issued = a.issued_frames();
        a.fail_after.store(issued + 2, Ordering::Relaxed);
        let result = vm.map(
            VirtualAddress::new(base),
            PhysicalAddress::new(0x3000_0000),
            2 * KB4,
            PageSize::Kb4,
            flags_user_ro(),
        );
        // Сброс ДО проверок: паника теста не должна отравить арену
        // последующим тестам.
        a.fail_after.store(0, Ordering::Relaxed);
        assert_eq!(result, Err(MapError::OutOfMemory));
        // Откат обязан снять созданные уровни: трансляции нет.
        assert!(vm.translate(VirtualAddress::new(base)).is_none());
        // Сбой снят: тот же map теперь проходит (мусора от отката нет).
        a.fail_after.store(0, Ordering::Relaxed);
        vm.map(
            VirtualAddress::new(base),
            PhysicalAddress::new(0x3000_0000),
            2 * KB4,
            PageSize::Kb4,
            flags_user_ro(),
        )
        .expect("после отката map обязан пройти");
        assert!(vm.translate(VirtualAddress::new(base + KB4)).is_some());
    }

    /// Ограничения входа: длина/выравнивание/гранула/граница пользователя.
    #[test]
    fn map_input_validation() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(4);
        let mut vm = X86Vm::empty();
        assert_eq!(
            vm.map(
                VirtualAddress::new(base),
                PhysicalAddress::new(0x4000_0000),
                0,
                PageSize::Kb4,
                flags_user_ro()
            ),
            Err(MapError::InvalidLength)
        );
        assert_eq!(
            vm.map(
                VirtualAddress::new(base + 1),
                PhysicalAddress::new(0x4000_0000),
                KB4,
                PageSize::Kb4,
                flags_user_ro()
            ),
            Err(MapError::NotAligned)
        );
        assert_eq!(
            vm.map(
                VirtualAddress::new(base),
                PhysicalAddress::new(0x4000_0000),
                KB4,
                PageSize::Mb1,
                flags_user_ro()
            ),
            Err(MapError::UnsupportedSize)
        );
        assert_eq!(
            vm.map(
                VirtualAddress::new(KERNEL_VA_BASE),
                PhysicalAddress::new(0x4000_0000),
                KB4,
                PageSize::Kb4,
                flags_user_ro()
            ),
            Err(MapError::OutOfRegion)
        );
        // Неканоническая дыра [2^47, KERNEL_VA_BASE): раньше диапазонная
        // проверка её пропускала и VirtAddr::new паниковал в walker (P1-1).
        let hole = 0x0000_F000_0000_0000usize;
        assert_eq!(
            vm.map(
                VirtualAddress::new(hole),
                PhysicalAddress::new(0x4000_0000),
                KB4,
                PageSize::Kb4,
                flags_user_ro()
            ),
            Err(MapError::OutOfRegion)
        );
        assert_eq!(
            vm.unmap(VirtualAddress::new(hole), KB4),
            Err(MapError::OutOfRegion)
        );
    }

    /// Huge-лист от bootloader'а: translate читает 2М-страницу со
    /// смещением; частичный unmap расщепляет его (2026-12-09: раньше —
    /// отказ).
    #[test]
    fn huge_page_translate_reads_and_partial_unmap_splits() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(5);
        let mut vm = X86Vm::empty();
        vm.map(
            VirtualAddress::new(base),
            PhysicalAddress::new(0x5000_0000),
            KB4,
            PageSize::Kb4,
            flags_user_ro(),
        )
        .unwrap();

        // Превращаем запись пути в 2М-лист (PD-запись с PS-битом): путь
        // ниже остаётся живым, но translate больше не дойдёт до PT.
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(base as u64));
        let idx = [
            page.p4_index(),
            page.p3_index(),
            page.p2_index(),
            page.p1_index(),
        ];
        unsafe {
            let root = &mut *table_at(vm.root_phys());
            let pdpt_phys = root[idx[0]].addr().as_u64() as usize & !0xFFF;
            let pdpt = &mut *table_at(pdpt_phys);
            let pd_phys = pdpt[idx[1]].addr().as_u64() as usize & !0xFFF;
            let pd = &mut *table_at(pd_phys);
            let pd_entry = &mut pd[idx[2]];
            pd_entry.set_addr(
                PhysAddr::new(0x6000_0000),
                PARENT_FLAGS | PageTableFlags::HUGE_PAGE,
            );
        }
        let (phys, _flags, huge) = vm
            .probe(VirtualAddress::new(base + 0x123_456))
            .expect("2М-лист обязан транслироваться");
        assert!(huge);
        assert_eq!(phys.as_usize(), 0x6000_0000 + 0x123_456);
        let tables = vm.table_frames();
        assert_eq!(vm.unmap(VirtualAddress::new(base), KB4).unwrap().as_usize(), 0x6000_0000);
        assert_eq!(vm.table_frames(), tables + 1, "one page table for the split");
        assert_eq!(vm.translate(VirtualAddress::new(base)), None);
        let (phys, _flags, huge) = vm.probe(VirtualAddress::new(base + 0x123_456)).unwrap();
        assert!(!huge);
        assert_eq!(phys.as_usize(), 0x6000_0000 + 0x123_456, "the rest keeps its translation");
    }

    /// 1Г-лист (PDPT-PS — так bootloader строит HHDM-окно): probe читает
    /// со смещением, unmap честно отказывается. Ветка `level == 1 && huge`.
    #[test]
    fn huge_1g_translate_reads_and_unmap_refuses() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(7);
        let mut vm = X86Vm::empty();
        vm.map(
            VirtualAddress::new(base),
            PhysicalAddress::new(0x4000_0000),
            KB4,
            PageSize::Kb4,
            flags_user_ro(),
        )
        .unwrap();

        // Поднимаем PS на PDPT-записи пути (не PML4!): 1Г-лист с базой
        // 0x4000_0000. Путь ниже остаётся живым, но translate до PT больше
        // не доходит — как в тесте 2М-листа выше.
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(base as u64));
        let idx = [
            page.p4_index(),
            page.p3_index(),
            page.p2_index(),
            page.p1_index(),
        ];
        unsafe {
            let root = &mut *table_at(vm.root_phys());
            let pdpt_phys = root[idx[0]].addr().as_u64() as usize & !0xFFF;
            let pdpt = &mut *table_at(pdpt_phys);
            let pdpt_entry = &mut pdpt[idx[1]];
            pdpt_entry.set_addr(
                PhysAddr::new(0x4000_0000),
                PARENT_FLAGS | PageTableFlags::HUGE_PAGE,
            );
        }
        // base = 7 * 16 МиБ = 0x700_0000; virt = 0x712_3456 — целиком внутри
        // 1Г-листа, смещение = virt & (1Г-1).
        let (phys, _flags, huge) = vm
            .probe(VirtualAddress::new(base + 0x123_456))
            .expect("1Г-лист обязан транслироваться");
        assert!(huge);
        assert_eq!(phys.as_usize(), 0x4000_0000 + 0x712_3456);
        assert_eq!(
            vm.check_unmapped_user(VirtualAddress::new(base + KB4), KB4),
            Err(MapError::AlreadyMapped),
        );
        assert_eq!(
            vm.unmap(VirtualAddress::new(base), KB4),
            Err(MapError::UnsupportedSize),
            "частично разорвать 1Г-лист нельзя"
        );
    }

    /// Флаги: отрицательная кодировка MemoryFlags <-> PTE, полный круг.
    #[test]
    fn pte_flags_conversion_roundtrip() {
        // WC decoding reads the PAT readiness other tests toggle.
        let _arena = crate::test_support::arena_lock();
        // Политика W^X фиксируется unit-тестами system_types (for_rights);
        // здесь — механика перевода: все 16 комбинаций бит кодировки
        // обязаны переживать круг без потерь.
        for bits in 0..16u16 {
            let f = MemoryFlags::from_bits_truncate(bits);
            let pte = to_pte_flags(f);
            assert!(pte.contains(PageTableFlags::PRESENT));
            assert_eq!(f, from_pte_flags(pte), "круг {f:?} -> {pte:?}");
        }
        // Явные крайности: пустые флаги = RWX-юзер.
        let pte = to_pte_flags(MemoryFlags::empty());
        assert!(pte.contains(PageTableFlags::WRITABLE));
        assert!(pte.contains(PageTableFlags::USER_ACCESSIBLE));
        assert!(!pte.contains(PageTableFlags::NO_EXECUTE));
    }

    /// unmap на немапленное — NotMapped.
    #[test]
    fn unmap_not_mapped() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(6);
        let mut vm = X86Vm::empty();
        assert_eq!(
            vm.unmap(VirtualAddress::new(base), KB4),
            Err(MapError::NotMapped)
        );
    }

    /// п.10 (шаг 11): teardown возвращает пулу корень и все созданные
    /// таблицы; юзерская половина корня гасится; повтор — пуст (нет
    /// double-free).
    #[test]
    fn teardown_returns_root_and_intermediate_tables() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(8);
        // Хвосты чужих откатов не мешают: список освобождённых чист.
        let _ = alloc().take_freed();
        let mut vm = X86Vm::empty();
        vm.map(
            VirtualAddress::new(base),
            PhysicalAddress::new(0x8000_0000),
            2 * KB4,
            PageSize::Kb4,
            flags_user_ro(),
        )
        .expect("map обязан пройти");
        // Свежий PML4-вход: 3 промежуточные таблицы + корень.
        let root = vm.root_phys();
        let freed = vm.teardown();
        assert_eq!(freed, 4, "корень + PDPT + PD + PT");
        let freed_list = alloc().take_freed();
        assert_eq!(freed_list.len(), 4);
        assert!(
            freed_list.contains(&root),
            "корень обязан вернуться пулу (не усыновлён)"
        );
        // Юзерская половина корня погашена: трансляций нет.
        assert_eq!(vm.translate(VirtualAddress::new(base)), None);
        // Повторный teardown — пустой учёт.
        assert_eq!(vm.teardown(), 0);
        assert!(alloc().take_freed().is_empty(), "double-free нет");
    }

    /// п.10: усыновлённый (bootloader'ом) корень НЕ возвращается, но наши
    /// таблицы под ним — возвращаются; юзерская половина гасится и у него.
    #[test]
    fn teardown_adopted_keeps_foreign_root_frees_our_tables() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(9);
        let _ = alloc().take_freed();
        // «Чужой» корень — кадр арены (арена обнулена bump'ом):
        // ничего нашего, кроме того, что намаплим сами.
        let foreign_root = alloc().alloc_range(0).expect("арена не пуста");
        let mut vm = X86Vm::adopted(foreign_root.as_usize());
        vm.map(
            VirtualAddress::new(base),
            PhysicalAddress::new(0x9000_0000),
            KB4,
            PageSize::Kb4,
            flags_user_ro(),
        )
        .expect("map в усыновлённый корень обязан пройти");
        let freed = vm.teardown();
        // Только наши промежуточные таблицы (PDPT+PD+PT); корень — чужой.
        assert_eq!(freed, 3);
        let freed_list = alloc().take_freed();
        assert_eq!(freed_list.len(), 3);
        assert!(
            !freed_list.contains(&foreign_root.as_usize()),
            "чужой корень не наш — пулу не возвращается"
        );
        assert_eq!(vm.translate(VirtualAddress::new(base)), None);
    }

    /// п.10: учёт чист при откаченном map — сбой OOM не оставляет таблиц
    /// в учёте (teardown возвращает только корень).
    #[test]
    fn failed_map_keeps_accounting_clean() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(10);
        let _ = alloc().take_freed();
        let a = alloc();
        let mut vm = X86Vm::empty();
        // Третье выделение отказывает (см. map_oom_rolls_back_created_tables).
        let issued = a.issued_frames();
        a.fail_after.store(issued + 2, Ordering::Relaxed);
        let result = vm.map(
            VirtualAddress::new(base),
            PhysicalAddress::new(0xA000_0000),
            2 * KB4,
            PageSize::Kb4,
            flags_user_ro(),
        );
        a.fail_after.store(0, Ordering::Relaxed);
        assert_eq!(result, Err(MapError::OutOfMemory));
        // Откат вернул кадры аллокатору — но в учёт VM они НЕ попали.
        assert!(!alloc().take_freed().is_empty(), "откат реально освобождал");
        let freed = vm.teardown();
        assert_eq!(freed, 1, "только корень: учёт после отката пуст");
    }

    /// AS_CREATE (шаг 21): fallible-конструктор корня — отказ вместо
    /// паники: пул кадров пуст → `MapError::OutOfMemory` вызывающему
    /// (сисколл не роняет ядро).
    #[test]
    fn try_empty_reports_oom_instead_of_panicking() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let a = alloc();
        // Следующее же выделение отказывает: корню взяться неоткуда.
        let issued = a.issued_frames();
        a.fail_after.store(issued, Ordering::Relaxed);
        let result = X86Vm::try_empty();
        a.fail_after.store(0, Ordering::Relaxed);
        assert!(matches!(result, Err(MapError::OutOfMemory)));
    }

    /// AS_CREATE (шаг 21): нормальный путь — пустое AS с ядром и HHDM
    /// (верхняя половина — точная копия kernel-root) и чистой юзерской
    /// половиной.
    #[test]
    fn try_empty_makes_user_clean_kernel_mapped_vm() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(11);
        let _ = alloc().take_freed();
        let mut vm = X86Vm::try_empty().expect("арена не пуста");
        // Юзерская половина чиста: трансляций нет.
        assert_eq!(vm.translate(VirtualAddress::new(base)), None);
        // Верхняя половина корня — точная копия kernel-root (донор): в
        // тест-арене донор пуст, поэтому сверяем ЗАПИСИ, а не трансляцию.
        let st = crate::state::get();
        let mine_root = vm.root_phys();
        // SAFETY: оба корня — живые кадры этого VM/донора; читаем только.
        unsafe {
            let mine = &*table_at(mine_root);
            let donor = &*table_at(st.kernel_root);
            for i in 256..512u16 {
                let idx = PageTableIndex::new(i);
                assert_eq!(
                    mine[idx].addr(),
                    donor[idx].addr(),
                    "верхняя половина PML4 обязана копировать kernel-root"
                );
                assert_eq!(mine[idx].flags(), donor[idx].flags());
            }
        }
        // Отдача: ровно один кадр — наш корень.
        assert_eq!(vm.teardown(), 1);
    }

    // ---------- 2 MiB leaves ----------

    const MB2: usize = LARGE;

    fn rw() -> MemoryFlags {
        MemoryFlags::NO_EXEC
    }

    fn is_huge(vm: &X86Vm, va: usize) -> bool {
        vm.probe(VirtualAddress::new(va)).unwrap().2
    }

    #[test]
    fn move_prepares_every_table_before_clearing_a_large_source() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(14);
        let dst_base = base + 2 * MB2;
        let phys = 0x4000_0000;
        let mut src = X86Vm::empty();
        let mut dst = X86Vm::empty();
        src.map_range(base, phys, MB2, to_pte_flags(flags_user_ro()).bits(), true).unwrap();
        let src_tables = src.table_frames();
        let dst_tables = dst.table_frames();
        let from = VirtualAddress::new(base + KB4);
        let to = VirtualAddress::new(dst_base);
        let a = alloc();
        // One source split, plus three destination tables.
        for n in 0..4 {
            let issued = a.issued_frames();
            a.take_freed();
            a.fail_after.store(issued + n, Ordering::Relaxed);
            let result = src.move_pages(Some(&mut dst), from, to, 2 * KB4, rw());
            a.fail_after.store(0, Ordering::Relaxed);
            assert_eq!(result, Err(MapError::OutOfMemory));
            assert_eq!(a.take_freed().len(), n);
            assert_eq!((src.table_frames(), dst.table_frames()), (src_tables, dst_tables));
            for i in 0..4 {
                let at = base + i * KB4;
                assert!(is_huge(&src, at));
                assert_eq!(src.translate(VirtualAddress::new(at)), Some((PhysicalAddress::new(phys + i * KB4), flags_user_ro())));
            }
            assert_eq!(dst.translate(to), None);
        }
        // The last fallible step is now behind us; a missing TLB
        // acknowledgement still must not expose the destination.
        assert_eq!(src.move_pages_transaction(Some(&mut dst), from, to, 2 * KB4, rw(), || false), Err(MapError::ShootdownTimeout));
        assert_eq!(dst.table_frames(), dst_tables);
        assert_eq!(dst.translate(to), None);
        for i in 0..4 {
            assert_eq!(src.translate(VirtualAddress::new(base + i * KB4)), Some((PhysicalAddress::new(phys + i * KB4), flags_user_ro())));
        }
        src.move_pages_transaction(Some(&mut dst), from, to, 2 * KB4, rw(), || true).unwrap();
        for i in 0..2 {
            assert_eq!(src.translate(VirtualAddress::new(base + (i + 1) * KB4)), None);
            assert_eq!(dst.translate(VirtualAddress::new(dst_base + i * KB4)), Some((PhysicalAddress::new(phys + (i + 1) * KB4), rw())));
        }
        for i in [0, 3] {
            assert_eq!(src.translate(VirtualAddress::new(base + i * KB4)), Some((PhysicalAddress::new(phys + i * KB4), flags_user_ro())));
        }
    }

    #[test]
    fn move_within_one_vm_preserves_discontiguous_frames_and_neighbor_rights() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(14);
        let dst = base + MB2;
        let mut vm = X86Vm::empty();
        let frames = [0x4000_0000, 0x5000_0000, 0x6000_0000];
        for (i, p) in frames.into_iter().enumerate() {
            vm.map(VirtualAddress::new(base + i * KB4), PhysicalAddress::new(p), KB4, PageSize::Kb4, if i == 0 { flags_user_ro() } else { rw() }).unwrap();
        }
        let from = VirtualAddress::new(base + KB4);
        let to = VirtualAddress::new(dst);
        assert_eq!(vm.move_pages_transaction(None, from, to, 2 * KB4, flags_user_ro(), || false), Err(MapError::ShootdownTimeout));
        for i in 1..3 {
            assert_eq!(vm.translate(VirtualAddress::new(base + i * KB4)), Some((PhysicalAddress::new(frames[i]), rw())));
        }
        assert_eq!(vm.translate(to), None);
        vm.move_pages_transaction(None, from, to, 2 * KB4, flags_user_ro(), || true).unwrap();
        assert_eq!(vm.translate(VirtualAddress::new(base)), Some((PhysicalAddress::new(frames[0]), flags_user_ro())));
        for i in 0..2 {
            assert_eq!(vm.translate(VirtualAddress::new(base + (i + 1) * KB4)), None);
            assert_eq!(vm.translate(VirtualAddress::new(dst + i * KB4)), Some((PhysicalAddress::new(frames[i + 1]), flags_user_ro())));
        }
    }

    /// A framebuffer-sized mapping (8 MiB, aligned): four 2 MiB leaves
    /// and two tables (PDPT, PD) against 2048 leaves in four page tables.
    #[test]
    fn aligned_map_uses_2m_leaves() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(14);
        let phys = 0x4000_0000;
        let mut vm = X86Vm::empty();
        let stats = vm.map_range(base, phys, 4 * MB2, to_pte_flags(rw()).bits(), true).unwrap();
        assert_eq!(stats, MapStats { large: 4, small: 0, tables: 2 });
        assert_eq!(vm.table_frames(), 2);
        for off in [0, 0x1234, MB2 + 0x5000, 4 * MB2 - KB4] {
            let (p, f, huge) = vm.probe(VirtualAddress::new(base + off)).unwrap();
            assert!(huge);
            assert_eq!(p.as_usize(), phys + off);
            assert_eq!(f, rw());
        }
        assert_eq!(vm.translate(VirtualAddress::new(base + 4 * MB2)), None);

        let mut small = X86Vm::empty();
        let stats = small.map_range(base, phys, 4 * MB2, to_pte_flags(rw()).bits(), false).unwrap();
        assert_eq!(stats, MapStats { large: 0, small: 2048, tables: 6 });
        assert!(!is_huge(&small, base));
        assert_eq!(vm.teardown(), 3, "root + PDPT + PD");
        assert_eq!(small.teardown(), 7);
    }

    /// Unaligned ends take 4 KiB leaves, the aligned middle 2 MiB ones;
    /// a frame off the 2 MiB grid relative to the VA takes 4 KiB all over.
    #[test]
    fn mixed_map_and_alignment_rules() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(15);
        let mut vm = X86Vm::empty();
        let half = MB2 / 2;
        let stats = vm.map_range(base + half, 0x4010_0000, 3 * MB2, to_pte_flags(rw()).bits(), true).unwrap();
        assert_eq!(stats, MapStats { large: 2, small: 512, tables: 4 });
        assert!(!is_huge(&vm, base + half));
        assert!(is_huge(&vm, base + MB2));
        assert!(is_huge(&vm, base + 2 * MB2 + 0x7000));
        assert!(!is_huge(&vm, base + 3 * MB2));
        assert_eq!(vm.translate(VirtualAddress::new(base + 3 * MB2 + half - KB4)).unwrap().0.as_usize(), 0x4010_0000 + 3 * MB2 - KB4);
        assert_eq!(vm.translate(VirtualAddress::new(base + 3 * MB2 + half)), None);

        let base = base + 8 * MB2;
        let stats = vm.map_range(base, 0x4000_1000, MB2, to_pte_flags(rw()).bits(), true).unwrap();
        assert_eq!((stats.large, stats.small), (0, 512), "frame off the grid");
        // A slot holding a page table (emptied) keeps it: no memory for a re-map.
        vm.unmap(VirtualAddress::new(base), MB2).unwrap();
        let stats = vm.map_range(base, 0x4000_0000, MB2, to_pte_flags(rw()).bits(), true).unwrap();
        assert_eq!(stats, MapStats { large: 0, small: 512, tables: 0 });
    }

    /// `map` through the trait picks the leaves itself; overlapping a
    /// 2 MiB leaf is refused with nothing changed.
    #[test]
    fn map_over_a_large_leaf_is_refused() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(16);
        let mut vm = X86Vm::empty();
        vm.map(VirtualAddress::new(base), PhysicalAddress::new(0x4000_0000), MB2, PageSize::Kb4, rw()).unwrap();
        assert!(is_huge(&vm, base));
        let tables = vm.table_frames();
        assert_eq!(
            vm.map(VirtualAddress::new(base - KB4), PhysicalAddress::new(0x5000_0000), 2 * KB4, PageSize::Kb4, rw()),
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(vm.translate(VirtualAddress::new(base - KB4)), None);
        assert_eq!(vm.table_frames(), tables);
    }

    #[test]
    fn unmapped_user_check_handles_sparse_ranges_and_large_leaves() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let mut vm = X86Vm::empty();
        let base = (1 << 39) + MB2;
        vm.map_range(base, 0x4000_0000, MB2, to_pte_flags(rw()).bits(), true).unwrap();
        let tables = vm.table_frames();
        let check = |start, len| vm.check_unmapped_user(VirtualAddress::new(start), len);
        assert_eq!(check(base + KB4, KB4), Err(MapError::AlreadyMapped));
        assert_eq!(check(base - KB4, 2 * KB4), Err(MapError::AlreadyMapped));
        assert_eq!(check(base + MB2, USER_VA_LIMIT - base - MB2), Ok(()));
        assert_eq!(check(USER_VA_LIMIT - KB4, 2 * KB4), Err(MapError::OutOfRegion));
        assert_eq!(vm.table_frames(), tables);
    }

    /// A partial unmap splits each 2 MiB leaf it cuts (at most two) and
    /// leaves the rest translating as before; whole leaves just go.
    #[test]
    fn partial_unmap_splits_large_leaves() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(17);
        let phys = 0x4000_0000;
        let mut vm = X86Vm::empty();
        vm.map(VirtualAddress::new(base), PhysicalAddress::new(phys), 3 * MB2, PageSize::Kb4, rw()).unwrap();
        let tables = vm.table_frames();
        let first = vm.unmap(VirtualAddress::new(base + MB2 - KB4), 2 * KB4).unwrap();
        assert_eq!(first.as_usize(), phys + MB2 - KB4);
        assert_eq!(vm.table_frames(), tables + 2);
        assert_eq!(vm.translate(VirtualAddress::new(base + MB2 - KB4)), None);
        assert_eq!(vm.translate(VirtualAddress::new(base + MB2)), None);
        for off in [0, MB2 - 2 * KB4, MB2 + KB4, 2 * MB2 - KB4] {
            let (p, f, huge) = vm.probe(VirtualAddress::new(base + off)).unwrap();
            assert!(!huge);
            assert_eq!((p.as_usize(), f), (phys + off, rw()));
        }
        assert!(is_huge(&vm, base + 2 * MB2), "the third leaf is untouched");
        // Unmap everything left: the split tables and the whole leaf.
        vm.unmap(VirtualAddress::new(base), MB2 - KB4).unwrap();
        vm.unmap(VirtualAddress::new(base + MB2 + KB4), 2 * MB2 - KB4).unwrap();
        assert_eq!(vm.table_frames(), tables + 2, "a whole leaf needs no table");
        assert_eq!(vm.translate(VirtualAddress::new(base + 2 * MB2)), None);
        // Not mapped any more: refused, nothing changed.
        assert_eq!(vm.unmap(VirtualAddress::new(base + 2 * MB2), KB4), Err(MapError::NotMapped));
        assert_eq!(vm.teardown(), tables + 3);
    }

    /// No frame to split: `unmap` refuses with nothing changed,
    /// `unmap_covering` drops the whole leaf.
    #[test]
    fn split_without_memory_refuses_or_widens() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let base = va_base(18);
        let mut vm = X86Vm::empty();
        vm.map(VirtualAddress::new(base), PhysicalAddress::new(0x4000_0000), 2 * MB2, PageSize::Kb4, rw()).unwrap();
        let a = alloc();
        a.fail_after.store(a.issued_frames(), Ordering::Relaxed);
        let refused = vm.unmap(VirtualAddress::new(base + KB4), KB4);
        let refused_protect = vm.protect(VirtualAddress::new(base + KB4), KB4, flags_user_ro());
        let widened = vm.unmap_covering(VirtualAddress::new(base + KB4), KB4);
        a.fail_after.store(0, Ordering::Relaxed);
        assert_eq!(refused, Err(MapError::OutOfMemory));
        assert_eq!(refused_protect, Err(MapError::OutOfMemory));
        assert_eq!(widened.unwrap().as_usize(), 0x4000_1000);
        assert_eq!(vm.translate(VirtualAddress::new(base)), None, "the whole leaf went");
        assert_eq!(vm.translate(VirtualAddress::new(base + MB2 - KB4)), None);
        assert!(is_huge(&vm, base + MB2), "the next leaf stays");
    }

    /// protect: a whole leaf changes in place; a part splits; the memory
    /// type (PAT included, bit 12 on the large leaf) survives both.
    #[test]
    fn protect_on_large_leaves() {
        setup();
        let _arena = crate::test_support::arena_lock();
        crate::pat::set_wc_ready_for_tests(true);
        let base = va_base(19);
        let mut vm = X86Vm::empty();
        let wc = rw() | MemoryFlags::WRITE_COMBINE;
        vm.map(VirtualAddress::new(base), PhysicalAddress::new(0x4000_0000), 2 * MB2, PageSize::Kb4, wc).unwrap();
        // Mark the second leaf's PAT bit by hand: the type must ride
        // through a split onto bit 7 of each 4 KiB leaf.
        let pd = match unsafe { chunk_at(vm.root_phys(), base) } {
            Chunk::Pd { pd, .. } => pd,
            _ => unreachable!(),
        };
        unsafe { set(pd, ix(base + MB2, 2), get(pd, ix(base + MB2, 2)) | E_PAT_HUGE) };
        let tables = vm.table_frames();
        vm.protect(VirtualAddress::new(base), MB2, flags_user_ro()).unwrap();
        assert!(is_huge(&vm, base), "a whole leaf stays one leaf");
        assert_eq!(vm.translate(VirtualAddress::new(base + 0x3000)).unwrap().1, flags_user_ro() | MemoryFlags::WRITE_COMBINE);
        vm.protect(VirtualAddress::new(base + MB2 + KB4), KB4, flags_user_ro()).unwrap();
        assert_eq!(vm.table_frames(), tables + 1);
        assert!(!is_huge(&vm, base + MB2));
        let leaf = |va: usize| unsafe {
            let Chunk::Pd { pde, .. } = chunk_at(vm.root_phys(), va) else { unreachable!() };
            get((pde & ADDR_4K) as usize, ix(va, 3))
        };
        for va in [base + MB2, base + MB2 + KB4, base + 2 * MB2 - KB4] {
            assert_eq!(leaf(va) & E_TYPE_4K, E_PAT_4K | (1 << 3), "PAT + PWT kept at {va:#x}");
        }
        assert_eq!(leaf(base + MB2 + KB4) & PageTableFlags::WRITABLE.bits(), 0);
        assert_ne!(leaf(base + MB2) & PageTableFlags::WRITABLE.bits(), 0);
        crate::pat::set_wc_ready_for_tests(false);
    }

    /// The PAT bit moves between bit 7 (4 KiB) and bit 12 (2 MiB); PS is
    /// set only on the large form.
    #[test]
    fn large_and_small_attrs_round_trip() {
        for bits in [0u64, E_PAT_4K, (1 << 3) | (1 << 4), E_TYPE_4K | (1 << 63) | 0b111] {
            let large = large_attrs(bits);
            assert_ne!(large & E_HUGE, 0);
            assert_eq!(large & E_PAT_HUGE != 0, bits & E_PAT_4K != 0);
            assert_eq!(small_attrs(large), bits);
        }
    }

    /// The walker serves the kernel half too (the direct map's retype
    /// reads the kernel root through it).
    #[test]
    fn walk_reads_the_kernel_half() {
        setup();
        assert_eq!(walk(crate::state::get().kernel_root, VirtualAddress::new(KERNEL_VA_BASE)), Err(MapError::NotMapped));
        assert_eq!(walk(crate::state::get().kernel_root, VirtualAddress::new(0x0000_F000_0000_0000)), Err(MapError::OutOfRegion));
    }

    /// `syscall` in the last two bytes of the page below 2^47
    /// returns to the non-canonical 2^47; SYSRET then faults in ring 0
    /// on Intel with the user's RSP loaded.
    #[test]
    fn audit_last_user_page_is_not_mappable() {
        setup();
        let _arena = crate::test_support::arena_lock();
        let mut vm = X86Vm::empty();
        let va = (1 << 47) - KB4;
        let next_rip = (va + KB4 - 2 + 2) as u64;
        assert!(VirtAddr::try_new(next_rip).is_err(), "next rip is non-canonical");
        assert!(
            vm.map(VirtualAddress::new(va), PhysicalAddress::new(0x5000_0000), KB4, PageSize::Kb4, rw()).is_err(),
            "page {va:#x} was mapped for the user"
        );
    }
}
