//! Адресные пространства x86-64: [`X86Vm`] — реализация [`VirtualMemory`]
//! над 4-уровневыми таблицами (типизированные структуры крейта `x86_64`),
//! HHDM — доступ к таблицам по физическому адресу.
//!
//! # Дизайн
//!
//! * Только гранула 4К (`PageSize::Kb4`): весь user-путь ядра (`map_user`,
//!   `SYS_MEM_MAP`) оперирует страницами 4К. Крупные листы (2М/1Г от
//!   bootloader'а) `translate` читает корректно, а `unmap`/`map` отвергает:
//!   частично разорвать крупный лист нельзя.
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
use x86_64::structures::paging::{Page, PageTable, PageTableFlags, PageTableIndex, Size4KiB};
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
pub const USER_VA_LIMIT: usize = 0x0000_8000_0000_0000;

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

/// Индексы страницы по уровням: PML4, PDPT, PD, PT.
fn page_indices(page: Page<Size4KiB>) -> [PageTableIndex; 4] {
    [
        page.p4_index(),
        page.p3_index(),
        page.p2_index(),
        page.p1_index(),
    ]
}

/// Читаемая запись уровня. `huge` — PS-лист (1Г на PDPT, 2М на PD;
/// на PML4 архитектурно зарезервирован и не бывает).
struct LevelEntry {
    phys: usize,
    flags: PageTableFlags,
    huge: bool,
}

/// Прочитать запись уровня i таблицы cur.
///
/// # Safety
/// `cur` — валидная таблица (см. [`table_at`]).
unsafe fn level_entry(cur: usize, idx: PageTableIndex) -> LevelEntry {
    // SAFETY: валидная таблица; читаем, не пишем.
    let table = unsafe { &*table_at(cur) };
    let entry = &table[idx];
    let flags = entry.flags();
    LevelEntry {
        phys: entry.addr().as_u64() as usize & !0xFFF,
        flags,
        huge: flags.contains(PageTableFlags::HUGE_PAGE),
    }
}

// ---------- Raw entries ----------
//
// The map path reads and writes entries as raw words: one 8-byte store
// per entry, so the MMU never sees half of one.

/// Present.
const E_PRESENT: u64 = 1;
/// PS on a PDPT/PD entry: the entry is a leaf (1 GiB / 2 MiB).
const E_HUGE: u64 = 1 << 7;
/// PAT on a 4 KiB leaf (the same bit as PS one level up).
const E_PAT_4K: u64 = 1 << 7;
/// The memory-type bits of a 4 KiB leaf: PWT, PCD, PAT.
const E_TYPE_4K: u64 = (1 << 3) | (1 << 4) | E_PAT_4K;
/// Frame of a table or a 4 KiB leaf.
const ADDR_4K: u64 = 0x000F_FFFF_FFFF_F000;

/// A 2 MiB leaf's span (one PD entry).
pub const LARGE: usize = 1 << 21;
const SMALL: usize = 1 << 12;

/// A protect's new leaf attributes: rights from `new` (a 4 KiB leaf's
/// bits), the memory type kept from `old`. The type belongs to the
/// frame range and was settled at map time (the direct-map alias was
/// retyped to match); a rights change never makes registers or a
/// write-combined buffer cacheable.
const fn reprotect(old: u64, new: u64) -> u64 {
    (new & !E_TYPE_4K) | (old & E_TYPE_4K)
}

/// Index of `va` in the table of `level` (0 = PML4 .. 3 = PT).
const fn ix(va: usize, level: usize) -> usize {
    (va >> (39 - 9 * level)) & 511
}

/// The end of the 2 MiB chunk that holds `va`, capped at `end`.
fn chunk_end(va: usize, end: usize) -> usize {
    ((va | (LARGE - 1)) + 1).min(end)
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

/// What sits at a 2 MiB chunk of the user half.
#[derive(Clone, Copy)]
enum Chunk {
    /// No PD on the path yet (`pdpt_missing`: no PDPT either).
    NoPd { pdpt_missing: bool },
    /// A 1 GiB leaf covers it.
    Giant,
    /// The PD's entry for the chunk is `pde`.
    Pd { pde: u64 },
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
        Chunk::Pd { pde: get(pd, ix(va, 2)) }
    }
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
    tables: Vec<PhysicalAddress>,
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
        let mut freed = 0usize;
        // 1. Активен ли наш корень на этом CPU.
        if Self::current_cr3() == self.root {
            // SAFETY: kernel_root — валидный вечный корень (boot-протокол);
            // верхняя половина идентична нашей — ядро продолжает исполнение.
            unsafe { crate::regs::write_cr3(state::get().kernel_root) };
        }
        // 2. Юзерская половина корня в ноль (записи [0..256)).
        // SAFETY: корень — живой кадр этого VM; пишет владелец AS
        // (контракт: мутации под локом процесса — kill-путь и есть он).
        unsafe {
            let table = &mut *table_at(self.root);
            for i in 0..256usize {
                table[PageTableIndex::new(i as u16)].set_unused();
            }
        }
        // 3. Учтённые таблицы — пулу.
        for f in self.tables.drain(..) {
            // SAFETY: кадры сняты с этого же пула (map_page → alloc_range).
            let _ = state::get().page_alloc.free_range(f, 0);
            freed += 1;
        }
        // 4. Корень — пулу, если наш.
        if !self.adopted {
            // SAFETY: корень выделен empty() из этого же пула.
            let _ = state::get()
                .page_alloc
                .free_range(PhysicalAddress::new(self.root), 0);
            freed += 1;
        }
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
        self.tables.push(PhysicalAddress::new(frame));
        frame
    }

    /// Maps `[virt, virt + len)` onto `phys..` with leaf attributes
    /// `pte` (a 4 KiB leaf's bits).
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
    fn map_range(&mut self, virt: usize, phys: usize, len: usize, pte: u64) -> Result<(), MapError> {
        let end = virt + len;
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
                    need += 1;
                }
                Chunk::Pd { pde, .. } if pde & E_PRESENT == 0 => need += 1,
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
        // Pass 2: the frames, and room to account them.
        self.tables.try_reserve(need).map_err(|_| MapError::OutOfMemory)?;
        let mut fresh = take_frames(need)?;
        // Pass 3: write. Nothing here can fail.
        let mut va = virt;
        while va < end {
            let next = chunk_end(va, end);
            let pa = phys + (va - virt);
            // SAFETY: pass 1 saw no large leaf and only free targets; the
            // tables are ours.
            unsafe {
                let pdpt = self.descend(self.root, ix(va, 0), &mut fresh);
                let pd = self.descend(pdpt, ix(va, 1), &mut fresh);
                let pt = self.descend(pd, ix(va, 2), &mut fresh);
                let mut a = va;
                while a < next {
                    set(pt, ix(a, 3), (pa + (a - va)) as u64 | pte);
                    a += SMALL;
                }
            }
            va = next;
        }
        debug_assert!(fresh.is_empty(), "map: the count pass overcounted tables");
        Ok(())
    }

    /// Трансляция с признаком крупного листа. Внутренний механизм
    /// `translate` и предпроверки `unmap`.
    fn probe(
        &self,
        virt: VirtualAddress,
    ) -> Result<(PhysicalAddress, MemoryFlags, bool), MapError> {
        // Неканонические адреса: VirtAddr::new паникует — отсекаем ДО
        // конструирования (probe достигает translate/userptr —
        // user-controlled; P1-1).
        if virt.as_usize() >= USER_VA_LIMIT {
            return Err(MapError::OutOfRegion);
        }
        walk(self.root, virt)
    }
}

/// Translates a canonical address through the tables under `root`; the
/// third value says whether the leaf is a large page.
fn walk(root: usize, virt: VirtualAddress) -> Result<(PhysicalAddress, MemoryFlags, bool), MapError> {
    {
        let addr = VirtAddr::try_new(virt.as_usize() as u64).map_err(|_| MapError::OutOfRegion)?;
        let page = Page::<Size4KiB>::containing_address(addr);
        let idx = page_indices(page);
        let mut cur = root;

        // PML4 -> PDPT: PS на записи PDPT = 1Г-лист.
        // SAFETY: корень и таблицы пути — валидные кадры.
        for (level, index) in idx.iter().enumerate().take(2) {
            let entry = unsafe { level_entry(cur, *index) };
            if entry.flags.contains(PageTableFlags::PRESENT) {
                if level == 1 && entry.huge {
                    let off = virt.as_usize() & ((1 << 30) - 1);
                    return Ok((
                        PhysicalAddress::new(entry.phys + off),
                        from_pte_flags(entry.flags),
                        true,
                    ));
                }
                cur = entry.phys;
            } else {
                return Err(MapError::NotMapped);
            }
        }
        // PD: PS = 2М-лист, иначе путь на PT.
        let pd = unsafe { level_entry(cur, idx[2]) };
        if !pd.flags.contains(PageTableFlags::PRESENT) {
            return Err(MapError::NotMapped);
        }
        if pd.huge {
            let off = virt.as_usize() & ((1 << 21) - 1);
            return Ok((
                PhysicalAddress::new(pd.phys + off),
                from_pte_flags(pd.flags),
                true,
            ));
        }
        // PT: 4К-лист.
        let leaf = unsafe { level_entry(pd.phys, idx[3]) };
        if !leaf.flags.contains(PageTableFlags::PRESENT) {
            return Err(MapError::NotMapped);
        }
        Ok((
            PhysicalAddress::new(leaf.phys + (virt.as_usize() & 0xFFF)),
            from_pte_flags(leaf.flags),
            false,
        ))
    }
}

impl X86Vm {
    /// Снять 4К-лист.
    ///
    /// # Safety
    /// Лист жив и является страницей 4К (гарантия предпроверки `unmap`).
    unsafe fn clear_leaf(&mut self, page: Page<Size4KiB>) -> PhysicalAddress {
        let idx = page_indices(page);
        let mut cur = self.root;
        for index in idx.iter().take(3) {
            // SAFETY: путь жив после предпроверки.
            let entry = unsafe { level_entry(cur, *index) };
            debug_assert!(!entry.huge, "крупный лист не должен дойти до clear_leaf");
            cur = entry.phys;
        }
        // SAFETY: PT валидна.
        let leaf_table = unsafe { &mut *table_at(cur) };
        let leaf = &mut leaf_table[idx[3]];
        let phys = leaf.addr().as_u64() as usize & !0xFFF;
        leaf.set_unused();
        PhysicalAddress::new(phys)
    }
}

/// # Safety
/// Мутации через HHDM-указатели; параллельность ограничена контрактом
/// владельца (см. модульную доку): мутации под локом процесса, TLB —
/// локальный, межъядерный shootdown — уровень задач.
unsafe impl VirtualMemory for X86Vm {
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
        let granule = PageSize::Kb4.bytes();
        if len == 0 || !len.is_multiple_of(granule) {
            return Err(MapError::InvalidLength);
        }
        if !virt.as_usize().is_multiple_of(granule) || !phys.as_usize().is_multiple_of(granule) {
            return Err(MapError::NotAligned);
        }
        let end = virt
            .as_usize()
            .checked_add(len)
            .ok_or(MapError::OutOfRegion)?;
        if end > USER_VA_LIMIT {
            return Err(MapError::OutOfRegion);
        }
        phys.as_usize().checked_add(len).ok_or(MapError::OutOfRegion)?;
        self.map_range(virt.as_usize(), phys.as_usize(), len, to_pte_flags(flags).bits())
    }

    fn unmap(&mut self, virt: VirtualAddress, len: usize) -> Result<PhysicalAddress, MapError> {
        let granule = PageSize::Kb4.bytes();
        if len == 0 || !len.is_multiple_of(granule) {
            return Err(MapError::InvalidLength);
        }
        if !virt.as_usize().is_multiple_of(granule) {
            return Err(MapError::NotAligned);
        }
        let end = virt
            .as_usize()
            .checked_add(len)
            .ok_or(MapError::OutOfRegion)?;
        if end > USER_VA_LIMIT {
            return Err(MapError::OutOfRegion);
        }

        // Предпроверка: весь диапазон замаплен 4К-листами (без мутаций);
        // крупный лист — честный отказ (частично не разрывается).
        for va in (virt.as_usize()..end).step_by(granule) {
            let (_, _, huge) = self.probe(VirtualAddress::new(va))?;
            if huge {
                return Err(MapError::UnsupportedSize);
            }
        }
        // Мутация: снять листы. Параллельных writers нет (контракт trait'а).
        let mut first = None;
        for va in (virt.as_usize()..end).step_by(granule) {
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(va as u64));
            // SAFETY: предпроверка установила живой 4К-лист.
            let phys = unsafe { self.clear_leaf(page) };
            if first.is_none() {
                first = Some(phys);
            }
        }
        Ok(first.expect("диапазон непуст (len != 0)"))
    }

    fn translate(&self, virt: VirtualAddress) -> Option<(PhysicalAddress, MemoryFlags)> {
        self.probe(virt).ok().map(|(phys, flags, _)| (phys, flags))
    }


    /// Шаг 15: flush — ПОЛНАЯ инвалидация: локальная + межпроцессорный
    /// shootdown (запрос в слот + IPI вектором [`crate::tlb::TLB_VECTOR`]
    /// всем прочим online-ядрам; барьер подтверждений — отдельно, ВНЕ локов,
    /// см. `system_impl::FLUSH_BARRIER` и `crate::tlb::shootdown_barrier`).
    /// Ожидание чужих применений здесь НЕ делается: flush вызывается под
    /// ячейкой процесса-владельца, а барьер под локом — потенциал дедлока
    /// (приёмник с IF=0 в чужом спине). Контракт trait'а обновлён
    /// (`VirtualMemory::flush`).
    ///
    /// The local invalidation is `broadcast_flush`'s own (2026-12-09:
    /// a second `invlpg` loop here ran every unmap's local pass twice).
    fn flush(&mut self, virt: VirtualAddress, len: usize) {
        crate::tlb::broadcast_flush(self.root as u64, virt.as_usize(), len);
    }

    fn set_as_current(&self) {
        // SAFETY: корень принадлежит этому VM; переключение — точка свитча
        // диспетчера, другого исполняющегося AS на CPU в этот момент нет.
        unsafe { crate::regs::write_cr3(self.root) };
    }

    /// Шаг 24 (MEM_PROTECT, номер 35): смена прав НА МЕСТЕ. Предпроверка
    /// (весь диапазон — живые 4К-листы, без мутаций), затем проход с
    /// переписыванием флагов листовых PTE (адрес остаётся тем же — окно
    /// без отображения не возникает, соседний поток не фолит), затем
    /// инвалидация — локальная invlpg + широковещательный shootdown
    /// (`flush`); подтверждающий барьер — сисколл-слой, ВНЕ локов.
    fn protect(
        &mut self,
        virt: VirtualAddress,
        len: usize,
        flags: MemoryFlags,
    ) -> Result<(), MapError> {
        let granule = PageSize::Kb4.bytes();
        if len == 0 || !len.is_multiple_of(granule) {
            return Err(MapError::InvalidLength);
        }
        if !virt.as_usize().is_multiple_of(granule) {
            return Err(MapError::NotAligned);
        }
        let end = virt
            .as_usize()
            .checked_add(len)
            .ok_or(MapError::OutOfRegion)?;
        if end > USER_VA_LIMIT {
            return Err(MapError::OutOfRegion);
        }
        // Предпроверка: весь диапазон — живые 4К-листы (huge — отказ:
        // частично права на крупный лист не меняются).
        for va in (virt.as_usize()..end).step_by(granule) {
            let (_, _, huge) = self.probe(VirtualAddress::new(va))?;
            if huge {
                return Err(MapError::UnsupportedSize);
            }
        }
        let new = to_pte_flags(flags).bits();
        // Мутация: переписать права листовых записей; адрес и тип памяти
        // (PWT/PCD/PAT) не трогаем — до 2026-12-09 protect сбрасывал WC/UC
        // в WB.
        for va in (virt.as_usize()..end).step_by(granule) {
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(va as u64));
            let idx = page_indices(page);
            let mut cur = self.root;
            for index in idx.iter().take(3) {
                // SAFETY: путь жив после предпроверки.
                let entry = unsafe { level_entry(cur, *index) };
                cur = entry.phys;
            }
            // SAFETY: PT валидна (предпроверка), пишет владелец AS.
            let i = usize::from(idx[3]);
            // SAFETY: as above.
            unsafe {
                let e = get(cur, i);
                set(cur, i, (e & ADDR_4K) | reprotect(e & !ADDR_4K, new));
            }
        }
        // Инвалидация: локальная + широковещательный shootdown-запрос
        // (как у `flush`; барьер — вызывающий, снаружи всех локов).
        self.flush(virt, len);
        Ok(())
    }

    /// п.10 (шаг 11): разрушение AS — учёт и возврат PT-кадров пулу
    /// (см. [`X86Vm::teardown`]).
    fn teardown(&mut self) -> usize {
        X86Vm::teardown(self)
    }
}

// ---------- Тесты (host): арена вместо физпамяти, см. test_support ----------

#[cfg(test)]
mod tests {
    use core::sync::atomic::Ordering;

    use super::*;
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
    /// смещением, unmap честно отказывается.
    #[test]
    fn huge_page_translate_reads_and_unmap_refuses() {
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
        assert_eq!(
            vm.unmap(VirtualAddress::new(base), KB4),
            Err(MapError::UnsupportedSize),
            "частично разорвать 2М-лист нельзя"
        );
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
            vm.unmap(VirtualAddress::new(base), KB4),
            Err(MapError::UnsupportedSize),
            "частично разорвать 1Г-лист нельзя"
        );
    }

    /// Флаги: отрицательная кодировка MemoryFlags <-> PTE, полный круг.
    #[test]
    fn pte_flags_conversion_roundtrip() {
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
}
