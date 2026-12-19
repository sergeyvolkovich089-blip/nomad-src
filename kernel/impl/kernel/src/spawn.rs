//! Arch-клей спавна контекстов для task-группы сисколлов
//! (`TASK_CTX_CREATE`, шаг 20): kernel-стек, XSAVE-кадр юзера и сборка
//! кадра контекста.
//!
//! Сисколл-слой (`system_impl::task`) арх-нейтрален и получает всё это
//! через шов [`TaskSpawnOps`] — как `UserCopy`/`TimerShim`. Этот модуль —
//! реализация шва для x86-64, подключаемая диспетчером ядра
//! (`dispatcher::core_syscall_impl`: `Syscall::with_spawn(&GLUE)`).
//!
//! # Источники ресурсов и симметрия с kill-путём
//!
//! * kernel-стек — пейджер ядра (`page_manager::ALLOCATOR`), 4 кадра
//!   (16 КиБ), как boot-спавн модуля 0 и idle-стеки AP. Возврат —
//!   kill-путём: `kill::defer_kstack_free` кладёт физ-базис в per-CPU
//!   слот, idle-континуация отдаёт блок пейджеру `free_block_at` —
//!   симметрично нашему `alloc_frames`.
//! * XSAVE-кадр юзера (И11) — пользовательский пул `USER_FRAMES`
//!   (`SystemPageAllocator`): бюджет списывается при выделении, kill
//!   возвращает scrub'ом и `free_range` (refund бюджета) — симметрично.
//!   Кадры выдаются обнулёнными (CWE-226).
//! * кадр контекста — `setup_entry(0, 0, 0)` (трамплин + rflags входа,
//!   ПОЛЬЗОВАТЕЛЬСКИХ РЕГИСТРОВ НЕТ: ядро ELF не парсит — вход/стек
//!   привезёт `TASK_CTX_REGS` до старта) + `set_kernel_stack` +
//!   `set_fpu_area`, ровно как boot-спавн (порядок важен: setup_entry
//!   затирает кадр целиком, стеки проставляются после).
//!
//! # Откат
//!
//! `free_context_resources` — только для отказа сисколла (спавн не
//! дошёл до реестра/капов). Контекст, уже вставший в реестр, умирает
//! kill-путём: он возвращает те же ресурсы сам.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use memory_allocator::page_manager::order::Order;

/// Dedicated kernel-stack VA arena (PML4 index 320, disjoint from HHDM at 273).
/// Each 32 KiB slot layout:
///   page 0: UNMAPPED GUARD PAGE (instant #PF on kernel stack overflow)
///   pages 1..5: 4 mapped RW+NX stack frames (16 KiB)
///   pages 5..8: unmapped padding
const KSTACK_ARENA_BASE: usize = 0xFFFF_A000_0000_0000;
const KSTACK_SLOT_BYTES: usize = 8 * 4096;
const KSTACK_SLOTS: usize = 512;
const KSTACK_PML4_IDX: usize = (KSTACK_ARENA_BASE >> 39) & 0x1FF;

const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_NO_EXECUTE: u64 = 1 << 63;
const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

static ARENA_READY: AtomicBool = AtomicBool::new(false);
static ARENA_PT_PHYS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
static ARENA_SLOT_PHYS: [AtomicUsize; KSTACK_SLOTS] = [const { AtomicUsize::new(0) }; KSTACK_SLOTS];

/// Initializes the kernel-stack guard-page arena in `kernel_cr3` (PML4[320])
/// and copies PML4[320] into any already-built boot module address spaces.
/// Must be called once at boot after `page_manager::ALLOCATOR` is up.
pub fn init_kstack_arena(kernel_cr3: u64, module_cr3s: &[u64]) -> bool {
    let Some(pager) = memory_allocator::page_manager::ALLOCATOR.get() else {
        return false;
    };
    let alloc_zero_table = || -> Option<u64> {
        let f = pager.alloc_frames(1).ok()?;
        let phys = f.phys() as u64;
        // SAFETY: freshly allocated 4 KiB frame, mapped via HHDM.
        unsafe { core::ptr::write_bytes(pager.virt(f.phys()), 0, 4096) };
        Some(phys)
    };
    let Some(pdpt_phys) = alloc_zero_table() else { return false; };
    let Some(pd_phys) = alloc_zero_table() else { return false; };
    let mut pts = [0u64; 8];
    for pt in &mut pts {
        let Some(p) = alloc_zero_table() else { return false; };
        *pt = p;
    }
    // SAFETY: kernel_cr3, pdpt, pd, pts are valid 4 KiB page-table frames in HHDM.
    unsafe {
        let pd = pager.virt(pd_phys as usize) as *mut u64;
        for (i, &pt_phys) in pts.iter().enumerate() {
            ARENA_PT_PHYS[i].store(pt_phys, Ordering::Release);
            *pd.add(i) = pt_phys | PTE_PRESENT | PTE_WRITABLE;
        }
        let pdpt = pager.virt(pdpt_phys as usize) as *mut u64;
        *pdpt.add(0) = pd_phys | PTE_PRESENT | PTE_WRITABLE;
        let pml4_entry = pdpt_phys | PTE_PRESENT | PTE_WRITABLE;
        let kpml4 = pager.virt((kernel_cr3 & PTE_ADDR_MASK) as usize) as *mut u64;
        *kpml4.add(KSTACK_PML4_IDX) = pml4_entry;
        for &mcr3 in module_cr3s {
            if mcr3 != 0 {
                let mpml4 = pager.virt((mcr3 & PTE_ADDR_MASK) as usize) as *mut u64;
                *mpml4.add(KSTACK_PML4_IDX) = pml4_entry;
            }
        }
    }
    ARENA_READY.store(true, Ordering::Release);
    true
}

fn invlpg_addr(va: usize) {
    // SAFETY: invlpg is a benign TLB invalidation on any canonical address.
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
}

/// Maps `KSTACK_FRAMES` contiguous physical frames at `phys` into a free
/// guarded arena slot (page 0 unmapped guard, pages 1..5 RW+NX). Returns `ks_top`.
pub fn alloc_guarded_kstack(phys: usize) -> Option<usize> {
    if !ARENA_READY.load(Ordering::Acquire) {
        return None;
    }
    let pager = memory_allocator::page_manager::ALLOCATOR.get()?;
    let slot = (0..KSTACK_SLOTS).find(|&i| {
        ARENA_SLOT_PHYS[i]
            .compare_exchange(0, phys, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    })?;
    let slot_base = KSTACK_ARENA_BASE + slot * KSTACK_SLOT_BYTES;
    let pt_idx = slot / 64; // 64 slots of 8 pages = 512 PTEs per PT
    let pte_base = (slot % 64) * 8;
    let pt_phys = ARENA_PT_PHYS[pt_idx].load(Ordering::Acquire) as usize;
    // SAFETY: exclusive ownership of `slot` via CAS above; PT is valid.
    unsafe {
        let pt = pager.virt(pt_phys) as *mut u64;
        // Page 0: explicit unmapped guard page.
        core::ptr::write_volatile(pt.add(pte_base), 0);
        invlpg_addr(slot_base);
        for p in 0..KSTACK_FRAMES {
            let frame_phys = (phys + (p << 12)) as u64;
            core::ptr::write_volatile(
                pt.add(pte_base + 1 + p),
                frame_phys | PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE,
            );
            invlpg_addr(slot_base + ((1 + p) << 12));
        }
    }
    Some(slot_base + ((1 + KSTACK_FRAMES) << 12))
}

/// Returns the physical base of a guarded kernel stack from its `top_vma`.
pub fn kstack_phys_of(top_vma: usize) -> Option<usize> {
    let off = top_vma.checked_sub(KSTACK_ARENA_BASE)?;
    let slot = off / KSTACK_SLOT_BYTES;
    if slot >= KSTACK_SLOTS {
        return None;
    }
    let phys = ARENA_SLOT_PHYS[slot].load(Ordering::Acquire);
    (phys != 0).then_some(phys)
}

/// Unmaps the guarded arena slot for `phys` and releases the slot.
/// Called from `kill::kstack_free_pending` after switching off the stack.
pub fn kstack_unmap_by_phys(phys: usize) {
    if !ARENA_READY.load(Ordering::Acquire) || phys == 0 {
        return;
    }
    let Some(pager) = memory_allocator::page_manager::ALLOCATOR.get() else {
        return;
    };
    let Some(slot) = (0..KSTACK_SLOTS).find(|&i| ARENA_SLOT_PHYS[i].load(Ordering::Acquire) == phys) else {
        return;
    };
    let slot_base = KSTACK_ARENA_BASE + slot * KSTACK_SLOT_BYTES;
    let pt_idx = slot / 64;
    let pte_base = (slot % 64) * 8;
    let pt_phys = ARENA_PT_PHYS[pt_idx].load(Ordering::Acquire) as usize;
    // SAFETY: stack is no longer active on any CPU; clearing its PTEs.
    unsafe {
        let pt = pager.virt(pt_phys) as *mut u64;
        for p in 0..KSTACK_FRAMES {
            core::ptr::write_volatile(pt.add(pte_base + 1 + p), 0);
        }
    }
    // Flush TLB across all CPUs before releasing the slot or returning the
    // physical frames to the page manager (a task may have run on another CPU
    // before dying here).
    arch_x86::tlb::broadcast_flush_kernel(slot_base, KSTACK_SLOT_BYTES);
    ARENA_SLOT_PHYS[slot].store(0, Ordering::Release);
}

use system_impl::syserr::SysError;
use system_impl::task::{TaskContextResources, TaskSpawnOps};
use system_types::traits::arch::Arch;
use system_types::traits::arch::TaskFrame as _;
use system_types::traits::vm::{MapError, PhysicalAddress, SystemPageAllocator};

/// Размер kernel-стека задачи в кадрах (16 КиБ) — тот же, что у boot-спавна
/// модуля 0, idle-стеков AP и возврата kill-пути (`kill::KSTACK_FRAMES`):
/// константы обязаны меняться вместе (тест сверяет).
pub(crate) const KSTACK_FRAMES: usize = 4;

/// Порядок блока kernel-стека: 2^2 = 4 кадра.
const KSTACK_ORDER: u8 = 2;

/// Экземпляр шва: stateless, живёт статиком.
pub struct X86SpawnGlue;

/// Шов, подключаемый диспетчеру ядра (единая точка для `with_spawn`).
pub static GLUE: X86SpawnGlue = X86SpawnGlue;

impl TaskSpawnOps<arch_x86::X86_64> for X86SpawnGlue {
    fn alloc_context_resources(&self) -> Result<TaskContextResources, SysError> {
        // Пейджер ядра поднят boot'ом до первого сисколла; None здесь —
        // ядру вообще нечем жить (честный UNAVAILABLE, не паника).
        let pager = memory_allocator::page_manager::ALLOCATOR
            .get()
            .ok_or(SysError::Unavailable)?;
        let ks = pager
            .alloc_frames(KSTACK_FRAMES)
            .map_err(|_| SysError::Map(MapError::OutOfMemory))?;
        let ks_top = alloc_guarded_kstack(ks.phys())
            .unwrap_or_else(|| (pager.virt(ks.phys()) as usize) + (KSTACK_FRAMES << 12));
        let fpu_area = match alloc_fpu_area() {
            Ok(area) => area,
            Err(error) => {
                self.free_context_resources(&TaskContextResources { kstack_top: ks_top, fpu_area: 0 });
                return Err(error);
            }
        };
        Ok(TaskContextResources {
            kstack_top: ks_top,
            fpu_area,
        })
    }

    fn setup_context_frame(
        &self,
        ctx: &mut <arch_x86::X86_64 as Arch>::Context,
        res: &TaskContextResources,
    ) {
        // Порядок boot-спавна: кадр (затирает всё) -> стек -> XSAVE.
        // Регистров юзера НЕТ (entry/rsp/tls — нули): вход в userspace —
        // trampoline, iretq из полей кадра, которые привезёт
        // TASK_CTX_REGS до старта (ядро ELF не парсит — загрузчик
        // юзерспейса знает вход). fs_base привяжет TASK_TLS (запись в
        // кадр, MSR пишут трамплин/эпилоги на входе).
        ctx.setup_entry(0, 0, 0);
        ctx.set_kernel_stack(res.kstack_top);
        if res.fpu_area != 0 {
            ctx.set_fpu_area(res.fpu_area);
        }
    }

    fn free_context_resources(&self, res: &TaskContextResources) {
        let Some(pager) = memory_allocator::page_manager::ALLOCATOR.get() else {
            return;
        };
        // SAFETY: hhdm-объект статичен (init boot'а); ptr(0) — база HHDM,
        // чистое вычисление над указателем без разыменования.
        let hhdm_base = unsafe { arch_x86::state::hhdm().ptr(0) as usize };
        // Guarded stacks have a separate virtual arena, outside HHDM.
        if let Ok(order) = Order::new(KSTACK_ORDER) {
            if let Some(phys) = kstack_phys_of(res.kstack_top) {
                kstack_unmap_by_phys(phys);
                let _ = pager.free_block_at(phys, order);
            } else if let Some(phys) = res.kstack_top
                .checked_sub(KSTACK_FRAMES << 12)
                .and_then(|base| base.checked_sub(hhdm_base))
                && phys & 0xFFF == 0
            {
                let _ = pager.free_block_at(phys, order);
            }
        }
        // XSAVE-кадр — в пользовательский пул: scrub (CWE-226) + free
        // (refund бюджета) — зеркально kill::free_fpu_frame.
        if res.fpu_area != 0
            && let Some(uf) = crate::boot::USER_FRAMES.get()
            && let Some(phys) = res.fpu_area.checked_sub(hhdm_base)
            && phys & 0xFFF == 0
        {
            let area = PhysicalAddress::new(phys);
            let order = arch_x86::fpu::frame_order() as usize;
            uf.scrub(area, order);
            let _ = uf.free_range(area, order);
        }
    }
}

/// Выделить XSAVE-кадр юзера (И11) из пользовательского пула.
///
/// 0 — FPU недоступен (`fpu::enabled()` false: юзерский FPU-код умрёт по
/// фолт-контракту, кадр не нужен) или пул ещё не поднят (страховка).
fn alloc_fpu_area() -> Result<usize, SysError> {
    if !arch_x86::fpu::enabled() {
        return Ok(0);
    }
    let Some(uf) = crate::boot::USER_FRAMES.get() else {
        return Ok(0);
    };
    let order = arch_x86::fpu::frame_order() as usize;
    let area = uf
        .alloc_range(order)
        .map_err(|_| SysError::Map(MapError::OutOfMemory))?;
    // Кадры пула выдаются обнулёнными (CWE-226: данные прошлого владельца
    // не доживают до xrstor'а нового). VMA — HHDM-вид кадра.
    // SAFETY: hhdm-объект статичен; ptr — чистое вычисление адреса по
    // физике, кадр покрыт HHDM.
    let vma = unsafe { arch_x86::state::hhdm().ptr(area.as_usize()) as usize };
    Ok(vma)
}

/// Сверка на компиляции: спавн и kill-путь обязаны согласиться о размере
/// kernel-стека (иначе kill вернёт пейджеру не тот базис). Тестов в этом
/// крейте нет (тестовый харнесс — host-куча; тесты шва с мок-клеем живут
/// в system_impl), поэтому контракт — const-ассерт.
const _: () = assert!(
    KSTACK_FRAMES == crate::kill::KSTACK_FRAMES,
    "spawn/kill: размер kernel-стека разошёлся — правь константы вместе"
);
const _: () = assert!(
    (1usize << KSTACK_ORDER) == KSTACK_FRAMES,
    "порядок блока не сходится к числу кадров"
);
