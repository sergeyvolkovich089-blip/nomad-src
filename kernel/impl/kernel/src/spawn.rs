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

use memory_allocator::page_manager::order::Order;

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
        let ks_top = (pager.virt(ks.phys()) as usize) + (KSTACK_FRAMES << 12);
        let fpu_area = alloc_fpu_area()?;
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
        // Kernel-стек — пейджеру ядра (базис = вершина − 16К).
        if res.kstack_top != 0
            && let Ok(order) = Order::new(KSTACK_ORDER)
            && let Some(phys) = res
                .kstack_top
                .checked_sub(KSTACK_FRAMES << 12)
                .and_then(|base| base.checked_sub(hhdm_base))
            && phys & 0xFFF == 0
        {
            let _ = pager.free_block_at(phys, order);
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
