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
//! * kernel-стек — [`crate::kstack`] (16 КиБ, guard-страница снизу), как
//!   у модуля 0 и idle-стеков AP. Возврат — kill-путём: вершина стека
//!   кладётся в per-CPU слот, idle-континуация зовёт `kstack::free`.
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

use system_impl::syserr::SysError;
use system_impl::task::{TaskContextResources, TaskSpawnOps};
use system_types::traits::arch::Arch;
use system_types::traits::arch::TaskFrame as _;
use system_types::traits::vm::{MapError, PhysicalAddress, SystemPageAllocator};

/// Экземпляр шва: stateless, живёт статиком.
pub struct X86SpawnGlue;

/// Шов, подключаемый диспетчеру ядра (единая точка для `with_spawn`).
pub static GLUE: X86SpawnGlue = X86SpawnGlue;

impl TaskSpawnOps<arch_x86::X86_64> for X86SpawnGlue {
    fn alloc_context_resources(&self) -> Result<TaskContextResources, SysError> {
        let ks_top = crate::kstack::alloc().ok_or(SysError::Map(MapError::OutOfMemory))?;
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
        crate::kstack::free(res.kstack_top);
        // SAFETY: hhdm-объект статичен (init boot'а); ptr(0) — база HHDM,
        // чистое вычисление над указателем без разыменования.
        let hhdm_base = unsafe { arch_x86::state::hhdm().ptr(0) as usize };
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
