//! Core<A> (п.3 + п.18 SMP): ядро-точка сисколла и диспетчер CPU.
//!
//! # Модель (seL4-стиль: «стек задачи — продолжение диспетчера», И8)
//!
//! * Вход сисколла (arch::syscall) уходит в CORE_HOOK → [`core_entry`]:
//!   naked-обёртка зовёт [`core_syscall_impl`]; при `Returned` — прыжок в
//!   эпилог (arch::syscall::syscall_epilogue) с rdi = ctx (И5-И7, вариант в).
//!   При `Blocked` — [`dispatch_until_switch`]: продолжение диспетчера
//!   исполняется НА kernel-стеке заблокированной задачи.
//! * [`dispatch_until_switch`] и [`idle_loop`] выбирают задачу
//!   (drain_wakes → pop_task — порядок И1), делают преамбулу (И1/И3/И4)
//!   и switch_to. КАЖДАЯ ветка заканчивается switch_to; возврат из него
//!   означает «эту задачу снова выбрали» — функция выходит, обёртка
//!   уводит в эпилог (результат SLEEP_WAIT уже в кадре, И4).
//! * idle — контекст CPU (boot-стек у BSP, отдельный idle-стек у AP)
//!   в per-CPU блоке: `PerCpu::idle_ctx`.
//!
//! # SMP (п.18)
//!
//! * Вся per-CPU динамика (текущая задача, DYING, idle-контекст) живёт
//!   в GS-блоке [`arch_x86::percpu`]; номер CPU — `percpu::current_cpu()`.
//! * Каждому CPU — свой `RunQueue` (общие арена+L1 кластера carbon);
//!   выбор идёт только из своей очереди (steal — внутри carbon).
//! * TSS.rsp0 = kernel-стек выбранной задачи (обновляется в
//!   [`dispatch_preamble`]); idle-континуация — idle-стек CPU. Прерывание
//!   из user кладёт кадр на стек задачи, из ядра — на текущий стек.
//! * Таймер-IRQ тикает на каждом CPU независимо (LAPIC per-CPU);
//!   будильники срабатывают на CPU-владельце кучи ALARMS (см. alarm.rs).
//!
//! # Инварианты (execution_contract, п.3)
//!
//! И1 слоты set_current/clear_current вокруг каждого свитча; И2 kind
//! трогает только ассемблер; И3 CR3 до switch_to (только при выборе
//! задачи; прямой путь Returned — CR3 не трогаем); И4 бейдж через
//! with_task_mut ДО switch_to, Task.wake_result не читаем; И9 (п.9,
//! шаг 10) put_prev ЖИВ: таймер-IRQ вытесняет по строго лучшему
//! кандидату ([`maybe_preempt`]); И12 ровно один current на CPU.
//! И11 (шаг 11): XSAVE-кадр юзера — РЕАЛИЗОВАН: ядро без SSE (таргет
//! x86_64-unknown-none) не трогает XMM на всём пути юзер→ядро→юзер,
//! поэтому кадр переключается ровно в трёх точках: выгрузка уходящей
//! при вытеснении/выборе из idle — в преамбуле ([`arch_x86::fpu::switch_out`]
//! по GS-слоту), выгрузка уходящей в Blocked — в начале
//! [`dispatch_until_switch`] (ДО clear_current — дальше GS-слот гаснет),
//! и загрузка приходящей ([`arch_x86::fpu::switch_in`] в преамбуле).
//! Прямой syscall-путь (Returned) и IRQ-разворот кадр не трогают —
//! задача возвращается к своим же регистрам.

use core::sync::atomic::{AtomicU64, Ordering};
use slotmap::Key as _;

use arch_x86::idt::PreemptFrame;
use arch_x86::syscall::{self, set_core_hook};
use arch_x86::{percpu, Context};

use system_types::traits::arch::{SyscallFrame, TaskFrame};
use system_types::traits::irq::CpuId;
use system_types::traits::vm::{SystemPageAllocator, VirtualMemory};
use system_impl::dispatch::{Syscall, SyscallCtx, SyscallFlow};
use system_types::task::{ProcessId, TaskId};
use task_manager::carbon_bridge::Popped;

use crate::boot::{
    fatal_err, FRAMES, NOTIFICATIONS, POOLS, PROCS, QUEUES, REGISTRY, SPACES, USER_FRAMES,
};

// ---------------------------------------------------------------------------
// Учёт нагрузки (2026-12-10): CPU_STATS и AS_CPU_TIME
// ---------------------------------------------------------------------------
//
// Каждый слот пишет только свой CPU (Relaxed); читатель — сисколл с
// любого ядра — видит снимок с точностью до одного отрезка.

const NCPU: usize = percpu::MAX_CPUS;
#[allow(clippy::declare_interior_mutable_const)]
const Z64: AtomicU64 = AtomicU64::new(0);
/// TSC первого входа CPU в idle-цикл (0 — ядро не стартовало).
static ONLINE_AT: [AtomicU64; NCPU] = [Z64; NCPU];
/// Накопленный простой (hlt) по ядрам, тики TSC.
static IDLE_TICKS: [AtomicU64; NCPU] = [Z64; NCPU];
/// Начало текущего hlt (0 — ядро не спит).
static HALT_SINCE: [AtomicU64; NCPU] = [Z64; NCPU];
/// Процесс, чья задача исполняется на ядре (ffi-ключ; 0 — никто), и
/// начало его отрезка.
static RUN_PROC: [AtomicU64; NCPU] = [Z64; NCPU];
static RUN_SINCE: [AtomicU64; NCPU] = [Z64; NCPU];

/// Смена исполняемого процесса на `cpu`: прошлый отрезок — в счёт
/// прошлого владельца (без лока ячейки, `ProcessTable::charge_cpu`).
fn account_switch(cpu: usize, next: Option<ProcessId>) {
    if cpu >= NCPU {
        return;
    }
    let now = arch_x86::regs::read_tsc();
    let prev = RUN_PROC[cpu].swap(next.map_or(0, |p| p.data().as_ffi()), Ordering::Relaxed);
    let since = RUN_SINCE[cpu].swap(now, Ordering::Relaxed);
    if prev != 0
        && let Some(procs) = PROCS.get()
    {
        let pid = ProcessId::from(slotmap::KeyData::from_ffi(prev));
        procs.charge_cpu(pid, now.saturating_sub(since));
    }
}

/// Шов `TimerShim::cpu_stats`: `(busy, idle)` ядра в тиках TSC;
/// `usize::MAX` — число стартовавших ядер.
pub fn cpu_stats(cpu: usize) -> Option<(u64, u64)> {
    if cpu == system_impl::abi::STATS_MEMORY {
        let frames = USER_FRAMES.get()?;
        return Some((frames.available() as u64, frames.total() as u64));
    }
    if cpu == usize::MAX {
        let n = ONLINE_AT.iter().filter(|t| t.load(Ordering::Relaxed) != 0).count();
        return Some((n as u64, 0));
    }
    let online = ONLINE_AT.get(cpu)?.load(Ordering::Relaxed);
    if online == 0 {
        return None;
    }
    let now = arch_x86::regs::read_tsc();
    let mut idle = IDLE_TICKS[cpu].load(Ordering::Relaxed);
    let halt = HALT_SINCE[cpu].load(Ordering::Relaxed);
    if halt != 0 {
        idle += now.saturating_sub(halt);
    }
    let total = now.saturating_sub(online);
    Some((total.saturating_sub(idle), idle.min(total)))
}

/// Номер текущего CPU (GS-блок). До включения GS (ранний boot) — 0
/// (контракт boot-цепочки: GS грузится до первого dispatch).
pub fn current_cpu() -> CpuId {
    CpuId::new(percpu::current_cpu() as u32)
}

/// Упаковка (TaskId, ProcessId) в u128 для GS-слота.
fn pack_task(t: Option<(TaskId, ProcessId)>) -> u128 {
    match t {
        None => 0,
        Some((t, p)) => ((p.data().as_ffi() as u128) << 64) | t.data().as_ffi() as u128,
    }
}

/// Распаковка (TaskId, ProcessId) из GS-слота.
fn unpack_task(v: u128) -> Option<(TaskId, ProcessId)> {
    if v == 0 {
        return None;
    }
    let tid = slotmap::KeyData::from_ffi(v as u64);
    let pid = slotmap::KeyData::from_ffi((v >> 64) as u64);
    match (TaskId::try_from(tid), ProcessId::try_from(pid)) {
        (Ok(t), Ok(p)) => Some((t, p)),
        _ => None,
    }
}

/// Текущая задача этого CPU: пишет диспетчер перед switch_to, читает
/// ядро-точка сисколла. None — idle (слоты сняты, И1/И12).
pub fn current_task() -> Option<(TaskId, ProcessId)> {
    let b = percpu::current();
    // SAFETY: слот этого CPU; читает владелец.
    unsafe { unpack_task(*b.current_task.get()) }
}

/// Записать текущую задачу этого CPU (диспетчер).
fn set_current_task(t: Option<(TaskId, ProcessId)>) {
    let b = percpu::current();
    // SAFETY: слот этого CPU; пишет владелец-диспетчер.
    unsafe { *b.current_task.get() = pack_task(t) };
}

/// Пометить жертву фолта этого CPU (fault-хук; kill исполнит
/// idle_loop ПОСЛЕ свитча — контекст задачи жив на момент switch_to).
pub fn mark_dying(tid: TaskId, pid: ProcessId) {
    let b = percpu::current();
    // SAFETY: слот этого CPU; пишет fault-хук на этом CPU.
    unsafe { *b.dying_task.get() = pack_task(Some((tid, pid))) };
}

/// Забрать жертву фолта (idle_loop после свитча).
pub fn take_dying() -> Option<(TaskId, ProcessId)> {
    let b = percpu::current();
    // SAFETY: слот этого CPU.
    unsafe { unpack_task(core::mem::replace(&mut *b.dying_task.get(), 0)) }
}

/// Idle-контекст этого CPU (`*mut Context` в GS-блоке; boot пишет до
/// первого dispatch).
pub(crate) fn idle_ctx() -> *mut Context {
    let b = percpu::current();
    // SAFETY: поле пишет boot/ap_init этого CPU; читает диспетчер.
    unsafe { *b.idle_ctx.get() as *mut Context }
}

/// Подключить ядро-точку (вызвать из boot-цепочки ДО enable_syscalls).
pub fn install_hook() {
    // SAFETY: один вызов из boot-цепочки, до включения LSTAR.
    unsafe {
        set_core_hook(core_entry as *const ());
    }
}

/// Ядро-точка сисколла: rdi = ctx, стек = kernel-стек задачи (И8).
/// Returned — эпилог (rdi восстановлен, И5-И7); Blocked — диспетчер,
/// возврат сюда = задачу снова выбрали → в эпилог (rax = бейдж).
#[unsafe(naked)]
unsafe extern "sysv64" fn core_entry(_ctx: *mut Context) -> ! {
    core::arch::naked_asm!(
        "push rdi", // ctx: rdi/rcx caller-saved — impl их испортит
        "call {impl}",
        "pop rdi", // И5-И7 (в): rdi := ctx независимо от impl
        "jmp {epilogue}",
        impl = sym core_syscall_impl,
        epilogue = sym arch_x86::syscall::syscall_epilogue,
    );
}

/// Точка возобновления IPC. switch_to передаёт ctx в RCX и
/// устанавливает RSP на верх ядерного стека задачи.
#[unsafe(naked)]
unsafe extern "sysv64" fn restart_ipc_entry() -> ! {
    core::arch::naked_asm!(
        "cli",
        "mov rdi, rcx",
        "sub rsp, 16",
        "mov [rsp], rdi",
        "call {restart}",
        "mov rdi, [rsp]",
        "jmp {epilogue}",
        restart = sym restart_ipc_impl,
        epilogue = sym arch_x86::syscall::syscall_epilogue,
    );
}

unsafe extern "sysv64" fn restart_ipc_impl(ctx: *mut Context) {
    let Some((tid, _)) = current_task() else {
        crate::boot::panic_print("PANIC: IPC restart without current task");
    };
    take_restart_flag(current_cpu(), tid);
    // SAFETY: диспетчер установил слоты и адресное пространство задачи.
    unsafe { core_syscall_impl(ctx) };
}

/// Тело ядро-точки: исполнить ОДИН сисколл. Вернётся только при Returned.
///
/// # Safety
/// ctx — адрес, выставленный диспетчером (И1); слоты живы; мы на
/// kernel-стеке этой задачи.
unsafe extern "sysv64" fn core_syscall_impl(ctx: *mut Context) {
    let Some((tid, pid)) = current_task() else {
        crate::boot::panic_print("PANIC: syscall: CURRENT пуст — слоты не выставлены (И1)\n");
    };
    let cpu = current_cpu();
    // Точка подтверждения shootdown (правка 2026-12-07): тело сисколла
    // идёт с IF=0, IPI сюда не доходит — применить запрос здесь, чтобы
    // кадры в карантине не ждали прерывания.
    arch_x86::tlb::quiesce();
    let mut sc = Syscall::new(
        PROCS.get().unwrap(),
        REGISTRY.get().unwrap(),
        NOTIFICATIONS.get().unwrap(),
        FRAMES.get().unwrap(),
        POOLS.get().unwrap(),
        SPACES.get().unwrap(),
        USER_FRAMES.get().unwrap() as &dyn SystemPageAllocator,
        crate::boot::UNMAP.get().unwrap(),
        crate::boot::CHANNELS.get().unwrap(),
    );
    // DMA-группа: если VT-d поднялся — диспетчер получает шов; иначе
    // группа отвечает DMA_NO_IOMMU (платформа без IOMMU легальна).
    if let Some(dma) = crate::boot::DMA.get() {
        sc = sc.with_dma(dma);
    }
    // Таймер-шов (п.8): таймаут-сны SLEEP_WAIT. Без LAPIC (нет в
    // bootinfo) — шва нет: FOREVER-сны работают, дедлайны отклоняются.
    if let Some(ts) = crate::boot::TIMER_SHIM_REF.get() {
        sc = sc.with_timer(ts);
    }
    // Шов маршрутизации GSI (шаг 25, IRQ_AFFINITY): IO-APIC с
    // переводом логического CPU в APIC ID. Без IO-APIC — шва нет:
    // GSI-аффинность отвечает UNAVAILABLE (MSI — через мост DMA).
    if let Some(router) = crate::boot::IRQ_ROUTER.get() {
        sc = sc.with_irq_route(*router);
    }
    // v3 (п.19): таблица ресурсов + шов копии в user-память —
    // BOOT_INFO_QUERY. Оба шова живут со времён boot (статические).
    if let Some(res) = crate::boot::RES_TABLE.get() {
        sc = sc.with_boot(res);
    }
    if let Some(caps) = crate::boot::BOOT_CAPS.get() {
        sc = sc.with_boot_caps(caps);
    }
    if let Some(regions) = crate::boot::PHYSICAL_REGIONS.get() {
        sc = sc.with_resource_claims(&crate::boot::RESOURCE_CLAIMS, regions);
    }
    sc = sc.with_usercopy(&arch_x86::usercopy::USER_COPY);
    sc = sc.with_port_io(&arch_x86::ioport::PORT_IO);
    // CSPRNG (2026-12-08): статик, засевается на boot (RDSEED/RDRAND);
    // без аппаратного источника — после RANDOM_ADD драйвера virtio-rng.
    sc = sc.with_random(&crate::boot::RANDOM);
    // Спавн-клей task-группы (TASK_CTX_CREATE): kernel-стек из пейджера
    // ядра, XSAVE-кадр из пользовательского пула, кадр контекста x86-64
    // (регистров не несёт — их привезёт TASK_CTX_REGS). Шов статичен и
    // stateless — подключается всегда (диспетчер один).
    sc = sc.with_spawn(&crate::spawn::GLUE).with_process_teardown(crate::kill::retire_idle_process);
    // Реестр TCB (шаг 20): программы для task-группы (TASK_CREATE).
    // Статик boot'а — подключается всегда; для симметрии с швами
    // диспетчер делает это условно (ранний syscall до call_once —
    // группа ответит UNAVAILABLE, не паникой).
    if let Some(tcbs) = crate::boot::TCBS.get() {
        sc = sc.with_tcbs(tcbs);
    }
    // Реестр групп задач (шаг 22): контейнеры процессов с квотами —
    // сисколлы TASK_GROUP_* и точки зарядки MEM/WORKERS/TCBS/PROCS/
    // CHANNELS. Ранний syscall до call_once — группа ответит
    // UNAVAILABLE, не паникой.
    sc = sc.with_groups(crate::boot::TASK_GROUPS.get());
    let sctx = SyscallCtx {
        cpu,
        task: tid,
        proc: pid,
        _marker: core::marker::PhantomData,
    };
    // Смоук-DMA-трассировка: syntheticInit печатает только итоговый
    // err/hlt; здесь видно номер сисколла и код ошибки (диагностика
    // полевых испытаний IOMMU — включена до стабильного IRQ-пути).
    // Номер берём ДО dispatch: set_syscall_result пишет результат в
    // user_rax — то же поле, что и номер.
    // 2026-12-09: per-syscall trace only with the `syscall-trace`
    // feature (serial is synchronous — every syscall paid a format and a
    // UART drain). Release kernels skip the whole block.
    let dma_trace_no = if !cfg!(feature = "syscall-trace") {
        None
    } else {
        let n = unsafe { (*ctx).syscall_number() };
        if (48..=52).contains(&n) {
            let args = unsafe { (*ctx).syscall_args() };
            crate::boot::trace(&alloc::format!("dma: sys={n} args={args:?}"));
            Some(n)
        } else if (32..=34).contains(&n) {
            // Полигон 2026-12-06: трасса MEM_ALLOC/MEM_MAP/MEM_UNMAP —
            // разводка паники drv-net (misaligned write_bytes: где именно
            // лёг slab-рун в окне).
            let args = unsafe { (*ctx).syscall_args() };
            crate::boot::trace(&alloc::format!("mem: sys={n} args={args:?}"));
            Some(n)
        } else if (16..=21).contains(&n) {
            let args = unsafe { (*ctx).syscall_args() };
            crate::boot::trace(&alloc::format!("slp: sys={n} args={args:?}"));
            Some(n)
        } else if (system_impl::abi::SYS_IPC_CHANNEL_CREATE
            ..=system_impl::abi::SYS_IPC_CHANNEL_CLOSE)
            .contains(&n)
            || (system_impl::abi::SYS_IPC_UPCALL_REGISTER
                ..=system_impl::abi::SYS_IPC_WORKER_RETURN)
                .contains(&n)
        {
            // Шаг 23: в трассу попадает и донат-полоса 13..=15 (урок
            // полевых DMA-испытаний: трансформацию видно сразу).
            // Полигон 2026-12-05: badge задачи в трейсе — кто именно
            // шлёт (разводка сессий demo/fs/disk по хендлам капов).
            let args = unsafe { (*ctx).syscall_args() };
            let tid = match current_task() {
                Some((t, _)) => alloc::format!("{t:?}"),
                None => alloc::format!("?"),
            };
            crate::boot::trace(&alloc::format!(
                "ipc: sys={n} t={tid} args={args:?}"
            ));
            Some(n)
        } else {
            None
        }
    };
    // Resched hint (2026-12-09): taken under the same queue lock the
    // syscall body used for its wakes — no extra lock on the hot path.
    let mut resched;
    // Номер — до dispatch: результат ляжет в тот же rax.
    // SAFETY: ctx — кадр текущей задачи.
    let number = unsafe { (*ctx).syscall_number() };
    let mut flow = {
        let mut q = queue_lock();
        let f = sc.dispatch(&sctx, unsafe { &mut *ctx }, &mut q);
        resched = q.take_resched();
        f
    };
    if number == system_impl::abi::SYS_IPC_WORKER_DONATE
        || number == system_impl::abi::SYS_IPC_WORKER_RETURN
    {
        refresh_current(cpu, tid);
    }
    if let Some(n) = dma_trace_no {
        let r = unsafe { (*ctx).user_rax };
        let tag = if (48..=52).contains(&n) {
            "dma"
        } else if (32..=34).contains(&n) {
            "mem"
        } else if (16..=21).contains(&n) {
            "slp"
        } else {
            "ipc"
        };
        crate::boot::trace(&alloc::format!("{tag}: sys={n} -> rax={r:#x}"));
    }
    // Шаг 15 (IPC): blocked-restart. Припаркованный IPC_SEND/RECV пометил
    // задачу restart_syscall ДО парковки; преамбула диспетчера при
    // пробуждении кадр НЕ затёрла (номер/аргументы живы). Мы вернулись с
    // чужого свитча — переисполняем ВЕСЬ сисколл с тем же кадром: цикл
    // дожимается до Returned (успех/ошибка) либо новой парковки.
    while flow == SyscallFlow::Blocked {
        unsafe { dispatch_until_switch(cpu, ctx) };
        if take_restart_flag(cpu, tid) {
            let mut q = queue_lock();
            flow = sc.dispatch(&sctx, unsafe { &mut *ctx }, &mut q);
            resched = q.take_resched();
        } else {
            break; // чистое пробуждение (SLEEP_WAIT): бейдж уже в кадре (И4)
        }
    }

    // TASK_EXIT (п.7): задача пометила себя умирающей — kill до возврата в юзер. Слоты ещё живы (текущая задача).
    // Полигон 2026-12-05: слот PER-CPU (глобальный флаг был SMP-гонкой:
    // чужой диспетчер забирал пометку и убивал СВОЮ задачу).
    if let Some(status) = system_impl::exit_flow::take_on(cpu.as_u32() as usize) {
        let cur = take_current_task();
        if let Some((tid, pid)) = cur {
            let kctx = crate::kill::KillCtx {
                cpu,
                task: tid,
                proc: pid,
            };
            crate::kill::kill_task(
                &kctx,
                REGISTRY.get().unwrap(),
                NOTIFICATIONS.get().unwrap(),
                &mut queue_lock(),
            );
            ktrace!(
                "core: task exit (status={status}) — kill"
            );
            // Задача мертва: продолжение — idle-континуация (её стек
            // больше не исполняется; возврат kernel-стека и XSAVE-кадра —
            // kill-путь п.10/И11, отложенно-инлайн).
            // SAFETY: мы на стеке умершей задачи (его возврат отложен до
            // idle-цикла), IF=0; к её записи больше не обращаемся.
            unsafe { idle_from_dead() };
        }
    }

    // ---------- Шаг 24: безопасные точки текущей задачи ----------
    // Каждая безопасная точка обязательна ДО возврата в юзер: кадр и
    // стек задачи принадлежат этому CPU, приговор/отзыв исполняет
    // только он (TASK_KILL/WORKER_RECALL с чужих ядер — только пометка).

    // Казни чужих НЕ-исполняющихся жертв (kill-очередь: TASK_KILL/
    // TASK_GROUP_KILL/TASK_RESUME-KILL). Наш собственный кадр не тронут.
    drain_kills(cpu);

    // Приговор себе (TASK_KILL из чужого ядра или по себе): тот же
    // путь, что TASK_EXIT.
    if let Some((tid, pid)) = current_task() {
        let mut kill_me = false;
        let _ = REGISTRY.get().unwrap().with_task_mut(cpu, tid, |rec| {
            kill_me = rec.task.kill_pending;
        });
        if kill_me {
            let _ = take_current_task();
            let kctx = crate::kill::KillCtx {
                cpu,
                task: tid,
                proc: pid,
            };
            crate::kill::kill_task(
                &kctx,
                REGISTRY.get().unwrap(),
                NOTIFICATIONS.get().unwrap(),
                &mut queue_lock(),
            );
            crate::boot::trace("core: task kill (safe-point) — kill");
            // SAFETY: как у TASK_EXIT — мы на стеке умершей задачи.
            unsafe { idle_from_dead() };
        }

        // Отзыв воркера (WORKER_RECALL): снять верхнюю ступень доната —
        // снимок кадра возвращается, заём возмещается, CR3 — к процессу
        // предыдущего уровня. Возврат в юзер — точкой доната (rax = 0,
        // как успешный WORKER_DONATE).
        let mut recall_me = false;
        let _ = REGISTRY.get().unwrap().with_task_mut(cpu, tid, |rec| {
            recall_me = rec.task.recall_pending;
        });
        if recall_me {
            execute_recall(cpu, tid);
        }
    }

    // TASK_YIELD (шаг 24): добровольная сдача кванта — то же
    // продолжение, что у заблокированной задачи (результат уже в кадре).
    let yielded = system_impl::yield_flow::take_on(cpu.as_u32() as usize);
    if !yielded && resched {
        // SAFETY: ctx — контекст текущей задачи этого CPU (И8/И12).
        unsafe { preempt_at_syscall_exit(cpu, ctx) };
    }
    if yielded {
        // Полигон 2026-12-06: сдающая задача — Running, не Blocked: без
        // возврата в очередь (как у maybe_preempt) выбор её не видит и
        // она теряется навсегда — её никто не разбудит (authrem после
        // первого POLL→YIELD не исполнялся ни разу). put_prev:
        // Running → Ready; если лучше никого нет, выбор вернёт нас же
        // (ветка `next == ctx` в dispatch_until_switch).
        let requeued = match current_task() {
            Some((tid, _)) => queue_lock()
                .put_prev(REGISTRY.get().unwrap(), cpu, tid)
                .is_ok(),
            None => false,
        };
        if requeued {
            // SAFETY: ctx — контекст текущей задачи этого CPU (И8/И12):
            // уходим выбором, вернёмся выбранными.
            unsafe {
                seal_syscall_frame(ctx);
                dispatch_until_switch(cpu, ctx);
            }
        }
        // Иначе состояние изменилось под нами (kill/PI) — сдача
        // пропускается, задача продолжает свой квант (как отказ
        // put_prev в maybe_preempt).
    }

    // PLAN 5.3: последняя безопасная точка — UPCALL_RETURN (кадр уже
    // переписан) или доставка толчка. Оба случая уходят в
    // iretq-эпилог: sysret не умеет произвольные rcx/r11.
    if let Some((tid, _)) = current_task() {
        if kick_ready_of(cpu, tid) {
            // SAFETY: ctx — живой кадр текущей задачи этого CPU.
            unsafe { deliver_into_ctx(cpu, tid, ctx) };
        }
        // SAFETY: как выше; полный кадр (tag=1) уходит только iretq,
        // мы на kernel-стеке задачи.
        unsafe {
            if (*ctx).frame_tag == 1 {
                syscall::iretq_epilogue(ctx);
            }
        }
    }

    // Старый единичный blocked-путь поглощён restart-циклом выше: он
    // уже вызвал dispatch_until_switch при Blocked и дожал рестарт.
}

// ---------- PLAN 5.3: доставка исключений/толчков (upcall) ----------

fn preempt_frame_regs(f: &PreemptFrame) -> system_types::upcall::UserRegs {
    system_types::upcall::UserRegs {
        rax: f.rax, rcx: f.rcx, rdx: f.rdx, rbx: f.rbx, rbp: f.rbp, rsi: f.rsi,
        rdi: f.rdi, r8: f.r8, r9: f.r9, r10: f.r10, r11: f.r11, r12: f.r12,
        r13: f.r13, r14: f.r14, r15: f.r15, rip: f.rip, rsp: f.rsp, rflags: f.rflags,
    }
}

fn write_preempt_frame(f: &mut PreemptFrame, r: &system_types::upcall::UserRegs) {
    f.rax = r.rax; f.rcx = r.rcx; f.rdx = r.rdx; f.rbx = r.rbx; f.rbp = r.rbp;
    f.rsi = r.rsi; f.rdi = r.rdi; f.r8 = r.r8; f.r9 = r.r9; f.r10 = r.r10;
    f.r11 = r.r11; f.r12 = r.r12; f.r13 = r.r13; f.r14 = r.r14; f.r15 = r.r15;
    f.rip = r.rip; f.rsp = r.rsp; f.rflags = r.rflags;
}

/// Войти в upcall потока: решение — под локом реестра, кадр на
/// пользовательском стеке — вне лока (копия fault-safe). `sync` —
/// синхронный фолт `(fault_addr, reason)`; без него — толчок. `None` —
/// входить нельзя/нечего или кадр не записался: фолт идёт прежним путём
/// (fault-bind/kill), а толчок ОСТАЁТСЯ ожидающим (2026-12-12, PLAN
/// 5.3: неудачная запись кадра больше не съедает его — следующий выход
/// из сисколла/тик/выбор повторит попытку).
fn deliver(
    cpu: CpuId,
    tid: TaskId,
    regs: &system_types::upcall::UserRegs,
    sync: Option<(u64, u64)>,
) -> Option<system_types::upcall::UserRegs> {
    use system_types::upcall::{build_frame, REASON_KICK};
    let reg = REGISTRY.get()?;
    let mut cfg = None;
    let mut owner = None;
    let _ = reg.with_task_mut(cpu, tid, |rec| {
        let t = &mut rec.task;
        owner = Some(t.owner);
        if sync.is_some() {
            if t.upcall_open() {
                cfg = Some(t.upcall);
            }
        } else if t.kick_ready() {
            t.kick_pending = false;
            cfg = Some(t.upcall);
        }
    });
    let cfg = cfg?;
    let (fault_addr, reason) = sync.unwrap_or((0, REASON_KICK));
    // Вход открыт — блокировки не было: её вернёт UPCALL_RETURN.
    let built = build_frame(
        &cfg, regs, fault_addr, reason, false, &arch_x86::usercopy::USER_COPY,
        |range| {
            if let Some(pid) = owner {
                let page = system_types::traits::vm::PageSize::Kb4.bytes();
                let first = range.start & !(page - 1);
                for va in (first..range.end).step_by(page) {
                    let _ = demand_commit_in(pid, va as u64, 1 << 1);
                }
            }
        },
    );
    let Some(d) = built else {
        if sync.is_none() {
            // The frame write failed (a transient stack fault, a bad
            // rsp): put the kick BACK — the next syscall exit, tick or
            // dispatcher pick retries it. A lost kick would strand the
            // signal forever (the latch is the only queue there is).
            let _ = reg.with_task_mut(cpu, tid, |rec| rec.task.kick_pending = true);
        }
        crate::boot::trace(&alloc::format!(
            "upcall: кадр (причина {reason:#x}) не записан (стек потока) — {}",
            if sync.is_some() { "прежний путь" } else { "толчок отложен" }
        ));
        return None;
    };
    let _ = reg.with_task_mut(cpu, tid, |rec| rec.task.upcall_blocked = true);
    Some(d.regs)
}

/// Коммит страницы резерва по #PF (PLAN 5.4): хук `idt::set_demand_hook`.
/// `errcode` — код #PF (бит 1 — запись, бит 4 — выборка инструкции).
/// IF=0 (шлюз прерывания), локов не держим — тот же контекст, что тело
/// сисколла.
pub(crate) fn demand_commit(cr2: u64, errcode: u64) -> bool {
    let Some((_, pid)) = current_task() else { return false };
    demand_commit_in(pid, cr2, errcode)
}

/// [`demand_commit`] в процессе `pid` (upcall-путь: CURRENT на выборе
/// диспетчера может ещё не указывать на задачу — процесс берётся из её
/// записи).
fn demand_commit_in(pid: ProcessId, cr2: u64, errcode: u64) -> bool {
    let (Some(procs), Some(reg), Some(nt), Some(frames), Some(pools), Some(spaces), Some(pages), Some(unmap), Some(channels)) = (
        PROCS.get(),
        REGISTRY.get(),
        NOTIFICATIONS.get(),
        FRAMES.get(),
        POOLS.get(),
        SPACES.get(),
        USER_FRAMES.get(),
        crate::boot::UNMAP.get(),
        crate::boot::CHANNELS.get(),
    ) else {
        return false;
    };
    let sc = Syscall::new(procs, reg, nt, frames, pools, spaces, pages as &dyn SystemPageAllocator, unmap, channels)
        .with_groups(crate::boot::TASK_GROUPS.get());
    sc.commit_reserved(pid, cr2 as usize, errcode & (1 << 1) != 0, errcode & (1 << 4) != 0)
}

/// Доставка ожидающего толчка в уже собранные `regs`.
fn deliver_pending(
    cpu: CpuId,
    tid: TaskId,
    regs: &system_types::upcall::UserRegs,
) -> Option<system_types::upcall::UserRegs> {
    deliver(cpu, tid, regs, None)
}

/// Синхронный фолт → upcall потока (`on_user_fault`).
pub(crate) fn deliver_sync_fault(
    cpu: CpuId,
    tid: TaskId,
    regs: &system_types::upcall::UserRegs,
    vector: u32,
    errcode: u64,
    cr2: u64,
) -> Option<system_types::upcall::UserRegs> {
    let fault_addr = if vector == 14 { cr2 } else { 0 };
    let reason = (vector as u64) | (errcode << 32);
    deliver(cpu, tid, regs, Some((fault_addr, reason)))
}

fn kick_ready_of(cpu: CpuId, tid: TaskId) -> bool {
    let mut ready = false;
    let _ = REGISTRY.get().unwrap().with_task_mut(cpu, tid, |rec| {
        ready = rec.task.kick_ready();
    });
    ready
}

/// Доставить толчок в СОХРАНЁННЫЙ кадр задачи: выход из
/// сисколла и выбор диспетчера. Вызывать вне локов, с CR3 задачи.
/// `store_user_regs` ставит `frame_tag = 1` — маршрут iretq.
///
/// # Safety
/// ctx — живой кадр задачи `tid`, её выбрал/исполняет этот CPU.
unsafe fn deliver_into_ctx(cpu: CpuId, tid: TaskId, ctx: *mut Context) {
    // SAFETY: контракт.
    let regs = unsafe { (*ctx).load_user_regs() };
    if let Some(new) = deliver_pending(cpu, tid, &regs) {
        // SAFETY: контракт; других писателей кадра нет.
        unsafe { (*ctx).store_user_regs(&new) };
    }
}

/// Результат сисколла в кадре окончателен, а задача сейчас уйдёт через
/// планировщик: сделать кадр полным (tag=1). Возобновление — `resume_stub`
/// (в Rust-кадр свитч НЕ возвращается), и преамбула tag=0 записала бы
/// поверх rax бейдж; полный кадр она не трогает.
///
/// # Safety
/// ctx — кадр текущей задачи этого CPU.
unsafe fn seal_syscall_frame(ctx: *mut Context) {
    // SAFETY: контракт.
    unsafe {
        let regs = (*ctx).load_user_regs();
        (*ctx).store_user_regs(&regs);
    }
}

/// Стек донатов текущей задачи изменился: слот CURRENT обязан назвать
/// новый эффективный процесс — по нему сисколлы выбирают таблицу капов.
/// Иначе код приёмника работал бы с правами донора (и наоборот).
fn refresh_current(cpu: CpuId, tid: TaskId) {
    let mut eff = None;
    let _ = REGISTRY.get().unwrap().with_task_mut(cpu, tid, |rec| {
        eff = Some(rec.task.effective_proc());
    });
    if let Some(eff) = eff {
        set_current_task(Some((tid, eff)));
    }
}

/// Шаг 24 (WORKER_RECALL): исполнить отзыв в безопасной точке — снять
/// верхнюю ступень стека донатов воркера (снимок кадра возвращается в
/// запись, заём группы приёмника возмещается, CR3 — к процессу
/// предыдущего уровня). Возврат — была ли снята ступень.
fn execute_recall(cpu: CpuId, tid: TaskId) -> bool {
    let reg = REGISTRY.get().unwrap();
    let mut popped: Option<(ProcessId, ProcessId)> = None;
    let _ = reg.with_task_mut(cpu, tid, |rec| {
        // Отметка снимается всегда: без ступени (воркер вернулся сам)
        // отзывать нечего, а висящая отменила бы СЛЕДУЮЩИЙ донат.
        if core::mem::take(&mut rec.task.recall_pending) {
            if let Some(frame) = rec.task.donations.pop() {
                rec.task.ctx.restore_user_snapshot(&frame.saved);
                // rax = 0: отзыв для донора неотличим от успешного
                // завершения WORKER_DONATE (SysV: код после call-site).
                rec.task.ctx.set_syscall_result(0);
                popped = Some((frame.from_proc, frame.target_proc));
            }
        }
    });
    let Some((from_proc, target_proc)) = popped else {
        return false;
    };
    // Заём — группе приёмника ступени (как WORKER_RETURN).
    if let (Some(procs), Some(groups)) =
        (crate::boot::PROCS.get(), crate::boot::TASK_GROUPS.get())
    {
        if let Ok(Some(g)) = procs.with_process_ref(target_proc, |p| p.group()) {
            groups.refund(g, system_types::task_group::TG_QUOTA_LOANS, 1);
        }
    }
    // CR3 — к процессу предыдущего уровня (донат-воркер возвращается в
    // AS донора; преамбулы следующих выборов подтвердят по effective_proc).
    if let Some(procs) = crate::boot::PROCS.get() {
        let _ = procs.with_process(from_proc, |p| p.vm().set_as_current());
    }
    refresh_current(cpu, tid);
    // «Задача» приёмника убывает: процесс, который держался донатом,
    // разбирается (аудит 2026-12-19) — после смены CR3, как WORKER_RETURN.
    if let Some(nt) = crate::boot::NOTIFICATIONS.get() {
        crate::kill::donation_task_dec(target_proc, cpu, reg, nt, &mut queue_lock());
    }
    ktrace!(
        "core: recall воркера {:?} — ступень снята, CR3 к {:?}",
        tid, from_proc
    );
    true
}

/// Прочитать и снять флаг рестарта сисколла задачи (шаг 15, IPC).
/// `true` — задача припаркована IPC-путём и после пробуждения обязана
/// переисполнить сисколл с тем же кадром (номер/аргументы не затёрты).
fn take_restart_flag(cpu: CpuId, tid: TaskId) -> bool {
    let reg = REGISTRY.get().unwrap();
    let mut flag = false;
    let _ = reg.with_task_mut(cpu, tid, |rec| {
        flag = rec.task.restart_syscall;
        rec.task.restart_syscall = false;
    });
    flag
}

/// Забрать текущую задачу этого CPU (снять слот).
fn take_current_task() -> Option<(TaskId, ProcessId)> {
    let t = current_task();
    set_current_task(None);
    t
}

/// Захват локом своей очереди (per-CPU RunQueue за Mutex).
fn queue_lock() -> ksync::MutexGuard<'static, task_manager::carbon_bridge::RunQueue> {
    let q = QUEUES.get().expect("QUEUES не инициализирована");
    q[current_cpu().as_u32() as usize].lock()
}

/// Исполнить казни из kill-очереди. Жертва, чей CPU ещё на её стеке,
/// ждётся здесь: до свитча ему остались микросекунды, а сам он ничего
/// не ждёт от нас, кроме подтверждения shootdown.
fn drain_kills(cpu: CpuId) {
    let (reg, nt) = (REGISTRY.get().unwrap(), NOTIFICATIONS.get().unwrap());
    loop {
        let left = crate::kill::drain_pending(cpu, reg, nt, &mut queue_lock());
        if !left {
            return;
        }
        arch_x86::tlb::quiesce();
        core::hint::spin_loop();
    }
}

/// Возврат на idle-стек этого CPU. Idle-цикл запускается с начала,
/// поэтому сбрасываем и RIP, и RSP: сохранённый RSP указывает внутрь
/// старого кадра, который больше не будет развёрнут.
///
/// # Safety
/// `ctx` — живой контекст текущей задачи, idle-контекст принадлежит
/// этому CPU, прерывания выключены.
unsafe fn switch_to_idle(ctx: *mut Context, cpu: CpuId) {
    // SAFETY: оба контекста и их стеки принадлежат этому CPU.
    unsafe {
        let idle = &mut *idle_ctx();
        idle.setup_kernel_continuation(
            idle_entry as *const () as usize,
            crate::boot::idle_stack_of(cpu),
        );
        (*ctx).switch_to(idle);
    }
}

/// Диспетчер до ближайшего свитча. Каждая ветка — switch_to; «возврат»
/// из switch_to = ЭТУ задачу снова выбрали (преамбула сделана выбравшим).
///
/// # Safety
/// ctx — контекст заблокированной задачи этого CPU (И8/И12).
unsafe fn dispatch_until_switch(cpu: CpuId, ctx: *mut Context) {
    let reg = REGISTRY.get().unwrap();
    let nt = NOTIFICATIONS.get().unwrap();
    // И11: XSAVE уходящей — ДО снятия слотов: ниже clear_current гасит
    // GS-ctx, и преамбула выбравшей задачи уже не увидит этот кадр.
    // Регистры XMM — всё ещё юзерские значения ЭТОЙ задачи (ядро без
    // SSE их не трогало с момента входа в syscall).
    // SAFETY: ctx — кадр этой (уходящей в Blocked) задачи этого CPU.
    unsafe { arch_x86::fpu::switch_out(&mut *ctx) };
    // Однократный выбор: обе ветви заканчиваются switch_to, «возврат» из
    // которого = ЭТУ задачу снова выбрали (зацикливаться некому — idle
    // крутится в idle_loop, И8/И12).
    // И1/И12: слоты сняты на время выбора.
    syscall::clear_current();
    set_current_task(None);

    let popped = {
        let mut q = queue_lock();
        let p = pick_with_wakes(reg, nt, cpu, &mut q);
        drop(q);
        p
    };

    if let Some(p) = popped {
        let next = dispatch_preamble(cpu, p);
        // Если пробуждение уже вернуло эту же задачу в очередь, её
        // активный кадр остаётся на стеке. switch_to затёр бы точку рестарта.
        if next == ctx {
            return;
        }
        // SAFETY: оба кадра этого CPU; стеки валидны (контракт трейта).
        unsafe { (*ctx).switch_to(&mut *next) };
        // Нас снова выбрали (Running, слоты выставлены выбравшим, И1):
        // выход — эпилог sysret с бейджем в user_rax (И4).
    } else {
        // Очередь пуста: свитч в idle (idle-стек CPU). Возврат сюда —
        // нас снова выбрали из idle.
        //
        // И11: XSAVE уже выгружен в начале (выше — до clear_current);
        // преамбула на этом пути не зовётся, и слоты уже погашены —
        // двойной выгрузки нет.
        // SAFETY: оба контекста текущего CPU, прерывания выключены.
        unsafe { switch_to_idle(ctx, cpu) };
    }
}

/// drain_wakes + pop_task под одним локом очереди (порядок И1).
fn pick_with_wakes(
    reg: &task_manager::registry::TaskRegistry<arch_x86::X86_64>,
    nt: &task_manager::notification::NotificationTable<arch_x86::X86_64>,
    cpu: CpuId,
    q: &mut task_manager::carbon_bridge::RunQueue,
) -> Option<Popped> {
    nt.drain_wakes(reg, cpu, q);
    q.pop_task(reg, cpu)
}

/// Преамбула выбора: И4 (бейдж в кадр), И1 (слоты), CURRENT, И3 (CR3) —
/// всё ДО switch_to. Также TSS.rsp0 = kernel-стек выбранной задачи
/// (прерывания из user пойдут на её стек, не на idle-стек). И11: FPU —
/// выгрузка уходящей (её ctx ещё в GS-слоте) и загрузка выбранной.
/// Возвращает адрес ctx выбранной задачи.
///
/// Шаг 23 (URPC): слот CURRENT и CR3 выставляются по ЭФФЕКТИВНОМУ
/// процессу задачи — вершина стека донатов (`Task::effective_proc`),
/// а не владельцу: пока воркер одолжен приёмнику, его сисколлы
/// резолвят кап-таблицы приёмника и его же AS грузится в CR3.
/// Принадлежность (kill, квоты, счётчик задач) остаётся за владельцем
/// — см. `kill::kill_task` (читает owner из записи, не из слота).
fn dispatch_preamble(cpu: CpuId, p: Popped) -> *mut Context {
    account_switch(cpu.as_u32() as usize, Some(p.proc));
    let reg = REGISTRY.get().unwrap();
    let mut ptr: usize = 0;
    let mut kstack: usize = 0;
    let mut eff: ProcessId = p.proc;
    let mut kick_ready = false;
    let mut alarm = task_manager::registry::AlarmCookie::NONE;
    // И11: XSAVE уходящей задачи — ЕЁ кадр ещё в GS-слоте (Регистры XMM
    // юзера живы: ядро без SSE их не трогало — любое место до xrstor
    // следующей валидно, делаем первым делом). Уходящая = None (idle/
    // слоты сняты) — ctx-слот пуст, выгрузка пропускается.
    let out_ctx = syscall::current_ctx();
    if !out_ctx.is_null() {
        // SAFETY: кадр текущей задачи этого CPU; ядро на её стеке —
        // валиден до switch_to ниже (контракт диспетчера).
        unsafe { arch_x86::fpu::switch_out(&mut *out_ctx) };
    }
    let _ = reg.with_task_mut(cpu, p.id, |rec| {
        // Шаг 23: эффективный процесс — донат-переопределение или
        // владелец; читается ПОД локом вместе с кадром (согласовано с
        // WORKER_DONATE/RETURN, которые пишут стек донатов там же).
        eff = rec.task.effective_proc();
        // Cancel on wake: the wait this alarm guarded is over.
        alarm = core::mem::take(&mut rec.alarm);
        // И4: результат SLEEP_WAIT — бейдж (Entry-задача: badge=0, rax уже 0).
        // Шаг 15 (IPC): рестарт-задача кадр НЕ трогаем — номер и аргументы
        // припаркованного IPC_SEND/RECV обязаны пережить переисполнение
        // (ядро-точка перезапустит сисколл после свитча; результат запишет
        // сам dispatch на дожатии).
        if rec.task.restart_syscall {
            rec.task.ctx.kernel_rip = restart_ipc_entry as *const () as u64;
            rec.task.ctx.kernel_rsp = rec.task.ctx.kstack_top;
            ktrace!(
                // Полигон 2026-12-06: cpu в трейсе — разводка двойной
                // диспетчеризации (нулевые кадры: preempt на cpu0 при
                // dispatch той же задачи на cpu1).
                "core: dispatch cpu{} tid={:?} [ipc-restart] rip={:#x} rsp={:#x}",
                cpu.as_u32(),
                p.id,
                rec.task.ctx.user_rip,
                rec.task.ctx.user_rsp,
            );
        } else if rec.task.ctx.frame_tag == 1 {
            // Полигон 2026-12-05: tag=1 — задача вытеснена из userspace:
            // user_rax — ЖИВОЕ состояние вычисления, а не слот результата.
            // Бейдж-ячейка здесь — шум: maybe_preempt кладёт в неё
            // сохранённый rax, но чужой wake мог OR-нуть своё слово
            // (post_badge не проверяет состояние) — старая преамбула
            // писала этот мусор в rax (srv-net: badge=7 затирал hash id
            // в VarWindow::find — «range end index 56 out of range»,
            // паника → ud2). rax восстановит iretq-эпилог из ctx
            // (maybe_preempt уже сохранил его); бейдж потребляется
            // молча (take_badge swap-нул его).
            ktrace!(
                // Полигон 2026-12-06: cpu + rdi/rsi — разводка нулевых
                // кадров (донат-перезапуск против свежего входа).
                "core: dispatch cpu{} tid={:?} [preempted] rip={:#x} rsp={:#x} rax={:#x} rdi={:#x} rsi={:#x} (badge {:#x} не в кадр)",
                cpu.as_u32(),
                p.id,
                rec.task.ctx.user_rip,
                rec.task.ctx.user_rsp,
                rec.task.ctx.user_rax,
                rec.task.ctx.user_rdi,
                rec.task.ctx.user_rsi,
                p.badge,
            );
        } else {
            // tag=0 — syscall-кадр: rax и есть слот результата (И4),
            // бейдж доставки — его значение.
            rec.task.ctx.set_syscall_result(p.badge);
            ktrace!(
                // Полигон 2026-12-05: rdi/rsi в трейс — разводка
                // «стартовые аргументы теряются» (srv-net exit(1):
                // arg0=0 при записанных regs).
                // Полигон 2026-12-06: cpu в трейсе + ЧЕСТНЫЙ kstack
                // (старый трейс печатал локальную переменную ДО её
                // присваивания — вечно 0x0).
                "core: dispatch cpu{} tid={:?} badge={:#x} rip={:#x} rsp={:#x} rdi={:#x} rsi={:#x} kstack={:#x}",
                cpu.as_u32(),
                p.id,
                p.badge,
                rec.task.ctx.user_rip,
                rec.task.ctx.user_rsp,
                rec.task.ctx.user_rdi,
                rec.task.ctx.user_rsi,
                rec.task.ctx.kstack_top,
            );
        }
        // Рестарт-задача переисполнит сисколл: толчок заберёт его выход.
        kick_ready = !rec.task.restart_syscall && rec.task.kick_ready();
        ptr = &raw mut rec.task.ctx as usize;
        kstack = rec.task.ctx.kstack_top as usize;
        // Мы уже обязаны быть единственным CPU задачи (Running).
        rec.task.ctx.on_cpu = 1;
    });
    if alarm.is_set() {
        crate::alarm::cancel_on_wake(p.id, alarm);
    }
    // И11: XSAVE приходящей — до switch_to (кадр выставлен spawn-клеем;
    // обнулённый кадр легален: XRSTOR кладёт init-состояние).
    // SAFETY: ptr — живая slab-запись (не переезжает) выбранной задачи.
    unsafe { arch_x86::fpu::switch_in(&mut *(ptr as *mut Context)) };
    // SAFETY: ptr — живая slab-запись (не переезжает), kstack — её стек.
    unsafe { syscall::set_current(ptr as *mut Context, kstack) };
    // TSS.rsp0: прерывание из user кладёт кадр на стек ЗАДАЧИ
    // (idle-стек больше не затирается таймером).
    arch_x86::gdt::set_rsp0(kstack);
    // Шаг 23: в слоте — ЭФФЕКТИВНЫЙ процесс (кап-таблицы сисколлов
    // донат-воркера = таблицы приёмника); kill-пути владелец берут из
    // записи задачи, не отсюда.
    set_current_task(Some((p.id, eff)));
    // И3: AS задачи до switch_to; прямой путь (Returned) CR3 не трогает.
    if let Err(e) = PROCS
        .get()
        .unwrap()
        .with_process(eff, |proc| proc.vm().set_as_current())
    {
        fatal_err("PANIC: dispatch: set_as_current: ", &e);
    }
    // PLAN 5.3: задача, уходившая через планировщик, возвращается в юзер
    // мимо выхода из сисколла — её точка доставки здесь.
    if kick_ready {
        // SAFETY: ptr — кадр выбранной задачи, CR3 её, локов нет.
        unsafe { deliver_into_ctx(cpu, p.id, ptr as *mut Context) };
    }
    ptr as *mut Context
}

/// Первый dispatch CPU: выбирает задачу или входит в idle-цикл.
///
/// # Safety
/// Вызов один раз на CPU; GS-блок, idle-стек и очередь CPU готовы.
/// Прерывания на AP ещё выключены.
pub unsafe fn dispatch_first(cpu: CpuId) -> ! {
    let reg = REGISTRY.get().unwrap();
    let nt = NOTIFICATIONS.get().unwrap();
    loop {
        // Тело под cli (как idle_loop_inner — см. там полигонный разбор):
        // pick берёт лок своей очереди; BSP приходит сюда с IF=1 (sti в
        // kmain до dispatch_first).
        arch_x86::regs::disable_interrupts();
        // И1/И12: слоты сняты на время выбора.
        syscall::clear_current();
        set_current_task(None);
        let popped = {
            let mut q = queue_lock();
            let p = pick_with_wakes(reg, nt, cpu, &mut q);
            drop(q);
            p
        };
        if let Some(p) = popped {
            crate::boot::tick_resume(cpu);
            let next = dispatch_preamble(cpu, p);
            crate::boot::say(&alloc::format!(
                "nomad kernel: core[{}]: dispatch first task",
                cpu.as_u32()
            ));
            crate::panic_screen::boot_console_off();
            // SAFETY: idle-контекст (GS) — контекст idle-стека этого
            // CPU; switch_to сохранит его и прыгнет в задачу (sysret/
            // iretq вернут юзерские rflags с IF).
            unsafe { (*idle_ctx()).switch_to(&mut *next) };
            // Свитч «вернулся» = кто-то ушёл в idle: новый круг выбора.
            continue;
        }
        break;
    }
    // Очередь пуста: idle-цикл (hlt; пробуждение — таймер/wake-IPI).
    // SAFETY: мы в idle-континуации этого CPU.
    unsafe { idle_loop_inner(cpu) }
}

/// Точка входа idle-континуации: switch_to из заблокированной задачи
/// прыгает сюда (kernel_rip idle-контекста), стек — idle-стек CPU.
/// Никогда не возвращается: idle_loop тоже `-> !`.
///
/// На входе RSP указывает на 16-байтно выровненную вершину стека.
/// CALL формирует кадр входа по SysV ABI.
#[unsafe(naked)]
unsafe extern "sysv64" fn idle_entry() -> ! {
    core::arch::naked_asm!("call {run}", "ud2", run = sym idle_loop_reentry);
}

/// Реальный idle-цикл (вызывается из idle_entry и при возврате из задач).
unsafe extern "sysv64" fn idle_loop_reentry() -> ! {
    // SAFETY: мы на idle-стеке этого CPU (вошли через idle_entry).
    unsafe { idle_loop_inner(CpuId::new(percpu::current_cpu() as u32)) }
}

/// Idle-континуация CPU: выбирать, пока есть что; пусто — hlt.
/// Пробуждение из hlt — таймер-IRQ (тиками) и wake-IPI.
///
/// Тело цикла исполняется под cli (полигон 2026-12-02, шаг-15 LAPIC):
/// pick берёт лок СВОЕЙ очереди, kill/wake — локи реестра; при IF=1
/// таймер-IRQ этого же CPU (tick_ns → тот же лок очереди) наступал на
/// занятый лок и навсегда засыпал в cmpxchg-спине с IF=0 — все 4 CPU
/// разом (классическое IRQ-само-дедлок на ksync::Mutex). Единственная
/// точка ожидания прерывания — hlt (sti рядом с ним).
unsafe fn idle_loop_inner(cpu: CpuId) -> ! {
    let reg = REGISTRY.get().unwrap();
    let nt = NOTIFICATIONS.get().unwrap();
    let ci = cpu.as_u32() as usize;
    if ci < NCPU {
        let _ = ONLINE_AT[ci].compare_exchange(0, arch_x86::regs::read_tsc(), Ordering::Relaxed, Ordering::Relaxed);
    }
    loop {
        // Тело под cli: локи очереди/реестра не встречают свой же IRQ.
        arch_x86::regs::disable_interrupts();
        // Отложенный kill (п.6): жертва фолта. Уже в idle-контексте:
        // ctx задачи можно дропать (никто в неё не свитчит).
        if let Some((tid, pid)) = take_dying() {
            let kctx = crate::kill::KillCtx {
                cpu,
                task: tid,
                proc: pid,
            };
            crate::kill::kill_task(&kctx, reg, nt, &mut queue_lock());
            crate::boot::trace("core: fault-kill готов");
        }
        // Шаг 24: казни из kill-очереди (безопасная точка idle —
        // сисколл-путь дренирует свои сразу, здесь догоняем чужие).
        drain_kills(cpu);
        // Отложенный возврат kernel-стека (п.10): мы на idle-стеке,
        // стек убитой задачи покинут — кадры можно вернуть пейджеру.
        // Покрывает оба kill-пути: фолт-kill выше в этой же итерации;
        // TASK_EXIT — kill_task кладёт слот до свитча в idle-континуацию,
        // потребляется на первом же круге сюда пришедшего idle-цикла.
        crate::kill::kstack_free_pending();
        syscall::clear_current();
        set_current_task(None);
        // Ушедшая в idle задача: её отрезок закрыт.
        account_switch(ci, None);

        let steal_held;
        let popped = {
            let mut q = queue_lock();
            let p = pick_with_wakes(reg, nt, cpu, &mut q);
            steal_held = q.take_steal_held();
            p
        };

        if let Some(p) = popped {
            crate::boot::tick_resume(cpu);
            let next = dispatch_preamble(cpu, p);
            // SAFETY: idle-контекст и next — этого CPU.
            unsafe { (*idle_ctx()).switch_to(&mut *next) };
            // Свитч «вернулся» = кто-то ушёл в idle: новый круг выбора.
            continue;
        }
        if steal_held {
            // Готовая задача есть, её CPU вот-вот сойдёт с её стека.
            arch_x86::tlb::quiesce();
            core::hint::spin_loop();
            continue;
        }
        // Idle-континуация наследует RFLAGS без IF: включаем явно —
        // hlt обязан просыпаться по таймеру/wake-IPI (смоук
        // 2026-11-29: rflags=0x86, таймер взведён, доставки нет).
        // Точка подтверждения shootdown перед сном: запрос, чей IPI
        // пришёл при IF=0, применяется здесь (поздний — разбудит hlt).
        // An idle CPU holds no user root (2026-12-09): a dead address
        // space's frames never wait on a CPU asleep in hlt.
        arch_x86::tlb::park_idle();
        arch_x86::tlb::quiesce();
        // Nothing to run: stop the tick, then sleep. `sti; hlt` in one
        // step — a wake landing after the pick above must end the halt.
        crate::boot::tick_pause(cpu);
        let halt = arch_x86::regs::read_tsc();
        if ci < NCPU {
            HALT_SINCE[ci].store(halt, Ordering::Relaxed);
        }
        arch_x86::regs::enable_interrupts_and_halt();
        if ci < NCPU {
            arch_x86::regs::disable_interrupts();
            let woke = arch_x86::regs::read_tsc();
            HALT_SINCE[ci].store(0, Ordering::Relaxed);
            IDLE_TICKS[ci].fetch_add(woke.saturating_sub(halt), Ordering::Relaxed);
        }
    }
}

/// Уйти со стека задачи, которой больше не будет, на idle-стек.
///
/// Вызывается со стека жертвы: после `mark_dying` (фолт — запись
/// уничтожит idle-цикл) или после `kill_task` (выход — записи уже нет).
/// Поэтому не `switch_to`: он сохранил бы регистры в `ctx`
/// освобождённой записи, а её место мог занять другой CPU новой
/// задачей — та получала чужой `kernel_rsp` и падала при первом же
/// запуске (тройной фолт, 2026-12-14). Третий случай — фолт с
/// `fault_bind`: запись остаётся ждать решения супервизора.
///
/// # Safety
/// Стек задачи и idle-стек этого CPU валидны, прерывания выключены.
pub unsafe fn idle_from_dead() -> ! {
    // SAFETY: стек принадлежит этому CPU, а idle_entry не возвращается.
    unsafe {
        // Idle-цикл начинается с вершины выделенного стека. Запись
        // остановленной фолтом задачи жива — отпустить её (`on_cpu`);
        // после `kill_task` слот CURRENT уже пуст.
        core::arch::asm!(
            "mov rsp, {rsp}",
            "test {ctx}, {ctx}",
            "jz 2f",
            "mov qword ptr [{ctx} + {on_cpu}], 0",
            "2:",
            "jmp {entry}",
            rsp = in(reg) crate::boot::idle_stack_of(current_cpu()),
            ctx = in(reg) syscall::current_ctx(),
            on_cpu = const core::mem::offset_of!(Context, on_cpu),
            entry = in(reg) (idle_entry as *const ()) as usize as u64,
            options(noreturn),
        );
    }
}

// ---------- Вытеснение из таймер-IRQ (п.9) ----------

/// Порог решения: вытеснять, если в очереди есть кандидат со СТРОГО
/// лучшим (меньшим) эффективным приоритетом. Fair-задачи с равным
/// приоритетом не вытесняют друг друга — перебалансировка у carbon на
/// блокировках/пробуждениях; приоритетное вытеснение обслуживает
/// срочные (Sys/Srt) полосы и wake-прилёты с лучшим классом.
fn should_preempt(best: Option<usize>, cur: usize) -> bool {
    best.is_some_and(|b| b < cur)
}

/// A wake in IRQ context (wake-IPI, a device interrupt) made a task
/// strictly better than the running one ready on this CPU: fire the
/// timer now, and its handler preempts through the full frame
/// (2026-12-09). The woken task used to wait for the next tick — up to
/// 1 ms for an audio or input thread behind a busy fair task. `q` is
/// this CPU's queue, held by the caller.
pub fn preempt_soon_if_better(q: &mut task_manager::carbon_bridge::RunQueue) {
    let Some((tid, _)) = current_task() else {
        return; // idle: the idle loop picks right after the IRQ
    };
    let reg = REGISTRY.get().unwrap();
    let Some(cur) = reg.shadow(tid).map(|s| s.prio) else {
        return;
    };
    if should_preempt(q.best_priority(reg, current_cpu()), cur) {
        crate::boot::timer_fire_now();
    }
}

/// Preempt at syscall return (2026-12-09): the syscall's wake readied,
/// on this CPU, a task strictly better than the caller (the queue's
/// resched hint). Same decision as the timer path ([`should_preempt`]
/// on carbon's next pick), but switched right here — the syscall frame
/// is a plain kernel continuation, so no timer round trip and no IRQ
/// frame: put_prev + the dispatcher, as TASK_YIELD does. The caller
/// resumes with its own result: see [`seal_syscall_frame`].
///
/// # Safety
/// ctx — the current task's context on this CPU (И8/И12), IF=0.
unsafe fn preempt_at_syscall_exit(cpu: CpuId, ctx: *mut Context) {
    let Some((tid, _)) = current_task() else {
        return;
    };
    let reg = REGISTRY.get().unwrap();
    let Some(cur) = reg.shadow(tid).map(|s| s.prio) else {
        return;
    };
    let requeued = {
        let mut q = queue_lock();
        // The hint said a strictly better task woke here. A peek that
        // finds no ready task met an entry it cannot judge (a live task
        // not of this issue): the pick below settles it, and picks us
        // again if nobody is better. Before, such an entry hid the woken
        // task until the next tick (c-smoke TASK_START, ~1 boot in 40,
        // 2026-12-18).
        let best = q.best_priority(reg, cpu);
        (best.is_none() || should_preempt(best, cur)) && q.put_prev(reg, cpu, tid).is_ok()
    };
    if !requeued {
        return;
    }
    // SAFETY: ctx is ours (see the contract); the switch does not come
    // back here — the sealed frame carries the result.
    unsafe {
        seal_syscall_frame(ctx);
        dispatch_until_switch(cpu, ctx);
    }
}

/// Вытеснение текущей задачи из таймер-IRQ (п.9).
///
/// Вызывается таймер-замыканием ПОСЛЕ обычной работы тика (списание
/// бюджетов, будильники, перевзвод) — EOI замыкание уже сделало.
/// Сценарий: тик пережал ключи, в кучах появился кандидат строго лучше
/// текущей; юзерский кадр — полный (стаб `timer_preempt_stub`).
///
/// Решение и переключение (И9 с этого момента жив — CPU покидают не
/// только Blocked):
///
/// 1. `best_priority` (peek-кандидат минус наша выдача) против prio
///    текущей — хуже или равен: вернуть `false`, стаб разворачивает
///    кадр и юзер продолжает с прерванной инструкции (прозрачно).
/// 2. `put_prev` (Running→Ready, выдача погашена) + выбор
///    `pick_with_wakes` под тем же локом очереди.
///    Выбрали НАС ЖЕ (лучше никого не оказалось) — состояние снова
///    Running, возвращаемся — прозрачный путь.
/// 3. Кадр копируется в `Task.ctx` (все 16 GPR + rip/rsp/rflags;
///    rcx/r11 — юзерские, у IRQ-входа они не затёрты ABI syscall),
///    `frame_tag = 1` — маршрут возобновления iretq-эпилога.
///    `post_badge(rax)`: диспетчерская преамбула при повторном выборе
///    пишет бейдж в `user_rax` — это же значение и есть сохранённый
///    юзерский rax, потерь нет (ячейка Running пуста по построению:
///    wake-бейджи туда не попадают).
/// 4. `dispatch_preamble(next)` (слоты/CR3/rsp0) и `switch_to`:
///    возврата из свитча в ЭТОЙ кадр нет — задача возобновится
///    `resume_stub` → iretq-эпилогом при следующем выборе.
///
/// НЕ вытесняются: кадры kernel-CS (ядро под IF=0 — до сюда не доходит,
/// кроме idle-hlt без текущей задачи) и задачи без слотов (idle).
/// XMM не трогаем (И11): ядро без SSE не портит регистры юзера — кадр
/// выгрузится в преамбуле следующего выбора ([`dispatch_preamble`]).
///
/// # Safety
/// Стаб передал валидный кадр; мы в IRQ этого CPU с IF=0; слоты
/// текущей задачи живы (или её нет — тогда ранний выход).
#[must_use = "п.9: true = свитч ушёл, стабу разворачиваться не надо"]
pub unsafe fn maybe_preempt(frame: &mut PreemptFrame) -> bool {
    // Вытеснять можно только юзерский кадр: ядро исполняется под IF=0,
    // таймер из ядра приходит лишь в idle-hlt (текущей задачи нет).
    if frame.cs & 3 != 3 {
        return false;
    }
    // Полигон 2026-12-05 (защита в глубину): кадр, ЗАЯВЛЯЮЩИЙ себя
    // юзерским, обязан нести канонические юзерские rip/rsp (ниже
    // 2^47, rsp ненулевой). Для ЯДЕРНОГО кадра (CPL0→CPL0: CPU без
    // SS/RSP) поля за rflags читают мусор со стека — если какой-то
    // путь вновь пропустит такой кадр мимо cs-гарда (окно загрузки
    // регистров эпилогов), здесь миспарс превращается в отказ с
    // трассой, а не в полусборный «пользовательский» кадр в Task.ctx
    // (симптом 2026-12-05: задача с нуля с arg0=0). Легитимный юзер
    // всегда ниже 2^47 — HHDM ядра начинается с 0xffff8000...
    if frame.rip >= (1u64 << 47)
        || frame.rsp >= (1u64 << 47)
        || frame.rsp == 0
        || frame.rip == 0
    {
        crate::boot::trace(&alloc::format!(
            "preempt: не-юзерский кадр отвергнут (cs={:#x} rip={:#x} rsp={:#x})",
            frame.cs, frame.rip, frame.rsp
        ));
        return false;
    }
    let Some((tid, pid)) = current_task() else {
        return false;
    };
    let cpu = current_cpu();
    let reg = REGISTRY.get().unwrap();
    let nt = NOTIFICATIONS.get().unwrap();

    // ---------- Шаг 24: безопасные точки таймера ----------
    // Тик — безопасная точка текущей задачи: приговор (kill_pending) и
    // отзыв (recall_pending) исполняются здесь независимо от приоритета
    // (should_preempt ниже — нет: high-prio busy-loop без сисколлов
    // всё равно тикает).
    let (mut kill_me, mut recall_me, mut kick_ready) = (false, false, false);
    let _ = reg.with_task_mut(cpu, tid, |rec| {
        kill_me = rec.task.kill_pending;
        recall_me = rec.task.recall_pending;
        kick_ready = rec.task.kick_ready();
    });
    if kill_me {
        // Казнь: как фолт — жертва помечена, свитч в idle; kill — в
        // idle_loop (take_dying). Кадр IRQ стаб разворачивать не будет.
        mark_dying(tid, pid);
        // SAFETY: стек задачи покидаем (idle-стек), kill в idle_loop.
        unsafe { idle_from_dead() };
    }
    if recall_me && execute_recall(cpu, tid) {
        // Кадр возобновления — снимок доната в записи задачи, а не кадр
        // IRQ; CR3 и CURRENT уже донора. Задача остаётся текущей:
        // через планировщик её не провести (Running без очереди — он
        // её больше не выберет), поэтому сразу в юзер её же эпилогом.
        let ctx = syscall::current_ctx();
        // SAFETY: ctx — кадр текущей задачи, мы на её kernel-стеке
        // (IRQ из юзера, swapgs сделан) и в IRQ-кадр не вернёмся; полный
        // кадр — контракт iretq-эпилога, он же вернёт fs_base.
        unsafe {
            seal_syscall_frame(ctx);
            syscall::iretq_epilogue(ctx);
        }
    }

    // PLAN 5.3: доставка толчка в кадр ТАЙМЕРНОГО IRQ.
    // Стаб развернёт регистры из `frame` (прозрачный путь) либо ниже
    // этот же кадр уйдёт в ctx при вытеснении — правка на месте
    // согласована с обоими.
    if kick_ready {
        let regs = preempt_frame_regs(frame);
        if let Some(new) = deliver_pending(cpu, tid, &regs) {
            write_preempt_frame(frame, &new);
        }
    }

    // 1. Решение: строго лучший кандидат (peek, минус наша выдача).
    let cur_prio = reg.shadow(tid).map(|s| s.prio);
    let Some(cur_prio) = cur_prio else {
        return false; // записи нет (гонка с kill) — не трогаем
    };
    let need = {
        let mut q = queue_lock();
        // Пробуждение, встретившее лок очереди, осталось в mailbox этого
        // CPU: без дренажа оно ждёт следующего выбора (аудит 2026-12-19).
        nt.drain_wakes(reg, cpu, &mut q);
        let best = q.best_priority(reg, cpu);
        // Strictly better, or an equal one whose fair turn has come.
        should_preempt(best, cur_prio) || (best.is_some_and(|b| b <= cur_prio) && q.turn_over())
    };
    if !need {
        return false;
    }

    // 2. Перестановка + выбор под одним локом очереди.
    let popped = {
        let mut q = queue_lock();
        if q.put_prev(reg, cpu, tid).is_err() {
            // Состояние изменилось под нами (kill/PI) — юзер продолжится
            // прозрачным путём, запись останется Running.
            return false;
        }
        let p = pick_with_wakes(reg, nt, cpu, &mut q);
        match p {
            // Лучше никого не оказалось: pop легализовал НАС обратно
            // (Ready→Running, выдача восстановлена) — прозрачный путь.
            Some(Popped { id, .. }) if id == tid => return false,
            // Пусто при Ready-записи в кучах невозможно (выбор видит
            // нашу задачу); страховка: запись в куче устарела и будет
            // снята следующим pop — система самовосстанавливается.
            None => {
                crate::boot::trace("preempt: пустой выбор при Ready-записи — пропуск");
                return false;
            }
            Some(p) => p,
        }
    };

    // 3. Кадр → Task.ctx + бейдж = юзерский rax (п.9, И4-совместимо).
    let cur_ctx = syscall::current_ctx();
    if cur_ctx.is_null() {
        // Слоты исчезли между решением и записью — кадр не сохранить,
        // задача Running без нас: прозрачный путь (стаб развернёт).
        return false;
    }
    let saved = {
        let mut saved = false;
        let _ = reg.with_task_mut(cpu, tid, |rec| {
            let c = &mut rec.task.ctx;
            // Полигон 2026-12-05 (детектор гибридных кадров): если
            // rip кадра совпадает с rip записи (та же точка), а rdi
            // РАСХОДИТСЯ — IRQ-кадр собран из ДРУГОЙ execution-контекста
            // (симптом: свежая задача вытеснена «на входе» с нулями
            // при реальных аргументах в записи → resume с arg0=0 →
            // exit(1) драйверов).
            if c.user_rip == frame.rip && c.user_rdi != frame.rdi {
                crate::boot::trace(&alloc::format!(
                    // Полигон 2026-12-06: расширенный дамп — разводка
                    // «нулевых кадров». Сигнатуры: (а) донат-перезапуск
                    // на точку входа — frame rbp/r12 несут СТАРЫЕ
                    // юзерские значения (callee-saved пережили
                    // set_user_regs), rdi=badge (Owned-кап = 0);
                    // (б) свежая задача/чужой контекст — rbp/r12 нули
                    // или ядровые адреса. Плюс tag записи и её r14.
                    "preempt: РАСХОЖДЕНИЕ кадр/запись (cpu{}): ctx rdi={:#x} vs frame rdi={:#x} rsi={:#x}/{:#x} rip={:#x} | frame rbp={:#x} r12={:#x} r14={:#x} r15={:#x} rbx={:#x} | ctx tag={} rsp={:#x} r14={:#x}",
                    cpu.as_u32(),
                    c.user_rdi,
                    frame.rdi,
                    c.user_rsi,
                    frame.rsi,
                    frame.rip,
                    frame.rbp,
                    frame.r12,
                    frame.r14,
                    frame.r15,
                    frame.rbx,
                    c.frame_tag,
                    c.user_rsp,
                    c.user_r14
                ));
            }
            c.user_rax = frame.rax;
            c.user_rcx = frame.rcx;
            c.user_rdx = frame.rdx;
            c.user_rsi = frame.rsi;
            c.user_rdi = frame.rdi;
            c.user_r8 = frame.r8;
            c.user_r9 = frame.r9;
            c.user_r10 = frame.r10;
            c.user_r11 = frame.r11;
            c.user_rbx = frame.rbx;
            c.user_rbp = frame.rbp;
            c.user_r12 = frame.r12;
            c.user_r13 = frame.r13;
            c.user_r14 = frame.r14;
            c.user_r15 = frame.r15;
            c.user_rip = frame.rip;
            c.user_rsp = frame.rsp;
            c.user_rflags = frame.rflags;
            // fs_base не трогаем: это TLS задачи (MSR на момент
            // прерывания равен её же значению — оно и в ctx).
            c.frame_tag = 1; // маршрут iretq при возобновлении
            saved = true;
        });
        saved
    };
    if !saved {
        // Запись умерла между решением и записью — кадр не сохранить.
        // Задача Running в реестре, но её больше нет: пусть о ней
        // позаботится idle-путь (запись в куче будет снята как устаревшая).
        crate::boot::trace("preempt: запись исчезла до сохранения кадра");
        return false;
    }
    // Полигон 2026-12-05: post_badge(rax) УДАЛЁН. Бейдж-ячейка —
    // OR-аккумулятор слов пробуждения; прогон rax через неё (ради
    // обратной записи в user_rax преамбулой) был гонкой: чужой wake
    // мог OR-нуть своё слово (post_badge не проверяет состояние
    // задачи) — преамбула писала гибрид в ЖИВОЙ rax вытесненной
    // задачи (srv-net: hash id → 7 → паника VarWindow::find). rax
    // теперь едет ТОЛЬКО через ctx.user_rax (сохранён выше) —
    // преамбула tag=1 кадров не трогает, iretq-эпилог восстановит.

    ktrace!(
        // Полигон 2026-12-05 (разводка «перезапись кадра»): rip/rdi/rsp
        // СОХРАНЁННОГО кадра — если тут уже мусор (rdi=0 при юзерском
        // cs) — кадр собран в окне загрузки; если честный, а повторный
        // dispatch видит нули — запись затирают между сохранением и
        // выбором (SMP-гонка по записи реестра).
        "core: preempt cpu{} tid={:?} -> tid={:?} (prio {cur_prio} → {}) [saved rip={:#x} rdi={:#x} rsi={:#x} rdx={:#x} rsp={:#x} r14={:#x}]",
        cpu.as_u32(),
        tid,
        popped.id,
        popped.prio,
        frame.rip,
        frame.rdi,
        frame.rsi,
        frame.rdx,
        frame.rsp,
        frame.r14
    );

    // 4. Преамбула следующей + свитч из IRQ (возврата сюда нет).
    let next = dispatch_preamble(cpu, popped);
    // SAFETY: cur_ctx — живая slab-запись вытесненной задачи (сло́ты
    // преамбула уже переставила на следующую, но память записи валидна);
    // next — кадр выбранной. switch_to сохранит callee/rsp текущей в ЕЁ
    // ctx и прыгнет в следующую; возобновление вытесненной — resume_stub
    // по frame_tag=1 (iretq-эпилог, полный кадр).
    unsafe {
        (*cur_ctx).switch_to(&mut *next);
    }
    unreachable!("п.9: свитч вытеснения не возвращается")
}
