//! Диспетчер сисколлов: номер -> обработчик, результат -> кадр.
//!
//! Состояние ядра диспетчер ЗАИМСТВУЕТ: глобальных статиков в крейте нет,
//! per-CPU инфраструктуры тоже, поэтому точку входа (цикл `Core<A>`) заменяет
//! явно переданный контекст [`SyscallCtx`]. Образец — `ipi.rs::wake_client`,
//! который так же собирает замыкание из заимствованных `&TaskRegistry` и
//! `&Mutex<ReadyQueue>`.
//!
//! # Контракт `SyscallFlow::Blocked`
//!
//! К моменту возврата `Blocked` задача уже переведена в `Blocked{queue}` в
//! реестре — это делает `NotificationTable::wait` под локом очереди. Точка
//! входа НЕ должна вызывать `put_prev`: тот требует `Running` и вернёт
//! `EnqueueError::BadState`. Правильное продолжение — сразу `drain_wakes`,
//! затем `pop_task`. Когда припаркованная задача будет выбрана, `Popped::badge`
//! и есть результат её `SLEEP_WAIT`: цикл обязан записать его в кадр через
//! `TaskRegistry::with_task_mut` (`ctx.set_syscall_result(badge)`) ДО
//! возобновления контекста, потому что `Task::wake_result` гасится в
//! `transition_running_to_blocked`, а бейдж едет через lock-free слот реестра.


use system_types::aspace::AddressSpaceTable;
use system_types::boot::ResDesc;
use system_types::frames::FrameTable;
use system_types::pool::PoolTable;
use system_types::process_table::ProcessTable;
use system_types::tcb::TcbTable;
use system_types::task_group::TaskGroupTable;
use system_types::task::{ProcessId, TaskId, WaitQueueId};
use system_types::traits::arch::{Arch, SyscallFrame};
use system_types::traits::ioport::PortIo;
use system_types::traits::irq::{CpuId, IrqController};
use system_types::traits::usercopy::UserCopy;
use system_types::traits::vm::SystemPageAllocator;
use task_manager::notification::NotificationTable;
pub use task_manager::ReadyQueueOps;
use task_manager::registry::TaskRegistry;

use crate::bootinfo::BootCaps;
use crate::dma::DmaState;
use crate::syserr::{encode_error, SysError};
use crate::task::TaskSpawnOps;

/// Контекст вызывающей стороны; точка входа передаёт его на каждый сисколл.
pub struct SyscallCtx<'a> {
    /// Ядро, на котором исполняется сисколл.
    pub cpu: CpuId,
    /// Задача-вызыватель: парковать нужно именно её.
    pub task: TaskId,
    /// Процесс-вызыватель: его таблицы капов резолвят каждый хендл.
    pub proc: ProcessId,
    /// Зарезервировано (queue вынесен в параметр обработчиков wake-
    /// пути: см. sleep_wait); поле оставлено для будущих швов.
    pub _marker: core::marker::PhantomData<&'a ()>,
}

/// Исход обработчика.
pub enum HandlerOutcome {
    /// Значение для кадра результата.
    Value(usize),
    /// Значение + второй результат-регистр (IPC_RECV, шаг 15):
    /// бейдж принятого сообщения (x86: rdx) параллельно значению (rax).
    ValueWithAux(usize, u64),
    /// Задача припаркована; кадр трогать нельзя — результат запишет цикл
    /// пробуждения (см. контракт модуля).
    Blocked,
}

/// Что делать точке входа после `dispatch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallFlow {
    /// Кадр заполнен, задача продолжает исполняться.
    Returned,
    /// Задача заблокирована, кадр НЕ заполнен.
    Blocked,
}

/// Диспетчер сисколлов: заимствует состояние ядра на время жизни 'a.
pub struct Syscall<'a, A: Arch> {
    /// Реестр процессов: таблицы капов вызывающего.
    pub procs: &'a ProcessTable<A>,
    /// Реестр задач: легализация состояний и wake-токены.
    pub reg: &'a TaskRegistry<A>,
    /// Очереди ожидания и привязки IRQ.
    pub nt: &'a NotificationTable<A>,
    /// Диапазоны физических кадров.
    pub frames: &'a FrameTable,
    /// Квоты пулов; `FrameTable` дёргает их сам.
    pub pools: &'a PoolTable,
    /// Адресные пространства: object id капа -> процесс-владелец.
    pub spaces: &'a AddressSpaceTable,
    /// Системный аллокатор кадров (в проде `UserFrames`).
    pub pages: &'a dyn SystemPageAllocator,
    /// Unmap-реестр производных отображений (шаг 14, план §3.3):
    /// `MEM_MAP` записывает места, ревокация/снятие владения —
    /// sweep ДО возврата кадров пулу.
    pub unmap: &'a system_types::unmap::UnmapRegistry,
    /// Реестр IPC-каналов (шаг 15): `ChannelKObj` ↔ транспорт nipc
    /// (кольцо Вьюкова), парковка — очереди нотификаций планировщика.
    pub channels: &'a system_types::channel::ChannelTable,
    /// DMA-подсистема: устройства, мапы, шов к IOMMU. `None` —
    /// только в host-тестах (ядро без IOMMU не грузится): DMA-группа
    /// отвечает `DMA_NO_IOMMU`.
    pub dma: Option<&'a DmaState>,
    /// Таймер-шов (п.8): one-shot для дедлайнов SLEEP_WAIT и источник
    /// времени. `None` — таймаут-сны отклоняются (платформа без
    /// таймера; FOREVER-сны работают).
    pub timer: Option<&'a TimerShim>,
    /// v3 (п.19): BootResourceTable — копия дескрипторов для
    /// `BOOT_INFO_QUERY`. `None` — шов не подключен (host-тесты без
    /// таблицы, платформа без v3).
    pub boot: Option<&'a [ResDesc]>,
    pub(crate) boot_caps: Option<&'a BootCaps>,
    pub(crate) resource_claims: Option<(&'a crate::resources::ResourceClaims, &'a [system_types::boot::MemoryRegion])>,
    /// Копия в user-память (граница userptr): `None` — шов не подключен.
    pub usercopy: Option<&'a dyn UserCopy>,
    /// Байтовый доступ к I/O-портам через проверенный кап диапазона.
    pub(crate) port_io: Option<&'a dyn PortIo>,
    /// Arch-клей спавна задач (TASK_CTX_CREATE: kernel-стек, XSAVE-кадр,
    /// сборка кадра контекста). `None` — шов не подключен (host-тесты без
    /// арх-механики): контексты отвечают `UNAVAILABLE`.
    pub spawn: Option<&'a dyn TaskSpawnOps<A>>,
    /// Шаг 24 (IRQ_ACK): EOI локального контроллера. `None` — шов не
    /// подключен (host-тесты без LAPIC): IRQ_ACK отвечает `UNAVAILABLE`.
    pub irq_eoi: Option<&'a dyn system_types::traits::irq::LocalIntc>,
    /// Шаг 25 (IRQ_AFFINITY): внешний контроллер линий (IO-APIC) для
    /// маршрутизации GSI на CPU. `None` — шов не подключен: аффинность
    /// GSI-линий отвечает `UNAVAILABLE` (MSI-линии работают через мост
    /// DMA). Реализация моста переводит логический CPU в APIC ID.
    pub irq_route: Option<&'a dyn IrqController>,
    /// Реестр TCB (шаг 20): программы — контейнеры контекстов.
    /// `None` — таблица не подключена (host-тесты без task-группы):
    /// task-группа отвечает `UNAVAILABLE`.
    pub tcbs: Option<&'a TcbTable>,
    pub(crate) process_teardown: Option<ProcessTeardown<A>>,
    /// Реестр групп задач (шаг 22): контейнеры процессов с квотами.
    /// `None` — шов не подключен (host-тесты без групп): группы
    /// отвечают `UNAVAILABLE`.
    pub groups: Option<&'a TaskGroupTable>,
    /// CSPRNG (2026-12-08): `RANDOM`/`RANDOM_ADD`. `None` — шов не
    /// подключен: оба отвечают `UNAVAILABLE`.
    pub random: Option<&'a crate::random::RandomState>,
    /// `PANIC_WRITE`. `None` (host tests): it answers `UNAVAILABLE`.
    pub(crate) panic_write: Option<&'a crate::panic_write::PanicWrite>,
    /// Is there kernel memory for new objects? `None` — always.
    pub may_grow: Option<fn() -> bool>,
}

/// Шов таймера: единая точка архитектуры в syscall-слое.
///
/// `sleep_at` регистрирует АБСОЛЮТНЫЙ дедлайн задачи (тики `now`);
/// ядро ведёт кучу и будит по срабатыванию one-shot.
pub struct TimerShim {
    pub realtime: ksync::Mutex<Option<crate::realtime::Anchor>>,
    /// One-shot LAPIC-таймера (или иного бэкенда).
    pub oneshot: &'static dyn system_types::traits::time::OneShotTimer,
    /// Монотонное «сейчас» (тики TSC).
    pub now: fn() -> u64,
    /// Эпоха запуска ядра в той же шкале (тики TSC на входе в kmain):
    /// `TIME_BOOT` — это `now() - boot_epoch()`.
    pub boot_epoch: fn() -> u64,
    /// Частота шкалы (тики/сек) — для пересчёта юзерских дедлайнов.
    pub freq: fn() -> u64,
    /// Учёт ядер (CPU_STATS): `Some((busy, idle))` в тиках шкалы для
    /// ядра `cpu`; `usize::MAX` — `Some((число ядер, 0))`.
    pub cpu_stats: fn(usize) -> Option<(u64, u64)>,
}

impl TimerShim {
    /// Частота шкалы времени.
    pub fn freq(&self) -> u64 {
        (self.freq)()
    }
}

type ProcessTeardown<A> = fn(
    &Syscall<'_, A>,
    ProcessId,
    alloc::boxed::Box<system_types::task::Process<A>>,
    CpuId,
);

impl<'a, A: Arch> Syscall<'a, A> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        procs: &'a ProcessTable<A>,
        reg: &'a TaskRegistry<A>,
        nt: &'a NotificationTable<A>,
        frames: &'a FrameTable,
        pools: &'a PoolTable,
        spaces: &'a AddressSpaceTable,
        pages: &'a dyn SystemPageAllocator,
        unmap: &'a system_types::unmap::UnmapRegistry,
        channels: &'a system_types::channel::ChannelTable,
    ) -> Self {
        Self {
            timer: None,
            procs,
            reg,
            nt,
            frames,
            pools,
            spaces,
            pages,
            unmap,
            channels,
            dma: None,
            boot: None,
            boot_caps: None,
            resource_claims: None,
            usercopy: None,
            port_io: None,
            spawn: None,
            tcbs: None,
            process_teardown: None,
            groups: None,
            irq_eoi: None,
            irq_route: None,
            random: None,
            panic_write: None,
            may_grow: None,
        }
    }

    /// Refuse [`makes_something`] calls while `may_grow` says no.
    pub fn with_memory_gate(mut self, may_grow: fn() -> bool) -> Self {
        self.may_grow = Some(may_grow);
        self
    }

    /// Подключить CSPRNG (boot, после засева от RDSEED/RDRAND).
    pub fn with_random(mut self, random: &'a crate::random::RandomState) -> Self {
        self.random = Some(random);
        self
    }

    pub fn with_panic_write(mut self, record: &'a crate::panic_write::PanicWrite) -> Self {
        self.panic_write = Some(record);
        self
    }

    /// Тот же диспетчер с DMA-подсистемой (boot-цепочка после init IOMMU).
    /// Подключить таймер-шов (boot, после поднятия LAPIC).
    pub fn with_timer(mut self, timer: &'a TimerShim) -> Self {
        self.timer = Some(timer);
        self
    }

    pub fn with_dma(mut self, dma: &'a DmaState) -> Self {
        self.dma = Some(dma);
        self
    }

    /// v3 (п.19): подключить таблицу ресурсов (boot-цепочка после валидации
    /// BootInfo) и шов копии в user-память.
    pub fn with_boot(mut self, boot: &'a [ResDesc]) -> Self {
        self.boot = Some(boot);
        self
    }

    pub fn with_resource_claims(mut self, claims: &'a crate::resources::ResourceClaims, regions: &'a [system_types::boot::MemoryRegion]) -> Self {
        self.resource_claims = Some((claims, regions));
        self
    }

    pub fn with_boot_caps(mut self, boot_caps: &'a BootCaps) -> Self {
        self.boot_caps = Some(boot_caps);
        self
    }

    pub fn with_usercopy(mut self, usercopy: &'a dyn UserCopy) -> Self {
        self.usercopy = Some(usercopy);
        self
    }

    pub fn with_port_io(mut self, port_io: &'a dyn PortIo) -> Self {
        self.port_io = Some(port_io);
        self
    }

    /// Подключить arch-клей спавна контекстов (boot-цепочка после поднятия
    /// пейджера/FPU): стеки и кадр контекста — механика платформы.
    pub fn with_spawn(mut self, spawn: &'a dyn TaskSpawnOps<A>) -> Self {
        self.spawn = Some(spawn);
        self
    }

    /// Подключить EOI-шов локального контроллера (boot, после поднятия
    /// LAPIC): IRQ_ACK от драйвера.
    pub fn with_irq_eoi(mut self, intc: &'a dyn system_types::traits::irq::LocalIntc) -> Self {
        self.irq_eoi = Some(intc);
        self
    }

    /// Подключить шов внешнего контроллера (boot, после поднятия
    /// IO-APIC): маршрутизация GSI-линий в `IRQ_AFFINITY`.
    pub fn with_irq_route(mut self, intc: &'a dyn IrqController) -> Self {
        self.irq_route = Some(intc);
        self
    }

    /// Подключить реестр TCB (шаг 20): программы для task-группы.
    /// Таблица — состояние ядра (как SPACES), но подключается билдером,
    /// чтобы не менять сигнатуру `Syscall::new` у всех групп разом:
    /// без таблицы task-группа отвечает `UNAVAILABLE`.
    /// The same platform teardown used when a process loses its last task.
    pub fn with_process_teardown(mut self, teardown: ProcessTeardown<A>) -> Self {
        self.process_teardown = Some(teardown);
        self
    }

    pub fn with_tcbs(mut self, tcbs: &'a TcbTable) -> Self {
        self.tcbs = Some(tcbs);
        self
    }

    /// Подключить реестр групп задач (шаг 22). Опциональный аргумент —
    /// билдеры точек входа зовут его с `TASK_GROUPS.get()` (статик
    /// поднимается позже таблиц задач); без реестра группы/квоты
    /// отвечают `UNAVAILABLE`.
    pub fn with_groups(mut self, groups: Option<&'a TaskGroupTable>) -> Self {
        self.groups = groups;
        self
    }

    /// Исполнить один сисколл и заполнить кадр результата.
    pub fn dispatch(
        &self,
        ctx: &SyscallCtx<'a>,
        frame: &mut A::Context,
        queue: &mut impl ReadyQueueOps,
    ) -> SyscallFlow {
        self.dispatch_woken(ctx, frame, queue, None)
    }

    fn finish(frame: &mut A::Context, out: Result<HandlerOutcome, SysError>) -> SyscallFlow {
        match out {
            Ok(HandlerOutcome::Value(v)) => {
                frame.set_syscall_result(v);
                SyscallFlow::Returned
            }
            Ok(HandlerOutcome::ValueWithAux(v, badge)) => {
                frame.set_syscall_result(v);
                frame.set_syscall_aux(badge);
                SyscallFlow::Returned
            }
            // Кадр намеренно не тронут: значение запишет цикл пробуждения.
            Ok(HandlerOutcome::Blocked) => SyscallFlow::Blocked,
            Err(e) => {
                frame.set_syscall_result(encode_error(e.code()));
                SyscallFlow::Returned
            }
        }
    }

    /// [`Self::dispatch`] of a call that was parked in `turn` and woken: if
    /// it fails, the message or the free place it was woken for is still
    /// there, and the next waiter gets the wake.
    pub fn dispatch_woken(
        &self,
        ctx: &SyscallCtx<'a>,
        frame: &mut A::Context,
        queue: &mut impl ReadyQueueOps,
        turn: Option<WaitQueueId>,
    ) -> SyscallFlow {
        let number = frame.syscall_number();
        let args = frame.syscall_args();
        let out = self.route(ctx, number, &args, queue);
        if out.is_err() && let Some(turn) = turn {
            self.nt.pass_turn(self.reg, turn, ctx.cpu, queue);
        }
        Self::finish(frame, out)
    }

    /// Маршрутизация номера сискола. Ветки групп добавляются вместе с
    /// самими обработчиками (`crate::cap`, `crate::sleep`, `crate::mem`).
    fn route(
        &self,
        ctx: &SyscallCtx<'a>,
        number: usize,
        args: &[usize; 6],
        queue: &mut impl ReadyQueueOps,
    ) -> Result<HandlerOutcome, SysError> {
        use crate::abi;
        if makes_something(number) && self.may_grow.is_some_and(|may| !may()) {
            return Err(SysError::Map(system_types::traits::vm::MapError::OutOfMemory));
        }
        match number {
            abi::SYS_CAP_MINT => self.cap_mint(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_CAP_DESTROY => self.cap_destroy(ctx, args, queue).map(HandlerOutcome::Value),
            abi::SYS_CAP_DESTROY_OWNED => {
                self.cap_destroy_owned(ctx, args, queue).map(HandlerOutcome::Value)
            }
            abi::SYS_CAP_RIGHTS => self.cap_rights(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_CAP_REVOKE => self.cap_revoke(ctx, args, queue).map(HandlerOutcome::Value),
            abi::SYS_BOOT_INFO_QUERY => {
                self.boot_info_query(ctx, args).map(HandlerOutcome::Value)
            }
            abi::SYS_TIME_REALTIME => self.time_realtime().map(HandlerOutcome::Value),
            abi::SYS_TIME_SET_REALTIME => self.time_set_realtime(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_TIME_NOW => {
                let t = self.timer.as_ref().ok_or(SysError::Unavailable)?;
                Ok(HandlerOutcome::Value((t.now)() as usize))
            }
            abi::SYS_TIME_BOOT => {
                // U4: тики с входа в ядро — та же шкала, но от эпохи
                // запуска; «сейчас» раньше эпохи бывает только на
                // кривом шве — отвечаем нулём, а не заворачиваем в
                // wrapping-арифметику (запуск всегда раньше запроса).
                let t = self.timer.as_ref().ok_or(SysError::Unavailable)?;
                let since = (t.now)().saturating_sub((t.boot_epoch)());
                Ok(HandlerOutcome::Value(since as usize))
            }
            abi::SYS_TIME_FREQ => {
                // Частота TSC неизвестна syscall-слою без шва —
                // заглушка через now-дельту? Нет: добавим в TimerShim.
                let t = self.timer.as_ref().ok_or(SysError::Unavailable)?;
                Ok(HandlerOutcome::Value(t.freq() as usize))
            }
            abi::SYS_BOOT_CAP_LOOKUP => self.boot_cap_lookup(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_IOPORT_SLICE => self.ioport_slice(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_IOPORT_READ8 => self.ioport_access(ctx, args, 1, None),
            abi::SYS_IOPORT_WRITE8 => self.ioport_access(ctx, args, 1, Some(args[3])),
            abi::SYS_IOPORT_READ => self.ioport_access(ctx, args, args[3], None),
            abi::SYS_IOPORT_WRITE => self.ioport_access(ctx, args, args[4], Some(args[3])),
            abi::SYS_LOG => {
                // До 32 байт регистрами (4 × 8, little-endian), NUL внутри —
                // конец строки. Пользовательский указатель не
                // разыменовывается: ни usercopy, ни SMAP, ни частичного
                // чтения. Строка уходит в сток ядра; сервера именуют себя
                // сами («init: …»), поэтому префикс здесь не нужен.
                let mut buf = [0u8; 32];
                for (i, word) in args[..4].iter().enumerate() {
                    buf[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
                }
                let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                let line = core::str::from_utf8(&buf[..len]).unwrap_or("<не-utf8 строка лога>");
                crate::log_line(line);
                Ok(HandlerOutcome::Value(len))
            }
            abi::SYS_TASK_EXIT => {
                // Пометка для диспетчера ядра: после dispatch — kill.
                // Сама смерть — не здесь: impl/kernel владеет реестром
                // и слотами (контракт слоёв). Полигон 2026-12-05: слот
                // PER-CPU (глобальный флаг был SMP-гонкой — чужой
                // диспетчер забирал его и убивал свою задачу).
                crate::exit_flow::request_on(ctx.cpu.as_u32() as usize, args[0]);
                // Шаг 24: слово смерти для EXIT_BIND — под тем же локом
                // реестра, что и постановка запроса (диспетчер читает его
                // из записи на kill-пути).
                // Полезная нагрузка слова — младшие 60 бит (клады — 60..62).
                let word =
                    system_types::task::TASK_DEATH_EXIT | (args[0] & ((1usize << 60) - 1));
                let _ = self
                    .reg
                    .with_task_mut(ctx.cpu, ctx.task, |rec| rec.task.death_word = word);
                Ok(HandlerOutcome::Value(0))
            }
            // ---------- Шаг 24: супервизия ----------
            abi::SYS_TASK_KILL => self.task_kill(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_TASK_EXIT_BIND => self.task_exit_bind(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_TASK_FAULT_BIND => {
                self.task_fault_bind(ctx, args).map(HandlerOutcome::Value)
            }
            abi::SYS_TASK_FAULT_INFO => {
                self.task_fault_info(ctx, args).map(HandlerOutcome::Value)
            }
            abi::SYS_TASK_RESUME => {
                self.task_resume(ctx, args, queue).map(HandlerOutcome::Value)
            }
            abi::SYS_TASK_YIELD => self.task_yield(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_TASK_SET_PRIO => {
                self.task_set_prio(ctx, args, queue).map(HandlerOutcome::Value)
            }
            abi::SYS_THREAD_UPCALL_SET => {
                self.thread_upcall_set(ctx, args).map(HandlerOutcome::Value)
            }
            abi::SYS_UPCALL_RETURN => self.upcall_return(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_TASK_KICK => self.task_kick(ctx, args, queue).map(HandlerOutcome::Value),
            abi::SYS_UPCALL_BLOCK => self.upcall_block(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_TASK_INTERRUPT => {
                self.task_interrupt(ctx, args, queue).map(HandlerOutcome::Value)
            }
            abi::SYS_TASK_GROUP_KILL => {
                self.task_group_kill(ctx, args).map(HandlerOutcome::Value)
            }
            abi::SYS_WORKER_RECALL => {
                self.worker_recall(ctx, args).map(HandlerOutcome::Value)
            }
            abi::SYS_CAP_INFO => self.cap_info(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_CAP_SAME => self.cap_same(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_RANDOM => self.random_fill(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_RANDOM_ADD => self.random_add(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_MEM_PROTECT => self.mem_protect(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_IRQ_UNBIND => self.irq_unbind(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_IRQ_ACK => self.irq_ack(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_IRQ_AFFINITY => self.irq_affinity(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_FUTEX_WAIT => self.futex_wait(ctx, args),
            abi::SYS_FUTEX_WAKE => self
                .futex_wake(ctx, args, queue)
                .map(HandlerOutcome::Value),
            abi::SYS_MSI_ALLOC => self.msi_alloc(ctx, args),
            abi::SYS_MSI_FREE => self.msi_free(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_IPC_UPCALL_REGISTER => self
                .ipc_upcall_register(ctx, args)
                .map(HandlerOutcome::Value),
            abi::SYS_IPC_WORKER_DONATE => self.ipc_worker_donate(ctx, args),
            abi::SYS_IPC_WORKER_RETURN => self.ipc_worker_return(ctx, args),
            abi::SYS_CAP_MINT_INTO => {
                self.cap_mint_into(ctx, args).map(HandlerOutcome::Value)
            }
            abi::SYS_TASK_CREATE => self.task_create(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_TASK_CTX_CREATE => self.task_ctx_create(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_TASK_CTX_REGS => self.task_ctx_regs(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_TASK_TLS => self.task_tls(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_TASK_START => {
                self.task_start(ctx, args, queue).map(HandlerOutcome::Value)
            }
            abi::SYS_TASK_GROUP_CREATE => {
                self.task_group_create(ctx, args).map(HandlerOutcome::Value)
            }
            abi::SYS_TASK_GROUP_DESTROY => {
                self.task_group_destroy(ctx, args).map(HandlerOutcome::Value)
            }
            abi::SYS_TASK_GROUP_LIMIT => {
                self.task_group_limit(ctx, args).map(HandlerOutcome::Value)
            }
            abi::SYS_TASK_GROUP_QUERY => self
                .task_group_query(ctx, args)
                .map(|(value, usage)| HandlerOutcome::ValueWithAux(value, usage)),
            abi::SYS_SLEEP_HANDLE_CREATE => self
                .sleep_handle_create(ctx, args)
                .map(HandlerOutcome::Value),
            abi::SYS_SLEEP_WAIT => self.sleep_wait(ctx, args),
            abi::SYS_SLEEP_WAKE => self.sleep_wake(ctx, args, queue).map(HandlerOutcome::Value),
            abi::SYS_IRQ_BIND => self.irq_bind(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_MEM_ALLOC => self.mem_alloc(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_RESOURCE_CLAIM => self.resource_claim(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_PANIC_WRITE => self.panic_write(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_MEM_SLICE => self.mem_slice(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_MEM_MAP => self.mem_map(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_MEM_ANON => self.mem_anon(ctx, args, queue).map(HandlerOutcome::Value),
            abi::SYS_MEM_RESERVE => self.mem_reserve(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_MEM_UNRESERVE => self.mem_unreserve(ctx, args, queue).map(HandlerOutcome::Value),
            abi::SYS_MEM_MAP_RANGE => self.mem_map_range(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_MEM_SLICE_AT => self.mem_slice_at(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_POOL_QUERY => self.pool_query(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_POOL_SPLIT => self.pool_split(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_CPU_STATS => self
                .cpu_stats(args)
                .map(|(busy, idle)| HandlerOutcome::ValueWithAux(busy as usize, idle)),
            abi::SYS_AS_CPU_TIME => self.as_cpu_time(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_MEM_MOVE => self.mem_move(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_MEM_UNMAP => self.mem_unmap(ctx, args, queue).map(HandlerOutcome::Value),
            abi::SYS_AS_SNAPSHOT => self.as_snapshot(ctx, args, false, queue).map(HandlerOutcome::Value),
            abi::SYS_AS_SNAPSHOT_RANGE => self.as_snapshot(ctx, args, true, queue).map(HandlerOutcome::Value),
            abi::SYS_AS_CREATE => self.as_create(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_IPC_CHANNEL_CREATE => self
                .ipc_channel_create(ctx, args)
                .map(HandlerOutcome::Value),
            abi::SYS_IPC_SEND => self.ipc_send(ctx, args, queue),
            abi::SYS_IPC_TRY_SEND => self
                .ipc_try_send(ctx, args, queue)
                .map(HandlerOutcome::Value),
            abi::SYS_IPC_RECV => self.ipc_recv(ctx, args, queue),
            abi::SYS_IPC_TRY_RECV => self.ipc_try_recv(ctx, args, queue),
            abi::SYS_IPC_CHANNEL_NOTIFY => self
                .ipc_channel_notify(ctx, args, queue)
                .map(HandlerOutcome::Value),
            abi::SYS_IPC_CHANNEL_CLOSE => self
                .ipc_channel_close(ctx, args, queue)
                .map(HandlerOutcome::Value),
            abi::SYS_IPC_CHANNEL_ORPHAN_CLOSE => self
                .ipc_channel_orphan_close(ctx, args)
                .map(HandlerOutcome::Value),
            abi::SYS_DEVICE_REGISTER => self.device_register(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_DMA_ATTACH => self.dma_attach(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_DMA_MAP => self.dma_map(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_DMA_ADDRESS => self.dma_address(ctx, args).map(HandlerOutcome::Value),
            abi::SYS_DMA_UNMAP => self.dma_unmap(ctx, args).map(HandlerOutcome::Value),
            _ => Err(SysError::BadSyscall(number)),
        }
    }
}

/// Calls that leave a new object, mapping or record behind. The rest must
/// work when memory has run out: they free it, or let others go on.
const fn makes_something(number: usize) -> bool {
    use crate::abi::*;
    matches!(
        number,
        SYS_CAP_MINT | SYS_CAP_MINT_INTO | SYS_BOOT_CAP_LOOKUP | SYS_IOPORT_SLICE | SYS_RESOURCE_CLAIM
            | SYS_MEM_ALLOC | SYS_MEM_SLICE | SYS_MEM_SLICE_AT | SYS_POOL_SPLIT
            | SYS_MEM_MAP | SYS_MEM_MAP_RANGE | SYS_MEM_ANON | SYS_MEM_RESERVE | SYS_MEM_MOVE | SYS_MEM_PROTECT
            | SYS_AS_CREATE | SYS_AS_SNAPSHOT | SYS_AS_SNAPSHOT_RANGE
            | SYS_TASK_CREATE | SYS_TASK_CTX_CREATE | SYS_TASK_GROUP_CREATE
            | SYS_SLEEP_HANDLE_CREATE | SYS_IPC_CHANNEL_CREATE
            | SYS_IRQ_BIND | SYS_MSI_ALLOC | SYS_DEVICE_REGISTER | SYS_DMA_ATTACH | SYS_DMA_MAP
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{frame, TestEnv};
    use crate::syserr::{code, decode_error};
    use system_types::task::Process;

    fn env_with_task() -> (TestEnv, ProcessId, TaskId) {
        let env = TestEnv::new(4, 8, 4, 4);
        let pid = env.procs.create(Process::new()).unwrap();
        let task = env.spawn_running(pid, 10);
        (env, pid, task)
    }

    #[test]
    fn dispatch_unknown_number_writes_negative_code() {
        let (env, pid, task) = env_with_task();
        let sc = env.syscall();
        let ctx = env.ctx(task, pid);
        let mut f = frame(9999, [0; 6]);
        assert_eq!(sc.dispatch(&ctx, &mut f, &mut env.queue.lock()), SyscallFlow::Returned);
        assert!(f.result_set, "результат обязан быть записан в кадр");
        assert_eq!(f.result, encode_error(code::BAD_SYSCALL));
        assert_eq!(decode_error(f.result), Some(code::BAD_SYSCALL));
    }

    #[test]
    fn without_memory_only_new_things_are_refused() {
        let (env, pid, task) = env_with_task();
        let ctx = env.ctx(task, pid);
        let call = |number, gate: fn() -> bool| {
            let mut f = frame(number, [0; 6]);
            env.syscall().with_memory_gate(gate).dispatch(&ctx, &mut f, &mut env.queue.lock());
            decode_error(f.result)
        };
        let made = env.procs.with_process_ref(pid, |p| p.owned_object_ids::<system_types::kobject::SyncKObj>().len()).unwrap();
        assert_eq!(call(crate::abi::SYS_SLEEP_HANDLE_CREATE, || false), Some(code::MAP_OUT_OF_MEMORY));
        assert_eq!(env.procs.with_process_ref(pid, |p| p.owned_object_ids::<system_types::kobject::SyncKObj>().len()).unwrap(), made);
        assert_eq!(call(crate::abi::SYS_SLEEP_HANDLE_CREATE, || true), None);
        // What frees, ends or passes on goes through to its own answer.
        use crate::abi::*;
        for number in [SYS_CAP_DESTROY, SYS_CAP_REVOKE, SYS_MEM_UNMAP, SYS_TASK_KILL, SYS_TASK_GROUP_KILL, SYS_IPC_TRY_SEND, SYS_DMA_UNMAP] {
            assert_ne!(call(number, || false), Some(code::MAP_OUT_OF_MEMORY), "call {number}");
        }
    }

    #[test]
    fn syscall_state_is_borrowed_not_global() {
        // Диспетчер собирается из стековых локалов и работает без единого
        // статика — это и есть свойство, которое фиксирует тест.
        let (env, pid, task) = env_with_task();
        let sc = env.syscall();
        let ctx = env.ctx(task, pid);
        let mut f = frame(usize::MAX, [0; 6]);
        assert_eq!(sc.dispatch(&ctx, &mut f, &mut env.queue.lock()), SyscallFlow::Returned);
        assert_eq!(
            decode_error(f.result),
            Some(code::BAD_SYSCALL),
            "незанятый номер обязан отклоняться до разбора аргументов"
        );
        assert_eq!(env.reg.home(task), Some(env.me));
        assert_eq!(env.reg.route(task), Some(env.me), "тень публикует home");
    }
}
