//! TASK-группа: программы (TCB), планировочные контексты (потоки),
//! регистры, TLS, старт, выход.
//!
//! Модель шага 20: TCB и планировочный контекст РАЗДЕЛЬНЫ. TCB —
//! «программа с потоками»: якорь общей памяти (AS процесса-владельца),
//! контексты делят её, но несут собственные регистры, стеки и TLS.
//! Ядро ELF не парсит: вход/стек контекста сообщает загрузчик
//! юзерспейса (`task_ctx_regs`).
//!
//! Полный конвейер загрузки кода в НОВЫЙ процесс начинается с
//! [`crate::mem::as_create`] (пустое AS + кап у загрузчика), затем
//! [`crate::mem::mem_map`] кладёт код/стек/TLS в новое AS — и только
//! потом эта группа: TCB → контекст → регистры → TLS → старт.

use crate::abi::{self, CapKind};
use crate::cap::CapHandle;
use crate::SysResult;
use crate::syscall::{syscall2, syscall3, syscall6};

/// `TASK_CREATE(as_handle, as_kind) -> tcb_handle`.
///
/// Заводит TCB (программу) в процессе-владельце AS: право `MAP` на
/// AS-капе — полномочие заводить программы. Контейнер НЕ исполняется:
/// потоки заводит [`task_ctx_create`]. Результат — владельческий кап
/// `TcbKObj` (WRITE — заводить контексты, TRANSFER — передать якорь).
pub fn task_create(aspace: CapHandle, as_kind: CapKind) -> SysResult {
    syscall2(abi::SYS_TASK_CREATE, aspace.0, as_kind.to_arg())
}

/// `TASK_CTX_CREATE(tcb_handle, tcb_kind, prio) -> ctx_handle`.
///
/// Заводит планировочный контекст (поток) под TCB: право `WRITE` на
/// TCB-капе. Контекст наследует общую память программы (AS
/// процесса-владельца), получает kernel-стек и приходит в `Init` БЕЗ
/// регистров — до [`task_ctx_regs`] его нельзя запускать
/// (`TASK_NO_REGS`). Результат — владельческий кап `TaskKObj`.
/// `prio <= 2^20-1`; важнее, чем разрешено группе программы
/// (`TG_QUOTA_PRIO`), — `TASK_GROUP_QUOTA`.
pub fn task_ctx_create(tcb: CapHandle, tcb_kind: CapKind, prio: usize) -> SysResult {
    syscall3(
        abi::SYS_TASK_CTX_CREATE,
        tcb.0,
        tcb_kind.to_arg(),
        prio,
    )
}

/// `TASK_CTX_REGS(ctx_handle, ctx_kind, entry, user_stack, arg0, arg1)`.
///
/// Настройка стартовых регистров контекста: ядро ELF не парсит — адрес
/// входа и стек юзера сообщает загрузчик. `arg0`/`arg1` — два стартовых
/// аргумента ABI (x86-64: rdi/rsi; например функция+данные потока или
/// argc/argv программы). Только для Init-контекстов (после старта —
/// `TASK_NOT_INIT`). Контракт: `entry != 0` и выровнен на 16,
/// `user_stack != 0`.
pub fn task_ctx_regs(
    ctx: CapHandle,
    ctx_kind: CapKind,
    entry: usize,
    user_stack: usize,
    arg0: usize,
    arg1: usize,
) -> SysResult {
    syscall6(
        abi::SYS_TASK_CTX_REGS,
        ctx.0,
        ctx_kind.to_arg(),
        entry,
        user_stack,
        arg0,
        arg1,
    )
}

/// `TASK_TLS(ctx_handle, ctx_kind, tls_va)` — право `WRITE` на капе.
///
/// Привязка TLS-vmap: адрес обязан быть живым отображением в AS
/// процесса-владельца контекста (порядок: `mem_map` страницы TLS -> этот
/// вызов -> `task_start`). Установка регистров: база сегмента FS
/// (x86-64) кладётся в кадр контекста; ядро пишет её в MSR на каждом
/// входе в юзер. Только для Init-контекстов (после старта —
/// `TASK_NOT_INIT`).
pub fn task_tls(ctx: CapHandle, ctx_kind: CapKind, tls_va: usize) -> SysResult {
    syscall3(abi::SYS_TASK_TLS, ctx.0, ctx_kind.to_arg(), tls_va)
}

/// `TASK_START(ctx_handle, ctx_kind)` — право `SCHED` на капе.
///
/// Требует настроенных регистров ([`task_ctx_regs`]) — иначе
/// `TASK_NO_REGS`. `Init -> Ready` + постановка в ready-очередь ядра,
/// где контекст создан (старт с чужого ядра — `REG_NOT_OWNER`).
/// Повторный старт — `TASK_NOT_INIT`.
pub fn task_start(ctx: CapHandle, ctx_kind: CapKind) -> SysResult {
    syscall2(abi::SYS_TASK_START, ctx.0, ctx_kind.to_arg())
}

/// `TASK_EXIT(status)` — не возвращается (kill-путь п.7: reap + teardown).
pub fn task_exit(status: usize) -> ! {
    let _ = crate::syscall::syscall1(crate::abi::SYS_TASK_EXIT, status);
    unreachable!("TASK_EXIT не возвращается: kill до возврата в юзер")
}

// ---------- Шаг 24: супервизия ----------

/// `TASK_KILL(task, kind)` — право `SCHED`: убить чужой контекст.
///
/// Асинхронно (safe-point модель): не-исполняющуюся жертву диспетчер
/// разбирает сразу после возврата (kill-очередь ядра), исполняющуюся —
/// её собственное ядро на ближайшей безопасной точке (выход из
/// сисколла / решение таймера). Смерть срабатывает EXIT_BIND жертвы
/// со словом [`abi::TASK_DEATH_KILL`]. Повторный вызов идемпотентен.
pub fn task_kill(task: CapHandle, task_kind: CapKind) -> SysResult {
    syscall2(abi::SYS_TASK_KILL, task.0, task_kind.to_arg())
}

/// `TASK_INTERRUPT(task, kind)` (право SCHED): оборвать ОДНО блокирующее
/// ожидание задачи. SLEEP_WAIT/FUTEX_WAIT вернут [`abi::SLEEP_INTR_BADGE`],
/// IPC_SEND/IPC_RECV — [`abi::code::IPC_INTERRUPTED`] (готовые данные
/// выигрывают). Прерывание защёлкивается: пришедшее до парковки оборвёт
/// ближайшее ожидание. Ответ: 1 — задача разбужена из парковки, иначе 0.
pub fn task_interrupt(task: CapHandle, task_kind: CapKind) -> SysResult {
    syscall2(abi::SYS_TASK_INTERRUPT, task.0, task_kind.to_arg())
}

/// `THREAD_UPCALL_SET(entry, alt_base, alt_len)`: точка входа исключений
/// и толчков ЭТОГО потока (`entry == 0` — снять). Подробности — в
/// `nomad.h` (раздел «Exceptions and kicks»).
pub fn thread_upcall_set(entry: usize, alt_base: usize, alt_len: usize) -> SysResult {
    crate::syscall::syscall3(abi::SYS_THREAD_UPCALL_SET, entry, alt_base, alt_len)
}

/// Регистры потока в кадре upcall (порядок = `nomad_user_regs`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserRegs {
    pub rax: u64, pub rcx: u64, pub rdx: u64, pub rbx: u64, pub rbp: u64,
    pub rsi: u64, pub rdi: u64, pub r8: u64, pub r9: u64, pub r10: u64,
    pub r11: u64, pub r12: u64, pub r13: u64, pub r14: u64, pub r15: u64,
    pub rip: u64, pub rsp: u64, pub rflags: u64,
}

/// Кадр upcall на стеке потока (`nomad_upcall_frame`): сюда ядро кладёт
/// состояние перед входом.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UpcallFrame {
    /// Младшие 32 бита — вектор x86 ([`UPCALL_KICK`] — толчок),
    /// старшие — код ошибки.
    pub reason: u64,
    /// CR2 для #PF, иначе 0.
    pub fault_addr: u64,
    /// Блокировка до входа; `upcall_return` вернёт её.
    pub blocked: u64,
    pub reserved: u64,
    pub regs: UserRegs,
}

/// Причина «толчок» (`TASK_KICK`) в [`UpcallFrame::reason`].
pub const UPCALL_KICK: u64 = 0xFFFF_FFFF;

/// `UPCALL_RETURN(frame)`: восстановить регистры и блокировку из кадра. При
/// успехе не возвращается.
pub fn upcall_return(frame: *const UpcallFrame) -> SysResult {
    crate::syscall::syscall1(abi::SYS_UPCALL_RETURN, frame as usize)
}

/// `TASK_KICK(task, kind)` (право SCHED): толкнуть поток в его upcall.
/// Ответ: 1 — задача разбужена из ожидания, иначе 0.
pub fn task_kick(task: CapHandle, task_kind: CapKind) -> SysResult {
    syscall2(abi::SYS_TASK_KICK, task.0, task_kind.to_arg())
}

/// `UPCALL_BLOCK(on)`: поставить/снять блокировку входа в upcall ЭТОГО
/// потока; возвращает прежнюю (0/1).
pub fn upcall_block(on: bool) -> SysResult {
    crate::syscall::syscall1(abi::SYS_UPCALL_BLOCK, usize::from(on))
}

/// `TASK_EXIT_BIND(task, kind, target, target_kind, badge)` — право
/// `WRITE` на капе задачи: подписка на смерть.
///
/// Тип цели выбирает род доставки: хендл сна (SyncKObj, право WAIT) —
/// разбудит бейджем; канал (ChannelKObj, право READ) — положит сообщение
/// со словом смерти ([`abi::TASK_DEATH_*`]|причина).
pub fn task_exit_bind(
    task: CapHandle,
    task_kind: CapKind,
    target: CapHandle,
    target_kind: CapKind,
    badge: usize,
) -> SysResult {
    crate::syscall::syscall5(
        abi::SYS_TASK_EXIT_BIND,
        task.0,
        task_kind.to_arg(),
        target.0,
        target_kind.to_arg(),
        badge,
    )
}

/// `TASK_FAULT_BIND(task, kind, target, target_kind, badge)` — право
/// `WRITE`: фолт ВМЕСТО kill останавливает задачу и будит обработчика
/// (значение = вектор фолта, бейдж = бейдж привязки). Подробности —
/// [`task_fault_info`], решение — [`task_resume`].
pub fn task_fault_bind(
    task: CapHandle,
    task_kind: CapKind,
    target: CapHandle,
    target_kind: CapKind,
    badge: usize,
) -> SysResult {
    crate::syscall::syscall5(
        abi::SYS_TASK_FAULT_BIND,
        task.0,
        task_kind.to_arg(),
        target.0,
        target_kind.to_arg(),
        badge,
    )
}

/// Детали фолта остановленной задачи: `[vector, errcode, rip, addr]`
/// (адрес — CR2 для #PF, 0 прочее). `buf` — 32 байта.
pub struct FaultInfo {
    pub vector: u64,
    pub errcode: u64,
    pub rip: u64,
    pub addr: u64,
}

/// Разбор буфера `TASK_FAULT_INFO` (little-endian).
pub fn parse_fault_info(buf: &[u8]) -> FaultInfo {
    let w = |i: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[i * 8..(i + 1) * 8]);
        u64::from_le_bytes(b)
    };
    FaultInfo {
        vector: w(0),
        errcode: w(1),
        rip: w(2),
        addr: w(3),
    }
}

/// `TASK_FAULT_INFO(task, kind, buf, len) -> байт` — право `READ`.
/// `len == 0` — размер записи (32).
pub fn task_fault_info(task: CapHandle, task_kind: CapKind, buf: usize, len: usize) -> SysResult {
    crate::syscall::syscall4(abi::SYS_TASK_FAULT_INFO, task.0, task_kind.to_arg(), buf, len)
}

/// `TASK_RESUME(task, kind, action, rip)` — право `SCHED`: закрыть цикл
/// фолта. Действия — [`abi::RESUME_*`]; `rip` нужен только для
/// `RESUME_SET_RIP`.
pub fn task_resume(task: CapHandle, task_kind: CapKind, action: usize, rip: usize) -> SysResult {
    crate::syscall::syscall4(abi::SYS_TASK_RESUME, task.0, task_kind.to_arg(), action, rip)
}

/// `TASK_YIELD()` — отдать квант добровольно (дешёвая точка вытеснения
/// для длинных циклов).
pub fn task_yield() -> SysResult {
    crate::syscall::syscall0(abi::SYS_TASK_YIELD)
}

/// `TASK_SET_PRIO(task, kind, prio)` — право `SCHED`: смена БАЗОВОГО
/// приоритета (бустнутая PI-задача сохраняет эффективный до снятия).
/// Важнее, чем разрешено группе задачи (`TG_QUOTA_PRIO`), —
/// `TASK_GROUP_QUOTA`.
pub fn task_set_prio(task: CapHandle, task_kind: CapKind, prio: usize) -> SysResult {
    syscall3(abi::SYS_TASK_SET_PRIO, task.0, task_kind.to_arg(), prio)
}
