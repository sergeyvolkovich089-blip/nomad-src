//! Sleep-группа: хендлы сна, ожидание, побудка, привязка IRQ.

use crate::abi::{self, CapKind};
use crate::cap::{CapHandle, Rights};
use crate::syscall::{syscall3, syscall6};
use crate::SysResult;

/// `SLEEP_HANDLE_CREATE() -> owned_handle` (SyncKObj).
pub fn sleep_handle_create() -> SysResult {
    crate::syscall::syscall0(abi::SYS_SLEEP_HANDLE_CREATE)
}

/// `SLEEP_WAIT(handle, kind, deadline) -> badge_word` — либо блокирует.
///
/// Ждёт вечно; проснувшись, задача получает в результате бейдж побудки.
pub fn sleep_wait(handle: CapHandle, kind: CapKind) -> SysResult {
    sleep_wait_until(handle, kind, abi::SLEEP_DEADLINE_FOREVER)
}

/// `SLEEP_WAIT` с абсолютным дедлайном (`TIME_NOW`-тики; правка
/// 2026-12-08). Истечение — слово с битом [`abi::FUTEX_TIMEOUT_BADGE`].
pub fn sleep_wait_until(handle: CapHandle, kind: CapKind, deadline: usize) -> SysResult {
    syscall3(abi::SYS_SLEEP_WAIT, handle.0, kind.to_arg(), deadline)
}

/// `SLEEP_WAKE(handle, kind, badge_word)`; биты результата — WAKE_*.
pub fn sleep_wake(handle: CapHandle, kind: CapKind, badge: usize) -> SysResult {
    syscall3(abi::SYS_SLEEP_WAKE, handle.0, kind.to_arg(), badge)
}

/// `IRQ_BIND(irq_handle, irq_kind, sync_handle, sync_kind, badge)`:
/// линия IRQ (GSI) получает право будить очередь ожидания.
pub fn irq_bind(irq: CapHandle, sync: CapHandle, badge: usize) -> SysResult {
    let _ = Rights::ACK; // политику прав проверяет ядро по типу
    irq_bind_kind(irq, CapKind::Owned, sync, CapKind::Owned, badge)
}

/// `IRQ_BIND` с родами обоих капов явными. Заведомо-Ref линия — форма
/// каждого порождённого драйвера (tranche `ROLE_IRQ` — mint садит
/// ссылку); [`irq_bind`] с жёстким Owned/Owned — форма модуля 0 (init)
/// и собственных заявок `MSI_ALLOC`. Ядро принимает роды аргументами
/// (без фолбэка), так что обёртка не меняет контракт.
///
/// Режим линии (шестой аргумент) — явный ноль, «не трогать»: без него
/// ядро прочло бы остаток `r9`, а для MSI любой режим — отказ.
pub fn irq_bind_kind(
    irq: CapHandle,
    irq_kind: CapKind,
    sync: CapHandle,
    sync_kind: CapKind,
    badge: usize,
) -> SysResult {
    syscall6(
        abi::SYS_IRQ_BIND,
        irq.0,
        irq_kind.to_arg(),
        sync.0,
        sync_kind.to_arg(),
        badge,
        0,
    )
}

/// `IRQ_UNBIND(irq, kind)` — право `WRITE` (шаг 24): парность к
/// [`irq_bind`] — снять привязку линии (ждал навсегда с шага 15).
pub fn irq_unbind(irq: CapHandle, irq_kind: CapKind) -> SysResult {
    crate::syscall::syscall2(abi::SYS_IRQ_UNBIND, irq.0, irq_kind.to_arg())
}

/// `IRQ_ACK(irq, kind)` — право `ACK`: драйвер обслужил устройство,
/// уровневая линия открывается снова. EOI ядро сделало само; у MSI
/// открывать нечего, ответ — 0.
pub fn irq_ack(irq: CapHandle, irq_kind: CapKind) -> SysResult {
    crate::syscall::syscall2(abi::SYS_IRQ_ACK, irq.0, irq_kind.to_arg())
}

// ---------- Шаг 25: футекс (ключ — sync-объект) ----------

/// `FUTEX_WAIT(uaddr, expected, sync_handle, sync_kind, deadline)
/// -> badge_word` — уснуть на футекс-слове, живущем на sync-объекте
/// ядра (хендл сна — в ключе юзерспейса: раскладка «футекс = атомик
/// + хендл» — дело библиотеки).
///
/// Слово — 4 байта по `uaddr`. Несовпадение со `expected` —
/// `FUTEX_VALUE_MISMATCH` (EAGAIN: конкурент раньше). Пробуждение
/// возвращает бейдж очереди ([`abi::FUTEX_WAKE_WORD`]); таймаут —
/// [`abi::FUTEX_TIMEOUT_BADGE`] в бейдже. `deadline` — АБСОЛЮТНЫЕ тики
/// `TIME_NOW` (FOREVER — вечное ожидание).
///
/// Обычный контур мьютекса: `while !CAS(uaddr, 0, 1) { wait(uaddr, 0) }`,
/// освобождение: `store(0) + wake(1)`.
pub fn futex_wait(
    uaddr: usize,
    expected: usize,
    sync: CapHandle,
    kind: CapKind,
    deadline: usize,
) -> SysResult {
    crate::syscall::syscall5(
        abi::SYS_FUTEX_WAIT,
        uaddr,
        expected,
        sync.0,
        kind.to_arg(),
        deadline,
    )
}

/// `FUTEX_WAKE(sync_handle, sync_kind, count) -> число разбуженных` —
/// право `SIGNAL`. Будит до `count` ждущих (FIFO).
pub fn futex_wake(sync: CapHandle, kind: CapKind, count: usize) -> SysResult {
    crate::syscall::syscall3(abi::SYS_FUTEX_WAKE, sync.0, kind.to_arg(), count)
}

/// `IRQ_AFFINITY(irq_handle, irq_kind, cpu)` — право `WRITE` (шаг 25):
/// маршрут доставки линии на CPU. MSI — перезапись IRTE (сообщение и
/// таблица устройства не меняются), GSI — redirect-запись IO-APIC.
/// Доставка будит ждущего на его home-ядре: аффинность выбирает, чей
/// LAPIC примет прерывание.
pub fn irq_affinity(irq: CapHandle, irq_kind: CapKind, cpu: usize) -> SysResult {
    crate::syscall::syscall3(abi::SYS_IRQ_AFFINITY, irq.0, irq_kind.to_arg(), cpu)
}
