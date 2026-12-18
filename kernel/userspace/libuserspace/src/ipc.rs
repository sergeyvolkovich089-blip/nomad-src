//! IPC-группа сисколлов (шаг 15/23): каналы + донат воркера.
//!
//! Полоса `SYS_IPC_*` пришла в обёртку шагом 23 (раньше считалась
//! доменом крейта nipc — см. CHANGES шаг 18): транспорт стал первым
//! классом libuserspace, поверх него построен рантайм [`crate::urpc`].

use crate::abi::{self, CapKind};
use crate::cap::CapHandle;
use crate::syscall::{
    syscall1, syscall2, syscall3_aux, syscall4_aux, syscall6,
};
use crate::SysResult;

/// `IPC_CHANNEL_CREATE(capacity) -> owned_handle` (права READ|WRITE|
/// TRANSFER: WRITE — отправлять, READ — получать; mint с сужением калирует
/// роли). Транспорт — кольцо Вьюкова; ёмкость 2..=4096, степень двойки.
pub fn ipc_channel_create(capacity: usize) -> SysResult {
    syscall1(abi::SYS_IPC_CHANNEL_CREATE, capacity)
}

/// `IPC_SEND(handle, kind, value)` — блокирующая отправка слова БЕЗ
/// капов (бейдж капа едет с сообщением: владельческий — 0, REF — бейдж
/// чеканки). С капом — [`ipc_send_cap`].
pub fn ipc_send(chan: CapHandle, kind: CapKind, value: usize) -> SysResult {
    // Полигон 2026-12-05: ABI «cap_h == 0 — без капа» обязан
    // выполняться ЯВНО: syscall3 оставлял r10/r8/r9 от прошлых
    // вычислений, и ядро честно видело «кап есть» (r10=word-остаток)
    // и мусорный флаг (r9=кольцевой счётчик) → BAD_ARGUMENT.
    // Нулевые хвосты — слово без капа, как контракт требует.
    syscall6(abi::SYS_IPC_SEND, chan.0, kind.to_arg(), value, 0, 0, 0)
}

/// `IPC_SEND(handle, kind, value, cap_h, cap_kind, flags)` —
/// блокирующая отправка с КАПОМ-В-СООБЩЕНИИ (шаг 24, Zircon/Mach).
///
/// * `cap_h == 0` — слово без капов (как [`ipc_send`]);
/// * перенос (`copy == false`): REF-источник с `TRANSFER` — ссылка
///   покидает таблицу отправителя, счётчик источника не меняется;
/// * копия (`copy == true`): новая ссылка, счётчик источника +1;
///   REF-источник обязан нести `MINT`.
///
/// Полное кольцо: неудачная попытка возвращает кап в таблицу
/// (рестарт-протокол ядра переисполняет сисколл идемпотентно).
pub fn ipc_send_cap(
    chan: CapHandle,
    kind: CapKind,
    value: usize,
    cap: CapHandle,
    cap_kind: CapKind,
    copy: bool,
) -> SysResult {
    syscall6(
        abi::SYS_IPC_SEND,
        chan.0,
        kind.to_arg(),
        value,
        cap.0,
        cap_kind.to_arg(),
        if copy { abi::IPC_CAP_COPY } else { 0 },
    )
}

/// `IPC_RECV(handle, kind, cap_buf, cap_buf_len) -> (value, badge)` —
/// блокирующий приём с буфером хендлов (шаг 24).
///
/// `cap_buf` — u64-слова: [0] — число капов, [1..=n] — новые хендлы
/// приёмника; ёмкость `cap_buf_len` — ВКЛЮЧАЯ слово счётчика.
/// Сообщение с капами у приёмника без буфера — ошибка
/// [`abi::code::IPC_HAS_CAPS`] (сообщение остаётся в канале).
pub fn ipc_recv_buf(
    chan: CapHandle,
    kind: CapKind,
    cap_buf: usize,
    cap_buf_len: usize,
) -> (SysResult, u64) {
    syscall4_aux(abi::SYS_IPC_RECV, chan.0, kind.to_arg(), cap_buf, cap_buf_len)
}

/// `IPC_RECV(handle, kind) -> (value, badge)` — блокирующий приём слова
/// без буфера капов (совместимость шага 15).
pub fn ipc_recv(chan: CapHandle, kind: CapKind) -> (SysResult, u64) {
    syscall3_aux(abi::SYS_IPC_RECV, chan.0, kind.to_arg(), 0)
}

/// `IPC_TRY_SEND(handle, kind, value)` — неблокирующая отправка
/// (полное кольцо — [`abi::code::IPC_WOULD_BLOCK`]).
pub fn ipc_try_send(chan: CapHandle, kind: CapKind, value: usize) -> SysResult {
    // Та же дисциплина нулевых хвостов, что ipc_send (полигон
    // 2026-12-05): r10/r8/r9 не наследуются — «без капа» явно.
    syscall6(abi::SYS_IPC_TRY_SEND, chan.0, kind.to_arg(), value, 0, 0, 0)
}

/// `IPC_TRY_SEND` с капом (семантика — как [`ipc_send_cap`]).
pub fn ipc_try_send_cap(
    chan: CapHandle,
    kind: CapKind,
    value: usize,
    cap: CapHandle,
    cap_kind: CapKind,
    copy: bool,
) -> SysResult {
    syscall6(
        abi::SYS_IPC_TRY_SEND,
        chan.0,
        kind.to_arg(),
        value,
        cap.0,
        cap_kind.to_arg(),
        if copy { abi::IPC_CAP_COPY } else { 0 },
    )
}

/// `IPC_TRY_RECV(handle, kind, cap_buf, cap_buf_len)` — неблокирующий
/// приём (буфер капов — как [`ipc_recv_buf`]).
pub fn ipc_try_recv_buf(
    chan: CapHandle,
    kind: CapKind,
    cap_buf: usize,
    cap_buf_len: usize,
) -> (SysResult, u64) {
    syscall4_aux(abi::SYS_IPC_TRY_RECV, chan.0, kind.to_arg(), cap_buf, cap_buf_len)
}

/// `IPC_TRY_RECV(handle, kind) -> (value, badge)` — неблокирующий приём слова.
pub fn ipc_try_recv(chan: CapHandle, kind: CapKind) -> (SysResult, u64) {
    syscall3_aux(abi::SYS_IPC_TRY_RECV, chan.0, kind.to_arg(), 0)
}

/// `WORKER_RECALL(worker, kind)` — право `SCHED` (шаг 24, «следующий
/// шаг» из шага 23): принудительный отзыв воркера у приёмника.
///
/// Асинхронно (safe-point модель): безопасная точка воркера (выход из
/// сисколла / решение таймера) снимает верхнюю ступень донатов — снимок
/// кадра возвращается, заём группы приёмника возмещается, CR3 — к
/// процессу предыдущего уровня. Воркер продолжится с точки доната
/// (rax = 0, как успешный [`worker_donate`]). Без активного доната —
/// [`abi::code::IPC_NO_DONATION`].
pub fn worker_recall(worker: CapHandle, worker_kind: CapKind) -> SysResult {
    syscall2(abi::SYS_WORKER_RECALL, worker.0, worker_kind.to_arg())
}

/// `IPC_CHANNEL_CLOSE(handle, kind)` — graceful-close: новые отправки —
/// CLOSED, получатели дочитывают остаток, затем CLOSED. Право READ:
/// закрывает приёмная сторона, не отправитель.
pub fn ipc_channel_close(chan: CapHandle, kind: CapKind) -> SysResult {
    syscall2(abi::SYS_IPC_CHANNEL_CLOSE, chan.0, kind.to_arg())
}

/// `IPC_CHANNEL_ORPHAN_CLOSE(handle, OWNED)` — ядро закроет канал
/// (graceful), когда уйдёт последняя ссылка на него и останется только
/// кап владельца: смерть держателя, `CAP_DESTROY`. Срабатывает переход,
/// так что включать можно до выдачи первой ссылки. Клиент так узнаёт
/// о смерти сервера, державшего отправителя в его канал ответа.
pub fn ipc_channel_orphan_close(chan: CapHandle) -> SysResult {
    syscall2(abi::SYS_IPC_CHANNEL_ORPHAN_CLOSE, chan.0, CapKind::Owned.to_arg())
}

/// `IPC_CHANNEL_NOTIFY(ch, ch_kind, sync, sync_kind, badge)`: доставки
/// в канал и его close будят хендл сна `sync` словом `badge` (ненулевым).
/// Привязка сразу будит хендл один раз (сообщения до неё не теряются).
pub fn ipc_channel_notify(
    chan: CapHandle,
    chan_kind: CapKind,
    sync: CapHandle,
    sync_kind: CapKind,
    badge: usize,
) -> SysResult {
    crate::syscall::syscall5(
        abi::SYS_IPC_CHANNEL_NOTIFY,
        chan.0,
        chan_kind.to_arg(),
        sync.0,
        sync_kind.to_arg(),
        badge,
    )
}

/// Снять нотификацию канала.
pub fn ipc_channel_unnotify(chan: CapHandle, chan_kind: CapKind) -> SysResult {
    crate::syscall::syscall3(
        abi::SYS_IPC_CHANNEL_NOTIFY,
        chan.0,
        chan_kind.to_arg(),
        abi::IPC_NOTIFY_NONE,
    )
}

/// `UPCALL_REGISTER(entry, stack)` (шаг 23) — зарегистрировать upcall-точку
/// СВОЕГО процесса: сюда ядро заводит донат-воркеров
/// ([`worker_donate`]). Вход получает rdi = бейдж донат-капа,
/// rsi = донор. `stack` обязан быть выровнен на 16 (контракт трамплина).
pub fn ipc_upcall_register(entry: usize, stack: usize) -> SysResult {
    syscall2(abi::SYS_IPC_UPCALL_REGISTER, entry, stack)
}

/// `WORKER_DONATE(as_handle, as_kind)` (шаг 23, URPC) — задонатить
/// ТЕКУЩИЙ воркер процессу-приёмнику: кап AS с правом
/// [`crate::cap::Rights::DONATE`]. Воркер мигрирует в зарегистрированную
/// приёмником точку входа; возврат — [`worker_return`] (ровно к точке
/// доната). Пользовательские данные едут в общей памяти — не в регистрах.
pub fn worker_donate(endpoint: CapHandle, kind: CapKind) -> SysResult {
    syscall2(abi::SYS_IPC_WORKER_DONATE, endpoint.0, kind.to_arg())
}

/// `WORKER_RETURN(status)` (шаг 23) — вернуть заимствованный воркер на
/// один уровень доната: воркер продолжится с точки доната,
/// rax = `status`.
pub fn worker_return(status: usize) -> SysResult {
    syscall1(abi::SYS_IPC_WORKER_RETURN, status)
}
