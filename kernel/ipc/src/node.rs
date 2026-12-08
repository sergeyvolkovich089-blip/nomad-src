//! Фасад IPC-узла: капабилити-операции каналов — блокирующие,
//! неблокирующие и с таймаутом; чеканка, деривация, close, ревокация.

use alloc::sync::Arc;
#[cfg(feature = "std")]
use core::time::Duration;

use crate::cap::{AcqErr, CapInfo, CapTable, Capability, Entry, Perms};
use crate::channel::{ChannelCore, Envelope};

/// Отказ отправки. Ошибка ВСЕГДА возвращает сообщение владельцу —
/// транспорт не теряет значение ни на одном пути.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendError<T> {
    /// Хендл не существует (поколение не совпало / слот пуст).
    BadCap(T),
    /// У капабилити нет права SEND.
    PermDenied(T),
    /// Канал/капабилити отозван.
    Revoked(T),
    /// Канал закрыт (graceful): получатель дочитывает остаток.
    Closed(T),
    /// Неблокирующий вызов: кольцо полно.
    WouldBlock(T),
    /// Время вышло.
    TimedOut(T),
}

/// Беззначный вид отказа отправки (сопоставление без разбора значения).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendErrorKind {
    BadCap,
    PermDenied,
    Revoked,
    Closed,
    WouldBlock,
    TimedOut,
}

impl<T> SendError<T> {
    /// Вид отказа.
    pub fn kind(&self) -> SendErrorKind {
        match self {
            SendError::BadCap(_) => SendErrorKind::BadCap,
            SendError::PermDenied(_) => SendErrorKind::PermDenied,
            SendError::Revoked(_) => SendErrorKind::Revoked,
            SendError::Closed(_) => SendErrorKind::Closed,
            SendError::WouldBlock(_) => SendErrorKind::WouldBlock,
            SendError::TimedOut(_) => SendErrorKind::TimedOut,
        }
    }

    /// Вернуть сообщение (оно всегда на руках у отказа).
    pub fn into_message(self) -> T {
        match self {
            SendError::BadCap(v)
            | SendError::PermDenied(v)
            | SendError::Revoked(v)
            | SendError::Closed(v)
            | SendError::WouldBlock(v)
            | SendError::TimedOut(v) => v,
        }
    }
}

/// Отказ получения.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecvError {
    /// Хендл не существует.
    BadCap,
    /// Нет права RECV.
    PermDenied,
    /// Канал/капабилити отозван.
    Revoked,
    /// Канал закрыт, очередь дочитана.
    Closed,
    /// Неблокирующий вызов: очередь пуста.
    WouldBlock,
    /// Время вышло.
    TimedOut,
}

/// Отказ капабилити-операции.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapError {
    /// Хендл не существует.
    BadCap,
    /// Запись отозвана.
    Revoked,
    /// Нет нужных прав (в т.ч. нарушение сужения при деривации).
    PermDenied,
}

/// Принятое сообщение: значение + бейдж отправившего капабилити.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message<T> {
    /// Значение.
    pub value: T,
    /// Бейдж капабилити отправителя (0 у стартового send-капа,
    /// производные несут бейдж чеканки — «send/recv с бейджем»
    /// ChannelKObj).
    pub badge: u64,
}

/// Режим блокировки внутренней петли.
enum Block {
    Try,
    Forever,
}

struct NodeInner<T> {
    table: CapTable<T>,
}

/// Удержание ссылки на запись в пределах одного вызова: держится на
/// всё время блокирующей операции — ревокация не освободит слот под
/// ногами работающего вызова (pending-модель шага 12).
struct TableHold<'a, T: Send> {
    table: &'a CapTable<T>,
    entry: Arc<Entry<T>>,
}

impl<T: Send> Drop for TableHold<'_, T> {
    fn drop(&mut self) {
        self.table.release(&self.entry);
    }
}

/// IPC-узел: каналы + таблица капабилити. `Clone` — то же самое
/// разделяемое состояние (узел один, хендлы у него разные).
pub struct IpcNode<T> {
    inner: Arc<NodeInner<T>>,
}

impl<T: Send> Clone for IpcNode<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<T: Send> Default for IpcNode<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Send> IpcNode<T> {
    /// Новый пустой узел.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(NodeInner {
                table: CapTable::new(),
            }),
        }
    }

    /// Создать канал с указанной ёмкостью. Возвращает
    /// (send-кап [SEND|GRANT], recv-кап [RECV|GRANT]); бейдж стартового
    /// send-капа — 0.
    pub fn create_channel(&self, capacity: usize) -> (Capability, Capability) {
        let core = ChannelCore::new(capacity);
        let send = self
            .inner
            .table
            .mint(core.clone(), Perms::SEND.union(Perms::GRANT), 0);
        let recv = self
            .inner
            .table
            .mint(core, Perms::RECV.union(Perms::GRANT), 0);
        (send, recv)
    }

    // ----- отправка -----

    /// Отправить, блокируясь при заполненном кольце (пока не появится
    /// место / close / revoke).
    pub fn send(&self, cap: Capability, value: T) -> Result<(), SendError<T>> {
        self.send_impl(cap, value, Block::Forever)
    }

    /// Отправить без блокировки: заполненное кольцо →
    /// `WouldBlock(значение)`.
    pub fn try_send(&self, cap: Capability, value: T) -> Result<(), SendError<T>> {
        self.send_impl(cap, value, Block::Try)
    }

    /// Отправить с таймаутом ожидания места (сборка std).
    #[cfg(feature = "std")]
    pub fn send_timeout(
        &self,
        cap: Capability,
        value: T,
        timeout: Duration,
    ) -> Result<(), SendError<T>> {
        let entry = match self.inner.table.acquire(cap) {
            Ok(e) => e,
            Err(AcqErr::BadCap) => return Err(SendError::BadCap(value)),
            Err(AcqErr::Revoked) => return Err(SendError::Revoked(value)),
        };
        if !entry.perms.contains(Perms::SEND) {
            return Err(SendError::PermDenied(value));
        }
        let _hold = TableHold {
            table: &self.inner.table,
            entry: entry.clone(),
        };
        let core = entry.core.clone();
        let mut value = value;
        loop {
            if core.is_revoked() {
                return Err(SendError::Revoked(value));
            }
            if core.is_closed() {
                return Err(SendError::Closed(value));
            }
            match core.queue.try_push(Envelope {
                value,
                badge: entry.badge,
            }) {
                Ok(()) => {
                    core.recv_wq.notify_all_waiters();
                    return Ok(());
                }
                Err(env) => {
                    value = env.value;
                    let woken = core.send_wq.park_until_timeout(
                        || core.queue.has_space_approx() || core.is_dead(),
                        timeout,
                    );
                    if !woken {
                        return Err(SendError::TimedOut(value));
                    }
                }
            }
        }
    }

    fn send_impl(
        &self,
        cap: Capability,
        value: T,
        mode: Block,
    ) -> Result<(), SendError<T>> {
        let entry = match self.inner.table.acquire(cap) {
            Ok(e) => e,
            Err(AcqErr::BadCap) => return Err(SendError::BadCap(value)),
            Err(AcqErr::Revoked) => return Err(SendError::Revoked(value)),
        };
        if !entry.perms.contains(Perms::SEND) {
            return Err(SendError::PermDenied(value));
        }
        let _hold = TableHold {
            table: &self.inner.table,
            entry: entry.clone(),
        };
        let core = entry.core.clone();
        let mut value = value;
        loop {
            if core.is_revoked() {
                return Err(SendError::Revoked(value));
            }
            if core.is_closed() {
                return Err(SendError::Closed(value));
            }
            match core.queue.try_push(Envelope {
                value,
                badge: entry.badge,
            }) {
                Ok(()) => {
                    core.recv_wq.notify_all_waiters();
                    return Ok(());
                }
                Err(env) => {
                    value = env.value;
                    match mode {
                        Block::Try => return Err(SendError::WouldBlock(value)),
                        Block::Forever => {
                            core.send_wq
                                .park_until(|| core.queue.has_space_approx() || core.is_dead());
                        }
                    }
                }
            }
        }
    }

    // ----- получение -----

    /// Получить, блокируясь при пустой очереди (пока не придёт
    /// сообщение / close / revoke).
    pub fn recv(&self, cap: Capability) -> Result<T, RecvError> {
        self.recv_msg_impl(cap, Block::Forever).map(|m| m.value)
    }

    /// Получить без блокировки: пустая очередь → `WouldBlock`.
    pub fn try_recv(&self, cap: Capability) -> Result<T, RecvError> {
        self.recv_msg_impl(cap, Block::Try).map(|m| m.value)
    }

    /// То же [`IpcNode::recv`], но с бейджем отправителя.
    pub fn recv_msg(&self, cap: Capability) -> Result<Message<T>, RecvError> {
        self.recv_msg_impl(cap, Block::Forever)
    }

    /// То же [`IpcNode::try_recv`], но с бейджем отправителя.
    pub fn try_recv_msg(&self, cap: Capability) -> Result<Message<T>, RecvError> {
        self.recv_msg_impl(cap, Block::Try)
    }

    /// Получить с таймаутом ожидания сообщения (сборка std).
    #[cfg(feature = "std")]
    pub fn recv_timeout(&self, cap: Capability, timeout: Duration) -> Result<T, RecvError> {
        self.recv_msg_timeout_impl(cap, timeout).map(|m| m.value)
    }

    /// Получить с таймаутом и бейджем (сборка std).
    #[cfg(feature = "std")]
    pub fn recv_msg_timeout(
        &self,
        cap: Capability,
        timeout: Duration,
    ) -> Result<Message<T>, RecvError> {
        self.recv_msg_timeout_impl(cap, timeout)
    }

    #[cfg(feature = "std")]
    fn recv_msg_timeout_impl(
        &self,
        cap: Capability,
        timeout: Duration,
    ) -> Result<Message<T>, RecvError> {
        let entry = match self.inner.table.acquire(cap) {
            Ok(e) => e,
            Err(AcqErr::BadCap) => return Err(RecvError::BadCap),
            Err(AcqErr::Revoked) => return Err(RecvError::Revoked),
        };
        if !entry.perms.contains(Perms::RECV) {
            return Err(RecvError::PermDenied);
        }
        let _hold = TableHold {
            table: &self.inner.table,
            entry: entry.clone(),
        };
        let core = entry.core.clone();
        loop {
            if let Some(env) = core.queue.try_pop() {
                core.send_wq.notify_all_waiters();
                return Ok(Message {
                    value: env.value,
                    badge: env.badge,
                });
            }
            if core.is_revoked() {
                return Err(RecvError::Revoked);
            }
            if core.is_closed() {
                return Err(RecvError::Closed);
            }
            let woken = core
                .recv_wq
                .park_until_timeout(|| core.queue.has_item_approx() || core.is_dead(), timeout);
            if !woken {
                return Err(RecvError::TimedOut);
            }
        }
    }

    fn recv_msg_impl(&self, cap: Capability, mode: Block) -> Result<Message<T>, RecvError> {
        let entry = match self.inner.table.acquire(cap) {
            Ok(e) => e,
            Err(AcqErr::BadCap) => return Err(RecvError::BadCap),
            Err(AcqErr::Revoked) => return Err(RecvError::Revoked),
        };
        if !entry.perms.contains(Perms::RECV) {
            return Err(RecvError::PermDenied);
        }
        let _hold = TableHold {
            table: &self.inner.table,
            entry: entry.clone(),
        };
        let core = entry.core.clone();
        loop {
            if let Some(env) = core.queue.try_pop() {
                core.send_wq.notify_all_waiters();
                return Ok(Message {
                    value: env.value,
                    badge: env.badge,
                });
            }
            if core.is_revoked() {
                return Err(RecvError::Revoked);
            }
            if core.is_closed() {
                return Err(RecvError::Closed);
            }
            match mode {
                Block::Try => return Err(RecvError::WouldBlock),
                Block::Forever => {
                    core.recv_wq
                        .park_until(|| core.queue.has_item_approx() || core.is_dead());
                }
            }
        }
    }

    // ----- жизненный цикл капабилити -----

    /// Чеканить производный капабилити. Права — только сужение
    /// (attenuation: `perms ⊆ from`); бейдж — метка отправителя,
    /// получатель увидит её в `Message::badge`. Требует GRANT у
    /// источника.
    pub fn derive(
        &self,
        from: Capability,
        perms: Perms,
        badge: u64,
    ) -> Result<Capability, CapError> {
        let entry = match self.inner.table.acquire(from) {
            Ok(e) => e,
            Err(AcqErr::BadCap) => return Err(CapError::BadCap),
            Err(AcqErr::Revoked) => return Err(CapError::Revoked),
        };
        let _hold = TableHold {
            table: &self.inner.table,
            entry: entry.clone(),
        };
        if !entry.perms.contains(Perms::GRANT) {
            return Err(CapError::PermDenied);
        }
        if perms.is_empty() || !entry.perms.contains(perms) {
            return Err(CapError::PermDenied);
        }
        if entry.core.is_revoked() {
            return Err(CapError::Revoked);
        }
        Ok(self.inner.table.mint(entry.core.clone(), perms, badge))
    }

    /// Отозвать ОДИН капабилити (канал жив, прочие капы работают).
    /// Свою запись может погасить любой держатель — GRANT не нужен:
    /// это локальный акт над записью, не над каналом.
    pub fn revoke_cap(&self, cap: Capability) -> Result<(), CapError> {
        let entry = match self.inner.table.acquire(cap) {
            Ok(e) => e,
            Err(AcqErr::BadCap) => return Err(CapError::BadCap),
            Err(AcqErr::Revoked) => return Err(CapError::Revoked),
        };
        let _hold = TableHold {
            table: &self.inner.table,
            entry: entry.clone(),
        };
        self.inner.table.revoke_entry(&entry);
        Ok(())
    }

    /// Отозвать канал целиком: дренаж очереди (сообщения
    /// уничтожаются), гашение всех капов канала sweep'ом, будит всех
    /// ждущих. Возвращает число погашенных сообщений. Требует GRANT.
    pub fn revoke_channel(&self, cap: Capability) -> Result<usize, CapError> {
        let entry = match self.inner.table.acquire(cap) {
            Ok(e) => e,
            Err(AcqErr::BadCap) => return Err(CapError::BadCap),
            Err(AcqErr::Revoked) => return Err(CapError::Revoked),
        };
        if !entry.perms.contains(Perms::GRANT) {
            return Err(CapError::PermDenied);
        }
        let _hold = TableHold {
            table: &self.inner.table,
            entry: entry.clone(),
        };
        let core = entry.core.clone();
        let drained = core.revoke();
        for e in self.inner.table.entries_of_channel(&core) {
            self.inner.table.revoke_entry(&e);
        }
        Ok(drained)
    }

    /// Graceful-close: отправители получают `Closed` (сообщение
    /// возвращается), получатели дочитывают остаток. Требует GRANT.
    pub fn close(&self, cap: Capability) -> Result<(), CapError> {
        let entry = match self.inner.table.acquire(cap) {
            Ok(e) => e,
            Err(AcqErr::BadCap) => return Err(CapError::BadCap),
            Err(AcqErr::Revoked) => return Err(CapError::Revoked),
        };
        if !entry.perms.contains(Perms::GRANT) {
            return Err(CapError::PermDenied);
        }
        entry.core.close();
        Ok(())
    }

    /// Явное удержание ссылки на капабилити (in-flight защита):
    /// ревокация освободит слот только после `Drop` всех удержаний.
    pub fn cap_ref(&self, cap: Capability) -> Result<CapRef<T>, CapError> {
        let entry = match self.inner.table.acquire(cap) {
            Ok(e) => e,
            Err(AcqErr::BadCap) => return Err(CapError::BadCap),
            Err(AcqErr::Revoked) => return Err(CapError::Revoked),
        };
        Ok(CapRef {
            node: self.inner.clone(),
            entry: Some(entry),
        })
    }

    /// Снимок состояния капабилити (наблюдение/тесты).
    pub fn info(&self, cap: Capability) -> Option<CapInfo> {
        self.inner.table.info(cap)
    }

    /// Число живых записей таблицы (наблюдение/тесты).
    pub fn live_caps(&self) -> usize {
        self.inner.table.live_slots()
    }
}

/// Явное удержание ссылки на капабилити. Слот освобождается ревокацией
/// только после `Drop` всех удержаний (in-flight защита).
pub struct CapRef<T> {
    node: Arc<NodeInner<T>>,
    entry: Option<Arc<Entry<T>>>,
}

impl<T> Drop for CapRef<T> {
    fn drop(&mut self) {
        if let Some(e) = self.entry.take() {
            self.node.table.release(&e);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{IpcNode, RecvError, SendErrorKind};
    use crate::cap::{Capability, Perms};
    use crate::test_support::{run_timed, Tracked};

    fn kind<T>(r: Result<(), super::SendError<T>>) -> SendErrorKind {
        r.unwrap_err().kind()
    }

    #[test]
    fn roundtrip_badge_flows_from_derived_send_cap() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(4);
        node.send(s, 7).unwrap();
        assert_eq!(
            node.recv_msg(r).unwrap(),
            super::Message {
                value: 7,
                badge: 0,
            }
        );
        // производный send-кап с бейджем — получатель видит метку
        let s2 = node.derive(s, Perms::SEND, 0x5A).unwrap();
        node.send(s2, 9).unwrap();
        assert_eq!(node.recv_msg(r).unwrap().badge, 0x5A);
    }

    #[test]
    fn try_ops_report_wouldblock() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(4);
        assert_eq!(node.try_recv(r).unwrap_err(), RecvError::WouldBlock);
        for i in 0..4u64 {
            node.send(s, i).unwrap();
        }
        let e = node.try_send(s, 4).unwrap_err();
        assert_eq!(e.kind(), SendErrorKind::WouldBlock);
        assert_eq!(e.into_message(), 4);
    }

    #[test]
    fn blocking_recv_wakes_on_send() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(4);
        run_timed(move || {
            let node2 = node.clone();
            let th = thread::spawn(move || node2.recv(r));
            thread::sleep(Duration::from_millis(60));
            node.send(s, 42).unwrap();
            assert_eq!(th.join().unwrap().unwrap(), 42);
        });
    }

    #[test]
    fn blocking_send_wakes_on_recv() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(4);
        run_timed(move || {
            for i in 0..4u64 {
                node.send(s, i).unwrap(); // кольцо полно
            }
            let node2 = node.clone();
            let th = thread::spawn(move || node2.send(s, 99));
            thread::sleep(Duration::from_millis(60));
            assert_eq!(node.recv(r).unwrap(), 0); // освобождает место
            th.join().unwrap().unwrap();
            // порядок FIFO сохраняется: остаток [1,2,3] + вставка 99 в хвост
            for expect in [1u64, 2, 3, 99] {
                assert_eq!(node.recv(r).unwrap(), expect);
            }
        });
    }

    #[test]
    fn send_timeout_times_out_on_full() {
        let node = IpcNode::<u64>::new();
        let (s, _) = node.create_channel(4);
        for i in 0..4u64 {
            node.send(s, i).unwrap();
        }
        let t0 = Instant::now();
        let e = node
            .send_timeout(s, 5, Duration::from_millis(80))
            .unwrap_err();
        assert_eq!(e.kind(), SendErrorKind::TimedOut);
        assert_eq!(e.into_message(), 5);
        assert!(t0.elapsed() >= Duration::from_millis(70));
    }

    #[test]
    fn recv_timeout_times_out_on_empty() {
        let node = IpcNode::<u64>::new();
        let (_, r) = node.create_channel(4);
        let t0 = Instant::now();
        assert_eq!(
            node.recv_timeout(r, Duration::from_millis(80)).unwrap_err(),
            RecvError::TimedOut
        );
        assert!(t0.elapsed() >= Duration::from_millis(70));
    }

    #[test]
    fn recv_timeout_wakes_early_on_message() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(4);
        run_timed(move || {
            let node2 = node.clone();
            let th = thread::spawn(move || {
                node2.recv_timeout(r, Duration::from_secs(10)).unwrap()
            });
            thread::sleep(Duration::from_millis(60));
            node.send(s, 11).unwrap();
            assert_eq!(th.join().unwrap(), 11);
        });
    }

    #[test]
    fn close_wakes_blocked_sender_and_rejects_new() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(4);
        run_timed(move || {
            for i in 0..4u64 {
                node.send(s, i).unwrap();
            }
            let node2 = node.clone();
            let th = thread::spawn(move || node2.send(s, 77));
            thread::sleep(Duration::from_millis(60));
            node.close(r).unwrap();
            let e = th.join().unwrap().unwrap_err();
            assert_eq!(e.kind(), SendErrorKind::Closed);
            assert_eq!(e.into_message(), 77);
            assert_eq!(kind(node.try_send(s, 8)), SendErrorKind::Closed);
        });
    }

    #[test]
    fn close_lets_receiver_drain_backlog() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(8);
        for i in 0..5u64 {
            node.send(s, i).unwrap();
        }
        node.close(r).unwrap();
        for i in 0..5u64 {
            assert_eq!(node.recv(r).unwrap(), i); // остаток дочитывается
        }
        assert_eq!(node.recv(r).unwrap_err(), RecvError::Closed);
        assert_eq!(node.try_recv(r).unwrap_err(), RecvError::Closed);
    }

    #[test]
    fn bad_and_perm_denied_caps_rejected() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(4);
        let junk = Capability::from_raw(0xDEAD_0000);
        assert_eq!(kind(node.send(junk, 1)), SendErrorKind::BadCap);
        assert_eq!(node.recv(junk).unwrap_err(), RecvError::BadCap);
        assert!(node.info(junk).is_none());
        assert_eq!(kind(node.send(r, 1)), SendErrorKind::PermDenied);
        assert_eq!(node.recv(s).unwrap_err(), RecvError::PermDenied);
    }

    #[test]
    fn derive_attenuation_rules() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(4);
        // расширение прав запрещено (attenuation)
        assert_eq!(
            node.derive(s, Perms::RECV, 0).unwrap_err(),
            super::CapError::PermDenied
        );
        assert_eq!(
            node.derive(s, Perms::SEND.union(Perms::RECV), 0).unwrap_err(),
            super::CapError::PermDenied
        );
        // пустые права бессмысленны
        assert_eq!(
            node.derive(s, Perms::NONE, 0).unwrap_err(),
            super::CapError::PermDenied
        );
        // сужение ок; производный без GRANT дальше раздать не может
        let s2 = node.derive(s, Perms::SEND, 0x77).unwrap();
        assert_eq!(
            node.derive(s2, Perms::SEND, 0).unwrap_err(),
            super::CapError::PermDenied
        );
        node.send(s2, 3).unwrap();
        let m = node.recv_msg(r).unwrap();
        assert_eq!((m.value, m.badge), (3, 0x77));
        // у recv-капа нет SEND — деривация send из него запрещена
        assert_eq!(
            node.derive(r, Perms::SEND, 0).unwrap_err(),
            super::CapError::PermDenied
        );
    }

    #[test]
    fn revoke_cap_is_scoped_to_one_capability() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(4);
        let s2 = node.derive(s, Perms::SEND, 0).unwrap();
        // держатель удерживает слот: гашение записи видно как Revoked
        let hold = node.cap_ref(s2).unwrap();
        node.revoke_cap(s2).unwrap();
        assert_eq!(kind(node.send(s2, 1)), SendErrorKind::Revoked);
        assert!(node.info(s2).unwrap().revoked);
        // последний держатель ушёл — слот освобождён, хендл мёртв навсегда
        drop(hold);
        assert_eq!(kind(node.send(s2, 1)), SendErrorKind::BadCap);
        // канал жив через стартовый кап
        node.send(s, 1).unwrap();
        assert_eq!(node.recv(r).unwrap(), 1);
    }

    #[test]
    fn revoke_channel_wakes_all_receivers() {
        let node = IpcNode::<u64>::new();
        let (s, r) = node.create_channel(4);
        run_timed(move || {
            let waiters: Vec<_> = (0..3)
                .map(|_| {
                    let node2 = node.clone();
                    let r2 = r;
                    thread::spawn(move || node2.recv(r2))
                })
                .collect();
            thread::sleep(Duration::from_millis(60));
            assert_eq!(node.revoke_channel(s).unwrap(), 0); // очередь пуста
            for th in waiters {
                assert_eq!(th.join().unwrap().unwrap_err(), RecvError::Revoked);
            }
            // слот r освобождён последним держателем-ждущим: хендл мёртв
            assert_eq!(node.recv(r).unwrap_err(), RecvError::BadCap);
        });
    }

    #[test]
    fn revoke_channel_drains_queue_dropping_messages() {
        let node: IpcNode<Tracked> = IpcNode::new();
        let (s, r) = node.create_channel(8);
        let drops = Arc::new(AtomicUsize::new(0));
        for i in 0..5u64 {
            node.send(s, Tracked {
                id: i,
                drops: drops.clone(),
            })
            .unwrap();
        }
        let g = node.cap_ref(s).unwrap(); // явное удержание ДО ревокации
        assert_eq!(node.revoke_channel(s).unwrap(), 5);
        assert_eq!(drops.load(Ordering::Relaxed), 5); // сообщения погашены
        // у r внешних держателей нет — слот погашен и освобождён сразу
        assert_eq!(node.recv(r).unwrap_err(), RecvError::BadCap);
        // s ещё держится g — гашение видно как Revoked, сообщение не теряется
        let e = node
            .try_send(
                s,
                Tracked {
                    id: 99,
                    drops,
                },
            )
            .unwrap_err();
        assert_eq!(e.kind(), SendErrorKind::Revoked);
        drop(g);
    }

    #[test]
    fn revoke_channel_wakes_blocked_sender_with_message_back() {
        let node = IpcNode::<u64>::new();
        let (s, _r) = node.create_channel(4);
        run_timed(move || {
            for i in 0..4u64 {
                node.send(s, i).unwrap();
            }
            let node2 = node.clone();
            let th = thread::spawn(move || node2.send(s, 88));
            thread::sleep(Duration::from_millis(60));
            assert_eq!(node.revoke_channel(s).unwrap(), 4); // дренаж backlog
            let e = th.join().unwrap().unwrap_err();
            assert_eq!(e.kind(), SendErrorKind::Revoked);
            assert_eq!(e.into_message(), 88); // сообщение не потеряно
        });
    }

    /// Ревокация канала: ref-освобождение и переиспользование слотов
    /// с новой генерацией (модель шага 12: слот гасится после
    /// последнего удержания, старые хендлы невалидны навсегда).
    #[test]
    fn revoke_releases_refs_and_slots_reuse_generations() {
        run_timed(move || {
            let node = IpcNode::<u64>::new();
            let (s, r) = node.create_channel(4);
            assert_eq!(node.live_caps(), 2);

            let g = node.cap_ref(s).unwrap();
            assert_eq!(node.info(s).unwrap().refs, 1);

            // заблокированный получатель держит удержание recv-капа
            let node2 = node.clone();
            let th = thread::spawn(move || node2.recv(r));
            thread::sleep(Duration::from_millis(60));
            assert!(node.info(r).unwrap().refs >= 1);

            assert_eq!(node.revoke_channel(s).unwrap(), 0);
            assert_eq!(th.join().unwrap().unwrap_err(), RecvError::Revoked);
            assert!(node.info(s).unwrap().revoked);

            // держатель-ждущий отпустил r — его слот уже свободен;
            // s держится явным удержанием g
            assert_eq!(node.live_caps(), 1);
            drop(g);
            assert_eq!(node.live_caps(), 0); // все слоты освобождены

            // новый канал переиспользует индексы с новой генерацией;
            // свободные слоты выдают LIFO: первым — слот s
            let old_slot = s.slot_index();
            let old_gen = s.generation();
            let (s2, r2) = node.create_channel(4);
            assert_eq!(s2.slot_index(), old_slot);
            assert_eq!(s2.generation(), old_gen.wrapping_add(1));
            assert_eq!(r2.slot_index(), r.slot_index()); // второй слот — бывший r
            assert_eq!(kind(node.send(s, 1)), SendErrorKind::BadCap); // старый хендл мёртв
        });
    }

    /// Стресс: 8 производителей с индивидуальными бейджами (дериваты
    /// стартового send-капа), 4 потребителя, close для финиширования.
    /// Ровно один раз, бейджи сохранены, сообщения не потеряны.
    #[test]
    fn stress_channels_with_badges() {
        const P: usize = 8;
        const N: usize = 2_000;
        const C: usize = 4;
        run_timed(move || {
            let node: IpcNode<(u64, u64)> = IpcNode::new();
            let (s, r) = node.create_channel(16);
            let send_caps: Vec<_> = (0..P)
                .map(|p| node.derive(s, Perms::SEND, (p + 1) as u64).unwrap())
                .collect();

            let producers: Vec<_> = (0..P)
                .map(|p| {
                    let node = node.clone();
                    let cap = send_caps[p];
                    thread::spawn(move || {
                        for seq in 0..N as u64 {
                            node.send(cap, (p as u64, seq)).unwrap();
                        }
                    })
                })
                .collect();

            let consumers: Vec<_> = (0..C)
                .map(|_| {
                    let node = node.clone();
                    let r = r;
                    thread::spawn(move || {
                        let mut got: Vec<(u64, u64, u64)> = Vec::new(); // (badge, p, seq)
                        loop {
                            match node.recv_msg(r) {
                                Ok(m) => got.push((m.badge, m.value.0, m.value.1)),
                                Err(RecvError::Closed) => break,
                                Err(e) => panic!("неожиданный отказ: {e:?}"),
                            }
                        }
                        got
                    })
                })
                .collect();

            for th in producers {
                th.join().unwrap();
            }
            node.close(r).unwrap();
            let all: Vec<_> = consumers.into_iter().flat_map(|th| th.join().unwrap()).collect();

            assert_eq!(all.len(), P * N);
            let uniq: HashSet<_> = all.iter().map(|&(_, p, s)| (p, s)).collect();
            assert_eq!(uniq.len(), P * N, "дубликаты/потери сообщений");
            for &(badge, p, _) in &all {
                assert_eq!(badge, p + 1, "бейдж производителя не сохранён");
            }
        });
    }
}
