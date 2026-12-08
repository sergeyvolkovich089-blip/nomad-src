//! Ядро канала: очередь Вьюкова + две очереди ожидания + состояние
//! закрытия/отзыва. Политика прав и хендлы — в `cap.rs`/`node.rs`;
//! здесь только механика транспорта.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::mpmc::MpmcQueue;
use crate::waitq::WaitQueue;

/// Конверт сообщения: значение + бейдж капабилити, которым оно
/// отправлено. Бейдж стартового send-капа — 0; производные капы несут
/// бейдж чеканки (получатель видит отправителя не по адресу, а по
/// метке — модель Zircon/ChannelKObj «send/recv с бейджем»).
pub(crate) struct Envelope<T> {
    pub(crate) value: T,
    pub(crate) badge: u64,
}

/// Общее состояние канала (разделяется всеми капабилити канала).
pub(crate) struct ChannelCore<T> {
    /// Транспорт: кольцо Вьюкова.
    pub(crate) queue: MpmcQueue<Envelope<T>>,
    /// Ждущие отправители (кольцо полно).
    pub(crate) send_wq: WaitQueue,
    /// Ждущие получатели (кольцо пусто).
    pub(crate) recv_wq: WaitQueue,
    closed: AtomicBool,
    revoked: AtomicBool,
    drained: AtomicUsize,
}

impl<T> ChannelCore<T> {
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    pub(crate) fn is_dead(&self) -> bool {
        self.is_closed() || self.is_revoked()
    }

    /// Сообщений, погашенных ревокацией (наблюдение/тесты).
    pub(crate) fn drained_count(&self) -> usize {
        self.drained.load(Ordering::Relaxed)
    }

    /// Graceful-close: новые send получают `Closed`, получатели
    /// дочитывают остаток очереди, затем `Closed`.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.recv_wq.notify_all_waiters();
        self.send_wq.notify_all_waiters();
    }
}

impl<T: Send> ChannelCore<T> {
    pub(crate) fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            queue: MpmcQueue::with_capacity(capacity),
            send_wq: WaitQueue::new(),
            recv_wq: WaitQueue::new(),
            closed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
            drained: AtomicUsize::new(0),
        })
    }

    /// Ревокация: гасит канал целиком — дренаж очереди (сообщения
    /// уничтожаются), будит всех ждущих с обеих сторон. Идемпотентна.
    /// Возвращает число погашенных сообщений.
    pub(crate) fn revoke(&self) -> usize {
        if self.revoked.swap(true, Ordering::AcqRel) {
            return 0; // уже отозван
        }
        let mut n = 0;
        while self.queue.try_pop().is_some() {
            n += 1;
        }
        self.drained.store(n, Ordering::Relaxed);
        self.send_wq.notify_all_waiters();
        self.recv_wq.notify_all_waiters();
        n
    }
}
