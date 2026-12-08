//! nipc — транспорт-ядро IPC Nomad, отдельная библиотека.
//!
//! Слои:
//! * [`MpmcQueue`] — ограниченная MPMC-очередь Вьюкова (lock-free,
//!   wait-free fast-path, кэш-паддинг слотов);
//! * [`WaitQueue`] — очередь ожидания: парковка ждущих по предикату,
//!   без потерянных пробуждений;
//! * канал = очередь Вьюкова + две wait-очереди + состояния close/revoke
//!   (дренаж очереди при ревокации);
//! * капабилити-таблица: хендлы «индекс+поколение», права
//!   SEND/RECV/GRANT, чеканка производных только со сужением прав
//!   (attenuation), бейджи сообщений, ref-учёт удержаний; ревокация
//!   гасит запись, слот освобождается после последнего удержания;
//! * фасад [`IpcNode`]: блокирующий / неблокирующий / таймаут-интерфейс
//!   send/recv на капабилити.
//!
//! Сборка: по умолчанию фича `std` (юнит-тесты на хосте, кондвар-парковка,
//! честные таймауты); `--no-default-features` — no_std с внешним
//! аллокатором, парковка — спин-заглушка до интеграции паркера
//! планировщика ядра (см. NOTES.md, шаг 13).
//!
//! Интеграция в ядро (проводка `ChannelKObj` ↔ канал nipc, сисколлы
//! транспорта) — отдельный шаг: библиотека самодостаточна и
//! юнит-проверяема на хосте.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod cap;
mod channel;
mod mpmc;
mod node;
mod waitq;

pub use crate::cap::{CapInfo, Capability, Perms};
pub use crate::mpmc::MpmcQueue;
pub use crate::node::{CapError, CapRef, IpcNode, Message, RecvError, SendError, SendErrorKind};
pub use crate::waitq::WaitQueue;

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// Счётчик Drop: проверка дренажа/потерь сообщений при ревокации.
    #[derive(Debug)]
    pub(crate) struct Tracked {
        #[allow(dead_code)] // видно в Debug-выводе при падении
        pub(crate) id: u64,
        pub(crate) drops: Arc<AtomicUsize>,
    }

    impl Drop for Tracked {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Прогон замыкания в потоке с тайм-аутом: вечная блокировка —
    /// паника теста, а не его молчание.
    pub(crate) fn run_timed<R: Send + 'static>(
        f: impl FnOnce() -> R + Send + 'static,
    ) -> R {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("ipc-test".into())
            .spawn(move || {
                let _ = tx.send(f());
            })
            .expect("spawn");
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(r) => r,
            Err(_) => panic!("тест завис: блокирующий путь не вернулся за 30 с"),
        }
    }
}
