//! Очередь ожидания: парковка ждущих производителей/потребителей.
//!
//! Контракт против потерянных пробуждений: предикат проверяется ПОД
//! локом очереди; сторона, меняющая состояние (push/pop/close/revoke),
//! обязана сначала изменить состояние, затем позвать
//! `notify_all_waiters` (он берёт тот же лок). При любой
//! интерливировке ждущий либо видит новое состояние в предикате, либо
//! спит на кондваре в момент notify — третьего нет.
//!
//! Сборка `std`: мьютекс + кондвар. Сборка `no_std` — спин-заглушка:
//! интеграция реального паркера планировщика (carbon park/wake) —
//! отдельный шаг интеграции в ядро (NOTES.md, шаг 13).

#[cfg(feature = "std")]
mod imp {
    use std::sync::{Condvar, Mutex};
    use std::time::{Duration, Instant};

    /// Очередь ожидания на мьютексе и кондваре.
    pub struct WaitQueue {
        mu: Mutex<()>,
        cv: Condvar,
    }

    impl WaitQueue {
        pub const fn new() -> Self {
            Self {
                mu: Mutex::new(()),
                cv: Condvar::new(),
            }
        }

        /// Парковаться, пока `f` не станет истинной. `f` вызывается
        /// под локом; состояние, которое она проверяет, меняется ДО
        /// notify — см. контракт модуля.
        pub fn park_until<F: Fn() -> bool>(&self, f: F) {
            let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            while !f() {
                g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
            }
        }

        /// Парковаться с таймаутом; `false` — время вышло, предикат так
        /// и не стал истинным.
        pub fn park_until_timeout<F: Fn() -> bool>(&self, f: F, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            while !f() {
                let now = Instant::now();
                if now >= deadline {
                    return false;
                }
                let (g2, _timed_out) = self
                    .cv
                    .wait_timeout(g, deadline - now)
                    .unwrap_or_else(|e| e.into_inner());
                g = g2;
            }
            true
        }

        /// Разбудить всех ждущих. Вызывать ПОСЛЕ изменения состояния,
        /// которое они проверяют предикатами.
        pub fn notify_all_waiters(&self) {
            let _g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            self.cv.notify_all();
        }
    }
}

#[cfg(not(feature = "std"))]
mod imp {
    use core::hint::spin_loop;
    use core::time::Duration;

    /// Заглушка no_std: активное ожидание предиката. Для ядра
    /// подставить парковку планировщика — интерфейс не меняется
    /// (см. NOTES.md, шаг 13).
    pub struct WaitQueue;

    impl WaitQueue {
        pub const fn new() -> Self {
            WaitQueue
        }

        pub fn park_until<F: Fn() -> bool>(&self, f: F) {
            while !f() {
                spin_loop();
            }
        }

        /// Без паркера честный таймаут невозможен: полинг предиката.
        pub fn park_until_timeout<F: Fn() -> bool>(&self, f: F, _timeout: Duration) -> bool {
            self.park_until(f);
            true
        }

        pub fn notify_all_waiters(&self) {}
    }
}

pub use imp::WaitQueue;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use super::WaitQueue;
    use crate::test_support::run_timed;

    #[test]
    fn immediate_predicate_returns() {
        let wq = WaitQueue::new();
        wq.park_until(|| true);
        assert!(wq.park_until_timeout(|| true, Duration::from_millis(10)));
    }

    #[test]
    fn timeout_without_wakeup_expires() {
        let wq = WaitQueue::new();
        let t0 = Instant::now();
        let ok = wq.park_until_timeout(|| false, Duration::from_millis(80));
        assert!(!ok);
        assert!(t0.elapsed() >= Duration::from_millis(70));
    }

    #[test]
    fn notify_wakes_parked_waiter() {
        let wq = Arc::new(WaitQueue::new());
        let flag = Arc::new(AtomicBool::new(false));
        let wq2 = wq.clone();
        let flag2 = flag.clone();
        run_timed(move || {
            let th = std::thread::spawn(move || {
                wq2.park_until(|| flag2.load(Ordering::Acquire));
            });
            std::thread::sleep(Duration::from_millis(50));
            flag.store(true, Ordering::Release);
            wq.notify_all_waiters();
            th.join().unwrap();
        });
    }

    /// 300 раундов «изменить состояние → notify»: потерянное
    /// пробуждение залипло бы в park_until и поймано таймаутом run_timed.
    #[test]
    fn wakeups_are_not_lost_in_rounds() {
        let wq = Arc::new(WaitQueue::new());
        run_timed(move || {
            for _ in 0..300 {
                let flag = Arc::new(AtomicBool::new(false));
                let wq2 = wq.clone();
                let f2 = flag.clone();
                let th = std::thread::spawn(move || {
                    wq2.park_until(|| f2.load(Ordering::Acquire));
                });
                flag.store(true, Ordering::Release);
                wq.notify_all_waiters();
                th.join().unwrap();
            }
        });
    }
}
