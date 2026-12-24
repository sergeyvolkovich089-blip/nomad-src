//! Ограниченная неблокирующая MPMC-очередь Вьюкова.
//!
//! Алгоритм Дмитрия Вьюкова (bounded MPMC queue, 1024cores.net): кольцо
//! из `2^k` слотов, у каждого слота — собственный порядковый счётчик
//! `seq`. Производитель занимает слот CAS'ом на `tail`, если
//! `seq == pos` (слот свободен на этом обороте), пишет значение и
//! публикует его `seq = pos + 1`. Потребитель зеркально занимает
//! `head` при `seq == pos + 1`, читает значение и открывает слот на
//! следующий оборот `seq = pos + N`. Счётчики позиций растут
//! монотонно (64 бита) — ABA-окно недостижимо на практике.
//!
//! Свойства: wait-free fast-path; много производителей и потребителей;
//! FIFO в разрезе каждого производителя (глобальный порядок в MPMC не
//! определён по построению); `T` хранится инлайн в слоте, кольцо
//! аллоцируется один раз при создании. Уничтожение очереди честно
//! дропает элементы, оставшиеся в слотах (см. `Drop`).
//!
//! Ёмкость задаётся снизу (минимум 2) и округляется вверх до степени
//! двойки: вычет `seq % N` различает «опубликовано» и «свободно» только
//! при `N >= 2`.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicUsize, Ordering};

use alloc::boxed::Box;
use alloc::vec::Vec;

/// Обёртка с выравниванием на линию кэша: голова, хвост и соседние
/// слоты не делят линию (ложное разделение — главный убийца таких
/// очередей).
#[repr(align(64))]
struct CachePadded<T>(T);

impl<T> Deref for CachePadded<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

struct Slot<T> {
    seq: AtomicUsize,
    value: UnsafeCell<MaybeUninit<T>>,
}

/// Ограниченная MPMC-очередь Вьюкова.
pub struct MpmcQueue<T> {
    buf: Box<[CachePadded<Slot<T>>]>,
    mask: usize,
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
}

// Безопасность: в любой момент слот читает/пишет один поток —
// принадлежность на обороте установлена CAS'ом по seq; публикация и
// потребление значения упорядочены Acquire/Release на `seq` слота.
unsafe impl<T: Send> Send for MpmcQueue<T> {}
unsafe impl<T: Send> Sync for MpmcQueue<T> {}

impl<T: Send> MpmcQueue<T> {
    /// Создать кольцо ёмкостью не меньше `capacity` (минимум 2,
    /// округляется вверх до степени двойки).
    pub fn with_capacity(capacity: usize) -> Self {
        assert!(capacity >= 2, "ёмкость MPMC-очереди — минимум 2");
        let n = capacity.next_power_of_two();
        let mut buf = Vec::with_capacity(n);
        for i in 0..n {
            buf.push(CachePadded(Slot {
                seq: AtomicUsize::new(i),
                value: UnsafeCell::new(MaybeUninit::uninit()),
            }));
        }
        Self {
            buf: buf.into_boxed_slice(),
            mask: n - 1,
            head: CachePadded(AtomicUsize::new(0)),
            tail: CachePadded(AtomicUsize::new(0)),
        }
    }

    /// Фактическая ёмкость кольца (степень двойки).
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Заявленная длина: разница хвост/голова по захватам позиций.
    /// Может завышаться на «захваченное, но ещё не опубликованное» и
    /// потому годится только для предикатов парковки и диагностики.
    ///
    /// Голова читается первой: хвост её не обгонит назад, и длина не
    /// уходит под ноль. Завышение безвредно, а занижение оставило бы
    /// ждущего рядом с элементом или свободным местом.
    pub fn approx_len(&self) -> usize {
        let h = self.head.load(Ordering::SeqCst);
        let t = self.tail.load(Ordering::SeqCst);
        t.wrapping_sub(h)
    }

    /// Приблизительно есть элементы (по заявкам) — предикат парковки.
    pub fn has_item_approx(&self) -> bool {
        self.approx_len() > 0
    }

    /// Приблизительно есть место (по заявкам) — предикат парковки.
    pub fn has_space_approx(&self) -> bool {
        self.approx_len() < self.buf.len()
    }

    /// [`Self::try_pop`] that waits out a push which has taken its place
    /// and not filled it yet: `None` means that every push whose place was
    /// taken before the call is accounted for.
    pub fn pop_settled(&self) -> Option<T> {
        loop {
            if let Some(value) = self.try_pop() {
                return Some(value);
            }
            if !self.has_item_approx() {
                return None;
            }
            core::hint::spin_loop();
        }
    }

    /// Положить без блокировки; `Err(значение)` — кольцо полно.
    pub fn try_push(&self, value: T) -> Result<(), T> {
        let mut pos = self.tail.load(Ordering::Relaxed);
        loop {
            let slot = &self.buf[pos & self.mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let dif = (seq as isize).wrapping_sub(pos as isize);
            if dif == 0 {
                if self
                    .tail
                    // SeqCst: a pusher that then looks at a flag, and one
                    // who raised the flag and then drains, cannot both miss
                    // each other.
                    .compare_exchange_weak(pos, pos + 1, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
                {
                    unsafe { (*slot.value.get()).write(value) };
                    slot.seq.store(pos + 1, Ordering::Release);
                    return Ok(());
                }
                pos = self.tail.load(Ordering::Relaxed);
            } else if dif < 0 {
                // seq отстаёт от pos: слот всё ещё на прошлом обороте — полно.
                return Err(value);
            } else {
                pos = self.tail.load(Ordering::Relaxed);
            }
        }
    }

    /// Забрать без блокировки; `None` — очередь пуста.
    pub fn try_pop(&self) -> Option<T> {
        let mut pos = self.head.load(Ordering::Relaxed);
        loop {
            let slot = &self.buf[pos & self.mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let dif = (seq as isize).wrapping_sub((pos + 1) as isize);
            if dif == 0 {
                if self
                    .head
                    .compare_exchange_weak(pos, pos + 1, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                {
                    let value = unsafe { (*slot.value.get()).assume_init_read() };
                    slot.seq.store(pos + self.buf.len(), Ordering::Release);
                    return Some(value);
                }
                pos = self.head.load(Ordering::Relaxed);
            } else if dif < 0 {
                return None;
            } else {
                pos = self.head.load(Ordering::Relaxed);
            }
        }
    }
}

impl<T> Drop for MpmcQueue<T> {
    fn drop(&mut self) {
        // По контракту Drop конкурентов нет. Слот i содержит элемент
        // <=> seq ≡ i + 1 (mod N): публикация пишет pos + 1,
        // освобождение — pos + N; при N >= 2 вычеты различаются,
        // пустой слот даёт i (mod N).
        let n = self.buf.len();
        for (i, slot) in self.buf.iter().enumerate() {
            if slot.seq.load(Ordering::Relaxed) % n == (i + 1) % n {
                unsafe { (*slot.value.get()).assume_init_drop() };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::MpmcQueue;
    use crate::test_support::{run_timed, Tracked};

    #[test]
    fn fifo_single_thread() {
        let q: MpmcQueue<u64> = MpmcQueue::with_capacity(8);
        assert_eq!(q.capacity(), 8);
        for i in 0..100u64 {
            assert!(q.try_push(i).is_ok());
            assert_eq!(q.try_pop(), Some(i));
        }
        assert_eq!(q.try_pop(), None);
    }

    #[test]
    fn capacity_rounds_up_and_full_boundary() {
        let q: MpmcQueue<u64> = MpmcQueue::with_capacity(3);
        assert_eq!(q.capacity(), 4); // вверх до степени двойки
        for i in 0..4u64 {
            assert!(q.try_push(i).is_ok());
        }
        assert_eq!(q.try_push(4), Err(4));
        for i in 0..4u64 {
            assert_eq!(q.try_pop(), Some(i));
        }
        assert_eq!(q.try_pop(), None);
    }

    #[test]
    fn drop_drains_inflight_items() {
        let drops = Arc::new(AtomicUsize::new(0));
        let q: MpmcQueue<Tracked> = MpmcQueue::with_capacity(4);
        for i in 0..4u64 {
            q.try_push(Tracked {
                id: i,
                drops: drops.clone(),
            })
            .unwrap();
        }
        let popped = q.try_pop().unwrap();
        drop(q);
        assert_eq!(drops.load(Ordering::Relaxed), 3);
        drop(popped);
        assert_eq!(drops.load(Ordering::Relaxed), 4);
    }

    /// Классический кросс-чек Вьюкова: несколько производителей и
    /// потребителей; каждое сообщение ровно один раз, порядок
    /// производителя сохранён.
    #[test]
    fn concurrent_cross_check() {
        const P: usize = 4;
        const N: usize = 20_000;
        const C: usize = 4;
        run_timed(move || {
            let q: Arc<MpmcQueue<(usize, usize)>> = Arc::new(MpmcQueue::with_capacity(64));
            let received = Arc::new(AtomicUsize::new(0));

            let producers: Vec<_> = (0..P)
                .map(|p| {
                    let q = q.clone();
                    std::thread::spawn(move || {
                        for s in 0..N {
                            while q.try_push((p, s)).is_err() {
                                std::hint::spin_loop();
                            }
                        }
                    })
                })
                .collect();

            let consumers: Vec<_> = (0..C)
                .map(|_| {
                    let q = q.clone();
                    let received = received.clone();
                    std::thread::spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            if let Some(m) = q.try_pop() {
                                local.push(m);
                                received.fetch_add(1, Ordering::Relaxed);
                            } else if received.load(Ordering::Relaxed) >= P * N {
                                break;
                            } else {
                                std::hint::spin_loop();
                            }
                        }
                        local
                    })
                })
                .collect();

            for th in producers {
                th.join().unwrap();
            }
            let per_consumer: Vec<Vec<(usize, usize)>> =
                consumers.into_iter().map(|th| th.join().unwrap()).collect();

            let all: Vec<_> = per_consumer.iter().flatten().copied().collect();
            assert_eq!(all.len(), P * N);
            let uniq: HashSet<_> = all.iter().copied().collect();
            assert_eq!(uniq.len(), P * N, "дубликаты сообщений");

            // FIFO в разрезе (потребитель, производитель).
            for local in &per_consumer {
                let mut last: Vec<Option<usize>> = vec![None; P];
                for &(p, s) in local {
                    if let Some(prev) = last[p] {
                        assert!(prev < s, "FIFO производителя нарушен");
                    }
                    last[p] = Some(s);
                }
            }
        });
    }
}
