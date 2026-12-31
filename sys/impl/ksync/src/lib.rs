//! Спин-локи ядра nomad: ожидание лока — точка обслуживания
//! TLB-shootdown.
//!
//! # Зачем (правка 2026-12-07)
//!
//! Тело сисколла исполняется с IF=0 (SFMASK гасит IF на входе в
//! `syscall`), обработчики прерываний — тоже. Ядро, крутящееся на
//! спин-локе в таком контексте, не принимает shootdown-IPI. Если
//! держатель того же лока ждёт TLB-барьер (`shootdown_barrier`), а
//! барьер ждёт подтверждения от крутящегося ядра, — круговое ожидание:
//! барьер выходит по бюджету, не дождавшись инвалидации, и кадры
//! возвращаются в пул при живой записи TLB на чужом ядре.
//!
//! Правило «не ждать барьер под локом» (`DERIVATION_LOCK`, шаг 15)
//! закрывает частные случаи, но держится на дисциплине. Этот крейт
//! закрывает класс целиком: стратегия ожидания [`ServiceRelax`] на
//! каждой итерации спина зовёт хук, установленный архитектурой
//! ([`set_relax_hook`]; на x86 — `arch_x86::tlb::service_pending`).
//! Ядро, ждущее лок, само применяет опубликованный запрос и штампует
//! подтверждение — так же, как сделал бы обработчик IPI, если бы
//! прерывания были открыты.
//!
//! # Требования к хуку
//!
//! * Не берёт локов (иначе — рекурсия в этот же спин) и не аллоцирует.
//! * Безопасен в ЛЮБОМ контексте, где берётся лок: ранняя загрузка до
//!   per-CPU блока, обработчик прерывания, AP до своего `percpu::init`.
//!   Хук сам проверяет готовность и тихо выходит.
//! * Дёшев на быстром пути (нет запросов — пара атомарных чтений).
//!
//! До установки хука (host-тесты, ранняя загрузка) стратегия — обычный
//! `spin_loop`, поведение `ksync::Mutex` по умолчанию.
//!
//! # Использование
//!
//! Все ядерные спин-локи — [`Mutex`] / [`RwLock`] этого крейта, а не
//! `ksync::Mutex` напрямую. `spin::Once`/`spin::Lazy` (ожидание только
//! на инициализации) остаются из `spin`.

#![no_std]

use core::sync::atomic::{AtomicPtr, Ordering};

/// Хук обслуживания, вызываемый на каждой итерации ожидания лока.
/// Null — хука нет (host-тесты, ранняя загрузка).
static RELAX_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Установить хук обслуживания (boot ядра, один раз; повторный вызов
/// заменяет хук). Требования к `hook` — см. док-блок крейта.
pub fn set_relax_hook(hook: fn()) {
    RELAX_HOOK.store(hook as *mut (), Ordering::Release);
}

/// Вызвать хук обслуживания, если он установлен. Для самописных циклов
/// ожидания ядра (не на локах `spin`), которые тоже обязаны отвечать на
/// shootdown, пока крутятся с IF=0.
#[inline]
pub fn service() {
    let p = RELAX_HOOK.load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: в RELAX_HOOK пишет только `set_relax_hook`, и только
        // значение `fn()` — обратное преобразование того же типа.
        let hook: fn() = unsafe { core::mem::transmute::<*mut (), fn()>(p) };
        hook();
    }
}

/// Стратегия ожидания ядерных локов: обслужить shootdown, затем
/// `pause`.
pub struct ServiceRelax;

impl spin::RelaxStrategy for ServiceRelax {
    #[inline]
    fn relax() {
        service();
        core::hint::spin_loop();
    }
}

/// Спин-мьютекс ядра (см. док-блок крейта).
pub type Mutex<T> = spin::mutex::Mutex<T, ServiceRelax>;
/// Guard [`Mutex`].
pub type MutexGuard<'a, T> = spin::mutex::MutexGuard<'a, T, ServiceRelax>;
/// Спин-RwLock ядра (см. док-блок крейта).
pub type RwLock<T> = spin::rwlock::RwLock<T, ServiceRelax>;
/// Guard чтения [`RwLock`].
pub type RwLockReadGuard<'a, T> = spin::rwlock::RwLockReadGuard<'a, T, ServiceRelax>;
/// Guard записи [`RwLock`].
pub type RwLockWriteGuard<'a, T> = spin::rwlock::RwLockWriteGuard<'a, T, ServiceRelax>;

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    static CALLS: AtomicUsize = AtomicUsize::new(0);

    fn count() {
        CALLS.fetch_add(1, Ordering::AcqRel);
    }

    /// Хук зовётся из ожидания занятого лока; без ожидания — нет.
    /// (Один тест на глобальный хук — без гонок между тестами.)
    #[test]
    fn waiting_on_a_held_lock_runs_the_hook() {
        extern crate std;
        use std::sync::Arc;

        set_relax_hook(count);
        let m = Arc::new(Mutex::new(0u32));
        {
            let _g = m.lock();
        }
        assert_eq!(CALLS.load(Ordering::Acquire), 0, "свободный лок не ждёт");

        let held = m.lock();
        let m2 = Arc::clone(&m);
        let t = std::thread::spawn(move || {
            *m2.lock() += 1;
        });
        while CALLS.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        drop(held);
        t.join().unwrap();
        assert_eq!(*m.lock(), 1);

        let rw = RwLock::new(());
        let w = rw.write();
        let before = CALLS.load(Ordering::Acquire);
        assert!(rw.try_read().is_none());
        drop(w);
        let _r = rw.read();
        assert_eq!(CALLS.load(Ordering::Acquire), before, "свободный RwLock не ждёт");
    }
}
