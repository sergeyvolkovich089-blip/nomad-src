//! # carbon — двухуровневый планировщик SUTURE
//!
//! Идеи прототипа SUTURE (разделение важности и срочности, целочисленное
//! виртуальное время Q20, lag-клампинг `MAX_LAG`, демоция перерасходовавших
//! SRT, буст держателя при распространении срочности) переносятся в
//! двухуровневую SMP-архитектуру:
//!
//! * **L0 (`local`)** — точное последовательное ядро на каждом CPU: три
//!   индексированные кучи (rt / ready / wait), O(log n) dispatch, O(1)
//!   списание на тик. Вся семантика прототипа живёт здесь и только здесь.
//! * **L1 (`global`)** — lock-free очередь поверх k-LSM (`klsm`), общая для
//!   всех CPU: батчинг вставок, ленивое удаление по поколению слота
//!   (несовпавшая генерация = пропущенная запись), packed u64-ключ.
//! * **Арена (`arena`)** — фиксированное множество слотов задач с
//!   поколениями; одно атомарное слово `location` на задачу — её позиция в
//!   системе (локальная куча / глобальная очередь / блок / свободен) —
//!   переезд между CPU идёт через одно CAS.
//!
//! Дисциплина: один CPU владеет задачей в каждый момент (владелец =
//! эмитент location-слова), глобальная очередь — буфер обмена, в котором
//! разрешены устаревшие записи (гасятся при pop'е по генерации).
//!
//! `no_std`; клейт тестов поднимает `std` сам (`extern crate std` под
//! `cfg(test)`), как `task_manager` в этом ядре.

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod advisor;
pub mod arena;
pub mod cpu;
pub mod global;
pub mod heap;
pub mod key;
pub mod local;
pub mod task;
pub mod units;

/// Спец-значение Tid: «никто».
pub const NONE: u16 = u16::MAX;
/// Масштаб виртуального времени (Q20).
pub const FP: i64 = 1 << 20;
/// Предел кредита отстающему (спящему или мигрировавшему) потоку, в
/// единицах виртуального времени: 50 мс при весе 1.
pub const MAX_LAG: i64 = 50 * 1_000_000 * FP;
/// Максимальный квант при переводе перерасходовавшего потока в честный
/// класс (изоляция от SRT с фиксированным бюджетом).
pub const DEMOTE_SLICE_NS: i64 = 3_000_000;

/// Идентификатор задачи — индекс слота в арене. Плотный, как того требует
/// `Heap::pos`.
pub type Tid = u16;

/// Классы обслуживания. Порядок важен: меньше — важнее.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Class {
    /// Системный: не вытесняется честными, не крадётся никогда.
    Sys,
    /// Мягкий реальный масштаб: бюджет циклов на период, EDF.
    Srt,
    /// Честное разделение по весам.
    Fair,
    /// Фоновый: работает, когда больше нечего исполнять.
    Idle,
}

/// Маска классов: что данный CPU вправе забирать из L1 (AMP-политика).
///
/// Пресеты — в [`crate::cpu::Config`]: big не крадёт фон (Idle остаётся
/// LITTLE), LITTLE не крадёт SRT; Sys в L1 не бывает.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ClassMask(pub u8);

impl ClassMask {
    pub const SYS: Self = Self(1 << 0);
    pub const SRT: Self = Self(1 << 1);
    pub const FAIR: Self = Self(1 << 2);
    pub const IDLE: Self = Self(1 << 3);

    #[inline]
    pub fn allows(&self, c: Class) -> bool {
        self.0
            & match c {
                Class::Sys => 1 << 0,
                Class::Srt => 1 << 1,
                Class::Fair => 1 << 2,
                Class::Idle => 1 << 3,
            }
            != 0
    }
}

impl core::ops::BitOr for ClassMask {
    type Output = Self;
    #[inline]
    fn bitor(self, o: Self) -> Self {
        Self(self.0 | o.0)
    }
}

impl core::ops::BitOrAssign for ClassMask {
    #[inline]
    fn bitor_assign(&mut self, o: Self) {
        self.0 |= o.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_mask_allows() {
        let m = ClassMask::SRT | ClassMask::FAIR;
        assert!(m.allows(Class::Srt));
        assert!(m.allows(Class::Fair));
        assert!(!m.allows(Class::Idle));
        assert!(!m.allows(Class::Sys));
        let mut n = ClassMask::default();
        n |= ClassMask::IDLE;
        assert!(n.allows(Class::Idle));
    }
}
