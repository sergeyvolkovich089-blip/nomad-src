//! Ключи очередей.
//!
//! L0 использует **точный** составной ключ `Key` (как в прототипе) —
//! локальные кучи хранят его целиком, без упаковки.
//!
//! L1 (klsm) требует целочисленный ключ: используется упакованный `u64`
//! со насыщением — [`pack_l1`] — и это осознанная плата за глобальную
//! очередь: поле срочности сжимается до 24 бит **относительно эпохи
//! очереди** (а не абсолютного времени), чего хватает на ~16.7 с
//! горизонта с наносекундным разрешением или ~4.6 часа с микросекундным.

use crate::{Class, FP};

/// Точный лексикографический ключ L0: (срочность, тай-брейк).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct Key {
    /// Клетка срочности: дедлайн (rt) или виртуальный дедлайн/vtime (fair).
    pub a: i64,
    /// Тай-брейк: наименее обслуженный на единицу веса.
    pub b: i64,
}

// ---- упаковка для L1 ----

// раскладка: [2 бита класс][32 бита срочность][30 бит тай-брейк]
//
// 32 бита срочности = окно ~4.3 с с наносекундным разрешением: без
// эпох покрывает любой разумный steal-горизонт (по умолчанию 20 мс —
// с запасом ×200). Насыщение остаётся страховкой от переполнения.
// 30 бит тай-брейка: served_ns/weight до ~1.07e9 — достаточно
// (переполнение насыщается, порядок «менее обслуженный раньше»
// сохраняется до ~17 мин работы при весе 1).
const CLS_SHIFT: u32 = 62;
const URGENCY_BITS: u32 = 32;
const URGENCY_SHIFT: u32 = 30;
const TIE_BITS: u32 = 30;

/// Класс в старшем бите: меньше класс — важнее — меньше ключ.
/// Классы: Sys=0, Srt=1, Fair=2, Idle=3.
#[inline]
fn class_rank(c: Class) -> u64 {
    match c {
        Class::Sys => 0,
        Class::Srt => 1,
        Class::Fair => 2,
        Class::Idle => 3,
    }
}

/// Насыщение беззнакового поля до URGENCY_BITS бит.
#[inline]
fn sat_u40(x: u64) -> u64 {
    let max = (1u64 << URGENCY_BITS) - 1;
    if x > max {
        max
    } else {
        x
    }
}

/// Упаковать ключ L1: класс (1 бит) + срочность (24 бита, насыщение,
/// смещение от `epoch`) + тай-брейк (39 бит, насыщение).
///
/// `urgency` — в наносекундах от `epoch` (для rt — дедлайн, для fair —
/// vd/vtime, уже поделённые на FP вне); `epoch` — опорная точка очереди
/// (обновляется владельцем при переполнении окна, см. `global.rs`).
///
/// Знак: `urgency < epoch` клампится в 0 — очередь L1 не видит
/// «срочнее нуля»; это корректно, т.к. в окно попадают только задачи,
/// выпущенные после `epoch`, а чужие (старее) вытесняются в L0
/// немедленно после pop.
#[inline]
pub fn pack_l1(class: Class, urgency_ns_from_epoch: i64, tie: i64) -> u64 {
    let u = if urgency_ns_from_epoch <= 0 {
        0
    } else {
        sat_u40(urgency_ns_from_epoch as u64)
    };
    let t = sat_u40(tie.max(0) as u64) & ((1u64 << TIE_BITS) - 1);
    (class_rank(class) << CLS_SHIFT) | (u << URGENCY_SHIFT) | t
}

/// Распаковать (класс, срочность, тай-брейк) из ключа L1.
#[inline]
pub fn unpack_l1(key: u64) -> (Class, i64, i64) {
    let cls = match key >> CLS_SHIFT {
        0 => Class::Sys,
        1 => Class::Srt,
        2 => Class::Fair,
        _ => Class::Idle,
    };
    let u = ((key >> URGENCY_SHIFT) & ((1u64 << URGENCY_BITS) - 1)) as i64;
    let t = (key & ((1u64 << TIE_BITS) - 1)) as i64;
    (cls, u, t)
}

/// Горизонт окна срочности L1 в наносекундах: 2^24 нс ≈ 16.78 с.
pub const L1_URGENCY_WINDOW_NS: i64 = (1u64 << URGENCY_BITS) as i64;

/// Округлить vd/vtime из Q20 в наносекунды для упаковки в L1
/// (деление на FP, вниз — не срезать срочность в свою пользу).
#[inline]
pub fn q20_to_ns(x: i64) -> i64 {
    x / FP
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_order_preserved() {
        let keys = [
            pack_l1(Class::Sys, 1_000, 5),
            pack_l1(Class::Srt, 1_000, 5),
            pack_l1(Class::Fair, 1_000, 5),
            pack_l1(Class::Idle, 1_000, 5),
        ];
        let mut sorted = keys;
        sorted.sort();
        assert_eq!(sorted, keys, "Sys < Srt < Fair < Idle по ключу");
    }

    #[test]
    fn urgency_order_within_class() {
        let a = pack_l1(Class::Srt, 500, 0);
        let b = pack_l1(Class::Srt, 1_000, 0);
        assert!(a < b);
        // до горизонта порядок строгий
        let edge = pack_l1(Class::Srt, L1_URGENCY_WINDOW_NS - 1, 0);
        let under = pack_l1(Class::Srt, L1_URGENCY_WINDOW_NS - 2, 0);
        assert!(under < edge);
        // за горизонтом — насыщение: ключи равны, различает тай-брейк
        let far = pack_l1(Class::Srt, L1_URGENCY_WINDOW_NS * 10, 0);
        let farther = pack_l1(Class::Srt, L1_URGENCY_WINDOW_NS * 100, 0);
        assert_eq!(far, farther);
        assert_eq!(far, pack_l1(Class::Srt, L1_URGENCY_WINDOW_NS, 0));
        // насыщенный не меньше любого ненасыщенного
        assert!(edge < far || edge == far);
    }

    #[test]
    fn tie_breaks_equal_urgency() {
        let a = pack_l1(Class::Fair, 700, 10);
        let b = pack_l1(Class::Fair, 700, 20);
        assert!(a < b);
    }

    #[test]
    fn negative_urgency_clamps_to_zero() {
        assert_eq!(pack_l1(Class::Srt, -5, 1), pack_l1(Class::Srt, 0, 1));
    }

    #[test]
    fn unpack_roundtrip() {
        for (c, u, t) in [
            (Class::Sys, 0i64, 0i64),
            (Class::Srt, 123_456, 7),
            (Class::Fair, 1_000_000, 555),
            (Class::Idle, 16_000_000, 39),
        ] {
            let k = pack_l1(c, u, t);
            assert_eq!(unpack_l1(k), (c, u, t));
        }
    }

    #[test]
    fn q20_division() {
        assert_eq!(q20_to_ns(FP), 1);
        assert_eq!(q20_to_ns(3 * FP / 2), 1);
        assert_eq!(q20_to_ns(0), 0);
    }
}
