//! Книга истории (§4.6, 0.6): возраст тома и место, которое она занимает.
//! Лежит в суперблоке, а новее него — в каждой транзакции журнала.

use crate::format::{get_u64, put_u64};

/// Часы за один шаг прибавляют тому не больше суток.
const STEP_MAX_NS: u64 = 24 * 3600 * 1_000_000_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ledger {
    /// Сколько том прожил: сумма шагов часов вперёд, каждый — не больше
    /// суток. По самим часам история стареть не может: севшая батарейка или
    /// чужая система на той же машине состарили бы её разом.
    pub age: u64,
    /// Последнее время, которое видел том.
    pub wall: u64,
    /// Блоков держит только история.
    pub kept: u64,
}

impl Ledger {
    pub const LEN: usize = 24;

    /// Теперь `ns`; 0 — неизвестно.
    pub fn tick(&mut self, ns: u64) {
        if ns != 0 {
            self.age = self.age.saturating_add(ns.saturating_sub(self.wall).min(STEP_MAX_NS));
            self.wall = ns;
        }
    }

    pub fn pack(&self) -> [u8; Self::LEN] {
        let mut buf = [0; Self::LEN];
        [self.age, self.wall, self.kept].iter().enumerate().for_each(|(i, v)| put_u64(&mut buf, i * 8, *v));
        buf
    }

    pub fn parse(buf: &[u8]) -> Ledger {
        Ledger { age: get_u64(buf, 0), wall: get_u64(buf, 8), kept: get_u64(buf, 16) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_that_jumps_ages_the_volume_by_a_day_at_most() {
        const HOUR: u64 = 3600 * 1_000_000_000;
        let mut l = Ledger::default();
        let now = 3_700_000 * HOUR;
        l.tick(now);
        assert_eq!(l.age, 24 * HOUR, "первый шаг — от неизвестного");
        l.tick(now + HOUR);
        assert_eq!(l.age, 25 * HOUR);
        // Батарейка села, потом часы поставили снова.
        l.tick(5 * HOUR);
        l.tick(6 * HOUR);
        l.tick(0);
        assert_eq!((l.age, l.wall), (26 * HOUR, 6 * HOUR));
        l.tick(now + 2 * HOUR);
        assert_eq!(l.age, 50 * HOUR);
        assert_eq!(Ledger::parse(&l.pack()), l);
    }
}
