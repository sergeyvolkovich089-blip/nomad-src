//! Книга истории (§4.6, 0.6): возраст тома и место, которое она занимает.
//! Лежит в суперблоке, а новее него — в каждой транзакции журнала.

use crate::format::{get_u64, put_u64};

/// Часы за один шаг прибавляют тому не больше суток.
const STEP_MAX_NS: u64 = 24 * 3600 * 1_000_000_000;
/// Меньший шаг назад — не перевод часов, а операция, которая ждала очереди со
/// своим временем: считать от него значило бы прожить то же время дважды.
const BACK_NS: u64 = 3600 * 1_000_000_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ledger {
    /// Сколько том прожил: сумма шагов часов вперёд, каждый — не больше
    /// суток. По самим часам история стареть не может: севшая батарейка или
    /// чужая система на той же машине состарили бы её разом.
    pub age: u64,
    /// Время, до которого возраст посчитан.
    pub wall: u64,
    /// Блоков держит только история.
    pub kept: u64,
    /// Из них столько ей не отдать: у документа есть закреплённая версия
    /// ([`crate::consts::HEAD_PINNED`]). Верхняя граница.
    pub pinned: u64,
}

impl Ledger {
    pub const LEN: usize = 32;

    /// Теперь `ns`; 0 — неизвестно.
    pub fn tick(&mut self, ns: u64) {
        if ns != 0 && !(self.wall.saturating_sub(BACK_NS)..self.wall).contains(&ns) {
            self.age = self.age.saturating_add(ns.saturating_sub(self.wall).min(STEP_MAX_NS));
            self.wall = ns;
        }
    }

    pub fn pack(&self) -> [u8; Self::LEN] {
        let mut buf = [0; Self::LEN];
        [self.age, self.wall, self.kept, self.pinned].iter().enumerate().for_each(|(i, v)| put_u64(&mut buf, i * 8, *v));
        buf
    }

    pub fn parse(buf: &[u8]) -> Ledger {
        Ledger { age: get_u64(buf, 0), wall: get_u64(buf, 8), kept: get_u64(buf, 16), pinned: get_u64(buf, 24) }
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

    /// Операции из очереди приходят со временем, которое прочли раньше: том от
    /// этого быстрее не стареет.
    #[test]
    fn stamps_out_of_order_do_not_age_the_volume_faster() {
        const MS: u64 = 1_000_000;
        let start = 3_700_000 * 3600 * 1_000_000_000;
        let mut l = Ledger { wall: start, ..Ledger::default() };
        for i in 0..60_000 {
            l.tick(start + i * MS);
            l.tick(start + i.saturating_sub(i * 7 % 40) * MS);
            l.tick(start + i.saturating_sub(5000) * MS);
        }
        assert_eq!((l.age, l.wall), (59_999 * MS, start + 59_999 * MS));
    }
}
