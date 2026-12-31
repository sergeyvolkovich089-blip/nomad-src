//! Пересчёт циклы <-> наносекунды на заданной частоте (кГц).
//!
//! Целочисленно, без плавающей точки: то же ядро считает время и на
//! тике (ns -> циклы для списания бюджета) и в admission-тесте
//! (циклы -> ns для спроса dbf).

/// Циклы -> наносекунды на частоте `khz` (кГц).
#[inline]
pub fn cyc_to_ns(cycles: u64, khz: u32) -> i64 {
    ((cycles as u128 * 1_000_000u128) / khz as u128) as i64
}

/// Наносекунды -> циклы на частоте `khz` (кГц).
#[inline]
pub fn ns_to_cyc(ns: i64, khz: u32) -> u64 {
    if ns <= 0 || khz == 0 {
        return 0;
    }
    ((ns as u128 * khz as u128) / 1_000_000u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_on_1ghz() {
        let khz = 1_000_000;
        for ns in [0i64, 1, 999, 1_000, 3_000_000, -5] {
            let cyc = ns_to_cyc(ns, khz);
            let back = cyc_to_ns(cyc, khz);
            if ns > 0 {
                assert!(back <= ns && ns - back < 1_000, "ns={ns} back={back}");
            } else {
                assert_eq!(cyc, 0);
            }
        }
    }

    #[test]
    fn zero_khz_is_zero_cycles() {
        assert_eq!(ns_to_cyc(1_000, 0), 0);
    }
}
