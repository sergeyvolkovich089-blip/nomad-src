//! PLAT_ABI — протоколы платформенных ролей: `rtc` (часы реального
//! времени) и `power` (выключение/перезагрузка).
//!
//! Роль — это контракт, а не чип: клиент (srv-timer, libposix, init)
//! говорит с «часами машины» и «питанием машины», не зная, кто их
//! обслуживает. `rtc` может обслуживать CMOS (PNP0B00), EFI Runtime
//! `GetTime`, I²C-чип на ARM; `power` — блок ACPI fixed hardware, PSCI.
//! Смена платформы меняет драйвер за ролью, не клиентов.
//!
//! ## Раскладка сообщений (4 data + 4 cap слота)
//!
//! ```text
//! RTC_GET:   data = [op, tag, 0, 0]
//!            reply data = [tag, status, unix_seconds, 0]
//! RTC_SET:   data = [op, tag, unix_seconds, 0]
//!            reply data = [tag, status, 0, 0]
//! POWER_OFF / POWER_REBOOT:
//!            data = [op, tag, 0, 0]
//!            успех — ответа нет (машины больше нет); отказ —
//!            reply data = [tag, status, 0, 0]
//! ```
//!
//! Время RTC — UTC, секунды UNIX (часы CMOS в UTC — договорённость
//! системы; локальное время — забота клиента).

#![no_std]

pub mod window;

/// Версия протокола.
pub const PLAT_VERSION: u64 = 1;

/// Пустой кап.
pub const VOID_CAP: u64 = u64::MAX;

/// Бренд коннекта к роли `rtc` (клиентский sender двери драйвера).
pub const RTC_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"rtcs") as u64;
/// Слово на двери srv-acpi: выключить машину (`_PTS` и S5). Драйвер
/// роли `power` просит корень (`window::Request::PowerOff`), корень
/// кладёт это слово в дверь.
pub const ACPI_CMD_OFF: u64 = 1;
/// Бренд коннекта к роли `power`.
pub const POWER_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"pwrs") as u64;

// ---------------------------------------------------------------------------
// Опкоды (стабильные — не перенумеровывать)
// ---------------------------------------------------------------------------

/// `RTC_GET`: текущее время UTC, секунды UNIX.
pub const RTC_OP_GET: u64 = 1;
/// `RTC_SET`: установить время UTC.
pub const RTC_OP_SET: u64 = 2;
/// `POWER_OFF`: выключение (ACPI S5 / PSCI SYSTEM_OFF).
pub const POWER_OP_OFF: u64 = 1;
/// `POWER_REBOOT`: перезагрузка.
pub const POWER_OP_REBOOT: u64 = 2;

// ---------------------------------------------------------------------------
// Статусы ответа (стабильные)
// ---------------------------------------------------------------------------

/// Успех.
pub const PLAT_OK: u64 = 0;
/// Неизвестный опкод.
pub const PLAT_E_BAD_OPCODE: u64 = 1;
/// Устройство не ответило / вернуло невалидное значение.
pub const PLAT_E_IO: u64 = 2;
/// Значение вне диапазона устройства (год за пределами века CMOS).
pub const PLAT_E_RANGE: u64 = 3;
/// Операция не поддержана платформой (нет `\_S5`, нет регистра сброса).
pub const PLAT_E_UNSUPPORTED: u64 = 4;
/// Операция принята, но машина не выключилась (прошивка проигнорировала
/// запись).
pub const PLAT_E_FAILED: u64 = 5;

// ---------------------------------------------------------------------------
// Календарь: UTC-дата ↔ секунды UNIX (пролептический григорианский)
// ---------------------------------------------------------------------------

/// Календарная дата и время UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateTime {
    pub year: u32,
    /// 1..=12
    pub month: u8,
    /// 1..=31
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl DateTime {
    /// Поля в своих диапазонах (день — с учётом месяца и високосности).
    pub fn is_valid(&self) -> bool {
        self.year >= 1970
            && (1..=12).contains(&self.month)
            && self.day >= 1
            && self.day <= days_in_month(self.year, self.month)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60
    }

    /// Секунды UNIX; `None` — дата невалидна.
    pub fn to_unix(&self) -> Option<u64> {
        if !self.is_valid() {
            return None;
        }
        let days = days_from_civil(self.year as i64, self.month as u32, self.day as u32);
        Some(days as u64 * 86_400 + self.hour as u64 * 3600 + self.minute as u64 * 60 + self.second as u64)
    }

    /// Дата из секунд UNIX.
    pub fn from_unix(secs: u64) -> DateTime {
        let days = (secs / 86_400) as i64;
        let rem = secs % 86_400;
        let (y, m, d) = civil_from_days(days);
        DateTime {
            year: y as u32,
            month: m as u8,
            day: d as u8,
            hour: (rem / 3600) as u8,
            minute: (rem / 60 % 60) as u8,
            second: (rem % 60) as u8,
        }
    }
}

/// Високосный год.
pub const fn is_leap(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Дней в месяце (`month` 1..=12; иначе 0).
pub const fn days_in_month(year: u32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

// Алгоритмы Говарда Хиннанта (days_from_civil / civil_from_days).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as i64;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(year: u32, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> DateTime {
        DateTime { year, month, day, hour, minute, second }
    }

    #[test]
    fn known_instants_round_trip() {
        for (d, secs) in [
            (dt(1970, 1, 1, 0, 0, 0), 0u64),
            (dt(2000, 2, 29, 12, 0, 0), 951_825_600),
            (dt(2026, 12, 6, 5, 43, 12), 1_796_535_792),
            (dt(2038, 1, 19, 3, 14, 8), 2_147_483_648),
            (dt(2100, 3, 1, 0, 0, 0), 4_107_542_400),
        ] {
            assert_eq!(d.to_unix(), Some(secs), "{d:?}");
            assert_eq!(DateTime::from_unix(secs), d, "{secs}");
        }
    }

    #[test]
    fn every_day_of_a_leap_cycle_round_trips() {
        let mut secs = dt(1999, 12, 31, 23, 59, 59).to_unix().unwrap();
        for _ in 0..(4 * 366) {
            secs += 86_400;
            assert_eq!(DateTime::from_unix(secs).to_unix(), Some(secs));
        }
    }

    #[test]
    fn invalid_dates_refuse() {
        assert_eq!(dt(2025, 2, 29, 0, 0, 0).to_unix(), None);
        assert_eq!(dt(2100, 2, 29, 0, 0, 0).to_unix(), None, "2100 is not leap");
        assert!(dt(2000, 2, 29, 0, 0, 0).is_valid(), "2000 is leap");
        assert_eq!(dt(2026, 13, 1, 0, 0, 0).to_unix(), None);
        assert_eq!(dt(2026, 4, 31, 0, 0, 0).to_unix(), None);
        assert_eq!(dt(2026, 1, 1, 24, 0, 0).to_unix(), None);
        assert_eq!(dt(1969, 12, 31, 23, 59, 59).to_unix(), None);
    }

    #[test]
    fn brands_are_distinct_words() {
        assert_ne!(RTC_SERVICE_BRAND, POWER_SERVICE_BRAND);
        assert_eq!(RTC_SERVICE_BRAND, 0x7363_7472);
    }
}
