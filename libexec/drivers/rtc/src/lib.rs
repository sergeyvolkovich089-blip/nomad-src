//! DRV.RTC-CMOS — драйвер роли `rtc` для MC146818-совместимых часов
//! (PnP-ID `PNP0B00`). Ядро драйвера — здесь, за швом [`Cmos`]
//! (индекс/данные), хост-тестируется на скриптованном CMOS; бинарник
//! только связывает шов с окном портов из транша.
//!
//! Адресов драйвер не знает: окно портов и индекс регистра века
//! приходят записью платформенного устройства (источник — FADT/`_CRS`).
//!
//! Чтение: ожидание конца цикла обновления (UIP, регистр A бит 7,
//! ограниченно), снимок полей, повтор до двух одинаковых снимков подряд
//! (иначе можно прочесть 23:59:59 с датой следующих суток). Формат —
//! по регистру B: бит 2 — двоичный (иначе BCD), бит 1 — 24 часа (иначе
//! 12, PM — бит 7 часа). Год: регистр века, если он есть, иначе 2000+
//! для 00..69 и 1900+ для 70..99.

#![no_std]

use platabi::DateTime;

/// Регистры CMOS RTC.
pub mod reg {
    pub const SECONDS: u8 = 0x00;
    pub const MINUTES: u8 = 0x02;
    pub const HOURS: u8 = 0x04;
    pub const DAY: u8 = 0x07;
    pub const MONTH: u8 = 0x08;
    pub const YEAR: u8 = 0x09;
    pub const STATUS_A: u8 = 0x0A;
    pub const STATUS_B: u8 = 0x0B;

    /// Регистр A: идёт обновление (поля нестабильны).
    pub const A_UIP: u8 = 0x80;
    /// Регистр B: остановить обновления на время записи.
    pub const B_SET: u8 = 0x80;
    /// Регистр B: двоичный формат (иначе BCD).
    pub const B_BINARY: u8 = 0x04;
    /// Регистр B: 24-часовой формат.
    pub const B_24H: u8 = 0x02;
    /// Бит PM в регистре часов (12-часовой режим).
    pub const HOUR_PM: u8 = 0x80;
}

/// Сколько раз опросить UIP, прежде чем признать часы мёртвыми
/// (цикл обновления ≤ 2 мс; один опрос — сисколл, ≥ 1 мкс).
pub const UIP_SPINS: u32 = 20_000;
/// Сколько снимков сделать в поисках двух одинаковых подряд.
pub const SNAPSHOT_TRIES: u32 = 5;

/// Доступ к регистрам CMOS (индекс + данные).
pub trait Cmos {
    fn read(&mut self, reg: u8) -> Result<u8, ()>;
    fn write(&mut self, reg: u8, value: u8) -> Result<(), ()>;
}

/// Почему чтение/запись отказали.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcError {
    /// Окно портов отказало (кап/ядро).
    Io,
    /// UIP не снялся за [`UIP_SPINS`] опросов.
    Stuck,
    /// Снимки не стабилизировались.
    Unstable,
    /// Часы вернули невалидную дату (батарейка, не настроены).
    Invalid,
    /// Дата вне диапазона, который часы могут хранить.
    Range,
}

impl RtcError {
    /// Статус протокола PLAT_ABI.
    pub fn status(self) -> u64 {
        match self {
            RtcError::Range => platabi::PLAT_E_RANGE,
            _ => platabi::PLAT_E_IO,
        }
    }
}

/// Часы: шов + индекс регистра века (0 — нет).
pub struct Rtc<C: Cmos> {
    pub cmos: C,
    pub century_reg: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Raw {
    sec: u8,
    min: u8,
    hour: u8,
    day: u8,
    month: u8,
    year: u8,
    century: u8,
}

fn from_bcd(v: u8) -> u8 {
    (v >> 4) * 10 + (v & 0x0F)
}

fn to_bcd(v: u8) -> u8 {
    ((v / 10) << 4) | (v % 10)
}

impl<C: Cmos> Rtc<C> {
    pub fn new(cmos: C, century_reg: u8) -> Self {
        Rtc { cmos, century_reg }
    }

    fn rd(&mut self, r: u8) -> Result<u8, RtcError> {
        self.cmos.read(r).map_err(|_| RtcError::Io)
    }

    fn wr(&mut self, r: u8, v: u8) -> Result<(), RtcError> {
        self.cmos.write(r, v).map_err(|_| RtcError::Io)
    }

    fn wait_uip(&mut self) -> Result<(), RtcError> {
        for _ in 0..UIP_SPINS {
            if self.rd(reg::STATUS_A)? & reg::A_UIP == 0 {
                return Ok(());
            }
        }
        Err(RtcError::Stuck)
    }

    fn snapshot(&mut self) -> Result<Raw, RtcError> {
        self.wait_uip()?;
        Ok(Raw {
            sec: self.rd(reg::SECONDS)?,
            min: self.rd(reg::MINUTES)?,
            hour: self.rd(reg::HOURS)?,
            day: self.rd(reg::DAY)?,
            month: self.rd(reg::MONTH)?,
            year: self.rd(reg::YEAR)?,
            century: if self.century_reg != 0 { self.rd(self.century_reg)? } else { 0 },
        })
    }

    /// Текущее время UTC.
    pub fn read_time(&mut self) -> Result<DateTime, RtcError> {
        let mut last = self.snapshot()?;
        let mut stable = None;
        for _ in 0..SNAPSHOT_TRIES {
            let next = self.snapshot()?;
            if next == last {
                stable = Some(next);
                break;
            }
            last = next;
        }
        let raw = stable.ok_or(RtcError::Unstable)?;
        let b = self.rd(reg::STATUS_B)?;
        let dec = |v: u8| if b & reg::B_BINARY != 0 { v } else { from_bcd(v) };
        let pm = raw.hour & reg::HOUR_PM != 0;
        let mut hour = dec(raw.hour & !reg::HOUR_PM);
        if b & reg::B_24H == 0 {
            // 12-часовой режим: 12 AM = 0, 12 PM = 12.
            hour %= 12;
            if pm {
                hour += 12;
            }
        }
        let yy = dec(raw.year) as u32;
        let year = if self.century_reg != 0 {
            dec(raw.century) as u32 * 100 + yy
        } else if yy < 70 {
            2000 + yy
        } else {
            1900 + yy
        };
        let dt = DateTime {
            year,
            month: dec(raw.month),
            day: dec(raw.day),
            hour,
            minute: dec(raw.min),
            second: dec(raw.sec),
        };
        if !dt.is_valid() {
            return Err(RtcError::Invalid);
        }
        Ok(dt)
    }

    /// Установить время UTC (в формате, который часы уже используют).
    pub fn write_time(&mut self, dt: &DateTime) -> Result<(), RtcError> {
        if !dt.is_valid() {
            return Err(RtcError::Range);
        }
        if self.century_reg == 0 && !(1970..2070).contains(&dt.year) {
            return Err(RtcError::Range);
        }
        if dt.year > 9999 {
            return Err(RtcError::Range);
        }
        let b = self.rd(reg::STATUS_B)?;
        let enc = |v: u8| if b & reg::B_BINARY != 0 { v } else { to_bcd(v) };
        let hour = if b & reg::B_24H != 0 {
            enc(dt.hour)
        } else {
            let h12 = match dt.hour % 12 {
                0 => 12,
                h => h,
            };
            enc(h12) | if dt.hour >= 12 { reg::HOUR_PM } else { 0 }
        };
        // SET останавливает обновления: поля пишутся согласованно.
        self.wr(reg::STATUS_B, b | reg::B_SET)?;
        let fields = [
            (reg::SECONDS, enc(dt.second)),
            (reg::MINUTES, enc(dt.minute)),
            (reg::HOURS, hour),
            (reg::DAY, enc(dt.day)),
            (reg::MONTH, enc(dt.month)),
            (reg::YEAR, enc((dt.year % 100) as u8)),
        ];
        let mut result = Ok(());
        for (r, v) in fields {
            if let Err(e) = self.wr(r, v) {
                result = Err(e);
                break;
            }
        }
        if result.is_ok() && self.century_reg != 0 {
            result = self.wr(self.century_reg, enc((dt.year / 100) as u8));
        }
        // SET снимается в любом случае — иначе часы стоят.
        let release = self.wr(reg::STATUS_B, b & !reg::B_SET);
        result.and(release)
    }

    /// Один запрос протокола PLAT_ABI: `(status, r0)`.
    pub fn serve(&mut self, op: u64, arg: u64) -> (u64, u64) {
        match op {
            platabi::RTC_OP_GET => match self.read_time() {
                Ok(dt) => match dt.to_unix() {
                    Some(s) => (platabi::PLAT_OK, s),
                    None => (platabi::PLAT_E_IO, 0),
                },
                Err(e) => (e.status(), 0),
            },
            platabi::RTC_OP_SET => match self.write_time(&DateTime::from_unix(arg)) {
                Ok(()) => (platabi::PLAT_OK, 0),
                Err(e) => (e.status(), 0),
            },
            _ => (platabi::PLAT_E_BAD_OPCODE, 0),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// Скриптованный CMOS: 128 регистров; `uip_reads` — сколько чтений
    /// регистра A вернут UIP; `tick_after` — после стольких чтений
    /// секунд значение секунд/минут меняется (граница секунды).
    struct FakeCmos {
        regs: [u8; 128],
        uip_reads: u32,
        tick_at: Option<(u32, Vec<(u8, u8)>)>,
        sec_reads: u32,
        writes: Vec<(u8, u8)>,
        broken: bool,
    }

    impl FakeCmos {
        fn new() -> Self {
            FakeCmos { regs: [0; 128], uip_reads: 0, tick_at: None, sec_reads: 0, writes: Vec::new(), broken: false }
        }
    }

    impl Cmos for FakeCmos {
        fn read(&mut self, r: u8) -> Result<u8, ()> {
            if self.broken {
                return Err(());
            }
            if r == reg::STATUS_A {
                if self.uip_reads > 0 {
                    self.uip_reads -= 1;
                    return Ok(reg::A_UIP);
                }
                return Ok(0x26);
            }
            if r == reg::SECONDS {
                self.sec_reads += 1;
                if let Some((n, sets)) = &self.tick_at {
                    if self.sec_reads == *n {
                        for &(rr, v) in sets {
                            self.regs[rr as usize] = v;
                        }
                    }
                }
            }
            Ok(self.regs[r as usize])
        }
        fn write(&mut self, r: u8, v: u8) -> Result<(), ()> {
            self.writes.push((r, v));
            self.regs[r as usize] = v;
            Ok(())
        }
    }

    fn bcd_clock(century: bool) -> FakeCmos {
        let mut c = FakeCmos::new();
        c.regs[reg::STATUS_B as usize] = reg::B_24H; // BCD, 24 ч (как QEMU)
        c.regs[reg::SECONDS as usize] = 0x12;
        c.regs[reg::MINUTES as usize] = 0x43;
        c.regs[reg::HOURS as usize] = 0x05;
        c.regs[reg::DAY as usize] = 0x06;
        c.regs[reg::MONTH as usize] = 0x12;
        c.regs[reg::YEAR as usize] = 0x26;
        if century {
            c.regs[0x32] = 0x20;
        }
        c
    }

    const T: DateTime = DateTime { year: 2026, month: 12, day: 6, hour: 5, minute: 43, second: 12 };

    #[test]
    fn bcd_24h_with_century_register() {
        let mut rtc = Rtc::new(bcd_clock(true), 0x32);
        assert_eq!(rtc.read_time(), Ok(T));
        assert_eq!(rtc.serve(platabi::RTC_OP_GET, 0), (platabi::PLAT_OK, 1_796_535_792));
    }

    #[test]
    fn without_century_the_window_is_1970_to_2069() {
        let mut rtc = Rtc::new(bcd_clock(false), 0);
        assert_eq!(rtc.read_time().unwrap().year, 2026);
        rtc.cmos.regs[reg::YEAR as usize] = 0x99;
        assert_eq!(rtc.read_time().unwrap().year, 1999);
    }

    #[test]
    fn binary_12h_pm_and_midnight() {
        let mut c = FakeCmos::new();
        c.regs[reg::STATUS_B as usize] = reg::B_BINARY; // двоичный, 12 ч
        c.regs[reg::SECONDS as usize] = 59;
        c.regs[reg::MINUTES as usize] = 30;
        c.regs[reg::HOURS as usize] = 3 | reg::HOUR_PM;
        c.regs[reg::DAY as usize] = 1;
        c.regs[reg::MONTH as usize] = 2;
        c.regs[reg::YEAR as usize] = 24;
        let mut rtc = Rtc::new(c, 0);
        assert_eq!(rtc.read_time().unwrap().hour, 15);
        rtc.cmos.regs[reg::HOURS as usize] = 12; // 12 AM
        assert_eq!(rtc.read_time().unwrap().hour, 0);
        rtc.cmos.regs[reg::HOURS as usize] = 12 | reg::HOUR_PM; // 12 PM
        assert_eq!(rtc.read_time().unwrap().hour, 12);
    }

    #[test]
    fn uip_is_waited_out_and_a_stuck_clock_refuses() {
        let mut c = bcd_clock(true);
        c.uip_reads = 3;
        let mut rtc = Rtc::new(c, 0x32);
        assert_eq!(rtc.read_time(), Ok(T));
        rtc.cmos.uip_reads = UIP_SPINS + 1;
        assert_eq!(rtc.read_time(), Err(RtcError::Stuck));
        rtc.cmos.uip_reads = UIP_SPINS + 1;
        assert_eq!(rtc.serve(platabi::RTC_OP_GET, 0).0, platabi::PLAT_E_IO);
    }

    #[test]
    fn a_torn_read_at_the_second_boundary_is_retried() {
        // 23:59:59 31.12 → после первого снимка часы шагнули в 00:00:00 1.01:
        // ответ — согласованный второй момент, не смесь двух.
        let mut c = FakeCmos::new();
        c.regs[reg::STATUS_B as usize] = reg::B_24H;
        for (r, v) in [(0u8, 0x59u8), (2, 0x59), (4, 0x23), (7, 0x31), (8, 0x12), (9, 0x25)] {
            c.regs[r as usize] = v;
        }
        // Шаг часов приходится на второй снимок: все поля разом.
        c.tick_at = Some((2, vec![(0, 0x00), (2, 0x00), (4, 0x00), (7, 0x01), (8, 0x01), (9, 0x26)]));
        let mut rtc = Rtc::new(c, 0);
        // Снимок 1 ≠ снимку 2 — повтор; 2 = 3 — согласованный новый момент.
        assert_eq!(
            rtc.read_time(),
            Ok(DateTime { year: 2026, month: 1, day: 1, hour: 0, minute: 0, second: 0 })
        );
    }

    #[test]
    fn garbage_is_invalid_not_a_date() {
        let mut c = bcd_clock(true);
        c.regs[reg::MONTH as usize] = 0x13;
        assert_eq!(Rtc::new(c, 0x32).read_time(), Err(RtcError::Invalid));
        let mut c = bcd_clock(true);
        c.broken = true;
        assert_eq!(Rtc::new(c, 0x32).read_time(), Err(RtcError::Io));
    }

    #[test]
    fn write_round_trips_in_the_clocks_own_format_and_releases_set() {
        for (b, century) in [(reg::B_24H, 0x32u8), (reg::B_BINARY, 0), (0, 0x32)] {
            let mut c = FakeCmos::new();
            c.regs[reg::STATUS_B as usize] = b;
            let mut rtc = Rtc::new(c, century);
            let t = DateTime { year: 2031, month: 7, day: 14, hour: 21, minute: 5, second: 9 };
            assert_eq!(rtc.write_time(&t), Ok(()));
            assert_eq!(rtc.cmos.regs[reg::STATUS_B as usize], b, "SET released");
            assert_eq!(rtc.cmos.writes.first(), Some(&(reg::STATUS_B, b | reg::B_SET)));
            assert_eq!(rtc.read_time(), Ok(t), "b={b:#x}");
        }
    }

    #[test]
    fn write_refuses_what_the_clock_cannot_hold() {
        let mut rtc = Rtc::new(bcd_clock(false), 0);
        let t = DateTime { year: 2071, month: 1, day: 1, hour: 0, minute: 0, second: 0 };
        assert_eq!(rtc.write_time(&t), Err(RtcError::Range));
        assert_eq!(rtc.serve(platabi::RTC_OP_SET, t.to_unix().unwrap()).0, platabi::PLAT_E_RANGE);
        assert!(rtc.cmos.writes.is_empty(), "nothing touched");
        assert_eq!(rtc.serve(99, 0).0, platabi::PLAT_E_BAD_OPCODE);
    }
}
