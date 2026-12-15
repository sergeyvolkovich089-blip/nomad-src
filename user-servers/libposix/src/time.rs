//! The time plane — `clock_gettime`/`nanosleep`'s own words over the
//! kernel's clock (`SYS_TIME_NOW`/`SYS_TIME_FREQ` — the TSC scale
//! every task can read, no server needed) and the kernel's sleep
//! (`SLEEP_HANDLE_CREATE`/`SLEEP_WAIT` — the park point srv-timer
//! itself rides).
//!
//! ## The clock ids
//!
//! CLOCK_REALTIME reads UTC synchronized from the platform RTC by srv-timer.
//! CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW and CLOCK_BOOTTIME use TIME_NOW
//! converted with TIME_FREQ. UTC is unavailable until the RTC sample arrives.
//!
//! Sleeping goes through [`Sleeper`]; the waiting itself, `nanosleep`
//! included, is [`crate::wait`].
//!
//! The [`Clock`] and [`Sleeper`] seams keep the host battery honest:
//! a fake clock counts, a fake sleeper records.

use crate::errno::Errno;
use crate::stat::Timespec;

/// `CLOCK_REALTIME` (musl: 0), UTC nanoseconds.
pub const CLOCK_REALTIME: i32 = 0;
/// `CLOCK_MONOTONIC` (musl: 1).
pub const CLOCK_MONOTONIC: i32 = 1;
/// `CLOCK_MONOTONIC_RAW` (musl: 4) — the same word (the raw scale
/// IS the TSC ticks this plane reads).
pub const CLOCK_MONOTONIC_RAW: i32 = 4;
/// `CLOCK_BOOTTIME` (musl: 7) — nanoseconds since the kernel's start
/// (`TIME_BOOT`, U4): the TSC's own zero is the power-on, not the
/// boot, so this is the word `uptime`-shaped consumers want.
pub const CLOCK_BOOTTIME: i32 = 7;

/// The clock seam: the two words the kernel owns, typed.
pub trait Clock {
    /// `TIME_NOW` converted to monotonic nanoseconds.
    fn now_ns(&self) -> Result<u64, Errno>;

    /// `TIME_BOOT` converted to nanoseconds since the kernel's start
    /// (U4) — `CLOCK_BOOTTIME`'s word. The default falls back to the
    /// monotonic clock: a fake (or a kernel predating the syscall)
    /// keeps one scale, as before.
    fn boot_ns(&self) -> Result<u64, Errno> {
        self.now_ns()
    }

    /// UTC nanoseconds from the RTC-synchronized clock.
    fn realtime_ns(&self) -> Result<u64, Errno> {
        Err(Errno::Io)
    }

    /// Select UTC or the monotonic clock by its POSIX identifier.
    fn now(&self, clock_id: i32) -> Result<u64, Errno> {
        match clock_id {
            CLOCK_REALTIME => self.realtime_ns(),
            CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW => self.now_ns(),
            CLOCK_BOOTTIME => self.boot_ns(),
            _ => Err(Errno::InVal),
        }
    }
}

/// The sleeper seam.
pub trait Sleeper {
    /// Sleeps for `ms` milliseconds, never less.
    fn sleep_ms(&mut self, ms: u64) -> Result<(), Errno>;

    /// Sleeps until something rings the process's wake handle, at most
    /// `ns`; `false` — the whole time went by. The default, for planes
    /// with no such handle, is a plain sleep.
    fn wait_ns(&mut self, ns: u64) -> Result<bool, Errno> {
        self.sleep_ms(ns.div_ceil(1_000_000)).map(|()| false)
    }

    /// Rings the process's own wake handle: a wait inside this process
    /// may go on (a pipe another thread of it filled).
    fn ring(&mut self) {}
}

/// `clock_gettime(2)`: the timespec word from the clock.
pub fn clock_gettime(clock_id: i32, clock: &dyn Clock, out: &mut Timespec) -> Result<(), Errno> {
    let ns = clock.now(clock_id)?;
    out.tv_sec = (ns / 1_000_000_000) as i64;
    out.tv_nsec = (ns % 1_000_000_000) as i64;
    Ok(())
}

/// `clock_getres(2)`: the honest resolution — one nanosecond (the
/// TSC scale's own conversion floor; a coarser word would lie).
pub fn clock_getres(clock_id: i32, out: &mut Timespec) -> Result<(), Errno> {
    match clock_id {
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_BOOTTIME => {
            out.tv_sec = 0;
            out.tv_nsec = 1;
            Ok(())
        }
        _ => Err(Errno::InVal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fake clock: a counting word.
    struct FakeClock(u64);
    impl Clock for FakeClock {
        fn now_ns(&self) -> Result<u64, Errno> {
            Ok(self.0)
        }
        fn realtime_ns(&self) -> Result<u64, Errno> { Ok(self.0) }
    }

    /// The clock words: the ids serve the same scale, the unknown
    /// word refuses EINVAL, the timespec converts.
    #[test]
    fn the_clock_words() {
        let c = FakeClock(1_234_567_891_234);
        let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
        clock_gettime(CLOCK_MONOTONIC, &c, &mut ts).unwrap();
        assert_eq!(ts.tv_sec, 1234);
        assert_eq!(ts.tv_nsec, 567_891_234);
        clock_gettime(CLOCK_REALTIME, &c, &mut ts).unwrap();
        assert_eq!(ts.tv_sec, 1234);
        assert_eq!(clock_gettime(9, &c, &mut ts), Err(Errno::InVal));
        clock_getres(CLOCK_REALTIME, &mut ts).unwrap();
        assert_eq!((ts.tv_sec, ts.tv_nsec), (0, 1));
    }

    #[test]
    fn realtime_uses_utc_and_requires_synchronization() {
        struct Anchored;
        impl Clock for Anchored {
            fn now_ns(&self) -> Result<u64, Errno> {
                Ok(2_000_000_000)
            }
            fn realtime_ns(&self) -> Result<u64, Errno> {
                Ok(1_796_535_792_000_000_000)
            }
        }
        assert_eq!(Anchored.now(CLOCK_REALTIME), Ok(1_796_535_792_000_000_000));
        assert_eq!(Anchored.now(CLOCK_MONOTONIC), Ok(2_000_000_000));
        struct Unset;
        impl Clock for Unset {
            fn now_ns(&self) -> Result<u64, Errno> {
                Ok(0)
            }
        }
        assert_eq!(Unset.now(CLOCK_REALTIME), Err(Errno::Io));
    }

    /// U4: CLOCK_BOOTTIME reads the boot word, not the monotonic one —
    /// the hardware TSC's zero (power-on) is not the kernel's start.
    #[test]
    fn boottime_counts_from_the_kernel_start() {
        struct Booted;
        impl Clock for Booted {
            fn now_ns(&self) -> Result<u64, Errno> {
                Ok(365 * 86_400_000_000_000) /* a year of power-on TSC */
            }
            fn boot_ns(&self) -> Result<u64, Errno> {
                Ok(90_000_000_000) /* 90 seconds since kmain */
            }
        }
        assert_eq!(Booted.now(CLOCK_BOOTTIME), Ok(90_000_000_000));
        assert_eq!(Booted.now(CLOCK_MONOTONIC), Ok(365 * 86_400_000_000_000));
        /* A clock without the boot word keeps the old single scale. */
        assert_eq!(FakeClock(7_000_000_000).now(CLOCK_BOOTTIME), Ok(7_000_000_000));
    }
}
