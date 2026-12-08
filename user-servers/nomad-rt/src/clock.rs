use core::time::Duration;

use crate::{SysResult, time};

const NS_PER_SEC: i128 = 1_000_000_000;
const MAX_NANOS: i128 = Duration::MAX.as_nanos() as i128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(Duration);

impl Instant {
    pub fn now() -> Self {
        match (time::time_now(), time::time_freq()) {
            (SysResult::Ok(ticks), SysResult::Ok(frequency)) if frequency != 0 => {
                let nanos = ticks as i128 * NS_PER_SEC / frequency as i128;
                Self(duration(nanos))
            }
            _ => panic!("Nomad monotonic clock unavailable"),
        }
    }

    pub fn checked_sub_instant(&self, other: &Self) -> Option<Duration> {
        self.0.checked_sub(other.0)
    }

    pub fn checked_add_duration(&self, other: &Duration) -> Option<Self> {
        self.0.checked_add(*other).map(Self)
    }

    pub fn checked_sub_duration(&self, other: &Duration) -> Option<Self> {
        self.0.checked_sub(*other).map(Self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemTime(i128);

pub const UNIX_EPOCH: SystemTime = SystemTime(0);

impl SystemTime {
    pub const MIN: Self = Self(-MAX_NANOS / 2);
    pub const MAX: Self = Self(MAX_NANOS / 2);

    pub fn now() -> Self {
        match time::time_realtime() {
            SysResult::Ok(nanos) => Self(nanos as i128),
            SysResult::Err(_) => panic!("Nomad realtime clock unavailable"),
        }
    }

    pub fn sub_time(&self, other: &Self) -> Result<Duration, Duration> {
        let nanos = self.0 - other.0;
        if nanos >= 0 {
            Ok(duration(nanos))
        } else {
            Err(duration(-nanos))
        }
    }

    pub fn checked_add_duration(&self, other: &Duration) -> Option<Self> {
        Self::checked(self.0 + other.as_nanos() as i128)
    }

    pub fn checked_sub_duration(&self, other: &Duration) -> Option<Self> {
        Self::checked(self.0 - other.as_nanos() as i128)
    }

    fn checked(nanos: i128) -> Option<Self> {
        (Self::MIN.0..=Self::MAX.0)
            .contains(&nanos)
            .then_some(Self(nanos))
    }
}

fn duration(nanos: i128) -> Duration {
    Duration::new((nanos / NS_PER_SEC) as u64, (nanos % NS_PER_SEC) as u32)
}
