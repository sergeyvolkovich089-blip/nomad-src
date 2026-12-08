//! The platform interfaces: the wall clock and the machine's power
//! (PLAT_ABI: `data = [op, tag, arg, 0]`, `reply = [tag, status, r0, 0]`).

use crate::{Channel, Error, VOID};
use platabi::{PLAT_OK, POWER_OP_OFF, POWER_OP_REBOOT, RTC_OP_GET, RTC_OP_SET};

fn plat_call<C: Channel>(ch: &mut C, tag: &mut u64, op: u64, arg: u64) -> Result<u64, Error> {
    *tag = tag.wrapping_add(1);
    let (data, _) = ch.call([op, *tag, arg, 0], [VOID; 4])?;
    if data[0] != *tag {
        return Err(Error::Protocol);
    }
    if data[1] != PLAT_OK {
        return Err(Error::Status(data[1]));
    }
    Ok(data[2])
}

/// A wall-clock device object (UTC, UNIX seconds).
pub struct Clock<C: Channel> {
    ch: C,
    tag: u64,
}

impl<C: Channel> Clock<C> {
    pub fn new(ch: C) -> Self {
        Self { ch, tag: 0 }
    }

    /// The current UTC time, seconds since the UNIX epoch.
    pub fn now(&mut self) -> Result<u64, Error> {
        plat_call(&mut self.ch, &mut self.tag, RTC_OP_GET, 0)
    }

    /// Sets the clock.
    pub fn set(&mut self, unix_seconds: u64) -> Result<(), Error> {
        plat_call(&mut self.ch, &mut self.tag, RTC_OP_SET, unix_seconds).map(|_| ())
    }
}

/// A machine-power device object.
pub struct Power<C: Channel> {
    ch: C,
    tag: u64,
}

impl<C: Channel> Power<C> {
    pub fn new(ch: C) -> Self {
        Self { ch, tag: 0 }
    }

    /// Powers the machine off. Success never returns: a return is the
    /// refusal.
    pub fn off(&mut self) -> Error {
        match plat_call(&mut self.ch, &mut self.tag, POWER_OP_OFF, 0) {
            Ok(_) => Error::Protocol,
            Err(e) => e,
        }
    }

    /// Reboots the machine (the same contract as [`Power::off`]).
    pub fn reboot(&mut self) -> Error {
        match plat_call(&mut self.ch, &mut self.tag, POWER_OP_REBOOT, 0) {
            Ok(_) => Error::Protocol,
            Err(e) => e,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeChannel;

    #[test]
    fn the_clock_reads_and_sets() {
        let mut ch = FakeChannel::default();
        ch.answer([1, PLAT_OK, 1_796_598_993, 0], [VOID; 4]);
        ch.answer([2, platabi::PLAT_E_RANGE, 0, 0], [VOID; 4]);
        let mut c = Clock::new(ch);
        assert_eq!(c.now().unwrap(), 1_796_598_993);
        assert_eq!(c.set(5), Err(Error::Status(platabi::PLAT_E_RANGE)));
        assert_eq!(c.ch.calls[1].0, [RTC_OP_SET, 2, 5, 0]);
    }

    #[test]
    fn power_off_answers_only_refusals() {
        let mut ch = FakeChannel::default();
        ch.answer([1, platabi::PLAT_E_UNSUPPORTED, 0, 0], [VOID; 4]);
        let mut p = Power::new(ch);
        assert_eq!(p.off(), Error::Status(platabi::PLAT_E_UNSUPPORTED));
    }
}
