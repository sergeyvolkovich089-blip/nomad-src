//! UTC anchor published by the userspace clock service.
use crate::abi::CapKind;
use crate::dispatch::{Syscall, SyscallCtx};
use crate::syserr::SysError;
use system_types::capability::Rights;
use system_types::traits::arch::Arch;

#[derive(Clone, Copy)]
pub struct Anchor {
    pub unix_ns: u64,
    pub ticks: u64,
}

impl Anchor {
    fn at(self, ticks: u64, frequency: u64) -> Option<u64> {
        let elapsed = ticks.checked_sub(self.ticks)?;
        let ns = (elapsed as u128)
            .checked_mul(1_000_000_000)?
            .checked_div(frequency as u128)?;
        u64::try_from(self.unix_ns as u128 + ns).ok()
    }
}

impl<'a, A: Arch> Syscall<'a, A> {
    pub fn time_realtime(&self) -> Result<usize, SysError> {
        let timer = self.timer.ok_or(SysError::Unavailable)?;
        let anchor = (*timer.realtime.lock()).ok_or(SysError::Unavailable)?;
        let frequency = timer.freq();
        if frequency == 0 {
            return Err(SysError::Unavailable);
        }
        anchor
            .at((timer.now)(), frequency)
            .map(|ns| ns as usize)
            .ok_or(SysError::BadArgument)
    }

    /// Only the holder of the boot HPET frame can publish wall time.
    pub fn time_set_realtime(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let timer = self.timer.ok_or(SysError::Unavailable)?;
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (_, phys, pages, _, _) = self.frame_range(ctx, args[0], kind, Rights::WRITE)?;
        let allowed = self.boot.ok_or(SysError::Unavailable)?.iter().any(|d| {
            d.kind == system_types::boot::RES_MMIO
                && d.badge == system_types::boot::badge::HPET as u64
                && d.phys == phys.as_usize() as u64
                && d.len.div_ceil(4096) == pages as u64
        });
        if !allowed || args[3] as u64 > (timer.now)() {
            return Err(SysError::BadArgument);
        }
        *timer.realtime.lock() = Some(Anchor {
            unix_ns: args[2] as u64,
            ticks: args[3] as u64,
        });
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::Anchor;
    #[test]
    fn only_the_clock_frame_can_publish_an_anchor() {
        use crate::abi;
        use crate::dispatch::{SyscallFlow, TimerShim};
        use crate::mock::{frame, setup};
        use crate::syserr::{code, decode_error};
        use system_types::boot::{RES_MMIO, RES_R, RES_W, ResDesc, badge};
        use system_types::capability::CapabilityData;
        use system_types::kobject::FrameRangeKObj;
        use system_types::traits::vm::PhysicalAddress;
        struct Timer;
        impl system_types::traits::time::OneShotTimer for Timer {
            fn set_deadline(&self, _: u64) -> Result<(), system_types::traits::time::TimerError> {
                Ok(())
            }
            fn cancel(&self) {}
        }
        static TIMER: Timer = Timer;
        let timer = TimerShim {
            realtime: ksync::Mutex::new(None),
            oneshot: &TIMER,
            now: || 1600,
            boot_epoch: || 1000,
            freq: || 1000,
            cpu_stats: |_| None,
        };
        let c = setup();
        let object = c
            .env
            .frames
            .seed(PhysicalAddress::new(0xfed0_0000), 1)
            .unwrap();
        let clock = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<FrameRangeKObj>(CapabilityData::new(object))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        let resources = [ResDesc {
            kind: RES_MMIO,
            phys: 0xfed0_0000,
            len: 4096,
            flags: RES_R | RES_W,
            devid: 0,
            badge: badge::HPET as u64,
        }];
        let sc = c.env.syscall().with_timer(&timer).with_boot(&resources);
        let ctx = c.env.ctx(c.task, c.pid);
        let call = |number, args| {
            let mut frame = frame(number, args);
            assert_eq!(
                sc.dispatch(&ctx, &mut frame, &mut c.env.queue.lock()),
                SyscallFlow::Returned
            );
            frame.result
        };
        assert_eq!(
            decode_error(call(abi::SYS_TIME_REALTIME, [0; 6])),
            Some(code::UNAVAILABLE)
        );
        assert_eq!(
            decode_error(call(
                abi::SYS_TIME_SET_REALTIME,
                [c.aspace, abi::CAP_KIND_OWNED, 0, 100, 0, 0]
            )),
            Some(code::BAD_CAP_TYPE)
        );
        assert_eq!(
            decode_error(call(
                abi::SYS_TIME_SET_REALTIME,
                [clock, abi::CAP_KIND_OWNED, 0, 1601, 0, 0]
            )),
            Some(code::BAD_ARGUMENT)
        );
        let utc = 1_796_535_792_000_000_000;
        assert_eq!(
            call(
                abi::SYS_TIME_SET_REALTIME,
                [clock, abi::CAP_KIND_OWNED, utc, 100, 0, 0]
            ),
            0
        );
        assert_eq!(call(abi::SYS_TIME_REALTIME, [0; 6]), utc + 1_500_000_000);
        assert_eq!(call(abi::SYS_TIME_NOW, [0; 6]), 1600);
        // U4: TIME_BOOT — та же шкала от эпохи запуска (шов: now=1600,
        // эпоха=1000 -> 600 тиков с загрузки; абсолютные слова TIME_NOW
        // свою шкалу не меняют).
        assert_eq!(call(abi::SYS_TIME_BOOT, [0; 6]), 600);
    }

    #[test]
    fn utc_advances_from_the_sample_without_losing_the_epoch() {
        let anchor = Anchor {
            unix_ns: 1_796_535_792_000_000_000,
            ticks: 100,
        };
        assert_eq!(anchor.at(1600, 1000), Some(1_796_535_793_500_000_000));
        assert_eq!(anchor.at(99, 1000), None);
        assert_eq!(
            Anchor {
                unix_ns: u64::MAX,
                ticks: 0
            }
            .at(1, 1),
            None
        );
    }
}
