//! Load accounting (2026-12-10): CPU_STATS and AS_CPU_TIME. The kernel
//! crate keeps the per-CPU clocks (the dispatcher's idle loop) and the
//! process table keeps each process's run time; these handlers only read.
use crate::abi::CapKind;
use crate::dispatch::{Syscall, SyscallCtx};
use crate::syserr::SysError;
use system_types::capability::Rights;
use system_types::kobject::AddressSpaceKObj;
use system_types::traits::arch::Arch;

impl<'a, A: Arch> Syscall<'a, A> {
    /// `CPU_STATS(cpu) -> (busy, idle)`; `usize::MAX` — the CPU count.
    pub fn cpu_stats(&self, args: &[usize; 6]) -> Result<(u64, u64), SysError> {
        let timer = self.timer.as_ref().ok_or(SysError::Unavailable)?;
        (timer.cpu_stats)(args[0]).ok_or(SysError::BadArgument)
    }

    /// `AS_CPU_TIME(as, kind) -> ticks`, READ on the space's cap.
    pub fn as_cpu_time(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object = self.resolve_cap_object::<AddressSpaceKObj>(ctx, args[0], kind, Rights::READ)?;
        let owner = self.spaces.owner_of(object).ok_or(SysError::BadArgument)?;
        let ticks = self.procs.cpu_of(owner).ok_or(SysError::BadArgument)?;
        Ok(ticks as usize)
    }
}

#[cfg(test)]
mod tests {
    use crate::abi;
    use crate::dispatch::{SyscallFlow, TimerShim};
    use crate::mock::{frame, setup};
    use crate::syserr::{code, decode_error};
    use system_types::traits::time::{OneShotTimer, TimerError};

    struct Timer;
    impl OneShotTimer for Timer {
        fn set_deadline(&self, _: u64) -> Result<(), TimerError> {
            Ok(())
        }
        fn cancel(&self) {}
    }

    fn stats(cpu: usize) -> Option<(u64, u64)> {
        match cpu {
            usize::MAX => Some((2, 0)),
            0 => Some((300, 700)),
            1 => Some((900, 100)),
            _ => None,
        }
    }

    #[test]
    fn cpu_stats_and_process_time_read_the_kernel_accounts() {
        static TIMER: Timer = Timer;
        let timer = TimerShim {
            realtime: ksync::Mutex::new(None),
            oneshot: &TIMER,
            now: || 0,
            boot_epoch: || 0,
            freq: || 1000,
            cpu_stats: stats,
        };
        let c = setup();
        let sc = c.env.syscall().with_timer(&timer);
        let ctx = c.env.ctx(c.task, c.pid);
        let call = |number, args: [usize; 6]| {
            let mut frame = frame(number, args);
            assert_eq!(sc.dispatch(&ctx, &mut frame, &mut c.env.queue.lock()), SyscallFlow::Returned);
            (frame.result, frame.aux)
        };
        assert_eq!(call(abi::SYS_CPU_STATS, [usize::MAX, 0, 0, 0, 0, 0]).0, 2);
        assert_eq!(call(abi::SYS_CPU_STATS, [1, 0, 0, 0, 0, 0]), (900, 100));
        assert_eq!(decode_error(call(abi::SYS_CPU_STATS, [5, 0, 0, 0, 0, 0]).0), Some(code::BAD_ARGUMENT));

        c.env.procs.charge_cpu(c.pid, 1234);
        assert_eq!(call(abi::SYS_AS_CPU_TIME, [c.aspace, abi::CAP_KIND_OWNED, 0, 0, 0, 0]).0, 1234);
        // Another kind of cap is not an address space.
        assert_eq!(
            decode_error(call(abi::SYS_AS_CPU_TIME, [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0]).0),
            Some(code::BAD_CAP_TYPE)
        );
    }
}
