//! TIME-группа: шкала времени ядра.

use crate::abi;
use crate::SysResult;

/// `TIME_NOW() -> тики` (TSC-шкала ядра).
pub fn time_now() -> SysResult {
    crate::syscall::syscall0(abi::SYS_TIME_NOW)
}

/// `TIME_FREQ() -> тиков/сек` — для пересчёта дедлайнов.
pub fn time_freq() -> SysResult {
    crate::syscall::syscall0(abi::SYS_TIME_FREQ)
}

/// UTC nanoseconds, available after srv-timer has sampled RTC.
pub fn time_realtime() -> SysResult {
    crate::syscall::syscall0(abi::SYS_TIME_REALTIME)
}

/// Publish a UTC sample paired with a TIME_NOW tick value.
pub fn time_set_realtime(
    clock: crate::cap::CapHandle,
    kind: crate::cap::CapKind,
    unix_ns: u64,
    ticks: u64,
) -> SysResult {
    crate::syscall::syscall4(
        abi::SYS_TIME_SET_REALTIME,
        clock.0,
        kind.to_arg(),
        unix_ns as usize,
        ticks as usize,
    )
}
