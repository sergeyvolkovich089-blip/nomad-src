//! TIME-группа: шкала времени ядра.

use crate::abi;
use crate::SysResult;

/// `TIME_NOW() -> тики` (TSC-шкала ядра).
pub fn time_now() -> SysResult {
    crate::syscall::syscall0(abi::SYS_TIME_NOW)
}

/// `TIME_BOOT() -> тики с входа в ядро` (U4): та же шкала, что
/// `TIME_NOW`, но от эпохи запуска — для «сколько прошло с загрузки»
/// (uptime, `CLOCK_BOOTTIME`). Абсолютные дедлайны продолжают
/// говори́ть в сырых тиках `TIME_NOW`.
pub fn time_boot() -> SysResult {
    crate::syscall::syscall0(abi::SYS_TIME_BOOT)
}

/// `TIME_FREQ() -> тиков/сек` — для пересчёта дедлайнов.
pub fn time_freq() -> SysResult {
    crate::syscall::syscall0(abi::SYS_TIME_FREQ)
}

/// `CPU_STATS(cpu) -> (busy, idle)` (2026-12-10): ticks of the
/// `TIME_FREQ` scale since that core started; `Err` past the last core.
pub fn cpu_stats(cpu: usize) -> Result<(u64, u64), u32> {
    match crate::syscall::syscall3_aux(abi::SYS_CPU_STATS, cpu, 0, 0) {
        (SysResult::Ok(busy), idle) => Ok((busy as u64, idle)),
        (SysResult::Err(code), _) => Err(code),
    }
}

/// How many cores have started (`CPU_STATS(usize::MAX)`).
pub fn cpu_count() -> usize {
    cpu_stats(usize::MAX).map_or(1, |(n, _)| n as usize)
}

/// `AS_CPU_TIME(as, kind) -> ticks` (2026-12-10): how long the process
/// owning the space has run; READ on the space's cap.
pub fn as_cpu_time(space: crate::cap::CapHandle, kind: crate::cap::CapKind) -> SysResult {
    crate::syscall::syscall2(abi::SYS_AS_CPU_TIME, space.0, kind.to_arg())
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
