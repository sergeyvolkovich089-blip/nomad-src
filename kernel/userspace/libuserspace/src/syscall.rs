//! Сырые стабы сисколлов: `syscall`/`sysret` ABI ядра nomad.
//!
//! Вход: rax = номер, аргументы — rdi/rsi/rdx/r10/r8/r9 (rcx/r11 заняты
//! rip/rflags — 4-й аргумент едет в r10). Выход: rax = значение при успехе,
//! `-(код)` при отказе (`SysResult::from_raw`).
//!
//! НЕ ИСПОЛНЯТЬ на хосте (см. доку крейта): на Linux это вход в ядро
//! хоста с нашими номерами. На цели LSTAR указывает на вход ядра nomad.

use crate::SysResult;

/// `syscall` с 0 аргументами.
#[inline(always)]
pub fn syscall0(nr: usize) -> SysResult {
    let raw: usize;
    // SAFETY: инструкция syscall на цели; сохраняем только caller-saved
    // rcx/r11 по контракту ABI (ядро их восстанавливает из кадра).
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => raw,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    SysResult::from_raw(raw)
}

/// `syscall` с 1 аргументом.
#[inline(always)]
pub fn syscall1(nr: usize, a0: usize) -> SysResult {
    let raw: usize;
    // SAFETY: см. syscall0.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => raw,
            in("rdi") a0,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    SysResult::from_raw(raw)
}

/// `syscall` с 2 аргументами.
#[inline(always)]
pub fn syscall2(nr: usize, a0: usize, a1: usize) -> SysResult {
    let raw: usize;
    // SAFETY: см. syscall0.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => raw,
            in("rdi") a0,
            in("rsi") a1,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    SysResult::from_raw(raw)
}

/// `syscall` с 3 аргументами.
#[inline(always)]
pub fn syscall3(nr: usize, a0: usize, a1: usize, a2: usize) -> SysResult {
    let raw: usize;
    // SAFETY: см. syscall0.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => raw,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    SysResult::from_raw(raw)
}

/// `syscall` с 3 аргументами и вторым результат-регистром (rdx).
///
/// Для сисколлов с aux-результатом (шаг 22: `TASK_GROUP_QUERY` везёт
/// usage квоты в rdx — как бейдж `IPC_RECV`). При ошибке содержимое
/// aux не определено (ядро его не пишет).
#[inline(always)]
pub fn syscall3_aux(nr: usize, a0: usize, a1: usize, a2: usize) -> (SysResult, u64) {
    let (raw, aux): (usize, u64);
    // SAFETY: см. syscall0; rdx — и аргумент (вход), и второй результат.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => raw,
            in("rdi") a0,
            in("rsi") a1,
            inlateout("rdx") a2 => aux,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    (SysResult::from_raw(raw), aux)
}

/// `syscall` с 4 аргументами, результат + второй регистр (rdx: бейдж
/// IPC_RECV). Шаг 24: приём с буфером хендлов — 4 аргумента + бейдж.
#[inline(always)]
pub fn syscall4_aux(
    nr: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
) -> (SysResult, u64) {
    let raw: usize;
    let aux: u64;
    // SAFETY: см. syscall0.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => raw,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            out("rcx") _,
            out("r11") _,
            lateout("rdx") aux,
            options(nostack)
        );
    }
    (SysResult::from_raw(raw), aux)
}

/// `syscall` с 4 аргументами (4-й — r10: rcx затёрт rip).
#[inline(always)]
pub fn syscall4(nr: usize, a0: usize, a1: usize, a2: usize, a3: usize) -> SysResult {
    let raw: usize;
    // SAFETY: см. syscall0.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => raw,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    SysResult::from_raw(raw)
}

/// `syscall` с 5 аргументами.
#[inline(always)]
pub fn syscall5(
    nr: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
) -> SysResult {
    let raw: usize;
    // SAFETY: см. syscall0.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => raw,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    SysResult::from_raw(raw)
}

/// `syscall` с 6 аргументами.
#[inline(always)]
pub fn syscall6(
    nr: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> SysResult {
    let raw: usize;
    // SAFETY: см. syscall0.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => raw,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    SysResult::from_raw(raw)
}
