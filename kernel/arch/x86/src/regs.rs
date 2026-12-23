//! Регистры процессора: тонкие обёртки над `x86_64`-крейтом для мест, где
//! нужен arch-нейтральный синтаксис ядра (boot-цепочка, контексты).
//! MSR в x86_64 0.15 — типизированные структуры; сисколл-MSR (STAR/LSTAR/
//! SFMASK/KernelGsBase/Efer) живут в [`crate::syscall`].

use x86_64::registers::control::{Cr0, Cr0Flags, Cr3, Cr4, Cr4Flags};

/// Нормализовать управляющие регистры AP к BSP-набору (шаг-15-фикс).
///
/// 16-битный вход SMP-трамплина включает long mode OR'ом в РЕГИСТРЫ
/// СБРОСА: CR0 остаётся с CD|NW=1 (сброс подаёт их единицами) и без
/// WP|NE|ET|AM; CR4 — без DE|MCE|OSXMMEXCPT. BSP приходит по UEFI-пути с
/// полностью настроенными регистрами — разница жила незаметно (TCG
/// игнорирует CD|NW), но на реальном железе CD|NW = все записи мимо
/// кэша в WB-страницы, а NE=0 уводит FPU-исключения в PIC вместо #MF.
/// Ядро не должно зависеть от мусора входа: AP выравнивается явно.
///
/// PAE/OSFXSR/OSXSAVE не трогаем — их ставит трамплин (пейджинг) и
/// `fpu::init_cpu` (per-CPU FPU-часть) своими путями.
///
/// # Safety
/// Вызов из ring0 с выключенными прерываниями, до первого MMIO-LAPIC
/// доступа; биты только выравниваются к BSP-набору (NE требует
/// установленного FPU-контекста — он уже сброшен на входе AP).
pub unsafe fn ap_normalize_system_registers() {
    // SAFETY: см. контракт функции.
    unsafe {
        let cr0 = Cr0::read();
        Cr0::write(
            (cr0 - Cr0Flags::CACHE_DISABLE - Cr0Flags::NOT_WRITE_THROUGH)
                | Cr0Flags::PROTECTED_MODE_ENABLE
                | Cr0Flags::MONITOR_COPROCESSOR
                | Cr0Flags::EXTENSION_TYPE
                | Cr0Flags::NUMERIC_ERROR
                | Cr0Flags::WRITE_PROTECT
                | Cr0Flags::ALIGNMENT_MASK
                | Cr0Flags::PAGING,
        );
        let cr4 = Cr4::read();
        Cr4::write(
            cr4 | Cr4Flags::DEBUGGING_EXTENSIONS
                | Cr4Flags::MACHINE_CHECK_EXCEPTION
                | Cr4Flags::OSXMMEXCPT_ENABLE,
        );
    }
}

/// Текущий корень таблиц (значение CR3).
#[inline]
pub fn read_cr3() -> usize {
    Cr3::read().0.start_address().as_u64() as usize
}

/// Load the kernel root (PCID 0 when PCID is on). User address spaces
/// load through [`crate::pcid::load_user`] (`X86Vm::set_as_current`).
///
/// # Safety
/// `root_phys` is the kernel root.
#[inline]
pub unsafe fn write_cr3(root_phys: usize) {
    // A user root here would load under PCID 0 and leave its entries
    // there for the next kernel-root load (no flush): never allowed.
    assert!(
        root_phys == crate::state::get().kernel_root,
        "write_cr3: only the kernel root (user roots: pcid::load_user)"
    );
    // SAFETY: the caller's contract.
    unsafe { crate::pcid::load_kernel(root_phys) };
}

/// Останов ядра: `hlt` в цикле (проснуться может только NMI/SMI — после
/// возврата снова hlt; MASKABLE-прерывания в скелете отключены).
/// Every fatal path ends here: never inlined, so `debug.py run
/// --catch-panic` can break on it.
#[inline(never)]
pub fn halt() -> ! {
    loop {
        x86_64::instructions::interrupts::disable();
        x86_64::instructions::hlt();
    }
}

/// Forgets this CPU's translation of the page at `va`. Serializes: what
/// comes next walks the tables as they are now.
pub fn invlpg(va: usize) {
    x86_64::instructions::tlb::flush(x86_64::VirtAddr::new(va as u64));
}

/// Прочитать TSC (инвариантный на современных x86 счётчик циклов;
/// частота публикуется калибровкой LAPIC в `apic::TSC_HZ`).
/// Обёртки в x86_64 0.15 нет — inline asm (как в Linux read_tsc).
#[inline]
pub fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: rdtsc не имеет пререквизитов (не привилегирован),
    // побочных эффектов на архитектурное состояние нет.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack),
        );
    }
    ((hi as u64) << 32) | lo as u64
}

/// Выключить maskable-прерывания (cli). Пара к [`enable_interrupts`]:
/// тело idle-цикла диспетчера обязано брать локи очередей под cli —
/// таймер-IRQ этого же CPU наступает на собственный лок (полигон
/// 2026-12-02: само-дедлок всех CPU в cmpxchg-спине).
#[inline]
pub fn disable_interrupts() {
    x86_64::instructions::interrupts::disable();
}

/// Включить maskable-прерывания (sti). Парная [`disable_interrupts`]
/// — для boot/dispatcher.
#[inline]
pub fn enable_interrupts() {
    x86_64::instructions::interrupts::enable();
}

/// hlt с ожиданием прерывания (idle: IF уже включён).
#[inline]
pub fn idle_halt() {
    x86_64::instructions::hlt();
}

/// `sti; hlt` as one step: the interrupt shadow of `sti` covers `hlt`,
/// so an interrupt that arrives after the caller's last check for work
/// wakes the halt instead of running before it (2026-12-09: with the
/// idle tick stopped, a wake-IPI landing between a separate `sti` and
/// `hlt` would leave the CPU asleep until its next alarm).
pub fn enable_interrupts_and_halt() {
    x86_64::instructions::interrupts::enable_and_hlt();
}

/// Takes the interrupts that wait, then closes the door again. The caller
/// holds no lock a handler could want.
#[inline]
pub fn let_interrupts_in() {
    // SAFETY: ring 0. An interrupt is taken after the instruction that
    // follows `sti`; the handlers save what they use.
    unsafe { core::arch::asm!("sti", "nop", "cli") };
}

// ---------- GS-база (per-CPU, п.18) ----------

/// MSR IA32_GS_BASE (значение GS в kernel-режиме после swapgs).
const MSR_GS_BASE: u32 = 0xC000_0101;
/// MSR IA32_KERNEL_GS_BASE (значение GS в user-режиме; при входе
/// syscall swapgs меняет их местами).
const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// Записать MSR (64-бит). inline asm: у x86_64-крейта 0.15 нет
/// обёрток для GS-баз (wrmsr появился позже).
///
/// # Safety
/// Вызов с валидными MSR-адресом/значением; контекст ring0.
#[inline]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    // SAFETY: wrmsr — привилегированная запись MSR; контракт
    // вызывающего (адрес валиден).
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") (value & 0xFFFF_FFFF) as u32,
            in("edx") (value >> 32) as u32,
            options(nostack, preserves_flags),
        );
    }
}

/// Прочитать MSR (64-бит).
///
/// # Safety
/// Чтение валидного MSR из ring0.
#[inline]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: rdmsr — привилегированное чтение MSR.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | lo as u64
}

/// Включить per-CPU блок: GSBASE = `block`, KERNEL_GS_BASE = 0
/// (конвенция percpu: до первого swapgs user-GS = 0; syscall-вход
/// засвопит 0↔block, эпилог вернёт).
///
/// После этого вызова `percpu::current()` работает на этом CPU.
///
/// # Safety
/// Один вызов на CPU (boot/AP-init), до входа в user и до первого
/// прерывания из user. `block` — валидный вечный PerCpu этого CPU.
#[inline]
pub unsafe fn load_gs_base(block: usize) {
    // SAFETY: контракт вызывающего (per-CPU init).
    unsafe {
        wrmsr(MSR_GS_BASE, block as u64);
        wrmsr(MSR_KERNEL_GS_BASE, 0);
    }
}
