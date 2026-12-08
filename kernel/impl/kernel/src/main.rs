//! Точка входа ядра: `__kstart(bootinfo)` от загрузчика, `__ap_kstart(cpu_id)`
//! для подъёма AP (п.18, реализован шагом 7: ap_park/ap_init), panic-handler.
//!
//! # Контракт загрузчика
//!
//! * BootInfo (system_types::boot::BootInfo, repr(C)) передан в rdi;
//!   указатель и массивы внутри валидны (bootloader гарантирует).
//! * Ядро уже исполняется на своём CR3: маппинги ядра и HHDM живы,
//!   MMU включена (long mode), прерывания выключены.
//! * Стек: загрузчик оставил валидный стек для `__kstart`; ядро немедленно
//!   переходит на собственный boot-стек (`__boot_stack`, linker.ld).
//! * `__ap_kstart` получает cpu_id в rdi; rsp — валидный per-AP стек
//!   ЗАГРУЗЧИКА (RESERVED): AP поднимает загрузчик (trampoline + SIPI) после
//!   ExitBootServices, CR3 = kernel root. Стек ядром НЕ переключается;
//!   per-CPU init — п.18. AP ждут BSP на шлюзе boot::SMP_GATE.
#![no_std]
#![no_main]

extern crate nomad_kernel;

unsafe extern "C" {
    /// Вершина boot-стека (символ линкера: адрес символа = значение).
    static __boot_stack_top: u8;
}

/// BSP-вход: bootinfo в rdi. Немедленное переключение на собственный
/// boot-стек и вызов kmain.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub extern "sysv64" fn __kstart(bootinfo: *const core::ffi::c_void) -> ! {
    core::arch::naked_asm!(
        "lea rsp, [rip + {stack}]", // адрес __boot_stack_top = вершина стека
        "xor ebp, ebp",
        "call {kmain}",
        "ud2",
        stack = sym __boot_stack_top,
        kmain = sym nomad_kernel::boot::kmain,
    );
}

/// AP-вход: cpu_id в rdi; rsp = per-AP стек загрузчика (валиден, RESERVED),
/// CR3 = kernel root — стек НЕ переключаем. Per-CPU init — п.18.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub extern "sysv64" fn __ap_kstart(cpu_id: u64) -> ! {
    core::arch::naked_asm!(
        "xor ebp, ebp",
        "call {ap}",
        "ud2",
        ap = sym nomad_kernel::boot::ap_park,
    );
}

/// panic-handler ядра: serial-дамп и останов. Единственный в бинарнике;
/// lib-часть паникует через него же.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    nomad_kernel::boot::panic_info(info)
}
