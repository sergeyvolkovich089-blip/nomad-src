//! IDT: исключения CPU и заготовка векторов IRQ.
//!
//! Стабы naked-asm (стабильный ABI, без `x86-interrupt`): кадр на стеке
//! — все GPR + (код ошибки) + CPU-кадр — отражён в [`FaultFrame`].
//! Код ошибки отсутствующие исключения подкладывают нулём (нормализация).
//!
//! Единственный «умный» вектор исключений — #PF: он обслуживает
//! fault-suppression копий user-памяти ([`crate::usercopy`]) — при
//! активной копии адрес возврата подменяется на fixup-метку и исполнение
//! продолжается; прочие #PF — fault-хук ядра (п.6: юзерский фолт — kill
//! задачи, kernel-CS — дамп и halt). IRQ-векторы (п.4) разведены по
//! [`crate::irq`]: линии IO-APIC, wake-IPI и специализированный
//! таймер-стаб полного кадра (п.9, [`PreemptFrame`]/[`timer_preempt_stub`]).
//!
//! EOI после IRQ-стаба не делается принципиально: без LAPIC-драйвера
//! (п.4) линия остаётся в pending — тишина здесь не маскирует отсутствие
//! диспетчера.

use core::mem::{offset_of, size_of};

use spin::Once;
use x86_64::VirtAddr;

use crate::gdt::OwnStack;
use x86_64::structures::idt::InterruptDescriptorTable;

// ---------- Кадр исключения ----------

/// Кадр на стеке (порядок полей = порядок пушей, сверху вниз стека).
/// `rip/cs/rflags/user_rsp/ss` — CPU-кадр; `errcode` — нормализованный
/// (нуль, если CPU его не подавал).
#[repr(C)]
pub struct FaultFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    pub errcode: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub user_rsp: u64,
    pub ss: u64,
}

const _: () = assert!(size_of::<FaultFrame>() == 21 * 8);

/// Стабы — naked-asm, вложенные макросы внутри `naked_asm!` недопустимы
/// (спец-грамматика asm!), поэтому пуш-последовательность раскрывается
/// макросом ЦЕЛИКОМ в тело функции.
//
// (обычный комментарий: `///` перед пустой строкой ломает доку макроса)
/// Стаб исключения с дампом (не возвращает). `has_err`: CPU сам подавил
/// код ошибки; `no_err`: подкладываем нуль.
macro_rules! define_fault_stub {
    ($name:ident, $vector:expr, has_err) => {
        #[unsafe(naked)]
        unsafe extern "sysv64" fn $name() -> ! {
            core::arch::naked_asm!(
                "test byte ptr [rsp + 16], 3", // error, RIP, then CS
                "jz 1f",
                "swapgs",
                "1:",
                "cmp byte ptr [rip + {smap}], 0",
                "jz 3f",
                "clac",
                "3:",
                "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
                "push r8", "push r9", "push r10", "push r11",
                "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
                "mov rdi, rsp",
                "mov esi, {v}",
                "and rsp, -16",
                "cld", // SysV entry; the saved RFLAGS are untouched.
                "call {h}",
                "ud2",
                v = const $vector,
                h = sym fault_dump,
                smap = sym crate::harden::NOMAD_SMAP_ENABLED,
            );
        }
    };
    ($name:ident, $vector:expr, no_err) => {
        #[unsafe(naked)]
        unsafe extern "sysv64" fn $name() -> ! {
            core::arch::naked_asm!(
                "test byte ptr [rsp + 8], 3",
                "jz 1f",
                "swapgs",
                "1:",
                "cmp byte ptr [rip + {smap}], 0",
                "jz 3f",
                "clac",
                "3:",
                "push qword ptr 0",
                "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
                "push r8", "push r9", "push r10", "push r11",
                "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
                "mov rdi, rsp",
                "mov esi, {v}",
                "and rsp, -16",
                "cld", // SysV entry; the saved RFLAGS are untouched.
                "call {h}",
                "ud2",
                v = const $vector,
                h = sym fault_dump,
                smap = sym crate::harden::NOMAD_SMAP_ENABLED,
            );
        }
    };
}

/// Stub of an exception that may come at any instruction. It runs on its
/// own stack ([`crate::gdt::OwnStack`]) and takes the kernel's GS from the
/// top of it. It does not return: the machine is broken, whoever ran.
macro_rules! define_fatal_stub {
    ($name:ident, $vector:expr, $errcode:literal) => {
        #[unsafe(naked)]
        unsafe extern "sysv64" fn $name() -> ! {
            core::arch::naked_asm!(
                $errcode,
                "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
                "push r8", "push r9", "push r10", "push r11",
                "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
                "mov rax, [rsp + {frame}]",
                "mov rdx, rax",
                "shr rdx, 32",
                "mov ecx, 0xC0000101", // IA32_GS_BASE
                "wrmsr",
                "mov rdi, rsp",
                "mov esi, {v}",
                "and rsp, -16",
                "cld",
                "call {h}",
                "ud2",
                frame = const size_of::<FaultFrame>(),
                v = const $vector,
                h = sym fatal_exception,
            );
        }
    };
}

define_fatal_stub!(exc2, 2, "push qword ptr 0"); // NMI
define_fatal_stub!(exc8, 8, ""); // #DF: the CPU pushes the error code
define_fatal_stub!(exc18, 18, "push qword ptr 0"); // #MC

// Исключения 0..31. Код ошибки подают: DF(8), TS(10), NP(11), SS(12),
// GP(13), PF(14), AC(17), CP(21), VC(29), SX(30).
define_fault_stub!(exc0, 0, no_err); // #DE
define_fault_stub!(exc1, 1, no_err); // #DB
define_fault_stub!(exc3, 3, no_err); // #BP
define_fault_stub!(exc4, 4, no_err); // #OF
define_fault_stub!(exc5, 5, no_err); // #BR
define_fault_stub!(exc6, 6, no_err); // #UD
define_fault_stub!(exc7, 7, no_err); // #NM
define_fault_stub!(exc9, 9, no_err); // #MF
define_fault_stub!(exc10, 10, has_err); // #TS
define_fault_stub!(exc11, 11, has_err); // #NP
define_fault_stub!(exc12, 12, has_err); // #SS
define_fault_stub!(exc13, 13, has_err); // #GP
define_fault_stub!(exc15, 15, no_err);
define_fault_stub!(exc16, 16, no_err); // #XF
define_fault_stub!(exc17, 17, has_err); // #AC
define_fault_stub!(exc19, 19, no_err); // #XM
define_fault_stub!(exc20, 20, no_err); // #VE
define_fault_stub!(exc21, 21, has_err); // #CP
define_fault_stub!(exc22, 22, no_err);
define_fault_stub!(exc23, 23, no_err);
define_fault_stub!(exc24, 24, no_err);
define_fault_stub!(exc25, 25, no_err);
define_fault_stub!(exc26, 26, no_err);
define_fault_stub!(exc27, 27, no_err);
define_fault_stub!(exc28, 28, no_err);
define_fault_stub!(exc29, 29, has_err); // #VC
define_fault_stub!(exc30, 30, has_err); // #SX
define_fault_stub!(exc31, 31, no_err);

/// #PF: единственный вектор с продолжением — fault-suppression копий.
/// Возвращает только при активной копии (rip уже переписан на fixup).
#[unsafe(naked)]
unsafe extern "sysv64" fn page_fault_stub() {
    core::arch::naked_asm!(
        "test byte ptr [rsp + 16], 3", // error, RIP, then CS
        "jz 1f",
        "swapgs",
        "1:",
        "cmp byte ptr [rip + {smap}], 0",
        "jz 3f",
        "clac",
        "3:",
        "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
        "push r8", "push r9", "push r10", "push r11",
        "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
        "mov rdi, rsp",
        "mov rbx, rsp", // callee-saved address of the original frame
        "and rsp, -16",
        "cld", // SysV entry; the saved RFLAGS are untouched.
        "call {h}",
        "mov rsp, rbx",
        "pop r15", "pop r14", "pop r13", "pop r12", "pop rbp", "pop rbx",
        "pop r11", "pop r10", "pop r9", "pop r8",
        "pop rdi", "pop rsi", "pop rdx", "pop rcx", "pop rax",
        "add rsp, 8", // снять код ошибки CPU
        "test byte ptr [rsp + 8], 3",
        "jz 2f",
        "swapgs",
        "2:",
        "iretq",
        h = sym page_fault_handler,
        smap = sym crate::harden::NOMAD_SMAP_ENABLED,
    );
}

/// Векторизованный генератор адресов стабов: на каждый вектор —
/// отдельная naked-функция (константа зашита).
macro_rules! define_irq_stub {
    ($name:ident, $vector:expr) => {
        #[unsafe(naked)]
        unsafe extern "sysv64" fn $name() {
            core::arch::naked_asm!(
                // Стек уже правильный: из user CPU положил кадр на
                // TSS.rsp0 (диспетчер держит rsp0 = kernel-стек текущей
                // задачи), из ядра — текущий kernel-стек. GS надо
                // выровнять: из user GS ещё юзерский — swapgs.
                // CS-слово кадра: [rsp+8]; CPL3 = биты 0..2.
                "test byte ptr [rsp + 8], 3",
                "jz 1f",
                "swapgs",
                "1:",
                "cmp byte ptr [rip + {smap}], 0",
                "jz 3f",
                "clac",
                "3:",
                "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
                "push r8", "push r9", "push r10", "push r11",
                "mov rdi, {v}",
                "cld", // SysV entry; the saved RFLAGS are untouched.
                "call {h}",
                "pop r11", "pop r10", "pop r9", "pop r8",
                "pop rdi", "pop rsi", "pop rdx", "pop rcx", "pop rax",
                // выход: swapgs только если входили из user (кадр не
                // тронут — тест на то же слово CS)
                "test byte ptr [rsp + 8], 3",
                "jz 2f",
                "swapgs",
                "2:",
                "iretq",
                v = const $vector,
                h = sym crate::irq::dispatch_vector,
                smap = sym crate::harden::NOMAD_SMAP_ENABLED,
            );
        }
    };
}

define_irq_stub!(irq_vec_20, 0x20);
define_irq_stub!(irq_vec_21, 0x21);
define_irq_stub!(irq_vec_22, 0x22);
define_irq_stub!(irq_vec_23, 0x23);
define_irq_stub!(irq_vec_24, 0x24);
define_irq_stub!(irq_vec_25, 0x25);
define_irq_stub!(irq_vec_26, 0x26);
define_irq_stub!(irq_vec_27, 0x27);
define_irq_stub!(irq_vec_28, 0x28);
define_irq_stub!(irq_vec_29, 0x29);
define_irq_stub!(irq_vec_2a, 0x2a);
define_irq_stub!(irq_vec_2b, 0x2b);
define_irq_stub!(irq_vec_2c, 0x2c);
define_irq_stub!(irq_vec_2d, 0x2d);
define_irq_stub!(irq_vec_2e, 0x2e);
define_irq_stub!(irq_vec_2f, 0x2f);
define_irq_stub!(irq_vec_30, 0x30);
define_irq_stub!(irq_vec_31, 0x31);
define_irq_stub!(irq_vec_32, 0x32);
define_irq_stub!(irq_vec_33, 0x33);
define_irq_stub!(irq_vec_34, 0x34);
define_irq_stub!(irq_vec_35, 0x35);
define_irq_stub!(irq_vec_36, 0x36);
define_irq_stub!(irq_vec_37, 0x37);
define_irq_stub!(irq_vec_41, 0x41);
define_irq_stub!(irq_vec_fa, 0xFA);
define_irq_stub!(irq_vec_fb, 0xFB);

// Пул MSI-векторов (шаг 25): 0x50..=0xAF — по стабу на вектор
// (вектор опознаёт линию MSI; диапазон = 96 векторов).
define_irq_stub!(irq_vec_50, 0x50);
define_irq_stub!(irq_vec_51, 0x51);
define_irq_stub!(irq_vec_52, 0x52);
define_irq_stub!(irq_vec_53, 0x53);
define_irq_stub!(irq_vec_54, 0x54);
define_irq_stub!(irq_vec_55, 0x55);
define_irq_stub!(irq_vec_56, 0x56);
define_irq_stub!(irq_vec_57, 0x57);
define_irq_stub!(irq_vec_58, 0x58);
define_irq_stub!(irq_vec_59, 0x59);
define_irq_stub!(irq_vec_5a, 0x5A);
define_irq_stub!(irq_vec_5b, 0x5B);
define_irq_stub!(irq_vec_5c, 0x5C);
define_irq_stub!(irq_vec_5d, 0x5D);
define_irq_stub!(irq_vec_5e, 0x5E);
define_irq_stub!(irq_vec_5f, 0x5F);
define_irq_stub!(irq_vec_60, 0x60);
define_irq_stub!(irq_vec_61, 0x61);
define_irq_stub!(irq_vec_62, 0x62);
define_irq_stub!(irq_vec_63, 0x63);
define_irq_stub!(irq_vec_64, 0x64);
define_irq_stub!(irq_vec_65, 0x65);
define_irq_stub!(irq_vec_66, 0x66);
define_irq_stub!(irq_vec_67, 0x67);
define_irq_stub!(irq_vec_68, 0x68);
define_irq_stub!(irq_vec_69, 0x69);
define_irq_stub!(irq_vec_6a, 0x6A);
define_irq_stub!(irq_vec_6b, 0x6B);
define_irq_stub!(irq_vec_6c, 0x6C);
define_irq_stub!(irq_vec_6d, 0x6D);
define_irq_stub!(irq_vec_6e, 0x6E);
define_irq_stub!(irq_vec_6f, 0x6F);
define_irq_stub!(irq_vec_70, 0x70);
define_irq_stub!(irq_vec_71, 0x71);
define_irq_stub!(irq_vec_72, 0x72);
define_irq_stub!(irq_vec_73, 0x73);
define_irq_stub!(irq_vec_74, 0x74);
define_irq_stub!(irq_vec_75, 0x75);
define_irq_stub!(irq_vec_76, 0x76);
define_irq_stub!(irq_vec_77, 0x77);
define_irq_stub!(irq_vec_78, 0x78);
define_irq_stub!(irq_vec_79, 0x79);
define_irq_stub!(irq_vec_7a, 0x7A);
define_irq_stub!(irq_vec_7b, 0x7B);
define_irq_stub!(irq_vec_7c, 0x7C);
define_irq_stub!(irq_vec_7d, 0x7D);
define_irq_stub!(irq_vec_7e, 0x7E);
define_irq_stub!(irq_vec_7f, 0x7F);
define_irq_stub!(irq_vec_80, 0x80);
define_irq_stub!(irq_vec_81, 0x81);
define_irq_stub!(irq_vec_82, 0x82);
define_irq_stub!(irq_vec_83, 0x83);
define_irq_stub!(irq_vec_84, 0x84);
define_irq_stub!(irq_vec_85, 0x85);
define_irq_stub!(irq_vec_86, 0x86);
define_irq_stub!(irq_vec_87, 0x87);
define_irq_stub!(irq_vec_88, 0x88);
define_irq_stub!(irq_vec_89, 0x89);
define_irq_stub!(irq_vec_8a, 0x8A);
define_irq_stub!(irq_vec_8b, 0x8B);
define_irq_stub!(irq_vec_8c, 0x8C);
define_irq_stub!(irq_vec_8d, 0x8D);
define_irq_stub!(irq_vec_8e, 0x8E);
define_irq_stub!(irq_vec_8f, 0x8F);
define_irq_stub!(irq_vec_90, 0x90);
define_irq_stub!(irq_vec_91, 0x91);
define_irq_stub!(irq_vec_92, 0x92);
define_irq_stub!(irq_vec_93, 0x93);
define_irq_stub!(irq_vec_94, 0x94);
define_irq_stub!(irq_vec_95, 0x95);
define_irq_stub!(irq_vec_96, 0x96);
define_irq_stub!(irq_vec_97, 0x97);
define_irq_stub!(irq_vec_98, 0x98);
define_irq_stub!(irq_vec_99, 0x99);
define_irq_stub!(irq_vec_9a, 0x9A);
define_irq_stub!(irq_vec_9b, 0x9B);
define_irq_stub!(irq_vec_9c, 0x9C);
define_irq_stub!(irq_vec_9d, 0x9D);
define_irq_stub!(irq_vec_9e, 0x9E);
define_irq_stub!(irq_vec_9f, 0x9F);
define_irq_stub!(irq_vec_a0, 0xA0);
define_irq_stub!(irq_vec_a1, 0xA1);
define_irq_stub!(irq_vec_a2, 0xA2);
define_irq_stub!(irq_vec_a3, 0xA3);
define_irq_stub!(irq_vec_a4, 0xA4);
define_irq_stub!(irq_vec_a5, 0xA5);
define_irq_stub!(irq_vec_a6, 0xA6);
define_irq_stub!(irq_vec_a7, 0xA7);
define_irq_stub!(irq_vec_a8, 0xA8);
define_irq_stub!(irq_vec_a9, 0xA9);
define_irq_stub!(irq_vec_aa, 0xAA);
define_irq_stub!(irq_vec_ab, 0xAB);
define_irq_stub!(irq_vec_ac, 0xAC);
define_irq_stub!(irq_vec_ad, 0xAD);
define_irq_stub!(irq_vec_ae, 0xAE);
define_irq_stub!(irq_vec_af, 0xAF);

// ---------- Таймер: стаб полного кадра (п.9, вытеснение) ----------

/// Таймерный IRQ-кадр в порядке возрастания адресов от RSP.
/// Стек растёт вниз, поэтому последним сохранённый r15 идёт первым.
/// За 15 сохранёнными GPR следует аппаратный кадр IRETQ.
#[repr(C)]
pub struct PreemptFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const _: () = {
    assert!(size_of::<PreemptFrame>() == 20 * 8);
    assert!(offset_of!(PreemptFrame, r15) == 0);
    assert!(offset_of!(PreemptFrame, r12) == 3 * 8);
    assert!(offset_of!(PreemptFrame, rsi) == 11 * 8);
    assert!(offset_of!(PreemptFrame, rdi) == 10 * 8);
    assert!(offset_of!(PreemptFrame, rax) == 14 * 8);
    assert!(offset_of!(PreemptFrame, rip) == 15 * 8);
};

/// Таймер-вектор — специализированный стаб: полный кадр (15 GPR, RSP в кадре CPU,
/// включая callee-saved — вытеснение обязано уметь уйти свитчем ДО
/// разворота). Обработчик либо возвращается (нет вытеснения — разворот
/// пушей + iretq, юзер продолжает с прерванной инструкции), либо
/// переключает CPU на другую задачу (кадр скопирован в `Task.ctx`, стек
/// покинут — «возврата» из обработчика нет).
#[unsafe(naked)]
unsafe extern "sysv64" fn timer_preempt_stub() {
    core::arch::naked_asm!(
        // Стек уже правильный (rsp0 задачи / текущий kernel): из user —
        // кадр на стек задачи, из ядра (idle-hlt) — idle-стек. GS: из user
        // ещё юзерский — swapgs (как у всех IRQ-стабов).
        "test byte ptr [rsp + 8], 3",
        "jz 1f",
        "swapgs",
        "1:",
        "cmp byte ptr [rip + {smap}], 0",
        "jz 3f",
        "clac",
        "3:",
        "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
        "push r8", "push r9", "push r10", "push r11",
        "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
        "mov rdi, rsp",                       // &PreemptFrame
        "cld", // SysV entry; the saved RFLAGS are untouched.
        "call {h}",                            // irq::handle_timer(frame)
        // Возврат = вытесления нет: разворот в обратном порядке.
        "pop r15", "pop r14", "pop r13", "pop r12", "pop rbp", "pop rbx",
        "pop r11", "pop r10", "pop r9", "pop r8",
        "pop rdi", "pop rsi", "pop rdx", "pop rcx", "pop rax",
        "test byte ptr [rsp + 8], 3",
        "jz 2f",
        "swapgs",
        "2:",
        "iretq",
        h = sym crate::irq::handle_timer,
        smap = sym crate::harden::NOMAD_SMAP_ENABLED,
    );
}

/// Диагностический стаб незанятых IRQ-векторов: дамп и останов.
/// EOI не делаем — вектор не должен приходить; тишина LAPIC после
/// дампа не маскирует проблему (лог зафиксировал).
#[unsafe(naked)]
unsafe extern "sysv64" fn irq_stub_legacy() -> ! {
    core::arch::naked_asm!(
        "test byte ptr [rsp + 8], 3",
        "jz 1f",
        "swapgs",
        "1:",
        "push qword ptr 0",
        "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
        "push r8", "push r9", "push r10", "push r11",
        "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
        "mov rdi, rsp",
        "and rsp, -16",
        "cld", // SysV entry; the saved RFLAGS are untouched.
        "call {h}",
        "ud2",
        h = sym irq_dump,
    );
}

/// The LAPIC's spurious interrupt: counted, nothing else to do — and no
/// EOI, there is nothing in service.
#[unsafe(naked)]
unsafe extern "sysv64" fn spurious_stub() {
    core::arch::naked_asm!(
        "lock inc qword ptr [rip + {count}]",
        "iretq",
        count = sym SPURIOUS,
    );
}

static SPURIOUS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Spurious interrupts of all CPUs since boot.
pub fn spurious_interrupts() -> u64 {
    SPURIOUS.load(core::sync::atomic::Ordering::Relaxed)
}

// ---------- Rust-сторона ----------

/// Фолт-хук ядра (п.6 + шаг 24): kill ИЛИ остановка с сообщением о
/// фолте (fault-bind) вместо паники ядра. Регистрируется boot-цепочкой
/// (`kill::set_fault_hook`). 0 — ядра нет (ранний boot): паника.
///
/// Шаг 24: хук получает адрес фолта (`cr2` — CR2 для #PF, 0 прочее) и
/// ПОЛНЫЙ кадр юзера (стабы пушат все GPR): фолт-остановка сохраняет
/// кадр в запись задачи — возобновление (`TASK_RESUME`) точное.
static FAULT_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Подключить фолт-хук (boot). Хук обязан не возвращать управление
/// в юзерскую задачу: его судьба — kill/остановка + диспетчер.
pub fn set_fault_hook(h: fn(u32, u64, u64, u64, &FaultFrame)) {
    FAULT_HOOK.store(h as usize, core::sync::atomic::Ordering::Release);
}

/// Коммит по требованию (PLAN 5.4, `MEM_RESERVE`): `(cr2, errcode) ->
/// true` — страница резерва закоммичена, инструкцию повторить. 0 — хука
/// нет. Зовётся из #PF пользовательского режима ДО фолт-хука, с IF=0.
static DEMAND_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Подключить хук коммита по требованию (boot).
pub fn set_demand_hook(h: fn(u64, u64) -> bool) {
    DEMAND_HOOK.store(h as usize, core::sync::atomic::Ordering::Release);
}

/// Shows the last words of a CPU that hit an exception in the kernel:
/// boot puts the panic screen here, the serial port may not exist.
static FATAL_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn set_fatal_hook(h: fn(core::fmt::Arguments<'_>)) {
    FATAL_HOOK.store(h as usize, core::sync::atomic::Ordering::Release);
}

fn fatal(message: core::fmt::Arguments<'_>) -> ! {
    use core::fmt::Write;
    crate::stop::others();
    let _ = writeln!(crate::debug::PanicSink, "PANIC: {message}");
    let hook = FATAL_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // SAFETY: written by `set_fatal_hook` from a function of this type.
        let h: fn(core::fmt::Arguments<'_>) = unsafe { core::mem::transmute(hook) };
        h(message);
    }
    crate::regs::halt()
}

fn cr2() -> u64 {
    x86_64::registers::control::Cr2::read_raw()
}

/// NMI, double fault, machine check: the fault of nobody's instruction, so
/// the task that happened to run is not to blame.
extern "sysv64" fn fatal_exception(frame: *const FaultFrame, vector: u32) -> ! {
    if vector == 2 {
        crate::stop::if_told();
    }
    // SAFETY: the stub has built the frame.
    let f = unsafe { &*frame };
    let what = match vector {
        2 => "NMI (hardware failure or a watchdog)",
        // The fault that could not be delivered: at the guard page below a
        // kernel stack it says that the stack has run out.
        8 => "double fault",
        _ => {
            machine_check_banks();
            "machine check"
        }
    };
    fatal(format_args!(
        "{what}: rip={:#x} cs={:#x} rflags={:#x} rsp={:#x} cr2={:#x}",
        f.rip, f.cs, f.rflags, f.user_rsp, cr2()
    ))
}

/// What the hardware recorded about its failure.
fn machine_check_banks() {
    use core::fmt::Write;
    use x86_64::registers::model_specific::Msr;
    const MCG_CAP: u32 = 0x179;
    const MCG_STATUS: u32 = 0x17A;
    const BANK0_STATUS: u32 = 0x401;
    // SAFETY: a CPU that raised a machine check has these registers.
    let read = |msr| unsafe { Msr::new(msr).read() };
    let mut out = crate::debug::PanicSink;
    let _ = writeln!(out, "machine check: status={:#x}", read(MCG_STATUS));
    for bank in 0..(read(MCG_CAP) & 0xFF) as u32 {
        let status = read(BANK0_STATUS + bank * 4);
        // VAL; ADDRV and MISCV say which of the other two mean anything.
        if status >> 63 == 0 {
            continue;
        }
        let extra = |bit: u32, msr| if status >> bit & 1 != 0 { read(msr) } else { 0 };
        let address = extra(58, BANK0_STATUS + bank * 4 + 1);
        let misc = extra(59, BANK0_STATUS + bank * 4 + 2);
        let _ = writeln!(out, "machine check: bank {bank}: {status:#x} address={address:#x} misc={misc:#x}");
    }
}

/// Дамп исключения: юзерский fault → хук ядра (kill/остановка, п.6),
/// kernel → печать и останов. Второй вызов хука тем же кадром невозможен:
/// kill не возвращается в юзерский CS.
extern "sysv64" fn fault_dump(frame: *mut FaultFrame, vector: u32) -> ! {
    // SAFETY: кадр построен ассемблером стаба (см. FaultFrame).
    let f = unsafe { &*frame };
    // Юзерский сегмент (0x23 = GDT-селектор ring3): фолт юзерской
    // задачи — жертва определена, ядро продолжает жить.
    if f.cs & 3 == 3 {
        let hook = FAULT_HOOK.load(core::sync::atomic::Ordering::Acquire);
        if hook != 0 {
            let h: fn(u32, u64, u64, u64, &FaultFrame) = unsafe { core::mem::transmute(hook) };
            h(vector, f.errcode, f.rip, 0, f);
            // Хук не вернулся в юзер: продолжить некуда — диспетчер
            // выбрал другую задачу или idle. Этот rip недостижим
            // (контракт хука); на случай бага — честная паника.
        }
    }
    fatal(format_args!(
        "exception vector={vector} errcode={:#x} rip={:#x} cs={:#x} rflags={:#x} rsp={:#x}",
        f.errcode, f.rip, f.cs, f.rflags, f.user_rsp
    ))
}

/// Дамп IRQ: линии не обслужены — IRQ-диспетчер (п.4) переопределит.
extern "sysv64" fn irq_dump(frame: *mut FaultFrame) -> ! {
    // SAFETY: кадр построен ассемблером стаба.
    let f = unsafe { &*frame };
    fatal(format_args!(
        "неожиданный irq-вектор (диспетчер жив — вектор без bind): rip={:#x} cs={:#x}",
        f.rip, f.cs
    ))
}

/// #PF: сначала fault-suppression копий; юзерский fault → kill (п.6);
/// kernel-fault — дамп и паника.
extern "sysv64" fn page_fault_handler(frame: *mut FaultFrame) {
    // SAFETY: кадр построен ассемблером стаба.
    let f = unsafe { &mut *frame };
    if f.cs & 3 == 0 && let Some(fixup) = crate::usercopy::copy_fixup_for(f.rip) {
        // Продолжение копии: rip := fixup (возврат с rax = скопированное).
        f.rip = fixup;
        return;
    }
    if f.cs & 3 == 3 {
        // PLAN 5.4: страницы нет (P=0, не RSVD) — может быть, это резерв:
        // коммит и возврат на ту же инструкцию (стаб сделает swapgs+iretq).
        if f.errcode & (1 | 1 << 3) == 0 {
            let demand = DEMAND_HOOK.load(core::sync::atomic::Ordering::Acquire);
            if demand != 0 {
                let cr2 = cr2();
                // SAFETY: адрес записан `set_demand_hook` из `fn(u64, u64) -> bool`.
                let h: fn(u64, u64) -> bool = unsafe { core::mem::transmute(demand) };
                if h(cr2, f.errcode) {
                    return;
                }
            }
        }
        let hook = FAULT_HOOK.load(core::sync::atomic::Ordering::Acquire);
        if hook != 0 {
            // Шаг 24: адрес фолта — CR2 (#PF — единственный вектор с ним).
            let cr2 = cr2();
            let h: fn(u32, u64, u64, u64, &FaultFrame) = unsafe { core::mem::transmute(hook) };
            h(14, f.errcode, f.rip, cr2, f);
            // Недостижимо (контракт хука) — но стек fault-стаба требует
            // возврата: стаб сделает iretq на «следующую» задачу,
            // выбранную диспетчером в хуке. Возврат сюда = баг хука.
        }
    }

    // Адрес фолта (CR2), кадр и PTE-прогулка: висячий указатель видно сразу
    // (P=0 при валидном-looking HHDM-адресе = размапленная страница).
    let cr2 = cr2();
    dump_walk(cr2);
    let has = |bit: u64| f.errcode >> bit & 1;
    fatal(format_args!(
        "page fault errcode={:#x} rip={:#x} rsp={:#x} cr2={cr2:#x} rdi={:#x} rsi={:#x} rax={:#x} (P={} W={} U={} RSVD={} I={})",
        f.errcode, f.rip, f.user_rsp, f.rdi, f.rsi, f.rax,
        has(0), has(1), has(2), has(3), has(4)
    ))
}

/// Записи всех уровней таблиц по адресу (текущая CR3): отличить «страницы
/// нет» от «таблицы нет».
fn dump_walk(address: u64) {
    use core::fmt::Write;
    let mut sink = crate::debug::PanicSink;
    let hhdm = crate::state::hhdm();
    let mut table = x86_64::registers::control::Cr3::read_raw().0.start_address().as_u64() as usize;
    let _ = writeln!(sink, "PTE: cr3={table:#x}");
    for level in (0..4u32).rev() {
        let idx = walk_index(address, level);
        // SAFETY: путь от CR3 к листу — только PRESENT-записи; таблицы
        // читаем через HHDM.
        let entry = unsafe { core::ptr::read_volatile((hhdm.ptr(table) as *const u64).add(idx)) };
        let _ = writeln!(sink, "PTE: L{level}[{idx:#x}] phys={table:#x} = {entry:#x}");
        let huge = level > 0 && entry & 0x80 != 0;
        if entry & 1 == 0 || huge {
            break;
        }
        table = (entry & 0x000f_ffff_ffff_f000) as usize;
    }
}

/// The index of `address` in a table of `level` (0 — the leaves).
const fn walk_index(address: u64, level: u32) -> usize {
    (address >> (12 + 9 * level) & 0x1ff) as usize
}

/// IDT: живёт в статике до выключения (`load` требует `'static`).
static IDT: Once<InterruptDescriptorTable> = Once::new();

/// Адрес стаба исключения i (0..31, кроме 14).
fn exception_stub_addr(i: u8) -> usize {
    match i {
        0 => exc0 as *const () as usize,
        1 => exc1 as *const () as usize,
        2 => exc2 as *const () as usize,
        3 => exc3 as *const () as usize,
        4 => exc4 as *const () as usize,
        5 => exc5 as *const () as usize,
        6 => exc6 as *const () as usize,
        7 => exc7 as *const () as usize,
        8 => exc8 as *const () as usize,
        9 => exc9 as *const () as usize,
        10 => exc10 as *const () as usize,
        11 => exc11 as *const () as usize,
        12 => exc12 as *const () as usize,
        13 => exc13 as *const () as usize,
        14 => page_fault_stub as *const () as usize,
        15 => exc15 as *const () as usize,
        16 => exc16 as *const () as usize,
        17 => exc17 as *const () as usize,
        18 => exc18 as *const () as usize,
        19 => exc19 as *const () as usize,
        20 => exc20 as *const () as usize,
        21 => exc21 as *const () as usize,
        22 => exc22 as *const () as usize,
        23 => exc23 as *const () as usize,
        24 => exc24 as *const () as usize,
        25 => exc25 as *const () as usize,
        26 => exc26 as *const () as usize,
        27 => exc27 as *const () as usize,
        28 => exc28 as *const () as usize,
        29 => exc29 as *const () as usize,
        30 => exc30 as *const () as usize,
        31 => exc31 as *const () as usize,
        _ => unreachable!(),
    }
}

/// Адрес IRQ-стаба вектора (только живые: линии 0x20..0x37, таймер
/// 0x40, отказы IOMMU 0x41, пул MSI 0x50..0xAF (шаг 25), TLB-shootdown 0xFA, wake 0xFB;
/// прочие — irq_dump).
fn irq_stub_addr(i: u8) -> usize {
    match i {
        0x20 => irq_vec_20 as *const () as usize,
        0x21 => irq_vec_21 as *const () as usize,
        0x22 => irq_vec_22 as *const () as usize,
        0x23 => irq_vec_23 as *const () as usize,
        0x24 => irq_vec_24 as *const () as usize,
        0x25 => irq_vec_25 as *const () as usize,
        0x26 => irq_vec_26 as *const () as usize,
        0x27 => irq_vec_27 as *const () as usize,
        0x28 => irq_vec_28 as *const () as usize,
        0x29 => irq_vec_29 as *const () as usize,
        0x2a => irq_vec_2a as *const () as usize,
        0x2b => irq_vec_2b as *const () as usize,
        0x2c => irq_vec_2c as *const () as usize,
        0x2d => irq_vec_2d as *const () as usize,
        0x2e => irq_vec_2e as *const () as usize,
        0x2f => irq_vec_2f as *const () as usize,
        0x30 => irq_vec_30 as *const () as usize,
        0x31 => irq_vec_31 as *const () as usize,
        0x32 => irq_vec_32 as *const () as usize,
        0x33 => irq_vec_33 as *const () as usize,
        0x34 => irq_vec_34 as *const () as usize,
        0x35 => irq_vec_35 as *const () as usize,
        0x36 => irq_vec_36 as *const () as usize,
        0x37 => irq_vec_37 as *const () as usize,
        0x40 => timer_preempt_stub as *const () as usize,
        crate::faults::FAULT_VECTOR => irq_vec_41 as *const () as usize,
        crate::irq::SPURIOUS_VECTOR => spurious_stub as *const () as usize,
        0xFA => irq_vec_fa as *const () as usize,
        0xFB => irq_vec_fb as *const () as usize,
        0x50 => irq_vec_50 as *const () as usize,
        0x51 => irq_vec_51 as *const () as usize,
        0x52 => irq_vec_52 as *const () as usize,
        0x53 => irq_vec_53 as *const () as usize,
        0x54 => irq_vec_54 as *const () as usize,
        0x55 => irq_vec_55 as *const () as usize,
        0x56 => irq_vec_56 as *const () as usize,
        0x57 => irq_vec_57 as *const () as usize,
        0x58 => irq_vec_58 as *const () as usize,
        0x59 => irq_vec_59 as *const () as usize,
        0x5A => irq_vec_5a as *const () as usize,
        0x5B => irq_vec_5b as *const () as usize,
        0x5C => irq_vec_5c as *const () as usize,
        0x5D => irq_vec_5d as *const () as usize,
        0x5E => irq_vec_5e as *const () as usize,
        0x5F => irq_vec_5f as *const () as usize,
        0x60 => irq_vec_60 as *const () as usize,
        0x61 => irq_vec_61 as *const () as usize,
        0x62 => irq_vec_62 as *const () as usize,
        0x63 => irq_vec_63 as *const () as usize,
        0x64 => irq_vec_64 as *const () as usize,
        0x65 => irq_vec_65 as *const () as usize,
        0x66 => irq_vec_66 as *const () as usize,
        0x67 => irq_vec_67 as *const () as usize,
        0x68 => irq_vec_68 as *const () as usize,
        0x69 => irq_vec_69 as *const () as usize,
        0x6A => irq_vec_6a as *const () as usize,
        0x6B => irq_vec_6b as *const () as usize,
        0x6C => irq_vec_6c as *const () as usize,
        0x6D => irq_vec_6d as *const () as usize,
        0x6E => irq_vec_6e as *const () as usize,
        0x6F => irq_vec_6f as *const () as usize,
        0x70 => irq_vec_70 as *const () as usize,
        0x71 => irq_vec_71 as *const () as usize,
        0x72 => irq_vec_72 as *const () as usize,
        0x73 => irq_vec_73 as *const () as usize,
        0x74 => irq_vec_74 as *const () as usize,
        0x75 => irq_vec_75 as *const () as usize,
        0x76 => irq_vec_76 as *const () as usize,
        0x77 => irq_vec_77 as *const () as usize,
        0x78 => irq_vec_78 as *const () as usize,
        0x79 => irq_vec_79 as *const () as usize,
        0x7A => irq_vec_7a as *const () as usize,
        0x7B => irq_vec_7b as *const () as usize,
        0x7C => irq_vec_7c as *const () as usize,
        0x7D => irq_vec_7d as *const () as usize,
        0x7E => irq_vec_7e as *const () as usize,
        0x7F => irq_vec_7f as *const () as usize,
        0x80 => irq_vec_80 as *const () as usize,
        0x81 => irq_vec_81 as *const () as usize,
        0x82 => irq_vec_82 as *const () as usize,
        0x83 => irq_vec_83 as *const () as usize,
        0x84 => irq_vec_84 as *const () as usize,
        0x85 => irq_vec_85 as *const () as usize,
        0x86 => irq_vec_86 as *const () as usize,
        0x87 => irq_vec_87 as *const () as usize,
        0x88 => irq_vec_88 as *const () as usize,
        0x89 => irq_vec_89 as *const () as usize,
        0x8A => irq_vec_8a as *const () as usize,
        0x8B => irq_vec_8b as *const () as usize,
        0x8C => irq_vec_8c as *const () as usize,
        0x8D => irq_vec_8d as *const () as usize,
        0x8E => irq_vec_8e as *const () as usize,
        0x8F => irq_vec_8f as *const () as usize,
        0x90 => irq_vec_90 as *const () as usize,
        0x91 => irq_vec_91 as *const () as usize,
        0x92 => irq_vec_92 as *const () as usize,
        0x93 => irq_vec_93 as *const () as usize,
        0x94 => irq_vec_94 as *const () as usize,
        0x95 => irq_vec_95 as *const () as usize,
        0x96 => irq_vec_96 as *const () as usize,
        0x97 => irq_vec_97 as *const () as usize,
        0x98 => irq_vec_98 as *const () as usize,
        0x99 => irq_vec_99 as *const () as usize,
        0x9A => irq_vec_9a as *const () as usize,
        0x9B => irq_vec_9b as *const () as usize,
        0x9C => irq_vec_9c as *const () as usize,
        0x9D => irq_vec_9d as *const () as usize,
        0x9E => irq_vec_9e as *const () as usize,
        0x9F => irq_vec_9f as *const () as usize,
        0xA0 => irq_vec_a0 as *const () as usize,
        0xA1 => irq_vec_a1 as *const () as usize,
        0xA2 => irq_vec_a2 as *const () as usize,
        0xA3 => irq_vec_a3 as *const () as usize,
        0xA4 => irq_vec_a4 as *const () as usize,
        0xA5 => irq_vec_a5 as *const () as usize,
        0xA6 => irq_vec_a6 as *const () as usize,
        0xA7 => irq_vec_a7 as *const () as usize,
        0xA8 => irq_vec_a8 as *const () as usize,
        0xA9 => irq_vec_a9 as *const () as usize,
        0xAA => irq_vec_aa as *const () as usize,
        0xAB => irq_vec_ab as *const () as usize,
        0xAC => irq_vec_ac as *const () as usize,
        0xAD => irq_vec_ad as *const () as usize,
        0xAE => irq_vec_ae as *const () as usize,
        0xAF => irq_vec_af as *const () as usize,
        _ => irq_stub_legacy as *const () as usize,
    }
}

/// Загрузить IDT. Вызывается boot-цепочкой один раз.
/// Загрузить общую IDT на AP (после idt::init BSP). Стабы и хуки
/// общие на машину; адрес таблицы один.
///
/// # Safety
/// IDT инициализирована (init) до вызова; вызов один раз на AP до
/// включения прерываний.
pub unsafe fn load_on_ap() {
    let idt = IDT.get().expect("IDT не инициализирована (init BSP)");
    // Таблица статична и валидна; load требует &'static — он у нас.
    idt.load();
    crate::stop::reachable();
}

pub fn init() {
    let idt = IDT.call_once(|| {
        let mut t = InterruptDescriptorTable::new();
        // Исключения: #PF — особый стаб, прочие — дамп.
        // SAFETY: адреса стабов этого же бинарника; обработчики корректны
        // по конвенции interrupt-кадра (пуш/поп/iretq см. стабы).
        unsafe {
            t.page_fault
                .set_handler_addr(VirtAddr::new(page_fault_stub as *const () as usize as u64));
            // Skip-лист по правилам крейта: err-code входы — только именованные
            // поля; 15/22-27/31 — reserved; 18 — diverging (имя); 29 — err-code
            // без поля (VMM #VC — на bare metal не бывает, остаётся missing).
            for i in 0..32u8 {
                if !matches!(
                    i,
                    2 | 3 | 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30 | 15 | 22..=27 | 31 | 18
                ) {
                    t[i].set_handler_addr(VirtAddr::new(exception_stub_addr(i) as u64));
                }
            }
            // INT3 from ring 3 must enter the breakpoint handler as #BP.
            t.breakpoint
                .set_handler_addr(VirtAddr::new(exception_stub_addr(3) as u64))
                .set_privilege_level(x86_64::PrivilegeLevel::Ring3);
            // Входы С err-code / diverging — именованные поля; стабы те же —
            // define_fault_stub нормализует err-code.
            t.double_fault
                .set_handler_addr(VirtAddr::new(exception_stub_addr(8) as u64))
                .set_stack_index(OwnStack::DoubleFault as u16);
            t.non_maskable_interrupt
                .set_handler_addr(VirtAddr::new(exception_stub_addr(2) as u64))
                .set_stack_index(OwnStack::Nmi as u16);
            t.invalid_tss
                .set_handler_addr(VirtAddr::new(exception_stub_addr(10) as u64));
            t.segment_not_present
                .set_handler_addr(VirtAddr::new(exception_stub_addr(11) as u64));
            t.stack_segment_fault
                .set_handler_addr(VirtAddr::new(exception_stub_addr(12) as u64));
            t.general_protection_fault
                .set_handler_addr(VirtAddr::new(exception_stub_addr(13) as u64));
            t.alignment_check
                .set_handler_addr(VirtAddr::new(exception_stub_addr(17) as u64));
            t.machine_check
                .set_handler_addr(VirtAddr::new(exception_stub_addr(18) as u64))
                .set_stack_index(OwnStack::MachineCheck as u16);
            t.cp_protection_exception
                .set_handler_addr(VirtAddr::new(exception_stub_addr(21) as u64));
            t.security_exception
                .set_handler_addr(VirtAddr::new(exception_stub_addr(30) as u64));
            // IRQ (п.4): живые векторы — диспетчер; прочие —
            // диагностический стаб (irq_dump: вектор занят быть не
            // должен, EOI не делаем — шум увидим в логе).
            for i in 32..=255u8 {
                let addr = irq_stub_addr(i);
                t[i].set_handler_addr(VirtAddr::new(addr as u64));
            }
        }
        t
    });
    idt.load();
    crate::stop::reachable();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `iretq` works at any privilege level that it does not change.
    #[test]
    fn a_spurious_interrupt_changes_only_its_count() {
        let before = spurious_interrupts();
        let (mut left, mut flags): (u64, u64);
        // SAFETY: the frame a CPU would push, back to the next instruction.
        unsafe {
            core::arch::asm!(
                "mov {left}, rsp",
                "mov {t}, ss",
                "push {t}",
                "push {left}",
                "stc",
                "pushfq",
                "mov {t}, cs",
                "push {t}",
                "lea {t}, [rip + 2f]",
                "push {t}",
                "clc",
                "jmp {stub}",
                "2:",
                "pushfq",
                "pop {flags}",
                "sub {left}, rsp",
                left = out(reg) left,
                flags = out(reg) flags,
                t = out(reg) _,
                stub = sym spurious_stub,
            );
        }
        assert_eq!((left, flags & 1), (0, 1), "the stack and the flags of the interrupted code");
        assert_eq!(spurious_interrupts(), before + 1);
    }

    #[test]
    fn the_dump_walks_the_tables_the_cpu_walked() {
        let address = 0xFFFF_8000_1234_5678u64;
        let by_hand = [0x145, 0x91, 0, 0x100];
        assert_eq!(core::array::from_fn(|level| walk_index(address, level as u32)), by_hand);
    }
}
