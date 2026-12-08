//! Вход сисколла: MSR_LSTAR + `syscall`/`sysret`, слоты «текущая задача».
//!
//! # Контакт с ядром
//!
//! Ассемблер сохраняет юзерские регистры ПРЯМО в `Task.ctx` (slab-запись
//! реестра) — контракт диспетчера сисколлов (`impl/system_impl::dispatch`)
//! требует, чтобы бейдж `SLEEP_WAIT` записывался в кадр через
//! `TaskRegistry::with_task_mut` ДО возобновления задачи; кадр не может
//! лежать на стеке.
//!
//! Ядро перед исполнением задачи выставляет слоты через [`set_current`]:
//! адрес `Task.ctx` и вершину kernel-стека (`Task.kernel_stack`).
//!
//! # Точка ядра (п.3, И5-И7)
//!
//! Пролог заканчивается `call qword ptr [CORE_HOOK]` — ядро-точка из
//! `impl/kernel::dispatcher` (не возвращается). Возврат в юзера —
//! через [`syscall_epilogue`], который ядро вызывает из своей naked
//! обёртки с rdi = ctx (вариант (в) И5-И7: эпилог — отдельный символ,
//! rdi несёт ctx независимо от того, кто его испортил внутри ядра).
//!
//! Слоты текущей задачи — per-CPU (п.18): naked-код читает их по
//! `gs:`-смещениям (см. [`crate::percpu`]), Rust-обёртки — через
//! [`crate::percpu::current`] на СВОЁМ CPU (входить можно только с
//! CPU-владельца задачи — контракт диспетчера).

use core::mem::offset_of;

use x86_64::VirtAddr;
use x86_64::registers::model_specific::{Efer, EferFlags, KernelGsBase, LStar, SFMask, Star};
use x86_64::registers::rflags::RFlags;
use x86_64::structures::gdt::SegmentSelector;

use crate::context::Context;

// ---------- Слоты текущей задачи (per-CPU, GS-адресация) ----------

use core::cell::UnsafeCell;

use crate::percpu::{self, off as poff};

/// Ячейка для sym-доступа из ассемблера: usize по адресу статика.
/// Ядро-точка одна на машину (единый диспетчер-код), слоты — per-CPU.
#[repr(transparent)]
struct Slot(UnsafeCell<usize>);
unsafe impl Sync for Slot {}

/// Хук ядра-точки сисколла (адрес `dispatcher::core_entry`).
/// Выставляется boot-цепочкой ДО `enable_syscalls` — сисколл
/// невозможен до подключения ядра-точки (юзер не исполняется).
static CORE_HOOK: Slot = Slot(UnsafeCell::new(0));

/// Выставить слоты текущей задачи. Диспетчер зовёт перед switch_to
/// на задачу.
///
/// # Safety
/// `ctx` обязан быть адресом живой `Task.ctx` (slab-запись не переезжает);
/// `kstack_top` — вершиной её kernel-стека. Вызов только на CPU-владельце
/// задачи (контракт klsm/реестра); GS-база этого CPU уже загружена
/// (`regs::load_gs_base` в boot/ap_init).
pub unsafe fn set_current(ctx: *mut Context, kstack_top: usize) {
    let b = percpu::current();
    // SAFETY: слоты этого CPU; мы — диспетчер этого CPU.
    unsafe {
        *b.current_ctx.get() = ctx as usize;
        *b.current_kstack.get() = kstack_top;
    }
}

/// Адрес `Task.ctx` текущей задачи (0 — не выбрана). Читается
/// fault-путём (п.6): определить жертву юзерского фолта.
pub fn current_ctx() -> *mut Context {
    let b = percpu::current();
    // SAFETY: чтение слота этого CPU.
    unsafe { *b.current_ctx.get() as *mut Context }
}

/// Снять слоты (задача ушла из running). Stale-слот ловится заглушкой
/// входа сисколла, но явная уборка дешевле ловли.
pub fn clear_current() {
    let b = percpu::current();
    // SAFETY: слоты этого CPU.
    unsafe {
        *b.current_ctx.get() = 0;
        *b.current_kstack.get() = 0;
    }
}

/// Подключить ядро-точку (п.3). `f` — naked-функция `fn(*mut Context) -> !`.
///
/// # Safety
/// Вызов один раз из boot-цепочки, до первого dispatch.
pub unsafe fn set_core_hook(f: *const ()) {
    // SAFETY: single-CPU boot-цепочка, до включения LSTAR.
    unsafe { *CORE_HOOK.0.get() = f as usize };
}

/// Точка входа сисколла (загружается в MSR_LSTAR).
///
/// # Раскладка
///
/// Вход: rax = номер, rcx = rip юзера, r11 = rflags юзера, rdi/rsi/rdx/
/// r10/r8/r9 — аргументы (ABI x86-64; rcx на syscall затёрт, поэтому
/// 4-й аргумент — r10). Прочие GPR юзерские callee-preserved.
///
/// Пролог складывает кадр в ctx и уходит в ядро-точку через CORE_HOOK
/// (никогда не возвращается сюда: возврат в юзера — обязанность ядра,
/// [`syscall_epilogue`]).
///
/// # Safety (контракт аппаратуры)
/// Слоты выставлены (ядро перед switch_to, И1); kernel-стек задачи
/// валиден; hook установлен ДО включения LSTAR.
#[unsafe(naked)]
unsafe extern "sysv64" fn syscall_entry() -> ! {
    core::arch::naked_asm!(
        "swapgs",
        // user rsp спрятать до переключения стека (rcx/r11 заняты rip/rflags).
        "mov qword ptr gs:{scratch}, rsp",
        // Kernel-стек текущей задачи (per-CPU слот).
        "mov rsp, qword ptr gs:{kstack}",
        "push rcx",                              // user rip
        "push r11",                              // user rflags
        "mov r11, qword ptr gs:{ctx}",           // r11 := ctx ptr
        "mov rcx, [rsp + 8]",                    // нижний push = user rip
        "mov [r11 + {u_rip}], rcx",
        "mov rcx, [rsp]",                        // верхний push = user rflags
        "mov [r11 + {u_flags}], rcx",
        "mov rcx, qword ptr gs:{scratch}",
        "mov [r11 + {u_rsp}], rcx",
        "add rsp, 16",
        "mov rcx, r11",                          // rcx := ctx
        "mov [rcx + {u_rax}], rax",
        "mov [rcx + {u_rdx}], rdx",
        "mov [rcx + {u_rsi}], rsi",
        "mov [rcx + {u_rdi}], rdi",
        "mov [rcx + {u_r8}], r8",
        "mov [rcx + {u_r9}], r9",
        "mov [rcx + {u_r10}], r10",
        "mov [rcx + {u_rbx}], rbx",
        "mov [rcx + {u_rbp}], rbp",
        "mov [rcx + {u_r12}], r12",
        "mov [rcx + {u_r13}], r13",
        "mov [rcx + {u_r14}], r14",
        "mov [rcx + {u_r15}], r15",
        "mov qword ptr [rcx + {kind}], 1",       // kind := Kernel (И2)
        "mov qword ptr [rcx + {tag}], 0",        // возобновление — sysret (п.9)
        "mov rdi, rcx",                          // arg0 = &mut Context
        "call qword ptr [rip + {core_hook}]",    // ядро-точка (п.3) — не вернётся
        "ud2",
        scratch = const poff::SCRATCH_RSP,
        kstack = const poff::CURRENT_KSTACK,
        ctx = const poff::CURRENT_CTX,
        core_hook = sym CORE_HOOK,
        u_rax = const offset_of!(Context, user_rax),
        u_rdx = const offset_of!(Context, user_rdx),
        u_rsi = const offset_of!(Context, user_rsi),
        u_rdi = const offset_of!(Context, user_rdi),
        u_r8 = const offset_of!(Context, user_r8),
        u_r9 = const offset_of!(Context, user_r9),
        u_r10 = const offset_of!(Context, user_r10),
        u_rbx = const offset_of!(Context, user_rbx),
        u_rbp = const offset_of!(Context, user_rbp),
        u_r12 = const offset_of!(Context, user_r12),
        u_r13 = const offset_of!(Context, user_r13),
        u_r14 = const offset_of!(Context, user_r14),
        u_r15 = const offset_of!(Context, user_r15),
        u_rip = const offset_of!(Context, user_rip),
        u_rsp = const offset_of!(Context, user_rsp),
        u_flags = const offset_of!(Context, user_rflags),
        kind = const offset_of!(Context, kind),
        tag = const offset_of!(Context, frame_tag),
    );
}

/// Resume-стаб возобновления задачи (И5-И7, вариант «а»).
///
/// `switch_to_impl` сохраняет адрес ЭТОГО стаба как `kernel_rip`
/// блокируемой задачи (вместо ret-addr thin-обёртки — там int3-паддинг
/// rustc; смоук 2026-11-29: #BP на первом таймер-пробуждении).
/// При возобновлении `rcx` = ctx ЭТОЙ задачи (его положил свитч,
/// выбравший нас: `mov rcx, rsi`), эпилог читает кадр из `rdi` —
/// переносим и прыгаем. Возврат через брошенные кадры диспетчера
/// не нужен: sysret восстанавливает user_rsp, следующий syscall
/// начнёт kernel-стек заново с kstack_top (И8: стек задачи —
/// продолжение, кадры диспетчера одноразовые).
///
/// п.9: маршрут возобновления — по `frame_tag` кадра (rdi/rcx = ctx):
/// 0 — задача ушла в ядро через `syscall` → sysret-эпилог (rcx/r11
/// восстанавливаются из user_rip/user_rflags — ABI sysret); 1 — задача
/// вытеснена из IRQ с полным кадром → iretq-эпилог (rcx/r11 — юзерские
/// значения из `user_rcx`/`user_r11`, rip/rsp/rflags — из полей кадра).
#[unsafe(naked)]
pub(crate) unsafe extern "sysv64" fn resume_stub() -> ! {
    core::arch::naked_asm!(
        "mov rdi, rcx",                        // ctx задачи (положил свитч)
        "cmp qword ptr [rdi + {tag}], 1",
        "je {iret}",
        "jmp {ep}",
        tag = const offset_of!(Context, frame_tag),
        iret = sym crate::syscall::iretq_epilogue,
        ep = sym syscall_epilogue,
    );
}

/// Эпилог ядра (И5-И7, вариант (в)): восстановить юзерский кадр из ctx
/// (rdi) и `sysret`. Прыгает сюда naked-обёртка ядра (core_entry) с
/// rdi = ctx; rdi юзерский восстанавливается последним. rcx = rip юзера,
/// r11 = rflags юзера — контракт `sysret`.
///
/// fs_base (TLS задачи) — ДО юзерских регистров: wrmsr'у нужны
/// rax/rdx/ecx под скретч, а блокировка в ядре могла отправить задачу
/// спать — между её паркингом и пробуждением другие задачи СВОИ базы
/// уже записали (trampoline/эпилоги), MSR обязан вернуться к базе ЭТОЙ
/// задачи (шаг 19: TASK_TLS, многозадачность в одном AS). Порядок
/// «wrmsr -> mov регистров» тот же, что у `iretq_epilogue`. Будущая
/// оптимизация — пропуск записи по кэшу последней базы per-CPU (или
/// FSGSBASE, если доступен): wrmsr недешёвый, но корректность сначала.
///
/// # Safety
/// rdi = живой `Task.ctx`; вызов только из ядра после dispatch/пробуждения
/// (результат уже в user_rax — прямой или бейдж от диспетчера, И4).
#[unsafe(naked)]
pub unsafe extern "sysv64" fn syscall_epilogue(_ctx: *mut Context) -> ! {
    core::arch::naked_asm!(
        // Полигон 2026-12-05: окно атомарно, как в trampoline и
        // iretq_epilogue. К этому эпилогу приходят и из idle-диспетче
        // ризации (resume заблокированной задачи) — IF на этом пути не
        // гарантируется нулевым; между `mov rsp, user_rsp` и `sysretq`
        // таймер-IRQ уложил бы ЯДЕРНЫЙ кадр на ЮЗЕРСКИЙ стек (CPL0,
        // RSP уже юзерский): у границ стека это #PF в ядре, а cs-гард
        // preempt-стаба для ядерного кадра читает мусорные rsp/ss за
        // пределами CPU-кадра. cli делает окно непрерываемым; IF
        // вернёт sysretq из r11 (user_rflags).
        "cli",
        // fs_base задачи: восстановить СВОЙ (см. док-блок — до регистров).
        "mov rax, [rdi + {fs}]",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, 0xC0000100",             // IA32_FS_BASE
        "wrmsr",
        "mov rbx, [rdi + {u_rbx}]",
        "mov rbp, [rdi + {u_rbp}]",
        "mov r12, [rdi + {u_r12}]",
        "mov r13, [rdi + {u_r13}]",
        "mov r14, [rdi + {u_r14}]",
        "mov r15, [rdi + {u_r15}]",
        "mov rdx, [rdi + {u_rdx}]",
        "mov rsi, [rdi + {u_rsi}]",
        "mov r8, [rdi + {u_r8}]",
        "mov r9, [rdi + {u_r9}]",
        "mov r10, [rdi + {u_r10}]",
        "mov rax, [rdi + {u_rax}]",
        "mov rsp, [rdi + {u_rsp}]",              // rsp := user rsp
        "mov r11, [rdi + {u_flags}]",            // r11 := user rflags
        "mov rcx, [rdi + {u_rip}]",              // rcx := user rip
        "mov rdi, [rdi + {u_rdi}]",              // rdi := user rdi (последний)
        "swapgs",
        "sysretq",
        u_rax = const offset_of!(Context, user_rax),
        u_rdx = const offset_of!(Context, user_rdx),
        u_rsi = const offset_of!(Context, user_rsi),
        u_rdi = const offset_of!(Context, user_rdi),
        u_r8 = const offset_of!(Context, user_r8),
        u_r9 = const offset_of!(Context, user_r9),
        u_r10 = const offset_of!(Context, user_r10),
        u_rbx = const offset_of!(Context, user_rbx),
        u_rbp = const offset_of!(Context, user_rbp),
        u_r12 = const offset_of!(Context, user_r12),
        u_r13 = const offset_of!(Context, user_r13),
        u_r14 = const offset_of!(Context, user_r14),
        u_r15 = const offset_of!(Context, user_r15),
        u_rip = const offset_of!(Context, user_rip),
        u_rsp = const offset_of!(Context, user_rsp),
        u_flags = const offset_of!(Context, user_rflags),
        fs = const offset_of!(Context, fs_base),
    );
}

/// Ирет-эпилог (п.9): возобновление задачи, вытесненной из IRQ с
/// ПОЛНЫМ кадром в `user_*` (rdi = ctx, `frame_tag == 1`). В отличие от
/// sysret-эпилога восстанавливает ВСЕ регистры, включая rcx/r11
/// (юзерские значения, не rip/rflags), затем уходит в user кадром
/// iretq. Входил стаб с swapgs (из user) — выходим симметрично.
/// fs_base восстановление общее для обоих эпилогов (шаг 19: TLS-базы
/// задач обязаны возвращаться с задачей — между прерыванием и
/// возобновлением могли исполниться другие задачи с другим TLS).
///
/// # Safety
/// rdi = живой `Task.ctx` с полным IRQ-кадром (поля user_* + frame_tag=1);
/// вызов только из resume_stub возобновления вытесненной задачи.
#[unsafe(naked)]
pub(crate) unsafe extern "sysv64" fn iretq_epilogue(_ctx: *mut Context) -> ! {
    core::arch::naked_asm!(
        // Полигон 2026-12-05: окно атомарно, как в trampoline — из
        // idle-диспетчеризации путь приходит с IF=1, и таймер-IRQ в
        // окне загрузки регистров сохранял мусорный «пользовательский»
        // кадр (preempt-стаб парсит ядерный кадр как юзерский). IF
        // вернёт iretq из user_rflags.
        "cli",
        // fs_base задачи (как в trampoline: между вытеснением и возвратом
        // другие задачи могли перезаписать MSR — восстановить СВОЙ).
        "mov rax, [rdi + {fs}]",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, 0xC0000100",             // IA32_FS_BASE
        "wrmsr",
        // Полный набор GPR юзера (rcx/r11 — из кадра, не из rip/rflags).
        "mov rax, [rdi + {u_rax}]",
        "mov rcx, [rdi + {u_rcx}]",
        "mov rdx, [rdi + {u_rdx}]",
        "mov rsi, [rdi + {u_rsi}]",
        "mov r8,  [rdi + {u_r8}]",
        "mov r9,  [rdi + {u_r9}]",
        "mov r10, [rdi + {u_r10}]",
        "mov r11, [rdi + {u_r11}]",
        "mov rbx, [rdi + {u_rbx}]",
        "mov rbp, [rdi + {u_rbp}]",
        "mov r12, [rdi + {u_r12}]",
        "mov r13, [rdi + {u_r13}]",
        "mov r14, [rdi + {u_r14}]",
        "mov r15, [rdi + {u_r15}]",
        // Кадр iretq: SS, RSP, RFLAGS, CS, RIP (как в trampoline).
        "push 0x1B",                         // user data | RPL3 (gdt.rs)
        "push qword ptr [rdi + {u_rsp}]",
        "push qword ptr [rdi + {u_flags}]",
        "push 0x23",                         // user code | RPL3
        "push qword ptr [rdi + {u_rip}]",
        "mov rdi, [rdi + {u_rdi}]",          // rdi := user rdi (последний)
        "swapgs",
        "iretq",
        fs = const offset_of!(Context, fs_base),
        u_rax = const offset_of!(Context, user_rax),
        u_rcx = const offset_of!(Context, user_rcx),
        u_rdx = const offset_of!(Context, user_rdx),
        u_rsi = const offset_of!(Context, user_rsi),
        u_rdi = const offset_of!(Context, user_rdi),
        u_r8 = const offset_of!(Context, user_r8),
        u_r9 = const offset_of!(Context, user_r9),
        u_r10 = const offset_of!(Context, user_r10),
        u_r11 = const offset_of!(Context, user_r11),
        u_rbx = const offset_of!(Context, user_rbx),
        u_rbp = const offset_of!(Context, user_rbp),
        u_r12 = const offset_of!(Context, user_r12),
        u_r13 = const offset_of!(Context, user_r13),
        u_r14 = const offset_of!(Context, user_r14),
        u_r15 = const offset_of!(Context, user_r15),
        u_rip = const offset_of!(Context, user_rip),
        u_rsp = const offset_of!(Context, user_rsp),
        u_flags = const offset_of!(Context, user_rflags),
    );
}

/// Включить `syscall`/`sysret`: EFER.SCE, STAR, LSTAR, SFMASK.
///
/// Селекторы жёстко согласованы с [`crate::gdt`]: kernel CS = 0x08, user
/// SYSRET CS с RPL3 = 0x23, SS = 0x1B (DS-до-CS в GDT; Star::write
/// проверяет смещения и привилегии). SFMASK снимает TF/IF/DF/NT/AC на
/// входе, чтобы юзер не поднял флаги, которые ядро обязан верить.
pub fn enable_syscalls() {
    // SAFETY: включение SCE — до первого переключения в юзера; STAR/LSTAR
    // согласованы с gdt.rs (см. debug_assert'ы там).
    unsafe {
        let mut efer = Efer::read();
        efer.insert(EferFlags::SYSTEM_CALL_EXTENSIONS);
        Efer::write(efer);
    }
    Star::write(
        SegmentSelector(0x23), // cs_sysret (user code | RPL3)
        SegmentSelector(0x1B), // ss_sysret
        SegmentSelector(0x08), // cs_syscall (kernel code)
        SegmentSelector(0x10), // ss_syscall
    )
    .expect("STAR: селекторы не согласованы с gdt.rs");
    LStar::write(VirtAddr::new(syscall_entry as *const () as usize as u64));
    SFMask::write(
        RFlags::TRAP_FLAG
            | RFlags::INTERRUPT_FLAG
            | RFlags::DIRECTION_FLAG
            | RFlags::NESTED_TASK
            | RFlags::ALIGNMENT_CHECK,
    );
    // KERNEL_GS_BASE (шаг 15, фикс регрессии step-7): shadow = адрес
    // PerCpu-блока ЭТОГО CPU. Вход в ring3 у нас ДВУХРОДОВЫЙ: sysret
    // (эпилог — swapgs возвращает GS юзеру, shadow := наш) и IRED-вход
    // диспетчера (GS остаётся ядерным PerCpu). При shadow=0 первый же
    // syscall с IRED-задачи делал swapgs в ноль → `mov %rsp,gs:0x20`
    // падал по несуществующей странице (поймано QEMU-полигоном
    // 2026-12-02). С shadow=PerCpu swapgs на любом входе оставляет GS
    // на блоке — `gs:`-слоты ядра читаются всегда.
    //
    // Известный остаток (честно): в ring3 GS-база указывает на блок ядра,
    // и кольцо-3 МОЖЕТ читать `gs:` — протечка на уровне привилегий;
    // пользовательский TLS пока едет на FS (setup_entry), GS-дисциплина
    // юзера (per-task база + swapgs на IRED) — отдельный шаг (нужен
    // FSGSBASE или таблица MSR на свитче).
    //
    // SAFETY: GS-база этого CPU уже загружена вызывающим (boot: шаг 6.5;
    // ap_init: шаг 1) — percpu::current() валиден.
    let block = crate::percpu::current();
    KernelGsBase::write(VirtAddr::new(block as *const _ as u64));
}
