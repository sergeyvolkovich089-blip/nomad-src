//! Кадр задачи x86-64: [`Context`] — реализация [`TaskFrame`] и
//! [`SyscallFrame`] в одном типе (требование `Arch::Context`).
//!
//! # Два кадра в одной записи
//!
//! Юзерский кадр (регистры юзера, rip/rsp/rflags/fs_base) живёт В САМОЙ
//! записи реестра (`Task.ctx` в slab): контракт диспетчера сисколлов
//! (`impl/system_impl::dispatch`) требует записывать результат
//! `SLEEP_WAIT` в кадр через `TaskRegistry::with_task_mut` ДО возобновления
//! задачи — значит, syscall-вход обязан складывать юзерские регистры прямо
//! в `Task.ctx`, а не на стек.
//!
//! Ядерное состояние свитча — отдельные поля (`kernel_*`): переключение
//! задач (`switch_to`) сохраняет callee-регистры и стек ядра, не трогая
//! юзерский кадр. Без этого вытеснение внутри syscall затёрло бы юзерские
//! callee-регистры — task для юзера потерял бы данные (SysV ABI: rbx/rbp/
//! r12-r15 callee-preserved).
//!
//! # Жизненный цикл
//!
//! * `Context::default()` — Entry-заглушка (kind = Entry, всё нули).
//! * [`TaskFrame::setup_entry`] — стартовый кадр: вход в userspace через
//!   [`task_trampoline`] (wrfsbase + iretq); kernel-стек проставляет
//!   spawn-клей через [`Context::set_kernel_stack`] (сигнатура трейта
//!   не принимает стек).
//! * `switch_to` — свитч между задачами: callee+стек в `kernel_*`, ip —
//!   адрес возврата из самого `switch_to` (каждая сторона продолжится
//!   ровно с этой точки).
//! * syscall-вход (см. [`crate::syscall`]) сохраняет юзерские регистры в
//!   юзерскую половину кадра и продолжает исполнение ядра на kernel-стеке
//!   задачи; припаркованный mid-syscall кадр возобновляется `switch_to`'ом
//!   в точку внутри ядра, эпилог восстанавливает юзера и делает `sysret`.
//!
//! # Прерывания и вытеснение в userspace (п.9)
//!
//! Вытеснение юзера из таймер-IRQ: специализированный стаб TIMER_VECTOR
//! складывает ПОЛНЫЙ юзерский кадр (все 16 GPR + CPU-кадр) в `Task.ctx`
//! (поля `user_*`, включая `user_rcx`/`user_r11` — у IRQ-входа они
//! юзерские, в отличие от syscall, где rcx/r11 несут rip/rflags) и
//! переключает CPU на следующую задачу. Возобновление вытесненной — через
//! [`crate::syscall::iretq_epilogue`] (полное восстановление регистра,
//! `frame_tag = 1`). Прочие IRQ кладут кадр по TSS/IST на kernel-стек
//! задачи и возвращаются iretq — кадр Entry/Kernel не меняют.

use core::mem::{offset_of, size_of};

use system_types::traits::arch::{SyscallFrame, TaskFrame};

/// Пользовательские rflags для входа в юзера: IF + обязательный бит 1.
pub const RFLAGS_USER: u64 = 0x202;

/// Режим кадра. Хранится в [`Context::kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum FrameKind {
    /// Задача создана, userspace ещё не исполняла: восстановление идёт
    /// через trampoline.
    Entry = 0,
    /// Задача приостановлена в ядре: восстановление через адрес возврата
    /// `switch_to` (или точку эпилога syscall — п.3).
    Kernel = 1,
}

/// Кадр задачи: юзерский кадр + ядерное состояние свитча.
///
/// Размер — 30×8 байт; запись `TaskRecord` обязана влезать в slab-плитку
/// (`task_manager::registry::RECORD_SLAB_BYTES`),compile-time assert ниже.
#[repr(C)]
pub struct Context {
    // ---------- юзерский кадр (syscall/entry) ----------
    // Порядок фиксирует ассемблер syscall-входа; rcx и r11 юзерские значения
    // не хранятся: syscall кладёт в них rip/rflags (ABI), они в user_rip и
    // user_rflags. Аргумент сисколла r10 — юзерский регистр ABI.
    pub user_rax: u64,
    pub user_rdx: u64,
    pub user_rsi: u64,
    pub user_rdi: u64,
    pub user_r8: u64,
    pub user_r9: u64,
    pub user_r10: u64,
    pub user_rbx: u64,
    pub user_rbp: u64,
    pub user_r12: u64,
    pub user_r13: u64,
    pub user_r14: u64,
    pub user_r15: u64,
    /// Юзерский rcx на момент IRQ-вытеснения (п.9): у syscall-входа rcx
    /// несёт rip (ABI) и НЕ хранится — восстановление идёт через `user_rip`;
    /// у IRQ-входа rcx — настоящее значение юзера, его терять нельзя.
    /// Валиден только при `frame_tag == 1`.
    pub user_rcx: u64,
    /// Юзерский r11 при IRQ-вытеснении (аналог `user_rcx`; syscall кладёт
    /// туда rflags). Валиден только при `frame_tag == 1`.
    pub user_r11: u64,
    pub user_rip: u64,
    pub user_rsp: u64,
    pub user_rflags: u64,
    pub fs_base: u64,
    /// Маршрут возобновления (п.9): 0 — sysret-эпилог (задача ушла в
    /// ядро через `syscall`; так пишет syscall-вход), 1 — iretq-эпилог
    /// (задача вытеснена из IRQ с полным кадром в `user_*`). `switch_to`
    /// поле не трогает — маршрут выбирает `resume_stub` по этому тегу.
    pub frame_tag: u64,
    /// XSAVE-кадр юзера (И11, шаг 11): HHDM-адрес обнулённой области
    /// FPU-состояния задачи или 0 — кадра нет (idle/заглушки/моки —
    /// FPU-свитч диспетчера пропускается). Кадр — данные юзера: пул
    /// обнуляет его перед следующей выдачей (CWE-226).
    pub fpu_area: u64,
    /// Кадр заполнен живым состоянием: 1 — после xsave/загрузки (xrstor
    /// из обнулённого кадра легален: XSTATE_BV=0 — init-состояние);
    /// 0 — первого входа не было (легаси-режим ждёт fninit).
    pub fpu_valid: u64,
    // ---------- ядерное состояние свитча ----------
    pub kernel_rip: u64,
    pub kernel_rsp: u64,
    pub kernel_rbx: u64,
    pub kernel_rbp: u64,
    pub kernel_r12: u64,
    pub kernel_r13: u64,
    pub kernel_r14: u64,
    pub kernel_r15: u64,
    /// Вершина kernel-стека задачи: syscall-вход переключается на него,
    /// spawn-клей проставляет до enqueue.
    pub kstack_top: u64,
    pub kind: FrameKind,
    /// 1 — CPU ещё на kernel-стеке этой задачи ([`TaskFrame::on_cpu`]).
    /// Гасится ассемблером без лока реестра, поэтому читать volatile.
    pub on_cpu: u64,
}

const _: () = assert!(
    size_of::<Context>() <= 512,
    "Context раздул slab-запись реестра: RECORD_SLAB_BYTES требует >= 2 записей"
);

impl Context {
    /// Entry-нулевая заглушка (const: static-idle диспетчера и Default).
    /// Если такую задачу запустить, она fault'нет в ядре — честно, а не
    /// тихо исполняя мусор.
    pub const ENTRY: Self = Self {
        user_rax: 0,
        user_rdx: 0,
        user_rsi: 0,
        user_rdi: 0,
        user_r8: 0,
        user_r9: 0,
        user_r10: 0,
        user_rbx: 0,
        user_rbp: 0,
        user_r12: 0,
        user_r13: 0,
        user_r14: 0,
        user_r15: 0,
        user_rcx: 0,
        user_r11: 0,
        user_rip: 0,
        user_rsp: 0,
        user_rflags: 0,
        fs_base: 0,
        frame_tag: 0,
        fpu_area: 0,
        fpu_valid: 0,
        kernel_rip: 0,
        kernel_rsp: 0,
        kernel_rbx: 0,
        kernel_rbp: 0,
        kernel_r12: 0,
        kernel_r13: 0,
        kernel_r14: 0,
        kernel_r15: 0,
        kstack_top: 0,
        kind: FrameKind::Entry,
        on_cpu: 0,
    };
}

impl Default for Context {
    fn default() -> Self {
        Self::ENTRY
    }
}

impl Context {
    /// Проставить kernel-стек задачи. Вызывается spawn-клеем ДО enqueue
    /// (сигнатура [`TaskFrame::setup_entry`] стек не получает).
    pub fn set_kernel_stack(&mut self, top: usize) {
        debug_assert!(top & 0xF == 0, "kernel-стек не выровнен на 16");
        self.kstack_top = top as u64;
        // Свежая задача начинает исполняться с вершины стека.
        self.kernel_rsp = top as u64;
    }

    /// Проставить XSAVE-кадр юзера (И11): HHDM-адрес обнулённой области
    /// FPU. Вызывается spawn-клеем ДО enqueue (как и
    /// [`Self::set_kernel_stack`]); при 0 (FPU недоступен) кадр не
    /// выставляется и диспетчер FPU-свитч пропускает.
    pub fn set_fpu_area(&mut self, area_vma: usize) {
        debug_assert_eq!(area_vma & 0x3F, 0, "XSAVE-кадр не выровнен на 64Б");
        self.fpu_area = area_vma as u64;
        self.fpu_valid = 0;
    }

    /// Кадр «продолжения ядра»: возврат в этот контекст через
    /// [`TaskFrame::switch_to`] исполняет `entry` на kernel-стеке
    /// `kstack` (вершина). Для idle-контекста диспетчера: первый
    /// `switch_to` из него уходит в задачу, а возврат в него при
    /// пустой очереди прыгает на `entry` (= idle_loop) — не на
    /// ret-addr thin-обёртки switch_to (смоук 2026-11-29: #BP на
    /// int3-паддинге обёртки, т.к. `Context::ENTRY` хранил
    /// kernel_rip=0).
    pub fn setup_kernel_continuation(&mut self, entry: usize, kstack: usize) {
        self.kernel_rip = entry as u64;
        self.kernel_rsp = kstack as u64;
        self.kstack_top = kstack as u64;
        self.kind = FrameKind::Kernel;
    }
}

impl TaskFrame for Context {
    fn on_cpu(&self) -> bool {
        // SAFETY: поле живой записи; пишет его и другой CPU (см. поле).
        unsafe { core::ptr::read_volatile(&raw const self.on_cpu) != 0 }
    }

    fn load_user_regs(&self) -> system_types::upcall::UserRegs {
        // sysret-кадр: rcx/r11 несут rip/rflags (контракт `syscall`).
        let (rcx, r11) = if self.frame_tag == 1 {
            (self.user_rcx, self.user_r11)
        } else {
            (self.user_rip, self.user_rflags)
        };
        system_types::upcall::UserRegs {
            rax: self.user_rax,
            rcx,
            rdx: self.user_rdx,
            rbx: self.user_rbx,
            rbp: self.user_rbp,
            rsi: self.user_rsi,
            rdi: self.user_rdi,
            r8: self.user_r8,
            r9: self.user_r9,
            r10: self.user_r10,
            r11,
            r12: self.user_r12,
            r13: self.user_r13,
            r14: self.user_r14,
            r15: self.user_r15,
            rip: self.user_rip,
            rsp: self.user_rsp,
            rflags: self.user_rflags,
        }
    }

    fn store_user_regs(&mut self, r: &system_types::upcall::UserRegs) {
        self.user_rax = r.rax;
        self.user_rcx = r.rcx;
        self.user_rdx = r.rdx;
        self.user_rbx = r.rbx;
        self.user_rbp = r.rbp;
        self.user_rsi = r.rsi;
        self.user_rdi = r.rdi;
        self.user_r8 = r.r8;
        self.user_r9 = r.r9;
        self.user_r10 = r.r10;
        self.user_r11 = r.r11;
        self.user_r12 = r.r12;
        self.user_r13 = r.r13;
        self.user_r14 = r.r14;
        self.user_r15 = r.r15;
        self.user_rip = r.rip;
        self.user_rsp = r.rsp;
        self.user_rflags = r.rflags;
        self.frame_tag = 1;
    }

    /// Адрес XSAVE-кадра юзера (И11): HHDM-указатель или 0 (кадра нет).
    fn fpu_frame(&self) -> usize {
        self.fpu_area as usize
    }

    /// Привязка TLS (TASK_TLS): база FS — регистр `fs_base` кадра.
    ///
    /// «Установка регистров» здесь — запись в кадр, а не wrmsr на месте:
    /// trampoline (Entry-задача) и оба эпилога (sysret/iretq) пишут
    /// IA32_FS_BASE из `ctx.fs_base` на КАЖДОМ входе в userspace — между
    /// прерыванием и возвратом могли исполниться другие задачи с другим
    /// TLS. Контракт трейта: вызов только для Init-задачи (до первого
    /// входа), кадр никем не исполняется — перезапись безопасна.
    fn set_tls(&mut self, tls: usize) {
        self.fs_base = tls as u64;
    }

    /// Настройка регистров контекста (TASK_CTX_REGS): вход, стек юзера и
    /// два аргумента ABI (rdi/rsi). Ядро ELF не парсит — адрес входа
    /// сообщает загрузчик юзерспейса, и доехать он обязан именно в эти
    /// поля кадра: трамплин уходит в userspace iretq'ом из них.
    ///
    /// Контракт трейта: кадр собран `setup_entry` (шов спавна),
    /// контекст — Init (до первого входа), кадр никем не исполняется —
    /// перезапись безопасна. Пишутся ТОЛЬКО эти поля: rflags уже стоят
    /// `RFLAGS_USER` от `setup_entry`, fs_base — отдельная операция
    /// (`TASK_TLS`), callee-регистры остаются нулями (ABI: значения
    /// не гарантированы).
    fn set_user_regs(&mut self, entry: usize, user_stack: usize, arg0: usize, arg1: usize) {
        debug_assert!(entry & 0xF == 0, "user entry не выровнен — контракт trampoline");
        debug_assert!(user_stack != 0, "пустой стек — фолт на первом же push");
        self.user_rip = entry as u64;
        self.user_rsp = user_stack as u64;
        self.user_rdi = arg0 as u64;
        self.user_rsi = arg1 as u64;
    }

    /// Шаг 24 (TASK_RESUME/RESUME_SET_RIP): подменить точку возобновления
    /// остановленной фолтом задачи — кадр полный, меняется только rip.
    fn set_resume_rip(&mut self, rip: usize) {
        self.user_rip = rip as u64;
    }

    /// Снимок пользовательской половины кадра (шаг 23, донат воркера):
    /// регистры юзера, rip/rsp/rflags, rcx/r11 (актуальны при
    /// IRQ-вытеснении), fs_base и маршрут возобновления. Ядровая
    /// половина свитча и XSAVE-область не входят: задача та же.
    fn save_user_snapshot(&self) -> Self {
        Self {
            user_rax: self.user_rax,
            user_rdx: self.user_rdx,
            user_rsi: self.user_rsi,
            user_rdi: self.user_rdi,
            user_r8: self.user_r8,
            user_r9: self.user_r9,
            user_r10: self.user_r10,
            user_rbx: self.user_rbx,
            user_rbp: self.user_rbp,
            user_r12: self.user_r12,
            user_r13: self.user_r13,
            user_r14: self.user_r14,
            user_r15: self.user_r15,
            user_rcx: self.user_rcx,
            user_r11: self.user_r11,
            user_rip: self.user_rip,
            user_rsp: self.user_rsp,
            user_rflags: self.user_rflags,
            fs_base: self.fs_base,
            frame_tag: self.frame_tag,
            fpu_area: 0,
            fpu_valid: 0,
            // Ядровая половина снимка не несёт (стек/исполнение не
            // переезжают); нули заполняют на тот случай, если снимок
            // переживёт задачу (DonationStack живёт в её записи).
            kernel_rip: 0,
            kernel_rsp: 0,
            kernel_rbx: 0,
            kernel_rbp: 0,
            kernel_r12: 0,
            kernel_r13: 0,
            kernel_r14: 0,
            kernel_r15: 0,
            kstack_top: 0,
            kind: FrameKind::Kernel,
            on_cpu: 0,
        }
    }

    /// Восстановить пользовательскую половину кадра из снимка
    /// (`SYS_IPC_WORKER_RETURN`): воркер продолжится с точки доната
    /// (rax перезапишет результат сисколла возврата). Ядровая половина
    /// (kernel_*, kstack_top, FPU-область) не трогается — задача та же,
    /// её стек и XSAVE-кадр никуда не девались.
    fn restore_user_snapshot(&mut self, snapshot: &Self) {
        self.user_rax = snapshot.user_rax;
        self.user_rdx = snapshot.user_rdx;
        self.user_rsi = snapshot.user_rsi;
        self.user_rdi = snapshot.user_rdi;
        self.user_r8 = snapshot.user_r8;
        self.user_r9 = snapshot.user_r9;
        self.user_r10 = snapshot.user_r10;
        self.user_rbx = snapshot.user_rbx;
        self.user_rbp = snapshot.user_rbp;
        self.user_r12 = snapshot.user_r12;
        self.user_r13 = snapshot.user_r13;
        self.user_r14 = snapshot.user_r14;
        self.user_r15 = snapshot.user_r15;
        self.user_rcx = snapshot.user_rcx;
        self.user_r11 = snapshot.user_r11;
        self.user_rip = snapshot.user_rip;
        self.user_rsp = snapshot.user_rsp;
        self.user_rflags = snapshot.user_rflags;
        self.fs_base = snapshot.fs_base;
        self.frame_tag = snapshot.frame_tag;
    }

    /// Стартовый кадр: entry/userspace, стек юзера, tls в fs_base.
    /// Callee-регистры юзера — нули (ABI: значения не гарантированы);
    /// kernel-часть: rip = trampoline, rsp — от [`Context::set_kernel_stack`].
    fn setup_entry(&mut self, entry: usize, user_stack: usize, tls: usize) {
        debug_assert!(
            entry & 0xF == 0,
            "user entry не выровнен — iretq не сможет восстановить rsp корректно (ss cs ok, но шина требует)"
        );
        *self = Context {
            user_rax: 0,
            user_rdx: 0,
            user_rsi: 0,
            user_rdi: 0,
            user_r8: 0,
            user_r9: 0,
            user_r10: 0,
            user_rbx: 0,
            user_rbp: 0,
            user_r12: 0,
            user_r13: 0,
            user_r14: 0,
            user_r15: 0,
            user_rcx: 0,
            user_r11: 0,
            user_rip: entry as u64,
            user_rsp: user_stack as u64,
            user_rflags: RFLAGS_USER,
            fs_base: tls as u64,
            frame_tag: 0,
            fpu_area: 0,
            fpu_valid: 0,
            kernel_rip: task_trampoline as *const () as usize as u64,
            kernel_rsp: 0,
            kernel_rbx: 0,
            kernel_rbp: 0,
            kernel_r12: 0,
            kernel_r13: 0,
            kernel_r14: 0,
            kernel_r15: 0,
            kstack_top: 0,
            kind: FrameKind::Entry,
            on_cpu: 0,
        };
    }

    /// Переключение контекстов: self — вытесненный, next — восстанавливаемый.
    ///
    /// Сохраняет callee-регистры и rsp в `kernel_*` поля self, загружает
    /// из next и делает `ret` через `kernel_rip`. После вызова процессор
    /// исполняет next: для kind = Kernel — внутри чужого `switch_to`
    /// (вызываемая сторона продолжится ровно с этой точки), для kind =
    /// Entry — trampoline и вход в userspace.
    ///
    /// # Safety
    /// Оба кадра должны принадлежать задачам этого CPU и оставаться
    /// доступными для записи до обратного свитча (контракт трейта); для
    /// Entry-задачи `kernel_rsp` обязан быть установлен
    /// [`Context::set_kernel_stack`], иначе восстановленный rsp = 0.
    /// Контекст-свитч: callee+rsp+ret-addr сохраняются в self, кадр
    /// загружается из next, прыжок на `kernel_rip` next; rcx = &next —
    /// адрес ctx для trampoline (Entry-путь).
    ///
    /// Тело — naked `switch_to_impl`: `#[naked]` на extern "Rust"-функциях
    /// нестабилен (E0658), поэтому thin-обёртка; её пролог безвреден —
    /// impl сохраняет ret-addr обёртки как kernel_rip self и rsp её кадра
    /// как kernel_rsp (аудит Р2: инлайн/пролог ржавчины ломали `[rsp]`).
    ///
    /// # Safety (контракт трейта)
    /// Стеки валидны, оба кадра на этом CPU.
    unsafe fn switch_to(&mut self, next: &mut Self) {
        unsafe { switch_to_impl(self, next) }
    }
}

/// Naked-тело контекст-свитча (см. [`Context::switch_to`]): сохранить
/// callee+rsp+ret-addr в cur (rdi), загрузить из next (rsi), прыгнуть на
/// `kernel_rip` next; rcx = &next для trampoline. Обычного возврата нет:
/// `ret` уходит на kernel_rip next (контракт `-> !`).
///
/// # Safety
/// Стеки валидны, оба кадра на этом CPU (контракт [`TaskFrame::switch_to`]).
#[unsafe(naked)]
unsafe extern "sysv64" fn switch_to_impl(cur: &mut Context, next: &mut Context) -> ! {
    core::arch::naked_asm!(
            // --- сохранить self (rdi) ---
            // И5-И7 (вариант «а»): kernel_rip self := адрес resume-стаба,
            // а НЕ ret-addr обёртки (int3-паддинг rustc; смоук 2026-11-29:
            // #BP на первом пробуждении). resume_stub получит ctx в rcx
            // (строка mov rcx, rsi ниже) и прыгнет в sysret-эпилог.
            // lea rip-relative: абсолютный адрес HHDM не влезает в imm32
            // (релокация R_X86_64_32S, линкер-отказ).
            "lea rcx, [rip + {resume}]",
            "mov [rdi + {k_rip}], rcx",
            "mov [rdi + {k_rsp}], rsp",
            "mov [rdi + {k_rbx}], rbx",
            "mov [rdi + {k_rbp}], rbp",
            "mov [rdi + {k_r12}], r12",
            "mov [rdi + {k_r13}], r13",
            "mov [rdi + {k_r14}], r14",
            "mov [rdi + {k_r15}], r15",
            "mov qword ptr [rdi + {kind}], 1",   // kind := Kernel
            // --- загрузить next (rsi) ---
            "mov rbx, [rsi + {k_rbx}]",
            "mov rbp, [rsi + {k_rbp}]",
            "mov r12, [rsi + {k_r12}]",
            "mov r13, [rsi + {k_r13}]",
            "mov r14, [rsi + {k_r14}]",
            "mov r15, [rsi + {k_r15}]",
            "mov rsp, [rsi + {k_rsp}]",
            // Стек self покинут, кадр сохранён: с этой записи self может
            // исчезнуть или уйти на другой CPU — rdi больше не трогать.
            "mov qword ptr [rdi + {on_cpu}], 0",
            "mov rcx, rsi",                      // resume_stub: ctx ptr (И5-И7а)
            "push qword ptr [rsi + {k_rip}]",
            "ret",
            resume = sym crate::syscall::resume_stub,
            k_rip = const offset_of!(Context, kernel_rip),
            k_rsp = const offset_of!(Context, kernel_rsp),
            k_rbx = const offset_of!(Context, kernel_rbx),
            k_rbp = const offset_of!(Context, kernel_rbp),
            k_r12 = const offset_of!(Context, kernel_r12),
            k_r13 = const offset_of!(Context, kernel_r13),
            k_r14 = const offset_of!(Context, kernel_r14),
            k_r15 = const offset_of!(Context, kernel_r15),
            kind = const offset_of!(Context, kind),
            on_cpu = const offset_of!(Context, on_cpu),
            // rbx/rbp/r12-r15 — callee-saved; семантически сохранены
            // (сданы в self, загружены из next) — именно это и есть свитч.
        )
}
impl SyscallFrame for Context {
    fn syscall_number(&self) -> usize {
        self.user_rax as usize
    }

    /// Шесть аргументных регистров ABI x86-64: rdi, rsi, rdx, r10, r8, r9
    /// (rcx на syscall затёрт rip, поэтому ABI передаёт 4-й аргумент в r10).
    fn syscall_args(&self) -> [usize; 6] {
        [
            self.user_rdi as usize,
            self.user_rsi as usize,
            self.user_rdx as usize,
            self.user_r10 as usize,
            self.user_r8 as usize,
            self.user_r9 as usize,
        ]
    }

    /// Результат сисколла: значение при успехе, `-(код ошибки)` при
    /// неудаче (кодировка — syscall-слой ядра). Пишется и в прямом пути
    /// (dispatch), и в путь пробуждения — бейдж `SLEEP_WAIT` кладётся
    /// сюда ДО возобновления задачи (контракт dispatch.rs).
    fn set_syscall_result(&mut self, value: usize) {
        self.user_rax = value as u64;
    }

    /// Второй результат-регистр (IPC_RECV, шаг 15): бейдж сообщения в
    /// rdx — параллельно значению в rax. rdx у нас = args[2]; запись
    /// идёт только на финальном успехе, кадр после этого не
    /// перечитывается (см. трейт `SyscallFrame`).
    fn set_syscall_aux(&mut self, badge: u64) {
        self.user_rdx = badge;
    }
}

/// Вход в userspace новой задачи: fs_base (tls) через MSR (FSGSBASE —
/// оптимизация будущего), затем iret-кадр из полей ctx. Вызывается как
/// `kernel_rip` Entry-задачи; адрес ctx приносит `switch_to` в rcx.
///
/// # Safety (контракт)
/// rcx = `&Context`; rsp — kernel-стек этой задачи (поставлен ядром
/// до `switch_to`); после iretq исполняется userspace с IF из
/// `user_rflags`.
#[unsafe(naked)]
unsafe extern "sysv64" fn task_trampoline() -> ! {
    core::arch::naked_asm!(
        // Полигон 2026-12-05: АТОМАРНЫЙ вход в userspace. Без cli окно
        // «wrmsr/загрузка rdi/rsi/iret-кадр» прерываемо таймер-IRQ:
        // preempt-стаб парсит ЯДЕРНЫЙ кадр как юзерский (CS-гард
        // читает смещение пользовательской формы — без SS/RSP при
        // CPL0→CPL0 он видит мусор с RPL3), и «вытеснение» сохраняло
        // ПОЛУСБОРНЕННОЕ состояние: rip/rsp — из pending iret-кадра
        // (entry/STACK_TOP), rdi/rsi — ядерные нули. Повторная
        // диспетчеризация запускала задачу С НУЛЯ с arg0=0 (srv-net
        // exit(1), devreg #PF в Tranche::parse, perm #GP). cli делает
        // окно непрерываемым; IF вернёт iretq из user_rflags.
        "cli",
        "mov r11, rcx",                      // ctx
        "mov rax, [r11 + {fs}]",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, 0xC0000100",             // IA32_FS_BASE (аудит Р1: xor давал MSR 0)
        "wrmsr",
        // Полигон 2026-12-05: стартовые аргументы ABI (rdi/rsi).
        // Раньше trampoline их не грузил вовсе — после iretq ребёнок
        // наследовал ядровой rdi (адрес cur-Context из switch_to,
        // 0xffff8880...): Tranched::parse разыменовывал его и падал
        // #PF первым же чтением. set_user_regs пишет user_rdi/rsi —
        // теперь trampoline их доносит до userspace.
        "mov rdi, [r11 + {u_rdi}]",
        "mov rsi, [r11 + {u_rsi}]",
        // Остальные регистры держат адреса ядра (r11 — сам Context):
        // новой задаче они не принадлежат. r11 гасится последним.
        "xor eax, eax",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor ebx, ebx",
        "xor ebp, ebp",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r12d, r12d",
        "xor r13d, r13d",
        "xor r14d, r14d",
        "xor r15d, r15d",
        // iret-кадр: SS, RSP, RFLAGS, CS, RIP
        "push 0x1B",                         // user data | RPL3 (см. gdt.rs)
        "push qword ptr [r11 + {u_rsp}]",
        "push qword ptr [r11 + {u_flags}]",
        "push 0x23",                         // user code | RPL3
        "push qword ptr [r11 + {u_rip}]",
        "xor r11d, r11d",
        // Симметрично обоим эпилогам: KERNEL_GS_BASE снова PerCpu, что
        // бы кольцо 3 ни сделало со своей базой (`mov gs, sel` обнуляет
        // её). Без swapgs первый же вход новой задачи ставил ядру GS = 0.
        "swapgs",
        "iretq",
        fs = const offset_of!(Context, fs_base),
        u_rsp = const offset_of!(Context, user_rsp),
        u_flags = const offset_of!(Context, user_rflags),
        u_rip = const offset_of!(Context, user_rip),
        u_rdi = const offset_of!(Context, user_rdi),
        u_rsi = const offset_of!(Context, user_rsi),
    );
}

// ---------- Тесты (host): раскладка кадра и ABI сисколла ----------

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    /// Кадр обязан влезать в slab-плитку реестра с запасом (>= 2 записей).
    #[test]
    fn context_fits_slab_budget() {
        assert!(
            size_of::<Context>() <= 512,
            "Context {} байт — раздул запись реестра",
            size_of::<Context>()
        );
        // Поля выровнены на 8: ассемблер обращается по offset_of.
        assert_eq!(size_of::<Context>() % 8, 0);
    }

    /// setup_entry раскладывает стартовый кадр: entry/rsp/rflags/fs_base
    /// в юзерскую половину, trampoline в kernel_rip, kind = Entry.
    #[test]
    fn setup_entry_layout() {
        let mut ctx = Context::default();
        // Порядок spawn-клея: setup_entry строит кадр (затирая всё),
        // затем set_kernel_stack проставляет стек.
        ctx.setup_entry(0x401_000, 0x7fff_ff00, 0xdead_beef);
        ctx.set_kernel_stack(0x7000_0000);
        assert_eq!(ctx.user_rip, 0x401_000);
        assert_eq!(ctx.user_rsp, 0x7fff_ff00);
        assert_eq!(ctx.user_rflags, RFLAGS_USER);
        assert_eq!(ctx.fs_base, 0xdead_beef);
        assert_eq!(ctx.kind, FrameKind::Entry);
        // Trampoline: адрес реальной naked-функции.
        assert_eq!(
            ctx.kernel_rip, task_trampoline as *const () as usize as u64,
            "kernel_rip обязан указывать на trampoline"
        );
        // set_kernel_stack проставил и kstack_top, и kernel_rsp (свежая
        // задача начинает с вершины).
        assert_eq!(ctx.kstack_top, 0x7000_0000);
        assert_eq!(ctx.kernel_rsp, 0x7000_0000);
        // Юзерские callee-регистры стартуют нулями.
        assert_eq!(ctx.user_rbx, 0);
        assert_eq!(ctx.user_r12, 0);
    }

    /// Сисколл-шов: аргументы в порядке ABI (rdi, rsi, rdx, r10, r8, r9),
    /// номер в rax, результат в rax.
    #[test]
    fn syscall_frame_abi() {
        let mut ctx = Context {
            user_rax: 42,
            user_rdi: 1,
            user_rsi: 2,
            user_rdx: 3,
            user_r10: 4,
            user_r8: 5,
            user_r9: 6,
            ..Context::default()
        };
        assert_eq!(SyscallFrame::syscall_number(&ctx), 42);
        assert_eq!(SyscallFrame::syscall_args(&ctx), [1, 2, 3, 4, 5, 6]);
        SyscallFrame::set_syscall_result(&mut ctx, -(7i64) as usize);
        assert_eq!(ctx.user_rax, -(7i64) as u64);
    }

    /// Смещения, на которые опирается ассемблер (switch_to/trampoline/
    /// syscall-вход): поле kind выровнено и валидно.
    #[test]
    fn asm_offsets_are_stable() {
        // KIND пишется qword-записью из switch_to — обязан быть u64-совместимым.
        assert_eq!(offset_of!(Context, kind) % 8, 0);
        // Юзерские поля, читаемые naked-asm'ом, выровнены на 8.
        for f in [
            offset_of!(Context, user_rax),
            offset_of!(Context, user_rip),
            offset_of!(Context, user_rsp),
            offset_of!(Context, user_rflags),
            offset_of!(Context, fs_base),
        ] {
            assert_eq!(f % 8, 0);
        }
    }

    /// И11 (шаг 11): поля XSAVE-кадра выровнены, инициализированы нулями
    /// и выставляются set_fpu_area (кадр — нет, валидность — сброс).
    #[test]
    fn fpu_frame_fields_layout() {
        for f in [offset_of!(Context, fpu_area), offset_of!(Context, fpu_valid)] {
            assert_eq!(f % 8, 0);
        }
        let mut ctx = Context::default();
        assert_eq!(ctx.fpu_area, 0);
        assert_eq!(ctx.fpu_valid, 0);
        ctx.setup_entry(0x401_000, 0x7fff_ff00, 0);
        assert_eq!(ctx.fpu_area, 0, "setup_entry чистит кадр");
        assert_eq!(ctx.fpu_valid, 0);
        ctx.set_fpu_area(0x10_8000);
        assert_eq!(ctx.fpu_area, 0x10_8000);
        assert_eq!(ctx.fpu_valid, 0, "свежий кадр требует загрузки");
    }

    /// TASK_TLS: привязка кладёт базу FS в кадр (MSR пишут эпилоги на
    /// входе в юзер); повторная привязка до старта перезаписывает базу.
    #[test]
    fn set_tls_writes_fs_base_of_frame() {
        let mut ctx = Context::default();
        assert_eq!(ctx.fs_base, 0);
        ctx.setup_entry(0x401_000, 0x7fff_ff00, 0);
        assert_eq!(ctx.fs_base, 0, "спавн без TLS — база нулевая");
        ctx.set_tls(0x5555_0000);
        assert_eq!(ctx.fs_base, 0x5555_0000);
        // Остальной стартовый кадр не тронут (перезапись только база).
        assert_eq!(ctx.user_rip, 0x401_000);
        assert_eq!(ctx.user_rsp, 0x7fff_ff00);
        assert_eq!(ctx.kind, FrameKind::Entry);
        ctx.set_tls(0x6666_0000);
        assert_eq!(ctx.fs_base, 0x6666_0000, "повторная привязка до старта");
    }

    /// TASK_CTX_REGS (шаг 20): спавн контекста НЕ несёт регистров
    /// (setup_entry с нулевым входом — ядро ELF не парсит), настройка
    /// кладёт вход/стек/rdi/rsi, не трогая остальной кадр; повторная
    /// настройка до старта перезаписывает.
    #[test]
    fn set_user_regs_writes_entry_stack_and_args() {
        let mut ctx = Context::default();
        // Шов спавна собирает кадр «без входа»: trampoline, rflags, нули.
        ctx.setup_entry(0, 0, 0);
        ctx.set_kernel_stack(0x8000_0000usize - 0x1000);
        ctx.set_fpu_area(0x10_8000);
        assert_eq!(ctx.user_rip, 0, "регистров на спавне нет");
        assert_eq!(ctx.user_rsp, 0);
        assert_eq!(ctx.user_rflags, RFLAGS_USER, "флаги входа уже стоят");
        // Настройка от загрузчика: вход, стек, функция+аргумент потока.
        ctx.set_user_regs(0x401_000, 0x7fff_f000, 0x1000_0008, 0x2000_0042);
        assert_eq!(ctx.user_rip, 0x401_000);
        assert_eq!(ctx.user_rsp, 0x7fff_f000);
        assert_eq!(ctx.user_rdi, 0x1000_0008, "arg0 (rdi)");
        assert_eq!(ctx.user_rsi, 0x2000_0042, "arg1 (rsi)");
        // Остальной кадр не тронут: флаги, TLS, стеки ядра, маршрут.
        assert_eq!(ctx.user_rflags, RFLAGS_USER);
        assert_eq!(ctx.fs_base, 0, "TLS — отдельная операция (TASK_TLS)");
        assert_eq!(ctx.fpu_area, 0x10_8000);
        assert_eq!(ctx.kstack_top, 0x7fff_f000u64);
        assert_eq!(ctx.kind, FrameKind::Entry);
        assert_eq!(ctx.kernel_rip, task_trampoline as *const () as usize as u64);
        // Повторная настройка до старта — законна: перезапись.
        ctx.set_user_regs(0x402_000, 0x6fff_f000, 7, 9);
        assert_eq!(ctx.user_rip, 0x402_000);
        assert_eq!(ctx.user_rsp, 0x6fff_f000);
        assert_eq!(ctx.user_rdi, 7);
        assert_eq!(ctx.user_rsi, 9);
    }

    /// п.9: маршрут возобновления — тег по умолчанию 0 (sysret),
    /// поля IRQ-кадра (rcx/r11) стартуют нулями и выровнены на 8 для
    /// доступа из naked-эпилога.
    #[test]
    fn preempt_frame_fields_layout() {
        assert_eq!(offset_of!(Context, user_rcx) % 8, 0);
        assert_eq!(offset_of!(Context, user_r11) % 8, 0);
        assert_eq!(offset_of!(Context, frame_tag) % 8, 0);
        // setup_entry/Default: sysret-маршрут (только syscall-вход пишет 0/1).
        let ctx = Context::default();
        assert_eq!(ctx.frame_tag, 0);
        let mut ctx2 = Context::default();
        ctx2.setup_entry(0x401_000, 0x7fff_ff00, 0);
        assert_eq!(ctx2.frame_tag, 0);
        assert_eq!(ctx2.user_rcx, 0);
        assert_eq!(ctx2.user_r11, 0);
    }

    /// every way into ring 3 must put PerCpu into
    /// KERNEL_GS_BASE. The trampoline leaves by a bare iretq.
    #[test]
    fn audit_trampoline_swaps_gs_before_iretq() {
        let p = task_trampoline as *const () as *const u8;
        // SAFETY: own code; the function is longer than its iretq offset.
        let code: std::vec::Vec<u8> = (0..160).map(|i| unsafe { *p.add(i) }).collect();
        let iretq = code.windows(2).position(|w| w == [0x48, 0xCF]).expect("iretq");
        assert!(
            code[..iretq].windows(3).any(|w| w == [0x0F, 0x01, 0xF8]),
            "no swapgs before iretq: {:02x?}", &code[..iretq + 2]
        );
    }

    /// ring 3 zeroes the GS base by loading a data selector
    /// (no FSGSBASE, no privilege) - shown on the host CPU.
    #[test]
    fn audit_ring3_zeroes_gs_base_with_a_selector_load() {
        fn prctl(code: u64, arg: u64) -> i64 {
            let r: i64;
            // SAFETY: Linux arch_prctl (158) on this thread's GS, unused by std.
            unsafe { core::arch::asm!("syscall", inlateout("rax") 158i64 => r, in("rdi") code, in("rsi") arg, out("rcx") _, out("r11") _) };
            r
        }
        let cell = 0u64;
        let want = &raw const cell as u64;
        let mut base = 0u64;
        assert_eq!(prctl(0x1001, want), 0);
        assert_eq!(prctl(0x1004, &raw mut base as u64), 0);
        assert_eq!(base, want);
        // SAFETY: 0x2B is Linux's flat user data selector; GS is unused.
        unsafe { core::arch::asm!("mov gs, {0:x}", in(reg) 0x2Bu64) };
        assert_eq!(prctl(0x1004, &raw mut base as u64), 0);
        assert_eq!(base, 0, "the selector load replaced the base");
    }
}
