// ---------- Архитектура ----------

use crate::frames::CacheAttr;
use crate::traits::vm::{MapError, PhysicalAddress, VirtualMemory};

pub trait Arch {
    type Vm: VirtualMemory;
    /// Сохранённые регистры (включая ip и sp). Несёт сисколл-шов:
    /// стаб обвязки кладёт номер и аргументы в кадр, результат
    /// возвращается через [`SyscallFrame::set_syscall_result`].
    type Context: Default + TaskFrame + SyscallFrame;

    /// Захватить текущее адресное пространство (claim current):
    /// bootloader уже загрузил CR3 перед входом в `__kstart(bootinfo)` /
    /// `__ap_kstart(cpu_id)` — ядро усыновляет загруженное AS как VM
    /// без переключения. `cr3` — корень из boot-таблицы для сверки.
    fn claim_current(cr3: usize) -> Self::Vm;

    /// VM над готовыми page tables модуля — для последующих переключений
    /// (boot-протокол передаёт aspace_cr3 на каждый модуль).
    fn vm_from_cr3(cr3: usize) -> Self::Vm;

    /// Создать пустое адресное пространство (sys-process.retype из
    /// юзерспейса): корень таблиц выделяет и инициализирует реализация —
    /// это arch-механика, arch-нейтральное ядро получает готовую VM.
    ///
    /// ПАНИКА ПРИ OOM — только для путей, где отказ невозможен
    /// (host-тесты, boot). Сисколл-слой пользуется [`Self::try_new_vm`].
    fn new_vm() -> Self::Vm;

    /// То же, но с честным отказом вместо паники: источник кадров под
    /// корень таблиц исчерпан — `MapError::OutOfMemory`. Точка входа —
    /// `AS_CREATE` (загрузка кода в новый процесс из юзерспейса):
    /// отказ сисколла не должен ронять ядро.
    ///
    /// По умолчанию — «механика недоступна» (моки/архитектуры без
    /// runtime-создания AS): `AS_CREATE` получает честный отказ
    /// `MAP_OUT_OF_MEMORY`, не панику.
    fn try_new_vm() -> Result<Self::Vm, MapError> {
        Err(MapError::OutOfMemory)
    }

    /// Copy one 4 KiB allocator-owned page through the kernel direct map.
    ///
    /// # Safety
    /// Both pages must be live, distinct, cacheable RAM. The caller
    /// holds the source mapping live and owns the destination exclusively.
    unsafe fn copy_anon_page(_src: PhysicalAddress, _dst: PhysicalAddress) -> Result<(), MapError> {
        Err(MapError::UnsupportedSize)
    }

    /// Gives the kernel's direct map of `[phys, phys + len)` the memory
    /// type `cache`, so that it agrees with the user mappings of pool
    /// memory mapped with that type (two types for one frame are
    /// undefined on x86). Pages the direct map does not cover are
    /// skipped. Requests the TLB flush on every CPU; the caller waits
    /// for the barrier. The default does nothing: mocks, and platforms
    /// whose caches are coherent across memory types.
    fn set_direct_map_type(_phys: PhysicalAddress, _len: usize, _cache: CacheAttr) -> Result<(), MapError> {
        Ok(())
    }

    /// Evicts the range's lines from the caches through the direct map:
    /// after [`Self::set_direct_map_type`] took writeback away, dirty
    /// lines from before (the kernel zeroing the frames) must not land
    /// on top of what the device-facing mapping writes. The default
    /// does nothing.
    fn clean_direct_map(_phys: PhysicalAddress, _len: usize) {}
}

/// Кадр задачи: ядро решает, когда и кого переключать; реализация — как.
pub trait TaskFrame {
    /// Стартовый кадр новой задачи: вход в userspace.
    fn setup_entry(&mut self, entry: usize, user_stack: usize, tls: usize);

    /// Привязать TLS задачи ПОСЛЕ создания (TASK_TLS): база сегмента
    /// TLS кладётся в кадр — реализация обязана гарантировать, что
    /// следующий вход в userspace увидит её в соответствующем регистре
    /// (x86-64: IA32_FS_BASE, кадр несёт `fs_base`).
    ///
    /// По умолчанию — no-op: архитектуры без TLS-регистра (и моки без
    /// наблюдения) не обязаны поддерживать привязку. Контракт вызова —
    /// только Init-задача (до первого входа в userspace), поэтому
    /// перезапись кадра гонок с диспетчером не имеет.
    fn set_tls(&mut self, tls: usize) {
        let _ = tls;
    }

    /// Настройка регистров контекста (TASK_CTX_REGS): стартовое состояние
    /// пользовательских регистров — вход (`entry`), стек юзера
    /// (`user_stack`) и два аргумента ABI (x86-64: rdi/rsi). Ядро НЕ
    /// парсит ELF: где вход и стек — сообщает пользовательский
    /// загрузчик этим вызовом.
    ///
    /// Кадр обязан быть собран раньше (`setup_entry` шва спавна);
    /// контекст — Init (до первого входа в userspace), поэтому
    /// перезапись кадра гонок с диспетчером не имеет. Повторный вызов до
    /// старта законен — перезаписывает. По умолчанию — no-op (арх/мок
    /// без наблюдаемых регистров): TASK_START такого контекста честно
    /// отклоняется TASK_NO_REGS — поле `user_stack` записи остаётся
    /// маркером «регистры не настроены».
    fn set_user_regs(&mut self, entry: usize, user_stack: usize, arg0: usize, arg1: usize) {
        let _ = (entry, user_stack, arg0, arg1);
    }

    /// Шаг 24 (TASK_RESUME/RESUME_SET_RIP): подменить точку возобновления
    /// ОСТАНОВЛЕННОЙ фолтом задачи (Faulted). Кадр к этому моменту полный
    /// (фолт-хук сохранил юзерские регистры в запись); меняется только
    /// rip. По умолчанию — no-op (моки без наблюдаемых регистров):
    /// возобновление идёт с rip фолта.
    fn set_resume_rip(&mut self, rip: usize) {
        let _ = rip;
    }

    /// PLAN 5.3: снимок полного пользовательского кадра регистров.
    /// Для sysret-кадра (`frame_tag == 0`) rcx/r11 синтезируются из
    /// rip/rflags — так их увидит сам юзер после `syscall`. По умолчанию
    /// (моки без регистров) — нули.
    fn load_user_regs(&self) -> crate::upcall::UserRegs {
        crate::upcall::UserRegs::default()
    }

    /// PLAN 5.3: записать полный кадр и выбрать iretq-маршрут возврата
    /// (все GPR, включая rcx/r11, восстанавливаются как есть).
    fn store_user_regs(&mut self, regs: &crate::upcall::UserRegs) {
        let _ = regs;
    }

    /// Адрес области FPU-контекста юзера (И11, шаг 11): 0 — кадра нет
    /// (FPU недоступен/заглушка). Kill-путь по нему возвращает кадр
    /// пулу (scrub + free); адрес — обвязочная конвенция ядра (на x86 —
    /// HHDM-указатель).
    fn fpu_frame(&self) -> usize {
        0
    }

    /// Исполняется ли какой-то CPU на kernel-стеке задачи или пишет в
    /// её кадр. Состояние этого не говорит: задача уже Blocked, Ready
    /// или Faulted, а её CPU ещё идёт к свитчу. Пока `true`, запись
    /// нельзя ни освободить, ни отдать другому CPU. Поднимает выбор
    /// задачи, гасит `switch_to` уже со стека следующей.
    fn on_cpu(&self) -> bool {
        false
    }

    /// Снимок ПОЛЬЗОВАТЕЛЬСКОЙ половины кадра (шаг 23, донат воркера):
    /// регистры юзера, rip/rsp/rflags, fs_base и маршрут возобновления.
    /// Ядровая половина свитча (kernel_*, kstack, FPU-область) НЕ входит:
    /// задача та же, её стек и XSAVE-кадр не переезжают.
    ///
    /// Контракт: XMM/XSAVE-состояние юзера НЕ сохраняется — SysV ABI
    /// считает их caller-saved: донат-переход для вызывающего кода —
    /// граница вызова, нуждающийся сам сохраняет (компилятор — на
    /// call-site'ах).
    fn save_user_snapshot(&self) -> Self;

    /// Восстановить пользовательскую половину кадра из снимка
    /// (`SYS_IPC_WORKER_RETURN`): воркер продолжится с точки доната,
    /// rax перезапишет результатом сисколла возврата. Ядровая половина
    /// кадра не трогается (стек исполнения — тот же).
    fn restore_user_snapshot(&mut self, snapshot: &Self);

    /// Переключение: self — вытесненный кадр (сюда сохраняется состояние),
    /// next — восстанавливаемый. После вызова процессор исполняет next;
    /// вытесненная сторона продолжится ровно с этой точки, когда её
    /// свитчат обратно.
    ///
    /// # Safety
    /// Оба кадра должны принадлежать задачам этого CPU и оставаться
    /// доступными для записи до обратного свитча.
    unsafe fn switch_to(&mut self, next: &mut Self);
}

/// Сисколл-шов кадра: раскладка регистров — дело обвязки, ядро читает
/// номер/аргументы и пишет результат только через этот трейт.
pub trait SyscallFrame {
    /// Номер сисколла.
    fn syscall_number(&self) -> usize;

    /// Аргументы (6 аргументных регистров ABI x86-64); лишние — нули.
    fn syscall_args(&self) -> [usize; 6];

    /// Записать результат: значение при успехе, `-(код ошибки)` при
    /// неудаче (кодировка — syscall-слой ядра).
    fn set_syscall_result(&mut self, value: usize);

    /// Второй результат-регистр (шаг 15, IPC): бейдж принятого сообщения
    /// `IPC_RECV` едет параллельно значению (x86: rdx). По умолчанию —
    /// no-op: моки и архитектуры без второго слова не ограничены.
    ///
    /// Пишется ТОЛЬКО на успешном возврате (после этого кадр не
    /// перечитывается), поэтому затирание аргументного регистра (rdx =
    /// args[2] у x86) безопасно: рестарт-пути после записи нет.
    fn set_syscall_aux(&mut self, _badge: u64) {}
}
