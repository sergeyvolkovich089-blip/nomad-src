//! Boot-цепочка (п.2 дорожной карты): BootInfo -> SystemPager::init ->
//! ALLOCATOR -> kernel-heap -> UserFrames -> FrameTable::seed -> корневой
//! процесс через `Process::with_vm(A::vm_from_cr3(aspace_cr3))`.
//!
//! # Порядок (контракт соответствующих подсистем)
//!
//! 1. Валидация BootInfo (magic/version).
//! 2. HHDM: база — символ линкера `__hhdm_base` (договорённость: VMA ядра =
//!    LMA + HHDM_BASE), размер — верх RAM по memory map.
//! 3. Вечные резервы пейджера: образ ядра (символы линкера), bootinfo,
//!    framebuffer, DTB. Boot-стек — внутри образа ядра (.bss).
//! 4. `SystemPager::init` на Usable-регионах; `ALLOCATOR.call_once` — с этой
//!    точки жива ядерная куча (фича kernel-heap включает `PagerSource`).
//!    До этой точки аллокаций нет: слайсы bootinfo заимствуются навсегда
//!    (&'static от загрузочной памяти), не копируются.
//! 5. `UserFrames` (watermark — резерв ядра), `arch_x86::state::init`
//!    (аллокатор кадров, HHDM-вид, kernel-root от read_cr3 — донор верхней
//!    половины PML4 для `Arch::new_vm`), усыновление AS загрузчика
//!    (`claim_current`).
//! 6. Глобальные таблицы ядра: FrameTable/PoolTable/AddressSpaceTable/
//!    ProcessTable/TaskRegistry/NotificationTable (NoKick — IPI с п.4).
//! 7. GDT/TSS, IDT (#PF = fault-suppression копий), MSR_LSTAR.
//! 8. Модуль 0: `Process::with_vm(vm_from_cr3(aspace_cr3))` — таблицы модуля
//!    готов загрузчик; регистрация AS, seed сегментов (immortal), kernel-стек
//!    из пейджера, `setup_entry`, spawn + enqueue. п.3 (Core<A>) реализован:
//!    install_hook + dispatch_first — цикл диспетчера живой.
//!
//! # Паники на boot
//!
//! Отказ boot-цепочки — паника с serial-дампом: деградировать некуда,
//! молчать нельзя (конвенция ядра). До ALLOCATOR паники — только литералы
//! (кучи ещё нет, format! недоступен).

use alloc::boxed::Box;
use alloc::vec::Vec;
use system_impl::bootinfo::{BootCapBinding, BootCaps};
use core::fmt::Write as _;
use core::mem::size_of;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use ksync::Mutex;
use spin::Once;

use arch_x86::state::HhdmView;
use arch_x86::{X86_64, debug, gdt, idt, regs, syscall, usercopy};
use memory_allocator::page_manager::{ALLOCATOR, PhysSpan, SystemPager, addr::Hhdm};
use memory_allocator::user_frames::UserFrames;
use system_types::aspace::AddressSpaceTable;
use system_types::boot::BootInfo;
use system_types::capability::CapabilityData;
use system_types::capability::KernelObjectIndex;
use system_types::frames::FrameTable;
use system_types::kobject::{AddressSpaceKObj, FrameRangeKObj};
use system_types::pool::PoolTable;
use system_types::process_table::ProcessTable;
use system_types::tcb::TcbTable;
use system_types::task::{Process, Task, TaskState};
use system_types::traits::arch::Arch;
use system_types::traits::arch::TaskFrame;
use system_types::traits::irq::{
    CpuId, IrqController, IrqError, IrqId, IrqResult, LocalIntc, Polarity, TriggerMode,
};
use system_types::traits::vm::VirtualAddress;
use system_types::traits::vm::{PhysicalAddress, SystemPageAllocator};
use task_manager::notification::{NotificationTable, NotifyError};
use task_manager::ReadyQueueOps;
use task_manager::carbon_bridge::RunQueue;
use task_manager::registry::TaskRegistry;
use arch_x86::idt::PreemptFrame;

// ---------- Символы линкера (символы-значения: адрес = значение) ----------

unsafe extern "C" {
    /// База HHDM (linker.ld: `__hhdm_base = HHDM_BASE`).
    static __hhdm_base: u8;
    /// Начало образа ядра по физике (VMA - HHDM_BASE).
    static __kernel_start_phys: u8;
    /// Конец образа ядра по физике.
    static __kernel_end_phys: u8;
    /// Границы секций образа ядра (VMA) для проверки W^X/NX.
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __data_start: u8;
    static __kernel_end_virt: u8;
    /// Guard-страница под boot-стеком (размапливается на boot).
    static __boot_stack_guard: u8;
    /// Вершина boot-стека (16 КиБ в .bss).
    static __boot_stack_top: u8;
}

// ---------- Глобальные таблицы ядра ----------
//
// Per-CPU объекты живут вечно (конвенция реестра задач): statics через Once,
// инициализация один раз в kmain. Потребитель — сисколл-слой (п.3).

/// Реестр процессов.
pub static PROCS: Once<ProcessTable<X86_64>> = Once::new();

/// Реестр групп задач (шаг 22): контейнеры процессов с квотами.
/// Сиссоллы TASK_GROUP_* и точки зарядки берут его через
/// `Syscall::with_groups` (boot-цепочка ниже).
pub static TASK_GROUPS: Once<system_types::task_group::TaskGroupTable> = Once::new();
/// Реестр задач.
pub static REGISTRY: Once<TaskRegistry<X86_64>> = Once::new();
/// Очереди ожидания и привязки IRQ.
pub static NOTIFICATIONS: Once<NotificationTable<X86_64>> = Once::new();
/// Диапазоны физических кадров.
pub static FRAMES: Once<FrameTable> = Once::new();
/// Квоты пулов.
pub static POOLS: Once<PoolTable> = Once::new();
/// Реестр адресных пространств.
pub static SPACES: Once<AddressSpaceTable> = Once::new();
/// Реестр TCB (шаг 20): программы — контейнеры планировочных контекстов
/// (`TASK_CREATE`/`TASK_CTX_CREATE`); как SPACES — глобальное состояние,
/// сисколл-слой получает его от диспетчера (`Syscall::with_tcbs`).
pub static TCBS: Once<TcbTable> = Once::new();
/// Unmap-реестр производных отображений (шаг 14, план §3.3):
/// `MEM_MAP` пишет места, ревокация диапазона — sweep из ЖИВЫХ vspace,
/// kill-каскад роняет ведро умершего AS (`forget_space`).
pub static UNMAP: Once<system_types::unmap::UnmapRegistry> = Once::new();
/// Реестр IPC-каналов (шаг 15): транспорт nipc (кольцо Вьюкова),
/// парковка — очереди нотификаций планировщика.
pub static CHANNELS: Once<system_types::channel::ChannelTable> = Once::new();
/// DMA-подсистема: устройства, мапы, шов к IOMMU (None — VT-d нет).
pub static DMA: Once<system_impl::dma::DmaState> = Once::new();
/// Пользовательский пул кадров (системный аллокатор кадров сисколлов).
pub static USER_FRAMES: Once<UserFrames> = Once::new();
/// Ready-очереди: per-CPU `RunQueue` за Mutex (общие арена+L1 кластера
/// carbon — shed/steal между CPU; см. carbon_bridge). Индекс = cpu_id.
pub static QUEUES: Once<Vec<Mutex<RunQueue>>> = Once::new();

/// Число CPU (из bootinfo; фиксируется при init QUEUES).
pub static CPU_COUNT: AtomicUsize = AtomicUsize::new(1);

/// Очередь CPU `cpu` (для будильника — enqueue пробуждённых).
pub fn queue_of(cpu: CpuId) -> &'static Mutex<RunQueue> {
    let qs = QUEUES.get().expect("очереди не инициализированы");
    &qs[cpu.as_u32() as usize]
}

/// Вершина idle-стека CPU: BSP — boot-стек, AP — аллоцированный
/// (16 КиБ из пейджера, HHDM).
pub fn idle_stack_of(cpu: CpuId) -> usize {
    if cpu.as_u32() == 0 {
        return boot_stack_top();
    }
    IDLE_STACKS.get()
        .and_then(|v| v.get(cpu.as_u32() as usize).copied())
        .unwrap_or(boot_stack_top())
}

/// Idle-стеки AP (вершины; индекс = cpu_id; [0] не используется).
static IDLE_STACKS: Once<Vec<usize>> = Once::new();

/// Периодический тик планировщика, нс (1 мс): списание бюджетов,
/// fair-ключи, shed/steal-решения carbon. Дедлайны будильников
/// перекрывают очередной тик (rearm = min(тик, будильник)).
pub const TICK_NS: i64 = 1_000_000;

/// Шлюз SMP: AP, поднятые загрузчиком (trampoline + SIPI — modules/smp
/// загрузчика), крутятся в ap_park до готовности BSP. BSP открывает шлюз
/// после полной инициализации (Release); AP догоняют per-CPU init (п.18).
pub static SMP_GATE: AtomicUsize = AtomicUsize::new(0);

/// MMIO-база LAPIC (общая физическая; каждый CPU видит свои регистры).
/// Заполняется kmain при apic::init; AP читают для init_for_cpu.
pub static LAPIC_MMIO: AtomicU64 = AtomicU64::new(0);

const CPU0: CpuId = CpuId::new(0);

/// Запись задачи с нашим Context обязана влезать в slab-плитку реестра
/// (RECORD_SLAB_BYTES = 4096, >= 2 записи на плитку): ловится на
/// компиляции, а не паникой на первом spawn.
const _: () = assert!(
    core::mem::size_of::<task_manager::registry::TaskRecord<X86_64>>() <= 2048,
    "TaskRecord<X86_64> раздул slab-плитку реестра задач"
);

// ---------- Вечные резервы пейджера ----------

/// Резервы заполняются до SystemPager::init (boot однопоточен на BSP,
/// прерывания выключены).
static mut RESERVED_SPANS: [PhysSpan; 16] = [PhysSpan::new(0, 0); 16];

// ---------- Точка входа ----------

/// Эпоха запуска ядра в тиках TSC (U4): пишется первым делом в kmain,
/// читается сисколлом `TIME_BOOT`. До записи — 0, т.е. «запуск сейчас»:
/// запрос между входом и записью честно получает ноль прошедшего
/// времени, а не мусор чужой шкалы.
static BOOT_EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn boot_epoch() -> u64 {
    BOOT_EPOCH.load(core::sync::atomic::Ordering::Relaxed)
}

/// BSP-вход. Контракт загрузчика — см. main.rs. Не возвращает.
///
/// # Safety
/// `bootinfo` — валидный указатель на BootInfo от загрузчика (rdi на
/// `__kstart`): живёт вечно, массивы внутри валидны. Вызывается только из
/// naked-входа `__kstart` (sym-ссылка), до любого параллельного старта.
pub unsafe fn kmain(bootinfo: *const BootInfo) -> ! {
    // U4: эпоха запуска — до всего остального, чтобы «время с загрузки»
    // включало и собственно загрузку (TSC на входе обычно не ноль).
    BOOT_EPOCH.store(arch_x86::regs::read_tsc(), core::sync::atomic::Ordering::Relaxed);
    debug::SERIAL.init();
    say("nomad kernel: boot");

    // 1. Валидация протокола.
    let bi: &'static BootInfo = unsafe { &*bootinfo };
    if bi.validate().is_err() {
        fatal("PANIC: bootinfo: протокол отклонён (magic/version)");
    }
    // SAFETY: заголовок валиден; массивы — контракт загрузчика.
    let regions: &'static [system_types::boot::MemoryRegion] = unsafe { bi.regions() };
    // SAFETY: см. regions.
    let cpus = unsafe { bi.cpus() };
    // SAFETY: см. regions.
    let modules = unsafe { bi.modules() };
    // Логический CPU → APIC ID: до первого IPI.
    arch_x86::apic::set_apic_ids(cpus.iter().map(|c| c.apic_id as u32));
    // Экран — с этой строки: дальше любая остановка видна без кабеля.
    // SAFETY: загрузчик отображает буфер GOP в HHDM (pipeline, шаг 7).
    unsafe { crate::panic_screen::init_early(&bi.framebuffer, addr_of(&raw const __hhdm_base)) };
    say("nomad kernel: bootinfo ok (magic/version)");

    if bi.source.gpt_partition_guid().is_some() {
        say("nomad kernel: GPT boot partition identified");
    }
    // 2. HHDM: база из линкера, размер — верх RAM (Usable+Reserved; MMIO —
    //    не память).
    let hhdm_base = addr_of(&raw const __hhdm_base);
    let ram_top = regions
        .iter()
        .filter(|r| r.kind != system_types::boot::REGION_MMIO)
        .map(|r| r.base as usize + ((r.pages as usize) << 12))
        .max()
        .unwrap_or(0);
    if ram_top == 0 {
        fatal("PANIC: bootinfo: нет RAM-регионов");
    }
    let hhdm = Hhdm::new(hhdm_base, ram_top);
    let hhdm_view = HhdmView::new(hhdm_base);

    // 3. Вечные резервы пейджера.
    let mut n = 0usize;
    {
        // SAFETY: static mut, boot однопоточен на BSP, прерываний нет
        // (&raw mut — без autoref, поэтому без unsafe).
        let spans = &raw mut RESERVED_SPANS;
        let mut push = |start: usize, end: usize| unsafe {
            if end > start {
                // Переполнение — fatal (аудит P2-2): молча пропущенный
                // спан отдаёт живую память в пул ядра.
                if n >= (*spans).len() {
                    fatal("PANIC: reserved-spans переполнены (>=16)");
                }
                (*spans)[n] = PhysSpan::new(start, end);
                n += 1;
            }
        };
        push(
            addr_of(&raw const __kernel_start_phys),
            addr_of(&raw const __kernel_end_phys),
        );
        // Bootinfo: физадрес восстановим, если bootinfo лежит в HHDM-окне;
        // иначе загрузчик обязан пометить его REGION_RESERVED.
        if let Some(phys) = hhdm.phys_of(bootinfo as usize) {
            push(phys, phys + size_of::<BootInfo>());
        }
        // Framebuffer: с запасом в 2 байта/пиксель (bpp обычно <= 32).
        if bi.framebuffer.phys != 0 {
            let bytes =
                (bi.framebuffer.stride * bi.framebuffer.height * 2).max(bi.framebuffer.stride);
            let fb_pages = (bytes >> 12) + 1;
            push(
                bi.framebuffer.phys as usize,
                bi.framebuffer.phys as usize + (fb_pages << 12) as usize,
            );
        }
        if bi.dtb_phys != 0 && bi.dtb_pages != 0 {
            push(
                bi.dtb_phys as usize,
                bi.dtb_phys as usize + (bi.dtb_pages << 12) as usize,
            );
        }
        // v5: boot pack — буфер прошивки, init получает его капом
        // (BOOT_CAP_PACK); вне пула независимо от пометок загрузчика.
        if bi.pack_phys != 0 && bi.pack_len != 0 {
            let start = bi.pack_phys as usize & !0xFFF;
            let end = (bi.pack_phys as usize + bi.pack_len as usize + 0xFFF) & !0xFFF;
            push(start, end);
        }
        // Сегменты модулей: код/данные начального userspace вне пула
        // независимо от пометок загрузчика (аудит P1-3) — иначе heap/
        // kernel-стек/UserFrames затирают код модуля 0 на первом boot.
        // SAFETY: массивы модулей — контракт загрузчика (живы навсегда).
        for m in modules {
            for seg in unsafe { BootInfo::segments(m) } {
                push(
                    seg.phys as usize,
                    seg.phys as usize + ((seg.pages as usize) << 12),
                );
            }
        }
    }
    // SAFETY: массив в static mut; пейджер держит его &'static до конца.
    let reserved = unsafe { &mut RESERVED_SPANS[..n] };

    // 4. Пейджер и ядерная куча.
    let core_count = cpus.len().max(1);
    let pager = match SystemPager::init(regions, core_count, hhdm, reserved) {
        Ok(p) => p,
        Err(e) => {
            let mut sink = debug::SerialSink;
            let _ = writeln!(sink, "PANIC: SystemPager::init: {e:?}");
            fatal("PANIC: SystemPager::init отказал")
        }
    };
    ALLOCATOR.call_once(|| pager);
    say("nomad kernel: SystemPager ok, heap live");
    // Дымовая проверка кучи (kernel-heap: PagerSource над ALLOCATOR).
    let smoke = Vec::from([0u8; 64]);
    debug_assert_eq!(smoke.len(), 64);
    drop(smoke);

    // 5. Пользовательский пул кадров (watermark — резерв ядра) и arch-state.
    let pager = ALLOCATOR
        .get()
        .expect("ALLOCATOR только что инициализирован");
    let watermark = (pager.total_frames() / 8).max(1024);
    USER_FRAMES.call_once(|| UserFrames::new(pager, watermark));
    let uf = USER_FRAMES
        .get()
        .expect("USER_FRAMES только что инициализирован");
    let kernel_root = regs::read_cr3();
    arch_x86::state::init(uf as &dyn SystemPageAllocator, hhdm_view, kernel_root);
    let _kernel_vm = X86_64::claim_current(kernel_root); // усыновление AS
    say("nomad kernel: arch state ok (kernel root adopted)");

    // 5.5 FPU юзера (И11, шаг 11): XSAVE/FXSAVE по CPUID (AP повторят
    // per-CPU часть CR4/XCR0 в ap_init). Без XSAVE/FXSR — режим off:
    // кадры не выдаются, юзерский FPU-код умирает по фолт-контракту.
    let _fpu_mode = arch_x86::fpu::init_cpu();
    // 5.6 Харденинг CPU: SMEP/SMAP/UMIP (AP повторяют в ap_init).
    let cpu_guard = arch_x86::harden::init_cpu();
    say(&alloc::format!("nomad kernel: cpu guard {}", arch_x86::harden::describe(cpu_guard)));
    // 5.7 Проверка W^X/NX образа ядра + guard-страница под boot-стеком +
    // арена kernel-стеков с guard-страницами под каждым стеком задачи.
    verify_kernel_wx_nx(kernel_root as u64, hhdm_base);
    let mod_cr3s: alloc::vec::Vec<u64> = modules.iter().map(|m| m.aspace_cr3).collect();
    if crate::spawn::init_kstack_arena(kernel_root as u64, &mod_cr3s) {
        say("nomad kernel: kstack guard arena ok");
    }
    say(&alloc::format!(
        "nomad kernel: fpu {} (кадр {} Б, xcr0={:#x})",
        arch_x86::fpu::describe(),
        arch_x86::fpu::area_bytes(),
        arch_x86::fpu::components()
    ));

    // 6. Глобальные таблицы ядра.
    FRAMES.call_once(|| FrameTable::new(4096));
    POOLS.call_once(|| PoolTable::new(256));
    SPACES.call_once(|| AddressSpaceTable::new(1024));
    // Шаг 20: программы (TCB) для task-группы — как AS, монотонные
    // индексы, квоты не нужны (контейнер — не ресурс).
    TCBS.call_once(|| TcbTable::new(1024));
    // Шаг 22: группы задач. Корневая группа заводится ЗДЕСЬ (create(None)
    // без сисколла: безродительские группы — привилегия boot); init — её
    // член и держатель root-капа: дальше init строит подгруппы сервисов и
    // раздаёт их капы загрузчикам (mint с сужением, план 3.3).
    TASK_GROUPS.call_once(|| system_types::task_group::TaskGroupTable::new(256));
    let root_group = TASK_GROUPS
        .get()
        .unwrap()
        .create(None)
        .unwrap_or_else(|e| fatal_err("PANIC: корневая группа задач: ", &e));
    UNMAP.call_once(|| system_types::unmap::UnmapRegistry::new());
    // 6.5. Сток пользовательского лога (SYS_LOG, PORT.md пробел №1):
    // строки серверов — в тот же serial, что и boot-лог ядра. Ставится
    // БЕЗУСЛОВНО и до первого спавна: TRACE ядра ставится только в ветке
    // с IOMMU, а лог обязан работать на любой машине.
    system_impl::LOG_SINK.call_once(|| trace);
    // Полигон 2026-12-06 (klsm kernel-diag): ранний детект порчи
    // REGISTRY-слота EBR (мусор в слоте фолит ядро в try_advance).
    // Хук печатает слот/указатель/len ДО фолта — масштаб порчи виден.
    {
        fn diag_corrupt_slot(a: usize, b: usize, c: usize) {
            // Различаем профили: b — мусор (<страницы) = CORRUPT,
            // иначе это канарейка flip (prev→next) = FLIP.
            let tag = if b < 0x1000 { "CORRUPT" } else { "FLIP" };
            crate::boot::trace(&alloc::format!(
                "klsm: {tag} SLOT i={a} raw={b:#x} len={c}"
            ));
        }
        let _ = klsm::ebr::DIAG_CORRUPT_SLOT.compare_exchange(
            0,
            diag_corrupt_slot as *const () as usize,
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
        );
    }
    CHANNELS.call_once(|| system_types::channel::ChannelTable::new(1024));
    PROCS.call_once(|| {
        let t = ProcessTable::new(256);
        match TASK_GROUPS.get() {
            // Рост кап-таблиц из бюджета памяти групп (правка 2026-12-08).
            Some(g) => t.with_cap_budget(g),
            None => t,
        }
    });
    REGISTRY.call_once(|| TaskRegistry::new(core_count, 4096));
    // IRQ-линии: v3 — GSI-пространство таблицы ресурсов (q35: 0..23+);
    // было 16 — сид-капы RES_IRQ гасились выше 15. Шаг 25: + домен
    // MSI-линий (64..160) — привязки IRQ_BIND видят обе полосы.
    NOTIFICATIONS.call_once(|| {
        NotificationTable::new_with_task_limit(
            core_count,
            256,
            64,
            (system_types::traits::irq::MSI_IRQ_BASE + system_types::traits::irq::MSI_IRQ_COUNT)
                as usize,
            4096, // same limit as TaskRegistry above
            Box::new(LapicKick),
        )
    });
    // carbon-планировщик: частота для списания бюджетов (кГц) — the
    // measured TSC rate (2026-12-09; budgets are TSC cycles). It was a
    // fixed 2 GHz. The LAPIC calibration below reuses the same value.
    // Кластер ОБЩИЙ (арена + L1 + доска advisor'а): shed/steal между
    // всеми CPU; каждому CPU — свой RunQueue за Mutex.
    let tsc_hz = arch_x86::apic::tsc_hz_estimate();
    arch_x86::apic::TSC_HZ.store(tsc_hz, Ordering::Release);
    let cpu_khz: u32 = (tsc_hz / 1000).min(u32::MAX as u64) as u32;
    CPU_COUNT.store(core_count, Ordering::Release);
    // Шаг 15: число CPU для TLB-shootdown (IPI-маска/барьер). BSP в
    // online-маске с рождения (статик); каждый AP — см. ap_init (5.5).
    arch_x86::tlb::set_cpu_count(core_count);
    // Шаг 15: барьер shootdown — шов сисколл-слоя (после отпускания
    // локов mem_unmap/ревокации). Трасса — только при живом запросе
    // (смоук-маркер полигона: «_broadcast + AP applied_).
    system_impl::SHOOTDOWN.call_once(|| system_impl::ShootdownSeam {
        epoch: arch_x86::tlb::requested_epoch,
        confirmed: arch_x86::tlb::confirmed,
        barrier: || {
            let epoch = arch_x86::tlb::requested_epoch();
            let online = arch_x86::tlb::online_count();
            let sent = arch_x86::apic::IPI_SENT.load(core::sync::atomic::Ordering::Acquire);
            if cfg!(feature = "syscall-trace") {
                let stamps = arch_x86::tlb::applied_dump();
                crate::boot::trace(&alloc::format!(
                    "tlb: barrier enter (epoch={epoch}, online={online}, stamps={stamps:?}, ipi_sent={sent})"
                ));
            }
            let done = arch_x86::tlb::shootdown_barrier();
            // A timeout is always reported; a clean barrier only traced.
            if epoch != 0 && (!done || cfg!(feature = "syscall-trace")) {
                // Таймаут — не «ok»: зависящие кадры уходят в карантин до
                // подтверждения поколения (`FrameTable::release_after`).
                let verdict = if done { "ok" } else { "TIMEOUT" };
                crate::boot::trace(&alloc::format!(
                    "tlb: shootdown barrier {verdict} (epoch={epoch}, cpus={online}, stamps={:?}, ipi_sent={sent}, timeouts={})",
                    arch_x86::tlb::applied_dump(),
                    arch_x86::tlb::barrier_timeouts()
                ));
            }
            done
        },
    });
    // Правка 2026-12-07: ожидание ядерного спин-лока — точка
    // обслуживания shootdown (ядро крутится с IF=0 и IPI не примет).
    // Хук сам проверяет готовность per-CPU блока, поэтому ставится до
    // percpu::init и до старта AP.
    ksync::set_relax_hook(arch_x86::tlb::service_pending);
    {
        let mut qs: Vec<Mutex<RunQueue>> = Vec::new();
        let (mut rq0, _cluster) = RunQueue::new_shared(0, cpu_khz);
        rq0.bind_registry(4096);
        qs.push(Mutex::new(*rq0));
        for cpu in 1..core_count {
            let cluster = qs[0].lock().cluster();
            let mut rq = RunQueue::new_in_cluster(cluster, cpu as u8, cpu_khz);
            rq.bind_registry(4096);
            qs.push(Mutex::new(*rq));
        }
        QUEUES.call_once(|| qs);
    }
    // idle-стеки AP: 16 КиБ из пейджера на CPU (вершина = HHDM-адрес).
    {
        let pager = ALLOCATOR.get().unwrap();
        let mut stacks: Vec<usize> = Vec::new();
        stacks.push(0); // [0]: BSP — boot-стек (idle_stack_of)
        for _ in 1..core_count {
            let ks = pager
                .alloc_frames(4)
                .unwrap_or_else(|e| fatal_err("PANIC: idle-стек AP: ", &e));
            let top = (pager.virt(ks.phys()) as usize) + (4 << 12);
            stacks.push(top);
        }
        IDLE_STACKS.call_once(|| stacks);
    }
    say("nomad kernel: kernel tables ok (carbon cluster shared)");

    // 6.4 PAT (memory types): before the first user mapping and before
    //     the APs start, so every PTE that names WC means it everywhere.
    // SAFETY: BSP, interrupts off, boot.
    if unsafe { arch_x86::pat::init_cpu(true) } {
        say("nomad kernel: pat: write-combining on (entry 1)");
    } else {
        say("nomad kernel: pat: unavailable, write-combining maps uncached");
    }

    // 6.5 per-CPU блок CPU0 (GS): до GDT/TSS (set_rsp0 пишет TSS по
    // GS-номеру) и до первого пользовательского контекста.
    let cpu0_block = arch_x86::percpu::init(0);
    // SAFETY: GS-базу грузим до включения прерываний и входа в user;
    // блок вечен (static).
    unsafe { regs::load_gs_base(cpu0_block as *const _ as usize) };

    // 6.6 PCID (2026-12-09): an address-space switch keeps the TLB of
    //     recently run spaces. Per-CPU block first (slots are per CPU),
    //     before any user address space is loaded.
    // SAFETY: BSP, interrupts off, kernel root loaded.
    unsafe { arch_x86::pcid::init_cpu(true, true) };
    say(&alloc::format!("nomad kernel: tlb: {}", arch_x86::pcid::describe()));

    // 7. GDT/TSS, IDT, syscall-вход.
    gdt::init(boot_stack_top());
    // TSS CPU0 в per-CPU наборе (set_rsp0 адресует по GS):
    // до первого dispatch rsp0 = boot-стек (idle-континуация BSP).
    // SAFETY: CPU0, единственный вызов (boot).
    arch_x86::gdt::init_ap(0, boot_stack_top());
    idt::init();
    syscall::enable_syscalls();
    let _ = usercopy::USER_COPY;
    say("nomad kernel: gdt/idt/lstar ok");

    // 7.5. IOMMU: DMAR по RSDP из BootInfo -> VT-d юниты (root/context/
    // QI/IR-таблицы, TE+IRE). Нет IOMMU — фатал (без него
    // драйверам недоступен DMA); отказ init'а — тоже фатал: VT-d
    // наполовину не бывает (устройства за необученным IOMMU молча
    // теряют DMA, а это хуже паники на boot). Окно ECAM — из видовой
    // записи BADGE_ECAM: гейт DEVICE_REGISTER (п.12). Таблица
    // «логический CPU → APIC ID» (шаг 25: маршрутизация MSI в
    // IRTE/redirect-записях ждёт ФИЗИЧЕСКИЙ APIC ID).
    let apic_ids: alloc::vec::Vec<u64> = cpus.iter().map(|c| c.apic_id).collect();
    let mut platform = unsafe { bi.resources() }.to_vec();
    if !platform.iter().any(|d| d.badge == system_types::boot::badge::ECAM as u64) {
        if let Some(bytes) = unsafe { crate::dma::find_table(bi.acpi_rsdp, hhdm_view, b"MCFG") } {
            match system_types::pcie::mcfg_window(bytes) {
                Ok(Some(window)) => platform.push(window),
                Ok(None) => {},
                Err(error) => fatal(error),
            }
        }
    }
    let platform: &'static [system_types::boot::ResDesc] = alloc::boxed::Box::leak(platform.into_boxed_slice());
    RES_TABLE.call_once(|| platform);
    // Экран паники (этап 2): HHDM-псевдоним GOP-буфера → WC, пока AP на
    // шлюзе и userspace ещё не отображал буфер.
    match crate::panic_screen::init(platform) {
        Some(g) => say(&alloc::format!(
            "nomad kernel: экран паники: {}x{} шаг={} формат={}",
            g.width, g.height, g.pitch, g.format
        )),
        None => say("nomad kernel: экран паники недоступен (нет RES_FB с геометрией или HHDM-псевдонима)"),
    }
    let ecam = ecam_window(platform);
    if let Some(w) = &ecam {
        let msg = alloc::format!(
            "nomad kernel: ecam окно: base={:#x} шин=[{}..{}]",
            w.base,
            w.bus_lo,
            w.bus_hi
        );
        say(&msg);
    }
    // RESOURCE_CLAIM refuses whatever is not device memory; the kernel's own
    // devices (IOMMU units) look like device memory, so they are listed as
    // reserved. Whoever programs an IOMMU is not isolated by it.
    let mut claimable = regions.to_vec();
    claimable.extend(crate::dma::unit_pages(bi.acpi_rsdp, hhdm_view).into_iter().map(|(base, pages)| {
        system_types::boot::MemoryRegion { base, pages, kind: system_types::boot::REGION_RESERVED }
    }));
    PHYSICAL_REGIONS.call_once(|| alloc::boxed::Box::leak(claimable.into_boxed_slice()));
    match crate::dma::init(
        bi.acpi_rsdp,
        USER_FRAMES.get().unwrap() as &dyn SystemPageAllocator,
        hhdm_view,
        ecam,
        apic_ids,
    ) {
        Ok((state, desc)) => {
            // Точка трассировки DMA-сисколлов: serial-смоук (диагностика
            // полевых испытаний IOMMU; убирается со стабильным IRQ-путём).
            system_impl::TRACE.call_once(|| |what: &str| {
                trace(&alloc::format!("dma: {what}"));
            });
            arch_x86::iommu::set_trace_sink(|what: &str| {
                trace(&alloc::format!("vtd: {what}"));
            });
            DMA.call_once(|| state);
            let msg = alloc::format!("nomad kernel: iommu ok: {desc}");
            say(&msg);
        }
        Err(e) => {
            let msg = alloc::format!("PANIC: {e}");
            say(&msg);
            fatal(&msg);
        }
    }

    // 8. Корневой процесс из модуля 0.
    if modules.is_empty() {
        say("nomad kernel: модулей нет — userspace нечем запускать (halt)");
        idle_halt();
    }
    let m0 = &modules[0];
    if m0.aspace_cr3 == 0 || m0.aspace_cr3 & 0xFFF != 0 {
        fatal("PANIC: модуль 0: aspace_cr3 кривой");
    }
    let vm = X86_64::vm_from_cr3(m0.aspace_cr3 as usize);
    // Шаг 22: init — член корневой группы (как все процессы юзерспейса
    // через AS_CREATE; заряд PROCS — ниже, симметрично конвейеру).
    let pid = PROCS
        .get()
        .unwrap()
        .create(Process::with_vm_and_group(vm, root_group))
        .unwrap_or_else(|e| fatal_err("PANIC: корневой процесс: ", &e));
    if let Err(e) = TASK_GROUPS.get().unwrap().charge(
        root_group,
        system_types::task_group::TG_QUOTA_PROCS,
        1,
    ) {
        fatal_err("PANIC: заряд PROCS корневой группы: ", &e);
    }
    // v3/п.20: init — кассир раздачи; его таблицы капов шире дефолта
    // (сид-капы всей BootResourceTable + стартовые ссылки).
    if let Err(e) = PROCS.get().unwrap().with_process(pid, |p| {
        p.set_cap_quota(INIT_CAP_QUOTA)
    }) {
        fatal_err("PANIC: квота init: ", &e);
    }

    // Seed-капы по таблице ресурсов v3 (п.19): вместо зашитого BDF —
    // цикл по ResDesc. Владелец чеканки — init (план 4.6: «init получает
    // не замапленные регионы, а КАПЫ»); RES_MMIO → FrameRange (immortal,
    // cache-атрибут из дескриптора), RES_IRQ → IRQKObj, RES_IOPORT →
    // IOPortKObj, RES_FB → FrameRange; DeviceKObj по BDF при IOMMU
    // (регистрация в DeviceTable — как прежде). Видовые записи получают
    // ссылку с бейджем вида («бейдж = номер вида», план 4.1).
    let mut boot_caps = Vec::new();
    let res_seeded = seed_resource_caps(pid, bi, &mut boot_caps);

    // Шаг 22: root-кап корневой группы — init'у (владелец чеканки, как у
    // сид-капов): init строит подгруппы сервисов и раздаёт их капы
    // загрузчикам. Право WRITE — полное управление деревом групп.
    seed_boot_cap::<system_types::kobject::TaskGroupKObj>(
        pid,
        &mut boot_caps,
        [system_impl::abi::BOOT_CAP_ROOT_GROUP, 0, 0, 0],
        root_group,
    );

    // AS-кап владельца: сисколлы MEM_MAP резолвят через AddressSpaceTable.
    let space_oid = SPACES
        .get()
        .unwrap()
        .register(pid)
        .unwrap_or_else(|e| fatal_err("PANIC: AddressSpaceTable: ", &e));
    seed_boot_cap::<AddressSpaceKObj>(
        pid,
        &mut boot_caps,
        [system_impl::abi::BOOT_CAP_SELF_AS, 0, 0, 0],
        space_oid,
    );

    // Пул памяти модуля 0 (PORT.md пробел №5): init — кассир раздачи, его
    // пул один на всё userspace-дерево (детям он минтит REF с ALLOC).
    // Бюджет — весь доступный пользовательский пул кадров (резерв ядра
    // уже вычтен watermark'ом в UserFrames): пул только УЧИТЫВАЕТ
    // страницы, кадры по-прежнему выдаёт аллокатор, так что настоящий
    // отказ по памяти остаётся честным, а искусственного дефицита нет.
    let pool_oid = POOLS
        .get()
        .unwrap()
        .create(uf.available(), system_types::frames::MAX_ORDER)
        .unwrap_or_else(|e| fatal_err("PANIC: пул модуля 0: ", &e));
    seed_boot_cap::<system_types::kobject::MemoryPoolKObj>(
        pid,
        &mut boot_caps,
        [system_impl::abi::BOOT_CAP_ROOT_POOL, 0, 0, 0],
        pool_oid,
    );
    // v5: boot pack — образы серверов, их страницы фактов и план
    // загрузки одним регионом (загрузчик проверил раскладку,
    // core/bootpak.zig). init — единственный читатель: кап владельца на
    // immortal-диапазон, как сегменты модуля 0. Нет пака — нет капа,
    // init скажет об этом сам.
    if bi.pack_phys != 0 && bi.pack_len != 0 {
        if bi.pack_phys & 0xFFF != 0 {
            fatal("PANIC: boot pack не выровнен на страницу");
        }
        let pages = (bi.pack_len as usize).div_ceil(4096);
        let oid = FRAMES
            .get()
            .unwrap()
            .seed(PhysicalAddress::new(bi.pack_phys as usize), pages)
            .unwrap_or_else(|e| fatal_err("PANIC: seed boot pack: ", &e));
        seed_boot_cap::<FrameRangeKObj>(
            pid,
            &mut boot_caps,
            [system_impl::abi::BOOT_CAP_PACK, 0, 0, 0],
            oid,
        );
        say("nomad kernel: boot pack seeded");
    }
    // The log ring: serial's twin in memory, for machines without a cable.
    {
        const LOG_ORDER: usize = 7; // 128 pages: a header and 508 KiB of text
        let alloc = USER_FRAMES.get().unwrap() as &dyn SystemPageAllocator;
        if let Ok(phys) = alloc.alloc_range(LOG_ORDER) {
            let pages = 1usize << LOG_ORDER;
            // SAFETY: a fresh range the HHDM covers; zeroed before use.
            unsafe {
                let ptr = hhdm_view.ptr(phys.as_usize());
                core::ptr::write_bytes(ptr, 0, pages * 4096);
                arch_x86::klog::attach(ptr as usize, pages);
            }
            if let Ok(oid) = FRAMES.get().unwrap().seed(phys, pages) {
                seed_boot_cap::<FrameRangeKObj>(
                    pid,
                    &mut boot_caps,
                    [system_impl::abi::BOOT_CAP_LOG, 0, 0, 0],
                    oid,
                );
                say("nomad kernel: log ring seeded");
            }
        }
    }
    BOOT_CAPS.call_once(|| BootCaps {
        owner: pid,
        entries: boot_caps,
    });

    // Seed сегментов: память модуля — immortal-диапазоны (не из пула);
    // капы — владельческая запись корневого процесса.
    // SAFETY: segments_ptr валиден (контракт загрузчика).
    let segments = unsafe { BootInfo::segments(m0) };
    let mut seeded = 0usize;
    for seg in segments {
        let oid = FRAMES
            .get()
            .unwrap()
            .seed(PhysicalAddress::new(seg.phys as usize), seg.pages as usize)
            .unwrap_or_else(|e| fatal_err("PANIC: seed сегмента: ", &e));
        if let Err(e) = PROCS.get().unwrap().with_process(pid, |p| {
            p.insert_owned::<FrameRangeKObj>(CapabilityData::new(oid))
        }) {
            fatal_err("PANIC: кап сегмента: ", &e);
        }
        seeded += 1;
    }

    // Задача модуля 0: kernel-стек из пейджера (16 КиБ, с guard-страницей).
    let ks = pager
        .alloc_frames(4)
        .unwrap_or_else(|e| fatal_err("PANIC: kernel-стек: ", &e));
    let ks_top = crate::spawn::alloc_guarded_kstack(ks.phys())
        .unwrap_or_else(|| (pager.virt(ks.phys()) as usize) + (4 << 12));
    // XSAVE-кадр юзера (И11, шаг 11): 4К-выровненный обнулённый блок из
    // пейджера (порядок по размеру кадра; XRSTOR из чистого кадра =
    // init-состояние — см. arch_x86::fpu). Пейджер выдаёт кадры как есть —
    // обнуляем сами (CWE-226: никаких чужих данных).
    let fpu_vma = if arch_x86::fpu::enabled() {
        let order = arch_x86::fpu::frame_order() as u8;
        let frames = 1usize << order;
        let fa = pager
            .alloc_frames(frames)
            .unwrap_or_else(|e| fatal_err("PANIC: XSAVE-кадр: ", &e));
        let vma = pager.virt(fa.phys()) as usize;
        // SAFETY: блок только что снят с пейджера, покрыт HHDM и никому
        // не выдан; выровнен на размер блока (≥64Б — требование xsave).
        unsafe { core::ptr::write_bytes(vma as *mut u8, 0, frames << 12) };
        vma
    } else {
        0
    };
    let entry = m0.entry as usize;
    let user_stack = m0.user_stack as usize;
    let prio = m0.priority as usize;
    let task = Task {
        owner: pid,
        state: TaskState::Init,
        kernel_stack: VirtualAddress::new(ks_top),
        user_stack: VirtualAddress::new(user_stack),
        tls: VirtualAddress::new(0),
        wake_result: 0,
        kill_pending: false,
        recall_pending: false,
        fault_addr: 0,
        fault_rip: 0,
        death_word: 0,
        death_bind: None,
        fault_bind: None,
        restart_syscall: false,
        intr_pending: false,
        upcall: system_types::upcall::UpcallCfg { entry: 0, alt_base: 0, alt_len: 0 },
        kick_pending: false,
        upcall_blocked: false,
        donations: system_types::task::DonationStack::new(),
        ctx: arch_x86::Context::default(),
    };
    let tid = REGISTRY
        .get()
        .unwrap()
        .spawn(CPU0, task, prio)
        .unwrap_or_else(|e| fatal_err("PANIC: spawn задачи: ", &e));
    // п.7: счётчик живых задач процесса — точка spawn'а ОБЯЗАНА
    // инкрементить (последний dec на kill-пути разбирает процесс).
    if let Err(e) = PROCS.get().unwrap().with_process(pid, |p| p.tasks_inc()) {
        fatal_err("PANIC: инкремент задач процесса: ", &e);
    }
    // Стартовый кадр и kernel-стек в ctx записи реестра (до enqueue).
    if let Err(e) = REGISTRY.get().unwrap().with_task_mut(CPU0, tid, |rec| {
        rec.task.ctx.setup_entry(entry, user_stack, 0);
        rec.task.ctx.set_kernel_stack(ks_top);
        if fpu_vma != 0 {
            rec.task.ctx.set_fpu_area(fpu_vma);
        }
    }) {
        fatal_err("PANIC: setup_entry: ", &e);
    }
    if let Err(e) = queue_of(CPU0)
        .lock()
        .enqueue_task(REGISTRY.get().unwrap(), CPU0, tid)
    {
        fatal_err("PANIC: enqueue задачи: ", &e);
    }

    let mut sink = debug::SerialSink;
    let _ = writeln!(
        sink,
        "nomad kernel: root process ok: entry={entry:#x} prio={prio} segs={seeded} res_caps={res_seeded} user_frames={} cpus={core_count}",
        uf.available()
    );

    // ---- п.4/п.6/п.8: прерывания, фолт-контракт, таймер ----

    // Фолт-хук (п.6): юзерский fault — kill задачи, не паника ядра.
    arch_x86::idt::set_fault_hook(on_user_fault);
    arch_x86::idt::set_demand_hook(crate::dispatcher::demand_commit);

    // IRQ-диспетчер: таблица векторов (до первого прерывания).
    arch_x86::irq::init();

    // LAPIC: EOI/IPI/таймер. База — из bootinfo (MADT загрузчика).
    // Таймер-вектор: TIMER_VECTOR (0x40, регистрируется ниже).
    let _lapic = arch_x86::apic::init(
        bi.lapic_mmio,
        hhdm_view,
        arch_x86::irq::TIMER_VECTOR,
        USER_FRAMES.get().unwrap() as &dyn SystemPageAllocator,
    );
    // Публикация базы для AP (init_for_cpu читает LAPIC_MMIO): до открытия
    // SMP-шлюза. Полигон 2026-12-02 (шаг-15, находка): базы НЕ БЫЛО — AP
    // поднимали LAPIC по 0 → все MM-записи уходили в HHDM-страницу 0
    // (RAM): readback своих же записей «работал», но настоящий LAPIC
    // оставался выключенным (SIVR-бит 8 не доезжал) — IPI копились в
    // IRR навсегда, bus_hz=0, таймер не тикал.
    LAPIC_MMIO.store(bi.lapic_mmio, Ordering::Release);
    // IO-APIC: линии маскируются (program зова bind-путь юзера).
    if bi.ioapic_phys != 0 {
        arch_x86::ioapic::init(bi.ioapic_phys, hhdm_view);
    }
    // Калибровка таймера LAPIC по TSC (boot-задержка ~10мс).
    let tsc_hz = arch_x86::apic::TSC_HZ.load(Ordering::Acquire);
    _lapic.calibrate(tsc_hz);
    say(&alloc::format!(
        "nomad kernel: apic ok ({}): lapic={:#x} ioapic={:#x} bus={}_Гц tsc={}_МГц",
        if arch_x86::apic::x2apic_active() { "x2apic" } else { "xapic" },
        bi.lapic_mmio,
        bi.ioapic_phys,
        _lapic.bus_hz(),
        tsc_hz / 1_000_000
    ));

    // Таймер-шов сисколлов (п.8): one-shot LAPIC + TSC-источник.
    // Частота TSC не константа (CPUID boot-время): источник читает её
    // из атомарки, а не из поля статика (смоук 2026-11-29: write в
    // static поле через raw давал freq=0 -> дедлайны улетали в
    // 0xFFFFFFFF тиков).
    static TIMER: arch_x86::apic::LapicTimer = arch_x86::apic::LapicTimer::new();
    static TIMER_SHIM: system_impl::TimerShim = system_impl::TimerShim {
        realtime: ksync::Mutex::new(None),
        oneshot: &TIMER,
        now: arch_x86::regs::read_tsc,
        boot_epoch,
        freq: tsc_freq_fn,
        cpu_stats: crate::dispatcher::cpu_stats,
    };
    TIMER_SHIM_REF.call_once(|| &TIMER_SHIM);

    // CSPRNG: засев до первого спавна пользователя.
    seed_random();

    // ALARM_HOOK (п.8): дедлайны SLEEP_WAIT -> куча будильника.
    system_impl::ALARM_HOOK.call_once(|| {
        |task, queue, at, oneshot, now| crate::alarm::sleep_at(task, queue, at, oneshot, now)
    });

    // Таймер-IRQ (TIMER_VECTOR): периодический тик планировщика +
    // будильники SLEEP_WAIT + вытеснение (п.9). Один вектор на все
    // назначения (период. тик ЭМУЛИРУЕТСЯ на one-shot LAPIC: перезаряд =
    // min(граница очередного 1мс-тика, ближайший будильник) — гонки
    // двух векторов и режима periodic/one-shot нет by construction).
    //
    // Обработчик — на КАЖДОМ CPU свой (LAPIC per-CPU): тик списывает
    // бюджет текущей задачи ЭТОГО CPU (current碳 — per-CPU), будильники
    // — по глобальной куче ALARMS (fire берёт лок сам; пробуждение
    // уходит в home-очередь задачи + wake-IPI, см. alarm::fire).
    // Требует 'static: обёртки над глобалами ядра.
    //
    // п.9: замыкание получает ПОЛНЫЙ кадр IRQ (стаб
    // `timer_preempt_stub`) и само делает EOI — ДО возможного свитча
    // вытеснения (не-EOI'нутый вектор глушит LAPIC: перевзвод не
    // доставится) и ДО возврата (прозрачный путь юзера). Таблица IRQ
    // при вызове лока НЕ держит (см. irq::handle_timer).
    arch_x86::irq::bind_timer(alloc::boxed::Box::new(move |frame: &mut PreemptFrame| {
        let cpu = crate::dispatcher::current_cpu();
        let b = arch_x86::percpu::current();
        // TSC-частота (Гц) публикует калибровка LAPIC; до неё — 0:
        // тик не списывает (страховка от мусорной частоты).
        // A tickless (idle) CPU woke for an alarm: no tick to account —
        // the idle loop restarts the grid when it picks work.
        let hz = if is_tickless(cpu) { 0 } else { tsc_freq_fn() };
        let tsc = arch_x86::regs::read_tsc();
        // SAFETY: per-CPU слоты; мы в IRQ на этом CPU (IF=0).
        let (last, next_tick) = unsafe { (*b.last_tsc.get(), *b.next_tick_tsc.get()) };
        if hz > 0 {
            if last != 0 && tsc > last {
                let delta_ns =
                    ((tsc - last) as u128 * 1_000_000_000u128 / hz as u128) as i64;
                if delta_ns > 0 && delta_ns < 1_000_000_000 {
                    // тик планировщика ЭТОГО CPU (бюджеты/fair/shed)
                    let shed = crate::boot::queue_of(cpu).lock().tick_ns(delta_ns);
                    if shed {
                        kick_tickless_cpu(cpu);
                    }
                }
            }
            // граница очередного тика (1 мс сетка)
            // SAFETY: см. выше.
            unsafe {
                *b.last_tsc.get() = tsc;
                if next_tick <= tsc || next_tick == 0 {
                    *b.next_tick_tsc.get() = tsc + (TICK_NS as u128 * hz as u128 / 1_000_000_000u128) as u64;
                }
            }
        }
        // будильники: куча глобальна, fire локает сам; пробуждение
        // идёт в home-очередь (возможно чужую) + wake-IPI
        let reg = REGISTRY.get().unwrap();
        let timer = TIMER_SHIM_REF.get().unwrap().oneshot;
        let now = arch_x86::regs::read_tsc();
        crate::alarm::fire(reg, NOTIFICATIONS.get().unwrap(), timer, now, cpu);
        // перезаряд: min(граница тика, ближайший будильник) — or the
        // alarm alone on a tickless CPU. Взвод ВСЕГДА (one-shot уже
        // сгорел): раньше при at <= now окно пропускалось — таймер этого
        // CPU умирал навсегда (полигон 2026-12-02).
        timer_rearm_local();
        // EOI (п.9): до возможного свитча — иначе LAPIC держит вектор
        // в-service навсегда и перевзвод не доставится (таймер умрёт).
        arch_x86::apic::lapic().eoi(IrqId::new(arch_x86::irq::TIMER_VECTOR as u32));
        // Вытеснение (п.9): кадр юзерский и есть кандидат строго лучше —
        // уходим свитчем (без возврата); иначе — прозрачный разворот стаба.
        // SAFETY: мы в IRQ этого CPU (IF=0); кадр — от стаба; слоты —
        // контракт диспетчера (И1/И12).
        unsafe {
            let _ = crate::dispatcher::maybe_preempt(frame);
        }
    }));

    // Wake-IPI (IntcKick): NotificationTable получает способность
    // будить (раньше — NoKick). Регистрируем IPI-обработчик вектора
    // 0xFB: drain mailbox в ready-очередь CPU0.
    // SAFETY: Arc-обёртка поверх &'static Lapic (Send+Sync: только
    // MMIO-записи). IntcKick -> nt.set_kick? Нет: NotificationTable
    // создаётся с NoKick в boot-цепочке выше; перезапись не
    // поддерживается. IPI-обработчик регистрируем напрямую: сигнал из
    // кросс-ядерного path придёт сюда (single-CPU: только self-IPI).
    arch_x86::irq::bind_ipi(
        task_manager::ipi::WAKE_IPI_VECTOR as u8,
        alloc::boxed::Box::new(WakeDrain),
    );

    // Домен MSI (шаг 25): ОДИН обработчик на все линии 0x50..0xAF —
    // вектор опознаёт линию, привязки IRQ_BIND решают, кому доставить.
    // Регистрируется ДО включения прерываний (пул векторов уже жив в
    // IDT с шага 25 стабов).
    arch_x86::irq::bind_msi_domain(alloc::boxed::Box::new(IrqNotify));

    // Шов IRQ_AFFINITY для GSI-линий (шаг 25): IO-APIC с переводом
    // логического CPU в APIC ID. Нет IO-APIC — шов не подключен:
    // GSI-аффинность отвечает UNAVAILABLE (MSI работает через мост DMA).
    if bi.ioapic_phys != 0 {
        let router: &'static dyn IrqController =
            alloc::boxed::Box::leak(alloc::boxed::Box::new(RoutedIntc));
        IRQ_ROUTER.call_once(|| router);

        // HPET timer 0 в режиме Legacy Replacement приходит на GSI 2.
        // Оба контроллера настроены на фронт; обработчик публикуем до unmask.
        const HPET_LEGACY_GSI: u32 = 2;
        // Every other line waits masked with its handler in place: IRQ_BIND
        // with a mode (the SCI, the ISA devices) sets the trigger and opens
        // it. The vector is the line's own (`gsi_vector`).
        {
            let ioapic = arch_x86::ioapic::ioapic();
            for line in 0..ioapic.lines().min(arch_x86::irq::MAX_GSI) {
                if line == HPET_LEGACY_GSI && bi.hpet_phys != 0 {
                    continue;
                }
                ioapic
                    .program(
                        line,
                        arch_x86::irq::gsi_vector(line),
                        apic_id_of(CPU0),
                        TriggerMode::Edge,
                        Polarity::ActiveHigh,
                    )
                    .expect("program GSI");
                let _ = arch_x86::irq::bind_gsi(line, alloc::boxed::Box::new(IrqNotify));
            }
        }
        if bi.hpet_phys != 0 {
            let ioapic = arch_x86::ioapic::ioapic();
            let line = HPET_LEGACY_GSI;
            ioapic
                .program(
                    line,
                    arch_x86::irq::gsi_vector(line),
                    apic_id_of(CPU0),
                    TriggerMode::Edge,
                    Polarity::ActiveHigh,
                )
                .expect("program HPET GSI");
            arch_x86::irq::bind_gsi(line, alloc::boxed::Box::new(IrqNotify))
                .expect("bind HPET GSI");
            ioapic.unmask(IrqId::new(line)).expect("unmask HPET GSI");
        }
    }

    // Шаг 15: TLB-shootdown IPI (вектор 0xFA): приёмник сверяет свой CR3
    // с корнем запроса и инвалидирует диапазон; штампует применённый gen
    // (барьер отправителя ждёт штамп). Регистрируем ДО включения
    // прерываний и открытия SMP-гейта.
    arch_x86::irq::bind_ipi(
        arch_x86::tlb::TLB_VECTOR as u8,
        alloc::boxed::Box::new(arch_x86::tlb::ShootdownIpi),
    );

    // The direct map can take another memory type per 4 KiB page (pool
    // memory a driver maps write-combined): check the split on the
    // bootloader's own tables before anyone relies on it. Needs the
    // per-CPU block (the flush names its CPU) and the shootdown vector.
    match arch_x86::vm::direct::self_test() {
        Ok(large) => say(if large {
            "nomad kernel: hhdm: per-page memory types ok (large leaf split to 4 KiB)"
        } else {
            "nomad kernel: hhdm: per-page memory types ok (4 KiB leaf)"
        }),
        Err(why) => say(&alloc::format!("nomad kernel: hhdm: per-page memory types FAILED: {why}")),
    }

    // Первый тик (шаг-15-фикс): periodic-тик ЭМУЛИРУЕТСЯ на one-shot —
    // перевзвод есть только в обработчике IRQ, а calibrate гасит LVT
    // маской. Без явного взвода первого дедлайна таймер не приходит
    // ВООБЩЕ (полигон 2026-12-02: int-лог без единого Servicing после
    // handoff — включая BSP). Взводим ДО sti: IRQ отложится до
    // включения. Границы слотов — как в ap_init: обработчик первого
    // тика нормализует их и сам, но чистые слоты читаются лучше.
    arm_first_tick(tsc_hz);

    // Включить прерывания: с этого момента юзер исполняется с IF=1
    // (RFLAGS_USER), таймер и линии IO-APIC досягаемы.
    arch_x86::regs::enable_interrupts();
    say("nomad kernel: irq: прерывания включены (sti)");

    // Шлюз SMP: AP загрузчика начинают per-CPU init (п.18) — все
    // глобальные таблицы и IRQ-обвязка уже живут.
    SMP_GATE.store(1, Ordering::Release);
    maybe_enable_heap_front();
    say(&alloc::format!(
        "nomad kernel: smp gate open ({} cpus)",
        CPU_COUNT.load(Ordering::Acquire)
    ));

    // п.3: ядро-точка сисколла + первый dispatch (kmain становится
    // idle-континуацией CPU0; возврата из dispatch_first нет).
    crate::dispatcher::install_hook();
    // SAFETY: boot однопоточен; корневая задача в очереди; IDLE_CTX
    // трогает только CPU0.
    unsafe { crate::dispatcher::dispatch_first(CPU0) }
}

// ---------- v3 (п.19): сид-чеканка по BootResourceTable ----------

/// Квота кап-слотов init (на каждую таблицу owned/refs): сид-капы всей
/// таблицы ресурсов + стартовые ссылки раздачи. Дефолт процесса — 256.
const INIT_CAP_QUOTA: usize = 1024;

/// Таблица ресурсов загрузчика — шов сисколла BOOT_INFO_QUERY.
/// Заполняется kmain после валидации BootInfo; dispatcher подключает к Syscall.
pub static RES_TABLE: Once<&'static [system_types::boot::ResDesc]> = Once::new();
pub static BOOT_CAPS: Once<BootCaps> = Once::new();
pub static PHYSICAL_REGIONS: Once<&'static [system_types::boot::MemoryRegion]> = Once::new();
pub static RESOURCE_CLAIMS: system_impl::resources::ResourceClaims = system_impl::resources::ResourceClaims::new();

/// Число записей IRQ-линий NotificationTable ядра (см. init NOTIFICATIONS).
const KERNEL_IRQ_LINES: usize = 64;

/// Окно ECAM из видовой записи `BADGE_ECAM` таблицы ресурсов: спан
/// (phys, len) + диапазон шин сегмента из flags (биты 48..64 —
/// `ResDesc::ecam_bus_range`). Гейт динамической регистрации
/// `DEVICE_REGISTER` (п.12). None — записи нет: динамическая
/// регистрация закрыта, seed-путь (per-BDF `DeviceKObj`) работает.
fn ecam_window(res: &[system_types::boot::ResDesc]) -> Option<system_impl::dma::EcamWindow> {
    res.iter()
        .find(|d| {
            d.badge == system_types::boot::badge::ECAM as u64
                && d.kind == system_types::boot::RES_MMIO
        })
        .map(|d| system_impl::dma::EcamWindow {
            base: d.phys,
            pages: (d.len as usize) >> 12,
            bus_lo: d.ecam_bus_range().map(|(lo, _)| lo).unwrap_or(0),
            bus_hi: d.ecam_bus_range().map(|(_, hi)| hi).unwrap_or(0),
        })
}

fn seed_boot_cap<O: KernelObjectIndex>(
    pid: system_types::task::ProcessId,
    entries: &mut Vec<BootCapBinding>,
    key: [usize; 4],
    object_id: usize,
) -> system_types::task::CapId<O> {
    let cap = PROCS
        .get()
        .unwrap()
        .with_process(pid, |p| p.insert_owned::<O>(CapabilityData::new(object_id)))
        .unwrap_or_else(|e| fatal_err("PANIC: seed boot process: ", &e))
        .unwrap_or_else(|e| fatal_err("PANIC: seed boot cap: ", &e));
    entries.push(BootCapBinding {
        key,
        handle: cap.handle(),
        object_id,
    });
    cap
}

/// Зачеканить init сид-капы по всей BootResourceTable.
///
/// Доверенная операция boot'а (план 3.6.7): без IPC-аутентификации, до
/// старта userspace. Возвращает число записей таблицы (для лога).
///
/// Отчётливая часть модели (план 4.6):
/// * RES_MMIO/RES_FB → `FrameTable::seed_mmio` (immortal, cache-атрибут
///   из дескриптора: NO_CACHE форсируется при map) → owned `FrameRangeKObj`;
/// * RES_IRQ → owned `IRQKObj` (object_id = линия GSI);
/// * RES_IOPORT → owned `IOPortKObj` (object_id кодирует base/ports);
/// * DeviceKObj по BDF — регистрация в DeviceTable при IOMMU;
/// * видовой бейдж — дополнительная ссылка с бейджем вида.
fn seed_resource_caps(
    pid: system_types::task::ProcessId,
    _bi: &'static BootInfo,
    entries: &mut Vec<BootCapBinding>,
) -> usize {
    // SAFETY: bootinfo валидирован (magic/version); res-массив — контракт
    // загрузчика (REGION_RESERVED, HHDM VMA), живёт вечно (bi — &'static
    // из kmain: boot-память не возвращается).
    let res = *RES_TABLE.get().expect("platform catalogue initialized");

    let procs = PROCS.get().unwrap();
    let mut seeded = 0usize;
    for d in res {
        let badge = d.badge as usize;
        let key = [d.kind as usize, d.devid as usize, badge, d.phys as usize];
        match d.kind {
            system_types::boot::RES_MMIO | system_types::boot::RES_FB => {
                let pages = (d.len as usize + 4095) >> 12;
                let oid = FRAMES
                    .get()
                    .unwrap()
                    .seed_mmio(
                        PhysicalAddress::new(d.phys as usize),
                        pages,
                        system_types::frames::CacheAttr::from_desc(d.flags),
                    )
                    .unwrap_or_else(|e| fatal_err("PANIC: seed MMIO: ", &e));
                let cap = seed_boot_cap::<FrameRangeKObj>(pid, entries, key, oid);
                seeded += 1;
                // Видовой бейдж → ссылка с бейджем (план 4.6): хендл,
                // различимый без парсинга адресов. Права — полный набор
                // типа (владелец может всё, что позволяет тип).
                if badge != 0 && badge < system_types::boot::badge::COUNT {
                    let _ = procs.with_process(pid, |p| {
                        p.mint_reference::<FrameRangeKObj>(
                            cap,
                            <FrameRangeKObj as system_types::capability::TypeRights>::RIGHTS,
                            Some(badge),
                        )
                    });
                }
            }
            system_types::boot::RES_IRQ => {
                let gsi = d.phys as usize;
                if gsi >= KERNEL_IRQ_LINES {
                    say(&alloc::format!(
                        "seed: GSI {gsi} за пределами IRQ-таблицы — пропуск"
                    ));
                    continue;
                }
                let object_id = task_manager::notification::NotificationTable::<X86_64>::irq_object_id(
                    system_types::traits::irq::IrqId::new(gsi as u32),
                );
                seed_boot_cap::<system_types::kobject::IRQKObj>(pid, entries, key, object_id);
                seeded += 1;
            }
            system_types::boot::RES_IOPORT => {
                let base = d.phys as usize;
                let ports = d.len as usize;
                if base >= 0x1_0000 || ports == 0 || ports > 0x1_0000 - base {
                    say(&alloc::format!(
                        "seed: неверное окно портов (base={base:#x}, len={ports:#x})"
                    ));
                    continue;
                }
                // Индекс объекта: младшие 16 бит — база, выше — длина.
                let object_id = system_types::capability::encode_object_id(
                    <system_types::kobject::IOPortKObj as KernelObjectIndex>::OBJID,
                    (ports << 16) | base,
                );
                seed_boot_cap::<system_types::kobject::IOPortKObj>(pid, entries, key, object_id);
                seeded += 1;
            }
            _ => {
                say(&alloc::format!("seed: неизвестный kind={} — пропуск", d.kind));
            }
        }
        // DeviceKObj по BDF: Полигон 2026-12-05 — предрегистрация УБРАНА.
        // Она выполнялась при IOMMU для КАЖДОЙ PCI-записи res-таблицы
        // ещё на boot, а драйверы порта (drv-net, disk) следуют
        // дисциплине саморегистрации (device_register своим сисколлом —
        // «the disk server's discipline», REPORT-ITER6 §1): их вызов
        // получал DEVICE_DUPLICATE (902) и драйвер умирал exit(4).
        // Кап-кассира (ROLE_DEVICE через транш) — раунд манифестов;
        // перечисления собственных капов у init нет (SYS_CAP_ENUM
        // убран), так что предчеканённые капы никто не потреблял.
    }
    seeded
}

/// AP-парковка: AP приходят УЖЕ ПОДНЯТЫМИ загрузчиком (trampoline + SIPI
/// после ExitBootServices), на per-AP стеке загрузчика (RESERVED), в kernel
/// CR3, cpu_id в rdi. Стек НЕ переключаем. Крутятся на шлюзе до готовности
/// BSP; после открытия — per-CPU init (п.18) и вход в диспетчер.
/// Не возвращает.
pub extern "sysv64" fn ap_park(cpu_id: u64) -> ! {
    while SMP_GATE.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    let cpu = cpu_id as usize;
    if cpu == 0 {
        // BSP сюда не приходит (kmain — точка входа BSP); защита от
        // кривого bootinfo.
        fatal("PANIC: ap_park на cpu0 (BSP?)");
    }
    ap_init(cpu)
}

/// Per-CPU инициализация AP (п.18): GS-блок, GDT/TSS, LAPIC (свой),
/// syscall-MSR, таймер — затем диспетчер этого CPU. Прерывания
/// выключены (загрузчик), до enable — внутри idle_loop.
///
/// Порядок обязан согласовываться с kmain BSP: все глобальные таблицы
/// (REGISTRY/NOTIFICATIONS/QUEUES/...) уже живут (SMP_GATE открыт
/// ПОСЛЕ их инициализации).
fn ap_init(cpu: usize) -> ! {
    let mut sink = debug::SerialSink;
    let _ = writeln!(sink, "nomad kernel: AP cpu={cpu}: gate open — init");

    // 0. Управляющие регистры (шаг-15-фикс): 16-битный вход трамплина
    //    включает long mode OR'ом в регистры СБРОСА — AP приходит с
    //    CR0.CD|NW=1 и без WP|NE|ET|AM (QEMU-полигон: CR0=0xE0000011),
    //    BSP — с полностью настроенными (UEFI-путь). Выравниваем AP к
    //    BSP-набору ДО первого LAPIC-обращения (MMIO под CD|NW на
    //    реальном железе — некогерентные записи).
    // SAFETY: прерывания выключены; биты только выравниваются к BSP.
    unsafe { regs::ap_normalize_system_registers() };
    // 0.5 The BSP's PAT (crate arch_x86::pat): identical tables on
    //     every CPU, before this one touches a user mapping.
    // SAFETY: interrupts off, AP bring-up.
    unsafe { arch_x86::pat::init_cpu(false) };

    // 1. GS-блок этого CPU (per-CPU слоты диспетчера/сисколла).
    let block = arch_x86::percpu::init(cpu);
    // SAFETY: прерывания выключены; блок вечен.
    unsafe { regs::load_gs_base(block as *const _ as usize) };
    // 1.5 PCID as the BSP chose (crate arch_x86::pcid).
    // SAFETY: interrupts off, per-CPU block loaded, kernel root.
    unsafe { arch_x86::pcid::init_cpu(false, true) };

    // 2. GDT/TSS этого CPU (rsp0 = idle-стек AP до первого dispatch).
    let idle_stack = idle_stack_of(CpuId::new(cpu as u32));
    arch_x86::gdt::init_ap(cpu, idle_stack);

    // 2.5 FPU этого CPU (И11): CR4.OSFXSR/OSXSAVE + XCR0 — per-CPU
    // регистры; глобальные параметры (режим/размер кадра) уже заполнены
    // BSP (init_cpu — call_once на них, per-CPU часть выполняется всегда).
    let _ = arch_x86::fpu::init_cpu();
    let _ = arch_x86::harden::init_cpu();

    // 3. IDT общий (статичен после idt::init BSP; адрес один на
    //    машину — загружаем его и на AP).
    // SAFETY: IDT инициализирован BSP до открытия шлюза.
    unsafe { arch_x86::idt::load_on_ap() };

    // 4. LAPIC этого CPU: маски локальных линий, SIVR, таймер-вектор.
    //    Калибровка per-CPU (частота шины может отличаться на голых
    //    платформах; на QEMU одна).
    let hhdm = arch_x86::state::hhdm();
    let lapic = arch_x86::apic::init_for_cpu(
        cpu,
        LAPIC_MMIO.load(Ordering::Acquire),
        hhdm,
        arch_x86::irq::TIMER_VECTOR,
    );
    let tsc_hz = arch_x86::apic::TSC_HZ.load(Ordering::Acquire);
    lapic.calibrate(tsc_hz);
    let _ = writeln!(
        sink,
        "nomad kernel: AP cpu={cpu}: lapic ok (bus={}_Гц)",
        lapic.bus_hz()
    );

    // 5. syscall-MSR (STAR/LSTAR/SFMASK — глобальные значения; на AP
    //    те же). CORE_HOOK уже подключён BSP.
    arch_x86::syscall::enable_syscalls();

    // 6. Idle-контекст AP: аллоцированный idle-стек (IDLE_STACKS),
    //    настраивается в dispatch_first.
    // 7. Таймер этого CPU: частота шины — в GS-слот (диагностика),
    //    первый дедлайн — arm_first_tick (шаг-15-фикс: без взвода
    //    first-tick one-shot-эмуляция периодического тика не стартует).
    let b = arch_x86::percpu::current();
    // SAFETY: блок этого CPU; прерывания ещё выключены.
    unsafe {
        *b.lapic_bus_hz.get() = lapic.bus_hz();
    }
    arm_first_tick(tsc_hz);

    let _ = writeln!(sink, "nomad kernel: AP cpu={cpu}: init ok — dispatcher");
    // 5.5 Шаг 15: AP онлайн — с этого момента ему шлют TLB-shootdown IPI
    // и барьер ждёт его штампа. Ставим ПОСЛЕДНИМ действием до диспетчера:
    // прерывания AP ещё выключены — обработчик примет IPI только после
    // dispatch_first (sti idle-цикла), гонок с рассинхроном нет: до sti
    // запросов к нему быть не может (broadcast шлёт только online-ядрам).
    arch_x86::tlb::set_online(cpu as u32);
    maybe_enable_heap_front();
    // 8. Диспетчер (не возвращается): idle-континуация этого CPU.
    // SAFETY: все per-CPU структуры готовы; очередь cpu существует.
    unsafe { crate::dispatcher::dispatch_first(CpuId::new(cpu as u32)) }
}

/// The per-CPU heap front reads the CPU id from GS: turned on by the
/// last CPU to come online (every per-CPU block is live by then).
fn maybe_enable_heap_front() {
    #[cfg(feature = "kernel-bin")]
    if arch_x86::tlb::online_count() >= CPU_COUNT.load(Ordering::Acquire) as u64 {
        memory_allocator::gallocator::enable_cpu_front(arch_x86::percpu::current_cpu);
    }
}

/// TSC-частота для TimerShim::freq (делегирует apic::TSC_HZ).
fn tsc_freq_fn() -> u64 {
    arch_x86::apic::TSC_HZ.load(core::sync::atomic::Ordering::Acquire)
}

/// Взвести первый дедлайн LAPIC-таймера ЭТОГО CPU (шаг-15-фикс).
///
/// Periodic-тик планировщика эмулируется на one-shot LAPIC: перевзвод
/// `min(граница очередного 1мс-тика, ближайший будильник)` живёт ТОЛЬКО в
/// обработчике таймер-IRQ, а `calibrate` гасит LVT маской — без явного
/// взвода первого дедлайна IRQ не приходит вовсе (полигон 2026-12-02:
/// ни одного доставленного прерывания после handoff, включая BSP).
/// Проставляет границы тика в GS-слоты (обработчик первого тика
/// нормализует их и сам — здесь только ради чистой трассы) и ставит
/// one-shot на now + TICK_NS. Вызывается с выключенными прерываниями:
/// IRQ просто отложится до sti.
fn arm_first_tick(tsc_hz: u64) {
    let b = arch_x86::percpu::current();
    let tsc = arch_x86::regs::read_tsc();
    let tick = (TICK_NS as u128 * tsc_hz as u128 / 1_000_000_000u128) as u64;
    // SAFETY: слоты этого CPU; пишет владелец до включения прерываний.
    unsafe {
        *b.last_tsc.get() = tsc;
        *b.next_tick_tsc.get() = tsc + tick;
    }
    // One-shot через шов (LapicTimer): set_deadline пишет LVT/ICR по
    // mmio_phys=0xFEE00000 — каждый CPU адресует СВОЙ LAPIC.
    let _ = TIMER_SHIM_REF
        .get()
        .expect("arm_first_tick: таймер-шов не поднят")
        .oneshot
        .set_deadline(tsc + tick);
}

// ---------- Tickless idle (2026-12-09) ----------
//
// A CPU with nothing to run stops its 1 ms tick: the idle loop arms the
// timer for the earliest alarm only (or not at all) and halts. Work
// reaches it by IPI — wakes (mailbox + `LapicKick`), alarm fires on
// another CPU, and overload sheds (`kick_tickless_cpu`). The tick grid
// restarts when the idle loop picks a task. Before, every idle CPU took
// 1000 interrupts a second.

/// CPUs whose tick is stopped (bit = CPU number).
static TICKLESS: AtomicU64 = AtomicU64::new(0);

fn is_tickless(cpu: CpuId) -> bool {
    TICKLESS.load(Ordering::Acquire) & (1u64 << cpu.as_u32()) != 0
}

/// TSC ticks per scheduler tick (0 before calibration).
fn tick_period_tsc() -> u64 {
    (TICK_NS as u128 * tsc_freq_fn() as u128 / 1_000_000_000u128) as u64
}

/// Programs this CPU's one-shot: the next tick boundary (unless the
/// tick is stopped) or the earliest alarm, whichever is first; nothing
/// when tickless with no alarms. The one place the timer is armed after
/// boot — the alarm heap no longer touches it. IF=0.
pub fn timer_rearm_local() {
    let Some(shim) = TIMER_SHIM_REF.get() else {
        return;
    };
    if !arch_x86::percpu::ready() {
        return;
    }
    let cpu = crate::dispatcher::current_cpu();
    let b = arch_x86::percpu::current();
    let now = arch_x86::regs::read_tsc();
    let alarm = crate::alarm::next_deadline_tsc(cpu);
    let at = if is_tickless(cpu) {
        alarm
    } else {
        // SAFETY: per-CPU slot of this CPU, IF=0.
        let next_tick = unsafe { *b.next_tick_tsc.get() };
        Some(alarm.map_or(next_tick, |a| a.min(next_tick)))
    };
    match at {
        Some(at) => {
            let _ = shim.oneshot.set_deadline(at.max(now + 1));
        }
        None => shim.oneshot.cancel(),
    }
}

/// Fires this CPU's timer as soon as possible (a preemption request
/// from IRQ context); the handler re-arms the regular deadline. IF=0.
pub fn timer_fire_now() {
    if let Some(shim) = TIMER_SHIM_REF.get() {
        let _ = shim.oneshot.set_deadline(arch_x86::regs::read_tsc() + 1);
    }
}

/// The idle loop found nothing to run: stop the tick. IF=0.
pub fn tick_pause(cpu: CpuId) {
    TICKLESS.fetch_or(1u64 << cpu.as_u32(), Ordering::AcqRel);
    timer_rearm_local();
}

/// The idle loop picked a task: restart the tick grid from now (the
/// idle stretch is not charged to anyone). IF=0.
pub fn tick_resume(cpu: CpuId) {
    let bit = 1u64 << cpu.as_u32();
    if TICKLESS.fetch_and(!bit, Ordering::AcqRel) & bit == 0 {
        return;
    }
    let b = arch_x86::percpu::current();
    let now = arch_x86::regs::read_tsc();
    // SAFETY: per-CPU slots of this CPU, IF=0.
    unsafe {
        *b.last_tsc.get() = now;
        *b.next_tick_tsc.get() = now + tick_period_tsc();
    }
    timer_rearm_local();
}

/// This CPU's tick pushed a task to L1: wake one tickless CPU to take
/// it (it used to find it on its own next tick).
fn kick_tickless_cpu(me: CpuId) {
    let idle = TICKLESS.load(Ordering::Acquire) & !(1u64 << me.as_u32());
    if idle != 0 {
        let lowest = idle & idle.wrapping_neg();
        let _ = arch_x86::irq::wake_ipi(&[lowest]);
    }
}

/// Wake-IPI for cross-CPU wakes (2026-12-09). The notification table
/// had `NoKick`: a wake for a task homed on another CPU sat in that
/// CPU's mailbox until its next tick — up to 1 ms on every cross-CPU
/// IPC, forever on a tickless CPU. Before the LAPIC is up there is
/// nobody to kick (boot runs on one CPU).
struct LapicKick;

impl task_manager::notification::IpiKick for LapicKick {
    fn kick(&self, cpu: CpuId) {
        if arch_x86::apic::lapic_ready() {
            let _ = arch_x86::irq::wake_ipi(&[1u64 << cpu.as_u32()]);
        }
    }
}

// ---------- IRQ-обвязка ----------

/// Таймер-шов ('static) для Syscall-строителя в dispatcher.rs.
pub static TIMER_SHIM_REF: Once<&'static system_impl::TimerShim> = Once::new();

/// CSPRNG ядра (2026-12-08): `RANDOM`/`RANDOM_ADD`. Засев — [`seed_random`].
pub static RANDOM: system_impl::random::RandomState = system_impl::random::RandomState::new();

/// Засев CSPRNG на boot: RDSEED (полный кредит), иначе RDRAND (половина);
/// TSC — джиттер без кредита. Без аппаратного источника генератор ждёт
/// `RANDOM_ADD` драйвера (virtio-rng) и до тех пор отвечает UNAVAILABLE.
pub fn seed_random() {
    let mut g = RANDOM.inner.lock();
    let mut credited = 0u32;
    for _ in 0..8 {
        let t = regs::read_tsc();
        g.add(&t.to_le_bytes(), 0);
        if let Some(w) = arch_x86::rng::rdseed64() {
            g.add(&w.to_le_bytes(), 64);
            credited += 64;
        } else if let Some(w) = arch_x86::rng::rdrand64() {
            g.add(&w.to_le_bytes(), 32);
            credited += 32;
        }
    }
    // RDRAND даёт 32 кредита на слово: добрать до порога.
    while !g.seeded() && credited > 0 && credited < 1024 {
        match arch_x86::rng::rdrand64() {
            Some(w) => {
                g.add(&w.to_le_bytes(), 32);
                credited += 32;
            }
            None => break,
        }
    }
    let seeded = g.seeded();
    drop(g);
    trace(if seeded {
        "random: seeded from cpu (rdseed/rdrand)"
    } else {
        "random: no cpu entropy source; waiting for RANDOM_ADD (virtio-rng)"
    });
}

/// IPI-обработчик wake (0xFB): разбор mailbox нотификаций ЭТОГО CPU
/// (IPI приходит на конкретное ядро — drain его mailbox в его очередь).
struct WakeDrain;

impl system_types::traits::irq::IpiHandler for WakeDrain {
    fn execute_state(&self) {
        let cpu = crate::dispatcher::current_cpu();
        let reg = REGISTRY.get().unwrap();
        let nt = NOTIFICATIONS.get().unwrap();
        // IRQ-само-дедлок (полигон 2026-12-02): 0xFB приходит ВЛОЖЕННО в
        // таймер-IRQ этого же CPU (класс вектора 15 > 4 — LAPIC доставит
        // поверх in-service 0x40), который держит лок очереди в
        // tick_ns/maybe_preempt — блокирующий lock здесь повесил бы ядро
        // навсегда. Try: занято — wakes остаются в mailbox, их заберёт
        // pick_with_wakes ближайшего круга idle-цикла (тело — под cli).
        if let Some(mut q) = queue_of(cpu).try_lock() {
            nt.drain_wakes(reg, cpu, &mut q);
            crate::dispatcher::preempt_soon_if_better(&mut q);
        }
        // PLAN 5.3 (2026-12-12): the kick IPI — the CURRENT task of this
        // CPU has a deliverable kick pending (TASK_KICK from another
        // CPU). No better task need exist: force the dispatcher pass so
        // the kick lands in the task's frame now, not at the next tick.
        if let Some((tid, _)) = crate::dispatcher::current_task() {
            let mut kick = false;
            let _ = reg.with_task_mut(cpu, tid, |rec| kick = rec.task.kick_ready());
            if kick {
                crate::boot::timer_fire_now();
            }
        }
    }
}

// ---------- Шаг 25: домен MSI + маршрутизация GSI ----------

/// Передаёт аппаратное прерывание в очередь, привязанную через IRQ_BIND.
///
/// Дедлок-дисциплина WakeDrain: MSI-векторы (0x50..0xAF, классы 5..10)
/// могут приходить ВЛОЖЕННО в таймер-IRQ (0x40, класс 4), который в
/// `tick_ns`/`alarm::fire` держит лок ready-очереди. Быстрый путь —
/// try_lock и прямой сигнал; лок занят — будимые уходят в mailbox их
/// home-ядра с пинком (адаптер `MailboxWake`): home-диспетчер заберёт
/// на wake-IPI или ближайшем pick_with_wakes (drain — под тем же
/// локом очереди в диспетчере).
struct IrqNotify;

impl system_types::traits::irq::IrqHandler for IrqNotify {
    fn on_irq(&self, irq: IrqId) -> IrqResult {
        let cpu = crate::dispatcher::current_cpu();
        let reg = REGISTRY.get().unwrap();
        let nt = NOTIFICATIONS.get().unwrap();
        let report = match queue_of(cpu).try_lock() {
            Some(mut q) => {
                let r = nt.signal_irq(reg, irq, cpu, &mut q);
                crate::dispatcher::preempt_soon_if_better(&mut q);
                r
            }
            None => {
                let mut mb = MailboxWake { nt };
                nt.signal_irq(reg, irq, cpu, &mut mb)
            }
        };
        match report {
            // Нет привязки — линия чужая (диспетчер EOI всё равно
            // сделает); прочие сбои доставки — Handled: mailbox/очередь
            // догонят (та же политика, что signal_irq_from).
            Err(NotifyError::NoBinding(_)) => IrqResult::NotMine,
            _ => IrqResult::Handled,
        }
    }
}

/// Адаптер `ReadyQueueOps` для IRQ-пути, не имеющего права блокироваться
/// на локе ready-очереди: постановка = mailbox home-ядра + пинок
/// ([`NotificationTable::defer_wake`]).
pub(crate) struct MailboxWake<'a> {
    pub(crate) nt: &'a NotificationTable<X86_64>,
}

impl ReadyQueueOps for MailboxWake<'_> {
    fn enqueue_wake(
        &mut self,
        reg: &TaskRegistry<impl Arch>,
        cpu: CpuId,
        id: system_types::task::TaskId,
    ) -> Result<(), task_manager::ready_queue::EnqueueError> {
        // Задача уже переведена в Ready (try_wake в signal сделал CAS):
        // осталось положить её в mailbox home — легализует home-ядро.
        // Запись могла умереть в окне (reap): молчим, как drain_wakes.
        self.nt.defer_wake(reg, id, cpu);
        Ok(())
    }
}

/// IO-APIC с переводом логического CPU в APIC ID: шов `IRQ_AFFINITY`
/// для GSI-линий. Таблицу «логический → APIC» держит мост DMA (шаг 25);
/// здесь — только маршрут: redirect-запись пишет ФИЗИЧЕСКИЙ APIC ID в
/// старшее слово (биты 59:56), идентичность как у MSI-моста.
struct RoutedIntc;

impl IrqController for RoutedIntc {
    fn lines(&self) -> u32 {
        arch_x86::ioapic::ioapic().lines()
    }
    fn set_trigger(
        &self,
        irq: IrqId,
        mode: TriggerMode,
        polarity: Polarity,
    ) -> Result<(), IrqError> {
        arch_x86::ioapic::ioapic().set_trigger(irq, mode, polarity)
    }
    fn route(&self, irq: IrqId, cpu: CpuId) -> Result<(), IrqError> {
        let apic = apic_id_of(cpu);
        arch_x86::ioapic::ioapic().route(irq, apic)
    }
    fn mask(&self, irq: IrqId) -> Result<(), IrqError> {
        arch_x86::ioapic::ioapic().mask(irq)
    }
    fn unmask(&self, irq: IrqId) -> Result<(), IrqError> {
        arch_x86::ioapic::ioapic().unmask(irq)
    }
    fn ack(&self, irq: IrqId) -> Result<(), IrqError> {
        arch_x86::ioapic::ioapic().ack(irq)
    }
    fn pending(&self, irq: IrqId) -> Result<bool, IrqError> {
        arch_x86::ioapic::ioapic().pending(irq)
    }
}

/// Шов `IRQ_AFFINITY` для GSI: поднимается при живом IO-APIC (boot).
pub static IRQ_ROUTER: Once<&'static dyn IrqController> = Once::new();

/// Физический APIC ID логического ядра (таблица — arch_x86::apic).
pub fn apic_id_of(cpu: CpuId) -> CpuId {
    CpuId::new(arch_x86::apic::apic_id_of(cpu.as_u32()))
}

/// Юзерский фолт (п.6 + шаг 24): kill ИЛИ остановка с сообщением
/// (fault-bind). Контракт idt::set_fault_hook: не возвращаться в
/// юзерский CS.
///
/// Шаг 24 (fault как сообщение, Zircon/seL4): фолт при живом fault-bind
/// переводит задачу в Faulted (ни в одной очереди планировщика), кладёт
/// ПОЛНЫЙ юзерский кадр фолта в её запись (стабы пушат все GPR —
/// возобновление `TASK_RESUME` точное) и будит обработчика
/// (хендл сна/канал). Супервизор распоряжается: продолжить / продолжить
/// с новым rip / убить — реентерабельность обработчика не нужна:
/// остановленная задача ничего не исполняет.
fn on_user_fault(vector: u32, errcode: u64, rip: u64, cr2: u64, frame: &arch_x86::idt::FaultFrame) {
    // cli ПЕРВЫМ делом: дальше берём спин-локи (реестр, каналы, очереди),
    // а вложенный таймер-IRQ на занятом локе с IF=0 — классический
    // IRQ-само-дедлок (полигон 2026-12-02). Возобновление вернёт rflags
    // юзера (IF=1 из кадра); idle-цикл включает прерывания сам.
    arch_x86::regs::disable_interrupts();
    // Жертва — текущая задача (слоты диспетчера живы: fault-стаб не
    // трогал CURRENT).
    let Some((tid, pid)) = crate::dispatcher::current_task() else {
        // Фолт без текущей задачи (idle/ранний boot) — паника ядра.
        fatal("PANIC: user fault без задачи");
    };
    let reg = REGISTRY.get().unwrap();
    let cpu = crate::dispatcher::current_cpu();
    // PLAN 5.3: у потока есть upcall — фолт уходит в обработчик
    // (кадр на стеке/altstack), поток продолжает исполняться.
    // Нет upcall, поток уже в обработчике или стек не пишется — прежний путь.
    {
        let regs = system_types::upcall::UserRegs {
            rax: frame.rax, rcx: frame.rcx, rdx: frame.rdx, rbx: frame.rbx,
            rbp: frame.rbp, rsi: frame.rsi, rdi: frame.rdi, r8: frame.r8,
            r9: frame.r9, r10: frame.r10, r11: frame.r11, r12: frame.r12,
            r13: frame.r13, r14: frame.r14, r15: frame.r15, rip,
            rsp: frame.user_rsp, rflags: frame.rflags,
        };
        if let Some(new) =
            crate::dispatcher::deliver_sync_fault(cpu, tid, &regs, vector, errcode, cr2)
        {
            let ctx = arch_x86::syscall::current_ctx();
            if !ctx.is_null() {
                // SAFETY: ctx — кадр текущей задачи этого CPU; фолт-стаб
                // уже сделал swapgs (как и iretq_epilogue ждёт), стек ядра
                // покидаем навсегда — возврат в юзер полным кадром.
                unsafe {
                    (*ctx).store_user_regs(&new);
                    arch_x86::syscall::iretq_epilogue(ctx);
                }
            }
        }
    }
    // Полный кадр фолта → в запись (возобновление точное); решение
    // (bind жив?) — под тем же локом реестра.
    let mut stopped = false;
    let mut bind: Option<system_types::task::NotifyTarget> = None;
    let _ = reg.with_task_mut(cpu, tid, |rec| {
        // Кадр: все GPR юзера из fault-стаба (порядок — как у preempt).
        rec.task.ctx.user_rax = frame.rax;
        rec.task.ctx.user_rcx = frame.rcx;
        rec.task.ctx.user_rdx = frame.rdx;
        rec.task.ctx.user_rsi = frame.rsi;
        rec.task.ctx.user_rdi = frame.rdi;
        rec.task.ctx.user_r8 = frame.r8;
        rec.task.ctx.user_r9 = frame.r9;
        rec.task.ctx.user_r10 = frame.r10;
        rec.task.ctx.user_r11 = frame.r11;
        rec.task.ctx.user_rbx = frame.rbx;
        rec.task.ctx.user_rbp = frame.rbp;
        rec.task.ctx.user_r12 = frame.r12;
        rec.task.ctx.user_r13 = frame.r13;
        rec.task.ctx.user_r14 = frame.r14;
        rec.task.ctx.user_r15 = frame.r15;
        rec.task.ctx.user_rip = rip;
        rec.task.ctx.user_rsp = frame.user_rsp;
        rec.task.ctx.user_rflags = frame.rflags;
        // Маршрут возобновления — iretq-эпилог (полный кадр).
        rec.task.ctx.frame_tag = 1;
        rec.task.fault_addr = cr2;
        rec.task.fault_rip = rip;
        if !rec.task.kill_pending
            && rec.task.fault_bind.is_some()
            && matches!(rec.task.state, system_types::task::TaskState::Running)
        {
            rec.task.transition_running_to_faulted(vector, errcode);
            stopped = true;
            bind = rec.task.fault_bind;
        } else {
            // Смерть без остановки: слово для EXIT_BIND — вектор.
            rec.task.death_word = system_types::task::TASK_DEATH_FAULT | vector as usize;
        }
    });
    if stopped {
        // Полигон 2026-12-05: CR2 в трейс (адрес фолта — разводка
        // «какая страница» без дампа ядра).
        say_args(format_args!(
            "core: user fault v={vector} e={errcode:#x} rip={rip:#x} cr2={cr2:#x} — fault-bind: задача остановлена"
        ));
        // Полигон 2026-12-05: дамп юзер-регистров и стека фолта —
        // разводка мусорных указателей в серверах (исполнительный
        // контекст на момент падения: GPR + верх стека).
        say_args(format_args!(
            "flt-regs: rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x}",
            frame.rax, frame.rbx, frame.rcx, frame.rdx, frame.rsi, frame.rdi
        ));
        say_args(format_args!(
            "flt-regs: r8={:#x} r9={:#x} r10={:#x} r11={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x}",
            frame.r8, frame.r9, frame.r10, frame.r11, frame.r12, frame.r13, frame.r14, frame.r15
        ));
        say_args(format_args!(
            "flt-regs: rsp={:#x} rbp={:#x}",
            frame.user_rsp, frame.rbp
        ));
        // Дамп ограничен страницей RSP и проверяет user-права через UserSlice.
        {
            use system_types::userptr::{Read, UserSlice};

            let sp = frame.user_rsp as usize;
            let mut words = [0u64; 24];
            let page_left = 0x1000 - (sp & 0xFFF);
            let limit = words.len().min(page_left / size_of::<u64>());
            let got = if sp < (1usize << 47) {
                PROCS
                    .get()
                    .unwrap()
                    .with_process_ref(pid, |p| {
                        let mut got = 0;
                        for word in &mut words[..limit] {
                            let mut bytes = [0; size_of::<u64>()];
                            let copied = UserSlice::<Read>::validate(
                                p.vm(),
                                sp + got * bytes.len(),
                                bytes.len(),
                            )
                            .and_then(|slice| {
                                slice.copy_in(&arch_x86::usercopy::USER_COPY, &mut bytes)
                            });
                            if copied.is_err() {
                                break;
                            }
                            *word = u64::from_le_bytes(bytes);
                            got += 1;
                        }
                        got
                    })
                    .unwrap_or(0)
            } else {
                0
            };
            let mut line = StackLine::new();
            for (i, w) in words[..got].iter().enumerate() {
                if i % 6 == 0 {
                    let _ = write!(line, "\nflt-stack[{i:02}]: ");
                }
                let _ = write!(line, "{w:#x} ");
            }
            if got < words.len() {
                let _ = write!(line, "\nflt-stack: обрыв на {got} слов (граница страницы/фолт)");
            }
            say(line.as_str());
        }
        // Сообщение обработчику (значение = вектор, бейдж привязки)
        // — ВНЕ лока реестра (порядок: реестр уже отпущен).
        if let Some(bind) = bind {
            crate::kill::fire_task_bind(
                &bind,
                vector as usize,
                cpu,
                reg,
                NOTIFICATIONS.get().unwrap(),
                &mut queue_of(cpu).lock(),
            );
        }
        // Остановленная задача не в очередях: idle-цикл выберет
        // следующую; TASK_RESUME вернёт её в планировщик.
        // SAFETY: стек задачи валиден (fault-кадр на нём); idle —
        // вечный контекст CPU. Не возвращается.
        unsafe { crate::dispatcher::idle_from_dead() }
    }
    say_args(format_args!(
        "core: user fault v={vector} e={errcode:#x} rip={rip:#x} — kill task"
    ));
    // Жертва помечена DYING; kill исполнит idle_loop ПОСЛЕ свитча
    // (ctx должен жить на момент switch_to).
    crate::dispatcher::mark_dying(tid, pid);
    // SAFETY: стек задачи валиден (fault-кадр на нём); idle —
    // вечный контекст CPU0. Не возвращается.
    unsafe { crate::dispatcher::idle_from_dead() }
}

// ---------- Утилиты ----------

/// Адрес символа-значения (linker.ld: значение = адрес).
fn addr_of(s: *const u8) -> usize {
    s as usize
}

/// Верх boot-стека (адрес символа линкера) — ранний стек и TSS.rsp0.
pub fn boot_stack_top() -> usize {
    addr_of(&raw const __boot_stack_top)
}

pub(crate) fn say(s: &str) {
    debug::log(s);
    crate::panic_screen::boot_line(s);
    // A line each: the log ring (and a human) reads these one per line.
    debug::log("\n");
}

/// Bounded formatting for diagnostics during user faults and teardown.
/// Overflow truncates the line at a UTF-8 boundary rather than asking
/// the allocator for memory. Sized for the complete 24-word fault dump.
struct StackLine {
    bytes: [u8; 768],
    len: usize,
}

impl StackLine {
    fn new() -> Self { Self { bytes: [0; 768], len: 0 } }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for StackLine {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let mut end = s.len().min(self.bytes.len() - self.len);
        while !s.is_char_boundary(end) { end -= 1; }
        self.bytes[self.len..self.len + end].copy_from_slice(&s.as_bytes()[..end]);
        self.len += end;
        if end == s.len() { Ok(()) } else { Err(core::fmt::Error) }
    }
}

fn say_args(msg: core::fmt::Arguments<'_>) {
    let mut line = StackLine::new();
    let _ = line.write_fmt(msg);
    say(line.as_str());
}

/// Диагностический вывод ядра (п.3 — убрать по стабилизации).
pub(crate) fn trace(msg: &str) {
    let mut sink = debug::SerialSink;
    let _ = writeln!(sink, "{msg}");
}

/// Diagnostics in the teardown path must work without the kernel heap.
pub(crate) fn trace_args(msg: core::fmt::Arguments<'_>) {
    let mut line = StackLine::new();
    let _ = line.write_fmt(msg);
    trace(line.as_str());
}

/// Печать литерала + останов (для путей без fmt).
pub fn panic_print(msg: &str) -> ! {
    debug::log(msg);
    crate::panic_screen::show(format_args!("{msg}"));
    regs::halt()
}

/// panic-handler ядра: сериализация PanicInfo в serial.
pub fn panic_info(info: &PanicInfo) -> ! {
    let mut sink = debug::PanicSink;
    let _ = writeln!(sink, "PANIC: {info}");
    crate::panic_screen::show(format_args!("{info}"));
    regs::halt()
}

fn fatal(msg: &str) -> ! {
    debug::log(msg);
    crate::panic_screen::show(format_args!("{msg}"));
    regs::halt()
}

/// Паника с Debug-ошибкой подсистемы (heap уже жив: после ALLOCATOR).
pub(crate) fn fatal_err<T: core::fmt::Debug>(prefix: &str, e: &T) -> ! {
    let msg = alloc::format!("{prefix}{e:?}");
    debug::log(&msg);
    crate::panic_screen::show(format_args!("{msg}"));
    regs::halt()
}

/// Проверяет W^X и NX на страницах образа ядра и размапливает
/// guard-страницу под boot-стеком (`__boot_stack_guard`).
fn verify_kernel_wx_nx(kernel_cr3: u64, hhdm_base: usize) {
    const PTE_PRESENT: u64 = 1 << 0;
    const PTE_WRITABLE: u64 = 1 << 1;
    const PTE_HUGE: u64 = 1 << 7;
    const PTE_NX: u64 = 1 << 63;
    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    let text_start = addr_of(&raw const __text_start);
    let text_end = addr_of(&raw const __text_end);
    let rodata_start = addr_of(&raw const __rodata_start);
    let rodata_end = addr_of(&raw const __rodata_end);
    let data_start = addr_of(&raw const __data_start);
    let kern_end = addr_of(&raw const __kernel_end_virt);
    let boot_guard = addr_of(&raw const __boot_stack_guard);

    let lookup_pte = |va: usize| -> Option<(*mut u64, bool)> {
        let pml4_i = (va >> 39) & 0x1FF;
        let pdpt_i = (va >> 30) & 0x1FF;
        let pd_i = (va >> 21) & 0x1FF;
        let pt_i = (va >> 12) & 0x1FF;
        // SAFETY: kernel_cr3 and intermediate page tables live in HHDM.
        unsafe {
            let pml4 = (hhdm_base + ((kernel_cr3 & ADDR_MASK) as usize)) as *mut u64;
            let e4 = *pml4.add(pml4_i);
            if e4 & PTE_PRESENT == 0 { return None; }
            let pdpt = (hhdm_base + ((e4 & ADDR_MASK) as usize)) as *mut u64;
            let e3 = *pdpt.add(pdpt_i);
            if e3 & PTE_PRESENT == 0 { return None; }
            if e3 & PTE_HUGE != 0 { return Some((pdpt.add(pdpt_i), true)); }
            let pd = (hhdm_base + ((e3 & ADDR_MASK) as usize)) as *mut u64;
            let e2 = *pd.add(pd_i);
            if e2 & PTE_PRESENT == 0 { return None; }
            if e2 & PTE_HUGE != 0 { return Some((pd.add(pd_i), true)); }
            let pt = (hhdm_base + ((e2 & ADDR_MASK) as usize)) as *mut u64;
            let e1 = *pt.add(pt_i);
            if e1 & PTE_PRESENT == 0 { return None; }
            Some((pt.add(pt_i), false))
        }
    };

    let mut checked: usize = 0;
    let mut va = text_start & !0xFFF;
    let end = (kern_end + 0xFFF) & !0xFFF;
    while va < end {
        let Some((pte_ptr, _huge)) = lookup_pte(va) else {
            fatal(&alloc::format!("PANIC: kernel W^X: unmapped page {va:#x}"));
        };
        // SAFETY: valid PTE pointer from lookup_pte.
        let pte = unsafe { *pte_ptr };
        let w = pte & PTE_WRITABLE != 0;
        let nx = pte & PTE_NX != 0;
        if w && !nx {
            fatal(&alloc::format!("PANIC: kernel W^X violation at {va:#x} (pte={pte:#x})"));
        }
        if va >= text_start && va < text_end && (w || nx) {
            fatal(&alloc::format!("PANIC: kernel .text must be RX at {va:#x} (pte={pte:#x})"));
        }
        if va >= rodata_start && va < rodata_end && (w || !nx) {
            fatal(&alloc::format!("PANIC: kernel .rodata must be RO+NX at {va:#x} (pte={pte:#x})"));
        }
        if va >= data_start && !nx {
            fatal(&alloc::format!("PANIC: kernel .data/.bss must be NX at {va:#x} (pte={pte:#x})"));
        }
        checked += 1;
        va += 4096;
    }

    // Unmap the 4 KiB guard page right below __boot_stack_bottom.
    if let Some((guard_pte, false)) = lookup_pte(boot_guard) {
        // SAFETY: __boot_stack_guard is a dedicated 4 KiB page below the boot stack.
        unsafe {
            core::ptr::write_volatile(guard_pte, 0);
            core::arch::asm!("invlpg [{}]", in(reg) boot_guard, options(nostack, preserves_flags));
        }
        say(&alloc::format!("nomad kernel: W^X+NX ok ({checked} pages), boot stack guard unmapped"));
    } else {
        say(&alloc::format!("nomad kernel: W^X+NX ok ({checked} pages)"));
    }
}

/// Idle: hlt-цикл (MASKABLE-прерывания отключены; проснёт только NMI —
/// после возврата снова hlt).
fn idle_halt() -> ! {
    regs::halt()
}
