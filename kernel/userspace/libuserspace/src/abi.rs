//! Зеркало пользовательского ABI ядра (`impl/system_impl/src/abi.rs`).
//!
//! Дисциплина зеркал: любая правка файла ядра — синхронная правка здесь.
//! Константы копируются вручную (юзерспейс не зависит от крейтов ядра —
//! это вся точка обёртки: libc для nomad).

/// Максимальный код ошибки ABI (успех всегда меньше либо равен ему
/// с обратной стороны числовой прямой).
pub const MAX_CODE: u32 = 0xFFFF;

// ---------- сисколлы: номера ----------

pub const SYS_CAP_MINT: usize = 1;
pub const SYS_CAP_DESTROY: usize = 2;
pub const SYS_CAP_DESTROY_OWNED: usize = 3;
pub const SYS_CAP_RIGHTS: usize = 4;
pub const SYS_BOOT_INFO_QUERY: usize = 6;
pub const SYS_CAP_REVOKE: usize = 7;
pub const SYS_TASK_EXIT: usize = 5;
/// Завести TCB (программу) в процессе-владельце AS.
pub const SYS_TASK_CREATE: usize = 8;
/// Завести планировочный контекст (поток) под TCB.
pub const SYS_TASK_CTX_CREATE: usize = 9;
/// Настроить стартовые регистры контекста (ядро ELF не парсит).
pub const SYS_TASK_CTX_REGS: usize = 10;
/// Привязать TLS-vmap контекста (установка регистра базы).
pub const SYS_TASK_TLS: usize = 11;
/// Запустить контекст (Init -> Ready).
pub const SYS_TASK_START: usize = 12;

// ---------- IPC-полоса (шаг 15/23): каналы + донат воркера ----------
// Зеркала появились в обёртке шагом 23 (раньше полоса считалась доменом
// крейта nipc): транспорт теперь первый класс libuserspace — см. `ipc`
// (сисколлы) и `urpc` (рантайм по идеям URPC, ACM TOCS 9(2), 1991).

/// Создать канал: `IPC_CHANNEL_CREATE(capacity) -> owned_handle`.
pub const SYS_IPC_CHANNEL_CREATE: usize = 22;
/// Отправить сообщение (блокирует при полном кольце).
pub const SYS_IPC_SEND: usize = 23;
/// Получить сообщение (блокирует при пустом кольце).
pub const SYS_IPC_RECV: usize = 24;
/// Неблокирующая отправка.
pub const SYS_IPC_TRY_SEND: usize = 25;
/// Неблокирующий приём.
pub const SYS_IPC_TRY_RECV: usize = 26;
/// Закрыть канал (graceful).
pub const SYS_IPC_CHANNEL_CLOSE: usize = 27;
/// Закрыть канал, когда у него не останется ссылок (только владелец).
pub const SYS_IPC_CHANNEL_ORPHAN_CLOSE: usize = 93;
/// The register store the kernel does first when it dies (2026-12-23).
pub const SYS_PANIC_WRITE: usize = 94;
/// Зарегистрировать upcall-точку своего процесса (шаг 23: донат-приём).
pub const SYS_IPC_UPCALL_REGISTER: usize = 13;
/// Задонатить текущий воркер приёмнику (Processor.Donate, URPC).
pub const SYS_IPC_WORKER_DONATE: usize = 14;
/// Вернуть заимствованный воркер на один уровень доната.
pub const SYS_IPC_WORKER_RETURN: usize = 15;
/// Чеканка ссылки в таблицу ДРУГОГО процесса (bootstrap-раздача, шаг 23).
pub const SYS_CAP_MINT_INTO: usize = 37;
pub const SYS_TIME_NOW: usize = 20;
pub const SYS_TIME_FREQ: usize = 21;
pub const SYS_SLEEP_HANDLE_CREATE: usize = 16;
pub const SYS_SLEEP_WAIT: usize = 17;
pub const SYS_SLEEP_WAKE: usize = 18;
pub const SYS_IRQ_BIND: usize = 19;
pub const SYS_MEM_ALLOC: usize = 32;
pub const SYS_MEM_MAP: usize = 33;
pub const SYS_MEM_UNMAP: usize = 34;
/// Смена прав отображения на месте (шаг 24: шов protect обнажён).
pub const SYS_MEM_PROTECT: usize = 35;
/// Завести пустое адресное пространство (новый процесс) и получить
/// его AS-кап. Первый шаг конвейера загрузки исполняемого кода.
/// Шаг 22: новый процесс заводится В ГРУППЕ — кап группы (WRITE) —
/// первый аргумент.
pub const SYS_AS_CREATE: usize = 36;
/* Группы задач и квоты (шаг 22): создание/удаление/лимиты/запросы. */
pub const SYS_TASK_GROUP_CREATE: usize = 28;
pub const SYS_TASK_GROUP_DESTROY: usize = 29;
pub const SYS_TASK_GROUP_LIMIT: usize = 30;
pub const SYS_TASK_GROUP_QUERY: usize = 31;
// ---------- Шаг 24: супервизия/инспектция ----------

/// Убить чужой контекст (safe-point модель; право SCHED).
pub const SYS_TASK_KILL: usize = 38;
/// Подписка на смерть задачи (хендл сна или канал, по типу цели).
pub const SYS_TASK_EXIT_BIND: usize = 39;
/// Привязка фолта: фолт останавливает задачу и будит обработчика.
pub const SYS_TASK_FAULT_BIND: usize = 40;
/// Детали фолта остановленной задачи (32 байта, 4×u64).
pub const SYS_TASK_FAULT_INFO: usize = 41;
/// Распорядиться остановленной: продолжить / новый rip / убить.
pub const SYS_TASK_RESUME: usize = 42;
/// Отдать квант добровольно.
pub const SYS_TASK_YIELD: usize = 43;
/// Смена приоритета задачи (право SCHED).
pub const SYS_TASK_SET_PRIO: usize = 44;
/// Убить всё поддерево группы (право WRITE на группе).
pub const SYS_TASK_GROUP_KILL: usize = 45;
/// Принудительный отзыв воркера у приёмника (право SCHED).
pub const SYS_WORKER_RECALL: usize = 46;
/// Инспектция капа: тип/права/бейдж/статус (32 байта, 4×u64).
pub const SYS_CAP_INFO: usize = 47;
/// Снять привязку линии IRQ (право WRITE).
pub const SYS_IRQ_UNBIND: usize = 53;
/// Драйвер обслужил устройство: открыть уровневую линию (право ACK).
pub const SYS_IRQ_ACK: usize = 54;

pub const SYS_DEVICE_REGISTER: usize = 48;
pub const SYS_DMA_ATTACH: usize = 49;
pub const SYS_DMA_MAP: usize = 50;
pub const SYS_DMA_ADDRESS: usize = 51;
pub const SYS_DMA_UNMAP: usize = 52;

// ---------- Шаг 25: футекс, MSI-X, IRQ affinity ----------
//
// Футекс живёт НА sync-объекте ядра (хендл сна в ключе юзерспейса):
// ядро сверяет значение слова по uaddr (EAGAIN-семантика Linux) и
// поддерживает дедлайн (АБСОЛЮТНЫЕ тики TIME_NOW). MSI-X вектор =
// IrqId-линия домена MSI (биекция с вектором IDT 0x50..0xAF):
// сообщение — драйверу для записи в таблицу устройства, кап линии —
// в таблицу вызывающего. IRQ affinity — маршрут доставки линии.

/// Уснуть на футекс-слове:
/// `FUTEX_WAIT(uaddr, expected, sync_handle, sync_kind, deadline)`.
pub const SYS_FUTEX_WAIT: usize = 55;
/// Разбудить до N ждущих: `FUTEX_WAKE(sync_handle, sync_kind, count)`.
pub const SYS_FUTEX_WAKE: usize = 56;
/// Выделить MSI-X вектор устройства:
/// `MSI_ALLOC(device_handle, device_kind, cpu) -> (msi_address, msi_data)`.
pub const SYS_MSI_ALLOC: usize = 57;
/// Освободить MSI-X вектор: `MSI_FREE(irq_handle, irq_kind)`; то же
/// делают `CAP_DESTROY_OWNED` и `CAP_REVOKE` капа линии.
pub const SYS_MSI_FREE: usize = 58;
/// Перенаправить линию на CPU: `IRQ_AFFINITY(irq_handle, irq_kind, cpu)`.
pub const SYS_IRQ_AFFINITY: usize = 59;
/// Записать строку в boot-лог ядра: `LOG(w0, w1, w2, w3)` — до 32 байт
/// регистрами (little-endian, NUL — конец строки) -> число принятых байт.
pub const SYS_LOG: usize = 60;
pub const SYS_IOPORT_READ8: usize = 61;
pub const SYS_IOPORT_WRITE8: usize = 62;
pub const SYS_BOOT_CAP_LOOKUP: usize = 63;
pub const SYS_IOPORT_READ: usize = 64;
pub const SYS_IOPORT_WRITE: usize = 65;
/// Derive a reference confined to a subwindow of I/O ports.
pub const SYS_IOPORT_SLICE: usize = 68;
/// Derive a frame reference restricted to a page-aligned subrange.
pub const SYS_MEM_SLICE: usize = 69;
/// Register MMIO, ports or IRQ resources under the boot root-group authority.
pub const SYS_RESOURCE_CLAIM: usize = 70;
/// Тождество капов: `CAP_SAME(h1, k1, h2, k2) -> 1 | 0` (discrim).
pub const SYS_CAP_SAME: usize = 71;
/// Криптостойкие байты: `RANDOM(user_ptr, len) -> len` (len ≤ 256). Права не
/// нужны; не засеянный генератор — `UNAVAILABLE` (2026-12-08, random.rs).
pub const SYS_RANDOM: usize = 72;
/// Подмешать энтропию источника: `RANDOM_ADD(device, kind, user_ptr, len) ->
/// кредит_бит` — кап устройства с WRITE (virtio-rng); кредит — половина бит.
pub const SYS_RANDOM_ADD: usize = 73;
/// Анонимная память (2026-12-08): `MEM_ANON(pool, kinds, as, va, len,
/// rights) -> 0`, `kinds = pool_kind | as_kind << 8`. Любое число
/// страниц, капа нет: страницы принадлежат AS и возвращаются пулу при
/// `MEM_UNMAP` или смерти процесса.
pub const SYS_MEM_ANON: usize = 74;
/// Перенос анонимных страниц между AS без копии: `MEM_MOVE(src_as, kinds,
/// dst_as, src_va, dst_va, len) -> 0`, `kinds = src_kind | dst_kind << 8 |
/// rights << 16`; не больше [`MEM_MOVE_MAX_PAGES`] страниц за вызов.
pub const SYS_MEM_MOVE: usize = 75;
/// Потолок `MEM_MOVE` за вызов (страниц 4К; 8 МиБ).
pub const MEM_MOVE_MAX_PAGES: usize = 2048;
/// Нотификация приёмника канала: `IPC_CHANNEL_NOTIFY(ch, ch_kind, sync,
/// sync_kind, badge) -> 0` (право READ на канале, WAIT на хендле). Каждая
/// доставка и close будят хендл словом `badge` — wait-any по многим
/// каналам на одном хендле (`SLEEP_WAIT` с дедлайном).
pub const SYS_IPC_CHANNEL_NOTIFY: usize = 76;
/// `sync` для снятия нотификации канала.
pub const IPC_NOTIFY_NONE: usize = usize::MAX;
/// `MEM_MAP_RANGE(frame, kinds, as, va, word, range) -> 0` — часть окна
/// капа: `kinds = frame_kind | as_kind << 8`, `range = first_page |
/// pages << 32` (страницы от начала окна капа).
pub const SYS_MEM_MAP_RANGE: usize = 77;
/// `MEM_SLICE_AT(frame, kind, byte_off, len) -> handle` — срез по
/// смещению от начала окна капа (не по физадресу).
pub const SYS_MEM_SLICE_AT: usize = 78;
/// `POOL_QUERY(pool, kind) -> pages` — the pages the caller can still
/// draw from the pool (the pool's remainder, capped by its group's
/// memory headroom). Needs ALLOC on the pool.
pub const SYS_POOL_QUERY: usize = 79;
/// Загрузка CPU (правка 2026-12-10):
/// `CPU_STATS(cpu) -> (rax = busy, rdx = idle)` — накопленное время
/// ядра `cpu` в тиках шкалы `TIME_FREQ` с его старта: занят (задачи и
/// ядро) и простой (hlt). `cpu = usize::MAX` — `rax` = число ядер.
/// Без капа: агрегаты по ядру не называют ни задачу, ни процесс (то же,
/// что видно по собственному TIME_NOW); номер за пределом —
/// `BAD_ARGUMENT`.
pub const SYS_CPU_STATS: usize = 80;
/// Время CPU процесса (правка 2026-12-10):
/// `AS_CPU_TIME(as, kind) -> ticks` — сколько процесс-владелец
/// адресного пространства исполнялся, в тиках `TIME_FREQ`. Право
/// `READ` на кап AS: время процесса видит тот, кто его держит
/// (супервизор, SRV.Exec), не любой.
pub const SYS_AS_CPU_TIME: usize = 81;
/// `POOL_SPLIT(parent_pool, kind, pages, max_order) -> owned_subpool` —
/// carves a bounded sub-pool out of `parent_pool` (`max_order == usize::MAX`
/// inherits the parent's max_order). Destroying/revoking the sub-pool
/// refunds remaining pages back to the parent.
pub const SYS_POOL_SPLIT: usize = 82;
/// `POOL_SPLIT` flag in the cap kind's word: the sub-pool is a ceiling. It
/// takes nothing from the parent until it is drawn from, and then no more
/// than leaves the parent `keep` pages (the fifth argument).
pub const POOL_CEILING: usize = 1 << 8;
/// `TASK_INTERRUPT(task, kind)` (2026-12-11, право SCHED): оборвать одно
/// блокирующее ожидание задачи — см. `system_impl::abi::SYS_TASK_INTERRUPT`.
pub const SYS_TASK_INTERRUPT: usize = 83;
/// Upcall потока: исключения и толчки (PLAN 5.3) — см.
/// `system_impl::abi::SYS_THREAD_UPCALL_SET` и т. д.
pub const SYS_THREAD_UPCALL_SET: usize = 84;
pub const SYS_UPCALL_RETURN: usize = 85;
pub const SYS_TASK_KICK: usize = 86;
pub const SYS_UPCALL_BLOCK: usize = 87;
/// Резерв адресов без памяти (PLAN 5.4): `MEM_RESERVE(pool, kinds, as, va,
/// len, rights) -> 0`, аргументы как у `MEM_ANON`; страница коммитится
/// из пула при первом касании — см. `system_impl::abi::SYS_MEM_RESERVE`.
pub const SYS_MEM_RESERVE: usize = 88;
/// `MEM_UNRESERVE(as, kind, va, len) -> 0`: снять резервы и вернуть пулу
/// закоммиченные в них страницы.
pub const SYS_MEM_UNRESERVE: usize = 89;
/// `CPU_STATS(STATS_MEMORY) -> (rax = свободно, rdx = всего)` — кадры 4К
/// пользовательского бюджета машины (тот же агрегат без имён).
pub const STATS_MEMORY: usize = usize::MAX - 1;
/// Read UTC nanoseconds, or Unavailable before RTC synchronization.
pub const SYS_TIME_REALTIME: usize = 66;
/// Publish the RTC anchor using the HPET frame capability.
pub const SYS_TIME_SET_REALTIME: usize = 67;
/// `TIME_BOOT() -> тики с входа в ядро` (U4): шкала TIME_NOW от эпохи
/// запуска — uptime/CLOCK_BOOTTIME; абсолютные дедлайны остаются в
/// сырых тиках TIME_NOW.
pub const SYS_TIME_BOOT: usize = 90;
/// Copy private anonymous pages and reservations between two owned address spaces.
/// `AS_SNAPSHOT(source, destination, pool, pool_kind, skip_page, 0)`.
/// A nonzero `skip_page` leaves room for a new loader tranche.
pub const SYS_AS_SNAPSHOT: usize = 91;
/// Copy frame-backed, pooled write-back RAM in a selected virtual interval.
/// `AS_SNAPSHOT_RANGE(source, destination, pool, pool_kind, start, end)`.
pub const SYS_AS_SNAPSHOT_RANGE: usize = 92;
pub const BOOT_CAP_ROOT_GROUP: usize = 0x100;
pub const BOOT_CAP_SELF_AS: usize = 0x101;
pub const BOOT_CAP_ROOT_POOL: usize = 0x102;
/// v5: the boot pack (`/nomad/boot.pak`) — one frame range over the
/// whole pack, module 0's only (init maps it and finds files by name).
pub const BOOT_CAP_PACK: usize = 0x103;
/// The kernel log ring (`arch_x86::klog`): header page + data, owned by
/// module 0, which hands the log server a read-only view.
pub const BOOT_CAP_LOG: usize = 0x104;

/// Слово пробуждения футекса (бейдж signal'а очереди).
pub const FUTEX_WAKE_WORD: usize = 1;
/// Бейдж таймаута в результате `FUTEX_WAIT` (сработал дедлайн).
pub const FUTEX_TIMEOUT_BADGE: usize = 1 << 63;
/// Бейдж прерывания в результате `SLEEP_WAIT`/`FUTEX_WAIT` (`TASK_INTERRUPT`).
pub const SLEEP_INTR_BADGE: usize = 1 << 62;
/// `cpu` «на усмотрение ядра» для `MSI_ALLOC` (цель по умолчанию).
pub const MSI_CPU_DEFAULT: usize = usize::MAX;

// ---------- Виды квот групп задач («символы», шаг 22) ----------
// Зеркало system_types::task_group (источник — ядро; charge/refund-пары —
// в доке system_impl::task_group).

/// Физпамять: страницы 4К всех MEM_ALLOC-диапазонов группы.
pub const TG_QUOTA_MEM: usize = 0;
/// Воркеры: планировочные контексты (потоки).
pub const TG_QUOTA_WORKERS: usize = 1;
/// Программы: записи TCB.
pub const TG_QUOTA_TCBS: usize = 2;
/// Процессы: члены группы (AS_CREATE).
pub const TG_QUOTA_PROCS: usize = 3;
/// IPC-каналы: записи реестра каналов.
pub const TG_QUOTA_CHANNELS: usize = 4;
/// Дочерние группы (вложенность).
pub const TG_QUOTA_GROUPS: usize = 5;
/// Пер-процессная квота кап-таблиц, наследуемая членами (AS_CREATE).
/// Не счётчик: usage для вида не ведётся.
pub const TG_QUOTA_CAPS: usize = 6;
/// Одалженные воркеры (шаг 23, URPC): заряд — WORKER_DONATE (группе
/// приёмника), возврат — WORKER_RETURN и смерть донат-воркера.
pub const TG_QUOTA_LOANS: usize = 7;
/// Самый важный приоритет (меньше — важнее), который могут просить задачи
/// группы (TASK_CTX_CREATE, TASK_SET_PRIO). Действует строжайший лимит
/// цепочки. Не счётчик: usage для вида не ведётся.
pub const TG_QUOTA_PRIO: usize = 8;
/// Число видов квот.
pub const TG_QUOTA_KINDS: usize = 9;
/// «Без лимита» (значение по умолчанию).
pub const TG_QUOTA_UNLIMITED: u64 = u64::MAX;

// ---------- аргументы ABI ----------

/// Значение аргумента `kind` для записи владения.
pub const CAP_KIND_OWNED: usize = 0;
/// Значение аргумента `kind` для ссылки.
pub const CAP_KIND_REF: usize = 1;

/// Бейдж не передан.
pub const NO_BADGE: usize = 0;

/// `MEM_MAP`'s rights word: the memory type rides bits 32..34
/// (mirror of the kernel's `abi::MAP_CACHE_*`).
pub const MAP_CACHE_SHIFT: u32 = 32;
/// The range's own type (pool memory: writeback).
pub const MAP_CACHE_DEFAULT: usize = 0;
/// Write-combining.
pub const MAP_CACHE_WC: usize = 1;
/// Uncacheable.
pub const MAP_CACHE_UC: usize = 2;
/// `MEM_MAP`'s rights word, bit 34: a pinned mapping (mirror of the
/// kernel's `abi::MAP_PIN`). A server maps a client's frame with it;
/// the client revoking the frame or dying leaves the mapping and its
/// frames alone until the server unmaps it.
pub const MAP_PIN: usize = 1 << 34;

/// Единственный поддерживаемый срок `SLEEP_WAIT` — «ждать вечно».
pub const SLEEP_DEADLINE_FOREVER: usize = usize::MAX;

/// Бит результата `SLEEP_WAKE`: разбужен ровно один ожидающий.
pub const WAKE_WOKE: usize = 1;
/// Бит результата `SLEEP_WAKE`: доставка шла на чужое ядро (mailbox + IPI).
pub const WAKE_CROSS_CORE: usize = 1 << 1;

// ---------- Шаг 24: флаги и слова новых сисколлов ----------

/// Флаг IPC_SEND/TRY_SEND: копия капа вместо переноса.
pub const IPC_CAP_COPY: usize = 1;

/// Действие TASK_RESUME: продолжить с rip фолта.
pub const RESUME_CONTINUE: usize = 0;
/// Действие TASK_RESUME: продолжить с новым rip.
pub const RESUME_SET_RIP: usize = 1;
/// Действие TASK_RESUME: убить (закрыть цикл фолта).
pub const RESUME_KILL: usize = 2;

/// Размер буфера TASK_FAULT_INFO/CAP_INFO (4 слова).
pub const INFO_BUF_WORDS: usize = 4;
pub const INFO_BUF_BYTES: usize = INFO_BUF_WORDS * 8;

/// Слово смерти EXIT_BIND: добровольный TASK_EXIT(статус).
pub const TASK_DEATH_EXIT: usize = 1 << 60;
/// Слово смерти EXIT_BIND: убита TASK_KILL/TASK_GROUP_KILL.
pub const TASK_DEATH_KILL: usize = 1 << 61;
/// Слово смерти EXIT_BIND: добита фолтом без fault-bind (+ вектор).
pub const TASK_DEATH_FAULT: usize = 1 << 62;

/// Потолок капов в одном сообщении канала (хендлы-в-сообщении).
pub const IPC_MAX_MSG_CAPS: usize = 4;

// ---------- коды ошибок (зеркало system_impl::syserr::code) ----------

pub mod code {
    pub const BAD_SYSCALL: u32 = 1;
    pub const BAD_ARGUMENT: u32 = 2;
    pub const BAD_CAP_HANDLE: u32 = 3;
    pub const BAD_CAP_TYPE: u32 = 4;
    pub const UNSUPPORTED_DEADLINE: u32 = 5;
    pub const QUEUE_EXHAUSTED: u32 = 6;
    pub const UNAVAILABLE: u32 = 7;
    /// Task-группа: контекст не в состоянии Init (старт/привязка TLS/регистры).
    pub const TASK_NOT_INIT: u32 = 8;
    /// Task-группа: контекст без регистров (TASK_CTX_REGS до TASK_START).
    pub const TASK_NO_REGS: u32 = 9;
    /// TCB-записи нет (снята CAP_DESTROY_OWNED над TcbKObj).
    pub const TASK_NO_TCB: u32 = 10;
    /// Реестр TCB исчерпан.
    pub const TASK_TCB_EXHAUSTED: u32 = 11;
    /// Группа задач не пуста (живы члены/дети; kill-группы в ядре нет).
    pub const TASK_GROUP_NOT_EMPTY: u32 = 12;
    /// Группы нет (чужой тип/индекс или запись снята).
    pub const TASK_GROUP_NO_SUCH: u32 = 13;
    /// Реестр групп исчерпан.
    pub const TASK_GROUP_EXHAUSTED: u32 = 14;
    /// Заряд упёрся в лимит группы (walk-up).
    pub const TASK_GROUP_QUOTA: u32 = 15;
    /// Неизвестный вид квоты (аргумент вне TG_QUOTA_KINDS).
    pub const TASK_GROUP_BAD_QUOTA: u32 = 16;
    /// Операция требует остановленную фолтом задачу (шаг 24).
    pub const TASK_NOT_FAULTED: u32 = 17;
    /// Неизвестное действие TASK_RESUME (шаг 24).
    pub const TASK_BAD_ACTION: u32 = 18;
    /// Задача приговорена (kill_pending; шаг 24).
    pub const TASK_KILL_PENDING: u32 = 19;

    pub const CAP_INVALID_TYPE: u32 = 100;
    pub const CAP_NOT_FOUND: u32 = 101;
    pub const CAP_HAS_REFERENCES: u32 = 102;
    pub const CAP_REFERENCE_LIMIT: u32 = 103;
    pub const CAP_RIGHTS_MISMATCH: u32 = 104;
    pub const CAP_ALREADY_MAPPED: u32 = 105;
    pub const CAP_LIMIT: u32 = 106;
    pub const CAP_ALLOCATOR: u32 = 107;
    pub const CAP_IN_USE: u32 = 108;
    pub const CAP_TABLE_EXHAUSTED: u32 = 109;

    pub const MAP_ALREADY_MAPPED: u32 = 200;
    pub const MAP_OUT_OF_MEMORY: u32 = 201;
    pub const MAP_NOT_ALIGNED: u32 = 202;
    pub const MAP_UNSUPPORTED_SIZE: u32 = 203;
    pub const MAP_INVALID_LENGTH: u32 = 204;
    pub const MAP_OUT_OF_REGION: u32 = 205;
    pub const MAP_NOT_MAPPED: u32 = 206;
    pub const MAP_PERMISSION_DENIED: u32 = 207;
    pub const MAP_COPY_FAULT: u32 = 208;

    pub const NOTIFY_NO_QUEUE: u32 = 300;
    pub const NOTIFY_NO_BINDING: u32 = 301;
    pub const NOTIFY_BAD_STATE: u32 = 302;

    pub const REG_EXHAUSTED: u32 = 400;
    pub const REG_NOT_OWNER: u32 = 401;
    pub const REG_UNKNOWN: u32 = 402;

    pub const PROC_UNKNOWN: u32 = 500;
    pub const PROC_EXHAUSTED: u32 = 501;
    pub const PROC_SAME_PROCESS: u32 = 502;

    pub const FRAME_EXHAUSTED: u32 = 600;
    pub const FRAME_NO_SUCH_FRAME: u32 = 601;
    pub const FRAME_ORDER_TOO_LARGE: u32 = 602;
    pub const FRAME_EMPTY: u32 = 603;
    /// Сид-диапазон MMIO (immortal): CAP_DESTROY_OWNED — успех без возврата.
    pub const FRAME_IMMORTAL: u32 = 604;
    pub const FRAME_BUSY: u32 = 605;

    // Пулы (700..=703): MEM_ALLOC-семейство.
    pub const POOL_EXHAUSTED: u32 = 700;
    pub const POOL_NO_SUCH_POOL: u32 = 701;
    pub const POOL_QUOTA: u32 = 702;
    pub const POOL_ORDER_TOO_LARGE: u32 = 703;

    // Адресные пространства (800..=801): MEM_MAP/UNMAP.
    pub const SPACE_EXHAUSTED: u32 = 800;
    pub const SPACE_NO_SUCH_SPACE: u32 = 801;

    // Каналы/IPC (шаг 15/23): 810..=829.
    pub const CHANNEL_EXHAUSTED: u32 = 810;
    pub const CHANNEL_NO_SUCH_CHANNEL: u32 = 811;
    pub const IPC_WOULD_BLOCK: u32 = 812;
    pub const IPC_CLOSED: u32 = 813;
    /// Донат в процесс без upcall-точки (шаг 23).
    pub const IPC_NO_UPCALL: u32 = 814;
    /// WORKER_RETURN без активного доната (шаг 23).
    pub const IPC_NO_DONATION: u32 = 815;
    /// Цепочка донатов глубже MAX_DONATION_DEPTH (шаг 23).
    pub const IPC_DONATE_DEPTH: u32 = 816;
    /// Буфер хендлов приёмника меньше числа капов сообщения (шаг 24).
    pub const IPC_CAP_OVERFLOW: u32 = 817;
    /// Сообщение с капами — приёмнику без буфера хендлов (шаг 24).
    pub const IPC_HAS_CAPS: u32 = 818;
    /// Блокирующий IPC_SEND/IPC_RECV прерван `TASK_INTERRUPT` (EINTR).
    pub const IPC_INTERRUPTED: u32 = 819;
    /// Слово футекса не совпало с ожидаемым (шаг 25: EAGAIN-семантика
    /// Linux — конкурент успел сменить слово до парковки).
    pub const FUTEX_VALUE_MISMATCH: u32 = 819;

    // DMA/устройства: 900..=999 (зеркало system_impl::syserr::code и
    // crate::dma::dma_code — полоса синхронизирована целиком).
    pub const DEVICE_EXHAUSTED: u32 = 900;
    pub const DEVICE_NOT_FOUND: u32 = 901;
    pub const DEVICE_DUPLICATE: u32 = 902;
    pub const DEVICE_BAD_ID: u32 = 903;
    /// Окна ECAM нет (видовая запись BADGE_ECAM не найдена) — динамическая
    /// регистрация закрыта (п.12).
    pub const DEVICE_NO_ECAM: u32 = 904;
    /// Кап — не видовой ECAM-спан (identity-проверка гейта п.12).
    pub const DEVICE_NOT_ECAM: u32 = 905;
    pub const DMA_NO_IOMMU: u32 = 910;
    pub const DMA_ALREADY_ATTACHED: u32 = 911;
    pub const DMA_NOT_ATTACHED: u32 = 912;
    pub const DMA_ALREADY_MAPPED: u32 = 913;
    pub const DMA_EXHAUSTED: u32 = 914;
    pub const DMA_NOT_MAPPED: u32 = 915;
    pub const DMA_IOMMU: u32 = 916;
    /// Линия MSI не выделена (free/route по невыделенной; шаг 25).
    pub const MSI_NOT_ALLOCATED: u32 = 917;
    /// Домен MSI-линий исчерпан (пул векторов; шаг 25).
    pub const MSI_EXHAUSTED: u32 = 918;
    /// Целевой CPU недопустим (шаг 25).
    pub const MSI_INVALID_CPU: u32 = 919;
    /// `DMA_ATTACH`, `MSI_ALLOC`: another device the IOMMU cannot tell
    /// from this one (both are behind a bridge to conventional PCI) has a
    /// domain or interrupts.
    pub const DMA_GROUP_BUSY: u32 = 920;
}

/// Род капа в аргументе `kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapKind {
    Owned,
    Ref,
}

impl CapKind {
    /// Аргумент ABI для рода.
    pub const fn to_arg(self) -> usize {
        match self {
            Self::Owned => CAP_KIND_OWNED,
            Self::Ref => CAP_KIND_REF,
        }
    }

    /// Разбор аргумента `kind`; неизвестное — `None` (не молчаливый Owned).
    pub const fn from_arg(value: usize) -> Option<Self> {
        match value {
            CAP_KIND_OWNED => Some(Self::Owned),
            CAP_KIND_REF => Some(Self::Ref),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_numbers_are_unique() {
        let all = [
            SYS_CAP_MINT,
            SYS_CAP_DESTROY,
            SYS_CAP_DESTROY_OWNED,
            SYS_CAP_RIGHTS,
            SYS_CAP_REVOKE,
            SYS_BOOT_INFO_QUERY,
            SYS_TASK_EXIT,
            SYS_TASK_CREATE,
            SYS_TASK_CTX_CREATE,
            SYS_TASK_CTX_REGS,
            SYS_TASK_START,
            SYS_TASK_TLS,
            SYS_IPC_UPCALL_REGISTER,
            SYS_IPC_WORKER_DONATE,
            SYS_IPC_WORKER_RETURN,
            SYS_TASK_GROUP_CREATE,
            SYS_TASK_GROUP_DESTROY,
            SYS_TASK_GROUP_LIMIT,
            SYS_TASK_GROUP_QUERY,
            SYS_TIME_NOW,
            SYS_TIME_FREQ,
            SYS_SLEEP_HANDLE_CREATE,
            SYS_SLEEP_WAIT,
            SYS_SLEEP_WAKE,
            SYS_IRQ_BIND,
            SYS_MEM_ALLOC,
            SYS_MEM_MAP,
            SYS_MEM_UNMAP,
            SYS_AS_CREATE,
            SYS_CAP_MINT_INTO,
            SYS_IPC_CHANNEL_CREATE,
            SYS_IPC_SEND,
            SYS_IPC_RECV,
            SYS_IPC_TRY_SEND,
            SYS_IPC_TRY_RECV,
            SYS_IPC_CHANNEL_CLOSE,
            SYS_IPC_CHANNEL_ORPHAN_CLOSE,
            SYS_PANIC_WRITE,
            SYS_IPC_CHANNEL_NOTIFY,
            SYS_MEM_MAP_RANGE,
            SYS_MEM_SLICE_AT,
            SYS_POOL_QUERY,
            SYS_POOL_SPLIT,
            SYS_TASK_INTERRUPT,
            SYS_THREAD_UPCALL_SET,
            SYS_UPCALL_RETURN,
            SYS_TASK_KICK,
            SYS_UPCALL_BLOCK,
            SYS_MEM_RESERVE,
            SYS_MEM_UNRESERVE,
            SYS_DEVICE_REGISTER,
            SYS_DMA_ATTACH,
            SYS_DMA_MAP,
            SYS_DMA_ADDRESS,
            SYS_DMA_UNMAP,
            SYS_MEM_PROTECT,
            SYS_TASK_KILL,
            SYS_TASK_EXIT_BIND,
            SYS_TASK_FAULT_BIND,
            SYS_TASK_FAULT_INFO,
            SYS_TASK_RESUME,
            SYS_TASK_YIELD,
            SYS_TASK_SET_PRIO,
            SYS_TASK_GROUP_KILL,
            SYS_WORKER_RECALL,
            SYS_CAP_INFO,
            SYS_IRQ_UNBIND,
            SYS_IRQ_ACK,
        ];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "номера сисколлов обязаны различаться");
                }
            }
        }
    }

    #[test]
    fn cap_kind_roundtrip() {
        assert_eq!(CapKind::Owned.to_arg(), CAP_KIND_OWNED);
        assert_eq!(CapKind::Ref.to_arg(), CAP_KIND_REF);
        assert_eq!(CapKind::from_arg(0), Some(CapKind::Owned));
        assert_eq!(CapKind::from_arg(1), Some(CapKind::Ref));
        assert_eq!(CapKind::from_arg(2), None);
    }
}
