//! Кодирование ошибок сисколлов в отрицательные коды ABI.
//!
//! `SyscallFrame::set_syscall_result` задокументирован как «значение при успехе,
//! `-(код ошибки)` при неудаче», а сама кодировка отнесена к сисколл-слою.
//! Поэтому таблица живёт здесь, а не рядом с внутренними `CapError`/`MapError`:
//! их варианты можно переименовывать и переставлять, а коды ABI заморожены.
//!
//! Полосы: `SysError` 1..=99, `CapError` 100..=199, `MapError` 200..=299,
//! `NotifyError` 300..=399, `RegistryError` 400..=499, `ProcessError` 500..=599,
//! `FrameError` 600..=699, `PoolError` 700..=799, `SpaceError`/каналы 800..=829,
//! `IpcError` 810..=829 (шаг 15).
//! Коды ограничены [`MAX_CODE`], поэтому ошибки занимают ровно верхние 64 КиБ
//! `usize`, а значения успеха в этой полосе считаются зарезервированными.

use system_types::aspace::SpaceError;
use system_types::capability::CapError;
use system_types::channel::ChannelError;
use system_types::frames::FrameError;
use system_types::pool::PoolError;
use system_types::process_table::ProcessError;
use system_types::tcb::TcbError;
use system_types::task_group::TaskGroupError;
use system_types::traits::vm::MapError;
use task_manager::notification::NotifyError;
use task_manager::registry::RegistryError;

/// Отказ транспортного слоя IPC (шаг 15, полоса 810..=829;
/// расширено шагом 23 — донат воркера).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    /// Неблокирующий вызов при полном (send) либо пустом (recv) кольце.
    WouldBlock,
    /// Канал закрыт (graceful): отправка запрещена, приём дочитал остаток.
    Closed,
    /// Блокирующий приём/отправка прерван `TASK_INTERRUPT` (2026-12-11).
    Interrupted,
    /// Донат в процесс без зарегистрированной upcall-точки
    /// (`WORKER_DONATE`; шаг 23).
    NoUpcall,
    /// `WORKER_RETURN` без активного доната (стек пуст).
    NoDonation,
    /// Цепочка донатов глубже `MAX_DONATION_DEPTH` (A→B→C и глубже).
    DonateDepth,
    /// Шаг 24 (хендлы-в-сообщении): буфер хендлов приёмника меньше числа
    /// капов сообщения (сообщение остаётся в канале — потерь нет).
    CapOverflow,
    /// Шаг 24: сообщение с капами пришло в приёмник без буфера хендлов
    /// (старый протокол IPC_RECV); сообщение остаётся в канале.
    HasCaps,
}

/// Наибольший код ошибки: под отрицательные коды отведены верхние 64 КиБ `usize`.
pub const MAX_CODE: u32 = 0xFFFF;

/// Отказ task-группы (спавн/старт/TLS): полоса SysError, коды 8..=9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskError {
    /// Операция требует контекст в состоянии Init: TASK_START/
    /// `TASK_TLS`/`TASK_CTX_REGS` над уже запущенным, заблокированным
    /// или умершим контекстом.
    NotInit,
    /// TASK_START над контекстом без настроенных регистров: ядро не
    /// парсит ELF — вход/стек обязан сообщить `TASK_CTX_REGS` до старта.
    NoRegs,
    /// Шаг 24: операция требует остановленную фолтом задачу
    /// (`TASK_RESUME`/`TASK_FAULT_INFO` над не-Faulted).
    NotFaulted,
    /// Шаг 24: неизвестное действие `TASK_RESUME` (вне RESUME_*).
    BadAction,
    /// Шаг 24: задача приговорена (kill_pending) — старт/возобновление/
    /// приоритет/отзыв отклоняются, казнь уже назначена.
    KillPending,
}

/// Замороженные коды ABI. Значения и порядок не менять: их знает userspace.
pub mod code {
    // SysError: 1..=99
    /// Неизвестный номер сискола.
    pub const BAD_SYSCALL: u32 = 1;
    /// Аргумент вне допустимого диапазона (в том числе неизвестный род капа).
    pub const BAD_ARGUMENT: u32 = 2;
    /// Хендл капа не разбирается: мусор в старших 16 битах.
    pub const BAD_CAP_HANDLE: u32 = 3;
    /// Тип капа в хендле не совпал с ожидаемым типом сискола.
    pub const BAD_CAP_TYPE: u32 = 4;
    /// Срок ожидания не поддерживается (поддержан только «ждать вечно»).
    pub const UNSUPPORTED_DEADLINE: u32 = 5;
    /// Очереди ожидания исчерпаны.
    pub const QUEUE_EXHAUSTED: u32 = 6;
    /// Подсистема не доступна на платформе (нет таймера).
    pub const UNAVAILABLE: u32 = 7;
    /// Task-группа: контекст не в состоянии Init (старт/привязка TLS/регистры).
    pub const TASK_NOT_INIT: u32 = 8;
    /// Task-группа: контекст без регистров (TASK_CTX_REGS до TASK_START).
    pub const TASK_NO_REGS: u32 = 9;
    /// TCB-записи нет: чужой тип, индекс за счётчиком или запись снята
    /// (CAP_DESTROY_OWNED над TcbKObj).
    pub const TASK_NO_TCB: u32 = 10;
    /// Реестр TCB исчерпан.
    pub const TASK_TCB_EXHAUSTED: u32 = 11;
    /// Группа задач не пуста: живы члены (процессы) или дочерние группы
    /// (шаг 22; kill-группы в ядре нет — смерть у держателей капов).
    pub const TASK_GROUP_NOT_EMPTY: u32 = 12;
    /// Группы нет: чужой тип, индекс за счётчиком или запись снята
    /// (TASK_GROUP_DESTROY/ревокация капа группы).
    pub const TASK_GROUP_NO_SUCH: u32 = 13;
    /// Реестр групп исчерпан (индексы монотонны и не перевыдаются).
    pub const TASK_GROUP_EXHAUSTED: u32 = 14;
    /// Заряд упёрся в лимит группы на одном из уровней цепочки
    /// (walk-up, cgroups v2: лимит проверяется на каждом уровне).
    pub const TASK_GROUP_QUOTA: u32 = 15;
    /// Неизвестный вид квоты (аргумент вне TG_QUOTA_KINDS).
    pub const TASK_GROUP_BAD_QUOTA: u32 = 16;
    /// Task-группа (шаг 24): операция требует остановленную фолтом задачу.
    pub const TASK_NOT_FAULTED: u32 = 17;
    /// Task-группа (шаг 24): неизвестное действие TASK_RESUME.
    pub const TASK_BAD_ACTION: u32 = 18;
    /// Task-группа (шаг 24): задача приговорена (kill_pending).
    pub const TASK_KILL_PENDING: u32 = 19;

    // CapError: 100..=199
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

    // MapError: 200..=299
    pub const MAP_ALREADY_MAPPED: u32 = 200;
    pub const MAP_OUT_OF_MEMORY: u32 = 201;
    pub const MAP_NOT_ALIGNED: u32 = 202;
    pub const MAP_UNSUPPORTED_SIZE: u32 = 203;
    pub const MAP_INVALID_LENGTH: u32 = 204;
    pub const MAP_OUT_OF_REGION: u32 = 205;
    pub const MAP_NOT_MAPPED: u32 = 206;
    pub const MAP_PERMISSION_DENIED: u32 = 207;
    pub const MAP_COPY_FAULT: u32 = 208;

    // NotifyError: 300..=399; вложенный RegistryError уходит в полосу 400..=499
    pub const NOTIFY_NO_QUEUE: u32 = 300;
    pub const NOTIFY_NO_BINDING: u32 = 301;
    pub const NOTIFY_BAD_STATE: u32 = 302;

    // RegistryError: 400..=499
    pub const REG_EXHAUSTED: u32 = 400;
    pub const REG_NOT_OWNER: u32 = 401;
    pub const REG_UNKNOWN: u32 = 402;

    // ProcessError: 500..=599
    pub const PROC_UNKNOWN: u32 = 500;
    pub const PROC_EXHAUSTED: u32 = 501;
    pub const PROC_SAME_PROCESS: u32 = 502;

    // FrameError: 600..=699. Вложенные Allocator(MapError) и Pool(PoolError)
    // разворачиваются в свои полосы (200..=299 и 700..=799), как
    // NotifyError::Registry — в 400..=499.
    pub const FRAME_EXHAUSTED: u32 = 600;
    pub const FRAME_NO_SUCH_FRAME: u32 = 601;
    pub const FRAME_ORDER_TOO_LARGE: u32 = 602;
    pub const FRAME_EMPTY: u32 = 603;
    pub const FRAME_IMMORTAL: u32 = 604;
    /// The range's memory type is changing, or cannot change while mapped.
    pub const FRAME_BUSY: u32 = 605;

    // PoolError: 700..=799
    pub const POOL_EXHAUSTED: u32 = 700;
    pub const POOL_NO_SUCH_POOL: u32 = 701;
    pub const POOL_QUOTA: u32 = 702;
    pub const POOL_ORDER_TOO_LARGE: u32 = 703;

    // SpaceError: 800..=899
    pub const SPACE_EXHAUSTED: u32 = 800;
    pub const SPACE_NO_SUCH_SPACE: u32 = 801;

    // ChannelError/IPC (шаг 15): 810..=829
    /// Реестр каналов исчерпан.
    pub const CHANNEL_EXHAUSTED: u32 = 810;
    /// Канала нет (или уже нет).
    pub const CHANNEL_NO_SUCH_CHANNEL: u32 = 811;
    /// Неблокирующий вызов: кольцо полно / пусто.
    pub const IPC_WOULD_BLOCK: u32 = 812;
    /// Канал закрыт (graceful: остаток дочитан).
    pub const IPC_CLOSED: u32 = 813;
    /// Донат в процесс без upcall-точки (шаг 23).
    pub const IPC_NO_UPCALL: u32 = 814;
    /// `WORKER_RETURN` без активного доната (шаг 23).
    pub const IPC_NO_DONATION: u32 = 815;
    /// Цепочка донатов глубже `MAX_DONATION_DEPTH` (шаг 23).
    pub const IPC_DONATE_DEPTH: u32 = 816;
    /// Буфер хендлов приёмника меньше числа капов сообщения (шаг 24).
    pub const IPC_CAP_OVERFLOW: u32 = 817;
    /// Сообщение с капами — приёмнику без буфера хендлов (шаг 24).
    pub const IPC_HAS_CAPS: u32 = 818;
    /// Блокирующий IPC_SEND/IPC_RECV прерван `TASK_INTERRUPT` (EINTR).
    pub const IPC_INTERRUPTED: u32 = 819;

    // DMA/устройства: 900..=999 (коды — crate::dma::dma_code)
    /// Реестр устройств исчерпан.
    pub const DEVICE_EXHAUSTED: u32 = 900;
    /// Устройства с таким id нет.
    pub const DEVICE_NOT_FOUND: u32 = 901;
    /// Устройство уже зарегистрировано.
    pub const DEVICE_DUPLICATE: u32 = 902;
    /// Requester ID вне диапазона.
    pub const DEVICE_BAD_ID: u32 = 903;
    /// Окна ECAM нет — динамическая регистрация закрыта.
    pub const DEVICE_NO_ECAM: u32 = 904;
    /// Кап — не видовой ECAM-спан.
    pub const DEVICE_NOT_ECAM: u32 = 905;
    /// За устройством нет IOMMU.
    pub const DMA_NO_IOMMU: u32 = 910;
    /// Устройство уже привязано к домену.
    pub const DMA_ALREADY_ATTACHED: u32 = 911;
    /// Устройство не привязано (map без attach).
    pub const DMA_NOT_ATTACHED: u32 = 912;
    /// Пара (устройство, кадр) уже замаплена.
    pub const DMA_ALREADY_MAPPED: u32 = 913;
    /// Реестр мап исчерпан.
    pub const DMA_EXHAUSTED: u32 = 914;
    /// Мапы нет (или уже нет).
    pub const DMA_NOT_MAPPED: u32 = 915;
    /// Общий отказ IOMMU.
    pub const DMA_IOMMU: u32 = 916;

    // MSI (шаг 25): 917..=919 (полоса DMA/устройств — сообщения рядом)
    /// Линия MSI не выделена (free/route по невыделенной).
    pub const MSI_NOT_ALLOCATED: u32 = 917;
    /// Домен MSI-линий исчерпан (пул векторов).
    pub const MSI_EXHAUSTED: u32 = 918;
    /// Целевой CPU недопустим.
    pub const MSI_INVALID_CPU: u32 = 919;
    /// Another device the IOMMU cannot tell from this one has a domain or
    /// interrupts.
    pub const DMA_GROUP_BUSY: u32 = 920;

    // Футекс (шаг 25): 819 (полоса IPC/sleep-смежных)
    /// Слово футекса не совпало с ожидаемым (EAGAIN-семантика Linux:
    /// конкурент успел сменить слово до парковки).
    pub const FUTEX_VALUE_MISMATCH: u32 = 819;
}

/// Ошибка сисколл-слоя: собственная полоса плюс обёртки над внутренними
/// ошибками подсистем, чтобы у каждой был стабильный код ABI.
#[derive(Debug)]
pub enum SysError {
    /// Неизвестный номер сискола.
    BadSyscall(usize),
    /// Аргумент вне допустимого диапазона.
    BadArgument,
    /// Хендл капа не разбирается.
    BadCapHandle(usize),
    /// Тип капа в хендле не совпал с ожидаемым: `got` против `want`.
    BadCapType { got: usize, want: usize },
    /// Срок ожидания не поддерживается.
    UnsupportedDeadline(u64),
    /// Подсистема не доступна на этой платформе (таймер без LAPIC).
    Unavailable,
    /// Очереди ожидания исчерпаны.
    QueueExhausted,
    /// Отказ task-группы: спавн/старт/привязка TLS/регистры.
    Task(TaskError),
    /// Отказ реестра TCB (шаг 20: полоса SysError, коды 10..=11).
    Tcb(TcbError),
    /// Отказ групп задач/квот (шаг 22: полоса SysError, коды 12..=16).
    TaskGroup(TaskGroupError),
    /// Ошибка подсистемы капов.
    Cap(CapError),
    /// Ошибка подсистемы памяти.
    Map(MapError),
    /// Ошибка подсистемы очередей ожидания.
    Notify(NotifyError),
    /// Ошибка реестра задач.
    Registry(RegistryError),
    /// Ошибка реестра процессов.
    Process(ProcessError),
    /// Ошибка реестра диапазонов кадров.
    Frame(FrameError),
    /// Ошибка реестра пулов.
    Pool(PoolError),
    /// Ошибка реестра адресных пространств.
    Space(SpaceError),
    /// Ошибка реестра IPC-каналов (шаг 15).
    Channel(ChannelError),
    /// Отказ транспортного слоя IPC: would-block / closed (шаг 15).
    Ipc(IpcError),
    /// Ошибка DMA-группы: устройства, домены, мапы (полоса 900..=999).
    Dma(u32),
    /// Код футекс-группы (шаг 25: полоса 819 — сверка значения слова).
    Futex(u32),
}

impl SysError {
    /// Код ABI этой ошибки (всегда в пределах [`MAX_CODE`], никогда не ноль).
    pub fn code(&self) -> u32 {
        match self {
            Self::BadSyscall(_) => code::BAD_SYSCALL,
            Self::BadArgument => code::BAD_ARGUMENT,
            Self::BadCapHandle(_) => code::BAD_CAP_HANDLE,
            Self::BadCapType { .. } => code::BAD_CAP_TYPE,
            Self::UnsupportedDeadline(_) => code::UNSUPPORTED_DEADLINE,
            Self::QueueExhausted => code::QUEUE_EXHAUSTED,
            Self::Task(e) => match e {
                TaskError::NotInit => code::TASK_NOT_INIT,
                TaskError::NoRegs => code::TASK_NO_REGS,
                TaskError::NotFaulted => code::TASK_NOT_FAULTED,
                TaskError::BadAction => code::TASK_BAD_ACTION,
                TaskError::KillPending => code::TASK_KILL_PENDING,
            },
            Self::Tcb(e) => tcb_code(e),
            Self::TaskGroup(e) => task_group_code(e),
            Self::Unavailable => code::UNAVAILABLE,
            Self::Cap(e) => cap_code(e),
            Self::Map(e) => map_code(e),
            Self::Notify(e) => match e {
                NotifyError::NoQueue(_) => code::NOTIFY_NO_QUEUE,
                NotifyError::NoBinding(_) => code::NOTIFY_NO_BINDING,
                NotifyError::BadState => code::NOTIFY_BAD_STATE,
                NotifyError::Registry(e) => registry_code(e),
            },
            Self::Registry(e) => registry_code(e),
            Self::Process(e) => process_code(e),
            Self::Frame(e) => frame_code(e),
            Self::Pool(e) => pool_code(e),
            Self::Space(e) => match e {
                SpaceError::Exhausted => code::SPACE_EXHAUSTED,
                SpaceError::NoSuchSpace(_) => code::SPACE_NO_SUCH_SPACE,
            },
            Self::Channel(e) => match e {
                ChannelError::Exhausted => code::CHANNEL_EXHAUSTED,
                ChannelError::NoSuchChannel(_) => code::CHANNEL_NO_SUCH_CHANNEL,
            },
            Self::Ipc(e) => match e {
                IpcError::WouldBlock => code::IPC_WOULD_BLOCK,
                IpcError::Closed => code::IPC_CLOSED,
                IpcError::Interrupted => code::IPC_INTERRUPTED,
                IpcError::NoUpcall => code::IPC_NO_UPCALL,
                IpcError::NoDonation => code::IPC_NO_DONATION,
                IpcError::DonateDepth => code::IPC_DONATE_DEPTH,
                IpcError::CapOverflow => code::IPC_CAP_OVERFLOW,
                IpcError::HasCaps => code::IPC_HAS_CAPS,
            },
            Self::Dma(c) => *c,
            Self::Futex(c) => *c,
        }
    }
}

fn tcb_code(e: &TcbError) -> u32 {
    match e {
        TcbError::Exhausted => code::TASK_TCB_EXHAUSTED,
        TcbError::NoSuchTcb(_) => code::TASK_NO_TCB,
    }
}

fn task_group_code(e: &TaskGroupError) -> u32 {
    match e {
        TaskGroupError::Exhausted => code::TASK_GROUP_EXHAUSTED,
        TaskGroupError::OutOfMemory => code::MAP_OUT_OF_MEMORY,
        TaskGroupError::NoSuchGroup(_) => code::TASK_GROUP_NO_SUCH,
        TaskGroupError::NotEmpty => code::TASK_GROUP_NOT_EMPTY,
        TaskGroupError::Quota { .. } => code::TASK_GROUP_QUOTA,
        TaskGroupError::BadQuota(_) => code::TASK_GROUP_BAD_QUOTA,
    }
}

impl From<TcbError> for SysError {
    fn from(e: TcbError) -> Self {
        Self::Tcb(e)
    }
}

impl From<TaskGroupError> for SysError {
    fn from(e: TaskGroupError) -> Self {
        Self::TaskGroup(e)
    }
}

fn cap_code(e: &CapError) -> u32 {
    match e {
        CapError::InvalidType => code::CAP_INVALID_TYPE,
        CapError::NotFound => code::CAP_NOT_FOUND,
        CapError::HasReferences => code::CAP_HAS_REFERENCES,
        CapError::ReferenceLimit => code::CAP_REFERENCE_LIMIT,
        CapError::RightsMismatch => code::CAP_RIGHTS_MISMATCH,
        CapError::AlreadyMapped => code::CAP_ALREADY_MAPPED,
        CapError::Limit => code::CAP_LIMIT,
        CapError::OutOfMemory => code::MAP_OUT_OF_MEMORY,
        CapError::Allocator => code::CAP_ALLOCATOR,
        CapError::InUse => code::CAP_IN_USE,
        CapError::TableExhausted => code::CAP_TABLE_EXHAUSTED,
    }
}

fn map_code(e: &MapError) -> u32 {
    match e {
        MapError::AlreadyMapped => code::MAP_ALREADY_MAPPED,
        MapError::OutOfMemory => code::MAP_OUT_OF_MEMORY,
        MapError::NotAligned => code::MAP_NOT_ALIGNED,
        MapError::UnsupportedSize => code::MAP_UNSUPPORTED_SIZE,
        MapError::InvalidLength => code::MAP_INVALID_LENGTH,
        MapError::OutOfRegion => code::MAP_OUT_OF_REGION,
        MapError::NotMapped => code::MAP_NOT_MAPPED,
        MapError::PermissionDenied => code::MAP_PERMISSION_DENIED,
        MapError::CopyFault => code::MAP_COPY_FAULT,
        MapError::ShootdownTimeout => code::UNAVAILABLE,
    }
}

fn registry_code(e: &RegistryError) -> u32 {
    match e {
        RegistryError::Exhausted => code::REG_EXHAUSTED,
        RegistryError::NotOwner { .. } => code::REG_NOT_OWNER,
        // Наружу не выходит (повторяет диспетчер); по смыслу то же.
        RegistryError::OnCpu(_) => code::REG_NOT_OWNER,
        RegistryError::Unknown(_) => code::REG_UNKNOWN,
    }
}

fn process_code(e: &ProcessError) -> u32 {
    match e {
        ProcessError::Unknown(_) => code::PROC_UNKNOWN,
        ProcessError::Exhausted => code::PROC_EXHAUSTED,
        ProcessError::OutOfMemory => code::MAP_OUT_OF_MEMORY,
        ProcessError::SameProcess => code::PROC_SAME_PROCESS,
    }
}

fn frame_code(e: &FrameError) -> u32 {
    match e {
        FrameError::Exhausted => code::FRAME_EXHAUSTED,
        FrameError::NoSuchFrame(_) => code::FRAME_NO_SUCH_FRAME,
        FrameError::OrderTooLarge(_) => code::FRAME_ORDER_TOO_LARGE,
        FrameError::Empty => code::FRAME_EMPTY,
        FrameError::Immortal => code::FRAME_IMMORTAL,
        FrameError::Busy => code::FRAME_BUSY,
        // Вложенные ошибки уходят в свои полосы: userspace различает «кончились
        // кадры» и «кончилась квота пула» по-разному.
        FrameError::Allocator(e) => map_code(e),
        FrameError::Pool(e) => pool_code(e),
    }
}

fn pool_code(e: &PoolError) -> u32 {
    match e {
        PoolError::Exhausted => code::POOL_EXHAUSTED,
        PoolError::NoSuchPool(_) => code::POOL_NO_SUCH_POOL,
        PoolError::Quota { .. } => code::POOL_QUOTA,
        PoolError::OrderTooLarge(_) => code::POOL_ORDER_TOO_LARGE,
    }
}

/// Код ошибки в представлении ABI: `-(код)` в арифметике `usize`.
pub const fn encode_error(code: u32) -> usize {
    (code as usize).wrapping_neg()
}

/// Обратное преобразование для тестов и отладки. `None` — значение не из
/// зарезервированной полосы, то есть успех.
pub const fn decode_error(value: usize) -> Option<u32> {
    if value == 0 {
        return None;
    }
    let code = value.wrapping_neg() as u32;
    if code == 0 || code > MAX_CODE {
        None
    } else {
        Some(code)
    }
}

impl From<CapError> for SysError {
    fn from(e: CapError) -> Self {
        Self::Cap(e)
    }
}

impl From<MapError> for SysError {
    fn from(e: MapError) -> Self {
        Self::Map(e)
    }
}

impl From<NotifyError> for SysError {
    fn from(e: NotifyError) -> Self {
        Self::Notify(e)
    }
}

impl From<RegistryError> for SysError {
    fn from(e: RegistryError) -> Self {
        Self::Registry(e)
    }
}

impl From<ProcessError> for SysError {
    fn from(e: ProcessError) -> Self {
        Self::Process(e)
    }
}

impl From<FrameError> for SysError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

impl From<PoolError> for SysError {
    fn from(e: PoolError) -> Self {
        Self::Pool(e)
    }
}

impl From<SpaceError> for SysError {
    fn from(e: SpaceError) -> Self {
        Self::Space(e)
    }
}

impl From<ChannelError> for SysError {
    fn from(e: ChannelError) -> Self {
        Self::Channel(e)
    }
}

impl From<IpcError> for SysError {
    fn from(e: IpcError) -> Self {
        Self::Ipc(e)
    }
}

impl From<TaskError> for SysError {
    fn from(e: TaskError) -> Self {
        Self::Task(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Все коды разом: тест заморозки ABI и проверки непересечения полос.
    fn all_codes() -> [(&'static str, u32); 55] {
        [
            ("BAD_SYSCALL", code::BAD_SYSCALL),
            ("BAD_ARGUMENT", code::BAD_ARGUMENT),
            ("BAD_CAP_HANDLE", code::BAD_CAP_HANDLE),
            ("BAD_CAP_TYPE", code::BAD_CAP_TYPE),
            ("UNSUPPORTED_DEADLINE", code::UNSUPPORTED_DEADLINE),
            ("QUEUE_EXHAUSTED", code::QUEUE_EXHAUSTED),
            ("TASK_NOT_INIT", code::TASK_NOT_INIT),
            ("TASK_NO_REGS", code::TASK_NO_REGS),
            ("TASK_NO_TCB", code::TASK_NO_TCB),
            ("TASK_TCB_EXHAUSTED", code::TASK_TCB_EXHAUSTED),
            ("TASK_GROUP_NOT_EMPTY", code::TASK_GROUP_NOT_EMPTY),
            ("TASK_GROUP_NO_SUCH", code::TASK_GROUP_NO_SUCH),
            ("TASK_GROUP_EXHAUSTED", code::TASK_GROUP_EXHAUSTED),
            ("TASK_GROUP_QUOTA", code::TASK_GROUP_QUOTA),
            ("TASK_GROUP_BAD_QUOTA", code::TASK_GROUP_BAD_QUOTA),
            ("CAP_INVALID_TYPE", code::CAP_INVALID_TYPE),
            ("CAP_NOT_FOUND", code::CAP_NOT_FOUND),
            ("CAP_HAS_REFERENCES", code::CAP_HAS_REFERENCES),
            ("CAP_REFERENCE_LIMIT", code::CAP_REFERENCE_LIMIT),
            ("CAP_RIGHTS_MISMATCH", code::CAP_RIGHTS_MISMATCH),
            ("CAP_ALREADY_MAPPED", code::CAP_ALREADY_MAPPED),
            ("CAP_LIMIT", code::CAP_LIMIT),
            ("CAP_ALLOCATOR", code::CAP_ALLOCATOR),
            ("CAP_IN_USE", code::CAP_IN_USE),
            ("CAP_TABLE_EXHAUSTED", code::CAP_TABLE_EXHAUSTED),
            ("MAP_ALREADY_MAPPED", code::MAP_ALREADY_MAPPED),
            ("MAP_OUT_OF_MEMORY", code::MAP_OUT_OF_MEMORY),
            ("MAP_NOT_ALIGNED", code::MAP_NOT_ALIGNED),
            ("MAP_UNSUPPORTED_SIZE", code::MAP_UNSUPPORTED_SIZE),
            ("MAP_INVALID_LENGTH", code::MAP_INVALID_LENGTH),
            ("MAP_OUT_OF_REGION", code::MAP_OUT_OF_REGION),
            ("MAP_NOT_MAPPED", code::MAP_NOT_MAPPED),
            ("MAP_PERMISSION_DENIED", code::MAP_PERMISSION_DENIED),
            ("MAP_COPY_FAULT", code::MAP_COPY_FAULT),
            ("NOTIFY_NO_QUEUE", code::NOTIFY_NO_QUEUE),
            ("NOTIFY_NO_BINDING", code::NOTIFY_NO_BINDING),
            ("NOTIFY_BAD_STATE", code::NOTIFY_BAD_STATE),
            ("REG_EXHAUSTED", code::REG_EXHAUSTED),
            ("REG_NOT_OWNER", code::REG_NOT_OWNER),
            ("REG_UNKNOWN", code::REG_UNKNOWN),
            ("PROC_UNKNOWN", code::PROC_UNKNOWN),
            ("PROC_EXHAUSTED", code::PROC_EXHAUSTED),
            ("PROC_SAME_PROCESS", code::PROC_SAME_PROCESS),
            ("FRAME_EXHAUSTED", code::FRAME_EXHAUSTED),
            ("FRAME_NO_SUCH_FRAME", code::FRAME_NO_SUCH_FRAME),
            ("FRAME_ORDER_TOO_LARGE", code::FRAME_ORDER_TOO_LARGE),
            ("FRAME_EMPTY", code::FRAME_EMPTY),
            ("FRAME_IMMORTAL", code::FRAME_IMMORTAL),
            ("FRAME_BUSY", code::FRAME_BUSY),
            ("POOL_EXHAUSTED", code::POOL_EXHAUSTED),
            ("POOL_NO_SUCH_POOL", code::POOL_NO_SUCH_POOL),
            ("POOL_QUOTA", code::POOL_QUOTA),
            ("POOL_ORDER_TOO_LARGE", code::POOL_ORDER_TOO_LARGE),
            ("SPACE_EXHAUSTED", code::SPACE_EXHAUSTED),
            ("SPACE_NO_SUCH_SPACE", code::SPACE_NO_SUCH_SPACE),
        ]
    }

    #[test]
    fn error_codes_are_pinned_and_disjoint() {
        // значения записаны литералами: любое расхождение ломает userspace
        assert_eq!(code::BAD_SYSCALL, 1);
        assert_eq!(code::TASK_NOT_INIT, 8);
        assert_eq!(code::TASK_NO_REGS, 9);
        assert_eq!(code::TASK_NO_TCB, 10);
        assert_eq!(code::TASK_TCB_EXHAUSTED, 11);
        assert_eq!(code::TASK_GROUP_NOT_EMPTY, 12);
        assert_eq!(code::TASK_GROUP_NO_SUCH, 13);
        assert_eq!(code::TASK_GROUP_EXHAUSTED, 14);
        assert_eq!(code::TASK_GROUP_QUOTA, 15);
        assert_eq!(code::TASK_GROUP_BAD_QUOTA, 16);
        assert_eq!(code::CAP_INVALID_TYPE, 100);
        assert_eq!(code::CAP_TABLE_EXHAUSTED, 109);
        assert_eq!(code::MAP_ALREADY_MAPPED, 200);
        assert_eq!(code::MAP_COPY_FAULT, 208);
        assert_eq!(code::NOTIFY_NO_QUEUE, 300);
        assert_eq!(code::REG_EXHAUSTED, 400);
        assert_eq!(code::PROC_UNKNOWN, 500);
        assert_eq!(code::FRAME_EXHAUSTED, 600);
        assert_eq!(code::FRAME_IMMORTAL, 604);
        assert_eq!(code::FRAME_BUSY, 605);
        assert_eq!(code::POOL_EXHAUSTED, 700);
        assert_eq!(code::POOL_ORDER_TOO_LARGE, 703);
        assert_eq!(code::SPACE_EXHAUSTED, 800);
        assert_eq!(code::SPACE_NO_SUCH_SPACE, 801);

        let all = all_codes();
        for (i, (name, a)) in all.iter().enumerate() {
            assert_ne!(*a, 0, "{name}: ноль — это успех");
            assert!(*a <= MAX_CODE, "{name}: код вне зарезервированной полосы");
            for (j, (_, b)) in all.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "{name}: код совпал с другим");
                }
            }
        }
    }

    #[test]
    fn encode_error_lands_in_reserved_band() {
        let v = encode_error(code::BAD_SYSCALL);
        assert_ne!(v, 0);
        assert!(
            v > usize::MAX - MAX_CODE as usize - 1,
            "отрицательный код обязан жить в верхних 64 КиБ usize"
        );
    }

    #[test]
    fn decode_error_roundtrips() {
        for c in [
            code::BAD_SYSCALL,
            code::CAP_RIGHTS_MISMATCH,
            code::MAP_COPY_FAULT,
            code::PROC_SAME_PROCESS,
            MAX_CODE,
        ] {
            assert_eq!(decode_error(encode_error(c)), Some(c));
        }
        assert_eq!(decode_error(0), None, "ноль — успех, а не ошибка");
        assert_eq!(decode_error(12345), None, "обычный успех не читается как ошибка");
    }

    #[test]
    fn from_conversions_map_into_their_bands() {
        assert_eq!(SysError::from(CapError::NotFound).code(), code::CAP_NOT_FOUND);
        assert_eq!(
            SysError::from(MapError::PermissionDenied).code(),
            code::MAP_PERMISSION_DENIED
        );
        assert_eq!(
            SysError::from(RegistryError::Exhausted).code(),
            code::REG_EXHAUSTED
        );
        assert_eq!(
            SysError::from(NotifyError::BadState).code(),
            code::NOTIFY_BAD_STATE
        );
        assert_eq!(
            SysError::from(ProcessError::SameProcess).code(),
            code::PROC_SAME_PROCESS
        );
        assert_eq!(
            SysError::from(ProcessError::OutOfMemory).code(),
            code::MAP_OUT_OF_MEMORY
        );
        // вложенная ошибка реестра разворачивается в свою полосу, а не в NOTIFY_*
        let nested = NotifyError::Registry(RegistryError::NotOwner { home: None });
        assert_eq!(SysError::from(nested).code(), code::REG_NOT_OWNER);
        assert_eq!(
            SysError::from(FrameError::Immortal).code(),
            code::FRAME_IMMORTAL
        );
        // вложенный отказ аллокатора уходит в полосу MapError, а не в FRAME_*
        assert_eq!(
            SysError::from(FrameError::Allocator(MapError::OutOfMemory)).code(),
            code::MAP_OUT_OF_MEMORY
        );
        // исчерпанная квота пула видна как POOL_QUOTA сквозь FrameError
        assert_eq!(
            SysError::from(FrameError::Pool(PoolError::Quota {
                requested: 4,
                available: 0
            }))
            .code(),
            code::POOL_QUOTA
        );
        assert_eq!(
            SysError::from(SpaceError::NoSuchSpace(1)).code(),
            code::SPACE_NO_SUCH_SPACE
        );
        assert_eq!(SysError::BadSyscall(7).code(), code::BAD_SYSCALL);
        assert_eq!(
            SysError::Task(TaskError::NotInit).code(),
            code::TASK_NOT_INIT
        );
        assert_eq!(
            SysError::Task(TaskError::NoRegs).code(),
            code::TASK_NO_REGS
        );
        assert_eq!(
            SysError::from(TcbError::Exhausted).code(),
            code::TASK_TCB_EXHAUSTED
        );
        assert_eq!(
            SysError::from(TcbError::NoSuchTcb(3)).code(),
            code::TASK_NO_TCB
        );
        // Группы задач (шаг 22): строгий destroy и walk-up-лимиты.
        assert_eq!(
            SysError::from(TaskGroupError::NotEmpty).code(),
            code::TASK_GROUP_NOT_EMPTY
        );
        assert_eq!(
            SysError::from(TaskGroupError::NoSuchGroup(7)).code(),
            code::TASK_GROUP_NO_SUCH
        );
        assert_eq!(
            SysError::from(TaskGroupError::Quota {
                kind: 0,
                requested: 1,
                available: 0
            })
            .code(),
            code::TASK_GROUP_QUOTA
        );
        assert_eq!(
            SysError::from(TaskGroupError::Exhausted).code(),
            code::TASK_GROUP_EXHAUSTED
        );
        assert_eq!(
            SysError::from(TaskGroupError::BadQuota(99)).code(),
            code::TASK_GROUP_BAD_QUOTA
        );
        assert_eq!(SysError::BadCapType { got: 1, want: 6 }.code(), code::BAD_CAP_TYPE);
    }
}
