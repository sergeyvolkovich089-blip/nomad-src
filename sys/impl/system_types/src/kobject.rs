use crate::capability::{KernelObjectIndex, Referenceable, Rights, TypeRights};
use crate::traits::iommu::DeviceId;
use crate::traits::vm::PhysicalAddress;

/// Прерывание (IRQKObj): тип-тег закрытого реестра; экземпляр линии
/// живёт в реестре ядра (IrqLine).
pub struct IRQKObj;

/// Задача (TaskKObj): тип-тег; экземпляр — TaskEntry реестра ядра.
/// Шаг 20: это кап ПЛАНИРОВОЧНОГО КОНТЕКСТА (потока) — записи реестра
/// задач с собственными регистрами/стеками/TLS.
pub struct TaskKObj;

/// TCB программы (TcbKObj): тип-тег; экземпляр — запись [`crate::tcb`]
/// (процесс-владелец + AS общей памяти). Контейнер контекстов: право
/// `WRITE` на этом капе — полномочие заводить контексты (`TASK_CTX_CREATE`)
/// в программе; сами контексты исполняются записями реестра задач и
/// держат собственные капы `TaskKObj`.
pub struct TcbKObj;

/// Группа задач (TaskGroupKObj): тип-тег; экземпляр — запись
/// [`crate::task_group`] (контейнер процессов с квотами). Право `WRITE` —
/// заводить дочерние группы и менять лимиты (`TASK_GROUP_CREATE`/`LIMIT`),
/// а также создавать процессы в группе (`AS_CREATE` берёт кап группы);
/// `READ` — наблюдение (`TASK_GROUP_QUERY`). Право заводить задачи/контексты
/// у капа группы НЕТ: полномочие остаётся у TCB-контейнера и капов самих
/// контекстов (модель шага 20).
pub struct TaskGroupKObj;

/// Пул физических кадров: право выделять диапазоны (order ≤ лимита пула).
pub struct MemoryPoolKObj;

/// Конкретный диапазон физических кадров: ресурс для отображения
/// в адресное пространство и шаринга (парные каналы URPC).
/// Размер в страницах 4К — произвольный: сегменты bootloader'а
/// не кратны степени двойки.
pub struct FrameRangeKObj {
    pub(crate) phys: PhysicalAddress,
    pub(crate) pages: usize,
}

impl FrameRangeKObj {
    pub const fn new(phys: PhysicalAddress, pages: usize) -> Self {
        Self { phys, pages }
    }

    /// Базовый физический адрес диапазона.
    pub const fn phys(&self) -> PhysicalAddress {
        self.phys
    }

    /// Число страниц 4К в диапазоне.
    pub const fn pages(&self) -> usize {
        self.pages
    }
}

/// Адресное пространство процесса; идентифицирует экземпляр,
/// живущий в реестре ядра. Page tables строит bootloader.
pub struct AddressSpaceKObj;

/// Объект синхронизации: кернельная очередь ожидания
/// (wait/signal; примитивы пользователей поверх).
pub struct SyncKObj;

/// Диапазон портов ввода-вывода (x86 legacy): `[base, base + ports)`.
/// Доступ — сискол с проверкой диапазона; исполнение `in/out` — шов
/// [`crate::traits::ioport::PortIo`] (решение пользователя: ядро —
/// только проверка, механика — HAL).
pub struct IOPortKObj {
    pub(crate) base: u16,
    pub(crate) ports: u16,
}

impl IOPortKObj {
    pub const fn new(base: u16, ports: u16) -> Self {
        Self { base, ports }
    }

    /// Первый порт диапазона.
    pub const fn base(&self) -> u16 {
        self.base
    }

    /// Число портов диапазона.
    pub const fn ports(&self) -> u16 {
        self.ports
    }
}

/// Канал URPC: кернельная очередь сообщений (send/recv с бейджем,
/// ревокация Zircon-стиль). Экземпляр — в реестре ядра.
pub struct ChannelKObj {
    pub(crate) channel_id: usize,
}

impl ChannelKObj {
    pub const fn new(channel_id: usize) -> Self {
        Self { channel_id }
    }

    /// Глобальный id канала.
    pub const fn channel_id(&self) -> usize {
        self.channel_id
    }
}

/// Устройство PCIe: идентификатор (Requester ID / BDF) — авторитет
/// DMA и MSI. Домен IOMMU создаётся ядром лениво при dma.attach и
/// привязан к устройству; энумерация — юзерспейс (pci-крейт у root'а
/// поверх ECAM-сида, решение пользователя).
pub struct DeviceKObj {
    pub(crate) device_id: DeviceId,
}

impl DeviceKObj {
    pub const fn new(device_id: DeviceId) -> Self {
        Self { device_id }
    }

    /// Аппаратный идентификатор устройства (BDF).
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }
}

/// DMA-мапа: живой токен отображения кадра в домен устройства.
///
/// Один кап на одну мапу: шинный адрес — через dma.address (READ),
/// разрыв — dma.unmap (WRITE). Ревокация токена (unmap, смерть кадра,
/// отключение устройства) снимает отображение из домена и возвращает
/// IOVA в арену устройства — use-after-unmap даёт BadHandle вместо
/// тихой порчи трансляции, double-unmap безопасен, ошибочные пути не
/// требуют ручной очистки. Пара (device, frame) уникальна; один кадр
/// можно замапить нескольким устройствам (P2P — решение пользователя).
#[derive(Clone, Copy, Debug)]
pub struct DmaMappingKObj {
    /// Полный id записи реестра (тип + индекс слота).
    pub(crate) object_id: usize,
    pub(crate) device_obj: usize,
    pub(crate) frame_obj: usize,
    pub(crate) iova: usize,
    pub(crate) len: usize,
}

impl DmaMappingKObj {
    pub const fn new(
        object_id: usize,
        device_obj: usize,
        frame_obj: usize,
        iova: usize,
        len: usize,
    ) -> Self {
        Self {
            object_id,
            device_obj,
            frame_obj,
            iova,
            len,
        }
    }

    /// Полный id записи реестра.
    pub const fn object_id(&self) -> usize {
        self.object_id
    }

    /// Устройство, в домен которого замаплен кадр.
    pub const fn device_object(&self) -> usize {
        self.device_obj
    }

    /// Замапленный кадр.
    pub const fn frame_object(&self) -> usize {
        self.frame_obj
    }

    /// Шинный адрес (IOVA) отображения.
    pub const fn iova(&self) -> usize {
        self.iova
    }

    /// Длина отображения в байтах.
    pub const fn len_bytes(&self) -> usize {
        self.len
    }
}

// Закрытый реестр типов: позиция в списке фиксирует OBJID типа.
// Новые типы — только в конец (индексы существующих не сдвигаются).
// Единственное исключение — удаление МЁРТВОГО типа до стабилизации ABI:
// MSGPoolKObj (пул сообщений IPC) исключён из модели 2026-12-01 (шаг 9,
// решение пользователя: пул сообщений не нужен; транспорт IPC — Channel/
// URPC), его индекс 3 изъят, младшие типы сдвинулись на единицу.
// Допустимо, потому что все потребители номеров живут в этом дереве:
// юзерспейс капы не разбирает (хендлы непрозрачны), протоколы boot/IPC
// номеров KOBJ не переносят.
crate::define_kernel_objects!(
    IRQKObj,
    TaskKObj,
    MemoryPoolKObj,
    FrameRangeKObj,
    AddressSpaceKObj,
    SyncKObj,
    IOPortKObj,
    ChannelKObj,
    DeviceKObj,
    DmaMappingKObj,
    TcbKObj,
    TaskGroupKObj
);

/// Шаг 24 (кап-в-сообщении): полный набор прав типа по индексу реестра
/// (type-erased доступ для копии капа из владения). `None` — тип вне
/// закрытого реестра. Политика — та же, что у `TypeRights` impl-ов ниже.
pub fn type_rights_of(object_type: usize) -> Option<Rights> {
    Some(match object_type {
        x if x == IRQKObj::OBJID => IRQKObj::RIGHTS,
        x if x == TaskKObj::OBJID => TaskKObj::RIGHTS,
        x if x == MemoryPoolKObj::OBJID => MemoryPoolKObj::RIGHTS,
        x if x == FrameRangeKObj::OBJID => FrameRangeKObj::RIGHTS,
        x if x == AddressSpaceKObj::OBJID => AddressSpaceKObj::RIGHTS,
        x if x == SyncKObj::OBJID => SyncKObj::RIGHTS,
        x if x == IOPortKObj::OBJID => IOPortKObj::RIGHTS,
        x if x == ChannelKObj::OBJID => ChannelKObj::RIGHTS,
        x if x == DeviceKObj::OBJID => DeviceKObj::RIGHTS,
        x if x == DmaMappingKObj::OBJID => DmaMappingKObj::RIGHTS,
        x if x == TcbKObj::OBJID => TcbKObj::RIGHTS,
        x if x == TaskGroupKObj::OBJID => TaskGroupKObj::RIGHTS,
        _ => return None,
    })
}

// Политика выдачи ссылок: типы, разрешённые к шарингу между процессами.
impl Referenceable for TaskKObj {}
impl Referenceable for TcbKObj {}
impl Referenceable for TaskGroupKObj {}
impl Referenceable for MemoryPoolKObj {}
impl Referenceable for IRQKObj {}
impl Referenceable for FrameRangeKObj {}
impl Referenceable for AddressSpaceKObj {}
impl Referenceable for SyncKObj {}
impl Referenceable for IOPortKObj {}
impl Referenceable for ChannelKObj {}
impl Referenceable for DeviceKObj {}
impl Referenceable for DmaMappingKObj {}
// Пул сообщений IPC (MSGPoolKObj) исключён из реестра 2026-12-01 — см.
// комментарий у define_kernel_objects! выше.

// Политика прав per-type: владельческий кап несёт весь набор типа.
impl TypeRights for IRQKObj {
    const RIGHTS: Rights = Rights::ACK
        .union(Rights::WRITE)
        .union(Rights::MINT)
        .union(Rights::TRANSFER)
        .union(Rights::WAIT);
}

impl TypeRights for TaskKObj {
    const RIGHTS: Rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::SCHED)
        .union(Rights::TRANSFER);
}

// TCB программы: WRITE — заводить контексты (меняет программу), READ —
// будущие запросы статуса, TRANSFER — передать якорь дальше (загрузчик).
// SCHED сознательно нет: запуск контекста — право его собственного капа
// (TaskKObj), не программы целиком.
impl TypeRights for TcbKObj {
    const RIGHTS: Rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::TRANSFER);
}

// Группа задач: WRITE — дети/лимиты/процессы в группе, READ — query,
// TRANSFER — передать управление группой (загрузчику сервиса). MINT нет
// сознательно: группа — структурный объект наделегирования, чеканка
// ссылок (наблюдателей) идёт из владения, но размножать само владение
// группой нельзя (как у DmaMappingKObj).
impl TypeRights for TaskGroupKObj {
    const RIGHTS: Rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::TRANSFER);
}

impl TypeRights for MemoryPoolKObj {
    const RIGHTS: Rights = Rights::ALLOC.union(Rights::MINT).union(Rights::TRANSFER);
}

impl TypeRights for FrameRangeKObj {
    const RIGHTS: Rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::EXEC)
        .union(Rights::MAP)
        .union(Rights::MINT)
        .union(Rights::TRANSFER)
        .union(Rights::SHARE);
}

// Шаг 23 (URPC): DONATE — принимать донат воркера в зарегистрированную
// upcall-точку (WORKER_DONATE); CAPS — вставлять капы в таблицы процесса
// (CAP_MINT_INTO, модель CNode-капа seL4). Оба бита — авторитет над
// «содержимым» процесса, как MAP у отображений: attenuation mint'ом
// калирует endpoint-доната (DONATE) и bootstrap-раздачу (CAPS) отдельно
// от права отображать память (MAP).
// READ (2026-12-10): наблюдение процесса без власти над ним —
// AS_CPU_TIME; mint с одним READ даёт «смотреть, не трогать».
impl TypeRights for AddressSpaceKObj {
    const RIGHTS: Rights = Rights::MAP
        .union(Rights::READ)
        .union(Rights::TRANSFER)
        .union(Rights::DONATE)
        .union(Rights::CAPS);
}

impl TypeRights for SyncKObj {
    const RIGHTS: Rights = Rights::WAIT.union(Rights::SIGNAL).union(Rights::TRANSFER);
}

impl TypeRights for IOPortKObj {
    const RIGHTS: Rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::MINT)
        .union(Rights::TRANSFER);
}

// MINT: делегирование двери — держатель ссылки с MINT чеканит
// клиентские отправители (каталог устройств раздаёт клиентов дверей,
// которыми не владеет). Бейдж при этом не подделать: чеканка из
// бейджованной ссылки сохраняет её бейдж (`CapabilityReference::derive`).
impl TypeRights for ChannelKObj {
    const RIGHTS: Rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::MINT)
        .union(Rights::TRANSFER);
}

// Устройство: READ — информация (BAR'ы), WRITE — doorbells/MSI,
// MAP — DMA-мапинг (авторитет «устройство видит этот кадр»).
impl TypeRights for DeviceKObj {
    const RIGHTS: Rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::MAP)
        .union(Rights::TRANSFER);
}

// DMA-мапа: READ — шинный адрес, WRITE — разрыв мапы, TRANSFER —
// передача токена по каналу. MINT сознательно нет: мапу нельзя
// размножить мимо ядра, каждое живое использование прослеживается
// до владельческой записи.
impl TypeRights for DmaMappingKObj {
    const RIGHTS: Rights = Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{KernelObject, KernelObjectIndex, Referenceable, Rights, TypeRights};
    use crate::task::{CapId, ObjectTable};

    fn assert_kobj<T: KernelObject>() {}

    #[test]
    fn referenceable_policy() {
        fn assert_ref<T: Referenceable>() {}
        assert_ref::<TaskKObj>();
        assert_ref::<TcbKObj>();
        assert_ref::<TaskGroupKObj>();
        assert_ref::<MemoryPoolKObj>();
        assert_ref::<IRQKObj>();
        assert_ref::<FrameRangeKObj>();
        assert_ref::<AddressSpaceKObj>();
        assert_ref::<SyncKObj>();
        assert_ref::<IOPortKObj>();
        assert_ref::<ChannelKObj>();
        assert_ref::<DeviceKObj>();
        assert_ref::<DmaMappingKObj>();
    }

    #[test]
    fn rights_policy_per_type() {
        // Пул: выделять и отчеканивать, но не мапить напрямую
        assert!(MemoryPoolKObj::RIGHTS.contains(Rights::ALLOC));
        assert!(MemoryPoolKObj::RIGHTS.contains(Rights::MINT));
        assert!(!MemoryPoolKObj::RIGHTS.contains(Rights::MAP));
        // Диапазон кадров: полный набор работы с памятью + шаринг
        assert!(FrameRangeKObj::RIGHTS.contains(Rights::MAP));
        assert!(FrameRangeKObj::RIGHTS.contains(Rights::SHARE));
        assert!(!FrameRangeKObj::RIGHTS.contains(Rights::ALLOC));
        // Адресное пространство: отображать и передавать
        assert!(AddressSpaceKObj::RIGHTS.contains(Rights::MAP));
        // Синхрообъект: ждать и будить
        assert!(SyncKObj::RIGHTS.contains(Rights::WAIT));
        assert!(SyncKObj::RIGHTS.contains(Rights::SIGNAL));
        // Группа задач: контейнер процессов — заводить/лимиты/передача;
        // запуск контекстов — право их собственных капов, не группы
        assert!(TaskGroupKObj::RIGHTS.contains(Rights::WRITE));
        assert!(TaskGroupKObj::RIGHTS.contains(Rights::READ));
        assert!(!TaskGroupKObj::RIGHTS.contains(Rights::MINT));
    }

    #[test]
    fn registry_indices_are_fixed() {
        // MSGPoolKObj (бывший № 3) исключён из модели 2026-12-01: индексы
        // младших типов сдвинулись, реестр вернулся к 10 типам; шаг 20
        // добавил TcbKObj (№ 10), шаг 22 — TaskGroupKObj (№ 11): их 12.
        assert_eq!(IRQKObj::OBJID, 0);
        assert_eq!(TaskKObj::OBJID, 1);
        assert_eq!(MemoryPoolKObj::OBJID, 2);
        assert_eq!(FrameRangeKObj::OBJID, 3);
        assert_eq!(AddressSpaceKObj::OBJID, 4);
        assert_eq!(SyncKObj::OBJID, 5);
        assert_eq!(IOPortKObj::OBJID, 6);
        assert_eq!(ChannelKObj::OBJID, 7);
        assert_eq!(DeviceKObj::OBJID, 8);
        assert_eq!(DmaMappingKObj::OBJID, 9);
        assert_eq!(TcbKObj::OBJID, 10);
        assert_eq!(TaskGroupKObj::OBJID, 11);
        assert_eq!(OBJECT_TYPE_COUNT, 12);
        assert_kobj::<IRQKObj>();
        assert_kobj::<TcbKObj>();
        assert_kobj::<TaskGroupKObj>();
    }

    #[test]
    fn object_table_routes_by_registry_index() {
        let mut table: ObjectTable<u32> = ObjectTable::new();

        let irq = table.insert::<IRQKObj>(10).unwrap();
        let pool = table.insert::<MemoryPoolKObj>(20).unwrap();

        assert_eq!(table.get(irq), Some(&10));
        assert_eq!(table.get(pool), Some(&20));

        // Удаление по одному индексу не задевает другой вид
        assert_eq!(table.take::<IRQKObj>(irq), Some(10));
        assert_eq!(table.get(pool), Some(&20));
        assert_eq!(table.get(irq), None);

        // Освободившийся слот переиспользуется
        let again = table.insert::<IRQKObj>(30).unwrap();
        assert_eq!(table.get(again), Some(&30));
        let _: CapId<IRQKObj> = again;
    }
}
