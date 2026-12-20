use core::{
    any::Any,
    sync::atomic::{AtomicUsize, Ordering},
};

use bitflags::bitflags;
use thiserror::Error;

pub trait KernelObject: Any {}

pub trait KernelObjectIndex {
    const OBJID: usize;
}

/// Тип-объект разрешает отчеканить ссылку из владения
/// ([`crate::task::Process::mint_reference`]).
///
/// Политика per-type: impl выставляются рядом с реестром в kobject.rs.
/// Тип без impl не проходит по трейту — попытка выдать ссылку на него
/// не компилируется.
pub trait Referenceable: KernelObjectIndex {}

/// Закрытый реестр типов объектов ядра: один вызов на весь крейт.
///
/// Каждый перечисленный тип получает impl [`KernelObject`] и уникальный
/// [`KernelObjectIndex::OBJID`] — позицию в списке. Повтор типа ловится
/// компилятором как конфликтующие реализации; тип вне реестра не получает
/// индекс. Число типов (`OBJECT_TYPE_COUNT`) — размер таблицы видов
/// объектов в [`crate::task::ObjectTable`].
#[macro_export]
macro_rules! define_kernel_objects {
    ($($name:ident),* $(,)?) => {
        $crate::__kernel_objects_impls!(0usize ; $($name),*);
        /// Число зарегистрированных типов объектов.
        pub const OBJECT_TYPE_COUNT: usize = $crate::__kernel_object_count!($($name),*);
    };
}

/// Выдать OBJID по позиции: головной тип получает `$idx`, хвост — рекурсивно.
#[doc(hidden)]
#[macro_export]
macro_rules! __kernel_objects_impls {
    ($idx:expr ;) => {};
    ($idx:expr ; $name:ident $(, $rest:ident)*) => {
        impl $crate::capability::KernelObject for $name {}
        impl $crate::capability::KernelObjectIndex for $name {
            const OBJID: usize = $idx;
        }
        $crate::__kernel_objects_impls!($idx + 1 ; $($rest),*);
    };
}

/// Посчитать число типов реестра (константное выражение).
#[doc(hidden)]
#[macro_export]
macro_rules! __kernel_object_count {
    () => { 0usize };
    ($name:ident $(, $rest:ident)*) => { 1usize + $crate::__kernel_object_count!($($rest),*) };
}

// Права капабилити: битовый набор, сужается монотонно при mint
// (выдать больше, чем у источника, нельзя).
bitflags! {
    /// Права капабилити.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Rights: u32 {
        /// Читать содержимое объекта.
        const READ = 1;
        /// Изменять содержимое объекта.
        const WRITE = 1 << 1;
        /// Исполнять код из объекта.
        const EXEC = 1 << 2;
        /// Отображать объект в адресное пространство.
        const MAP = 1 << 3;
        /// Передавать кап другим процессам.
        const TRANSFER = 1 << 4;
        /// Разделять ресурс (парные каналы URPC).
        const SHARE = 1 << 5;
        /// Выделять новые диапазоны из пула.
        const ALLOC = 1 << 6;
        /// Отчеканивать производные капы.
        const MINT = 1 << 7;
        /// Блокироваться в ожидании события (IRQ/синхрообъект).
        const WAIT = 1 << 8;
        /// Будить ожидающих (signal).
        const SIGNAL = 1 << 9;
        /// Подтверждать прерывания (EOI от драйвера).
        const ACK = 1 << 10;
        /// Управлять приоритетом задачи (политика планирования).
        const SCHED = 1 << 11;
        /// Шаг 23 (URPC): принимать донат воркера — право на AS-капе;
        /// держатель REF с этим битом может загнать СВОЙ воркер в
        /// зарегистрированную upcall-точку этого процесса
        /// (`SYS_IPC_WORKER_DONATE`).
        const DONATE = 1 << 12;
        /// Шаг 23 (bootstrap): вставлять капы в таблицы этого процесса —
        /// право на AS-капе (`SYS_CAP_MINT_INTO`); модель CNode-капа
        /// seL4: загрузчик-«кассир» раздаёт стартовые капы детям, пока
        /// они не исполняются.
        const CAPS = 1 << 13;
    }
}

/// Полный набор прав типа-объекта (владельческий кап несёт весь набор).
/// Политика per-type: impl рядом с реестром в kobject.rs.
pub trait TypeRights {
    const RIGHTS: Rights;
}

pub struct CapabilityData {
    reference_count: AtomicUsize,
    pub(crate) referenced_object: usize,
}

impl CapabilityData {
    /// Запись владения: счётчик начинается с единицы (сам владелец).
    pub fn new(referenced_object: usize) -> Self {
        Self {
            reference_count: AtomicUsize::new(1),
            referenced_object,
        }
    }

    /// Число активных держателей объекта (владелец учитывается).
    pub fn reference_count(&self) -> usize {
        self.reference_count.load(Ordering::Relaxed)
    }

    /// Глобальный id объекта, на который ссылается запись владения.
    pub fn object_id(&self) -> usize {
        self.referenced_object
    }

    /// Зарегистрировать ещё одну ссылку; false — достигнут предел
    /// (переполнение счётчика не допускается: ноль = «объект свободен»).
    pub(crate) fn try_add_reference(&self) -> bool {
        self.reference_count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| c.checked_add(1))
            .is_ok()
    }

    /// Убрать одну ссылку (насыщающе: из нуля не уходит). Возврат —
    /// сколько держателей осталось (владелец учитывается): `1` значит,
    /// что ссылок больше нет и объект держит только владелец (наблюдение
    /// `IPC_CHANNEL_ORPHAN_CLOSE`).
    pub(crate) fn remove_reference(&self) -> usize {
        match self
            .reference_count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| c.checked_sub(1))
        {
            Ok(previous) => previous - 1,
            Err(_) => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityReference {
    range_bounds: Option<(usize, usize)>,
    rights: Rights,
    /// Совпадает с `CapabilityData::referenced_object` источника.
    pub(crate) referenced_object: usize,
    /// Бейдж канального капа (seL4-стиль): ядро кладёт его в заголовок
    /// сообщения при send — получатель различает отправителей.
    badge: Option<usize>,
}

impl CapabilityReference {
    /// Ссылка из владения: права сужаются до запрошенных — проверка
    /// подмножества прав типа на вызывающей стороне (mint/grant).
    pub(crate) fn narrow(data: &CapabilityData, rights: Rights, badge: Option<usize>) -> Self {
        Self {
            rights,
            range_bounds: None,
            referenced_object: data.referenced_object,
            badge,
        }
    }

    /// Absolute base and byte length of a delegated frame or port range.
    pub fn range_bounds(&self) -> Option<(usize, usize)> {
        self.range_bounds
    }

    /// Preserve range bounds when attenuating or forwarding a reference.
    pub fn attenuate(&self, rights: Rights, badge: Option<usize>) -> Self {
        Self {
            rights,
            badge,
            ..*self
        }
    }

    /// Производная ссылка для чеканки из ссылки: права сужаются, а
    /// бейдж источника, если он есть, сохраняется — бейдж назначает
    /// только тот, кто чеканит из небейджованного (владелец или
    /// получатель небейджованной делегации). Иначе держатель MINT мог
    /// бы выдать себя за любого клиента.
    pub fn derive(&self, rights: Rights, badge: Option<usize>) -> Self {
        self.attenuate(rights, self.badge.or(badge))
    }

    pub(crate) fn set_range_bounds(&mut self, base: usize, len: usize) {
        self.range_bounds = Some((base, len));
    }

    /// Права этой ссылки.
    pub fn rights(&self) -> Rights {
        self.rights
    }

    /// Запись без владельческого источника (mint из ссылки): тип и
    /// права уже проверены вызывающей стороной.
    pub(crate) fn raw(rights: Rights, referenced_object: usize, badge: Option<usize>) -> Self {
        Self {
            rights,
            range_bounds: None,
            referenced_object,
            badge,
        }
    }

    /// Глобальный id объекта, на который ссылается кап.
    pub fn object_id(&self) -> usize {
        self.referenced_object
    }

    /// Бейдж ссылки (None — кап без бейджа).
    pub fn badge(&self) -> Option<usize> {
        self.badge
    }
}

/// Кодировка глобального id объекта в `referenced_object`:
/// старшие биты — тип KOBJ, младшие — индекс слота в реестре.
pub const fn encode_object_id(kobj: usize, index: usize) -> usize {
    (kobj << 48) | (index & 0x0000_FFFF_FFFF_FFFF)
}

pub const fn decode_object_type(object_id: usize) -> usize {
    object_id >> 48
}

pub const fn decode_object_index(object_id: usize) -> usize {
    object_id & 0x0000_FFFF_FFFF_FFFF
}

#[derive(Error, Debug, PartialEq, Eq)]
pub enum CapError {
    #[error("Invalid capability type")]
    InvalidType,
    #[error("Not found")]
    NotFound,
    #[error("у капа остались живые ссылки — отзывать владение нельзя")]
    HasReferences,
    #[error("достигнут предел числа ссылок")]
    ReferenceLimit,
    #[error("права выходят за пределы типа-объекта")]
    RightsMismatch,
    #[error("диапазон уже отображён на этот виртуальный адрес")]
    AlreadyMapped,
    #[error("квота процесса исчерпана")]
    Limit,
    #[error("нехватка памяти для таблицы capabilities")]
    OutOfMemory,
    #[error("ошибка пула кадров при ревокации")]
    Allocator,
    #[error("ресурс уже занят другим владельцем")]
    InUse,
    #[error("пер-типовая таблица капов исчерпала 2^48 монотонных ID")]
    TableExhausted,
}

#[cfg(test)]
mod derive_tests {
    use super::*;

    #[test]
    fn a_badged_reference_keeps_its_badge_through_a_mint() {
        let all = Rights::READ.union(Rights::WRITE).union(Rights::MINT);
        let badged = CapabilityReference::raw(all, 7, Some(0x7263));
        let d = badged.derive(Rights::WRITE, Some(0xBAD));
        assert_eq!(d.badge(), Some(0x7263), "no re-badging");
        assert_eq!(d.rights(), Rights::WRITE);
        let plain = CapabilityReference::raw(all, 7, None);
        assert_eq!(plain.derive(Rights::WRITE, Some(0x55)).badge(), Some(0x55));
    }
}
