//! Капабилити-обвязка IPC: хендлы «индекс+поколение», права, таблица
//! слотов с ref-учётом и ревокацией.
//!
//! Модель повторяет ядро (system_impl/cap.rs, шаг 12): REF-запись с
//! сужением прав и бейджем, refcount на записи, ревокация гасит запись
//! и ждёт оставшихся in-flight держателей — слот освобождается после
//! последнего удержания. Деривации без дерева (CDT исключён решением
//! пользователя): отзыв канала — sweep всех записей, смотрящих на его
//! `ChannelCore` (как `remove_refs_everywhere` в ядре).

use core::fmt;

use alloc::sync::Arc;
use alloc::vec::Vec;

use ksync::{Mutex, RwLock};

use crate::channel::ChannelCore;

/// Права на канал. GRANT — право чеканить производные (только у
/// держателей GRANT; делегат без GRANT раздать доступ дальше не может).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Perms(u8);

impl Perms {
    /// Нет прав.
    pub const NONE: Self = Self(0);
    /// Отправлять сообщения.
    pub const SEND: Self = Self(0b001);
    /// Получать сообщения.
    pub const RECV: Self = Self(0b010);
    /// Чеканить производные (сужение) и отзывать канал/close.
    pub const GRANT: Self = Self(0b100);

    /// Объединение прав.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// `self` содержит все права `other` (сужение разрешено).
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Пустые права.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Сырые биты (перенос через ABI).
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// Капабилити: индекс слота (младшие 32 бита) + поколение слота
/// (старшие 32). Ушибленный/перевыпущенный индекс не совпадает по
/// поколению — подделать или переиспользовать хендл «наугад» нельзя.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Capability {
    raw: u64,
}

impl Capability {
    pub(crate) fn compose(index: u32, epoch: u32) -> Self {
        Self {
            raw: ((epoch as u64) << 32) | index as u64,
        }
    }

    /// Индекс слота таблицы (отладка/тесты).
    pub fn slot_index(self) -> u32 {
        self.raw as u32
    }

    /// Поколение слота (отладка/тесты).
    pub fn generation(self) -> u32 {
        (self.raw >> 32) as u32
    }

    /// Сырой хендл — перенос через ABI.
    pub const fn as_raw(self) -> u64 {
        self.raw
    }

    /// Восстановить из сырого хендла (перенос через ABI).
    pub const fn from_raw(raw: u64) -> Self {
        Self { raw }
    }
}

impl fmt::Debug for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cap#{}:{}", self.slot_index(), self.generation())
    }
}

/// Снимок состояния капабилити (наблюдение/тесты).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapInfo {
    /// Индекс слота.
    pub slot: u32,
    /// Поколение слота.
    pub epoch: u32,
    /// Права записи.
    pub perms: Perms,
    /// Бейдж чеканки.
    pub badge: u64,
    /// Число удержаний (in-flight вызовы + явные `CapRef`).
    pub refs: usize,
    /// Запись отозвана.
    pub revoked: bool,
    /// Канал закрыт (graceful).
    pub channel_closed: bool,
    /// Канал отозван.
    pub channel_revoked: bool,
    /// Сообщений, погашенных ревокацией канала.
    pub channel_drained: usize,
}

/// Отказ взятия ссылки.
pub(crate) enum AcqErr {
    /// Слот пуст/поколение не совпало.
    BadCap,
    /// Запись отозвана.
    Revoked,
}

/// Состояние записи таблицы.
enum EntryState {
    /// Жива; `refs` — удержания (in-flight вызовы + явные `CapRef`).
    Active { refs: usize },
    /// Отозвана; `pending` — оставшиеся удержания; ноль → слот свободен.
    Revoked { pending: usize },
}

/// Запись таблицы: один капабилити канала.
pub(crate) struct Entry<T> {
    pub(crate) core: Arc<ChannelCore<T>>,
    pub(crate) perms: Perms,
    /// Бейдж, попадающий в конверт сообщения при отправке.
    pub(crate) badge: u64,
    pub(crate) slot: u32,
    state: Mutex<EntryState>,
}

struct Slot<T> {
    epoch: u32,
    entry: Option<Arc<Entry<T>>>,
}

/// Таблица капабилити узла IPC.
pub(crate) struct CapTable<T> {
    slots: RwLock<Vec<Slot<T>>>,
    free: Mutex<Vec<u32>>,
}

impl<T> CapTable<T> {
    pub(crate) fn new() -> Self {
        Self {
            slots: RwLock::new(Vec::new()),
            free: Mutex::new(Vec::new()),
        }
    }

    /// Чеканить новую запись на канал.
    pub(crate) fn mint(&self, core: Arc<ChannelCore<T>>, perms: Perms, badge: u64) -> Capability {
        let mut slots = self.slots.write();
        let mut free = self.free.lock();
        let index = match free.pop() {
            Some(i) => i,
            None => {
                let i = slots.len() as u32;
                slots.push(Slot {
                    epoch: 0,
                    entry: None,
                });
                i
            }
        };
        let epoch = slots[index as usize].epoch;
        slots[index as usize].entry = Some(Arc::new(Entry {
            core,
            perms,
            badge,
            slot: index,
            state: Mutex::new(EntryState::Active { refs: 0 }),
        }));
        Capability::compose(index, epoch)
    }

    /// Взять запись: поколение должно совпасть, запись жива.
    /// Инкрементирует ref-счётчик (парен к `release`).
    pub(crate) fn acquire(&self, cap: Capability) -> Result<Arc<Entry<T>>, AcqErr> {
        let entry = {
            let slots = self.slots.read();
            let slot = slots.get(cap.slot_index() as usize).ok_or(AcqErr::BadCap)?;
            if slot.epoch != cap.generation() {
                return Err(AcqErr::BadCap);
            }
            slot.entry.as_ref().cloned().ok_or(AcqErr::BadCap)?
        };
        let mut st = entry.state.lock();
        let ok = match &mut *st {
            EntryState::Active { refs } => {
                *refs += 1;
                true
            }
            EntryState::Revoked { .. } => false,
        };
        drop(st);
        if ok {
            Ok(entry)
        } else {
            Err(AcqErr::Revoked)
        }
    }

    /// Отпустить удержание. Ноль при отозванной записи освобождает
    /// слот (поколение +1, индекс в пул) — «ref-освобождение» ревокации.
    pub(crate) fn release(&self, entry: &Arc<Entry<T>>) {
        let dead = {
            let mut st = entry.state.lock();
            match &mut *st {
                EntryState::Active { refs } => {
                    *refs -= 1;
                    false
                }
                EntryState::Revoked { pending } => {
                    *pending -= 1;
                    *pending == 0
                }
            }
        };
        if dead {
            self.free_slot(entry.slot, entry);
        }
    }

    /// Отозвать одну запись (капабилити). Канал не трогает — прочие
    /// капы канала живут. Возвращает, была ли запись жива до вызова.
    pub(crate) fn revoke_entry(&self, entry: &Arc<Entry<T>>) -> bool {
        let (was_live, pending_zero) = {
            let mut st = entry.state.lock();
            match *st {
                EntryState::Active { refs } => {
                    *st = EntryState::Revoked { pending: refs };
                    (true, refs == 0)
                }
                EntryState::Revoked { .. } => (false, false),
            }
        };
        if pending_zero {
            self.free_slot(entry.slot, entry);
        }
        was_live
    }

    /// Все записи, смотрящие на канал (sweep ревокации канала).
    pub(crate) fn entries_of_channel(&self, core: &Arc<ChannelCore<T>>) -> Vec<Arc<Entry<T>>> {
        let slots = self.slots.read();
        slots
            .iter()
            .filter_map(|s| s.entry.as_ref())
            .filter(|e| Arc::ptr_eq(&e.core, core))
            .cloned()
            .collect()
    }

    /// Снимок для наблюдения.
    pub(crate) fn info(&self, cap: Capability) -> Option<CapInfo> {
        let slots = self.slots.read();
        let slot = slots.get(cap.slot_index() as usize)?;
        if slot.epoch != cap.generation() {
            return None;
        }
        let e = slot.entry.as_ref()?;
        let st = e.state.lock();
        let (refs, revoked) = match *st {
            EntryState::Active { refs } => (refs, false),
            EntryState::Revoked { pending } => (pending, true),
        };
        Some(CapInfo {
            slot: cap.slot_index(),
            epoch: cap.generation(),
            perms: e.perms,
            badge: e.badge,
            refs,
            revoked,
            channel_closed: e.core.is_closed(),
            channel_revoked: e.core.is_revoked(),
            channel_drained: e.core.drained_count(),
        })
    }

    /// Число занятых слотов (наблюдение/тесты).
    pub(crate) fn live_slots(&self) -> usize {
        self.slots.read().iter().filter(|s| s.entry.is_some()).count()
    }

    /// Освободить слот, если в нём ещё лежит именно эта запись.
    /// Поколение +1: старые хендлы навсегда невалидны, индекс — в пул.
    fn free_slot(&self, index: u32, expect: &Arc<Entry<T>>) {
        let mut slots = self.slots.write();
        let mut free = self.free.lock();
        if let Some(slot) = slots.get_mut(index as usize) {
            if slot.entry.as_ref().is_some_and(|e| Arc::ptr_eq(e, expect)) {
                slot.entry = None;
                slot.epoch = slot.epoch.wrapping_add(1);
                free.push(index);
            }
        }
    }
}
