//! Реестры устройств и DMA-мап: объектный слой капов `DeviceKObj` /
//! `DmaMappingKObj`.
//!
//! `DeviceTable` — закрытый реестр PCI-устройств (Requester ID = BDF),
//! которые ядро признало за капы. Регистрация — доверенная операция
//! root'а (`SYS_DEVICE_REGISTER` по seed-капу), энумерация PCI — сам
//! юзерспейс поверх ECAM (решение пользователя); ядро не сканирует шину.
//!
//! `DmaTable` — реестр живых DMA-мап «кадр в домен устройства».
//! Каждой мапе соответствует одна запись и один владельческий кап
//! (`DmaMappingKObj`): шинный адрес читается через `SYS_DMA_ADDRESS`
//! (READ), разрыв — `SYS_DMA_UNMAP` (WRITE). Ревокация снимает
//! отображение из домена и возвращает IOVA в арену устройства.
//!
//! Таблицы не знают ни IOMMU, ни архитектуры: `DmaRecord` хранит
//! IOVA/длину как числа, физическую работу с доменом делает колбэк
//! сисколл-слоя (`system_impl::dma`). Так же устроен `FrameTable`:
//! памятью распоряжается вызывающий, реестр ведёт только идентичность.
//!
//! # Индексы под поколением
//!
//! Те же правила, что у `FrameTable` (правка 2026-12-08): слот
//! переиспользуется под новым поколением, object id =
//! `encode_object_id(type, слот | поколение)`. Переживший
//! ревокацию кап указывает в освободившийся слот и получает честный
//! `NoSuchDevice`/`NoSuchMapping`, а не чужую запись (CWE-672).

use ksync::Mutex;

use crate::capability::{
    decode_object_index, decode_object_type, encode_object_id, KernelObjectIndex,
};
use crate::gen_slots::GenSlots;
use crate::kobject::{DmaMappingKObj, DeviceKObj};
use crate::traits::iommu::DeviceId;

/// Ошибка реестра устройств.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceError {
    /// Заняты все `max_devices` слотов одновременно.
    Exhausted,
    /// Нет такого устройства: чужой тип объекта, индекс за счётчиком
    /// или запись уже снята.
    NoSuchDevice(usize),
    /// Устройство уже зарегистрировано (BDF уникален).
    AlreadyRegistered,
    /// Requester ID вне архитектурного диапазона (BDF — 16 бит).
    BadDeviceId,
}

/// Ячейка реестра устройств.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceRecord {
    /// Requester ID (BDF) устройства.
    pub device_id: DeviceId,
    /// Число живых DMA-мап в домене устройства (диагностика;
    /// авторитет — `DmaTable`).
    pub mappings: usize,
}

/// Закрытый реестр устройств: слоты `Option<DeviceRecord>` под поколением
/// (правка 2026-12-08: раньше индекс был монотонным, и 32 регистрации за
/// всё время жизни ядра исчерпывали таблицу — каждый перезапуск драйвера
/// сжигал слот). `object_id` капа — `encode_object_id(DeviceKObj::OBJID, i)`.
pub struct DeviceTable {
    slots: GenSlots<DeviceRecord>,
    /// Сериал регистрации: проверка «BDF ещё не зарегистрирован» и занятие
    /// слота — одна операция (раньше два ядра могли зарегистрировать один
    /// BDF дважды). Порядок: этот лок -> ячейки (по одной) -> список
    /// свободных.
    register: Mutex<()>,
}

impl DeviceTable {
    /// Таблица на `max_devices` одновременно зарегистрированных устройств.
    pub fn new(max_devices: usize) -> Self {
        Self { slots: GenSlots::new(max_devices), register: Mutex::new(()) }
    }

    /// Object id устройства для владельческой записи процесса.
    pub const fn device_object_id(index: usize) -> usize {
        encode_object_id(DeviceKObj::OBJID, index)
    }

    /// Обратная проекция: object id -> индекс, если это `DeviceKObj`.
    pub fn device_from_object_id(object_id: usize) -> Option<usize> {
        (decode_object_type(object_id) == DeviceKObj::OBJID)
            .then(|| decode_object_index(object_id))
    }

    /// Зарегистрировать устройство. Повторная регистрация того же
    /// BDF — ошибка: одна запись на устройство, иначе две арены IOVA
    /// молча конкурировали бы за один домен.
    pub fn register(&self, device_id: DeviceId) -> Result<usize, DeviceError> {
        if device_id.as_u32() > 0xFFFF {
            return Err(DeviceError::BadDeviceId);
        }
        let _serial = self.register.lock();
        let mut taken = false;
        self.slots.for_each_live(|g| {
            taken |= g.as_ref().is_some_and(|r| r.device_id == device_id);
        });
        if taken {
            return Err(DeviceError::AlreadyRegistered);
        }
        let mut g = self.slots.claim().ok_or(DeviceError::Exhausted)?;
        *g = Some(DeviceRecord {
            device_id,
            mappings: 0,
        });
        Ok(Self::device_object_id(g.index()))
    }

    /// Запись по object id капа.
    pub fn get(&self, object_id: usize) -> Option<DeviceRecord> {
        let index = Self::device_from_object_id(object_id)?;
        *self.slots.lock(index)?
    }

    /// Изменить счётчик мап: `+1` при map, `-1` при unmap. Отрицательный
    /// счётчик — ошибка целостности вызывающего, поэтому clamp.
    pub fn bump_mappings(&self, object_id: usize, delta: i32) {
        let Some(index) = Self::device_from_object_id(object_id) else {
            return;
        };
        let Some(mut g) = self.slots.lock(index) else {
            return;
        };
        if let Some(r) = g.as_mut() {
            r.mappings = if delta >= 0 {
                r.mappings.saturating_add(delta as usize)
            } else {
                r.mappings.saturating_sub((-delta) as usize)
            };
        }
    }

    /// Снять запись (мапы к этому моменту уже разорваны их собственной
    /// ревокацией — обратный порядок оставил бы домен с висячими IOVA).
    pub fn remove(&self, object_id: usize) -> Option<DeviceRecord> {
        let index = Self::device_from_object_id(object_id)?;
        self.slots.lock(index)?.take()
    }

    /// Сколько слотов когда-либо выдано (фронтир).
    pub fn allocated(&self) -> usize {
        self.slots.frontier()
    }
}

/// Ошибка реестра DMA-мап.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaError {
    /// Исчерпан `max_mappings`.
    Exhausted,
    /// Нет такой мапы: чужой тип, индекс за счётчиком, уже снята
    /// (double-unmap безопасен именно этим кодом).
    NoSuchMapping(usize),
    /// Устройство уже привязано к домену (повторный attach).
    AlreadyAttached,
    /// Устройство не привязано (map без attach).
    NotAttached,
    /// За устройством не стоит IOMMU (bypass-платформа).
    NoIommu,
    /// Пара (устройство, кадр) уже жива как мапа.
    AlreadyMapped,
}

/// Ячейка реестра DMA-мап.
#[derive(Debug, Clone, Copy)]
pub struct DmaRecord {
    /// Object id устройства-владельца домена.
    pub device_obj: usize,
    /// Object id диапазона кадров.
    pub frame_obj: usize,
    /// Шинный адрес начала (IOVA).
    pub iova: usize,
    /// Длина в байтах.
    pub len: usize,
}

impl From<(usize, DmaRecord)> for DmaMappingKObj {
    fn from((object_id, r): (usize, DmaRecord)) -> Self {
        DmaMappingKObj::new(object_id, r.device_obj, r.frame_obj, r.iova, r.len)
    }
}

/// Закрытый реестр DMA-мап: слот на живое отображение кадра в домен,
/// под поколением (правка 2026-12-08: монотонный индекс давал 64 `DMA_MAP`
/// на всё время жизни ядра).
/// `object_id` капа — `encode_object_id(DmaMappingKObj::OBJID, i)`.
pub struct DmaTable {
    slots: GenSlots<DmaRecord>,
    /// Сериал вставки: проверка уникальности пары и занятие слота —
    /// одна операция (порядок как у [`DeviceTable`]).
    insert: Mutex<()>,
}

impl DmaTable {
    /// Таблица на `max_mappings` одновременно живых мап.
    pub fn new(max_mappings: usize) -> Self {
        Self { slots: GenSlots::new(max_mappings), insert: Mutex::new(()) }
    }

    /// Object id мапы для владельческой записи процесса.
    pub const fn dma_object_id(index: usize) -> usize {
        encode_object_id(DmaMappingKObj::OBJID, index)
    }

    /// Обратная проекция: object id -> индекс, если это `DmaMappingKObj`.
    pub fn dma_from_object_id(object_id: usize) -> Option<usize> {
        (decode_object_type(object_id) == DmaMappingKObj::OBJID)
            .then(|| decode_object_index(object_id))
    }

    /// Завести мапу. Уникальность пары (device, frame) проверяет сам
    /// реестр: линейный скан по живым слотам.
    pub fn insert(&self, record: DmaRecord) -> Result<usize, DmaError> {
        let _serial = self.insert.lock();
        if self.has_pair(record.device_obj, record.frame_obj) {
            return Err(DmaError::AlreadyMapped);
        }
        let mut g = self.slots.claim().ok_or(DmaError::Exhausted)?;
        *g = Some(record);
        Ok(Self::dma_object_id(g.index()))
    }

    /// Запись по object id капа.
    pub fn get(&self, object_id: usize) -> Option<DmaRecord> {
        let index = Self::dma_from_object_id(object_id)?;
        *self.slots.lock(index)?
    }

    /// Does any live DMA mapping use the range? A device may still
    /// write it: its frames must not go back to a pool.
    pub fn maps_frame(&self, frame_obj: usize) -> bool {
        let mut found = false;
        self.slots.for_each_live(|g| {
            found |= g.as_ref().is_some_and(|r| r.frame_obj == frame_obj);
        });
        found
    }

    /// Есть ли живая мапа пары (устройство, кадр) — предпроверка
    /// `DMA_MAP` до аллокации IOVA.
    pub fn has_pair(&self, device_obj: usize, frame_obj: usize) -> bool {
        let mut found = false;
        self.slots.for_each_live(|g| {
            found |= g
                .as_ref()
                .is_some_and(|r| r.device_obj == device_obj && r.frame_obj == frame_obj);
        });
        found
    }

    /// Снять мапу, вернуть запись (ревокация: unmap, смерть кадра).
    pub fn remove(&self, object_id: usize) -> Option<DmaRecord> {
        let index = Self::dma_from_object_id(object_id)?;
        self.slots.lock(index)?.take()
    }

    /// Remove every mapping into `device_obj`'s domain (its device is
    /// retired), handing each record to `f` with its object id. The
    /// caller holds the domains lock, so no `DMA_MAP` can insert a new
    /// record for the device meanwhile. Returns how many were removed.
    pub fn drain_device(
        &self,
        device_obj: usize,
        mut f: impl FnMut(usize, DmaRecord),
    ) -> usize {
        let mut n = 0;
        self.slots.for_each_live(|g| {
            if g.as_ref().is_some_and(|r| r.device_obj == device_obj) {
                let object_id = Self::dma_object_id(g.index());
                if let Some(r) = g.take() {
                    f(object_id, r);
                    n += 1;
                }
            }
        });
        n
    }

    /// Сколько слотов когда-либо выдано (фронтир).
    pub fn allocated(&self) -> usize {
        self.slots.frontier()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(u: u32) -> DeviceId {
        DeviceId::new(u)
    }

    #[test]
    fn register_and_get_roundtrip() {
        let t = DeviceTable::new(8);
        let id = t.register(dev(0x1A)).unwrap();
        assert_eq!(id, DeviceTable::device_object_id(0));
        let r = t.get(id).unwrap();
        assert_eq!(r.device_id, dev(0x1A));
        assert_eq!(r.mappings, 0);
        assert_eq!(t.allocated(), 1);
    }

    #[test]
    fn duplicate_registration_rejected() {
        let t = DeviceTable::new(8);
        t.register(dev(0x05)).unwrap();
        assert_eq!(t.register(dev(0x05)), Err(DeviceError::AlreadyRegistered));
    }

    #[test]
    fn bad_device_id_rejected() {
        let t = DeviceTable::new(8);
        assert_eq!(t.register(dev(0x10000)), Err(DeviceError::BadDeviceId));
    }

    #[test]
    fn mappings_counter_bumps_both_ways() {
        let t = DeviceTable::new(8);
        let id = t.register(dev(0x10)).unwrap();
        t.bump_mappings(id, 1);
        t.bump_mappings(id, 1);
        assert_eq!(t.get(id).unwrap().mappings, 2);
        t.bump_mappings(id, -1);
        assert_eq!(t.get(id).unwrap().mappings, 1);
        t.bump_mappings(id, -5); // clamp, не паникуем
        assert_eq!(t.get(id).unwrap().mappings, 0);
    }

    #[test]
    fn stale_object_id_after_remove_is_not_found() {
        let t = DeviceTable::new(4);
        let id = t.register(dev(1)).unwrap();
        assert!(t.remove(id).is_some());
        assert_eq!(t.get(id), None, "снятый слот не резолвится");
        // Слот переиспользуется под новым поколением: id другой.
        let id2 = t.register(dev(2)).unwrap();
        assert_ne!(id2, id);
        assert_eq!(t.allocated(), 1);
        assert!(t.get(id).is_none());
        assert!(t.get(id2).is_some());
    }

    #[test]
    fn wrong_type_object_id_rejected() {
        let t = DeviceTable::new(4);
        let id = t.register(dev(1)).unwrap();
        assert_eq!(DeviceTable::device_from_object_id(id), Some(0));
        // под видом object id — число с чужим тегом типа
        assert_eq!(DeviceTable::device_from_object_id(id + (1 << 48)), None);
    }

    #[test]
    fn dma_records_live_and_die_by_object_id() {
        let d = DmaTable::new(8);
        let obj = d
            .insert(DmaRecord {
                device_obj: 7,
                frame_obj: 9,
                iova: 0x10_000,
                len: 8192,
            })
            .unwrap();
        let r = d.get(obj).unwrap();
        assert_eq!(r.iova, 0x10_000);
        assert_eq!(r.len, 8192);
        assert_eq!(r.device_obj, 7);
        let removed = d.remove(obj).unwrap();
        assert_eq!(removed.frame_obj, 9);
        assert!(d.get(obj).is_none(), "double-unmap не находит запись");
    }

    #[test]
    fn drain_device_takes_only_that_device() {
        let d = DmaTable::new(8);
        let rec = |dev, frame| DmaRecord { device_obj: dev, frame_obj: frame, iova: 0x1000, len: 4096 };
        let a = d.insert(rec(7, 1)).unwrap();
        let b = d.insert(rec(7, 2)).unwrap();
        let c = d.insert(rec(8, 1)).unwrap();
        let mut seen = alloc::vec::Vec::new();
        assert_eq!(d.drain_device(7, |id, r| seen.push((id, r.frame_obj))), 2);
        seen.sort_unstable();
        let mut want = alloc::vec![(a, 1), (b, 2)];
        want.sort_unstable();
        assert_eq!(seen, want);
        assert!(d.get(a).is_none() && d.get(b).is_none());
        assert!(d.get(c).is_some());
        assert!(d.maps_frame(1) && !d.maps_frame(2));
        assert_eq!(d.drain_device(7, |_, _| {}), 0);
    }

    #[test]
    fn duplicate_pair_rejected() {
        let d = DmaTable::new(8);
        d.insert(DmaRecord {
            device_obj: 7,
            frame_obj: 9,
            iova: 0x10_000,
            len: 8192,
        })
        .unwrap();
        assert_eq!(
            d.insert(DmaRecord {
                device_obj: 7,
                frame_obj: 9,
                iova: 0x20_000,
                len: 4096,
            }),
            Err(DmaError::AlreadyMapped),
            "пара (device, frame) уникальна"
        );
        // тот же кадр другому устройству — можно (P2P)
        assert!(d
            .insert(DmaRecord {
                device_obj: 8,
                frame_obj: 9,
                iova: 0x30_000,
                len: 4096,
            })
            .is_ok());
    }
}
