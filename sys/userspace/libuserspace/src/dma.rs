//! DMA-группа: регистрация устройства PCIe и мапы в IOMMU-домен.

use crate::abi::{self, CapKind};
use crate::cap::CapHandle;
use crate::syscall::{syscall2, syscall3};
use crate::SysResult;

/// Права DMA-мапы: биты DmaFlags (READ=1, WRITE=2).
pub const DMA_READ: usize = 1;
pub const DMA_WRITE: usize = 2;

/// `DEVICE_REGISTER(ecam_handle, kind, bdf) -> device_handle` (п.12).
///
/// Регистрация гейтится капом видового ECAM-спана с READ: владение
/// окном = право регистрировать устройства в нём. BDF — 16-битный
/// Requester ID (bus<<8 | dev<<3 | fn). Отказы: DEVICE_NO_ECAM (окна
/// на платформе нет), DEVICE_NOT_ECAM (кап не видовой спан),
/// DEVICE_BAD_ID (шина вне сегмента), DEVICE_DUPLICATE, DMA_NO_IOMMU.
pub fn device_register(ecam: CapHandle, kind: CapKind, bdf: usize) -> SysResult {
    syscall3(abi::SYS_DEVICE_REGISTER, ecam.0, kind.to_arg(), bdf)
}

/// `DMA_ATTACH(device_handle, kind)` — ленивый домен IOMMU.
pub fn dma_attach(device: CapHandle) -> SysResult {
    // The third word is the address width: always passed, never left
    // to whatever rdx held (`0` = the backend's whole window).
    syscall3(abi::SYS_DMA_ATTACH, device.0, abi::CAP_KIND_OWNED, 0)
}

/// `DMA_ATTACH` над капом устройства заданного вида: драйвер, которому
/// менеджер устройств передал ссылку (`ROLE_DEVICE` в транше), а не
/// собственный кап от `DEVICE_REGISTER`.
pub fn dma_attach_kind(device: CapHandle, kind: CapKind) -> SysResult {
    syscall3(abi::SYS_DMA_ATTACH, device.0, kind.to_arg(), 0)
}

/// `DMA_ATTACH` с шириной DMA-адреса устройства (`bits`: 16..=63; 0 или
/// 64 — всё окно бэкенда). Арена IOVA сжимается до `1 << bits`: ядро
/// не выдаст устройству адрес, которого оно не достаёт (манифест
/// драйвера: `<dma bits="40"/>`).
pub fn dma_attach_bits(device: CapHandle, kind: CapKind, bits: u8) -> SysResult {
    syscall3(abi::SYS_DMA_ATTACH, device.0, kind.to_arg(), bits as usize)
}

/// `DMA_MAP` с явными видами капов устройства и кадра.
pub fn dma_map_kind(
    device: CapHandle,
    device_kind: CapKind,
    frame: CapHandle,
    frame_kind: CapKind,
    rights: usize,
) -> SysResult {
    crate::syscall::syscall5(
        abi::SYS_DMA_MAP,
        device.0,
        device_kind.to_arg(),
        frame.0,
        frame_kind.to_arg(),
        rights,
    )
}

/// `DMA_MAP(device_handle, kind, frame_handle, kind, rights) -> map_handle`.
pub fn dma_map(
    device: CapHandle,
    frame: CapHandle,
    rights: usize,
) -> SysResult {
    syscall5_unused(abi::SYS_DMA_MAP, device, frame, rights)
}

/// `DMA_ADDRESS(map_handle, kind) -> iova` (READ-право).
///
/// Полигон 2026-12-05: kind — OWNED: DMA_MAP вставляет мапу в таблицу
/// вызывающего ВЛАДЕЛЬЧЕСКИМ капом (как и DEVICE_REGISTER — «Ok(id.handle())»
/// owned-вставки); REF здесь получал CAP_NOT_FOUND и драйвер умирал
/// exit(4) на первом же запросе шинного адреса (drv-net, полигоны).
pub fn dma_address(map: CapHandle) -> SysResult {
    syscall3(
        abi::SYS_DMA_ADDRESS,
        map.0,
        abi::CAP_KIND_OWNED,
        0,
    )
}

/// `DMA_UNMAP(map_handle, kind)` — разрыв мапы (WRITE-право).
/// Полигон 2026-12-05: kind — OWNED (та же дисциплина, что dma_address:
/// мапа — владельческий кап маппера).
pub fn dma_unmap(map: CapHandle) -> SysResult {
    syscall2(abi::SYS_DMA_UNMAP, map.0, abi::CAP_KIND_OWNED)
}

// ---------- Шаг 25: MSI-X ----------

/// `MSI_ALLOC(device_handle, device_kind, cpu) -> (msi_address,
/// msi_data)` — право `WRITE` на капе устройства: выделяет линию
/// домена MSI и IRTE бэкенда (SVT = ValidateSid по BDF), возвращает
/// сообщение для записи в таблицу MSI-X устройства (запись создаётся
/// замаскированной — `MsixRawEntry`-контракт) и кап `IRQKObj` линии
/// в таблицу вызывающего (привязка — `irq_bind`, EOI — `irq_ack`).
///
/// `cpu` — логический номер ядра-цели ([`abi::MSI_CPU_DEFAULT`] — на
/// усмотрение ядра). Результат: rax = адрес, rdx = данные сообщения.
pub fn msi_alloc(device: CapHandle, kind: CapKind, cpu: usize) -> (SysResult, u64) {
    crate::syscall::syscall3_aux(abi::SYS_MSI_ALLOC, device.0, kind.to_arg(), cpu)
}

/// `MSI_FREE(irq_handle, irq_kind)` — право `WRITE` на капе линии
/// (шаг 25): гасит IRTE, снимает привязку, возвращает линию в пул.
/// Таблицу устройства раз маскирует драйвер сам; кап линии и ссылки
/// на неё гаснут — линия может уйти другому драйверу.
pub fn msi_free(irq: CapHandle, irq_kind: CapKind) -> SysResult {
    syscall2(abi::SYS_MSI_FREE, irq.0, irq_kind.to_arg())
}

fn syscall5_unused(nr: usize, device: CapHandle, frame: CapHandle, rights: usize) -> SysResult {
    crate::syscall::syscall5(
        nr,
        device.0,
        abi::CAP_KIND_OWNED,
        frame.0,
        abi::CAP_KIND_OWNED,
        rights,
    )
}

/// BDF из тройки (bus, dev, fn) — 16-битный Requester ID.
pub const fn bdf(bus: u64, dev: u64, fno: u64) -> usize {
    ((bus & 0xFF) << 8 | (dev & 0x1F) << 3 | (fno & 0x7)) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bdf_encoding() {
        assert_eq!(bdf(0, 1, 0), 0x08);
        assert_eq!(bdf(2, 3, 2), 0x21A);
        assert_eq!(bdf(0xFF, 0x1F, 7), 0xFFFF);
    }
}
