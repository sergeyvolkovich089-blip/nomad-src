//! Cap-группа сисколлов: mint/destroy/destroy_owned/rights/revoke.

use crate::abi::{self};
use crate::SysResult;

// Реэкспорт рода капа: каждая адаптер-обёртка называет его через
// cap-модуль.
pub use crate::abi::CapKind;
use crate::syscall::{syscall2, syscall3, syscall4};

/// Права capability (зеркало `system_types::capability::Rights`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(pub u32);

impl Rights {
    pub const READ: Rights = Rights(1);
    pub const WRITE: Rights = Rights(1 << 1);
    pub const EXEC: Rights = Rights(1 << 2);
    pub const MAP: Rights = Rights(1 << 3);
    pub const TRANSFER: Rights = Rights(1 << 4);
    pub const SHARE: Rights = Rights(1 << 5);
    pub const ALLOC: Rights = Rights(1 << 6);
    pub const MINT: Rights = Rights(1 << 7);
    pub const WAIT: Rights = Rights(1 << 8);
    pub const SIGNAL: Rights = Rights(1 << 9);
    pub const ACK: Rights = Rights(1 << 10);
    pub const SCHED: Rights = Rights(1 << 11);
    /// Принимать донат воркера (на AS-капе; шаг 23, URPC).
    pub const DONATE: Rights = Rights(1 << 12);
    /// Вставлять капы в таблицы процесса (на AS-капе; шаг 23).
    pub const CAPS: Rights = Rights(1 << 13);

    /// Пустой набор.
    pub const NONE: Rights = Rights(0);

    /// Объединение.
    pub const fn union(self, other: Rights) -> Rights {
        Rights(self.0 | other.0)
    }

    /// Входит ли право.
    pub const fn contains(self, other: Rights) -> bool {
        self.0 & other.0 == other.0
    }

    /// Биты для аргумента ABI.
    pub const fn bits(self) -> usize {
        self.0 as usize
    }

    /// Разбор бит прав; неизвестный бит — None (ядро отвечает так же).
    pub const fn from_bits(bits: u32) -> Option<Rights> {
        if bits & !Rights::ALL_MASK != 0 {
            None
        } else {
            Some(Rights(bits))
        }
    }

    const ALL_MASK: u32 = 0x3FFF;
}

/// Хендл капа: полный ABI-хендл `(тип KOBJ << 48) | индекс`.
///
/// Тип-тег из старших 16 бит выбирает пер-типовую таблицу ядра; род капа
/// (владение/ссылка) всегда задан ЯВНО аргументом kind (фолбэка нет —
/// пространства индексов owned/refs независимы и перекрываются).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapHandle(pub usize);

impl CapHandle {
    /// Тип KOBJ из хендла.
    pub const fn kobj_type(self) -> usize {
        self.0 >> 48
    }

    /// Индекс в пер-типовой таблице.
    pub const fn index(self) -> usize {
        self.0 & 0x0000_FFFF_FFFF_FFFF
    }

    /// Собрать хендл из типа и индекса (для тестов/протоколов).
    pub const fn new(kobj: usize, index: usize) -> Self {
        Self((kobj << 48) | (index & 0x0000_FFFF_FFFF_FFFF))
    }
}

/// Типы KOBJ (зеркало закрытого реестра kobject.rs; новые — только в
/// конец). Шаг 23: выровнено с реестром ядра — тег MSG_POOL изъят из
/// модели ещё в шаге 9 (пул сообщений исключён), а этот список всё ещё
/// нёс его со сдвигом +1; синхронизировано с nomad.h и скриптом
/// `check_c_mirror.py` (KOBJ-полоса сверяется по порядку реестра).
pub mod kobj {
    pub const IRQ: usize = 0;
    pub const TASK: usize = 1;
    pub const MEMORY_POOL: usize = 2;
    pub const FRAME_RANGE: usize = 3;
    pub const ADDRESS_SPACE: usize = 4;
    pub const SYNC: usize = 5;
    pub const IO_PORT: usize = 6;
    pub const CHANNEL: usize = 7;
    pub const DEVICE: usize = 8;
    pub const DMA_MAPPING: usize = 9;
    pub const TCB: usize = 10;
    pub const TASK_GROUP: usize = 11;
}

/// `CAP_MINT(src_handle, kind, rights_bits, badge) -> ref_handle`.
///
/// Результат всегда рода REF: mint создаёт запись в таблице ссылок
/// (даже когда источником была запись владения). Attenuation: запрошенные
/// права обязаны быть поднабором прав источника и набора типа.
pub fn cap_mint(src: CapHandle, kind: CapKind, rights: Rights, badge: usize) -> SysResult {
    syscall4(abi::SYS_CAP_MINT, src.0, kind.to_arg(), rights.bits(), badge)
}

/// `CAP_DESTROY(handle)` — закрыть ссылку.
pub fn cap_destroy(handle: CapHandle) -> SysResult {
    syscall2(abi::SYS_CAP_DESTROY, handle.0, 0)
}

/// `CAP_DESTROY_OWNED(handle)` — снять владение (отказ при живых ссылках).
pub fn cap_destroy_owned(handle: CapHandle) -> SysResult {
    syscall2(abi::SYS_CAP_DESTROY_OWNED, handle.0, 0)
}

/// `CAP_RIGHTS(handle, kind) -> rights_bits`.
pub fn cap_rights(handle: CapHandle, kind: CapKind) -> SysResult {
    syscall3(abi::SYS_CAP_RIGHTS, handle.0, kind.to_arg(), 0)
}

/// Инспектция капа (шаг 24): `[тип, права|род, бейдж, статус]`.
pub struct CapInfo {
    /// Тип KOBJ (старшие 16 бит хендла).
    pub object_type: u64,
    /// Права (младшие 32 слова прав) | род (бит 32: 0 owned / 1 ref).
    pub rights_kind: u64,
    /// Бейдж ссылки (0 — бейджа нет/owned).
    pub badge: u64,
    /// Статус: число держателей ссылки; для TaskKObj — код состояния
    /// задачи (SH_*) в битах 32+; для FrameRangeKObj — число страниц
    /// отображаемого диапазона (среза для REF) в битах 32+.
    pub status: u64,
}

/// Разбор буфера `CAP_INFO` (little-endian, 32 байта).
pub fn parse_cap_info(buf: &[u8]) -> CapInfo {
    let w = |i: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[i * 8..(i + 1) * 8]);
        u64::from_le_bytes(b)
    };
    CapInfo {
        object_type: w(0),
        rights_kind: w(1),
        badge: w(2),
        status: w(3),
    }
}

/// `CAP_INFO(handle, kind, buf, len) -> байт` (шаг 24): тип, права,
/// бейдж, статус. Права НЕ требуются (вызывающий уже держит кап).
/// `len == 0` — размер записи (32).
pub fn cap_info(handle: CapHandle, kind: CapKind, buf: usize, len: usize) -> SysResult {
    crate::syscall::syscall4(abi::SYS_CAP_INFO, handle.0, kind.to_arg(), buf, len)
}

/// `CAP_SAME(h1, k1, h2, k2) -> 1 | 0` (2026-12-07): называют ли два капа
/// вызывающего один объект ядра (discrim). Права не нужны. Проверка
/// капа, пришедшего от недоверенного пира: «это ссылка на МОЙ объект?».
pub fn cap_same(h1: CapHandle, k1: CapKind, h2: CapHandle, k2: CapKind) -> SysResult {
    crate::syscall::syscall4(abi::SYS_CAP_SAME, h1.0, k1.to_arg(), h2.0, k2.to_arg())
}

/// v3/п.20: `CAP_REVOKE(owned_handle) -> число погашенных ссылок`.
///
/// Отзыв владения: гасит ВСЕ ссылки на объект во всех процессах; для
/// FrameRange возвращает кадры в пул (seed-диапазоны — immortal, успех).
pub fn cap_revoke(handle: CapHandle) -> SysResult {
    syscall2(abi::SYS_CAP_REVOKE, handle.0, 0)
}

/// `CAP_MINT_INTO(target_as, target_kind, src, src_kind, rights, badge)
/// -> ref_handle_в_таблице_приёмника` (шаг 23, bootstrap-раздача).
///
/// Полномочие — AS-кап приёмника с правом [`Rights::CAPS`] (модель
/// CNode-капа seL4: так загрузчик раздаёт стартовые капы детям).
/// Источник — кап вызывателя; сужение монотонно, как у [`cap_mint`].
/// Хендл возвращается ВЫЗЫВАЮЩЕМУ: приёмник узнаёт его из стартовых
/// аргументов (`TASK_CTX_REGS` arg0/arg1) или будущего кап-в-сообщении.
pub fn cap_mint_into(
    target: CapHandle,
    target_kind: CapKind,
    src: CapHandle,
    src_kind: CapKind,
    rights: Rights,
    badge: usize,
) -> SysResult {
    crate::syscall::syscall6(
        abi::SYS_CAP_MINT_INTO,
        target.0,
        target_kind.to_arg(),
        src.0,
        src_kind.to_arg(),
        rights.bits(),
        badge,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_set_operations() {
        let rw = Rights::READ.union(Rights::WRITE);
        assert!(rw.contains(Rights::READ));
        assert!(!rw.contains(Rights::EXEC));
        assert_eq!(rw.bits(), 0b11);
        // Неизвестный бит — None, не молчаливое сужение.
        assert_eq!(Rights::from_bits(0x4000), None);
        assert_eq!(Rights::from_bits(0x3FFF), Some(Rights(0x3FFF)));
        // Новые биты шага 23: DONATE/CAPS.
        assert!(Rights::DONATE.bits() & (1 << 12) != 0);
        assert!(Rights::CAPS.bits() & (1 << 13) != 0);
    }

    #[test]
    fn handle_pack_unpack() {
        let h = CapHandle::new(kobj::FRAME_RANGE, 7);
        assert_eq!(h.kobj_type(), kobj::FRAME_RANGE);
        assert_eq!(h.index(), 7);
        // Хендл ядра DeviceKObj индекс 0 — детерминизм чеканки (смоук).
        let dev0 = CapHandle::new(kobj::DEVICE, 0);
        assert_eq!(dev0.0, (8usize << 48));
        // Шаг 23: теги — точное зеркало реестра ядра (без MSG_POOL).
        assert_eq!(kobj::CHANNEL, 7);
        assert_eq!(kobj::TCB, 10);
        assert_eq!(kobj::TASK_GROUP, 11);
    }
}
