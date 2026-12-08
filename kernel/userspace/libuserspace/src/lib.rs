//! libuserspace — юзерспейс-обёртка ядра nomad (п.19/п.21 плана).
//!
//! Слои (снизу вверх):
//! * [`abi`] — зеркала номеров/констант пользовательского ABI ядра
//!   (`impl/system_impl/src/abi.rs`): любая правка там — синхронная правка
//!   здесь (дисциплина зеркал, как bootinfo.zig ↔ boot.rs);
//! * [`syscall`] — сырые стабы `syscall` (rax = номер, rdi/rsi/rdx/r10/r8/r9
//!   = аргументы, rax = результат/`-код`);
//! * типизированные группы: [`cap`] (mint/destroy/rights/revoke/mint_into),
//!   [`boot`] (BOOT_INFO_QUERY + ResDesc), [`sleep`], [`mem`], [`dma`],
//!   [`time`], [`task`], [`task_group`] (группы задач и квоты, шаг 22),
//!   [`ipc`] (каналы + донат воркера, шаг 15/23);
//! * [`urpc`] — URPC-рантайм (шаг 23): быстрый путь по общей памяти +
//!   донат воркера (по идеям URPC, ACM TOCS 9(2), 1991);
//! * [`resproto`] — runtime-протокол раздачи init'ом («один дескриптор,
//!   два транспорта»: массив в BootInfo при boot, тот же формат в IPC).
//!
//! C-зеркало поверх того же ABI: [`include/nomad.h`] — самодостаточный
//! заголовок (header-only, inline-asm сисколлы; как libsel4 у seL4).
//! Rust-staticlib для C не используется: у no_std-крейта нет
//! panic-handler'а для чужого линка, а ABI и так C-родный. Дисциплина
//! зеркал — тройная: ядро ↔ этот крейт ↔ заголовок (самотест
//! `tests/nomad_h_test.c`, скрипт `scripts/libuserspace_c_test.sh`).
//!
//! # Стабы на хосте
//!
//! `syscall`-стабы компилируются на хосте, но ИСПОЛНЯТЬ их нельзя:
//! на Linux `syscall` — это вход в ядро хоста с НАШИМИ номерами
//! (например, 1 = write). Тесты гоняют только чистые части (кодеки,
//! константы, хендлы). На цели (x86_64, LSTAR ядра nomad) стабы
//! легальны.
//!
//! # Права и коды ошибок
//!
//! Успех — `usize`-значение; отказ — `-(код ошибки)` (кодировка
//! `system_impl::syserr`; [`err`] декодирует). Коды — в [`abi`].

#![cfg_attr(not(test), no_std)]

pub mod abi;
pub mod boot;
pub mod cap;
pub mod dma;
pub mod ioport;
pub mod ipc;
pub mod mem;
pub mod resproto;
pub mod random;
pub mod resources;
pub mod sleep;
pub mod syscall;
pub mod task;
pub mod task_group;
pub mod time;
pub mod urpc;

/// Результат сисколла: успех — значение, отказ — код ABI (маленькое).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysResult {
    Ok(usize),
    Err(u32),
}

impl SysResult {
    /// Обернуть сырой результат стаба.
    pub const fn from_raw(raw: usize) -> Self {
        // Кодировка ядра: -(код) в isize-знаковом виде; биты MAX_CODE
        // отрезают положительные значения от ошибок.
        if raw > usize::MAX - abi::MAX_CODE as usize {
            Self::Err((usize::MAX - raw + 1) as u32)
        } else {
            Self::Ok(raw)
        }
    }

    /// Значение при успехе; `None` при отказе.
    pub const fn ok(self) -> Option<usize> {
        match self {
            Self::Ok(v) => Some(v),
            Self::Err(_) => None,
        }
    }

    /// Код ошибки при отказе.
    pub const fn err(self) -> Option<u32> {
        match self {
            Self::Ok(_) => None,
            Self::Err(c) => Some(c),
        }
    }

    /// Значение при успехе; `fallback` при отказе.
    pub const fn unwrap_or(self, fallback: usize) -> usize {
        match self {
            Self::Ok(v) => v,
            Self::Err(_) => fallback,
        }
    }

    /// Паника-документированный доступ к значению (для примеров).
    #[track_caller]
    pub fn unwrap(self) -> usize {
        match self {
            Self::Ok(v) => v,
            Self::Err(c) => panic!("сисколл отказал: код {c}"),
        }
    }

    /// Сырое слово стаба обратно (стабам, пересылающим результат:
    /// так `mimoza_syscall4` libcrt форвардит слово как есть).
    pub const fn to_raw(self) -> usize {
        match self {
            Self::Ok(v) => v,
            Self::Err(c) => usize::MAX - c as usize + 1,
        }
    }
}


impl From<SysResult> for Result<usize, u32> {
    fn from(r: SysResult) -> Self {
        match r {
            SysResult::Ok(v) => Ok(v),
            SysResult::Err(c) => Err(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysresult_decodes_kernel_encoding() {
        // Успех.
        assert_eq!(SysResult::from_raw(48), SysResult::Ok(48));
        // Отказ: -(1) в дополнении до 2^64.
        let bad = usize::MAX;
        assert_eq!(SysResult::from_raw(bad), SysResult::Err(1));
        let bad2 = usize::MAX - 1; // -(2)
        assert_eq!(SysResult::from_raw(bad2), SysResult::Err(2));
    }

    #[test]
    fn positive_values_are_not_errors() {
        // Большие положительные значения (хендлы капов) — успех.
        let handle = (9usize << 48) | 0;
        assert_eq!(SysResult::from_raw(handle), SysResult::Ok(handle));
    }
}
