//! Ошибки HLFS. Коды операций — §5 спецификации; `E_*` соответствует ABI.

use alloc::string::String;
use core::fmt;

pub type HlfsResult<T> = Result<T, HlfsError>;

#[derive(Debug, Clone, PartialEq)]
pub enum HlfsError {
    /// Нет такого объекта/имени (ENOENT).
    Noent,
    /// Имя (или метка версии) уже занято.
    Exists,
    /// Каталог не пуст.
    NotEmpty,
    /// Состояние держит другое: его удаляют раньше.
    Held,
    /// Операция требует каталог.
    NotDir,
    /// Операция требует файла.
    IsDir,
    /// Диапазон за пределами объекта/тома.
    Range,
    /// Ключ/токен не дал доступа.
    Access,
    /// Ссылка (datalink CHUNK) не разрешена — сеть, кеш, глубина.
    Unresolved,
    /// Открыта версия ;N — запись запрещена.
    ReadonlyVersion,
    /// Нет свободного места (ENOSPC): том здоров, но аллокатор не имеет
    /// отрезка нужного размера (не путать с `Corrupt` — порча это
    /// несоответствие формата, здесь же формат честен, место кончилось).
    NoSpace,
    /// Несоответствие формата: CRC, магия, самоссылка, границы (fail-closed).
    Corrupt(String),
    /// Некорректные аргументы/имена/настройки.
    Inval(String),
    /// Часть формата, отложенная до M2/M3/M5.
    Unsupported(&'static str),
    /// Ошибка блочного устройства.
    Io(String),
}

impl fmt::Display for HlfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HlfsError::Noent => write!(f, "E_NOENT"),
            HlfsError::Exists => write!(f, "E_EXISTS"),
            HlfsError::NotEmpty => write!(f, "E_NOTEMPTY"),
            HlfsError::Held => write!(f, "E_HELD: сначала — более ранние состояния того же файла"),
            HlfsError::NotDir => write!(f, "E_NOTDIR"),
            HlfsError::IsDir => write!(f, "E_ISDIR"),
            HlfsError::Range => write!(f, "E_RANGE"),
            HlfsError::Access => write!(f, "E_ACCESS"),
            HlfsError::Unresolved => write!(f, "E_UNRESOLVED"),
            HlfsError::ReadonlyVersion => write!(f, "E_READONLY_VERSION"),
            HlfsError::NoSpace => write!(f, "E_NOSPC"),
            HlfsError::Corrupt(s) => write!(f, "E_CORRUPT: {s}"),
            HlfsError::Inval(s) => write!(f, "E_INVAL: {s}"),
            HlfsError::Unsupported(s) => write!(f, "E_UNSUPPORTED: {s}"),
            HlfsError::Io(s) => write!(f, "E_IO: {s}"),
        }
    }
}

impl HlfsError {
    /// Краткий код для ABI (§5).
    pub fn abi_code(&self) -> &'static str {
        match self {
            HlfsError::Noent => "E_NOENT",
            HlfsError::Exists => "E_EXISTS",
            HlfsError::NotEmpty => "E_NOTEMPTY",
            HlfsError::Held => "E_HELD",
            HlfsError::NotDir => "E_NOTDIR",
            HlfsError::IsDir => "E_ISDIR",
            HlfsError::Range => "E_RANGE",
            HlfsError::Access => "E_ACCESS",
            HlfsError::Unresolved => "E_UNRESOLVED",
            HlfsError::ReadonlyVersion => "E_READONLY_VERSION",
            HlfsError::NoSpace => "E_NOSPC",
            HlfsError::Corrupt(_) => "E_CORRUPT",
            HlfsError::Inval(_) => "E_INVAL",
            HlfsError::Unsupported(_) => "E_UNSUPPORTED",
            HlfsError::Io(_) => "E_IO",
        }
    }
}

#[cfg(feature = "std")]
impl From<std::io::Error> for HlfsError {
    fn from(e: std::io::Error) -> Self {
        HlfsError::Io(alloc::string::ToString::to_string(&e))
    }
}
