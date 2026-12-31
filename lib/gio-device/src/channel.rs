//! Шов транспорта GIO: kernel-эффекты клиента дискового сервера
//! (lib/hlfs/INTEGRATION.md §1.2, образец шва — link-транспорт).
//!
//! Шов решает *как* эффект доходит до мира, адаптер ([`GioDevice`]) —
//! *что* делать. Один CALL на запрос GIO: фрейм (выделить/смапить —
//! один постоянный), заполнить для WRITE, отдать CALL, прочитать ответ и
//! фрейм для READ.

use alloc::string::ToString;

/// Четыре слова данных + четыре слова капов в ответе CALL — payload
/// конвенции invocation.
pub type CallResult = Result<[u64; 4], ChannelError>;

/// Почему шов отказал. Сырой код CALL (не ноль) — сама инвокация не
/// прошла (endpoint отозван, квоты); отказ kernel-эффектов — фрейм
/// сегодня не добыт (пул пуст, MAP не удался).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelError {
    /// CALL вернул не-нулевой raw-код: ответа протокола нет — шина,
    /// не сервер.
    Call(u64),
    /// Kernel-эффекты фрейма не удались (выделение, маппинг).
    Frame(&'static str),
}

impl core::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ChannelError::Call(raw) => write!(f, "gio channel: CALL failed (raw {raw:#x})"),
            ChannelError::Frame(step) => write!(f, "gio channel: frame setup failed at {step}"),
        }
    }
}

impl ChannelError {
    /// Ошибка hlfs с текстом шва — всё, что выше, знает только «I/O».
    pub fn into_io(self) -> alloc::string::String {
        self.to_string()
    }
}

/// Транспорт клиента GIO: один постоянный фрейм + CALL на endpoint.
///
/// Контракт: `frame()` отдаёт замапленную RW-память размером не меньше
/// 4096 байт (постоянную на жизнь устройства — не перевыделяется),
/// `frame_cap` — её кап (он же в `caps[0]` каждого READ/WRITE), `call`
/// передаёт payload запроса как есть и отдаёт четыре слова данных ответа.
pub trait GioChannel {
    /// Кап постоянного фрейма (для READ/WRITE; INFO/FLUSH шлют VOID_CAP).
    fn frame_cap(&self) -> u64;

    /// Постоянный фрейм, замапленный в собственное пространство (RW):
    /// заполнить для WRITE, прочитать после READ.
    fn frame(&mut self) -> &mut [u8];

    /// Один CALL на GIO endpoint: `data`/`caps` запроса в, четыре слова
    /// данных ответа (конвенция invocation: `r2..r5`) из.
    fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> CallResult;
}
