//! # gio-device — `hlfs::BlockDevice` поверх протокола GIO
//!
//! Замыкает цепочку интеграции (lib/hlfs/INTEGRATION.md §1.2):
//!
//! ```text
//! hlfs::Volume → BlockDevice → GioDevice → GIO → srv-disk → драйвер
//! ```
//!
//! Трансляция 512-байтовых секторов диска в блоки 4096 байт живёт здесь,
//! не в ядре hlfs (ЗД-5): `read_block`/`write_block` 4К-блока — это GIO
//! READ/WRITE из `4096 / block_size` секторов с `lba = lba4k * ratio`.
//!
//! ## Шов транспорта — [`channel::GioChannel`]
//!
//! kernel-эффекты клиента GIO в одном трейте: один постоянный фрейм
//! (выделен из пула сервера и замаплен в собственное пространство —
//! `SYS_POOL_ALLOC` не имеет free, фрейм на каждый блок нельзя), заполнить
//! его для WRITE, отдать CALL, прочитать ответ/фрейм для READ. Две
//! реализации:
//!
//! * [`fake::FakeChannel`] — хост-фейк: мини-сервер по правилам
//!   `gio::Request::validate` и покрытия фрейма (в точности дисциплина
//!   disk/server.rs) поверх блочного хранилища в памяти, с инъекциями
//!   (`GIO_E_IO`, порча байта после записи). Весь диалог устройства
//!   хост-тестируется без QEMU (НФТ-6);
//! * [`real::RealGio`] (feature `mimoza`) — ring-3 клиент через funnel
//!   libmimoza, по образцу link-транспорта. Собирается для
//!   x86_64-unknown-none, исполняется только в Mimoza.
//!
//! ## Дисциплина диалога
//!
//! * один CALL на запрос: `data = [opcode, tag, lba, count]`,
//!   `caps = [frame, -, -, -]` — конвенция invocation (4 data + 4 cap);
//! * `tag` — монотонный счётчик устройства; эхо-проверка каждого ответа
//!   (фейк эхирует честно, порченное эхо — отказ устройства);
//! * `status != 0` в ответе — ошибка hlfs: `GIO_E_BOUNDS` → `Range`,
//!   остальное → честный `Io` с кодом в тексте;
//! * `fua` записи — WRITE + отдельный FLUSH (настоящий FUA-флаг — трек
//!   ЗД-1 в srv-disk); `flush()` — GIO FLUSH.
//!
//! ## Состав
//!
//! * [`device::GioDevice`] — сам адаптер `BlockDevice`; конструктор
//!   делает INFO → `DeviceInfo` и отказывается (fail-closed) от носителя,
//!   чей `block_size` не переводит блок 4096 в целое число секторов;
//! * `media_ro` — носитель только для чтения: `write_block` отказывает
//!   честно (`Io` "media read-only"), чтение работает.

#![no_std]
extern crate alloc;

pub mod channel;
pub mod device;
#[cfg(any(test, feature = "fake"))]
pub mod fake;
#[cfg(feature = "ring3")]
pub mod real;

#[cfg(test)]
mod tests;
