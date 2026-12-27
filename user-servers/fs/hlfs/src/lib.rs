//! # hlfs — ядро файловой системы HLFS (версия 0.6)
//!
//! Спецификация: `HLFS-spec-0.2.md`, раздел 3.4: одна `no_std`-библиотека
//! со всей логикой формата. M0: формат, CRC32C, SipHash-1-3, головы
//! (полная `HLH1` / мини `HLS1` в блоках `HLP1`), групповые заголовки
//! `HLG1` с per-page CRC, каталоги (resident + цепочки `HLD1`), таблица
//! объектов `HLT1`, трейт `BlockDevice`, mkfs, монтирование и путь чтения.
//!
//! M2: журнал WAL (§4.9 — транзакции `HLJD`/`HLJC`, ordered-коммит,
//! групповой коммит, ленивый checkpoint, воспроизведение при монтировании),
//! аллокатор AG (§4.8 — B+tree по LBA `HLAL` и по размеру `HLAS`,
//! best-fit, слияние соседей), путь записи `create`/`write`/`remove`/
//! `commit` (перезапись — копия при записи, инварианты I1–I7), fsck
//! уровня 2 и стенд внедрения сбоев `CrashDevice` (§10.1).
//!
//! M2.6 (0.6): экстенты по страницам и их дерево `HLX1` (§4.3, `extents`),
//! счётчики живых страниц групп (§4.8), версии (§4.6, `versions`), правила
//! истории и корзина (§4.6, `history`), её прореживание и вытеснение (`aging`),
//! деревья целиком (`tree`).
//!
//! Хеш-дерево и `COMMIT`-версии — M3 (§11 спецификации).
//! Термовый индекс и поиск — 0.4 (§13, `crate::index`).

#![no_std]
#[cfg(feature = "std")]
extern crate std;
extern crate alloc;

pub mod aging;
pub mod block;
pub mod cache;
pub mod consts;
pub mod crc32c;
mod dirmap;
pub mod err;
pub mod extents;
pub mod format;
pub mod allocator;
pub mod fsck;
pub mod history;
pub mod index;
pub mod kv;
#[cfg(test)]
mod kv_tests;
pub mod legacy;
#[cfg(test)]
mod live_tests;
pub mod log;
pub mod mkfs;
pub mod ops;
pub mod sip;
pub mod table;
pub mod tree;
pub mod pending;
pub mod txn;
pub mod versions;
#[cfg(test)]
mod versions_tests;
pub mod volume;
