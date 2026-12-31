//! Трейт блочного устройства (§1.3, §12.8): за трейтом — память, файл на
//! хосте, GIO-драйвер в Mimoza. Единица — блок 4096; барьеры обязательны:
//! `fua` у записи и `flush()` — то, на чём стоит ordered-коммит журнала (§4.9).
//!
//! `CrashDevice` — стенд внедрения сбоев (§10.1, ЗД-1, НФТ-3/4): потеря
//! питания сбрасывает не-барьерные записи; потерянная запись молча
//! пропадает; разрыв записи — половина блока.

use crate::consts::BLK;
use crate::err::{HlfsError, HlfsResult};
use alloc::vec;

/// Блочное устройство из `nblocks` блоков по 4096 байт.
pub trait BlockDevice {
    fn nblocks(&self) -> u64;
    /// Чтение блока в `buf` (ровно 4096 байт).
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()>;
    /// Запись блока; `fua` — «пройди кеш/до носителя» (барьер, ЗД-1).
    fn write_block(&mut self, lba: u64, data: &[u8; BLK], fua: bool) -> HlfsResult<()>;
    /// Барьер FLUSH: все предыдущие записи достигли носителя.
    fn flush(&mut self) -> HlfsResult<()>;

    /// Several consecutive blocks into `buf` (a whole multiple of
    /// 4096 bytes). A device with a wider transfer answers in one
    /// round trip; the default reads block by block.
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> HlfsResult<()> {
        for (i, chunk) in buf.chunks_exact_mut(BLK).enumerate() {
            let block: &mut [u8; BLK] = chunk.try_into().expect("exact chunk");
            self.read_block(lba + i as u64, block)?;
        }
        Ok(())
    }

    /// The caller is about to read these `n` blocks one after another: a
    /// cache may ask the device for them at once.
    fn expect_blocks(&mut self, _lba: u64, _n: u64) {}

    /// Several consecutive blocks from `data` (a whole multiple of 4096
    /// bytes), without a barrier. The same single round trip.
    fn write_blocks(&mut self, lba: u64, data: &[u8]) -> HlfsResult<()> {
        for (i, chunk) in data.chunks_exact(BLK).enumerate() {
            let block: &[u8; BLK] = chunk.try_into().expect("exact chunk");
            self.write_block(lba + i as u64, block, false)?;
        }
        Ok(())
    }

    /// The most blocks one [`Self::read_blocks`] moves in one device
    /// round trip (the cache's readahead ceiling).
    fn max_transfer_blocks(&self) -> usize {
        1
    }

    fn check_lba(&self, lba: u64) -> HlfsResult<()> {
        if lba >= self.nblocks() {
            return Err(HlfsError::Corrupt(alloc::format!("LBA {lba} out of range ({} blocks)", self.nblocks())));
        }
        Ok(())
    }
}

/// Запись с тремя попытками (§8.6). Барьер не повторяют: после отказа
/// `flush` неизвестно, что из записанного до него пропало.
pub(crate) fn write_retry<D: BlockDevice>(dev: &mut D, lba: u64, data: &[u8]) -> HlfsResult<()> {
    three_times(|| dev.write_blocks(lba, data))
}

/// То же для блока, который обязан быть на носителе к ответу (FUA).
pub(crate) fn force_retry<D: BlockDevice>(dev: &mut D, lba: u64, block: &[u8; BLK]) -> HlfsResult<()> {
    three_times(|| dev.write_block(lba, block, true))
}

fn three_times(mut write: impl FnMut() -> HlfsResult<()>) -> HlfsResult<()> {
    write().or_else(|_| write()).or_else(|_| write())
}

/// Устройство в памяти: для хост-тестов ядра без ОС (НФТ-6, §10.1).
#[derive(Clone)]
pub struct MemDevice {
    data: vec::Vec<u8>,
    /// Счётчик чтений (для тестов кеша голов, план №12).
    pub reads: u64,
}

impl MemDevice {
    pub fn new(nblocks: u64) -> Self {
        MemDevice {
            data: vec![0u8; (nblocks * BLK as u64) as usize],
            reads: 0,
        }
    }

    /// Внедрение сбоя: переворот бита по байтовому смещению (для тестов НФТ-4).
    pub fn flip_bit(&mut self, byte_off: usize, bit: u8) {
        self.data[byte_off] ^= 1 << bit;
    }
}

impl BlockDevice for MemDevice {
    fn nblocks(&self) -> u64 {
        self.data.len() as u64 / BLK as u64
    }

    fn max_transfer_blocks(&self) -> usize {
        64
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        self.check_lba(lba)?;
        self.reads += 1;
        let off = (lba * BLK as u64) as usize;
        buf.copy_from_slice(&self.data[off..off + BLK]);
        Ok(())
    }

    fn write_block(&mut self, lba: u64, data: &[u8; BLK], _fua: bool) -> HlfsResult<()> {
        self.check_lba(lba)?;
        let off = (lba * BLK as u64) as usize;
        self.data[off..off + BLK].copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> HlfsResult<()> {
        Ok(())
    }
}

/// Файловое устройство (host, feature `std`): образ тома в обычном файле.
#[cfg(feature = "std")]
pub mod file {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::Path;

    fn ioerr(e: std::io::Error) -> HlfsError {
        HlfsError::Io(alloc::format!("{e}"))
    }

    pub struct FileDevice {
        f: File,
        nblocks: u64,
        read_only: bool,
        barriers: bool,
    }

    impl FileDevice {
        /// Барьеры ничего не ждут: том, который ещё собирают. Готовым его
        /// делает [`Self::finish`]; до неё обрыв питания оставляет мусор.
        pub fn without_barriers(self) -> Self {
            FileDevice { barriers: false, ..self }
        }

        /// Всё записанное — на носителе.
        pub fn finish(&mut self) -> std::io::Result<()> {
            self.f.sync_all()
        }

        /// Открыть (создать/усечь) образ размером `size_bytes`.
        pub fn create(path: &Path, size_bytes: u64) -> std::io::Result<Self> {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)?;
            f.set_len(size_bytes)?;
            f.sync_all()?;
            Ok(FileDevice {
                f,
                nblocks: size_bytes / BLK as u64,
                read_only: false,
                barriers: true,
            })
        }

        /// Открыть существующий образ; `read_only` — без записи (fsck).
        pub fn open(path: &Path, read_only: bool) -> std::io::Result<Self> {
            let mut opts = OpenOptions::new();
            opts.read(true);
            if !read_only {
                opts.write(true);
            }
            let mut f = opts.open(path)?;
            // Not the metadata's length: a partition has none.
            let len = f.seek(SeekFrom::End(0))?;
            Ok(FileDevice {
                f,
                nblocks: len / BLK as u64,
                read_only,
                barriers: true,
            })
        }
    }

    impl BlockDevice for FileDevice {
        fn nblocks(&self) -> u64 {
            self.nblocks
        }

        fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
            self.check_lba(lba)?;
            self.f
                .seek(SeekFrom::Start(lba * BLK as u64))
                .map_err(ioerr)?;
            self.f
                .read_exact(buf)
                .map_err(ioerr)?;
            Ok(())
        }

        fn write_block(&mut self, lba: u64, data: &[u8; BLK], fua: bool) -> HlfsResult<()> {
            if self.read_only {
                return Err(HlfsError::Io("device is read-only".into()));
            }
            self.check_lba(lba)?;
            self.f
                .seek(SeekFrom::Start(lba * BLK as u64))
                .map_err(ioerr)?;
            self.f
                .write_all(data)
                .map_err(ioerr)?;
            if fua && self.barriers {
                self.f.sync_data().map_err(ioerr)?;
            }
            Ok(())
        }

        fn flush(&mut self) -> HlfsResult<()> {
            if !self.barriers {
                return Ok(());
            }
            self.f.sync_all().map_err(ioerr)
        }
    }
}


/// Стенд внедрения сбоев (§10.1). Модель: записи без барьера — в кеше
/// записи; `fua` — на носитель немедленно; `flush()` — выталкивает кеш.
/// `crash()` = потеря питания: кеш теряется. Внедрения: `fail_at(n)` —
/// n-я запись молча теряется (НФТ-4 «потерянные записи»); `tear_at(n)` —
/// n-я запись доходит наполовину («разрыв записи внутри блока», ловится
/// CRC); `power_fail_at(n)` — после n-й записи питание пропадает.
pub struct CrashDevice<D: BlockDevice> {
    pub inner: D,
    /// Кеш записи: (LBA, данные). Последняя запись по LBA выигрывает.
    pending: vec::Vec<(u64, [u8; BLK])>,
    /// Счётчик записей (для внедрений).
    pub nwrites: u64,
    /// Молча потерять запись № n.
    pub fail_at: Option<u64>,
    /// Довести запись № n наполовину (разрыв блока).
    pub tear_at: Option<u64>,
    /// Питание пропало после записи № n: дальнейшие записи — ошибка.
    pub power_fail_at: Option<u64>,
}

impl<D: BlockDevice> CrashDevice<D> {
    pub fn new(inner: D) -> Self {
        CrashDevice {
            inner,
            pending: vec::Vec::new(),
            nwrites: 0,
            fail_at: None,
            tear_at: None,
            power_fail_at: None,
        }
    }

    /// Потеря питания: кеш записи (без барьеров) теряется.
    pub fn crash(&mut self) {
        self.pending.clear();
        self.power_fail_at = Some(self.nwrites);
    }

    /// Достать носитель (после сбоя или без него).
    pub fn into_inner(self) -> D {
        self.inner
    }

    fn apply_pending(&mut self) {
        let pend = core::mem::take(&mut self.pending);
        let inner = &mut self.inner;
        for (lba, data) in pend {
            let _ = inner.write_block(lba, &data, true);
        }
    }

    fn overlay(&self, lba: u64, buf: &mut [u8; BLK]) {
        // Чтение сквозь кеш записи: видна последняя незашитая версия.
        if let Some(&(_, ref data)) = self.pending.iter().rev().find(|p| p.0 == lba) {
            buf.copy_from_slice(data);
        }
    }
}

impl<D: BlockDevice> BlockDevice for CrashDevice<D> {
    fn nblocks(&self) -> u64 {
        self.inner.nblocks()
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        self.inner.read_block(lba, buf)?;
        self.overlay(lba, buf);
        Ok(())
    }

    fn write_block(&mut self, lba: u64, data: &[u8; BLK], fua: bool) -> HlfsResult<()> {
        self.nwrites += 1;
        if let Some(at) = self.power_fail_at {
            if self.nwrites > at {
                return Err(HlfsError::Io("питание пропало".into()));
            }
        }
        if self.fail_at == Some(self.nwrites) {
            return Ok(()); // потерянная запись: носитель не узнал
        }
        // Разрыв записи: доходит первая половина блока (ловится CRC, §8.1).
        let mut eff = *data;
        if self.tear_at == Some(self.nwrites) {
            for b in eff.iter_mut().skip(BLK / 2) {
                *b = 0;
            }
        }
        if fua {
            // FUA: на носитель немедленно; перекрытая запись кеша отпадает.
            self.pending.retain(|p| p.0 != lba);
            self.inner.write_block(lba, &eff, true)
        } else {
            self.pending.retain(|p| p.0 != lba);
            self.pending.push((lba, eff));
            Ok(())
        }
    }

    fn flush(&mut self) -> HlfsResult<()> {
        self.apply_pending();
        self.inner.flush()
    }
}
