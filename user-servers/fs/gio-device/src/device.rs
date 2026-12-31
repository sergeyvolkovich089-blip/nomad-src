//! [`GioDevice`] — `hlfs::block::BlockDevice` над швом [`GioChannel`]:
//! INFO на монтировании, трансляция секторов (ЗД-5), FUA как WRITE+FLUSH.

use alloc::format;
use hlfs::block::BlockDevice;
use hlfs::consts::BLK;
use hlfs::err::{HlfsError, HlfsResult};

use crate::channel::GioChannel;

/// Блочное устройство hlfs поверх GIO. Один постоянный фрейм шва на всю
/// жизнь устройства (SYS_POOL_ALLOC не имеет free — паттерн module-windows,
/// INTEGRATION.md §1.2); каждый блок 4096 байт — один GIO-запрос.
pub struct GioDevice<C: GioChannel> {
    ch: C,
    /// Описание тома из INFO (заморожено на монтировании — сервер не
    /// меняет правила на лету, disk/server.rs).
    info: gio::DeviceInfo,
    /// Секторов `block_size` в одном блоке 4096 (константа устройства).
    spb: u64,
    /// Ёмкость в блоках 4096: `lba_count * block_size / 4096`.
    nblocks: u64,
    /// Монотонный счётчик тегов (эхо-проверка каждого ответа).
    tag: u64,
    /// The persistent frame's length (whole 4096-byte blocks): one
    /// request moves at most this much (2026-12-09: multi-block).
    frame_len: usize,
}

impl<C: GioChannel> GioDevice<C> {
    /// Монтирование устройства: один INFO-диалог. Отказы (fail-closed):
    /// шов сломан, тег не эхируется, статус не `GIO_OK`, размер блока не
    /// транслируется в 4096 (`4096 % block_size != 0` — сюда попадают и
    /// нецелые размеры вроде 1000, и размеры больше 4096: блок 4К тогда
    /// не выражается целым числом секторов, `count = 4096/bs` был бы 0 —
    /// невалидный GIO-запрос), переполнение ёмкости.
    pub fn new(mut ch: C) -> HlfsResult<Self> {
        let tag = 0u64;
        let (mut data, mut caps) = ([0u64; 4], [gio::VOID_CAP; 4]);
        gio::Request {
            opcode: gio::GIO_OP_INFO,
            tag,
            lba: 0,
            count: 0,
            frame_cap: gio::VOID_CAP,
        }
        .encode(&mut data, &mut caps);
        let out = ch.call(data, caps).map_err(|e| HlfsError::Io(e.into_io()))?;
        let reply = gio::Reply::decode(&out);
        if reply.tag != tag {
            return Err(HlfsError::Io(format!(
                "GIO INFO: tag echo {} != {tag}",
                reply.tag
            )));
        }
        if reply.status != gio::GIO_OK {
            return Err(status_err(reply.status));
        }
        let mut info = gio::DeviceInfo::decode_result1(reply.result1)
            .ok_or_else(|| HlfsError::Inval("GIO INFO: block size 0 — не том".into()))?;
        info.lba_count = reply.result0;
        // Fail-closed трансляция секторов (ЗД-5): правило задания —
        // `block_size % 4096 != 0 && 4096 % block_size != 0` → отказ;
        // перевод существует только при `4096 % block_size == 0`
        // (эквивалентно `block_size <= 4096 && block_size | 4096`).
        if info.block_size > BLK as u64 || !(BLK as u64).is_multiple_of(info.block_size) {
            return Err(HlfsError::Inval(format!(
                "GIO: block size {} не транслируется в блоки {BLK}",
                info.block_size
            )));
        }
        let spb = BLK as u64 / info.block_size;
        let nblocks = info
            .lba_count
            .checked_mul(info.block_size)
            .ok_or_else(|| HlfsError::Inval("GIO: переполнение ёмкости тома".into()))?
            / BLK as u64;
        let frame_len = (ch.frame().len() / BLK).max(1) * BLK;
        Ok(Self {
            ch,
            info,
            spb,
            nblocks,
            tag: 1,
            frame_len,
        })
    }

    /// Описание тома из INFO.
    /// Reads whole sectors starting at sector `lba`. Partition tables and
    /// FAT live at sector granularity, below the 4 KiB block translation.
    pub fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> HlfsResult<()> {
        self.check_sectors(lba, buf.len())?;
        let size = self.info.block_size;
        let step = self.frame_len;
        for (i, chunk) in buf.chunks_mut(step).enumerate() {
            let count = chunk.len() as u64 / size;
            let reply = self.rpc(gio::GIO_OP_READ, lba + (i * step) as u64 / size, count, true)?;
            Self::transferred(reply, count)?;
            chunk.copy_from_slice(&self.ch.frame()[..chunk.len()]);
        }
        Ok(())
    }

    /// Writes whole sectors starting at sector `lba`; `fua` flushes after.
    pub fn write_sectors(&mut self, lba: u64, data: &[u8], fua: bool) -> HlfsResult<()> {
        if self.info.media_ro {
            return Err(HlfsError::Io("media read-only".into()));
        }
        self.check_sectors(lba, data.len())?;
        let size = self.info.block_size;
        let step = self.frame_len;
        for (i, chunk) in data.chunks(step).enumerate() {
            let count = chunk.len() as u64 / size;
            self.ch.frame()[..chunk.len()].copy_from_slice(chunk);
            let reply = self.rpc(gio::GIO_OP_WRITE, lba + (i * step) as u64 / size, count, true)?;
            Self::transferred(reply, count)?;
        }
        if fua {
            self.flush_rpc()?;
        }
        Ok(())
    }

    fn check_sectors(&self, lba: u64, len: usize) -> HlfsResult<()> {
        let size = self.info.block_size;
        let count = len as u64 / size;
        if len as u64 % size != 0 || lba.checked_add(count).is_none_or(|end| end > self.info.lba_count) {
            return Err(HlfsError::Range);
        }
        Ok(())
    }

    pub fn info(&self) -> &gio::DeviceInfo {
        &self.info
    }

    /// Носитель только для чтения (`INFO`, бит MEDIA_RO).
    pub fn media_ro(&self) -> bool {
        self.info.media_ro
    }

    /// Шов наизнанку (тесты: диалог, инъекции фейка).
    pub fn channel_mut(&mut self) -> &mut C {
        &mut self.ch
    }

    /// Забрать шов (том разобран).
    pub fn into_channel(self) -> C {
        self.ch
    }

    /// Один диалог: тег из счётчика, payload запроса, эхо-проверка.
    /// `with_frame` — READ/WRITE несут кап постоянного фрейма в `caps[0]`,
    /// INFO/FLUSH шлют `VOID_CAP` (cap id 0 — настоящий id, не «нет капа»).
    fn rpc(
        &mut self,
        opcode: u64,
        lba: u64,
        count: u64,
        with_frame: bool,
    ) -> HlfsResult<gio::Reply> {
        let tag = self.tag;
        self.tag = tag.wrapping_add(1);
        let frame_cap = if with_frame {
            self.ch.frame_cap()
        } else {
            gio::VOID_CAP
        };
        let req = gio::Request {
            opcode,
            tag,
            lba,
            count,
            frame_cap,
        };
        let (mut data, mut caps) = ([0u64; 4], [gio::VOID_CAP; 4]);
        req.encode(&mut data, &mut caps);
        let out = self.ch.call(data, caps).map_err(|e| HlfsError::Io(e.into_io()))?;
        let reply = gio::Reply::decode(&out);
        if reply.tag != tag {
            return Err(HlfsError::Io(format!(
                "GIO opcode {opcode}: tag echo {} != {tag}",
                reply.tag
            )));
        }
        Ok(reply)
    }

    /// Ответ сервера: успех с полной передачей (all-or-nothing) — иначе
    /// ошибка. `result0` обязан равняться запрошенному count.
    fn transferred(reply: gio::Reply, count: u64) -> HlfsResult<gio::Reply> {
        if reply.status != gio::GIO_OK {
            return Err(status_err(reply.status));
        }
        if reply.result0 != count {
            return Err(HlfsError::Io(format!(
                "GIO: передано {} из {count} — сервер нарушил all-or-nothing",
                reply.result0
            )));
        }
        Ok(reply)
    }

    /// FLUSH-диалог (барьер носителя).
    fn flush_rpc(&mut self) -> HlfsResult<()> {
        let reply = self.rpc(gio::GIO_OP_FLUSH, 0, 0, false)?;
        if reply.status != gio::GIO_OK {
            return Err(status_err(reply.status));
        }
        Ok(())
    }
}

/// Стабильный код GIO → ошибка hlfs: выход за том — честный `Range`,
/// остальное — `Io` с кодом в тексте (трейт hlfs не знает кодов GIO).
fn status_err(status: u64) -> HlfsError {
    match status {
        gio::GIO_E_BOUNDS => HlfsError::Range,
        gio::GIO_E_MEDIA_RO => HlfsError::Io("media read-only (GIO_E_MEDIA_RO)".into()),
        s => HlfsError::Io(format!("GIO status {s}")),
    }
}

impl<C: GioChannel> BlockDevice for GioDevice<C> {
    fn nblocks(&self) -> u64 {
        self.nblocks
    }

    /// Consecutive blocks, one GIO READ per frame-full.
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> HlfsResult<()> {
        let blocks = (buf.len() / BLK) as u64;
        if buf.len() % BLK != 0 || lba.checked_add(blocks).is_none_or(|end| end > self.nblocks) {
            return Err(HlfsError::Range);
        }
        let sector = lba
            .checked_mul(self.spb)
            .ok_or_else(|| HlfsError::Io("GIO: переполнение секторного lba".into()))?;
        self.read_sectors(sector, buf)
    }

    /// Consecutive blocks, one GIO WRITE per frame-full.
    fn write_blocks(&mut self, lba: u64, data: &[u8]) -> HlfsResult<()> {
        if data.len() % BLK != 0 {
            return Err(HlfsError::Range);
        }
        let sector = lba
            .checked_mul(self.spb)
            .ok_or_else(|| HlfsError::Io("GIO: переполнение секторного lba".into()))?;
        self.write_sectors(sector, data, false)
    }

    fn max_transfer_blocks(&self) -> usize {
        self.frame_len / BLK
    }

    /// Один блок 4096 = GIO READ `spb` секторов с `lba = lba4k * spb` в
    /// постоянный фрейм, затем копия 4096 из фрейма.
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        self.check_lba(lba)?;
        let lba = lba
            .checked_mul(self.spb)
            .ok_or_else(|| HlfsError::Io("GIO: переполнение секторного lba".into()))?;
        let reply = self.rpc(gio::GIO_OP_READ, lba, self.spb, true)?;
        Self::transferred(reply, self.spb)?;
        let frame = self.ch.frame();
        buf.copy_from_slice(&frame[..BLK]);
        Ok(())
    }

    /// Один блок 4096 = GIO WRITE `spb` секторов (данные летят через
    /// постоянный фрейм); `fua` — отдельный GIO FLUSH после записи.
    /// TODO(ЗД-1): настоящий FUA-флаг в слове запроса — трек srv-disk
    /// (write-back + FUA); пока барьер честный, но отдельным рейсом.
    fn write_block(&mut self, lba: u64, data: &[u8; BLK], fua: bool) -> HlfsResult<()> {
        // Честный отказ носителю только для чтения — до всякого диалога
        // (сервер ответил бы GIO_E_MEDIA_RO из validate; текст — наш).
        if self.info.media_ro {
            return Err(HlfsError::Io("media read-only".into()));
        }
        self.check_lba(lba)?;
        let lba = lba
            .checked_mul(self.spb)
            .ok_or_else(|| HlfsError::Io("GIO: переполнение секторного lba".into()))?;
        {
            let frame = self.ch.frame();
            frame[..BLK].copy_from_slice(data);
        }
        let reply = self.rpc(gio::GIO_OP_WRITE, lba, self.spb, true)?;
        Self::transferred(reply, self.spb)?;
        if fua {
            self.flush_rpc()?;
        }
        Ok(())
    }

    /// Барьер: все предыдущие записи достигли носителя — GIO FLUSH.
    fn flush(&mut self) -> HlfsResult<()> {
        self.flush_rpc()
    }
}
