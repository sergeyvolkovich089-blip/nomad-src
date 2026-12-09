//! Хост-фейк GIO-сервера: мини-сервер поверх блочного хранилища в памяти
//! — полный диалог сервера без QEMU (НФТ-6, образец — link FakeKernel/
//! FakeFs и диск server.rs/shim.rs).
//!
//! Дисциплина настоящего сервера, ступень за ступенью:
//! `validate` слов запроса (gio::Request::validate — bounds, media_ro,
//! нулевой count) → покрытие фрейма (`count * block_size`, GIO_E_BUFFER_
//! RANGE) → инъекция/устройство. Ответ всегда с эхом тега; передача
//! all-or-nothing: при инъекции GIO_E_IO носитель не трогается.
//!
//! Чего фейк не моделирует: капы как полномочия (фрейм всегда «свой» и
//! записываемый — GIO_E_NO_BUFFER недостижим) и кэши носителя (FLUSH
//! всегда пуст). Инъекции: [`FakeChannel::fail_io`] — следующие N
//! устройствых операций отвечают GIO_E_IO; [`FakeChannel::flip_bit`] —
//! порча байта носителя после записи (media decay, ловится per-page CRC).

use alloc::vec;
use alloc::vec::Vec;
use hlfs::consts::BLK;

/// Кап «фрейма» фейка (для диалоговых тестов: он же в `caps[0]`).
pub const FAKE_FRAME_CAP: u64 = 0x00C0_0000;

/// The fake's frame in 4096-byte blocks (multi-block transfers, as the
/// real client's frame).
pub const FAKE_FRAME_BLOCKS: usize = 4;

/// Мини-сервер как шов: [`crate::channel::GioChannel`].
pub struct FakeChannel {
    /// Диалоговая запись: каждый декодированный запрос в порядке прихода.
    pub calls: Vec<gio::Request>,
    /// Носитель: секторы `block_size` байт подряд.
    backing: Vec<u8>,
    block_size: u64,
    media_ro: bool,
    /// «Замапленный» постоянный фрейм — [`FAKE_FRAME_BLOCKS`] блоков.
    frame: Vec<u8>,
    /// Сколько ещё устройствых операций отказать с GIO_E_IO.
    io_failures_left: u32,
}

impl FakeChannel {
    /// Пустой носитель на `nblocks_4k` блоков 4096 (в секторах
    /// `block_size` — например 512: том 4К-блоков = 8·nblocks секторов).
    pub fn new(nblocks_4k: u64, block_size: u64, media_ro: bool) -> Self {
        let backing = vec![0u8; (nblocks_4k * BLK as u64) as usize];
        Self::with_backing(backing, block_size, media_ro)
    }

    /// Носитель из готовых байтов (продолжение диалога: том, записанный
    /// через один фейк, монтируется через другой).
    pub fn with_backing(backing: Vec<u8>, block_size: u64, media_ro: bool) -> Self {
        assert!(
            block_size != 0 && (backing.len() as u64).is_multiple_of(block_size),
            "фейк: носитель обязан быть целым числом секторов"
        );
        Self {
            calls: Vec::new(),
            backing,
            block_size,
            media_ro,
            frame: vec![0u8; FAKE_FRAME_BLOCKS * BLK],
            io_failures_left: 0,
        }
    }

    /// Описание тома — источник INFO (замороженный срез на каждый запрос,
    /// как disk/server.rs).
    pub fn info(&self) -> gio::DeviceInfo {
        gio::DeviceInfo {
            lba_count: self.backing.len() as u64 / self.block_size,
            block_size: self.block_size,
            media_ro: self.media_ro,
        }
    }

    /// Инъекция сбоев устройства: следующие `times` операций FLUSH/READ/
    /// WRITE отвечают GIO_E_IO (после validate и проверки покрытия —
    /// отказывает само «устройство»).
    pub fn fail_io(&mut self, times: u32) {
        self.io_failures_left = times;
    }

    /// Порча байта после записи (media decay): переворот бита по байтовому
    /// смещению в носителе — per-page CRC hlfs ловит с гранулярностью
    /// страницы.
    pub fn flip_bit(&mut self, byte_off: usize, bit: u8) {
        self.backing[byte_off] ^= 1 << bit;
    }

    /// Прямой доступ к секторам носителя (раскладка теста).
    pub fn backing_mut(&mut self) -> &mut [u8] {
        &mut self.backing
    }

    /// Забрать носитель (том после записи монтируют через новый фейк).
    pub fn into_backing(self) -> Vec<u8> {
        self.backing
    }

    /// Число WRITE-запросов в диалоге.
    pub fn writes(&self) -> usize {
        self.calls
            .iter()
            .filter(|r| r.opcode == gio::GIO_OP_WRITE)
            .count()
    }

    /// Число FLUSH-запросов в диалоге.
    pub fn flushes(&self) -> usize {
        self.calls
            .iter()
            .filter(|r| r.opcode == gio::GIO_OP_FLUSH)
            .count()
    }

    fn seal(reply: gio::Reply) -> crate::channel::CallResult {
        let mut data = [0u64; 4];
        reply.encode(&mut data);
        Ok(data)
    }

    /// Очередная инъекция (если вооружена): GIO_E_IO и минус один.
    fn take_io_failure(&mut self) -> Option<u64> {
        if self.io_failures_left > 0 {
            self.io_failures_left -= 1;
            Some(gio::GIO_E_IO)
        } else {
            None
        }
    }
}

impl crate::channel::GioChannel for FakeChannel {
    fn frame_cap(&self) -> u64 {
        FAKE_FRAME_CAP
    }

    fn frame(&mut self) -> &mut [u8] {
        &mut self.frame
    }

    fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> crate::channel::CallResult {
        let req = gio::Request::decode(&data, &caps);
        self.calls.push(req);
        let info = self.info();
        let tag = req.tag;
        if let Err(status) = req.validate(&info) {
            return Self::seal(gio::Reply::err(tag, status));
        }
        match req.opcode {
            gio::GIO_OP_INFO => Self::seal(gio::Reply::info(tag, &info)),
            gio::GIO_OP_FLUSH => {
                if let Some(status) = self.take_io_failure() {
                    return Self::seal(gio::Reply::err(tag, status));
                }
                Self::seal(gio::Reply::ok(tag, 0, 0))
            }
            gio::GIO_OP_READ | gio::GIO_OP_WRITE => {
                let Some(bytes) = info.transfer_bytes(req.count) else {
                    return Self::seal(gio::Reply::err(tag, gio::GIO_E_BOUNDS));
                };
                let bytes = bytes as usize;
                if self.frame.len() < bytes {
                    return Self::seal(gio::Reply::err(tag, gio::GIO_E_BUFFER_RANGE));
                }
                if let Some(status) = self.take_io_failure() {
                    // all-or-nothing: устройство отказало — носитель и
                    // фрейм не тронуты, ничего не «передано».
                    return Self::seal(gio::Reply::err(tag, status));
                }
                // validate исключил переполнение lba * block_size.
                let start = (req.lba * info.block_size) as usize;
                if req.opcode == gio::GIO_OP_READ {
                    self.frame[..bytes].copy_from_slice(&self.backing[start..start + bytes]);
                } else {
                    self.backing[start..start + bytes].copy_from_slice(&self.frame[..bytes]);
                }
                Self::seal(gio::Reply::transferred(tag, req.count))
            }
            // validate уже отверг незнакомый код.
            _ => Self::seal(gio::Reply::err(tag, gio::GIO_E_BAD_OPCODE)),
        }
    }
}
