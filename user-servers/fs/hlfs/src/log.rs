//! Журнал как лог (§4.9, 0.5): кеш метаданных, открытая транзакция и
//! кольцо.
//!
//! Метаданные меняются в памяти: операция целиком вливается в открытую
//! транзакцию, та уходит в кольцо одним куском ([`crate::format::log`]), а
//! на свои места блоки пишет только checkpoint — каждый один раз, сколько
//! бы раз он ни менялся. До тех пор последнее состояние блока — в кеше, и
//! читают его через кеш ([`crate::volume::Volume::read_meta`]).
//!
//! ## Порядок
//!
//! 1. Данные — на носителе раньше транзакции, что на них ссылается: тело
//!    транзакции, `FLUSH`, заголовок, `FLUSH`. Без новых данных порядок не
//!    важен (заголовок держит хеш всего) — один `FLUSH` в конце. Пока
//!    `FLUSH` идёт, том работает дальше ([`Log::send`]), но писать в кольцо
//!    нельзя: следующая транзакция ждёт, пока эта на носителе.
//! 2. Освобождённый прогон не выдаётся, пока checkpoint не сделал
//!    долговечным состояние без него: до этого на него ссылается либо
//!    место, либо образ в кольце.
//! 3. Checkpoint: транзакция с деревьями аллокатора и листьями таблицы →
//!    блоки по местам → `FLUSH` → копия суперблока с новым хвостом. Хвост
//!    журнала живёт в копиях суперблока; порванная копия — это прежний
//!    хвост, с которого всё воспроизводится ещё раз. До записи копии
//!    кольцо от прежнего хвоста не трогают, а после транзакции checkpoint
//!    в него ничего не пишут: оборванный завершает следующее монтирование,
//!    прежде чем принять первую операцию.
//! 4. Байты мелких записей с `fsync` тоже лежат в кольце
//!    ([`crate::pending`]), а на места попадают позже. Пока хоть одни из
//!    них нужны, checkpoint невозможен: сначала они уходят по местам.
//! 5. В кольце всегда есть место под транзакцию checkpoint
//!    ([`crate::volume::Volume`] держит запас): место освобождает только он.

use crate::block::{write_retry, BlockDevice};
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::extent::GROUP_PAGES_MAX;
use crate::format::get_u32;
use crate::format::ledger::Ledger;
use crate::format::log::{build, txn_blocks, Record, TxnHeader, TxnKind, LEDGER_REC, RECORD_MAX};
use crate::pending::Logged;
use crate::format::superblock::Superblock;
use crate::sip::siphash13;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

pub type Block = Box<[u8; BLK]>;

/// Блоков в одной записи по местам.
const HOME_RUN: usize = 64;

/// Правки, которых нет ещё ни в кольце, ни на месте.
#[derive(Default)]
pub(crate) struct Open {
    /// Изменённые блоки метаданных (содержимое — в кеше).
    pub(crate) blocks: BTreeSet<u64>,
    /// Объекты, чья запись таблицы изменилась (или которых больше нет).
    pub(crate) objects: BTreeSet<u64>,
    /// Занятые прогоны: начало → длина.
    pub(crate) taken: BTreeMap<u64, u64>,
    pub(crate) freed: Vec<(u64, u64)>,
    /// Группы, где изменилось число живых страниц.
    pub(crate) groups: BTreeSet<u64>,
    /// Файлы, чьи байты из кольца уже на своих местах или никому не нужны.
    pub(crate) settled: BTreeSet<u64>,
    /// Записаны данные, на которые транзакция ссылается.
    pub(crate) data: bool,
    /// Когда появилась первая правка (`wall_ns`; 0 — неизвестно).
    pub(crate) born_ns: u64,
}

impl Open {
    pub(crate) fn is_empty(&self) -> bool {
        self.blocks.is_empty() && self.records() == 0
    }

    /// Записей без образов.
    pub(crate) fn records(&self) -> usize {
        self.objects.len() + self.taken.len() + self.freed.len() + self.groups.len() + self.settled.len()
    }

    /// Прогон занят этой же транзакцией: она его и забывает, целиком или
    /// частью.
    pub(crate) fn give_back(&mut self, lba: u64, n: u64) -> bool {
        let Some((&start, &len)) = self.taken.range(..=lba).next_back().filter(|(&s, &len)| lba + n <= s + len) else {
            return false;
        };
        self.taken.remove(&start);
        if start < lba {
            self.taken.insert(start, lba - start);
        }
        if lba + n < start + len {
            self.taken.insert(lba + n, start + len - lba - n);
        }
        true
    }

    /// Блоков кольца под неё, если прибавятся образы, записи и `bytes`
    /// байт потока (верхняя граница).
    pub(crate) fn ring_blocks(&self, images: usize, records: usize, bytes: usize) -> u64 {
        let images = self.blocks.len() + images;
        txn_blocks((self.records() + images + records) * RECORD_MAX + LEDGER_REC + bytes, images)
    }
}

/// Транзакция в кольце, которую барьер ещё не сделал долговечной.
struct Sent {
    txn: u64,
    at: u64,
    /// Заголовок, если ему ещё рано на носитель: транзакция ссылается на
    /// новые данные.
    header: Option<Block>,
}

pub struct Log {
    /// Первый блок кольца и его длина.
    first: u64,
    len: u64,
    /// Куда ляжет следующая транзакция.
    head: u64,
    /// Блоков от хвоста до `head`.
    used: u64,
    txn_next: u64,
    /// CRC последнего заголовка: на него сошлётся следующий.
    prev: u32,
    /// Отличает транзакции этого монтирования от тех, что лежат в кольце.
    salt: u32,
    /// После последнего checkpoint правок не было: деревья и таблица в
    /// кеше или на местах — текущие.
    pub(crate) settled: bool,
    uuid: [u8; 16],
    /// Том 0.4: кольцо ещё не наше, первая запись переведёт том на лог
    /// ([`crate::volume::Volume::upgrade`]).
    pub(crate) legacy: bool,
    /// Блоки метаданных новее своих мест.
    pub(crate) cache: BTreeMap<u64, Block>,
    pub(crate) open: Open,
    sent: Option<Sent>,
    /// Отказов операциям, которым не хватило и пустого кольца.
    pub(crate) short: u64,
    /// Байт файлов, записанных в кольцо.
    pub(crate) bytes: u64,
}

/// Состояние журнала для утилит.
#[derive(Debug, Clone)]
pub struct LogInfo {
    pub tail: u64,
    pub head: u64,
    pub txn_next: u64,
    pub used_blocks: u64,
    pub free_blocks: u64,
    /// Блоков метаданных ждут checkpoint.
    pub cached_blocks: usize,
    /// Сколько раз операции не хватило и пустого кольца: такая идёт по
    /// частям (§4.9).
    pub short: u64,
    /// Сколько байт файлов ушло в кольцо с монтирования.
    pub bytes: u64,
}

/// Что журнал помнит после хвоста: блоки новее мест и правки таблицы и
/// аллокатора, ещё не внесённые в свои блоки.
pub(crate) struct Replayed {
    pub(crate) log: Log,
    pub(crate) records: Vec<Record>,
    /// Байты файлов, которых на своих местах ещё нет.
    pub(crate) bytes: BTreeMap<u64, Logged>,
    pub(crate) ledger: Option<Ledger>,
    /// Из последней транзакции.
    pub(crate) oid_next: Option<u64>,
    pub(crate) obj_root: Option<u64>,
    /// Зафиксированная транзакция испорчена: за ней видна следующая.
    pub(crate) damaged: Option<u64>,
}

impl Replayed {
    pub(crate) fn empty(sb: &Superblock) -> Replayed {
        Replayed { log: Log::empty(sb), records: Vec::new(), bytes: BTreeMap::new(), ledger: None, oid_next: None, obj_root: None, damaged: None }
    }
}

impl Log {
    pub(crate) fn empty(sb: &Superblock) -> Log {
        Log {
            first: sb.journal_off + 1,
            len: sb.journal_len - 1,
            // У тома 0.4 хвоста нет: лог начнётся с начала кольца.
            head: sb.log_tail.max(sb.journal_off + 1),
            used: 0,
            txn_next: sb.log_txn.max(1),
            prev: sb.log_prev,
            salt: 0,
            settled: true,
            uuid: sb.uuid,
            legacy: false,
            cache: BTreeMap::new(),
            open: Open::default(),
            sent: None,
            short: 0,
            bytes: 0,
        }
    }

    pub(crate) fn used(&self) -> u64 {
        self.used
    }

    pub(crate) fn free(&self) -> u64 {
        self.len - self.used
    }

    pub fn info(&self) -> LogInfo {
        LogInfo {
            tail: self.at(self.head, self.len - self.used),
            head: self.head,
            txn_next: self.txn_next,
            used_blocks: self.used,
            free_blocks: self.free(),
            cached_blocks: self.cache.len(),
            short: self.short,
            bytes: self.bytes,
        }
    }

    /// Позиция через `n` блоков по кольцу.
    fn at(&self, lba: u64, n: u64) -> u64 {
        self.first + (lba - self.first + n) % self.len
    }

    /// Новое состояние блока метаданных.
    pub(crate) fn put(&mut self, lba: u64, image: Block) {
        self.cache.insert(lba, image);
        self.open.blocks.insert(lba);
    }

    /// Прежнее содержимое прогона больше никому не нужно: ни кольцу, ни
    /// местам.
    pub(crate) fn forget(&mut self, lba: u64, n: u64) {
        let gone: Vec<u64> = self.cache.range(lba..lba + n).map(|(&l, _)| l).collect();
        for l in gone {
            self.cache.remove(&l);
            self.open.blocks.remove(&l);
        }
    }

    /// Читать `n` блоков кольца с `pos` подряд.
    fn read<D: BlockDevice>(&self, dev: &mut D, pos: u64, n: u64) -> HlfsResult<Vec<u8>> {
        let mut out = alloc::vec![0u8; n as usize * BLK];
        let whole = n.min(self.first + self.len - pos) as usize * BLK;
        let (a, b) = out.split_at_mut(whole);
        dev.read_blocks(pos, a)?;
        if !b.is_empty() {
            dev.read_blocks(self.first, b)?;
        }
        Ok(out)
    }

    fn write<D: BlockDevice>(&self, dev: &mut D, pos: u64, data: &[u8]) -> HlfsResult<()> {
        let whole = (data.len() / BLK).min((self.first + self.len - pos) as usize) * BLK;
        write_retry(dev, pos, &data[..whole])?;
        if whole < data.len() {
            write_retry(dev, self.first, &data[whole..])?;
        }
        Ok(())
    }

    // ---- Фиксация ------------------------------------------------------------

    /// Записать открытую транзакцию в кольцо. На носителе она после
    /// барьеров: [`Self::passed`] за каждым или [`Self::settle`] сразу.
    /// `stream` — её записи без образов. Место обязано быть
    /// (вызывающий держит запас); ошибка — исход неизвестен.
    pub(crate) fn send<D: BlockDevice>(
        &mut self,
        dev: &mut D,
        kind: TxnKind,
        mut stream: Vec<u8>,
        oid_next: u64,
        obj_root: u64,
    ) -> HlfsResult<()> {
        self.settle(dev)?;
        self.open.blocks.iter().for_each(|&lba| Record::Image(lba).pack(&mut stream));
        let mut images = Vec::with_capacity(self.open.blocks.len());
        for lba in &self.open.blocks {
            let image = self.cache.get(lba).ok_or_else(|| HlfsError::Corrupt(alloc::format!("log: block {lba} left the cache")))?;
            images.push(&**image);
        }
        let blocks = txn_blocks(stream.len(), images.len());
        if blocks > self.free() {
            return Err(HlfsError::Inval(alloc::format!("log: {blocks} blocks do not fit {}", self.free())));
        }
        let header = TxnHeader {
            kind,
            txn: self.txn_next,
            blocks: 0,
            images: 0,
            stream: 0,
            body: 0,
            oid_next,
            obj_root,
            uuid: self.uuid,
            prev: self.prev,
            salt: self.salt,
        };
        let raw = build(header, &stream, images.into_iter());
        let mut header = None;
        if self.open.data {
            // Заголовок делает транзакцию действительной: до него — всё,
            // на что она ссылается.
            if raw.len() > BLK {
                self.write(dev, self.at(self.head, 1), &raw[BLK..])?;
            }
            header = Some(Box::new(raw[..BLK].try_into().expect("первый блок")));
        } else {
            self.write(dev, self.head, &raw)?;
        }
        self.sent = Some(Sent { txn: self.txn_next, at: self.head, header });
        self.advance(blocks, kind, &raw[..BLK]);
        self.open = Open::default();
        Ok(())
    }

    /// Шаг, который ждёт барьера: у каждой транзакции их два, и номера
    /// только растут.
    pub(crate) fn step(&self) -> Option<u64> {
        self.sent.as_ref().map(|s| 2 * s.txn + u64::from(s.header.is_none()))
    }

    /// Барьер прошёл: всё, что было записано до него, на носителе.
    pub(crate) fn passed<D: BlockDevice>(&mut self, dev: &mut D) -> HlfsResult<()> {
        if let Some(sent) = &mut self.sent {
            match sent.header.take() {
                Some(header) => write_retry(dev, sent.at, &header[..])?,
                None => self.sent = None,
            }
        }
        Ok(())
    }

    /// Дождаться, пока записанная транзакция окажется на носителе.
    pub(crate) fn settle<D: BlockDevice>(&mut self, dev: &mut D) -> HlfsResult<()> {
        while self.sent.is_some() {
            dev.flush()?;
            self.passed(dev)?;
        }
        Ok(())
    }

    fn advance(&mut self, blocks: u64, kind: TxnKind, header: &[u8]) {
        self.settled = kind == TxnKind::Checkpoint;
        self.head = self.at(self.head, blocks);
        self.used += blocks;
        self.txn_next += 1;
        self.prev = get_u32(header, BLK - 4);
    }

    /// Блоки кеша — на свои места, подряд идущие — одной записью.
    pub(crate) fn write_home<D: BlockDevice>(&self, dev: &mut D) -> HlfsResult<()> {
        debug_assert!(self.sent.is_none(), "места новее журнала");
        let mut run: Vec<u8> = Vec::new();
        let mut start = 0u64;
        for (&lba, image) in &self.cache {
            if !run.is_empty() && (start + (run.len() / BLK) as u64 != lba || run.len() >= HOME_RUN * BLK) {
                write_retry(dev, start, &run)?;
                run.clear();
            }
            if run.is_empty() {
                start = lba;
            }
            run.extend_from_slice(&image[..]);
        }
        if !run.is_empty() {
            write_retry(dev, start, &run)?;
        }
        Ok(())
    }

    /// Хвост — на конец: всё, что в кольце, на своих местах, и новый
    /// хвост записан в суперблок.
    pub(crate) fn retire(&mut self) {
        self.used = 0;
        self.cache.clear();
    }

    /// Хвост журнала, каким его запомнит суперблок: на конце.
    pub(crate) fn mark_tail(&self, sb: &mut Superblock) {
        (sb.log_tail, sb.log_txn, sb.log_prev) = (self.head, self.txn_next, self.prev);
    }

    // ---- Воспроизведение -------------------------------------------------------

    /// Прочитать журнал от хвоста (§8.3). Устройство не меняется: блоки
    /// остаются в кеше, записи — вызывающему.
    pub(crate) fn replay<D: BlockDevice>(dev: &mut D, sb: &Superblock) -> HlfsResult<Replayed> {
        let mut out = Replayed::empty(sb);
        let mut head = [0u8; BLK];
        loop {
            let log = &out.log;
            if log.free() == 0 {
                break;
            }
            dev.read_block(log.head, &mut head)?;
            let Some(h) = TxnHeader::parse(&head, &log.uuid, log.txn_next, log.prev) else { break };
            let blocks = u64::from(h.blocks);
            if blocks > log.free() {
                break;
            }
            let body = log.read(dev, log.at(log.head, 1), blocks - 1)?;
            if !h.covers(&body) {
                // Обычный обрыв — последняя транзакция. Следующая начинает
                // писаться, только когда эта уже на носителе: видна она —
                // значит, испорчено зафиксированное.
                if blocks < log.free() {
                    let prev = get_u32(&head, BLK - 4);
                    dev.read_block(log.at(log.head, blocks), &mut head)?;
                    if TxnHeader::parse(&head, &log.uuid, log.txn_next + 1, prev).is_some() {
                        out.damaged = Some(h.txn);
                    }
                }
                break;
            }
            let records = h.records(&head, &body)?;
            if h.kind == TxnKind::Checkpoint {
                // Деревья и таблица в его образах уже учли всё прежнее.
                out.records.clear();
                out.bytes.clear();
            }
            let mut images = body[body.len() - h.images as usize * BLK..].chunks_exact(BLK);
            for r in records {
                match r {
                    Record::Image(lba) => {
                        target_ok(sb, lba, 1)?;
                        let image = images.next().expect("число образов сверено");
                        out.log.cache.insert(lba, Box::new(image.try_into().expect("блок")));
                    }
                    Record::Taken { lba, n } => {
                        target_ok(sb, lba, n)?;
                        out.records.push(r);
                    }
                    Record::Freed { lba, n } => {
                        target_ok(sb, lba, n)?;
                        out.log.forget(lba, n);
                        out.records.push(r);
                    }
                    Record::Group { lba, live } => {
                        target_ok(sb, lba, 1)?;
                        if usize::from(live) >= GROUP_PAGES_MAX {
                            return Err(HlfsError::Corrupt(alloc::format!("log: group {lba} of {live} pages")));
                        }
                        out.records.push(r);
                    }
                    Record::Bytes { oid, off, time, writes, data } => out.bytes.entry(oid).or_default().lay(off, data, time, writes),
                    Record::Settled(oid) => {
                        out.bytes.remove(&oid);
                    }
                    Record::Ledger(ledger) => out.ledger = Some(ledger),
                    r => out.records.push(r),
                }
            }
            out.log.advance(blocks, h.kind, &head);
            out.oid_next = Some(h.oid_next);
            out.obj_root = Some(h.obj_root);
        }
        if out.log.free() != 0 {
            dev.read_block(out.log.head, &mut head)?;
            out.log.salt = siphash13(&sb.uuid, &head) as u32;
        }
        Ok(out)
    }
}

/// Цель записи — в области AG и не копия суперблока (CRC сошёлся, но
/// доверяют только форме).
pub(crate) fn target_ok(sb: &Superblock, lba: u64, n: u64) -> HlfsResult<()> {
    let area = sb.journal_off + sb.journal_len..sb.vol_blocks;
    let (_, c, b) = Superblock::copies(sb.vol_blocks);
    let run_ok = n != 0 && area.contains(&lba) && n <= area.end - lba;
    if !run_ok || [c, b].iter().any(|copy| (lba..lba + n).contains(copy)) {
        return Err(HlfsError::Corrupt(alloc::format!("log: target {lba}+{n} outside the volume")));
    }
    Ok(())
}

/// Носитель глазами журнала: блок из кеша новее, чем на месте. Только
/// чтение — загрузка деревьев и таблицы при монтировании.
pub(crate) struct MetaView<'a, D: BlockDevice> {
    pub(crate) dev: &'a mut D,
    pub(crate) cache: &'a BTreeMap<u64, Block>,
}

impl<D: BlockDevice> BlockDevice for MetaView<'_, D> {
    fn nblocks(&self) -> u64 {
        self.dev.nblocks()
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        match self.cache.get(&lba) {
            Some(image) => {
                buf.copy_from_slice(&image[..]);
                Ok(())
            }
            None => self.dev.read_block(lba, buf),
        }
    }

    fn write_block(&mut self, _: u64, _: &[u8; BLK], _: bool) -> HlfsResult<()> {
        Err(HlfsError::Io("монтирование не пишет".into()))
    }

    fn flush(&mut self) -> HlfsResult<()> {
        Ok(())
    }
}
