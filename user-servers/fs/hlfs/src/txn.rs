//! Путь правки от операции до носителя (§4.9, 0.5):
//!
//! ```text
//! операция → Stage ──удалась──▶ открытая транзакция ──▶ кольцо ──▶ места
//!              └──отказ: откат, том как был             (sync)   (checkpoint)
//! ```
//!
//! Операция копит образы, прогоны и записи таблицы в [`Stage`] и вливает
//! их в открытую транзакцию, только удавшись целиком; группа — это
//! операции с общим `Stage`. Открытая транзакция уходит в кольцо по
//! [`Volume::sync`], размеру и сроку: до тех пор её правки уносит обрыв
//! питания — но только с конца и целыми операциями.

use crate::allocator::Place;
use crate::block::{force_retry, write_retry, BlockDevice};
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::log::{txn_blocks, Record, TxnKind};
use crate::format::objects::ObjEntry;
use crate::format::superblock::Superblock;
use crate::log::Block;
use crate::volume::Volume;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Правки операции (или группы), пока неизвестно, удалась ли она.
#[derive(Default)]
pub(crate) struct Stage {
    pub(crate) blocks: BTreeMap<u64, Block>,
    taken: Vec<(u64, u64)>,
    freed: Vec<(u64, u64)>,
    /// Прежние записи таблицы в порядке правок.
    objects: Vec<(u64, Option<ObjEntry>)>,
    /// Прежние счётчики живых страниц групп, тоже по порядку.
    groups: Vec<(u64, Option<u64>)>,
    /// Прежний `oid_next`.
    oid_next: Option<u64>,
    data: bool,
}

impl<D: BlockDevice> Volume<D> {
    // ---- Правки операции -----------------------------------------------------

    /// Выделить `n` блоков рядом с `hint`.
    pub(crate) fn take_run(&mut self, hint: u64, n: u64) -> HlfsResult<u64> {
        let spare = self.table.growth(&self.objs, 1);
        let lba = self.alloc.alloc_run(&Place::Near(hint), n, spare)?;
        self.stage.taken.push((lba, n));
        Ok(lba)
    }

    /// Прогон не длиннее `most` и не короче `least`: самый длинный из
    /// возможных.
    pub(crate) fn take_upto(&mut self, hint: u64, least: u64, most: u64) -> HlfsResult<(u64, u64)> {
        let spare = self.table.growth(&self.objs, 1);
        let run = self.alloc.alloc_upto(&Place::Near(hint), least, most, spare)?;
        self.stage.taken.push(run);
        Ok(run)
    }

    /// Группа потеряла `n` страниц; возвращает, сколько осталось.
    pub(crate) fn lose_pages(&mut self, lba: u64, total: u64, n: u64) -> HlfsResult<u64> {
        let old = self.alloc.group(lba);
        let left = self.alloc.lose(lba, total, n)?;
        self.stage.groups.push((lba, old));
        Ok(left)
    }

    /// Прогон больше не нужен. Свободным он станет вместе с операцией.
    pub(crate) fn drop_run(&mut self, lba: u64, n: u64) {
        self.stage.freed.push((lba, n));
    }

    /// Новое состояние блока метаданных.
    pub(crate) fn put_block(&mut self, lba: u64, image: Block) {
        self.heads.retain(|(at, _)| at.lba != lba);
        self.stage.blocks.insert(lba, image);
    }

    /// Данные — сразу на свои места (I2): до транзакции их никто не видит.
    /// Ошибка записи — том только для чтения (§8.6).
    pub(crate) fn write_data(&mut self, lba: u64, data: &[u8]) -> HlfsResult<()> {
        self.stage.data = true;
        let r = write_retry(&mut self.dev, lba, data);
        self.poisoned |= r.is_err();
        r
    }

    /// Запись таблицы объектов; `None` — объекта больше нет.
    pub(crate) fn set_object(&mut self, oid: u64, entry: Option<ObjEntry>) {
        let old = put_object(&mut self.objs, oid, entry);
        self.stage.objects.push((oid, old));
    }

    pub(crate) fn next_oid(&mut self) -> HlfsResult<u64> {
        let oid = self.sb.oid_next;
        if oid > MAX_OBJECTS {
            return Err(HlfsError::Corrupt("предел числа объектов".into()));
        }
        self.stage.oid_next.get_or_insert(oid);
        self.sb.oid_next = oid + 1;
        Ok(oid)
    }

    /// Блок метаданных, каким его видит текущая операция.
    pub(crate) fn read_meta(&mut self, lba: u64, buf: &mut [u8; BLK]) -> HlfsResult<()> {
        if let Some(image) = self.stage.blocks.get(&lba).or_else(|| self.log.cache.get(&lba)) {
            buf.copy_from_slice(&image[..]);
            return Ok(());
        }
        self.dev.read_block(lba, buf)
    }

    // ---- Операция --------------------------------------------------------------

    /// Том принимает запись: не отравлен, уже с журналом-логом, и в кольце
    /// нет checkpoint, который оборвался перед суперблоком. Такой
    /// завершается здесь: освобождённое им раздаётся снова, а в кольце ещё
    /// лежат его прежние образы — и места на второй может не быть.
    fn writable(&mut self) -> HlfsResult<()> {
        self.not_poisoned()?;
        if self.log.legacy || self.sb.incompat & INCOMPAT_PAGED == 0 {
            self.upgrade()?;
        }
        if self.log.settled && self.log.used() > 0 {
            self.checkpoint(SB_DIRTY)?;
        }
        Ok(())
    }

    /// Выполнить операцию целиком или не выполнить вовсе. Не хватило
    /// места или кольца — checkpoint отдаёт удержанные блоки и кольцо, и
    /// операция пробует ещё раз. Отказ внутри группы откатывает всю группу.
    pub(crate) fn mutate<T>(&mut self, mut op: impl FnMut(&mut Self) -> HlfsResult<T>) -> HlfsResult<T> {
        self.writable()?;
        self.bury();
        // Отказ закроет группу: повторять одну операцию из неё нельзя.
        let alone = !self.grouped;
        let mut r = self.attempt(&mut op);
        if matches!(r, Err(HlfsError::NoSpace)) && alone && !self.log_is_empty() {
            self.checkpoint(SB_DIRTY)?;
            r = self.attempt(&mut op);
        }
        let out = r?;
        self.settle_log()?;
        Ok(out)
    }

    fn attempt<T>(&mut self, op: &mut impl FnMut(&mut Self) -> HlfsResult<T>) -> HlfsResult<T> {
        let was_grouped = self.grouped;
        self.ring_short = false;
        let mut r = op(self);
        if !was_grouped && r.is_ok() && !self.fits() {
            self.ring_short = true;
            self.log.short += u64::from(self.log_is_empty());
            r = Err(HlfsError::NoSpace);
        }
        if r.is_err() {
            if was_grouped {
                self.grouped = false;
                self.index_rollback();
            }
            self.rollback();
        } else if !was_grouped {
            self.merge();
        }
        r
    }

    fn rollback(&mut self) {
        let stage = core::mem::take(&mut self.stage);
        // Разобранное после правки описывает то, чего не стало. Отказ до
        // первой правки (имя занято, имени нет) кешей не стоит.
        if !(stage.blocks.is_empty() && stage.objects.is_empty()) {
            self.heads.clear();
            self.dirs.clear();
        }
        for (lba, n) in stage.taken {
            self.alloc.free_run(lba, n);
        }
        for (lba, old) in stage.groups.into_iter().rev() {
            self.alloc.set_group(lba, old);
        }
        for (oid, old) in stage.objects.into_iter().rev() {
            put_object(&mut self.objs, oid, old);
        }
        if let Some(next) = stage.oid_next {
            self.sb.oid_next = next;
        }
    }

    /// Влить операцию в открытую транзакцию.
    fn merge(&mut self) {
        let stage = core::mem::take(&mut self.stage);
        if self.log.open.is_empty() {
            self.log.open.born_ns = self.wall_ns;
        }
        self.changes += 1;
        self.log.open.taken.extend(stage.taken);
        for (lba, image) in stage.blocks {
            self.log.put(lba, image);
        }
        for (lba, n) in stage.freed {
            self.log.forget(lba, n);
            if self.log.open.give_back(lba, n) {
                // Ни одна транзакция о нём не знает: свободен сразу.
                self.alloc.free_run(lba, n);
            } else {
                self.log.open.freed.push((lba, n));
                self.alloc.hold(lba, n);
            }
        }
        self.log.open.groups.extend(stage.groups.iter().map(|g| g.0));
        for (oid, _) in stage.objects {
            self.table.touch(oid);
            self.log.open.objects.insert(oid);
        }
        self.log.open.data |= stage.data;
    }

    // ---- Место в кольце ----------------------------------------------------------

    /// Образов деревьев и таблицы на ближайшем checkpoint, если операция
    /// освободит `freed` и поправит `objects` записей (верхняя граница).
    fn tree_images(&self, freed: &[(u64, u64)], objects: usize) -> usize {
        let (leaves, moves) = self.table.bounds(&self.objs, objects);
        (leaves + self.alloc.image_bound(freed, moves)) as usize
    }

    /// После операции в кольце хватит места на checkpoint со всем, что
    /// ещё не записано. Держится всегда: место освобождает только он.
    fn fits(&self) -> bool {
        let s = &self.stage;
        let images = s.blocks.len() + self.tree_images(&s.freed, s.objects.len());
        let records = s.taken.len() + s.freed.len() + s.objects.len() + s.groups.len();
        self.log.open.ring_blocks(images, records) <= self.log.free()
    }

    /// Нечего ни фиксировать, ни разносить по местам.
    fn log_is_empty(&self) -> bool {
        self.log.used() == 0 && self.log.open.is_empty()
    }

    /// После операции: не слишком ли много в памяти и в кольце.
    fn settle_log(&mut self) -> HlfsResult<()> {
        if self.grouped {
            return Ok(());
        }
        let ring = self.log.used() + self.log.free();
        if self.log.used() > ring / 4 * 3 || self.log.cache.len() > CACHE_BLOCKS_MAX {
            return self.checkpoint(SB_DIRTY);
        }
        let due = match self.tended {
            true => self.log.open.ring_blocks(0, 0) > 4 * self.open_limit(),
            false => self.pressed() || self.commit_due(),
        };
        if due { self.commit_open() } else { Ok(()) }
    }

    /// Блоков кольца, начиная с которых открытой транзакции пора в него.
    fn open_limit(&self) -> u64 {
        (OPEN_IMAGES_MAX as u64).min((self.log.used() + self.log.free()) / 8)
    }

    /// В памяти столько правок, что ждать срока незачем.
    pub fn pressed(&self) -> bool {
        self.log.open.ring_blocks(0, 0) > self.open_limit()
    }

    /// Барьеры тома делает его владелец ([`Self::fence`]): по сроку и когда
    /// том [`Self::pressed`]. Операция ждёт носителя, только если он не
    /// поспевает.
    pub fn set_tended(&mut self, tended: bool) {
        self.tended = tended;
    }

    /// Открытая транзакция ждёт дольше срока (по времени тома).
    fn commit_due(&self) -> bool {
        let born = self.log.open.born_ns;
        born != 0 && self.wall_ns.saturating_sub(born) >= COMMIT_DEADLINE_NS && !self.log.open.is_empty()
    }

    // ---- Фиксация ------------------------------------------------------------------

    /// Барьер (`fsync`): после `Ok` всё записанное переживёт обрыв
    /// питания. Одна транзакция в кольце, один-два `FLUSH`.
    pub fn sync(&mut self) -> HlfsResult<()> {
        let mut left = self.fence()?;
        while let Some(step) = left {
            let flushed = self.dev.flush();
            left = self.fence_passed(step, flushed)?;
        }
        Ok(())
    }

    /// Тот же барьер по шагам: пока устройство выполняет `FLUSH`, том
    /// свободен для других операций.
    ///
    /// `Some(step)` — владелец делает `FLUSH` устройства и отдаёт исход в
    /// [`Self::fence_passed`], и так до `None`: теперь на носителе всё, что
    /// было записано до этого вызова. В кольцо пишет только сам том: поздний
    /// `FLUSH` безвреден, а поздняя запись попала бы на место, которое
    /// checkpoint уже отдал другой транзакции.
    pub fn fence(&mut self) -> HlfsResult<Option<u64>> {
        self.barrier_allowed()?;
        self.settle_all()?;
        self.send_open()?;
        Ok(self.log.step())
    }

    /// `FLUSH` за шагом `step` закончился. Транзакцию мог тем временем
    /// завершить сам том (checkpoint, размонтирование) — тогда делать
    /// больше нечего; а записанное другим барьером после начала этого
    /// `FLUSH` он не покрыл. После отказа `FLUSH` неизвестно, что пропало:
    /// том только для чтения (§8.6).
    pub fn fence_passed(&mut self, step: u64, flushed: HlfsResult<()>) -> HlfsResult<Option<u64>> {
        self.poisoned |= flushed.is_err();
        flushed?;
        self.not_poisoned()?;
        let now = self.log.step();
        if now != Some(step) {
            return Ok(now.filter(|now| now / 2 == step / 2));
        }
        let r = self.log.passed(&mut self.dev);
        self.poisoned |= r.is_err();
        r?;
        Ok(self.log.step())
    }

    /// Есть то, чего ещё нет на носителе: число, которое меняется с каждой
    /// правкой. Без новых операций время в томе не идёт, поэтому окно НФТ-3
    /// держит владелец: зовёт [`Self::sync`], когда правки утихли, и не
    /// позже срока. Отравленному тому барьер не поможет, а внутри группы он
    /// невозможен: владелец спросит снова после неё.
    pub fn unsynced(&self) -> Option<u64> {
        let pending = !self.log.open.is_empty() || !self.tails.is_empty() || self.log.step().is_some();
        (pending && !self.poisoned && !self.grouped).then_some(self.changes)
    }

    fn not_poisoned(&self) -> HlfsResult<()> {
        if self.poisoned {
            return Err(HlfsError::Io("том в read-only после ошибки записи (§8.6)".into()));
        }
        Ok(())
    }

    fn barrier_allowed(&self) -> HlfsResult<()> {
        self.not_poisoned()?;
        if self.grouped {
            return Err(HlfsError::Inval("барьер внутри группы".into()));
        }
        Ok(())
    }

    fn commit_open(&mut self) -> HlfsResult<()> {
        self.send_open()?;
        let r = self.log.settle(&mut self.dev);
        self.poisoned |= r.is_err();
        r
    }

    /// Записать открытую транзакцию в кольцо, если в ней что-то есть.
    fn send_open(&mut self) -> HlfsResult<()> {
        if self.log.open.is_empty() {
            return Ok(());
        }
        let own = self.log.open.ring_blocks(0, 0);
        let images = self.tree_images(&[], 0);
        if own + txn_blocks(images * crate::format::log::RECORD_MAX, images) > self.log.free() {
            return self.checkpoint(SB_DIRTY);
        }
        let open = &self.log.open;
        let mut records = Vec::with_capacity(open.objects.len() + open.taken.len() + open.freed.len() + open.groups.len());
        records.extend(open.objects.iter().map(|&oid| match self.obj_index(oid) {
            Some(i) => Record::Object(self.objs[i].clone()),
            None => Record::Gone(oid),
        }));
        records.extend(open.taken.iter().map(|(&lba, &n)| Record::Taken { lba, n }));
        records.extend(open.freed.iter().map(|&(lba, n)| Record::Freed { lba, n }));
        records.extend(open.groups.iter().map(|&lba| Record::Group { lba, live: self.alloc.group(lba).unwrap_or(0) as u16 }));
        let r = self.log.send(&mut self.dev, TxnKind::Changes, &records, self.sb.oid_next, self.table.root());
        self.poisoned |= r.is_err();
        r
    }

    /// Checkpoint со снимком для монтирования: хвосты и зеркало индекса на
    /// месте, кольцо пусто, том `CLEAN`, все три копии суперблока новые.
    /// Зеркало не догнало (нет места, объект испорчен) — это не
    /// задерживает данные: зеркало — кеш, том остаётся `DIRTY`, и
    /// монтирование сверит индекс с каталогами.
    pub fn commit(&mut self) -> HlfsResult<()> {
        self.barrier_allowed()?;
        self.settle_all()?;
        if let Err(e) = self.index_flush() {
            if self.poisoned {
                return Err(e);
            }
        }
        let state = if self.index.mirror_dirty { SB_DIRTY } else { SB_CLEAN };
        if self.log_is_empty() && self.sb.state == state {
            return Ok(());
        }
        self.writable()?;
        self.checkpoint(state)
    }

    /// Разнести журнал по местам и отдать кольцо и удержанные блоки. Ошибка
    /// — исход неизвестен: том только для чтения.
    fn checkpoint(&mut self, state: u32) -> HlfsResult<()> {
        let r = self.checkpoint_inner(state);
        self.poisoned |= r.is_err();
        r
    }

    fn checkpoint_inner(&mut self, state: u32) -> HlfsResult<()> {
        if !(self.log.settled && self.log.open.is_empty()) {
            self.log_trees()?;
        }
        self.log.write_home(&mut self.dev)?;
        self.dev.flush()?;
        self.sb.state = state;
        self.log.mark_tail(&mut self.sb);
        self.write_superblocks(if state == SB_CLEAN { 3 } else { 1 })?;
        self.log.retire();
        Ok(())
    }

    /// Транзакция checkpoint: всё, чего в кольце ещё нет, с деревьями
    /// аллокатора и листьями таблицы.
    fn log_trees(&mut self) -> HlfsResult<()> {
        // Деревья пишутся такими, какими станут: удержанное — свободно.
        // Их новые узлы могут лечь на удержанное место, поэтому идут через
        // кольцо, а не прямо домой.
        let bound = self.log.open.blocks.len() + self.tree_images(&[], 0);
        self.alloc.release();
        for (lba, image) in self.table.pack(&self.objs, &mut self.alloc)? {
            self.log.put(lba, image);
        }
        for (lba, image) in self.alloc.take_images()? {
            self.log.put(lba, Box::new(image));
        }
        debug_assert!(self.log.open.blocks.len() <= bound, "{} образов, граница {bound}", self.log.open.blocks.len());
        self.log.send(&mut self.dev, TxnKind::Checkpoint, &[], self.sb.oid_next, self.table.root())?;
        self.log.settle(&mut self.dev)
    }

    /// Следующие `n` копий суперблока, по одной (§4.2): порванная не
    /// последняя.
    fn write_superblocks(&mut self, n: usize) -> HlfsResult<()> {
        self.sb.generation = self.sb.generation.wrapping_add(1);
        self.sb.mount_count = self.mount_count;
        self.sb.obj_root = self.table.root();
        let mut buf = [0u8; BLK];
        self.sb.pack_into(&mut buf);
        let (a, c, b) = Superblock::copies(self.sb.vol_blocks);
        for _ in 0..n {
            force_retry(&mut self.dev, [a, c, b][self.sb_rot as usize], &buf)?;
            self.sb_rot = (self.sb_rot + 1) % 3;
        }
        Ok(())
    }

    /// Том прежнего формата — на нынешний. Новый суперблок — во все копии
    /// до первой транзакции: прежняя версия не должна смонтировать том, в
    /// котором она ничего не поймёт. Том 0.5 на этом кончается: его журнал
    /// остаётся, где был, а головы переводятся по одной, когда их правят.
    /// У тома 0.4 сначала доигранное ложится на места, пока старый журнал
    /// ещё действует (обрыв — доиграется снова).
    fn upgrade(&mut self) -> HlfsResult<()> {
        let legacy = self.log.legacy;
        let r = (|| {
            if legacy {
                self.log.write_home(&mut self.dev)?;
                self.dev.flush()?;
                self.log.mark_tail(&mut self.sb);
            }
            self.sb.incompat |= INCOMPAT_LOG | INCOMPAT_PAGED;
            self.sb.state = SB_DIRTY;
            self.write_superblocks(3)
        })();
        self.poisoned |= r.is_err();
        r?;
        if legacy {
            self.log.retire();
            self.log.legacy = false;
        }
        Ok(())
    }

    // ---- Группа ----------------------------------------------------------------------

    /// Открыть группу: операции копятся вместе и становятся видны
    /// носителю одной транзакцией. Вложенная группа — отказ.
    pub fn group_begin(&mut self) -> HlfsResult<()> {
        self.writable()?;
        if self.grouped {
            return Err(HlfsError::Inval("group_begin внутри группы".into()));
        }
        // Хвосты — до группы: сброс внутри неё откатился бы вместе с
        // группой, а хвоста в памяти уже нет.
        self.settle_all()?;
        // Внутри группы checkpoint невозможен: место и кольцо — заранее.
        let ring_low = self.log.used() > 0 && self.log.free() < GROUP_ROOM_BLOCKS.max(self.log.used());
        if ring_low || self.alloc.held_blocks() > self.alloc.free_blocks() {
            self.checkpoint(SB_DIRTY)?;
        }
        self.index_undo.clear();
        self.grouped = true;
        Ok(())
    }

    /// Закрыть группу: все её операции — или, если она не помещается в
    /// журнал, ни одной.
    pub fn group_commit(&mut self) -> HlfsResult<()> {
        if !self.grouped {
            return Err(HlfsError::Inval("group_commit без группы".into()));
        }
        if !self.fits() {
            self.group_abort();
            return Err(HlfsError::NoSpace);
        }
        self.grouped = false;
        self.index_undo.clear();
        self.merge();
        self.settle_log()?;
        self.bury();
        Ok(())
    }

    /// Закрыть группу откатом.
    pub fn group_abort(&mut self) {
        if !self.grouped {
            return;
        }
        self.grouped = false;
        self.index_rollback();
        self.rollback();
    }

    /// Группа открыта?
    pub fn grouping(&self) -> bool {
        self.grouped
    }
}

/// Заменить запись таблицы (по возрастанию OID); возвращает прежнюю.
pub(crate) fn put_object(objs: &mut Vec<ObjEntry>, oid: u64, entry: Option<ObjEntry>) -> Option<ObjEntry> {
    match (objs.binary_search_by_key(&oid, |e| e.oid), entry) {
        (Ok(i), Some(e)) => Some(core::mem::replace(&mut objs[i], e)),
        (Ok(i), None) => Some(objs.remove(i)),
        (Err(i), Some(e)) => {
            objs.insert(i, e);
            None
        }
        (Err(_), None) => None,
    }
}
