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
use crate::extents::GROUP_ENTRIES_MAX;
use crate::format::log::{txn_blocks, Record, TxnKind, LEDGER_REC, RECORD_MAX};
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
    pub(crate) freed: Vec<(u64, u64)>,
    /// Прежние записи таблицы в порядке правок.
    objects: Vec<(u64, Option<ObjEntry>)>,
    /// Прежние счётчики живых страниц групп, тоже по порядку.
    groups: Vec<(u64, Option<u64>)>,
    /// Прежние правила истории.
    pub(crate) rules: Vec<(u64, Option<bool>)>,
    /// Прежнее место истории и закреплённого в ней.
    pub(crate) kept: Option<[u64; 2]>,
    /// Прежний `oid_next`.
    oid_next: Option<u64>,
    data: bool,
}

impl<D: BlockDevice> Volume<D> {
    // ---- Правки операции -----------------------------------------------------

    /// Выделить `n` блоков рядом с `hint`.
    pub(crate) fn take_run(&mut self, hint: u64, n: u64) -> HlfsResult<u64> {
        let spare = self.table.growth(&self.objs, 1);
        self.leave_owed(n)?;
        let lba = self.alloc.alloc_run(&Place::Near(hint), n, spare)?;
        self.stage.taken.push((lba, n));
        Ok(lba)
    }

    /// После выделения `n` блоков ждущему хватит обещанных.
    fn leave_owed(&self, n: u64) -> HlfsResult<()> {
        if self.owed.files > 0 && self.alloc.data_blocks() < n + self.owed.blocks(&self.map_limits) + self.undo_room().0 {
            return Err(HlfsError::NoSpace);
        }
        Ok(())
    }

    /// Пока что-то ждёт, обычная операция оставляет столько блоков и кольца
    /// сверх обещанного: если она не удастся, узлы деревьев, которые она
    /// разделила или изменила, всё равно пойдут в образы. Сброс ждущего
    /// берёт и этот запас.
    pub(crate) fn undo_room(&self) -> (u64, u64) {
        match self.settling || self.owed.files == 0 {
            true => (0, 0),
            false => (4, ((self.log.used() + self.log.free()) / 16).max(4)),
        }
    }

    /// Место группе: заголовок и прогоны, вместе не больше `pages` страниц.
    /// Прогон, начинающийся сразу за заголовком, — единственный. Порознь
    /// страницы ложатся, только когда подряд нет и [`RUN_LEAST`] блоков:
    /// у почти полного тома свободное — это одиночные блоки, оставшиеся от
    /// переписанных страниц, и другого места на нём нет.
    pub(crate) fn take_group(&mut self, hint: u64, pages: u64) -> HlfsResult<(u64, Vec<(u64, u64)>)> {
        let spare = self.table.growth(&self.objs, 1);
        self.leave_owed(1 + pages)?;
        match self.alloc.alloc_upto(&Place::Near(hint), RUN_LEAST.min(1 + pages), 1 + pages, spare) {
            Err(HlfsError::NoSpace) => {}
            r => {
                let (lba, n) = r?;
                self.stage.taken.push((lba, n));
                return Ok((lba, alloc::vec![(lba + 1, n - 1)]));
            }
        }
        let (header, runs) = self.alloc.alloc_apart(pages, GROUP_ENTRIES_MAX, spare)?;
        self.stage.taken.push((header, 1));
        self.stage.taken.extend(&runs);
        Ok((header, runs))
    }

    /// Вернуть из прогонов, взятых этой операцией, всё после их первых
    /// `used` блоков.
    pub(crate) fn untake(&mut self, runs: &[(u64, u64)], used: u64) {
        let mut left = used;
        for &(lba, n) in runs {
            let keep = left.min(n);
            left -= keep;
            if keep < n {
                let mine = self.stage.taken.iter_mut().rev().find(|t| (t.0..t.0 + t.1).contains(&lba));
                mine.expect("прогон этой операции").1 -= n - keep;
                self.alloc.free_run(lba + keep, n - keep);
            }
        }
        self.stage.taken.retain(|t| t.1 > 0);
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
    pub(crate) fn writable(&mut self) -> HlfsResult<()> {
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
    /// места или кольца — всё, что ждёт, уходит в журнал, checkpoint отдаёт
    /// удержанные блоки и кольцо, и операция пробует ещё раз; потом место
    /// отдаёт история ([`crate::aging`]). Отказ внутри группы откатывает всю
    /// группу.
    pub(crate) fn mutate<T>(&mut self, mut op: impl FnMut(&mut Self) -> HlfsResult<T>) -> HlfsResult<T> {
        self.writable()?;
        // Место, обещанное файлу, который сейчас уходит на диск, — только ему.
        if !self.settling {
            self.bury();
        }
        // Отказ закроет группу: повторять одну операцию из неё нельзя.
        let alone = !self.grouped;
        let mut r = self.attempt(&mut op);
        let busy = !self.log_is_empty() || (!self.settling && !self.pending.is_empty());
        if matches!(r, Err(HlfsError::NoSpace)) && alone && busy && !self.share_short {
            if !self.settling {
                self.settle_all()?;
            }
            self.checkpoint(SB_DIRTY)?;
            r = self.attempt(&mut op);
        }
        if matches!(r, Err(HlfsError::NoSpace)) && !self.ring_short && self.count_trees()? {
            r = self.attempt(&mut op);
        }
        let mut round = 0;
        while matches!(r, Err(HlfsError::NoSpace)) && self.may_evict() {
            let found = self.evict(round)?;
            (self.ring_short, self.share_short) = (false, false);
            if !found {
                break;
            }
            self.settle_all()?;
            self.checkpoint(SB_DIRTY)?;
            r = self.attempt(&mut op);
            round += 1;
        }
        let out = r?;
        self.settle_log()?;
        Ok(out)
    }

    fn attempt<T>(&mut self, op: &mut impl FnMut(&mut Self) -> HlfsResult<T>) -> HlfsResult<T> {
        let was_grouped = self.grouped;
        (self.ring_short, self.share_short) = (false, false);
        if !was_grouped {
            self.alloc.begin();
        }
        let mut r = op(self);
        if !was_grouped && r.is_ok() {
            self.ring_short = !self.fits();
            self.log.short += u64::from(self.ring_short && self.log_is_empty());
            // Освобождённое этой операцией тоже растит запас деревьев.
            if self.ring_short || self.leave_owed(1 + self.stage.freed.len() as u64 / 8).is_err() {
                r = Err(HlfsError::NoSpace);
            }
        }
        if r.is_err() {
            if was_grouped {
                // С ней уходит и принятое в группе раньше.
                self.dropped += 1;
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
        self.alloc.undo(|alloc| {
            stage.taken.into_iter().for_each(|(lba, n)| alloc.free_run(lba, n));
            stage.groups.into_iter().rev().for_each(|(lba, old)| alloc.set_group(lba, old));
        });
        for (oid, old) in stage.objects.into_iter().rev() {
            put_object(&mut self.objs, oid, old);
        }
        for (oid, old) in stage.rules.into_iter().rev() {
            match old {
                Some(on) => self.rules.insert(oid, on),
                None => self.rules.remove(&oid),
            };
        }
        if let Some(kept) = stage.kept {
            [self.ledger.kept, self.ledger.pinned] = kept;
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
    /// освободит `freed` и поправит `objects` записей, а ждущее уйдёт на
    /// диск (верхняя граница).
    fn tree_images(&self, freed: &[(u64, u64)], objects: usize) -> usize {
        let owed = &self.owed;
        let (leaves, moves) = self.table.bounds(&self.objs, objects + owed.files);
        let apart = owed.apart(&self.map_limits);
        (leaves + self.alloc.image_bound(freed, moves + (owed.heads() + apart) as u64, (owed.takes() + apart) as u64)) as usize
    }

    /// После операции в кольце хватит места на checkpoint со всем, что
    /// ещё не записано и что ждёт. Держится всегда: место освобождает
    /// только он.
    pub(crate) fn fits(&self) -> bool {
        self.fits_beside(self.undo_room().1)
    }

    fn fits_beside(&self, spare: u64) -> bool {
        let [images, trees, records] = self.coming();
        self.log.open.ring_blocks(images + trees, records, 0) + spare <= self.log.free()
    }

    /// Что уйдёт в кольцо сверх открытой транзакции до конца ближайшего
    /// checkpoint: образы операции и ждущего, образы деревьев и таблицы,
    /// записи (верхние границы).
    pub(crate) fn coming(&self) -> [usize; 3] {
        let (s, owed) = (&self.stage, &self.owed);
        let images = s.blocks.len() + owed.images(&self.map_limits);
        let records = s.taken.len() + s.freed.len() + s.objects.len() + s.groups.len() + owed.records(&self.map_limits);
        [images, self.tree_images(&s.freed, s.objects.len()), records]
    }

    /// Ждущему хватит и кольца, и свободных блоков.
    pub(crate) fn owed_fits(&self) -> bool {
        self.owed_fits_beside(self.undo_room())
    }

    /// То же, а сверх этого — `spare` блоков и кольца.
    pub(crate) fn owed_fits_beside(&self, spare: (u64, u64)) -> bool {
        let blocks = self.owed.blocks(&self.map_limits) + spare.0 + self.table.growth(&self.objs, 1);
        self.alloc.data_blocks() >= blocks && self.fits_beside(spare.1)
    }

    /// Нечего ни фиксировать, ни разносить по местам.
    fn log_is_empty(&self) -> bool {
        self.log.used() == 0 && self.log.open.is_empty()
    }

    /// После операции: не слишком ли много в памяти и в кольце. Фиксация
    /// забирает и всё, что ждёт (НФТ-3).
    pub(crate) fn settle_log(&mut self) -> HlfsResult<()> {
        if self.grouped || self.settling {
            return Ok(());
        }
        let ring = self.log.used() + self.log.free();
        if self.log.used() > ring / 4 * 3 || self.log.cache.len() > CACHE_BLOCKS_MAX {
            self.settle_all()?;
            return self.checkpoint(SB_DIRTY);
        }
        let due = match self.tended {
            true => self.log.open.ring_blocks(0, 0, 0) > 4 * self.open_limit(),
            false => self.pressed() || self.commit_due(),
        };
        if due {
            self.make_ready()?;
            self.commit_open()?;
        }
        Ok(())
    }

    /// Блоков кольца, начиная с которых открытой транзакции пора в него.
    fn open_limit(&self) -> u64 {
        (OPEN_IMAGES_MAX as u64).min((self.log.used() + self.log.free()) / 8)
    }

    /// В памяти столько правок, что ждать срока незачем.
    pub fn pressed(&self) -> bool {
        self.log.open.ring_blocks(0, 0, 0) > self.open_limit()
    }

    /// Барьеры тома делает его владелец ([`Self::fence`]): по сроку и когда
    /// том [`Self::pressed`]. Операция ждёт носителя, только если он не
    /// поспевает.
    pub fn set_tended(&mut self, tended: bool) {
        self.tended = tended;
    }

    /// Первая из незафиксированных операций старше срока (по времени тома).
    fn commit_due(&self) -> bool {
        let due = |born: u64| born != 0 && self.wall_ns.saturating_sub(born) >= COMMIT_DEADLINE_NS;
        !self.log.open.is_empty() && due(self.log.open.born_ns) || !self.fresh.is_empty() && due(self.fresh_born)
    }

    // ---- Фиксация ------------------------------------------------------------------

    /// Всё, что было до вызова, — на носителе. Чьи-то принятые записи могли
    /// пропасть раньше (карта файла испорчена): это не ошибка барьера, о
    /// них спрашивают [`Volume::told`].
    pub fn barrier(&mut self) -> HlfsResult<()> {
        let mut left = self.fence()?;
        while let Some(step) = left {
            let flushed = self.dev.flush();
            left = self.fence_passed(step, flushed)?;
        }
        Ok(())
    }

    /// Барьер того, чей весь том: и пропавшее — его ошибка.
    pub fn sync(&mut self) -> HlfsResult<()> {
        self.barrier()?;
        self.told(None)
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
        self.make_ready()?;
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
        let pending = !self.log.open.is_empty() || !self.fresh.is_empty() || self.log.step().is_some();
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

    /// Записать открытую транзакцию в кольцо вместе с байтами, которые ждут
    /// ([`Volume::make_ready`] оставил только то, что поместится).
    fn send_open(&mut self) -> HlfsResult<()> {
        if self.log.open.is_empty() && self.fresh.is_empty() {
            return Ok(());
        }
        let own = self.log.open.ring_blocks(0, 0, 0);
        let images = self.tree_images(&[], 0);
        if own + txn_blocks(images * RECORD_MAX + LEDGER_REC, images) > self.log.free() {
            return self.checkpoint(SB_DIRTY);
        }
        self.unordered += u64::from(self.settling);
        let open = &self.log.open;
        let mut records = Vec::with_capacity(open.records());
        records.extend(open.objects.iter().map(|&oid| match self.obj_index(oid) {
            Some(i) => Record::Object(self.objs[i].clone()),
            None => Record::Gone(oid),
        }));
        records.extend(open.taken.iter().map(|(&lba, &n)| Record::Taken { lba, n }));
        records.extend(open.freed.iter().map(|&(lba, n)| Record::Freed { lba, n }));
        records.extend(open.groups.iter().map(|&lba| Record::Group { lba, live: self.alloc.group(lba).unwrap_or(0) as u16 }));
        // Сначала — чьи байты из кольца уже не нужны, потом новые байты.
        records.extend(open.settled.iter().map(|&oid| Record::Settled(oid)));
        let mut stream = self.ledger_stream();
        records.iter().for_each(|r| r.pack(&mut stream));
        self.pack_fresh(&mut stream);
        if self.poses(&stream) {
            self.settle_all()?;
            return self.send_open();
        }
        let r = self.log.send(&mut self.dev, TxnKind::Changes, stream, self.sb.oid_next, self.table.root());
        self.poisoned |= r.is_err();
        r?;
        self.fresh_sent();
        Ok(())
    }

    /// Checkpoint со снимком для монтирования: хвосты и зеркало индекса на
    /// месте, кольцо пусто, том `CLEAN`, все три копии суперблока новые.
    /// Зеркало не догнало (нет места, объект испорчен) — это не
    /// задерживает данные: зеркало — кеш, том остаётся `DIRTY`, и
    /// монтирование сверит индекс с каталогами.
    pub fn commit(&mut self) -> HlfsResult<()> {
        self.barrier_allowed()?;
        self.settle_all()?;
        self.bury();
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
    pub(crate) fn checkpoint(&mut self, state: u32) -> HlfsResult<()> {
        // Кольцо — единственное место, где лежат байты уже отвеченного
        // `fsync`. Сюда приходят, отправив их по местам; не вышло — отказ, и
        // они целы.
        if !self.logged.is_empty() {
            self.unordered += 1;
            return Err(HlfsError::NoSpace);
        }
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
        if self.sb.incompat & INCOMPAT_HISTORY != 0 {
            self.sb.ledger = self.ledger;
        }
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
        // Файл, который сейчас уходит на диск, среди ждущих уже не числится.
        self.unordered += u64::from((self.settling || !self.pending.is_empty()) && !self.log.open.is_empty());
        self.alloc.release();
        for (lba, image) in self.table.pack(&self.objs, &mut self.alloc)? {
            self.log.put(lba, image);
        }
        for (lba, image) in self.alloc.take_images()? {
            self.log.put(lba, Box::new(image));
        }
        debug_assert!(self.log.open.blocks.len() <= bound, "{} образов, граница {bound}", self.log.open.blocks.len());
        let stream = self.ledger_stream();
        self.log.send(&mut self.dev, TxnKind::Checkpoint, stream, self.sb.oid_next, self.table.root())?;
        self.log.settle(&mut self.dev)
    }

    /// Начало потока транзакции: книга истории, если история на томе есть.
    fn ledger_stream(&self) -> Vec<u8> {
        let mut stream = Vec::new();
        if self.sb.incompat & INCOMPAT_HISTORY != 0 {
            Record::Ledger(self.ledger).pack(&mut stream);
        }
        stream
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
        if legacy {
            let r = self.log.write_home(&mut self.dev).and_then(|()| self.dev.flush());
            self.poisoned |= r.is_err();
            r?;
            self.log.mark_tail(&mut self.sb);
        }
        self.declare(INCOMPAT_LOG | INCOMPAT_PAGED)?;
        if legacy {
            self.log.retire();
            self.log.legacy = false;
        }
        Ok(())
    }

    /// Том теперь понимает не всякий код: признаки `bits` — во все копии
    /// суперблока, раньше правок, которым они нужны.
    pub(crate) fn declare(&mut self, bits: u32) -> HlfsResult<()> {
        self.sb.incompat |= bits;
        self.sb.state = SB_DIRTY;
        let r = self.write_superblocks(3);
        self.poisoned |= r.is_err();
        r
    }

    // ---- Группа ----------------------------------------------------------------------

    /// Открыть группу: операции копятся вместе и становятся видны
    /// носителю одной транзакцией. Вложенная группа — отказ.
    pub fn group_begin(&mut self) -> HlfsResult<()> {
        self.writable()?;
        if self.grouped {
            return Err(HlfsError::Inval("group_begin внутри группы".into()));
        }
        // Ждущее — до группы: сброс внутри неё откатился бы вместе с
        // группой, а в памяти его уже нет.
        self.settle_all()?;
        // Внутри группы checkpoint невозможен: место и кольцо — заранее.
        let ring_low = self.log.used() > 0 && self.log.free() < GROUP_ROOM_BLOCKS.max(self.log.used());
        if ring_low || self.alloc.held_blocks() > self.alloc.free_blocks() {
            self.checkpoint(SB_DIRTY)?;
        }
        let mut round = 0;
        while self.alloc.data_blocks() < GROUP_ROOM_BLOCKS && self.yielding() > 0 && self.evict(round)? {
            self.checkpoint(SB_DIRTY)?;
            round += 1;
        }
        self.index_undo.clear();
        self.alloc.begin();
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
