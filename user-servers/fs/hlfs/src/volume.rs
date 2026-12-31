//! Смонтированный том: таблица объектов, головы, путь чтения.
//! §5: `read` находит экстент, читает страницы, проверяет per-page CRC
//! (ФТ-11: повреждённая страница → E_CORRUPT с диапазоном, остальные
//! страницы читаемы). `HOLE`/`UNWRITTEN` — нули без обращения к диску.

use crate::allocator::Allocator;
use crate::block::BlockDevice;
use crate::consts::*;
use crate::dirmap::{self, DirMaps, LeafRef};
use crate::err::{HlfsError, HlfsResult};
use crate::format::dir::{visit_resident, DirEntryRec, DirEntryRef, Hld1Leaf};
use crate::extents::{Groups, Map, MapLimits};
use crate::format::extent::{pages_of, Extent, Place};
use crate::format::head::{Head, Hlp1Block, MiniHead};
use crate::aging::Aging;
use crate::format::ledger::Ledger;
use crate::format::log::Record;
use crate::format::objects::ObjEntry;
use crate::format::superblock::Superblock;
use crate::index::TermIndex;
use crate::log::{Log, MetaView};
use crate::pending::{Owed, Pending};
use crate::sip::siphash13;
use crate::table::Table;
use crate::txn::{put_object, Stage};
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Годится ли каталог для карты: записи идут по хешу через всю цепочку, и
/// каждый хеш — хеш своего имени.
pub(crate) struct Order {
    uuid: [u8; 16],
    last: u64,
    sound: bool,
}

impl Order {
    pub(crate) fn new(uuid: [u8; 16]) -> Order {
        Order { uuid, last: 0, sound: true }
    }

    pub(crate) fn see(&mut self, entry: &DirEntryRef<'_>) {
        self.sound &= entry.hash >= self.last && entry.hash == siphash13(&self.uuid, entry.name);
        self.last = entry.hash;
    }

    /// Пустой лист первого хеша не имеет.
    pub(crate) fn holds(&self, map: &[LeafRef]) -> bool {
        self.sound && map.iter().all(|l| l.used > 0)
    }
}

/// Ссылка на голову после загрузки.
#[derive(Clone)]
pub enum HeadRef {
    Full(Head),
    Mini(MiniHead),
}

impl HeadRef {
    pub fn oid(&self) -> u64 {
        match self {
            HeadRef::Full(h) => h.oid,
            HeadRef::Mini(m) => m.oid,
        }
    }
    pub fn gen(&self) -> u32 {
        match self {
            HeadRef::Full(h) => h.gen,
            HeadRef::Mini(m) => m.gen,
        }
    }
    pub fn kind(&self) -> u16 {
        match self {
            HeadRef::Full(h) => h.kind,
            HeadRef::Mini(m) => m.kind,
        }
    }
    pub(crate) fn size(&self) -> u64 {
        match self {
            HeadRef::Full(h) => h.size,
            HeadRef::Mini(m) => m.size,
        }
    }
    pub(crate) fn ver_cur(&self) -> u32 {
        match self {
            HeadRef::Full(h) => h.ver_cur,
            HeadRef::Mini(m) => m.ver_cur,
        }
    }
    /// Новейшая из версий, которые есть.
    pub(crate) fn ver_last(&self) -> u32 {
        match self {
            HeadRef::Full(h) => h.ver_last,
            HeadRef::Mini(_) => 0,
        }
    }
    pub(crate) fn pinned(&self) -> bool {
        matches!(self, HeadRef::Full(h) if h.pinned())
    }
    pub(crate) fn holds(&self) -> bool {
        matches!(self, HeadRef::Full(h) if h.holds())
    }
    pub(crate) fn line(&self) -> u64 {
        match self {
            HeadRef::Full(h) => h.line,
            HeadRef::Mini(_) => 0,
        }
    }
    /// Линия, к которой файл `oid` относится или с него начнётся.
    pub(crate) fn line_of(&self, oid: u64) -> u64 {
        match self.line() {
            0 => oid,
            line => line,
        }
    }
    pub(crate) fn ver_base(&self) -> u32 {
        match self {
            HeadRef::Full(h) => h.ver_base,
            HeadRef::Mini(_) => 0,
        }
    }
    /// Номер нынешнего состояния в документе.
    pub(crate) fn number(&self) -> HlfsResult<u32> {
        self.ver_base().checked_add(self.ver_cur()).and_then(|n| n.checked_add(1)).ok_or(HlfsError::Range)
    }
    /// Где лежат страницы файла.
    pub(crate) fn map(&self) -> Map<'_> {
        match self {
            HeadRef::Full(h) => h.map(),
            HeadRef::Mini(m) => Map { oid: m.oid, pages: pages_of(m.size), extents: &m.extents, root: 0 },
        }
    }
}

/// Результат `stat` (§5).
#[derive(Debug, Clone)]
pub struct StatOut {
    pub oid: u64,
    pub gen: u32,
    pub kind: u8, // 1 = FILE, 2 = DIR
    pub size: u64,
    pub mtime: u64,
    pub ctime: u64,
    /// Сколько прежних состояний было у документа.
    pub ver_cur: u32,
    pub ident: Option<[u8; 32]>, // None = не зафиксировано
    pub head_lba: u64,
    /// Записей, которые ждут в памяти: столько раз файл изменился после `gen`.
    pub pending: u32,
}

/// Отчёт `verify`: страницы и ошибки (8.4).
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub pages_ok: u64,
    pub pages_bad: Vec<(u64, u64)>, // (LBA страницы, длина)
}

pub struct Volume<D: BlockDevice> {
    pub dev: D,
    pub sb: Superblock,
    pub(crate) objs: Vec<ObjEntry>,
    /// Журнал-лог и кеш метаданных (0.5, §4.9).
    pub log: Log,
    /// Листья таблицы объектов на носителе.
    pub(crate) table: Table,
    /// Зафиксированная транзакция журнала испорчена: том смонтирован в
    /// состоянии до неё. Номер — для отчёта.
    pub log_damaged: Option<u64>,
    /// Аллокатор (M2, §4.8).
    pub alloc: Allocator,
    /// Очередь копий суперблока на checkpoint: 0=A, 1=C, 2=B (§4.2).
    pub(crate) sb_rot: u8,
    /// Счётчик монтирований — записывается при следующем checkpoint.
    pub(crate) mount_count: u32,
    /// Источник времени (нс HLFS) для операций записи; 0 = неизвестно.
    pub wall_ns: u64,
    /// После ошибки записи операции запрещены (§8.6): память разошлась
    /// с диском, требуется перемонтирование.
    pub poisoned: bool,
    /// Правки текущей операции или открытой группы ([`crate::txn`]).
    pub(crate) stage: Stage,
    pub(crate) grouped: bool,
    /// Правок с монтирования ([`Volume::unsynced`]).
    pub(crate) changes: u64,
    /// Барьеры делает владелец ([`Volume::set_tended`]).
    pub(crate) tended: bool,
    /// Последней операции не хватило кольца, а не места на томе: по
    /// частям она пройдёт.
    pub(crate) ring_short: bool,
    /// Последней операции не хватило места потому, что остальное — доля
    /// истории: ни checkpoint, ни вытеснение тут не помогут.
    pub(crate) share_short: bool,
    /// Файлы без имени, чьи блоки ещё не свободны ([`KIND_DYING`]).
    pub(crate) dying: Vec<u64>,
    /// Файлы, которые правят, не закрывая: номер прошлой версии и время,
    /// когда решали, нужна ли новая ([`crate::versions`]).
    pub(crate) sessions: alloc::collections::BTreeMap<u64, (u32, u64)>,
    /// Правила истории: объект → сохранять ли ([`crate::history`]).
    pub(crate) rules: alloc::collections::BTreeMap<u64, bool>,
    pub(crate) aging: Aging,
    /// Возраст тома и место истории, вместе с незафиксированным.
    pub(crate) ledger: Ledger,
    /// Сколько раз прежнее содержимое не сохранилось: история испорчена.
    pub unkept: u64,
    /// Записей в голове и узлах карты файла (меньше предела — для тестов).
    #[doc(hidden)]
    pub map_limits: MapLimits,
    /// Байт в узле дерева истории (меньше — для тестов).
    #[doc(hidden)]
    pub kv_room: usize,
    /// Кеш разобранных голов (план №12), LRU по ёмкости
    /// [`HEAD_CACHE_MAX`]: запись таблицы, по которой голова загружена, и
    /// сама голова. Другая запись таблицы — другая голова; новый образ
    /// блока (`put_block`) уносит головы из него, откат — все.
    pub(crate) heads: Vec<(ObjEntry, Arc<HeadRef>)>,
    pub(crate) groups: Groups,
    /// Карты листьев больших каталогов ([`crate::dirmap`]).
    pub(crate) dirs: DirMaps,
    /// Записи, которые ждут в памяти (§4.8; `crate::pending`), сколько в
    /// них байт и сколько места им обещано.
    pub(crate) pending: alloc::collections::BTreeMap<u64, Pending>,
    pub(crate) pending_bytes: usize,
    pub(crate) owed: Owed,
    /// Файлы, у которых есть байты только в памяти, и когда появились
    /// первые из них.
    pub(crate) fresh: alloc::collections::BTreeSet<u64>,
    pub(crate) fresh_born: u64,
    /// Файлы, чьи байты лежат в кольце, а не на своих местах.
    pub(crate) logged: alloc::collections::BTreeSet<u64>,
    /// [`crate::pending::LOGGED_MAX`] (другой — для тестов и замеров).
    #[doc(hidden)]
    pub logged_max: usize,
    /// Ждущее уходит на диск: фиксировать ещё рано.
    pub(crate) settling: bool,
    /// Файлы, чьё ждущее пропало (карту нельзя прочесть), а спросить о них
    /// ещё не спросили, и сколько таких случаев было всего.
    pub(crate) lost: alloc::collections::BTreeMap<u64, HlfsError>,
    pub losses: u64,
    /// Сколько раз принятые байты пропали и файл снова читается прежним, кому
    /// бы ни досталась ошибка: карта испорчена или группа не удалась.
    pub dropped: u64,
    /// Сколько раз обещанного места не хватило: фиксация прошла раньше
    /// ждущего или checkpoint отказал, чтобы не потерять байты в кольце.
    pub unordered: u64,
    /// Термовый индекс (0.4, §13; `crate::index`): всегда точен в
    /// памяти, зеркало на носителе догоняет на барьерах.
    pub index: TermIndex,
    /// Обратные шаги хуков индекса открытой группы (откат —
    /// `index_rollback`, §13).
    pub(crate) index_undo: Vec<crate::index::IndexUndo>,
    /// Объект-зеркало непригоден (записи нет или голова не читается) —
    /// `index_flush` пересоздаст его перед записью (ремонт, §13).
    pub(crate) index_repair: bool,
}

/// Выбрать валидную копию с наибольшим поколением и вернуть её LBA.
fn read_best_sb<D: BlockDevice>(dev: &mut D, volume_hint: u64) -> HlfsResult<(Superblock, u64)> {
    let mut buf = [0u8; BLK];
    let (mut best, primary_io_error) = match dev.read_block(0, &mut buf) {
        Ok(()) => (Superblock::parse(&buf).ok().map(|sb| (sb, 0)), None),
        Err(err) => (None, Some(err)),
    };
    // Если A недоступен, при первом чтении берём размер устройства, при
    // повторном уже знаем геометрию тома до воспроизведения журнала.
    let vol = best.as_ref().map_or(volume_hint, |(sb, _)| sb.vol_blocks);
    if vol != 0 {
        let (_, c_lba, b_lba) = Superblock::copies(vol);
        for lba in [c_lba, b_lba] {
            if lba == 0 || lba >= dev.nblocks() || dev.read_block(lba, &mut buf).is_err() {
                continue;
            }
            if let Ok(sb) = Superblock::parse(&buf) {
                if best.as_ref().is_none_or(|(current, _)| sb.generation > current.generation) {
                    best = Some((sb, lba));
                }
            }
        }
    }
    best.ok_or_else(|| {
        primary_io_error.unwrap_or_else(|| HlfsError::Corrupt("нет валидного суперблока".into()))
    })
}

impl<D: BlockDevice> Volume<D> {
    /// Монтирование (§8.3): три копии суперблока, наибольшее поколение,
    /// проверка incompat (§2.3), журнал (§4.9), таблица объектов, деревья
    /// аллокатора (§4.8). Ничего не пишет: доигранное ждёт в памяти
    /// обычного checkpoint, а том без единой записи не меняется.
    pub fn mount(mut dev: D) -> HlfsResult<Volume<D>> {
        let device_blocks = dev.nblocks();
        let (mut sb, best_at) = read_best_sb(&mut dev, device_blocks)?;
        if sb.incompat & !INCOMPAT_KNOWN != 0 {
            return Err(HlfsError::Unsupported(
                "incompat-флаги (COMPRESSION/DEDUP/ENC/COPIES/PARITY — не реализованы)",
            ));
        }
        if sb.vol_blocks > device_blocks {
            return Err(HlfsError::Corrupt(alloc::format!(
                "том {} блоков > устройства {}",
                sb.vol_blocks, device_blocks
            )));
        }
        let (_, c_lba, _) = Superblock::copies(sb.vol_blocks);
        // Продолжаем круговерть с копии, следующей за смонтированной.
        let sb_rot = match best_at {
            0 => 1,
            l if l == c_lba => 2,
            _ => 0,
        };
        let replayed = if sb.incompat & INCOMPAT_LOG != 0 {
            Log::replay(&mut dev, &sb)?
        } else {
            crate::legacy::replay(&mut dev, &mut sb)?
        };
        sb.oid_next = replayed.oid_next.unwrap_or(sb.oid_next);
        sb.obj_root = replayed.obj_root.unwrap_or(sb.obj_root);
        let ledger = replayed.ledger.unwrap_or(sb.ledger);
        let mut meta = MetaView { dev: &mut dev, cache: &replayed.log.cache };
        let (mut table, mut objs) = Table::load(&mut meta, &sb)?;
        let mut alloc = Allocator::load(&mut meta, &sb)?;
        for r in replayed.records {
            match r {
                Record::Object(e) => {
                    table.touch(e.oid);
                    put_object(&mut objs, e.oid, Some(e));
                }
                Record::Gone(oid) => {
                    table.touch(oid);
                    put_object(&mut objs, oid, None);
                }
                Record::Taken { lba, n } => alloc.take(lba, n)?,
                Record::Freed { lba, n } => alloc.hold(lba, n),
                Record::Group { lba, live } => alloc.set_group(lba, (live > 0).then_some(live.into())),
                // Образы, байты файлов и книгу журнал отдал отдельно.
                Record::Image(_) | Record::Bytes { .. } | Record::Settled(_) | Record::Ledger(_) => {}
            }
        }
        let mount_count = sb.mount_count.wrapping_add(1);
        // Правки после последнего checkpoint: зеркало индекса о них не
        // знает, что бы ни говорил суперблок.
        let replayed_changes = !replayed.log.cache.is_empty() || replayed.log.used() > 0;
        let dying = objs.iter().filter(|e| e.kind == KIND_DYING as u8 || e.dropping).map(|e| e.oid).collect();
        let mut vol = Volume {
            dev,
            sb,
            objs,
            log: replayed.log,
            table,
            log_damaged: replayed.damaged,
            alloc,
            sb_rot,
            mount_count,
            wall_ns: 0,
            poisoned: false,
            stage: Stage::default(),
            grouped: false,
            changes: 0,
            tended: false,
            ring_short: false,
            share_short: false,
            dying,
            sessions: Default::default(),
            rules: Default::default(),
            aging: Aging::default(),
            ledger,
            unkept: 0,
            map_limits: MapLimits::default(),
            kv_room: crate::format::kv::KV_ROOM,
            heads: Vec::new(),
            groups: Groups::default(),
            dirs: DirMaps::default(),
            pending: alloc::collections::BTreeMap::new(),
            pending_bytes: 0,
            owed: Owed::default(),
            fresh: Default::default(),
            fresh_born: 0,
            logged: Default::default(),
            logged_max: crate::pending::LOGGED_MAX,
            settling: false,
            lost: alloc::collections::BTreeMap::new(),
            losses: 0,
            dropped: 0,
            unordered: 0,
            index: TermIndex::new(),
            index_undo: Vec::new(),
            index_repair: false,
        };
        vol.load_rules()?;
        vol.index = vol.index_load(replayed_changes);
        for (oid, logged) in replayed.bytes {
            vol.recall(oid, logged)?;
        }
        Ok(vol)
    }

    /// The device back: everything written is in the journal, nothing more
    /// is done (a mount replays it). [`Volume::commit`] first for a clean
    /// unmount.
    pub fn into_device(mut self) -> D {
        let _ = self.sync();
        self.dev
    }

    pub fn root_oid(&self) -> u64 {
        self.sb.root_oid
    }

    /// Снимок таблицы объектов (для fsck/утилит).
    pub fn obj_table(&self) -> &[ObjEntry] {
        &self.objs
    }

    /// Голова объекта, какая она на диске: ждущего в ней нет (fsck/утилиты).
    pub fn head_of(&mut self, oid: u64) -> HlfsResult<HeadRef> {
        let oe = self.entry_of(oid)?;
        Ok(HeadRef::clone(&*self.load_head(&oe)?))
    }

    /// Экстенты объекта, какие они на диске (fsck/утилиты).
    pub fn extents_of(&mut self, oid: u64) -> HlfsResult<Vec<Extent>> {
        let oe = self.entry_of(oid)?;
        let hr = self.load_head(&oe)?;
        let map = hr.map();
        Ok(self.extents_in(&map, 0, map.pages)?.extents.into_iter().map(|(_, e)| e).collect())
    }

    /// The object's position in the table. `objs` is sorted by OID at
    /// every moment (the load checks it, every edit keeps it), so the
    /// lookup is a binary search — it was a linear scan on every stat,
    /// read and lookup (2026-12-09).
    pub(crate) fn obj_index(&self, oid: u64) -> Option<usize> {
        self.objs.binary_search_by_key(&oid, |e| e.oid).ok()
    }

    pub(crate) fn entry_of(&self, oid: u64) -> HlfsResult<ObjEntry> {
        self.obj_index(oid)
            .map(|i| self.objs[i].clone())
            .filter(|e| e.kind != KIND_DYING as u8)
            .ok_or(HlfsError::Noent)
    }

    /// Загрузка головы по записи таблицы: различение полной/мини по магии
    /// блока, самоссылки, OID, gen (§4.3). Попадание в кеш — без
    /// обращения к носителю (план №12): READDIR/lookup/stat по уже
    /// читанным объектам не ходят на диск.
    pub(crate) fn load_head(&mut self, oe: &ObjEntry) -> HlfsResult<Arc<HeadRef>> {
        if let Some(at) = self.heads.iter().position(|(at, _)| at == oe) {
            // Недавняя — в конце.
            self.heads[at..].rotate_left(1);
            return Ok(self.heads[self.heads.len() - 1].1.clone());
        }
        let hr = Arc::new(self.load_head_uncached(oe)?);
        if self.heads.len() >= HEAD_CACHE_MAX {
            self.heads.remove(0);
        }
        self.heads.push((oe.clone(), hr.clone()));
        Ok(hr)
    }

    fn load_head_uncached(&mut self, oe: &ObjEntry) -> HlfsResult<HeadRef> {
        let block_lba = oe.lba;
        let mut buf = [0u8; BLK];
        self.read_meta(block_lba, &mut buf)?;
        let magic = crate::format::get_u32(&buf, 0);
        match magic {
            MAGIC_HLH1 => {
                if oe.slot != 0 {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "obj {}: full head with slot bits",
                        oe.oid
                    )));
                }
                let h = Head::parse(&buf, block_lba, oe.oid)?;
                if h.gen != oe.gen {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "obj {}: head gen {} != table gen {}",
                        oe.oid, h.gen, oe.gen
                    )));
                }
                if oe.kind != KIND_DYING as u8 && h.kind as u8 != oe.kind {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "obj {}: head kind != table kind",
                        oe.oid
                    )));
                }
                let crooked = h.crooked.iter().flat_map(|e| e.in_pages(h.cap));
                h.extents.iter().copied().chain(crooked).try_for_each(|e| e.validate(self.sb.vol_blocks))?;
                Ok(HeadRef::Full(h))
            }
            MAGIC_HLP1 => {
                let blk = Hlp1Block::parse(&buf, block_lba)?;
                let slot = oe.slot;
                if blk.bitmap & (1 << slot) == 0 {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "obj {}: slot {slot} not marked in HLP1 bitmap",
                        oe.oid
                    )));
                }
                let base = crate::format::head::HLP1_HDR + slot as usize * crate::format::head::MINI_SLOT;
                let mut sbuf = [0u8; crate::format::head::MINI_SLOT];
                sbuf.copy_from_slice(&buf[base..base + crate::format::head::MINI_SLOT]);
                let m = MiniHead::parse_slot(&sbuf, block_lba, slot, oe.oid)?;
                if m.gen != oe.gen {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "obj {}: mini gen mismatch",
                        oe.oid
                    )));
                }
                if m.kind as u8 != oe.kind {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "obj {}: mini kind mismatch",
                        oe.oid
                    )));
                }
                m.extents.iter().try_for_each(|e| e.validate(self.sb.vol_blocks))?;
                Ok(HeadRef::Mini(m))
            }
            _ => Err(HlfsError::Corrupt(alloc::format!(
                "obj {}: head block @{block_lba} has unknown magic {magic:#x}",
                oe.oid
            ))),
        }
    }

    /// `stat` (§5) вместе с ждущими записями: размер — с ними, `pending` —
    /// сколько их (версия меняется с каждой).
    pub fn stat(&mut self, oid: u64) -> HlfsResult<StatOut> {
        let mut st = self.stat_stored(oid)?;
        if let Some(p) = self.pending.get(&oid) {
            (st.size, st.mtime, st.pending) = (p.size, p.time, p.writes);
        }
        Ok(st)
    }

    /// `stat` того, что на диске.
    pub(crate) fn stat_stored(&mut self, oid: u64) -> HlfsResult<StatOut> {
        let oe = self.entry_of(oid)?;
        let hr = self.load_head(&oe)?;
        let head_lba = oe.lba;
        Ok(StatOut {
            oid,
            gen: hr.gen(),
            kind: hr.kind() as u8,
            size: hr.size(),
            mtime: match &*hr {
                HeadRef::Full(h) => h.mtime,
                HeadRef::Mini(m) => m.mtime,
            },
            ctime: match &*hr {
                HeadRef::Full(h) => h.ctime,
                HeadRef::Mini(m) => m.ctime,
            },
            ver_cur: hr.ver_base().saturating_add(hr.ver_cur()),
            ident: match &*hr {
                HeadRef::Full(h) if h.ident.iter().any(|&b| b != 0) => Some(h.ident),
                _ => None,
            },
            head_lba,
            pending: 0,
        })
    }

    /// Записи каталога (§4.7): resident или цепочка HLD1.
    pub fn readdir(&mut self, oid: u64) -> HlfsResult<Vec<DirEntryRec>> {
        self.entries_of(&self.entry_of(oid)?)
    }

    /// Записи каталога, у которого может уже не быть имени.
    pub(crate) fn entries_of(&mut self, oe: &ObjEntry) -> HlfsResult<Vec<DirEntryRec>> {
        let mut entries = Vec::new();
        self.visit_dir(oe, |entry| entries.push(entry.into_owned()))?;
        Ok(entries)
    }

    /// The entry count less the entries named `skip` (a server's
    /// reserved names — srv-fs hides its `.forks` homes).
    pub fn dir_entry_count_excluding(&mut self, oid: u64, skip: &[u8]) -> HlfsResult<u64> {
        let mut count = 0;
        self.visit_dir(&self.entry_of(oid)?, |entry| count += u64::from(entry.name != skip))?;
        Ok(count)
    }

    /// Число записей проверенного каталога.
    pub fn dir_entry_count(&mut self, oid: u64) -> HlfsResult<u64> {
        let mut count = 0;
        self.visit_dir(&self.entry_of(oid)?, |_| count += 1)?;
        Ok(count)
    }

    pub(crate) fn visit_dir(&mut self, oe: &ObjEntry, mut visit: impl FnMut(DirEntryRef<'_>)) -> HlfsResult<()> {
        let hr = self.load_head(oe)?;
        if hr.kind() != KIND_DIR {
            return Err(HlfsError::NotDir);
        }
        // Мини-голова каталога всегда пуста (§4.3).
        let HeadRef::Full(head) = &*hr else {
            return Ok(());
        };
        if head.flags & HEAD_RESIDENT != 0 {
            return visit_resident(&head.resident, visit);
        }
        self.walk_leaves(head, |_, entry| visit(entry)).map(|_| ())
    }

    /// Обойти цепочку листьев каталога, проверяя каждый; `visit` получает
    /// и номер листа.
    pub(crate) fn walk_leaves(
        &mut self,
        head: &Head,
        mut visit: impl FnMut(usize, DirEntryRef<'_>),
    ) -> HlfsResult<Vec<LeafRef>> {
        let mut leaves = Vec::new();
        let mut buf = [0u8; BLK];
        let mut lba = head.ext_tree;
        while lba != 0 {
            if lba >= self.sb.vol_blocks || leaves.len() > 4096 {
                return Err(HlfsError::Corrupt(alloc::format!("HLD1 {lba}: цепочка каталога {}", head.oid)));
            }
            self.read_meta(lba, &mut buf)?;
            let (mut first, mut used) = (None, 0);
            let next = Hld1Leaf::visit(&buf, lba, |entry| {
                first.get_or_insert(entry.hash);
                used += entry.packed_len() as u32;
                visit(leaves.len(), entry);
            })?;
            leaves.push(LeafRef { lba, first: first.unwrap_or(0), used });
            lba = next;
        }
        Ok(leaves)
    }

    /// `lookup(dir, имя)` (§5). Имён с `;` в каталоге не бывает: состояние
    /// `имя;12` ищет тот, кто спрашивает ([`Volume::which`]).
    pub fn lookup(&mut self, dir_oid: u64, name: &[u8]) -> HlfsResult<ObjEntry> {
        if name.contains(&b';') {
            return Err(HlfsError::Noent);
        }
        DirEntryRec::validate_name(name)?;
        let oe = self.entry_of(dir_oid)?;
        let hr = self.load_head(&oe)?;
        if hr.kind() != KIND_DIR {
            return Err(HlfsError::NotDir);
        }
        let found = match &*hr {
            HeadRef::Full(head) => self.find_entry(head, name)?,
            HeadRef::Mini(_) => None,
        };
        self.entry_of(found.ok_or(HlfsError::Noent)?)
    }

    /// OID под этим именем. Первый поиск проверяет каталог целиком, включая
    /// листья после найденного; следующие — лист, который читают.
    fn find_entry(&mut self, head: &Head, name: &[u8]) -> HlfsResult<Option<u64>> {
        let mut found = None;
        if head.flags & HEAD_RESIDENT != 0 {
            visit_resident(&head.resident, |entry| {
                if found.is_none() && entry.name == name {
                    found = Some(entry.oid);
                }
            })?;
            return Ok(found);
        }
        if let Some(map) = self.dirs.take(head.oid) {
            if let Some(found) = self.find_by_map(&map, name)? {
                self.dirs.put(head.oid, map);
                return Ok(found);
            }
        }
        let mut order = Order::new(self.sb.uuid);
        let map = self.walk_leaves(head, |_, entry| {
            order.see(&entry);
            if found.is_none() && entry.name == name {
                found = Some(entry.oid);
            }
        })?;
        if order.holds(&map) {
            self.dirs.put(head.oid, map);
        }
        Ok(found)
    }

    /// Поиск по карте; `None` — лист не тот, что в ней: верить ей нельзя.
    fn find_by_map(&mut self, map: &[LeafRef], name: &[u8]) -> HlfsResult<Option<Option<u64>>> {
        let mut buf = [0u8; BLK];
        for at in dirmap::span(map, siphash13(&self.sb.uuid, name)) {
            self.read_meta(map[at].lba, &mut buf)?;
            let (mut first, mut found) = (None, None);
            let next = Hld1Leaf::visit(&buf, map[at].lba, |entry| {
                first.get_or_insert(entry.hash);
                if found.is_none() && entry.name == name {
                    found = Some(entry.oid);
                }
            })?;
            if first != Some(map[at].first) || next != map.get(at + 1).map_or(0, |l| l.lba) {
                return Ok(None);
            }
            if found.is_some() {
                return Ok(Some(found));
            }
        }
        Ok(Some(None))
    }

    /// Разбор пути `/a/b/c`.
    pub fn resolve_path(&mut self, path: &str) -> HlfsResult<ObjEntry> {
        let bytes = path.as_bytes();
        if bytes.first() == Some(&b'/') {
            // абсолютный путь — от корня
        } else if bytes.is_empty() {
            return Err(HlfsError::Inval("empty path".into()));
        }
        let mut cur = self.root_oid();
        let mut oe = self.entry_of(cur)?;
        for seg in path.split('/') {
            if seg.is_empty() {
                continue;
            }
            if oe.kind != KIND_DIR as u8 {
                return Err(HlfsError::NotDir);
            }
            cur = {
                let e = self.lookup(oe.oid, seg.as_bytes())?;
                e.oid
            };
            oe = self.entry_of(cur)?;
        }
        Ok(oe)
    }

    /// Чтение файла в буфер (§5). Гранулярность ошибки — страница (ФТ-11).
    /// Видит и ждущие записи (`crate::pending`).
    pub fn read(&mut self, oid: u64, off: u64, out: &mut [u8]) -> HlfsResult<()> {
        if self.read_pending(oid, off, out)? {
            return Ok(());
        }
        self.read_stored(oid, off, out)
    }

    /// Чтение того, что на диске.
    pub(crate) fn read_stored(&mut self, oid: u64, off: u64, out: &mut [u8]) -> HlfsResult<()> {
        let oe = self.entry_of(oid)?;
        let hr = self.load_head(&oe)?;
        if hr.kind() != KIND_FILE {
            return Err(HlfsError::IsDir);
        }
        let size = hr.size();
        if off > size || (out.len() as u64) > size - off {
            return Err(HlfsError::Range);
        }
        if out.is_empty() {
            return Ok(());
        }
        match &*hr {
            HeadRef::Full(h) => self.read_head(h, off, out),
            HeadRef::Mini(_) => self.read_map(&hr.map(), off, out),
        }
    }

    /// Байты файла по голове в руках: весь диапазон — внутри файла.
    pub(crate) fn read_head(&mut self, h: &Head, off: u64, out: &mut [u8]) -> HlfsResult<()> {
        if h.flags & HEAD_RESIDENT != 0 {
            out.copy_from_slice(&h.resident[off as usize..off as usize + out.len()]);
            return Ok(());
        }
        if !h.crooked.is_empty() {
            return self.read_crooked(h, off, out);
        }
        self.read_map(&h.map(), off, out)
    }

    /// Чтение в свежий Vec (удобнее для утилит).
    pub fn read_to_vec(&mut self, oid: u64, off: u64, len: u64) -> HlfsResult<Vec<u8>> {
        let mut v = alloc::vec![0u8; len as usize];
        self.read(oid, off, &mut v)?;
        Ok(v)
    }

    /// Полная проверка целостности файла (scrub одной страницы нет, но для
    /// утилит): все страницы payload по всем экстентам. Ничего не пишет;
    /// страница, поверх которой ждёт новая, никому не видна — и не порча.
    pub fn verify_file(&mut self, oid: u64) -> HlfsResult<VerifyReport> {
        let oe = self.entry_of(oid)?;
        let hr = self.load_head(&oe)?;
        if hr.kind() != KIND_FILE {
            return Err(HlfsError::IsDir);
        }
        let mut rep = VerifyReport { pages_ok: 0, pages_bad: Vec::new() };
        let mut check = |v: &mut Self, at: Option<u64>, e: &Extent| -> HlfsResult<()> {
            let mut bad = v.check_pages(oid, at, e)?;
            if let Place::Group { at: place, .. } = e.place {
                rep.pages_ok += u64::from(e.pages) - bad.len() as u64;
                if let (Some(page), Some(p)) = (at, v.pending.get(&oid)) {
                    bad.retain(|(lba, _)| !p.holds(page + lba - place));
                }
            }
            rep.pages_bad.extend(bad);
            Ok(())
        };
        if let HeadRef::Full(h) = &*hr {
            for e in h.crooked.iter().flat_map(|e| e.in_pages(h.cap)) {
                check(self, None, &e)?;
            }
            if !h.crooked.is_empty() {
                return Ok(rep);
            }
        }
        let map = hr.map();
        self.each_extent(&map, |v, at, e| check(v, Some(at), e))?;
        Ok(rep)
    }
}
