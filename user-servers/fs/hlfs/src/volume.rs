//! Смонтированный том: таблица объектов, головы, путь чтения.
//! §5: `read` находит экстент, читает страницы, проверяет per-page CRC
//! (ФТ-11: повреждённая страница → E_CORRUPT с диапазоном, остальные
//! страницы читаемы). `HOLE`/`UNWRITTEN` — нули без обращения к диску.

use crate::allocator::Allocator;
use crate::block::BlockDevice;
use crate::consts::*;
use crate::dirmap::{self, DirMaps, LeafRef};
use crate::err::{HlfsError, HlfsResult};
use crate::format::cluster::{page_crc_of, Group as DiskGroup};
use crate::format::dir::{visit_resident, DirEntryRec, DirEntryRef, Hld1Leaf};
use crate::format::head::{Extent, Head, Hlp1Block, MiniHead};
use crate::format::log::Record;
use crate::format::objects::ObjEntry;
use crate::format::superblock::Superblock;
use crate::index::TermIndex;
use crate::log::{Log, MetaView};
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
    fn size(&self) -> u64 {
        match self {
            HeadRef::Full(h) => h.size,
            HeadRef::Mini(m) => m.size,
        }
    }
    fn cap(&self) -> u32 {
        match self {
            HeadRef::Full(h) => h.cap,
            HeadRef::Mini(m) => m.cap,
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
    pub ver_cur: u32,
    pub ident: Option<[u8; 32]>, // None = не зафиксировано
    pub head_lba: u64,
    /// Дописываний в хвосте с его последнего сброса (0 — хвоста нет).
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
    /// Кеш разобранных голов (план №12), LRU по ёмкости
    /// [`HEAD_CACHE_MAX`]: запись таблицы, по которой голова загружена, и
    /// сама голова. Другая запись таблицы — другая голова; новый образ
    /// блока (`put_block`) уносит головы из него, откат — все.
    pub(crate) heads: Vec<(ObjEntry, Arc<HeadRef>)>,
    /// Карты листьев больших каталогов ([`crate::dirmap`]).
    pub(crate) dirs: DirMaps,
    /// Хвосты дописывания (спецификация 0.3, §4.8; `crate::tail`).
    pub(crate) tails: alloc::collections::BTreeMap<u64, crate::tail::Tail>,
    /// Байт во всех хвостах.
    pub(crate) tail_bytes: usize,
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
        if sb.incompat & !INCOMPAT_LOG != 0 {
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
                Record::Image(_) => {}
            }
        }
        let mount_count = sb.mount_count.wrapping_add(1);
        // Правки после последнего checkpoint: зеркало индекса о них не
        // знает, что бы ни говорил суперблок.
        let replayed_changes = !replayed.log.cache.is_empty() || replayed.log.used() > 0;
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
            heads: Vec::new(),
            dirs: DirMaps::default(),
            tails: alloc::collections::BTreeMap::new(),
            tail_bytes: 0,
            index: TermIndex::new(),
            index_undo: Vec::new(),
            index_repair: false,
        };
        vol.index = vol.index_load(replayed_changes);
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

    /// Голова объекта (fsck/утилиты).
    pub fn head_of(&mut self, oid: u64) -> HlfsResult<HeadRef> {
        self.settle(oid)?;
        let oe = self.entry_of(oid)?;
        Ok(HeadRef::clone(&*self.load_head(&oe)?))
    }

    /// Экстенты объекта (fsck/утилиты).
    pub fn extents_of(&mut self, oid: u64) -> HlfsResult<Vec<Extent>> {
        self.settle(oid)?;
        let oe = self.entry_of(oid)?;
        let hr = self.load_head(&oe)?;
        Ok(match &*hr {
            HeadRef::Full(h) => h.extents.clone(),
            HeadRef::Mini(m) => m.extents.clone(),
        })
    }

    /// Блоков под экстентом: заголовок группы + страницы (fsck).
    pub fn extent_blocks_pub(ext: &Extent, cap: u64) -> u64 {
        let mut pages = 0u64;
        for i in 0..ext.count as u64 {
            pages += div_ceil(ext.cluster_len(i, cap), BLK as u64);
        }
        1 + pages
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
                if h.kind as u8 != oe.kind {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "obj {}: head kind != table kind",
                        oe.oid
                    )));
                }
                for e in &h.extents {
                    e.validate(h.cap as u64, self.sb.vol_blocks)?;
                }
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
                for e in &m.extents {
                    e.validate(m.cap as u64, self.sb.vol_blocks)?;
                }
                Ok(HeadRef::Mini(m))
            }
            _ => Err(HlfsError::Corrupt(alloc::format!(
                "obj {}: head block @{block_lba} has unknown magic {magic:#x}",
                oe.oid
            ))),
        }
    }

    /// `stat` (§5) с учётом хвоста дописывания: размер — до его конца,
    /// `pending` — дописываний в нём (версия меняется с каждым).
    pub fn stat(&mut self, oid: u64) -> HlfsResult<StatOut> {
        let mut st = self.stat_stored(oid)?;
        if let Some(end) = self.tail_end(oid) {
            st.size = end;
            st.pending = self.tail_appends(oid);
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
            ver_cur: match &*hr {
                HeadRef::Full(h) => h.ver_cur,
                HeadRef::Mini(m) => m.ver_cur,
            },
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
        let mut entries = Vec::new();
        self.visit_dir(oid, |entry| entries.push(entry.into_owned()))?;
        Ok(entries)
    }

    /// The entry count less the entries named `skip` (a server's
    /// reserved names — srv-fs hides its `.forks` homes).
    pub fn dir_entry_count_excluding(&mut self, oid: u64, skip: &[u8]) -> HlfsResult<u64> {
        let mut count = 0;
        self.visit_dir(oid, |entry| count += u64::from(entry.name != skip))?;
        Ok(count)
    }

    /// Число записей проверенного каталога.
    pub fn dir_entry_count(&mut self, oid: u64) -> HlfsResult<u64> {
        let mut count = 0;
        self.visit_dir(oid, |_| count += 1)?;
        Ok(count)
    }

    fn visit_dir(
        &mut self,
        oid: u64,
        mut visit: impl FnMut(DirEntryRef<'_>),
    ) -> HlfsResult<()> {
        let oe = self.entry_of(oid)?;
        let hr = self.load_head(&oe)?;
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

    /// `lookup(dir, имя)` (§5). Грамматика `имя;версия` — M3 (ЗВ-4).
    pub fn lookup(&mut self, dir_oid: u64, name: &[u8]) -> HlfsResult<ObjEntry> {
        if name.iter().any(|&b| b == b';') {
            return Err(HlfsError::Unsupported("version grammar (M3)"));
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
    /// С учётом хвоста дописывания (`crate::tail`).
    pub fn read(&mut self, oid: u64, off: u64, out: &mut [u8]) -> HlfsResult<()> {
        if self.read_with_tail(oid, off, out)? {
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
            HeadRef::Full(h) if h.flags & HEAD_RESIDENT != 0 => {
                out.copy_from_slice(&h.resident[off as usize..off as usize + out.len()]);
                Ok(())
            }
            _ => self.read_extents(&hr, off, out),
        }
    }

    /// Чтение в свежий Vec (удобнее для утилит).
    pub fn read_to_vec(&mut self, oid: u64, off: u64, len: u64) -> HlfsResult<Vec<u8>> {
        let mut v = alloc::vec![0u8; len as usize];
        self.read(oid, off, &mut v)?;
        Ok(v)
    }

    pub(crate) fn read_extents(&mut self, hr: &HeadRef, off: u64, out: &mut [u8]) -> HlfsResult<()> {
        let cap = hr.cap() as u64;
        let extents: &[Extent] = match hr {
            HeadRef::Full(h) => &h.extents,
            HeadRef::Mini(m) => &m.extents,
        };
        // Материализация logical_off накоплением (§4.3) + сверка с size.
        let mut starts = Vec::with_capacity(extents.len());
        let mut acc = 0u64;
        for e in extents {
            starts.push((acc, e));
            acc += e.byte_len(cap);
        }
        let total = match hr {
            HeadRef::Full(h) => h.size,
            HeadRef::Mini(m) => m.size,
        };
        if acc != total {
            return Err(HlfsError::Corrupt(alloc::format!(
                "extents cover {acc} bytes, size says {total}"
            )));
        }

        let mut pos = off;
        let mut done = 0usize;
        while done < out.len() {
            let (start, ext) = starts
                .iter()
                .find(|(s, e)| pos >= *s && pos < *s + e.byte_len(cap))
                .ok_or(HlfsError::Corrupt(alloc::format!("no extent covers {pos}")))?;
            let start = *start;
            if ext.flags & (EXT_HOLE | EXT_UNWRITTEN) != 0 {
                // Нули без обращения к диску (§5).
                let run = (ext.byte_len(cap) - (pos - start)).min((out.len() - done) as u64);
                for i in 0..run as usize {
                    out[done + i] = 0;
                }
                done += run as usize;
                pos += run;
                continue;
            }
            if ext.flags & EXT_REMOTE != 0 {
                return Err(HlfsError::Unresolved); // M5: hlfs-fetch
            }
            if ext.flags & EXT_GROUPED == 0 {
                return Err(HlfsError::Unsupported("HLC1 data clusters (M4/M5)"));
            }
            self.read_grouped(hr.oid(), ext, cap, start, &mut pos, out, &mut done)?;
        }
        Ok(())
    }

    /// Чтение из группы HLG1: постранично, с проверкой per-page CRC.
    /// `pos` двигается синхронно с `done` (мультиэкстентные файлы, M2).
    fn read_grouped(
        &mut self,
        oid: u64,
        ext: &Extent,
        cap: u64,
        ext_start: u64,
        pos: &mut u64,
        out: &mut [u8],
        done: &mut usize,
    ) -> HlfsResult<()> {
        let mut buf = [0u8; BLK];
        self.dev.read_block(ext.lba, &mut buf)?;
        let group = DiskGroup::parse(&buf, ext.lba, oid)?;
        if group.entries.len() != ext.count as usize {
            return Err(HlfsError::Corrupt(alloc::format!(
                "group @{}: {} entries != extent count {}",
                ext.lba,
                group.entries.len(),
                ext.count
            )));
        }

        let mut local = *pos - ext_start;
        while *done < out.len() && local < ext.byte_len(cap) {
            let cidx = (local / cap) as usize;
            let coff = local % cap;
            let entry = group
                .entries
                .get(cidx)
                .ok_or_else(|| HlfsError::Corrupt(alloc::format!("cluster {cidx} missing")))?;
            // Самоописуемость: logical_off записи обязан совпадать (§4.4).
            let expect_off = ext_start + cidx as u64 * cap;
            if entry.logical_off != expect_off {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "group entry {cidx}: logical_off {} != {expect_off}",
                    entry.logical_off
                )));
            }
            let clen = ext.cluster_len(cidx as u64, cap);
            if entry.len as u64 != clen {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "group entry {cidx}: len {} != {clen}",
                    entry.len
                )));
            }
            // Страница внутри кластера; глобальный индекс — со сдвигом группы.
            let page_in_c = coff / BLK as u64;
            let off_in_page = coff % BLK as u64;
            let plen = (clen - page_in_c * BLK as u64).min(BLK as u64);
            let avail = plen - off_in_page;
            let n = avail.min((out.len() - *done) as u64);
            let global_page = group.pages_before(cidx) + page_in_c;

            let lba = group.payload_lba + global_page;
            self.dev.read_block(lba, &mut buf)?;
            let want = group.page_crc(global_page)?;
            let have = page_crc_of(&buf, plen as usize);
            if have != want {
                let byte0 = ext_start + cidx as u64 * cap + page_in_c * BLK as u64 + off_in_page;
                return Err(HlfsError::Corrupt(alloc::format!(
                    "page @{lba}: CRC mismatch — байты {byte0}..{} повреждены (остальные страницы кластера читаемы)",
                    byte0 + n
                )));
            }
            out[*done..*done + n as usize].copy_from_slice(&buf[off_in_page as usize..(off_in_page + n) as usize]);
            *done += n as usize;
            local += n;
            *pos += n;
        }
        Ok(())
    }

    /// Полная проверка целостности файла (scrub одной страницы нет, но для
    /// утилит): все страницы payload по всем экстентам.
    pub fn verify_file(&mut self, oid: u64) -> HlfsResult<VerifyReport> {
        self.settle(oid)?;
        let oe = self.entry_of(oid)?;
        let hr = self.load_head(&oe)?;
        if hr.kind() != KIND_FILE {
            return Err(HlfsError::IsDir);
        }
        let mut rep = VerifyReport {
            pages_ok: 0,
            pages_bad: Vec::new(),
        };
        let cap = hr.cap() as u64;
        let extents: &[Extent] = match &*hr {
            HeadRef::Full(h) => &h.extents,
            HeadRef::Mini(m) => &m.extents,
        };
        let mut buf = [0u8; BLK];
        for ext in extents {
            if ext.flags & (EXT_HOLE | EXT_UNWRITTEN) != 0 {
                continue; // не читается с диска
            }
            if ext.flags & EXT_REMOTE != 0 {
                continue; // восстановимо из сети; не проверяем локально
            }
            if ext.flags & EXT_GROUPED == 0 {
                return Err(HlfsError::Unsupported("HLC1 (M4/M5)"));
            }
            self.dev.read_block(ext.lba, &mut buf)?;
            let group = DiskGroup::parse(&buf, ext.lba, 0)?;
            let mut page = 0u64;
            for cidx in 0..group.entries.len() {
                let clen = ext.cluster_len(cidx as u64, cap);
                let pages = crate::consts::div_ceil(clen, BLK as u64);
                for p in 0..pages {
                    let plen = (clen - p * BLK as u64).min(BLK as u64);
                    let lba = group.payload_lba + page;
                    self.dev.read_block(lba, &mut buf)?;
                    let have = page_crc_of(&buf, plen as usize);
                    if have == group.page_crc(page)? {
                        rep.pages_ok += 1;
                    } else {
                        rep.pages_bad.push((lba, plen));
                    }
                    page += 1;
                }
            }
        }
        Ok(rep)
    }
}
