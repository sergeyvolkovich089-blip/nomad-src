//! Операции над томом (§5): `create`/`write`/`truncate`/`remove`/`rename`.
//! Каждая — целиком или никак: правки копятся в [`crate::txn::Stage`] и
//! вливаются в открытую транзакцию, только если операция удалась. Данные
//! кластеров и заголовки HLG1 пишутся сразу на свои места — до транзакции,
//! которая на них сошлётся (§4.9, I2). Перезапись — копия при записи:
//! зафиксированные данные не рвутся на месте (НФТ-3). Каталоги — resident
//! или цепочка листьев HLD1, правка трогает один-два листа; внутренние
//! уровни каталогов и HLX1 — следующий срез M2, сейчас явный отказ при
//! переполнении.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::dirmap::{self, LeafRef};
use crate::err::{HlfsError, HlfsResult};
use crate::format::cluster::{page_crc_of, Group as DiskGroup, GroupEntry};
use crate::format::dir::{pack_resident, parse_resident, DirEntryRec, Hld1Leaf, HLD_ROOM};
use crate::format::head::{check_extent_layout, Extent, Head, Hlp1Block};
use crate::format::objects::ObjEntry;
use crate::index::IndexUndo;
use crate::sip::siphash13;
use crate::volume::{HeadRef, Order, Volume};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Статистика `df`.
#[derive(Debug, Clone)]
pub struct DfStat {
    pub vol_blocks: u64,
    /// Вместе с удержанными до checkpoint: место уже ничьё.
    pub free_blocks: u64,
    pub free_extents: u64,
    pub objects: u64,
    pub journal_used: u64,
    pub journal_free: u64,
    pub ag_count: u32,
}

/// Лист цепочки каталога, пока её правят.
struct DirLeaf {
    /// 0 — ещё не выделен.
    lba: u64,
    next: u64,
    /// Хеш первой записи.
    first: u64,
    /// Байт в записях.
    used: usize,
    /// `Some` — разобран и изменён.
    entries: Option<Vec<DirEntryRec>>,
}

impl DirLeaf {
    fn of(entries: Vec<DirEntryRec>) -> DirLeaf {
        let mut leaf = DirLeaf { lba: 0, next: 0, first: 0, used: 0, entries: Some(entries) };
        leaf.measure();
        leaf
    }

    /// Первый хеш и размер — по записям после правки. Опустевший лист хранит
    /// прежний хеш: по нему ищут место новой записи, и порядок не рвётся.
    fn measure(&mut self) {
        if let Some(entries) = &self.entries {
            self.first = entries.first().map_or(self.first, |e| e.hash);
            self.used = used(entries);
        }
    }
}

fn used(entries: &[DirEntryRec]) -> usize {
    entries.iter().map(DirEntryRec::packed_len).sum()
}

fn insert_sorted(entries: &mut Vec<DirEntryRec>, new: DirEntryRec) {
    let at = entries.partition_point(|e| (e.hash, &e.name) < (new.hash, &new.name));
    entries.insert(at, new);
}

/// Блоков, до которых прогон данных собирается в памяти и уходит одной
/// записью; длиннее — страницы пишутся прямо из буфера вызывающего.
const GATHER_BLOCKS: u64 = 64;

impl<D: BlockDevice> Volume<D> {
    // ---- Данные ----------------------------------------------------------------

    /// Записать кластер-выровненный диапазон как группы HLG1. Возвращает
    /// экстенты.
    fn write_groups(&mut self, oid: u64, gen: u32, logical_off: u64, data: &[u8], hint: u64) -> HlfsResult<Vec<Extent>> {
        let cap = self.sb.cluster_cap as usize;
        let group = group_k_max(self.sb.cluster_cap) as usize * cap;
        let mut extents = Vec::new();
        for (g, bytes) in data.chunks(group).enumerate() {
            let pages = bytes.len().div_ceil(BLK) as u64;
            let lba = self.take_run(hint, 1 + pages)?;
            let base = logical_off + (g * group) as u64;
            let entries: Vec<GroupEntry> = bytes
                .chunks(cap)
                .enumerate()
                .map(|(i, c)| GroupEntry {
                    logical_off: base + (i * cap) as u64,
                    len: c.len() as u32,
                    prev_lba: 0,
                    prev_ver: 0,
                    flags: 0,
                })
                .collect();
            let mut header = [0u8; BLK];
            DiskGroup::build(&mut header, oid, gen, lba + 1, &entries, 0)?;
            let mut last = [0u8; BLK];
            let (whole, rest) = bytes.split_at(bytes.len() / BLK * BLK);
            last[..rest.len()].copy_from_slice(rest);
            for (page, block) in whole.chunks_exact(BLK).enumerate() {
                let block: &[u8; BLK] = block.try_into().expect("страница");
                DiskGroup::set_page_crc_in_buf(&mut header, entries.len(), page as u64, page_crc_of(block, BLK));
            }
            if !rest.is_empty() {
                DiskGroup::set_page_crc_in_buf(&mut header, entries.len(), pages - 1, page_crc_of(&last, rest.len()));
            }
            DiskGroup::seal(&mut header);
            let tail: &[u8] = if rest.is_empty() { &[] } else { &last };
            if 1 + pages <= GATHER_BLOCKS {
                self.write_data(lba, &[&header[..], whole, tail].concat())?;
            } else {
                self.write_data(lba + 1, whole)?;
                if !tail.is_empty() {
                    self.write_data(lba + pages, tail)?;
                }
                self.write_data(lba, &header)?;
            }
            extents.push(Extent {
                lba,
                count: entries.len() as u32,
                last_len: (bytes.len() % cap) as u32,
                flags: EXT_GROUPED,
            });
        }
        Ok(extents)
    }

    /// Дополнить нулями последний кластер файла до `min(граница кластера,
    /// to)` — шаг перед дырой или данными за концом файла. Частичным
    /// бывает только последний экстент: запись меряет экстенты кластерами,
    /// чтение — байтами, и короткий кластер в середине разводит их.
    /// Resident-байты уходят в группу. Возвращает покрытые экстентами
    /// байты.
    fn seal_tail(&mut self, oid: u64, gen: u32, head: &mut Head, to: u64, hint: u64) -> HlfsResult<u64> {
        let cap = self.sb.cluster_cap as u64;
        let size = head.size;
        let covered = (div_ceil(size, cap) * cap).min(to.max(size));
        if head.flags & HEAD_RESIDENT != 0 {
            let mut bytes = head.resident[..size as usize].to_vec();
            bytes.resize(covered as usize, 0);
            head.extents = self.write_groups(oid, gen, 0, &bytes, hint)?;
            head.flags &= !HEAD_RESIDENT;
            return Ok(covered);
        }
        if covered == size {
            return Ok(covered);
        }
        let Some(last) = head.extents.last().cloned() else {
            return Err(HlfsError::Corrupt(format!("obj {oid}: {size} байт без экстентов")));
        };
        if last.flags & (EXT_HOLE | EXT_UNWRITTEN) != 0 {
            if let Some(e) = head.extents.last_mut() {
                e.last_len = (covered % cap) as u32;
            }
            return Ok(covered);
        }
        let start = size
            .checked_sub(last.byte_len(cap))
            .ok_or_else(|| HlfsError::Corrupt(format!("obj {oid}: экстенты длиннее файла")))?;
        let mut bytes = alloc::vec![0u8; (covered - start) as usize];
        let old = HeadRef::Full(head.clone());
        self.read_extents(&old, start, &mut bytes[..(size - start) as usize])?;
        let sealed = self.write_groups(oid, gen, start, &bytes, hint)?;
        head.extents.pop();
        head.extents.extend(sealed);
        self.drop_extent(&last);
        Ok(covered)
    }

    /// Дыра `[from, to)`; `from` — на границе кластера. Продолжает дыру,
    /// которой список кончается: повторный рост не плодит экстенты.
    fn push_hole(extents: &mut Vec<Extent>, from: u64, to: u64, cap: u64) {
        if to <= from {
            return;
        }
        let count = div_ceil(to - from, cap) as u32;
        let last_len = ((to - from) % cap) as u32;
        if let Some(e) = extents.last_mut().filter(|e| e.flags == EXT_HOLE && e.last_len == 0) {
            if let Some(sum) = e.count.checked_add(count) {
                e.count = sum;
                e.last_len = last_len;
                return;
            }
        }
        extents.push(Extent { lba: 0, count, last_len, flags: EXT_HOLE });
    }

    fn drop_extent(&mut self, ext: &Extent) {
        if ext.flags & (EXT_HOLE | EXT_UNWRITTEN) == 0 {
            self.drop_run(ext.lba, Self::extent_blocks_pub(ext, self.sb.cluster_cap as u64));
        }
    }

    // ---- Головы ----------------------------------------------------------------

    /// Полная голова объекта для правки; мини-голова становится полной
    /// (§4.3) в той же операции.
    fn head_for_write(&mut self, oid: u64) -> HlfsResult<Head> {
        let oe = self.entry_of(oid)?;
        let m = match &*self.load_head(&oe)? {
            HeadRef::Full(h) => return Ok(h.clone()),
            HeadRef::Mini(m) => m.clone(),
        };
        let mut h = Head::new_file(m.oid, m.gen);
        h.kind = m.kind;
        h.flags = m.flags & !HEAD_RESIDENT;
        h.size = m.size;
        h.cap = m.cap;
        h.ver_cur = m.ver_cur;
        h.mtime = m.mtime;
        h.ctime = m.ctime;
        h.type_id = m.type_id;
        h.vlog_root = m.vlog_root;
        h.extents = m.extents;
        h.self_lba = self.take_run(oe.lba, 1)?;
        self.clear_slot(&oe)?;
        self.set_object(oid, Some(ObjEntry { lba: h.self_lba, slot: 0, ..oe }));
        self.put_head(&h);
        Ok(h)
    }

    /// Слот мини-головы больше не занят; без слотов блок свободен.
    fn clear_slot(&mut self, oe: &ObjEntry) -> HlfsResult<()> {
        let mut buf = Box::new([0u8; BLK]);
        self.read_meta(oe.lba, &mut buf)?;
        let mut block = Hlp1Block::parse(&buf, oe.lba)?;
        block.bitmap &= !(1 << oe.slot);
        block.slots.retain(|s| s.slot != oe.slot);
        if block.bitmap == 0 {
            self.drop_run(oe.lba, 1);
        } else {
            block.pack_into(&mut buf);
            self.put_block(oe.lba, buf);
        }
        Ok(())
    }

    fn put_head(&mut self, head: &Head) {
        let mut buf = Box::new([0u8; BLK]);
        head.pack_into(&mut buf);
        self.put_block(head.self_lba, buf);
    }

    /// Новое поколение содержимого: голова и запись таблицы.
    fn save_content(&mut self, head: &mut Head, gen: u32) -> HlfsResult<()> {
        if head.extents.len() > FULL_EXTS {
            return Err(HlfsError::Inval(
                "слишком фрагментирован: HLX1-дерево экстентов — следующий срез M2".into(),
            ));
        }
        head.gen = gen;
        head.mtime = self.wall_ns;
        self.put_head(head);
        let oe = self.entry_of(head.oid)?;
        self.set_object(head.oid, Some(ObjEntry { gen, ..oe }));
        Ok(())
    }

    /// Объекта больше нет: блоки свободны, записи таблицы нет.
    fn drop_object(&mut self, oe: &ObjEntry) -> HlfsResult<()> {
        match &*self.load_head(oe)? {
            HeadRef::Full(h) => {
                h.extents.iter().for_each(|e| self.drop_extent(e));
                if h.kind == KIND_DIR && h.flags & HEAD_RESIDENT == 0 {
                    for leaf in self.walk_leaves(h, |_, _| {})? {
                        self.drop_run(leaf.lba, 1);
                    }
                }
                self.drop_run(oe.lba, 1);
            }
            HeadRef::Mini(m) => {
                m.extents.iter().for_each(|e| self.drop_extent(e));
                self.clear_slot(oe)?;
            }
        }
        self.set_object(oe.oid, None);
        Ok(())
    }

    /// Подсказка размещения: голова родителя (§4.8).
    fn head_hint(&self, oid: u64) -> u64 {
        self.obj_index(oid).map_or(self.sb.journal_off + self.sb.journal_len, |i| self.objs[i].lba)
    }

    // ---- Каталоги --------------------------------------------------------------

    /// Листья каталога для правки, уже без записей `gone` (объект и его
    /// имя), и годится ли каталог для карты. По карте читаются только листья
    /// этих имён, без неё — вся цепочка.
    fn leaves_without(&mut self, head: &Head, gone: &[(u64, &[u8])]) -> HlfsResult<(Vec<DirLeaf>, bool)> {
        let known = self.dirs.take(head.oid);
        let mapped = known.is_some();
        let mut order = Order::new(self.sb.uuid);
        let mut hit: Vec<usize> = Vec::new();
        let map = match known {
            Some(map) => map,
            None => self.walk_leaves(head, |at, e| {
                order.see(&e);
                if gone.iter().any(|(oid, _)| *oid == e.oid) {
                    hit.push(at);
                }
            })?,
        };
        let sound = mapped || order.holds(&map);
        let mut leaves: Vec<DirLeaf> = Vec::with_capacity(map.len() + 1);
        for (at, l) in map.iter().enumerate() {
            let next = map.get(at + 1).map_or(0, |l| l.lba);
            leaves.push(DirLeaf { lba: l.lba, next, first: l.first, used: l.used as usize, entries: None });
        }
        if mapped {
            for (oid, name) in gone {
                let span = dirmap::span(&map, siphash13(&self.sb.uuid, name));
                let mut found = false;
                for at in span {
                    if self.leaf_entries(&mut leaves[at])?.iter().any(|e| e.oid == *oid) {
                        hit.push(at);
                        found = true;
                    }
                }
                if !found {
                    return Err(HlfsError::Corrupt(format!("каталог {}: карта без записи объекта {oid}", head.oid)));
                }
            }
        }
        for at in hit {
            let leaf = &mut leaves[at];
            self.leaf_entries(leaf)?.retain(|e| !gone.iter().any(|(oid, _)| *oid == e.oid));
        }
        Ok((leaves, sound))
    }

    fn leaf_entries<'a>(&mut self, leaf: &'a mut DirLeaf) -> HlfsResult<&'a mut Vec<DirEntryRec>> {
        if leaf.entries.is_none() {
            let mut buf = [0u8; BLK];
            self.read_meta(leaf.lba, &mut buf)?;
            let read = Hld1Leaf::parse(&buf, leaf.lba)?;
            if read.next_lba != leaf.next || read.entries.first().map_or(0, |e| e.hash) != leaf.first {
                return Err(HlfsError::Corrupt(format!("HLD1 {}: лист не тот, что в карте", leaf.lba)));
            }
            leaf.entries = Some(read.entries);
        }
        Ok(leaf.entries.get_or_insert_with(Vec::new))
    }

    /// Правка каталога: убрать записи `gone` (объект и его имя), добавить
    /// `new`. Карта каталога после неё — для новых листьев.
    fn edit_dir(&mut self, dir: u64, gone: &[(u64, &[u8])], new: Option<DirEntryRec>) -> HlfsResult<()> {
        let mut head = self.head_for_write(dir)?;
        let resident = head.flags & HEAD_RESIDENT != 0;
        let (mut leaves, sound) = if resident {
            let mut entries = parse_resident(&head.resident)?;
            entries.retain(|e| !gone.iter().any(|(oid, _)| *oid == e.oid));
            let sound = entries.iter().all(|e| e.hash == siphash13(&self.sb.uuid, &e.name));
            (alloc::vec![DirLeaf::of(entries)], sound)
        } else {
            self.leaves_without(&head, gone)?
        };
        if leaves.is_empty() {
            leaves.push(DirLeaf::of(Vec::new()));
        }
        if let Some(new) = new {
            let at = leaves.partition_point(|l| l.first <= new.hash).saturating_sub(1);
            let leaf = &mut leaves[at];
            insert_sorted(self.leaf_entries(leaf)?, new);
        }
        // Размеры изменённых — заново; переполненный делится пополам.
        let mut at = 0;
        while at < leaves.len() {
            if let Some(entries) = &mut leaves[at].entries {
                let bytes = used(entries);
                let limit = if resident { RESIDENT_MAX - 2 } else { HLD_ROOM };
                if bytes > limit {
                    let mut half = 0;
                    let cut = entries.iter().position(|e| {
                        half += e.packed_len();
                        half > bytes / 2
                    });
                    let right = entries.split_off(cut.unwrap_or(0).max(1));
                    leaves.insert(at + 1, DirLeaf::of(right));
                }
                leaves[at].measure();
            }
            at += 1;
        }
        // Пустой или вместе с соседом неполный — к соседу: цепочка читается
        // целиком на каждом поиске.
        let mut at = 0;
        while at + 1 < leaves.len() {
            let (a, b) = (&leaves[at], &leaves[at + 1]);
            let edited = a.entries.is_some() || b.entries.is_some();
            if !(edited && (a.used == 0 || b.used == 0 || a.used + b.used <= HLD_ROOM / 4 * 3)) {
                at += 1;
                continue;
            }
            let mut right = leaves.remove(at + 1);
            let more = core::mem::take(self.leaf_entries(&mut right)?);
            let leaf = &mut leaves[at];
            let entries = self.leaf_entries(leaf)?;
            entries.extend(more);
            // Соседи могли стоять не по порядку: лист без него не читается.
            entries.sort_by(|a, b| (a.hash, &a.name).cmp(&(b.hash, &b.name)));
            leaf.measure();
            if right.lba != 0 {
                self.drop_run(right.lba, 1);
            }
        }
        // Обратно в голову — с запасом, чтобы не ходить туда-сюда на границе.
        let limit = if resident { RESIDENT_MAX } else { RESIDENT_MAX / 2 };
        if leaves.len() == 1 && leaves[0].used + 2 <= limit {
            let leaf = &mut leaves[0];
            let entries = core::mem::take(self.leaf_entries(leaf)?);
            if leaf.lba != 0 {
                self.drop_run(leaf.lba, 1);
            }
            head.flags = HEAD_RESIDENT;
            head.ext_tree = 0;
            head.extents.clear();
            pack_resident(&entries, &mut head.resident)?;
            self.put_head(&head);
            return Ok(());
        }
        for leaf in leaves.iter_mut().filter(|l| l.lba == 0) {
            leaf.lba = self.take_run(head.self_lba, 1)?;
        }
        let mut next = 0;
        for leaf in leaves.iter_mut().rev() {
            if leaf.next != next {
                self.leaf_entries(leaf)?;
                leaf.next = next;
            }
            next = leaf.lba;
        }
        if resident || head.ext_tree != next {
            head.flags = 0;
            head.extents.clear();
            head.resident = [0u8; RESIDENT_MAX];
            head.ext_tree = next;
            self.put_head(&head);
        }
        if sound && leaves.iter().all(|l| l.used > 0) {
            let map = leaves.iter().map(|l| LeafRef { lba: l.lba, first: l.first, used: l.used as u32 }).collect();
            self.dirs.put(dir, map);
        }
        for leaf in leaves {
            if let Some(entries) = leaf.entries {
                let mut buf = Box::new([0u8; BLK]);
                Hld1Leaf { self_lba: leaf.lba, next_lba: leaf.next, entries }.pack_into(&mut buf);
                self.put_block(leaf.lba, buf);
            }
        }
        Ok(())
    }

    // ---- Операции --------------------------------------------------------------

    /// `create` (§5) по пути — тонкая обёртка над [`Volume::create_in`].
    pub fn create(&mut self, path: &str, data: &[u8]) -> HlfsResult<u64> {
        let (parent_path, name) = split_path(path)?;
        let dir_oid = self.dir_oid_of(&parent_path)?;
        self.create_in(dir_oid, name, KIND_FILE, data)
    }

    /// `mkdir` (§4.7) по пути — новый пустой каталог (полная голова
    /// KIND_DIR+RESIDENT, как корень mkfs). Обёртка над [`Volume::create_in`].
    pub fn mkdir(&mut self, path: &str) -> HlfsResult<u64> {
        let (parent_path, name) = split_path(path)?;
        let dir_oid = self.dir_oid_of(&parent_path)?;
        self.create_in(dir_oid, name, KIND_DIR, &[])
    }

    /// OID каталога по пути: "" — корень; путь обязан вести в каталог.
    fn dir_oid_of(&mut self, path: &str) -> HlfsResult<u64> {
        let oe = if path.is_empty() {
            self.entry_of(OID_ROOT)?
        } else {
            self.resolve_path(path)?
        };
        if oe.kind != KIND_DIR as u8 {
            return Err(HlfsError::NotDir);
        }
        Ok(oe.oid)
    }

    /// `create`/`mkdir` по (каталог, имя) — форма бэкенда srv-fs
    /// (INTEGRATION.md §1.1, FsBackend::create). Файл: `data` — начальный
    /// поток (RESIDENT ≤ 3836 Б, НФТ-2, иначе группы HLG1). Каталог:
    /// `data` пуст.
    pub fn create_in(&mut self, dir_oid: u64, name: &[u8], kind: u16, data: &[u8]) -> HlfsResult<u64> {
        let oid = self.mutate(|v| v.create_inner(dir_oid, name, kind, data))?;
        // Индекс (§13): документ родился; начальный поток — в термы
        // сразу (без повторного чтения с носителя).
        if self.grouped {
            self.index_undo.push(IndexUndo::Remove { oid });
        }
        self.index.note_create(oid, dir_oid, name, kind as u8, data);
        Ok(oid)
    }

    fn create_inner(&mut self, dir_oid: u64, name: &[u8], kind: u16, data: &[u8]) -> HlfsResult<u64> {
        if kind != KIND_FILE && kind != KIND_DIR {
            return Err(HlfsError::Inval("kind".into()));
        }
        if kind == KIND_DIR && !data.is_empty() {
            return Err(HlfsError::Inval("каталог не имеет потока данных".into()));
        }
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(HlfsError::Inval("файл больше предела".into()));
        }
        if self.entry_of(dir_oid)?.kind != KIND_DIR as u8 {
            return Err(HlfsError::NotDir);
        }
        DirEntryRec::validate_name(name)?;
        match self.lookup(dir_oid, name) {
            Err(HlfsError::Noent) => {}
            Ok(_) => {
                return Err(HlfsError::Inval(format!(
                    "имя уже существует: {}",
                    String::from_utf8_lossy(name)
                )))
            }
            // Каталог не читается: есть ли там имя, неизвестно.
            Err(e) => return Err(e),
        }
        let oid = self.next_oid()?;
        let hint = self.head_hint(dir_oid);
        let mut head = if kind == KIND_DIR { Head::new_dir(oid, 1) } else { Head::new_file(oid, 1) };
        head.self_lba = self.take_run(hint, 1)?;
        head.cap = self.sb.cluster_cap;
        head.mtime = self.wall_ns;
        head.ctime = self.wall_ns;
        if kind == KIND_FILE {
            self.fill(&mut head, data, 1)?;
        }
        self.set_object(oid, Some(ObjEntry { oid, lba: head.self_lba, slot: 0, gen: 1, kind: kind as u8 }));
        self.put_head(&head);
        self.edit_dir(dir_oid, &[], Some(DirEntryRec::new(oid, kind as u8, name, &self.sb.uuid)?))?;
        Ok(oid)
    }

    /// Содержимое файла целиком — в голову или в группы. Прежние экстенты
    /// — забота вызывающего.
    fn fill(&mut self, head: &mut Head, data: &[u8], gen: u32) -> HlfsResult<()> {
        head.size = data.len() as u64;
        head.resident = [0u8; RESIDENT_MAX];
        head.extents.clear();
        if data.len() <= RESIDENT_MAX {
            head.flags |= HEAD_RESIDENT;
            head.resident[..data.len()].copy_from_slice(data);
        } else {
            head.flags &= !HEAD_RESIDENT;
            head.extents = self.write_groups(head.oid, gen, 0, data, head.self_lba)?;
        }
        Ok(())
    }

    /// Заменить содержимое файла целиком — одной операцией: читатель
    /// видит прежнее или новое, не смесь (зеркало индекса, §13).
    pub(crate) fn replace_content(&mut self, oid: u64, data: &[u8]) -> HlfsResult<()> {
        self.mutate(|v| {
            let mut head = v.head_for_write(oid)?;
            let gen = head.gen.wrapping_add(1);
            let old = core::mem::take(&mut head.extents);
            v.fill(&mut head, data, gen)?;
            old.iter().for_each(|e| v.drop_extent(e));
            v.save_content(&mut head, gen)
        })
    }

    /// Запись одной операцией, мимо хвоста (`crate::tail` зовёт её для
    /// сброса и для записи не в конец).
    ///
    /// Малые resident-файлы обновляются в голове; большие — копия при
    /// записи: затронутые кластер-прогоны пишутся новыми группами,
    /// нетронутые края затронутых прогонов копируются.
    pub(crate) fn write_direct(&mut self, oid: u64, off: u64, data: &[u8]) -> HlfsResult<()> {
        self.mutate(|v| v.write_inner(oid, off, data))?;
        // Индекс: содержимое изменилось — термы недействительны
        // (зеркало объекта OID 5 самого индекса не трогает — граница
        // в `note_write`).
        self.note_content(oid);
        Ok(())
    }

    fn note_content(&mut self, oid: u64) {
        if self.grouped {
            self.index_undo.push(IndexUndo::Write { oid });
        }
        self.index.note_write(oid);
    }

    fn write_inner(&mut self, oid: u64, off: u64, data: &[u8]) -> HlfsResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        // §5: граница — проверяемым сложением: сырое `off + len`
        // заворачивается (аудит 2026-11-14).
        let end = off.checked_add(data.len() as u64).ok_or(HlfsError::Range)?;
        if end > MAX_FILE_BYTES {
            return Err(HlfsError::Range);
        }
        self.guard_user_file(oid)?;
        let mut head = self.head_for_write(oid)?;
        if head.ver_cur != 0 {
            return Err(HlfsError::ReadonlyVersion);
        }
        let cap = self.sb.cluster_cap as u64;
        let hint = head.self_lba;
        let new_size = end.max(head.size);
        let gen = head.gen.wrapping_add(1);

        // 1. Малый resident-файл остаётся resident.
        if head.flags & HEAD_RESIDENT != 0 && new_size <= RESIDENT_MAX as u64 {
            if off > head.size {
                // Промежуток за прежним концом — нули (§5).
                head.resident[head.size as usize..off as usize].fill(0);
            }
            head.resident[off as usize..end as usize].copy_from_slice(data);
            head.size = new_size;
            return self.save_content(&mut head, gen);
        }

        // Раскладка с коротким кластером в середине ещё читается, но
        // запись по кластерам её испортит: отказ до первого изменения.
        check_extent_layout(&head.extents, head.size, cap)
            .map_err(|e| HlfsError::Corrupt(format!("obj {oid}: {e}")))?;

        // 2. Затрагиваемые кластеры [a0c, a1c) (§4.3: прогон однороден).
        let a0c = off / cap;
        let a1c = div_ceil(end, cap);
        // Запись за последним кластером файла: он дополняется до границы,
        // между ним и записью — дыра (§5: нули).
        if a0c * cap > head.size {
            let covered = self.seal_tail(oid, gen, &mut head, a0c * cap, hint)?;
            Self::push_hole(&mut head.extents, covered, a0c * cap, cap);
            head.size = a0c * cap;
        }
        let resident = head.flags & HEAD_RESIDENT != 0;
        // Прежнее содержимое — из головы в руках: таблица и дерево
        // экстентов ещё не сохранены.
        let old = HeadRef::Full(head.clone());
        let mut before: Vec<Extent> = Vec::new();
        let mut after: Vec<Extent> = Vec::new();
        // Нетронутые края затронутых прогонов: [начало, конец) в файле.
        let mut left: Option<(u64, u64)> = None;
        let mut right: Option<(u64, u64)> = None;
        let mut c0 = 0u64;
        for e in core::mem::take(&mut head.extents) {
            let c1 = c0 + e.count as u64;
            if c1 <= a0c {
                before.push(e);
            } else if c0 >= a1c {
                after.push(e);
            } else {
                if c0 < a0c {
                    left = Some((c0 * cap, a0c * cap));
                }
                if c1 > a1c {
                    right = Some((a1c * cap, (c1 * cap).min(head.size)));
                }
                self.drop_extent(&e);
            }
            c0 = c1;
        }

        // 3. Диапазон перезаписи [start, stop).
        let start = if resident { 0 } else { a0c * cap };
        let stop = if right.is_some() || !after.is_empty() { a1c * cap } else { new_size };
        let mut merged = alloc::vec![0u8; (stop - start) as usize];
        let have = stop.min(head.size).saturating_sub(start) as usize;
        if resident {
            merged[..have].copy_from_slice(&head.resident[..have]);
        } else if have > 0 {
            self.read_extents(&old, start, &mut merged[..have])?;
        }
        merged[(off - start) as usize..(end - start) as usize].copy_from_slice(data);

        // 4. Логический порядок: до, левый край, запись, правый край, после.
        let mut extents = before;
        if let Some(edge) = left {
            extents.extend(self.copy_range(oid, gen, &old, edge, hint)?);
        }
        extents.extend(self.write_groups(oid, gen, start, &merged, hint)?);
        if let Some(edge) = right {
            extents.extend(self.copy_range(oid, gen, &old, edge, hint)?);
        }
        extents.extend(after);
        head.flags &= !HEAD_RESIDENT;
        head.resident = [0u8; RESIDENT_MAX];
        head.extents = extents;
        head.size = new_size;
        self.save_content(&mut head, gen)
    }

    /// Байты `[from, to)` прежнего содержимого — новыми группами.
    fn copy_range(&mut self, oid: u64, gen: u32, old: &HeadRef, (from, to): (u64, u64), hint: u64) -> HlfsResult<Vec<Extent>> {
        let mut buf = alloc::vec![0u8; (to - from) as usize];
        self.read_extents(old, from, &mut buf)?;
        self.write_groups(oid, gen, from, &buf, hint)
    }

    /// Общий страж мутации файла: вид — FILE, OID — пользовательский
    /// (системные объекты и зеркало индекса — никогда).
    fn guard_user_file(&self, oid: u64) -> HlfsResult<()> {
        if self.entry_of(oid)?.kind != KIND_FILE as u8 {
            return Err(HlfsError::IsDir);
        }
        if oid <= OID_INDEX {
            return Err(HlfsError::Inval(format!("служебный объект {oid}")));
        }
        Ok(())
    }

    /// `truncate` (§5): сменить размер файла. Уменьшение — экстенты
    /// за границей освобождаются, граничный кластер переписывается
    /// копией при записи (записи групп не рвутся на месте, fsck
    /// уровня 2 остаётся честен); увеличение — дыра до нового конца
    /// (§4.3). Resident-файл ≤ RESIDENT_MAX остаётся resident,
    /// вырастая — уходит в группы. Версии (`;N`) — отказ. Хвост
    /// дописывания сбрасывается до усечения.
    pub fn truncate(&mut self, oid: u64, new_size: u64) -> HlfsResult<()> {
        if new_size > MAX_FILE_BYTES {
            return Err(HlfsError::Range);
        }
        self.settle(oid)?;
        self.mutate(|v| v.truncate_inner(oid, new_size))?;
        self.note_content(oid);
        Ok(())
    }

    fn truncate_inner(&mut self, oid: u64, new_size: u64) -> HlfsResult<()> {
        self.guard_user_file(oid)?;
        if new_size == self.stat_stored(oid)?.size {
            return Ok(());
        }
        let mut head = self.head_for_write(oid)?;
        if head.ver_cur != 0 {
            return Err(HlfsError::ReadonlyVersion);
        }
        let cap = self.sb.cluster_cap as u64;
        let hint = head.self_lba;
        let gen = head.gen.wrapping_add(1);
        if head.flags & HEAD_RESIDENT != 0 && new_size <= RESIDENT_MAX as u64 {
            if new_size < head.size {
                head.resident[new_size as usize..head.size as usize].fill(0);
            }
        } else if new_size > head.size {
            // Последний кластер дополняется, дальше — дыра.
            let covered = self.seal_tail(oid, gen, &mut head, new_size, hint)?;
            Self::push_hole(&mut head.extents, covered, new_size, cap);
            head.resident = [0u8; RESIDENT_MAX];
        } else {
            let old = HeadRef::Full(head.clone());
            let mut pos = 0u64;
            let mut kept: Vec<Extent> = Vec::new();
            for e in core::mem::take(&mut head.extents) {
                let end = pos + e.byte_len(cap);
                if end <= new_size {
                    kept.push(e);
                } else if pos >= new_size {
                    self.drop_extent(&e);
                } else if e.flags & (EXT_HOLE | EXT_UNWRITTEN) != 0 {
                    let keep = new_size - pos;
                    kept.push(Extent {
                        lba: 0,
                        count: div_ceil(keep, cap) as u32,
                        last_len: (keep % cap) as u32,
                        flags: e.flags & (EXT_HOLE | EXT_UNWRITTEN),
                    });
                } else {
                    kept.extend(self.copy_range(oid, gen, &old, (pos, new_size), hint)?);
                    self.drop_extent(&e);
                }
                pos = end;
            }
            if kept.is_empty() {
                // Пустой файл — resident (как новорождённый).
                head.flags |= HEAD_RESIDENT;
                head.resident = [0u8; RESIDENT_MAX];
            }
            head.extents = kept;
        }
        head.size = new_size;
        self.save_content(&mut head, gen)
    }

    /// `remove` (§5) по пути — обёртка над [`Volume::remove_in`].
    pub fn remove(&mut self, path: &str) -> HlfsResult<()> {
        let (parent_path, name) = split_path(path)?;
        let dir_oid = self.dir_oid_of(&parent_path)?;
        self.remove_in(dir_oid, name)?;
        Ok(())
    }

    /// `remove` по (каталог, имя) — форма бэкенда srv-fs
    /// (FsBackend::remove возвращает отвязанный узел): файл или пустой
    /// каталог (I4, I7); возвращает OID отвязанного.
    pub fn remove_in(&mut self, dir_oid: u64, name: &[u8]) -> HlfsResult<u64> {
        let removed = self.mutate(|v| v.remove_inner(dir_oid, name))?;
        self.forget_object(removed);
        Ok(removed)
    }

    /// Объекта больше нет (удалён или замещён `rename`): снять его хвост
    /// и документ индекса (пустые каталоги тоже искались). В группе
    /// обратный шаг помнит (родитель, имя, вид) — откат вернёт запись.
    fn forget_object(&mut self, removed: u64) {
        self.drop_tail(removed);
        if self.grouped {
            if let Some(doc) = self.index.docs.get(&removed) {
                self.index_undo.push(IndexUndo::Create {
                    oid: removed,
                    parent: doc.parent,
                    name: doc.name.clone(),
                    kind: doc.kind,
                });
            }
        }
        self.index.note_remove(removed);
    }

    fn remove_inner(&mut self, dir_oid: u64, name: &[u8]) -> HlfsResult<u64> {
        if self.entry_of(dir_oid)?.kind != KIND_DIR as u8 {
            return Err(HlfsError::NotDir);
        }
        let target = self.lookup(dir_oid, name)?;
        self.guard_unlink(&target)?;
        self.edit_dir(dir_oid, &[(target.oid, name)], None)?;
        self.drop_object(&target)?;
        Ok(target.oid)
    }

    /// Объект можно отвязать: не служебный и не каталог с записями.
    fn guard_unlink(&mut self, oe: &ObjEntry) -> HlfsResult<()> {
        if oe.oid <= OID_INDEX {
            return Err(HlfsError::Inval("зарезервированный OID".into()));
        }
        if oe.kind == KIND_DIR as u8 && self.dir_entry_count(oe.oid)? != 0 {
            return Err(HlfsError::Inval("каталог не пуст".into()));
        }
        Ok(())
    }

    /// `rename` (план №19, 2026-11-15): перенос записи
    /// `(old_dir, old_name) → (new_dir, new_name)` одной операцией.
    /// OID и голова переносимого не меняются (открытые fid'ы живут),
    /// mtime головы переносимого — да; gen переносимого НЕ растёт (qid
    /// стабилен, POSIX-дисциплина). Замена существующей цели — detach как
    /// в `remove_in` (пустой каталог можно, непустой — отказ); пустой
    /// каталог в роли цели, заменяющий файл, — законен. Тот же
    /// `(каталог, имя)` — no-op. Возвращает OID переносимого.
    ///
    /// Замена файла — точка, где пишут «новый файл поверх старого»: хвост
    /// переносимого уходит в ту же транзакцию, и после обрыва виден либо
    /// старый файл, либо новый целиком.
    pub fn rename_in(&mut self, old_dir: u64, old_name: &[u8], new_dir: u64, new_name: &[u8]) -> HlfsResult<u64> {
        if let Ok(target) = self.lookup(old_dir, old_name) {
            self.settle(target.oid)?;
        }
        let (oid, replaced) = self.mutate(|v| v.rename_inner(old_dir, old_name, new_dir, new_name))?;
        if let Some(replaced) = replaced {
            self.forget_object(replaced);
        }
        // Индекс: перенос записи — (родитель, имя); потомки каталога
        // не трогаются (пути собираются через OID переносимого).
        if self.grouped {
            self.index_undo.push(IndexUndo::Rename {
                oid,
                parent: old_dir,
                name: old_name.to_vec(),
            });
        }
        self.index.note_rename(oid, new_dir, new_name);
        Ok(oid)
    }

    /// OID переносимого и замещённого (если цель существовала).
    fn rename_inner(&mut self, old_dir: u64, old_name: &[u8], new_dir: u64, new_name: &[u8]) -> HlfsResult<(u64, Option<u64>)> {
        for dir in [old_dir, new_dir] {
            if self.entry_of(dir)?.kind != KIND_DIR as u8 {
                return Err(HlfsError::NotDir);
            }
        }
        DirEntryRec::validate_name(old_name)?;
        DirEntryRec::validate_name(new_name)?;
        let target = self.lookup(old_dir, old_name)?;
        if target.oid <= OID_INDEX {
            return Err(HlfsError::Inval("зарезервированный OID".into()));
        }
        // POSIX no-op: ровно тот же (каталог, имя).
        if old_dir == new_dir && old_name == new_name {
            return Ok((target.oid, None));
        }
        let replaced = match self.lookup(new_dir, new_name) {
            // Одного имени на OID не бывает (§12 №6).
            Ok(rp) if rp.oid == target.oid => {
                return Err(HlfsError::Corrupt(format!("obj {} уже связан в цели", rp.oid)));
            }
            Ok(rp) => {
                self.guard_unlink(&rp)?;
                Some(rp)
            }
            Err(HlfsError::Noent) => None,
            Err(e) => return Err(e),
        };
        let entry = DirEntryRec::new(target.oid, target.kind, new_name, &self.sb.uuid)?;
        let gone = replaced.as_ref().map(|rp| rp.oid);
        if old_dir == new_dir {
            let both = [(target.oid, old_name), (gone.unwrap_or(target.oid), new_name)];
            self.edit_dir(old_dir, &both[..1 + gone.iter().len()], Some(entry))?;
        } else {
            self.edit_dir(old_dir, &[(target.oid, old_name)], None)?;
            let replaced = gone.map(|oid| (oid, new_name));
            self.edit_dir(new_dir, replaced.as_slice(), Some(entry))?;
        }
        if let Some(rp) = &replaced {
            self.drop_object(rp)?;
        }
        // mtime без gen (fid'ы живут).
        let mut head = self.head_for_write(target.oid)?;
        head.mtime = self.wall_ns;
        self.put_head(&head);
        Ok((target.oid, gone))
    }

    /// Ремонт объекта-зеркала (§13): непригодная запись/голова —
    /// пересоздание. Новая полная голова с пустым resident, запись
    /// таблицы — на неё; старый блок полной головы — свободен (слот в
    /// HLP1 остаётся помеченным: блок и так бит, запас слотов — 14).
    /// Зеркало — кеш, ремонт безопасен.
    pub(crate) fn index_recreate_mirror(&mut self) -> HlfsResult<()> {
        self.mutate(|v| {
            let old = v.entry_of(OID_INDEX).ok();
            let mut head = Head::new_file(OID_INDEX, 1);
            head.self_lba = v.take_run(v.head_hint(OID_ROOT), 1)?;
            head.flags = HEAD_RESIDENT;
            head.cap = v.sb.cluster_cap;
            head.mtime = v.wall_ns;
            head.ctime = v.wall_ns;
            v.put_head(&head);
            let entry = ObjEntry { oid: OID_INDEX, lba: head.self_lba, slot: 0, gen: 1, kind: KIND_FILE as u8 };
            v.set_object(OID_INDEX, Some(entry));
            if let Some(oe) = old {
                let mut buf = [0u8; BLK];
                let shared = v.read_meta(oe.lba, &mut buf).is_ok() && crate::format::get_u32(&buf, 0) == MAGIC_HLP1;
                if !shared && oe.slot == 0 {
                    v.drop_run(oe.lba, 1);
                }
            }
            Ok(())
        })
    }

    /// Статистика размещения (df).
    pub fn df(&self) -> DfStat {
        DfStat {
            vol_blocks: self.sb.vol_blocks,
            free_blocks: self.alloc.free_blocks() + self.alloc.held_blocks(),
            free_extents: self.alloc.free_extent_count(),
            objects: self.objs.len() as u64,
            journal_used: self.log.used(),
            journal_free: self.log.free(),
            ag_count: self.sb.ag_count,
        }
    }

    /// Время для метаданных (нс HLFS): бэкенд выставляет, 0 = неизвестно.
    pub fn set_time(&mut self, ns: u64) {
        self.wall_ns = ns;
    }
}

/// Разделение пути на (родитель, имя).
fn split_path(path: &str) -> HlfsResult<(String, &[u8])> {
    let Some(rest) = path.strip_prefix('/') else {
        return Err(HlfsError::Inval("путь обязан начинаться с '/'".into()));
    };
    let (parent, name) = match rest.rfind('/') {
        Some(p) => (format!("/{}", &rest[..p]), &rest[p + 1..]),
        None => (String::new(), rest),
    };
    if name.is_empty() {
        return Err(HlfsError::Inval("пустое имя".into()));
    }
    Ok((parent, name.as_bytes()))
}
