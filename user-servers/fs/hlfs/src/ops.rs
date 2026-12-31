//! Операции над томом (§5): `create`/`write`/`truncate`/`remove`/`rename`.
//! Каждая — целиком или никак: правки копятся в [`crate::txn::Stage`] и
//! вливаются в открытую транзакцию, только если операция удалась. Данные
//! кластеров и заголовки HLG1 пишутся сразу на свои места — до транзакции,
//! которая на них сошлётся (§4.9, I2). Перезапись — копия при записи:
//! зафиксированные данные не рвутся на месте (НФТ-3), а пишутся только
//! тронутые страницы ([`crate::extents`]). Каталоги — resident или цепочка
//! листьев HLD1, правка трогает один-два листа.
//!
//! Одна операция — одна транзакция, пока та помещается в кольцо. Дальше — по
//! частям (§4.9): усечение идёт с конца файла, большая запись делится,
//! а удалённый файл сперва теряет имя и лишь потом, по частям, блоки
//! ([`Volume::bury`]).

use crate::block::BlockDevice;
use crate::consts::*;
use crate::dirmap::{self, LeafRef};
use crate::err::{HlfsError, HlfsResult};
use crate::extents::{Edit, Map, Piece};
use crate::format::dir::{pack_resident, parse_resident, DirEntryRec, Hld1Leaf, HLD_ROOM};
use crate::format::extent::{pages_of, Extent};
use crate::format::head::{Head, Hlp1Block};
use crate::format::objects::ObjEntry;
use crate::history::LINE_NAME;
use crate::index::IndexUndo;
use crate::sip::siphash13;
use crate::tree::{Home, Settled};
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
    /// Сколько ещё можно записать: и то, что займёт история, но без её доли.
    pub avail_blocks: u64,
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

/// Экстентов, которые удаление по частям освобождает за одну транзакцию
/// для начала: не поместились — вдвое меньше.
const FREE_STEP: usize = 1024;
/// Объектов за один [`Volume::bury`].
const BURY_MOST: usize = 4096;
/// То же для усечения: больше не бывает и в первой попытке, чтобы список
/// освобождаемого не рос вместе с файлом.
const CUT_STEP: usize = 1 << 16;

/// Что стало с объектом, у которого не стало имени.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Unlinked {
    /// Содержимое осталось в истории ([`crate::history`]).
    Kept,
    /// Блоки свободны в той же транзакции.
    Freed,
    /// Блоки освободит [`Volume::bury`].
    Dying,
}

/// Что сделал перенос.
struct Renamed<'a> {
    oid: u64,
    /// Замещённый, если цель существовала, и имя, под которым его помнит
    /// история.
    replaced: Option<(u64, Option<&'a [u8]>)>,
    /// Куда встал дом форков переносимого.
    settled: Option<Settled>,
}

impl<D: BlockDevice> Volume<D> {
    // ---- Головы ----------------------------------------------------------------

    /// Полная голова объекта для правки; мини-голова становится полной
    /// (§4.3) в той же операции.
    pub(crate) fn head_for_write(&mut self, oid: u64) -> HlfsResult<Head> {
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
        self.put_head(&mut h)?;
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

    pub(crate) fn put_head(&mut self, head: &mut Head) -> HlfsResult<()> {
        self.unload_head(head)?;
        let mut buf = Box::new([0u8; BLK]);
        head.pack_into(&mut buf);
        self.put_block(head.self_lba, buf);
        Ok(())
    }

    /// Новое поколение содержимого: голова и запись таблицы.
    pub(crate) fn save_content(&mut self, head: &mut Head, gen: u32) -> HlfsResult<()> {
        head.gen = gen;
        head.mtime = self.wall_ns;
        self.put_head(head)?;
        let oe = self.entry_of(head.oid)?;
        self.set_object(head.oid, Some(ObjEntry { gen, ..oe }));
        Ok(())
    }

    /// Объекта больше нет: блоки свободны, записи таблицы нет.
    pub(crate) fn drop_object(&mut self, oe: &ObjEntry) -> HlfsResult<()> {
        match &*self.load_head(oe)? {
            HeadRef::Full(h) if h.kind == KIND_DIR => {
                if h.flags & HEAD_RESIDENT == 0 {
                    for leaf in self.walk_leaves(h, |_, _| {})? {
                        self.drop_run(leaf.lba, 1);
                    }
                }
                self.drop_run(oe.lba, 1);
            }
            HeadRef::Full(h) => {
                debug_assert!(h.ver_last == 0, "версии уходят раньше файла");
                self.drop_content(&mut h.clone())?;
                self.drop_run(oe.lba, 1);
            }
            HeadRef::Mini(m) => {
                self.lose(m.extents.clone())?;
                self.clear_slot(oe)?;
            }
        }
        if self.rules.contains_key(&oe.oid) {
            self.put_rule(oe.oid, None)?;
        }
        self.set_object(oe.oid, None);
        Ok(())
    }

    /// Блоки содержимого файла и его карты больше не нужны.
    fn drop_content(&mut self, h: &mut Head) -> HlfsResult<()> {
        if !h.crooked.is_empty() {
            return self.lose(h.crooked.iter().flat_map(|e| e.in_pages(h.cap)).collect());
        }
        let map = h.map();
        let found = self.extents_in(&map, 0, map.pages)?;
        self.retire(h, found.extents.into_iter().map(|(_, e)| e).collect(), found.nodes)
    }

    // ---- Удаление по частям ------------------------------------------------------

    /// Операция, которая оставляет объект без имени. Файл, чьи блоки не
    /// освободить в той же транзакции (карта велика или испорчена, не
    /// помещается в кольцо), теряет в ней только имя. `keep` — содержимое
    /// останется в истории; но если ей нет места или она испорчена, удалить
    /// важнее.
    pub(crate) fn unlinking<T>(&mut self, keep: bool, mut op: impl FnMut(&mut Self, Unlinked) -> HlfsResult<T>) -> HlfsResult<T> {
        let alone = !self.grouped;
        if keep {
            match self.mutate(|v| op(v, Unlinked::Kept)) {
                Err(HlfsError::NoSpace | HlfsError::Corrupt(_)) if alone => self.unkept += 1,
                r => return r,
            }
        }
        if alone {
            match self.mutate(|v| op(v, Unlinked::Freed)) {
                Err(HlfsError::NoSpace) if self.ring_short => {}
                Err(HlfsError::Corrupt(_)) => {}
                r => return r,
            }
        }
        // Внутри группы второй попытки нет: дерево — сразу по частям.
        self.mutate(|v| op(v, Unlinked::Dying))
    }

    /// Содержимое объекта больше никому не нужно; `line` — вместе с прежними
    /// файлами документа.
    pub(crate) fn unlink_object(&mut self, oe: &ObjEntry, how: Unlinked, line: bool) -> HlfsResult<()> {
        // Чья голова не читается, о линии не скажет: её файлы состарятся сами.
        let line = line && self.load_head(oe).is_ok_and(|hr| hr.line() != 0);
        let at_once = match how {
            _ if oe.kind == KIND_DIR as u8 => self.dir_entry_count(oe.oid).is_ok_and(|n| n == 0),
            _ if line => false,
            Unlinked::Freed => {
                let hr = self.load_head(oe)?;
                hr.ver_last() == 0 && !self.map_is_long(&hr.map())?
            }
            // Ошибка чтения дерева истории откатила бы всю группу: правило
            // снимется потом.
            _ => {
                let plain = self.grouped && !self.rules.contains_key(&oe.oid);
                plain && self.load_head(oe).is_ok_and(|hr| hr.ver_last() == 0 && hr.map().root == 0)
            }
        };
        if at_once {
            return self.drop_object(oe);
        }
        self.set_object(oe.oid, Some(ObjEntry { kind: KIND_DYING as u8, dropping: line, ..oe.clone() }));
        self.dying.push(oe.oid);
        Ok(())
    }

    /// Освободить блоки объектов без имени и удалённых версий, по частям. Их
    /// уже не видно, и отказ здесь — не отказ операции, которая их удалила:
    /// чему не хватило кольца, дождётся следующей правки, а нечитаемая
    /// карта — `fsck`. За раз — не больше [`BURY_MOST`] объектов: большое
    /// дерево доделают следующие правки и [`Volume::tidy`].
    pub(crate) fn bury(&mut self) {
        if self.grouped || self.poisoned || self.dying.is_empty() {
            return;
        }
        // Вложенные правки зовут `bury` снова: ни отложенных, ни отпущенных
        // деревом они видеть не должны, иначе каждая пробовала бы их заново,
        // а глубокое дерево заняло бы весь стек.
        let mut queue = core::mem::take(&mut self.dying);
        let mut later = Vec::new();
        let busy = core::mem::replace(&mut self.aging.busy, true);
        let mut at = 0;
        while at < queue.len().min(BURY_MOST) {
            let oid = queue[at];
            at += 1;
            let mut step = FREE_STEP;
            loop {
                let r = self.mutate(|v| v.bury_part(oid, step));
                queue.append(&mut self.dying);
                match r {
                    Ok(true) => {
                        if self.obj_index(oid).is_none() {
                            self.forget_object(oid);
                        }
                        break;
                    }
                    Ok(false) => {}
                    Err(HlfsError::NoSpace) if self.ring_short && step > 1 => step /= 2,
                    Err(HlfsError::NoSpace) => {
                        later.push(oid);
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        self.aging.unburied = at < queue.len();
        self.dying = queue.split_off(at);
        self.dying.append(&mut later);
        self.aging.busy = busy;
    }

    /// Шаг [`Self::bury`]: освободить не больше `step` прогонов объекта;
    /// `true` — нечего.
    pub(crate) fn bury_part(&mut self, oid: u64, step: usize) -> HlfsResult<bool> {
        // Группа, снявшая имя или версию, могла откатиться.
        let Some(oe) = self.obj_index(oid).map(|i| self.objs[i].clone()) else { return Ok(true) };
        if oe.kind != KIND_DYING as u8 {
            return if oe.dropping { self.drop_part(&oe, step) } else { Ok(true) };
        }
        if oe.dropping && !self.forget_line(&oe, step)? {
            return Ok(false);
        }
        Ok(self.forget_part(&oe, step)? && self.free_part(&oe, step)?)
    }

    /// Последние `step` экстентов файла без имени — свободны, а каталог
    /// отпустил столько же записей; `true` — не осталось ни их, ни объекта.
    fn free_part(&mut self, oe: &ObjEntry, step: usize) -> HlfsResult<bool> {
        let hr = self.load_head(oe)?;
        if hr.kind() == KIND_DIR {
            let empty = self.empty_part(oe, step)?;
            if empty {
                self.drop_object(oe)?;
            }
            return Ok(empty);
        }
        if let HeadRef::Full(h) = &*hr {
            let map = h.map();
            let cut = match h.crooked.is_empty() {
                true => self.last_extents(&map, 0, step)?,
                false => 0,
            };
            if cut > 0 {
                let mut head = h.clone();
                self.splice(&mut head, map.pages, &[Edit { a: cut, b: map.pages, new: Vec::new() }])?;
                head.size = cut * BLK as u64;
                self.put_head(&mut head)?;
                return Ok(false);
            }
        }
        self.drop_object(oe)?;
        Ok(true)
    }

    /// Подсказка размещения: голова родителя (§4.8).
    pub(crate) fn head_hint(&self, oid: u64) -> u64 {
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
    pub(crate) fn edit_dir(&mut self, dir: u64, gone: &[(u64, &[u8])], new: Option<DirEntryRec>) -> HlfsResult<()> {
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
            return self.put_head(&mut head);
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
            self.put_head(&mut head)?;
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
        self.index_born(oid, dir_oid, name, kind, data);
        Ok(oid)
    }

    /// Индекс (§13): документ родился; начальный поток — в термы сразу (без
    /// повторного чтения с носителя).
    pub(crate) fn index_born(&mut self, oid: u64, dir: u64, name: &[u8], kind: u16, data: &[u8]) {
        if self.grouped {
            self.index_undo.push(IndexUndo::Remove { oid });
        }
        self.index.note_create(oid, dir, name, kind as u8, data);
    }

    pub(crate) fn create_inner(&mut self, dir_oid: u64, name: &[u8], kind: u16, data: &[u8]) -> HlfsResult<u64> {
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
        self.changeable(dir_oid)?;
        DirEntryRec::validate_name(name)?;
        match self.lookup(dir_oid, name) {
            Err(HlfsError::Noent) => {}
            Ok(_) => return Err(HlfsError::Exists),
            // Каталог не читается: есть ли там имя, неизвестно.
            Err(e) => return Err(e),
        }
        self.grow(1 + if data.len() > RESIDENT_MAX { pages_of(data.len() as u64) } else { 0 })?;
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
        self.set_object(oid, Some(ObjEntry { oid, lba: head.self_lba, slot: 0, gen: 1, kind: kind as u8, dropping: false }));
        self.put_head(&mut head)?;
        self.edit_dir(dir_oid, &[], Some(DirEntryRec::new(oid, kind as u8, name, &self.sb.uuid)?))?;
        Ok(oid)
    }

    /// Содержимое файла целиком — в голову или в группы; прежнее свободно.
    fn fill(&mut self, head: &mut Head, data: &[u8], gen: u32) -> HlfsResult<()> {
        self.drop_content(head)?;
        head.size = data.len() as u64;
        head.resident = [0u8; RESIDENT_MAX];
        head.extents.clear();
        head.crooked.clear();
        head.ext_tree = 0;
        if data.len() <= RESIDENT_MAX {
            head.flags |= HEAD_RESIDENT;
            head.resident[..data.len()].copy_from_slice(data);
        } else {
            head.flags &= !HEAD_RESIDENT;
            head.extents = self.write_pages(head, gen, 0, data)?;
        }
        Ok(())
    }

    /// Заменить содержимое файла целиком — одной операцией: читатель
    /// видит прежнее или новое, не смесь (зеркало индекса, §13).
    pub(crate) fn replace_content(&mut self, oid: u64, data: &[u8]) -> HlfsResult<()> {
        self.mutate(|v| {
            let mut head = v.head_for_write(oid)?;
            let gen = head.gen.wrapping_add(1);
            v.fill(&mut head, data, gen)?;
            v.save_content(&mut head, gen)
        })
    }

    /// Запись мимо ожидания ([`crate::pending`]). Запись, которой не хватило
    /// кольца, делится пополам по границе страницы.
    pub(crate) fn write_direct(&mut self, oid: u64, off: u64, data: &[u8]) -> HlfsResult<()> {
        let r = self.mutate(|v| v.write_inner(oid, off, data));
        let half = ((off + data.len() as u64 / 2) / BLK as u64 * BLK as u64).saturating_sub(off) as usize;
        if matches!(r, Err(HlfsError::NoSpace)) && self.ring_short && half > 0 {
            self.write_direct(oid, off, &data[..half])?;
            return self.write_direct(oid, off + half as u64, &data[half..]);
        }
        r?;
        // Индекс: содержимое изменилось — термы недействительны
        // (зеркало объекта OID 5 самого индекса не трогает — граница
        // в `note_write`).
        self.note_content(oid);
        Ok(())
    }

    /// Готовые страницы файла — на диск, одной операцией; не хватило кольца —
    /// двумя половинами. `time` — когда их записали.
    pub(crate) fn write_pieces(&mut self, oid: u64, pieces: &[Piece<'_>], time: u64) -> HlfsResult<()> {
        let r = self.mutate(|v| {
            let mut head = v.head_for_write(oid)?;
            let gen = head.gen.wrapping_add(1);
            let now = core::mem::replace(&mut v.wall_ns, time);
            let r = v.put_pieces(&mut head, gen, pieces);
            v.wall_ns = now;
            r
        });
        if !(matches!(r, Err(HlfsError::NoSpace)) && self.ring_short) {
            return r;
        }
        let (left, right) = pieces.split_at(pieces.len() / 2);
        if !left.is_empty() {
            self.write_pieces(oid, left, time)?;
            return self.write_pieces(oid, right, time);
        }
        let (page, bytes) = right[0];
        let half = pages_of(bytes.len() as u64) / 2;
        if half == 0 {
            return r;
        }
        let (left, right) = bytes.split_at(half as usize * BLK);
        self.write_pieces(oid, &[(page, left)], time)?;
        self.write_pieces(oid, &[(page + half, right)], time)
    }

    pub(crate) fn note_content(&mut self, oid: u64) {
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
        let size = head.size;
        let new_size = end.max(size);
        let gen = head.gen.wrapping_add(1);
        let resident = head.flags & HEAD_RESIDENT != 0;

        // 1. Малый resident-файл остаётся resident.
        if resident && new_size <= RESIDENT_MAX as u64 {
            if off > size {
                // Промежуток за прежним концом — нули (§5).
                head.resident[size as usize..off as usize].fill(0);
            }
            head.resident[off as usize..end as usize].copy_from_slice(data);
            head.size = new_size;
            return self.save_content(&mut head, gen);
        }
        self.straight(&head)?;

        // 2. Тронутые страницы [a, b); края, которых запись не касается, —
        // из прежнего содержимого.
        let page = BLK as u64;
        let (a, b) = (off / page, pages_of(end));
        let (start, stop) = (a * page, (b * page).min(new_size));
        let mut bytes = alloc::vec![0u8; (stop - start) as usize];
        for (from, to) in [(start, off.min(size)), (end, stop.min(size))] {
            if from < to {
                self.read_head(&head, from, &mut bytes[(from - start) as usize..(to - start) as usize])?;
            }
        }
        bytes[(off - start) as usize..(end - start) as usize].copy_from_slice(data);
        self.put_pieces(&mut head, gen, &[(a, &bytes)])
    }

    /// Страницы файла — на новое место, их прежние экстенты теряют их, голова
    /// записана. Куски — по порядку и без перекрытий; промежуток за прежним
    /// концом становится дырой.
    fn put_pieces(&mut self, head: &mut Head, gen: u32, pieces: &[Piece<'_>]) -> HlfsResult<()> {
        let Some(&(last, bytes)) = pieces.last() else { return Ok(()) };
        let page = BLK as u64;
        let (size, end) = (head.size, last * page + bytes.len() as u64);
        let resident = head.flags & HEAD_RESIDENT != 0;
        head.size = end.max(size);
        if resident && head.size <= RESIDENT_MAX as u64 {
            head.resident[..bytes.len()].copy_from_slice(bytes);
            return self.save_content(head, gen);
        }
        self.straight(head)?;
        // Страница resident-файла, которой куски не касаются, и мелкие группы
        // перед дописанным.
        let was = head.resident;
        let mut pieces = pieces.to_vec();
        if resident && size > 0 && pieces[0].0 > 0 {
            pieces.insert(0, (0, &was[..size as usize]));
        }
        let mut pages = if resident { 0 } else { pages_of(size) };
        let joined;
        if end > size && last <= pages {
            let floor = pieces.len().checked_sub(2).map_or(0, |i| pieces[i].0 + pages_of(pieces[i].1.len() as u64));
            let map = Map { pages, ..head.map() };
            let start = self.join_start(&map, last, (size, end), floor)?;
            if start < last {
                let mut all = alloc::vec![0u8; ((last - start) * page) as usize];
                self.read_map(&map, start * page, &mut all)?;
                all.extend_from_slice(bytes);
                joined = all;
                *pieces.last_mut().expect("не пуст") = (start, &joined);
            }
        }
        self.grow_over(head, pages, &pieces)?;
        head.flags &= !HEAD_RESIDENT;
        head.resident = [0u8; RESIDENT_MAX];
        let written = self.write_groups(head, gen, &pieces)?;
        let mut written = written.into_iter().peekable();
        let old = pages;
        let mut edits = Vec::with_capacity(pieces.len());
        for (a, bytes) in pieces {
            let b = a + pages_of(bytes.len() as u64);
            let mut new = Vec::new();
            Extent::holes(a.saturating_sub(pages), head.ver_cur + 1).for_each(|e| e.push(&mut new));
            while let Some((_, e)) = written.next_if(|(at, _)| *at < b) {
                e.push(&mut new);
            }
            edits.push(Edit { a: a.min(old), b: b.min(old), new });
            pages = pages.max(b);
        }
        self.splice(head, old, &edits)?;
        self.save_content(head, gen)
    }

    /// [`Volume::grow`] для кусков поверх карты длиной `pages`: переписанные
    /// страницы не прибавляются, если только прежние не закреплены.
    fn grow_over(&mut self, head: &Head, pages: u64, pieces: &[Piece<'_>]) -> HlfsResult<()> {
        let all = pieces.iter().map(|(_, bytes)| pages_of(bytes.len() as u64)).sum();
        if self.settling || self.may_grow(all) {
            return Ok(());
        }
        let map = Map { pages, ..head.map() };
        let mut lost = 0;
        for (a, bytes) in pieces.iter().filter(|_| !head.pinned()) {
            let (a, b) = ((*a).min(pages), (a + pages_of(bytes.len() as u64)).min(pages));
            if a < b {
                let found = self.extents_in(&map, a, b)?.extents;
                lost += found.iter().filter(|(_, e)| !e.is_hole()).map(|(at, e)| (at + u64::from(e.pages)).min(b) - (*at).max(a)).sum::<u64>();
            }
        }
        self.grow(all - lost)
    }

    /// Файл, чью карту можно править.
    fn straight(&self, head: &Head) -> HlfsResult<()> {
        if head.crooked.is_empty() {
            return Ok(());
        }
        Err(HlfsError::Corrupt(format!("obj {}: короткий кластер в середине файла; его можно прочитать и удалить", head.oid)))
    }

    /// Сколько страниц переписывают вместе, когда дописывание их заполнило:
    /// кластер и 16, большее — первым.
    pub(crate) fn join_units(&self) -> [u64; 2] {
        let cluster = u64::from(self.sb.cluster_cap) / BLK as u64;
        [cluster.max(16), cluster.min(16)]
    }

    /// Страница, с которой писать дописывание `[a, end)` файла, в котором
    /// было `size` байт, но не раньше `floor`. Мелкие дописи с `fsync`
    /// ложатся группами в страницу; когда они заполняют 16 страниц, а затем
    /// кластер, те переписываются одной группой. Каждый байт пишется не
    /// больше трёх раз, и журнал приложения не остаётся россыпью. На почти
    /// полном томе лишних блоков нет — не будет и слияния.
    fn join_start(&mut self, map: &Map<'_>, a: u64, (size, end): (u64, u64), floor: u64) -> HlfsResult<u64> {
        let units = self.join_units();
        let spare = self.alloc.data_blocks() > self.owed.blocks(&self.map_limits) + 4 * units[0];
        for unit in units {
            let start = size / BLK as u64 / unit * unit;
            if spare && end / BLK as u64 / unit * unit > start && start < a && start >= floor {
                let have = self.extents_in(map, start, a)?.extents;
                if have.len() > 1 && have.iter().all(|(_, e)| !e.is_hole()) {
                    return Ok(start);
                }
            }
        }
        Ok(a)
    }

    /// Общий страж мутации файла: вид — FILE, OID — пользовательский
    /// (системные объекты и зеркало индекса — никогда).
    pub(crate) fn guard_user_file(&self, oid: u64) -> HlfsResult<()> {
        if self.entry_of(oid)?.kind != KIND_FILE as u8 {
            return Err(HlfsError::IsDir);
        }
        if oid <= OID_INDEX {
            return Err(HlfsError::Inval(format!("служебный объект {oid}")));
        }
        Ok(())
    }

    /// `truncate` (§5): сменить размер файла. Уменьшение освобождает
    /// страницы за границей, а граничную переписывает короче; увеличение —
    /// дыра до нового конца (§4.3). Resident-файл ≤ RESIDENT_MAX остаётся
    /// resident, вырастая — уходит в группы. Хвост дописывания сбрасывается
    /// до усечения.
    ///
    /// Уменьшение, которому не хватает кольца, идёт с конца по частям, а
    /// если негде переписать граничную страницу, сначала уходят те, что за
    /// ней: после обрыва питания размер может оказаться промежуточным.
    pub fn truncate(&mut self, oid: u64, new_size: u64) -> HlfsResult<()> {
        if new_size > MAX_FILE_BYTES {
            return Err(HlfsError::Range);
        }
        self.changeable(oid)?;
        self.settle(oid)?;
        if self.stat_stored(oid)?.size != new_size {
            self.keep_if_due(oid)?;
        }
        let whole = pages_of(new_size) * BLK as u64;
        let alone = !self.grouped;
        let mut step = CUT_STEP;
        loop {
            match self.mutate(|v| v.truncate_inner(oid, new_size, step)) {
                Ok(true) => break,
                Ok(false) => {}
                Err(HlfsError::NoSpace) if self.ring_short && step > 1 => step = (step / 2).min(FREE_STEP),
                Err(HlfsError::NoSpace) if alone && whole > new_size && self.stat_stored(oid)?.size > whole => {
                    self.truncate(oid, whole)?;
                }
                Err(e) => return Err(e),
            }
        }
        self.note_content(oid);
        Ok(())
    }

    /// Уменьшение снимает не больше `step` экстентов; `true` — размер уже
    /// такой, как просили.
    fn truncate_inner(&mut self, oid: u64, new_size: u64, step: usize) -> HlfsResult<bool> {
        self.guard_user_file(oid)?;
        if new_size == self.stat_stored(oid)?.size {
            return Ok(true);
        }
        let mut head = self.head_for_write(oid)?;
        let size = head.size;
        let gen = head.gen.wrapping_add(1);
        let resident = head.flags & HEAD_RESIDENT != 0;
        if resident && new_size <= RESIDENT_MAX as u64 {
            if new_size < size {
                head.resident[new_size as usize..size as usize].fill(0);
            }
            head.size = new_size;
            self.save_content(&mut head, gen)?;
            return Ok(true);
        }
        self.straight(&head)?;
        let page = BLK as u64;
        let pages = head.map().pages;
        if new_size > size {
            let (mut new, mut known) = (Vec::new(), pages);
            if resident && size > 0 {
                self.grow(1)?;
                new = self.write_pages(&head, gen, 0, &head.resident[..size as usize])?;
                known = 1;
            }
            Extent::holes(pages_of(new_size) - known, head.ver_cur + 1).for_each(|e| e.push(&mut new));
            head.flags &= !HEAD_RESIDENT;
            head.resident = [0u8; RESIDENT_MAX];
            self.splice(&mut head, pages, &[Edit { a: pages, b: pages, new }])?;
            head.size = new_size;
            self.save_content(&mut head, gen)?;
            return Ok(true);
        }
        let keep = pages_of(new_size);
        let cut = self.last_extents(&head.map(), keep, step)?;
        if cut > keep {
            self.splice(&mut head, pages, &[Edit { a: cut, b: pages, new: Vec::new() }])?;
            head.size = cut * page;
            self.save_content(&mut head, gen)?;
            return Ok(false);
        }
        // Граничная страница — заново: за новым концом в ней прежние байты,
        // и рост файла открыл бы их.
        let mut new = Vec::new();
        let edge = new_size % page;
        if edge != 0 && self.extents_in(&head.map(), keep - 1, keep)?.extents.iter().any(|(_, e)| !e.is_hole()) {
            let mut bytes = alloc::vec![0u8; edge as usize];
            self.read_head(&head, new_size - edge, &mut bytes)?;
            new = self.write_pages(&head, gen, keep - 1, &bytes)?;
        }
        let from = keep - new.len() as u64;
        self.splice(&mut head, pages, &[Edit { a: from, b: pages, new }])?;
        if new_size == 0 {
            // Пустой файл — resident (как новорождённый).
            head.flags |= HEAD_RESIDENT;
        }
        head.size = new_size;
        self.save_content(&mut head, gen)?;
        Ok(true)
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
    /// каталог (I4, I7); возвращает OID отвязанного. Где ведётся история,
    /// он остаётся в корзине.
    pub fn remove_in(&mut self, dir_oid: u64, name: &[u8]) -> HlfsResult<u64> {
        self.remove_entry(dir_oid, name, false)
    }

    /// Удалить каталог вместе со всем, что в нём, одним действием: видно либо
    /// всё дерево, либо ничего. Не в группе: дерево освобождается по частям.
    pub fn remove_tree_in(&mut self, dir_oid: u64, name: &[u8]) -> HlfsResult<u64> {
        if self.grouped {
            return Err(HlfsError::Inval("дерево не удаляют внутри группы".into()));
        }
        self.remove_entry(dir_oid, name, true)
    }

    fn remove_entry(&mut self, dir_oid: u64, name: &[u8], tree: bool) -> HlfsResult<u64> {
        self.changeable(dir_oid)?;
        let forks = self.forks_of(dir_oid)?;
        let home = self.home_in(forks.as_ref(), name)?;
        let keep = match self.lookup(dir_oid, name) {
            Ok(oe) if self.guard_unlink(&oe, tree).is_ok() => self.stays(&oe, None, home.as_ref())?,
            _ => false,
        };
        let (removed, kept) = self.unlinking(keep, |v, how| v.remove_inner(dir_oid, name, how, home.as_ref(), tree))?;
        self.lost_name(removed, kept.then_some(name));
        if let Some(home) = &home {
            self.index_homeless(home, kept);
        }
        if kept {
            self.count_later(dir_oid, removed);
        }
        self.bury();
        Ok(removed)
    }

    /// Объекта больше нет (удалён или замещён `rename`): снять ждущее
    /// и документ индекса (пустые каталоги тоже искались). В группе
    /// обратный шаг помнит (родитель, имя, вид) — откат вернёт запись.
    pub(crate) fn forget_object(&mut self, removed: u64) {
        self.drop_pending(removed);
        self.sessions.remove(&removed);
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

    fn remove_inner(&mut self, dir_oid: u64, name: &[u8], how: Unlinked, home: Option<&Home>, tree: bool) -> HlfsResult<(u64, bool)> {
        if self.entry_of(dir_oid)?.kind != KIND_DIR as u8 {
            return Err(HlfsError::NotDir);
        }
        let target = self.lookup(dir_oid, name)?;
        self.guard_unlink(&target, tree)?;
        self.edit_dir(dir_oid, &[(target.oid, name)], None)?;
        if let Some(home) = home {
            self.leave_home(dir_oid, name, home)?;
        }
        self.unnamed(&target, home, (dir_oid, name), how)?;
        Ok((target.oid, how == Unlinked::Kept))
    }

    /// Имени у объекта больше нет, как и у его форков: он в корзине под
    /// прежним местом `was` или никому не нужен.
    fn unnamed(&mut self, oe: &ObjEntry, home: Option<&Home>, was: (u64, &[u8]), how: Unlinked) -> HlfsResult<()> {
        if how == Unlinked::Kept {
            return self.to_trash(oe, was, home.map_or(0, |home| home.oid));
        }
        self.unlink_object(oe, how, true)?;
        match home {
            Some(home) => {
                let home = self.entry_of(home.oid)?;
                self.unlink_object(&home, how, true)
            }
            None => Ok(()),
        }
    }

    /// Объект можно отвязать: не служебный и — если не всё дерево — не
    /// каталог с записями. Одни `.forks` — не запись: это форки, чьих файлов
    /// уже нет (их оставляли прежние сборки), и видеть их некому.
    fn guard_unlink(&mut self, oe: &ObjEntry, tree: bool) -> HlfsResult<()> {
        if oe.oid <= OID_INDEX {
            return Err(HlfsError::Inval("зарезервированный OID".into()));
        }
        if !tree && oe.kind == KIND_DIR as u8 && self.dir_entry_count_excluding(oe.oid, FORKS)? != 0 {
            return Err(HlfsError::NotEmpty);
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
    /// Замена файла — точка, где пишут «новый файл поверх старого»: ждущее
    /// у переносимого уйдёт в ту же транзакцию или раньше (НФТ-3), и после
    /// обрыва виден либо старый файл, либо новый целиком. Где ведётся
    /// история, старый — прежнее состояние нового или лежит в корзине.
    ///
    /// Уходя туда, где истории нет, объект уносит её с собой: он получает
    /// собственное правило. Иначе перенос был бы способом уничтожить её без
    /// права на это. Не записать правило — не перенести.
    pub fn rename_in(&mut self, old_dir: u64, old_name: &[u8], new_dir: u64, new_name: &[u8]) -> HlfsResult<u64> {
        let (from, to) = ((old_dir, old_name), (new_dir, new_name));
        let homes = match from == to {
            true => [None, None],
            false => {
                let old = self.forks_of(old_dir)?;
                let new = if old_dir == new_dir { old.clone() } else { self.forks_of(new_dir)? };
                [self.home_in(old.as_ref(), old_name)?, self.home_in(new.as_ref(), new_name)?]
            }
        };
        let keep = match (self.lookup(old_dir, old_name), self.lookup(new_dir, new_name)) {
            (Ok(new), Ok(old)) if new.oid != old.oid && self.guard_unlink(&old, false).is_ok() => {
                self.stays(&old, Some(&new), homes[1].as_ref())?
            }
            _ => false,
        };
        let Renamed { oid, replaced, settled } = self.unlinking(keep, |v, how| v.rename_inner(from, to, homes.each_ref().map(Option::as_ref), how))?;
        if let Some((replaced, kept)) = replaced {
            self.lost_name(replaced, kept);
            self.count_later(new_dir, replaced);
        }
        if let Some(home) = &homes[1] {
            self.index_homeless(home, replaced.is_some_and(|(_, kept)| kept.is_some_and(|name| name != LINE_NAME)));
        }
        if let (Some(home), Some(settled)) = (&homes[0], &settled) {
            if home.last && home.all != settled.all {
                self.forget_object(home.all);
            }
            self.index_home(new_dir, new_name, home.oid, settled);
        }
        // Время головы — и у того, что ещё ждёт.
        if let Some(p) = self.pending.get_mut(&oid) {
            p.time = self.wall_ns;
        }
        // Индекс: перенос записи — (родитель, имя); потомки каталога
        // не трогаются (пути собираются через OID переносимого).
        self.index_move(oid, new_dir, new_name);
        self.bury();
        Ok(oid)
    }

    /// `homes` — дома форков переносимого и замещаемого.
    fn rename_inner<'a>(
        &mut self,
        (old_dir, old_name): (u64, &[u8]),
        (new_dir, new_name): (u64, &'a [u8]),
        homes: [Option<&Home>; 2],
        how: Unlinked,
    ) -> HlfsResult<Renamed<'a>> {
        for dir in [old_dir, new_dir] {
            if self.entry_of(dir)?.kind != KIND_DIR as u8 {
                return Err(HlfsError::NotDir);
            }
            self.changeable(dir)?;
        }
        DirEntryRec::validate_name(old_name)?;
        DirEntryRec::validate_name(new_name)?;
        let target = self.lookup(old_dir, old_name)?;
        if target.oid <= OID_INDEX {
            return Err(HlfsError::Inval("зарезервированный OID".into()));
        }
        // POSIX no-op: ровно тот же (каталог, имя).
        if old_dir == new_dir && old_name == new_name {
            return Ok(Renamed { oid: target.oid, replaced: None, settled: None });
        }
        let leaves = self.has_history(target.oid) && !self.rule_of(target.oid).unwrap_or_else(|| self.has_history(new_dir));
        let replaced = match self.lookup(new_dir, new_name) {
            // Одного имени на OID не бывает (§12 №6).
            Ok(rp) if rp.oid == target.oid => {
                return Err(HlfsError::Corrupt(format!("obj {} уже связан в цели", rp.oid)));
            }
            Ok(rp) => {
                self.guard_unlink(&rp, false)?;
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
        // Дом замещаемого уходит первым: в тот же `.forks` может встать новый.
        if let Some(home) = homes[1] {
            self.leave_home(new_dir, new_name, home)?;
        }
        let settled = match homes[0] {
            Some(home) if old_dir == new_dir => {
                let entry = DirEntryRec::new(home.oid, self.entry_of(home.oid)?.kind, new_name, &self.sb.uuid)?;
                self.edit_dir(home.all, &[(home.oid, old_name)], Some(entry))?;
                Some(Settled { all: home.all, made: false, orphan: None })
            }
            Some(home) => {
                self.leave_home(old_dir, old_name, home)?;
                Some(self.enter_home(new_dir, new_name, home.oid)?)
            }
            None => None,
        };
        if leaves {
            self.put_rule(target.oid, Some(true))?;
        }
        let (mut kept, mut joined) = (None, None);
        if let Some(rp) = &replaced {
            if how == Unlinked::Kept {
                joined = self.succeed(rp, &target)?;
            }
            kept = match joined {
                Some(_) => {
                    // Форки — у нынешнего состояния документа, не у прежних.
                    if let Some(home) = homes[1] {
                        let home = self.entry_of(home.oid)?;
                        self.unlink_object(&home, Unlinked::Dying, true)?;
                    }
                    Some(LINE_NAME)
                }
                None if how == Unlinked::Kept && self.has_history(rp.oid) => {
                    self.unnamed(rp, homes[1], (new_dir, new_name), how)?;
                    Some(new_name)
                }
                None => {
                    let how = if how == Unlinked::Kept { Unlinked::Dying } else { how };
                    self.unnamed(rp, homes[1], (new_dir, new_name), how)?;
                    None
                }
            };
        }
        // mtime без gen (fid'ы живут).
        let mut head = self.head_for_write(target.oid)?;
        head.mtime = self.wall_ns;
        if let Some((line, base, holds)) = joined {
            (head.line, head.ver_base) = (line, base);
            head.flags |= if holds { HEAD_LINE_PINNED } else { 0 };
        }
        self.put_head(&mut head)?;
        Ok(Renamed { oid: target.oid, replaced: gone.map(|oid| (oid, kept)), settled })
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
            v.put_head(&mut head)?;
            let entry = ObjEntry { oid: OID_INDEX, lba: head.self_lba, slot: 0, gen: 1, kind: KIND_FILE as u8, dropping: false };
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
            avail_blocks: self.avail().max(0) as u64,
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
        self.ledger.tick(ns);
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
