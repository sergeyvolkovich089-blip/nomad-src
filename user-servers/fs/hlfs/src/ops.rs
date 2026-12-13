//! Путь записи (M2, §5): `create`/`write`/`remove`/`commit` через журнал.
//! Каждая операция = одна транзакция: образы метаданных (голова, блок HLP1,
//! узлы каталогов, таблица объектов, деревья аллокатора, суперблок) идут
//! в журнал; данные кластеров и заголовки HLG1 пишутся прямо на носитель
//! ДО коммита (§4.9, I2). Аллокатор и ссылки меняются в одной транзакции
//! (I4). Перезапись — копия при записи: новые группы выделяются раньше,
//! чем освобождаются старые, зафиксированные данные не рвутся на месте
//! (НФТ-3). Каталоги — resident или цепочка листьев HLD1; таблица
//! объектов — цепочка листьев HLT1 (внутренние уровни и HLX1 — следующий
//! срез M2, сейчас явный отказ при переполнении).

use crate::allocator::Place;
use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::cluster::{page_crc_of, Group as DiskGroup, GroupEntry};
use crate::format::dir::{pack_resident, DirEntryRec, Hld1Leaf};
use crate::format::head::{check_extent_layout, Extent, Head, Hlp1Block};
use crate::format::objects::{Hlt1Leaf, ObjEntry};
use crate::index::IndexUndo;
use crate::journal::Journal;
use crate::volume::{Group, HeadRef, Images, Undo, Volume};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;


/// Статистика `df`.
#[derive(Debug, Clone)]
pub struct DfStat {
    pub vol_blocks: u64,
    pub free_blocks: u64,
    pub free_extents: u64,
    pub objects: u64,
    pub journal_used: u64,
    pub journal_free: u64,
    pub ag_count: u32,
}

impl<D: BlockDevice> Volume<D> {
    // ---- Сервисное -----------------------------------------------------------

    // ---- Откат незавершённой операции (план №2/№3, 2026-11-15) -------------

    /// Начать операцию: журнал отката пуст. В открытой группе — no-op:
    /// журнал копится с `group_begin` до `group_commit`/отката.
    fn txn_begin(&mut self) {
        if self.group.is_none() {
            self.txn_undo.clear();
        }
    }

    /// Завершить операцию: `Ok` — шаги уже в фиксации, журнал чист;
    /// `Err` — проиграть обратно с конца. В группе отказ операции
    /// откатывает **всю группу** (атомарность батча): вызывающий видит
    /// `Err`, состояние тома — как до `group_begin`. Откат не трогает
    /// `poisoned`: ошибку записи ставит сама точка отказа («исход
    /// неизвестен», §8.6), откат лишь возвращает память к образу
    /// на носителе.
    fn txn_finish<T>(&mut self, r: HlfsResult<T>) -> HlfsResult<T> {
        // Кеш голов чист всегда: мутация (успешная или откаченная)
        // трогала головы — между мутациями кеш честен, во время — пуст.
        self.heads_invalidate();
        if self.group.is_some() {
            if r.is_err() {
                self.group = None;
                // Индекс откатывается тем же моментом (§13): хуки уже
                // отработавших операций группы больше не честны.
                self.index_rollback();
                self.txn_rollback();
                self.txn_undo.clear();
            }
            return r;
        }
        if r.is_err() {
            self.txn_rollback();
        }
        self.txn_undo.clear();
        r
    }

    /// Проиграть журнал отката с конца (обратный порядок — шаги
    /// встречными не путаются).
    fn txn_rollback(&mut self) {
        while let Some(step) = self.txn_undo.pop() {
            match step {
                Undo::Run { lba, n } => self.alloc.free_run(lba, n),
                Undo::ObjHead { oid, lba, gen } => {
                    if let Some(e) = self.obj_index(oid).map(|i| &mut self.objs[i]) {
                        e.lba = lba;
                        e.gen = gen;
                    }
                }
                Undo::ObjPush { oid } => {
                    if let Some(i) = self.obj_index(oid) {
                        self.objs.remove(i);
                    }
                }
                Undo::ObjRemove { entry } => {
                    match self.objs.binary_search_by_key(&entry.oid, |e| e.oid) {
                        Ok(_) => {} // чужая правка — не затираем
                        Err(i) => self.objs.insert(i, entry),
                    }
                }
                Undo::ObjRoot { lba } => self.sb.obj_root = lba,
                Undo::OidNext { prev } => self.sb.oid_next = prev,
            }
        }
    }

    /// Выделение с записью в журнал отката (возврат при ошибке позже).
    fn txn_alloc_run(&mut self, place: &Place, n: u64) -> HlfsResult<u64> {
        let lba = self.alloc.alloc_run(place, n)?;
        self.txn_undo.push(Undo::Run { lba, n });
        Ok(lba)
    }

    /// Лист каталога/таблицы — 1 блок (запись в журнал отката та же).
    fn txn_alloc_leaf(&mut self, hint: u64) -> HlfsResult<u64> {
        let lba = self.alloc.alloc(&Place::Head(hint), 1)?;
        self.txn_undo.push(Undo::Run { lba, n: 1 });
        Ok(lba)
    }

    /// Полная голова — 1 блок, выровненный по 16.
    fn txn_alloc_head(&mut self, hint: u64) -> HlfsResult<u64> {
        let lba = self.alloc.alloc_head(hint)?;
        self.txn_undo.push(Undo::Run { lba, n: 1 });
        Ok(lba)
    }

    /// Освобождение с учётом группы: в открытой группе — отложенно
    /// (до фиксации; откат группы ничего не освобождал — и не вернёт),
    /// вне группы — немедленно (как всегда).
    fn txn_free_run(&mut self, lba: u64, n: u64) {
        if let Some(g) = self.group.as_mut() {
            g.frees.push((lba, n));
        } else {
            self.alloc.free_run(lba, n);
        }
    }

    /// Запись блока данных до коммита (I2). Ошибка — том в read-only
    /// (§8.6/план №3: «исход неизвестен» — честное состояние) и `Err`;
    /// откат операции допишет остальное.
    fn txn_write_data(&mut self, lba: u64, buf: &[u8; BLK]) -> HlfsResult<()> {
        // A block whose older metadata image still sits in the ring
        // would be overwritten by that image at the next checkpoint or
        // replay (freed metadata reused for data — found 2026-12-09 by
        // a remount after an overwrite). Retire the ring first.
        if self.journal.holds_image(lba) {
            if let Err(e) = Journal::checkpoint(&mut self.dev, &mut self.journal, &mut self.sb, &mut self.sb_rot) {
                self.poisoned = true;
                return Err(e);
            }
        }
        if let Err(e) = self.dev.write_block(lba, buf, false) {
            self.poisoned = true;
            return Err(e);
        }
        Ok(())
    }

    /// Правка головы в таблице объектов (старая пара запоминается).
    fn txn_set_obj_head(&mut self, oid: u64, lba: u64, gen: u32) {
        if let Some(e) = self.obj_index(oid).map(|i| &mut self.objs[i]) {
            self.txn_undo.push(Undo::ObjHead { oid, lba: e.lba, gen: e.gen });
            e.lba = lba;
            e.gen = gen;
        }
    }

    /// Push в таблицу объектов (откат снимает).
    fn txn_push_obj(&mut self, entry: ObjEntry) {
        self.txn_undo.push(Undo::ObjPush { oid: entry.oid });
        // Sorted insert (the table's invariant; the push + sort it
        // replaced was O(n log n) per birth).
        let at = match self.objs.binary_search_by_key(&entry.oid, |e| e.oid) {
            Ok(i) => {
                self.objs[i] = entry;
                return;
            }
            Err(i) => i,
        };
        self.objs.insert(at, entry);
    }

    /// Снять объект из таблицы (откат возвращает).
    fn txn_retain_obj(&mut self, oid: u64) {
        if let Some(i) = self.obj_index(oid) {
            self.txn_undo.push(Undo::ObjRemove { entry: self.objs[i].clone() });
            self.objs.remove(i);
        }
    }

    /// Новый корень цепочки HLT1 (откат возвращает прежний).
    fn txn_set_obj_root(&mut self, lba: u64) {
        self.txn_undo.push(Undo::ObjRoot { lba: self.sb.obj_root });
        self.sb.obj_root = lba;
    }

    /// Новый `oid_next` (откат возвращает прежний).
    fn txn_set_oid_next(&mut self, next: u64) {
        self.txn_undo.push(Undo::OidNext { prev: self.sb.oid_next });
        self.sb.oid_next = next;
    }

    fn head_image(head: &Head) -> (u64, [u8; BLK]) {
        let mut buf = [0u8; BLK];
        head.pack_into(&mut buf);
        (head.self_lba, buf)
    }

    /// Образ суперблока (цель — копия A, LBA 0; §4.9: суперблок журналируется).
    fn sb_image(&mut self) -> (u64, [u8; BLK]) {
        self.sb.state = SB_DIRTY;
        self.sb.mount_count = self.mount_count;
        let mut buf = [0u8; BLK];
        self.sb.pack_into(&mut buf);
        (0, buf)
    }

    /// Записать кластер-выровненный диапазон как группы HLG1; страницы и
    /// заголовки — прямо на носитель (до коммита, I2). Возвращает экстенты.
    fn write_groups(
        &mut self,
        oid: u64,
        gen: u32,
        logical_off: u64,
        data: &[u8],
        hint: u64,
    ) -> HlfsResult<Vec<Extent>> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let cap = self.sb.cluster_cap as u64;
        let kmax = group_k_max(self.sb.cluster_cap) as u64;
        let clusters_total = div_ceil(data.len() as u64, cap);
        let mut extents = Vec::new();
        let mut coff = 0u64;
        while coff < clusters_total {
            let k = (clusters_total - coff).min(kmax) as u32;
            let last_len = if (data.len() as u64) % cap != 0
                && coff + k as u64 == clusters_total
            {
                ((data.len() as u64) % cap) as u32
            } else {
                0
            };
            let mut pages = 0u64;
            for i in 0..k as u64 {
                let clen = if last_len != 0 && i + 1 == k as u64 {
                    last_len as u64
                } else {
                    cap
                };
                pages += div_ceil(clen, BLK as u64);
            }
            // Выделение ДО освобождения старых экстентов (НФТ-3); шаг — в
            // журнал отката (ошибка ниже возвращает прогон).
            let run = self.txn_alloc_run(&Place::Near(hint), 1 + pages)?;
            let group_lba = run;
            let payload_lba = run + 1;
            let mut gents: Vec<GroupEntry> = Vec::new();
            for i in 0..k as u64 {
                let clen = if last_len != 0 && i + 1 == k as u64 {
                    last_len as u64
                } else {
                    cap
                };
                gents.push(GroupEntry {
                    logical_off: logical_off + (coff + i) * cap,
                    len: clen as u32,
                    prev_lba: 0,
                    prev_ver: 0,
                    flags: 0,
                });
            }
            let mut gbuf = [0u8; BLK];
            DiskGroup::build(&mut gbuf, oid, gen, payload_lba, &gents, 0)?;
            let base = (coff * cap) as usize;
            let gend = (base + k as usize * cap as usize).min(data.len());
            let mut page = 0u64;
            let mut off = base;
            while off < gend {
                let mut pbuf = [0u8; BLK];
                let n = (gend - off).min(BLK);
                pbuf[..n].copy_from_slice(&data[off..off + n]);
                self.txn_write_data(payload_lba + page, &pbuf)?;
                DiskGroup::set_page_crc_in_buf(
                    &mut gbuf,
                    gents.len(),
                    page,
                    page_crc_of(&pbuf, n),
                );
                page += 1;
                off += n;
            }
            if page != pages {
                return Err(HlfsError::Corrupt("write: подсчёт страниц".into()));
            }
            self.txn_write_data(group_lba, &gbuf)?;
            extents.push(Extent {
                lba: group_lba,
                count: k,
                last_len,
                flags: EXT_GROUPED,
            });
            coff += k as u64;
        }
        Ok(extents)
    }

    /// Дополнить нулями последний кластер файла до `min(граница кластера,
    /// to)` — шаг перед дырой или данными за концом файла. Частичным
    /// бывает только последний экстент: запись меряет экстенты кластерами,
    /// чтение — байтами, и короткий кластер в середине разводит их.
    /// Resident-байты уходят в группу. Возвращает покрытые экстентами
    /// байты; заменённый экстент — в `dropped` (освобождает вызывающий,
    /// после всех выделений).
    fn seal_tail(
        &mut self,
        oid: u64,
        gen: u32,
        head: &mut Head,
        to: u64,
        hint: u64,
        dropped: &mut Vec<Extent>,
    ) -> HlfsResult<u64> {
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
        // Из головы в руках, не через `read(oid)`: промоушен мини-головы
        // уже перевёл таблицу на ещё не записанный блок.
        let old = HeadRef::Full(head.clone());
        self.read_extents(&old, start, &mut bytes[..(size - start) as usize])?;
        let sealed = self.write_groups(oid, gen, start, &bytes, hint)?;
        head.extents.pop();
        head.extents.extend(sealed);
        dropped.push(last);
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

    /// Блоков под экстентом: заголовок группы + страницы.
    fn extent_blocks(ext: &Extent, cap: u64) -> u64 {
        let mut pages = 0u64;
        for i in 0..ext.count as u64 {
            pages += div_ceil(ext.cluster_len(i, cap), BLK as u64);
        }
        1 + pages
    }

    /// Освободить блоки экстента в аллокаторе (той же транзакцией, I4;
    /// в группе — отложенно до фиксации).
    fn free_extent_blocks(&mut self, ext: &Extent) {
        if ext.flags & (EXT_HOLE | EXT_UNWRITTEN) != 0 {
            return;
        }
        let cap = self.sb.cluster_cap as u64;
        let n = Self::extent_blocks(ext, cap);
        self.txn_free_run(ext.lba, n);
    }

    /// Сериализация каталога: resident в голове или цепочка листьев HLD1.
    /// Старые листья HLD1 (если были) освобождаются вызывающим.
    fn pack_dir(&mut self, head: &mut Head, entries: &[DirEntryRec], hint: u64) -> HlfsResult<Images> {
        // Плоская упаковка записей для расчёта.
        let mut flats: Vec<Vec<u8>> = Vec::new();
        for e in entries {
            let mut b = Vec::new();
            put_rec(&mut b, e);
            flats.push(b);
        }
        let mut images: Images = Vec::new();
        if flats.iter().map(|b| b.len()).sum::<usize>() + 2 <= RESIDENT_MAX {
            head.flags = HEAD_RESIDENT;
            head.ext_tree = 0;
            head.extents.clear();
            pack_resident(entries, &mut head.resident)?;
            images.push(Self::head_image(head));
            return Ok(images);
        }
        // Цепочка HLD1: жадное заполнение листьев.
        head.flags = 0;
        head.extents.clear();
        head.resident = [0u8; RESIDENT_MAX];
        let mut leaves: Vec<Vec<DirEntryRec>> = Vec::new();
        let mut cur: Vec<DirEntryRec> = Vec::new();
        let mut cur_bytes = 0usize;
        for (i, e) in entries.iter().enumerate() {
            let n = flats[i].len();
            if cur_bytes + n > BLK - 4 - 32 && !cur.is_empty() {
                leaves.push(cur);
                cur = Vec::new();
                cur_bytes = 0;
            }
            cur_bytes += n;
            cur.push(e.clone());
        }
        if !cur.is_empty() {
            leaves.push(cur);
        }
        let mut leaf_lbas = Vec::new();
        for _ in &leaves {
            let lba = self.txn_alloc_leaf(hint)?;
            leaf_lbas.push(lba);
        }
        for (i, leaf_entries) in leaves.into_iter().enumerate() {
            let lba = leaf_lbas[i];
            let next = leaf_lbas.get(i + 1).copied().unwrap_or(0);
            let leaf = Hld1Leaf {
                self_lba: lba,
                next_lba: next,
                entries: leaf_entries,
            };
            let mut buf = [0u8; BLK];
            leaf.pack_into(&mut buf);
            self.txn_write_data(lba, &buf)?;
            images.push((lba, buf));
        }
        head.ext_tree = leaf_lbas[0];
        images.push(Self::head_image(head));
        Ok(images)
    }

    /// Сериализация таблицы объектов: цепочка листьев HLT1. Старые листья
    /// освобождаются вызывающим после вызова (новые уже выделены).
    fn pack_obj_table(&mut self, hint: u64) -> HlfsResult<Images> {
        let mut images: Images = Vec::new();
        let mut leaf_lbas = Vec::new();
        // Первый проход — только выделения: счёт по длине, без иммутабельного
        // заимствования `objs` поперёк мутабельных вызовов (ребазный конфликт).
        for _ in 0..self.objs.len().div_ceil(HLT1_ENTRIES) {
            let lba = self.txn_alloc_leaf(hint)?;
            leaf_lbas.push(lba);
        }
        for (i, lba) in leaf_lbas.iter().enumerate() {
            let next = leaf_lbas.get(i + 1).copied().unwrap_or(0);
            let lo = i * HLT1_ENTRIES;
            let hi = ((i + 1) * HLT1_ENTRIES).min(self.objs.len());
            let leaf = Hlt1Leaf {
                self_lba: *lba,
                next_lba: next,
                entries: self.objs[lo..hi].to_vec(),
            };
            let mut buf = [0u8; BLK];
            leaf.pack_into(&mut buf);
            self.txn_write_data(*lba, &buf)?;
            images.push((*lba, buf));
        }
        // Честный том всегда несёт корневой каталог — в таблице есть
        // хотя бы один лист; пустая таблица — порча. Отказ вместо
        // индексации в пустоту (аудит 2026-11-14, LOW, крафтовый диск).
        let Some(&root) = leaf_lbas.first() else {
            return Err(HlfsError::Corrupt("obj table: empty".into()));
        };
        self.txn_set_obj_root(root);
        Ok(images)
    }

    /// Текущие листья цепочки HLT1 (до пересборки) — для освобождения.
    fn old_table_leaves(&mut self) -> Vec<u64> {
        let mut out = Vec::new();
        let mut lba = self.sb.obj_root;
        let mut buf = [0u8; BLK];
        let mut hops = 0;
        while lba != 0 && hops < 4096 {
            hops += 1;
            if self.read_through_group(lba, &mut buf).is_err() {
                break;
            }
            if crate::format::get_u32(&buf, 0) != MAGIC_HLT1 {
                break;
            }
            out.push(lba);
            lba = crate::format::get_u64(&buf, 16);
        }
        out
    }

    /// Текущие листья цепочки HLD1 каталога (до пересборки) — для освобождения.
    fn old_dir_leaves(&mut self, ext_tree: u64) -> Vec<u64> {
        let mut out = Vec::new();
        let mut lba = ext_tree;
        let mut buf = [0u8; BLK];
        let mut hops = 0;
        while lba != 0 && hops < 4096 {
            hops += 1;
            if self.read_through_group(lba, &mut buf).is_err() {
                break;
            }
            if crate::format::get_u32(&buf, 0) != MAGIC_HLD1 {
                break;
            }
            out.push(lba);
            lba = crate::format::get_u64(&buf, 16);
        }
        out
    }

    fn free_leaves(&mut self, leaves: &[u64]) {
        for &lba in leaves {
            self.txn_free_run(lba, 1);
        }
    }

    /// Зафиксировать транзакцию: образы аллокатора + суперблок + переданные.
    /// После фиксации образы немедленно пишутся по местам (кеш метаданных
    /// сквозной: чтение идёт с диска); кольцо хранит их до checkpoint —
    /// порча домашних блоков чинится повторным воспроизведением (I1).
    /// Ошибка записи — том в read-only (§8.6).
    fn commit_txn(&mut self, mut images: Images) -> HlfsResult<()> {
        if self.poisoned {
            return Err(HlfsError::Io("том в read-only после ошибки записи (§8.6)".into()));
        }
        // Групповой режим (план №4): образы копятся, журнал молчит —
        // group_commit зафиксирует всё одной транзакцией.
        if let Some(group) = self.group.as_mut() {
            group.images.extend(images);
            return Ok(());
        }
        images.extend(self.alloc.take_images()?);
        images.push(self.sb_image());
        images.sort_by_key(|&(lba, _)| lba);
        let batch: Images = images.clone();
        match Journal::commit_batch(
            &mut self.dev,
            &mut self.journal,
            &mut self.sb,
            &mut self.sb_rot,
            &[batch],
        ) {
            Ok(()) => {}
            Err(e) => {
                // Состояние в памяти могло разойтись с диском — только чтение.
                self.poisoned = true;
                return Err(e);
            }
        }
        // Немедленное применённое отражение (post-commit, безопасно: кольцо
        // остаётся источником восстановления до checkpoint). Ошибка ЗДЕСИ —
        // не откат: транзакция уже durable в кольце, и recovery её применит
        // (replay идемпотентен — аудит 2026-11-14 это подтвердил). Ответ
        // клиенту `Err` в этом месте означает «исход неизвестен», а не
        // «не случилось» — та же семантика, что у записи, чей ответ
        // потерялся в полёте; контракт зафиксирован явно вместо
        // подразумеваемого (аудит 2026-11-14, error-semantics policy).
        for &(lba, buf) in &images {
            if self.dev.write_block(lba, &buf, false).is_err() {
                self.poisoned = true;
                return Err(HlfsError::Io("запись образа домой".into()));
            }
        }
        Ok(())
    }

    /// Подсказка размещения: голова родителя (§4.8).
    fn head_hint(&self, oid: u64) -> u64 {
        self.obj_index(oid)
            .map(|i| self.objs[i].head_block())
            .unwrap_or(self.sb.journal_off + self.sb.journal_len)
    }

    /// Обновить запись таблицы объектов (gen/LBA головы) и пересобрать цепь.
    fn update_obj_entry(&mut self, oid: u64, lba: u64, gen: u32, hint: u64) -> HlfsResult<Images> {
        self.txn_set_obj_head(oid, lba, gen);
        self.pack_obj_table(hint)
    }

    fn wall_time(&self) -> u64 {
        self.wall_ns
    }

    // ---- Операции -------------------------------------------------------------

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
    /// `data` пуст. Одна транзакция: голова + запись каталога родителя +
    /// таблица объектов (I4).
    pub fn create_in(
        &mut self,
        dir_oid: u64,
        name: &[u8],
        kind: u16,
        data: &[u8],
    ) -> HlfsResult<u64> {
        self.txn_begin();
        let r = self.create_in_inner(dir_oid, name, kind, data);
        let oid = self.txn_finish(r)?;
        // Индекс (§13): документ родился; начальный поток — в термы
        // сразу (без повторного чтения с носителя).
        if self.group.is_some() {
            self.index_undo.push(IndexUndo::Remove { oid });
        }
        self.index.note_create(oid, dir_oid, name, kind as u8, data);
        self.index_catch_up();
        Ok(oid)
    }

    fn create_in_inner(
        &mut self,
        dir_oid: u64,
        name: &[u8],
        kind: u16,
        data: &[u8],
    ) -> HlfsResult<u64> {
        if kind != KIND_FILE && kind != KIND_DIR {
            return Err(HlfsError::Inval("kind".into()));
        }
        if kind == KIND_DIR && !data.is_empty() {
            return Err(HlfsError::Inval("каталог не имеет потока данных".into()));
        }
        if data.len() as u64 > MAX_FILE_BYTES {
            return Err(HlfsError::Inval("файл больше предела".into()));
        }
        let parent = self.entry_of(dir_oid)?;
        if parent.kind != KIND_DIR as u8 {
            return Err(HlfsError::NotDir);
        }
        DirEntryRec::validate_name(name)?;
        if self.lookup(dir_oid, name).is_ok() {
            return Err(HlfsError::Inval(format!(
                "имя уже существует: {}",
                String::from_utf8_lossy(name)
            )));
        }
        let oid = self.sb.oid_next;
        if oid > MAX_OBJECTS {
            return Err(HlfsError::Corrupt("предел числа объектов".into()));
        }
        let hint = self.head_hint(dir_oid);
        let time = self.wall_time();
        let old_dir_leaves = {
            let ph = self.load_full_head(dir_oid)?;
            if ph.flags & HEAD_RESIDENT == 0 {
                self.old_dir_leaves(ph.ext_tree)
            } else {
                Vec::new()
            }
        };
        let old_table = self.old_table_leaves();

        let mut images: Images = Vec::new();
        let head_lba = self.txn_alloc_head(hint)?;
        let mut head = if kind == KIND_DIR {
            Head::new_dir(oid, 1)
        } else {
            Head::new_file(oid, 1)
        };
        head.self_lba = head_lba;
        head.cap = self.sb.cluster_cap;
        head.mtime = time;
        head.ctime = time;
        if kind == KIND_FILE {
            if data.len() <= RESIDENT_MAX {
                head.flags = HEAD_RESIDENT;
                head.size = data.len() as u64;
                let mut area = [0u8; RESIDENT_MAX];
                area[..data.len()].copy_from_slice(data);
                head.resident = area;
            } else {
                head.size = data.len() as u64;
                head.extents = self.write_groups(oid, 1, 0, data, hint)?;
            }
        }
        images.push(Self::head_image(&head));

        // Каталог родителя.
        let mut entries = self.readdir(dir_oid)?;
        entries.push(DirEntryRec::new(oid, kind as u8, name, &self.sb.uuid)?);
        entries.sort_by(|a, b| (a.hash, &a.name).cmp(&(b.hash, &b.name)));
        let mut parent_head = self.load_full_head(dir_oid)?;
        images.extend(self.pack_dir(&mut parent_head, &entries, hint)?);

        // Таблица объектов.
        self.txn_push_obj(ObjEntry {
            oid,
            lba: head_lba,
            gen: 1,
            kind: kind as u8,
        });
        images.extend(self.pack_obj_table(hint)?);
        self.free_leaves(&old_dir_leaves);
        self.free_leaves(&old_table);

        self.txn_set_oid_next(oid + 1);
        self.commit_txn(images)?;
        Ok(oid)
    }

    /// `write` (§5). Малые resident-файлы обновляются в голове; большие —
    /// копия при записи: затронутые кластер-прогоны пишутся новыми группами,
    /// нетронутые края затронутых прогонов копируются (COW), старые блоки
    /// освобождаются той же транзакцией (НФТ-3, I4). Новые блоки всегда
    /// выделяются до освобождения старых.
    /// Запись одной транзакцией, мимо хвоста (`crate::tail` зовёт её
    /// для сброса и для записи не в конец).
    pub(crate) fn write_direct(&mut self, oid: u64, off: u64, data: &[u8]) -> HlfsResult<()> {
        self.txn_begin();
        let r = self.write_inner(oid, off, data);
        self.txn_finish(r)?;
        // Индекс: содержимое изменилось — термы недействительны
        // (зеркало объекта OID 5 самого индекса не трогает — граница
        // в `note_write`).
        if self.group.is_some() {
            self.index_undo.push(IndexUndo::Write { oid });
        }
        self.index.note_write(oid);
        self.index_catch_up();
        Ok(())
    }

    fn write_inner(&mut self, oid: u64, off: u64, data: &[u8]) -> HlfsResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        // §5: граница проверяется проверяемым сложением — сырое `off + len`
        // заворачивается: `write(oid, u64::MAX - 9, 16)` проходил защиту до
        // правки и падал ниже срезом или абортом нулевой заполнения (аудит
        // 2026-11-14). Тот же `checked_add` стоит в RamFs — его write-плоскость
        // живая.
        let end = off
            .checked_add(data.len() as u64)
            .ok_or(HlfsError::Range)?;
        if end > MAX_FILE_BYTES {
            return Err(HlfsError::Range);
        }
        let oe = self.entry_of(oid)?;
        self.guard_user_file(oid, &oe)?;
        let (mut head, hlp1_image) = self.load_head_for_write(&oe)?;
        if head.ver_cur != 0 {
            return Err(HlfsError::ReadonlyVersion);
        }
        let cap = self.sb.cluster_cap as u64;
        let hint = head.self_lba;
        let new_size = end.max(head.size);
        let time = self.wall_time();
        let old_table = self.old_table_leaves();
        let new_gen = head.gen.wrapping_add(1);

        let mut images: Images = Vec::new();
        if let Some(img) = hlp1_image {
            images.push(img);
        }

        // 1. Малый resident-файл остаётся resident.
        if head.flags & HEAD_RESIDENT != 0 && new_size <= RESIDENT_MAX as u64 && off <= head.size {
            let st = off as usize;
            let en = st + data.len();
            if en > RESIDENT_MAX {
                return Err(HlfsError::Range);
            }
            let mut area = head.resident;
            let old_len = head.size as usize;
            for i in old_len..en {
                area[i] = 0;
            }
            area[st..en].copy_from_slice(data);
            head.resident = area;
            head.size = new_size;
            head.mtime = time;
            head.gen = new_gen;
            images.push(Self::head_image(&head));
            images.extend(self.update_obj_entry(oid, head.self_lba, new_gen, hint)?);
            self.free_leaves(&old_table);
            self.commit_txn(images)?;
            return Ok(());
        }

        // Раскладка с коротким кластером в середине ещё читается, но
        // запись по кластерам её испортит: отказ до первого изменения.
        check_extent_layout(&head.extents, head.size, cap)
            .map_err(|e| HlfsError::Corrupt(format!("obj {oid}: {e}")))?;

        // 2. Затрагиваемые кластеры [a0c, a1c) (§4.3: прогон однороден).
        let a0c = off / cap;
        let a1c = div_ceil(end, cap);
        let mut prefix_kept: Vec<Extent> = Vec::new();
        let mut suffix_kept: Vec<Extent> = Vec::new();
        let mut dropped: Vec<Extent> = Vec::new();
        // Запись за последним кластером файла: он дополняется до границы,
        // между ним и записью — дыра (§5: нули).
        if a0c * cap > head.size {
            let covered = self.seal_tail(oid, new_gen, &mut head, a0c * cap, hint, &mut dropped)?;
            Self::push_hole(&mut head.extents, covered, a0c * cap, cap);
        }
        // COW-диапазоны нетронутых краёв затронутых прогонов: (лог. начало, конец).
        let mut clone_before: Vec<(u64, u64)> = Vec::new();
        let mut clone_after: Vec<(u64, u64)> = Vec::new();
        if head.flags & HEAD_RESIDENT == 0 {
            let mut ccur = 0u64;
            for e in &head.extents {
                let c0 = ccur;
                let c1 = ccur + e.count as u64;
                if c1 <= a0c {
                    prefix_kept.push(e.clone());
                } else if c0 >= a1c {
                    suffix_kept.push(e.clone());
                } else {
                    if c0 < a0c {
                        clone_before.push((c0 * cap, a0c * cap));
                    }
                    if c1 > a1c {
                        clone_after.push((a1c * cap, (c1 * cap).min(head.size)));
                    }
                    dropped.push(e.clone());
                }
                ccur = c1;
            }
        }
        let has_suffix = !clone_after.is_empty() || !suffix_kept.is_empty();

        // 3. Диапазон перезаписи [a0c*cap, eff_end).
        let eff_end = if has_suffix { a1c * cap } else { new_size };
        let start = if head.flags & HEAD_RESIDENT != 0 { 0 } else { a0c * cap };
        let mut merged: Vec<u8> = alloc::vec![0u8; (eff_end - start) as usize];
        let read_end = eff_end.min(head.size);
        if read_end > start {
            let mut chunk = alloc::vec![0u8; (read_end - start) as usize];
            if head.flags & HEAD_RESIDENT != 0 {
                chunk.copy_from_slice(&head.resident[start as usize..read_end as usize]);
            } else {
                self.read(oid, start, &mut chunk)?;
            }
            merged[..chunk.len()].copy_from_slice(&chunk);
        }
        let st = (off - start) as usize;
        merged[st..st + data.len()].copy_from_slice(data);

        // 4. Новые группы: COW-края, затем перезаписанный диапазон.
        // Порядок логический: prefix_kept, clone_before, merged,
        // clone_after, suffix_kept.
        let mut final_extents: Vec<Extent> = prefix_kept.clone();
        for &(cb, ce) in &clone_before {
            let mut buf = alloc::vec![0u8; (ce - cb) as usize];
            self.read(oid, cb, &mut buf)?;
            final_extents.extend(self.write_groups(oid, new_gen, cb, &buf, hint)?);
        }
        final_extents.extend(self.write_groups(oid, new_gen, start, &merged, hint)?);
        for &(cb, ce) in &clone_after {
            let mut buf = alloc::vec![0u8; (ce - cb) as usize];
            self.read(oid, cb, &mut buf)?;
            final_extents.extend(self.write_groups(oid, new_gen, cb, &buf, hint)?);
        }
        final_extents.extend(suffix_kept.clone());
        if final_extents.len() > FULL_EXTS {
            return Err(HlfsError::Inval(
                "слишком фрагментирован: HLX1-дерево экстентов — следующий срез M2".into(),
            ));
        }
        // 5. Освобождение старых блоков — после выделения новых (I4).
        for e in &dropped {
            self.free_extent_blocks(e);
        }
        head.flags &= !HEAD_RESIDENT;
        head.resident = [0u8; RESIDENT_MAX];
        head.extents = final_extents;
        head.size = new_size;
        head.mtime = time;
        head.gen = new_gen;
        images.push(Self::head_image(&head));
        images.extend(self.update_obj_entry(oid, head.self_lba, new_gen, hint)?);
        self.free_leaves(&old_table);
        self.commit_txn(images)?;
        Ok(())
    }

    /// Общий страж мутации файла: вид — FILE, OID — пользовательский
    /// (системные объекты ≤ 4 — никогда; зеркало индекса (5) — только
    /// из `index_flush` под флагом `index_flushing`).
    fn guard_user_file(&self, oid: u64, oe: &ObjEntry) -> HlfsResult<()> {
        if oe.kind != KIND_FILE as u8 {
            return Err(HlfsError::IsDir);
        }
        if oid <= OID_INDEX {
            if oid <= OID_KEYS {
                return Err(HlfsError::Inval("системный объект (OID ≤ 4)".into()));
            }
            if !self.index_flushing {
                return Err(HlfsError::Inval("зеркало индекса (OID 5)".into()));
            }
        }
        Ok(())
    }

    /// `truncate` (§5): сменить размер файла. Уменьшение — экстенты
    /// за границей освобождаются, граничный кластер переписывается
    /// копией при записи (записи групп не рвутся на месте, fsck
    /// уровня 2 остаётся честен); увеличение — дыра до нового конца
    /// (§4.3). Resident-файл ≤ RESIDENT_MAX остаётся resident,
    //  вырастая — уходит в группы. Одна транзакция; версии (`;N`) —
    /// отказ. Хвост дописывания сбрасывается до усечения.
    pub fn truncate(&mut self, oid: u64, new_size: u64) -> HlfsResult<()> {
        if new_size > MAX_FILE_BYTES {
            return Err(HlfsError::Range);
        }
        self.settle(oid)?;
        self.txn_begin();
        let r = self.truncate_inner(oid, new_size);
        self.txn_finish(r)?;
        // Индекс: содержимое изменилось — термы пересоберутся лениво.
        if self.group.is_some() {
            self.index_undo.push(IndexUndo::Write { oid });
        }
        self.index.note_write(oid);
        self.index_catch_up();
        Ok(())
    }

    fn truncate_inner(&mut self, oid: u64, new_size: u64) -> HlfsResult<()> {
        let oe = self.entry_of(oid)?;
        self.guard_user_file(oid, &oe)?;
        let st = self.stat_stored(oid)?;
        if new_size == st.size {
            return Ok(());
        }
        let cap = self.sb.cluster_cap as u64;

        // Сохраняемые байты граничного экстента читаются ДО мутации
        // головы (промоушен мини-головы меняет LBA — чтение после
        // смотрело бы на невыделенное место). Граница — БАЙТАМИ:
        // срез может попасть и в последний кластер экстента.
        let mut boundary: Option<(u64, Vec<u8>)> = None;
        if new_size < st.size && new_size > 0 {
            let exts = self.extents_of(oid)?;
            let mut pos = 0u64;
            for e in &exts {
                let ext_len: u64 = (0..e.count as u64).map(|i| e.cluster_len(i, cap)).sum();
                let end = pos + ext_len;
                if pos < new_size && end > new_size && e.flags & (EXT_HOLE | EXT_UNWRITTEN) == 0 {
                    let keep_len = (new_size - pos) as usize;
                    let mut buf = alloc::vec![0u8; keep_len];
                    self.read(oid, pos, &mut buf)?;
                    boundary = Some((pos, buf));
                }
                pos = end;
            }
        }

        let (mut head, hlp1_image) = self.load_head_for_write(&oe)?;
        if head.ver_cur != 0 {
            return Err(HlfsError::ReadonlyVersion);
        }
        let hint = head.self_lba;
        let time = self.wall_time();
        let old_table = self.old_table_leaves();
        let new_gen = head.gen.wrapping_add(1);
        let mut images: Images = Vec::new();
        if let Some(img) = hlp1_image {
            images.push(img);
        }

        // 1. Resident остаётся resident, пока новый размер в пределах.
        if head.flags & HEAD_RESIDENT != 0 {
            if new_size <= RESIDENT_MAX as u64 {
                if new_size < head.size {
                    head.resident[new_size as usize..head.size as usize].fill(0);
                }
                head.size = new_size;
                head.mtime = time;
                head.gen = new_gen;
                images.push(Self::head_image(&head));
                images.extend(self.update_obj_entry(oid, head.self_lba, new_gen, hint)?);
                self.free_leaves(&old_table);
                self.commit_txn(images)?;
                return Ok(());
            }
            // Рост за RESIDENT_MAX: старые байты — в группы, дальше дыра.
            self.grow(oid, head, new_size, new_gen, time, hint, old_table, images)
        } else if new_size < head.size {
            // 2. Усечение групп: [0, keep_c) — на месте (граничный
            // кластер — COW), остальное — свободно.
            if new_size == 0 {
                for e in &head.extents {
                    self.free_extent_blocks(e);
                }
                return self.finish_truncate(
                    oid,
                    &mut head,
                    Vec::new(),
                    0,
                    new_gen,
                    time,
                    hint,
                    old_table,
                    images,
                );
            }
            let mut final_extents: Vec<Extent> = Vec::new();
            let mut pos = 0u64;
            for e in head.extents.clone() {
                let ext_len: u64 = (0..e.count as u64).map(|i| e.cluster_len(i, cap)).sum();
                let end = pos + ext_len;
                if end <= new_size {
                    // Целиком ниже среза — как есть.
                    final_extents.push(e);
                } else if pos >= new_size {
                    // Целиком выше среза — свободно (НФТ-3: после
                    // всех выделений выше).
                    self.free_extent_blocks(&e);
                } else if e.flags & (EXT_HOLE | EXT_UNWRITTEN) != 0 {
                    // Граничная дыра — сузить.
                    let keep_len = new_size - pos;
                    final_extents.push(Extent {
                        lba: 0,
                        count: div_ceil(keep_len, cap) as u32,
                        last_len: (keep_len % cap) as u32,
                        flags: e.flags & (EXT_HOLE | EXT_UNWRITTEN),
                    });
                } else if let Some((start, buf)) = &boundary {
                    // Граничные данные — копия при записи (записи групп
                    // не рвутся на месте, fsck уровня 2 остаётся честен);
                    // старый прогон свободен после выделения нового (НФТ-3).
                    final_extents
                        .extend(self.write_groups(oid, new_gen, *start, buf, hint)?);
                    self.free_extent_blocks(&e);
                } else {
                    return Err(HlfsError::Corrupt(
                        "truncate: граничный экстент без заготовленных байтов".into(),
                    ));
                }
                pos = end;
            }
            self.finish_truncate(oid, &mut head, final_extents, new_size, new_gen, time, hint, old_table, images)
        } else {
            // 3. Рост групп: дыра до нового конца.
            self.grow(oid, head, new_size, new_gen, time, hint, old_table, images)
        }
    }

    /// Рост `truncate`: последний кластер дополняется, дальше — дыра.
    #[allow(clippy::too_many_arguments)]
    fn grow(
        &mut self,
        oid: u64,
        mut head: Head,
        new_size: u64,
        new_gen: u32,
        time: u64,
        hint: u64,
        old_table: Vec<u64>,
        images: Images,
    ) -> HlfsResult<()> {
        let cap = self.sb.cluster_cap as u64;
        let mut dropped = Vec::new();
        let covered = self.seal_tail(oid, new_gen, &mut head, new_size, hint, &mut dropped)?;
        let mut extents = core::mem::take(&mut head.extents);
        Self::push_hole(&mut extents, covered, new_size, cap);
        for e in &dropped {
            self.free_extent_blocks(e);
        }
        self.finish_truncate(oid, &mut head, extents, new_size, new_gen, time, hint, old_table, images)
    }

    /// Общий хвост `truncate`: новые экстенты, размер, фиксация.
    #[allow(clippy::too_many_arguments)]
    fn finish_truncate(
        &mut self,
        oid: u64,
        head: &mut Head,
        final_extents: Vec<Extent>,
        new_size: u64,
        new_gen: u32,
        time: u64,
        hint: u64,
        old_table: Vec<u64>,
        mut images: Images,
    ) -> HlfsResult<()> {
        if final_extents.len() > FULL_EXTS {
            return Err(HlfsError::Inval(
                "слишком фрагментирован: HLX1-дерево экстентов — следующий срез M2".into(),
            ));
        }
        if final_extents.is_empty() {
            // Пустой файл — resident (как новорождённый).
            head.flags |= HEAD_RESIDENT;
            head.resident = [0u8; RESIDENT_MAX];
        } else {
            head.flags &= !HEAD_RESIDENT;
            head.resident = [0u8; RESIDENT_MAX];
        }
        head.extents = final_extents;
        head.size = new_size;
        head.mtime = time;
        head.gen = new_gen;
        images.push(Self::head_image(head));
        images.extend(self.update_obj_entry(oid, head.self_lba, new_gen, hint)?);
        self.free_leaves(&old_table);
        self.commit_txn(images)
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
    /// каталог; одна транзакция (I4, I7); возвращает OID отвязанного.
    pub fn remove_in(&mut self, dir_oid: u64, name: &[u8]) -> HlfsResult<u64> {
        self.txn_begin();
        let r = self.remove_in_inner(dir_oid, name);
        let removed = self.txn_finish(r)?;
        self.forget_object(removed);
        self.index_catch_up();
        Ok(removed)
    }

    /// Объекта больше нет (удалён или замещён `rename`): снять его хвост
    /// и документ индекса (пустые каталоги тоже искались). В группе
    /// обратный шаг помнит (родитель, имя, вид) — откат вернёт запись.
    fn forget_object(&mut self, removed: u64) {
        self.drop_tail(removed);
        if self.group.is_some() {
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

    fn remove_in_inner(&mut self, dir_oid: u64, name: &[u8]) -> HlfsResult<u64> {
        let parent = self.entry_of(dir_oid)?;
        if parent.kind != KIND_DIR as u8 {
            return Err(HlfsError::NotDir);
        }
        let target = self.lookup(dir_oid, name)?;
        if target.oid <= OID_INDEX {
            return Err(HlfsError::Inval("зарезервированный OID".into()));
        }
        let hint = self.head_hint(dir_oid);
        let (head, hlp1_image) = self.load_head_for_write(&target)?;
        if head.kind == KIND_DIR && !self.readdir(target.oid)?.is_empty() {
            return Err(HlfsError::Inval("каталог не пуст".into()));
        }
        let old_dir_leaves = {
            let ph = self.load_full_head(dir_oid)?;
            if ph.flags & HEAD_RESIDENT == 0 {
                self.old_dir_leaves(ph.ext_tree)
            } else {
                Vec::new()
            }
        };
        let old_table = self.old_table_leaves();
        // Цепочка HLD1 удаляемого каталога (если была).
        let target_leaves = if head.kind == KIND_DIR && head.flags & HEAD_RESIDENT == 0 {
            self.old_dir_leaves(head.ext_tree)
        } else {
            Vec::new()
        };

        let mut images: Images = Vec::new();
        // Все выделения (листья каталога и таблицы) — раньше всех
        // освобождений (НФТ-3 в явном виде): ошибка сборки откатывается
        // журналом операции, а освобождённое до ошибки возвращать
        // некому — потому порядок «собрали новое, потом снесли старое».
        // Каталог родителя без записи.
        let mut entries = self.readdir(dir_oid)?;
        entries.retain(|e| e.oid != target.oid);
        let mut parent_head = self.load_full_head(dir_oid)?;
        images.extend(self.pack_dir(&mut parent_head, &entries, hint)?);
        // Таблица объектов.
        self.txn_retain_obj(target.oid);
        images.extend(self.pack_obj_table(hint)?);
        // Освобождение заменённых/удалённых цепочек — после всех
        // выделений (см. выше) и непосредственно перед фиксацией.
        for e in &head.extents {
            self.free_extent_blocks(e);
        }
        match hlp1_image {
            Some(img) => images.push(img),
            None => self.txn_free_run(head.self_lba, 1),
        }
        self.free_leaves(&old_dir_leaves);
        self.free_leaves(&old_table);
        self.free_leaves(&target_leaves);
        self.commit_txn(images)?;
        Ok(target.oid)
    }

    /// `rename` (план №19, 2026-11-15): перенос записи
    /// `(old_dir, old_name) → (new_dir, new_name)` одной транзакцией.
    /// OID и голова переносимого не меняются (открытые fid'ы живут),
    /// mtime головы переносимого и каталогов-родителей — да; gen
    /// переносимого НЕ растёт (qid стабилен, POSIX-дисциплина).
    /// Замена существующей цели — detach как в `remove_in` (пустой
    /// каталог можно, непустой — отказ); пустой каталог в роли цели,
    /// заменяющий файл, — законен. Тот же `(каталог, имя)` — no-op.
    /// Возвращает OID переносимого.
    pub fn rename_in(
        &mut self,
        old_dir: u64,
        old_name: &[u8],
        new_dir: u64,
        new_name: &[u8],
    ) -> HlfsResult<u64> {
        self.txn_begin();
        let r = self.rename_in_inner(old_dir, old_name, new_dir, new_name);
        let (oid, replaced) = self.txn_finish(r)?;
        if let Some(replaced) = replaced {
            self.forget_object(replaced);
        }
        // Индекс: перенос записи — (родитель, имя); потомки каталога
        // не трогаются (пути собираются через OID переносимого).
        if self.group.is_some() {
            self.index_undo.push(IndexUndo::Rename {
                oid,
                parent: old_dir,
                name: old_name.to_vec(),
            });
        }
        self.index.note_rename(oid, new_dir, new_name);
        self.index_catch_up();
        Ok(oid)
    }

    /// OID переносимого и замещённого (если цель существовала).
    fn rename_in_inner(
        &mut self,
        old_dir: u64,
        old_name: &[u8],
        new_dir: u64,
        new_name: &[u8],
    ) -> HlfsResult<(u64, Option<u64>)> {
        let parent = self.entry_of(old_dir)?;
        if parent.kind != KIND_DIR as u8 {
            return Err(HlfsError::NotDir);
        }
        let nparent = self.entry_of(new_dir)?;
        if nparent.kind != KIND_DIR as u8 {
            return Err(HlfsError::NotDir);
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
        // Цель существует? Замена (detach как в remove_in) или
        // инвариант нарушен (объект уже связан там — одного имени на
        // OID не бывает, §12 №6).
        let replaced = match self.lookup(new_dir, new_name) {
            Ok(rp) => {
                if rp.oid == target.oid {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "obj {} уже связан в цели",
                        rp.oid
                    )));
                }
                if rp.kind == KIND_DIR as u8 && !self.readdir(rp.oid)?.is_empty() {
                    return Err(HlfsError::Inval("каталог не пуст".into()));
                }
                Some(rp)
            }
            Err(HlfsError::Noent) => None,
            Err(e) => return Err(e),
        };
        let time = self.wall_time();
        let hint = self.head_hint(old_dir);

        // Старые цепочки листьев каталогов-родителей.
        let old_dir_leaves = self.dir_leaf_chain(old_dir)?;
        let new_dir_leaves = if new_dir != old_dir {
            self.dir_leaf_chain(new_dir)?
        } else {
            Vec::new()
        };
        let old_table = self.old_table_leaves();

        let mut images: Images = Vec::new();

        // 0. Замещаемая цель: detach как в `remove_in` — экстенты,
        // голова (или HLP1-образ со слотом), запись таблицы объектов
        // (пересборка цепи + освобождение старой), листья её каталога.
        let mut table_repacked = false;
        if let Some(rp) = &replaced {
            let (rhead, r_hlp1) = self.load_head_for_write(rp)?;
            for e in &rhead.extents {
                self.free_extent_blocks(e);
            }
            match r_hlp1 {
                Some(img) => images.push(img),
                None => self.txn_free_run(rhead.self_lba, 1),
            }
            if rhead.kind == KIND_DIR && rhead.flags & HEAD_RESIDENT == 0 {
                let leaves = self.old_dir_leaves(rhead.ext_tree);
                self.free_leaves(&leaves);
            }
            self.txn_retain_obj(rp.oid);
            images.extend(self.pack_obj_table(hint)?);
            table_repacked = true;
        }

        // 1. Голова переносимого: mtime без gen (fid'ы живут).
        let (mut mhead, m_hlp1) = self.load_head_for_write(&target)?;
        if let Some(img) = m_hlp1 {
            images.push(img);
        }
        mhead.mtime = time;
        images.push(Self::head_image(&mhead));

        // 2. Списки записей: источник без переносимого (и без
        // замещённого, если он жил там же), цель — с переносимым
        // (один pack_dir на каталог; тот же каталог — один проход).
        let mut src_entries = self.readdir(old_dir)?;
        src_entries.retain(|e| e.oid != target.oid);
        if let Some(rp) = &replaced {
            src_entries.retain(|e| e.oid != rp.oid);
        }
        let mut shead = self.load_full_head(old_dir)?;
        if old_dir == new_dir {
            src_entries.push(DirEntryRec::new(target.oid, target.kind, new_name, &self.sb.uuid)?);
            src_entries.sort_by(|a, b| (a.hash, &a.name).cmp(&(b.hash, &b.name)));
            images.extend(self.pack_dir(&mut shead, &src_entries, hint)?);
        } else {
            images.extend(self.pack_dir(&mut shead, &src_entries, hint)?);
            let mut dst_entries = self.readdir(new_dir)?;
            if let Some(rp) = &replaced {
                dst_entries.retain(|e| e.oid != rp.oid);
            }
            dst_entries.push(DirEntryRec::new(target.oid, target.kind, new_name, &self.sb.uuid)?);
            dst_entries.sort_by(|a, b| (a.hash, &a.name).cmp(&(b.hash, &b.name)));
            let mut nhead = self.load_full_head(new_dir)?;
            images.extend(self.pack_dir(&mut nhead, &dst_entries, hint)?);
        }

        // 3. Освобождение заменённых цепочек: каталоги-родители —
        // всегда, старая цепь таблицы — только если пересобрали её
        // (замещение снимает запись); без замены таблица не менялась
        // и её цепь ЖИВАЯ — освобождать нельзя.
        self.free_leaves(&old_dir_leaves);
        if new_dir != old_dir {
            self.free_leaves(&new_dir_leaves);
        }
        if table_repacked {
            self.free_leaves(&old_table);
        }
        self.commit_txn(images)?;
        Ok((target.oid, replaced.map(|rp| rp.oid)))
    }

    /// Текущая цепочка листьев HLD1 каталога (для освобождения при
    /// пересборке) — 0 для resident.
    fn dir_leaf_chain(&mut self, dir: u64) -> HlfsResult<Vec<u64>> {
        let h = self.load_full_head(dir)?;
        if h.flags & HEAD_RESIDENT == 0 {
            Ok(self.old_dir_leaves(h.ext_tree))
        } else {
            Ok(Vec::new())
        }
    }

    /// `commit` (§5, ЗВ-4 базовая форма): checkpoint журнала, поворот
    /// копии суперблока, состояние CLEAN. Барьер и для индекса: зеркало
    /// догоняет память до checkpoint (§13). Не догнало (нет места,
    /// объект испорчен) — данные это не задерживает: зеркало — кеш, том
    /// остаётся DIRTY, и монтирование сверит индекс с каталогами.
    /// Ошибка носителя (том стал read-only) — ошибка барьера.
    pub fn commit(&mut self) -> HlfsResult<()> {
        self.settle_all()?;
        if let Err(e) = self.index_flush() {
            if self.poisoned {
                return Err(e);
            }
        }
        self.sb.state = if self.index.mirror_dirty { SB_DIRTY } else { SB_CLEAN };
        self.sb.mount_count = self.mount_count;
        Journal::checkpoint(&mut self.dev, &mut self.journal, &mut self.sb, &mut self.sb_rot)
    }

    // ---- Групповая фиксация (план №4, 2026-11-15) ------------------------

    /// Открыть группу: операции записи (`create_in`/`write`/`remove_in`/
    /// `rename_in`) копят образы без коммита — `group_commit` зафиксирует
    /// всё **одной** транзакцией журнала (один набор барьеров FLUSH на
    /// батч + атомарность: либо весь батч, ни одна из его операций).
    /// Вызовы вне группы не меняются. Вложенный `group_begin` — отказ.
    pub fn group_begin(&mut self) -> HlfsResult<()> {
        if self.poisoned {
            return Err(HlfsError::Io(
                "том в read-only после ошибки записи (§8.6)".into(),
            ));
        }
        if self.group.is_some() {
            return Err(HlfsError::Inval("group_begin внутри группы".into()));
        }
        // Хвосты — до группы: сброс внутри неё откатился бы вместе с
        // группой, а хвоста в памяти уже нет.
        self.settle_all()?;
        self.group = Some(Group::default());
        self.txn_begin();
        Ok(())
    }

    /// Закрыть группу фиксацией: отложенные освобождения применяются,
    /// затем накопленные образы + образы аллокатора + суперблок —
    /// одной транзакцией журнала. Ошибка — том в read-only (тот же
    /// контракт, что у обычного `commit_txn`), группа снята.
    pub fn group_commit(&mut self) -> HlfsResult<()> {
        let g = self
            .group
            .take()
            .ok_or_else(|| HlfsError::Inval("group_commit без группы".into()))?;
        for (lba, n) in &g.frees {
            self.alloc.free_run(*lba, *n);
        }
        self.index_undo.clear();
        let r = self.commit_txn(g.images);
        self.txn_undo.clear();
        self.heads_invalidate();
        r?;
        // Барьер группы — и для индекса (§13): одна догоняющая
        // транзакция после атомарного батча. Батч уже на носителе —
        // отказ зеркала его не отменяет (повтор — на следующем барьере).
        let _ = self.index_flush();
        Ok(())
    }

    /// Закрыть группу откатом: журнал операции проигрывается обратно,
    /// место/таблица/суперблок возвращаются к образу на носителе;
    /// блоки предкоммитных записей данных остаются на носителе
    /// ничьими (ссылок на них нет) — не утечка, а мусор до
    /// перемонтирования, учтённый свободным местом в памяти.
    pub fn group_abort(&mut self) {
        if self.group.take().is_none() {
            return;
        }
        self.index_rollback();
        self.txn_rollback();
        self.txn_undo.clear();
        self.index_undo.clear();
        self.heads_invalidate();
    }

    /// Группа открыта? (Бэкенд спрашивает перед решением о группировке
    /// операций батча.)
    pub fn grouping(&self) -> bool {
        self.group.is_some()
    }

    /// Ремонт объекта-зеркала (§13): непригодная запись/голова —
    /// пересоздание. Новая полная голова с пустым resident, запись
    /// таблицы — на неё; старый блок полной головы — свободен
    /// (мини-слот в HLP1 остаётся помеченным: блок и так бит, запас
    /// слотов — 14). Одна транзакция; зеркало — кеш, ремонт безопасен.
    pub(crate) fn index_recreate_mirror(&mut self) -> HlfsResult<()> {
        let old = self.entry_of(OID_INDEX).ok();
        let hint = old
            .as_ref()
            .map_or(self.sb.journal_off + self.sb.journal_len, |oe| oe.head_block());
        self.txn_begin();
        let r = (|| {
            let old_table = self.old_table_leaves();
            let head_lba = self.txn_alloc_head(hint)?;
            let mut head = Head::new_file(OID_INDEX, 1);
            head.self_lba = head_lba;
            head.flags = HEAD_RESIDENT;
            head.size = 0;
            head.cap = self.sb.cluster_cap;
            head.mtime = self.wall_time();
            head.ctime = self.wall_time();
            let mut images: Images = alloc::vec![Self::head_image(&head)];
            match &old {
                Some(oe) => {
                    self.txn_set_obj_head(OID_INDEX, head_lba, 1);
                    if oe.slot() == 0 {
                        self.txn_free_run(oe.head_block(), 1);
                    }
                }
                None => {
                    self.txn_push_obj(ObjEntry {
                        oid: OID_INDEX,
                        lba: head_lba,
                        gen: 1,
                        kind: KIND_FILE as u8,
                    });
                }
            }
            images.extend(self.pack_obj_table(hint)?);
            self.free_leaves(&old_table);
            self.commit_txn(images)
        })();
        self.txn_finish(r)
    }

    /// Статистика размещения (df).
    pub fn df(&self) -> DfStat {
        let info = self.journal.info();
        DfStat {
            vol_blocks: self.sb.vol_blocks,
            free_blocks: self.alloc.free_blocks(),
            free_extents: self.alloc.free_extent_count(),
            objects: self.objs.len() as u64,
            journal_used: info.used_blocks,
            journal_free: info.free_blocks,
            ag_count: self.sb.ag_count,
        }
    }

    /// Время для метаданных (нс HLFS): бэкенд выставляет, 0 = неизвестно.
    pub fn set_time(&mut self, ns: u64) {
        self.wall_ns = ns;
    }

    // ---- Головы ----------------------------------------------------------------

    /// Полная голова (мини промоутируется той же транзакцией, §4.3).
    fn load_full_head(&mut self, oid: u64) -> HlfsResult<Head> {
        let oe = self.entry_of(oid)?;
        let (head, _) = self.load_head_for_write(&oe)?;
        Ok(head)
    }

    /// Голова для записи: полная; мини — промоушен с очисткой слота
    /// (образ блока HLP1 возвращается для транзакции, §4.9).
    fn load_head_for_write(&mut self, oe: &ObjEntry) -> HlfsResult<(Head, Option<(u64, [u8; BLK])>)> {
        let block_lba = oe.head_block();
        let mut buf = [0u8; BLK];
        self.read_through_group(block_lba, &mut buf)?;
        let magic = crate::format::get_u32(&buf, 0);
        match magic {
            MAGIC_HLH1 => {
                let h = Head::parse(&buf, block_lba, oe.oid)?;
                if h.gen != oe.gen {
                    return Err(HlfsError::Corrupt(format!(
                        "obj {}: gen головы {} != таблицы {}",
                        oe.oid, h.gen, oe.gen
                    )));
                }
                Ok((h, None))
            }
            MAGIC_HLP1 => {
                let mut blk = Hlp1Block::parse(&buf, block_lba)?;
                let slot = oe.slot();
                let base = crate::format::head::HLP1_HDR + slot as usize * crate::format::head::MINI_SLOT;
                let mut sbuf = [0u8; crate::format::head::MINI_SLOT];
                sbuf.copy_from_slice(&buf[base..base + crate::format::head::MINI_SLOT]);
                let m = crate::format::head::MiniHead::parse_slot(&sbuf, block_lba, slot, oe.oid)?;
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
                h.extents = m.extents.clone();
                let new_lba = self.txn_alloc_head(block_lba)?;
                h.self_lba = new_lba;
                blk.bitmap &= !(1 << slot);
                blk.slots.retain(|s| s.slot != slot);
                let mut hbuf = [0u8; BLK];
                blk.pack_into(&mut hbuf);
                // Промоушен — часть текущей операции: откат вернёт таблицу
                // к мини-слоту (на носителе он не тронут) и освободит
                // новую голову.
                self.txn_set_obj_head(oe.oid, new_lba, oe.gen);
                Ok((h, Some((block_lba, hbuf))))
            }
            _ => Err(HlfsError::Corrupt(format!(
                "obj {}: блок головы @{block_lba} с неизвестной магией {magic:#x}",
                oe.oid
            ))),
        }
    }
}

fn put_rec(out: &mut Vec<u8>, e: &DirEntryRec) {
    let mut b = [0u8; 18];
    crate::format::put_u64(&mut b, 0, e.hash);
    crate::format::put_u64(&mut b, 8, e.oid);
    b[16] = e.kind;
    b[17] = e.name.len() as u8;
    out.extend_from_slice(&b);
    out.extend_from_slice(&e.name);
}

/// Разделение пути на (родитель, имя).
fn split_path(path: &str) -> HlfsResult<(String, &[u8])> {
    if !path.starts_with('/') {
        return Err(HlfsError::Inval("путь обязан начинаться с '/'".into()));
    }
    let trimmed = &path[1..];
    if trimmed.is_empty() {
        return Err(HlfsError::Inval("пустое имя".into()));
    }
    match trimmed.rfind('/') {
        Some(p) => {
            let name = &trimmed[p + 1..];
            if name.is_empty() {
                return Err(HlfsError::Inval("пустое имя".into()));
            }
            let parent = format!("/{}", &trimmed[..p]);
            Ok((parent, name.as_bytes()))
        }
        None => Ok((String::new(), trimmed.as_bytes())),
    }
}
