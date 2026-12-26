//! Версии файла (§4.6, 0.6).
//!
//! Состояния файла идут по счёту; номер нынешнего — `ver_cur + 1`, и он
//! записан в каждом экстенте и узле карты (`born`). Заморозка оставляет
//! прежнюю голову на её месте — это и есть версия, — а таблица объектов
//! показывает на новую, с той же картой. Поэтому прогон, которого нынешнее
//! состояние лишилось, держит прежняя версия, если он записан не позже неё
//! (`born <= ver_last`): он уходит в список `dead` этого состояния, а не в
//! свободные. Удаление версии освобождает то, что держала она одна.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::dead::{Dead, DeadNode, DEAD_INLINE};
use crate::format::extent::Extent;
use crate::format::head::Head;
use crate::format::kv::Key;
use crate::format::objects::ObjEntry;
use crate::format::version::{valid_label, LineRec, VersionRec};
use crate::history::line_key;
use crate::volume::{HeadRef, Volume};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// Файл, который долго не закрывают, получает версию не чаще.
pub const VERSION_EVERY_NS: u64 = 3600 * 1_000_000_000;

/// Версия, какой её видит вызывающий.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub no: u32,
    /// Когда её сменило следующее состояние (нс HLFS).
    pub time: u64,
    pub mtime: u64,
    pub size: u64,
    /// Сохранена по просьбе, а не сама.
    pub pinned: bool,
    /// Метка, пусто — её нет.
    pub label: Vec<u8>,
}

/// Где лежит состояние документа.
enum Found {
    /// Версия объекта и её номер у него.
    Version(u64, u32),
    /// Содержимое прежнего файла линии.
    File(u64, LineRec),
}

pub(crate) fn version_key(oid: u64, no: u32) -> Key {
    Key { kind: KV_VERSION, a: oid, seq: no.into() }
}

impl<D: BlockDevice> Volume<D> {
    // ---- Что держат версии -------------------------------------------------------

    /// Состояние `head` лишилось экстентов и узлов карты: своё — свободно,
    /// а то, что есть и у версии, остаётся за ней.
    pub(crate) fn retire(&mut self, head: &mut Head, gone: Vec<Extent>, nodes: Vec<(u64, u32)>) -> HlfsResult<()> {
        let last = head.ver_last;
        let (held, own): (Vec<Extent>, Vec<Extent>) = gone.into_iter().filter(|e| !e.is_hole()).partition(|e| e.born <= last);
        self.lose(own)?;
        let mut kept: u64 = held.iter().map(|e| u64::from(e.pages)).sum();
        let mut runs = Vec::new();
        held.into_iter().for_each(|e| e.push(&mut runs));
        let mut dead: Vec<Dead> = runs.into_iter().map(Dead::Pages).collect();
        for (lba, born) in nodes {
            match born <= last {
                true => dead.push(Dead::Node { lba, born }),
                false => self.drop_run(lba, 1),
            }
        }
        kept += dead.iter().filter(|d| matches!(d, Dead::Node { .. })).count() as u64;
        if kept != 0 {
            self.hold(head, kept as i64);
        }
        self.note_dead(head, dead, None)?;
        Ok(())
    }

    /// Дописать прогоны к списку состояния `head`. `spare` — блок, который
    /// можно занять под узел; не понадобился — возвращается.
    fn note_dead(&mut self, head: &mut Head, dead: Vec<Dead>, mut spare: Option<u64>) -> HlfsResult<Option<u64>> {
        head.dead.extend(dead);
        if head.dead.len() <= DEAD_INLINE {
            return Ok(spare);
        }
        let cap = self.map_limits.dead;
        let mut left = core::mem::take(&mut head.dead);
        let mut top = self.top_node(head)?.filter(|n| n.list.len() < cap);
        while !left.is_empty() {
            let mut node = match (top.take(), spare) {
                (Some(node), _) => node,
                (None, Some(lba)) => {
                    spare = None;
                    DeadNode { self_lba: lba, oid: head.oid, next: head.dead_root, list: Vec::new() }
                }
                (None, None) => {
                    let lba = self.take_run(head.self_lba, 1)?;
                    DeadNode { self_lba: lba, oid: head.oid, next: head.dead_root, list: Vec::new() }
                }
            };
            let n = left.len().min(cap - node.list.len());
            node.list.extend(left.drain(..n));
            head.dead_root = node.self_lba;
            self.put_dead(&node);
        }
        Ok(spare)
    }

    /// Узел, в который можно дописать; нечитаемый — нет, но новый встанет
    /// перед ним: испорченная история правке файла не помеха.
    fn top_node(&mut self, head: &Head) -> HlfsResult<Option<DeadNode>> {
        match self.dead_node(head.oid, head.dead_root) {
            Err(HlfsError::Corrupt(_)) => Ok(None),
            r => r,
        }
    }

    fn dead_node(&mut self, oid: u64, lba: u64) -> HlfsResult<Option<DeadNode>> {
        if lba == 0 {
            return Ok(None);
        }
        if lba >= self.sb.vol_blocks {
            return Err(HlfsError::Corrupt(alloc::format!("obj {oid}: список версии @{lba} вне тома")));
        }
        let mut buf = [0u8; BLK];
        self.read_meta(lba, &mut buf)?;
        DeadNode::parse(&buf, lba, oid, self.sb.vol_blocks).map(Some)
    }

    fn put_dead(&mut self, node: &DeadNode) {
        let mut buf = Box::new([0u8; BLK]);
        node.pack_into(&mut buf);
        self.put_block(node.self_lba, buf);
    }

    /// Прогоны, которых больше никто не держит; возвращает, сколько в них
    /// блоков.
    fn free_dead(&mut self, dead: Vec<Dead>) -> HlfsResult<i64> {
        let blocks: u64 = dead.iter().map(Dead::blocks).sum();
        let mut pages = Vec::with_capacity(dead.len());
        for d in dead {
            match d {
                Dead::Pages(e) => pages.push(e),
                Dead::Node { lba, .. } => self.drop_run(lba, 1),
            }
        }
        self.lose(pages)?;
        Ok(blocks as i64)
    }

    /// Голова, чьи экстенты уже на месте: правится только список и номера.
    fn write_head(&mut self, head: &Head) {
        let mut buf = Box::new([0u8; BLK]);
        head.pack_into(&mut buf);
        self.put_block(head.self_lba, buf);
    }

    // ---- Заморозка ---------------------------------------------------------------

    /// Файл сейчас изменят. Если его прежнее содержимое пора сохранить, оно
    /// становится версией: пора — когда файл после прошлой правки закрывали
    /// или прошлой версии больше часа. Испорченная история файлу не помеха:
    /// он меняется без версии.
    pub(crate) fn keep_if_due(&mut self, oid: u64) -> HlfsResult<()> {
        if self.rules.is_empty() {
            return Ok(());
        }
        let oe = self.entry_of(oid)?;
        let hr = self.load_head(&oe)?;
        let (mut ver, kept_gen, odd) = match &*hr {
            HeadRef::Full(h) => (h.ver_cur, h.ver_gen, !h.crooked.is_empty()),
            HeadRef::Mini(m) => (m.ver_cur, 0, false),
        };
        let now = self.ledger.age;
        if self.sessions.get(&oid).is_some_and(|&(last, time)| last == ver && now.saturating_sub(time) < VERSION_EVERY_NS) {
            return Ok(());
        }
        if odd || hr.kind() != KIND_FILE || !self.has_history(oid) {
            return Ok(());
        }
        let size = self.pending.get(&oid).map_or(hr.size(), |p| p.size);
        let waits = self.pending.contains_key(&oid) || self.logged.contains(&oid);
        if size > 0 && (waits || hr.gen() != kept_gen) {
            // Ждущее принадлежит состоянию, которое сохраняется.
            if waits {
                self.flush_noted(oid)?;
            }
            // Отказ внутри группы откатил бы её всю: порча — до правки.
            let alone = !self.grouped;
            let readable = match alone {
                true => Ok(None),
                false => self.kv_get(version_key(oid, ver.wrapping_add(1))),
            };
            match readable.and_then(|_| self.mutate(|v| v.freeze(oid, 0, &[]))) {
                Ok(no) => ver = no,
                Err(HlfsError::Corrupt(_)) if alone || self.grouped => self.unkept += 1,
                Err(e) => return Err(e),
            }
        }
        self.sessions.insert(oid, (ver, now));
        Ok(())
    }

    /// Нынешнее состояние — версия; возвращает её номер.
    fn freeze(&mut self, oid: u64, flags: u32, label: &[u8]) -> HlfsResult<u32> {
        let mut head = self.head_for_write(oid)?;
        // Номеру хватит места и в документе.
        head.ver_base.checked_add(head.ver_cur).and_then(|n| n.checked_add(2)).ok_or(HlfsError::Range)?;
        let no = head.ver_cur + 1;
        let rec = VersionRec { time: self.wall_ns, age: self.ledger.age, mtime: head.mtime, size: head.size, lba: head.self_lba, gen: head.gen, flags, label: label.to_vec() };
        self.kv_put(version_key(oid, no), &rec.pack())?;
        self.hold(&mut head, 1);
        if flags & VER_PINNED != 0 {
            self.pin(&mut head);
        }
        head.self_lba = self.take_run(rec.lba, 1)?;
        (head.ver_cur, head.ver_last, head.ver_gen) = (no, no, head.gen);
        head.dead.clear();
        head.dead_root = 0;
        self.put_head(&mut head)?;
        let oe = self.entry_of(oid)?;
        self.set_object(oid, Some(ObjEntry { lba: head.self_lba, ..oe }));
        Ok(no)
    }

    /// Сохранить нынешнее содержимое по просьбе. Не менялось с прошлой
    /// версии — она и есть искомая.
    pub fn keep(&mut self, oid: u64) -> HlfsResult<u32> {
        self.keep_as(oid, &[])
    }

    /// [`Volume::keep`] с меткой; пустая оставляет прежнюю, если она была. Двух
    /// одинаковых у документа не бывает: по метке находят одно состояние.
    pub fn keep_as(&mut self, oid: u64, label: &[u8]) -> HlfsResult<u32> {
        self.guard_user_file(oid)?;
        self.changeable(oid)?;
        if !(label.is_empty() || valid_label(label)) {
            return Err(HlfsError::Inval("метка: до 64 байт, не с цифры, без пробелов и знаков ; / *".into()));
        }
        self.settle(oid)?;
        if !label.is_empty() {
            let same = match &*self.load_head(&self.entry_of(oid)?)? {
                HeadRef::Full(h) if h.ver_last != 0 && h.gen == h.ver_gen => Some(h.ver_base + h.ver_last),
                _ => None,
            };
            if self.versions(oid)?.iter().any(|v| v.label == label && Some(v.no) != same) {
                return Err(HlfsError::Exists);
            }
        }
        self.kv_create()?;
        self.mutate(|v| {
            let mut head = v.head_for_write(oid)?;
            if head.ver_last == 0 || head.gen != head.ver_gen {
                return Ok(head.ver_base + v.freeze(oid, VER_PINNED, label)?);
            }
            let mut rec = v.version_rec(oid, head.ver_last)?;
            rec.flags |= VER_PINNED;
            if !label.is_empty() {
                rec.label = label.to_vec();
            }
            v.kv_put(version_key(oid, head.ver_last), &rec.pack())?;
            v.pin(&mut head);
            v.write_head(&head);
            Ok(head.ver_base + head.ver_last)
        })
    }

    /// Версия больше не закреплена и стареет вместе с остальными; метка
    /// уходит тоже.
    pub fn unkeep(&mut self, oid: u64, no: u32) -> HlfsResult<()> {
        let Found::Version(oid, no) = self.find(oid, no)? else { return Ok(()) };
        self.mutate(|v| {
            let mut rec = v.version_rec(oid, no)?;
            (rec.flags, rec.label) = (rec.flags & !VER_PINNED, Vec::new());
            v.kv_put(version_key(oid, no), &rec.pack())?;
            v.unpin_last(oid)
        })
    }

    /// Закреплённых версий у файла могло не остаться.
    fn unpin_last(&mut self, oid: u64) -> HlfsResult<()> {
        let mut head = self.head_for_write(oid)?;
        if head.pinned() && !self.version_recs(oid)?.iter().any(|(_, r)| r.flags & (VER_PINNED | VER_DYING) == VER_PINNED) {
            self.unpin(&mut head)?;
            self.write_head(&head);
        }
        Ok(())
    }

    // ---- Чтение ------------------------------------------------------------------

    /// Состояние, названное после `;`: номер, `0` — нынешнее, `-K` — на K
    /// раньше него среди сохранившихся, иначе — метка. `None` — нынешнее.
    pub fn which(&mut self, oid: u64, named: &str) -> HlfsResult<Option<u32>> {
        let all = self.versions(oid)?;
        let found = match named.parse::<i64>() {
            Ok(0) => return Ok(None),
            Ok(back) if back < 0 => usize::try_from(back.unsigned_abs()).ok().and_then(|back| all.len().checked_sub(back)).map(|at| all[at].no),
            Ok(no) if no == i64::from(self.load_head(&self.entry_of(oid)?)?.number()?) => return Ok(None),
            Ok(no) => all.iter().map(|v| v.no).find(|&at| i64::from(at) == no),
            Err(_) => all.iter().find(|v| !v.label.is_empty() && v.label == named.as_bytes()).map(|v| v.no),
        };
        found.map(Some).ok_or(HlfsError::Noent)
    }

    /// Номер, под которым числится нынешнее содержимое файла.
    pub fn number(&mut self, oid: u64) -> HlfsResult<u32> {
        self.load_head(&self.entry_of(oid)?)?.number()
    }

    /// Записи о версиях файла, ранние первыми, — и о тех, что удаляются.
    pub(crate) fn version_recs(&mut self, oid: u64) -> HlfsResult<Vec<(u32, VersionRec)>> {
        self.kv_range(version_key(oid, 0), Some(version_key(oid + 1, 0)), usize::MAX)?
            .into_iter()
            .map(|(key, value)| Ok((u32::try_from(key.seq).map_err(|_| HlfsError::Range)?, VersionRec::parse(&value)?)))
            .collect()
    }

    /// Первая из удаляемых версий файла, начиная с `from`, и запись за ней.
    /// Дальше неё не читает: версий у файла бывают тысячи.
    fn next_dying(&mut self, oid: u64, from: u32) -> HlfsResult<Option<(u32, VersionRec, Option<(u32, VersionRec)>)>> {
        const PIECE: usize = 64;
        let mut found: Option<(u32, VersionRec)> = None;
        let mut from = Some(version_key(oid, from));
        while let Some(key) = from {
            let recs = self.kv_range(key, Some(version_key(oid + 1, 0)), PIECE)?;
            from = recs.last().filter(|_| recs.len() == PIECE).and_then(|(key, _)| key.next());
            for (key, value) in recs {
                let (no, rec) = (u32::try_from(key.seq).map_err(|_| HlfsError::Range)?, VersionRec::parse(&value)?);
                if let Some((dying, its)) = found {
                    return Ok(Some((dying, its, Some((no, rec)))));
                }
                found = (rec.flags & VER_DYING != 0).then_some((no, rec));
            }
        }
        Ok(found.map(|(no, rec)| (no, rec, None)))
    }

    /// Версия, которую можно читать.
    fn version_rec(&mut self, oid: u64, no: u32) -> HlfsResult<VersionRec> {
        let value = self.kv_get(version_key(oid, no))?.ok_or(HlfsError::Noent)?;
        Some(VersionRec::parse(&value)?).filter(|r| r.flags & VER_DYING == 0).ok_or(HlfsError::Noent)
    }

    /// Голова версии `no`.
    pub(crate) fn version_head(&mut self, oid: u64, no: u32, rec: &VersionRec) -> HlfsResult<Head> {
        let bad = || HlfsError::Corrupt(alloc::format!("obj {oid}: голова версии {no} @{} не её", rec.lba));
        if rec.lba == 0 || rec.lba >= self.sb.vol_blocks {
            return Err(bad());
        }
        let oe = ObjEntry { oid, lba: rec.lba, slot: 0, gen: rec.gen, kind: KIND_FILE as u8, dropping: false };
        match &*self.load_head(&oe)? {
            HeadRef::Full(h) if h.ver_cur + 1 == no && h.size == rec.size => Ok(h.clone()),
            _ => Err(bad()),
        }
    }

    /// Прежние состояния документа, ранние первыми: версии прежних файлов
    /// его линии ([`crate::history`]), сами эти файлы и свои версии. Номера —
    /// общие для всего документа.
    pub fn versions(&mut self, oid: u64) -> HlfsResult<Vec<Version>> {
        let hr = self.load_head(&self.entry_of(oid)?)?;
        let base = hr.ver_base();
        let mut out = Vec::new();
        if base != 0 {
            for (key, value) in self.kv_range(line_key(hr.line(), 0), Some(line_key(hr.line(), base).next().ok_or(HlfsError::Range)?), usize::MAX)? {
                let rec = LineRec::parse(&value)?;
                let old = self.load_head(&self.entry_of(rec.oid)?)?.ver_base();
                self.own_versions(rec.oid, old, &mut out)?;
                out.push(self.state(key.seq as u32, &rec)?);
            }
        }
        self.own_versions(oid, base, &mut out)?;
        Ok(out)
    }

    fn own_versions(&mut self, oid: u64, base: u32, out: &mut Vec<Version>) -> HlfsResult<()> {
        let recs = self.version_recs(oid)?;
        out.extend(recs.into_iter().filter(|(_, r)| r.flags & VER_DYING == 0).map(|(no, r)| Version::new(base + no, &r)));
        Ok(())
    }

    /// Есть ли у файла версии, кроме удаляемых.
    pub(crate) fn has_versions(&mut self, oid: u64) -> HlfsResult<bool> {
        Ok(self.version_recs(oid)?.iter().any(|(_, r)| r.flags & VER_DYING == 0))
    }

    /// Состояние, которое было последним у прежнего файла документа.
    fn state(&mut self, no: u32, rec: &LineRec) -> HlfsResult<Version> {
        let st = self.stat_stored(rec.oid)?;
        Ok(Version { no, time: rec.time, mtime: st.mtime, size: st.size, pinned: false, label: Vec::new() })
    }

    /// Где состояние `no` документа.
    fn find(&mut self, oid: u64, no: u32) -> HlfsResult<Found> {
        let hr = self.load_head(&self.entry_of(oid)?)?;
        let own = |base: u32| no.checked_sub(base).filter(|&no| no > 0);
        if let Some(no) = own(hr.ver_base()) {
            return Ok(Found::Version(oid, no));
        }
        let end = line_key(hr.line(), hr.ver_base()).next();
        let (key, value) = self.kv_range(line_key(hr.line(), no), end, 1)?.pop().ok_or(HlfsError::Noent)?;
        let rec = LineRec::parse(&value)?;
        if key.seq == u64::from(no) {
            return Ok(Found::File(hr.line(), rec));
        }
        let old = self.load_head(&self.entry_of(rec.oid)?)?.ver_base();
        Ok(Found::Version(rec.oid, own(old).ok_or(HlfsError::Noent)?))
    }

    pub fn stat_version(&mut self, oid: u64, no: u32) -> HlfsResult<Version> {
        match self.find(oid, no)? {
            Found::Version(at, own) => Ok(Version::new(no, &self.version_rec(at, own)?)),
            Found::File(_, rec) => self.state(no, &rec),
        }
    }

    /// Байты версии; весь диапазон — внутри неё.
    pub fn read_version(&mut self, oid: u64, no: u32, off: u64, out: &mut [u8]) -> HlfsResult<()> {
        let (oid, no) = match self.find(oid, no)? {
            Found::Version(at, own) => (at, own),
            Found::File(_, rec) => return self.read_stored(rec.oid, off, out),
        };
        let rec = self.version_rec(oid, no)?;
        let head = self.version_head(oid, no, &rec)?;
        if off.checked_add(out.len() as u64).is_none_or(|end| end > head.size) {
            return Err(HlfsError::Range);
        }
        if out.is_empty() {
            return Ok(());
        }
        self.read_head(&head, off, out)
    }

    // ---- Удаление ----------------------------------------------------------------

    /// Удалить версию. Её больше не видно сразу, а место освобождают шаги
    /// [`Volume::bury`]; оборванные продолжит следующее монтирование. Прежний
    /// файл документа хранит и свои версии: он уходит после них.
    pub fn drop_version(&mut self, oid: u64, no: u32) -> HlfsResult<()> {
        match self.find(oid, no)? {
            Found::Version(at, own) => {
                self.condemn(at, own)?;
                self.dying.push(at);
            }
            Found::File(line, rec) => {
                if self.has_versions(rec.oid)? {
                    return Err(HlfsError::Held);
                }
                self.purge_state(line, no)?;
            }
        }
        self.bury();
        Ok(())
    }

    /// Уничтожить прежние состояния документа, ранние первыми и не больше
    /// `most`; возвращает, сколько ещё осталось. Закреплённые остаются, а с
    /// ними — и содержимое прежнего файла, у которого есть такая версия.
    pub fn forget(&mut self, oid: u64, most: usize) -> HlfsResult<usize> {
        let mut left = self.versions(oid)?;
        left.retain(|v| !v.pinned);
        let (mut done, mut left) = (0, left.into_iter());
        while done < most {
            let Some(v) = left.next() else { break };
            match self.drop_version(oid, v.no) {
                Ok(()) => done += 1,
                Err(HlfsError::Held) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(left.len())
    }

    /// Пометить версию удалённой.
    pub(crate) fn condemn(&mut self, oid: u64, no: u32) -> HlfsResult<()> {
        self.mutate(|v| {
            let mut head = v.head_for_write(oid)?;
            let mut rec = v.version_rec(oid, no)?;
            let was = (head.ver_gen, head.flags);
            rec.flags |= VER_DYING;
            v.kv_put(version_key(oid, no), &rec.pack())?;
            if head.ver_last == no {
                // Нынешнее содержимое теперь не сохранено ни в одной версии.
                head.ver_gen = 0;
            }
            if rec.flags & VER_PINNED != 0 && !v.version_recs(oid)?.iter().any(|(_, r)| r.flags & (VER_PINNED | VER_DYING) == VER_PINNED) {
                v.unpin(&mut head)?;
            }
            if was != (head.ver_gen, head.flags) {
                v.write_head(&head);
            }
            let oe = v.entry_of(oid)?;
            v.set_object(oid, Some(ObjEntry { dropping: true, ..oe }));
            Ok(())
        })
    }

    /// Шаг удаления версий файла, самой ранней из удаляемых; `true` — таких
    /// больше нет. Освобождает не больше `step` прогонов, а нового блока не
    /// просит никогда: на полном томе удаляют, чтобы место появилось.
    ///
    /// Удаляется `v`, перед ней `u` (или никого), за ней `w` — версия или
    /// нынешнее состояние. В списке `w` — то, что держит `v`: записанное
    /// позже `u` — только она, остальное — и `u`. Собственный список `v` —
    /// то, что держит `u`. Поэтому остаток первого копится во втором, и он
    /// целиком достаётся `w`.
    pub(crate) fn drop_part(&mut self, oe: &ObjEntry, step: usize) -> HlfsResult<bool> {
        let oid = oe.oid;
        let Some((no, rec, after)) = self.next_dying(oid, 0)? else {
            self.set_object(oid, Some(ObjEntry { dropping: false, ..oe.clone() }));
            return Ok(true);
        };
        let mut v = self.version_head(oid, no, &rec)?;
        // Счёт блоков — у нынешнего состояния, даже когда `w` — не оно.
        let mut now = self.head_for_write(oid)?;
        let mut next = match after {
            Some((next, rec)) => Some(self.version_head(oid, next, &rec)?),
            None => None,
        };
        let w = next.as_mut().unwrap_or(&mut now);
        if w.ver_last != no {
            return Err(HlfsError::Corrupt(alloc::format!("obj {oid}: перед состоянием {} не версия {no}, а {}", w.ver_cur + 1, w.ver_last)));
        }
        let u = v.ver_last;
        let only = |d: &Dead| d.born() > u;
        if let Some(mut node) = self.dead_node(oid, w.dead_root)? {
            let mut room = step;
            let (free, rest): (Vec<Dead>, Vec<Dead>) = node.list.iter().copied().partition(|d| {
                let now = only(d) && room > 0;
                room -= usize::from(now);
                now
            });
            let freed = self.free_dead(free)?;
            node.list = rest;
            if node.list.iter().any(only) {
                self.put_dead(&node);
                self.hold(&mut now, -freed);
                self.write_head(&now);
                return Ok(false);
            }
            // Остаток — в узел `v`, а не помещается — узел целиком.
            w.dead_root = node.next;
            let top = self.top_node(&v)?.filter(|t| t.list.len() + node.list.len() <= self.map_limits.dead);
            match top {
                _ if node.list.is_empty() => self.drop_run(node.self_lba, 1),
                Some(mut top) => {
                    top.list.append(&mut node.list);
                    self.put_dead(&top);
                    self.drop_run(node.self_lba, 1);
                }
                None => {
                    node.next = v.dead_root;
                    v.dead_root = node.self_lba;
                    self.put_dead(&node);
                }
            }
            self.write_head(&v);
            self.hold(&mut now, -freed);
            next.iter().chain([&now]).for_each(|head| self.write_head(head));
            return Ok(false);
        }
        let (free, mut rest): (Vec<Dead>, Vec<Dead>) = core::mem::take(&mut w.dead).into_iter().partition(only);
        let freed = self.free_dead(free)?;
        rest.append(&mut v.dead);
        w.dead_root = v.dead_root;
        w.ver_last = v.ver_last;
        // Узлу, если он нужен, — блок самой удалённой головы.
        if let Some(lba) = self.note_dead(w, rest, Some(v.self_lba))? {
            self.drop_run(lba, 1);
        }
        self.hold(&mut now, -freed - 1);
        next.iter().chain([&now]).for_each(|head| self.write_head(head));
        self.kv_remove(version_key(oid, no))?;
        let more = self.next_dying(oid, no)?.is_some();
        self.set_object(oid, Some(ObjEntry { dropping: more, ..self.entry_of(oid)? }));
        Ok(!more)
    }

    /// Шаг удаления истории файла без имени; `true` — осталось только
    /// нынешнее состояние. Каждый прогон — ровно в одном списке, и
    /// разбираться, кто ещё его держит, незачем.
    pub(crate) fn forget_part(&mut self, oe: &ObjEntry, step: usize) -> HlfsResult<bool> {
        let hr = self.load_head(oe)?;
        let HeadRef::Full(h) = &*hr else { return Ok(true) };
        if h.ver_last == 0 {
            return Ok(true);
        }
        let (mut room, mut freed) = (step, 0);
        let mut now = h.clone();
        for (at, value) in self.kv_range(version_key(oe.oid, 0), Some(version_key(oe.oid + 1, 0)), step)? {
            let rec = VersionRec::parse(&value)?;
            let mut head = self.version_head(oe.oid, at.seq as u32, &rec)?;
            if !self.free_list(&mut head, &mut room, &mut freed)? {
                self.write_head(&head);
                self.hold(&mut now, -freed);
                self.write_head(&now);
                return Ok(false);
            }
            self.drop_run(head.self_lba, 1);
            self.kv_remove(at)?;
            freed += 1;
        }
        // Записей больше, чем прочли, — от `room` ничего не осталось: каждая
        // берёт из него хоть единицу.
        let done = self.free_list(&mut now, &mut room, &mut freed)?;
        self.hold(&mut now, -freed);
        if done {
            (now.ver_last, now.ver_gen) = (0, 0);
            now.flags &= !HEAD_PINNED;
        }
        self.write_head(&now);
        Ok(done)
    }

    /// Освободить список состояния, не больше `room` прогонов (голова в
    /// счёт тоже идёт); `true` — он пуст. `freed` растёт на освобождённое.
    fn free_list(&mut self, head: &mut Head, room: &mut usize, freed: &mut i64) -> HlfsResult<bool> {
        while let Some(mut node) = self.dead_node(head.oid, head.dead_root)? {
            let gone = node.list.split_off(node.list.len().saturating_sub(*room));
            *room -= gone.len();
            *freed += self.free_dead(gone)?;
            if !node.list.is_empty() {
                self.put_dead(&node);
                return Ok(false);
            }
            head.dead_root = node.next;
            self.drop_run(node.self_lba, 1);
        }
        let gone = head.dead.split_off(head.dead.len().saturating_sub(*room));
        *room -= gone.len();
        *freed += self.free_dead(gone)?;
        if *room == 0 {
            return Ok(false);
        }
        *room -= 1;
        Ok(true)
    }

    /// Всё, что держит версия перед состоянием `head`, и блоки узлов этого
    /// списка (`fsck`).
    pub(crate) fn dead_of(&mut self, head: &Head) -> HlfsResult<(Vec<Dead>, Vec<u64>)> {
        let (mut dead, mut blocks) = (head.dead.clone(), Vec::new());
        let mut lba = head.dead_root;
        while let Some(node) = self.dead_node(head.oid, lba)? {
            if blocks.len() as u64 > self.sb.vol_blocks {
                return Err(HlfsError::Corrupt(alloc::format!("obj {}: список версии @{lba} по кругу", head.oid)));
            }
            blocks.push(lba);
            dead.extend(node.list);
            lba = node.next;
        }
        dead.iter().try_for_each(|d| d.validate(self.sb.vol_blocks))?;
        Ok((dead, blocks))
    }
}

impl Version {
    fn new(no: u32, rec: &VersionRec) -> Version {
        Version {
            no,
            time: rec.time,
            mtime: rec.mtime,
            size: rec.size,
            pinned: rec.flags & VER_PINNED != 0,
            label: rec.label.clone(),
        }
    }
}
