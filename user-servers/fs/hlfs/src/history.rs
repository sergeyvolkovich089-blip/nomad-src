//! Где на томе ведётся история (§4.6, 0.6).
//!
//! История — свойство места, а не файла. Правило «сохранять» или «не
//! сохранять» стоит у каталога или у самого файла, действует ближайшее
//! сверху, а без единого правила истории нет. Поэтому выключить её для целого
//! дерева — одна запись, а перенесённый файл живёт по правилу нового места.
//! Каталоги над файлом знает термовый индекс: он в памяти и всегда точен.
//! Унося объект туда, где истории нет, перенос даёт ему собственное правило:
//! сохранённое не пропадает оттого, что его переложили. У форков
//! ([`crate::tree`]) истории нет нигде.
//!
//! **Корзина.** Удаление снимает имя, а сам объект со всеми версиями остаётся
//! как был, и запись о нём — у каталога, где он лежал. **Линия.** Программа
//! сохраняет документ новым файлом поверх старого; старый тогда — прежнее
//! состояние документа: он записан в его линии, а новый продолжает счёт
//! состояний. Документ, у которого есть своя линия, чужую не продолжит, и
//! заменённый им файл уходит в корзину.
//!
//! Объекты без имени термовый индекс держит под [`OID_DEFECTS`]: пути к ним
//! нет, и поиск их не видит.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::dir::DirEntryRec;
use crate::format::head::Head;
use crate::format::kv::Key;
use crate::format::ledger::Ledger;
use crate::format::objects::ObjEntry;
use crate::format::version::{GoneRec, LineRec};
use crate::index::IndexUndo;
use crate::tree::Home;
use crate::volume::{HeadRef, Volume};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Имя прежних файлов документа в индексе: у файла такого не бывает.
pub(crate) const LINE_NAME: &[u8] = b";";

fn rule_key(oid: u64) -> Key {
    Key { kind: KV_RULE, a: oid, seq: 0 }
}

pub(crate) fn gone_key(dir: u64, oid: u64) -> Key {
    Key { kind: KV_GONE, a: dir, seq: oid }
}

pub(crate) fn line_key(line: u64, no: u32) -> Key {
    Key { kind: KV_LINE, a: line, seq: no.into() }
}

/// Объект в корзине.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gone {
    /// Каталог, из которого его удалили; самого каталога может уже не быть.
    pub dir: u64,
    pub oid: u64,
    pub name: Vec<u8>,
    pub kind: u8,
    /// Когда удалили.
    pub time: u64,
    /// Блоков у него и у всего, что в нём; `None` — ещё не посчитаны.
    pub blocks: Option<u64>,
    /// Хранит закреплённое и места не уступит.
    pub held: bool,
    /// Дом его форков, 0 — их не было.
    pub forks: u64,
}

impl<D: BlockDevice> Volume<D> {
    // ---- Правила ---------------------------------------------------------------

    /// Поставить объекту правило или снять (`None`). Первое заводит на томе
    /// историю, поэтому — не в группе.
    pub fn set_history(&mut self, oid: u64, rule: Option<bool>) -> HlfsResult<()> {
        self.entry_of(oid)?;
        self.changeable(oid)?;
        if self.grouped || (OID_ROOT + 1..=OID_INDEX).contains(&oid) || self.of_forks(oid) {
            return Err(HlfsError::Inval("правило истории: служебный объект, форки или группа".into()));
        }
        if rule.is_some() {
            self.kv_create()?;
        }
        self.mutate(|v| v.put_rule(oid, rule))
    }

    /// Собственное правило объекта.
    pub fn rule_of(&self, oid: u64) -> Option<bool> {
        self.rules.get(&oid).copied()
    }

    pub(crate) fn put_rule(&mut self, oid: u64, rule: Option<bool>) -> HlfsResult<()> {
        let old = match rule {
            Some(on) => {
                self.kv_put(rule_key(oid), &[on.into()])?;
                self.rules.insert(oid, on)
            }
            None => {
                self.kv_remove(rule_key(oid))?;
                self.rules.remove(&oid)
            }
        };
        self.stage.rules.push((oid, old));
        Ok(())
    }

    /// Правила тома, при монтировании. Испорченное дерево истории тому не
    /// помеха: он работает без неё и говорит об этом ([`Volume::unkept`]).
    pub(crate) fn load_rules(&mut self) -> HlfsResult<()> {
        let end = Key { kind: KV_RULE + 1, a: 0, seq: 0 };
        let rules = self.kv_range(rule_key(0), Some(end), usize::MAX).and_then(|recs| {
            let rule = |(key, value): (Key, alloc::vec::Vec<u8>)| match value[..] {
                [on @ 0..=1] if key.seq == 0 => Ok((key.a, on == 1)),
                _ => Err(HlfsError::Corrupt(alloc::format!("правило истории объекта {}", key.a))),
            };
            recs.into_iter().map(rule).collect::<HlfsResult<BTreeMap<_, _>>>()
        });
        match rules {
            Ok(rules) => self.rules = rules,
            Err(HlfsError::Corrupt(_)) => self.unkept += 1,
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Сохраняются ли прежние состояния объекта.
    pub fn has_history(&self, oid: u64) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        for at in self.index.above(oid) {
            if let Some(&on) = self.rules.get(&at) {
                return on;
            }
            if self.is_forks(at) {
                break;
            }
        }
        false
    }

    /// Каталог `.forks` или дом из него.
    fn is_forks(&self, oid: u64) -> bool {
        self.index.docs.get(&oid).is_some_and(|doc| doc.name == FORKS)
    }

    fn of_forks(&self, oid: u64) -> bool {
        self.index.above(oid).any(|at| self.is_forks(at))
    }

    // ---- Без имени ---------------------------------------------------------------

    /// Объект, чьё имя сняли, а содержимое хранит история, больше не
    /// меняется, даже если его ещё держат открытым; читать его можно.
    pub(crate) fn changeable(&self, oid: u64) -> HlfsResult<()> {
        match self.index.is_gone(oid) {
            true => Err(HlfsError::Noent),
            false => Ok(()),
        }
    }

    // ---- Место ----------------------------------------------------------------------

    /// Блоков, которые живые данные не занимают: история, пока её ведут, не
    /// должна зависеть от того, сколько на томе лежит.
    fn share(&self) -> u64 {
        match self.rules.values().any(|&on| on) {
            true => (self.alloc.total_blocks() / SHARE_PART).min(SHARE_MAX_BLOCKS),
            false => 0,
        }
    }

    /// Столько блоков история отдаст, если понадобятся.
    pub(crate) fn yielding(&self) -> u64 {
        self.ledger.kept.saturating_sub(self.ledger.pinned)
    }

    /// На сколько блоков ещё могут вырасти живые данные: свободное и то, что
    /// уступит история, без её доли и обещанного ждущим записям. Меньше нуля
    /// — историю включили на почти полном томе: расти нельзя, переписывать
    /// можно.
    pub(crate) fn avail(&self) -> i64 {
        let freed: u64 = self.stage.freed.iter().map(|run| run.1).sum();
        let have = self.alloc.data_blocks() + self.alloc.held_blocks() + freed + self.yielding();
        have as i64 - (self.share() + self.owed.growth()) as i64
    }

    pub(crate) fn may_grow(&self, blocks: u64) -> bool {
        blocks == 0 || self.sb.incompat & INCOMPAT_HISTORY == 0 || blocks as i64 <= self.avail()
    }

    /// Живых данных станет на `blocks` больше. Спрашивают до первого
    /// выделения: иначе запись, которой всё равно откажут, сначала вытеснила
    /// бы историю. Ждущему место уже обещали.
    pub(crate) fn grow(&mut self, blocks: u64) -> HlfsResult<()> {
        if self.settling || self.may_grow(blocks) {
            return Ok(());
        }
        self.share_short = true;
        Err(HlfsError::NoSpace)
    }

    // ---- Корзина и линии -----------------------------------------------------------

    /// История держит на столько блоков больше, и на столько — закреплено.
    pub(crate) fn book(&mut self, kept: i64, pinned: i64) {
        let Ledger { kept: was, pinned: fixed, .. } = &mut self.ledger;
        self.stage.kept.get_or_insert([*was, *fixed]);
        self.aging.grew |= kept > 0;
        *was = was.saturating_add_signed(kept);
        *fixed = fixed.saturating_add_signed(pinned);
    }

    /// Версии файла держат на столько блоков больше. `head` — его нынешнее
    /// состояние.
    pub(crate) fn hold(&mut self, head: &mut Head, blocks: i64) {
        head.ver_blocks = head.ver_blocks.saturating_add_signed(blocks);
        self.book(blocks, if head.pinned() { blocks } else { 0 });
    }

    /// Среди версий файла появилась закреплённая.
    pub(crate) fn pin(&mut self, head: &mut Head) {
        if !head.pinned() {
            head.flags |= HEAD_PINNED;
            self.book(0, head.ver_blocks as i64);
        }
    }

    /// Последней закреплённой версии не стало. Прежний файл линии
    /// освобождается тогда вместе со своим содержимым.
    pub(crate) fn unpin(&mut self, head: &mut Head) -> HlfsResult<()> {
        let whole = self.line_rec_of(head.oid)?.map_or(0, |rec| rec.blocks);
        head.flags &= !HEAD_PINNED;
        self.book(0, -((head.ver_blocks + whole) as i64));
        Ok(())
    }

    /// Запись о прежнем файле документа, если `oid` — такой.
    pub(crate) fn line_rec_of(&mut self, oid: u64) -> HlfsResult<Option<LineRec>> {
        let hr = self.load_head(&self.entry_of(oid)?)?;
        let rec = self.kv_get(line_key(hr.line_of(oid), hr.number()?))?.map(|value| LineRec::parse(&value)).transpose()?;
        Ok(rec.filter(|rec| rec.oid == oid))
    }

    /// Прежнего файла в линии больше нет.
    fn leave_line(&mut self, rec: &LineRec) {
        let pinned = self.entry_of(rec.oid).and_then(|oe| self.load_head(&oe)).is_ok_and(|hr| hr.pinned());
        self.book(-(rec.blocks as i64), if pinned { -(rec.blocks as i64) } else { 0 });
    }

    /// Блоков у нынешнего содержимого объекта. Блок мини-голов и заголовки
    /// групп не в счёт: они общие, и освободится ли блок, заранее не сказать.
    pub(crate) fn blocks_of(&mut self, oe: &ObjEntry) -> HlfsResult<u64> {
        let hr = self.load_head(oe)?;
        let rest = match &*hr {
            HeadRef::Full(h) if h.kind == KIND_DIR => match h.flags & HEAD_RESIDENT {
                0 => self.walk_leaves(h, |_, _| {})?.len() as u64,
                _ => 0,
            },
            HeadRef::Full(h) if !h.crooked.is_empty() => {
                h.crooked.iter().flat_map(|e| e.in_pages(h.cap)).filter(|e| !e.is_hole()).map(|e| u64::from(e.pages)).sum()
            }
            _ => self.map_blocks(&hr.map())?,
        };
        Ok(rest + u64::from(matches!(&*hr, HeadRef::Full(_))))
    }

    /// Останется ли содержимое, когда у объекта снимут имя: `heir` — файл,
    /// который ложится поверх него, `home` — дом его форков. Останется — и
    /// ждущее должно быть на месте: больше объект не меняется.
    pub(crate) fn stays(&mut self, oe: &ObjEntry, heir: Option<&ObjEntry>, home: Option<&Home>) -> HlfsResult<bool> {
        if self.sb.incompat & INCOMPAT_HISTORY == 0 {
            return Ok(false);
        }
        let r = self.may_stay(oe, heir).and_then(|stays| {
            if stays && (self.pending.contains_key(&oe.oid) || self.logged.contains(&oe.oid)) {
                self.flush_noted(oe.oid)?;
            }
            let trees = [Some(oe.oid).filter(|_| oe.kind == KIND_DIR as u8), home.map(|home| home.oid)];
            for top in trees.into_iter().flatten().filter(|_| stays) {
                self.waiting_under(top).into_iter().try_for_each(|oid| self.flush_noted(oid))?;
            }
            Ok(stays)
        });
        match r {
            // Удаление обязано пройти и так.
            Err(HlfsError::Corrupt(_) | HlfsError::NoSpace) => {
                self.unkept += 1;
                Ok(false)
            }
            r => r,
        }
    }

    fn may_stay(&mut self, oe: &ObjEntry, heir: Option<&ObjEntry>) -> HlfsResult<bool> {
        let on = self.has_history(oe.oid) || oe.kind == KIND_DIR as u8 && self.keeps_under(oe.oid);
        let joins = match heir {
            Some(heir) if [heir.kind, oe.kind] == [KIND_FILE as u8; 2] => {
                let hr = self.load_head(oe)?;
                let has = on || hr.line() != 0 || hr.ver_last() != 0 && self.has_versions(oe.oid)?;
                has && self.load_head(heir)?.line() == 0
            }
            _ => false,
        };
        if self.grouped && (on || joins) {
            // Отказ внутри группы откатил бы её всю: порча — до правки.
            let hr = self.load_head(oe)?;
            self.kv_get(gone_key(OID_ROOT, oe.oid))?;
            self.kv_get(line_key(hr.line_of(oe.oid), hr.ver_base()))?;
        }
        Ok(on || joins)
    }

    /// Имени больше нет, а сам объект — в корзине вместе с домом форков
    /// `forks`. Сколько блоков в дереве, посчитает [`Volume::tidy`]: оно
    /// бывает большим.
    pub(crate) fn to_trash(&mut self, oe: &ObjEntry, (dir, name): (u64, &[u8]), forks: u64) -> HlfsResult<()> {
        let uncounted = oe.kind == KIND_DIR as u8 && self.dir_entry_count(oe.oid)? != 0;
        let (blocks, held) = match uncounted {
            true => (self.blocks_of(oe)?, false),
            false => self.tree_cost([oe.oid, forks])?,
        };
        let loose = !self.has_history(oe.oid);
        let rec = GoneRec { time: self.wall_ns, age: self.ledger.age, blocks, forks, kind: oe.kind, held, uncounted, loose, name: name.to_vec() };
        self.kv_put(gone_key(dir, oe.oid), &rec.pack())?;
        self.book(blocks as i64, rec.pinned() as i64);
        Ok(())
    }

    /// Файл `new` лёг поверх `old` и продолжает документ: возвращает линию,
    /// число состояний до него и есть ли среди них закреплённое. `None` — это
    /// не продолжение.
    pub(crate) fn succeed(&mut self, old: &ObjEntry, new: &ObjEntry) -> HlfsResult<Option<(u64, u32, bool)>> {
        if [old.kind, new.kind] != [KIND_FILE as u8; 2] || self.load_head(new)?.line() != 0 {
            return Ok(None);
        }
        let hr = self.load_head(old)?;
        let line = hr.line_of(old.oid);
        let no = hr.number()?;
        let blocks = self.blocks_of(old)?;
        let rec = LineRec { oid: old.oid, time: self.wall_ns, age: self.ledger.age, blocks };
        self.kv_put(line_key(line, no), &rec.pack())?;
        self.book(blocks as i64, if hr.pinned() { blocks as i64 } else { 0 });
        if let Some(rule) = self.rule_of(old.oid) {
            if self.rule_of(new.oid).is_none() {
                self.put_rule(new.oid, Some(rule))?;
            }
            self.put_rule(old.oid, None)?;
        }
        Ok(Some((line, no, hr.holds())))
    }

    /// Объект потерял имя: `kept` — под каким именем его помнит история,
    /// `None` — его больше нет. Каталог, который ещё не отпустил свои записи,
    /// индекс помнит до конца: по нему видно, что и они ничьи.
    pub(crate) fn lost_name(&mut self, oid: u64, kept: Option<&[u8]>) {
        match kept {
            Some(name) => {
                self.sessions.remove(&oid);
                self.lost.remove(&oid);
                self.index_move(oid, OID_DEFECTS, name);
            }
            None if self.obj_index(oid).is_some() && self.index.docs.get(&oid).is_some_and(|doc| doc.kind == KIND_DIR as u8) => {
                self.waiting_under(oid).into_iter().for_each(|oid| self.drop_pending(oid));
                self.index_move(oid, OID_DEFECTS, LINE_NAME);
            }
            None => self.forget_object(oid),
        }
    }

    /// Документ индекса — под другое имя; группа, откатившись, вернёт прежнее.
    pub(crate) fn index_move(&mut self, oid: u64, parent: u64, name: &[u8]) {
        if let (true, Some(doc)) = (self.grouped, self.index.docs.get(&oid)) {
            self.index_undo.push(IndexUndo::Rename { oid, parent: doc.parent, name: doc.name.clone() });
        }
        self.index.note_rename(oid, parent, name);
    }

    /// Объекты без имени, как их помнит индекс: объект, вид, имя.
    pub(crate) fn nameless(&mut self) -> HlfsResult<Vec<(u64, u8, Vec<u8>)>> {
        let mut out = Vec::new();
        for gone in self.trash(None)? {
            out.push((gone.oid, gone.kind, gone.name));
            if let Ok(home) = self.entry_of(gone.forks) {
                out.push((home.oid, home.kind, FORKS.to_vec()));
            }
        }
        for (_, value) in self.kv_range(line_key(0, 0), Some(Key { kind: KV_LINE + 1, a: 0, seq: 0 }), usize::MAX)? {
            out.push((LineRec::parse(&value)?.oid, KIND_FILE as u8, LINE_NAME.to_vec()));
        }
        Ok(out)
    }

    /// Корзина каталога или всего тома.
    pub fn trash(&mut self, dir: Option<u64>) -> HlfsResult<Vec<Gone>> {
        let end = dir.map_or(Key { kind: KV_GONE + 1, a: 0, seq: 0 }, |dir| gone_key(dir + 1, 0));
        let recs = self.kv_range(gone_key(dir.unwrap_or(0), 0), Some(end), usize::MAX)?;
        let gone = recs.into_iter().map(|(key, value)| {
            let rec = GoneRec::parse(&value)?;
            Ok(Gone {
                dir: key.a,
                oid: key.seq,
                name: rec.name,
                kind: rec.kind,
                time: rec.time,
                blocks: Some(rec.blocks).filter(|_| !rec.uncounted),
                held: rec.held,
                forks: rec.forks,
            })
        });
        gone.collect()
    }

    /// Убрать запись корзины: дальше объект — чей-то ещё.
    fn leave_trash(&mut self, dir: u64, oid: u64) -> HlfsResult<GoneRec> {
        let rec = GoneRec::parse(&self.kv_remove(gone_key(dir, oid))?.ok_or(HlfsError::Noent)?)?;
        self.book(-(rec.blocks as i64), -(rec.pinned() as i64));
        Ok(rec)
    }

    /// Вернуть объект из корзины каталога `dir` со всей его историей и
    /// форками: на прежнее место или на `to`. Имя обязано быть свободно, а
    /// каталог — жив. Где истории не ведут, возвращённый ведёт её сам
    /// ([`Volume::rename_in`]).
    pub fn restore(&mut self, dir: u64, oid: u64, to: Option<(u64, &[u8])>) -> HlfsResult<()> {
        // Проверки — до правки: отказ внутри неё закрыл бы группу.
        let rec = GoneRec::parse(&self.kv_get(gone_key(dir, oid))?.ok_or(HlfsError::Noent)?)?;
        let (to, name) = to.unwrap_or((dir, &rec.name));
        if self.entry_of(to)?.kind != KIND_DIR as u8 {
            return Err(HlfsError::NotDir);
        }
        self.changeable(to)?;
        DirEntryRec::validate_name(name)?;
        match self.lookup(to, name) {
            Err(HlfsError::Noent) => {}
            Ok(_) => return Err(HlfsError::Exists),
            Err(e) => return Err(e),
        }
        // Возвращая самое старое на полный том, его же и вытеснили бы.
        self.aging.spared = oid;
        let leaves = !rec.loose && !self.rule_of(oid).unwrap_or_else(|| self.has_history(to));
        let r = self.mutate(|v| {
            v.leave_trash(dir, oid)?;
            let entry = DirEntryRec::new(oid, rec.kind, name, &v.sb.uuid)?;
            v.edit_dir(to, &[], Some(entry))?;
            if leaves {
                v.put_rule(oid, Some(true))?;
            }
            match rec.forks {
                0 => Ok(None),
                home => v.enter_home(to, name, home).map(Some),
            }
        });
        self.aging.spared = 0;
        let settled = r?;
        self.index_move(oid, to, name);
        if let Some(settled) = settled {
            self.index_home(to, name, rec.forks, &settled);
        }
        self.bury();
        Ok(())
    }

    /// Корзины внутри дерева `top` и внутри того, что в них лежит: внешнее
    /// раньше вложенного.
    pub(crate) fn trash_under(&mut self, top: u64) -> HlfsResult<Vec<Gone>> {
        let mut rest = self.trash(None)?;
        let (mut tops, mut out) = (alloc::vec![top], Vec::new());
        while let Some(top) = tops.pop() {
            let (inside, others): (Vec<Gone>, _) = rest.into_iter().partition(|gone| self.index.is_under(gone.dir, top));
            rest = others;
            tops.extend(inside.iter().map(|gone| gone.oid));
            out.extend(inside);
        }
        Ok(out)
    }

    /// Уничтожить объект из корзины каталога `dir` вместе со всей его
    /// историей. У каталога своя корзина, и у каталогов в нём — тоже: без него
    /// до неё не добраться, поэтому она уходит первой.
    pub fn purge(&mut self, dir: u64, oid: u64) -> HlfsResult<()> {
        let mut doomed = alloc::vec![(dir, oid)];
        if self.entry_of(oid)?.kind == KIND_DIR as u8 {
            doomed.extend(self.trash_under(oid)?.into_iter().map(|gone| (gone.dir, gone.oid)));
        }
        doomed.into_iter().rev().try_for_each(|(dir, oid)| self.purge_one(dir, oid))
    }

    /// [`Volume::purge`] без корзин внутри: у них свой возраст.
    pub(crate) fn purge_one(&mut self, dir: u64, oid: u64) -> HlfsResult<()> {
        let forks = self.unlinking(false, |v, how| {
            let forks = v.leave_trash(dir, oid)?.forks;
            for oid in [oid, forks].into_iter().filter(|&oid| oid != 0) {
                let oe = v.entry_of(oid)?;
                v.unlink_object(&oe, how, true)?;
            }
            Ok(forks)
        })?;
        self.lost_name(oid, None);
        if forks != 0 {
            self.lost_name(forks, None);
        }
        self.bury();
        Ok(())
    }

    /// Уничтожить прежний файл документа, у которого не осталось своих версий.
    pub(crate) fn purge_state(&mut self, line: u64, no: u32) -> HlfsResult<()> {
        let oid = self.unlinking(false, |v, how| {
            let rec = LineRec::parse(&v.kv_remove(line_key(line, no))?.ok_or(HlfsError::Noent)?)?;
            v.leave_line(&rec);
            let oe = v.entry_of(rec.oid)?;
            v.unlink_object(&oe, how, false)?;
            Ok(rec.oid)
        })?;
        self.forget_object(oid);
        Ok(())
    }

    /// Шаг [`Volume::bury`]: у документа не стало имени, и его прежние файлы
    /// уходят за ним, не больше `step` за раз; `true` — их уже нет.
    pub(crate) fn forget_line(&mut self, oe: &ObjEntry, step: usize) -> HlfsResult<bool> {
        const MOST: usize = 64;
        let line = self.load_head(oe)?.line();
        let recs = self.kv_range(line_key(line, 0), Some(line_key(line + 1, 0)), step.min(MOST))?;
        if recs.is_empty() {
            self.set_object(oe.oid, Some(ObjEntry { dropping: false, ..oe.clone() }));
            return Ok(true);
        }
        for (key, value) in recs {
            let rec = LineRec::parse(&value)?;
            self.kv_remove(key)?;
            self.leave_line(&rec);
            if let Ok(old) = self.entry_of(rec.oid) {
                self.set_object(rec.oid, Some(ObjEntry { kind: KIND_DYING as u8, dropping: false, ..old }));
                self.dying.push(rec.oid);
            }
        }
        Ok(false)
    }
}
