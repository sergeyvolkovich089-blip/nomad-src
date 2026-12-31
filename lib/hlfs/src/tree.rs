//! Деревья без имени и форки файлов (§4.6, 0.6).
//!
//! **Дерево.** Каталог теряет имя вместе со всем, что в нём лежит: одна
//! запись каталога над ним, сколько бы файлов там ни было. Дальше он либо
//! целиком в корзине, либо уничтожается по шагам: каталог отпускает свои
//! записи лист за листом, и каждый отпущенный объект — тоже без имени
//! ([`Volume::bury`]). Обрыв питания между шагами безвреден: следующее
//! монтирование продолжит.
//!
//! **Дом форков.** Форки файла `имя` srv-fs держит обычными файлами соседнего
//! каталога `.forks/имя`. Среди них — метка доступа, поэтому дом следует за
//! файлом в той же транзакции: с именем, в корзину, из неё и в небытие. Своей
//! истории у форков нет.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::dir::{pack_resident, parse_resident, DirEntryRec, Hld1Leaf};
use crate::format::objects::ObjEntry;
use crate::ops::Unlinked;
use crate::volume::{HeadRef, Volume};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// Дом форков одной записи каталога.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Home {
    /// Каталог `.forks`, где он стоит.
    pub all: u64,
    pub oid: u64,
    /// Других там нет: `.forks` уходит с последним.
    pub last: bool,
}

/// Куда встал дом форков.
pub(crate) struct Settled {
    pub all: u64,
    /// `.forks` завели для него.
    pub made: bool,
    /// Под этим именем стоял ничей дом.
    pub orphan: Option<u64>,
}

/// Начатый подсчёт дерева: оно лежит в корзине и меняться не может.
#[derive(Debug)]
pub(crate) struct Count {
    left: Vec<u64>,
    pub blocks: u64,
    /// Внутри есть закреплённое.
    pub held: bool,
}

impl Count {
    pub(crate) fn of(tops: impl IntoIterator<Item = u64>) -> Count {
        Count { left: tops.into_iter().filter(|&oid| oid != 0).collect(), blocks: 0, held: false }
    }
}

fn readable<T>(found: HlfsResult<T>) -> HlfsResult<Option<T>> {
    match found {
        Ok(found) => Ok(Some(found)),
        Err(e @ HlfsError::Io(_)) => Err(e),
        Err(_) => Ok(None),
    }
}

impl<D: BlockDevice> Volume<D> {
    // ---- Форки -----------------------------------------------------------------

    /// Каталог форков каталога `dir`. Испорченный — всё равно что никакого:
    /// файл должно быть можно удалить.
    pub(crate) fn forks_of(&mut self, dir: u64) -> HlfsResult<Option<ObjEntry>> {
        readable(self.lookup(dir, FORKS))
    }

    /// Дом форков записи `name` в `all`.
    pub(crate) fn home_in(&mut self, all: Option<&ObjEntry>, name: &[u8]) -> HlfsResult<Option<Home>> {
        let Some(all) = all else { return Ok(None) };
        let home = self.lookup(all.oid, name).and_then(|home| {
            // Каталог с одной записью всегда помещается в свою голову.
            let last = match &*self.load_head(all)? {
                HeadRef::Full(h) if h.flags & HEAD_RESIDENT != 0 => parse_resident(&h.resident)?.len() == 1,
                _ => false,
            };
            Ok(Home { all: all.oid, oid: home.oid, last })
        });
        readable(home)
    }

    /// Дома больше нет в `.forks` каталога `dir`, а последний уводит и его.
    pub(crate) fn leave_home(&mut self, dir: u64, name: &[u8], home: &Home) -> HlfsResult<()> {
        if !home.last {
            return self.edit_dir(home.all, &[(home.oid, name)], None);
        }
        self.edit_dir(dir, &[(home.all, FORKS)], None)?;
        let all = self.entry_of(home.all)?;
        self.drop_object(&all)
    }

    /// Дом `oid` — у записи `name` каталога `dir`.
    pub(crate) fn enter_home(&mut self, dir: u64, name: &[u8], oid: u64) -> HlfsResult<Settled> {
        let (all, made) = match self.lookup(dir, FORKS) {
            Ok(all) => (all.oid, false),
            Err(HlfsError::Noent) => (self.create_inner(dir, FORKS, KIND_DIR, &[])?, true),
            Err(e) => return Err(e),
        };
        let orphan = match self.lookup(all, name) {
            Ok(orphan) => Some(orphan),
            Err(HlfsError::Noent) => None,
            Err(e) => return Err(e),
        };
        let gone = orphan.as_ref().map(|oe| (oe.oid, name));
        let kind = self.entry_of(oid)?.kind;
        self.edit_dir(all, gone.as_slice(), Some(DirEntryRec::new(oid, kind, name, &self.sb.uuid)?))?;
        if let Some(orphan) = &orphan {
            self.unlink_object(orphan, Unlinked::Dying, true)?;
        }
        Ok(Settled { all, made, orphan: orphan.map(|oe| oe.oid) })
    }

    /// Индекс — вслед за домом, вставшим на место.
    pub(crate) fn index_home(&mut self, dir: u64, name: &[u8], oid: u64, at: &Settled) {
        if at.made {
            self.index_born(at.all, dir, FORKS, KIND_DIR, &[]);
        }
        if let Some(orphan) = at.orphan {
            self.lost_name(orphan, None);
        }
        self.index_move(oid, at.all, name);
    }

    /// Индекс — вслед за домом, ушедшим с места: `kept` — в корзину.
    pub(crate) fn index_homeless(&mut self, home: &Home, kept: bool) {
        self.lost_name(home.oid, kept.then_some(FORKS));
        if home.last {
            self.forget_object(home.all);
        }
    }

    // ---- Деревья ---------------------------------------------------------------

    /// Файлы под `top` и он сам, у которых что-то ждёт в памяти.
    pub(crate) fn waiting_under(&self, top: u64) -> Vec<u64> {
        let mut out: Vec<u64> = self.pending.keys().chain(&self.logged).copied().filter(|&oid| self.index.is_under(oid, top)).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Форки с именем `fork` у всего, что уйдёт вместе с деревом `top`, кроме
    /// его собственных: и у того, что лежит в корзинах внутри. Их находит
    /// индекс, каталоги для этого не читаются.
    pub fn forks_under(&mut self, top: u64, fork: &[u8]) -> HlfsResult<Vec<u64>> {
        let gone = self.trash_under(top)?;
        let docs = &self.index.docs;
        let is_fork = |home: u64| docs.get(&home).and_then(|home| docs.get(&home.parent)).is_some_and(|all| all.name == FORKS);
        let within = |oid: u64| core::iter::once(top).chain(gone.iter().map(|gone| gone.oid)).any(|top| self.index.is_under(oid, top));
        let goes = |home: u64, oid: u64| gone.iter().any(|gone| gone.forks == home) || (is_fork(home) && within(oid));
        Ok(docs.iter().filter(|(&oid, doc)| doc.name == fork && goes(doc.parent, oid)).map(|(&oid, _)| oid).collect())
    }

    /// Есть ли под каталогом `top` место, где велено вести историю: оттуда
    /// ничего не пропадает, даже если вокруг её нет.
    pub(crate) fn keeps_under(&self, top: u64) -> bool {
        self.rules.iter().any(|(&oid, &on)| on && self.index.is_under(oid, top))
    }

    /// Сосчитать ещё не больше `most` объектов; `true` — это всё.
    pub(crate) fn count_on(&mut self, count: &mut Count, most: usize) -> HlfsResult<bool> {
        for _ in 0..most {
            let Some(oid) = count.left.pop() else { return Ok(true) };
            let oe = self.entry_of(oid)?;
            count.blocks += self.blocks_of(&oe)?;
            count.held |= self.load_head(&oe)?.holds();
            if oe.kind == KIND_DIR as u8 {
                self.visit_dir(&oe, |entry| count.left.push(entry.oid))?;
            }
        }
        Ok(count.left.is_empty())
    }

    /// Блоков у нынешнего содержимого деревьев и есть ли в них закреплённое.
    pub(crate) fn tree_cost(&mut self, tops: impl IntoIterator<Item = u64>) -> HlfsResult<(u64, bool)> {
        let mut count = Count::of(tops);
        while !self.count_on(&mut count, usize::MAX)? {}
        Ok((count.blocks, count.held))
    }

    /// Шаг [`Volume::bury`]: каталог без имени отпускает не больше `step`
    /// записей одного листа; `true` — он пуст.
    pub(crate) fn empty_part(&mut self, oe: &ObjEntry, step: usize) -> HlfsResult<bool> {
        let hr = self.load_head(oe)?;
        // Мини-голова каталога всегда пуста (§4.3).
        let HeadRef::Full(head) = &*hr else { return Ok(true) };
        let mut head = head.clone();
        let mut buf = Box::new([0u8; BLK]);
        let resident = head.flags & HEAD_RESIDENT != 0;
        let mut leaf = match resident {
            true => Hld1Leaf { self_lba: 0, next_lba: 0, entries: parse_resident(&head.resident)? },
            false if head.ext_tree == 0 => return Ok(true),
            false => {
                self.read_meta(head.ext_tree, &mut buf)?;
                Hld1Leaf::parse(&buf, head.ext_tree)?
            }
        };
        if resident && leaf.entries.is_empty() {
            return Ok(true);
        }
        let gone = leaf.entries.split_off(leaf.entries.len().saturating_sub(step));
        if leaf.entries.is_empty() && !resident {
            self.drop_run(leaf.self_lba, 1);
            head.ext_tree = leaf.next_lba;
            if head.ext_tree == 0 {
                head.flags = HEAD_RESIDENT;
                pack_resident(&[], &mut head.resident)?;
            }
            self.put_head(&mut head)?;
        } else if resident {
            pack_resident(&leaf.entries, &mut head.resident)?;
            self.put_head(&mut head)?;
        } else {
            leaf.pack_into(&mut buf);
            self.put_block(leaf.self_lba, buf);
        }
        for entry in gone {
            // Чего уже нет, то и не держит.
            if let Ok(child) = self.entry_of(entry.oid) {
                self.unlink_object(&child, Unlinked::Dying, true)?;
            }
        }
        Ok(false)
    }
}
