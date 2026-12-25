//! Карта файла: какие страницы где лежат (§4.3, 0.6).
//!
//! До 159 экстентов — в голове, больше — в B+tree `HLX1`; дерево целиком в
//! память не читается. Правка одна на все случаи: страницы `[a, b)` меняются
//! на новые экстенты ([`Volume::splice`]). Сдвигаться карта не умеет: новых
//! страниц столько же, сколько старых, и только конец файла ходит.
//!
//! Страница — это записанные в неё байты, а за ними нули: сколько записано,
//! помнит запись группы. Поэтому рост файла его последнюю страницу не
//! трогает, а усечение внутрь страницы переписывает её короче.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::cluster::{page_crc_of, Group, GroupEntry};
use crate::format::extent::{pages_of, Body, ExtNode, Extent, Place, HLX1_INNER_MAX, HLX1_LEAF_MAX, HLX1_LEVEL_MAX};
use crate::format::head::Head;
use crate::volume::Volume;
use alloc::boxed::Box;
use alloc::vec::Vec;

/// Блоков, до которых прогон данных собирается в памяти и уходит одной
/// записью; длиннее — страницы пишутся прямо из буфера вызывающего.
const GATHER_BLOCKS: u64 = 64;

/// Заголовок группы и страницы сразу за ним читаются одним запросом, если
/// страниц не больше: у файла, переписанного вразброс, группы — по одной.
const WITH_HEADER: u64 = 8;

/// Записей в голове и в узлах дерева. Формат задаёт только верхние
/// пределы; тесты ставят меньше, чтобы дерево росло на маленьком томе.
#[derive(Debug, Clone, Copy)]
pub struct MapLimits {
    pub head: usize,
    pub leaf: usize,
    pub inner: usize,
}

impl Default for MapLimits {
    fn default() -> Self {
        MapLimits { head: FULL_EXTS, leaf: HLX1_LEAF_MAX, inner: HLX1_INNER_MAX }
    }
}

/// Где искать страницы файла.
#[derive(Clone, Copy)]
pub(crate) struct Map<'a> {
    pub(crate) oid: u64,
    /// Страниц в файле.
    pub(crate) pages: u64,
    pub(crate) extents: &'a [Extent],
    /// Корень `HLX1`; 0 — всё в `extents`.
    pub(crate) root: u64,
}

/// Найденное при обходе карты.
#[derive(Default)]
pub(crate) struct Found {
    /// (первая страница, экстент).
    pub(crate) extents: Vec<(u64, Extent)>,
    /// Узлы дерева по пути.
    pub(crate) nodes: Vec<u64>,
}

/// Узел в руках родителя.
#[derive(Clone, Copy, PartialEq)]
struct Kid {
    first: u64,
    lba: u64,
    /// Записей; 0 — неизвестно, узел не трогали.
    count: usize,
}

/// Правка карты: страницы `[a, b)` меняются на `new`.
struct Splice<'a> {
    oid: u64,
    born: u32,
    a: u64,
    b: u64,
    /// Правится конец файла: узлы набиваются доверху, дальше растёт он же.
    at_end: bool,
    new: &'a [Extent],
    /// Экстенты, которых больше нет.
    gone: Vec<Extent>,
}

impl Splice<'_> {
    /// Список экстентов со страницы `first` после правки; `new` кладёт
    /// только тот, кому принадлежит `a`.
    fn apply(&mut self, old: &[Extent], first: u64, mine: bool) -> Vec<Extent> {
        let mut out = Vec::with_capacity(old.len() + self.new.len() + 1);
        let mut right = Vec::new();
        let mut at = first;
        for e in old {
            let next = at + u64::from(e.pages);
            let (from, to) = (self.a.clamp(at, next), self.b.clamp(at, next));
            if from > at {
                e.part(0, (from - at) as u32).push(&mut out);
            }
            if to > from {
                self.gone.push(e.part((from - at) as u32, (to - from) as u32));
            }
            if next > to {
                right.push(e.part((to.max(from) - at) as u32, (next - to.max(from)) as u32));
            }
            at = next;
        }
        if mine {
            self.new.iter().for_each(|e| e.push(&mut out));
        }
        right.into_iter().for_each(|e| e.push(&mut out));
        out
    }
}

impl Head {
    pub(crate) fn map(&self) -> Map<'_> {
        let pages = if self.flags & HEAD_RESIDENT != 0 { 0 } else { pages_of(self.size) };
        let root = if self.kind == KIND_FILE { self.ext_tree } else { 0 };
        Map { oid: self.oid, pages, extents: &self.extents, root }
    }
}

impl<D: BlockDevice> Volume<D> {
    // ---- Обход -----------------------------------------------------------------

    /// Экстенты, задевающие страницы `[a, b)`, и узлы дерева до них.
    pub(crate) fn extents_in(&mut self, map: &Map<'_>, a: u64, b: u64) -> HlfsResult<Found> {
        let mut found = Found::default();
        if map.root != 0 {
            self.look(map.oid, map.root, None, (0, map.pages), (a, b), &mut found)?;
            return Ok(found);
        }
        pick(map.extents, 0, (a, b), &mut found.extents);
        let have: u64 = map.extents.iter().map(|e| u64::from(e.pages)).sum();
        if have != map.pages {
            return Err(HlfsError::Corrupt(alloc::format!("obj {}: {have} страниц в карте из {}", map.oid, map.pages)));
        }
        Ok(found)
    }

    /// Все экстенты карты по порядку, в памяти — не больше окна.
    pub(crate) fn each_extent(&mut self, map: &Map<'_>, mut f: impl FnMut(&mut Self, u64, &Extent) -> HlfsResult<()>) -> HlfsResult<()> {
        const WINDOW: u64 = 1 << 14;
        let mut at = 0;
        while at < map.pages {
            let found = self.extents_in(map, at, map.pages.min(at + WINDOW))?.extents;
            if found.first().is_none_or(|(page, _)| *page != at) {
                return Err(HlfsError::Corrupt(alloc::format!("obj {}: nothing maps page {at}", map.oid)));
            }
            for (page, e) in found {
                f(self, page, &e)?;
                at = page + u64::from(e.pages);
            }
        }
        Ok(())
    }

    /// Карта, которую незачем читать целиком ради одной транзакции: дерево
    /// выше двух уровней.
    pub(crate) fn map_is_long(&mut self, map: &Map<'_>) -> HlfsResult<bool> {
        Ok(map.root != 0 && self.load_node(map.oid, map.root, None, (0, map.pages))?.level > 1)
    }

    fn look(&mut self, oid: u64, lba: u64, level: Option<u16>, span: (u64, u64), want: (u64, u64), found: &mut Found) -> HlfsResult<()> {
        let node = self.load_node(oid, lba, level, span)?;
        found.nodes.push(lba);
        let kids = match node.body {
            Body::Leaf(extents) => {
                pick(&extents, span.0, want, &mut found.extents);
                return Ok(());
            }
            Body::Inner(kids) => kids,
        };
        for (i, &(first, kid)) in kids.iter().enumerate() {
            let end = kids.get(i + 1).map_or(span.1, |k| k.0);
            if end > want.0 && first < want.1 {
                self.look(oid, kid, Some(node.level - 1), (first, end), want, found)?;
            }
        }
        Ok(())
    }

    /// Узел дерева на своём месте: уровень и страницы — те, что обещал
    /// родитель. `level: None` — корень.
    fn load_node(&mut self, oid: u64, lba: u64, level: Option<u16>, (first, end): (u64, u64)) -> HlfsResult<ExtNode> {
        let mut buf = [0u8; BLK];
        self.read_meta(lba, &mut buf)?;
        let node = ExtNode::parse(&buf, lba, oid, self.sb.vol_blocks)?;
        let fits = match &node.body {
            Body::Leaf(extents) => extents.iter().map(|e| u64::from(e.pages)).sum::<u64>() == end.wrapping_sub(first),
            Body::Inner(kids) => kids.last().is_some_and(|k| k.0 < end),
        };
        if !fits || node.first != first || level.is_some_and(|l| l != node.level) {
            return Err(HlfsError::Corrupt(alloc::format!("HLX1 @{lba}: не те страницы, что у родителя ({first}..{end})")));
        }
        Ok(node)
    }

    /// Страница, с которой начинаются последние `most` экстентов карты
    /// (но не раньше `keep`).
    pub(crate) fn last_extents(&mut self, map: &Map<'_>, keep: u64, most: usize) -> HlfsResult<u64> {
        let mut left = most;
        if map.root != 0 {
            return Ok(self.look_back(map.oid, map.root, None, (0, map.pages), keep, &mut left)?.unwrap_or(keep));
        }
        Ok(count_back(map.extents, map.pages, keep, &mut left).unwrap_or(keep))
    }

    fn look_back(&mut self, oid: u64, lba: u64, level: Option<u16>, span: (u64, u64), keep: u64, left: &mut usize) -> HlfsResult<Option<u64>> {
        let node = self.load_node(oid, lba, level, span)?;
        let kids = match node.body {
            Body::Leaf(extents) => return Ok(count_back(&extents, span.1, keep, left)),
            Body::Inner(kids) => kids,
        };
        let mut end = span.1;
        for &(first, kid) in kids.iter().rev() {
            if let Some(at) = self.look_back(oid, kid, Some(node.level - 1), (first, end), keep, left)? {
                return Ok(Some(at));
            }
            end = first;
        }
        Ok(None)
    }

    // ---- Правка ----------------------------------------------------------------

    /// Страницы `[a, b)` карты длиной `pages` — теперь `new`. Прежние
    /// экстенты этих страниц теряют их, узлы и голова правятся на месте.
    /// Новая длина файла — забота вызывающего.
    pub(crate) fn splice(&mut self, head: &mut Head, pages: u64, a: u64, b: u64, new: &[Extent]) -> HlfsResult<()> {
        if a == b && new.is_empty() {
            return Ok(());
        }
        debug_assert!(a <= b && b <= pages);
        let mut edit = Splice { oid: head.oid, born: head.ver_cur + 1, a, b, at_end: b == pages, new, gone: Vec::new() };
        if head.ext_tree == 0 {
            head.extents = edit.apply(&head.extents, 0, true);
        } else {
            let (level, kids) = self.splice_node(&mut edit, head.ext_tree, None, (0, pages), true)?;
            self.plant(head, level, kids, edit.at_end)?;
        }
        edit.gone.iter().try_for_each(|e| self.lose(e))
    }

    /// Правка узла со страницами `[first, end)`; возвращает его уровень и
    /// то, что от него осталось: ничего, один узел или несколько.
    fn splice_node(&mut self, edit: &mut Splice<'_>, lba: u64, level: Option<u16>, (first, end): (u64, u64), mine: bool) -> HlfsResult<(u16, Vec<Kid>)> {
        let node = self.load_node(edit.oid, lba, level, (first, end))?;
        let kids = match node.body {
            Body::Leaf(extents) => {
                let list = edit.apply(&extents, first, mine);
                // Начало листа уходит только вместе с его страницами.
                let first = if edit.a > first || (mine && !edit.new.is_empty()) { first } else { edit.b.max(first) };
                return Ok((0, self.put_nodes(edit, 0, Some(lba), first, Body::Leaf(list))?));
            }
            Body::Inner(kids) => kids,
        };
        let level = node.level - 1;
        let owner = kids.partition_point(|k| k.0 <= edit.a).saturating_sub(1);
        let mut out: Vec<Kid> = Vec::with_capacity(kids.len() + 1);
        for (i, &(from, kid)) in kids.iter().enumerate() {
            let to = kids.get(i + 1).map_or(end, |k| k.0);
            let mine = mine && i == owner;
            if (mine && !edit.new.is_empty()) || (to > edit.a && from < edit.b) {
                out.extend(self.splice_node(edit, kid, Some(level), (from, to), mine)?.1);
            } else {
                out.push(Kid { first: from, lba: kid, count: 0 });
            }
        }
        // Новые страницы целиком лежат у своего узла, даже если меняли и
        // начало следующих: конец его — там, где они кончились.
        let end = match mine && edit.b >= end {
            true => edit.a + edit.new.iter().map(|e| u64::from(e.pages)).sum::<u64>(),
            false => end,
        };
        self.join_sparse(edit, level, &mut out, end)?;
        let list: Vec<(u64, u64)> = out.iter().map(|k| (k.first, k.lba)).collect();
        if list == kids {
            return Ok((node.level, alloc::vec![Kid { first, lba, count: list.len() }]));
        }
        let first = list.first().map_or(first, |k| k.0);
        Ok((node.level, self.put_nodes(edit, node.level, Some(lba), first, Body::Inner(list))?))
    }

    /// Правленые узлы, заполненные меньше чем на четверть, — к соседу, если
    /// вместе они не заполнят его больше чем на три четверти.
    fn join_sparse(&mut self, edit: &Splice<'_>, level: u16, kids: &mut Vec<Kid>, end: u64) -> HlfsResult<()> {
        let cap = if level == 0 { self.map_limits.leaf } else { self.map_limits.inner };
        let mut at = 0;
        while at < kids.len() && kids.len() > 1 {
            if kids[at].count == 0 || kids[at].count >= cap / 4 {
                at += 1;
                continue;
            }
            let left = if at + 1 < kids.len() { at } else { at - 1 };
            let (l, r) = (kids[left], kids[left + 1]);
            let stop = kids.get(left + 2).map_or(end, |k| k.first);
            let into = self.load_node(edit.oid, l.lba, Some(level), (l.first, r.first))?;
            let from = self.load_node(edit.oid, r.lba, Some(level), (r.first, stop))?;
            let body = match (into.body, from.body) {
                (Body::Leaf(mut a), Body::Leaf(b)) if a.len() + b.len() <= cap / 4 * 3 => {
                    b.into_iter().for_each(|e| e.push(&mut a));
                    Body::Leaf(a)
                }
                (Body::Inner(mut a), Body::Inner(b)) if a.len() + b.len() <= cap / 4 * 3 => {
                    a.extend(b);
                    Body::Inner(a)
                }
                _ => {
                    at += 1;
                    continue;
                }
            };
            self.drop_run(r.lba, 1);
            let joined = self.put_nodes(edit, level, Some(l.lba), l.first, body)?;
            kids.splice(left..left + 2, joined);
            at = left;
        }
        Ok(())
    }

    /// Записать узел уровня `level` в блок `lba` (`None` — в новый);
    /// переполненный делится, пустого не остаётся.
    fn put_nodes(&mut self, edit: &Splice<'_>, level: u16, lba: Option<u64>, first: u64, body: Body) -> HlfsResult<Vec<Kid>> {
        let (len, cap) = match &body {
            Body::Leaf(l) => (l.len(), self.map_limits.leaf),
            Body::Inner(k) => (k.len(), self.map_limits.inner),
        };
        if len == 0 {
            if let Some(lba) = lba {
                self.drop_run(lba, 1);
            }
            return Ok(Vec::new());
        }
        if level > HLX1_LEVEL_MAX {
            return Err(HlfsError::Inval("дерево экстентов слишком высоко".into()));
        }
        // Поровну; у растущего конца — доверху.
        let parts = len.div_ceil(cap);
        let size = if edit.at_end { cap } else { len.div_ceil(parts) };
        let mut bodies: Vec<(u64, Body)> = Vec::with_capacity(parts);
        match body {
            Body::Leaf(list) => {
                let mut at = first;
                for part in list.chunks(size) {
                    bodies.push((at, Body::Leaf(part.to_vec())));
                    at += part.iter().map(|e| u64::from(e.pages)).sum::<u64>();
                }
            }
            Body::Inner(list) => bodies.extend(list.chunks(size).map(|part| (part[0].0, Body::Inner(part.to_vec())))),
        }
        let mut out = Vec::with_capacity(bodies.len());
        let mut lba = lba;
        for (first, body) in bodies {
            let near = lba.unwrap_or_else(|| out.last().map_or(self.head_hint(edit.oid), |k: &Kid| k.lba));
            let at = match lba.take() {
                Some(lba) => lba,
                None => self.take_run(near, 1)?,
            };
            let count = match &body {
                Body::Leaf(l) => l.len(),
                Body::Inner(k) => k.len(),
            };
            let mut buf = Box::new([0u8; BLK]);
            ExtNode { self_lba: at, oid: edit.oid, born: edit.born, level, first, body }.pack_into(&mut buf);
            self.put_block(at, buf);
            out.push(Kid { first, lba: at, count });
        }
        Ok(out)
    }

    /// Корень над узлами `kids` уровня `level`: несколько — надстроить,
    /// один с единственным потомком — опустить, короткий лист — обратно в
    /// голову (с запасом, чтобы не ходить туда-сюда на границе).
    fn plant(&mut self, head: &mut Head, mut level: u16, mut kids: Vec<Kid>, at_end: bool) -> HlfsResult<()> {
        let edit = Splice { oid: head.oid, born: head.ver_cur + 1, a: 0, b: 0, at_end, new: &[], gone: Vec::new() };
        while kids.len() > 1 {
            level += 1;
            let list = kids.iter().map(|k| (k.first, k.lba)).collect();
            kids = self.put_nodes(&edit, level, None, 0, Body::Inner(list))?;
        }
        let Some(mut root) = kids.first().map(|k| (k.lba, k.count)) else {
            head.ext_tree = 0;
            return Ok(());
        };
        let mut buf = [0u8; BLK];
        while root.1 == 1 && level > 0 || level == 0 && root.1 <= self.map_limits.head / 2 {
            self.read_meta(root.0, &mut buf)?;
            let node = ExtNode::parse(&buf, root.0, head.oid, self.sb.vol_blocks)?;
            self.drop_run(root.0, 1);
            match node.body {
                Body::Leaf(extents) => {
                    head.extents = extents;
                    head.ext_tree = 0;
                    return Ok(());
                }
                Body::Inner(list) => {
                    self.read_meta(list[0].1, &mut buf)?;
                    let next = ExtNode::parse(&buf, list[0].1, head.oid, self.sb.vol_blocks)?;
                    level = next.level;
                    root = (list[0].1, match &next.body {
                        Body::Leaf(l) => l.len(),
                        Body::Inner(k) => k.len(),
                    });
                }
            }
        }
        head.ext_tree = root.0;
        Ok(())
    }

    /// Экстенты, которым в голове тесно, — в дерево.
    pub(crate) fn unload_head(&mut self, head: &mut Head) -> HlfsResult<()> {
        if head.kind != KIND_FILE || head.extents.len() <= self.map_limits.head {
            return Ok(());
        }
        let list = core::mem::take(&mut head.extents);
        let edit = Splice { oid: head.oid, born: head.ver_cur + 1, a: 0, b: 0, at_end: true, new: &[], gone: Vec::new() };
        let kids = self.put_nodes(&edit, 0, None, 0, Body::Leaf(list))?;
        self.plant(head, 0, kids, true)
    }

    /// Страницы экстента больше никому не нужны; вместе с последней
    /// страницей группы — и её заголовок.
    pub(crate) fn lose(&mut self, e: &Extent) -> HlfsResult<()> {
        let Place::Group { lba, first, total } = e.place else { return Ok(()) };
        let (first, pages) = (u64::from(first), u64::from(e.pages));
        let left = self.lose_pages(lba, total.into(), pages)?;
        if left == 0 && first == 0 {
            self.drop_run(lba, 1 + pages);
        } else {
            self.drop_run(lba + 1 + first, pages);
            if left == 0 {
                self.drop_run(lba, 1);
            }
        }
        Ok(())
    }

    // ---- Данные ----------------------------------------------------------------

    /// Записать страницы файла с `page` группами `HLG1`. Прогона нужной
    /// длины может не найтись: тогда групп больше, а каждая короче.
    pub(crate) fn write_groups(&mut self, head: &Head, gen: u32, mut page: u64, data: &[u8]) -> HlfsResult<Vec<Extent>> {
        let cap = self.sb.cluster_cap;
        let most = group_pages(cap) as u64;
        let mut extents = Vec::new();
        let mut left = data;
        while !left.is_empty() {
            let (lba, blocks) = self.take_upto(head.self_lba, 2, 1 + pages_of(left.len() as u64).min(most))?;
            let pages = blocks - 1;
            let (bytes, rest) = left.split_at(left.len().min(pages as usize * BLK));
            left = rest;
            self.write_group(head.oid, gen, lba, page, bytes)?;
            Extent { pages: pages as u32, born: head.ver_cur + 1, place: Place::Group { lba, first: 0, total: pages as u16 } }.push(&mut extents);
            page += pages;
        }
        Ok(extents)
    }

    fn write_group(&mut self, oid: u64, gen: u32, lba: u64, page: u64, bytes: &[u8]) -> HlfsResult<()> {
        let cap = self.sb.cluster_cap as usize;
        let entries: Vec<GroupEntry> = bytes
            .chunks(cap)
            .enumerate()
            .map(|(i, c)| GroupEntry {
                logical_off: page * BLK as u64 + (i * cap) as u64,
                len: c.len() as u32,
                prev_lba: 0,
                prev_ver: 0,
                flags: 0,
            })
            .collect();
        let pages = pages_of(bytes.len() as u64);
        let mut header = [0u8; BLK];
        Group::build(&mut header, oid, gen, lba + 1, &entries, 0)?;
        let mut last = [0u8; BLK];
        let (whole, rest) = bytes.split_at(bytes.len() / BLK * BLK);
        last[..rest.len()].copy_from_slice(rest);
        for (i, block) in whole.chunks_exact(BLK).enumerate() {
            let block: &[u8; BLK] = block.try_into().expect("страница");
            Group::set_page_crc_in_buf(&mut header, entries.len(), i as u64, page_crc_of(block, BLK));
        }
        if !rest.is_empty() {
            Group::set_page_crc_in_buf(&mut header, entries.len(), pages - 1, page_crc_of(&last, rest.len()));
        }
        Group::seal(&mut header);
        let tail: &[u8] = if rest.is_empty() { &[] } else { &last };
        if 1 + pages <= GATHER_BLOCKS {
            return self.write_data(lba, &[&header[..], whole, tail].concat());
        }
        self.write_data(lba + 1, whole)?;
        if !tail.is_empty() {
            self.write_data(lba + pages, tail)?;
        }
        self.write_data(lba, &header)
    }

    /// Байты файла с `off` по его карте; весь диапазон — внутри файла.
    pub(crate) fn read_map(&mut self, map: &Map<'_>, off: u64, out: &mut [u8]) -> HlfsResult<()> {
        const PAGE: u64 = BLK as u64;
        let end = off + out.len() as u64;
        for (at, e) in self.extents_in(map, off / PAGE, pages_of(end))?.extents {
            let (from, to) = ((at * PAGE).max(off), ((at + u64::from(e.pages)) * PAGE).min(end));
            let part = &mut out[(from - off) as usize..(to - off) as usize];
            match e.place {
                Place::Hole => part.fill(0),
                Place::Group { lba, first, total } => {
                    let upto = u64::from(first) + pages_of(to) - at;
                    if upto <= WITH_HEADER {
                        self.dev.expect_blocks(lba, 1 + upto);
                    }
                    let group = self.load_group(map.oid, lba, total)?;
                    self.read_group(&group, (at, first.into()), from, part)?;
                }
            }
        }
        Ok(())
    }

    fn load_group(&mut self, oid: u64, lba: u64, total: u16) -> HlfsResult<Group> {
        let mut buf = [0u8; BLK];
        self.dev.read_block(lba, &mut buf)?;
        let group = Group::parse(&buf, lba, oid)?;
        if group.total_pages() != u64::from(total) {
            return Err(HlfsError::Corrupt(alloc::format!("group @{lba}: {} pages, the extent says {total}", group.total_pages())));
        }
        Ok(group)
    }

    /// Байты файла с `off` из группы, чья страница `first` — страница
    /// файла `at`; каждая страница — со сверкой CRC.
    fn read_group(&mut self, group: &Group, (at, first): (u64, u64), off: u64, mut out: &mut [u8]) -> HlfsResult<()> {
        const PAGE: u64 = BLK as u64;
        let bad = |page: u64, bytes: core::ops::Range<u64>| {
            HlfsError::Corrupt(alloc::format!(
                "page @{}: CRC mismatch — байты {}..{} повреждены (остальные страницы кластера читаемы)",
                group.payload_lba + page, bytes.start, bytes.end
            ))
        };
        let mut page = first + (off / PAGE - at);
        let mut skip = off as usize % BLK;
        let mut base = 0;
        for entry in &group.entries {
            let n = entry.pages();
            while !out.is_empty() && (base..base + n).contains(&page) {
                // Самоописуемость: запись обязана называть это же место (§4.4).
                let here = (at + page - first) * PAGE;
                if entry.logical_off.wrapping_add((page - base) * PAGE) != here {
                    return Err(HlfsError::Corrupt(alloc::format!("group @{}: page {page} is not of byte {here}", group.payload_lba - 1)));
                }
                let written = u64::from(entry.len) - (page - base) * PAGE;
                let whole = (written as usize / BLK).min(out.len() / BLK);
                if skip == 0 && whole > 0 {
                    // Целые страницы — сразу на место, одним прогоном.
                    let (run, rest) = core::mem::take(&mut out).split_at_mut(whole * BLK);
                    self.dev.read_blocks(group.payload_lba + page, run)?;
                    for (i, block) in run.chunks_exact(BLK).enumerate() {
                        if page_crc_of(block.try_into().expect("страница"), BLK) != group.page_crc(page + i as u64)? {
                            let from = here + i as u64 * PAGE;
                            return Err(bad(page + i as u64, from..from + PAGE));
                        }
                    }
                    page += whole as u64;
                    out = rest;
                    continue;
                }
                let written = written.min(PAGE) as usize;
                let mut buf = [0u8; BLK];
                self.dev.read_block(group.payload_lba + page, &mut buf)?;
                let take = out.len().min(BLK - skip);
                if page_crc_of(&buf, written) != group.page_crc(page)? {
                    let from = here + skip as u64;
                    return Err(bad(page, from..from + take as u64));
                }
                buf[written..].fill(0);
                let (part, rest) = core::mem::take(&mut out).split_at_mut(take);
                part.copy_from_slice(&buf[skip..skip + take]);
                (skip, page, out) = (0, page + 1, rest);
            }
            base += n;
        }
        if !out.is_empty() {
            return Err(HlfsError::Corrupt(alloc::format!("group @{}: no page {page}", group.payload_lba - 1)));
        }
        Ok(())
    }

    /// Страницы экстента, у которых не сошёлся CRC: (блок, байт в нём).
    /// `at` — страница файла, с которой экстент начинается; `None` — не
    /// сверять место.
    pub(crate) fn check_pages(&mut self, oid: u64, at: Option<u64>, e: &Extent) -> HlfsResult<Vec<(u64, u64)>> {
        let Place::Group { lba, first, total } = e.place else { return Ok(Vec::new()) };
        let group = self.load_group(oid, lba, total)?;
        let mut buf = [0u8; BLK];
        let mut bad = Vec::new();
        let mut page = 0;
        for entry in &group.entries {
            for i in 0..entry.pages() {
                let wanted = page >= u64::from(first) && page < u64::from(first) + u64::from(e.pages);
                if wanted {
                    let off = entry.logical_off.wrapping_add(i * BLK as u64);
                    if at.is_some_and(|at| (at + page - u64::from(first)) * BLK as u64 != off) {
                        return Err(HlfsError::Corrupt(alloc::format!("group @{lba}: page {page} is of byte {off}")));
                    }
                    let len = (u64::from(entry.len) - i * BLK as u64).min(BLK as u64);
                    self.dev.read_block(group.payload_lba + page, &mut buf)?;
                    if page_crc_of(&buf, len as usize) != group.page_crc(page)? {
                        bad.push((group.payload_lba + page, len));
                    }
                }
                page += 1;
            }
        }
        Ok(bad)
    }

    /// Байт, записанных в последнюю страницу файла (fsck): больше, чем
    /// говорит размер, быть не может — рост файла открыл бы старое.
    pub(crate) fn last_page_len(&mut self, oid: u64, e: &Extent) -> HlfsResult<u64> {
        let Place::Group { lba, first, total } = e.place else { return Ok(0) };
        let group = self.load_group(oid, lba, total)?;
        let mut page = u64::from(first) + u64::from(e.pages) - 1;
        for entry in &group.entries {
            if page < entry.pages() {
                return Ok((u64::from(entry.len) - page * BLK as u64).min(BLK as u64));
            }
            page -= entry.pages();
        }
        Err(HlfsError::Corrupt(alloc::format!("group @{lba}: short")))
    }
}

/// Экстенты списка со страницы `at`, задевающие `[a, b)`.
fn pick(list: &[Extent], mut at: u64, (a, b): (u64, u64), out: &mut Vec<(u64, Extent)>) {
    for e in list {
        let next = at + u64::from(e.pages);
        if next > a && at < b {
            out.push((at, *e));
        }
        at = next;
    }
}

/// Отсчитать с конца списка `left` экстентов, не дальше страницы `keep`.
fn count_back(list: &[Extent], end: u64, keep: u64, left: &mut usize) -> Option<u64> {
    let mut at = end;
    for e in list.iter().rev() {
        at -= u64::from(e.pages);
        *left -= 1;
        if at <= keep || *left == 0 {
            return Some(at.max(keep));
        }
    }
    None
}
