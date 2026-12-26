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
use crate::format::cluster::{page_crc_of, Group, GroupEntry, GRPE_LEN, GRP_APART, GRP_ENTRIES_OFF};
use crate::format::dead::DEAD_MAX;
use crate::format::extent::{pages_of, Body, ExtNode, Extent, Place, HLX1_INNER_MAX, HLX1_LEAF_MAX, HLX1_LEVEL_MAX};
use crate::format::head::Head;
use crate::volume::Volume;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Range;

/// Блоков в записи, которую собирают в памяти из кусков.
const GATHER_BLOCKS: usize = 128;

/// Столько страниц подряд уходят на диск прямо из буфера вызывающего.
const DIRECT_BLOCKS: usize = 64;

/// Записей во всех разобранных заголовках, которые держит память: около
/// мегабайта.
const ENTRIES_KNOWN: usize = 1 << 15;

/// Записей в группе, если у каждой одна страница: 42 + 32·126 ≤ 4092.
pub(crate) const GROUP_ENTRIES_MAX: usize = (BLK - 4 - GRP_ENTRIES_OFF) / (GRPE_LEN + 4);

/// Заголовок группы и страницы сразу за ним читаются одним запросом, если
/// страниц не больше: у файла, переписанного вразброс, группы — по одной.
const WITH_HEADER: u64 = 8;

const _: () = assert!(FULL_EXTS <= HLX1_LEAF_MAX);

/// Записей в голове и в узлах дерева. Формат задаёт только верхние
/// пределы; тесты ставят меньше, чтобы дерево росло на маленьком томе. В
/// лист помещается вся голова: на это рассчитано место, обещанное ждущим
/// записям ([`crate::pending`]).
#[derive(Debug, Clone, Copy)]
pub struct MapLimits {
    pub head: usize,
    pub leaf: usize,
    pub inner: usize,
    /// Прогонов в узле того, что держат версии ([`crate::versions`]).
    pub dead: usize,
}

impl Default for MapLimits {
    fn default() -> Self {
        MapLimits { head: FULL_EXTS, leaf: HLX1_LEAF_MAX, inner: HLX1_INNER_MAX, dead: DEAD_MAX }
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
    /// Узлы дерева по пути: блок и состояние, при котором записан.
    pub(crate) nodes: Vec<(u64, u32)>,
}

/// Узел в руках родителя.
#[derive(Clone, Copy, PartialEq)]
struct Kid {
    first: u64,
    lba: u64,
    /// Записей; 0 — неизвестно, узел не трогали.
    count: usize,
}

/// Правка: страницы `[a, b)` карты — теперь `new`.
pub(crate) struct Edit {
    pub(crate) a: u64,
    pub(crate) b: u64,
    pub(crate) new: Vec<Extent>,
}

/// Правки карты за один обход: по порядку, без перекрытий.
struct Splice<'a> {
    oid: u64,
    born: u32,
    /// Записанное не позже этого состояния держит версия (§4.6): узел не
    /// правится на месте, а переезжает.
    ver_last: u32,
    /// Страниц в карте до правки.
    pages: u64,
    edits: &'a [Edit],
    /// Экстенты и узлы, которых в карте больше нет.
    gone: Vec<Extent>,
    nodes: Vec<(u64, u32)>,
}

/// Что из правок достаётся узлу: его страницы до `spill` забрал сосед
/// слева, а новые экстенты правок `own` кладёт он.
#[derive(Clone)]
struct Share {
    spill: u64,
    own: Range<usize>,
}

impl<'a> Splice<'a> {
    fn new(head: &Head, pages: u64, edits: &'a [Edit]) -> Self {
        Splice { oid: head.oid, born: head.ver_cur + 1, ver_last: head.ver_last, pages, edits, gone: Vec::new(), nodes: Vec::new() }
    }

    /// Список экстентов со страницы `first` после правки.
    fn apply(&mut self, old: &[Extent], first: u64, share: &Share) -> Vec<Extent> {
        let own = &self.edits[share.own.clone()];
        let mut out = Vec::with_capacity(old.len() + 2 * own.len());
        let mut left = Walk { list: old, at: first, done: 0 };
        left.upto(share.spill, |e| self.gone.push(e));
        for edit in own {
            left.upto(edit.a, |e| e.push(&mut out));
            edit.new.iter().for_each(|e| e.push(&mut out));
            left.upto(edit.b, |e| self.gone.push(e));
        }
        left.upto(u64::MAX, |e| e.push(&mut out));
        out
    }

    /// Где кончается узел, стоявший до страницы `end`: новые страницы целиком
    /// лежат у своего узла, даже если меняли и начало следующего, а конец
    /// файла ходит.
    fn end_of(&self, share: &Share, end: u64) -> u64 {
        match self.edits[share.own.clone()].last() {
            Some(e) if e.b >= end => e.a + e.new.iter().map(|e| u64::from(e.pages)).sum::<u64>(),
            _ => end,
        }
    }
}

/// Проход по списку экстентов: `at` — страница, на которой он стоит, `done` —
/// сколько страниц первого экстента позади.
struct Walk<'a> {
    list: &'a [Extent],
    at: u64,
    done: u32,
}

impl Walk<'_> {
    /// Отдать всё до страницы `page`; экстент на границе режется.
    fn upto(&mut self, page: u64, mut f: impl FnMut(Extent)) {
        while let Some((e, rest)) = self.list.split_first().filter(|_| self.at < page) {
            let n = u64::from(e.pages - self.done).min(page - self.at) as u32;
            f(e.part(self.done, n));
            (self.at, self.done) = (self.at + u64::from(n), self.done + n);
            if self.done == e.pages {
                (self.list, self.done) = (rest, 0);
            }
        }
    }
}

/// Кусок файла: первая страница и байты. Длина не кратна странице, только
/// если дальше в ней нули: файл здесь кончается или кончался.
pub(crate) type Piece<'a> = (u64, &'a [u8]);

/// Запись группы: страницы файла с `page`, лежащие с блока `lba`.
struct Part<'a> {
    page: u64,
    lba: u64,
    bytes: &'a [u8],
}

impl Part<'_> {
    fn pages(&self) -> u64 {
        pages_of(self.bytes.len() as u64)
    }
}

/// Разобранные заголовки групп, давно не нужные уходят первыми. Файл,
/// переписанный вразброс, на каждые 16 страниц читает столько же групп, а
/// всего их у него немного. Записанная группа не меняется; новую на том же
/// месте встречает [`Volume::write_group`].
#[derive(Default)]
pub(crate) struct Groups {
    known: BTreeMap<u64, (u64, Arc<Group>)>,
    clock: u64,
    entries: usize,
}

impl Groups {
    fn get(&mut self, lba: u64) -> Option<Arc<Group>> {
        self.clock += 1;
        let (used, group) = self.known.get_mut(&lba)?;
        *used = self.clock;
        Some(Arc::clone(group))
    }

    /// Группа в один кусок читается вместе со страницами, такие не нужны.
    fn put(&mut self, lba: u64, group: &Arc<Group>) {
        self.forget(lba);
        if group.entries.len() < 2 {
            return;
        }
        self.entries += group.entries.len();
        self.known.insert(lba, (self.clock, Arc::clone(group)));
        if self.entries > ENTRIES_KNOWN {
            // Сразу восьмую часть: искать самый старый на каждое чтение дорого.
            let mut used: Vec<u64> = self.known.values().map(|(used, _)| *used).collect();
            let old = used.len().div_ceil(8);
            let oldest = *used.select_nth_unstable(old).1;
            self.known.retain(|_, (used, _)| *used >= oldest);
            self.entries = self.known.values().map(|(_, g)| g.entries.len()).sum();
        }
    }

    fn forget(&mut self, lba: u64) {
        if let Some((_, group)) = self.known.remove(&lba) {
            self.entries -= group.entries.len();
        }
    }
}

/// Прогон блоков, который ждёт записи.
struct Run {
    lba: u64,
    bytes: Vec<u8>,
}

/// Что из кусков ещё не записано: с куска `at`, без `done` его страниц.
#[derive(Clone)]
struct Cursor<'a> {
    pieces: &'a [Piece<'a>],
    at: usize,
    done: u64,
}

impl<'a> Cursor<'a> {
    fn is_empty(&self) -> bool {
        self.at == self.pieces.len()
    }

    /// Записи следующей группы на прогонах `runs`: сколько есть места, сколько
    /// помещается под заголовок и не больше целых кластеров, чем в группе
    /// из них одних. Запись не длиннее кластера.
    fn group(&mut self, runs: &[(u64, u64)], cap: u32) -> Vec<Part<'a>> {
        let mut parts: Vec<Part<'a>> = Vec::new();
        let mut pages = 0;
        for &(mut lba, mut room) in runs {
            while room > 0 && !self.is_empty() {
                let header = (BLK - 4 - GRP_ENTRIES_OFF).saturating_sub((parts.len() + 1) * GRPE_LEN) / 4;
                let most = (header as u64).min(group_pages(cap) as u64).saturating_sub(pages);
                let (page, bytes) = self.pieces[self.at];
                let n = (pages_of(bytes.len() as u64) - self.done).min(room).min(most).min(u64::from(cap) / BLK as u64);
                if n == 0 {
                    return parts;
                }
                let (from, to) = (self.done as usize * BLK, (self.done + n) as usize * BLK);
                parts.push(Part { page: page + self.done, lba, bytes: &bytes[from..to.min(bytes.len())] });
                self.done += n;
                if to >= bytes.len() {
                    (self.at, self.done) = (self.at + 1, 0);
                }
                (lba, room, pages) = (lba + n, room - n, pages + n);
            }
        }
        parts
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
        self.each_window(map, |v, found| found.extents.iter().try_for_each(|(page, e)| f(v, *page, e)))
    }

    fn each_window(&mut self, map: &Map<'_>, mut f: impl FnMut(&mut Self, &Found) -> HlfsResult<()>) -> HlfsResult<()> {
        const WINDOW: u64 = 1 << 14;
        let mut at = 0;
        while at < map.pages {
            let found = self.extents_in(map, at, map.pages.min(at + WINDOW))?;
            if found.extents.first().is_none_or(|(page, _)| *page != at) {
                return Err(HlfsError::Corrupt(alloc::format!("obj {}: nothing maps page {at}", map.oid)));
            }
            f(self, &found)?;
            at = found.extents.last().map_or(at, |(page, e)| page + u64::from(e.pages));
        }
        Ok(())
    }

    /// Блоков под страницами файла и узлами карты.
    pub(crate) fn map_blocks(&mut self, map: &Map<'_>) -> HlfsResult<u64> {
        let (mut pages, mut nodes) = (0, BTreeSet::new());
        self.each_window(map, |_, found| {
            pages += found.extents.iter().filter(|(_, e)| !e.is_hole()).map(|(_, e)| u64::from(e.pages)).sum::<u64>();
            nodes.extend(found.nodes.iter().map(|n| n.0));
            Ok(())
        })?;
        Ok(pages + nodes.len() as u64)
    }

    /// Карта, которую незачем читать целиком ради одной транзакции: дерево
    /// выше двух уровней.
    pub(crate) fn map_is_long(&mut self, map: &Map<'_>) -> HlfsResult<bool> {
        Ok(map.root != 0 && self.load_node(map.oid, map.root, None, (0, map.pages))?.level > 1)
    }

    fn look(&mut self, oid: u64, lba: u64, level: Option<u16>, span: (u64, u64), want: (u64, u64), found: &mut Found) -> HlfsResult<()> {
        let node = self.load_node(oid, lba, level, span)?;
        found.nodes.push((lba, node.born));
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

    /// Правки карты длиной `pages`: прежние экстенты этих страниц теряют
    /// их, узлы и голова правятся на месте, каждый — один раз. Новая длина
    /// файла — забота вызывающего.
    pub(crate) fn splice(&mut self, head: &mut Head, pages: u64, edits: &[Edit]) -> HlfsResult<()> {
        debug_assert!(edits.windows(2).all(|w| w[0].b <= w[1].a) && edits.iter().all(|e| e.a <= e.b && e.b <= pages));
        let mut edit = Splice::new(head, pages, edits);
        let all = Share { spill: 0, own: 0..edits.len() };
        if head.ext_tree == 0 {
            head.extents = edit.apply(&head.extents, 0, &all);
        } else {
            let (level, kids) = self.splice_node(&mut edit, head.ext_tree, None, (0, pages), &all)?;
            let grows = edits.last().is_some_and(|e| e.b == pages);
            self.plant(&mut edit, head, level, kids, grows)?;
        }
        self.retire(head, edit.gone, edit.nodes)
    }

    /// Правка узла со страницами `[first, end)`; возвращает его уровень и
    /// то, что от него осталось: ничего, один узел или несколько.
    fn splice_node(&mut self, edit: &mut Splice<'_>, lba: u64, level: Option<u16>, (first, end): (u64, u64), share: &Share) -> HlfsResult<(u16, Vec<Kid>)> {
        let node = self.load_node(edit.oid, lba, level, (first, end))?;
        // Правится конец файла: последний узел набивается доверху, дальше
        // растёт он же.
        let grows = end == edit.pages && edit.edits[share.own.clone()].last().is_some_and(|e| e.b == end);
        // Начало узла уходит только вместе с его страницами.
        let start = share.spill.max(first);
        let kids = match node.body {
            Body::Leaf(extents) => {
                let list = edit.apply(&extents, first, share);
                return Ok((0, self.put_nodes(edit, 0, Some((lba, node.born)), start, Body::Leaf(list), grows)?));
            }
            Body::Inner(kids) => kids,
        };
        let level = node.level - 1;
        let mut out: Vec<Kid> = Vec::with_capacity(kids.len() + 1);
        let mut part = share.clone();
        for (i, &(from, kid)) in kids.iter().enumerate() {
            let to = kids.get(i + 1).map_or(end, |k| k.0);
            // Последнему — и правки, которые начинаются на его конце.
            let last = i + 1 == kids.len();
            let mine = edit.edits[part.own.clone()].iter().take_while(|e| last || e.a < to).count();
            let own = part.own.start..part.own.start + mine;
            if mine > 0 || part.spill > from {
                out.extend(self.splice_node(edit, kid, Some(level), (from, to), &Share { spill: part.spill, own: own.clone() })?.1);
            } else {
                out.push(Kid { first: from, lba: kid, count: 0 });
            }
            part.spill = edit.edits[own.clone()].last().map_or(part.spill, |e| part.spill.max(e.b));
            part.own.start = own.end;
        }
        self.join_sparse(edit, level, &mut out, edit.end_of(share, end))?;
        let list: Vec<(u64, u64)> = out.iter().map(|k| (k.first, k.lba)).collect();
        if list == kids {
            return Ok((node.level, alloc::vec![Kid { first, lba, count: list.len() }]));
        }
        let first = list.first().map_or(first, |k| k.0);
        Ok((node.level, self.put_nodes(edit, node.level, Some((lba, node.born)), first, Body::Inner(list), grows)?))
    }

    /// Правленые узлы, заполненные меньше чем на четверть, — к соседу, если
    /// вместе они не заполнят его больше чем на три четверти.
    fn join_sparse(&mut self, edit: &mut Splice<'_>, level: u16, kids: &mut Vec<Kid>, end: u64) -> HlfsResult<()> {
        let cap = if level == 0 { self.map_limits.leaf } else { self.map_limits.inner };
        let mut at = 0;
        'kids: while at < kids.len() {
            if kids[at].count == 0 || kids[at].count >= cap / 4 {
                at += 1;
                continue;
            }
            for left in [Some(at), at.checked_sub(1)].into_iter().flatten().filter(|&i| i + 1 < kids.len()) {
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
                    _ => continue,
                };
                edit.nodes.push((r.lba, from.born));
                let joined = self.put_nodes(edit, level, Some((l.lba, into.born)), l.first, body, false)?;
                kids.splice(left..left + 2, joined);
                at = left;
                continue 'kids;
            }
            at += 1;
        }
        Ok(())
    }

    /// Записать узел уровня `level` на место прежнего `old` (блок и
    /// состояние) или в новый блок; переполненный делится, пустого не
    /// остаётся.
    fn put_nodes(&mut self, edit: &mut Splice<'_>, level: u16, old: Option<(u64, u32)>, first: u64, body: Body, grows: bool) -> HlfsResult<Vec<Kid>> {
        let (len, cap) = match &body {
            Body::Leaf(l) => (l.len(), self.map_limits.leaf),
            Body::Inner(k) => (k.len(), self.map_limits.inner),
        };
        if len == 0 {
            edit.nodes.extend(old);
            return Ok(Vec::new());
        }
        if level > HLX1_LEVEL_MAX {
            return Err(HlfsError::Inval("дерево экстентов слишком высоко".into()));
        }
        // Поровну; у растущего конца — доверху.
        let parts = len.div_ceil(cap);
        let size = if grows { cap } else { len.div_ceil(parts) };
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
        let mut own = old.filter(|&(_, born)| born > edit.ver_last).map(|(lba, _)| lba);
        if own.is_none() {
            edit.nodes.extend(old);
        }
        for (first, body) in bodies {
            let near = out.last().map(|k: &Kid| k.lba).or(old.map(|(lba, _)| lba)).unwrap_or(self.head_hint(edit.oid));
            let at = match own.take() {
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
    fn plant(&mut self, edit: &mut Splice<'_>, head: &mut Head, mut level: u16, mut kids: Vec<Kid>, grows: bool) -> HlfsResult<()> {
        while kids.len() > 1 {
            level += 1;
            let list = kids.iter().map(|k| (k.first, k.lba)).collect();
            kids = self.put_nodes(edit, level, None, 0, Body::Inner(list), grows)?;
        }
        let Some(mut root) = kids.first().map(|k| (k.lba, k.count)) else {
            head.ext_tree = 0;
            return Ok(());
        };
        let mut buf = [0u8; BLK];
        while root.1 == 1 && level > 0 || level == 0 && root.1 <= self.map_limits.head / 2 {
            self.read_meta(root.0, &mut buf)?;
            let node = ExtNode::parse(&buf, root.0, head.oid, self.sb.vol_blocks)?;
            edit.nodes.push((root.0, node.born));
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
        let mut edit = Splice::new(head, 0, &[]);
        let kids = self.put_nodes(&mut edit, 0, None, 0, Body::Leaf(list), true)?;
        self.plant(&mut edit, head, 0, kids, true)
    }

    /// Страницы экстентов больше никому не нужны; вместе с последней
    /// страницей группы — и её заголовок. Счётчик группы меняется один раз,
    /// а соседние прогоны уходят одним.
    pub(crate) fn lose(&mut self, mut gone: Vec<Extent>) -> HlfsResult<()> {
        gone.sort_unstable_by_key(|e| e.lba());
        let mut freed: Vec<(u64, u64)> = Vec::with_capacity(gone.len());
        for group in gone.chunk_by(|a, b| a.lba() == b.lba()) {
            let Place::Group { lba, total, .. } = group[0].place else { continue };
            let pages = group.iter().map(|e| u64::from(e.pages)).sum();
            if self.lose_pages(lba, total.into(), pages)? == 0 {
                freed.push((lba, 1));
            }
            freed.extend(group.iter().filter_map(|e| match e.place {
                Place::Group { at, .. } => Some((at, u64::from(e.pages))),
                Place::Hole => None,
            }));
        }
        freed.sort_unstable();
        let mut runs = freed.into_iter().peekable();
        while let Some((lba, mut n)) = runs.next() {
            while let Some((_, more)) = runs.next_if(|(next, _)| *next == lba + n) {
                n += more;
            }
            self.drop_run(lba, n);
        }
        Ok(())
    }

    // ---- Данные ----------------------------------------------------------------

    /// Записать куски файла группами `HLG1`; возвращает экстенты с их
    /// первыми страницами, по порядку.
    pub(crate) fn write_groups(&mut self, head: &Head, gen: u32, pieces: &[Piece<'_>]) -> HlfsResult<Vec<(u64, Extent)>> {
        let cap = self.sb.cluster_cap;
        let mut extents = Vec::new();
        let mut left = Cursor { pieces, at: 0, done: 0 };
        while !left.is_empty() {
            let want = left.clone().group(&[(0, u64::MAX)], cap).iter().map(Part::pages).sum();
            let (lba, runs) = self.take_group(head.self_lba, want)?;
            let parts = left.group(&runs, cap);
            // Под заголовком не хватило записей на все прогоны.
            let used: u64 = parts.iter().map(Part::pages).sum();
            self.untake(&runs, used);
            self.write_group(head.oid, gen, lba, &parts)?;
            let mut first = 0;
            for part in &parts {
                let place = Place::Group { lba, at: part.lba, first: first as u16, total: used as u16 };
                extents.push((part.page, Extent { pages: part.pages() as u32, born: head.ver_cur + 1, place }));
                first += part.pages();
            }
        }
        Ok(extents)
    }

    /// То же для страниц подряд, начиная с `page`.
    pub(crate) fn write_pages(&mut self, head: &Head, gen: u32, page: u64, data: &[u8]) -> HlfsResult<Vec<Extent>> {
        let mut extents = Vec::new();
        if !data.is_empty() {
            self.write_groups(head, gen, &[(page, data)])?.iter().for_each(|(_, e)| e.push(&mut extents));
        }
        Ok(extents)
    }

    fn write_group(&mut self, oid: u64, gen: u32, lba: u64, parts: &[Part<'_>]) -> HlfsResult<()> {
        self.groups.forget(lba);
        let apart = parts[0].lba != lba + 1 || parts.windows(2).any(|w| w[0].lba + w[0].pages() != w[1].lba);
        let entries: Vec<GroupEntry> = parts
            .iter()
            .map(|p| GroupEntry {
                logical_off: p.page * BLK as u64,
                len: p.bytes.len() as u32,
                lba: if apart { p.lba } else { 0 },
                prev_ver: 0,
                flags: 0,
            })
            .collect();
        let mut header = [0u8; BLK];
        Group::build(&mut header, oid, gen, lba + 1, &entries, 0, if apart { GRP_APART } else { 0 })?;
        let mut page = 0;
        for block in parts.iter().flat_map(|p| p.bytes.chunks(BLK)) {
            let mut short = [0u8; BLK];
            let crc = match block.try_into() {
                Ok(whole) => page_crc_of(whole, BLK),
                Err(_) => {
                    short[..block.len()].copy_from_slice(block);
                    page_crc_of(&short, block.len())
                }
            };
            Group::set_page_crc_in_buf(&mut header, entries.len(), page, crc);
            page += 1;
        }
        Group::seal(&mut header);
        let mut run = Run { lba, bytes: header.to_vec() };
        for p in parts {
            self.gather(&mut run, p.lba, p.bytes)?;
        }
        self.send_run(&mut run)
    }

    /// Дописать страницы к прогону, который уйдёт одной записью; длинные
    /// уходят прямо из буфера вызывающего.
    fn gather(&mut self, run: &mut Run, lba: u64, bytes: &[u8]) -> HlfsResult<()> {
        let whole = bytes.len() / BLK * BLK;
        if run.lba + (run.bytes.len() / BLK) as u64 != lba || run.bytes.len() + bytes.len() > GATHER_BLOCKS * BLK {
            self.send_run(run)?;
            run.lba = lba;
        }
        let direct = if whole >= DIRECT_BLOCKS * BLK { whole } else { 0 };
        if direct > 0 {
            self.send_run(run)?;
            self.write_data(lba, &bytes[..direct])?;
            run.lba = lba + (direct / BLK) as u64;
        }
        run.bytes.extend_from_slice(&bytes[direct..]);
        run.bytes.resize(run.bytes.len().next_multiple_of(BLK), 0);
        Ok(())
    }

    fn send_run(&mut self, run: &mut Run) -> HlfsResult<()> {
        if !run.bytes.is_empty() {
            self.write_data(run.lba, &run.bytes)?;
            run.lba += (run.bytes.len() / BLK) as u64;
            run.bytes.clear();
        }
        Ok(())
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
                Place::Group { lba, at: place, first, total } => {
                    let upto = u64::from(first) + pages_of(to) - at;
                    if upto <= WITH_HEADER && place == lba + 1 + u64::from(first) {
                        self.dev.expect_blocks(lba, 1 + upto);
                    }
                    let group = self.known_group(map.oid, lba, total)?;
                    self.read_group(&group, (at, first.into(), place), from, part)?;
                }
            }
        }
        Ok(())
    }

    /// Заголовок группы для чтения.
    pub(crate) fn known_group(&mut self, oid: u64, lba: u64, total: u16) -> HlfsResult<Arc<Group>> {
        if let Some(group) = self.groups.get(lba).filter(|g| g.oid == oid && g.total_pages() == u64::from(total)) {
            return Ok(group);
        }
        let group = Arc::new(self.load_group(oid, lba, total)?);
        self.groups.put(lba, &group);
        Ok(group)
    }

    /// Заголовок группы с носителя.
    fn load_group(&mut self, oid: u64, lba: u64, total: u16) -> HlfsResult<Group> {
        let mut buf = [0u8; BLK];
        self.dev.read_block(lba, &mut buf)?;
        let group = Group::parse(&buf, lba, oid)?;
        if group.total_pages() != u64::from(total) {
            return Err(HlfsError::Corrupt(alloc::format!("group @{lba}: {} pages, the extent says {total}", group.total_pages())));
        }
        Ok(group)
    }

    /// Байты файла с `off` из экстента: он начинается страницей файла `at`,
    /// страницей группы `first`, в блоке `place`. Каждая страница — со
    /// сверкой CRC.
    fn read_group(&mut self, group: &Group, (at, first, place): (u64, u64, u64), off: u64, mut out: &mut [u8]) -> HlfsResult<()> {
        const PAGE: u64 = BLK as u64;
        let bad = |lba: u64, bytes: core::ops::Range<u64>| {
            HlfsError::Corrupt(alloc::format!(
                "page @{lba}: CRC mismatch — байты {}..{} повреждены (остальные страницы кластера читаемы)",
                bytes.start, bytes.end
            ))
        };
        let mut page = first + (off / PAGE - at);
        let mut skip = off as usize % BLK;
        let mut base = 0;
        for entry in &group.entries {
            let n = entry.pages();
            while !out.is_empty() && (base..base + n).contains(&page) {
                // Самоописуемость: запись обязана называть это же место в
                // файле и тот же блок (§4.4).
                let here = (at + page - first) * PAGE;
                let lba = place + page - first;
                let says = (entry.logical_off.wrapping_add((page - base) * PAGE), group.entry_lba(entry, base).wrapping_add(page - base));
                if says != (here, lba) {
                    return Err(HlfsError::Corrupt(alloc::format!("group @{}: page {page} is not of byte {here} @{lba}", group.payload_lba - 1)));
                }
                let written = u64::from(entry.len) - (page - base) * PAGE;
                let whole = (written as usize / BLK).min(out.len() / BLK);
                if skip == 0 && whole > 0 {
                    // Целые страницы — сразу на место, одним прогоном.
                    let (run, rest) = core::mem::take(&mut out).split_at_mut(whole * BLK);
                    self.dev.read_blocks(lba, run)?;
                    for (i, block) in run.chunks_exact(BLK).enumerate() {
                        if page_crc_of(block.try_into().expect("страница"), BLK) != group.page_crc(page + i as u64)? {
                            let from = here + i as u64 * PAGE;
                            return Err(bad(lba + i as u64, from..from + PAGE));
                        }
                    }
                    page += whole as u64;
                    out = rest;
                    continue;
                }
                let written = written.min(PAGE) as usize;
                let mut buf = [0u8; BLK];
                self.dev.read_block(lba, &mut buf)?;
                let take = out.len().min(BLK - skip);
                if page_crc_of(&buf, written) != group.page_crc(page)? {
                    let from = here + skip as u64;
                    return Err(bad(lba, from..from + take as u64));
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
        let Place::Group { lba, at: place, first, total } = e.place else { return Ok(Vec::new()) };
        let group = self.load_group(oid, lba, total)?;
        let mut buf = [0u8; BLK];
        let mut bad = Vec::new();
        let mut page = 0;
        for entry in &group.entries {
            let blocks = group.entry_lba(entry, page);
            for i in 0..entry.pages() {
                let wanted = page >= u64::from(first) && page < u64::from(first) + u64::from(e.pages);
                if wanted {
                    let off = entry.logical_off.wrapping_add(i * BLK as u64);
                    let here = place + page - u64::from(first);
                    if at.is_some_and(|at| (at + page - u64::from(first)) * BLK as u64 != off) || blocks.wrapping_add(i) != here {
                        return Err(HlfsError::Corrupt(alloc::format!("group @{lba}: page {page} is of byte {off} @{}", blocks.wrapping_add(i))));
                    }
                    let len = (u64::from(entry.len) - i * BLK as u64).min(BLK as u64);
                    self.dev.read_block(here, &mut buf)?;
                    if page_crc_of(&buf, len as usize) != group.page_crc(page)? {
                        bad.push((here, len));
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
        let Place::Group { lba, first, total, .. } = e.place else { return Ok(0) };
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
