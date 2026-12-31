//! Аллокатор свободного места (§4.8, M2). В каждой AG два B+tree:
//! по LBA (магия HLAL, слияние соседей) и по (размер, LBA) (магия HLAS,
//! best-fit). Деревья живут в памяти целиком, на диск сериализуются
//! только изменённые узлы; корни — в заголовке HLA1. Блоки под растущие
//! узлы берутся из того же свободного места AG. Образы узлов пишет только
//! checkpoint; до него изменения живут в журнале записями о прогонах
//! ([`crate::format::log`]).
//!
//! Освобождённый прогон, на который ещё ссылается носитель, сначала
//! держат ([`Allocator::hold`]) и отдают деревьям на checkpoint: выданный
//! раньше, он дал бы двух владельцев после обрыва питания.
//!
//! Третье дерево (`HLAC`) — живые страницы групп данных: страницы группы
//! умирают по одной, а её заголовок нужен, пока жива хоть одна
//! ([`Allocator::lose`]). Записи есть только у групп с потерями.
//!
//! Политика размещения (§4.8): голова — в AG родительского каталога,
//! данные — рядом с предыдущим экстентом (AG по подсказке); best-fit
//! по размеру минимизирует фрагментацию.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::agtree::{key_of, AgTreeNode, SortMode};
use crate::format::extent::GROUP_PAGES_MAX;
use crate::format::superblock::ag_header::AgHeader;
use crate::format::superblock::Superblock;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cell::{Ref, RefCell};

type NodeId = usize;

// ---- B+tree в памяти -----------------------------------------------------------

struct NodeData {
    leaf: bool,
    level: u32,
    /// LBA узла на диске; None — новый (назначается при сериализации).
    lba: Option<u64>,
    dirty: bool,
    /// Лист: `next_lba` в последнем его образе.
    next: u64,
    /// Лист: (lba, len) свободного отрезка.
    leaf_recs: Vec<(u64, u64)>,
    /// Внутренний: (первый ключ поддерева, потомок). Ключ точен после
    /// каждой правки: загрузчик сверяет его с первым ключом потомка.
    kids: Vec<((u64, u64), NodeId)>,
}

/// Потомок, владеющий ключом: последний с разделителем ≤ key; ключ
/// меньше всех разделителей — у первого.
fn child_at(kids: &[((u64, u64), NodeId)], key: (u64, u64)) -> usize {
    kids.partition_point(|&(k, _)| k <= key).saturating_sub(1)
}

/// Результат подъёма разделителя при расщеплении.
enum Ins {
    Ok,
    Split { sep: (u64, u64), right: NodeId },
}

struct Tree {
    mode: SortMode,
    nodes: Vec<NodeData>,
    root: Option<NodeId>,
    /// LBA отцеплённых узлов: блоки возвращаются в свободные при флаше.
    dropped: Vec<u64>,
    /// Места отцеплённых узлов в `nodes` — для новых узлов.
    spare: Vec<NodeId>,
    /// Узлов в дереве, у которых ещё нет блока.
    fresh: usize,
}

impl Tree {
    fn empty(mode: SortMode) -> Tree {
        Tree { mode, nodes: Vec::new(), root: None, dropped: Vec::new(), spare: Vec::new(), fresh: 0 }
    }

    #[inline]
    fn key(&self, lba: u64, len: u64) -> (u64, u64) {
        key_of(self.mode, lba, len)
    }

    fn cap(leaf: bool) -> usize {
        if leaf { AGT_LEAF_MAX } else { AGT_INT_MAX }
    }

    fn push(&mut self, n: NodeData) -> NodeId {
        self.fresh += usize::from(n.lba.is_none());
        if let Some(id) = self.spare.pop() {
            self.nodes[id] = n;
            return id;
        }
        self.nodes.push(n);
        self.nodes.len() - 1
    }

    /// Узлов в дереве.
    fn live(&self) -> usize {
        self.nodes.len() - self.spare.len()
    }

    /// Узел больше не в дереве: блок — в `dropped`, место — в `spare`.
    fn retire(&mut self, id: NodeId) {
        let n = &mut self.nodes[id];
        match n.lba.take() {
            Some(lba) => self.dropped.push(lba),
            None => self.fresh -= 1,
        }
        n.dirty = false;
        n.leaf_recs = Vec::new();
        n.kids = Vec::new();
        self.spare.push(id);
    }

    /// Ищет лист по ключу; путь — (внутренний узел, номер потомка) от
    /// корня. `None` — дерево пусто.
    fn leaf_for(&self, key: (u64, u64)) -> Option<(Vec<(NodeId, usize)>, NodeId)> {
        let mut path = Vec::new();
        let mut cur = self.root?;
        while !self.nodes[cur].leaf {
            let at = child_at(&self.nodes[cur].kids, key);
            path.push((cur, at));
            cur = self.nodes[cur].kids[at].1;
        }
        Some((path, cur))
    }

    /// Первый ключ узла: у внутреннего — его первый разделитель.
    fn label(&self, id: NodeId) -> (u64, u64) {
        let n = &self.nodes[id];
        if n.leaf { self.key(n.leaf_recs[0].0, n.leaf_recs[0].1) } else { n.kids[0].0 }
    }

    /// Разделитель потомка `at` — снова его первый ключ. Возвращает,
    /// изменился ли он.
    fn relabel(&mut self, id: NodeId, at: usize) -> bool {
        let label = self.label(self.nodes[id].kids[at].1);
        let n = &mut self.nodes[id];
        if n.kids[at].0 == label {
            return false;
        }
        n.kids[at].0 = label;
        n.dirty = true;
        true
    }

    /// Разделители пути после правки начала листа (снизу вверх, пока
    /// меняется первый ключ).
    fn relabel_path(&mut self, path: &[(NodeId, usize)]) {
        for &(id, at) in path.iter().rev() {
            if !self.relabel(id, at) || at > 0 {
                break;
            }
        }
    }

    /// Обход по порядку (все записи листьев).
    fn inorder(&self, out: &mut Vec<(u64, u64)>) {
        if let Some(r) = self.root {
            self.walk(r, out);
        }
    }

    fn walk(&self, id: NodeId, out: &mut Vec<(u64, u64)>) {
        let n = &self.nodes[id];
        if n.leaf {
            out.extend_from_slice(&n.leaf_recs);
        } else {
            for &(_, c) in &n.kids {
                self.walk(c, out);
            }
        }
    }

    /// Первый элемент с ключом ≥ key (best-fit) — спуск по B+-дереву
    /// (план №13, 2026-11-15): O(log n) вместо O(n) flatten-а, который
    /// жил на каждом выделении. Лист, владеющий диапазоном key, — тем
    /// же спуском, что и вставка; если его записи кончились до key,
    /// ответ — первая запись следующего поддерева (вверх по пути до
    /// первого родителя, где спуск шёл не в последнего потомка).
    fn lower_bound(&self, key: (u64, u64)) -> Option<(u64, u64)> {
        let (path, leaf) = self.leaf_for(key)?;
        let mode = self.mode;
        let idx = self.nodes[leaf]
            .leaf_recs
            .partition_point(|&(l, n)| key_of(mode, l, n) < key);
        if idx < self.nodes[leaf].leaf_recs.len() {
            return Some(self.nodes[leaf].leaf_recs[idx]);
        }
        path.iter()
            .rev()
            .find_map(|&(parent, at)| self.nodes[parent].kids.get(at + 1))
            .map(|&(_, next)| self.first_record_of(next))
    }

    /// Последний элемент с ключом < key — симметричный спуск (план
    /// №13): предшественник для слияния соседей при освобождении.
    fn pred(&self, key: (u64, u64)) -> Option<(u64, u64)> {
        let (path, leaf) = self.leaf_for(key)?;
        let mode = self.mode;
        let idx = self.nodes[leaf]
            .leaf_recs
            .partition_point(|&(l, n)| key_of(mode, l, n) < key);
        if idx > 0 {
            return Some(self.nodes[leaf].leaf_recs[idx - 1]);
        }
        path.iter()
            .rev()
            .find(|&&(_, at)| at > 0)
            .map(|&(parent, at)| self.last_record_of(self.nodes[parent].kids[at - 1].1))
    }

    /// Первая запись поддерева (самый левый лист, его первая запись —
    /// запись, не ключ: lower_bound возвращает (lba, len)).
    fn first_record_of(&self, id: NodeId) -> (u64, u64) {
        let mut cur = id;
        while !self.nodes[cur].leaf {
            cur = self.nodes[cur].kids[0].1;
        }
        self.nodes[cur].leaf_recs[0]
    }

    /// Последняя запись поддерева.
    fn last_record_of(&self, id: NodeId) -> (u64, u64) {
        let mut cur = id;
        while !self.nodes[cur].leaf {
            let kids = &self.nodes[cur].kids;
            cur = kids[kids.len() - 1].1;
        }
        let recs = &self.nodes[cur].leaf_recs;
        recs[recs.len() - 1]
    }

    fn insert(&mut self, lba: u64, len: u64) {
        let key = self.key(lba, len);
        match self.root {
            None => {
                let id = self.push(NodeData {
                    leaf: true,
                    level: 0,
                    lba: None,
                    dirty: true,
                    next: 0,
                    leaf_recs: alloc::vec![(lba, len)],
                    kids: Vec::new(),
                });
                self.root = Some(id);
            }
            Some(r) => {
                if let Ins::Split { sep, right } = self.insert_rec(r, key, lba, len) {
                    // Новый корень над расщепившимся.
                    let left_first = self.label(r);
                    let root = self.push(NodeData {
                        leaf: false,
                        level: self.nodes[r].level + 1,
                        lba: None,
                        dirty: true,
                        next: 0,
                        leaf_recs: Vec::new(),
                        kids: alloc::vec![(left_first, r), (sep, right)],
                    });
                    self.root = Some(root);
                }
            }
        }
    }

    fn insert_rec(&mut self, id: NodeId, key: (u64, u64), lba: u64, len: u64) -> Ins {
        if self.nodes[id].leaf {
            let mode = self.mode;
            let recs = &mut self.nodes[id].leaf_recs;
            let idx = recs.partition_point(|&(l, n)| key_of(mode, l, n) < key);
            debug_assert!(
                idx >= recs.len() || key_of(mode, recs[idx].0, recs[idx].1) != key,
                "дубликат ключа в дереве аллокатора"
            );
            recs.insert(idx, (lba, len));
            let over = recs.len() > Self::cap(true);
            self.nodes[id].dirty = true;
            if over {
                return self.split_leaf(id);
            }
            return Ins::Ok;
        }
        // Спуск: потомок i покрывает ключи [kids_i.key, kids_{i+1}.key).
        let at = child_at(&self.nodes[id].kids, key);
        let split = self.insert_rec(self.nodes[id].kids[at].1, key, lba, len);
        self.relabel(id, at);
        match split {
            Ins::Ok => Ins::Ok,
            Ins::Split { sep, right } => self.absorb(id, at, sep, right),
        }
    }

    /// Вставить правую половину потомка `at` сразу за ним; при
    /// переполнении — расщепить узел.
    fn absorb(&mut self, id: NodeId, at: usize, sep: (u64, u64), right: NodeId) -> Ins {
        let node = &mut self.nodes[id];
        node.kids.insert(at + 1, (sep, right));
        node.dirty = true;
        if node.kids.len() > Self::cap(false) {
            return self.split_internal(id);
        }
        Ins::Ok
    }

    fn split_leaf(&mut self, id: NodeId) -> Ins {
        let mid = (Self::cap(true) + 2) / 2;
        let right_recs = self.nodes[id].leaf_recs.split_off(mid);
        let sep = self.key(right_recs[0].0, right_recs[0].1);
        self.nodes[id].dirty = true;
        let right = self.push(NodeData {
            leaf: true,
            level: 0,
            lba: None,
            dirty: true,
            next: 0,
            leaf_recs: right_recs,
            kids: Vec::new(),
        });
        Ins::Split { sep, right }
    }

    fn split_internal(&mut self, id: NodeId) -> Ins {
        let mid = (Self::cap(false) + 2) / 2;
        let right_kids = self.nodes[id].kids.split_off(mid);
        let sep = right_kids[0].0;
        let level = self.nodes[id].level;
        self.nodes[id].dirty = true;
        let right = self.push(NodeData {
            leaf: false,
            level,
            lba: None,
            dirty: true,
            next: 0,
            leaf_recs: Vec::new(),
            kids: right_kids,
        });
        Ins::Split { sep, right }
    }

    /// Самая большая запись.
    fn last(&self) -> Option<(u64, u64)> {
        self.root.map(|r| self.last_record_of(r))
    }

    /// Число при `lba` (дерево счётчиков).
    fn get(&self, lba: u64) -> Option<u64> {
        self.lower_bound((lba, 0)).filter(|r| r.0 == lba).map(|r| r.1)
    }

    /// Новое число при `lba`; `None` — записи нет.
    fn set(&mut self, lba: u64, n: Option<u64>) {
        let Some(n) = n else {
            self.remove((lba, 0));
            return;
        };
        if let Some((_, leaf)) = self.leaf_for((lba, 0)) {
            let leaf = &mut self.nodes[leaf];
            if let Ok(at) = leaf.leaf_recs.binary_search_by_key(&lba, |r| r.0) {
                leaf.leaf_recs[at].1 = n;
                leaf.dirty = true;
                return;
            }
        }
        self.insert(lba, n);
    }

    /// Удаление записи по ключу.
    fn remove(&mut self, key: (u64, u64)) -> Option<(u64, u64)> {
        let (path, leaf_id) = self.leaf_for(key)?;
        let mode = self.mode;
        let leaf = &mut self.nodes[leaf_id];
        let idx = leaf.leaf_recs.partition_point(|&(l, n)| key_of(mode, l, n) < key);
        if idx >= leaf.leaf_recs.len()
            || key_of(mode, leaf.leaf_recs[idx].0, leaf.leaf_recs[idx].1) != key
        {
            return None;
        }
        let rec = leaf.leaf_recs.remove(idx);
        leaf.dirty = true;
        if leaf.leaf_recs.is_empty() {
            self.detach(path, leaf_id);
        } else if idx == 0 {
            self.relabel_path(&path);
        }
        Some(rec)
    }

    /// Отцепить опустевший лист; пустеющие внутренние узлы — тоже.
    /// Корень-внутренний с одним потомком сворачивается до потомка.
    fn detach(&mut self, mut path: Vec<(NodeId, usize)>, leaf: NodeId) {
        self.retire(leaf);
        loop {
            let Some((parent, at)) = path.pop() else {
                self.root = None;
                return;
            };
            self.nodes[parent].kids.remove(at);
            self.nodes[parent].dirty = true;
            if !self.nodes[parent].kids.is_empty() {
                if at == 0 {
                    self.relabel_path(&path);
                }
                break;
            }
            self.retire(parent);
        }
        while let Some(r) = self.root {
            if self.nodes[r].leaf || self.nodes[r].kids.len() > 1 {
                return;
            }
            self.root = Some(self.nodes[r].kids[0].1);
            self.retire(r);
        }
    }

    /// Достижимые узлы (от корня) — только они сериализуются/считаются.
    fn reachable(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        fn walk(t: &Tree, id: NodeId, out: &mut Vec<NodeId>) {
            out.push(id);
            if !t.nodes[id].leaf {
                for &(_, c) in &t.nodes[id].kids {
                    walk(t, c, out);
                }
            }
        }
        if let Some(r) = self.root {
            walk(self, r, &mut out);
        }
        out
    }

    /// Листья по порядку (для цепочки next_lba).
    fn leaves_inorder(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        fn walk(t: &Tree, id: NodeId, out: &mut Vec<NodeId>) {
            if t.nodes[id].leaf {
                out.push(id);
            } else {
                for &(_, c) in &t.nodes[id].kids {
                    walk(t, c, out);
                }
            }
        }
        if let Some(r) = self.root {
            walk(self, r, &mut out);
        }
        out
    }

    /// Образы грязных узлов (после назначения LBA новым).
    fn pack_dirty(&mut self, ag_index: u32) -> Vec<(u64, [u8; BLK])> {
        let mut images = Vec::new();
        // Цепочка листьев: сосед отцепленного или нового листа меняется,
        // даже если его записи те же.
        let mut next = 0;
        for id in self.leaves_inorder().into_iter().rev() {
            let n = &mut self.nodes[id];
            if n.next != next {
                n.next = next;
                n.dirty = true;
            }
            next = n.lba.unwrap_or(0);
        }
        for nid in self.reachable() {
            let n = &self.nodes[nid];
            if !n.dirty || n.lba.is_none() {
                continue;
            }
            let lba = n.lba.unwrap();
            let node = AgTreeNode {
                leaf: n.leaf,
                level: n.level,
                ag_index,
                self_lba: lba,
                leaf_recs: n.leaf_recs.clone(),
                int_recs: n
                    .kids
                    .iter()
                    .map(|&(k, c)| (k, self.nodes[c].lba.unwrap_or(0)))
                    .collect(),
                next_lba: n.next,
            };
            let mut buf = [0u8; BLK];
            node.pack_into(self.mode, &mut buf);
            images.push((lba, buf));
            self.nodes[nid].dirty = false;
        }
        images
    }
}

// ---- AG ------------------------------------------------------------------------

/// Одна группа выделения: три дерева и границы.
pub struct AgAlloc {
    pub index: u32,
    /// LBA заголовка AG.
    pub base: u64,
    /// Первый LBA за AG (эксклюзивно).
    pub end: u64,
    by_lba: Tree,
    by_size: Tree,
    /// Живые страницы групп с потерями: заголовок группы → сколько.
    groups: Tree,
    /// Корни деревьев в последнем образе заголовка (`None` — не писан).
    header: Option<[u64; 3]>,
    /// Свободных блоков (сумма длин отрезков) и отрезков.
    free: u64,
    extents: usize,
    /// Освобождены, но на носителе ещё чьи-то: ждут checkpoint.
    held: Vec<(u64, u64)>,
    held_blocks: u64,
    /// Экстентов, которые потеряют страницы, когда ждущие записи пойдут на
    /// диск ([`crate::pending`]).
    owed: usize,
    /// Правок деревьев места и дерева групп с последних образов.
    touched: usize,
    groups_touched: usize,
    /// Сколько их было, когда операция ([`Allocator::begin`]) коснулась AG.
    kept: Option<[usize; 2]>,
    /// Правки, которые отменены вместе со своей операцией. Записи снова
    /// прежние, и новых узлов эти правки не прибавят, но узлы, которых они
    /// коснулись, всё равно пойдут в образы.
    undone: [usize; 2],
    /// Деревья разошлись, или освобождено уже свободное: состояние
    /// неизвестно, образы не выдаются (§8.6).
    broken: bool,
}

/// Всё, от чего зависят запас AG и границы её образов.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Shape {
    free: u64,
    held_blocks: u64,
    extents: usize,
    /// Удержанных прогонов.
    held: usize,
    owed: usize,
    touched: usize,
    groups_touched: usize,
    undone: [usize; 2],
    /// Узлов в деревьях места; сколько из них ещё без блока.
    trees: [usize; 2],
    fresh: usize,
    /// То же в дереве групп, и сколько его узлов отцеплено.
    groups: usize,
    groups_fresh: usize,
    groups_dropped: usize,
}

/// Вид нетронутой AG: от неё границы зависят только этим — сколько узлов в
/// деревьях места и сколько отрезков. Отрезков, с которыми листьев уже не
/// хватит ни при какой правке, — «много».
type Kind = (usize, usize);
const MANY_EXTENTS: usize = AGT_LEAF_MAX - 7;

impl Shape {
    /// Нетронута с прошлых образов, и ничего ей не обещано.
    fn kind(&self) -> Option<Kind> {
        let edits = self.held + self.owed + self.touched + self.groups_touched + self.undone[0] + self.undone[1];
        let nodes = self.fresh + self.groups_fresh + self.groups_dropped;
        (edits + nodes == 0).then(|| (self.trees[0] + self.trees[1], self.extents.min(MANY_EXTENTS)))
    }

    fn of_kind((nodes, extents): Kind) -> Shape {
        Shape { extents, trees: [nodes / 2, nodes - nodes / 2], ..Shape::default() }
    }

    /// Граница, если освободят `freed` прогонов, и на сколько она больше,
    /// если в эту AG попадёт и лишнее ([`Allocator::image_bound`]).
    fn bounds(&self, freed: usize, runs: u64) -> (u64, [u64; 3]) {
        let bound = self.image_bound(freed);
        let (nodes, edits) = self.image_parts(freed);
        (bound, [self.image_bound(freed + runs as usize), nodes + 1, edits + 1].map(|most| most.saturating_sub(bound)))
    }

    /// Блоки, которые обычное выделение оставляет деревьям.
    fn reserve(&self) -> u64 {
        let splits = ((self.touched + 6 * self.held) / 64).max(self.fresh);
        AG_RESERVE_BLOCKS + (splits + self.groups_fresh) as u64
    }

    /// Сколько блоков обычное выделение может отдать.
    fn room(&self, spare: u64) -> u64 {
        self.free.saturating_sub(self.reserve() + spare)
    }

    /// Правок деревьев места до ближайшего [`AgAlloc::flush_images`], если до
    /// него освободят или займут ещё `more` прогонов, и образов дерева групп
    /// вместе с заголовком AG (верхние границы).
    fn coming(&self, more: usize) -> (usize, usize) {
        // Дерево групп уже такое, каким ляжет, — кроме ждущего: каждый его
        // экстент — ещё одна запись. Правка меняет лист, соседа и путь к
        // корню.
        let n = self.groups_touched + self.owed;
        let fresh = if self.owed == 0 { self.groups_fresh } else { self.groups_fresh.max(2 * n.div_ceil(32)) };
        let all = self.groups - self.groups_fresh + fresh;
        let hit = n + self.undone[1];
        let groups = if hit == 0 { 0 } else { all.min(3 * hit + all / 64 + 4) };
        // Экстент отдаёт прогон страниц, а с последней — и заголовок; новые
        // узлы дерева групп и отцеплённые — выделения и освобождения.
        let freed = more + self.held + 2 * self.owed + fresh + self.groups_dropped;
        // Освобождение — до трёх правок: сосед слева и сосед справа уходят,
        // приходит слитый. Восемь — сами образы: они тоже выделяют и
        // освобождают блоки.
        (self.touched + 3 * freed + 8, 1 + groups)
    }

    /// Образов на ближайшем [`AgAlloc::flush_images`] (верхняя граница);
    /// `more` — как в [`Self::coming`].
    fn image_bound(&self, more: usize) -> u64 {
        let undone = self.undone[0] + self.undone[1];
        if self.touched + more + self.held + self.owed + self.groups_touched + undone == 0 {
            return 0;
        }
        let (edits, rest) = self.coming(more);
        if self.extents + edits <= AGT_LEAF_MAX {
            // Ни один лист не переполнится: новых узлов не будет.
            return (rest + self.trees[0].max(1) + self.trees[1].max(1)) as u64;
        }
        let (all, each) = self.image_parts(more);
        all.min(each)
    }

    /// Две границы на те же образы: все узлы с новыми — и правленые. Правка
    /// — отрезка нет или отрезок есть — меняет лист, его соседа и путь к
    /// корню в каждом дереве. Узлы, появившиеся с прошлых образов, — в счёт
    /// новых: граница не растёт, пока обещанное сбывается.
    fn image_parts(&self, more: usize) -> (u64, u64) {
        let (edits, rest) = self.coming(more);
        let old = self.trees[0] + self.trees[1] - self.fresh;
        let nodes = old + self.fresh.max(edits / 32 + 6);
        ((rest + nodes) as u64, (rest + 5 * (edits + self.undone[0]) + nodes / 64 + 4) as u64)
    }
}

impl AgAlloc {
    fn new(index: u32, base: u64, end: u64) -> AgAlloc {
        AgAlloc {
            index,
            base,
            end,
            by_lba: Tree::empty(SortMode::ByLba),
            by_size: Tree::empty(SortMode::BySize),
            groups: Tree::empty(SortMode::Live),
            header: None,
            free: 0,
            extents: 0,
            held: Vec::new(),
            held_blocks: 0,
            owed: 0,
            touched: 0,
            groups_touched: 0,
            kept: None,
            undone: [0; 2],
            broken: false,
        }
    }

    pub fn contains(&self, lba: u64) -> bool {
        lba >= self.base && lba < self.end
    }

    /// Свободные блоки в AG.
    pub fn free_blocks(&self) -> u64 {
        self.free
    }

    /// mkfs: AG с заданным набором свободных отрезков.
    pub fn new_with_free(index: u32, base: u64, end: u64, segs: Vec<(u64, u64)>) -> AgAlloc {
        let mut ag = AgAlloc::new(index, base, end);
        for (lba, len) in segs {
            ag.insert_both(lba, len);
        }
        ag
    }

    /// Число свободных отрезков (диагностика/df).
    pub fn free_extents(&self) -> u64 {
        self.extents as u64
    }

    /// Best-fit без выравнивания: наименьший отрезок ≥ n.
    fn alloc_raw(&mut self, n: u64) -> HlfsResult<u64> {
        if n == 0 {
            return Err(HlfsError::Inval("alloc: 0 блоков".into()));
        }
        let (lba, len) = self
            .by_size
            .lower_bound((n, 0))
            .ok_or(HlfsError::NoSpace)?;
        self.take_from(lba, len, lba, n);
        Ok(lba)
    }

    /// Выделить [start, start+n) из (lba, len); остатки вернуть.
    fn take_from(&mut self, lba: u64, len: u64, start: u64, n: u64) {
        self.remove_both(lba, len);
        if start > lba {
            self.insert_both(lba, start - lba);
        }
        if start + n < lba + len {
            self.insert_both(start + n, lba + len - start - n);
        }
    }

    fn insert_both(&mut self, lba: u64, len: u64) {
        self.by_lba.insert(lba, len);
        self.by_size.insert(lba, len);
        self.free += len;
        self.extents += 1;
        self.touched += 1;
    }

    fn remove_both(&mut self, lba: u64, len: u64) {
        let same = self.by_lba.remove((lba, 0)) == Some((lba, len));
        self.broken |= !same | self.by_size.remove((len, lba)).is_none();
        self.free = self.free.saturating_sub(len);
        self.extents = self.extents.saturating_sub(1);
        self.touched += 1;
    }

    /// Сводка для границ.
    fn shape(&self) -> Shape {
        Shape {
            free: self.free,
            held_blocks: self.held_blocks,
            extents: self.extents,
            held: self.held.len(),
            owed: self.owed,
            touched: self.touched,
            groups_touched: self.groups_touched,
            undone: self.undone,
            trees: [self.by_lba.live(), self.by_size.live()],
            fresh: self.by_lba.fresh + self.by_size.fresh,
            groups: self.groups.live(),
            groups_fresh: self.groups.fresh,
            groups_dropped: self.groups.dropped.len(),
        }
    }

    /// Блоки, которые обычное выделение оставляет деревьям.
    fn reserve(&self) -> u64 {
        self.shape().reserve()
    }

    /// Сколько блоков обычное выделение может отдать.
    fn room(&self, spare: u64) -> u64 {
        self.shape().room(spare)
    }

    /// Образов на ближайшем [`Self::flush_images`] (верхняя граница), если
    /// до него освободят или займут ещё `more` прогонов.
    #[cfg(test)]
    fn image_bound(&self, more: usize) -> u64 {
        self.shape().image_bound(more)
    }

    /// Самый длинный прогон, который обычное выделение может отдать.
    fn longest(&self, spare: u64) -> u64 {
        self.by_size.last().map_or(0, |(_, len)| len).min(self.room(spare))
    }

    /// Живых страниц группы: `None` — все.
    fn set_group(&mut self, lba: u64, live: Option<u64>) {
        self.groups.set(lba, live);
        self.groups_touched += 1;
    }

    /// Изъять именно [lba, lba+n): запись журнала о выделении.
    fn take(&mut self, lba: u64, n: u64) -> HlfsResult<()> {
        match self.by_lba.pred((lba + 1, 0)) {
            Some((l, len)) if n > 0 && l + len >= lba + n => {
                self.take_from(l, len, lba, n);
                Ok(())
            }
            _ => Err(HlfsError::Corrupt(alloc::format!("AG {}: прогон {lba}+{n} не свободен", self.index))),
        }
    }

    /// Освобождение со слиянием соседей (§4.8) — план №13: соседи
    /// спуском (наследник/предшественник по lba), не полным сканом.
    fn free_extent(&mut self, lba: u64, len: u64) {
        if len == 0 {
            return;
        }
        let mut start = lba;
        let mut total = len;
        // Уже свободное не освобождают: последний отрезок, начавшийся до
        // конца прогона, обязан кончиться до его начала.
        let outside = lba <= self.base || lba + len > self.end;
        if outside || self.by_lba.pred((lba + len, 0)).is_some_and(|(l, n)| l + n > lba) {
            self.broken = true;
            return;
        }
        // Правый сосед начинается ровно в lba+len: первый ≥ (lba+len, 0).
        if let Some((rl, rlen)) = self.by_lba.lower_bound((lba + len, 0)) {
            if rl == lba + len {
                self.remove_both(rl, rlen);
                total += rlen;
            }
        }
        // Левый сосед заканчивается ровно в lba: предшественник по lba.
        if let Some((pl, plen)) = self.by_lba.pred((lba, 0)) {
            if pl + plen == lba {
                self.remove_both(pl, plen);
                start = pl;
                total += plen;
            }
        }
        self.insert_both(start, total);
    }

    /// Образы изменённых блоков AG (грязные узлы + заголовок HLA1).
    fn flush_images(&mut self) -> HlfsResult<Vec<(u64, [u8; BLK])>> {
        // 1. Блоки отцеплённых узлов — в свободные, новым узлам — блоки
        // (из того же AG). Каждый шаг сам меняет деревья, поэтому — до
        // неподвижной точки, по одному узлу.
        let mut guard = 0usize;
        loop {
            let mut trees = [&mut self.by_lba, &mut self.by_size, &mut self.groups];
            let dropped = trees.iter_mut().find_map(|t| t.dropped.pop());
            if let Some(lba) = dropped {
                self.free_extent(lba, 1);
                continue;
            }
            let fresh = |t: &Tree| match t.fresh {
                0 => None,
                _ => t.reachable().into_iter().find(|&n| t.nodes[n].lba.is_none()),
            };
            let Some((of, nid)) = trees.iter().enumerate().find_map(|(i, t)| fresh(t).map(|n| (i, n))) else {
                break;
            };
            guard += 1;
            if guard > AGT_ASSIGN_GUARD {
                return Err(HlfsError::Inval("AG: каскад назначения LBA узлов".into()));
            }
            // Выделение могло расщепить или отцепить узел: место в
            // дереве — за тем, кто в нём остался.
            let lba = self.alloc_raw(1)?;
            let tree = [&mut self.by_lba, &mut self.by_size, &mut self.groups].into_iter().nth(of).expect("одно из трёх");
            if tree.nodes[nid].lba.is_none() && tree.reachable().contains(&nid) {
                tree.nodes[nid].lba = Some(lba);
                tree.nodes[nid].dirty = true;
                tree.fresh -= 1;
            } else {
                self.free_extent(lba, 1);
            }
        }
        if self.broken {
            return Err(HlfsError::Corrupt(alloc::format!("AG {}: дерево свободного места разошлось", self.index)));
        }
        // 2. Заголовок AG при изменении корней.
        let mut images = Vec::new();
        let root = |t: &Tree| t.root.and_then(|r| t.nodes[r].lba).unwrap_or(0);
        let roots = [root(&self.by_lba), root(&self.by_size), root(&self.groups)];
        if self.header != Some(roots) {
            self.header = Some(roots);
            let hdr = AgHeader {
                ag_index: self.index,
                ag_base: self.base,
                free_root: roots[0],
                free_size_root: roots[1],
                live_root: roots[2],
            };
            let mut buf = [0u8; BLK];
            hdr.pack_into(&mut buf);
            images.push((self.base, buf));
        }
        // 3. Грязные узлы.
        images.extend(self.by_lba.pack_dirty(self.index));
        images.extend(self.by_size.pack_dirty(self.index));
        images.extend(self.groups.pack_dirty(self.index));
        self.touched = 0;
        self.groups_touched = 0;
        self.undone = [0; 2];
        Ok(images)
    }
}

// ---- Загрузка с диска -----------------------------------------------------------

/// Рекурсивная загрузка одного дерева от корня.
#[allow(clippy::too_many_arguments)]
fn load_tree<D: BlockDevice>(
    dev: &mut D,
    root_lba: u64,
    mode: SortMode,
    ag_index: u32,
    ag_base: u64,
    ag_end: u64,
    vol_blocks: u64,
    j_off: u64,
    j_len: u64,
) -> HlfsResult<Tree> {
    let mut tree = Tree::empty(mode);
    let mut buf = [0u8; BLK];
    if root_lba == 0 || root_lba >= vol_blocks {
        return Err(HlfsError::Corrupt(alloc::format!("AG tree: корень {root_lba}")));
    }
    dev.read_block(root_lba, &mut buf)?;
    let node = AgTreeNode::parse(&buf, root_lba, mode)?;
    if node.ag_index != ag_index {
        return Err(HlfsError::Corrupt(alloc::format!(
            "AG tree: ag_index {} != {ag_index} у корня",
            node.ag_index
        )));
    }
    let root_id = load_subtree(dev, &mut tree, &node, ag_index, ag_base, ag_end, vol_blocks, j_off, j_len, 0)?;
    tree.root = Some(root_id);
    Ok(tree)
}

/// Загрузка узла с потомками в плоское дерево; возвращает id узла.
#[allow(clippy::too_many_arguments)]
fn load_subtree<D: BlockDevice>(
    dev: &mut D,
    tree: &mut Tree,
    node: &AgTreeNode,
    ag_index: u32,
    ag_base: u64,
    ag_end: u64,
    vol_blocks: u64,
    j_off: u64,
    j_len: u64,
    depth: u32,
) -> HlfsResult<NodeId> {
    if depth > AGT_DEPTH_MAX {
        return Err(HlfsError::Corrupt("AG tree: глубина".into()));
    }
    if node.ag_index != ag_index {
        return Err(HlfsError::Corrupt(alloc::format!(
            "AG tree: ag_index {} != {ag_index}",
            node.ag_index
        )));
    }
    let id = tree.push(NodeData {
        leaf: node.leaf,
        level: node.level,
        lba: Some(node.self_lba),
        dirty: false,
        next: node.next_lba,
        leaf_recs: node.leaf_recs.clone(),
        kids: Vec::new(),
    });
    if node.leaf {
        for &(lba, n) in &node.leaf_recs {
            // У счётчика место занимает только заголовок группы.
            let len = if tree.mode == SortMode::Live { 1 } else { n };
            if tree.mode == SortMode::Live && !(1..GROUP_PAGES_MAX as u64).contains(&n) {
                return Err(HlfsError::Corrupt(alloc::format!("AG tree @{lba}: {n} живых страниц")));
            }
            if lba <= ag_base || lba + len > ag_end {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "AG tree @{lba}: отрезок вне AG"
                )));
            }
            if lba >= j_off && lba < j_off + j_len {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "AG tree: отрезок {lba} в журнале"
                )));
            }
        }
        return Ok(id);
    }
    let mut buf = [0u8; BLK];
    for (i, &((ka, kb), child_lba)) in node.int_recs.iter().enumerate() {
        if child_lba == 0 || child_lba >= vol_blocks {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree: потомок {child_lba} вне тома (узел {})",
                node.self_lba
            )));
        }
        if child_lba >= j_off && child_lba < j_off + j_len {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree: потомок {child_lba} в журнале"
            )));
        }
        dev.read_block(child_lba, &mut buf)?;
        let c = AgTreeNode::parse(&buf, child_lba, tree.mode)?;
        if c.ag_index != node.ag_index {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree: ag_index потомка @{child_lba}"
            )));
        }
        if c.level + 1 != node.level {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree: уровень/тип потомка @{child_lba}"
            )));
        }
        // Разделитель обязан равняться первому ключу поддерева.
        let first_key = if c.leaf {
            let r = c.leaf_recs[0];
            key_of(tree.mode, r.0, r.1)
        } else {
            c.int_recs[0].0
        };
        if first_key != (ka, kb) {
            return Err(HlfsError::Corrupt(alloc::format!(
                "AG tree: разделитель != первый ключ @{child_lba}"
            )));
        }
        // Последний ключ поддерева < разделитель следующего.
        if i + 1 < node.int_recs.len() {
            let next_sep = node.int_recs[i + 1].0;
            let last_key = if c.leaf {
                let r = c.leaf_recs[c.leaf_recs.len() - 1];
                key_of(tree.mode, r.0, r.1)
            } else {
                c.int_recs[c.int_recs.len() - 1].0
            };
            if last_key >= next_sep {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "AG tree: порядок поддеревьев @{child_lba}"
                )));
            }
        }
        let cid = load_subtree(dev, tree, &c, ag_index, ag_base, ag_end, vol_blocks, j_off, j_len, depth + 1)?;
        tree.nodes[id].kids.push(((ka, kb), cid));
    }
    Ok(id)
}

// ---- Аллокатор тома --------------------------------------------------------------

/// Куда положить блоки (§4.8: головы в AG каталога, данные рядом).
#[derive(Debug, Clone, Copy)]
pub enum Place {
    /// Голова объекта: AG родительского каталога.
    Head(u64),
    /// Данные: рядом с LBA предыдущего экстента.
    Near(u64),
}

impl Place {
    fn hint(&self) -> u64 {
        match self {
            Place::Head(l) | Place::Near(l) => *l,
        }
    }
}

/// Все AG тома и сводка о них в одном куске памяти. Запас и границы нужны на
/// каждую запись, а AG у диска в терабайт — тысяча: обходить сами AG вышло бы
/// дороже записи. Изменить AG можно только через `IndexMut`: он помечает
/// сводку устаревшей и помнит, какой AG была до операции.
#[derive(Default)]
pub struct Ags {
    list: Vec<AgAlloc>,
    known: RefCell<Known>,
    /// AG, которых коснулась операция.
    begun: Vec<usize>,
}

#[derive(Default)]
struct Known {
    shapes: Vec<Shape>,
    /// Чьи сводки устарели; `true` в `old` — уже в списке.
    stale: Vec<usize>,
    old: Vec<bool>,
    /// Нетронутые — по видам, остальные — поштучно.
    quiet: BTreeMap<Kind, usize>,
    busy: BTreeSet<usize>,
    /// Суммы по всем: сколько можно отдать, сколько удержано, сколько всего.
    room: u64,
    held: u64,
    total: u64,
}

impl Known {
    fn count(&mut self, kind: Kind, more: bool) {
        let n = self.quiet.entry(kind).or_default();
        *n = if more { *n + 1 } else { *n - 1 };
        if *n == 0 {
            self.quiet.remove(&kind);
        }
    }
}

impl Ags {
    pub fn push(&mut self, ag: AgAlloc) {
        let known = self.known.get_mut();
        known.total += ag.end - ag.base;
        known.shapes.push(Shape::default());
        known.old.push(true);
        known.stale.push(self.list.len());
        known.busy.insert(self.list.len());
        self.list.push(ag);
    }

    /// Сводка, какая она сейчас.
    fn known(&self) -> Ref<'_, Known> {
        if !self.known.borrow().stale.is_empty() {
            let known = &mut *self.known.borrow_mut();
            while let Some(i) = known.stale.pop() {
                let (was, now) = (known.shapes[i], self.list[i].shape());
                known.room = known.room - was.room(0) + now.room(0);
                known.held = known.held - was.held_blocks + now.held_blocks;
                // Новая AG до первой сводки — среди тронутых.
                if !known.busy.remove(&i) {
                    known.count(was.kind().expect("среди нетронутых"), false);
                }
                match now.kind() {
                    Some(kind) => known.count(kind, true),
                    None => drop(known.busy.insert(i)),
                }
                known.shapes[i] = now;
                known.old[i] = false;
            }
        }
        self.known.borrow()
    }

    /// AG, в которой лежит блок.
    fn find(&self, lba: u64) -> Option<usize> {
        let i = self.list.partition_point(|a| a.base <= lba).checked_sub(1)?;
        self.list[i].contains(lba).then_some(i)
    }
}

impl core::ops::Deref for Ags {
    type Target = [AgAlloc];
    fn deref(&self) -> &[AgAlloc] {
        &self.list
    }
}

impl core::ops::Index<usize> for Ags {
    type Output = AgAlloc;
    fn index(&self, i: usize) -> &AgAlloc {
        &self.list[i]
    }
}

impl core::ops::IndexMut<usize> for Ags {
    fn index_mut(&mut self, i: usize) -> &mut AgAlloc {
        let known = self.known.get_mut();
        if !core::mem::replace(&mut known.old[i], true) {
            known.stale.push(i);
        }
        let ag = &mut self.list[i];
        if ag.kept.is_none() {
            ag.kept = Some([ag.touched, ag.groups_touched]);
            self.begun.push(i);
        }
        ag
    }
}

/// Аллокатор тома: набор AG.
pub struct Allocator {
    pub ags: Ags,
}

impl Allocator {
    /// Загрузка при монтировании (§8.3: проверка корней аллокатора).
    pub fn load<D: BlockDevice>(dev: &mut D, sb: &Superblock) -> HlfsResult<Allocator> {
        let mut ags = Ags::default();
        let ag0 = sb.journal_off + sb.journal_len;
        for i in 0..sb.ag_count as u64 {
            let base = ag0 + i * sb.ag_size;
            if base >= sb.vol_blocks {
                break;
            }
            let end = (base + sb.ag_size).min(sb.vol_blocks);
            let mut buf = [0u8; BLK];
            dev.read_block(base, &mut buf)?;
            let h = AgHeader::parse(&buf, base)?;
            if h.ag_index != i as u32 {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "AG {i}: индекс в заголовке {}",
                    h.ag_index
                )));
            }
            let mut ag = AgAlloc::new(i as u32, base, end);
            if h.free_root != 0 {
                ag.by_lba = load_tree(
                    dev, h.free_root, SortMode::ByLba, i as u32, base, end,
                    sb.vol_blocks, sb.journal_off, sb.journal_len,
                )?;
            }
            if h.free_size_root != 0 {
                ag.by_size = load_tree(
                    dev, h.free_size_root, SortMode::BySize, i as u32, base, end,
                    sb.vol_blocks, sb.journal_off, sb.journal_len,
                )?;
            }
            if h.live_root != 0 {
                ag.groups = load_tree(
                    dev, h.live_root, SortMode::Live, i as u32, base, end,
                    sb.vol_blocks, sb.journal_off, sb.journal_len,
                )?;
            }
            // Деревья согласованы: один и тот же набор отрезков.
            let mut vl = Vec::new();
            ag.by_lba.inorder(&mut vl);
            let mut vs = Vec::new();
            ag.by_size.inorder(&mut vs);
            let mut vl_by_size: Vec<(u64, u64)> = vl.iter().map(|&(l, n)| (n, l)).collect();
            let mut vs_pairs: Vec<(u64, u64)> = vs.iter().map(|&(l, n)| (n, l)).collect();
            vl_by_size.sort();
            vs_pairs.sort();
            if vl_by_size != vs_pairs {
                return Err(HlfsError::Corrupt(alloc::format!(
                    "AG {i}: деревья по LBA и по размеру расходятся"
                )));
            }
            // Отрезки не пересекаются.
            for w in vl.windows(2) {
                if w[0].0 + w[0].1 > w[1].0 {
                    return Err(HlfsError::Corrupt(alloc::format!(
                        "AG {i}: свободные отрезки перекрываются"
                    )));
                }
            }
            ag.header = Some([h.free_root, h.free_size_root, h.live_root]);
            ag.free = vl.iter().map(|&(_, n)| n).sum();
            ag.extents = vl.len();
            ags.push(ag);
        }
        Ok(Allocator { ags })
    }

    /// Пустой аллокатор (mkfs наполняет AG вручную).
    pub fn empty() -> Allocator {
        Allocator { ags: Ags::default() }
    }

    pub fn free_blocks(&self) -> u64 {
        self.ags.iter().map(|a| a.free_blocks()).sum()
    }

    /// Свободные блоки, в которые лягут данные: без запаса деревьев.
    pub fn data_blocks(&self) -> u64 {
        self.ags.known().room
    }

    pub fn total_blocks(&self) -> u64 {
        self.ags.known().total
    }

    /// Число свободных отрезков (фрагментация).
    pub fn free_extent_count(&self) -> u64 {
        self.ags.iter().map(|a| a.free_extents()).sum()
    }

    /// Выделить `n` блоков подряд (best-fit): в AG подсказки, иначе в
    /// первой, где такой прогон есть. `spare` — сколько блоков сверх
    /// запаса деревьев обязано остаться в AG.
    pub fn alloc_run(&mut self, place: &Place, n: u64, spare: u64) -> HlfsResult<u64> {
        let near = self.ags.find(place.hint());
        for i in near.into_iter().chain((0..self.ags.len()).filter(|&i| Some(i) != near)) {
            let ag = &self.ags[i];
            if ag.free < n + ag.reserve() + spare || ag.by_size.last().is_none_or(|(_, len)| len < n) {
                continue;
            }
            match self.ags[i].alloc_raw(n) {
                Err(HlfsError::NoSpace) => {}
                r => return r,
            }
        }
        Err(HlfsError::NoSpace)
    }

    /// Прогон в `most` блоков, а если таких нет — самый длинный, но не
    /// короче `least`.
    pub(crate) fn alloc_upto(&mut self, place: &Place, least: u64, most: u64, spare: u64) -> HlfsResult<(u64, u64)> {
        match self.alloc_run(place, most, spare) {
            Err(HlfsError::NoSpace) => {}
            r => return r.map(|lba| (lba, most)),
        }
        let i = (0..self.ags.len()).max_by_key(|&i| self.ags[i].longest(spare)).ok_or(HlfsError::NoSpace)?;
        let n = self.ags[i].longest(spare).min(most);
        if n < least {
            return Err(HlfsError::NoSpace);
        }
        Ok((self.ags[i].alloc_raw(n)?, n))
    }

    /// До `most` блоков как придётся — самые длинные прогоны одной AG, не
    /// больше `runs` штук, — и отдельный блок под заголовок к ним.
    pub(crate) fn alloc_apart(&mut self, most: u64, runs: usize, spare: u64) -> HlfsResult<(u64, Vec<(u64, u64)>)> {
        let i = (0..self.ags.len()).max_by_key(|&i| self.ags[i].room(spare)).filter(|&i| self.ags[i].room(spare) > 1);
        let ag = &mut self.ags[i.ok_or(HlfsError::NoSpace)?];
        let header = ag.alloc_raw(1)?;
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut left = most;
        while left > 0 && out.len() < runs {
            let n = ag.longest(spare).min(left);
            if n == 0 {
                break;
            }
            out.push((ag.alloc_raw(n)?, n));
            left -= n;
        }
        if out.is_empty() {
            ag.free_extent(header, 1);
            return Err(HlfsError::NoSpace);
        }
        out.sort_unstable();
        Ok((header, out))
    }

    // ---- Живые страницы групп ------------------------------------------------

    /// Началась операция (или группа операций): отменить могут её правки.
    pub(crate) fn begin(&mut self) {
        for i in self.ags.begun.drain(..) {
            self.ags.list[i].kept = None;
        }
    }

    /// Отмена операции: `undo` возвращает всё, что она заняла и посчитала.
    /// Её правки коснулись тех же записей, что и сама операция.
    pub(crate) fn undo(&mut self, undo: impl FnOnce(&mut Self)) {
        for n in 0..self.ags.begun.len() {
            let i = self.ags.begun[n];
            let a = &mut self.ags[i];
            let kept = a.kept.expect("AG операции");
            a.undone[0] += a.touched - kept[0];
            a.undone[1] += a.groups_touched - kept[1];
        }
        undo(self);
        for n in 0..self.ags.begun.len() {
            let i = self.ags.begun[n];
            let a = &mut self.ags[i];
            [a.touched, a.groups_touched] = a.kept.expect("AG операции");
        }
    }

    /// Живых страниц у группы с потерями; `None` — все целы.
    pub(crate) fn group(&self, lba: u64) -> Option<u64> {
        self.ags[self.ags.find(lba)?].groups.get(lba)
    }

    pub(crate) fn set_group(&mut self, lba: u64, live: Option<u64>) {
        if let Some(i) = self.ags.find(lba) {
            self.ags[i].set_group(lba, live);
        }
    }

    /// Группа из `total` страниц потеряла `n`; возвращает, сколько осталось.
    /// Ноль — записи больше нет, заголовок никому не нужен.
    pub(crate) fn lose(&mut self, lba: u64, total: u64, n: u64) -> HlfsResult<u64> {
        let live = self.group(lba).unwrap_or(total);
        let left = live.checked_sub(n).filter(|_| live <= total).ok_or_else(|| {
            HlfsError::Corrupt(alloc::format!("группа {lba}: живых страниц {live} из {total}, теряет {n}"))
        })?;
        if live != total || left != 0 {
            self.set_group(lba, (left > 0).then_some(left));
        }
        Ok(left)
    }

    /// Все счётчики по порядку (fsck).
    pub(crate) fn groups(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        self.ags.iter().for_each(|a| a.groups.inorder(&mut out));
        out
    }

    /// Блок под метаданные самого checkpoint — из запаса.
    pub(crate) fn alloc_meta(&mut self, place: &Place) -> HlfsResult<u64> {
        let near = self.ags.find(place.hint()).filter(|&i| self.ags[i].free > AG_RESERVE_BLOCKS);
        let most = (0..self.ags.len()).max_by_key(|&i| self.ags[i].free);
        for i in near.into_iter().chain(most) {
            match self.ags[i].alloc_raw(1) {
                Err(HlfsError::NoSpace) => {}
                r => return r,
            }
        }
        Err(HlfsError::NoSpace)
    }

    /// Изъять прогон, выделенный до обрыва (запись журнала).
    pub(crate) fn take(&mut self, lba: u64, n: u64) -> HlfsResult<()> {
        match self.ags.find(lba) {
            Some(i) => self.ags[i].take(lba, n),
            None => Err(HlfsError::Corrupt(alloc::format!("прогон {lba}+{n} вне AG"))),
        }
    }

    /// Прогон больше никому не нужен, но носитель на него ещё ссылается.
    pub(crate) fn hold(&mut self, lba: u64, n: u64) {
        if let Some(i) = self.ags.find(lba) {
            let ag = &mut self.ags[i];
            ag.held.push((lba, n));
            ag.held_blocks += n;
        }
    }

    /// Все удержанные прогоны — свободны (их раздаст только состояние,
    /// которое на них уже не ссылается).
    pub(crate) fn release(&mut self) {
        for i in (0..self.ags.len()).filter(|&i| !self.ags.list[i].held.is_empty()).collect::<Vec<_>>() {
            let ag = &mut self.ags[i];
            for (lba, n) in core::mem::take(&mut ag.held) {
                ag.free_extent(lba, n);
            }
            ag.held_blocks = 0;
        }
    }

    pub fn held_blocks(&self) -> u64 {
        self.ags.known().held
    }

    /// AG, в которой лежит блок.
    pub(crate) fn ag_of(&self, lba: u64) -> usize {
        self.ags.partition_point(|a| a.base <= lba).saturating_sub(1)
    }

    /// Ещё `n` экстентов этой AG потеряют страницы (меньше нуля — уже нет).
    pub(crate) fn owe(&mut self, ag: usize, n: isize) {
        let ag = &mut self.ags[ag];
        ag.owed = ag.owed.checked_add_signed(n).expect("обещанное сходится");
    }

    /// Образов на ближайшем checkpoint, если до него освободят ещё
    /// прогоны `freed`, `extra` раз выделят или освободят место, и всего
    /// это будет `runs` прогонов (верхняя граница).
    pub(crate) fn image_bound(&self, freed: &[(u64, u64)], extra: u64, runs: u64) -> u64 {
        let mut by_ag: BTreeMap<usize, usize> = BTreeMap::new();
        for &(lba, _) in freed {
            *by_ag.entry(self.ag_of(lba)).or_default() += 1;
        }
        // В какие AG попадёт лишнее, неизвестно: в худшие, и не больше чем
        // по одной AG на раз. Чем меньше из трёх граница на все прогоны
        // вместе: каждой AG все сразу или постоянная часть её границы на
        // каждую и то, что растёт с числом правок, один раз.
        let (extra, runs) = (extra.min(self.ags.len() as u64) as usize, extra.max(runs));
        let ags = self.ags.known();
        let mut known = 0;
        // Насколько вырастет граница AG, и сколько таких AG.
        let mut more: [Vec<(u64, usize)>; 3] = Default::default();
        let mut add = |shape: &Shape, freed: usize, n: usize| {
            let (bound, most) = shape.bounds(freed, runs);
            known += bound * n as u64;
            if extra > 0 {
                more.iter_mut().zip(most).for_each(|(list, most)| list.push((most, n)));
            }
        };
        // Нетронутые, в которых сейчас освобождают, — тоже поштучно.
        let mut apart: BTreeMap<Kind, usize> = BTreeMap::new();
        for &i in ags.busy.iter().chain(by_ag.keys().filter(|i| !ags.busy.contains(i))) {
            let shape = &ags.shapes[i];
            add(shape, by_ag.get(&i).copied().unwrap_or(0), 1);
            if let Some(kind) = shape.kind() {
                *apart.entry(kind).or_default() += 1;
            }
        }
        for (kind, n) in &ags.quiet {
            match n - apart.get(kind).copied().unwrap_or(0) {
                0 => {}
                n => add(&Shape::of_kind(*kind), 0, n),
            }
        }
        let [all, nodes, edits] = more.map(|mut list| {
            // Сортировка — только если без неё не обойтись: это считается на
            // каждую запись, а тронутых AG бывают сотни.
            if list.len() > extra {
                list.select_nth_unstable_by(extra, |a, b| b.cmp(a));
                list.truncate(extra);
            }
            if list.iter().map(|&(_, n)| n).sum::<usize>() > extra {
                list.sort_unstable_by(|a, b| b.cmp(a));
            }
            let mut left = extra;
            list.iter()
                .map(|&(most, n)| {
                    let n = n.min(left);
                    left -= n;
                    most * n as u64
                })
                .sum::<u64>()
        });
        let bound = known + all.min(nodes + 3 * runs / 32).min(edits + 15 * runs);
        #[cfg(test)]
        assert_eq!(bound, self.image_bound_by_walk(&by_ag, extra, runs));
        bound
    }

    /// То же обходом всех AG.
    #[cfg(test)]
    fn image_bound_by_walk(&self, by_ag: &BTreeMap<usize, usize>, extra: usize, runs: u64) -> u64 {
        let all = self.ags.iter().enumerate().map(|(i, a)| a.shape().bounds(by_ag.get(&i).copied().unwrap_or(0), runs));
        let (known, more): (Vec<u64>, Vec<[u64; 3]>) = all.unzip();
        let [all, nodes, edits] = [0, 1, 2].map(|k| {
            let mut list: Vec<u64> = more.iter().map(|m| m[k]).collect();
            list.sort_unstable_by(|a, b| b.cmp(a));
            list.iter().take(extra).sum::<u64>()
        });
        known.iter().sum::<u64>() + all.min(nodes + 3 * runs / 32).min(edits + 15 * runs)
    }

    /// Сводка — та же, что дал бы обход самих AG.
    #[cfg(test)]
    pub(crate) fn check_known(&self) {
        let known = self.ags.known();
        let shapes: Vec<Shape> = self.ags.iter().map(|a| a.shape()).collect();
        assert_eq!(known.shapes, shapes);
        let sums = [shapes.iter().map(|s| s.room(0)).sum(), shapes.iter().map(|s| s.held_blocks).sum()];
        assert_eq!([known.room, known.held], sums);
        assert_eq!(known.total, self.ags.iter().map(|a| a.end - a.base).sum::<u64>());
        // Метку «до операции» держат ровно те AG, которых она коснулась.
        let mut begun = self.ags.begun.clone();
        begun.sort_unstable();
        assert!(begun.into_iter().eq((0..self.ags.len()).filter(|&i| self.ags[i].kept.is_some())));
    }

    /// Свободные отрезки и блоки деревьев (fsck).
    pub(crate) fn layout(&self) -> (Vec<(u64, u64)>, Vec<u64>) {
        let (mut free, mut nodes) = (Vec::new(), Vec::new());
        for ag in self.ags.iter() {
            ag.by_lba.inorder(&mut free);
            free.extend_from_slice(&ag.held);
            nodes.push(ag.base);
            for t in [&ag.by_lba, &ag.by_size, &ag.groups] {
                nodes.extend(t.reachable().into_iter().filter_map(|n| t.nodes[n].lba));
                nodes.extend_from_slice(&t.dropped);
            }
        }
        (free, nodes)
    }

    /// Освободить [lba, lba+len) со слиянием соседей.
    pub fn free_run(&mut self, lba: u64, len: u64) {
        if len == 0 {
            return;
        }
        if let Some(i) = self.ags.find(lba) {
            self.ags[i].free_extent(lba, len);
        }
    }

    /// Образы изменённых блоков аллокатора (checkpoint).
    pub fn take_images(&mut self) -> HlfsResult<Vec<(u64, [u8; BLK])>> {
        let mut out = Vec::new();
        for i in 0..self.ags.len() {
            out.extend(self.ags[i].flush_images()?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemDevice;

    const BASE: u64 = 1024;

    fn sb(blocks: u64) -> Superblock {
        let mut dev = MemDevice::new(blocks + BASE);
        let opts = crate::mkfs::MkfsOpts {
            vol_blocks: blocks + BASE,
            journal_len_blocks: BASE - JOURNAL_OFF,
            ag_size_blocks: blocks,
            cluster_cap: 0,
            uuid: [1; 16],
            time_ns: 0,
            embed: Vec::new(),
        };
        crate::mkfs::mkfs(&mut dev, &opts).unwrap();
        let mut buf = [0; BLK];
        dev.read_block(0, &mut buf).unwrap();
        Superblock::parse(&buf).unwrap()
    }

    fn allocator(ag: AgAlloc) -> Allocator {
        let mut ags = Ags::default();
        ags.push(ag);
        Allocator { ags }
    }

    fn extents(ag: &AgAlloc) -> Vec<(u64, u64)> {
        let mut v = Vec::new();
        ag.by_lba.inorder(&mut v);
        v
    }

    fn groups(ag: &AgAlloc) -> BTreeMap<u64, u64> {
        let mut v = Vec::new();
        ag.groups.inorder(&mut v);
        v.into_iter().collect()
    }

    /// Записать образы и загрузить снова: загрузчик сверяет разделители,
    /// уровни и согласие двух деревьев.
    fn reload(dev: &mut MemDevice, sb: &Superblock, ag: &mut AgAlloc) -> AgAlloc {
        let bound = ag.image_bound(0);
        // Удержанное освобождает сам checkpoint, граница его уже учла.
        for (lba, n) in core::mem::take(&mut ag.held) {
            ag.free_extent(lba, n);
        }
        let images = ag.flush_images().unwrap();
        assert!(images.len() as u64 <= bound, "{} образов, граница {bound}", images.len());
        for (lba, image) in images {
            dev.write_block(lba, &image, false).unwrap();
        }
        let mut chain = Vec::new();
        for id in ag.by_lba.leaves_inorder() {
            chain.push((ag.by_lba.nodes[id].lba.unwrap(), ag.by_lba.nodes[id].next));
        }
        assert!(chain.windows(2).all(|w| w[0].1 == w[1].0), "цепочка листьев");
        let mut loaded = Allocator::load(dev, sb).unwrap().ags.list.remove(0);
        assert_eq!(extents(&loaded), extents(ag));
        assert_eq!(groups(&loaded), groups(ag));
        assert_eq!(loaded.free_blocks(), ag.free_blocks());
        assert!(loaded.flush_images().unwrap().is_empty(), "загруженное уже на месте");
        loaded
    }

    /// Свободное место как множество блоков: каждый блок принадлежит
    /// дереву, файлам или узлам деревьев — и только кому-то одному.
    #[test]
    fn random_allocations_match_a_block_map() {
        let blocks = 40_000;
        let sb = sb(blocks);
        let mut dev = MemDevice::new(blocks + BASE);
        let mut ag = AgAlloc::new_with_free(0, BASE, BASE + blocks, alloc::vec![(BASE + 1, blocks - 1)]);
        let mut held: Vec<(u64, u64)> = Vec::new();
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut deepest = 0;
        // Счётчики групп: у занятых прогонов, с тем же ростом и убылью.
        let mut counts: BTreeMap<u64, u64> = BTreeMap::new();
        let mut most = 0;
        for step in 0..60_000u32 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // Первая половина — рост, вторая — убыль: деревья и растут
            // до нескольких листьев, и сворачиваются.
            let grow = if step < 30_000 { x % 3 != 0 } else { x % 3 == 0 };
            if grow {
                // Каждое второе — в середине отрезка: дыр должно хватить
                // на несколько листьев.
                let n = 1 + (x >> 8) % 3;
                if x & 8 == 0 {
                    let at = BASE + 1 + (x >> 20) % (blocks - 4);
                    if ag.take(at, n).is_ok() {
                        held.push((at, n));
                    }
                } else {
                    held.extend(ag.alloc_raw(n).map(|l| (l, n)));
                }
            } else if !held.is_empty() {
                let (lba, n) = held.swap_remove((x >> 16) as usize % held.len());
                ag.free_extent(lba, n);
                if counts.remove(&lba).is_some() {
                    ag.set_group(lba, None);
                }
            }
            if let Some(&(lba, _)) = held.get((x >> 24) as usize % held.len().max(1)) {
                let live = 1 + (x >> 40) % 900;
                counts.insert(lba, live);
                ag.set_group(lba, Some(live));
            }
            most = most.max(ag.groups.live());
            deepest = deepest.max(ag.by_lba.root.map_or(0, |r| ag.by_lba.nodes[r].level));
            // И частые образы, и редкие: граница верна при любом числе правок.
            if step % 997 == 0 || (step % 4096 < 32 && step % 3 == 0) || step + 1 == 60_000 {
                ag = reload(&mut dev, &sb, &mut ag);
                assert_eq!(groups(&ag), counts);
                let mut map: BTreeMap<u64, u64> = extents(&ag).into_iter().collect();
                let nodes = [&ag.by_lba, &ag.by_size, &ag.groups].into_iter().flat_map(|t| t.reachable().into_iter().map(|n| (t.nodes[n].lba.unwrap(), 1)));
                for (lba, n) in nodes.chain(held.iter().copied()).chain([(BASE, 1)]) {
                    assert!(map.insert(lba, n).is_none(), "блок {lba} у двух владельцев");
                }
                let mut at = BASE;
                for (lba, n) in map {
                    assert_eq!(lba, at, "шаг {step}: дыра или перекрытие");
                    at = lba + n;
                }
                assert_eq!(at, BASE + blocks);
            }
        }
        assert!(deepest >= 1, "деревья не расщеплялись");
        assert!(most > 4 && counts.len() < 252, "счётчики не росли и не убывали: {most} узлов, {}", counts.len());
    }

    /// Больше `AGT_INT_MAX` листьев: третий уровень живёт и грузится.
    #[test]
    fn a_three_level_tree_survives_a_reload() {
        let blocks = 120_000;
        let sb = sb(blocks);
        let mut dev = MemDevice::new(blocks + BASE);
        let mut ag = AgAlloc::new_with_free(0, BASE, BASE + blocks, alloc::vec![(BASE + 1, blocks - 1)]);
        let got = ag.alloc_raw(100_000).unwrap();
        for i in 0..50_000 {
            ag.free_extent(got + i * 2, 1);
        }
        assert_eq!(ag.by_lba.nodes[ag.by_lba.root.unwrap()].level, 2);
        let mut ag = reload(&mut dev, &sb, &mut ag);
        for i in 0..50_000 {
            ag.free_extent(got + i * 2 + 1, 1);
        }
        let ag = reload(&mut dev, &sb, &mut ag);
        assert!(ag.free_extents() < 200, "{}", ag.free_extents());
    }

    /// Граница образов держит и checkpoint, который сам освобождает сотни
    /// прогонов: так кончается удаление раздробленного файла. Прогоны —
    /// вразброс, подряд, со слиянием соседей с обеих сторон; группы
    /// теряют счётчики.
    #[test]
    fn the_bound_holds_for_any_batch_of_freed_runs() {
        // Ближайшие к границе случаи: малые пачки в больших деревьях и все.
        let mut tightest = [(0, 1); 2];
        for seed in 1..=90u64 {
            let large = seed % 10 == 0;
            let blocks = if large { 240_000 } else { 60_000 };
            let sb = sb(blocks);
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut rnd = |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 11) % n
            };
            // Занятые прогоны через один-три свободных блока.
            let (mut segs, mut runs, mut at) = (Vec::new(), Vec::new(), BASE + 1);
            let spread = 1 + rnd(40);
            while at + 60 < BASE + blocks {
                let (free, used) = (1 + rnd(3), 1 + rnd(spread));
                segs.push((at, free));
                runs.push((at + free, used));
                at += free + used;
            }
            segs.push((at, BASE + blocks - at));
            let mut dev = MemDevice::new(blocks + BASE);
            let mut ag = AgAlloc::new_with_free(0, BASE, BASE + blocks, segs);
            // Без записей о группах: каждая гибнет целиком, и её образов нет.
            let whole = seed % 20 < 5;
            for (lba, _) in runs.iter().step_by(1 + rnd(4) as usize).filter(|_| !whole) {
                ag.set_group(*lba, Some(1 + rnd(900)));
            }
            ag = reload(&mut dev, &sb, &mut ag);
            for _ in 0..6 {
                let batch = [1, 2, 5, 20, 80, 300, 900][rnd(if large { 4 } else { 7 }) as usize].min(runs.len());
                let row = rnd(3) == 0;
                let from = rnd((runs.len() - batch) as u64 + 1) as usize;
                for _ in 0..batch {
                    let i = if row { from } else { rnd(runs.len() as u64) as usize };
                    let (lba, n) = runs.remove(i);
                    if ag.groups.get(lba).is_some() {
                        ag.set_group(lba, None);
                    }
                    ag.held.push((lba, n));
                }
                for _ in 0..rnd(4) {
                    runs.extend(ag.alloc_raw(1).map(|lba| (lba, 1)));
                }
                // Обещанное: экстенты потеряют страницы, когда ждущее ляжет.
                // Группа гибнет (заголовок и страницы — порознь) или живёт.
                let owed = [0, 0, 1, 3, 60, 200][rnd(if large { 5 } else { 6 }) as usize].min(runs.len());
                ag.owed = owed;
                let bound = ag.image_bound(0);
                ag.owed = 0;
                for _ in 0..owed {
                    let (lba, n) = runs.remove(rnd(runs.len() as u64) as usize);
                    match n {
                        1 => ag.held.push((lba, 1)),
                        2 if whole => ag.held.push((lba, 2)),
                        2 => {
                            ag.set_group(lba, Some(1 + rnd(900)));
                            ag.held.push((lba + 1, 1));
                        }
                        _ => {
                            if ag.groups.get(lba).is_some() {
                                ag.set_group(lba, None);
                            }
                            ag.held.extend([(lba, 1), (lba + 2, n - 2)]);
                        }
                    }
                }
                let mut trial = Vec::new();
                core::mem::swap(&mut trial, &mut ag.held);
                for &(lba, n) in &trial {
                    ag.free_extent(lba, n);
                }
                let need = ag.flush_images().unwrap().len() as u64;
                assert!(need <= bound, "seed {seed}: {need} образов, граница {bound}, освобождено {batch}");
                let near = &mut tightest[usize::from(large)];
                if need * near.1 > near.0 * bound {
                    *near = (need, bound);
                }
            }
        }
        std::println!("ближе всего к границе: {tightest:?}");
    }

    /// Отменённая операция разделила полные листья: записи прежние, а узлов
    /// больше. Блоки под них — в запасе, образы — в границе.
    #[test]
    fn an_undone_split_still_needs_its_blocks() {
        let segs = (0..AGT_LEAF_MAX as u64).map(|i| (BASE + 1 + 8 * i, 5)).collect();
        let mut dev = MemDevice::new(20_000);
        let mut ag = reload(&mut dev, &sb(10_000), &mut AgAlloc::new_with_free(0, BASE, BASE + 10_000, segs));
        // Блоки самих деревьев взяты отсюда же: вернуть до полного листа.
        let mut at = BASE + 1 + 8 * AGT_LEAF_MAX as u64;
        while ag.extents < AGT_LEAF_MAX {
            ag.insert_both(at, 5);
            at += 8;
        }
        ag.flush_images().unwrap();
        assert_eq!((ag.extents, ag.reserve()), (AGT_LEAF_MAX, AG_RESERVE_BLOCKS));
        let mut alloc = allocator(ag);
        let before = extents(&alloc.ags[0]);
        alloc.begin();
        let (lba, _) = before[100];
        alloc.ags[0].take(lba + 2, 1).unwrap();
        alloc.undo(|a| a.free_run(lba + 2, 1));
        let ag = &mut alloc.ags[0];
        assert_eq!((extents(ag), ag.touched), (before, 0));
        let fresh = ag.by_lba.fresh + ag.by_size.fresh;
        assert!(fresh >= 2, "листья не разделились");
        assert!(ag.reserve() >= AG_RESERVE_BLOCKS + fresh as u64);
        let bound = ag.image_bound(0);
        let need = ag.flush_images().unwrap().len() as u64;
        assert!(need > 2 && need <= bound, "{need} образов, граница {bound}");
    }

    /// Место из одиночных блоков: заголовок и страницы порознь, запас
    /// деревьев не тронут, отказ ничего не занимает.
    #[test]
    fn scattered_room_goes_to_one_group_but_for_the_reserve() {
        let segs = (0..300).map(|i| (BASE + 1 + 3 * i, 1 + u64::from(i % 10 == 0))).collect();
        let mut alloc = allocator(AgAlloc::new_with_free(0, BASE, BASE + 1000, segs));
        let all = alloc.free_blocks();
        assert!(matches!(alloc.alloc_upto(&Place::Near(BASE), 17, 100, 0), Err(HlfsError::NoSpace)));
        let (header, runs) = alloc.alloc_apart(50, 126, 0).unwrap();
        assert_eq!(runs.iter().map(|r| r.1).sum::<u64>(), 50);
        assert!(runs.windows(2).all(|w| w[0].0 + w[0].1 < w[1].0), "по порядку и порознь: {runs:?}");
        assert!(runs.iter().all(|&(lba, n)| !(lba..lba + n).contains(&header)));
        assert!(runs.iter().all(|r| r.1 == 2), "сперва длинные: {runs:?}");
        assert_eq!(alloc.alloc_apart(200, 7, 0).unwrap().1.len(), 7);
        while alloc.alloc_apart(40, 126, 0).is_ok() {}
        let left = alloc.free_blocks();
        assert!(left < all && left >= AG_RESERVE_BLOCKS && alloc.data_blocks() <= 1, "{left}");
        assert!(alloc.alloc_apart(1, 1, 0).is_err() && alloc.free_blocks() == left);
    }

    /// Свободное место в крошках на весь гигабайтный AG, и столько же групп
    /// с потерями: сколько образов нужно checkpoint после одной операции.
    #[test]
    fn one_operation_on_shredded_space_fits_the_smallest_log() {
        let blocks = ag_default_blocks();
        let segs = (0..blocks / 8).map(|i| (BASE + 8 * i + 1, 1 + i % 2)).collect();
        let mut ag = AgAlloc::new_with_free(0, BASE, BASE + blocks, segs);
        for i in 0..blocks / 8 {
            ag.set_group(BASE + 8 * i + 4, Some(1));
        }
        ag.flush_images().unwrap();
        // Перезапись страницы: новая группа, у прежней — страница и заголовок.
        ag.alloc_raw(2).unwrap();
        ag.set_group(BASE + 8 * 77 + 4, None);
        ag.held.extend([(BASE + 8 * 77 + 4, 1), (BASE + 8 * 78 - 2, 1)]);
        let bound = ag.image_bound(0);
        for (lba, n) in core::mem::take(&mut ag.held) {
            ag.free_extent(lba, n);
        }
        let need = ag.flush_images().unwrap().len();
        std::println!("bound {bound}, needed {need}, nodes {} + {} + {}", ag.by_lba.live(), ag.by_size.live(), ag.groups.live());
        assert!(need as u64 <= bound);
        // Второй AG, головы, узлы карты и таблицы — ещё столько же.
        assert!(2 * bound < JOURNAL_MIN_BLOCKS, "{bound}");
    }

    #[test]
    fn a_double_free_stops_the_images() {
        for (lba, n) in [(BASE + 10, 1), (BASE + 5, 10), (BASE + 3, 4)] {
            let mut ag = AgAlloc::new_with_free(0, BASE, BASE + 100, alloc::vec![(BASE + 5, 20), (BASE + 40, 60)]);
            ag.free_extent(lba, n);
            assert!(ag.flush_images().is_err(), "{lba}+{n}");
        }
    }
}
