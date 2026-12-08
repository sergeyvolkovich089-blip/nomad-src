//! Аллокатор свободного места (§4.8, M2). В каждой AG два B+tree:
//! по LBA (магия HLAL, слияние соседей) и по (размер, LBA) (магия HLAS,
//! best-fit). Деревья живут в памяти целиком, на диск сериализуются
//! только изменённые узлы; корни — в заголовке HLA1. Блоки под растущие
//! узлы берутся из того же свободного места AG и меняются в одной
//! транзакции с выделением (инвариант I4).
//!
//! Политика размещения (§4.8): голова — в AG родительского каталога,
//! данные — рядом с предыдущим экстентом (AG по подсказке); best-fit
//! по размеру минимизирует фрагментацию. Отложенное выделение (кеш,
//! 5 с, окно кратно cluster_cap) — слой бэкенда/M6: ядро выделяет при
//! фиксации записи.

use crate::block::BlockDevice;
use crate::consts::*;
use crate::err::{HlfsError, HlfsResult};
use crate::format::agtree::{key_of, AgTreeNode, SortMode};
use crate::format::superblock::ag_header::AgHeader;
use crate::format::superblock::Superblock;
use alloc::vec::Vec;

type NodeId = usize;

// ---- B+tree в памяти -----------------------------------------------------------

struct NodeData {
    leaf: bool,
    level: u32,
    /// LBA узла на диске; None — новый (назначается при сериализации).
    lba: Option<u64>,
    dirty: bool,
    /// Лист: (lba, len) свободного отрезка.
    leaf_recs: Vec<(u64, u64)>,
    /// Внутренний: (первый ключ поддерева, потомок).
    kids: Vec<((u64, u64), NodeId)>,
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
    dropped: Vec<Option<u64>>,
}

impl Tree {
    fn empty(mode: SortMode) -> Tree {
        Tree { mode, nodes: Vec::new(), root: None, dropped: Vec::new() }
    }

    #[inline]
    fn key(&self, lba: u64, len: u64) -> (u64, u64) {
        key_of(self.mode, lba, len)
    }

    fn cap(leaf: bool) -> usize {
        if leaf { AGT_LEAF_MAX } else { AGT_INT_MAX }
    }

    fn push(&mut self, n: NodeData) -> NodeId {
        self.nodes.push(n);
        self.nodes.len() - 1
    }

    /// Ищет лист по ключу; путь — внутренние узлы от корня к родителю.
    fn leaf_for(&self, key: (u64, u64)) -> (Vec<NodeId>, NodeId) {
        let mut path = Vec::new();
        let mut cur = self.root.expect("leaf_for: пустое дерево");
        loop {
            if self.nodes[cur].leaf {
                return (path, cur);
            }
            let kids = &self.nodes[cur].kids;
            let mut next = kids[kids.len() - 1].1;
            for &(k, child) in kids {
                if key < k {
                    next = child;
                    break;
                }
            }
            path.push(cur);
            cur = next;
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
        self.root?;
        let (path, leaf) = self.leaf_for(key);
        let mode = self.mode;
        let idx = self.nodes[leaf]
            .leaf_recs
            .partition_point(|&(l, n)| key_of(mode, l, n) < key);
        if idx < self.nodes[leaf].leaf_recs.len() {
            return Some(self.nodes[leaf].leaf_recs[idx]);
        }
        for &parent in path.iter().rev() {
            // Каким потомком шли вниз — тем же правилом спуска.
            let kids = &self.nodes[parent].kids;
            let mut child = kids[kids.len() - 1].1;
            for &(k, c) in kids {
                if key < k {
                    child = c;
                    break;
                }
            }
            let Some(pos) = kids.iter().position(|&(_, c)| c == child) else {
                return None;
            };
            if pos + 1 < kids.len() {
                return Some(self.first_record_of(kids[pos + 1].1));
            }
        }
        None
    }

    /// Последний элемент с ключом < key — симметричный спуск (план
    /// №13): предшественник для слияния соседей при освобождении.
    fn pred(&self, key: (u64, u64)) -> Option<(u64, u64)> {
        self.root?;
        let (path, leaf) = self.leaf_for(key);
        let mode = self.mode;
        let idx = self.nodes[leaf]
            .leaf_recs
            .partition_point(|&(l, n)| key_of(mode, l, n) < key);
        if idx > 0 {
            return Some(self.nodes[leaf].leaf_recs[idx - 1]);
        }
        for &parent in path.iter().rev() {
            let kids = &self.nodes[parent].kids;
            let mut child = kids[kids.len() - 1].1;
            for &(k, c) in kids {
                if key < k {
                    child = c;
                    break;
                }
            }
            let Some(pos) = kids.iter().position(|&(_, c)| c == child) else {
                return None;
            };
            if pos > 0 {
                return Some(self.last_record_of(kids[pos - 1].1));
            }
        }
        None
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

    /// Обход по порядку с ранним выходом (план №13): коллбэк
    /// возвращает true — обход останавливается. Замена materialization
    /// всего дерева в Vec на каждом выровненном выделении.
    fn for_each_until(&self, f: &mut dyn FnMut(u64, u64) -> bool) {
        if let Some(r) = self.root {
            self.walk_until(r, f);
        }
    }

    fn walk_until(&self, id: NodeId, f: &mut dyn FnMut(u64, u64) -> bool) -> bool {
        let n = &self.nodes[id];
        if n.leaf {
            for &(l, len) in &n.leaf_recs {
                if f(l, len) {
                    return true;
                }
            }
            return false;
        }
        for &(_, c) in &n.kids {
            if self.walk_until(c, f) {
                return true;
            }
        }
        false
    }

    /// Первый ключ поддерева.
    fn first_key_of(&self, id: NodeId) -> (u64, u64) {
        let mut cur = id;
        while !self.nodes[cur].leaf {
            cur = self.nodes[cur].kids[0].1;
        }
        let r = self.nodes[cur].leaf_recs[0];
        self.key(r.0, r.1)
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
                    leaf_recs: alloc::vec![(lba, len)],
                    kids: Vec::new(),
                });
                self.root = Some(id);
            }
            Some(r) => {
                if let Ins::Split { sep, right } = self.insert_rec(r, key, lba, len) {
                    // Новый корень над расщепившимся.
                    let left_first = self.first_key_of(r);
                    let root = self.push(NodeData {
                        leaf: false,
                        level: self.nodes[r].level + 1,
                        lba: None,
                        dirty: true,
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
        let kids = &self.nodes[id].kids;
        let mut child = kids[kids.len() - 1].1;
        for &(k, c) in kids {
            if key < k {
                child = c;
                break;
            }
        }
        match self.insert_rec(child, key, lba, len) {
            Ins::Ok => Ins::Ok,
            Ins::Split { sep, right } => self.absorb(id, sep, right),
        }
    }

    /// Вставить расщепление в родителя; при переполнении — расщепить его.
    fn absorb(&mut self, id: NodeId, sep: (u64, u64), right: NodeId) -> Ins {
        let node = &mut self.nodes[id];
        let idx = node.kids.partition_point(|&(k, _)| k < sep);
        node.kids.insert(idx, (sep, right));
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
            leaf_recs: Vec::new(),
            kids: right_kids,
        });
        Ins::Split { sep, right }
    }

    /// Удаление записи по ключу.
    fn remove(&mut self, key: (u64, u64)) -> Option<(u64, u64)> {
        let (path, leaf_id) = self.leaf_for(key);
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
        if self.nodes[leaf_id].leaf_recs.is_empty() && !path.is_empty() {
            self.detach(path, leaf_id);
        } else if self.nodes[leaf_id].leaf_recs.is_empty() && path.is_empty() {
            // Опустел корень-лист.
            self.dropped.push(self.nodes[leaf_id].lba);
            self.root = None;
        } else {
            self.collapse_root();
        }
        Some(rec)
    }

    /// Отцепить опустевший лист; пустеющие внутренние узлы — тоже.
    fn detach(&mut self, mut path: Vec<NodeId>, mut gone: NodeId) {
        self.dropped.push(self.nodes[gone].lba);
        while let Some(parent) = path.pop() {
            self.nodes[parent].kids.retain(|&(_, c)| c != gone);
            self.nodes[parent].dirty = true;
            if self.nodes[parent].kids.is_empty() {
                self.dropped.push(self.nodes[parent].lba);
                gone = parent;
            } else {
                break;
            }
        }
        self.collapse_root();
    }

    /// Корень-внутренний с одним потомком сворачивается до потомка.
    fn collapse_root(&mut self) {
        loop {
            let Some(r) = self.root else { return };
            if self.nodes[r].leaf {
                if self.nodes[r].leaf_recs.is_empty() {
                    self.dropped.push(self.nodes[r].lba);
                    self.root = None;
                }
                return;
            }
            if self.nodes[r].kids.len() == 1 {
                let child = self.nodes[r].kids[0].1;
                self.dropped.push(self.nodes[r].lba);
                self.root = Some(child);
            } else {
                return;
            }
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
        let leaves = self.leaves_inorder();
        let mut next_of: Vec<(NodeId, u64)> = Vec::new(); // (узел, next_lba)
        for w in leaves.windows(2) {
            let nl = self.nodes[w[1]].lba;
            next_of.push((w[0], nl.unwrap_or(0)));
        }
        if let Some(&last) = leaves.last() {
            next_of.push((last, 0));
        }
        for nid in self.reachable() {
            let n = &self.nodes[nid];
            if !n.dirty || n.lba.is_none() {
                continue;
            }
            let lba = n.lba.unwrap();
            let next = if n.leaf {
                next_of.iter().find(|&&(node, _)| node == nid).map(|&(_, nx)| nx).unwrap_or(0)
            } else {
                0
            };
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
                next_lba: next,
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

/// Одна группа выделения: два дерева + границы.
pub struct AgAlloc {
    pub index: u32,
    /// LBA заголовка AG.
    pub base: u64,
    /// Первый LBA за AG (эксклюзивно).
    pub end: u64,
    by_lba: Tree,
    by_size: Tree,
    header_dirty: bool,
}

impl AgAlloc {
    fn new(index: u32, base: u64, end: u64) -> AgAlloc {
        AgAlloc {
            index,
            base,
            end,
            by_lba: Tree::empty(SortMode::ByLba),
            by_size: Tree::empty(SortMode::BySize),
            header_dirty: false,
        }
    }

    pub fn contains(&self, lba: u64) -> bool {
        lba >= self.base && lba < self.end
    }

    /// Свободные блоки в AG.
    pub fn free_blocks(&self) -> u64 {
        let mut v = Vec::new();
        self.by_lba.inorder(&mut v);
        v.iter().map(|&(_, len)| len).sum()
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
        let mut v = Vec::new();
        self.by_lba.inorder(&mut v);
        v.len() as u64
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

    /// Best-fit с выравниванием старта по `align` (полные головы — 16).
    /// План №13: обход по порядку (len, lba) с ранним выходом — без
    /// materialization всего дерева в Vec; условие «выровненный старт
    /// умещается» не монотонно по ключу, так что первый подходящий
    /// ищется сканом с остановкой.
    fn alloc_aligned(&mut self, n: u64, align: u64) -> HlfsResult<u64> {
        let aligned = |lba: u64| lba.div_ceil(align) * align;
        let mut hit: Option<(u64, u64, u64)> = None; // (lba, len, start)
        self.by_size.for_each_until(&mut |lba, len| {
            if len >= n {
                let start = aligned(lba);
                if start + n <= lba + len {
                    hit = Some((lba, len, start));
                    return true;
                }
            }
            false
        });
        if let Some((lba, len, start)) = hit {
            self.take_from(lba, len, start, n);
            return Ok(start);
        }
        // Запасной вариант: отрезок, из которого выравнивание выкраивается
        // вместе с n (головной остаток вернётся в свободные).
        let mut hit: Option<(u64, u64, u64)> = None;
        self.by_size.for_each_until(&mut |lba, len| {
            if len >= n + align - 1 {
                hit = Some((lba, len, aligned(lba)));
                return true;
            }
            false
        });
        if let Some((lba, len, start)) = hit {
            self.take_from(lba, len, start, n);
            return Ok(start);
        }
        Err(HlfsError::NoSpace)
    }

    /// Выделить [start, start+n) из (lba, len); остатки вернуть.
    fn take_from(&mut self, lba: u64, len: u64, start: u64, n: u64) {
        self.by_size.remove((len, lba));
        self.by_lba.remove((lba, 0));
        if start > lba {
            self.insert_both(lba, start - lba);
        }
        if start + n < lba + len {
            self.insert_both(start + n, lba + len - start - n);
        }
        self.header_dirty = true;
    }

    fn insert_both(&mut self, lba: u64, len: u64) {
        self.by_lba.insert(lba, len);
        self.by_size.insert(lba, len);
        self.header_dirty = true;
    }

    /// Освобождение со слиянием соседей (§4.8) — план №13: соседи
    /// спуском (наследник/предшественник по lba), не полным сканом.
    fn free_extent(&mut self, lba: u64, len: u64) {
        if len == 0 {
            return;
        }
        let mut start = lba;
        let mut total = len;
        // Правый сосед начинается ровно в lba+len: первый ≥ (lba+len, 0).
        if let Some((rl, rlen)) = self.by_lba.lower_bound((lba + len, 0)) {
            if rl == lba + len {
                self.by_lba.remove((rl, 0));
                self.by_size.remove((rlen, rl));
                total += rlen;
            }
        }
        // Левый сосед заканчивается ровно в lba: предшественник по lba.
        if let Some((pl, plen)) = self.by_lba.pred((lba, 0)) {
            if pl + plen == lba {
                self.by_lba.remove((pl, 0));
                self.by_size.remove((plen, pl));
                start = pl;
                total += plen;
            }
        }
        self.insert_both(start, total);
    }

    /// Образы изменённых блоков AG (грязные узлы + заголовок HLA1).
    fn flush_images(&mut self) -> HlfsResult<Vec<(u64, [u8; BLK])>> {
        // 1. Блоки отцеплённых узлов возвращаются в свободные.
        let mut dropped: Vec<Option<u64>> = core::mem::take(&mut self.by_lba.dropped);
        dropped.extend(core::mem::take(&mut self.by_size.dropped));
        for d in dropped.into_iter().flatten() {
            self.free_extent(d, 1);
        }
        // 2. Назначение LBA новым узлам (из того же AG; возможны каскады).
        let mut guard = 0usize;
        loop {
            let news_l: Vec<NodeId> = self
                .by_lba
                .reachable()
                .into_iter()
                .filter(|&n| self.by_lba.nodes[n].lba.is_none())
                .collect();
            let news_s: Vec<NodeId> = self
                .by_size
                .reachable()
                .into_iter()
                .filter(|&n| self.by_size.nodes[n].lba.is_none())
                .collect();
            if news_l.is_empty() && news_s.is_empty() {
                break;
            }
            guard += 1;
            if guard > AGT_ASSIGN_GUARD {
                return Err(HlfsError::Inval("AG: каскад назначения LBA узлов".into()));
            }
            for nid in news_l {
                let lba = self.alloc_raw(1)?;
                self.by_lba.nodes[nid].lba = Some(lba);
                self.by_lba.nodes[nid].dirty = true;
            }
            for nid in news_s {
                let lba = self.alloc_raw(1)?;
                self.by_size.nodes[nid].lba = Some(lba);
                self.by_size.nodes[nid].dirty = true;
            }
        }
        // 3. Заголовок AG при изменении корней.
        let mut images = Vec::new();
        if self.header_dirty {
            let hdr = AgHeader {
                ag_index: self.index,
                ag_base: self.base,
                free_root: self.by_lba.root.and_then(|r| self.by_lba.nodes[r].lba).unwrap_or(0),
                free_size_root: self.by_size.root.and_then(|r| self.by_size.nodes[r].lba).unwrap_or(0),
                refcount_root: 0,
            };
            let mut buf = [0u8; BLK];
            hdr.pack_into(&mut buf);
            images.push((self.base, buf));
        }
        // 4. Грязные узлы.
        images.extend(self.by_lba.pack_dirty(self.index));
        images.extend(self.by_size.pack_dirty(self.index));
        self.header_dirty = false;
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
        leaf_recs: node.leaf_recs.clone(),
        kids: Vec::new(),
    });
    if node.leaf {
        for &(lba, len) in &node.leaf_recs {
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
        if c.leaf != !node.leaf || (c.leaf && node.level != 1) {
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

/// Аллокатор тома: набор AG.
pub struct Allocator {
    pub ags: Vec<AgAlloc>,
}

impl Allocator {
    /// Загрузка при монтировании (§8.3: проверка корней аллокатора).
    pub fn load<D: BlockDevice>(dev: &mut D, sb: &Superblock) -> HlfsResult<Allocator> {
        let mut ags = Vec::new();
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
            ag.header_dirty = false;
            ags.push(ag);
        }
        Ok(Allocator { ags })
    }

    /// Пустой аллокатор (mkfs наполняет AG вручную).
    pub fn empty() -> Allocator {
        Allocator { ags: Vec::new() }
    }

    /// Образ M0 (нет деревьев ни в одной AG) — записи нет.
    pub fn is_legacy(&self) -> bool {
        self.ags.is_empty()
            || !self.ags.iter().any(|a| a.by_lba_root_set() || a.by_size_root_set())
    }

    pub fn free_blocks(&self) -> u64 {
        self.ags.iter().map(|a| a.free_blocks()).sum()
    }

    pub fn total_blocks(&self) -> u64 {
        self.ags.iter().map(|a| a.end - a.base).sum()
    }

    /// Число свободных отрезков (фрагментация).
    pub fn free_extent_count(&self) -> u64 {
        self.ags.iter().map(|a| a.free_extents()).sum()
    }

    fn ag_for(&self, hint: u64, n: u64) -> HlfsResult<usize> {
        if let Some(i) = self.ags.iter().position(|a| a.contains(hint)) {
            if self.ags[i].free_blocks() >= n {
                return Ok(i);
            }
        }
        self.ags
            .iter()
            .position(|a| a.free_blocks() >= n)
            .ok_or(HlfsError::NoSpace)
    }

    fn ensure_not_legacy(&self) -> HlfsResult<()> {
        if self.is_legacy() {
            return Err(HlfsError::Inval(
                "образ без деревьев аллокатора (M0): перезапустите mkfs".into(),
            ));
        }
        Ok(())
    }

    /// Выделить n блоков (best-fit) по правилам размещения.
    pub fn alloc(&mut self, place: &Place, n: u64) -> HlfsResult<u64> {
        self.ensure_not_legacy()?;
        let i = self.ag_for(place.hint(), n)?;
        self.ags[i].alloc_raw(n)
    }

    /// Полная голова: 1 блок, выровнен по 16 (§4.3, младшие биты — слот).
    pub fn alloc_head(&mut self, parent_lba: u64) -> HlfsResult<u64> {
        self.ensure_not_legacy()?;
        let i = self.ag_for(parent_lba, 1)?;
        self.ags[i].alloc_aligned(1, 16)
    }

    /// Прогон для группы HLG1: заголовок + payload подряд (§4.4:
    /// payload_lba = lba заголовка + 1).
    pub fn alloc_run(&mut self, place: &Place, n: u64) -> HlfsResult<u64> {
        self.ensure_not_legacy()?;
        let i = self.ag_for(place.hint(), n)?;
        self.ags[i].alloc_raw(n)
    }

    /// Освободить [lba, lba+len) со слиянием соседей.
    pub fn free_run(&mut self, lba: u64, len: u64) {
        if len == 0 {
            return;
        }
        if let Some(ag) = self.ags.iter_mut().find(|a| a.contains(lba)) {
            ag.free_extent(lba, len);
        }
    }

    /// Образы изменённых блоков аллокатора для транзакции (I4).
    pub fn take_images(&mut self) -> HlfsResult<Vec<(u64, [u8; BLK])>> {
        let mut out = Vec::new();
        for ag in self.ags.iter_mut() {
            out.extend(ag.flush_images()?);
        }
        Ok(out)
    }
}

impl AgAlloc {
    fn by_lba_root_set(&self) -> bool {
        self.by_lba.root.is_some()
    }
    fn by_size_root_set(&self) -> bool {
        self.by_size.root.is_some()
    }
}
