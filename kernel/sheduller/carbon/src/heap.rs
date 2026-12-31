//! Индексированная бинарная куча с обратной картой `id -> позиция`.
//!
//! Порт из прототипа SUTURE без изменений семантики: push/pop/remove/
//! update за O(log n), peek за O(1); память берётся один раз, при
//! создании, — пригодно для вызова из тика/ISR.
//!
//! Ключ — любой `Copy + Ord` (L0 использует точный составной ключ из
//! двух i64, см. [`crate::key`]); упаковка в u64 нужна только для L1.

use alloc::boxed::Box;

/// Куча с обратной картой `id -> позиция`: `item` — данные, `pos[id]` —
/// где сидит `id` (или [`crate::NONE`]).
pub struct Heap<K: Copy + Ord, const N: usize> {
    /// In the heap, not inside: a CPU's state is built by value and moved,
    /// and three of these would take the boot stack.
    item: Box<[(K, crate::Tid); N]>,
    pos: [u16; N],
    len: usize,
}
impl<K: Copy + Ord + Default, const N: usize> Heap<K, N> {
    pub fn new() -> Self {
        Self {
            item: crate::boxed_array((K::default(), crate::NONE)),
            pos: [crate::NONE; N],
            len: 0,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Минимальная запись без извлечения.
    #[inline]
    pub fn peek(&self) -> Option<(K, crate::Tid)> {
        if self.len == 0 {
            None
        } else {
            Some(self.item[0])
        }
    }

    /// The minimum with `skip` left out.
    #[inline]
    pub fn peek_except(&self, skip: crate::Tid) -> Option<(K, crate::Tid)> {
        let top = self.peek()?;
        if top.1 != skip {
            return Some(top);
        }
        // The next one is a child of the root.
        let below = &self.item[1..self.len.min(3)];
        below.iter().copied().min_by_key(|e| e.0)
    }

    /// Changes every key by `f`, which must keep their order.
    pub fn shift(&mut self, f: impl Fn(K) -> K) {
        for e in &mut self.item[..self.len] {
            e.0 = f(e.0);
        }
    }

    #[inline]
    pub fn contains(&self, id: crate::Tid) -> bool {
        self.pos[id as usize] != crate::NONE
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.item.swap(a, b);
        self.pos[self.item[a].1 as usize] = a as u16;
        self.pos[self.item[b].1 as usize] = b as u16;
    }

    fn up(&mut self, mut i: usize) {
        while i > 0 {
            let p = (i - 1) / 2;
            if self.item[i].0 < self.item[p].0 {
                self.swap(i, p);
                i = p;
            } else {
                break;
            }
        }
    }

    fn down(&mut self, mut i: usize) {
        loop {
            let (l, r) = (2 * i + 1, 2 * i + 2);
            let mut m = i;
            if l < self.len && self.item[l].0 < self.item[m].0 {
                m = l;
            }
            if r < self.len && self.item[r].0 < self.item[m].0 {
                m = r;
            }
            if m == i {
                break;
            }
            self.swap(i, m);
            i = m;
        }
    }

    /// Добавить `id` с ключом `k`. `false` — переполнение или уже внутри.
    pub fn push(&mut self, k: K, id: crate::Tid) -> bool {
        if self.len >= N || self.pos[id as usize] != crate::NONE {
            return false;
        }
        self.item[self.len] = (k, id);
        self.pos[id as usize] = self.len as u16;
        self.len += 1;
        self.up(self.len - 1);
        true
    }

    /// Извлечь минимум. `None` — пусто.
    pub fn pop(&mut self) -> Option<(K, crate::Tid)> {
        if self.len == 0 {
            return None;
        }
        let top = self.item[0];
        self.pos[top.1 as usize] = crate::NONE;
        self.len -= 1;
        if self.len > 0 {
            self.item[0] = self.item[self.len];
            self.pos[self.item[0].1 as usize] = 0;
            self.down(0);
        }
        Some(top)
    }

    /// Убрать `id` из кучи, где бы он ни сидел. `false` — не было.
    pub fn remove(&mut self, id: crate::Tid) -> bool {
        let p = self.pos[id as usize];
        if p == crate::NONE {
            return false;
        }
        let i = p as usize;
        let old = self.item[i].0;
        self.pos[id as usize] = crate::NONE;
        self.len -= 1;
        if i != self.len {
            self.item[i] = self.item[self.len];
            self.pos[self.item[i].1 as usize] = i as u16;
            // направление просеивания зависит от того, стал ключ меньше или больше
            if self.item[i].0 < old {
                self.up(i);
            } else {
                self.down(i);
            }
        }
        true
    }

    /// Пережать ключ `id` (decrease/increase-key). `false` — не в куче.
    pub fn update(&mut self, id: crate::Tid, k: K) -> bool {
        let p = self.pos[id as usize];
        if p == crate::NONE {
            return false;
        }
        let i = p as usize;
        let old = self.item[i].0;
        self.item[i].0 = k;
        if k < old {
            self.up(i);
        } else {
            self.down(i);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn heap() -> Heap<u64, 16> {
        Heap::new()
    }

    #[test]
    fn push_pop_sorted() {
        let mut h = heap();
        for (k, id) in [(5u64, 1u16), (3, 2), (9, 3), (1, 4), (7, 5)] {
            assert!(h.push(k, id));
        }
        assert_eq!(h.len(), 5);
        let mut out = Vec::new();
        while let Some((k, _)) = h.pop() {
            out.push(k);
        }
        assert_eq!(out, vec![1, 3, 5, 7, 9]);
        assert!(h.is_empty());
    }

    #[test]
    fn update_moves_both_directions() {
        let mut h = heap();
        for (k, id) in [(10u64, 1u16), (20, 2), (30, 3)] {
            h.push(k, id);
        }
        assert!(h.update(3, 5)); // уменьшили — всплыл
        assert_eq!(h.peek().map(|(k, id)| (k, id)), Some((5, 3)));
        assert!(h.update(3, 25)); // увеличили — утонул
        assert_eq!(h.peek().map(|(k, id)| (k, id)), Some((10, 1)));
    }

    #[test]
    fn remove_middle_keeps_order() {
        let mut h = heap();
        for (k, id) in [(1u64, 1u16), (2, 2), (3, 3), (4, 4), (5, 5)] {
            h.push(k, id);
        }
        assert!(h.remove(3));
        assert!(!h.remove(3)); // второго раза нет
        assert!(!h.contains(3));
        let mut out = Vec::new();
        while let Some((k, _)) = h.pop() {
            out.push(k);
        }
        assert_eq!(out, vec![1, 2, 4, 5]);
    }

    #[test]
    fn duplicate_push_rejected_and_overflow() {
        let mut h: Heap<u64, 2> = Heap::new();
        assert!(h.push(1, 0));
        assert!(!h.push(2, 0)); // уже внутри
        assert!(h.push(2, 1));
        assert!(!h.push(3, 2)); // переполнение
        assert_eq!(h.len(), 2);
    }

    #[test]
    fn interleaved_ops_random() {
        // детерминированный LCG вместо rand
        let mut seed = 0x1234_5678u64;
        let mut rnd = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as u32
        };
        let mut h: Heap<u64, 64> = Heap::new();
        let mut model: Vec<(u64, u16)> = Vec::new();
        for step in 0..2000 {
            let id = (rnd() % 64) as u16;
            match rnd() % 4 {
                0 => {
                    let k = rnd() as u64;
                    let in_h = h.contains(id);
                    let in_m = model.iter().any(|(_, i)| *i == id);
                    assert_eq!(in_h, in_m);
                    if h.push(k, id) {
                        model.retain(|(_, i)| *i != id);
                        model.push((k, id));
                    }
                }
                1 => {
                    if let Some((_, id)) = h.pop() {
                        model.retain(|(_, i)| *i != id);
                    }
                }
                2 => {
                    let k = rnd() as u64;
                    if h.update(id, k) {
                        if let Some(e) = model.iter_mut().find(|(_, i)| *i == id) {
                            e.0 = k;
                        }
                    }
                }
                _ => {
                    if h.remove(id) {
                        model.retain(|(_, i)| *i != id);
                    }
                }
            }
            if step % 97 == 0 {
                let want = model.iter().map(|(k, _)| *k).min();
                let got = h.peek().map(|(k, _)| k);
                assert_eq!(got, want, "min mismatch at step {step}");
            }
        }
    }
}
