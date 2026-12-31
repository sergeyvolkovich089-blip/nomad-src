//! Карта листьев каталога в памяти: поиск и правка читают один лист
//! `HLD1`, а не всю цепочку (§4.7).
//!
//! Цепочка упорядочена по хешу имени, поэтому карте хватает первого хеша
//! каждого листа. Карта рождается из полного проверенного обхода — и только
//! если каталог на деле упорядочен, а хеши записей верны; иначе каталог
//! ищут обходом, как без неё. Дальше её ведёт единственный, кто правит
//! листья, — `edit_dir`. Откат операции забывает все карты.

use alloc::vec::Vec;

/// Каталогов и листьев во всех картах: память сервера общая с окнами
/// файлов. Лист — 24 байта.
const MAPS_MAX: usize = 64;
const LEAVES_MAX: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct LeafRef {
    pub(crate) lba: u64,
    /// Хеш первой записи.
    pub(crate) first: u64,
    /// Байт в записях.
    pub(crate) used: u32,
}

/// Листья, где может быть запись с этим хешем: одинаковые хеши могут
/// перейти через границу листа.
pub(crate) fn span(leaves: &[LeafRef], hash: u64) -> core::ops::Range<usize> {
    let from = leaves.partition_point(|l| l.first < hash).saturating_sub(1);
    let to = leaves.partition_point(|l| l.first <= hash);
    from..to.max(from + 1).min(leaves.len())
}

/// Карты каталогов тома, от давно нужной к недавней.
#[derive(Default)]
pub(crate) struct DirMaps {
    maps: Vec<(u64, Vec<LeafRef>)>,
    leaves: usize,
}

impl DirMaps {
    /// Забрать карту: пока с каталогом работают, её здесь нет, и ошибка
    /// посередине не оставит неверную.
    pub(crate) fn take(&mut self, dir: u64) -> Option<Vec<LeafRef>> {
        let at = self.maps.iter().position(|(oid, _)| *oid == dir)?;
        let (_, map) = self.maps.remove(at);
        self.leaves -= map.len();
        Some(map)
    }

    pub(crate) fn put(&mut self, dir: u64, map: Vec<LeafRef>) {
        self.take(dir);
        if map.is_empty() || map.len() > LEAVES_MAX {
            return;
        }
        while self.maps.len() >= MAPS_MAX || self.leaves + map.len() > LEAVES_MAX {
            let (_, old) = self.maps.remove(0);
            self.leaves -= old.len();
        }
        self.leaves += map.len();
        self.maps.push((dir, map));
    }

    pub(crate) fn clear(&mut self) {
        self.maps.clear();
        self.leaves = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(firsts: &[u64]) -> Vec<LeafRef> {
        firsts.iter().map(|&first| LeafRef { lba: 100 + first, first, used: 1 }).collect()
    }

    #[test]
    fn span_covers_every_leaf_that_may_hold_the_hash() {
        let m = map(&[10, 20, 20, 30]);
        assert_eq!(span(&m, 5), 0..1);
        assert_eq!(span(&m, 10), 0..1);
        assert_eq!(span(&m, 15), 0..1);
        // Хеш 20 может кончать первый лист и занимать два следующих.
        assert_eq!(span(&m, 20), 0..3);
        assert_eq!(span(&m, 25), 2..3);
        assert_eq!(span(&m, 30), 2..4);
        assert_eq!(span(&m, 99), 3..4);
        assert_eq!(span(&map(&[7]), 0), 0..1);
    }

    #[test]
    fn the_oldest_maps_leave_first_and_memory_is_bounded() {
        let mut maps = DirMaps::default();
        (0..MAPS_MAX as u64).for_each(|dir| maps.put(dir, map(&[1, 2])));
        let zero = maps.take(0).unwrap();
        maps.put(0, zero);
        maps.put(1000, map(&[1]));
        assert!(maps.take(1).is_none() && maps.take(0).is_some() && maps.take(1000).is_some());
        maps.put(2000, (0..LEAVES_MAX as u64).map(|first| LeafRef { lba: 1, first, used: 1 }).collect());
        assert_eq!((maps.maps.len(), maps.leaves), (1, LEAVES_MAX));
        maps.put(3000, (0..=LEAVES_MAX as u64).map(|first| LeafRef { lba: 1, first, used: 1 }).collect());
        assert!(maps.take(3000).is_none());
        maps.clear();
        assert_eq!((maps.maps.len(), maps.leaves), (0, 0));
    }
}
