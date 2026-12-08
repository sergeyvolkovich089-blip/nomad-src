//! Геометрия MMU и аллокатора. Это две независимые оси.

#[cfg(target_arch = "x86_64")]
mod imp {
    pub const PAGE_SHIFT: usize = 12;
    pub const INDEX_BITS: usize = 9;
}

#[cfg(all(target_arch = "aarch64", feature = "granule-16k"))]
mod imp {
    pub const PAGE_SHIFT: usize = 14;
    pub const INDEX_BITS: usize = 11;
}

#[cfg(all(target_arch = "aarch64", feature = "granule-64k"))]
mod imp {
    pub const PAGE_SHIFT: usize = 16;
    pub const INDEX_BITS: usize = 13;
}

#[cfg(all(
    target_arch = "aarch64",
    not(any(feature = "granule-16k", feature = "granule-64k"))
))]
mod imp {
    pub const PAGE_SHIFT: usize = 12;
    pub const INDEX_BITS: usize = 9;
}

// --- MMU ---
pub const PAGE_SHIFT: usize = imp::PAGE_SHIFT;
pub const FRAME_SIZE: usize = 1 << PAGE_SHIFT;
/// Блок на предпоследнем уровне таблиц: 2 MiB @4K, 32 MiB @16K, 512 MiB @64K.
pub const BLOCK_ORDER: usize = imp::INDEX_BITS;
pub const GIANT_ORDER: usize = 2 * imp::INDEX_BITS;

// --- Аллокатор (§3.2): привязан к кэш-линии, не к MMU ---
pub const CACHE_LINE: usize = 64;
/// 512 бит битового поля = 64 B. Не меняется с гранулой.
pub const CHILD_SHIFT: usize = 9;

/// N = 32 child на дерево → 16384 фрейма.
pub const TREE_SHIFT: usize = CHILD_SHIFT + 5;
/// Документированный предел интеграции (§4.2.1).
pub const MAX_ORDER: usize = CHILD_SHIFT + 1;

/// На 16K и 64K грануле MMU-блок недостижим: order 11/13 против предела 10.
pub const CAN_ALLOC_BLOCK: bool = BLOCK_ORDER <= MAX_ORDER;

pub const CHILD_FRAMES: usize = 1 << CHILD_SHIFT;
pub const TREE_FRAMES: usize = 1 << TREE_SHIFT;

const _: () = assert!(
    FRAME_SIZE == llfree::FRAME_SIZE,
    "гранула разошлась с конфигом llfree"
);
const _: () = assert!(CACHE_LINE * 8 == CHILD_FRAMES);
const _: () = assert!(GIANT_ORDER > MAX_ORDER);

/// §5.5, табл. 1: битовое поле 1 бит/фрейм + 2 B счётчик на child.
pub const fn lower_estimate(frames: usize) -> usize {
    frames / 8 + (frames >> CHILD_SHIFT) * 2
}

/// 2 B на дерево.
pub const fn trees_estimate(frames: usize) -> usize {
    (frames >> TREE_SHIFT) * 2
}

/// CPU-local: cP/t/s и cF/i, по кэш-линии на каждую пару (§3.2.2).
pub const fn local_estimate(cores: usize) -> usize {
    cores * 2 * CACHE_LINE
}
