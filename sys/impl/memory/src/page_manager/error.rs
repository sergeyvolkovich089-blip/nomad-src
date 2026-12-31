use crate::page_manager::{geom::MAX_ORDER, order::Order};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PagerError {
    #[error("нулевой запрос")]
    ZeroSize,
    #[error("{frames} фреймов превышает максимум {}", 1usize << MAX_ORDER)]
    TooLarge { frames: usize },
    #[error("order {order} превышает максимум {}", MAX_ORDER)]
    BadOrder { order: u8 },
    #[error("выравнивание {align:#x} не степень двойки")]
    BadAlign { align: usize },
    #[error("адрес {addr:#x} не выровнен на {align:#x}")]
    Unaligned { addr: usize, align: usize },
    #[error("фрейм {frame} вне диапазона [0, {total})")]
    FrameOutOfRange { frame: usize, total: usize },
    #[error("диапазон [{start:#x}, {end:#x}) вне памяти аллокатора")]
    SpanOutOfRange { start: usize, end: usize },
    #[error("указатель {addr:#x} вне отображённой памяти аллокатора")]
    ForeignPointer { addr: usize },
    // llfree::Error не реализует Display/core::error::Error — печатаем через Debug
    // и конвертируем вручную (#[from] + #[error("{0}")] требуют этих impl'ов).
    #[error("llfree: {0:?}")]
    Llfree(llfree::Error),
}

#[derive(Debug, Error)]
pub enum InitError {
    #[error("нет Usable-промежутка под метаданные: нужно {needed} байт")]
    NoMetadataSlot { needed: usize },
    #[error("нет Usable-памяти для аллокатора кадров")]
    NoUsableMemory,
    #[error("HHDM не покрывает физический адрес {phys:#x}")]
    HhdmUncovered { phys: usize },
    #[error("база региона {base:#x} не выровнена на {align:#x}")]
    UnalignedRegion { base: usize, align: usize },
    #[error("деревьев {trees} меньше, чем ядер {cores}: per-CPU данные разделяются")]
    TooFewTrees { trees: usize, cores: usize },
    #[error(transparent)]
    Pager(#[from] PagerError),
}

impl PagerError {
    pub(crate) fn span(start: usize, end: usize) -> Self {
        Self::SpanOutOfRange { start, end }
    }
}

impl From<llfree::Error> for PagerError {
    fn from(e: llfree::Error) -> Self {
        Self::Llfree(e)
    }
}

/// Диагностика, не ошибка: работать можно, масштабироваться будет хуже.
pub fn tree_warning(frames: usize, cores: usize) -> Option<InitError> {
    let trees = frames >> crate::page_manager::geom::TREE_SHIFT;
    (trees < cores).then_some(InitError::TooFewTrees { trees, cores })
}

pub type Result<T> = core::result::Result<T, PagerError>;
pub type OrderResult = core::result::Result<Order, PagerError>;
