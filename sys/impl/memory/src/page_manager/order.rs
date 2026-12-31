use core::alloc::Layout;
use crate::page_manager::{error::PagerError, geom::*};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cost {
    /// Порядок 0–6: поиск в битовом поле, одна 64-битная CAS.
    BitField,
    /// Порядок 7–8: оптимистичный путь, 2–4 атомарных операции с откатом.
    Optimistic,
    /// Порядок 9–10: целые child-записи, одна 16/32-битная CAS.
    Child,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Order(u8);

impl Order {
    pub const PAGE: Order = Order(0);
    /// Естественный размер аллокатора. На 16K это 8 MiB, а не MMU-блок.
    pub const CHILD: Order = Order(CHILD_SHIFT as u8);
    pub const MAX: Order = Order(MAX_ORDER as u8);

    pub fn new(order: u8) -> Result<Self, PagerError> {
        if order as usize > MAX_ORDER { return Err(PagerError::BadOrder { order }); }
        Ok(Self(order))
    }

    /// MMU-блок, если он вообще представим в аллокаторе.
    pub fn block() -> Option<Order> {
        CAN_ALLOC_BLOCK.then_some(Order(BLOCK_ORDER as u8))
    }

    pub fn from_frames(frames: usize) -> Result<Self, PagerError> {
        if frames == 0 { return Err(PagerError::ZeroSize); }
        if frames > (1 << MAX_ORDER) { return Err(PagerError::TooLarge { frames }); }
        Ok(Self(frames.next_power_of_two().ilog2() as u8))
    }

    pub fn from_bytes(bytes: usize, align: usize) -> Result<Self, PagerError> {
        if !align.is_power_of_two() { return Err(PagerError::BadAlign { align }); }
        let by_size = bytes.max(1).div_ceil(FRAME_SIZE);
        let by_align = align.max(FRAME_SIZE) >> PAGE_SHIFT;
        Self::from_frames(by_size.max(by_align))
    }

    pub fn from_layout(l: Layout) -> Result<Self, PagerError> {
        Self::from_bytes(l.size(), l.align())
    }

    pub const fn cost(self) -> Cost {
        let o = self.0 as usize;
        if o <= 6 {
            Cost::BitField
        } else if o < CHILD_SHIFT {
            Cost::Optimistic
        } else {
            Cost::Child
        }
    }

    pub const fn get(self) -> u8 { self.0 }
    pub const fn frames(self) -> usize { 1 << self.0 }
    pub const fn bytes(self) -> usize { self.frames() << PAGE_SHIFT }
}