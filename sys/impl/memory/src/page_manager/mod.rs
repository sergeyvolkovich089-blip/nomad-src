use core::{alloc::Layout, ptr::NonNull};

use system_types::boot::{MemoryRegion, REGION_USABLE};
use llfree::{Alloc, Class, Classing, FRAME_SIZE, FrameId, LLFree, MetaData, Request};
use spin::Once;

use addr::*;
use order::*;

use crate::page_manager::error::{InitError, PagerError};
use crate::page_manager::geom::*;

pub mod addr;
pub mod error;
pub mod geom;
pub mod order;

pub static ALLOCATOR: Once<SystemPager> = Once::new();

const META_ALIGN: usize = FRAME_SIZE;

const fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}
const fn align_down(v: usize, a: usize) -> usize {
    v & !(a - 1)
}

#[derive(Debug, Clone, Copy)]
pub struct PhysSpan {
    pub start: usize,
    pub end: usize,
}

impl PhysSpan {
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }
    pub const fn len(self) -> usize {
        self.end - self.start
    }
    /// Резервные спаны всегда непусты (end > start — контракт push в
    /// boot-цепочке), но симметрия len/is_empty требуется контрактом.
    pub const fn is_empty(self) -> bool {
        self.end <= self.start
    }
}

#[derive(Debug)]
#[must_use = "Block освобождается через SystemPager::free либо явно leak()"]
pub struct Block {
    frame: FrameId,
    order: Order,
    phys: usize,
}

impl Block {
    pub const fn phys(&self) -> usize {
        self.phys
    }
    pub const fn frame(&self) -> FrameId {
        self.frame
    }
    pub const fn order(&self) -> Order {
        self.order
    }
    pub const fn len(&self) -> usize {
        self.order.bytes()
    }
    /// Блок всегда непуст (минимум одна страница наименьшего порядка).
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Владение уходит наружу навсегда.
    pub fn leak(self) -> usize {
        let p = self.phys;
        // Block без Drop: забыть = оставить кадры занятыми навсегда
        // (владение передано наружу). Явный маркер намерения.
        let _ = self;
        p
    }
}

pub struct SystemPager {
    allocator: LLFree<'static>,
    classing: Classing,
    hhdm: Hhdm,
    phys_base: usize,
    /// The span the pool numbers, holes included.
    total_frames: usize,
    /// What the pool can give: the span without its holes, the reserved
    /// ranges and the pool's own tables.
    usable_frames: usize,
    /// Вечные резервы: таблицы загрузчика, образ ядра, стек, boot-инфо, framebuffer.
    /// В этой схеме они не освобождаются никогда.
    reserved: &'static [PhysSpan],
}

impl SystemPager {
    pub fn init(
        regions: &[MemoryRegion],
        core_count: usize,
        hhdm: Hhdm,
        reserved: &'static mut [PhysSpan],
    ) -> Result<Self, InitError> {
        // Пул — непрерывный спан [phys_base, phys_base + total_frames): LLFree
        // нумерует фреймы от базы. Дыры между Usable-регионами (RESERVED, MMIO)
        // остаются выделенными (Init::AllocAll) и в пул не возвращаются.
        let mut base = usize::MAX;
        let mut end = 0usize;
        for r in regions {
            if r.kind != REGION_USABLE {
                continue;
            }
            // Выравнивание базы Usable: LLFree нумерует фреймы от phys_base
            // — невыровненная база смещает нумерацию и ломает free_phys
            // (аудит P2-5; InitError::UnalignedRegion был мёртвым кодом).
            if r.base % (1 << PAGE_SHIFT) != 0 {
                return Err(InitError::UnalignedRegion {
                    base: r.base as usize,
                    align: 1 << PAGE_SHIFT,
                });
            }
            base = base.min(r.base as usize);
            end = end.max(r.base as usize + ((r.pages as usize) << PAGE_SHIFT));
        }
        if base >= end {
            return Err(InitError::NoUsableMemory);
        }
        // LLFree aligns a block of order k on its frame number: the base
        // rounds down to the largest block so order-k blocks are also
        // physically aligned (a 2 MiB block on a 2 MiB boundary can take a
        // 2 MiB leaf). The frames below the first Usable region stay
        // allocated (Init::AllocAll) like any hole.
        let phys_base = align_down(base, FRAME_SIZE << MAX_ORDER);
        let total_frames = (end - phys_base) >> PAGE_SHIFT;

        reserved.sort_unstable_by_key(|s| s.start);
        let reserved: &'static [PhysSpan] = reserved;

        let (classing, _req) = Classing::simple(core_count);
        let size = LLFree::metadata_size(&classing, total_frames);

        // §5.5: раскладка local | trees | lower. lower последним и непрерывно —
        // только он кандидат в NVRAM-зону (§3.2.3), остальное всегда DRAM.
        let off_local = 0;
        let off_trees = off_local + align_up(size.local, META_ALIGN);
        let off_lower = off_trees + align_up(size.trees, META_ALIGN);
        let meta_bytes = off_lower + align_up(size.lower, META_ALIGN);

        debug_assert!(size.lower >= lower_estimate(total_frames));
        debug_assert!(size.trees >= trees_estimate(total_frames));
        debug_assert!(size.local >= local_estimate(core_count));

        // Ищем промежуток, свободный и от резервов: таблицы загрузчика лежат
        // в Usable-памяти и живы, перезаписывать их нельзя.
        let mut slot = None;
        'outer: for (i, r) in regions.iter().enumerate() {
            if r.kind != REGION_USABLE {
                continue;
            }
            let start = align_up(r.base as usize, FRAME_SIZE);
            let end = align_down(
                r.base as usize + ((r.pages as usize) << PAGE_SHIFT),
                FRAME_SIZE,
            );
            let mut cursor = start;
            for h in reserved.iter().filter(|h| h.end > start && h.start < end) {
                let gap_end = align_down(h.start, FRAME_SIZE);
                if gap_end >= cursor && gap_end - cursor >= meta_bytes {
                    slot = Some((i, cursor));
                    break 'outer;
                }
                cursor = align_up(cursor.max(h.end), FRAME_SIZE);
            }
            if end >= cursor && end - cursor >= meta_bytes {
                slot = Some((i, cursor));
                break 'outer;
            }
        }
        let (meta_region, meta_phys) =
            slot.ok_or(InitError::NoMetadataSlot { needed: meta_bytes })?;

        if !hhdm.covers(meta_phys, meta_bytes) {
            return Err(InitError::HhdmUncovered { phys: meta_phys });
        }

        // SAFETY: промежуток Usable, вне резервов, покрыт HHDM, отдаётся LLFree навсегда.
        // Сам пул отображения не требует (§5.5) — только эти массивы.
        let metadata = unsafe {
            MetaData {
                local: hhdm.slice_mut(meta_phys + off_local, size.local),
                trees: hhdm.slice_mut(meta_phys + off_trees, size.trees),
                lower: hhdm.slice_mut(meta_phys + off_lower, size.lower),
            }
        };

        let allocator = LLFree::new(total_frames, llfree::Init::AllocAll, &classing, metadata)
            .map_err(PagerError::from)?;

        let mut pager = Self {
            allocator,
            classing,
            hhdm,
            phys_base,
            total_frames,
            usable_frames: 0,
            reserved,
        };

        // Освобождаем крупными выровненными блоками: деревья сразу становятся
        // free (cU > 87.5%), эвристика §3.2.2 стартует с чистого состояния.
        let meta_end = align_up(meta_phys + meta_bytes, FRAME_SIZE);
        for (i, r) in regions.iter().enumerate() {
            if r.kind != REGION_USABLE {
                continue;
            }
            let start = align_up(r.base as usize, FRAME_SIZE);
            let end = align_down(
                r.base as usize + ((r.pages as usize) << PAGE_SHIFT),
                FRAME_SIZE,
            );
            if start >= end {
                continue;
            }

            if i == meta_region {
                pager.usable_frames += pager.free_with_holes(start, meta_phys)?;
                pager.usable_frames += pager.free_with_holes(meta_end, end)?;
            } else {
                pager.usable_frames += pager.free_with_holes(start, end)?;
            }
        }

        Ok(pager)
    }

    #[inline]
    fn class(&self) -> Class {
        self.classing.classes()[0].0
    }

    pub const fn hhdm(&self) -> Hhdm {
        self.hhdm
    }
    /// Frames there were to give at boot.
    pub const fn usable_frames(&self) -> usize {
        self.usable_frames
    }
    pub const fn phys_base(&self) -> usize {
        self.phys_base
    }
    pub const fn reserved(&self) -> &'static [PhysSpan] {
        self.reserved
    }

    #[inline]
    pub fn virt(&self, phys: usize) -> *mut u8 {
        self.hhdm.ptr(phys)
    }

    /// Освободить блок по физическому адресу и порядку.
    ///
    /// Мост для `SystemPageAllocator::free_range`, у которого `Block` нет:
    /// кадр восстанавливается тем же способом, что в `free_layout_ptr`.
    /// Все проверки явные и возвращают ошибку — путь достижим из сисколла,
    /// поэтому `debug_assert` внутри `free` здесь лишь последняя страховка.
    pub fn free_block_at(&self, phys: usize, order: Order) -> Result<(), PagerError> {
        let offset = phys
            .checked_sub(self.phys_base)
            .ok_or(PagerError::ForeignPointer { addr: phys })?;
        if offset % FRAME_SIZE != 0 {
            return Err(PagerError::Unaligned {
                addr: phys,
                align: FRAME_SIZE,
            });
        }
        let frame = offset >> PAGE_SHIFT;
        if frame >= self.total_frames {
            return Err(PagerError::FrameOutOfRange {
                frame,
                total: self.total_frames,
            });
        }
        if !frame.is_multiple_of(order.frames()) {
            return Err(PagerError::Unaligned {
                addr: phys,
                align: order.bytes(),
            });
        }
        self.free(Block {
            frame: FrameId(frame),
            order,
            phys,
        })
    }
    pub fn alloc(&self, order: Order) -> Result<Block, PagerError> {
        // Request::new ждёт ПОРЯДОК (log2), а не количество кадров — передача
        // frames() овераллоцировала мелкие заказы и ломала крупные
        // (смоук 2026-11-29: Llfree(Argument) на order 6).
        let (frame, _) = self
            .allocator
            .get(None, Request::new(order.get() as usize, self.class(), None))?;
        let phys = self.phys_base + (frame.0 << PAGE_SHIFT);
        let len = order.bytes();
        // Полигон 2026-12-06 (порча REGISTRY klsm): LLFree однажды выдал
        // кадры, занятые .bss ядра — talc разметил их метаданными, и
        // REGISTRY/слоты EBR перезаписались «маленькими числами» до
        // kernel-#PF в try_advance. Пул обязан быть герметичным против
        // резервов: пересечение — ошибка аллокации, а не тихая порча.
        for r in self.reserved.iter() {
            if phys < r.end && r.start < phys + len {
                // Диагностика в serial (ядро ещё живо — пишем напрямую),
                // затем честный отказ: вызывающий увидит Err, а не
                // разъеденную статику.
                crate::page_manager::diag_overlapped_reserved(phys, len, *r);
                return Err(PagerError::span(phys, phys + len));
            }
        }
        Ok(Block {
            frame,
            order,
            phys,
        })
    }

    pub fn alloc_frames(&self, n: usize) -> Result<Block, PagerError> {
        self.alloc(Order::from_frames(n)?)
    }

    pub fn alloc_bytes(&self, len: usize, align: usize) -> Result<Block, PagerError> {
        self.alloc(Order::from_bytes(len, align)?)
    }

    pub fn alloc_layout(&self, l: Layout) -> Result<Block, PagerError> {
        self.alloc(Order::from_layout(l)?)
    }

    /// Мост к slab-аллокатору: аллокация под `layout`, владение блоком уходит
    /// наружу вместе с указателем. Возврат памяти — только через
    /// [`SystemPager::free_layout_ptr`] по тому же указателю.
    pub fn alloc_layout_ptr(&self, layout: Layout) -> Option<NonNull<u8>> {
        let block = self.alloc_layout(layout).ok()?;
        let virt = self.virt(block.phys());
        block.leak();
        NonNull::new(virt)
    }

    /// Обратный мост: возвращает блок, выданный [`SystemPager::alloc_layout_ptr`].
    /// Порядок восстанавливается из `layout` — той же функцией, что и при аллокации.
    pub fn free_layout_ptr(&self, ptr: NonNull<u8>, layout: Layout) -> Result<(), PagerError> {
        let virt = ptr.as_ptr() as usize;
        let phys = self
            .hhdm
            .phys_of(virt)
            .ok_or(PagerError::ForeignPointer { addr: virt })?;
        let offset = phys
            .checked_sub(self.phys_base)
            .ok_or(PagerError::ForeignPointer { addr: virt })?;
        let frame = offset >> PAGE_SHIFT;
        if frame >= self.total_frames {
            return Err(PagerError::ForeignPointer { addr: virt });
        }
        let order = Order::from_layout(layout)?;
        self.free(Block { frame: FrameId(frame), order, phys })
    }

    /// LLFree фреймы не обнуляет (§5.1: proactive zeroing отключён).
    pub fn alloc_zeroed(&self, order: Order) -> Result<Block, PagerError> {
        let b = self.alloc(order)?;
        // SAFETY: блок в собственности, покрыт HHDM, ни с чем не пересекается.
        unsafe { core::ptr::write_bytes(self.virt(b.phys), 0, b.len()) };
        Ok(b)
    }

    pub fn free(&self, block: Block) -> Result<(), PagerError> {
        debug_assert_eq!(block.frame.0 % block.order.frames(), 0);
        debug_assert!(
            !self
                .reserved
                .iter()
                .any(|r| block.phys < r.end && r.start < block.phys + block.len()),
            "освобождение вечного резерва"
        );
        self.allocator.put(
            block.frame,
            Request::new(block.order.get() as usize, self.class(), None),
        )?;
        Ok(())
    }

    /// Returns the number of frames freed.
    fn free_with_holes(&self, start: usize, end: usize) -> Result<usize, PagerError> {
        let mut freed = 0;
        let mut cursor = start;
        for h in self
            .reserved
            .iter()
            .filter(|h| h.end > start && h.start < end)
        {
            let gap = h.start.max(start);
            if gap > cursor {
                freed += self.free_phys(cursor, gap)?;
            }
            cursor = cursor.max(h.end.min(end));
        }
        if cursor < end {
            freed += self.free_phys(cursor, end)?;
        }
        Ok(freed)
    }

    fn free_phys(&self, start: usize, end: usize) -> Result<usize, PagerError> {
        let s = align_up(start, FRAME_SIZE);
        let e = align_down(end, FRAME_SIZE);
        if s >= e {
            return Ok(0);
        }
        let limit = self.phys_base + (self.total_frames << PAGE_SHIFT);
        if s < self.phys_base || e > limit {
            return Err(PagerError::span(s, e));
        }
        let frames = (e - s) >> PAGE_SHIFT;
        self.free_blocks((s - self.phys_base) >> PAGE_SHIFT, frames)?;
        Ok(frames)
    }

    /// Произвольный диапазон режется на выровненные блоки по 2^k.
    /// Request::new ждёт ПОРЯДОК (log2 от числа кадров), а не количество —
    /// передача n ломала put (см. смоук 2026-11-29: Llfree(Argument) на init).
    fn free_blocks(&self, mut start: usize, mut count: usize) -> Result<(), PagerError> {
        while count > 0 {
            let order = (start.trailing_zeros() as usize)
                .min(count.ilog2() as usize)
                .min(MAX_ORDER);
            let n = 1usize << order;
            self.allocator
                .put(FrameId(start), Request::new(order, self.class(), None))?;
            start += n;
            count -= n;
        }
        Ok(())
    }
}

/// Полигон 2026-12-06: печать в serial при попытке пула выдать блок,
/// пересекающий вечный резерв (порча .bss ядра через talc-claim).
/// Вызывается ДО отказа alloc — ядру нужно увидеть виновника живым.
/// Пишет прямо в COM1 портами (крейт memory не зависит от arch_x86,
/// а fmt-цепочка может аллоцировать — здесь нельзя).
pub fn diag_overlapped_reserved(phys: usize, len: usize, r: PhysSpan) {
    let mut line = [0u8; 65];
    line[0] = b'P'; line[1] = b'G'; line[2] = b'R'; line[3] = b'!';
    line[4] = b' ';
    let hex = |dst: &mut [u8], v: usize| {
        const H: &[u8; 16] = b"0123456789abcdef";
        for (i, slot) in dst.iter_mut().rev().enumerate() {
            *slot = H[((v >> (i * 4)) & 0xF) as usize];
        }
    };
    hex(&mut line[5..21], phys);
    line[21] = b' ';
    hex(&mut line[22..30], len >> 12); // страниц
    line[30] = b' ';
    hex(&mut line[31..47], r.start);
    line[47] = b'-';
    hex(&mut line[48..64], r.end);
    line[64] = b'\n';
    for &b in line.iter() {
        // THR-empty ожидание + байт в COM1 (дисциплина arch-синка).
        // SAFETY: порты COM1 — фиксированные x86 I/O-адреса.
        unsafe {
            while !(x86_in(0x3FD) & 0x20 != 0) {}
            x86_out(0x3F8, b);
        }
    }
}

/// `in`/`out` для шины I/O (свободная позиция, без зависимости от arch).
/// SAFETY: только фиксированные адреса COM1-диагностики.
#[inline]
unsafe fn x86_in(port: u16) -> u8 {
    let v: u8;
    unsafe { core::arch::asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack)) };
    v
}

#[inline]
unsafe fn x86_out(port: u16, val: u8) {
    unsafe { core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack)) };
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    /// A machine whose memory lies on both sides of the PCI hole: only
    /// frames that exist count, or the kernel's reserve would be made of
    /// addresses with no memory behind them.
    #[test]
    fn a_hole_is_not_memory() {
        const MIB: u64 = 1 << 20;
        let region = |base, len, kind| MemoryRegion { base, pages: len / 4096, kind };
        let regions = [
            region(2 * MIB, 4 * MIB, REGION_USABLE),
            region(6 * MIB, 250 * MIB, system_types::boot::REGION_MMIO),
            region(256 * MIB, 4 * MIB, REGION_USABLE),
        ];
        // The pool's tables go into the first region; nothing else is
        // touched, so only that region needs memory in this test.
        let memory = vec![0u8; 8 << 20].leak();
        let base = memory.as_mut_ptr() as usize + (4 << 20) & !((2 << 20) - 1);
        let hhdm = Hhdm::new(base - (2 << 20), 6 << 20);
        let reserved = vec![PhysSpan { start: 257 << 20, end: 258 << 20 }].leak();
        let pager = SystemPager::init(&regions, 1, hhdm, reserved).unwrap();
        let mut given = 0;
        while pager.alloc_frames(1).is_ok() {
            given += 1;
        }
        assert_eq!(pager.usable_frames(), given);
        assert!((1700..=1792).contains(&given), "7 MiB without the pool's tables, not 258: {given}");
    }
}
