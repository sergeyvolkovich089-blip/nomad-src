use core::alloc::Layout;

use talc::{
    base::{Talc, binning::Binning},
    min_first_heap_size,
    source::Source,
};

// Оба нужны только самому глобальному аллокатору, а он под фичей.
#[cfg(feature = "kernel-heap")]
use ksync::Mutex;
#[cfg(feature = "kernel-heap")]
use talc::TalcLock;

use crate::page_manager::{ALLOCATOR, geom::FRAME_SIZE, order::Order};
use crate::reserve::{RESERVE_BYTES, Reserve};

static RESERVE: Reserve = Reserve::new();

#[derive(Debug)]
pub struct PagerSource;

unsafe impl Source for PagerSource {
    fn acquire<B: Binning>(talc: &mut Talc<Self, B>, layout: Layout) -> Result<(), ()> {
        // До инициализации пейджера кучи нет вообще.
        let pager = ALLOCATOR.get().ok_or(())?;

        let min = if talc.is_metadata_established() {
            0
        } else {
            min_first_heap_size::<B>()
        };
        // Order::CHILD — естественный размер аллокатора: 2 MiB @4K, 8 MiB @16K.
        // Одна CAS на весь чанк, LLFree видит редкие крупные запросы вместо потока мелких.
        let want = layout
            .size()
            .max(min)
            .max(Order::CHILD.bytes())
            .next_power_of_two();

        // Без цельного куска Order::CHILD — кусок по самому запросу: куча
        // растёт мельче, но ядро не падает, пока у пейджера есть кадры.
        let least = layout.size().max(min).max(FRAME_SIZE).next_power_of_two();
        let block = pager
            .alloc_bytes(want, FRAME_SIZE)
            .or_else(|e| if least < want { pager.alloc_bytes(least, FRAME_SIZE) } else { Err(e) });
        let Ok(block) = block else {
            // The pager is empty: the block set aside for this.
            if least > RESERVE_BYTES {
                return Err(());
            }
            let base = RESERVE.take().ok_or(())?;
            // SAFETY: the block was taken from the pager and belongs to
            // whoever took it out of the reserve.
            let claimed = unsafe {
                base.as_ptr().write_bytes(0, RESERVE_BYTES);
                talc.claim(base.as_ptr(), RESERVE_BYTES)
            };
            return match claimed {
                Some(_) => Ok(()),
                None => {
                    RESERVE.put(base);
                    Err(())
                }
            };
        };
        let base = pager.virt(block.phys());
        let size = block.len();

        // The frames come back from programs as they left them: nothing of
        // theirs stays behind in the kernel's heap.
        // SAFETY: блок снят с пула, покрыт HHDM, больше никому не доступен.
        let claimed = unsafe {
            base.write_bytes(0, size);
            talc.claim(base, size)
        };
        match claimed {
            Some(_) => {
                // Блок без Drop: забыть = просто не возвращать в пейджер
                // (памятью теперь владеет talc). Явный маркер намерения.
                let _ = block;
                Ok(())
            }
            None => {
                let _ = pager.free(block);
                Err(())
            }
        }
    }
}

/// Глобальный аллокатор ядра.
///
/// Включается только фичей `kernel-heap`, которую выставляет финальный
/// бинарник ядра. В библиотеке он обязан быть выключен: `PagerSource` берёт
/// кадры из `ALLOCATOR`, а тот инициализируется только на старте ядра,
/// поэтому любой тестовый бинарник, слинковавший этот крейт, получил бы
/// SIGABRT на первой же аллокации.
///
/// 2026-12-09: small blocks go through a per-CPU front
/// ([`crate::front::FrontHeap`]) before talc's single lock; it is off
/// until [`enable_cpu_front`].
#[cfg(feature = "kernel-heap")]
#[global_allocator]
pub static HEAP: crate::front::FrontHeap<TalcLock<Mutex<()>, PagerSource>> =
    crate::front::FrontHeap::new(TalcLock::new(PagerSource));

/// Turns on the per-CPU heap front. `cpu` returns the current CPU and
/// must work on every CPU that allocates from now on (call it once all
/// CPUs' per-CPU blocks are live).
#[cfg(feature = "kernel-heap")]
pub fn enable_cpu_front(cpu: fn() -> usize) {
    HEAP.enable(cpu);
}

/// Sets the heap's last block aside (boot, as soon as the pager lives).
pub fn set_reserve_aside() -> bool {
    reserve_block().is_some_and(|block| RESERVE.put(block))
}

fn reserve_block() -> Option<core::ptr::NonNull<u8>> {
    ALLOCATOR.get()?.alloc_layout_ptr(reserve_layout())
}

const fn reserve_layout() -> Layout {
    match Layout::from_size_align(RESERVE_BYTES, FRAME_SIZE) {
        Ok(layout) => layout,
        Err(_) => unreachable!(),
    }
}

/// Is there memory for new objects ([`crate::reserve`])? One load while
/// there is plenty.
#[cfg(feature = "kernel-heap")]
pub fn may_grow() -> bool {
    use core::alloc::GlobalAlloc;
    crate::reserve::may_grow(
        &RESERVE,
        reserve_block,
        |block| {
            let returned = ALLOCATOR.get().map(|pager| pager.free_layout_ptr(block, reserve_layout()));
            debug_assert!(matches!(returned, Some(Ok(()))));
        },
        || {
            let Ok(slack) = Layout::from_size_align(crate::reserve::SLACK_BYTES, 16) else { return false };
            // SAFETY: a non-zero size; the block goes back at once.
            unsafe {
                let block = HEAP.back().alloc(slack);
                if !block.is_null() {
                    HEAP.back().dealloc(block, slack);
                }
                !block.is_null()
            }
        },
    )
}
