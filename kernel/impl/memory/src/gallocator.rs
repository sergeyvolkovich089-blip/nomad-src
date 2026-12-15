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
        let block = match pager.alloc_bytes(want, FRAME_SIZE) {
            Ok(block) => block,
            Err(_) if least < want => pager.alloc_bytes(least, FRAME_SIZE).map_err(|_| ())?,
            Err(_) => return Err(()),
        };
        let base = pager.virt(block.phys());
        let size = block.len();

        // SAFETY: блок снят с пула, покрыт HHDM, больше никому не доступен.
        match unsafe { talc.claim(base, size) } {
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
