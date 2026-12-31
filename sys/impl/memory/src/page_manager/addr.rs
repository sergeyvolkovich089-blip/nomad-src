/// Прямая карта загрузчика. Неизменна: ядро свою таблицу не меняет.
#[derive(Debug, Clone, Copy)]
pub struct Hhdm {
    base: usize,
    end: usize,
}

impl Hhdm {
    pub const fn new(base: usize, end: usize) -> Self {
        Self { base, end }
    }

    pub const fn base(self) -> usize {
        self.base
    }

    pub const fn end(self) -> usize {
        self.end
    }

    pub const fn covers(self, phys: usize, len: usize) -> bool {
        phys <= self.end && len <= self.end - phys
    }

    pub const fn ptr(self, phys: usize) -> *mut u8 {
        (self.base + phys) as *mut u8
    }

    pub const fn phys_of(self, virt: usize) -> Option<usize> {
        if virt >= self.base && virt < self.base + self.end {
            Some(virt - self.base)
        } else {
            None
        }
    }

    /// # Safety
    /// Диапазон `[phys, phys + len)` покрыт картой (`covers`) и не
    /// пересекается с другими живыми `&mut` на то же место.
    pub unsafe fn slice_mut(self, phys: usize, len: usize) -> &'static mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.ptr(phys), len) }
    }
}
