//! One mapped device-memory window: the register file, volatile
//! through and through.
//!
//! Vendored from libdrv's `mmio` (the port's layout note in
//! `Cargo.toml`): the pure window type every driver's register file
//! speaks, unchanged in shape. The old crate's `Mapper` (a `SYS_MAP`
//! bump) is gone with the old kernel — the composition root maps the
//! boot tranche's `ROLE_MMIO` frames itself (`MEM_MAP` through
//! `nomad::mem`), so only the window accessor survives the port.

/// The mapping granularity every window math assumes (the kernel's
/// page size; duplicated — userspace has no interfaces crate).
pub const PAGE: u64 = 4096;

/// One mapped device-memory window: the register file, volatile
/// through and through.
#[derive(Clone, Copy, Debug)]
pub struct Mmio {
    base: u64,
    len: u64,
}

impl Mmio {
    /// A window over already-mapped memory (the host tests' and the
    /// plugin doors' route — the composition root maps through
    /// `nomad::mem::mem_map` and hands the VA here).
    ///
    /// # Safety
    ///
    /// `base..base + len` must name device memory the caller may
    /// touch for the window's lifetime.
    pub unsafe fn from_raw_parts(base: u64, len: u64) -> Self {
        Self { base, len }
    }

    /// The window's base.
    pub const fn base(&self) -> u64 {
        self.base
    }

    /// The window's length.
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// The address of `off` — `None` outside the window (a register
    /// file's bounds are the driver's own fence).
    pub const fn addr(&self, off: u64) -> Option<u64> {
        if off >= self.len {
            return None;
        }
        Some(self.base + off)
    }

    /// Reads a byte at `off` (volatile).
    ///
    /// # Panics
    ///
    /// `off` outside the window (a driver bug — fail loud, not wrong).
    pub fn r8(&self, off: u64) -> u8 {
        let addr = self.addr(off).expect("register inside the window");
        // SAFETY: the window names device memory (from_raw_parts'
        // contract / the composition root's map); a byte read is
        // always aligned.
        unsafe { (addr as *const u8).read_volatile() }
    }

    /// Writes a byte at `off` (volatile).
    pub fn w8(&mut self, off: u64, value: u8) {
        let addr = self.addr(off).expect("register inside the window");
        // SAFETY: see `r8`.
        unsafe { (addr as *mut u8).write_volatile(value) }
    }

    /// Reads a little-endian 16-bit halfword at `off` (volatile; `off`
    /// halfword-aligned by the caller).
    pub fn r16(&self, off: u64) -> u16 {
        let addr = self.addr(off).expect("register inside the window");
        // SAFETY: see `r8`; the caller guarantees the alignment.
        unsafe { (addr as *const u16).read_volatile() }
    }

    /// Writes a little-endian 16-bit halfword at `off` (volatile).
    pub fn w16(&mut self, off: u64, value: u16) {
        let addr = self.addr(off).expect("register inside the window");
        // SAFETY: see `r16`.
        unsafe { (addr as *mut u16).write_volatile(value) }
    }

    /// Reads a little-endian 32-bit word at `off` (volatile; `off`
    /// dword-aligned by the caller).
    pub fn r32(&self, off: u64) -> u32 {
        let addr = self.addr(off).expect("register inside the window");
        // SAFETY: see `r8`; the caller guarantees the alignment.
        unsafe { (addr as *const u32).read_volatile() }
    }

    /// Writes a little-endian 32-bit word at `off` (volatile).
    pub fn w32(&mut self, off: u64, value: u32) {
        let addr = self.addr(off).expect("register inside the window");
        // SAFETY: see `r32`.
        unsafe { (addr as *mut u32).write_volatile(value) }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_window_bounds_are_the_fence() {
        let mut page = [0u32; 1024];
        // SAFETY: the array outlives the window; the offsets the test
        // touches stay inside it.
        let mut mmio = unsafe { Mmio::from_raw_parts(page.as_mut_ptr() as u64, PAGE) };
        assert_eq!(mmio.len(), PAGE);
        assert_eq!(mmio.addr(0), Some(page.as_mut_ptr() as u64));
        assert_eq!(mmio.addr(PAGE), None, "one past the end is outside");

        mmio.w8(1, 0xA5);
        assert_eq!(mmio.r8(1), 0xA5);
        mmio.w16(2, 0x1234);
        assert_eq!(mmio.r16(2), 0x1234);
        mmio.w32(4, 0xDEAD_BEEF);
        assert_eq!(mmio.r32(4), 0xDEAD_BEEF);
        // The little-endian memory really holds the bytes.
        assert_eq!(mmio.r8(4), 0xEF);
        assert_eq!(mmio.r8(7), 0xDE);

        // Outside the window: the fence refuses (the panic is the
        // loud failure the doc promises).
        let beyond = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            mmio.r8(PAGE);
        }));
        assert!(beyond.is_err(), "one past the end panics, not wraps");
    }
}
