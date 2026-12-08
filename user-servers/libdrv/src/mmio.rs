//! The register-file mapper: a device-memory frame cap becomes a
//! volatile window in the driver's own address space.
//!
//! `MEM_MAP` maps the frame range's whole span — the kernel's device
//! frames carry their own NO_CACHE memory type (a register file can
//! never be mapped cacheable, whatever the caller asks). The mapper's
//! only freedom is *where*: a bump through the driver's window space,
//! far from every server's scratch and the TLS window, never rewound
//! (VA space is not the scarce resource; simplicity is — the disk and
//! link servers' rule).

/// The driver's MMIO window space: above the link server's image
/// windows and the disk server's frame windows, below nothing that
/// matters. One mapping per register file, bumped, never rewound.
pub const MMIO_WINDOW: u64 = 0x0000_6000_0000_0000;

/// The mapping granularity every window math assumes (the kernel's
/// page size; duplicated — userspace has no interfaces crate).
pub const PAGE: u64 = 4096;

/// The mapper: owns the own-AS cap and the bump.
pub struct Mapper {
    as_cap: u64,
    next: u64,
}

impl Mapper {
    /// A mapper over the driver's own AS cap (the tranche's
    /// `ROLE_SELF_AS` — a conveyed reference; the kernel's
    /// no-fallback rule takes the kind it was minted with).
    pub fn new(as_cap: u64) -> Self {
        Self { as_cap, next: MMIO_WINDOW }
    }

    /// Maps `pages` frames of `frame_cap` (the whole range — the
    /// kernel forces the range's own device memory type) into the
    /// window space. **Runs only on the nomad target.**
    ///
    /// # Errors
    ///
    /// The raw kernel error word — the composition root's exit code.
    pub fn map(&mut self, frame_cap: u64, pages: u64) -> Result<Mmio, u64> {
        use nomad::cap::{CapHandle, CapKind, Rights};
        let virt = self.next;
        match nomad::mem::mem_map(
            CapHandle(frame_cap as usize),
            CapKind::Ref,
            CapHandle(self.as_cap as usize),
            CapKind::Ref,
            virt as usize,
            Rights::READ.union(Rights::WRITE),
        ) {
            nomad::SysResult::Ok(_) => {}
            nomad::SysResult::Err(c) => return Err(c as u64),
        }
        self.next = virt + pages * PAGE;
        Ok(Mmio { base: virt, len: pages * PAGE })
    }
}

/// One mapped device-memory window: the register file, volatile
/// through and through.
#[derive(Clone, Copy, Debug)]
pub struct Mmio {
    base: u64,
    len: u64,
}

impl Mmio {
    /// A window over already-mapped memory (the host tests' route —
    /// the composition root uses [`Mapper::map`]).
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
        // contract / the mapper's map); a byte read is always aligned.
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
        let mut mmio =
            unsafe { Mmio::from_raw_parts(page.as_mut_ptr() as u64, PAGE) };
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

    #[test]
    fn the_window_space_collides_with_nothing() {
        // The other servers' window spaces (link's image windows at
        // 0x2000_..., the disk server's frame windows at 0x3000_...,
        // SRV.Dev's table/FS/config windows at 0x4000..0x4200_...) all
        // live two nibbles below — a driver's register files get their
        // own territory, and the pin keeps it that way.
        assert_eq!(MMIO_WINDOW, 0x0000_6000_0000_0000);
        assert!(MMIO_WINDOW > 0x0000_5000_0000_0000);
        assert!(MMIO_WINDOW < 0x0000_7000_0000_0000);
        // One mapper over one proc cap: the composition's freedom is
        // the bump's start.
        let mapper = Mapper::new(0x77);
        assert_eq!(mapper.next, MMIO_WINDOW);
    }
}
