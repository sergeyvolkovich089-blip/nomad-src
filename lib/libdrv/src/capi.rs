//! The C veneer: a driver is a language choice, not a rewrite.
//!
//! The whole runtime is reachable from C through one `repr(C)` ops
//! table ([`DrvOps`] — the UDI ops-vector idea, one version field and
//! a row of function pointers) and three entry points:
//!
//! * [`drv_discover`] — the birthright tranche (the boot page at the
//!   C `main`'s own `arg0`) into a `repr(C)` kit ([`DrvKitC`]);
//! * [`drv_serve`] — the run loop over a C driver's ops table (the
//!   loop is the runtime's; the C side never writes one);
//! * `drv_mmio_*` — the volatile accessors (see `drv.h`).
//!
//! `include/drv.h` mirrors this module (the layout is pinned from
//! both sides: the size asserts here, `static_assert`s there);
//! `include/netbsd_compat.h` maps the NetBSD `bus_space_*` vocabulary
//! onto the accessors, so a port becomes mechanical.
//!
//! The table's `probe` runs inside `drv_serve` before the loop: a
//! nonzero return exits with that code (the supervisor's failure
//! accounting — the same `ud2` convention the Rust compositions use).

use core::ffi::c_void;

use crate::chardev::{CharDev, CharInfo};
use crate::kit::{IrqCap, Kit};
use crate::serve;
use crate::frame::FrameResolverReal;

/// The ops table's version this runtime speaks (bumped on
/// incompatible changes — a table whose version it does not know is
/// refused, not guessed).
pub const DRV_OPS_VERSION: u64 = 1;

/// The IRQ caps a kit may convey (devabi's birthright bound).
pub const DRV_IRQ_MAX: usize = devabi::DRIVER_BIRTHRIGHT_IRQ_MAX;

/// The C ops table: the driver's whole surface. `None` (NULL) slots
/// have defined defaults — `read`/`write` move nothing, `flush`
/// succeeds, `intr` ignores — so a minimal driver fills exactly what
/// it has.
///
/// Every function receives the driver's own `ctx` back (the C side's
/// one register of state; the runtime stores nothing else).
#[repr(C)]
pub struct DrvOps {
    /// Must be [`DRV_OPS_VERSION`].
    pub version: u64,
    /// `int (*)(void *ctx)` — bring the device up; nonzero = refuse
    /// (the task exits with the code, the supervisor counts).
    pub probe: Option<unsafe extern "C" fn(ctx: *mut c_void) -> i32>,
    /// `size_t (*)(void *ctx, uint8_t *buf, size_t len)` — drain up
    /// to `len` received bytes; returns how many.
    pub read: Option<unsafe extern "C" fn(ctx: *mut c_void, buf: *mut u8, len: usize) -> usize>,
    /// `size_t (*)(void *ctx, const uint8_t *buf, size_t len)` — push
    /// up to `len` bytes; returns how many.
    pub write: Option<unsafe extern "C" fn(ctx: *mut c_void, buf: *const u8, len: usize) -> usize>,
    /// `int (*)(void *ctx)` — drain the transmitter; nonzero = done.
    pub flush: Option<unsafe extern "C" fn(ctx: *mut c_void) -> i32>,
    /// `void (*)(void *ctx, uint64_t line)` — the interrupt branch's
    /// body (the runtime does the ACK).
    pub intr: Option<unsafe extern "C" fn(ctx: *mut c_void, line: u64)>,
}

// The table's layout is contract: the C header's static_asserts and
// this assert must agree.
const _: () = assert!(core::mem::size_of::<DrvOps>() == 6 * 8);
const _: () = assert!(core::mem::offset_of!(DrvOps, version) == 0);
const _: () = assert!(core::mem::offset_of!(DrvOps, probe) == 8);
const _: () = assert!(core::mem::offset_of!(DrvOps, read) == 16);
const _: () = assert!(core::mem::offset_of!(DrvOps, write) == 24);
const _: () = assert!(core::mem::offset_of!(DrvOps, flush) == 32);
const _: () = assert!(core::mem::offset_of!(DrvOps, intr) == 40);

/// The discovered endowment, `repr(C)` — `drv.h`'s `drv_kit_t`.
#[repr(C)]
pub struct DrvKitC {
    /// The driver's own AS cap (self-mappings — the tranche's
    /// `ROLE_SELF_AS`).
    pub as_cap: u64,
    pub service_ep: u64,
    pub device_cap: u64,
    /// The device's ECAM id (`(bus << 8) | (device << 3) | function`).
    pub device_ecam_id: u64,
    pub pool_cap: u64,
    /// The config-space window's frame cap, `0` when none was granted.
    pub config_cap: u64,
    /// The config-space window's base (physical; map it yourself or
    /// use `drv_serve`'s mapper — see `drv.h`).
    pub config_base: u64,
    pub config_len: u64,
    pub irq_count: u64,
    /// The IRQ line caps and their GSI numbers, manifest order.
    pub irq_caps: [u64; DRV_IRQ_MAX],
    pub irq_lines: [u64; DRV_IRQ_MAX],
}

// `drv.h`'s static_asserts mirror these: nine u64 words (the
// authorities, the config triple, the count) then the two fixed
// arrays.
const _: () = assert!(core::mem::size_of::<DrvKitC>() == 9 * 8 + 2 * DRV_IRQ_MAX * 8);
const _: () = assert!(core::mem::offset_of!(DrvKitC, irq_caps) == 9 * 8);
const _: () = assert!(core::mem::offset_of!(DrvKitC, irq_lines) == 9 * 8 + DRV_IRQ_MAX * 8);

/// The most firmware files the extended kit reports (the manifest's
/// `FIRMWARE_MAX`).
pub const DRV_FIRMWARE_MAX: usize = 24;

/// One staged firmware file of the extended kit.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrvFirmwareC {
    pub cap: u64,
    pub len: u64,
    /// The name's word: `drv_name_word("navi10_sos.bin")` (FNV-1a, the
    /// same `devabi::dev_name_hash`).
    pub name_word: u64,
}

/// The most register-file windows the extended kit reports.
pub const DRV_WINDOW_MAX: usize = 8;

/// One device-memory window of the extended kit.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrvWindowC {
    pub cap: u64,
    /// The window's physical base (what the BAR decode names).
    pub base: u64,
    pub len: u64,
}

/// The **extended kit**, `repr(C)` — `drv.h`'s `drv_kit2_t`: the v1 kit
/// plus what a driver with its own run loop needs (a GPU: no GIO, no
/// ops table). Discovery only — nothing here starts a loop.
#[repr(C)]
pub struct DrvKit2C {
    pub base: DrvKitC,
    /// The DMA address width the manifest declared (`<dma bits>`);
    /// `0` or 64 — no limit. Hand it to `DMA_ATTACH`.
    pub dma_bits: u64,
    /// The heap's pool (the DMA pool again when no separate fund).
    pub heap_pool_cap: u64,
    /// The captured video BIOS (read-only frame), `0` when none.
    pub vbios_cap: u64,
    pub vbios_len: u64,
    /// How many of [`DRV_WINDOW_MAX`] are real: every device-memory
    /// window the driver holds (BAR frames, the config slice included —
    /// the config slice is also in `base.config_*`).
    pub window_count: u64,
    pub windows: [DrvWindowC; DRV_WINDOW_MAX],
    /// How many of [`DRV_FIRMWARE_MAX`] are real.
    pub firmware_count: u64,
    pub firmware: [DrvFirmwareC; DRV_FIRMWARE_MAX],
}

const _: () = assert!(core::mem::size_of::<DrvWindowC>() == 3 * 8);
const _: () = assert!(core::mem::size_of::<DrvFirmwareC>() == 3 * 8);
const _: () = assert!(
    core::mem::size_of::<DrvKit2C>()
        == core::mem::size_of::<DrvKitC>()
            + 5 * 8
            + DRV_WINDOW_MAX * 3 * 8
            + 8
            + DRV_FIRMWARE_MAX * 3 * 8
);
const _: () = assert!(core::mem::offset_of!(DrvKit2C, dma_bits) == core::mem::size_of::<DrvKitC>());

/// The C driver adapter: an ops table + its ctx, driven through the
/// Rust [`CharDev`] surface (so the C driver plugs into the same
/// host-tested dispatch the Rust drivers use).
pub struct CDev {
    ops: *const DrvOps,
    ctx: *mut c_void,
    rx_capacity: u32,
}

// SAFETY: the pointers are the C driver's own, handed in once and
// handed back unchanged — the adapter only re-dereferences them on
// the driver's single thread.
unsafe impl Send for CDev {}

impl CDev {
    /// Adapts `(ops, ctx)`. The table's version must be
    /// [`DRV_OPS_VERSION`]; the `rx_capacity` is the `INFO` answer
    /// (the C side knows its ring).
    ///
    /// # Safety
    ///
    /// `ops` must point to a `DrvOps` valid for the driver's lifetime
    /// and `ctx` at whatever the driver's functions expect.
    pub unsafe fn new(ops: *const DrvOps, ctx: *mut c_void, rx_capacity: u32) -> Result<Self, u64> {
        // SAFETY: the caller's contract — the pointer names a table.
        let ops_ref = unsafe { &*ops };
        if ops_ref.version != DRV_OPS_VERSION {
            return Err(ops_ref.version);
        }
        Ok(Self { ops, ctx, rx_capacity })
    }

    /// The table reference (the adapter's private route).
    ///
    /// # Safety
    ///
    /// Only on the driver's thread (the adapter's construction
    /// contract).
    unsafe fn ops(&self) -> &DrvOps {
        // SAFETY: constructed valid, single-threaded by contract.
        unsafe { &*self.ops }
    }
}

impl CharDev for CDev {
    fn info(&self) -> CharInfo {
        CharInfo { rx_capacity: self.rx_capacity }
    }

    fn read(&mut self, buf: &mut [u8]) -> usize {
        // SAFETY: the driver's own ctx on its own thread; the buffer
        // is writable for `buf.len()` and the driver's contract says
        // it writes at most that.
        unsafe {
            match self.ops().read {
                Some(f) => f(self.ctx, buf.as_mut_ptr(), buf.len()),
                None => 0,
            }
        }
    }

    fn write(&mut self, buf: &[u8]) -> usize {
        // SAFETY: as `read`, read-only side.
        unsafe {
            match self.ops().write {
                Some(f) => f(self.ctx, buf.as_ptr(), buf.len()),
                None => 0,
            }
        }
    }

    fn flush(&mut self) -> bool {
        // SAFETY: as `read`.
        unsafe {
            match self.ops().flush {
                Some(f) => f(self.ctx) != 0,
                None => true,
            }
        }
    }

    fn intr(&mut self, line: u64) {
        // SAFETY: as `read`.
        unsafe {
            if let Some(f) = self.ops().intr {
                f(self.ctx, line);
            }
        }
    }
}

/// `drv_discover(tranche_va)`: the birthright tranche (the boot page
/// the loader baked at the C `main`'s own `arg0`) into a C kit.
/// Returns 0, or 1 when a mandatory authority is missing (the
/// birthright contract was violated — the driver should exit).
///
/// # Safety
///
/// `out` must point to writable `DrvKitC` memory; `tranche_va` must
/// name the loader-mapped tranche page (a 4 KiB, page-aligned VA).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drv_discover(out: *mut DrvKitC, tranche_va: u64) -> i32 {
    if out.is_null() {
        return 1;
    }
    let Some(kit) = discover_tranche(tranche_va) else {
        return 1;
    };
    // SAFETY: the out-pointer is writable by contract.
    unsafe { *out = kit_into_c(&kit) };
    0
}

/// `drv_discover2(tranche_va)`: [`drv_discover`] plus the extended
/// fields — the entry of a driver that runs its own loop. Same return
/// convention: 0, or 1 when a mandatory authority is missing.
///
/// # Safety
///
/// As [`drv_discover`], with `out` a writable `DrvKit2C`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drv_discover2(out: *mut DrvKit2C, tranche_va: u64) -> i32 {
    if out.is_null() {
        return 1;
    }
    let Some(kit) = discover_tranche(tranche_va) else {
        return 1;
    };
    // SAFETY: the out-pointer is writable by contract.
    unsafe { out.write(kit2_into_c(&kit)) };
    0
}

/// The extended kit in its C shape.
fn kit2_into_c(kit: &Kit) -> DrvKit2C {
    let mut out = DrvKit2C {
        base: kit_into_c(kit),
        dma_bits: kit.device.dma_bits as u64,
        heap_pool_cap: kit.heap_pool,
        vbios_cap: 0,
        vbios_len: 0,
        window_count: 0,
        windows: [DrvWindowC::default(); DRV_WINDOW_MAX],
        firmware_count: 0,
        firmware: [DrvFirmwareC::default(); DRV_FIRMWARE_MAX],
    };
    for (i, f) in kit.firmware.iter().take(DRV_FIRMWARE_MAX).enumerate() {
        out.firmware[i] = DrvFirmwareC { cap: f.cap, len: f.len, name_word: f.name_word };
        out.firmware_count = i as u64 + 1;
    }
    if let Some(v) = &kit.vbios {
        out.vbios_cap = v.cap;
        out.vbios_len = v.len;
    }
    for (i, w) in kit.windows.iter().take(DRV_WINDOW_MAX).enumerate() {
        out.windows[i] = DrvWindowC { cap: w.cap, base: w.base, len: w.len };
        out.window_count = i as u64 + 1;
    }
    out
}

/// The name word a firmware file is found by (`drv_kit2_t.firmware`):
/// `devabi::dev_name_hash` of the NUL-terminated `name`.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drv_name_word(name: *const core::ffi::c_char) -> u64 {
    // SAFETY: the caller's contract.
    let bytes = unsafe { core::ffi::CStr::from_ptr(name) }.to_bytes();
    devabi::dev_name_hash(bytes)
}

/// The tranche walk behind both entries (the page at `arg0` — the
/// loader's birthright contract; fail-closed, never a guess).
fn discover_tranche(tranche_va: u64) -> Option<Kit> {
    if tranche_va == 0 || tranche_va & 0xFFF != 0 {
        return None;
    }
    // SAFETY: the loader mapped the tranche page at `arg0` before
    // TASK_START; the page is the process's own boot protocol.
    let page = unsafe { core::slice::from_raw_parts(tranche_va as *const u8, 4096) };
    Kit::discover_page(page)
}

/// The C entry: discover, probe, bind, serve — the whole driver.
///
/// `ops`/`ctx` are the C driver; `rx_capacity` its `INFO` answer. The
/// probe runs before the loop: a nonzero return exits with that code
/// (the supervisor's failure accounting). Returns the loop's raw exit
/// word (the same convention the Rust compositions use — `ud2` with
/// the code; the C side's `main` decides what to do with it).
///
/// # Safety
///
/// `ops` must point to a `DrvOps` valid for the driver's lifetime,
/// `ctx` at whatever the driver's functions expect.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drv_serve(
    ops: *const DrvOps,
    ctx: *mut c_void,
    rx_capacity: u32,
    tranche_va: u64,
) -> i64 {
    if ops.is_null() {
        return 1;
    }
    let Some(kit) = discover_tranche(tranche_va) else {
        return 1;
    };
    // SAFETY: the caller's contract on `ops`.
    let mut dev = match unsafe { CDev::new(ops, ctx, rx_capacity) } {
        Ok(dev) => dev,
        Err(version) => return 100 + version as i64, // a table we do not speak
    };
    // The probe: the driver's own bring-up, before any request.
    // SAFETY: as `CDev::new`.
    if let Some(probe) = unsafe { (*ops).probe } {
        // SAFETY: the driver's own ctx on its own thread.
        let code = unsafe { probe(ctx) };
        if code != 0 {
            return code as i64;
        }
    }
    let bind = serve::bind_irqs(&kit);
    if bind != 0 {
        return bind as i64;
    }
    let mut resolver = FrameResolverReal::new(kit.as_cap);
    serve::run(&mut dev, &mut resolver, &kit) as i64
}

/// The kit in its C shape.
fn kit_into_c(kit: &Kit) -> DrvKitC {
    let mut out = DrvKitC {
        as_cap: kit.as_cap,
        service_ep: kit.service_ep,
        device_cap: kit.device.cap,
        device_ecam_id: kit.device.ecam_id,
        pool_cap: kit.pool,
        config_cap: 0,
        config_base: 0,
        config_len: 0,
        irq_count: kit.irqs.len() as u64,
        irq_caps: [0; DRV_IRQ_MAX],
        irq_lines: [0; DRV_IRQ_MAX],
    };
    if let Some(w) = &kit.config {
        out.config_cap = w.cap;
        out.config_base = w.base;
        out.config_len = w.len;
    }
    for (i, IrqCap { cap, line }) in kit.irqs.iter().take(DRV_IRQ_MAX).enumerate() {
        out.irq_caps[i] = *cap;
        out.irq_lines[i] = *line as u64;
    }
    out
}

// ---------------------------------------------------------------------------
// The volatile accessors (drv.h's drv_mmio_* — the register files)
// ---------------------------------------------------------------------------

/// SAFETY contract for all of them: `base` names device memory valid
/// for `off + width` — the C side's burden, the same one Rust's
/// [`crate::mmio::Mmio`] carries.

/// `uint8_t drv_mmio_r8(const uint8_t *base, uint64_t off)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drv_mmio_r8(base: *const u8, off: u64) -> u8 {
    // SAFETY: the caller's contract (device memory, in bounds).
    unsafe { base.add(off as usize).read_volatile() }
}

/// `void drv_mmio_w8(uint8_t *base, uint64_t off, uint8_t v)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drv_mmio_w8(base: *mut u8, off: u64, v: u8) {
    // SAFETY: see `drv_mmio_r8`.
    unsafe { base.add(off as usize).write_volatile(v) }
}

/// `uint16_t drv_mmio_r16(const uint16_t *base, uint64_t off)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drv_mmio_r16(base: *const u16, off: u64) -> u16 {
    // SAFETY: see `drv_mmio_r8`.
    unsafe { base.add(off as usize).read_volatile() }
}

/// `void drv_mmio_w16(uint16_t *base, uint64_t off, uint16_t v)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drv_mmio_w16(base: *mut u16, off: u64, v: u16) {
    // SAFETY: see `drv_mmio_r8`.
    unsafe { base.add(off as usize).write_volatile(v) }
}

/// `uint32_t drv_mmio_r32(const uint32_t *base, uint64_t off)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drv_mmio_r32(base: *const u32, off: u64) -> u32 {
    // SAFETY: see `drv_mmio_r8`.
    unsafe { base.add(off as usize).read_volatile() }
}

/// `void drv_mmio_w32(uint32_t *base, uint64_t off, uint32_t v)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drv_mmio_w32(base: *mut u32, off: u64, v: u32) {
    // SAFETY: see `drv_mmio_r8`.
    unsafe { base.add(off as usize).write_volatile(v) }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_extended_kit_reports_windows_dma_width_heap_and_vbios() {
        use crate::kit::{DeviceCap, VbiosCap, WindowCap};
        let windows: alloc::vec::Vec<WindowCap> = (0..10)
            .map(|i| WindowCap { cap: 0x40 + i, base: 0xE000_0000 + i * 0x1000, len: 0x1000 })
            .collect();
        let kit = Kit {
            as_cap: 1,
            service_ep: 2,
            device: DeviceCap { cap: 3, ecam_id: 0x300, dma_bits: 40 },
            irqs: alloc::vec::Vec::new(),
            pool: 5,
            config: None,
            windows,
            vbios: Some(VbiosCap { cap: 0x70, len: 0x1_0000 }),
            heap_pool: 6,
            firmware: alloc::vec![crate::kit::FirmwareCap { cap: 9, len: 77, name_word: 5 }],
        };
        let c = kit2_into_c(&kit);
        assert_eq!((c.base.pool_cap, c.heap_pool_cap), (5, 6));
        assert_eq!(c.dma_bits, 40);
        assert_eq!((c.vbios_cap, c.vbios_len), (0x70, 0x1_0000));
        assert_eq!(c.window_count, DRV_WINDOW_MAX as u64, "clamped, never overrun");
        assert_eq!((c.windows[0].cap, c.windows[7].base), (0x40, 0xE000_7000));
        assert_eq!((c.firmware_count, c.firmware[0].cap, c.firmware[0].len), (1, 9, 77));
        let none = kit2_into_c(&Kit { vbios: None, windows: alloc::vec::Vec::new(), ..kit });
        assert_eq!((none.vbios_cap, none.window_count), (0, 0));
    }

    /// A C-shaped driver written in Rust: the vtable's proof that the
    /// C ABI path drives the same host-tested dispatch. (Edition
    /// 2024 has no `static mut` references — the state rides a
    /// `Mutex`, the test's single thread makes it uncontended.)
    struct EchoState {
        rx: alloc::vec::Vec<u8>,
        tx: alloc::vec::Vec<u8>,
        probed: bool,
        interrupted: alloc::vec::Vec<u64>,
    }

    static ECHO: std::sync::Mutex<EchoState> = std::sync::Mutex::new(EchoState {
        rx: alloc::vec::Vec::new(),
        tx: alloc::vec::Vec::new(),
        probed: false,
        interrupted: alloc::vec::Vec::new(),
    });

    unsafe extern "C" fn probe(_ctx: *mut c_void) -> i32 {
        ECHO.lock().unwrap().probed = true;
        0
    }

    unsafe extern "C" fn read(_ctx: *mut c_void, buf: *mut u8, len: usize) -> usize {
        // SAFETY: the buffer is the dispatcher's frame window, `len`
        // bytes writable — the resolver's contract.
        unsafe {
            let mut state = ECHO.lock().unwrap();
            let n = len.min(state.rx.len());
            for i in 0..n {
                *buf.add(i) = state.rx[i];
            }
            state.rx.drain(..n);
            n
        }
    }

    unsafe extern "C" fn write(_ctx: *mut c_void, buf: *const u8, len: usize) -> usize {
        // SAFETY: as `read`, read-only side.
        unsafe {
            let mut state = ECHO.lock().unwrap();
            for i in 0..len {
                state.tx.push(*buf.add(i));
            }
            len
        }
    }

    unsafe extern "C" fn flush(_ctx: *mut c_void) -> i32 {
        1
    }

    unsafe extern "C" fn intr(_ctx: *mut c_void, line: u64) {
        ECHO.lock().unwrap().interrupted.push(line);
    }

    const OPS: DrvOps = DrvOps {
        version: DRV_OPS_VERSION,
        probe: Some(probe),
        read: Some(read),
        write: Some(write),
        flush: Some(flush),
        intr: Some(intr),
    };

    #[test]
    fn the_table_layout_is_pinned() {
        assert_eq!(core::mem::size_of::<DrvOps>(), 48);
        assert_eq!(core::mem::size_of::<DrvKitC>(), 9 * 8 + 2 * 4 * 8);
        assert_eq!(core::mem::offset_of!(DrvKitC, irq_caps), 72);
    }

    #[test]
    fn the_ops_table_drives_the_rust_dispatch() {
        {
            let mut state = ECHO.lock().unwrap();
            state.rx.clear();
            state.tx.clear();
            state.probed = false;
            state.interrupted.clear();
            state.rx.extend_from_slice(b"ok");
        }
        // SAFETY: `OPS` is a const table; the ctx is unused (0).
        let mut dev = unsafe { CDev::new(&OPS, core::ptr::null_mut(), 64).unwrap() };
        assert_eq!(dev.info().rx_capacity, 64);

        // READ through the C table.
        let mut resolver = crate::frame::FrameResolverFake::new();
        let mut frame_bytes = alloc::vec![0u8; 8];
        resolver.add(0x50, core::mem::take(&mut frame_bytes), false);
        let inv = serve::Invocation {
            brand: 1,
            marker: serve::OPC_CALL,
            resume_cap: 0x91,
            data: [gio::GIO_OP_READ, 3, 0, 8],
            caps: [0x50, gio::VOID_CAP, gio::VOID_CAP, gio::VOID_CAP],
        };
        let out = serve::dispatch(&mut dev, &mut resolver, &inv, &mut |_| {}).unwrap();
        assert_eq!(out, [3, gio::GIO_OK, 2, 0]);
        assert_eq!(&resolver.bytes(0x50).unwrap()[..2], b"ok");

        // WRITE through the C table.
        resolver.add(0x51, alloc::vec![b'C'; 2], false);
        let inv = serve::Invocation {
            brand: 1,
            marker: serve::OPC_CALL,
            resume_cap: 0x91,
            data: [gio::GIO_OP_WRITE, 4, 0, 2],
            caps: [0x51, gio::VOID_CAP, gio::VOID_CAP, gio::VOID_CAP],
        };
        let out = serve::dispatch(&mut dev, &mut resolver, &inv, &mut |_| {}).unwrap();
        assert_eq!(out, [4, gio::GIO_OK, 2, 0]);
        assert_eq!(ECHO.lock().unwrap().tx, b"CC");

        // The IRQ branch through the C table.
        let inv = serve::Invocation {
            brand: devabi::DRIVER_IRQ_BRAND,
            marker: serve::OPC_NOTIFY,
            resume_cap: 0,
            data: [9, 0, 0, 0],
            caps: [gio::VOID_CAP; 4],
        };
        let out = serve::dispatch(&mut dev, &mut resolver, &inv, &mut |_| {});
        assert!(out.is_none());
        assert_eq!(ECHO.lock().unwrap().interrupted, alloc::vec![9]);
    }

    #[test]
    fn a_wrong_versioned_table_is_refused() {
        let bad = DrvOps { version: 99, ..OPS };
        // SAFETY: the table is a local; no calls happen on refusal.
        let adapted = unsafe { CDev::new(&bad, core::ptr::null_mut(), 64) };
        assert_eq!(adapted.err(), Some(99));
    }

    #[test]
    fn the_mmio_accessors_are_their_c_names() {
        let mut page = [0u32; 16];
        // SAFETY: the array is the test's own; offsets in bounds.
        unsafe {
            drv_mmio_w32(page.as_mut_ptr(), 4, 0x1234_5678);
            assert_eq!(drv_mmio_r32(page.as_ptr(), 4), 0x1234_5678);
            let bytes = page.as_mut_ptr() as *mut u8;
            drv_mmio_w8(bytes, 0, 0xA5);
            assert_eq!(drv_mmio_r8(bytes as *const u8, 0), 0xA5);
            let halves = page.as_mut_ptr() as *mut u16;
            drv_mmio_w16(halves, 2, 0xBEEF);
            assert_eq!(drv_mmio_r16(halves as *const u16, 2), 0xBEEF);
        }
    }
}
