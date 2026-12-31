//! The IO-APIC: interrupts of the devices that send no messages of their
//! own (HPET, PS/2, the SCI of ACPI).
//!
//! A line's redirection entry says how the line fires, whether it is
//! masked and where its interrupt goes. The vector is the kernel's
//! ([`crate::irq::gsi_vector`]); whoever binds the line chooses only the
//! trigger mode.
//!
//! A line's interrupt passes through remapping like any other: the
//! redirection entry then names a remapping entry ([`LineRemap`]), and
//! that one knows the CPU. Vector and trigger mode are the same in both:
//! the IO-APIC finds the line an EOI reopens by its vector, and the EOI is
//! broadcast only for an interrupt that arrived as level.

use core::sync::atomic::{AtomicU64, Ordering};

use spin::Once;

use system_types::traits::irq::{CpuId, IrqController, IrqError, IrqId, Polarity, TriggerMode};

use crate::iommu::Mmio;
use crate::irq::{MAX_GSI, gsi_vector};
use crate::state::HhdmView;

/// Interrupt remapping as the IO-APIC needs it.
pub trait LineRemap: Send + Sync {
    /// Points the remapping entry of `line` at a CPU (APIC ID). Returns
    /// how the line names that entry instead of a CPU.
    fn direct(&self, line: u32, vector: u8, apic: u32, level: bool) -> Result<Named, IrqError>;

    /// The remapping entry has no trigger mode, so the interrupt may arrive
    /// as edge and its EOI may never be broadcast: the IO-APIC is told
    /// itself that a level interrupt has been served.
    fn loses_level(&self) -> bool {
        false
    }
}

/// What a redirection entry holds besides vector and trigger mode when it
/// names a remapping entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named {
    low: u32,
    high: u32,
}

impl Named {
    /// VT-d (5.1.5.1): the index in bits 63:49, its bit 15 in bit 11, and
    /// the format in bit 48.
    pub const fn by_index(index: u16) -> Self {
        Self { low: if index >> 15 != 0 { INDEX_15 } else { 0 }, high: (index as u32) << 17 | REMAPPED }
    }

    /// AMD-Vi: the entry is the one at the vector's number.
    pub const BY_VECTOR: Self = Self { low: 0, high: 0 };
}

/// The two registers of the window: which one, and its value.
const SELECT: u64 = 0x00;
const DATA: u64 = 0x10;

/// Takes the vector of a level interrupt that has been served. Chips of
/// version 0x20 and later have it.
const EOI: u64 = 0x40;

/// Bits 23:16 — the number of the last line, 7:0 — the version.
const VERSION: u8 = 0x01;
/// Line 0's entry, low word; the high one follows, then line 1's.
const ENTRIES: u8 = 0x10;

/// Low word of an entry (bits 7:0 — the vector).
const INDEX_15: u32 = 1 << 11;
const DELIVERY_PENDING: u32 = 1 << 12;
const ACTIVE_LOW: u32 = 1 << 13;
const REMOTE_IRR: u32 = 1 << 14;
const LEVEL: u32 = 1 << 15;
const MASKED: u32 = 1 << 16;
/// High word: the entry names a remapping entry.
const REMAPPED: u32 = 1 << 16;

/// Lines with a vector of the kernel's.
const LINES: usize = MAX_GSI as usize;

/// The registers and what was last written to them: they are as slow to
/// read as to write, and every interrupt asks how its line fires.
struct Window {
    mmio: Mmio,
    phys: u64,
    /// The low words as they are meant to be.
    low: [u32; LINES],
    /// Lines whose entry is being changed: closed until it is done,
    /// whatever `low` says.
    changing: u32,
}

impl Window {
    fn read(&self, reg: u8) -> u32 {
        // SAFETY: the registers of the IO-APIC the MADT names.
        unsafe {
            self.mmio.write32(self.phys, SELECT, u32::from(reg));
            self.mmio.read32(self.phys, DATA)
        }
    }

    fn write(&self, reg: u8, v: u32) {
        // SAFETY: as above.
        unsafe {
            self.mmio.write32(self.phys, SELECT, u32::from(reg));
            self.mmio.write32(self.phys, DATA, v);
        }
    }

    fn mask(&mut self, line: usize, masked: bool) {
        let low = self.low[line] & !MASKED | if masked { MASKED } else { 0 };
        if low != self.low[line] {
            self.low[line] = low;
            if self.changing & 1 << line == 0 {
                self.write(low_word(line), low);
            }
        }
    }
}

const fn low_word(line: usize) -> u8 {
    ENTRIES + 2 * line as u8
}

/// How a line is set up.
#[derive(Clone, Copy)]
struct Line {
    vector: u8,
    apic: u32,
    level: bool,
    active_low: bool,
}

pub struct IoApic {
    lines: u32,
    remap: Option<&'static dyn LineRemap>,
    /// Taken before `window`. Interrupts take only that one, and it is
    /// not held while a remapping unit confirms a change.
    setup: ksync::Mutex<[Line; LINES]>,
    window: ksync::Mutex<Window>,
    /// Tell the chip which level interrupts have been served.
    explicit_eoi: bool,
    /// Lines given a trigger mode by a binder (`set_trigger`): only these
    /// are opened by an ack — the others stay as boot left them.
    moded: AtomicU64,
}

static IOAPIC: Once<IoApic> = Once::new();

/// The controller, if there is one: an interrupt must not panic.
pub fn try_ioapic() -> Option<&'static IoApic> {
    IOAPIC.get()
}

/// The controller (after [`init`]).
pub fn ioapic() -> &'static IoApic {
    IOAPIC.get().expect("no IO-APIC")
}

/// Takes the IO-APIC over from the firmware: every line has its vector,
/// goes to the CPU `apic` (APIC ID) and is masked.
pub fn init(
    mmio_phys: u64,
    hhdm: HhdmView,
    remap: Option<&'static dyn LineRemap>,
    apic: CpuId,
) -> Result<(), IrqError> {
    let io = IoApic::new(mmio_phys, hhdm, remap, apic)?;
    IOAPIC.call_once(|| io);
    Ok(())
}

impl IoApic {
    fn new(
        phys: u64,
        hhdm: HhdmView,
        remap: Option<&'static dyn LineRemap>,
        apic: CpuId,
    ) -> Result<Self, IrqError> {
        let window = Window { mmio: Mmio::new(hhdm.base()), phys, low: [MASKED; LINES], changing: 0 };
        // Newer chips have 120 lines, as many as 8-bit indices reach.
        let version = window.read(VERSION);
        let all = ((version >> 16 & 0xFF) as usize + 1).min(120);
        // A chip that cannot be told: its lines pass as they are.
        let remap = remap.filter(|remap| {
            let good = !remap.loses_level() || version & 0xFF >= 0x20;
            if !good {
                crate::debug::log("ioapic: no EOI register, its lines are not remapped\n");
            }
            good
        });
        let explicit_eoi = remap.is_some_and(|remap| remap.loses_level());
        for line in 0..all {
            window.write(low_word(line), MASKED);
            window.write(low_word(line) + 1, 0);
        }
        let line = Line { vector: 0, apic: apic.as_u32(), level: false, active_low: false };
        let io = Self {
            lines: all.min(LINES) as u32,
            remap,
            setup: ksync::Mutex::new([line; LINES]),
            window: ksync::Mutex::new(window),
            explicit_eoi,
            moded: AtomicU64::new(0),
        };
        for at in 0..io.lines {
            io.set_up(&mut io.setup.lock(), at as usize, Line { vector: gsi_vector(at), ..line })?;
        }
        Ok(io)
    }

    fn line(&self, irq: IrqId) -> Result<usize, IrqError> {
        if irq.as_u32() < self.lines { Ok(irq.as_u32() as usize) } else { Err(IrqError::InvalidIrq) }
    }

    /// High word of an entry that names its CPU itself: 8 bits, and 0xFF
    /// is all of them.
    fn direct(apic: u32) -> Result<u32, IrqError> {
        if apic < 0xFF { Ok(apic << 24) } else { Err(IrqError::Unsupported) }
    }

    /// Makes a line what `new` says. It stays masked or open as it was;
    /// if that fails, it stays masked.
    fn set_up(&self, lines: &mut [Line; LINES], at: usize, new: Line) -> Result<(), IrqError> {
        // The halves of the entry and the remapping entry change one by
        // one and disagree in between: the line is closed meanwhile.
        {
            let mut window = self.window.lock();
            window.changing |= 1 << at;
            window.write(low_word(at), window.low[at] | MASKED);
        }
        let target = match self.remap {
            None => Self::direct(new.apic).map(|high| (0, high)),
            Some(remap) => {
                remap.direct(at as u32, new.vector, new.apic, new.level).map(|name| (name.low, name.high))
            }
        };
        let mut window = self.window.lock();
        window.changing &= !(1 << at);
        let (mut low, high) = target.inspect_err(|_| window.low[at] |= MASKED)?;
        low |= u32::from(new.vector);
        if new.level {
            low |= LEVEL;
        }
        if new.active_low {
            low |= ACTIVE_LOW;
        }
        // An ack or a mask of this moment is in `low` already.
        low |= window.low[at] & MASKED;
        window.low[at] = low;
        window.write(low_word(at) + 1, high);
        window.write(low_word(at), low);
        lines[at] = new;
        Ok(())
    }

    /// Reception closes a level line: until the driver has served the
    /// device, an EOI would bring the same interrupt again. `IRQ_ACK`
    /// opens it. Returns whether [`Self::served`] is to follow the EOI.
    pub fn mask_if_level(&self, line: u32) -> bool {
        if line >= self.lines {
            return false;
        }
        let mut window = self.window.lock();
        let level = window.low[line as usize] & LEVEL != 0;
        if level {
            window.mask(line as usize, true);
        }
        level && self.explicit_eoi
    }

    /// The CPU is done with a level interrupt of the line. Once more than
    /// needed is harmless: a line still asserted fires again.
    pub fn served(&self, line: u32) {
        let window = self.window.lock();
        // SAFETY: the registers of the IO-APIC the MADT names; the chip has
        // this one (`new`).
        unsafe { window.mmio.write32(window.phys, EOI, window.low[line as usize] & 0xFF) };
    }
}

impl IrqController for IoApic {
    fn lines(&self) -> u32 {
        self.lines
    }

    fn set_trigger(&self, irq: IrqId, mode: TriggerMode, polarity: Polarity) -> Result<(), IrqError> {
        let at = self.line(irq)?;
        let mut lines = self.setup.lock();
        let new = Line {
            level: mode == TriggerMode::Level,
            active_low: polarity == Polarity::ActiveLow,
            ..lines[at]
        };
        self.set_up(&mut lines, at, new)?;
        self.moded.fetch_or(1 << at, Ordering::Release);
        Ok(())
    }

    fn route(&self, irq: IrqId, cpu: CpuId) -> Result<(), IrqError> {
        let at = self.line(irq)?;
        let mut lines = self.setup.lock();
        let new = Line { apic: cpu.as_u32(), ..lines[at] };
        // One word knows the CPU: the line stays open.
        match self.remap {
            Some(remap) => {
                remap.direct(at as u32, new.vector, new.apic, new.level)?;
            }
            None => {
                let high = Self::direct(new.apic)?;
                self.window.lock().write(low_word(at) + 1, high);
            }
        }
        lines[at] = new;
        Ok(())
    }

    fn mask(&self, irq: IrqId) -> Result<(), IrqError> {
        let at = self.line(irq)?;
        self.window.lock().mask(at, true);
        Ok(())
    }

    fn unmask(&self, irq: IrqId) -> Result<(), IrqError> {
        let at = self.line(irq)?;
        self.window.lock().mask(at, false);
        Ok(())
    }

    fn ack(&self, irq: IrqId) -> Result<(), IrqError> {
        let at = self.line(irq)?;
        if self.moded.load(Ordering::Acquire) & 1 << at != 0 {
            self.window.lock().mask(at, false);
        }
        Ok(())
    }

    fn pending(&self, irq: IrqId) -> Result<bool, IrqError> {
        let at = self.line(irq)?;
        // Edge lines show only a message on its way.
        Ok(self.window.lock().read(low_word(at)) & (REMOTE_IRR | DELIVERY_PENDING) != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support;
    use crate::vtd_model::{Device, Handle, IoApicModel, plug};

    fn board(remap: Option<&'static dyn LineRemap>) -> (IoApic, Handle) {
        test_support::setup();
        let (base, handle) = plug(Device::IoApic(IoApicModel::new()));
        (IoApic::new(base, crate::state::hhdm(), remap, CpuId::new(2)).unwrap(), handle)
    }

    fn sent(handle: Handle, line: usize) -> Option<(u64, u32)> {
        handle.ioapic(|io| io.raise(line))
    }

    #[test]
    fn a_line_without_remapping_names_its_cpu() {
        let (io, model) = board(None);
        let irq = IrqId::new(5);
        assert_eq!(io.lines(), 24);
        assert!((0..24).all(|line| sent(model, line).is_none()), "the firmware's open lines are closed");
        io.unmask(irq).unwrap();
        assert_eq!(sent(model, 5), Some((0xFEE0_2000, u32::from(gsi_vector(5)))));
        io.route(irq, CpuId::new(0xFE)).unwrap();
        assert_eq!(sent(model, 5), Some((0xFEEF_E000, u32::from(gsi_vector(5)))), "still open");
        for apic in [0xFF, 0x102] {
            assert_eq!(io.route(irq, CpuId::new(apic)), Err(IrqError::Unsupported));
        }
        assert_eq!(sent(model, 5), Some((0xFEEF_E000, u32::from(gsi_vector(5)))), "a refusal changes nothing");
        assert_eq!(io.unmask(IrqId::new(24)), Err(IrqError::InvalidIrq));
        let (base, _) = plug(Device::IoApic(IoApicModel::new()));
        let far = IoApic::new(base, crate::state::hhdm(), None, CpuId::new(0x102));
        assert_eq!(far.err(), Some(IrqError::Unsupported), "not the CPU 0x02");
    }

    #[test]
    fn a_level_line_is_closed_at_reception_and_opened_by_the_ack() {
        let (io, model) = board(None);
        let irq = IrqId::new(9);
        // Nobody chose a mode: an ack does not open the line.
        io.ack(irq).unwrap();
        assert_eq!(sent(model, 9), None);
        io.set_trigger(irq, TriggerMode::Level, Polarity::ActiveLow).unwrap();
        assert_eq!(sent(model, 9), None, "a mode alone does not open it");
        io.unmask(irq).unwrap();
        let vector = u32::from(gsi_vector(9));
        assert_eq!(sent(model, 9), Some((0xFEE0_2000, vector | LEVEL)));
        assert_eq!(model.ioapic(|io| io.entry(9)).0 & ACTIVE_LOW, ACTIVE_LOW);
        io.mask_if_level(9);
        assert_eq!(sent(model, 9), None);
        io.ack(irq).unwrap();
        assert_eq!(sent(model, 9), Some((0xFEE0_2000, vector | LEVEL)));
        io.set_trigger(irq, TriggerMode::Edge, Polarity::ActiveHigh).unwrap();
        io.mask_if_level(9);
        assert_eq!(sent(model, 9), Some((0xFEE0_2000, vector)), "an edge line stays open");
    }

    /// Remembers what it was asked; meanwhile a driver acks the line.
    struct Remap {
        line: std::sync::OnceLock<(&'static IoApic, Handle)>,
        seen: std::sync::Mutex<std::vec::Vec<(u32, u8, u32, bool)>>,
        refuse: std::sync::atomic::AtomicBool,
        index: u16,
    }

    impl LineRemap for Remap {
        fn direct(&self, line: u32, vector: u8, apic: u32, level: bool) -> Result<Named, IrqError> {
            if self.refuse.load(Ordering::Relaxed) {
                return Err(IrqError::Unsupported);
            }
            if let Some((io, model)) = self.line.get() {
                let closed = sent(*model, line as usize).is_none();
                io.unmask(IrqId::new(line)).unwrap();
                assert_eq!(sent(*model, line as usize).is_none(), closed, "an ack opened a half-made entry");
            }
            self.seen.lock().unwrap().push((line, vector, apic, level));
            Ok(Named::by_index(self.index + line as u16))
        }
    }

    #[test]
    fn a_remapped_line_names_its_entry() {
        let remap: &'static Remap = std::boxed::Box::leak(std::boxed::Box::new(Remap {
            line: Default::default(),
            seen: Default::default(),
            refuse: Default::default(),
            index: 0x8001,
        }));
        let (io, model) = board(Some(remap));
        let io: &'static IoApic = std::boxed::Box::leak(std::boxed::Box::new(io));
        assert!(remap.line.set((io, model)).is_ok());
        assert_eq!(remap.seen.lock().unwrap().len(), 24);
        remap.seen.lock().unwrap().clear();
        let (irq, vector) = (IrqId::new(3), gsi_vector(3));
        io.unmask(irq).unwrap();
        // Index 0x8004: bit 15 of it is bit 2 of the address.
        let address = 0xFEE0_0000 | 4 << 5 | 1 << 4 | 1 << 2;
        assert_eq!(sent(model, 3), Some((address, u32::from(vector))));
        // Any CPU: the redirection entry does not know it.
        io.route(irq, CpuId::new(0x1234)).unwrap();
        io.set_trigger(irq, TriggerMode::Level, Polarity::ActiveHigh).unwrap();
        assert_eq!(sent(model, 3), Some((address, u32::from(vector) | LEVEL)), "open as before");
        assert_eq!(*remap.seen.lock().unwrap(), [(3, vector, 0x1234, false), (3, vector, 0x1234, true)]);
        // A masked line acked during the change is open after it.
        io.mask(irq).unwrap();
        io.set_trigger(irq, TriggerMode::Level, Polarity::ActiveLow).unwrap();
        assert_eq!(sent(model, 3), Some((address, u32::from(vector) | LEVEL)));
        // An entry nobody could change: the line is closed, and an ack
        // opens it as it was last set up.
        remap.refuse.store(true, Ordering::Relaxed);
        assert!(io.set_trigger(irq, TriggerMode::Edge, Polarity::ActiveHigh).is_err());
        assert_eq!(sent(model, 3), None);
        assert_eq!(model.ioapic(|io| io.entry(3)).0 & LEVEL, LEVEL);
    }

    /// The line, its remapping entry in the driver, the unit: together.
    #[test]
    fn a_line_passes_through_the_vtd_unit() {
        use crate::vtd_model::{Interrupt, ORDINARY_FORMAT, WRONG_SOURCE};
        let _arena = test_support::arena_lock();
        let vtd: &'static crate::iommu::tests::Board =
            std::boxed::Box::leak(std::boxed::Box::new(crate::iommu::tests::desktop(&[])));
        let (io, model) = board(Some(&vtd.vtd));
        let source = crate::iommu::tests::IOAPIC;
        let arrives = |line: usize, from: u16| {
            let (address, data) = sent(model, line).expect("the line is masked");
            vtd.rest.unit(|u| u.interrupt(from, address, data))
        };
        let vector = gsi_vector(2);
        io.unmask(IrqId::new(2)).unwrap();
        assert_eq!(arrives(2, source), Ok(Interrupt { vector, apic: 2, level: false }));
        assert_eq!(arrives(2, 0x0300), Err(WRONG_SOURCE), "a device posing as the IO-APIC");
        io.route(IrqId::new(2), CpuId::new(7)).unwrap();
        assert_eq!(arrives(2, source), Ok(Interrupt { vector, apic: 7, level: false }));
        // The SCI: level, and the model checks that both entries agree.
        let sci = IrqId::new(9);
        io.set_trigger(sci, TriggerMode::Level, Polarity::ActiveLow).unwrap();
        io.unmask(sci).unwrap();
        assert_eq!(arrives(9, source), Ok(Interrupt { vector: gsi_vector(9), apic: 2, level: true }));
        // What the driver before this one sent.
        let old = vtd.rest.unit(|u| u.interrupt(source, 0xFEE0_2000, u32::from(vector)));
        assert_eq!(old, Err(ORDINARY_FORMAT));
    }

    #[test]
    fn a_line_passes_through_the_amd_unit() {
        use crate::vtd_model::Interrupt;
        use system_types::requesters::Requesters;
        use system_types::traits::iommu::DeviceId;
        use system_types::traits::irq::MSI_IRQ_BASE;
        use system_types::traits::msix::MsiController;
        let _arena = test_support::arena_lock();
        let mut amd = crate::amd_iommu::tests::desktop(&[], &[]);
        assert!(amd.amd.take_ioapic(Some(2)));
        let amd: &'static crate::amd_iommu::tests::Board = std::boxed::Box::leak(std::boxed::Box::new(amd));
        let (io, model) = board(Some(&amd.amd));
        let source = crate::amd_iommu::tests::IOAPIC;
        let arrives = |line: usize, from: u16| {
            let (address, data) = model.ioapic(|io| io.fire(line)).expect("the line is closed");
            amd.rest.amd(|u| u.interrupt(from, address, data))
        };
        let vector = gsi_vector(2);
        io.unmask(IrqId::new(2)).unwrap();
        assert_eq!(arrives(2, source), Ok(Interrupt { vector, apic: 2, level: false }));
        assert!(arrives(2, 0x0300).is_err(), "a device posing as the IO-APIC");
        // A CPU an 8-bit destination could not name.
        io.route(IrqId::new(2), CpuId::new(0x1_0007)).unwrap();
        assert_eq!(arrives(2, source), Ok(Interrupt { vector, apic: 0x1_0007, level: false }));
        assert_eq!(io.route(IrqId::new(2), CpuId::new(u32::MAX)), Err(IrqError::Unsupported));
        assert!(!io.mask_if_level(2), "an edge line needs no EOI");

        let sci = IrqId::new(9);
        io.set_trigger(sci, TriggerMode::Level, Polarity::ActiveLow).unwrap();
        io.unmask(sci).unwrap();
        for _ in 0..3 {
            assert_eq!(arrives(9, source), Ok(Interrupt { vector: gsi_vector(9), apic: 2, level: true }));
            assert_eq!(model.ioapic(|io| io.fire(9)), None, "not again before the EOI");
            assert!(io.mask_if_level(9));
            io.served(9);
            io.ack(sci).unwrap();
        }
        // The PCI function with the same ID: its messages have entries of
        // their own, however many there are.
        let twin = Requesters::alone(DeviceId::new(u32::from(source)));
        for n in 0..40 {
            let m = amd.amd.alloc_message(IrqId::new(MSI_IRQ_BASE + n), CpuId::new(1), twin).unwrap();
            assert!(!(gsi_vector(0)..=gsi_vector(23)).contains(&(m.data as u8)), "{m:?}");
        }
        assert_eq!(arrives(9, source).map(|i| i.vector), Ok(gsi_vector(9)));
        // A vector the kernel gave to no line, or gave to a message.
        for data in [u32::from(gsi_vector(23)) + 100, 0x1FF] {
            assert!(amd.rest.amd(|u| u.interrupt(source, 0xFEE0_0000, data)).is_err());
        }
    }

    #[test]
    fn a_chip_that_cannot_be_told_is_not_remapped() {
        let _arena = test_support::arena_lock();
        let mut amd = crate::amd_iommu::tests::desktop(&[], &[]);
        assert!(!amd.amd.take_ioapic(None), "nobody knows its requester ID");
        assert!(!amd.amd.take_ioapic(Some(7)), "nor does the IVRS");
        assert!(amd.amd.take_ioapic(Some(2)));
        let amd: &'static crate::amd_iommu::tests::Board = std::boxed::Box::leak(std::boxed::Box::new(amd));
        let (base, model) = plug(Device::IoApic(IoApicModel::of_version(0x11)));
        let io = IoApic::new(base, crate::state::hhdm(), Some(&amd.amd), CpuId::new(2)).unwrap();
        io.set_trigger(IrqId::new(9), TriggerMode::Level, Polarity::ActiveLow).unwrap();
        io.unmask(IrqId::new(9)).unwrap();
        let (address, data) = sent(model, 9).unwrap();
        let source = crate::amd_iommu::tests::IOAPIC;
        let arrived = amd.rest.amd(|u| u.interrupt(source, address, data));
        assert_eq!(arrived.map(|i| (i.vector, i.apic)), Ok((gsi_vector(9), 2)));
        assert!(!io.mask_if_level(9), "the broadcast does it");
    }
}
