//! IO-APIC: внешний контроллер линий прерываний (пункт 4).
//!
//! QEMU q35: один IO-APIC (phys из MADT/bootinfo), 24 линии GSI,
//! регистровое окно — 2 порта MMIO: `IOREGSEL` (0x00) и `IOWIN`
//! (0x10, 32-битные слова). Redirect-таблица — регистры 0x10..0x3F
//! (по два на линию: lo/hi).
//!
//! ## Маршрутизация
//!
//! Каждая линия программируется redirection-entry: вектор + destination
//! (physical, APIC-ID) + trigger/polarity + маска. GSI 0..15 —
//! legacy-линии PIC (0 — timer PIT, 1 — keyboard); соответствие
//! ISA-IRQ → GSI 1:1 (без ELCR-обходов: q35 не имеет перекрёстных
//! маппингов, override-записи MADT применяет загрузчик не полностью —
//! здесь прямой диапазон).
//!
//! ## Связка с диспетчером
//!
//! `IrqController` управляет только линией; вектор выдаёт ядро
//! (единый `IRQ_BASE_VECTOR + gsi` — см. `crate::irq`).

use spin::Once;

use system_types::traits::irq::{
    CpuId, IrqController, IrqError, IrqId, Polarity, TriggerMode,
};

use crate::state::HhdmView;

// ---------- Регистры IO-APIC ----------

const IOREGSEL: u64 = 0x00;
const IOWIN: u64 = 0x10;

/// Регистр версии (ID 0x01): биты 23:16 — max redirection entries.
const REG_VERSION: u8 = 0x01;

/// База redirect-таблицы (регистр 0x10 = линия 0 lo; hi — +1).
const REDTBL_BASE: u8 = 0x10;

/// Число линий по умолчанию (QEMU q35: 24); сверяется с VER.
const DEFAULT_LINES: u32 = 24;

// ---------- Redirect entry (lo/hi) ----------

/// Младшее слово redirection entry.
#[derive(Clone, Copy, Debug)]
struct RedLo(u32);

impl RedLo {
    const VECTOR: u32 = 0xFF;
    const STATUS: u32 = 1 << 12; // ro: delivery status
    const POLARITY: u32 = 1 << 13; // 0 = active-high
    const REMOTE_IRR: u32 = 1 << 14; // ro: level-ack
    const TRIGGER: u32 = 1 << 15; // 0 = edge
    const MASK: u32 = 1 << 16;

    fn new(vector: u8) -> Self {
        Self(vector as u32)
    }
    fn with_trigger(self, mode: TriggerMode, pol: Polarity) -> Self {
        let mut v = self.0;
        v |= (mode == TriggerMode::Level) as u32 * RedLo::TRIGGER;
        v |= (pol == Polarity::ActiveLow) as u32 * RedLo::POLARITY;
        Self(v)
    }
    fn masked(self, m: bool) -> Self {
        Self((self.0 & !RedLo::MASK) | (m as u32) * RedLo::MASK)
    }
}

/// Старшее слово: destination APIC-ID в битах 59:56 (physical mode).
fn red_hi(dest: CpuId) -> u32 {
    ((dest.as_u32() & 0xFF) as u32) << 24
}

// ---------- Контроллер ----------

/// IO-APIC: линии GSI, MMIO-окно.
pub struct IoApic {
    mmio_phys: u64,
    hhdm: HhdmView,
    /// Число линий (из регистра версии).
    lines: u32,
    /// Линия → вектор (выдаёт bind; единый домен диспетчера).
    vectors: ksync::Mutex<[u8; 256]>,
}

static IOAPIC: Once<IoApic> = Once::new();

/// Контроллер (после [`init`]).
pub fn ioapic() -> &'static IoApic {
    IOAPIC.get().expect("IO-APIC не инициализирован")
}

impl IoApic {
    fn sel(&self, reg: u8) {
        // SAFETY: MMIO-окно живого IO-APIC; выровненные 32-битные слова.
        unsafe {
            core::ptr::write_volatile(
                (self.hhdm.base() + self.mmio_phys as usize + IOREGSEL as usize) as *mut u32,
                reg as u32,
            )
        }
    }

    fn read(&self, reg: u8) -> u32 {
        self.sel(reg);
        // SAFETY: см. sel.
        unsafe {
            core::ptr::read_volatile(
                (self.hhdm.base() + self.mmio_phys as usize + IOWIN as usize) as *const u32,
            )
        }
    }

    fn write(&self, reg: u8, v: u32) {
        self.sel(reg);
        // SAFETY: см. sel.
        unsafe {
            core::ptr::write_volatile(
                (self.hhdm.base() + self.mmio_phys as usize + IOWIN as usize) as *mut u32,
                v,
            )
        }
    }

    fn read_lo(&self, line: u32) -> u32 {
        self.read(REDTBL_BASE + (line * 2) as u8)
    }

    fn write_pair(&self, line: u32, lo: u32, hi: u32) {
        self.write(REDTBL_BASE + (line * 2) as u8, lo);
        self.write(REDTBL_BASE + (line * 2 + 1) as u8, hi);
    }

    /// Прочитать текущий вектор линии (0 = не настроена).
    pub fn vector_of(&self, line: u32) -> u8 {
        self.vectors.lock()[line as usize % 256]
    }
}

impl IrqController for IoApic {
    fn lines(&self) -> u32 {
        self.lines
    }

    fn set_trigger(&self, irq: IrqId, mode: TriggerMode, polarity: Polarity) -> Result<(), IrqError> {
        let line = irq.as_u32();
        if line >= self.lines {
            return Err(IrqError::InvalidIrq);
        }
        let lo = self.read_lo(line);
        let was_masked = lo & RedLo::MASK != 0;
        let entry = RedLo(lo & RedLo::VECTOR)
            .with_trigger(mode, polarity)
            .masked(was_masked);
        let hi = self.read(REDTBL_BASE + (line * 2 + 1) as u8);
        self.write_pair(line, entry.0, hi);
        Ok(())
    }

    fn route(&self, irq: IrqId, cpu: CpuId) -> Result<(), IrqError> {
        let line = irq.as_u32();
        if line >= self.lines {
            return Err(IrqError::InvalidIrq);
        }
        let lo = self.read_lo(line);
        let hi = red_hi(cpu);
        self.write_pair(line, lo, hi);
        Ok(())
    }

    fn mask(&self, irq: IrqId) -> Result<(), IrqError> {
        let line = irq.as_u32();
        if line >= self.lines {
            return Err(IrqError::InvalidIrq);
        }
        let lo = self.read_lo(line) | RedLo::MASK;
        self.write_pair(line, lo, self.read(REDTBL_BASE + (line * 2 + 1) as u8));
        Ok(())
    }

    fn unmask(&self, irq: IrqId) -> Result<(), IrqError> {
        let line = irq.as_u32();
        if line >= self.lines {
            return Err(IrqError::InvalidIrq);
        }
        let lo = self.read_lo(line) & !RedLo::MASK;
        self.write_pair(line, lo, self.read(REDTBL_BASE + (line * 2 + 1) as u8));
        Ok(())
    }

    fn pending(&self, irq: IrqId) -> Result<bool, IrqError> {
        // Remote IRR (бит 14) осмысленен только для level; для edge
        // ориентируемся на delivery status (бит 12).
        let line = irq.as_u32();
        if line >= self.lines {
            return Err(IrqError::InvalidIrq);
        }
        let lo = self.read_lo(line);
        Ok(lo & (RedLo::REMOTE_IRR | RedLo::STATUS) != 0)
    }
}

impl IoApic {
    /// Программирование линии: вектор + маршрут + срабатывание.
    /// Первичная настройка (до unmask): маскирована.
    pub fn program(
        &self,
        line: u32,
        vector: u8,
        cpu: CpuId,
        mode: TriggerMode,
        polarity: Polarity,
    ) -> Result<(), IrqError> {
        if line >= self.lines {
            return Err(IrqError::InvalidIrq);
        }
        let entry = RedLo::new(vector).with_trigger(mode, polarity).masked(true);
        self.write_pair(line, entry.0, red_hi(cpu));
        self.vectors.lock()[line as usize] = vector;
        Ok(())
    }
}

// ---------- Инициализация ----------

/// Поднять IO-APIC: все линии маскируются (edge, active-high).
pub fn init(mmio_phys: u64, hhdm: HhdmView) -> &'static IoApic {
    IOAPIC.call_once(|| {
        let io = IoApic {
            mmio_phys,
            hhdm,
            lines: DEFAULT_LINES,
            vectors: ksync::Mutex::new([0; 256]),
        };
        // Число линий: VER[23:16] = max redirect - 1... на QEMU VER
        // читается до любого программирования — ок.
        let ver = io.read(REG_VERSION);
        let max = ((ver >> 16) & 0xFF) + 1;
        let lines = if (1..=120).contains(&max) { max } else { DEFAULT_LINES };
        let io = IoApic {
            mmio_phys,
            hhdm,
            lines,
            vectors: ksync::Mutex::new([0; 256]),
        };
        // Все линии: маскированы, edge/active-high, вектор 0
        // (заполнится program'ом диспетчера).
        for line in 0..io.lines {
            let lo = RedLo::new(0).with_trigger(TriggerMode::Edge, Polarity::ActiveHigh).masked(true).0;
            io.write_pair(line, lo, red_hi(CpuId::new(0)));
        }
        io
    })
}
