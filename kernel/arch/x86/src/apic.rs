//! LAPIC (xAPIC MMIO-режим): локальный контроллер прерываний CPU.
//!
//! Пункт 4 дорожной карты: EOI/IPI (`LocalIntc`), источник времени и
//! one-shot-таймер (`TimeSource`/`OneShotTimer`) на счётчике LAPIC.
//!
//! ## Регистры (MMIO, смещения от базы из MADT/bootinfo)
//!
//! `EEOI 0x0B0`, `SIVR 0x0F0`, `LVT_ERROR 0x370`, `ICR 0x300` (lo/hi),
//! `TIMER_LVT 0x320`, `TIMER_ICR 0x380` (начальное значение),
//! `TIMER_CCR 0x390` (текущее), `TIMER_DCR 0x3E0` (делитель),
//! `LINT0/LINT1 0x350/0x360`, `ESR 0x280`. Спящий режим — биты 12-11
//! `TIMER_LVT`.
//!
//! ## Тактирование таймера
//!
//! LAPIC-таймер тактируется шиной CPU; частота неизвестна напрямую —
//! калибруется по TSC (`TimeSource` на `rdtsc`, частота из CPUID
//! 0x15/0x16 или грубая оценка по HPET-периоду при его наличии).
//! Классическая схема: замер убывания CCR за известный интервал TSC.
//!
//! ## IPI
//!
//! `ICR` (0x300): запись lo инициирует отправку (порядок обязателен:
//! сначала hi с destination, потом lo). Вектор `0xFB` — WAKE_IPI
//! (task_manager::ipi); прочие векторы диспетчера — см. `crate::irq`.
//!
//! QEMU-проверено (смоук 2026-11-29): xAPIC-режим, STRIPE не нужен,
//! EOI — запись нуля в EEOI.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};

use spin::Once;

use system_types::traits::irq::{IrqError, IrqId, LocalIntc};
use system_types::traits::time::{OneShotTimer, TimeSource, TimerError};
use system_types::traits::vm::SystemPageAllocator;

use crate::state::HhdmView;

// ---------- Смещения регистров ----------

const ID: u64 = 0x020;
const TPR: u64 = 0x080;
const EOI: u64 = 0x0B0;
const SIVR: u64 = 0x0F0;
/// LVT-запись ошибок APIC. Шаг-15-фикс: маскировка писалась в ESR
/// (0x280 — read-to-clear статусный регистр, маскирует только его
/// сброс), а НЕ в LVT ошибки (0x370): настоящая запись оставалась со
/// значением сброса (QEMU: masked — потому и не стреляло; реальное
/// железо может подать APIC-error vector 0 в незамаскированном виде).
const LVT_ERROR: u64 = 0x370;
const ICR_HI: u64 = 0x310;
const ICR_LO: u64 = 0x300;
const TIMER_LVT: u64 = 0x320;
const TIMER_ICR: u64 = 0x380;
const TIMER_CCR: u64 = 0x390;
const TIMER_DCR: u64 = 0x3E0;

/// SIVR: включение APIC + вектор spurious (0xFF — вне диспетчера).
const SIVR_ENABLE: u32 = 0x100 | crate::irq::SPURIOUS_VECTOR as u32;

/// Маска LVT-записи (бит 16).
const LVT_MASKED: u32 = 1 << 16;

/// LAPIC одного CPU. MMIO-режим (xAPIC): база из MADT общая, но каждый
/// CPU видит СВОИ регистры — структура не делится между ядрами
/// (экземпляр на CPU, п.18 — per-CPU static).
pub struct Lapic {
    /// x2APIC: регистры — MSR 0x800 + (смещение >> 4), 32-битные APIC ID.
    x2: bool,
    /// Физадрес MMIO-блока (общий для всех CPU).
    pub mmio_phys: u64,
    hhdm: HhdmView,
    /// Частота шины LAPIC-таймера, тиков/с (калибровка `init`).
    bus_hz: AtomicU64,
    /// Вектор таймера (присваивает IRQ-диспетчер).
    timer_vector: AtomicU64,
}

static LAPIC: Once<Lapic> = Once::new();

/// Per-CPU LAPIC-обёртки AP (SMP): xAPIC MMIO-база общая, но каждый
/// CPU видит свои регистры — обёртка на CPU (bus_hz калибруется
/// отдельно). Индекс = cpu_id.
static LAPIC_AP: ksync::Mutex<alloc::vec::Vec<&'static Lapic>> =
    ksync::Mutex::new(alloc::vec::Vec::new());

/// Получить инициализированный LAPIC (после [`init`]).
/// Whether the BSP's LAPIC is up (IPIs can be sent).
pub fn lapic_ready() -> bool {
    LAPIC.get().is_some()
}

pub fn lapic() -> &'static Lapic {
    LAPIC.get().expect("LAPIC не инициализирован")
}

/// Поднять LAPIC для AP `cpu` (BSP уже поднял init'ом): свой
/// экземпляр-обёртка (общая MMIO-база, свои регистры), калибровка —
/// отдельно на этом CPU. Возвращает &'static (утечка: per-CPU
/// объекты ядра вечны).
pub fn init_for_cpu(
    cpu: usize,
    mmio_phys: u64,
    hhdm: crate::state::HhdmView,
    timer_vector: u8,
) -> &'static Lapic {
    // Режим один на машину: AP, поднятый прошивкой в xAPIC, переходит в
    // x2APIC здесь, до первого обращения к своим регистрам.
    if x2apic_active() {
        enable_x2apic_this_cpu();
    }
    let lap: &'static Lapic = Box::leak(Box::new(Lapic {
        x2: x2apic_active(),
        mmio_phys,
        hhdm,
        bus_hz: AtomicU64::new(0),
        timer_vector: AtomicU64::new(timer_vector as u64),
    }));
    lap.init(timer_vector);
    let mut v = LAPIC_AP.lock();
    if v.len() <= cpu {
        v.resize(cpu + 1, lap);
    }
    v[cpu] = lap;
    lap
}

// ---------- Режим: xAPIC или x2APIC ----------

/// IA32_APIC_BASE: включение (бит 11) и x2APIC (бит 10).
const MSR_APIC_BASE: u32 = 0x1B;
const APIC_BASE_EN: u64 = 1 << 11;
const APIC_BASE_EXTD: u64 = 1 << 10;

/// Режим машины: x2APIC включён на BSP и будет включён на каждом AP.
static X2APIC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Работает ли ядро в x2APIC.
pub fn x2apic_active() -> bool {
    X2APIC.load(Ordering::Acquire)
}

/// Умеет ли CPU x2APIC (CPUID.1:ECX[21]).
pub fn x2apic_possible() -> bool {
    raw_cpuid::CpuId::new().get_feature_info().is_some_and(|f| f.has_x2apic())
}

/// Прошивка уже оставила этот CPU в x2APIC (тогда MMIO недоступен).
pub fn x2apic_already() -> bool {
    // SAFETY: IA32_APIC_BASE есть на любом CPU с APIC.
    let base = unsafe { crate::regs::rdmsr(MSR_APIC_BASE) };
    base & APIC_BASE_EXTD != 0
}

fn enable_x2apic_this_cpu() {
    // SAFETY: переход xAPIC → x2APIC без выключения (EN остаётся 1).
    unsafe {
        let base = crate::regs::rdmsr(MSR_APIC_BASE);
        if base & APIC_BASE_EXTD == 0 {
            crate::regs::wrmsr(MSR_APIC_BASE, base | APIC_BASE_EN | APIC_BASE_EXTD);
        }
    }
}

/// Выбрать режим машины: `allow` — можно ли включить x2APIC самим
/// (нет IOMMU, или он принимает 32-битные адреса — EIM). Уже включённый
/// прошивкой x2APIC остаётся в любом случае. Вызывается на BSP до
/// первого обращения к LAPIC; возвращает итоговый режим.
pub fn select_mode(allow: bool) -> bool {
    let on = x2apic_already() || (allow && x2apic_possible());
    if on {
        enable_x2apic_this_cpu();
    }
    X2APIC.store(on, Ordering::Release);
    on
}

// ---------- Логический CPU → APIC ID ----------

const APIC_IDS_MAX: usize = 256;
/// Identity until [`set_apic_ids`]. The IDs may have holes (Ryzen 5 2600:
/// 0–5, 8–13), so a CPU number is never an IPI destination by itself.
static APIC_IDS: [core::sync::atomic::AtomicU32; APIC_IDS_MAX] = {
    let mut t = [const { core::sync::atomic::AtomicU32::new(0) }; APIC_IDS_MAX];
    let mut i = 0;
    while i < APIC_IDS_MAX {
        t[i] = core::sync::atomic::AtomicU32::new(i as u32);
        i += 1;
    }
    t
};

/// Publishes the table (index = logical CPU). BSP, before the first IPI.
pub fn set_apic_ids(ids: impl Iterator<Item = u32>) {
    for (slot, id) in APIC_IDS.iter().zip(ids) {
        slot.store(id, Ordering::Release);
    }
}

/// The physical APIC ID of a logical CPU.
pub fn apic_id_of(cpu: u32) -> u32 {
    APIC_IDS.get(cpu as usize).map_or(cpu, |id| id.load(Ordering::Acquire))
}

/// Счётчик отправленных IPI (смоук-диагностика доставки: адресат×вектор).
pub static IPI_SENT: AtomicU64 = AtomicU64::new(0);

impl Lapic {
    /// MSR x2APIC-регистра по смещению MMIO.
    const fn msr(off: u64) -> u32 {
        0x800 + (off >> 4) as u32
    }

    fn r32(&self, off: u64) -> u32 {
        if self.x2 {
            // SAFETY: x2APIC включён на этом CPU, MSR — регистр LAPIC.
            return unsafe { crate::regs::rdmsr(Self::msr(off)) } as u32;
        }
        // SAFETY: MMIO-блок живого LAPIC; смещения регистра кратны 16.
        unsafe {
            core::ptr::read_volatile(
                (self.hhdm.base() + self.mmio_phys as usize + off as usize) as *const u32,
            )
        }
    }

    fn w32(&self, off: u64, v: u32) {
        if self.x2 {
            // SAFETY: см. r32.
            unsafe { crate::regs::wrmsr(Self::msr(off), v as u64) };
            return;
        }
        // SAFETY: см. r32.
        unsafe {
            core::ptr::write_volatile(
                (self.hhdm.base() + self.mmio_phys as usize + off as usize) as *mut u32,
                v,
            )
        }
    }

    /// APIC-ID текущего CPU.
    pub fn id(&self) -> u32 {
        if self.x2 {
            self.r32(ID)
        } else {
            self.r32(ID) >> 24
        }
    }

    /// Программирование: маска локальных линий, делитель 16, SIVR-вкл.
    ///
    /// `timer_vector` — вектор IDT для таймера (0 = маскировать);
    /// фиксируется ДО включения spurious-вектора, чтобы первый тик не
    /// пришёл в незанятый вектор.
    pub fn init(&self, timer_vector: u8) {
        // Task Priority = 0: принимать ВСЕ векторы (сброс может
        // оставить высокий TPR — таймер молча тонет в IRR; смоук
        // 2026-11-29: ccr истекал, IRQ не доставлялся).
        self.w32(TPR, 0);
        // Локальные линии от Legacy-PIC: маскированы (PIC не используется).
        self.w32(0x350, LVT_MASKED); // LINT0
        self.w32(0x360, LVT_MASKED); // LINT1
        // LVT ошибок (0x370 — не ESR 0x280!): маской (диагностика
        // APIC-error позже).
        self.w32(LVT_ERROR, LVT_MASKED);
        // Таймер: periodic ПОКА не выключим (idle-режим); маска до
        // установки вектора диспетчером.
        self.w32(TIMER_DCR, 0b0011); // делитель 16
        self.w32(TIMER_LVT, LVT_MASKED | (timer_vector as u32));
        self.bus_hz.store(0, Ordering::Relaxed);
        self.timer_vector
            .store(timer_vector as u64, Ordering::Relaxed);
        // Включение — последним (spurious-вектор 0xFF за пределами
        // диспетчера; его приём = диагностика «лишний EOI»).
        self.w32(SIVR, SIVR_ENABLE);
    }

    /// Калибровка таймера по TSC: bus_hz = убывание CCR за 1мс TSC.
    ///
    /// Вызывается после `init` (CCR уже считает с делителем). До
    /// калибровки `set_deadline` отвечает `TooFar`-отказом через
    /// bus_hz=0 (дедлайн невозможно пересчитать).
    pub fn calibrate(&self, tsc_hz: u64) {
        // Взвести счётчик максимумом: CCR начинает убывать с делителем
        // (DCR=16 установлен init'ом). Периодический режим не нужен —
        // окно калибровки короче полного счёта; LVT остаётся
        // замаскированным (one-shot, бит 17 = 0).
        self.w32(
            TIMER_LVT,
            LVT_MASKED | (self.timer_vector.load(Ordering::Relaxed) as u32),
        );
        self.w32(TIMER_ICR, 0xFFFF_FFFF);
        let t0 = crate::regs::read_tsc();
        let c0 = self.r32(TIMER_CCR);
        // Окно ~10мс: достаточно тиков CCR (делитель 16) и не долго
        // для boot-цепочки.
        let win = tsc_hz / 100;

        while crate::regs::read_tsc().saturating_sub(t0) < win {
            core::hint::spin_loop();
        }
        let c1 = self.r32(TIMER_CCR);

        let elapsed_tsc = crate::regs::read_tsc().saturating_sub(t0);
        // CCR убывает; паспортный случай c1 <= c0 (32-битный wrap при
        // сверхмалом ICR невозможен: ICR ставим 0xFFFFFFFF перед окном).
        let ticks = c0.wrapping_sub(c1) as u64;
        // После калибровки — маска: взвод только по set_deadline.
        self.w32(
            TIMER_LVT,
            LVT_MASKED | (self.timer_vector.load(Ordering::Relaxed) as u32),
        );
        if ticks > 0 && elapsed_tsc > 0 {
            // bus_hz = ticks * tsc_hz / elapsed_tsc.
            let hz = (ticks as u128 * tsc_hz as u128 / elapsed_tsc as u128) as u64;
            self.bus_hz.store(hz, Ordering::Release);
        }
    }

    /// Частота шины таймера (0 до калибровки).
    pub fn bus_hz(&self) -> u64 {
        self.bus_hz.load(Ordering::Acquire)
    }

    /// Диагностика: текущий TIMER_LVT.
    pub fn debug_lvt(&self) -> u32 {
        self.r32(TIMER_LVT)
    }

    /// Диагностика: текущий TIMER_ICR.
    pub fn debug_icr(&self) -> u32 {
        self.r32(TIMER_ICR)
    }

    /// Диагностика: текущий TIMER_CCR.
    pub fn debug_ccr(&self) -> u32 {
        self.r32(TIMER_CCR)
    }

    /// Диагностика: SIVR (software-enable + spurious-вектор).
    pub fn debug_sivr(&self) -> u32 {
        self.r32(SIVR)
    }

    /// Диагностика: VERSION (живой LAPIC всегда отвечает 0x0005xxxx).
    pub fn debug_version(&self) -> u32 {
        self.r32(0x030)
    }

    /// Диагностика: ICR_LO (последний IPI: вектор/статус доставки).
    pub fn debug_icr_lo(&self) -> u32 {
        self.r32(ICR_LO) // x2APIC: младшее слово ICR (MSR 0x830)
    }
}

impl LocalIntc for Lapic {
    fn eoi(&self, _irq: IrqId) {
        // EOI: запись нуля (вектор извлекать не нужно — xAPIC).
        self.w32(EOI, 0);
    }

    fn send_ipi(&self, cpu_mask: &[u64], vector: IrqId) -> Result<(), IrqError> {
        // IPI по одному адресату: fixed, physical destination, edge,
        // assert (режим 0). Порядок hi -> lo обязателен (lo шлёт).
        for (word, bits) in cpu_mask.iter().enumerate() {
            let mut m = *bits;
            while m != 0 {
                let bit = m.trailing_zeros();
                m &= !(1 << bit);
                let dest = apic_id_of((word as u64 * 64 + bit as u64) as u32);
                self.command(dest, vector.as_u32());
            }
        }
        Ok(())
    }
}

/// Interrupt command: delivery mode NMI, asserted (the vector is ignored).
const COMMAND_NMI: u32 = 0b100 << 8 | 1 << 14;

impl Lapic {
    /// An NMI to each CPU of the mask. [`crate::stop`] only: whoever takes
    /// it does not come back.
    pub(crate) fn send_nmi(&self, mut cpus: u64) {
        while cpus != 0 {
            self.command(apic_id_of(cpus.trailing_zeros()), COMMAND_NMI);
            cpus &= cpus - 1;
        }
    }

    /// Writes the interrupt command register: one destination.
    fn command(&self, dest: u32, command: u32) {
        IPI_SENT.fetch_add(1, Ordering::Relaxed);
        if self.x2 {
            // Один 64-битный MSR: адресат в старшей половине,
            // статуса доставки нет — запись не ждёт.
            // WRMSR to the ICR is not ordered after earlier stores
            // (xAPIC's uncached MMIO write was): the wake word, the
            // shootdown request must be visible before the IPI.
            // SAFETY: см. r32; a fence has no preconditions.
            unsafe { core::arch::x86_64::_mm_mfence() };
            // SAFETY: см. r32.
            unsafe { crate::regs::wrmsr(Self::msr(ICR_LO), ((dest as u64) << 32) | command as u64) };
            return;
        }
        self.w32(ICR_HI, dest << 24);
        // DeliveryStatus бит 12: подождать готовности (idle).
        let mut guard = 0u32;
        while self.r32(ICR_LO) & (1 << 12) != 0 && guard < 100_000 {
            core::hint::spin_loop();
            guard += 1;
        }
        self.w32(ICR_LO, command);
    }
}

// ---------- Время: TSC-источник ----------

/// Монотонное время на TSC. Частота — CPUID 0x16 (или калибровка
/// по HPET при нуле; см. `tsc_hz_estimate`).
pub struct TscSource {
    hz: u64,
}

impl TscSource {
    pub const fn new(hz: u64) -> Self {
        Self { hz }
    }
}

impl TimeSource for TscSource {
    fn now(&self) -> u64 {
        crate::regs::read_tsc()
    }

    fn frequency(&self) -> u64 {
        self.hz
    }
}

// ---------- One-shot таймер на LAPIC ----------

/// One-shot LAPIC-таймера: LVT one-shot + ICR = отсчёт до дедлайна.
///
/// Дедлайн приходит в тиках TSC (`read_tsc`); частота TSC — атомарка
/// [`TSC_HZ`] (заполняется boot'ом по CPUID), пересчёт в тики шины
/// LAPIC — по калибровке bus_hz.
pub struct LapicTimer;

impl LapicTimer {
    /// Конструктор (частота через атомарку, не полем).
    pub const fn new() -> Self {
        Self
    }
}

/// Частота TSC (тиков/сек): 0 до boot-оценки (CPUID 0x16/0x15).
pub static TSC_HZ: AtomicU64 = AtomicU64::new(0);

impl OneShotTimer for LapicTimer {
    fn set_deadline(&self, at: u64) -> Result<(), TimerError> {
        let lap = lapic();
        let bus = lap.bus_hz();
        let freq = TSC_HZ.load(Ordering::Acquire);
        if bus == 0 || freq == 0 {
            // Без калибровки/частоты дедлайн пересчитать нельзя.
            return Err(TimerError::TooFar);
        }
        let now = crate::regs::read_tsc();
        let remaining = at.saturating_sub(now);
        // bus_hz — ЭФФЕКТИВНАЯ частота CCR (замер убывания с учётом
        // DCR=16): делить на делитель повторно не нужно (смоук
        // 2026-11-29: двойной делитель растягивал 1с-дедлайн до 16с).
        let ticks = (remaining as u128 * bus as u128 / freq as u128) as u64;
        let ticks = ticks.min(0xFFFF_FFFF) as u32;
        let ticks = if ticks == 0 { 1 } else { ticks };
        // LVT: one-shot — биты 18:17 = 00 (ноль!): по Intel SDM бит 17 —
        // это PERIODIC (18:17=01), автоперевзвод QEMU. Вся схема ядра —
        // one-shot + ручной перевзвод в обработчике (п.9/п.13/шаг-15-фикс);
        // periodic давал таймер-шторм: apic_timer_update(s, next_time)
        // перевзводил по старому графику (полигон 2026-12-02: 159 млн
        // apic_local_deliver, BQL занят, обработчики висли на MMIO под
        // ALARMS-локом). Вектор — из слота диспетчера.
        let vec = lap.timer_vector.load(Ordering::Relaxed) as u32;
        lap.w32(TIMER_LVT, vec);
        lap.w32(TIMER_ICR, ticks);
        Ok(())
    }

    fn cancel(&self) {
        let lap = lapic();
        lap.w32(
            TIMER_LVT,
            LVT_MASKED | (lap.timer_vector.load(Ordering::Relaxed) as u32),
        );
    }
}

// ---------- Инициализация ----------

/// TSC frequency (2026-12-09, measured rather than guessed). In order:
/// CPUID 0x15 when it names the crystal (exact); a measurement against
/// the PIT (1.193182 MHz, on every PC and every hypervisor); CPUID
/// 0x16, the nominal base frequency, which is not the TSC rate on every
/// part; 2 GHz last. Before, 0x16 came first and its absence (most AMD
/// parts, many hypervisors) meant a fixed 2 GHz: every deadline and
/// scheduler budget scaled by the error.
pub fn tsc_hz_estimate() -> u64 {
    use raw_cpuid::CpuId;
    let cpu = CpuId::new();
    if let Some(hz) = cpu.get_tsc_info().and_then(|t| t.tsc_frequency()) {
        if plausible_tsc_hz(hz) {
            return hz;
        }
    }
    if let Some(hz) = pit_calibrate_tsc() {
        return hz;
    }
    if let Some(psf) = cpu.get_processor_frequency_info() {
        let mhz = psf.processor_base_frequency();
        if mhz > 0 {
            return mhz as u64 * 1_000_000;
        }
    }
    2_000_000_000
}

/// A TSC rate a real machine could have: 100 MHz to 20 GHz.
fn plausible_tsc_hz(hz: u64) -> bool {
    (100_000_000..=20_000_000_000).contains(&hz)
}

/// The PIT's input clock, Hz.
#[cfg(not(test))]
const PIT_HZ: u64 = 1_193_182;

/// TSC ticks over `PIT_HZ / 100` PIT periods (10 ms), three runs, the
/// shortest kept: an SMI or a host preemption only ever lengthens a run.
/// PIT channel 2, gated by port 0x61 with the speaker off, in mode 0:
/// OUT2 (bit 5 of 0x61) rises when the count reaches zero. None when
/// OUT2 never rises (no PIT) or the result is implausible.
#[cfg(not(test))]
fn pit_calibrate_tsc() -> Option<u64> {
    use x86_64::instructions::port::Port;
    const COUNT: u64 = PIT_HZ / 100;
    /// Ticks after which a run is abandoned: 1 s at 20 GHz.
    const GIVE_UP: u64 = 20_000_000_000;
    let mut gate: Port<u8> = Port::new(0x61);
    let mut cmd: Port<u8> = Port::new(0x43);
    let mut ch2: Port<u8> = Port::new(0x42);
    let mut best = u64::MAX;
    for _ in 0..3 {
        // SAFETY: the PIT and port 0x61 belong to the kernel at boot; no
        // driver has been started yet.
        let delta = unsafe {
            let g = gate.read();
            gate.write((g & !0x02) | 0x01); // gate on, speaker off
            cmd.write(0b1011_0000); // channel 2, lo/hi, mode 0, binary
            ch2.write((COUNT & 0xFF) as u8);
            ch2.write((COUNT >> 8) as u8);
            let t0 = rdtsc();
            loop {
                let now = rdtsc();
                if gate.read() & 0x20 != 0 {
                    break now - t0;
                }
                if now - t0 > GIVE_UP {
                    return None;
                }
            }
        };
        best = best.min(delta);
    }
    let hz = best * 100;
    plausible_tsc_hz(hz).then_some(hz)
}

/// Host tests: no PIT.
#[cfg(test)]
fn pit_calibrate_tsc() -> Option<u64> {
    None
}

#[cfg(not(test))]
fn rdtsc() -> u64 {
    // SAFETY: rdtsc has no side effects; lfence keeps it from running
    // ahead of the port read before it.
    unsafe {
        core::arch::x86_64::_mm_lfence();
        core::arch::x86_64::_rdtsc()
    }
}

/// Поднять LAPIC: MMIO-база из bootinfo, маска локальных линий, SIVR.
///
/// `timer_vector` — вектор IDT, по которому таймер будет приходить
/// (задаёт IRQ-диспетчер; 0 — таймер маскирован).
pub fn init(
    mmio_phys: u64,
    hhdm: HhdmView,
    timer_vector: u8,
    _alloc: &'static dyn SystemPageAllocator,
) -> &'static Lapic {
    // A firmware's x2APIC outlives a boot that never chose a mode.
    if !x2apic_active() && x2apic_already() {
        X2APIC.store(true, Ordering::Release);
    }
    let lap = LAPIC.call_once(|| Lapic {
        x2: x2apic_active(),
        mmio_phys,
        hhdm,
        bus_hz: AtomicU64::new(0),
        timer_vector: AtomicU64::new(timer_vector as u64),
    });
    lap.init(timer_vector);
    lap
}
