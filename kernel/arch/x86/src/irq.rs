//! IRQ-диспетчер (пункт 4): векторы IDT → обработчики.
//!
//! Связка трёх слоёв:
//! * IO-APIC (линия GSI) → вектор `IRQ_BASE + gsi`;
//! * LAPIC-таймер → вектор `TIMER_VECTOR`;
//! * IPI (wake) → вектор `WAKE_IPI_VECTOR` (0xFB).
//!
//! Диспетчер владеет таблицей `вектор → handler` и делает EOI через
//! `LocalIntc` ПОСЛЕ возврата обработчика (контракт трейта `IrqHandler`).
//!
//! ## Контекст вызова
//!
//! Обработчики зовутся с IF=0 (прерывание пришло при IF=1 юзера,
//! CPU сбросил бит в кадре; iretq вернёт). Конвенция task_manager
//! (locking.md): kernel spin-локи под IF=0 — wake-путь это уважает.
//!
//! ## Отправка EOI до/после обработчика
//!
//! EOI после: level-линии IO-APIC держат Remote IRR до EOI, а
//! обработчик (signal_irq → mailbox/очередь) не читает линию —
//! ранний EOI не нужен. IPI LAPIC аккумулируются в IRR — EOI после
//! wakeup-обработки безопасен (потеря невозможна: pending-бит в
//! mailbox живёт независимо).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use ksync::Mutex;
use spin::Once;

use system_types::traits::irq::{IrqError, IrqHandler, IrqId, IrqResult, IpiHandler, LocalIntc};

use crate::apic::lapic;
use crate::idt::PreemptFrame;
use crate::tlb::TLB_VECTOR_U8;

// ---------- Векторы ----------

/// Базовый вектор линий IO-APIC (32..=32+23 на q35: 24 линии).
/// 0x20 — первое свободное после исключений; векторы 0x20..0x37.
pub const IRQ_BASE_VECTOR: u8 = 0x20;

/// Вектор LAPIC-таймера (0x40 — рядом с IRQ-зоной, ниже WAKE 0xFB).
pub const TIMER_VECTOR: u8 = 0x40;

/// Число линий IO-APIC (q35; сверь с `ioapic().lines()` при program).
pub const MAX_GSI: u32 = 24;

/// Вектор wake-IPI (константа task_manager::ipi).
pub const WAKE_VECTOR: u8 = 0xFB;

/// База пула векторов MSI (шаг 25: линии MSI/MSI-X). 0x50 — после
/// IRQ-зоны IO-APIC (0x20..0x37), таймера (0x40) и резерва VT-d
/// (0x41); ниже IPI TLB 0xFA и WAKE 0xFB. Пул 0x50..=0xAF — 96
/// векторов, биекция с доменом MSI-линий `IrqId` (см. traits/irq.rs):
/// `vector = MSI_VECTOR_BASE + (irq - MSI_IRQ_BASE)`. На приёме вектор
/// ОПОЗНАЁТ линию — LAPIC не показывает IRTE-хендл сообщения.
pub const MSI_VECTOR_BASE: u8 = 0x50;
/// Число векторов пула MSI (0x50..0xAF). Ровно `MSI_IRQ_COUNT` из
/// `system_types::traits::irq` — домены синхронны.
pub const MSI_VECTOR_COUNT: u8 = 96;

/// Вектор из GSI.
pub const fn gsi_vector(gsi: u32) -> u8 {
    IRQ_BASE_VECTOR + gsi as u8
}

/// Вектор линии домена MSI (IrqId >= MSI_IRQ_BASE).
pub const fn msi_vector(irq: u32) -> u8 {
    MSI_VECTOR_BASE + (irq - system_types::traits::irq::MSI_IRQ_BASE) as u8
}

/// Линия домена MSI из вектора; None — вектор вне пула.
pub const fn msi_irq_of_vector(vector: u8) -> Option<u32> {
    match vector {
        v if v >= MSI_VECTOR_BASE && v < MSI_VECTOR_BASE + MSI_VECTOR_COUNT => Some(
            system_types::traits::irq::MSI_IRQ_BASE + (v - MSI_VECTOR_BASE) as u32,
        ),
        _ => None,
    }
}

// ---------- Таблица обработчиков ----------

type Handler = Box<dyn IrqHandler + Send + Sync>;

struct Dispatch {
    /// Линии IO-APIC: gsi → обработчик (bind).
    gsi: Vec<Option<Handler>>,
    /// Таймер: один обработчик (тик + будильник + вытеснение п.9 —
    /// получает полный кадр IRQ из [`crate::idt::timer_preempt_stub`]).
    /// `Arc`: копия вынимается из-под лока ДО вызова — замыкание может
    /// уйти свитчем вытеснения, не вернувшись, и «замороженный» лок
    /// таблицы мёртвым грузом повесил бы IRQ-пути этого CPU.
    timer: Option<Arc<dyn Fn(&mut PreemptFrame) + Send + Sync>>,
    /// IPI-обработчики: вектор → execute_state (WAKE сейчас один).
    ipi: Vec<(u8, Box<dyn IpiHandler + Send + Sync>)>,
    /// Обработчик домена MSI (шаг 25): ОДИН на все линии — вектор
    /// опознаёт линию (`msi_irq_of_vector`), а кому её доставить,
    /// решают привязки `NotificationTable` (IRQ_BIND драйвера).
    /// Гейт-модель как у таймера: вызов вне лока таблицы.
    msi: Option<Arc<dyn IrqHandler + Send + Sync>>,
}

static DISPATCH: Once<Mutex<Dispatch>> = Once::new();

fn dispatch() -> &'static Mutex<Dispatch> {
    DISPATCH.get().expect("IRQ-диспетчер не инициализирован")
}

/// Инициализация таблицы (boot): ёмкости под линии + таймер + IPI.
pub fn init() {
    DISPATCH.call_once(|| {
        Mutex::new(Dispatch {
            gsi: (0..MAX_GSI).map(|_| None).collect(),
            timer: None,
            ipi: Vec::new(),
            msi: None,
        })
    });
}

// ---------- Регистрация ----------

/// Привязать обработчик линии GSI (вектор = IRQ_BASE + gsi).
/// Линия маскируется до успешной привязки (IO-APIC уже замаскирован
/// init'ом; повторный mask безвреден).
pub fn bind_gsi(gsi: u32, handler: Handler) -> Result<(), IrqError> {
    if gsi >= MAX_GSI {
        return Err(IrqError::InvalidIrq);
    }
    let mut d = dispatch().lock();
    if d.gsi[gsi as usize].is_some() {
        return Err(IrqError::InUse);
    }
    d.gsi[gsi as usize] = Some(handler);
    Ok(())
}

/// Зарегистрировать обработчик таймера (LAPIC one-shot).
///
/// Замыкание получает полный кадр прерывания (п.9): решение о
/// вытеснении — по кадру (юзерский CS) и ключам планировщика; само
/// вытеснение уходит свитчем и НЕ ВОЗВРАЩАЕТСЯ к развороту стаба.
pub fn bind_timer(f: Box<dyn Fn(&mut PreemptFrame) + Send + Sync>) {
    let mut d = dispatch().lock();
    d.timer = Some(Arc::from(f));
}

/// Зарегистрировать IPI-обработчик по вектору.
pub fn bind_ipi(vector: u8, handler: Box<dyn IpiHandler + Send + Sync>) {
    let mut d = dispatch().lock();
    d.ipi.retain(|(v, _)| *v != vector);
    d.ipi.push((vector, handler));
}

/// Зарегистрировать обработчик домена MSI (boot): получает линию
/// (`IrqId` из вектора), судьба линии — привязки `NotificationTable`.
/// Повторная регистрация перезаписывает (boot-цепочка монотонна).
pub fn bind_msi_domain(handler: Box<dyn IrqHandler + Send + Sync>) {
    let mut d = dispatch().lock();
    d.msi = Some(Arc::from(handler));
}

// ---------- Точки входа (из IDT-стабов) ----------

/// Приём линии IO-APIC: вызвать обработчики gsi, EOI после.
/// Не наш вектор — дамп (линия без bind не должна приходить: IO-APIC
/// замаскирован).
pub fn handle_gsi(vector: u8) {
    let gsi = (vector - IRQ_BASE_VECTOR) as u32;
    let result = {
        let d = dispatch().lock();
        match d.gsi.get(gsi as usize) {
            Some(Some(h)) => h.on_irq(IrqId::new(gsi)),
            _ => IrqResult::NotMine,
        }
    };
    // Лок отпущен ДО EOI: обработчик мог поставить wake в mailbox.
    let _ = result;
    // Уровневая линия: маска ДО EOI, иначе источник, ещё не обслуженный
    // в юзере, возвращает то же прерывание сразу. Снимает IRQ_ACK.
    if let Some(io) = crate::ioapic::try_ioapic() {
        io.mask_if_level(gsi);
    }
    lapic().eoi(IrqId::new(gsi));
}

/// Приём таймера: вынуть Arc-копию обработчика из-под лока и вызвать.
///
/// Лок таблицы НЕ держится на время вызова (п.9): обработчик может уйти
/// свитчем вытеснения без возврата — держать лок означало бы заморозить
/// IRQ-таблицу навсегда (следующий таймер-IRQ этого CPU мёртвым
/// дедлоком по_local'у). Контракт обработчика: EOI он делает сам — ДО
/// возможного свитча (не-EOI'нутый вектор глушит LAPIC: доставка
/// перевззвода не произойдёт) и ДО возврата (прозрачный путь юзера).
pub fn handle_timer(frame: &mut PreemptFrame) {
    crate::amd_iommu::poll_events();
    let f = dispatch().lock().timer.clone();
    if let Some(f) = f {
        f(frame);
    }
}

/// Приём MSI-вектора (шаг 25): вектор опознаёт линию домена MSI,
/// обработчик домена один (bind_msi_domain) — кому доставить линию,
/// решают привязки IRQ_BIND. Лок таблицы не держится на время вызова
/// (как у таймера); EOI — после возврата.
pub fn handle_msi(vector: u8) {
    let Some(irq) = msi_irq_of_vector(vector) else {
        // Не наш диапазон — диспетчер по вектору сюда не направляет;
        // EOI обязателен (иначе LAPIC замолчит навсегда).
        lapic().eoi(IrqId::new(vector as u32));
        return;
    };
    let h = dispatch().lock().msi.clone();
    if let Some(h) = h {
        h.on_irq(IrqId::new(irq));
    }
    lapic().eoi(IrqId::new(vector as u32));
}

/// Приём IPI (wake): drain обработчик вектора, EOI.
pub fn handle_ipi(vector: u8) {
    // Вызов под локом: как handle_timer (таблица статична после boot).
    let d = dispatch().lock();
    for (v, h) in d.ipi.iter() {
        if *v == vector {
            h.execute_state();
        }
    }
    drop(d);
    lapic().eoi(IrqId::new(vector as u32));
}

// ---------- Хелперы для ядра ----------

/// Точка диспетчеризации по вектору (вызывается naked-стабом).
/// Разделение по диапазонам: линии / таймер / MSI-пул / wake-IPI.
pub fn dispatch_vector(vector: u8) {
    match vector {
        v if v >= IRQ_BASE_VECTOR && v < IRQ_BASE_VECTOR + MAX_GSI as u8 => handle_gsi(v),
        v if v >= MSI_VECTOR_BASE && v < MSI_VECTOR_BASE + MSI_VECTOR_COUNT => handle_msi(v),
        TIMER_VECTOR => {
            // Полный кадр — только у специализированного стаба п.9;
            // сюда таймер приходит ЛИШЬ из стаба `timer_preempt_stub`
            // (см. irq_stub_addr). Кадр читает обработчик — сам.
            // Путь ниже — страховка для «старого» вызова без кадра НЕ
            // существует: вектор замаплен на новый стаб жёстко.
            unreachable!("TIMER_VECTOR диспетчеризуется напрямую из timer_preempt_stub");
        }
        WAKE_VECTOR => handle_ipi(WAKE_VECTOR),
        TLB_VECTOR_U8 => handle_ipi(TLB_VECTOR_U8),
        _ => {
            // Неизвестный вектор: EOI обязателен (иначе LAPIC замолчит
            // навсегда), диагностика — счётчик (serial из IRQ-пути
            // может deadlock'нуться на локе порта).
            lapic().eoi(IrqId::new(vector as u32));
        }
    }
}

/// Разбудить CPU маской (wake-IPI) — фасад для `IntcKick`.
pub fn wake_ipi(mask: &[u64]) -> Result<(), IrqError> {
    lapic().send_ipi(mask, IrqId::new(WAKE_VECTOR as u32))
}

/// Выдать LAPIC как `LocalIntc` (для IntcKick/notification).
pub fn local_intc() -> &'static dyn LocalIntc {
    lapic()
}
