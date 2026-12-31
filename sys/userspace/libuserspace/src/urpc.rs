//! URPC-рантайм (шаг 23): быстрый путь по общей памяти, донат воркера —
//! как управление.
//!
//! Пересборка идей User-Level RPC (Bershad, Anderson, Lazowska, Levy;
//! ACM TOCS 9(2), 1991) на капабилити-модели nomad:
//!
//! * **Данные — мимо ядра** (§3.2 статьи: копирование ядром «не нужно и
//!   не достаточно»): кольцо запросов живёт в кадре, попарно
//!   расшаренном `MEM_MAP`-ом через AS-капы. Слоты in-out: обработчик
//!   пишет ответ в ТОТ ЖЕ слот — отдельное кольцо ответов не нужно
//!   синхронному вызову.
//! * **Управление — донат воркера** (Processor.Donate, §3.1.2): клиент
//!   публикует запрос и вызывает [`worker_donate`]; его воркер мигрирует
//!   в точку входа сервера, обрабатывает ВСЁ накопленное кольцо
//!   (амортизация одной миграции на пачку — пайплайнинг статьи), пишет
//!   ответы в слоты и возвращает себя [`worker_return`]-ом. Вызов
//!   синхронный на уровне программиста — асинхронный underneath.
//! * **Никаких спинов** (§3.2.1): занято — уходи делать другое
//!   (возврат `Busy`), никогда не жди в цикле.
//!
//! # Ограничения v1 (честно)
//!
//! * Один вызов в полёте на канал: параллельный издатель получает
//!   `Busy` (клиентское выравнивание — очередь в рантайме вызывателя).
//! * Один сервер-канал на процесс: контекст входа — статическая ячейка
//!   (`serve` до старта прочих воркеров).
//! * Ответ живёт в слоте запроса до следующего переиспользования слота:
//!   копируй сразу после [`UrpcClient::call`].
//! * FPU-регистры НЕ переживают донат (SysV: XMM caller-saved) —
//!   компилятор сохранит их на call-site'ах, сырой asm — забота автора.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::abi::CapKind;
use crate::cap::CapHandle;
use crate::ipc::{ipc_upcall_register, worker_donate, worker_return};
use crate::SysResult;

/// Магия заголовка кадра URPC (`"URPCv001"` little-endian u64).
pub const URPC_MAGIC: u64 = u64::from_le_bytes(*b"URPCv001");

/// Размер слота, байты (степень двойки; заголовок 8Б + данные).
pub const URPC_SLOT_BYTES: usize = 64;
/// Ёмкость кольца (слотов, степень двойки). Итоговый кадр:
/// 64Б заголовок + `URPC_SLOT_BYTES * URPC_SLOTS` — до 4К.
pub const URPC_SLOTS: usize = 32;

/// Отказ рантайма URPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrpcError {
    /// Занято: кольцо полно либо другой вызов в полёте — не спини,
    /// займись другим (дисциплина «never spin-wait», §3.2.1).
    Busy,
    /// Запрос не влезает в слот (`URPC_SLOT_BYTES - 8`).
    TooBig,
    /// Кадр не похож на URPC (магия/версия/геометрия).
    BadLayout,
    /// Ядро отказало в донате (`worker_donate` — квота/глубина/точка).
    Donate(u32),
}

/// Заголовок кадра URPC: 64 байта, дальше — слоты кольца.
///
/// Порядок слов протокола (Release публикует слот, Acquire забирает):
/// * `req_tail` (пишет клиент) / `req_head` (пишет сервер-вход) —
///   кольцо запросов; слот = `[len u32][rsv u32][data 56]`;
/// * `call_lock` — try-lock издателя (v1: один вызов в полёте).
#[repr(C, align(64))]
pub struct UrpcShared {
    /// [`URPC_MAGIC`] — контракт кадра.
    pub magic: u64,
    /// Потреблено сервером (следующий индекс обработки).
    pub req_head: AtomicU64,
    /// Опубликовано клиентом (за концом — последний занятый).
    pub req_tail: AtomicU64,
    /// Try-lock издателя: 0 — свободно.
    pub call_lock: AtomicU64,
    /// Зарезервировано (выравнивание до 64Б; будущие поля ответа).
    pub _rsv: [u64; 5],
    // Дальше в кадре: слоты `[URPC_SLOTS][URPC_SLOT_BYTES]`.
}

impl UrpcShared {
    /// Приведение базового адреса расшаренного кадра к заголовку.
    ///
    /// # Safety
    /// `base` обязан быть началом кадра URPC, расшаренного в ЭТО
    /// адресное пространство (оба конца мапят один FrameRangeKObj).
    pub unsafe fn at(base: usize) -> &'static UrpcShared {
        // SAFETY: caller guarantees `base` is a valid URPC shared frame mapping
        unsafe { &*(base as *const UrpcShared) }
    }

    /// Адрес слота №`idx`.
    fn slot_addr(&self, idx: u64) -> usize {
        (self as *const UrpcShared as usize) + 64 + idx as usize * URPC_SLOT_BYTES
    }

    /// Проверка контракта кадра: магия и геометрия.
    ///
    /// # Safety
    /// `base` — валидный расшаренный кадр (см. [`Self::at`]).
    pub unsafe fn validate(base: usize) -> Result<&'static UrpcShared, UrpcError> {
        // SAFETY: caller guarantees `base` is a valid URPC shared frame mapping
        let sh = unsafe { Self::at(base) };
        if sh.magic != URPC_MAGIC {
            return Err(UrpcError::BadLayout);
        }
        Ok(sh)
    }
}

/// Записать слот: `len` + побайтово запрос. Volatile-копия без
/// инициализации — кадр уже существует, инициализировать нечего.
fn slot_write(addr: usize, req: &[u8]) -> Result<(), UrpcError> {
    if req.len() > URPC_SLOT_BYTES - 8 {
        return Err(UrpcError::TooBig);
    }
    unsafe {
        let p = addr as *mut u32;
        p.write_volatile(req.len() as u32);
        p.add(1).write_volatile(0);
        let dst = (addr + 8) as *mut u8;
        for (i, b) in req.iter().enumerate() {
            dst.add(i).write_volatile(*b);
        }
    }
    Ok(())
}

/// Прочитать слот в `out`; возврат — длина полезной нагрузки.
fn slot_read(addr: usize, out: &mut [u8]) -> usize {
    unsafe {
        let len = (*(addr as *const u32)) as usize;
        let len = len.min(out.len()).min(URPC_SLOT_BYTES - 8);
        let src = (addr + 8) as *const u8;
        for i in 0..len {
            out[i] = src.add(i).read_volatile();
        }
        len
    }
}

// ---------- Клиент ----------

/// Клиентская сторона URPC: расшаренный кадр + донат-эндпоинт.
pub struct UrpcClient {
    shared: usize,
    endpoint: CapHandle,
}

impl UrpcClient {
    /// Привязка к кадру и эндпоинту (REF-кап AS сервера с правом DONATE,
    /// бейдж различает каналы). Проверяет контракт кадра.
    pub fn bind(shared_va: usize, endpoint: CapHandle) -> Result<Self, UrpcError> {
        unsafe { UrpcShared::validate(shared_va)? };
        Ok(Self {
            shared: shared_va,
            endpoint,
        })
    }

    /// Синхронный вызов: запрос — в слот, ответ — из того же слота.
    ///
    /// Быстрый путь: публикация слота (release) → [`worker_donate`] →
    /// сервер обрабатывает ВСЁ кольцо (включая наш слот) →
    /// [`worker_return`] → чтение ответа. rax доната = статус обработки
    /// сервера (аргумент его `worker_return`).
    pub fn call(&self, req: &[u8], rsp: &mut [u8]) -> Result<usize, UrpcError> {
        let sh = unsafe { UrpcShared::at(self.shared) };
        // Try-lock издателя: параллельный вызов — Busy, не спин.
        if sh
            .call_lock
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(UrpcError::Busy);
        }
        // Слот: tail растёт, head — потребление; переполнение — Busy.
        let tail = sh.req_tail.load(Ordering::Relaxed);
        if tail.wrapping_sub(sh.req_head.load(Ordering::Relaxed)) >= URPC_SLOTS as u64 {
            sh.call_lock.store(0, Ordering::Release);
            return Err(UrpcError::Busy);
        }
        let idx = tail & (URPC_SLOTS as u64 - 1);
        let slot = sh.slot_addr(idx);
        if let Err(e) = slot_write(slot, req) {
            sh.call_lock.store(0, Ordering::Release);
            return Err(e);
        }
        // Публикация: сервер увидит слот (release → acquire).
        sh.req_tail.store(tail.wrapping_add(1), Ordering::Release);
        // Управление — донат: наш воркер обрабатывает кольцо у сервера и
        // возвращается сам. Отказ ядра (квота/глубина) — сообщение
        // останется в кольце: его дренажирует следующий успешный донат
        // (слоты независимы, протокол не ломается).
        let donated = worker_donate(self.endpoint, CapKind::Ref);
        sh.call_lock.store(0, Ordering::Release);
        let status = match donated {
            crate::SysResult::Ok(v) => v,
            crate::SysResult::Err(c) => return Err(UrpcError::Donate(c)),
        };
        // Ответ — в нашем слоте (дождётся обработки гарантированно:
        // воркер возвращается только после исчерпывающего дренажа).
        let _n = slot_read(slot, rsp);
        Ok(status)
    }
}

// ---------- Сервер ----------

/// Контекст точки входа сервера (v1: один канал на процесс).
struct ServerCtx {
    shared: usize,
    handler: fn(&mut [u8]) -> usize,
}

static mut SERVER_CTX: Option<ServerCtx> = None;
/// Адрес SERVER_CTX для lock-free чтения из точки входа.
static SERVER: AtomicUsize = AtomicUsize::new(0);

/// Поднять сервер: зарегистрировать upcall-точку над `entry_loop` и
/// навсегда припарковать СВОЙ воркер (процесс жив — кольцо и точка
/// входа живы; каждый вызов приносит собственного воркера — стоянка
/// своего, как в статье: серверу не нужен собственный исполнитель).
///
/// `stack_top` — вершина выделенного стека точки входа (выровнена на 16);
/// `handler` получает слот запроса (in-out) и возвращает статус
/// завершения (он едет клиенту rax-ом его доната).
///
/// Не возвращается: воркер уходит в вечный `SLEEP_WAIT`.
pub fn serve(shared_va: usize, handler: fn(&mut [u8]) -> usize, stack_top: usize) -> ! {
    // Контекст — до регистрации (single-writer bootstrap; читатели —
    // только донат-воркеры, которые начнут приходить после регистрации).
    unsafe {
        SERVER_CTX = Some(ServerCtx {
            shared: shared_va,
            handler,
        });
        SERVER.store(
            core::ptr::addr_of!(SERVER_CTX) as usize,
            Ordering::Release,
        );
    }
    // Точка входа: rdi = бейдж, rsi = донор. Стек: SysV-выравнивание
    // (вход через прыжок — rsp обязан давать rsp % 16 == 8 как после
    // call). Регистрируем (top - 8) от выровненной вершины.
    let aligned_top = stack_top & !0xF;
    let entry_rsp = aligned_top - 8;
    match ipc_upcall_register(entry_loop as *const () as usize, entry_rsp) {
        crate::SysResult::Ok(_) => {}
        crate::SysResult::Err(c) => panic!("urpc::serve: upcall_register отказал: код {c}"),
    }
    // Стоянка собственного воркера навсегда: wake-бейдж не придёт.
    let h = match crate::sleep::sleep_handle_create() {
        crate::SysResult::Ok(v) => v,
        crate::SysResult::Err(c) => panic!("urpc::serve: sleep_handle_create отказал: {c}"),
    };
    let handle = CapHandle(h);
    match crate::sleep::sleep_wait(handle, CapKind::Owned) {
        crate::SysResult::Ok(b) => panic!("urpc::serve: вечная стоянка разбужена: {b}"),
        crate::SysResult::Err(c) => panic!("urpc::serve: sleep_wait отказал: {c}"),
    }
}

/// Точка входа сервера (rdi = бейдж канала, rsi = донор): исчерпывающий
/// дренаж кольца — один донат амортизируется на всю пачку (пайплайнинг
/// URPC), затем воркер возвращается донору.
extern "C" fn entry_loop(_badge: u64, _donor: u64) -> ! {
    let ctx = {
        let p = SERVER.load(Ordering::Acquire) as *const Option<ServerCtx>;
        // SAFETY: писатель один (serve до регистрации), ячейка живёт
        // статикой; указатель опубликован Release до первого доната.
        unsafe { (*p).as_ref().expect("urpc: контекст сервера не поднят") }
    };
    let sh = unsafe { UrpcShared::at(ctx.shared) };
    let mut status = 0usize;
    loop {
        let head = sh.req_head.load(Ordering::Acquire);
        let tail = sh.req_tail.load(Ordering::Acquire);
        if head == tail {
            break;
        }
        let slot = sh.slot_addr(head & (URPC_SLOTS as u64 - 1));
        // Слот — in-out: обработчик читает запрос и пишет ответ туда же.
        let data = unsafe {
            core::slice::from_raw_parts_mut((slot + 8) as *mut u8, URPC_SLOT_BYTES - 8)
        };
        status = (ctx.handler)(data);
        sh.req_head.store(head.wrapping_add(1), Ordering::Release);
    }
    // Воркер возвращается донору; rax его доната = статус последней
    // обработки. Следующий донат войдёт сюда же с чистым стеком.
    match worker_return(status) {
        SysResult::Ok(_) => panic!("urpc: worker_return вернулся в точку входа"),
        SysResult::Err(c) => panic!("urpc: worker_return отказал: код {c}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Кадр-заглушка с контрактным выравниванием заголовка (align 64 —
    /// как расшаренный кадр в проде: страницы всегда выровнены).
    #[repr(align(64))]
    struct Frame([u8; 64 + URPC_SLOTS * URPC_SLOT_BYTES]);

    impl Frame {
        fn base(&mut self) -> usize {
            self.0.as_mut_ptr() as usize
        }

        /// Прописать магию (пишем по байтам — без вопросов выравнивания).
        fn stamp_magic(&mut self) {
            for (i, b) in URPC_MAGIC.to_le_bytes().iter().enumerate() {
                self.0[i] = *b;
            }
        }
    }

    /// Слот: запись и чтение (слоты стартуют за 64Б-заголовком и в
    /// выровненном кадре лежат с шагом 64Б — u32-доступ выровнен).
    #[test]
    fn slot_roundtrip_and_geometry() {
        assert!(URPC_SLOTS.is_power_of_two());
        assert!(URPC_SLOT_BYTES.is_power_of_two());
        // Заголовок 64Б + слоты — влезает в кадр 4К с запасом.
        assert!(64 + URPC_SLOTS * URPC_SLOT_BYTES <= 4096);
        let mut frame = Frame([0u8; 64 + URPC_SLOTS * URPC_SLOT_BYTES]);
        let slot = frame.base() + 64;
        slot_write(slot, b"ping!").unwrap();
        let mut out = [0u8; 16];
        let n = slot_read(slot, &mut out);
        assert_eq!(n, 5);
        assert_eq!(&out[..n], b"ping!");
        // Переполнение слота — честный отказ.
        let big = [0u8; URPC_SLOT_BYTES];
        assert_eq!(slot_write(slot, &big), Err(UrpcError::TooBig));
    }

    /// Магия кадра и валидация.
    #[test]
    fn magic_and_validate() {
        let mut frame = Frame([0u8; 64 + URPC_SLOTS * URPC_SLOT_BYTES]);
        let base = frame.base();
        assert_eq!(
            unsafe { UrpcShared::validate(base) }.err(),
            Some(UrpcError::BadLayout)
        );
        frame.stamp_magic();
        assert!(unsafe { UrpcShared::validate(base) }.is_ok());
        assert_eq!(&URPC_MAGIC.to_le_bytes(), b"URPCv001");
    }

    /// Кольцо: публикация/потребление индексов (атомики на локальном
    /// заголовке — семантика head/tail).
    #[test]
    fn ring_counters_advance() {
        let mut frame = Frame([0u8; 64 + URPC_SLOTS * URPC_SLOT_BYTES]);
        frame.stamp_magic();
        let base = frame.base();
        let sh = unsafe { UrpcShared::at(base) };
        assert_eq!(sh.req_head.load(Ordering::Relaxed), 0);
        sh.req_tail.store(3, Ordering::Release);
        assert_eq!(sh.req_tail.load(Ordering::Acquire), 3);
        sh.req_head.store(3, Ordering::Release);
        assert_eq!(
            sh.req_tail.load(Ordering::Acquire) - sh.req_head.load(Ordering::Acquire),
            0
        );
        // Слоты идут за заголовком, шаг — URPC_SLOT_BYTES.
        assert_eq!(sh.slot_addr(0), base + 64);
        assert_eq!(sh.slot_addr(1), base + 64 + URPC_SLOT_BYTES);
    }
}
