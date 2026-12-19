//! Арена задач: фиксированное множество слотов с поколениями.
//!
//! Одна атомарная переменная на слот — `state` — хранит поколение и
//! местоположение задачи:
//!
//! ```text
//! биты  0..=1  Location (FREE / LOCAL / GLOBAL / BLOCKED)
//! биты  2..=3  под-местоположение LOCAL: 0 rt, 1 ready, 2 wait, 3 running
//! биты  4..=7  cpu — владелец (для LOCAL/BLOCKED/GLOBAL — кто клал)
//! биты  8..=31 поколение (инкремент на free; записи в очередях несут
//!                    поколение на момент вставки)
//! ```
//!
//! Правила:
//!
//! * **Выдача слота** — CAS `FREE(g) -> BLOCKED(g+1)`; поколение растёт,
//!   устаревшие записи гасятся при чтении.
//! * **Владелец один** — переводы LOCAL/GLOBAL/BLOCKED делает только CPU,
//!   чей номер записан в поле cpu (иначе — чужое вмешательство, которого
//!   протокол не допускает); арена это не проверяет, это контракт
//!   верхнего уровня (`cpu.rs`).
//! * **Освобождение** — владельцем в `FREE(g+1)`; любые записи с
//!   поколением <= g в очередях мертвы и будут пропущены при pop.
//!
//! Данные задачи (`Task`) лежат рядом, но доступны **только владельцу**:
//! они не атомарны и не синхронизированы, переезд между CPU идёт через
//! L1-очередь, где полезная нагрузка — `(slot, generation)`, а состояние задачи
//! читается новым владельцем уже эксклюзивно.

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::Tid;

/// Местоположение задачи в системе.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Location {
    /// Слот свободен. Поколение в слове — «поколение следующего жильца
    /// минус 1»; записи со старшим поколением не существуют.
    Free,
    /// В локальной структуре CPU `cpu` (куча rt/ready/wait или running).
    Local,
    /// В глобальной L1-очереди, засунул CPU `cpu`.
    Global,
    /// Не исполняется и не в очередях: спит/ждёт; владелец `cpu`.
    Blocked,
}

/// Под-местоположение для `Location::Local` (какие `queued` в прототипе).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Sub {
    /// Куча rt (Sys + SRT с бюджетом).
    Rt = 0,
    /// Куча ready (честные с лагом >= 0).
    Ready = 1,
    /// Куча wait (честные с лагом < 0).
    Wait = 2,
    /// Сейчас исполняется на CPU.
    Running = 3,
}

const LOC_BITS: u32 = 2;
const LOC_MASK: u32 = 0b11;
const SUB_SHIFT: u32 = LOC_BITS;
const SUB_MASK: u32 = 0b11 << SUB_SHIFT;
const CPU_SHIFT: u32 = SUB_SHIFT + 2;
const CPU_MASK: u32 = 0xFF << CPU_SHIFT;
const GEN_SHIFT: u32 = CPU_SHIFT + 8;
/// Generation bits in the word. A handle and an L1 payload carry the
/// same number: a narrower copy makes every live entry look dead.
pub const GEN_BITS: u32 = 32 - GEN_SHIFT;
pub const GEN_MASK: u32 = (1 << GEN_BITS) - 1;

/// Максимально поддерживаемое число CPU (поле cpu — 8 бит).
pub const MAX_CPUS: u32 = 256;

/// Атомарное слово слота. См. модуль.
#[derive(Debug)]
pub struct Word {
    raw: AtomicU32,
}



/// Разобранное (немутабельное) представление `Word`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Snapshot {
    pub loc: Location,
    /// Значимо для `Local`.
    pub sub: Sub,
    /// Значимо для `Local`/`Global`/`Blocked`.
    pub cpu: u8,
    pub generation: u32,
}

impl Word {
    #[inline]
    pub const fn new() -> Self {
        // FREE, generation 0, cpu 0
        Self {
            raw: AtomicU32::new(0),
        }
    }

    #[inline]
    fn pack(loc: Location, sub: Sub, cpu: u8, generation: u32) -> u32 {
        let l = match loc {
            Location::Free => 0u32,
            Location::Local => 1,
            Location::Global => 2,
            Location::Blocked => 3,
        };
        (generation << GEN_SHIFT) | ((cpu as u32) << CPU_SHIFT) | ((sub as u32) << SUB_SHIFT) | l
    }

    #[inline]
    pub fn load(&self) -> Snapshot {
        let r = self.raw.load(Ordering::Acquire);
        let loc = match r & LOC_MASK {
            0 => Location::Free,
            1 => Location::Local,
            2 => Location::Global,
            _ => Location::Blocked,
        };
        let sub = match (r & SUB_MASK) >> SUB_SHIFT {
            0 => Sub::Rt,
            1 => Sub::Ready,
            2 => Sub::Wait,
            _ => Sub::Running,
        };
        Snapshot {
            loc,
            sub,
            cpu: ((r & CPU_MASK) >> CPU_SHIFT) as u8,
            generation: r >> GEN_SHIFT,
        }
    }

    /// Записать новое состояние (только владелец или аллокатор слота).
    #[inline]
    pub fn store(&self, loc: Location, sub: Sub, cpu: u8, generation: u32) {
        self.raw
            .store(Self::pack(loc, sub, cpu, generation), Ordering::Release);
    }

    /// CAS по сырому слову: используется при выдаче слота
    /// (FREE -> BLOCKED с инкрементом поколения) и при переводе в FREE.
    #[inline]
    pub fn cas_raw(&self, expect: u32, new: u32) -> Result<(), u32> {
        match self
            .raw
            .compare_exchange(expect, new, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(cur) => Err(cur),
        }
    }

    #[inline]
    pub fn load_raw(&self) -> u32 {
        self.raw.load(Ordering::Acquire)
    }

    /// Собрать raw-слово (для проверок «какое слово я ожидаю увидеть»).
    #[inline]
    pub fn raw_of(loc: Location, sub: Sub, cpu: u8, generation: u32) -> u32 {
        Self::pack(loc, sub, cpu, generation)
    }
}

/// Арена из `N` слотов. `task[i]` — данные жильца; доступны только
/// владельцу (см. модуль).
pub struct Arena<const N: usize> {
    word: [AtomicU32; N],
    task: [UnsafeCell<crate::task::Task>; N],
    /// Slot-прикреплённый транспорт PI-бустов (шаг 4): см. [`PiCell`].
    pi: [UnsafeCell<PiCell>; N],
}

// Арена шарится между CPU по `&` (слова атомарны), данные задач
// эксклюзивны владельцу слота — контракт протокола, см. модуль.
unsafe impl<const N: usize> Sync for Arena<N> {}

/// Стабильная ссылка на жильца слота: `(slot, поколение)`. Поколение
/// гасит устаревшие записи в очередях после free/realloc того же слота.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct THandle {
    pub slot: Tid,
    pub generation: u32,
}

impl THandle {
    /// Записать пару (slot, generation) в младшие биты u64 (старшие — ключ L1).
    #[inline]
    pub fn pack_meta(self) -> u64 {
        ((self.generation as u64) << 16) | self.slot as u64
    }

    /// Прочитать пару из младших бит u64.
    #[inline]
    pub fn unpack_meta(meta: u64) -> Self {
        Self {
            slot: (meta & 0xFFFF) as Tid,
            generation: (meta >> 16) as u32,
        }
    }
}

/// Ошибка выдачи слота.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AllocError {
    /// Все слоты заняты живыми задачами.
    Exhausted,
    /// CAS не прошёл: слот только что заняли/освободили (повторить).
    Race,
}

impl<const N: usize> Arena<N> {
    pub fn new() -> Self {
        Self {
            word: arena_words::<N>(),
            task: arena_tasks::<N>(),
            pi: arena_pi::<N>(),
        }
    }

    /// Построить арену ПРЯМО В КУЧЕ (placement): при N=512 массивы
    /// `task`/`pi` — сотни килобайт, и `Arena::new()` с её by-value
    /// возвратом гоняет их через стек трижды (в debug — временные копии
    /// до мегабайт: host-тесты переполняли стек). Здесь каждый элемент
    /// пишется в место — стек не касаются и малые поля.
    ///
    /// Дисциплина владения — как у прежнего `Box::leak`: вечный static.
    pub fn new_boxed() -> &'static Arena<N> {
        // SAFETY: write-ы ниже инициализируют ровно каждое поле до
        // любого чтения; assume_init легитимен.
        let mut b: Box<core::mem::MaybeUninit<Self>> = Box::new_uninit();
        let p = b.as_mut_ptr();
        // SAFETY: p — выровненный слот размера Self из кучи; поля не
        // читаются до конца инициализации.
        unsafe {
            let words = core::ptr::addr_of_mut!((*p).word) as *mut AtomicU32;
            for i in 0..N {
                core::ptr::write(words.add(i), AtomicU32::new(0));
            }
            let tasks = core::ptr::addr_of_mut!((*p).task)
                as *mut UnsafeCell<crate::task::Task>;
            for i in 0..N {
                core::ptr::write(tasks.add(i), UnsafeCell::new(crate::task::Task::empty()));
            }
            let pis = core::ptr::addr_of_mut!((*p).pi) as *mut UnsafeCell<PiCell>;
            for i in 0..N {
                core::ptr::write(pis.add(i), UnsafeCell::new(PiCell::new()));
            }
        }
        // SAFETY: все поля записаны выше до этой точки; валидная Arena.
        unsafe { Box::leak(b.assume_init()) }
    }

    /// Тонкая обёртка над сырым словом слота.
    #[inline]
    fn w(&self, slot: Tid) -> &Word {
        // SAFETY: `Word` — repr(transparent)-эквивалент над AtomicU32
        // (единственное поле), layout совпадает.
        unsafe { &*(&self.word[slot as usize] as *const AtomicU32 as *const Word) }
    }

    /// Выдать свободный слот под новую задачу владельца `cpu`.
    /// Lock-free: перебор слотов с CAS FREE(g) -> BLOCKED(g+1).
    pub fn alloc(&self, cpu: u8, from: usize) -> Result<(THandle, &mut crate::task::Task), AllocError> {
        // два прохода: от from до конца и от 0 до from — чтобы разные CPU
        // начинали с разных мест и меньше сталкивались
        for pass in 0..2 {
            let (start, end) = if pass == 0 {
                (from, N)
            } else {
                (0, from.min(N))
            };
            for i in start..end {
                let w = self.w(i as Tid);
                let cur = w.load_raw();
                let s = decode(cur);
                if s.loc != Location::Free {
                    continue;
                }
                let generation = s.generation.wrapping_add(1) & GEN_MASK;
                let new = Word::raw_of(Location::Blocked, Sub::Rt, cpu, generation);
                if w.cas_raw(cur, new).is_ok() {
                    let h = THandle {
                        slot: i as Tid,
                        generation,
                    };
                    // SAFETY: слот только что эксклюзивно занят этим CPU
                    // (CAS), предыдущий жилец освобождён синхронно до
                    // перевода в FREE; данных никто больше не трогает.
                    let t = unsafe { &mut *self.task[i].get() };
                    *t = crate::task::Task::empty();
                    // PI-ячейка нового жилья начинается чистой: чужие
                    // сообщения могли остаться с прошлой жизни слота
                    self.pi_cell(i as Tid).reset();
                    return Ok((h, t));
                }
            }
        }
        // ни одного свободного слота или все CAS проиграны; при всех
        // проигранных повторный вызов найдёт другой слот
        Err(AllocError::Exhausted)
    }

    /// Освободить слот (только владелец). Записи с этим поколением и
    /// меньше в очередях мертвы.
    pub fn free(&self, h: THandle) -> bool {
        let w = self.w(h.slot);
        let cur = w.load_raw();
        let s = decode(cur);
        if s.loc == Location::Free || s.generation != h.generation {
            return false;
        }
        let new = Word::raw_of(Location::Free, Sub::Rt, 0, s.generation);
        w.cas_raw(cur, new).is_ok()
    }

    /// Жив ли ещё этот жилец с этим поколением (и не находится ли в FREE).
    #[inline]
    pub fn is_live(&self, h: THandle) -> bool {
        let s = self.w(h.slot).load();
        s.generation == h.generation && s.loc != Location::Free
    }

    /// Данные задачи по слоту БЕЗ хэндла (право владения проверяет
    /// вызывающий). Интеграция с task_manager: слоты арены живут в
    /// таблицах моста (`id_of`), хэндл восстанавливается из снапшота.
    ///
    /// # Safety
    /// Слот принадлежит вызывающему CPU (контракт владения ареной);
    /// слот жив (не FREE) на момент вызова.
    #[inline]
    pub unsafe fn arena_task(&self, slot: Tid) -> &mut crate::task::Task {
        // SAFETY: контракт вызывающего — эксклюзивное владение слотом.
        unsafe { &mut *self.task[slot as usize].get() }
    }

    /// Снимок состояния слота.
    #[inline]
    pub fn snapshot(&self, slot: Tid) -> Snapshot {
        self.w(slot).load()
    }

    /// Ссылка на данные задачи (только владелец слота).
    ///
    /// # Safety
    /// Вызывающий обязан быть единственным владельцем слота в этот момент
    /// (CPU из снимка) и передавать живое поколение.
    #[inline]
    pub unsafe fn task(&self, slot: Tid) -> &mut crate::task::Task {
        // SAFETY: контракт вызывающего — он единственный владелец слота.
        unsafe { &mut *self.task[slot as usize].get() }
    }

    /// Записать состояние слота (только владелец).
    #[inline]
    pub fn set_location(&self, slot: Tid, loc: Location, sub: Sub, cpu: u8) {
        let generation = self.snapshot(slot).generation;
        self.w(slot).store(loc, sub, cpu, generation);
    }

    /// Заявить задачу из L1 себе: CAS `GLOBAL(cpu') -> LOCAL(Rt, cpu)`.
    ///
    /// **Единственная** точка перехода Global → Local: пока в очереди
    /// может лежать несколько записей об одной задаче (ленивое
    /// гашение), только успех этого CAS даёт право владения —
    /// проигравший CAS (задачу уже забрал другой CPU) обязан
    /// выбросить запись и продолжить скан. Это закрывает гонку
    /// двойного steal.
    ///
    /// Выигравший получает эксклюзивный доступ к данным задачи
    /// (контракт владельца): слово перешло к нему.
    pub fn claim_global(&self, slot: Tid, sub: Sub, cpu: u8) -> bool {
        let w = self.w(slot);
        let mut cur = w.load_raw();
        loop {
            let s = decode(cur);
            if s.loc != Location::Global {
                return false; // уже забрали или перевели
            }
            let new = Word::raw_of(Location::Local, sub, cpu, s.generation);
            match w.cas_raw(cur, new) {
                Ok(()) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Забрать задачу из L1 при wake-where-woken: владелец L1-записи
    /// перевёл её в Blocked, будильщик переводит в LOCAL(BLOCKED —
    /// очередь L0 выставит точный sub при enqueue). CAS по владеющему
    /// CPU из слова (`Global(cpu') -> Local(Blocked, cpu)`).
    pub fn take_from_global_for_wake(&self, slot: Tid, cpu: u8) -> bool {
        let w = self.w(slot);
        let mut cur = w.load_raw();
        loop {
            let s = decode(cur);
            if s.loc != Location::Global {
                return false;
            }
            let new = Word::raw_of(Location::Blocked, Sub::Rt, cpu, s.generation);
            match w.cas_raw(cur, new) {
                Ok(()) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    // ---- PI-транспорт (шаг 4) ----

    /// PI-ячейка слота (отправка — любой CPU, выкачка — владелец).
    #[inline]
    pub fn pi_cell(&self, slot: Tid) -> &PiCell {
        // SAFETY: PiCell содержит только атомики; ссылка на неё
        // валидна вечно (арена статична), синхронизация — внутри
        // PiCell (Relaxed/Release/Acquire по протоколу).
        unsafe { &*self.pi[slot as usize].get() }
    }

    /// Отправить буст держателю слота (любой CPU). Занятость ячейки
    /// не зависит от того, где задача сейчас: сообщение висит на
    /// слоте и будет выкачано владельцем (tick / после claim).
    pub fn pi_send_boost(
        &self,
        holder: Tid,
        owner: Tid,
        waiter: Tid,
        to: crate::Class,
        deadline: i64,
        charge_ns: i64,
    ) -> bool {
        self.pi_cell(holder).send(&PiMsg::Boost {
            owner,
            waiter,
            to,
            deadline: deadline.clamp(0, u32::MAX as i64),
            charge_ns: charge_ns.clamp(0, u32::MAX as i64),
        })
    }

    /// Отправить снятие буста по waiter'у (любой CPU).
    pub fn pi_send_unboost(&self, holder: Tid, waiter: Tid) -> bool {
        self.pi_cell(holder).send(&PiMsg::Unboost { waiter })
    }

    /// Выкачать PI-сообщения слота (только владелец).
    pub fn pi_take(&self, slot: Tid) -> [Option<PiMsg>; 4] {
        self.pi_cell(slot).drain()
    }

    /// Есть ли у слота непрочитанные PI-сообщения.
    pub fn pi_pending(&self, slot: Tid) -> bool {
        self.pi_cell(slot).has_pending()
    }
}

/// Нулевой массив AtomicU32 (атомики не Copy — строим поэлементно).
fn arena_words<const N: usize>() -> [AtomicU32; N] {
    core::array::from_fn(|_| AtomicU32::new(0))
}

/// Массив данных задач (UnsafeCell не Copy — строим поэлементно).
fn arena_tasks<const N: usize>() -> [UnsafeCell<crate::task::Task>; N] {
    core::array::from_fn(|_| UnsafeCell::new(crate::task::Task::empty()))
}

/// Массив PI-ячеек.
fn arena_pi<const N: usize>() -> [UnsafeCell<PiCell>; N] {
    core::array::from_fn(|_| UnsafeCell::new(PiCell::new()))
}

#[inline]
fn decode(raw: u32) -> Snapshot {
    // дублирование Word::load для внутреннего пользования без Ordering
    let loc = match raw & LOC_MASK {
        0 => Location::Free,
        1 => Location::Local,
        2 => Location::Global,
        _ => Location::Blocked,
    };
    let sub = match (raw & SUB_MASK) >> SUB_SHIFT {
        0 => Sub::Rt,
        1 => Sub::Ready,
        2 => Sub::Wait,
        _ => Sub::Running,
    };
    Snapshot {
        loc,
        sub,
        cpu: ((raw & CPU_MASK) >> CPU_SHIFT) as u8,
        generation: raw >> GEN_SHIFT,
    }
}

// ---- PI-транспорт (шаг 4) ----

/// Slot-прикреплённая ячейка доставки буста держателю.
///
/// Задача может мигрировать между CPU (L1-steal, wake-where-woken), а
/// буст не должен теряться или гнаться за задачей по кучам. Поэтому
/// транспорт прикреплён к СЛОТУ: буст «висит» на слоте до тех пор,
/// пока его не выкачает владелец (`pi_pump` в тике и после каждого
/// claim/arrive). Куда бы задача ни уехала — ячейка при ней.
///
/// Протокол lock-free, без владения данными задачи:
///
/// ```text
/// msg0 (заголовок):  [tag:4][rsv:28]  tag: 0=FREE, 1=BOOST, 2=UNBOOST,
///                                     3=ACK (прочитано, слот переиспользуем)
/// msg1 (данные):     3 × u32 на слот:
///   w0 = waiter:16 | to:2 | rsv:14
///   w1 = deadline (нс, насыщение u32 — покрывает ~71 мин от 0)
///   w2 = owner:16 | charge (нс, насыщение u32 ~4.3 с)
/// ```
///
/// * отправитель пишет данные (Relaxed), затем CAS заголовка
///   FREE/ACK → BOOST/UNBOOST (Release);
/// * отправитель трогает только слоты в FREE/ACK — занятое живым
///   сообщением не перезаписывается, поэтому приёмнику достаточно
///   прочитать заголовок (Acquire), данные и погасить слот CAS в ACK;
/// * приёмник один (владелец слота) — гонок читателей нет;
/// * четыре слота — до 4 сообщений в очереди; при исчерпании
///   `send` возвращает `false` (буст потерян, PI деградирует до
///   исходного приоритета — допустимо: PI — оптимизация, не инвариант
///   корректности; вызывающий может повторить на следующем тике).
pub struct PiCell {
    msg0: [AtomicU32; 4],
    msg1: [AtomicU32; 12],
}

/// Разобранное PI-сообщение.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PiMsg {
    /// Поднять держателя до класса `to` с дедлайном `deadline` и
    /// зарядом `charge_ns` (инициатор — `owner`, прямой waiter).
    Boost {
        owner: Tid,
        waiter: Tid,
        to: crate::Class,
        deadline: i64,
        charge_ns: i64,
    },
    /// Снять буст по waiter'у.
    Unboost { waiter: Tid },
}

const PI_TAG_FREE: u32 = 0;
const PI_TAG_BOOST: u32 = 1;
const PI_TAG_UNBOOST: u32 = 2;
const PI_TAG_ACK: u32 = 3;

impl PiCell {
    pub const fn new() -> Self {
        Self {
            msg0: [
                AtomicU32::new(0),
                AtomicU32::new(0),
                AtomicU32::new(0),
                AtomicU32::new(0),
            ],
            msg1: [
                AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0),
                AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0),
                AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0),
                AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0),
            ],
        }
    }

    /// Упаковка данных сообщения (см. раскладку в доке модуля).
    fn pack_boost(m: &PiMsg) -> [u32; 3] {
        match m {
            PiMsg::Boost {
                owner,
                waiter,
                to,
                deadline,
                charge_ns,
            } => [
                ((*waiter as u32) & 0xFFFF)
                    | (match to {
                        crate::Class::Sys => 0u32,
                        crate::Class::Srt => 1,
                        crate::Class::Fair => 2,
                        crate::Class::Idle => 3,
                    } << 16),
                (*deadline).clamp(0, u32::MAX as i64) as u32,
                ((*owner as u32) & 0xFFFF) << 16
                    | (*charge_ns).clamp(0, u32::MAX as i64) as u32,
            ],
            PiMsg::Unboost { waiter } => [(*waiter as u32) & 0xFFFF, 0, 0],
        }
    }

    fn unpack_boost(tag: u32, w: [u32; 3]) -> PiMsg {
        let waiter = (w[0] & 0xFFFF) as Tid;
        if tag == PI_TAG_UNBOOST {
            return PiMsg::Unboost { waiter };
        }
        let to = match (w[0] >> 16) & 0x3 {
            0 => crate::Class::Sys,
            1 => crate::Class::Srt,
            2 => crate::Class::Fair,
            _ => crate::Class::Idle,
        };
        PiMsg::Boost {
            owner: (w[2] >> 16) as Tid,
            waiter,
            to,
            deadline: w[1] as i64,
            charge_ns: (w[2] & 0xFFFF_FFFF) as i64,
        }
    }

    /// Положить сообщение в первый свободный слот. `false` — все 4
    /// слота заняты непрочитанными сообщениями.
    pub fn send(&self, m: &PiMsg) -> bool {
        let tag = match m {
            PiMsg::Boost { .. } => PI_TAG_BOOST,
            PiMsg::Unboost { .. } => PI_TAG_UNBOOST,
        };
        let w = Self::pack_boost(m);
        for i in 0..4 {
            let m0 = &self.msg0[i];
            let cur = m0.load(Ordering::Relaxed);
            let cur_tag = cur >> 28;
            if cur_tag != PI_TAG_FREE && cur_tag != PI_TAG_ACK {
                continue; // занято непрочитанным
            }
            // данные первыми (Relaxed): приёмник читает их только после
            // Acquire-чтения заголовка с тегом сообщения
            self.msg1[3 * i].store(w[0], Ordering::Relaxed);
            self.msg1[3 * i + 1].store(w[1], Ordering::Relaxed);
            self.msg1[3 * i + 2].store(w[2], Ordering::Relaxed);
            let new = (tag << 28) | (cur & 0x0FFF_FFFF);
            if m0
                .compare_exchange(cur, new, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
            // проиграли CAS (слот переиспользовали) — попробуем следующий
        }
        false
    }

    /// Выкачать все сообщения (только владелец слота). Возвращает до
    /// 4 сообщений в порядке слотов; слоты гасятся в ACK.
    pub fn drain(&self) -> [Option<PiMsg>; 4] {
        let mut out: [Option<PiMsg>; 4] = [None; 4];
        for i in 0..4 {
            let m0 = &self.msg0[i];
            let cur = m0.load(Ordering::Acquire);
            let tag = cur >> 28;
            if tag != PI_TAG_BOOST && tag != PI_TAG_UNBOOST {
                continue;
            }
            let w = [
                self.msg1[3 * i].load(Ordering::Relaxed),
                self.msg1[3 * i + 1].load(Ordering::Relaxed),
                self.msg1[3 * i + 2].load(Ordering::Relaxed),
            ];
            out[i] = Some(Self::unpack_boost(tag, w));
            // погасить: CAS почти всегда успешен (других читателей нет);
            // проигрыш означал бы перезапись занятого слота — её не бывает
            let ack = (cur & 0x0FFF_FFFF) | (PI_TAG_ACK << 28);
            let _ = m0.compare_exchange(cur, ack, Ordering::AcqRel, Ordering::Relaxed);
        }
        out
    }

    /// Есть ли непрочитанные сообщения (для самодиагностики/тестов).
    pub fn has_pending(&self) -> bool {
        (0..4).any(|i| {
            let t = self.msg0[i].load(Ordering::Acquire) >> 28;
            t == PI_TAG_BOOST || t == PI_TAG_UNBOOST
        })
    }

    /// Полная очистка (только при alloc слота: новый жилец начинает
    /// с чистой ячейки). Вызывающий эксклюзивно владеет слотом, так
    /// что гонок нет — обычные store.
    pub fn reset(&self) {
        for i in 0..4 {
            self.msg0[i].store(0, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generation_wraps_into_a_live_handle() {
        let a: Box<Arena<4>> = Box::new(Arena::new());
        a.w(0).store(Location::Free, Sub::Rt, 0, 0x00FF_FFFF);
        let (h, _) = a.alloc(0, 0).ok().unwrap();
        assert_eq!(h.slot, 0);
        assert!(a.is_live(h), "handle {h:?}, word {:?}", a.snapshot(0));
    }

    #[test]
    fn alloc_free_cycle_bumps_gen() {
        let a: Arena<4> = Arena::new();
        let (h1, _) = a.alloc(0, 0).ok().unwrap();
        assert_eq!(h1.generation, 1);
        let s = a.snapshot(h1.slot);
        assert_eq!(s.loc, Location::Blocked);
        assert_eq!(s.cpu, 0);
        // то же поколение — живо; чужое (0 vs 1) — нет: это и есть
        // защита от ABA-записей в очередях
        assert!(a.is_live(THandle { slot: h1.slot, generation: 1 }));
        assert!(!a.is_live(THandle { slot: h1.slot, generation: 0 }));
        a.free(h1);
        assert!(!a.is_live(h1));
        let (h2, _) = a.alloc(1, 0).ok().unwrap();
        assert_eq!(h2.slot, h1.slot);
        assert_eq!(h2.generation, 2);
        assert_eq!(a.snapshot(h2.slot).cpu, 1);
    }

    #[test]
    fn exhausted_when_full() {
        let a: Arena<2> = Arena::new();
        let _ = a.alloc(0, 0).ok().unwrap();
        let _ = a.alloc(0, 0).ok().unwrap();
        assert_eq!(a.alloc(0, 0).err(), Some(AllocError::Exhausted));
    }

    #[test]
    fn meta_pack_roundtrip() {
        let h = THandle { slot: 0xBEEF, generation: 0xDEAD };
        assert_eq!(THandle::unpack_meta(h.pack_meta()), h);
    }

    #[test]
    fn word_encoding_roundtrip() {
        for (loc, sub, cpu, generation) in [
            (Location::Free, Sub::Rt, 0u8, 0u32),
            (Location::Local, Sub::Running, 7, 1),
            (Location::Global, Sub::Wait, 255, 0xF_FFFF),
            (Location::Blocked, Sub::Ready, 42, 12345),
        ] {
            let w = Word::new();
            w.store(loc, sub, cpu, generation);
            let s = w.load();
            assert_eq!(s.loc, loc);
            if loc == Location::Local {
                assert_eq!(s.sub, sub);
            }
            assert_eq!(s.cpu, cpu);
            assert_eq!(s.generation, generation);
        }
    }
}
