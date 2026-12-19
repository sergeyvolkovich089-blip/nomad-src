//! L1: глобальный lock-free буфер обмена поверх k-LSM, AMP-политика steal.
//!
//! Три отдельные очереди — по одной на класс (SRT / FAIR / IDLE; Sys в
//! L1 не кладётся). Класс **не входит** в ключ: внутри очереди klsm
//! отдаёт точный минимум, а реинсерт пропущенных при скане не рвёт
//! порядок (см. `scan_pop`). Порядок между очередями задаёт политика
//! потребителя: SRT, затем FAIR, IDLE — фон.
//!
//! Payload — `slot:16 | generation:16 | cycles:32`. Бюджет задания в
//! циклах лежит прямо в записи: feasibility-проверка «вытянет ли этот
//! CPU задачу» на своей частоте не лезет в данные задачи (они ещё
//! чужие — владение переходит только по CAS `claim_global`).
//!
//! **AMP-политика (`StealFilter`):**
//! * `mask` — какие классы этот CPU вправе забирать: big не крадёт
//!   фон (Idle остаётся LITTLE), LITTLE не крадёт SRT;
//! * `feasible(cycles)` — уместится ли бюджет на моей частоте в
//!   окно до дедлайна (`cyc_to_ns(cycles, my_khz) <= slack`);
//! * `max_urgency` — горизонт «не воровать будущее»: записи с
//!   срочностью дальше горизонта не трогаем.
//!
//! Ленивое удаление — как раньше: записи гасятся по поколению слота и
//! по location (не-Global = уже забрали/перевели).
//!
//! **Скан против точного минимума:** в очереди могут лежать записи,
//! не подходящие данному CPU (маска/feasibility/горизонт) — тогда он
//! снимает и **реинсертит** их и идёт глубже. Релаксация возникает
//! только при неоднородной нагрузке и AMP-ограничениях; k-LSM
//! деградирует в ширину скана, не блокируясь. Реинсерт ставит запись
//! в конец уровня-0: порядок «старые раньше» теряется только среди
//! равно-неподходящих для нас записей — подходящие всегда видны.
//!
//! k = 0: точный порядок внутри очереди (см. шаг 1–2).

use alloc::boxed::Box;
use alloc::vec::Vec;

use klsm::{Handle, Klsm};

use crate::arena::{Arena, GEN_BITS, GEN_MASK, Location, THandle};
use crate::key::{pack_l1, unpack_l1};
use crate::units::cyc_to_ns;
use crate::{Class, ClassMask, Tid};

/// Payload L1: `slot:16 | generation:20 | cycles:28` (saturating).
pub type L1Payload = u64;
const CYCLES_SHIFT: u32 = 16 + GEN_BITS;
const CYCLES_MAX: u32 = (1 << (64 - CYCLES_SHIFT)) - 1;

/// Максимальный размер батча публикации.
pub const BATCH: usize = 64;

/// Сколько записей максимум снять при одном скане (страховка от
/// «весь мир не подходит» — реинсертим и сдаёмся до конца очереди).
pub const SCAN_LIMIT: usize = 256;

#[inline]
fn payload_pack(h: THandle, cycles: u32) -> L1Payload {
    ((cycles.min(CYCLES_MAX) as u64) << CYCLES_SHIFT)
        | (((h.generation & GEN_MASK) as u64) << 16)
        | h.slot as u64
}

#[inline]
fn payload_unpack(p: L1Payload) -> (THandle, u32) {
    (
        THandle {
            slot: (p & 0xFFFF) as Tid,
            generation: (p >> 16) as u32 & GEN_MASK,
        },
        (p >> CYCLES_SHIFT) as u32,
    )
}

/// Индекс очереди по классу. Sys сюда не попадает (контракт push).
#[inline]
fn queue_of(c: Class) -> usize {
    match c {
        Class::Sys => 0, // недостижимо: Sys не кладут в L1
        Class::Srt => 0,
        Class::Fair => 1,
        Class::Idle => 2,
    }
}

/// Глобальные очереди (одна на класс).
pub struct Global {
    q: [Klsm<L1Payload, u64>; 3],
    /// Доска advisor'а (шаг 5): seqlock-обмен лестницами и решением.
    pub board: AdviceBoard,
    /// Топология кластера (шаг 11, AMP): частоты членов — см. [`ClusterTopology`].
    pub topo: ClusterTopology,
}

impl Global {
    /// k = 0: точный порядок внутри класса.
    pub fn new() -> Box<Self> {
        Box::new(Self {
            q: [Klsm::new(0), Klsm::new(0), Klsm::new(0)],
            board: AdviceBoard::new(),
            topo: ClusterTopology::new(),
        })
    }

    /// Хэндл CPU (один на всё время жизни CPU). `self` должен жить
    /// вечно (утечка через `Box::leak` — дисциплина per-CPU объектов).
    pub fn handle(self: &'static Self) -> GHandle<'static> {
        GHandle {
            srt: Handle::new(&self.q[0]),
            fair: Handle::new(&self.q[1]),
            idle: Handle::new(&self.q[2]),
            inflight: Vec::new(),
            dirty: false,
        }
    }
}

/// Хэндл одного CPU к L1. Владелец один; `&mut` методы.
pub struct GHandle<'g> {
    srt: Handle<'g, L1Payload, u64>,
    fair: Handle<'g, L1Payload, u64>,
    idle: Handle<'g, L1Payload, u64>,
    /// Батч: `(очередь, ключ, payload)` — публикуем пачкой.
    inflight: Vec<(usize, u64, L1Payload)>,
    /// Есть непубликованные элементы (в батче или в DistLsm).
    dirty: bool,
}

/// Фильтр кражи данного CPU: AMP-политика + горизонт.
#[derive(Clone, Copy, Debug)]
pub struct StealFilter {
    /// Какие классы можно забирать из L1.
    pub mask: ClassMask,
    /// Моя частота, кГц (для feasibility).
    pub khz: u32,
    /// Окно до дедлайна, нс: бюджет должен в него влезать.
    pub slack_ns: i64,
    /// Не забирать записи с срочностью дальше этого (нс, абсолют).
    pub max_urgency_ns: i64,
    /// Текущее время этого CPU (нс): точный запас до дедлайна записи.
    pub now_ns: i64,
}

impl StealFilter {
    /// Пропускает ли запись: класс, горизонт, feasibility по циклам.
    ///
    /// Для SRT окно — не `slack_ns` (константа горизонта), а реальный
    /// запас до дедлайна записи: `urgency_ns - now`, срезанный снизу
    /// нулём. `slack_ns` — верхняя граница для деградировавших записей
    /// (urgency в прошлом, клампнута в 0).
    #[inline]
    pub fn accepts(&self, class: Class, urgency_ns: i64, cycles: u32) -> bool {
        if !self.mask.allows(class) {
            return false;
        }
        if urgency_ns > self.max_urgency_ns {
            return false;
        }
        if class == Class::Srt && cycles > 0 {
            // бюджет в циклах на моей частоте против окна до дедлайна:
            // большие циклы на медленном ядре = невыполнимо
            let slack = (urgency_ns - self.now_ns).clamp(0, self.slack_ns);
            if cyc_to_ns(cycles as u64, self.khz) > slack {
                return false;
            }
        }
        true
    }
}

impl<'g> GHandle<'g> {
    /// Поставить задачу в очередь её класса. `urgency` — абсолютные нс
    /// (дедлайн для SRT, vd для Fair/Idle); `tie` — наименее
    /// обслуженный; `cycles` — бюджет текущего задания (0 у fair).
    pub fn push(
        &mut self,
        class: Class,
        urgency_ns: i64,
        tie: i64,
        h: THandle,
        cycles: u32,
    ) {
        if class == Class::Sys {
            return; // Sys не мигрирует через L1 (контракт)
        }
        let qi = queue_of(class);
        let key = pack_l1(class, urgency_ns, tie);
        self.inflight.push((qi, key, payload_pack(h, cycles)));
        self.dirty = true;
        if self.inflight.len() >= BATCH {
            self.flush();
        }
    }

    /// Опубликовать накопленный батч и вытолкнуть всё локальное в
    /// shared-часть klsm (иначе при k=0 элементы остаются в DistLsm
    /// до уровня max_level и не видны другим CPU — bounded hand-off
    /// важнее батчинга).
    pub fn flush(&mut self) {
        let batch = core::mem::take(&mut self.inflight);
        for (qi, k, p) in batch {
            self.queue_mut(qi).insert_with(k, p);
        }
        if self.dirty {
            self.queue_mut(0).force_publish();
            self.queue_mut(1).force_publish();
            self.queue_mut(2).force_publish();
            self.dirty = false;
        }
    }

    #[inline]
    fn queue_mut(&mut self, i: usize) -> &mut Handle<'g, L1Payload, u64> {
        match i {
            0 => &mut self.srt,
            1 => &mut self.fair,
            _ => &mut self.idle,
        }
    }

    /// Одна попытка извлечь живую запись из очереди `qi` с фильтром.
    ///
    /// Возвращает:
    /// * `Some(Some((h, class, urgency)))` — годная запись, задача ещё
    ///   в Global (вызывающий делает `claim_global`);
    /// * `Some(None)` — на этом пути живых годных записей нет, но
    ///   очередь непуста для других CPU (записи реинсертнуты);
    /// * `None` — очередь пуста.
    fn try_queue<const N: usize>(
        &mut self,
        qi: usize,
        arena: &Arena<N>,
        f: &StealFilter,
        reinsert: &mut Vec<(u64, L1Payload)>,
        scan_budget: &mut usize,
    ) -> Option<Option<(THandle, Class, i64)>> {
        loop {
            if *scan_budget == 0 {
                return Some(None); // исчерпали скан — не блокируемся
            }
            let Some((key, p)) = self.queue_mut(qi).pop_front_with() else {
                // очередь (наблюдаемо) пуста: вернём реинсерт до кулдауна
                return if reinsert.is_empty() {
                    None
                } else {
                    Some(None)
                };
            };
            *scan_budget -= 1;
            let (h, cycles) = payload_unpack(p);
            let (class, urg, _tie) = unpack_l1(key);
            // живость записи: поколение совпало и задача всё ещё в Global
            let snap = arena.snapshot(h.slot);
            if snap.generation != h.generation || snap.loc != Location::Global {
                continue; // мёртвая: реюз слота или уже забрали
            }
            if !f.accepts(class, urg, cycles) {
                // не наша (mask/horizon/feasibility): вернуть в очередь,
                // скан продолжится — подходящие нам записи глубже
                reinsert.push((key, p));
                continue;
            }
            return Some(Some((h, class, urg)));
        }
    }

    /// Извлечь следующую задачу для этого CPU по полной AMP-политике.
    ///
    /// Порядок очередей: SRT → FAIR → IDLE (важность важнее фона).
    /// Неподходящие записи снимаются, складываются в `reinsert` и
    /// возвращаются в очередь после находки (или исчерпания скана) —
    /// с `force_publish`, чтобы их увидели другие CPU.
    ///
    /// Возвращает `(handle, class, urgency)`. Успешный `claim_global`
    /// после этого — обязанность вызывающего (у него нет права
    /// касаться данных до CAS).
    pub fn scan_pop<const N: usize>(
        &mut self,
        arena: &Arena<N>,
        f: &StealFilter,
    ) -> Option<(THandle, Class, i64)> {
        let mut reinsert: Vec<(u64, L1Payload)> = Vec::new();
        let mut scan_budget = SCAN_LIMIT;
        let mut qi = queue_of(Class::Srt);
        let mut result = None;
        // по классам: SRT, FAIR, IDLE — первый непустой подходящий
        while qi <= 2 {
            match self.try_queue(qi, arena, f, &mut reinsert, &mut scan_budget) {
                Some(Some(found)) => {
                    result = Some(found);
                    break;
                }
                Some(None) => {
                    // в этой очереди годного для нас нет — идём дальше
                    // (записи уже в reinsert, вернём после)
                    qi += 1;
                }
                None => {
                    // пусто (для всех) — дальше
                    qi += 1;
                }
            }
        }
        // вернуть отложенное в очередь, опубликовать
        if !reinsert.is_empty() {
            for (k, p) in reinsert {
                // очередь та же, из которой сняли: класс в ключе
                let (class, _, _) = unpack_l1(k);
                let q = queue_of(class);
                self.queue_mut(q).insert_with(k, p);
            }
            self.queue_mut(0).force_publish();
            self.queue_mut(1).force_publish();
            self.queue_mut(2).force_publish();
        }
        result
    }

    /// Быстрый peek: есть ли вообще записи в очередях (для idle-цикла).
    /// Точный минимум клавиши, без фильтров.
    pub fn peek_urgency(&mut self, class: Class) -> Option<i64> {
        let q = self.queue_mut(queue_of(class));
        q.pop_front_with().map(|(k, p)| {
            // вернуть на место: только посмотреть
            q.insert_with(k, p);
            let (_, urg, _) = unpack_l1(k);
            urg
        })
    }

    /// Приблизительный признак «есть неопубликованный батч».
    pub fn has_local_batch(&self) -> bool {
        !self.inflight.is_empty()
    }
}

/// Читаемое место для тестов: положить и немедленно забрать без
/// арены не выйдет (нужна живость), тесты используют scan_pop с
/// настроенным фильтром.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::arena::{Arena, Sub};

    const N: usize = 16;

    #[test]
    fn payload_roundtrip() {
        let h = THandle { slot: 1234, generation: 777 };
        let (h2, cycles) = payload_unpack(payload_pack(h, 123_456));
        assert_eq!(h2, h);
        assert_eq!(cycles, 123_456);
    }

    #[test]
    fn push_order_srt_then_fair_then_idle() {
        let g: &'static Global = Box::leak(Global::new());
        let mut gh = g.handle();
        let a: &'static Arena<N> = Box::leak(Box::new(Arena::new()));

        // живые задачи в Global
        let (_, t) = a.alloc(0, 0).ok().unwrap();
        t.class = Class::Idle;
        let (idle, t) = a.alloc(0, 0).ok().unwrap();
        let _ = t;
        let (fair, t) = a.alloc(0, 0).ok().unwrap();
        t.class = Class::Fair;
        let (srt, t) = a.alloc(0, 0).ok().unwrap();
        t.class = Class::Srt;
        for h in [idle, fair, srt] {
            a.set_location(h.slot, Location::Global, Sub::Rt, 0);
        }

        gh.push(Class::Idle, 5_000, 0, idle, 0);
        gh.push(Class::Fair, 5_000_000, 0, fair, 0);
        gh.push(Class::Srt, 10_000_000, 0, srt, 5_000);
        gh.flush();

        // маска «всё, кроме фона»: первым должен выйти SRT, затем Fair;
        // Idle не возвращается (не в маске)
        let f = StealFilter {
            mask: ClassMask::SRT | ClassMask::FAIR,
            khz: 1_000_000,
            slack_ns: 10_000_000,
            max_urgency_ns: i64::MAX / 4,
            now_ns: 0,
        };
        let first = gh.scan_pop(a, &f).unwrap();
        assert_eq!(first.1, Class::Srt);
        let second = gh.scan_pop(a, &f).unwrap();
        assert_eq!(second.1, Class::Fair);
        assert!(gh.scan_pop(a, &f).is_none(), "Idle под маской SRT|FAIR");
    }

    #[test]
    fn feasibility_blocks_infeasible_srt() {
        let g: &'static Global = Box::leak(Global::new());
        let mut gh = g.handle();
        let a: &'static Arena<N> = Box::leak(Box::new(Arena::new()));

        let (h, t) = a.alloc(0, 0).ok().unwrap();
        t.class = Class::Srt;
        a.set_location(h.slot, Location::Global, Sub::Rt, 0);
        // дедлайн через 300 мкс; 100 000 циклов на 400 МГц = 250 мкс —
        // не влезает в окно 300 мкс... влезает? 250<300 — нужен жёстче:
        // 200 000 циклов = 500 мкс на LITTLE (не влезает),
        // 100 мкс на big 2 ГГц (влезает)
        gh.push(Class::Srt, 300_000, 0, h, 200_000);
        gh.flush();

        let f = StealFilter {
            mask: ClassMask::SRT,
            khz: 400_000,
            slack_ns: 1_000_000,
            max_urgency_ns: i64::MAX / 4,
            now_ns: 0,
        };
        assert!(gh.scan_pop(a, &f).is_none(), "LITTLE забрал невыполнимый SRT");

        // а на 2 ГГц (100 мкс < 300 мкс) — влезает
        let f2 = StealFilter {
            mask: ClassMask::SRT,
            khz: 2_000_000,
            slack_ns: 1_000_000,
            max_urgency_ns: i64::MAX / 4,
            now_ns: 0,
        };
        let got = gh.scan_pop(a, &f2).unwrap();
        assert_eq!(got.1, Class::Srt);
    }

    #[test]
    fn horizon_limits_future_steal() {
        let g: &'static Global = Box::leak(Global::new());
        let mut gh = g.handle();
        let a: &'static Arena<N> = Box::leak(Box::new(Arena::new()));

        let (far, t) = a.alloc(0, 0).ok().unwrap();
        t.class = Class::Fair;
        a.set_location(far.slot, Location::Global, Sub::Rt, 0);
        gh.push(Class::Fair, 500_000_000, 0, far, 0);
        gh.flush();

        let f = StealFilter {
            mask: ClassMask::FAIR,
            khz: 1_000_000,
            slack_ns: 1_000_000,
            max_urgency_ns: 100_000_000, // горизонт 100 мс
            now_ns: 0,
        };
        assert!(gh.scan_pop(a, &f).is_none(), "украли будущее за горизонтом");
    }

    #[test]
    fn stale_generation_skipped() {
        let g: &'static Global = Box::leak(Global::new());
        let mut gh = g.handle();
        let a: &'static Arena<N> = Box::leak(Box::new(Arena::new()));

        let (h, t) = a.alloc(0, 0).ok().unwrap();
        t.class = Class::Fair;
        a.set_location(h.slot, Location::Global, Sub::Rt, 0);
        gh.push(Class::Fair, 1_000, 0, h, 0);
        gh.flush();
        // слот освободился — запись мертва
        a.free(h);

        let f = StealFilter {
            mask: ClassMask::FAIR,
            khz: 1_000_000,
            slack_ns: 1_000_000,
            max_urgency_ns: i64::MAX / 4,
            now_ns: 0,
        };
        assert!(gh.scan_pop(a, &f).is_none(), "мёртвая запись вернулась");
    }

    // ---------- шаг 11: топология AMP-кластера ----------

    /// Топология: регистрация членов — smax/ncpus; пустая — (0, 0);
    /// повторная регистрация не задваивает счётчик.
    #[test]
    fn topology_smax_and_member_count() {
        let t = ClusterTopology::new();
        assert_eq!(t.smax_ncpus(), (0, 0), "пустой кластер в сборке");
        t.register(0, 2_000_000);
        assert_eq!(t.smax_ncpus(), (2_000_000, 1));
        t.register(1, 300_000);
        assert_eq!(t.smax_ncpus(), (2_000_000, 2), "smax — максимум, не своя khz");
        t.register(2, 1_000_000);
        assert_eq!(t.smax_ncpus(), (2_000_000, 3));
        // члены читаются по отдельности
        assert_eq!(t.member_khz(0), 2_000_000);
        assert_eq!(t.member_khz(1), 300_000);
        assert_eq!(t.member_khz(7), 0, "не зарегистрирован");
    }

    /// Топология: перезапись того же cpu — частота меняется, счётчик
    /// членов не растёт (idempotent); cpu вне доски игнорируется.
    #[test]
    fn topology_reregister_is_idempotent_and_off_board_ignored() {
        let t = ClusterTopology::new();
        t.register(3, 1_000_000);
        t.register(3, 500_000); // перезапись слота
        assert_eq!(t.member_khz(3), 500_000);
        assert_eq!(t.smax_ncpus(), (500_000, 1), "член один — не два");
        // вне доски advisor'а: регистрация игнорируется
        t.register(u8::MAX, 9_999_999);
        assert_eq!(t.member_khz(u8::MAX), 0);
        assert_eq!(t.smax_ncpus(), (500_000, 1));
    }

    /// Интеграция: Global несёт топологию; GHandleProvider (crate::cpu)
    /// её отдаёт.
    #[test]
    fn global_carries_topology_through_provider() {
        let prov = crate::cpu::GHandleProvider::new();
        let topo = prov.topology();
        assert_eq!(topo.smax_ncpus(), (0, 0));
        topo.register(0, 2_500_000);
        assert_eq!(prov.topology().smax_ncpus(), (2_500_000, 1));
    }
}

// ---------- шаг 5: доска advisor'а ----------

use crate::advisor::{Advice, Pub};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

/// Общая доска advisor'а: per-CPU публикации лестниц + решение лидера.
///
/// **Seqlock-дисциплина** (один писатель на ячейку — CPU публикует
/// только свою строку; лидер пишет advice):
///
/// * каждая строка `pub` имеет свой счётчик версий: CPU i публикует
///   `begin(i) -> данные -> end(i)` (версия +2, нечётная = запись
///   идёт); читатель (лидер) видит согласованное состояние только если
///   версия чётна до и после чтения;
/// * `advice` — отдельный seqlock: пишет только лидер (выбор
///   захватывается `leader` CAS), читают все на release-пути
///   (короткое чтение: индекс ступени + epoch);
/// * писатели не блокируют друг друга и не блокируют читателей:
///   читатель при коллизии просто перечитывает (лидер — повторная
///   попытка на следующем своём slow-тике, release-путь — берёт
///   прежний advice, т.к. чтение advice атомарно по u32).
///
/// Лидерство: `leader: AtomicU8` изначально NONE_CPU; любой CPU может
/// захватить лидерство CAS'ом (обычно CPU 0 при старте; если лидер
/// умер — другой заберёт, ожидание его публикации истекает по epoch).
///
/// # Sync
///
/// `UnsafeCell` внутри синхронизированы протоколом seqlock, а не
/// типовой системой: запись в `pub_data[i]` делает только CPU i
/// (контракт «своя строка»), в `adv_data` — только лидер
/// (`leader_take`). Читатели верифицируют версию до/после. Это
/// стандартная дисциплина seqlock (как `seqlock` в Linux) — потому
/// ручной `unsafe impl Sync`.
pub struct AdviceBoard {
    /// Счётчики версий публикаций: нечётная версия = идёт запись.
    pub_ver: [AtomicU32; MAX_CPUS_BOARD],
    /// Публикации CPU (лестницы его SRT-задач).
    pub_data: [UnsafeCell<Pub>; MAX_CPUS_BOARD],
    /// Счётчик версии advice (seqlock лидера).
    adv_ver: AtomicU32,
    /// Последнее решение лидера (копия для читателей).
    adv_data: UnsafeCell<Advice>,
    /// Текущий лидер (NONE_CPU — не выбран).
    leader: AtomicU8,
    /// Epoch последнего решения (монотонный; для takeover и тестов).
    advice_epoch: AtomicU32,
}

/// Максимум CPU на доске (доска статична, чтобы не тащить дженерик).
pub const MAX_CPUS_BOARD: usize = 8;

/// Топология AMP-кластера (шаг 11): частоты членов, регистрируемые при
/// входе CPU в кластер ([`crate::cpu::Cpu::new`]).
///
/// Зачем: advisor'у нужен **smax** — максимальная частота кластера
/// (допуск задач считается «влезут ли все на самых быстрых ядрах»), а
/// не частота конкретного лидера. В symmetric-кластере они совпадали
/// (упрощение шага 5); в AMP (big.LITTLE) лидер обязан читать smax из
/// конфигурации кластера — это она и есть.
///
/// # Дисциплина записи
///
/// Регистрация — единственная точка входа CPU в кластер (создание
/// `Cpu`): параллельные регистрации разных CPU не конфликтуют (каждый
/// пишет свой слот; маска `joined` растёт атомарным OR). Повторная
/// регистрация того же cpu перезаписывает частоту — бит в маске уже
/// стоит, счётчик членов не растёт (idempotent).
pub struct ClusterTopology {
    /// Частоты CPU (кГц); 0 — слот не занят.
    khz: [AtomicU32; MAX_CPUS_BOARD],
    /// Маска вступивших CPU (бит i = слот i занят).
    joined: AtomicU64,
}

// Атомики + seqlock-дисциплина «свой слот» — ручной Sync, как у AdviceBoard.
unsafe impl Sync for ClusterTopology {}

impl ClusterTopology {
    pub const fn new() -> Self {
        Self {
            khz: [const { AtomicU32::new(0) }; MAX_CPUS_BOARD],
            joined: AtomicU64::new(0),
        }
    }

    /// Зарегистрировать члена `cpu` с частотой `khz`. `cpu` вне доски
    /// (`>= MAX_CPUS_BOARD`) игнорируется — доска advisor'а и так его
    /// не видит.
    pub fn register(&self, cpu: u8, khz: u32) {
        let i = cpu as usize;
        if i >= MAX_CPUS_BOARD {
            return;
        }
        self.khz[i].store(khz, Ordering::Release);
        self.joined.fetch_or(1u64 << i, Ordering::AcqRel);
    }

    /// `(smax, ncpus)`: максимальная частота кластера и число членов.
    /// `(0, 0)` — никто не зарегистрирован (кластер в сборке; вызывающий
    /// применяет фолбэк «собственная khz», как в шаге 5).
    pub fn smax_ncpus(&self) -> (u32, u8) {
        let mask = self.joined.load(Ordering::Acquire);
        if mask == 0 {
            return (0, 0);
        }
        let mut smax = 0u32;
        let mut ncpus = 0u8;
        for i in 0..MAX_CPUS_BOARD {
            if mask & (1u64 << i) != 0 {
                let k = self.khz[i].load(Ordering::Acquire);
                if k > smax {
                    smax = k;
                }
                ncpus += 1;
            }
        }
        (smax, ncpus)
    }

    /// Частота члена `cpu` (0 — не зарегистрирован).
    pub fn member_khz(&self, cpu: u8) -> u32 {
        let i = cpu as usize;
        if i >= MAX_CPUS_BOARD {
            return 0;
        }
        if self.joined.load(Ordering::Acquire) & (1u64 << i) == 0 {
            return 0;
        }
        self.khz[i].load(Ordering::Acquire)
    }
}

/// Спец-значение «лидер не выбран».
pub const NONE_CPU: u8 = u8::MAX;

// SAFETY: см. обоснование в доке типа — каждая ячейка имеет ровно
// одного писателя (владелец строки / лидер), readers верифицируются
// счётчиком версии; интерливинг исключён протоколом.
unsafe impl Sync for AdviceBoard {}

impl AdviceBoard {
    pub const fn new() -> Self {
        Self {
            pub_ver: [
                AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0),
                AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0),
                AtomicU32::new(0), AtomicU32::new(0),
            ],
            pub_data: [
                UnsafeCell::new(Pub::new()), UnsafeCell::new(Pub::new()),
                UnsafeCell::new(Pub::new()), UnsafeCell::new(Pub::new()),
                UnsafeCell::new(Pub::new()), UnsafeCell::new(Pub::new()),
                UnsafeCell::new(Pub::new()), UnsafeCell::new(Pub::new()),
            ],
            adv_ver: AtomicU32::new(0),
            adv_data: UnsafeCell::new(Advice::new()),
            leader: AtomicU8::new(NONE_CPU),
            advice_epoch: AtomicU32::new(0),
        }
    }

    // ---- публикация своего (CPU i) ----

    /// Начать публикацию своей строки (только владелец строки).
    pub fn pub_begin(&self, cpu: u8) -> &mut Pub {
        let v = &self.pub_ver[cpu as usize];
        v.store(v.load(Ordering::Relaxed) + 1, Ordering::Relaxed); // нечётная
        // SAFETY: писать в свою строку может только CPU `cpu`; ссылка
        // уникальна в пределах его критической секции (контракт).
        unsafe { &mut *self.pub_data[cpu as usize].get() }
    }

    /// Завершить публикацию (версия снова чётная, Release).
    pub fn pub_end(&self, cpu: u8) {
        let v = &self.pub_ver[cpu as usize];
        v.store(v.load(Ordering::Relaxed) + 1, Ordering::Release);
    }

    /// Прочитать строку CPU (любой читатель). `None` — публикация
    /// шла прямо сейчас (читатель-лидер перечитает позже).
    pub fn pub_read(&self, cpu: u8) -> Option<Pub> {
        let v = self.pub_ver[cpu as usize].load(Ordering::Acquire);
        if v & 1 == 1 {
            return None;
        }
        // SAFETY: чтение во время чужой записи исключено протоколом
        // (версия чётна); данные копируются до проверки версии.
        let data = unsafe { *self.pub_data[cpu as usize].get() };
        let v2 = self.pub_ver[cpu as usize].load(Ordering::Acquire);
        if v2 != v {
            return None; // перезаписали за время чтения
        }
        Some(data)
    }

    // ---- решение лидера ----

    /// Захватить лидерство (CAS NONE_CPU -> my). `false` — уже есть
    /// живой лидер.
    pub fn leader_take(&self, my: u8) -> bool {
        self.leader
            .compare_exchange(NONE_CPU, my, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }

    /// Текущий лидер.
    pub fn leader_get(&self) -> u8 {
        self.leader.load(Ordering::Acquire)
    }

    /// Опубликовать решение (только лидер).
    pub fn advice_write(&self, a: Advice) {
        let v = self.adv_ver.load(Ordering::Relaxed);
        self.adv_ver.store(v + 1, Ordering::Relaxed); // нечётная
        // SAFETY: пишет только лидер (контракт leader_take).
        unsafe { *self.adv_data.get() = a };
        self.adv_ver.store(v + 2, Ordering::Release); // чётная
        self.advice_epoch.store(a.epoch, Ordering::Release);
    }

    /// Прочитать решение (любой CPU, release-путь). При коллизии
    /// возвращает прежнюю копию: чтение короткое (3 поля), гонка
    /// редка, а advice монотонно деградирует — старое лучше ничего.
    pub fn advice_read(&self) -> Advice {
        loop {
            let v = self.adv_ver.load(Ordering::Acquire);
            if v & 1 == 1 {
                core::hint::spin_loop();
                continue;
            }
            // SAFETY: чётная версия => запись не идёт; данные Copy.
            let a = unsafe { *self.adv_data.get() };
            let v2 = self.adv_ver.load(Ordering::Acquire);
            if v2 == v {
                return a;
            }
        }
    }
}
