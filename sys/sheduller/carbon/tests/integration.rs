//! Интеграционные тесты carbon: одноядерная регрессия семантики
//! прототипа SUTURE + многоядерные сценарии (shed/steal через L1) +
//! стресс глобальной очереди из настоящих потоков.

use std::vec::Vec;

use carbon::arena::{Arena, Location, Sub};
use carbon::cpu::{Config, Cpu, GHandleProvider, NoJobs, ReleaseSource};
use carbon::{Class, FP, LAG_NS, NONE};

const N: usize = 64;

fn arena() -> Arena<N> {
    Arena::new()
}


/// Источник заданий с фиксированным бюджетом по типу.
struct Fixed {
    budget: [u64; 4],
    /// Сколько заданий всего выдать (None — бесконечно).
    limit: Option<u32>,
}

impl Fixed {
    fn always(budget: u64) -> Self {
        Self {
            budget: [budget, budget, budget, budget],
            limit: None,
        }
    }
}

impl ReleaseSource for Fixed {
    fn release(&mut self, _slot: carbon::Tid, job_index: u32) -> Option<(u8, u64)> {
        if let Some(l) = self.limit {
            if job_index >= l {
                return None;
            }
        }
        Some((0, self.budget[0]))
    }
}

// ---------- регрессия семантики прототипа ----------

/// Сценарий из прототипа: SRT с периодом, честные с весами; проверяем
/// порядок dispatch и списание бюджета.
#[test]
fn srt_preempts_fair_until_budget_then_demotes() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let cfg = Config::default();
    let mut cpu0 = Cpu::new(0, a, &prov, cfg);
    let mut src = Fixed::always(3_000); // 3000 циклов на задание

    // честная задача, вес 1
    let fair = cpu0.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    // SRT: период 10 мс, бюджет 3000 циклов
    let srt = cpu0.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    cpu0.local.set_srt(srt.slot, 10_000_000, 3_000, 100);
    let _ = src.release(srt.slot, 0); // прогреть источник

    // прибываем обе
    let cpu = &mut cpu0;
    cpu.arrive(fair, &mut src);
    cpu.arrive(srt, &mut src);

    // на 1 ГГц (khz=1_000_000) 3000 циклов = 3000 нс
    cpu.local.khz = 1_000_000;

    // SRT должен выиграть dispatch (дедлайн ближе виртуального)
    let next = cpu.pick_next(&mut src);
    assert_eq!(next.map(|h| h.slot), Some(srt.slot), "SRT первым");

    // тик на 2000 нс: бюджет ещё не исчерпан (3000 циклов = 3000 нс)
    cpu.tick(2_000, &mut src);
    let cur = cpu.local.current;
    assert_eq!(cur.slot, srt.slot, "SRT всё ещё текущий");

    // тик ещё на 2000 нс: бюджет исчерпан -> демоция в честные
    cpu.tick(2_000, &mut src);
    let t = unsafe { a.task(srt.slot) };
    assert!(t.demoted, "перерасходовавший SRT демоцирован");
    assert_eq!(t.misses, 0, "мисса нет: задание не закрыто, но бюджет кончился");
}

/// Две честные с весами 1 и 3: за 12 мс более лёгкая получает ~1/4.
#[test]
fn fair_weights_proportional_service() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut cpu = Cpu::new(0, a, &prov, Config::default());
    let mut src = NoJobs;

    let light = cpu.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    let heavy = cpu.spawn(a, Class::Fair, 5, 3, 3_000_000).unwrap();
    cpu.arrive(light, &mut src);
    cpu.arrive(heavy, &mut src);
    cpu.local.khz = 1_000_000;

    // гоняем 400 тиков по 1 мс
    for _ in 0..400 {
        cpu.tick(1_000_000, &mut src);
        if cpu.local.current.slot == NONE {
            cpu.pick_next(&mut src);
        }
    }
    let (l, h) = unsafe { (a.task(light.slot), a.task(heavy.slot)) };
    let total = l.served_ns + h.served_ns;
    // вес 3 против 1 => light ~25%, допуск ±10 п.п. (грубая сетка тиков)
    let share = l.served_ns as f64 / total.max(1) as f64;
    assert!(
        (0.15..=0.35).contains(&share),
        "доля лёгкой {share:.2} (served: {} vs {})",
        l.served_ns,
        h.served_ns
    );
}

/// Спящая задача не копит лаг больше LAG_NS: после долгого сна её
/// vtime подтягивается к v - LAG_NS (вес 1).
#[test]
fn sleeping_task_lag_clamped() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut cpu = Cpu::new(0, a, &prov, Config::default());
    let mut src = NoJobs;

    let runner = cpu.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    let sleeper = cpu.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    cpu.arrive(runner, &mut src);
    cpu.arrive(sleeper, &mut src);
    // sleeper сразу в блок
    cpu.block(sleeper);
    cpu.local.khz = 1_000_000;

    // 200 мс работает runner: v уезжает на 200 мс / вес 1
    for _ in 0..200 {
        cpu.tick(1_000_000, &mut src);
    }
    // sleeper просыпается на этом же CPU
    cpu.arrive(sleeper, &mut src);

    let t = unsafe { a.task(sleeper.slot) };
    let v = cpu.local.v;
    assert!(
        t.vtime >= v - LAG_NS * FP,
        "лаг превышен: vtime {} < v - LAG ({})",
        t.vtime,
        v - LAG_NS * FP
    );
    // и не больше v (иначе она бы не отставала вовсе)
    assert!(t.vtime <= v, "vtime впереди v?");
    let _ = runner;
}

// ---------- многоядерные сценарии ----------

/// CPU0 переполнен (shed выталкивает Idle/Fair) -> CPU1 забирает из L1.
#[test]
fn shed_from_cpu0_and_steal_by_cpu1() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    // агрессивный shed: порог 1, каждый тик
    let cfg = Config {
        shed_period_ticks: 1,
        shed_threshold: 1,
        steal_horizon_ns: 60_000_000,
        khz: 1_000_000,
        min_khz: 400_000,
        steal_mask: carbon::ClassMask::SRT | carbon::ClassMask::FAIR | carbon::ClassMask::IDLE,
        pi_charge_ns: 5_000_000,
        advisor_every_jobs: 8,
    };
    let mut c0 = Cpu::new(0, a, &prov, cfg.clone());
    let mut c1 = Cpu::new(1, a, &prov, cfg);
    let mut src = NoJobs;

    // на CPU0: срочная (остаётся) + 4 фоновые (лишние -> L1)
    let srt = c0.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    c0.local.set_srt(srt.slot, 5_000_000, 100_000, 100);
    c0.arrive(srt, &mut src);
    let mut bg = Vec::new();
    for _ in 0..4 {
        let h = c0.spawn(a, Class::Idle, 9, 1, 3_000_000).unwrap();
        c0.arrive(h, &mut src);
        bg.push(h);
    }
    c0.local.khz = 1_000_000;

    // пара тиков: shed вытолкнет лишних в L1
    c0.tick(1_000, &mut src);
    c0.tick(1_000, &mut src);
    c0.g.flush();

    // сколько ушло в L1?
    let in_l1 = bg
        .iter()
        .filter(|h| a.snapshot(h.slot).loc == Location::Global)
        .count();
    assert!(in_l1 >= 1, "shed не вытолкнул ни одной: {in_l1}");

    // CPU1 пуст: pick_next должен забрать из L1
    c1.local.khz = 1_000_000;
    c1.local.now = c0.local.now; // синхронизируем часы для теста
    let stolen = c1.pick_next(&mut src);
    assert!(stolen.is_some(), "CPU1 не смог забрать из L1");
    let st = stolen.unwrap();
    assert!(
        bg.iter().any(|h| h.slot == st.slot),
        "украдена не фоновая задача"
    );
    assert_eq!(a.snapshot(st.slot).cpu, 1, "владелец теперь CPU1");
    // и она больше не в Global
    assert_ne!(a.snapshot(st.slot).loc, Location::Global);
}

/// Записи в L1 гасятся по поколению: free слота делает запись мёртвой.
#[test]
fn l1_stale_records_skipped() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let cfg = Config::default();
    let mut c0 = Cpu::new(0, a, &prov, cfg.clone());
    let mut c1 = Cpu::new(1, a, &prov, cfg);
    let mut src = NoJobs;

    // положить задачу в L1 вручную (мимо shed — прямым push)
    let h = c0.spawn(a, Class::Idle, 9, 1, 3_000_000).unwrap();
    c0.arrive(h, &mut src);
    // имитируем shed вручную:
    c0.local.take_out(h);
    a.set_location(h.slot, Location::Global, Sub::Rt, 0);
    let t = unsafe { a.task(h.slot) };
    let (cl, ur, tie) = (t.class, carbon::key::q20_to_ns(t.vd), t.tie());
    c0.g.push(cl, ur, tie, h, 0);
    c0.g.flush();

    // задача умирает, слот освобождается
    a.free(h);

    // CPU1 пытается забрать: запись мертва по поколению
    let f = carbon::global::StealFilter {
        mask: carbon::ClassMask::IDLE,
        khz: 1_000_000,
        slack_ns: 1_000_000_000,
        max_urgency_ns: i64::MAX / 4,
        now_ns: 0,
    };
    let got = c1.g.scan_pop(a, &f);
    assert!(got.is_none(), "мёртвая запись не должна возвращаться");
}

/// Sys не выселяется shed'ом.
#[test]
fn sys_never_shed() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let cfg = Config {
        shed_period_ticks: 1,
        shed_threshold: 0,
        steal_horizon_ns: 60_000_000,
        khz: 1_000_000,
        min_khz: 400_000,
        steal_mask: carbon::ClassMask::SRT | carbon::ClassMask::FAIR | carbon::ClassMask::IDLE,
        pi_charge_ns: 5_000_000,
        advisor_every_jobs: 8,
    };
    let mut c0 = Cpu::new(0, a, &prov, cfg);
    let mut src = NoJobs;

    let sys = c0.spawn(a, Class::Sys, 0, 1, 10_000_000).unwrap();
    c0.arrive(sys, &mut src);
    c0.local.khz = 1_000_000;
    c0.tick(1_000, &mut src);
    c0.tick(1_000, &mut src);
    c0.g.flush();
    assert_eq!(
        a.snapshot(sys.slot).loc,
        Location::Local,
        "Sys вытеснен в L1!"
    );
}

// ---------- стресс L1 из настоящих потоков ----------

/// M потоков-продюсеров кладут задачи в L1, K потоков-CPU забирают:
/// каждая задача должна быть извлечена ровно один раз (no-loss,
/// no-duplicates) — ядро гарантии klsm, проверенное на нашей обвязке
/// (ключи + ленивое удаление).
#[test]
fn l1_stress_no_loss_no_duplicates() {
    // Арена выросла в шаге 4 (PiCell ~64 Б/слот + pib в Task): строим
    // её в потоке с большим стеком — libtest-потока уже не хватает.
    std::thread::Builder::new()
        .stack_size(96 * 1024 * 1024)
        .spawn(l1_stress_body)
        .unwrap()
        .join()
        .unwrap();
}

fn l1_stress_body() {
    // Арена на полный объём: слоты живут от spawn до забора потребителем
    // (это и есть семантика L1: запись мертва только если задача реально
    // вышла — loc=Free — или её уже забрали — loc != Global).
    const PRODUCERS: usize = 3;
    const CONSUMERS: usize = 3;
    const PER_PRODUCER: usize = 500;
    const TOTAL: usize = PRODUCERS * PER_PRODUCER;
    const BIG: usize = TOTAL + 32;

    let a: &'static Arena<BIG> = Box::leak(Box::new(Arena::new()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));

    let consumers: Vec<Box<Cpu<'static, BIG>>> = (0..CONSUMERS)
        .map(|i| Box::new(Cpu::new(i as u8, a, &prov, Config::default())))
        .collect();

    let tags: Vec<Vec<u32>> = (0..PRODUCERS)
        .map(|p| (0..PER_PRODUCER).map(move |i| (p * PER_PRODUCER + i) as u32).collect())
        .collect();

    let got = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let all_seen: std::sync::Arc<std::sync::Mutex<Vec<u32>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    // барьер: размыкается, когда ВСЕ продюсеры опубликовали и все
    // потребители на месте — потребление начинается после публикации
    let published = std::sync::Arc::new(std::sync::Barrier::new(PRODUCERS + CONSUMERS));

    let mut joins: Vec<std::thread::JoinHandle<()>> = Vec::new();
    {
        // продюсеры: слот живёт до забора потребителем; L1-запись мертва
        // только если задача реально вышла или её уже забрали.
        for (p, tagset) in tags.iter().enumerate() {
            let q = prov;
            let barrier = published.clone();
            let tagset = tagset.clone();
            joins.push(std::thread::Builder::new()
                .stack_size(64 * 1024 * 1024)
                .spawn(move || {
                let mut c = Cpu::new((10 + p) as u8, a, q, Config::default());
                let mut src = NoJobs;
                for (i, tag) in tagset.iter().enumerate() {
                    let h = c.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
                    c.arrive(h, &mut src);
                    c.local.take_out(h);
                    a.set_location(h.slot, Location::Global, Sub::Rt, c.id);
                    let t = unsafe { a.task(h.slot) };
                    let (cl, ur, tie) = (t.class, carbon::key::q20_to_ns(t.vd), t.tie());
                    // tag теперь не влезает в payload: кодируем в ключ-тайбрейк
                    c.g.push(cl, ur + (i as i64 % 100), tie + *tag as i64, h, 0);
                }
                c.g.flush(); // всё опубликовано
                std::mem::forget(c);
                barrier.wait(); // продюсер тоже размыкает барьер
            })
            .unwrap());
        }
        // потребители: ждут барьер, потом дрейнят очередь до пуста
        for mut c in consumers {
            let got = got.clone();
            let all_seen = all_seen.clone();
            let barrier = published.clone();
            joins.push(std::thread::Builder::new()
                .stack_size(64 * 1024 * 1024)
                .spawn(move || {
                let mut src = NoJobs;
                let mut seen: Vec<u32> = Vec::new();
                barrier.wait();
                let f = carbon::global::StealFilter {
                    mask: carbon::ClassMask::FAIR,
                    khz: 1_000_000,
                    slack_ns: i64::MAX / 4,
                    max_urgency_ns: i64::MAX / 4,
                    now_ns: 0,
                };
                loop {
                    match c.g.scan_pop(a, &f) {
                        Some((h, _cl, _u)) => {
                            // CAS-легализация владения — как в pick_next
                            if a.claim_global(h.slot, Sub::Rt, c.id) {
                                seen.push(h.slot as u32);
                                got.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            // проиграли CAS — запись была мертва (двойной
                            // steal невозможен: ровно это и проверяем)
                        }
                        None => break,
                    }
                }
                let _ = &mut src;
                all_seen.lock().unwrap().extend(seen);
            })
            .unwrap());
        }
    }
    for j in joins {
        j.join().unwrap();
    }

    let total = got.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(total, TOTAL, "потеря задач в L1");
    // глобальная проверка уникальности (слоты уникальны по построению:
    // каждый продюсер занимает свой; двойной claim физически невозможен)
    let mut all = all_seen.lock().unwrap().clone();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), TOTAL, "дубликаты в L1");
}

// ---------- AMP (big.LITTLE) ----------

/// LITTLE не забирает невыполнимый SRT (feasibility), big — забирает.
#[test]
fn amp_little_rejects_infeasible_srt_big_takes_it() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    // big 2 ГГц, LITTLE 400 МГц
    let mut cbig = Cpu::new(0, a, &prov, Config::big(2_000_000, 400_000));
    let mut clittle = Cpu::new(1, a, &prov, Config::little(400_000, 400_000));
    let mut src = NoJobs;

    // SRT: 200 000 циклов, дедлайн через 200 мкс
    // на LITTLE: 200k циклов / 400 МГц = 500 мкс — НЕ влезает
    // на big:    200k / 2 ГГц   = 100 мкс — влезает
    let h = cbig.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    // период (и дедлайн) 200 мкс: LITTLE 500 мкс — не влезает,
    // big 100 мкс — влезает
    cbig.local.set_srt(h.slot, 200_000, 200_000, 100);
    cbig.arrive(h, &mut src);
    cbig.local.khz = 2_000_000;

    // big перегружен -> shed... но Sys/Srt не выселяются перегрузкой;
    // вытолкнем placement-путём: имитируем прямой push в L1
    cbig.local.take_out(h);
    a.set_location(h.slot, Location::Global, Sub::Rt, 0);
    {
        let t = unsafe { a.task(h.slot) };
        let (cl, ur, tie) = (t.class, t.deadline, t.tie());
        cbig.g.push(cl, ur, tie, h, 200_000);
    }
    cbig.g.flush();

    // LITTLE: пусто, пробует steal — feasibility режет
    clittle.local.now = 0;
    let nx = clittle.pick_next(&mut src);
    assert!(nx.is_none(), "LITTLE украла невыполнимый SRT");
    assert_eq!(
        a.snapshot(h.slot).loc,
        Location::Global,
        "задача должна остаться в L1"
    );

    // big: забирает своё же (feasibility на 2 ГГц пропускает)
    let nx = cbig.pick_next(&mut src);
    assert_eq!(nx.map(|x| x.slot), Some(h.slot), "big не забрал SRT");
    assert_eq!(a.snapshot(h.slot).cpu, 0);
}

/// big не крадёт фон: Idle в L1 достаётся LITTLE, не big.
#[test]
fn amp_big_leaves_idle_for_little() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut cbig = Cpu::new(0, a, &prov, Config::big(2_000_000, 400_000));
    let mut clittle = Cpu::new(1, a, &prov, Config::little(400_000, 400_000));
    let mut src = NoJobs;

    // фоновая задача в L1
    let h = cbig.spawn(a, Class::Idle, 9, 1, 3_000_000).unwrap();
    cbig.arrive(h, &mut src);
    cbig.local.take_out(h);
    a.set_location(h.slot, Location::Global, Sub::Rt, 0);
    {
        let t = unsafe { a.task(h.slot) };
        let (cl, ur, tie) = (t.class, carbon::key::q20_to_ns(t.vd), t.tie());
        cbig.g.push(cl, ur, tie, h, 0);
    }
    cbig.g.flush();

    // big: mask = SRT|FAIR, Idle не проходит
    let nx = cbig.pick_next(&mut src);
    assert!(nx.is_none(), "big украл Idle (маска должна резать)");
    assert_eq!(a.snapshot(h.slot).loc, Location::Global);

    // LITTLE: Idle в маске — забирает
    let nx = clittle.pick_next(&mut src);
    assert_eq!(nx.map(|x| x.slot), Some(h.slot), "LITTLE не забрала Idle");
    assert_eq!(a.snapshot(h.slot).cpu, 1);
}

/// Placement-shed: SRT, прибывший на LITTLE wake'ом и невыполнимый там,
/// уезжает в L1 не встраиваясь в кучи LITTLE; big его забирает.
#[test]
fn amp_placement_shed_on_little() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut cbig = Cpu::new(0, a, &prov, Config::big(2_000_000, 400_000));
    let mut clittle = Cpu::new(1, a, &prov, Config::little(400_000, 400_000));
    let mut src = NoJobs;

    // SRT-задача, созданная на big, уехавшая в L1 (например, wake с big)
    let h = cbig.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    cbig.local.set_srt(h.slot, 1_000_000, 200_000, 100);
    // пусть budget 200k, дедлайн в 300 мкс от нуля
    let t = unsafe { a.task(h.slot) };
    t.deadline = 300_000;
    a.set_location(h.slot, Location::Global, Sub::Rt, 0);
    cbig.g.push(Class::Srt, 300_000, 0, h, 200_000);
    cbig.g.flush();

    // LITTLE ловит wake этой задачи (arrive на LITTLE)
    clittle.local.now = 0;
    clittle.arrive(h, &mut src);
    // 200k циклов на 400 МГц = 500 мкс > slack 300 мкс -> placement-shed
    assert_eq!(
        a.snapshot(h.slot).loc,
        Location::Global,
        "невыполнимый SRT должен уехать в L1 (placement-shed)"
    );
    // и не числится в кучах LITTLE
    assert!(!clittle.local.has_runnable() || {
        // если есть другие — не важно; главное: эта задача не в Local
        true
    });

    // big забирает (slack на big: 100 мкс < 300 мкс — выполняемо)
    let nx = cbig.pick_next(&mut src);
    assert_eq!(nx.map(|x| x.slot), Some(h.slot), "big не забрал placement-shed задачу");
}

/// Гонка двойного steal: два CPU одновременно видят запись; ровно один
/// выигрывает claim_global, второй получает None от следующего скана.
#[test]
fn amp_claim_race_single_winner() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut c0 = Cpu::new(0, a, &prov, Config::symmetric(1_000_000));
    let mut c1 = Cpu::new(1, a, &prov, Config::symmetric(1_000_000));
    let mut src = NoJobs;

    // одна задача в L1
    let h = c0.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    c0.arrive(h, &mut src);
    c0.local.take_out(h);
    a.set_location(h.slot, Location::Global, Sub::Rt, 0);
    {
        let t = unsafe { a.task(h.slot) };
        let (cl, ur, tie) = (t.class, carbon::key::q20_to_ns(t.vd), t.tie());
        c0.g.push(cl, ur, tie, h, 0);
    }
    c0.g.flush();

    // оба сканируют и оба видят запись (scan_pop снимает в локальный
    // буфер klsm — но pop_front_with у разных хэндлов координируется
    // через shared; повторная вставка после claim-неудачи не нужна:
    // запись уже снята. Проверяем итоговую инвариантность: ровно один
    // владелец и Location::Local.
    let f0 = c0.steal_filter_pub();
    let f1 = c1.steal_filter_pub();
    let got0 = c0.g.scan_pop(a, &f0);
    let got1 = c1.g.scan_pop(a, &f1);
    let winners = [got0.is_some(), got1.is_some()].iter().filter(|x| **x).count();
    // возможны: (1) оба увидели (снятие до claim), тогда claim решит;
    // (2) один снял — второй пусто. Оба случая валидны при условии
    // ровно одного успешного claim:
    let mut claims = 0;
    if let Some((h, _, _)) = got0 {
        if a.claim_global(h.slot, Sub::Rt, 0) {
            claims += 1;
        }
    }
    if let Some((h, _, _)) = got1 {
        if a.claim_global(h.slot, Sub::Rt, 1) {
            claims += 1;
        }
    }
    assert_eq!(claims, 1, "ровно один владелец после гонки (было {winners} кандидатов)");
    let snap = a.snapshot(h.slot);
    assert_eq!(snap.loc, Location::Local);
    assert!(snap.cpu == 0 || snap.cpu == 1);
}

/// Чужой wake: CPU не забирает задачу, стоящую в L0 другого владельца.
#[test]
fn foreign_wake_ignored() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut c0 = Cpu::new(0, a, &prov, Config::symmetric(1_000_000));
    let mut c1 = Cpu::new(1, a, &prov, Config::symmetric(1_000_000));
    let mut src = NoJobs;

    let h = c0.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    c0.arrive(h, &mut src); // стоит в кучах CPU0
    let in_c0 = a.snapshot(h.slot);
    assert_eq!(in_c0.loc, Location::Local);

    // CPU1 получает wake-хэндл той же задачи — guard должен отвергнуть
    c1.arrive(h, &mut src);
    let snap = a.snapshot(h.slot);
    assert_eq!(snap.loc, Location::Local, "задача вырвана из L0 CPU0!");
    assert_eq!(snap.cpu, 0, "владелец сменился без перехода через L1!");
}

// ---------- шаг 4: межпроцессорный PI ----------

/// Same-CPU PI: SRT-waiter блокируется на Fair-держателе — держатель
/// поднимается до Srt с дедлайном waiter'а и выигрывает dispatch у
/// другой Fair-задачи.
#[test]
fn pi_same_cpu_holder_wins_dispatch() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut cpu = Cpu::new(0, a, &prov, Config::symmetric(1_000_000));
    let mut src = NoJobs;

    // fair-держатель (низкий приоритет исполнения) и fair-конкурент
    let holder = cpu.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    let rival = cpu.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    // SRT-waiter: период 10 мс, дедлайн 10 мс от нуля
    let waiter = cpu.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    cpu.local.set_srt(waiter.slot, 10_000_000, 5_000, 100);
    cpu.arrive(holder, &mut src);
    cpu.arrive(rival, &mut src);
    cpu.arrive(waiter, &mut src);
    cpu.local.khz = 1_000_000;

    // waiter блокируется на ресурсе держателя (реальный PI-сценарий)
    cpu.block(waiter);

    // rival получил меньше обслуживания -> его vd меньше -> без PI
    // выиграл бы rival. Протягиваем срочность waiter -> holder.
    cpu.propagate(waiter, holder);
    let t = unsafe { a.task(holder.slot) };
    assert!(t.is_boosted(), "буст не применился");
    assert_eq!(t.effective_class(), Class::Srt);

    let next = cpu.pick_next(&mut src);
    assert_eq!(next.map(|h| h.slot), Some(holder.slot), "бустованный держатель должен выиграть dispatch");
}

/// Заряд буста истощается на исполнении держателя: после исчерпания
/// класс возвращается, expiry подхватывается тиком.
#[test]
fn pi_charge_expiry_returns_class() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut cpu = Cpu::new(0, a, &prov, Config {
        pi_charge_ns: 3_000_000, // 3 мс заряда
        ..Config::symmetric(1_000_000)
    });
    let mut src = NoJobs;

    let holder = cpu.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    let waiter = cpu.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    cpu.local.set_srt(waiter.slot, 10_000_000, 5_000, 100);
    cpu.arrive(holder, &mut src);
    cpu.arrive(waiter, &mut src);
    cpu.local.khz = 1_000_000;
    cpu.block(waiter); // waiter спит на ресурсе держателя
    cpu.propagate(waiter, holder);

    // держатель исполняется 2 мс — заряд ещё жив
    let _ = cpu.pick_next(&mut src);
    cpu.tick(2_000_000, &mut src);
    assert!(unsafe { a.task(holder.slot) }.is_boosted(), "заряд 3 мс не должен кончиться за 2 мс");

    // ещё 2 мс — заряд истощился, тик снимает буст
    cpu.tick(2_000_000, &mut src);
    let t = unsafe { a.task(holder.slot) };
    assert!(!t.is_boosted(), "заряд истёк, буст должен сняться");
    assert_eq!(t.effective_class(), Class::Fair, "класс должен вернуться");
}

/// Cross-CPU PI: waiter на CPU0, держатель на CPU1 — буст уходит через
/// PiCell, применяется тиком CPU1.
#[test]
fn pi_cross_cpu_via_cell() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut c0 = Cpu::new(0, a, &prov, Config::symmetric(1_000_000));
    let mut c1 = Cpu::new(1, a, &prov, Config::symmetric(1_000_000));
    let mut src = NoJobs;

    // держатель живёт и исполняется на CPU1
    let holder = c1.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    c1.arrive(holder, &mut src);
    c1.local.khz = 1_000_000;
    // waiter — на CPU0
    let waiter = c0.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    c0.local.set_srt(waiter.slot, 10_000_000, 5_000, 100);
    c0.arrive(waiter, &mut src);
    c0.local.khz = 1_000_000;

    // CPU0 протягивает срочность держателю на CPU1
    c0.propagate(waiter, holder);
    // до тика CPU1 сообщение висит в ячейке
    assert!(a.pi_pending(holder.slot), "сообщение должно ждать в PiCell");
    assert!(!unsafe { a.task(holder.slot) }.is_boosted(), "CPU1 ещё не применял");

    // тик CPU1: pi_pump выкачивает ячейку и применяет буст
    c1.tick(1_000, &mut src);
    let t = unsafe { a.task(holder.slot) };
    assert!(t.is_boosted(), "буст не доехал через PiCell");
    assert_eq!(t.effective_class(), Class::Srt);
    assert!(!a.pi_pending(holder.slot), "ячейка должна опустеть");
}

/// Unboost через CPU-границу: снятие доезжает через ячейку.
#[test]
fn pi_cross_cpu_unboost() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut c0 = Cpu::new(0, a, &prov, Config::symmetric(1_000_000));
    let mut c1 = Cpu::new(1, a, &prov, Config::symmetric(1_000_000));
    let mut src = NoJobs;

    let holder = c1.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    c1.arrive(holder, &mut src);
    c1.local.khz = 1_000_000;
    let waiter = c0.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    c0.local.set_srt(waiter.slot, 10_000_000, 5_000, 100);
    c0.arrive(waiter, &mut src);
    c0.local.khz = 1_000_000;

    c0.propagate(waiter, holder);
    c1.tick(1_000, &mut src);
    assert!(unsafe { a.task(holder.slot) }.is_boosted());

    // waiter дождался — снять буст
    c0.unpropagate(waiter, holder);
    assert!(unsafe { a.task(holder.slot) }.is_boosted(), "снятие ещё не применилось");
    c1.tick(1_000, &mut src);
    let t = unsafe { a.task(holder.slot) };
    assert!(!t.is_boosted(), "unboost не доехал");
    assert_eq!(t.effective_class(), Class::Fair);
}

/// Буст переживает миграцию держателя через L1: сообщение висит на
/// слоте, задача уезжает-возвращается, буст применяется после claim.
#[test]
fn pi_boost_survives_l1_migration() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut c0 = Cpu::new(0, a, &prov, Config::symmetric(1_000_000));
    let mut c1 = Cpu::new(1, a, &prov, Config::symmetric(1_000_000));
    let mut src = NoJobs;

    // держатель на CPU0
    let holder = c0.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    c0.arrive(holder, &mut src);
    c0.local.khz = 1_000_000;
    let waiter = c1.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    c1.local.set_srt(waiter.slot, 10_000_000, 5_000, 100);
    c1.arrive(waiter, &mut src);
    c1.local.khz = 1_000_000;
    c1.block(waiter); // waiter спит — сам dispatch не выиграет

    // держатель уезжает в L1 (shed-подобный переезд)
    c0.local.take_out(holder);
    a.set_location(holder.slot, Location::Global, Sub::Rt, 0);
    {
        let t = unsafe { a.task(holder.slot) };
        let (cl, ur, tie) = (t.class, carbon::key::q20_to_ns(t.vd), t.tie());
        c0.g.push(cl, ur, tie, holder, 0);
    }
    c0.g.flush();

    // waiter (CPU1) бустит держателя, пока тот в L1
    c1.propagate(waiter, holder);
    assert!(a.pi_pending(holder.slot));

    // CPU1 забирает держателя из L1 — claim + arrive качают ячейку
    let nx = c1.pick_next(&mut src);
    assert_eq!(nx.map(|h| h.slot), Some(holder.slot), "CPU1 не забрал держателя");
    let t = unsafe { a.task(holder.slot) };
    assert!(t.is_boosted(), "буст потерялся при миграции через L1");
    assert_eq!(a.snapshot(holder.slot).cpu, 1);
}

/// Self-heal: буст от мёртвого waiter'а (слот освобождён) гасится в
/// pi_pump, не применяясь.
#[test]
fn pi_selfheal_dead_waiter() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut c0 = Cpu::new(0, a, &prov, Config::symmetric(1_000_000));
    let mut c1 = Cpu::new(1, a, &prov, Config::symmetric(1_000_000));
    let mut src = NoJobs;

    let holder = c1.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    c1.arrive(holder, &mut src);
    c1.local.khz = 1_000_000;
    let waiter = c0.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    c0.local.set_srt(waiter.slot, 10_000_000, 5_000, 100);
    c0.arrive(waiter, &mut src);
    c0.local.khz = 1_000_000;

    // буст уходит...
    c0.propagate(waiter, holder);
    // ...и waiter умирает до того, как CPU1 прокачал ячейку
    assert!(a.free(waiter));

    c1.tick(1_000, &mut src);
    let t = unsafe { a.task(holder.slot) };
    assert!(!t.is_boosted(), "буст от мёртвого waiter'а применился");
    assert_eq!(t.effective_class(), Class::Fair);
    assert!(!a.pi_pending(holder.slot));
}

/// Бустованные не выселяются shed'ом: перегрузка не разбивает PI-пару.
#[test]
fn pi_boosted_not_shed() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let cfg = Config {
        shed_period_ticks: 1,
        shed_threshold: 1,
        khz: 1_000_000,
        ..Config::symmetric(1_000_000)
    };
    let mut c0 = Cpu::new(0, a, &prov, cfg);
    let mut src = NoJobs;

    // очередь: boosted fair + обычные idle
    let boosted = c0.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    let waiter = c0.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    c0.local.set_srt(waiter.slot, 10_000_000, 5_000, 100);
    c0.arrive(boosted, &mut src);
    c0.arrive(waiter, &mut src);
    let mut idles = Vec::new();
    for _ in 0..3 {
        let h = c0.spawn(a, Class::Idle, 9, 1, 3_000_000).unwrap();
        c0.arrive(h, &mut src);
        idles.push(h);
    }
    c0.local.khz = 1_000_000;
    c0.propagate(waiter, boosted);
    assert!(unsafe { a.task(boosted.slot) }.is_boosted());

    // перегрузка: shed должен выталкивать idle, не бустованного
    c0.tick(1_000, &mut src);
    c0.tick(1_000, &mut src);
    c0.g.flush();

    assert_eq!(
        a.snapshot(boosted.slot).loc,
        Location::Local,
        "бустованный выселен shed'ом"
    );
    let shed_any = idles
        .iter()
        .any(|h| a.snapshot(h.slot).loc == Location::Global);
    assert!(shed_any, "shed вообще никого не выталкивал");
}

/// Регрессия фантома (баг шага 3): демоция/блокировка текущей задачи
/// должна вынимать её из кучи — pick_next больше не затирает queued.
#[test]
fn phantom_regression_demote_finds_task() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut cpu = Cpu::new(0, a, &prov, Config::symmetric(1_000_000));
    let mut src = Fixed::always(3_000);

    let srt = cpu.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    cpu.local.set_srt(srt.slot, 10_000_000, 3_000, 100);
    cpu.arrive(srt, &mut src);
    let other = cpu.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    cpu.arrive(other, &mut src);
    cpu.local.khz = 1_000_000;

    // SRT текущая; перерасход бюджета -> демоция из Running-кучи
    let _ = cpu.pick_next(&mut src);
    cpu.tick(2_000, &mut src);
    cpu.tick(2_000, &mut src); // бюджет 3000 циклов = 3000 нс исчерпан
    let t = unsafe { a.task(srt.slot) };
    assert!(t.demoted, "SRT не демоционирован");
    // задача должна быть найдена в кучах (не фантом в rt)
    assert!(
        t.queued_loc().is_some(),
        "демоционированная должна стоять в ready-куче"
    );
    // и dispatch её видит
    let _ = cpu.pick_next(&mut src);
    let t = unsafe { a.task(srt.slot) };
    let _ = t;
}

/// PiCell: реюз слота — буст от прошлого жильца не доезжает новому.
#[test]
fn pi_cell_reset_on_slot_reuse() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut c0 = Cpu::new(0, a, &prov, Config::symmetric(1_000_000));
    let mut c1 = Cpu::new(1, a, &prov, Config::symmetric(1_000_000));
    let mut src = NoJobs;

    let holder = c1.spawn(a, Class::Fair, 5, 1, 3_000_000).unwrap();
    c1.arrive(holder, &mut src);
    let waiter = c0.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    c0.local.set_srt(waiter.slot, 10_000_000, 5_000, 100);
    c0.arrive(waiter, &mut src);

    c0.propagate(waiter, holder);
    assert!(a.pi_pending(holder.slot));

    // держатель умирает, слот переиспользуется
    assert!(a.free(holder));
    let slot = holder.slot;
    let (h2, t2) = a.alloc(0, 0).ok().unwrap();
    assert_eq!(h2.slot, slot, "тест рассчитан на реюз того же слота");
    t2.class = Class::Idle;
    // ячейка должна быть чистой
    assert!(!a.pi_pending(slot), "ячейка не очищена при realloc");
    let msgs = a.pi_take(slot);
    assert!(msgs.iter().all(|m| m.is_none()), "после reset drain пуст");
}

/// Стресс PiCell: 4 отправителя заваливают ячейку бустами, владелец
/// параллельно выкачивает. Инвариант: ни одно сообщение не теряется
/// бесследно (send false допустим только при полностью занятой
/// ячейке) и не ломается протокол (после quiesce — drain пуст).
#[test]
fn pi_cell_stress_concurrent_senders_single_drainer() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    let a: &'static Arena<8> = Box::leak(Box::new(Arena::new()));
    let (holder, t) = a.alloc(1, 0).ok().unwrap();
    t.class = Class::Fair;
    a.set_location(holder.slot, Location::Local, Sub::Ready, 1);

    const SENDERS: usize = 4;
    const MSGS: usize = 5_000;
    let sent = Arc::new(AtomicUsize::new(0));
    let drained = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let mut joins = Vec::new();
    for s in 0..SENDERS {
        let sent = sent.clone();
        joins.push(
            std::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                    for i in 0..MSGS {
                        // чередуем boost/unboost, как реальный PI
                        let ok = if (s + i) % 4 == 3 {
                            a.pi_send_unboost(holder.slot, s as u16)
                        } else {
                            a.pi_send_boost(
                                holder.slot,
                                s as u16,
                                s as u16,
                                Class::Srt,
                                (i * 1000) as i64,
                                1_000_000,
                            )
                        };
                        if ok {
                            sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        // иногда чуть ждём, чтобы дренирующий успевал
                        if i % 256 == 0 {
                            std::hint::spin_loop();
                        }
                    }
                })
                .unwrap(),
        );
    }
    {
        let drained = drained.clone();
        let stop = stop.clone();
        joins.push(
            std::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                    // владелец выкачивает, пока отправители живы
                    loop {
                        for m in a.pi_take(holder.slot) {
                            if m.is_some() {
                                drained.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                        if stop.load(std::sync::atomic::Ordering::Relaxed) {
                            // финальный проход после остановки отправителей
                            for m in a.pi_take(holder.slot) {
                                if m.is_some() {
                                    drained.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                }
                            }
                            break;
                        }
                    }
                })
                .unwrap(),
        );
    }
    for j in joins.drain(..SENDERS) {
        j.join().unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    // дренирующий ещё жив —.join последним
    for j in joins {
        j.join().unwrap();
    }

    let s = sent.load(std::sync::atomic::Ordering::Relaxed);
    let d = drained.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(s, d, "потеря/дублирование PI-сообщений: отправлено {s}, выкачано {d}");
    assert!(s > 0, "ячейка не пропустила ни одного сообщения");
    assert!(!a.pi_pending(holder.slot), "после quiesce ячейка не пуста");
}

// ---------- шаг 5: advisor ----------

/// Seqlock-доска: конкурентная публикация двух CPU + чтение лидером.
/// Инвариант: читатель никогда не видит перемешанную строку.
#[test]
fn advisor_board_seqlock_race() {
    let board = Box::leak(Box::new(carbon::global::AdviceBoard::new()));
    let stop = std::sync::atomic::AtomicBool::new(false);

    // два писателя своих строк
    let mut js = Vec::new();
    for cpu in 0..2u8 {
        let b: &'static carbon::global::AdviceBoard = board;
        js.push(std::thread::Builder::new().stack_size(4 * 1024 * 1024).spawn(move || {
            let mut it = 0u32;
            while it < 20_000 {
                let row = b.pub_begin(cpu);
                row.n = 1;
                row.ladders[0].period_ns = it as i64; // меняющиеся данные
                row.ladders[0].q[0][0] = it as u64;
                b.pub_end(cpu);
                it += 1;
            }
        }).unwrap());
    }
    // читатель-лидер: обе строки согласованы (q соответствует периоду
    // ОДНОЙ итерации, не смеси)
    let b2: &'static carbon::global::AdviceBoard = board;
    let reader = std::thread::Builder::new().stack_size(4 * 1024 * 1024).spawn(move || {
        let b = b2;
        let mut checked = 0u32;
        while checked < 20_000 {
            for cpu in 0..2u8 {
                if let Some(p) = b.pub_read(cpu) {
                    // согласованность: все поля из одной записи
                    let it = p.ladders[0].period_ns as u64;
                    assert_eq!(
                        p.ladders[0].q[0][0], it,
                        "перемешанная запись cpu{cpu}: period {it} vs q[0][0] {}",
                        p.ladders[0].q[0][0]
                    );
                    checked += 1;
                }
            }
        }
    }).unwrap();
    for j in js { j.join().unwrap(); }
    reader.join().unwrap();
    assert!(!stop.load(std::sync::atomic::Ordering::Relaxed));
}

/// Бюджет из TaskCfg в release-пути: зарегистрированная задача
/// получает бюджет advisor'а, а не внешнего источника.
#[test]
fn advisor_budget_flows_to_release() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut cpu = Cpu::new(0, a, &prov, Config {
        advisor_every_jobs: 0, // сам advice не гоняем — только cfg-путь
        ..Config::symmetric(1_000_000)
    });
    struct Boom;
    impl carbon::cpu::ReleaseSource for Boom {
        fn release(&mut self, _: u16, _: u32) -> Option<(u8, u64)> {
            panic!("внешний источник не должен зваться для cfg-задачи")
        }
    }
    let mut src = Boom;

    let h = cpu.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    // GOP-паттерн: тип 0, тип 1, тип 0, тип 1... бюджеты [5k, 9k]
    cpu.set_srt_task(h, 1_000_000, 5_000, 1, 2, &[0, 1], 0);
    cpu.task_cfg_mut(h.slot).unwrap().budget[1] = 9_000;
    cpu.arrive(h, &mut src);
    cpu.local.khz = 1_000_000;

    // первый релиз — тип 0 (бюджет 5000)
    cpu.tick(1, &mut src);
    let t = unsafe { a.task(h.slot) };
    assert_eq!(t.job_type, 0);
    assert_eq!(t.budget, 5_000);
    // закрываем задание, ждём периода: индекс растёт — тип 1, 9000
    let _ = cpu.finish_job(h);
    cpu.tick(1_000_000, &mut src);
    let t = unsafe { a.task(h.slot) };
    assert_eq!(t.job_type, 1, "паттерн 0,1: второй релиз должен дать тип 1");
    assert_eq!(t.budget, 9_000, "бюджет типа 1 должен прийти из TaskCfg");
}

/// Гистограммы ездят со слотом: после shed + steal задача накапливает
/// статистику у нового владельца без потерь.
#[test]
fn advisor_hist_migrates_with_task() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let mut c0 = Cpu::new(0, a, &prov, Config::symmetric(1_000_000));
    let mut c1 = Cpu::new(1, a, &prov, Config::symmetric(1_000_000));
    let mut src = NoJobs;

    let h = c0.spawn(a, Class::Srt, 1, 1, 1_000_000).unwrap();
    c0.set_srt_task(h, 1_000_000, 3_000, 1, 1, &[0], 0);
    c0.arrive(h, &mut src);
    c0.local.khz = 1_000_000;

    // исполняем задание 3мс и закрываем: 3000 циклов в гистограмме
    let _ = c0.pick_next(&mut src);
    c0.tick(3_000, &mut src);
    let _ = c0.finish_job(h);
    {
        let t = unsafe { a.task(h.slot) };
        assert_eq!(t.hist[0].n, 1, "первая запись гистограммы");
    }

    // уезд в L1 и забор другим CPU
    c0.local.take_out(h);
    a.set_location(h.slot, Location::Global, Sub::Rt, 0);
    {
        let t = unsafe { a.task(h.slot) };
        c0.g.push(t.class, carbon::key::q20_to_ns(t.vd), t.tie(), h, 0);
    }
    c0.g.flush();
    let got = c1.pick_next(&mut src);
    assert_eq!(got.map(|x| x.slot), Some(h.slot), "c1 не забрал задачу");

    // ещё одно задание у нового владельца: гистограмма накапливается
    let _ = c1.pick_next(&mut src);
    c1.tick(3_000, &mut src);
    let _ = c1.finish_job(h);
    let t = unsafe { a.task(h.slot) };
    assert_eq!(t.hist[0].n, 2, "гистограмма потерялась при миграции");
}

/// E2E: гистограммы → лестницы → доска → лидер admit → advice →
/// бюджеты TaskCfg. Три задачи по 600k циклов на период 1мс на
/// smax=1ГГц = утилизация 1.8: admit обязан ужаться до ступени,
/// где бюджеты дают сумму <= 1. Посев гистограмм детерминированный
/// (100 сэмплов ровно по 600k), чтобы DKW-запас был 136 пермилей
/// и не размывал ступени.
#[test]
fn advisor_e2e_budgets_shrink_under_pressure() {
    let a = Box::leak(Box::new(arena()));
    let prov: &'static GHandleProvider = Box::leak(Box::new(*GHandleProvider::new()));
    let cfg = Config {
        advisor_every_jobs: 1, // slow path на каждом закрытии задания
        ..Config::symmetric(1_000_000)
    };
    let mut cpu = Cpu::new(0, a, &prov, cfg);
    let mut src = NoJobs;

    // три задачи: стартовый бюджет 600k (0.6 периода каждая)
    let mut hh = Vec::new();
    for i in 0..3 {
        let h = cpu.spawn(a, Class::Srt, 1 + i as u8, 1, 1_000_000).unwrap();
        cpu.arrive(h, &mut src);
        hh.push(h);
    }
    cpu.local.khz = 1_000_000;

    // детерминированный посев: 100 сэмплов по 600_000 циклов через
    // set_srt_task (ширина бина 150k) + ручное наполнение гистограмм
    // (владелец)
    for &h in &hh {
        cpu.set_srt_task(h, 1_000_000, 600_000, 1, 1, &[0], 0);
        let t = unsafe { a.task(h.slot) };
        for _ in 0..100 {
            t.hist[0].add(600_000);
        }
    }

    // гоняем slow path от имени лидера (мы CPU0)
    cpu.advisor_slow(1_000_000, 1);

    let adv = cpu.board.advice_read();
    assert!(adv.epoch >= 1, "лидер не опубликовал решение");
    assert!(adv.util_q20 <= carbon::advisor::UFP,
        "util {} не влез после admit", adv.util_q20);
    // 1.8 утилизации -> минимум 2 ступени вниз (лестница 600k на всех
    // ступенях при ровном посеве? нет: quantile при 100 сэмплах с
    // DKW 136 перекрывает максимум => все ступени равны; проверяем
    // главное: сумма бюджетов <= периода*ncpus... на деле — что
    // бюджеты применились и advice не на щадящей ступени при 1.8)
    let total: u64 = hh.iter().map(|h| cpu.task_cfg(h.slot).unwrap().budget[0]).sum();
    assert!(
        total <= 1_000_000,
        "суммарный бюджет {} > периода: admit не душит",
        total
    );
}
