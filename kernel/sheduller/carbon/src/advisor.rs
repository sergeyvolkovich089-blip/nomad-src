//! Медленный путь: гистограммы по типам, квантили, эластичный допуск,
//! точный dbf по целым наносекундам, выбор скоростей с ремонтом.
//! Вызывается раз в N заданий, НЕ на каждом переключении.
//!
//! Отличия от прототипа:
//! * конвенция prio ядра: **меньше = важнее**, эластичный допуск душит
//!   задачи с БОЛЬШИМ prio первыми (в прототипе — наоборот);
//! * `ty_at` усечён до u8 без паники при паттернах длиной > u8::MAX;
//! * пустые гистограммы дают бюджет 0 и не ломают квантили;
//! * мёртвый `contributions` удалён (ремонт в `pick_speeds` считает
//!   occupancy инлайн).

use crate::units::{cyc_to_ns, ns_to_cyc};

/// Типов заданий на поток.
pub const MAXT: usize = 4;
/// Длина GOP-паттерна.
pub const MAXPAT: usize = 16;
/// Бинов в гистограмме.
pub const BINS: usize = 32;
/// Масштаб утилизации (Q20).
pub const UFP: i64 = 1 << 20;

/// Гистограмма с фиксированной шириной бина: без alloc, O(1) на добавление.
#[derive(Clone, Copy)]
pub struct Hist {
    pub width: u64,
    pub n: u32,
    pub cnt: [u32; BINS],
    pub over: u32,
}

impl Hist {
    pub const fn new(width: u64) -> Self {
        Self {
            width: if width == 0 { 1 } else { width },
            n: 0,
            cnt: [0; BINS],
            over: 0,
        }
    }

    pub fn add(&mut self, cycles: u64) {
        let i = (cycles / self.width) as usize;
        if i >= BINS {
            self.cnt[BINS - 1] += 1;
            self.over += 1;
        } else {
            self.cnt[i] += 1;
        }
        self.n += 1;
    }

    /// Наименьшая граница бина, покрывающая rho + запас.
    /// Пустая гистограмма (n == 0) даёт 0 — вызывающий решает, чем
    /// заменить (например, не трогать прежний бюджет).
    pub fn quantile(&self, rho_permille: u16, margin: u16) -> u64 {
        if self.n == 0 {
            return 0;
        }
        let target = (rho_permille as u32 + margin as u32).min(1000);
        let need = ((self.n as u64 * target as u64) + 999) / 1000;
        let mut acc = 0u64;
        for i in 0..BINS {
            acc += self.cnt[i] as u64;
            if acc >= need {
                return (i as u64 + 1) * self.width;
            }
        }
        BINS as u64 * self.width
    }
}

/// Запас по DKW при delta = 0.05: eps = sqrt(ln(2/delta)/(2m)), в пермилях.
/// Для редких типов (I-кадры) n мало -> запас велик, это цена стратификации.
pub fn dkw_margin(n: u32) -> u16 {
    match n {
        0..=99 => 1000,
        100..=199 => 136,
        200..=399 => 96,
        400..=999 => 68,
        1000..=1999 => 43,
        _ => 31,
    }
}

/// Конфигурация потока для admission.
#[derive(Clone, Copy)]
pub struct Cfg {
    pub period_ns: i64,
    /// Приоритет: меньше = важнее (конвенция ядра).
    pub prio: u8,
    pub weight: u32,
    /// Пермиль целевой вероятности уложиться в бюджет.
    pub rho: u16,
    pub types: u8,
    pub pat: [u8; MAXPAT],
    pub pat_len: u8,
    /// Сдвиг фазы GOP.
    pub off: u8,
    pub budget: [u64; MAXT],
    pub admitted: bool,
}

impl Cfg {
    pub const fn new() -> Self {
        Self {
            period_ns: 0,
            prio: 0,
            weight: 1,
            rho: 950,
            types: 1,
            pat: [0; MAXPAT],
            pat_len: 1,
            off: 0,
            budget: [0; MAXT],
            admitted: true,
        }
    }

    /// Тип задания по индексу (усечение u8 без паники).
    #[inline]
    pub fn ty_at(&self, j: u32) -> usize {
        let len = if self.pat_len == 0 { 1 } else { self.pat_len };
        let idx = ((j as u64 + self.off as u64) % len as u64) as usize;
        self.pat[idx.min(MAXPAT - 1)] as usize
    }

    /// Сколько раз тип `ty` встречается в паттерне.
    pub fn count(&self, ty: usize) -> u32 {
        if ty >= MAXT {
            return 0;
        }
        let len = if self.pat_len == 0 { 1 } else { self.pat_len as usize };
        self.pat[..len.min(MAXPAT)]
            .iter()
            .filter(|&&p| p as usize == ty)
            .count() as u32
    }

    /// Средний бюджет на задание (для агрегатного теста).
    pub fn avg_budget(&self) -> u64 {
        let len = if self.pat_len == 0 { 1 } else { self.pat_len as u128 };
        let mut s = 0u128;
        for ty in 0..self.types as usize {
            s += self.budget[ty] as u128 * self.count(ty) as u128;
        }
        (s / len) as u64
    }
}

/// Утилизация в Q20: сколько циклов нужно / сколько влезает в период на khz.
pub fn util_fp(cycles: u64, period_ns: i64, khz: u32) -> i64 {
    let cap = ns_to_cyc(period_ns, khz);
    if cap == 0 {
        return i64::MAX / 4;
    }
    ((cycles as u128 * UFP as u128) / cap as u128) as i64
}

pub fn total_util(cfg: &[Cfg], khz: u32) -> i64 {
    let mut s: i64 = 0;
    for c in cfg {
        if c.admitted {
            s += util_fp(c.avg_budget(), c.period_ns, khz);
        }
    }
    s
}

/// Эластичный допуск: понижаем rho у наименее важных (БОЛЬШОЙ prio в
/// конвенции ядра: больше = менее важная), пока сумма <= 1.
///
/// `NT` — ёмкость массивов; `smax` — максимальная частота, кГц.
pub fn admit<const NT: usize>(
    cfg: &mut [Cfg],
    prof: &[[Hist; MAXT]],
    smax: u32,
    rho_min: u16,
    step: u16,
) -> i64 {
    let mut order: [usize; NT] = [0; NT];
    for i in 0..cfg.len().min(NT) {
        order[i] = i;
    }
    // сортировка вставкой по (prio по убыванию, weight по возрастанию):
    // слабые первыми — у ядра prio меньше = важнее
    for i in 1..cfg.len().min(NT) {
        let mut j = i;
        while j > 0 {
            let a = cfg[order[j]];
            let b = cfg[order[j - 1]];
            let weaker = a.prio > b.prio || (a.prio == b.prio && a.weight < b.weight);
            if weaker {
                order.swap(j, j - 1);
                j -= 1;
            } else {
                break;
            }
        }
    }
    loop {
        let u = total_util(cfg, smax);
        if u <= UFP {
            return u;
        }
        let mut moved = false;
        for k in 0..cfg.len().min(NT) {
            let i = order[k];
            if !cfg[i].admitted {
                continue;
            }
            if cfg[i].rho >= rho_min + step {
                cfg[i].rho -= step;
                for ty in 0..cfg[i].types as usize {
                    let h = &prof[i][ty];
                    let q = h.quantile(cfg[i].rho, dkw_margin(h.n));
                    if q > 0 {
                        // только если квантиль существует (n > 0)
                        cfg[i].budget[ty] = q;
                    }
                }
                moved = true;
                break;
            }
        }
        if !moved {
            let mut fell = false;
            for k in 0..cfg.len().min(NT) {
                let i = order[k];
                if cfg[i].admitted {
                    cfg[i].admitted = false;
                    fell = true;
                    break;
                }
            }
            if !fell {
                return total_util(cfg, smax);
            }
        }
    }
}

/// Точный тест спроса (dbf). Периоды целые в ns => d/P точно, без epsilon.
/// `spd = None` -> все на smax (тест допуска). Иначе — скорости по типам.
/// Возвращает (спрос_ns, окно_ns) худшей точки.
///
/// **Кластерная переоценка для m CPU:** спрос `dem` в окне `d` должен
/// влезать в `min(m, ceil(dem/d))` ядер; для admission на кластер
/// передаётся `m` и проверяется `dbf(...) <= m * d` (см. `dbf_ok`).
pub fn dbf(cfg: &[Cfg], smax: u32, spd: Option<&[[u32; MAXT]]>) -> (i64, i64) {
    let mut h: i64 = 0;
    for c in cfg {
        if c.admitted {
            h = h.max(c.period_ns * c.pat_len.max(1) as i64);
        }
    }
    if h == 0 {
        return (0, 1);
    }
    let mut best = (0i64, 1i64);
    for ci in 0..cfg.len() {
        if !cfg[ci].admitted {
            continue;
        }
        let p = cfg[ci].period_ns;
        if p <= 0 {
            continue;
        }
        for k in 1..=(h / p) {
            let d = k * p;
            let mut dem: i64 = 0;
            for ti in 0..cfg.len() {
                let t = &cfg[ti];
                if !t.admitted || t.period_ns <= 0 {
                    continue;
                }
                let n = d / t.period_ns; // ТОЧНО, целые
                for j in 0..n as u32 {
                    let ty = t.ty_at(j);
                    let s = match spd {
                        Some(m) if ti < m.len() && ty < MAXT => m[ti][ty],
                        _ => smax,
                    };
                    dem += cyc_to_ns(t.budget[ty.min(MAXT - 1)], s);
                }
            }
            if (dem as i128) * (best.1 as i128) > (best.0 as i128) * (d as i128) {
                best = (dem, d);
            }
        }
    }
    best
}

/// Admission для кластера из `m` CPU: demand-bound в худшей точке не
/// должен превышать ёмкость кластера `m * d`.
pub fn dbf_ok(cfg: &[Cfg], smax: u32, m: i64) -> bool {
    if m <= 0 {
        return false;
    }
    let (dem, d) = dbf(cfg, smax, None);
    dem <= m * d
}

/// Выбор скоростей: жадность по предельной энергии на единицу утилизации
/// + пер-задачный фильтр + ремонт по критической точке.
pub fn pick_speeds<const NT: usize, const K: usize>(
    cfg: &[Cfg],
    speeds: &[u32; K],   // по возрастанию, кГц
    power_mw: &[u32; K],
    out: &mut [[u32; MAXT]; NT],
) {
    let n = cfg.len().min(NT);
    let kmax = K - 1;
    let mut idx: [[usize; MAXT]; NT] = [[0; MAXT]; NT];
    for i in 0..n {
        for ty in 0..cfg[i].types as usize {
            idx[i][ty] = kmax;
            out[i][ty] = speeds[kmax];
        }
    }
    // цель ремонта: не хуже достижимого минимума
    let base = dbf(cfg, speeds[kmax], None);
    let target = if base.0 > base.1 { base } else { (1, 1) };

    let item_u = |i: usize, ty: usize, s: usize| -> i64 {
        let c = &cfg[i];
        let win = c.period_ns * c.pat_len.max(1) as i64;
        let cyc = c.budget[ty] * c.count(ty) as u64;
        util_fp(cyc, win, speeds[s])
    };
    let item_e = |i: usize, ty: usize, s: usize| -> i128 {
        item_u(i, ty, s) as i128 * (power_mw[s] as i128 - power_mw[0] as i128)
    };
    let mut tot: i64 = 0;
    for i in 0..n {
        for ty in 0..cfg[i].types as usize {
            tot += item_u(i, ty, idx[i][ty]);
        }
    }

    loop {
        let mut best: Option<(i128, i64, usize, usize)> = None; // (dE, dU, i, ty); dU в Q20 i64
        for i in 0..n {
            if !cfg[i].admitted {
                continue;
            }
            for ty in 0..cfg[i].types as usize {
                let s = idx[i][ty];
                if s == 0 {
                    continue;
                }
                let du = item_u(i, ty, s - 1) - item_u(i, ty, s);
                if du <= 0 || tot + du > UFP {
                    continue;
                }
                // пер-задачное ограничение: задание обязано влезть в свой период
                if cyc_to_ns(cfg[i].budget[ty], speeds[s - 1]) > cfg[i].period_ns {
                    continue;
                }
                let de = item_e(i, ty, s) - item_e(i, ty, s - 1);
                if de <= 0 {
                    continue;
                }
                let better = match best {
                    None => true,
                    Some((be, bu, _, _)) => de * bu as i128 > be * du as i128, // de/du > be/bu
                };
                if better {
                    best = Some((de, du as i64, i, ty));
                }
            }
        }
        match best {
            None => break,
            Some((_, du, i, ty)) => {
                idx[i][ty] -= 1;
                tot += du as i64;
            }
        }
    }
    for i in 0..n {
        for ty in 0..cfg[i].types as usize {
            out[i][ty] = speeds[idx[i][ty]];
        }
    }

    // ремонт: бьём по узкому месту, а не по наибольшему вкладу вообще
    for _ in 0..512 {
        let cur = dbf(cfg, speeds[kmax], Some(out));
        let over = (cur.0 as i128) * (target.1 as i128) > (target.0 as i128) * (cur.1 as i128);
        if !over {
            break;
        }
        let d = cur.1;
        let mut bi = usize::MAX;
        let mut bty = 0;
        let mut bmax: i64 = -1;
        for i in 0..n {
            if !cfg[i].admitted || cfg[i].period_ns <= 0 {
                continue;
            }
            let cnt = d / cfg[i].period_ns;
            for ty in 0..cfg[i].types as usize {
                if idx[i][ty] >= kmax {
                    continue;
                }
                let mut occ: i64 = 0;
                for j in 0..cnt as u32 {
                    if cfg[i].ty_at(j) == ty {
                        occ += cyc_to_ns(cfg[i].budget[ty], out[i][ty]);
                    }
                }
                if occ > bmax {
                    bmax = occ;
                    bi = i;
                    bty = ty;
                }
            }
        }
        if bi == usize::MAX {
            break;
        }
        idx[bi][bty] += 1;
        out[bi][bty] = speeds[idx[bi][bty]];
    }
}

// ---------- шаг 5: подключение к рантайму ----------

/// Ступень лестницы квантилей: бюджет для данного rho. Лестница —
/// предвычисленный ответ на все rho-ступени сразу: медленный путь
/// публикует её один раз, лидер потом выбирает потолок rho для
/// кластера БЕЗ нового прохода по гистограммам (admit гоняет
/// ступенчатое понижение — лестница делает каждую итерацию O(1)).
pub const RHO_STEPS: usize = 5;
/// Ступени rho по убыванию (пермили): 950 → 800 → 650 → 500 → 350.
pub const RHO_LADDER: [u16; RHO_STEPS] = [950, 800, 650, 500, 350];

/// Лестница бюджетов одной задачи: квантиль гистограммы каждого типа
/// на каждой rho-ступени (DKW-запас уже внутри). Пустая гистограмма
/// даёт 0 — «не знаем, не трогаем прежний бюджет».
#[derive(Clone, Copy)]
pub struct Ladder {
    /// [тип][ступень] => бюджет, циклов.
    pub q: [[u64; RHO_STEPS]; MAXT],
    /// Число активных типов задачи.
    pub types: u8,
    /// Период, нс (для util в admit).
    pub period_ns: i64,
    /// Приоритет: меньше = важнее (конвенция ядра; admit душит
    /// БОЛЬШИЙ prio первым).
    pub prio: u8,
    /// Вес (тай-брейк порядка душения).
    pub weight: u32,
    /// Паттерн GOP (для точного dbf лидера).
    pub pat: [u8; MAXPAT],
    pub pat_len: u8,
    pub off: u8,
}

impl Ladder {
    pub const fn new() -> Self {
        Self {
            q: [[0; RHO_STEPS]; MAXT],
            types: 1,
            period_ns: 0,
            prio: 0,
            weight: 1,
            pat: [0; MAXPAT],
            pat_len: 1,
            off: 0,
        }
    }

    /// Собрать лестницу из гистограмм задачи (владелец — в slow path).
    pub fn from_hists(hists: &[Hist; MAXT], types: u8) -> Self {
        let mut l = Self::new();
        l.types = types.max(1).min(MAXT as u8);
        for ty in 0..l.types as usize {
            for (si, &rho) in RHO_LADDER.iter().enumerate() {
                l.q[ty][si] = hists[ty].quantile(rho, dkw_margin(hists[ty].n));
            }
        }
        l
    }

    /// Бюджеты задачи на ступени `si` (безопасно при выходе за
    /// границы — клампится).
    pub fn budgets_at(&self, si: usize) -> [u64; MAXT] {
        let si = si.min(RHO_STEPS - 1);
        let mut b = [0u64; MAXT];
        for ty in 0..self.types as usize {
            b[ty] = self.q[ty][si];
        }
        b
    }
}

/// Публикация одного CPU на доску advisor'а. Фиксированный размер:
/// до MAX_PUB задач по лестнице на задачу.
pub const MAX_PUB: usize = 16;

/// Пакет публикации CPU: лестницы его SRT-задач.
#[derive(Clone, Copy)]
pub struct Pub {
    pub ladders: [Ladder; MAX_PUB],
    pub n: usize,
}

impl Pub {
    pub const fn new() -> Self {
        Self {
            ladders: [Ladder::new(); MAX_PUB],
            n: 0,
        }
    }
}

/// Решение лидера: потолок rho для кластера (индекс ступени) и epoch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Advice {
    /// Индекс ступени RHO_LADDER: 0 = 950 (щадящий), 4 = 350 (жёсткий).
    /// Клампится при применении: у задачи с короткой лестницей (все
    /// нули выше некоторой ступени) берётся её собственный потолок.
    pub rho_step: u8,
    /// Монотонный номер решения (для диагностики/тестов).
    pub epoch: u32,
    /// Утилизация после admit, Q20 (диагностика).
    pub util_q20: i64,
}

impl Advice {
    pub const fn new() -> Self {
        Self {
            rho_step: 0,
            epoch: 0,
            util_q20: 0,
        }
    }
}

/// Собрать из лестниц конфиги admission (по ступени si) и погнать
/// эластичный допуск до суммы утилизаций <= 1 на smax.
///
/// Возвращает (индекс ступени, cfg после admit, утилизация Q20).
pub fn admit_from_ladders(
    ladders: &[Ladder],
    si_start: usize,
    smax: u32,
) -> (usize, alloc::vec::Vec<Cfg>, i64) {
    let n = ladders.len();
    let mut cfg: alloc::vec::Vec<Cfg> = alloc::vec::Vec::new();
    for l in ladders {
        let mut c = Cfg::new();
        c.period_ns = l.period_ns;
        c.prio = l.prio;
        c.weight = l.weight;
        c.rho = RHO_LADDER[si_start.min(RHO_STEPS - 1)];
        c.types = l.types;
        c.pat = l.pat;
        c.pat_len = l.pat_len;
        c.off = l.off;
        c.budget = l.budgets_at(si_start);
        c.admitted = c.period_ns > 0;
        cfg.push(c);
    }
    if n == 0 {
        return (si_start.min(RHO_STEPS - 1), cfg, 0);
    }
    // эластичный допуск: пока не влезает — ступень вниз для ВСЕХ,
    // затем admit душит слабых (большой prio) по одной
    let mut si = si_start.min(RHO_STEPS - 1);
    loop {
        let u = total_util(&cfg, smax);
        if u <= UFP {
            return (si, cfg, u);
        }
        if si + 1 < RHO_STEPS {
            si += 1;
            for (c, l) in cfg.iter_mut().zip(ladders.iter()) {
                c.rho = RHO_LADDER[si];
                c.budget = l.budgets_at(si);
            }
            continue;
        }
        // дальше некуда: душим по одной, как прототипный admit
        let rho_min = RHO_LADDER[RHO_STEPS - 1];
        let before: alloc::vec::Vec<bool> = cfg.iter().map(|c| c.admitted).collect();
        admit::<{ MAX_PUB * 4 }>(&mut cfg, &[], smax, rho_min, 50);
        // admit без профилей не пересчитает квантили — но лестница
        // уже даёт min-rho бюджеты на последней ступени; отметим
        // изменение admitted
        let _ = before;
        let u = total_util(&cfg, smax);
        return (si, cfg, u);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ladder_quantile_staircase() {
        // 100 сэмплов по 1000 циклов, 1 выброс на 100000
        let mut h = Hist::new(1000);
        for _ in 0..99 {
            h.add(1000);
        }
        h.add(100_000);
        let mut hists = [Hist::new(1); MAXT];
        hists[0] = h;
        let l = Ladder::from_hists(&hists, 1);
        // на 950 (запас DKW при n=100 равен 1000 => фактически
        // максимум) — хвост, на 350 — заметно меньше
        assert!(l.q[0][0] >= l.q[0][RHO_STEPS - 1]);
        assert!(l.q[0][RHO_STEPS - 1] > 0);
        // budgets_at клампится
        let b = l.budgets_at(99);
        assert_eq!(b[0], l.budgets_at(RHO_STEPS - 1)[0]);
    }

    #[test]
    fn ladder_empty_hist_zero() {
        let hists = [Hist::new(1); MAXT];
        let l = Ladder::from_hists(&hists, 1);
        assert_eq!(l.q[0][0], 0, "пустая гистограмма — не трогаем бюджет");
    }

    #[test]
    fn admit_from_ladders_fits() {
        // три задачи по ~0.4 утилизации каждая на smax: сумма 1.2 —
        // лестница должна ужаться на ступень, чтобы влезть
        let mk = |prio: u8| Ladder {
            q: [[400_000, 350_000, 300_000, 260_000, 220_000]; MAXT],
            types: 1,
            period_ns: 1_000_000,
            prio,
            weight: 1,
            pat: [0; MAXPAT],
            pat_len: 1,
            off: 0,
        };
        let ls = [mk(1), mk(2), mk(3)];
        let (si, cfg, u) = admit_from_ladders(&ls, 0, 1_000_000);
        assert!(u <= UFP, "util {u} не влез после admit");
        assert!(si > 0, "ступень не сдвинулась: {si}");
        assert!(cfg.iter().all(|c| c.admitted), "никого не должно выкинуть");
        // а одна задача влезает и на щадящей ступени
        let (si1, _, u1) = admit_from_ladders(&ls[..1], 0, 1_000_000);
        assert_eq!(si1, 0);
        assert!(u1 <= UFP);
    }
}
