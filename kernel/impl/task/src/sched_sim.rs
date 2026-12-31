//! A deterministic machine for the run queues: N CPUs, the 1 ms tick,
//! timer wakes, idle CPUs without a tick. It makes the dispatcher's
//! calls in the dispatcher's order and measures what the tasks get.
use crate::carbon_bridge::RunQueue;
use crate::mock::{MockArch, cpu, task};
use crate::registry::{TaskRegistry, WakeOutcome};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::Cell;
use system_types::task::{TaskId, WaitQueueId};

const US: i64 = 1_000;
const MS: i64 = 1_000_000;
const STEP: i64 = 50 * US;
const TICK: i64 = MS;

std::thread_local! {
    /// The clock of the machine: each test is a thread of its own.
    static NOW: Cell<i64> = const { Cell::new(0) };
}

fn clock() -> i64 {
    NOW.get()
}

/// Runs `run` ns, sleeps `sleep` ns, and again; `sleep == 0` — never sleeps.
#[derive(Clone, Copy)]
struct Load {
    prio: usize,
    home: usize,
    run: i64,
    sleep: i64,
}

fn spin(prio: usize, home: usize) -> Load {
    Load { prio, home, run: i64::MAX, sleep: 0 }
}

fn burst(prio: usize, home: usize, run: i64, sleep: i64) -> Load {
    Load { prio, home, run, sleep }
}

struct SimTask {
    load: Load,
    id: TaskId,
    left: i64,
    wake_at: Option<i64>,
    ready_since: Option<i64>,
    ran: i64,
    max_wait: i64,
}

struct SimCpu {
    cur: Option<usize>,
    next_tick: i64,
}

struct Sim {
    reg: TaskRegistry<MockArch>,
    rqs: Vec<Box<RunQueue>>,
    cpus: Vec<SimCpu>,
    tasks: Vec<SimTask>,
    now: i64,
    /// CPU time spent idle while a READY task waited somewhere.
    wasted: i64,
    switches: u64,
    moves: u64,
}

impl Sim {
    fn new(ncpu: usize) -> Self {
        let max = 64;
        let reg = TaskRegistry::new(ncpu, max);
        let (rq0, cluster) = RunQueue::new_shared(0, 1_000_000);
        let mut rqs = alloc::vec![rq0];
        for c in 1..ncpu {
            rqs.push(RunQueue::new_in_cluster(cluster, c as u8, 1_000_000));
        }
        NOW.set(0);
        for rq in &mut rqs {
            rq.bind_registry(max + 1);
            rq.set_clock(clock);
        }
        let cpus = (0..ncpu).map(|_| SimCpu { cur: None, next_tick: 0 }).collect();
        Self { reg, rqs, cpus, tasks: Vec::new(), now: 0, wasted: 0, switches: 0, moves: 0 }
    }

    fn add(&mut self, load: Load) -> usize {
        let home = cpu(load.home as u32);
        let id = self.reg.spawn(home, task(), load.prio).unwrap();
        let t = self.tasks.len();
        self.tasks.push(SimTask {
            load,
            id,
            left: load.run,
            wake_at: None,
            ready_since: Some(self.now),
            ran: 0,
            max_wait: 0,
        });
        self.rqs[load.home].enqueue_task(&self.reg, home, id).unwrap();
        if self.cpus[load.home].cur.is_none() {
            self.pick(load.home);
        }
        t
    }

    /// The dispatcher's pick; an idle CPU restarts its tick grid.
    fn pick(&mut self, c: usize) {
        let was_idle = self.cpus[c].cur.is_none();
        let got = self.rqs[c].pop_task(&self.reg, cpu(c as u32));
        self.cpus[c].cur = got.map(|p| self.tasks.iter().position(|t| t.id == p.id).unwrap());
        if let Some(t) = self.cpus[c].cur {
            let since = self.tasks[t].ready_since.take().expect("picked a task that was not waiting");
            self.tasks[t].max_wait = self.tasks[t].max_wait.max(self.now - since);
            self.switches += 1;
            if was_idle {
                self.cpus[c].next_tick = self.now + TICK;
            }
            self.spread(c, i64::MIN);
        }
    }

    /// Takes the CPU from the running task, whose stack is in use until
    /// the switch.
    fn preempt(&mut self, c: usize) {
        let t = self.cpus[c].cur.unwrap();
        let id = self.tasks[t].id;
        self.reg.update_task(id, |r| r.task.ctx.on_cpu = true).unwrap();
        self.rqs[c].put_prev(&self.reg, cpu(c as u32), id).unwrap();
        self.tasks[t].ready_since = Some(self.now);
        self.pick(c);
        self.reg.update_task(id, |r| r.task.ctx.on_cpu = false).unwrap();
    }

    /// `dispatcher::share_out`: the waiting tasks go to other CPUs, whose
    /// wake interrupt takes them.
    fn spread(&mut self, c: usize, since: i64) {
        let idle = (0..self.cpus.len()).filter(|&o| self.cpus[o].cur.is_none());
        let mask = idle.fold(0u64, |m, o| m | 1 << o);
        let mut moved = Vec::new();
        self.rqs[c].spread(&self.reg, cpu(c as u32), mask, since, |id, to| moved.push((id, to)));
        self.moves += moved.len() as u64;
        for (id, to) in moved {
            let o = to.as_u32() as usize;
            self.rqs[o].enqueue_task(&self.reg, to, id).unwrap();
            if self.cpus[o].cur.is_none() {
                self.pick(o);
            } else if self.rqs[o].take_resched() {
                self.preempt(o);
            }
        }
    }

    /// The timer interrupt: account, wake the sleepers due here, decide.
    fn timer(&mut self, c: usize, wakes: &[usize]) {
        if self.cpus[c].cur.is_some() && self.cpus[c].next_tick <= self.now {
            self.cpus[c].next_tick = self.now + TICK;
            self.rqs[c].tick();
        }
        for &t in wakes {
            let id = self.tasks[t].id;
            assert!(matches!(self.reg.try_wake(id), WakeOutcome::Awoke { .. }));
            self.rqs[c].enqueue_task(&self.reg, cpu(c as u32), id).unwrap();
            self.tasks[t].ready_since = Some(self.now);
            self.tasks[t].wake_at = None;
        }
        if self.cpus[c].cur.is_none() {
            self.pick(c);
        } else {
            self.spread(c, self.now);
            if self.rqs[c].must_yield(&self.reg) {
                self.preempt(c);
            }
        }
    }

    fn run(&mut self, ns: i64) {
        let end = self.now + ns;
        while self.now < end {
            self.now += STEP;
            NOW.set(self.now);
            for c in 0..self.cpus.len() {
                let Some(t) = self.cpus[c].cur else { continue };
                self.tasks[t].ran += STEP;
                self.tasks[t].left -= STEP;
                if self.tasks[t].left <= 0 {
                    let id = self.tasks[t].id;
                    self.reg
                        .with_task_mut(cpu(c as u32), id, |r| {
                            r.task.transition_running_to_blocked(WaitQueueId(1))
                        })
                        .unwrap();
                    self.tasks[t].left = self.tasks[t].load.run;
                    self.tasks[t].wake_at = Some(self.now + self.tasks[t].load.sleep);
                    self.pick(c);
                }
            }
            for c in 0..self.cpus.len() {
                let due: Vec<usize> = (0..self.tasks.len())
                    .filter(|&t| self.tasks[t].wake_at.is_some_and(|at| at <= self.now))
                    .filter(|&t| self.reg.home(self.tasks[t].id) == Some(cpu(c as u32)))
                    .collect();
                let ticks = self.cpus[c].cur.is_some() && self.cpus[c].next_tick <= self.now;
                if ticks || !due.is_empty() {
                    self.timer(c, &due);
                }
            }
            let waiting = self.tasks.iter().filter(|t| t.ready_since.is_some()).count();
            let idle = self.cpus.iter().filter(|c| c.cur.is_none()).count();
            self.wasted += STEP * waiting.min(idle) as i64;
        }
    }

    /// The share of one CPU `t` got so far, in percent.
    fn share(&self, t: usize) -> f64 {
        self.tasks[t].ran as f64 * 100.0 / self.now as f64
    }

    /// The longest READY → running wait, one still going included, in ms.
    fn wait_ms(&self, t: usize) -> f64 {
        let t = &self.tasks[t];
        let open = t.ready_since.map_or(0, |s| self.now - s);
        t.max_wait.max(open) as f64 / MS as f64
    }
}

/// The loads on `ncpu` CPUs for `ms`.
fn after(ncpu: usize, ms: i64, loads: &[Load]) -> Sim {
    let mut s = Sim::new(ncpu);
    for l in loads {
        s.add(*l);
    }
    s.run(ms * MS);
    s
}

#[track_caller]
fn assert_share(s: &Sim, t: usize, want: f64, off: f64) {
    let got = s.share(t);
    assert!((got - want).abs() <= off, "task {t} (prio {}) got {got:.1}%, not {want}%", s.tasks[t].load.prio);
}

/// A larger number is a smaller part, not nothing: before 2026-12-22 a
/// busy task held the CPU against every less important one for ever.
#[test]
fn a_less_important_task_gets_its_part() {
    let s = after(1, 3_000, &[spin(100, 0), spin(120, 0)]);
    assert_share(&s, 0, 70.0, 1.0);
    assert_share(&s, 1, 30.0, 1.0);
    assert!(s.wait_ms(1) <= 15.0);
    let s = after(1, 3_000, &[spin(100, 0), spin(100, 0)]);
    assert_share(&s, 0, 50.0, 0.5);
    assert!(s.wait_ms(0) <= 4.0 && s.wait_ms(1) <= 4.0);
}

#[test]
fn a_short_job_comes_soon() {
    let s = after(1, 3_000, &[spin(100, 0), burst(120, 0, 100 * US, 9_900 * US)]);
    assert!(s.wait_ms(1) <= 1.0, "the driver waited {} ms", s.wait_ms(1));
    // A desktop: busy threads on every CPU, six servers and drivers.
    let mut loads = alloc::vec![spin(100, 0), spin(100, 1), spin(100, 2), spin(100, 3)];
    loads.extend(DESKTOP);
    let s = after(4, 3_000, &loads);
    for t in 4..loads.len() {
        assert!(s.wait_ms(t) <= 2.0, "prio {} waited {} ms", loads[t].prio, s.wait_ms(t));
    }
}

/// Real-time classes come first and have a limit.
#[test]
fn a_busy_server_leaves_time_for_the_others() {
    let s = after(1, 3_000, &[spin(80, 0), spin(100, 0)]);
    assert!(s.share(0) > s.share(1) && s.share(1) >= 30.0, "app {}%", s.share(1));
    let s = after(1, 3_000, &[spin(80, 0), spin(90, 0), spin(100, 0)]);
    assert!(s.share(2) >= 10.0, "app {}%", s.share(2));
    let s = after(1, 3_000, &[spin(0, 0), spin(100, 0)]);
    assert_share(&s, 1, 20.0, 1.0);
    // Alone, a real-time task has the whole CPU.
    assert_share(&after(1, 1_000, &[spin(80, 0)]), 0, 100.0, 0.1);
}

/// Time is charged at every switch, and a nap forgives nothing.
#[test]
fn a_nap_buys_no_time() {
    for nap in [burst(100, 0, 9_500 * US, 100 * US), burst(100, 0, 900 * US, 100 * US)] {
        let s = after(1, 3_000, &[spin(100, 0), nap]);
        assert_share(&s, 1, 50.0, 1.0);
        assert!(s.wait_ms(0).max(s.wait_ms(1)) <= 4.0);
    }
}

#[test]
fn threads_spread_over_the_cpus() {
    let s = after(4, 1_000, &[spin(100, 0); 4]);
    for t in 0..4 {
        assert!(s.share(t) >= 99.8, "thread {t}: {}%", s.share(t));
    }
    assert!(s.wasted <= 4 * MS);
}

/// Not only in the long run: in every window of 400 ms.
#[test]
fn more_tasks_than_cpus_share_them_evenly() {
    for (ncpu, busy) in [(2, 3), (4, 5), (4, 6), (3, 7), (4, 8), (4, 12)] {
        let mut s = after(ncpu, 200, &alloc::vec![spin(100, 0); busy]);
        let fair = 400 * MS * ncpu as i64 / busy as i64;
        for _ in 0..10 {
            let before: Vec<i64> = s.tasks.iter().map(|t| t.ran).collect();
            s.run(400 * MS);
            for (t, b) in s.tasks.iter().zip(before) {
                let got = t.ran - b;
                assert!((got - fair).abs() <= fair / 8, "{busy} on {ncpu}: {} of {} ms", got / MS, fair / MS);
            }
        }
    }
}

/// CPUs that have worked for unequal times share a crowd evenly: what a
/// task takes along says nothing about the clock of the CPU it left.
#[test]
fn a_move_keeps_no_foreign_clock() {
    let mut s = after(2, 60_000, &[spin(100, 0)]);
    let own = s.add(spin(100, 1));
    for _ in 0..7 {
        s.add(spin(100, 0));
    }
    let before: Vec<i64> = s.tasks.iter().map(|t| t.ran).collect();
    let from = s.now;
    s.run(5_000 * MS);
    for (t, b) in s.tasks.iter().zip(&before) {
        let part = (t.ran - b) as f64 * 100.0 / (s.now - from) as f64;
        assert!((part - 200.0 / 9.0).abs() < 2.5, "{part:.1}% (CPU 1's own is {own})");
    }
}

/// Short servers and drivers of a desktop.
const DESKTOP: [Load; 6] = [
    Load { prio: 80, home: 0, run: 200 * US, sleep: 1_800 * US },
    Load { prio: 90, home: 1, run: 300 * US, sleep: 700 * US },
    Load { prio: 110, home: 2, run: 200 * US, sleep: 2_800 * US },
    Load { prio: 115, home: 3, run: 50 * US, sleep: 7_950 * US },
    Load { prio: 120, home: 0, run: 50 * US, sleep: 950 * US },
    Load { prio: 125, home: 1, run: 50 * US, sleep: 15_950 * US },
];

/// Prints every measure: `cargo test -p task_manager report -- --nocapture --ignored`.
#[test]
#[ignore = "a report, not a check"]
fn report() {
    let secs = 10_000 * MS;
    let line = |name: &str, s: &Sim, names: &[&str]| {
        std::print!("{name:<44}");
        for (t, n) in names.iter().enumerate() {
            std::print!(" | {n} {:5.1}% wait {:8.2} ms", s.share(t), s.wait_ms(t));
        }
        std::println!(
            " | wasted {:6.1} ms, {} switches, {} moves",
            s.wasted as f64 / MS as f64, s.switches, s.moves
        );
    };
    let one = |name: &str, names: &[&str], loads: &[Load]| {
        let mut s = Sim::new(1);
        for l in loads {
            s.add(*l);
        }
        s.run(secs);
        line(name, &s, names);
    };
    one("A two busy, prio 100 and 120", &["p100", "p120"], &[spin(100, 0), spin(120, 0)]);
    one("B busy 100, driver 120 (0.1 of 10 ms)", &["busy", "drv"], &[spin(100, 0), burst(120, 0, 100 * US, 9_900 * US)]);
    one("C busy server 80, busy app 100", &["srv", "app"], &[spin(80, 0), spin(100, 0)]);
    one("D busy 100, hog 100 (9.5 ms, naps 0.1)", &["busy", "hog"], &[spin(100, 0), burst(100, 0, 9_500 * US, 100 * US)]);
    one("E busy 100, tick dodger (0.9 ms, naps 0.1)", &["busy", "dodge"], &[spin(100, 0), burst(100, 0, 900 * US, 100 * US)]);
    one("F two busy, equal", &["a", "b"], &[spin(100, 0), spin(100, 0)]);

    let mut s = Sim::new(4);
    for _ in 0..4 {
        s.add(spin(100, 0));
    }
    s.run(secs);
    line("G 4 CPUs, 4 busy threads started on CPU 0", &s, &["t0", "t1", "t2", "t3"]);

    // CPU 0 has served fair tasks for a minute, CPU 1 has not; then
    // CPU 0's crowd spills over to CPU 1, which has a busy task.
    let mut s = Sim::new(2);
    s.add(spin(100, 0));
    s.run(60_000 * MS);
    let local = s.add(spin(100, 1));
    let crowd: Vec<usize> = (0..7).map(|_| s.add(spin(100, 0))).collect();
    let before: Vec<i64> = s.tasks.iter().map(|t| t.ran).collect();
    let from = s.now;
    s.run(secs);
    let part = |t: usize| (s.tasks[t].ran - before[t]) as f64 * 100.0 / (s.now - from) as f64;
    let mut parts: Vec<f64> = crowd.iter().map(|&t| part(t)).collect();
    parts.sort_by(f64::total_cmp);
    std::println!(
        "H 2 CPUs, 9 busy, clocks a minute apart      | CPU 1's own {:.1}%, first {:.1}%, the 7 others {:?}",
        part(local), part(0), parts.iter().map(|p| (p * 10.0).round() / 10.0).collect::<Vec<_>>()
    );

    // A desktop: busy threads on every CPU, short servers and drivers.
    let mut s = Sim::new(4);
    for c in 0..4 {
        s.add(spin(100, c));
    }
    let small: Vec<usize> = DESKTOP.map(|l| s.add(l)).into();
    s.run(secs);
    std::print!("I 4 CPUs, 4 busy, 6 servers and drivers      ");
    for t in small {
        std::print!(" | p{} wait {:.2} ms", s.tasks[t].load.prio, s.wait_ms(t));
    }
    std::println!(" | wasted {:.1} ms, {} switches, {} moves", s.wasted as f64 / MS as f64, s.switches, s.moves);

    for (name, ncpu, busy) in [("J 2 CPUs, 3 busy", 2, 3), ("K 4 CPUs, 5 busy", 4, 5), ("L 4 CPUs, 6 busy", 4, 6)] {
        let mut s = Sim::new(ncpu);
        for _ in 0..busy {
            s.add(spin(100, 0));
        }
        s.run(secs);
        line(name, &s, &["", "", "", "", "", ""][..busy]);
    }
    one("M busy 0 (highest), busy 100", &["sys", "app"], &[spin(0, 0), spin(100, 0)]);
    one("N two busy servers 80 and 90, app 100", &["p80", "p90", "app"], &[spin(80, 0), spin(90, 0), spin(100, 0)]);
}
