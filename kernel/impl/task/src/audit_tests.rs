//! Audit of the scheduler (2026-12-19): each test states the behaviour
//! that must hold.
use crate::carbon_bridge::{ARENA_SLOTS, EnqueueError, RunQueue};
use crate::mock::{MockArch, cpu, task};
use crate::registry::{SH_READY, TaskRegistry, WakeOutcome};
use alloc::boxed::Box;
use alloc::vec::Vec;
use system_types::task::{TaskId, WaitQueueId};
use system_types::traits::irq::CpuId;

type Reg = TaskRegistry<MockArch>;

fn smp(max: usize) -> (Reg, Box<RunQueue>, Box<RunQueue>) {
    let reg = TaskRegistry::new(2, max);
    let (mut rq0, cluster) = RunQueue::new_shared(0, 1_000_000);
    rq0.bind_registry(max + 1);
    let mut rq1 = RunQueue::new_in_cluster(cluster, 1, 1_000_000);
    rq1.bind_registry(max + 1);
    (reg, rq0, rq1)
}

fn add(reg: &Reg, rq: &mut RunQueue, me: CpuId, prio: usize) -> TaskId {
    let id = reg.spawn(me, task(), prio).unwrap();
    rq.enqueue_task(reg, me, id).unwrap();
    id
}

/// What a blocking syscall does (`NotificationTable::wait`).
fn block(reg: &Reg, me: CpuId, id: TaskId) {
    reg.with_task_mut(me, id, |r| r.task.transition_running_to_blocked(WaitQueueId(1))).unwrap();
}

/// The timer's decision, as in `dispatcher::maybe_preempt`.
fn need(reg: &Reg, rq: &mut RunQueue, me: CpuId, cur: usize) -> bool {
    let best = rq.best_priority(reg, me);
    best.is_some_and(|b| b < cur) || (best.is_some_and(|b| b <= cur) && rq.turn_over())
}

#[test]
fn a_blocked_task_does_not_hide_a_better_one_from_the_timer() {
    let (reg, mut rq, _) = smp(16);
    let me = cpu(0);
    let sleeper = add(&reg, &mut rq, me, 5);
    let hog = add(&reg, &mut rq, me, 120);
    assert_eq!(rq.pop_task(&reg, me).unwrap().id, sleeper);
    block(&reg, me, sleeper);
    assert_eq!(rq.pop_task(&reg, me).unwrap().id, hog);
    add(&reg, &mut rq, me, 10);
    let mut waited = 0;
    while !need(&reg, &mut rq, me, 120) {
        rq.tick_ns(1_000_000);
        waited += 1;
        assert!(waited < 100_000, "prio 10 READY, prio 120 runs: no preemption in {waited} ms");
    }
}

#[test]
fn a_blocked_task_does_not_hide_an_equal_one_from_the_timer() {
    let (reg, mut rq, _) = smp(16);
    let me = cpu(0);
    let sleeper = add(&reg, &mut rq, me, 100);
    let hog = add(&reg, &mut rq, me, 100);
    let first = rq.pop_task(&reg, me).unwrap().id;
    block(&reg, me, first);
    let second = rq.pop_task(&reg, me).unwrap().id;
    assert!([sleeper, hog].contains(&second));
    for _ in 0..1000 {
        rq.tick_ns(1_000_000);
    }
    add(&reg, &mut rq, me, 100);
    let mut waited = 0;
    while !need(&reg, &mut rq, me, 100) {
        rq.tick_ns(1_000_000);
        waited += 1;
        assert!(waited < 100_000, "an equal READY task waited {waited} ms");
    }
}

/// A burst sheds a task that went to sleep; the burst ends; a later
/// burst sheds a READY one. The sleeper's older key is first in L1.
#[test]
fn a_ready_task_behind_a_blocked_one_in_l1_is_stolen() {
    let (reg, mut rq0, mut rq1) = smp(64);
    let me = cpu(0);
    for _ in 0..7 {
        add(&reg, &mut rq0, me, 100);
    }
    let sleeper = rq0.pop_task(&reg, me).unwrap().id;
    for _ in 0..9 {
        rq0.tick_ns(1_000_000);
    }
    block(&reg, me, sleeper);
    let mut busy = rq0.pop_task(&reg, me).unwrap().id;
    rq0.tick_ns(1_000_000); // the 10th tick sheds the most served: the sleeper
    for _ in 0..5 {
        reg.exit(me, busy).unwrap();
        rq0.forget(busy);
        busy = rq0.pop_task(&reg, me).unwrap().id;
    }
    for _ in 0..500 {
        rq0.tick_ns(1_000_000);
    }
    for _ in 0..5 {
        add(&reg, &mut rq0, me, 100);
    }
    let mut shed = false;
    for _ in 0..10 {
        shed |= rq0.tick_ns(1_000_000);
    }
    assert!(shed, "the second burst shed nothing");
    let got: Vec<_> = (0..20).map(|_| rq1.pop_task(&reg, cpu(1)).map(|p| p.id)).collect();
    assert!(got.iter().any(|g| g.is_some()), "CPU1 idles for ever while a READY task waits in L1 behind {sleeper:?}");
}

/// signal's CAS, a steal, then the home CPU's enqueue (mailbox drain).
#[test]
fn a_wake_racing_a_steal_is_not_lost() {
    let (reg, mut rq0, mut rq1) = smp(64);
    let me = cpu(0);
    for _ in 0..7 {
        add(&reg, &mut rq0, me, 100);
    }
    let sleeper = rq0.pop_task(&reg, me).unwrap().id;
    for _ in 0..9 {
        rq0.tick_ns(1_000_000);
    }
    block(&reg, me, sleeper);
    rq0.pop_task(&reg, me).unwrap();
    rq0.tick_ns(1_000_000);
    assert_eq!(reg.try_wake(sleeper), WakeOutcome::Awoke { home: me });
    let stolen = rq1.pop_task(&reg, cpu(1)); // between the CAS and the enqueue
    let r = rq0.enqueue_task(&reg, me, sleeper);
    std::eprintln!("steal: {stolen:?}, enqueue: {r:?}, home {:?}", reg.home(sleeper));
    let mut seen = stolen.map(|p| p.id) == Some(sleeper);
    for _ in 0..50 {
        for (rq, c) in [(&mut rq0, cpu(0)), (&mut rq1, cpu(1))] {
            seen |= rq.pop_task(&reg, c).is_some_and(|p| p.id == sleeper);
        }
    }
    assert!(seen, "the woken task never runs: {:?}", reg.shadow(sleeper));
}

/// The slot generation grows at sleep/wake, not only at task launch.
#[test]
fn how_fast_the_slot_generation_grows() {
    let (reg, mut rq, _) = smp(16);
    let me = cpu(0);
    let a = add(&reg, &mut rq, me, 100);
    let b = add(&reg, &mut rq, me, 100);
    for _ in 0..1000 {
        for _ in 0..2 {
            let p = rq.pop_task(&reg, me).unwrap();
            block(&reg, me, p.id);
        }
        assert!(rq.pop_task(&reg, me).is_none());
        for id in [a, b] {
            assert!(matches!(reg.try_wake(id), WakeOutcome::Awoke { .. }));
            rq.enqueue_task(&reg, me, id).unwrap();
        }
    }
    let gens: Vec<_> = (0..4).map(|s| rq.arena().snapshot(s).generation).collect();
    std::eprintln!("after 1000 sleep/wake rounds, generations: {gens:?}");
}

#[test]
fn a_shed_task_survives_a_slot_generation_past_16_bits() {
    let (reg, mut rq0, mut rq1) = smp(16);
    let me = cpu(0);
    for s in 0..10usize {
        for _ in 0..65_536 {
            let (h, _) = rq0.arena().alloc(0, s).unwrap();
            assert_eq!(h.slot as usize, s);
            rq0.arena().free(h);
        }
    }
    let ids: Vec<_> = (0..6).map(|_| add(&reg, &mut rq0, me, 100)).collect();
    for _ in 0..10 {
        rq0.tick_ns(1_000_000);
    }
    let mut seen = Vec::new();
    for _ in 0..20 {
        for (rq, c) in [(&mut rq1, cpu(1)), (&mut rq0, cpu(0))] {
            if let Some(p) = rq.pop_task(&reg, c) {
                seen.push(p.id);
                reg.exit(c, p.id).unwrap();
                rq.forget(p.id);
            }
        }
    }
    let lost: Vec<_> = ids.iter().filter(|i| !seen.contains(i)).map(|i| reg.shadow(*i)).collect();
    assert!(lost.is_empty(), "READY and in no queue: {lost:?}");
}

#[test]
fn a_full_arena_does_not_lose_a_ready_task() {
    let (reg, mut rq, _) = smp(1024);
    let me = cpu(0);
    for _ in 0..ARENA_SLOTS {
        add(&reg, &mut rq, me, 100);
    }
    let last = reg.spawn(me, task(), 5).unwrap();
    let r = rq.enqueue_task(&reg, me, last);
    if r.is_err() {
        assert_eq!(r, Err(EnqueueError::ArenaFull));
        let st = reg.shadow(last).unwrap().state;
        // Everyone else ends: `last` must still get the CPU.
        let mut seen = false;
        while let Some(p) = rq.pop_task(&reg, me) {
            seen |= p.id == last;
            reg.exit(me, p.id).unwrap();
            rq.forget(p.id);
        }
        assert!(seen || st != SH_READY, "READY, no entry, and nobody retries");
    }
}

#[test]
fn a_more_important_fair_task_gets_no_less_cpu() {
    let (reg, mut rq, _) = smp(16);
    let me = cpu(0);
    let hi = add(&reg, &mut rq, me, 100);
    let lo = add(&reg, &mut rq, me, 400);
    let (mut t_hi, mut t_lo) = (0u32, 0u32);
    let mut cur = rq.pop_task(&reg, me).unwrap();
    for _ in 0..10_000 {
        rq.tick_ns(1_000_000);
        if cur.id == hi { t_hi += 1 } else { t_lo += 1 }
        if need(&reg, &mut rq, me, cur.prio) {
            rq.put_prev(&reg, me, cur.id).unwrap();
            cur = rq.pop_task(&reg, me).unwrap();
        }
    }
    let _ = lo;
    assert!(t_hi >= t_lo, "prio 100 got {t_hi} ms, prio 400 got {t_lo} ms");
}

#[test]
fn set_prio_moves_a_task_within_its_class() {
    let (reg, mut rq, _) = smp(16);
    let me = cpu(0);
    let a = add(&reg, &mut rq, me, 10);
    add(&reg, &mut rq, me, 5);
    reg.update_task(a, |r| r.prio = 2).unwrap();
    rq.reprio(&reg, me, a).unwrap();
    assert_eq!(rq.pop_task(&reg, me).unwrap().id, a, "prio 2 waits behind prio 5");
}

/// TASK_SET_PRIO from another CPU and the PI boost write only the
/// record; "the next requeue re-keys" is the contract.
#[test]
fn a_new_prio_takes_effect_at_the_next_wake() {
    let (reg, mut rq, _) = smp(16);
    let me = cpu(0);
    let a = add(&reg, &mut rq, me, 100);
    rq.pop_task(&reg, me).unwrap();
    block(&reg, me, a);
    reg.update_task(a, |r| r.prio = 2).unwrap();
    add(&reg, &mut rq, me, 50);
    reg.try_wake(a);
    rq.enqueue_task(&reg, me, a).unwrap();
    assert_eq!(rq.pop_task(&reg, me).unwrap().id, a, "prio 2 waits behind prio 50");
}

#[test]
fn sleepers_hold_no_arena_slots() {
    let (reg, mut rq, _) = smp(1024);
    let me = cpu(0);
    for _ in 0..ARENA_SLOTS + 10 {
        let id = add(&reg, &mut rq, me, 100);
        assert_eq!(rq.pop_task(&reg, me).map(|p| p.id), Some(id));
        block(&reg, me, id);
    }
    assert!(rq.pop_task(&reg, me).is_none());
    let used = (0..ARENA_SLOTS).filter(|&s| rq.arena().snapshot(s as u16).loc != carbon::arena::Location::Free).count();
    assert_eq!(used, 0);
}
