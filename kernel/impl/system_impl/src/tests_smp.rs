//! Races between CPUs (2026-12-24): revoke, kill and IPC against each
//! other. Every test states the rule that must hold after both sides are
//! done, whatever the order they ran in; the threaded ones repeat until
//! the window has been hit.

use std::prelude::v1::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Barrier;

use system_types::capability::{CapabilityData, KernelObjectIndex, Rights};
use system_types::kobject::{AddressSpaceKObj, SyncKObj, TaskGroupKObj, TaskKObj};
use system_types::task_group::TG_QUOTA_PROCS;
use system_types::task::{cap_handle_index, CapId, Process, ProcessId, TaskId};
use system_types::traits::usercopy::UserCopy;
use system_types::traits::vm::MemoryFlags;
use task_manager::ready_queue::ReadyQueue;

use crate::abi::{self, CAP_KIND_OWNED as OWN, CAP_KIND_REF as REF};
use crate::mock::{frame, ok, setup_sized, setup_with, Ctx, MockVm};
use crate::syserr::{code, decode_error};
use crate::tests_step24::KILL_QUEUE_LOCK;

const ROUNDS: usize = 20_000;
/// Mapped in the client's space: room for received cap handles.
const CAP_BUF: usize = 0x20_0000;

struct Copy;
impl UserCopy for Copy {
    fn copy_from_user(&self, _: usize, _: &mut [u8]) -> bool {
        true
    }
    fn copy_to_user(&self, _: usize, _: &[u8]) -> bool {
        true
    }
}

type Who = (TaskId, ProcessId);

/// A syscall made by `who` on a CPU of its own (its own run queue).
fn call_as(c: &Ctx, who: Who, number: usize, args: [usize; 6]) -> usize {
    let sc = c.env.syscall().with_usercopy(&Copy);
    let mut f = frame(number, args);
    let _ = sc.dispatch(&c.env.ctx(who.0, who.1), &mut f, &mut ReadyQueue::new(0));
    f.result
}

fn ok_as(c: &Ctx, who: Who, number: usize, args: [usize; 6]) -> usize {
    let v = call_as(c, who, number, args);
    assert_eq!(decode_error(v), None, "syscall {number} refused");
    v
}

/// The owner's process is `c`'s; the client is another one with a running
/// task. The owner holds a cap to the client's space: `(client, space)`.
fn client(c: &Ctx) -> (Who, usize) {
    let (vm, state) = MockVm::new(0);
    state.lock().entries.push((CAP_BUF, 0x1000, 0x9000_0000, MemoryFlags::empty()));
    let pid = c.env.procs.create(Process::with_vm(vm)).unwrap();
    let space = c.env.register_aspace(pid);
    let space = c
        .env
        .procs
        .with_process(c.pid, |p| p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(space)).unwrap().handle())
        .unwrap();
    ((c.env.spawn_running(pid, 10), pid), space)
}

fn both(a: impl FnOnce() + Send, b: impl FnOnce() + Send) {
    let gate = Barrier::new(2);
    std::thread::scope(|s| {
        s.spawn(|| {
            gate.wait();
            a();
        });
        gate.wait();
        b();
    });
}

/// `(owner handle, client's reference, object id)` of a fresh sync object.
fn lent_sync(c: &Ctx, space: usize) -> (usize, usize, usize) {
    let owned = ok(c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    let rights = Rights::SIGNAL.union(Rights::TRANSFER).bits() as usize;
    let lent = ok(c, abi::SYS_CAP_MINT_INTO, [space, OWN, owned, OWN, rights, 0]);
    let object = c
        .env
        .procs
        .with_process_ref(c.pid, |p| p.owned_cap(CapId::<SyncKObj>::new(cap_handle_index(owned))).unwrap().object_id())
        .unwrap();
    (owned, lent, object)
}

/// Handles the client has left of the object's kind (dead ones included).
fn left_over(c: &Ctx, pid: ProcessId, object: usize) -> usize {
    c.env
        .procs
        .with_process_ref(pid, |p| {
            assert_eq!(p.refs_iter().filter(|r| r.0 == SyncKObj::OBJID).count(), p.count_refs_by_object::<SyncKObj>(object));
            p.count_refs_by_object::<SyncKObj>(object)
        })
        .unwrap()
}

/// The holder closes its reference while the owner revokes the object.
#[test]
fn a_closed_reference_does_not_come_back_when_its_object_is_revoked() {
    let c = setup_with(8);
    let (who, space) = client(&c);
    for round in 0..ROUNDS {
        let (owned, lent, object) = lent_sync(&c, space);
        both(
            || {
                call_as(&c, who, abi::SYS_CAP_DESTROY, [lent, 0, 0, 0, 0, 0]);
            },
            || {
                ok_as(&c, (c.task, c.pid), abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]);
            },
        );
        assert_eq!(left_over(&c, who.1, object), 0, "round {round}: a dead reference stayed in the table");
    }
}

/// A send to a full channel takes the cap out of the sender's table and
/// puts it back: not after the owner revoked it.
#[test]
fn a_refused_send_does_not_bring_back_a_revoked_reference() {
    let c = setup_with(8);
    let (who, space) = client(&c);
    let ch = ok_as(&c, who, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    for value in 0..2 {
        ok_as(&c, who, abi::SYS_IPC_TRY_SEND, [ch, OWN, value, 0, 0, 0]);
    }
    for round in 0..ROUNDS {
        let (owned, lent, object) = lent_sync(&c, space);
        both(
            || {
                call_as(&c, who, abi::SYS_IPC_TRY_SEND, [ch, OWN, 7, lent, REF, 0]);
            },
            || {
                ok_as(&c, (c.task, c.pid), abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]);
            },
        );
        assert_eq!(left_over(&c, who.1, object), 0, "round {round}: the refused send restored a revoked reference");
    }
}

/// A reference in a message, received while the owner revokes the object.
#[test]
fn a_received_reference_does_not_outlive_a_revoke() {
    let c = setup_with(8);
    let (who, space) = client(&c);
    let ch = ok_as(&c, who, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    for round in 0..ROUNDS {
        let (owned, lent, object) = lent_sync(&c, space);
        ok_as(&c, who, abi::SYS_IPC_TRY_SEND, [ch, OWN, 7, lent, REF, 0]);
        both(
            || {
                ok_as(&c, who, abi::SYS_IPC_TRY_RECV, [ch, OWN, CAP_BUF, 8, 0, 0]);
            },
            || {
                ok_as(&c, (c.task, c.pid), abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]);
            },
        );
        assert_eq!(left_over(&c, who.1, object), 0, "round {round}: the receiver got a revoked reference");
    }
}

/// A child process in a group of its own: `(group, tcb, process)` handles
/// of `c`, the last one as the kernel names it.
fn grouped_child(c: &Ctx) -> (usize, usize, ProcessId) {
    let group = ok(c, abi::SYS_TASK_GROUP_CREATE, [c.group, OWN, 0, 0, 0, 0]);
    let space = ok(c, abi::SYS_AS_CREATE, [group, OWN, 0, 0, 0, 0]);
    let tcb = ok(c, abi::SYS_TASK_CREATE, [space, OWN, 0, 0, 0, 0]);
    let object = c
        .env
        .procs
        .with_process_ref(c.pid, |p| {
            p.owned_cap(CapId::<AddressSpaceKObj>::new(cap_handle_index(space))).unwrap().object_id()
        })
        .unwrap();
    (group, tcb, c.env.spaces.owner_of(object).unwrap())
}

/// What the kill path does with a victim, as far as the syscall layer is
/// concerned: the stack goes back, the process counts one task less.
fn bury_condemned(c: &Ctx) {
    crate::kill_flow::drain(|tid, _| {
        if let Ok(dead) = c.env.nt.reap_any(&c.env.reg, tid, c.env.me, &mut ReadyQueue::new(0)) {
            let mut spawned = c.env.spawn_state.lock();
            let stack = dead.task.kernel_stack.as_usize();
            let at = spawned.kstacks.iter().position(|&k| k == stack);
            spawned.kstacks.remove(at.expect("a stack freed twice"));
            drop(spawned);
            c.env
                .procs
                .with_process(dead.task.owner, |p| {
                    assert!(p.tasks_alive() > 0, "a task its process has not counted was taken apart");
                    p.tasks_dec()
                })
                .unwrap();
        }
        true
    });
}

/// A group killed while a loader gives it a new context: the kill finds
/// the context whole or not at all.
#[test]
fn a_group_kill_never_finds_a_context_half_made() {
    let _serial = KILL_QUEUE_LOCK.lock();
    let c = setup_sized(8, 8);
    let (group, tcb, child) = grouped_child(&c);
    let me = (c.task, c.pid);
    let made = AtomicUsize::new(0);
    for round in 0..ROUNDS {
        made.store(0, Ordering::Relaxed);
        both(
            || {
                let v = ok_as(&c, me, abi::SYS_TASK_CTX_CREATE, [tcb, OWN, 128, 0, 0, 0]);
                made.store(v, Ordering::Relaxed);
            },
            || {
                while made.load(Ordering::Relaxed) == 0 {
                    ok_as(&c, me, abi::SYS_TASK_GROUP_KILL, [group, OWN, 0, 0, 0, 0]);
                    bury_condemned(&c);
                }
            },
        );
        ok_as(&c, me, abi::SYS_TASK_GROUP_KILL, [group, OWN, 0, 0, 0, 0]);
        bury_condemned(&c);
        ok(&c, abi::SYS_CAP_DESTROY_OWNED, [made.load(Ordering::Relaxed), 0, 0, 0, 0, 0]);
        let alive = c.env.procs.with_process_ref(child, |p| p.tasks_alive()).unwrap();
        assert_eq!(alive, 0, "round {round}: a dead task still counts");
        assert_eq!(c.env.spawn_state.lock().kstacks.len(), 0, "round {round}: a stack is lost");
    }
}

/// A thread of the group makes threads until it is condemned (it leaves
/// at the end of that syscall): one kill reaches every one of them.
#[test]
fn one_group_kill_reaches_the_threads_made_meanwhile() {
    let _serial = KILL_QUEUE_LOCK.lock();
    let c = setup_sized(32, 8);
    let (group, _, child) = grouped_child(&c);
    let condemned = |tid| {
        let mut flag = false;
        c.env.reg.update_task(tid, |rec| flag = rec.task.kill_pending).unwrap();
        flag
    };
    for round in 0..ROUNDS / 10 {
        let maker = (c.env.spawn_running(child, 10), child);
        let object = c.env.spaces.register(child).unwrap();
        let tcb = c
            .env
            .procs
            .with_process(child, |p| {
                p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(object)).unwrap().handle()
            })
            .unwrap();
        let tcb = ok_as(&c, maker, abi::SYS_TASK_CREATE, [tcb, OWN, 0, 0, 0, 0]);
        both(
            || {
                while !condemned(maker.0) {
                    call_as(&c, maker, abi::SYS_TASK_CTX_CREATE, [tcb, OWN, 128, 0, 0, 0]);
                }
            },
            || {
                ok_as(&c, (c.task, c.pid), abi::SYS_TASK_GROUP_KILL, [group, OWN, 0, 0, 0, 0]);
            },
        );
        let mut last = 0;
        while let Some((number, tid, owner)) = c.env.reg.next_task(last) {
            last = number;
            assert!(owner != child || condemned(tid), "round {round}: a thread of the killed group lives on");
        }
        // The maker is running and dies by itself; the rest are in the queue.
        bury_condemned(&c);
        drop(c.env.reg.exit(c.env.me, maker.0).unwrap());
        c.env.procs.with_process(child, |p| {
            p.tasks_dec();
            assert_eq!(p.tasks_alive(), 0);
            let owned: Vec<_> = p.owned_object_ids_iter::<AddressSpaceKObj>().collect();
            for object in owned {
                p.remove_owned_by_object::<AddressSpaceKObj>(object);
            }
        }).unwrap();
        for (object, _) in c.env.tcbs.drain_owned_by(child) {
            c.env.procs.remove_owned_everywhere::<system_types::kobject::TcbKObj>(object);
        }
        c.env.spaces.release(object).unwrap();
        let contexts: Vec<_> = c.env.procs.with_process_ref(child, |p| p.owned_object_ids_iter::<TaskKObj>().collect()).unwrap();
        for object in contexts {
            c.env.procs.remove_owned_everywhere::<TaskKObj>(object);
        }
    }
}

/// The queue of kills is full: nobody is told that the victim will die.
#[test]
fn a_kill_that_found_no_room_is_refused_to_everyone() {
    let _serial = KILL_QUEUE_LOCK.lock();
    let c = setup_sized(8, 8);
    let (_, tcb, _) = grouped_child(&c);
    let victim = ok(&c, abi::SYS_TASK_CTX_CREATE, [tcb, OWN, 128, 0, 0, 0]);
    while let Some(slot) = crate::kill_flow::reserve() {
        slot.arm(TaskId::default(), 0);
    }
    let kill = || {
        for _ in 0..ROUNDS {
            let v = call_as(&c, (c.task, c.pid), abi::SYS_TASK_KILL, [victim, OWN, 0, 0, 0, 0]);
            assert_eq!(decode_error(v), Some(code::QUEUE_EXHAUSTED), "the kill was accepted, and nobody will carry it out");
        }
    };
    both(kill, kill);
    crate::kill_flow::drain(|_, _| true);
    ok(&c, abi::SYS_TASK_KILL, [victim, OWN, 0, 0, 0, 0]);
    bury_condemned(&c);
}

/// Tasks inside a syscall that may park. Each runs on a CPU of its own;
/// [`Self::settle`] then does the dispatcher's part: whoever was woken runs
/// its call again, until nobody can.
struct Callers<'a> {
    c: &'a Ctx,
    calls: Vec<(Who, std::sync::Mutex<Call>)>,
}

struct Call {
    frame: crate::mock::MockCtx,
    queue: ReadyQueue,
    out: Option<usize>,
}

impl<'a> Callers<'a> {
    fn new(c: &'a Ctx, calls: impl IntoIterator<Item = (Who, usize, [usize; 6])>) -> Self {
        let calls = calls
            .into_iter()
            .map(|(who, number, args)| {
                (who, std::sync::Mutex::new(Call { frame: frame(number, args), queue: ReadyQueue::new(0), out: None }))
            })
            .collect();
        Self { c, calls }
    }

    fn run(&self, at: usize) {
        let (who, call) = &self.calls[at];
        let call = &mut *call.lock().unwrap();
        let sc = self.c.env.syscall().with_usercopy(&Copy);
        let turn = self.c.env.take_turn(who.0);
        let ctx = self.c.env.ctx(who.0, who.1);
        if sc.dispatch_woken(&ctx, &mut call.frame, &mut call.queue, turn) == crate::dispatch::SyscallFlow::Returned {
            call.out = Some(call.frame.result);
        }
    }

    fn settle(&self, others: &mut [ReadyQueue]) {
        loop {
            let popped = self
                .calls
                .iter()
                .find_map(|(_, call)| call.lock().unwrap().queue.pop_task(&self.c.env.reg, self.c.env.me))
                .or_else(|| others.iter_mut().find_map(|q| q.pop_task(&self.c.env.reg, self.c.env.me)));
            let Some(popped) = popped else { return };
            let at = self.calls.iter().position(|(who, _)| who.0 == popped.id).unwrap();
            self.run(at);
        }
    }

    fn results(&self) -> Vec<Option<usize>> {
        self.calls.iter().map(|(_, call)| call.lock().unwrap().out).collect()
    }
}

/// A syscall of `who` whose wakes go to `queue`.
fn call_on(c: &Ctx, queue: &mut ReadyQueue, who: Who, number: usize, args: [usize; 6]) -> usize {
    let mut f = frame(number, args);
    let _ = c.env.syscall().with_usercopy(&Copy).dispatch(&c.env.ctx(who.0, who.1), &mut f, queue);
    f.result
}

fn all_at_once(jobs: Vec<Box<dyn FnOnce() + Send + '_>>) {
    let gate = Barrier::new(jobs.len());
    std::thread::scope(|s| {
        for job in jobs {
            let gate = &gate;
            s.spawn(move || {
                gate.wait();
                job();
            });
        }
    });
}

/// Two receivers find the channel empty, two messages come before either
/// is parked: both get one.
#[test]
fn nobody_parks_beside_a_message() {
    let c = setup_with(8);
    let me = (c.task, c.pid);
    let (a, b) = ((c.env.spawn_running(c.pid, 10), c.pid), (c.env.spawn_running(c.pid, 10), c.pid));
    let ch = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [4, 0, 0, 0, 0, 0]);
    for round in 0..ROUNDS {
        let recv = [ch, OWN, 0, 0, 0, 0];
        let callers = Callers::new(&c, [(a, abi::SYS_IPC_RECV, recv), (b, abi::SYS_IPC_RECV, recv)]);
        let mut sender = [ReadyQueue::new(0)];
        all_at_once(std::vec![
            Box::new(|| callers.run(0)),
            Box::new(|| callers.run(1)),
            Box::new(|| {
                for value in 1..3 {
                    assert_eq!(call_on(&c, &mut sender[0], me, abi::SYS_IPC_TRY_SEND, [ch, OWN, value, 0, 0, 0]), 0);
                }
            }),
        ]);
        callers.settle(&mut sender);
        let mut got = callers.results();
        got.sort();
        assert_eq!(got, [Some(1), Some(2)], "round {round}: a receiver sleeps beside a message");
    }
}

/// The same for two senders and a full channel that is emptied.
#[test]
fn nobody_parks_beside_a_free_place() {
    let c = setup_with(8);
    let me = (c.task, c.pid);
    let (a, b) = ((c.env.spawn_running(c.pid, 10), c.pid), (c.env.spawn_running(c.pid, 10), c.pid));
    let ch = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    for round in 0..ROUNDS {
        for _ in 0..2 {
            ok(&c, abi::SYS_IPC_TRY_SEND, [ch, OWN, 9, 0, 0, 0]);
        }
        let send = [ch, OWN, 1, 0, 0, 0];
        let callers = Callers::new(&c, [(a, abi::SYS_IPC_SEND, send), (b, abi::SYS_IPC_SEND, send)]);
        let mut receiver = [ReadyQueue::new(0)];
        all_at_once(std::vec![
            Box::new(|| callers.run(0)),
            Box::new(|| callers.run(1)),
            Box::new(|| {
                for _ in 0..2 {
                    assert_eq!(call_on(&c, &mut receiver[0], me, abi::SYS_IPC_TRY_RECV, [ch, OWN, 0, 0, 0, 0]), 9);
                }
            }),
        ]);
        callers.settle(&mut receiver);
        assert_eq!(callers.results(), [Some(0), Some(0)], "round {round}: a sender sleeps beside a free place");
        for _ in 0..2 {
            ok(&c, abi::SYS_IPC_TRY_RECV, [ch, OWN, 0, 0, 0, 0]);
        }
    }
}

/// Two receivers against a close: both hear of it.
#[test]
fn nobody_parks_on_a_closed_channel() {
    let c = setup_with(8);
    let me = (c.task, c.pid);
    let (a, b) = ((c.env.spawn_running(c.pid, 10), c.pid), (c.env.spawn_running(c.pid, 10), c.pid));
    for round in 0..ROUNDS {
        let ch = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
        let recv = [ch, OWN, 0, 0, 0, 0];
        let callers = Callers::new(&c, [(a, abi::SYS_IPC_RECV, recv), (b, abi::SYS_IPC_RECV, recv)]);
        let mut closer = [ReadyQueue::new(0)];
        all_at_once(std::vec![
            Box::new(|| callers.run(0)),
            Box::new(|| callers.run(1)),
            Box::new(|| {
                call_on(&c, &mut closer[0], me, abi::SYS_IPC_CHANNEL_CLOSE, [ch, OWN, 0, 0, 0, 0]);
            }),
        ]);
        callers.settle(&mut closer);
        for out in callers.results() {
            assert_eq!(out.and_then(decode_error), Some(code::IPC_CLOSED), "round {round}: a receiver sleeps on a closed channel");
        }
        ok(&c, abi::SYS_CAP_REVOKE, [ch, 0, 0, 0, 0, 0]);
    }
}

/// `(callers, channel)`: two receivers parked, in order.
fn two_parked(c: &Ctx) -> (Callers<'_>, usize) {
    let ch = ok(c, abi::SYS_IPC_CHANNEL_CREATE, [4, 0, 0, 0, 0, 0]);
    let read = Rights::READ.bits() as usize;
    let calls = [0, 1].map(|_| {
        let who = (c.env.spawn_running(c.pid, 10), c.pid);
        let lent = ok(c, abi::SYS_CAP_MINT, [ch, OWN, read, 0, 0, 0]);
        (who, abi::SYS_IPC_RECV, [lent, REF, 0, 0, 0, 0])
    });
    let callers = Callers::new(c, calls);
    callers.run(0);
    callers.run(1);
    assert_eq!(callers.results(), [None, None]);
    (callers, ch)
}

/// The receiver a message woke is killed before it runs: the message goes
/// to the next one.
#[test]
fn a_killed_receiver_leaves_its_turn_to_the_next() {
    let _serial = KILL_QUEUE_LOCK.lock();
    let c = setup_with(8);
    let (callers, ch) = two_parked(&c);
    let mut woken = [ReadyQueue::new(0)];
    assert_eq!(call_on(&c, &mut woken[0], (c.task, c.pid), abi::SYS_IPC_TRY_SEND, [ch, OWN, 7, 0, 0, 0]), 0);
    let doomed = callers.calls[0].0.0;
    c.env.reg.update_task(doomed, |rec| rec.task.kill_pending = true).unwrap();
    drop(c.env.nt.reap_any(&c.env.reg, doomed, c.env.me, &mut woken[0]).unwrap());
    callers.settle(&mut woken);
    assert_eq!(callers.results(), [None, Some(7)], "the message has no reader, a reader sleeps");
}

/// The one a message woke has lost its cap to the channel meanwhile.
#[test]
fn a_receiver_that_lost_its_cap_leaves_its_turn_to_the_next() {
    let c = setup_with(8);
    let (callers, ch) = two_parked(&c);
    let mut woken = [ReadyQueue::new(0)];
    assert_eq!(call_on(&c, &mut woken[0], (c.task, c.pid), abi::SYS_IPC_TRY_SEND, [ch, OWN, 7, 0, 0, 0]), 0);
    let lent = callers.calls[0].1.lock().unwrap().frame.args[0];
    ok(&c, abi::SYS_CAP_DESTROY, [lent, 0, 0, 0, 0, 0]);
    callers.settle(&mut woken);
    let [first, second] = callers.results()[..] else { unreachable!() };
    assert_eq!(first.and_then(decode_error), Some(code::CAP_NOT_FOUND));
    assert_eq!(second, Some(7), "the message has no reader, a reader sleeps");
}

/// A message the receiver could not take stays first in line, and another
/// receiver that found the channel empty meanwhile is told.
#[test]
fn a_message_that_was_not_taken_stays_first() {
    let c = setup_with(8);
    let (who, _) = client(&c);
    let ch = ok_as(&c, who, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    let s = ok_as(&c, who, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    ok_as(&c, who, abi::SYS_IPC_TRY_SEND, [ch, OWN, 1, s, OWN, abi::IPC_CAP_COPY]);
    ok_as(&c, who, abi::SYS_IPC_TRY_SEND, [ch, OWN, 2, 0, 0, 0]);
    let refused = call_as(&c, who, abi::SYS_IPC_TRY_RECV, [ch, OWN, 0, 0, 0, 0]);
    assert_eq!(decode_error(refused), Some(code::IPC_HAS_CAPS));
    for value in 1..3 {
        assert_eq!(ok_as(&c, who, abi::SYS_IPC_TRY_RECV, [ch, OWN, CAP_BUF, 8, 0, 0]), value);
    }
}

/// One receiver without room for the cap, one with: the second gets the
/// message, however the two overlap.
#[test]
fn a_message_put_back_wakes_who_missed_it() {
    let c = setup_with(8);
    let (who, _) = client(&c);
    let other = (c.env.spawn_running(who.1, 10), who.1);
    let ch = ok_as(&c, who, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    let s = ok_as(&c, who, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    for round in 0..ROUNDS {
        ok_as(&c, who, abi::SYS_IPC_TRY_SEND, [ch, OWN, 7, s, OWN, abi::IPC_CAP_COPY]);
        let callers = Callers::new(&c, [(other, abi::SYS_IPC_RECV, [ch, OWN, CAP_BUF, 8, 0, 0])]);
        let mut poor = [ReadyQueue::new(0)];
        both(
            || callers.run(0),
            || {
                call_on(&c, &mut poor[0], who, abi::SYS_IPC_TRY_RECV, [ch, OWN, 0, 0, 0, 0]);
            },
        );
        callers.settle(&mut poor);
        assert_eq!(callers.results(), [Some(7)], "round {round}: a receiver sleeps beside a message");
        let refs: Vec<usize> = c
            .env
            .procs
            .with_process_ref(who.1, |p| p.refs_iter().filter(|r| r.0 == SyncKObj::OBJID).map(|r| r.1).collect())
            .unwrap();
        for index in refs {
            let handle = system_types::capability::encode_object_id(SyncKObj::OBJID, index);
            ok_as(&c, who, abi::SYS_CAP_DESTROY, [handle, 0, 0, 0, 0, 0]);
        }
    }
}

/// A group gets a member between the check of a revoke and its end: the
/// owner keeps the group, and can destroy it once it is empty.
#[test]
fn a_revoke_that_failed_leaves_a_group_that_can_be_destroyed() {
    let c = setup_with(8);
    let (who, space) = client(&c);
    let rights = Rights::WRITE.bits() as usize;
    let mut kept = 0;
    for round in 0..ROUNDS {
        let group = ok(&c, abi::SYS_TASK_GROUP_CREATE, [c.group, OWN, 0, 0, 0, 0]);
        let lent = ok(&c, abi::SYS_CAP_MINT_INTO, [space, OWN, group, OWN, rights, 0]);
        let object = c
            .env
            .procs
            .with_process_ref(c.pid, |p| {
                p.owned_cap(CapId::<TaskGroupKObj>::new(cap_handle_index(group))).unwrap().object_id()
            })
            .unwrap();
        let (mut revoked, mut member) = (0, 0);
        both(
            || member = call_as(&c, who, abi::SYS_AS_CREATE, [lent, REF, 0, 0, 0, 0]),
            || revoked = call_as(&c, (c.task, c.pid), abi::SYS_CAP_REVOKE, [group, 0, 0, 0, 0, 0]),
        );
        if decode_error(member).is_none() {
            // It dies: its place in the group comes back.
            c.env.groups.refund(object, TG_QUOTA_PROCS, 1);
        }
        if decode_error(revoked).is_some() {
            // Refused before anything was taken: the reference is alive.
            let whole = decode_error(call_as(&c, who, abi::SYS_CAP_DESTROY, [lent, 0, 0, 0, 0, 0])).is_none();
            kept += usize::from(!whole);
            let gone = call_as(&c, (c.task, c.pid), abi::SYS_CAP_DESTROY_OWNED, [group, 0, 0, 0, 0, 0]);
            assert_eq!(decode_error(gone), None, "round {round}: an empty group without references stays for ever");
        }
        if kept == 3 {
            return;
        }
    }
}
