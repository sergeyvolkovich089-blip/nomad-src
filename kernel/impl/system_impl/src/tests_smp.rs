//! Races between CPUs (2026-12-24): revoke, kill and IPC against each
//! other. Every test states the rule that must hold after both sides are
//! done, whatever the order they ran in; the threaded ones repeat until
//! the window has been hit.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Barrier;

use system_types::capability::{CapabilityData, KernelObjectIndex, Rights};
use system_types::kobject::{AddressSpaceKObj, SyncKObj, TaskKObj};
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
        if let Ok(dead) = c.env.nt.reap_any(&c.env.reg, tid) {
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
            let owned: alloc::vec::Vec<_> = p.owned_object_ids_iter::<AddressSpaceKObj>().collect();
            for object in owned {
                p.remove_owned_by_object::<AddressSpaceKObj>(object);
            }
        }).unwrap();
        for (object, _) in c.env.tcbs.drain_owned_by(child) {
            c.env.procs.remove_owned_everywhere::<system_types::kobject::TcbKObj>(object);
        }
        c.env.spaces.release(object).unwrap();
        let contexts: alloc::vec::Vec<_> = c.env.procs.with_process_ref(child, |p| p.owned_object_ids_iter::<TaskKObj>().collect()).unwrap();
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
