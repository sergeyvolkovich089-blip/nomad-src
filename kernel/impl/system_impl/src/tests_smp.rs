//! Races between CPUs (2026-12-24): revoke, kill and IPC against each
//! other. Every test states the rule that must hold after both sides are
//! done, whatever the order they ran in; the threaded ones repeat until
//! the window has been hit.

use std::sync::Barrier;

use system_types::capability::{CapabilityData, KernelObjectIndex, Rights};
use system_types::kobject::{AddressSpaceKObj, SyncKObj};
use system_types::task::{cap_handle_index, CapId, Process, ProcessId, TaskId};
use system_types::traits::usercopy::UserCopy;
use system_types::traits::vm::MemoryFlags;
use task_manager::ready_queue::ReadyQueue;

use crate::abi::{self, CAP_KIND_OWNED as OWN, CAP_KIND_REF as REF};
use crate::mock::{frame, ok, setup_with, Ctx, MockVm};
use crate::syserr::decode_error;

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
