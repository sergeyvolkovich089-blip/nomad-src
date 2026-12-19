//! Аудит 2026-12-19: права, IPC, процессы, группы. Каждый тест утверждает
//! ПРАВИЛЬНОЕ поведение, поэтому падает, пока ошибка не исправлена.

use alloc::vec::Vec;
use system_types::capability::{encode_object_id, CapabilityData, KernelObjectIndex, Rights};
use system_types::kobject::{AddressSpaceKObj, IOPortKObj, TaskGroupKObj, TaskKObj};
use system_types::task_group::{TaskGroupTable, TG_QUOTA_MEM};
use system_types::task::{cap_handle_index, CapId, Process, ProcessId, TaskId};
use system_types::traits::usercopy::UserCopy;
use system_types::traits::vm::MemoryFlags;
use task_manager::ready_queue::ReadyQueue;

use crate::abi::{self, CAP_KIND_OWNED as OWN, CAP_KIND_REF as REF};
use crate::mock::{call, cpu, frame, ok, setup_with, Ctx, MockVm};
use crate::syserr::{code, decode_error};

#[derive(Default)]
struct Uc(ksync::Mutex<Vec<u8>>);
impl UserCopy for Uc {
    fn copy_from_user(&self, _: usize, _: &mut [u8]) -> bool {
        true
    }
    fn copy_to_user(&self, _: usize, src: &[u8]) -> bool {
        *self.0.lock() = src.to_vec();
        true
    }
}

fn call_as(c: &Ctx, uc: &Uc, who: (TaskId, ProcessId), n: usize, a: [usize; 6]) -> usize {
    let sc = c.env.syscall().with_usercopy(uc).with_port_io(&PORTS);
    let mut f = frame(n, a);
    // Своя очередь: в ядре очереди per-CPU и сисколлы двух CPU не сериализуют.
    let _ = sc.dispatch(&c.env.ctx(who.0, who.1), &mut f, &mut ReadyQueue::new(0));
    f.result
}

fn object<O: KernelObjectIndex>(c: &Ctx, h: usize) -> usize {
    c.env
        .procs
        .with_process_ref(c.pid, |p| p.owned_cap(CapId::<O>::new(cap_handle_index(h))).unwrap().object_id())
        .unwrap()
}

fn usage(c: &Ctx, g: usize, kind: usize) -> u64 {
    c.env.groups.record_of(g).unwrap().usage[kind]
}

#[derive(Default)]
struct Ports(core::sync::atomic::AtomicUsize);
impl system_types::traits::ioport::PortIo for Ports {
    fn in8(&self, _: u16) -> u8 { 0 }
    fn in16(&self, _: u16) -> u16 { 0 }
    fn in32(&self, _: u16) -> u32 { 0 }
    fn out8(&self, p: u16, _: u8) { self.0.store(p as usize, core::sync::atomic::Ordering::Relaxed) }
    fn out16(&self, _: u16, _: u16) {}
    fn out32(&self, _: u16, _: u32) {}
}
static PORTS: Ports = Ports(core::sync::atomic::AtomicUsize::new(0));

/// Держатель ссылки прячет её в СВОЙ канал, владелец отзывает объект,
/// держатель достаёт ссылку назад и ПОЛЬЗУЕТСЯ ею: `(номер, args)`, хендл
/// встаёт в args[0]. Возврат: код отказа (`None` — операция удалась).
fn hide_revoke_use(c: &Ctx, owned: usize, rights: Rights, number: usize, mut args: [usize; 6]) -> Option<u32> {
    let uc = Uc::default();
    let (vm, st) = MockVm::new(0);
    st.lock().entries.push((0x20_0000, 0x1000, 0x9000_0000, MemoryFlags::empty()));
    let pid = c.env.procs.create(Process::with_vm(vm)).unwrap();
    let space = c.env.register_aspace(pid);
    let space = c
        .env
        .procs
        .with_process(c.pid, |p| p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(space)).unwrap().handle())
        .unwrap();
    let evil = (c.env.spawn_running(pid, 10), pid);
    let r = ok(c, abi::SYS_CAP_MINT_INTO, [space, OWN, owned, OWN, rights.union(Rights::TRANSFER).bits() as usize, 0]);
    let ch = call_as(c, &uc, evil, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    assert_eq!(decode_error(ch), None);
    assert_eq!(call_as(c, &uc, evil, abi::SYS_IPC_TRY_SEND, [ch, OWN, 1, r, REF, 0]), 0);
    ok(c, abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]);
    let got = call_as(c, &uc, evil, abi::SYS_IPC_TRY_RECV, [ch, OWN, 0x20_0000, 8, 0, 0]);
    if decode_error(got).is_some() {
        return decode_error(got);
    }
    let buf = uc.0.lock().clone();
    if buf.len() < 16 {
        // Отзыв достал ссылку в полёте: держателю нечего использовать
        // (слово без капов буфера хендлов не пишет).
        return Some(code::CAP_NOT_FOUND);
    }
    let h = usize::from_le_bytes(buf[8..16].try_into().unwrap());
    args[0] = h;
    decode_error(call_as(c, &uc, evil, number, args))
}

#[test]
fn revoke_reaches_a_port_reference_hidden_in_a_channel() {
    let c = setup_with(8);
    let ports = encode_object_id(IOPortKObj::OBJID, (8 << 16) | 0x3f8);
    let owned = c
        .env
        .procs
        .with_process(c.pid, |p| p.insert_owned::<IOPortKObj>(CapabilityData::new(ports)).unwrap().handle())
        .unwrap();
    let e = hide_revoke_use(&c, owned, Rights::WRITE, abi::SYS_IOPORT_WRITE8, [0, REF, 0, 0x41, 0, 0]);
    let port = PORTS.0.load(core::sync::atomic::Ordering::Relaxed);
    assert!(e.is_some() && port == 0, "после CAP_REVOKE запись в порт {port:#x} прошла, код {e:?}");
}

#[test]
fn revoke_reaches_a_space_reference_hidden_in_a_channel() {
    let c = setup_with(8);
    let victim = ok(&c, abi::SYS_AS_CREATE, [c.group, OWN, 0, 0, 0, 0]);
    let e = hide_revoke_use(&c, victim, Rights::MAP, abi::SYS_TASK_CREATE, [0, REF, 0, 0, 0, 0]);
    assert!(e.is_some(), "после CAP_REVOKE бывший держатель завёл программу в чужом живом AS");
}

/// Кап задачи, проехавший через канал: тип хендла у получателя.
#[test]
fn a_task_cap_sent_through_a_channel_stays_a_task_cap() {
    let c = setup_with(8);
    let uc = Uc::default();
    c.vm.lock().entries.push((0x20_0000, 0x1000, 0x9000_0000, MemoryFlags::empty()));
    let tcb = ok(&c, abi::SYS_TASK_CREATE, [c.aspace, OWN, 0, 0, 0, 0]);
    let task = ok(&c, abi::SYS_TASK_CTX_CREATE, [tcb, OWN, 128, 0, 0, 0]);
    let tid_obj = object::<TaskKObj>(&c, task);
    let r = ok(&c, abi::SYS_CAP_MINT, [task, OWN, Rights::WRITE.union(Rights::TRANSFER).bits() as usize, 0, 0, 0]);
    let ch = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    ok(&c, abi::SYS_IPC_TRY_SEND, [ch, OWN, 1, r, REF, 0]);
    let me = (c.task, c.pid);
    assert_eq!(call_as(&c, &uc, me, abi::SYS_IPC_TRY_RECV, [ch, OWN, 0x20_0000, 8, 0, 0]), 1);
    let h = usize::from_le_bytes(uc.0.lock()[8..16].try_into().unwrap());
    let s = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    let bind = decode_error(call(&c, abi::SYS_IRQ_BIND, [h, REF, s, OWN, 1, 0]));
    assert_eq!(
        system_types::task::cap_handle_type(h),
        TaskKObj::OBJID,
        "object id задачи {tid_obj:#x}; IRQ_BIND этим хендлом: {bind:?}"
    );
}

/// Ссылка на задачу у умершего процесса: счётчик владельца обязан упасть
/// (`release_dead_refs` передаёт тип из снимка ссылок).
#[test]
fn a_dead_holder_releases_its_task_reference() {
    let c = setup_with(8);
    let tcb = ok(&c, abi::SYS_TASK_CREATE, [c.aspace, OWN, 0, 0, 0, 0]);
    let task = ok(&c, abi::SYS_TASK_CTX_CREATE, [tcb, OWN, 128, 0, 0, 0]);
    let obj = object::<TaskKObj>(&c, task);
    ok(&c, abi::SYS_CAP_MINT, [task, OWN, Rights::READ.bits() as usize, 0, 0, 0]);
    let freed = crate::retire::release_ref(
        &c.env.procs, &c.env.reg, &c.env.nt, &c.env.channels, TaskKObj::OBJID, obj, cpu(0), &mut ReadyQueue::new(0),
    );
    assert!(freed, "владелец не найден: счётчик ссылок на задачу остаётся завышен");
}

#[test]
fn revoke_of_a_group_with_members_does_not_orphan_it() {
    let c = setup_with(8);
    let g = ok(&c, abi::SYS_TASK_GROUP_CREATE, [c.group, OWN, 0, 0, 0, 0]);
    let obj = object::<TaskGroupKObj>(&c, g);
    ok(&c, abi::SYS_AS_CREATE, [g, OWN, 0, 0, 0, 0]);
    let revoked = call(&c, abi::SYS_CAP_REVOKE, [g, 0, 0, 0, 0, 0]);
    let cap_left = decode_error(call(&c, abi::SYS_CAP_RIGHTS, [g, OWN, 0, 0, 0, 0])).is_none();
    assert!(
        c.env.groups.record_of(obj).is_none() || cap_left,
        "REVOKE ответил {revoked}, запись группы жива, а капа на неё больше ни у кого нет"
    );
}

#[test]
fn a_released_group_does_not_leave_its_charges_on_the_parent() {
    let t = TaskGroupTable::new(4);
    let root = t.create(None).unwrap();
    let child = t.create(Some(root)).unwrap();
    t.charge(child, TG_QUOTA_MEM, 5).unwrap(); // кадры, пережившие процесс (MAP_PIN)
    let released = t.release(child).is_ok();
    t.refund(child, TG_QUOTA_MEM, 5); // release_orphan позже
    assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_MEM], 0, "release={released}: родитель заряжен навсегда");
}
