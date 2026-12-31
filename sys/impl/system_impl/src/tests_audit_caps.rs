//! Аудит 2026-12-19: права, IPC, процессы, группы. Каждый тест утверждает
//! ПРАВИЛЬНОЕ поведение, поэтому падает, пока ошибка не исправлена.

use alloc::vec::Vec;
use system_types::capability::{encode_object_id, CapabilityData, KernelObjectIndex, Rights};
use system_types::kobject::{AddressSpaceKObj, IOPortKObj, SyncKObj, TaskGroupKObj, TaskKObj};
use system_types::task_group::{TaskGroupTable, TG_QUOTA_MEM, TG_QUOTA_PROCS, TG_QUOTA_TCBS, TG_QUOTA_WORKERS};
use system_types::task::{cap_handle_index, CapId, Process, ProcessId, TaskId};
use system_types::traits::usercopy::UserCopy;
use system_types::traits::vm::MemoryFlags;
use task_manager::ready_queue::ReadyQueue;

use crate::abi::{self, CAP_KIND_OWNED as OWN, CAP_KIND_REF as REF};
use crate::mock::{call, cpu, frame, ok, setup, setup_with, Ctx, MockVm};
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

#[test]
fn failed_context_allocation_returns_the_workers_charge() {
    let c = setup();
    let tcb = ok(&c, abi::SYS_TASK_CREATE, [c.aspace, OWN, 0, 0, 0, 0]);
    let before = usage(&c, c.env.root_group, TG_QUOTA_WORKERS);
    c.env.spawn_state.lock().fail_alloc = true;
    assert!(decode_error(call(&c, abi::SYS_TASK_CTX_CREATE, [tcb, OWN, 128, 0, 0, 0])).is_some());
    assert_eq!(usage(&c, c.env.root_group, TG_QUOTA_WORKERS), before, "заряд WORKERS утёк");
}

/// Один запуск srv-exec: create_context (хендл TCB забыт), start, смерть
/// (шаги kill.rs::teardown_dead_impl), release_child. `drop_tcb` — вариант,
/// где сервер снимает TCB после смерти ребёнка.
fn launch(c: &Ctx, group: usize, drop_tcb: bool) -> Result<(), u32> {
    let step = |n, a| {
        let v = call(c, n, a);
        decode_error(v).map_or(Ok(v), Err)
    };
    let space = step(abi::SYS_AS_CREATE, [group, OWN, 0, 0, 0, 0])?;
    let space_obj = object::<AddressSpaceKObj>(c, space);
    let pid = c.env.spaces.owner_of(space_obj).unwrap();
    let tcb = step(abi::SYS_TASK_CREATE, [space, OWN, 0, 0, 0, 0])?;
    let ctx = step(abi::SYS_TASK_CTX_CREATE, [tcb, OWN, 128, 0, 0, 0])?;
    let ch = step(abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0])?;
    step(abi::SYS_CAP_MINT_INTO, [space, OWN, ch, OWN, Rights::WRITE.bits() as usize, 0])?;
    step(abi::SYS_TASK_CTX_REGS, [ctx, OWN, 0x401_000, 0x7fff_f000, 0, 0])?;
    step(abi::SYS_TASK_START, [ctx, OWN, 0, 0, 0, 0])?;
    // Смерть: ядро.
    let tid = crate::task::unpack_task_id(object::<TaskKObj>(c, ctx)).unwrap();
    drop(c.env.nt.reap_any(&c.env.reg, tid, c.env.me, &mut *c.env.queue.lock()).unwrap());
    task_manager::ReadyQueueOps::forget_task(&mut *c.env.queue.lock(), tid);
    let g = c.env.procs.with_process(pid, |p| (p.tasks_dec(), p.group())).unwrap().1.unwrap();
    c.env.groups.refund(g, TG_QUOTA_WORKERS, 1);
    let gone = c.env.procs.destroy(pid).unwrap();
    c.env.groups.refund(g, TG_QUOTA_PROCS, 1);
    // Записи TCB умершего (kill.rs::retire_dead_tcbs): забытый хендл не
    // должен держать запись и заряд TCBS вечно.
    let mut released = c.env.tcbs.release_owned_by(pid);
    for oid in gone.owned_object_ids::<system_types::kobject::TcbKObj>() {
        if let Ok(record) = c.env.tcbs.release(oid) {
            released.push((oid, record));
        }
    }
    for (oid, record) in released {
        let _object = crate::cap::OBJECT_LOCKS.lock(oid);
        c.env.procs.remove_owned_everywhere::<system_types::kobject::TcbKObj>(oid);
        c.env.procs.remove_refs_everywhere(system_types::kobject::TcbKObj::OBJID, oid);
        if let Some(g) = record.group {
            c.env.groups.refund(g, TG_QUOTA_TCBS, 1);
        }
    }
    c.env.spaces.release_owned_by(pid);
    crate::cap::revoke_refs_of_dead_owner(&c.env.procs, AddressSpaceKObj::OBJID, space_obj);
    for (object_type, _, oid) in gone.refs_snapshot() {
        c.env.procs.release_source_raw(object_type, oid);
    }
    // release_child.
    step(abi::SYS_CAP_REVOKE, [space, 0, 0, 0, 0, 0])?;
    step(abi::SYS_CAP_DESTROY_OWNED, [ctx, 0, 0, 0, 0, 0])?;
    step(abi::SYS_CAP_DESTROY_OWNED, [ch, 0, 0, 0, 0, 0])?;
    if drop_tcb {
        // Ядро уже сняло запись TCB со смертью ребёнка (retire_dead_tcbs)
        // и погасило забытый хендл: поздний destroy сервера — no-op.
        let e = decode_error(call(c, abi::SYS_CAP_DESTROY_OWNED, [tcb, 0, 0, 0, 0, 0]));
        if e.is_some() && e != Some(code::CAP_NOT_FOUND) {
            return Err(e.unwrap());
        }
    }
    Ok(())
}

fn thousand_launches(drop_tcb: bool) {
    let mut c = setup_with(8);
    c.env.tcbs = system_types::tcb::TcbTable::new(1024); // как boot.rs:372
    c.env.procs.with_process(c.pid, |p| p.set_cap_quota(1 << 16)).unwrap();
    let g = c.env.root_group;
    let before = c.env.groups.record_of(g).unwrap().usage;
    let chans = c.env.channels.live();
    let queues = c.env.nt.queues_in_use();
    for i in 0..1100 {
        if let Err(e) = launch(&c, c.group, drop_tcb) {
            panic!("запуск {i} отказан: код {e:#x}, usage {:?}", c.env.groups.record_of(g).unwrap().usage);
        }
    }
    assert_eq!(c.env.channels.live(), chans);
    assert_eq!(c.env.nt.queues_in_use(), queues);
    assert_eq!(c.env.groups.record_of(g).unwrap().usage, before, "заряды группы [MEM,WORKERS,TCBS,PROCS,CHANNELS,GROUPS,..]");
}

#[test]
fn launches_with_the_forgotten_tcb() {
    thousand_launches(false);
}

#[test]
fn launches_with_the_tcb_dropped_after_death() {
    thousand_launches(true);
}

#[test]
fn a_space_that_never_got_a_task_dies_with_its_cap() {
    let c = setup();
    // Шов платформы — как kill::retire_idle_process (мок по умолчанию
    // его не подключает): процесс без задач разбирается при отзыве капа.
    let sc = c.env.syscall().with_process_teardown(|sc, pid, mut gone, _| {
        let _ = sc.spaces.release_owned_by(pid);
        gone.teardown_vm();
        if let Some(g) = gone.group() {
            sc.groups.unwrap().refund(g, TG_QUOTA_PROCS, 1);
        }
    });
    let ctx = c.env.ctx(c.task, c.pid);
    for i in 0..20 {
        let v = call(&c, abi::SYS_AS_CREATE, [c.group, OWN, 0, 0, 0, 0]);
        assert_eq!(decode_error(v), None, "AS_CREATE №{i}, PROCS={}", usage(&c, c.env.root_group, TG_QUOTA_PROCS));
        let mut queue = c.env.queue.lock();
        sc.cap_revoke(&ctx, &[v, 0, 0, 0, 0, 0], &mut *queue).unwrap();
    }
}

#[test]
fn lowering_a_priority_takes_effect() {
    let c = setup();
    let tcb = ok(&c, abi::SYS_TASK_CREATE, [c.aspace, OWN, 0, 0, 0, 0]);
    let t = ok(&c, abi::SYS_TASK_CTX_CREATE, [tcb, OWN, 100, 0, 0, 0]);
    ok(&c, abi::SYS_TASK_SET_PRIO, [t, OWN, 130, 0, 0, 0]);
    let tid = crate::task::unpack_task_id(object::<TaskKObj>(&c, t)).unwrap();
    let mut got = (0, 0);
    c.env.reg.update_task(tid, |r| got = (r.prio, r.base_prio)).unwrap();
    assert_eq!(got, (130, 130), "(эффективный, базовый)");
}

const HOLE: usize = 1 << 47;

#[test]
fn a_non_canonical_entry_is_refused_by_ctx_regs() {
    let c = setup();
    let tcb = ok(&c, abi::SYS_TASK_CREATE, [c.aspace, OWN, 0, 0, 0, 0]);
    let t = ok(&c, abi::SYS_TASK_CTX_CREATE, [tcb, OWN, 128, 0, 0, 0]);
    let v = call(&c, abi::SYS_TASK_CTX_REGS, [t, OWN, HOLE, 0x7fff_f000, 0, 0]);
    assert_eq!(decode_error(v), Some(code::BAD_ARGUMENT), "entry {HOLE:#x} принят: iretq в CPL0 даст #GP");
}

#[test]
fn a_non_canonical_entry_is_refused_by_upcall_register() {
    let c = setup();
    let v = call(&c, abi::SYS_IPC_UPCALL_REGISTER, [HOLE, 0xffff_8000_0000_1000, 0, 0, 0, 0]);
    assert_eq!(decode_error(v), Some(code::BAD_ARGUMENT), "entry {HOLE:#x}, rsp ядра приняты: sysretq даст #GP в CPL0 на этом rsp");
}

#[test]
fn a_non_canonical_rip_is_refused_by_resume() {
    let c = setup();
    let tcb = ok(&c, abi::SYS_TASK_CREATE, [c.aspace, OWN, 0, 0, 0, 0]);
    let t = ok(&c, abi::SYS_TASK_CTX_CREATE, [tcb, OWN, 128, 0, 0, 0]);
    let tid = crate::task::unpack_task_id(object::<TaskKObj>(&c, t)).unwrap();
    c.env
        .reg
        .update_task(tid, |r| r.task.state = system_types::task::TaskState::Faulted { vector: 14, errcode: 0 })
        .unwrap();
    let v = call(&c, abi::SYS_TASK_RESUME, [t, OWN, abi::RESUME_SET_RIP, HOLE, 0, 0]);
    assert_eq!(decode_error(v), Some(code::BAD_ARGUMENT), "rip {HOLE:#x} принят");
}

#[test]
fn revoke_of_a_tcb_returns_its_charge() {
    let c = setup();
    let tcb = ok(&c, abi::SYS_TASK_CREATE, [c.aspace, OWN, 0, 0, 0, 0]);
    ok(&c, abi::SYS_CAP_REVOKE, [tcb, 0, 0, 0, 0, 0]);
    assert_eq!(usage(&c, c.env.root_group, TG_QUOTA_TCBS), 0, "заряд TCBS остался после CAP_REVOKE");
}

fn sync_send<T: Sync>(_: &T) {}

/// Сервер кладёт последний ответ и канал закрывается; получатель обязан
/// дочитать остаток (контракт graceful close), а не увидеть Closed.
#[test]
fn a_message_sent_before_close_is_never_lost() {
    let c = setup_with(8);
    sync_send(&c.env);
    let uc = Uc::default();
    let peer = (c.env.spawn_running(c.pid, 10), c.pid);
    let mut lost = 0;
    let mut seen = None;
    for _ in 0..100_000 {
        let ch = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
        let gate = std::sync::Barrier::new(2);
        let got = std::thread::scope(|s| {
            s.spawn(|| {
                gate.wait();
                assert_eq!(call_as(&c, &uc, peer, abi::SYS_IPC_TRY_SEND, [ch, OWN, 7, 0, 0, 0]), 0);
                call_as(&c, &uc, peer, abi::SYS_IPC_CHANNEL_CLOSE, [ch, OWN, 0, 0, 0, 0]);
            });
            gate.wait();
            loop {
                let v = call_as(&c, &uc, (c.task, c.pid), abi::SYS_IPC_TRY_RECV, [ch, OWN, 0, 0, 0, 0]);
                if decode_error(v) != Some(code::IPC_WOULD_BLOCK) {
                    break v;
                }
            }
        });
        lost += usize::from(got != 7);
        seen = decode_error(got);
        ok(&c, abi::SYS_CAP_REVOKE, [ch, 0, 0, 0, 0, 0]);
        if lost != 0 {
            break;
        }
    }
    assert_eq!(lost, 0, "сообщение осталось в кольце, код получателя {seen:?} (IPC_CLOSED={})", code::IPC_CLOSED);
}

/// Приёмник без буфера капов против CAP_REVOKE канала: кап в полёте обязан
/// быть списан с владельца ровно один раз.
#[test]
fn push_back_against_revoke_releases_the_carried_cap() {
    let c = setup_with(8);
    let uc = Uc::default();
    let peer = (c.env.spawn_running(c.pid, 10), c.pid);
    let s = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    let refs = || {
        c.env
            .procs
            .with_process_ref(c.pid, |p| p.owned_cap(CapId::<SyncKObj>::new(cap_handle_index(s))).unwrap().reference_count())
            .unwrap()
    };
    for i in 0..100_000 {
        let ch = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
        ok(&c, abi::SYS_IPC_TRY_SEND, [ch, OWN, 7, s, OWN, abi::IPC_CAP_COPY]);
        let gate = std::sync::Barrier::new(2);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                gate.wait();
                while decode_error(call_as(&c, &uc, peer, abi::SYS_IPC_TRY_RECV, [ch, OWN, 0, 0, 0, 0]))
                    == Some(code::IPC_HAS_CAPS)
                {}
            });
            gate.wait();
            call_as(&c, &uc, (c.task, c.pid), abi::SYS_CAP_REVOKE, [ch, 0, 0, 0, 0, 0]);
        });
        assert_eq!(refs(), 1, "итерация {i}: ссылка в полёте потеряна без декремента");
    }
}
