//! Тесты шага 24: супервизия (kill/fault/resume/bind), хендлы-в-сообщении,
//! MEM_PROTECT, дешёвая группа (yield/prio/group-kill/recall/CAP_INFO/
//! IRQ_UNBIND/ACK) и bootstrap-канал.
//!
//! Модель исполнения повторяет диспетчер ядра: блокирующие пути
//! переисполняются тем же кадром (рестарт-протокол), safe-point-флаги
//! читает «диспетчер» теста там же, где настоящий (take_ipc_turn).

use alloc::vec::Vec;

use system_types::capability::{CapabilityData, KernelObjectIndex, Rights, TypeRights as _};
use system_types::channel::IPC_MAX_MSG_CAPS;
use system_types::kobject::{ChannelKObj, SyncKObj, TaskGroupKObj, TaskKObj};
use system_types::task::{
    ExitBinding, NotifyTarget, TaskState, WaitQueueId, TASK_DEATH_EXIT, TASK_DEATH_FAULT, TASK_DEATH_KILL,
};
use system_types::task_group::TG_QUOTA_PROCS;
use system_types::traits::irq::{IrqHandler as _, IrqId, IrqResult};
use system_types::traits::arch::TaskFrame as _;
use system_types::traits::usercopy::UserCopy;
use system_types::traits::vm::MemoryFlags;
use system_types::userptr::{UserSlice, Write as UserWrite};

use task_manager::registry::{SH_READY, SH_RUNNING};

use crate::abi;
use crate::dispatch::SyscallFlow;
use crate::mock::{call, cpu, frame, ok, setup, setup_with, Ctx, MockArch};
use crate::syserr::{code, decode_error, IpcError, SysError, TaskError};

// ---------- Обвязка: usercopy-мок и прогон с ним ----------

/// UserCopy-мок, пишущий в собственный журнал: тесты читают слова прямо.
#[derive(Default)]
struct MemUserCopy {
    writes: ksync::Mutex<Vec<(usize, Vec<u8>)>>,
}

impl UserCopy for MemUserCopy {
    fn copy_from_user(&self, _va: usize, _dst: &mut [u8]) -> bool {
        true
    }

    fn copy_to_user(&self, va: usize, src: &[u8]) -> bool {
        self.writes.lock().push((va, src.to_vec()));
        true
    }
}

/// Прогон одного сисколла с usercopy-швом.
fn call_uc(c: &Ctx, uc: &MemUserCopy, number: usize, args: [usize; 6]) -> usize {
    let sc = c.env.syscall().with_boot(&[]).with_usercopy(uc);
    let ctx = c.env.ctx(c.task, c.pid);
    let mut f = frame(number, args);
    assert_eq!(
        sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
        SyscallFlow::Returned
    );
    f.result
}

/// Прогон одного сисколла с usercopy-швом от имени указанной задачи.
fn call_uc_as(
    c: &Ctx,
    uc: &MemUserCopy,
    task: system_types::task::TaskId,
    proc: system_types::task::ProcessId,
    number: usize,
    args: [usize; 6],
) -> usize {
    let sc = c.env.syscall().with_boot(&[]).with_usercopy(uc);
    let ctx = c.env.ctx(task, proc);
    let mut f = frame(number, args);
    assert_eq!(
        sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
        SyscallFlow::Returned
    );
    f.result
}

/// Блокирующий прогон с usercopy-швом (исход — SyscallFlow).
fn flow_uc(
    c: &Ctx,
    uc: &MemUserCopy,
    task: system_types::task::TaskId,
    proc: system_types::task::ProcessId,
    number: usize,
    args: [usize; 6],
) -> SyscallFlow {
    let sc = c.env.syscall().with_boot(&[]).with_usercopy(uc);
    let ctx = c.env.ctx(task, proc);
    let mut f = frame(number, args);
    sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock())
}

/// u64-слово i из последней записи мока usercopy.
fn user_words(uc: &MemUserCopy, i: usize) -> u64 {
    let writes = uc.writes.lock();
    let (_, bytes) = writes.last().expect("была запись в user-память");
    let mut b = [0u8; 8];
    b.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
    u64::from_le_bytes(b)
}

/// Страница user-буферов в AS вызывающего (мок-таблицы: запись напрямую).
fn map_user_page(c: &Ctx, va: usize, len: usize) {
    c.vm
        .lock()
        .entries
        .push((va, len, 0x9000_0000, MemoryFlags::empty()));
}

// ---------- Хелперы объектов ----------

/// Object id владельческого капа по хендлу.
fn object_of<O: KernelObjectIndex>(c: &Ctx, handle: usize) -> usize {
    let id = system_types::task::CapId::<O>::new(system_types::task::cap_handle_index(handle));
    c.env
        .procs
        .with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().object_id())
        .unwrap()
}

/// TaskId жертвы по хендлу её капа.
fn tid_of(c: &Ctx, handle: usize) -> system_types::task::TaskId {
    crate::task::unpack_task_id(object_of::<TaskKObj>(&c, handle)).unwrap()
}

/// WaitQueueId хендла сна.
fn qid_of(c: &Ctx, handle: usize) -> WaitQueueId {
    let object = object_of::<SyncKObj>(&c, handle);
    WaitQueueId(system_types::capability::decode_object_index(object))
}

const ENTRY: usize = 0x401_000;
const STACK: usize = 0x7fff_f000;

/// Конвейер жертвы: TCB → контекст → регистры (+`start`: Ready).
fn spawn_victim_ext(c: &Ctx, aspace: usize, prio: usize, start: bool) -> usize {
    let tcb = ok(c, abi::SYS_TASK_CREATE, [aspace, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
    let ctx = ok(
        c,
        abi::SYS_TASK_CTX_CREATE,
        [tcb, abi::CAP_KIND_OWNED, prio, 0, 0, 0],
    );
    ok(
        c,
        abi::SYS_TASK_CTX_REGS,
        [ctx, abi::CAP_KIND_OWNED, ENTRY, STACK, 0, 0],
    );
    if start {
        ok(c, abi::SYS_TASK_START, [ctx, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
    }
    ctx
}

/// Запущенная жертва (Ready) в AS вызывающего.
fn spawn_victim(c: &Ctx, prio: usize) -> usize {
    spawn_victim_ext(&c, c.aspace, prio, true)
}

/// Парковка задачи на очереди (модель IPC_RECV/SLEEP_WAIT диспетчера).
fn park_on(c: &Ctx, task: system_types::task::TaskId, qid: WaitQueueId) {
    c.env
        .nt
        .wait(&c.env.reg, qid, c.env.me, task)
        .expect("парковка живой задачи");
}

/// REF-кап SyncKObj с TRANSFER|MINT; возвращает (owned, ref) хендлы.
fn seed_sync_ref(c: &Ctx) -> (usize, usize) {
    let owned = ok(c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    let r = ok(
        c,
        abi::SYS_CAP_MINT,
        [
            owned,
            abi::CAP_KIND_OWNED,
            Rights::WAIT.union(Rights::TRANSFER).bits() as usize,
            0,
            0,
            0,
        ],
    );
    (owned, r)
}

/// Счётчик держателей владельческой записи SyncKObj.
fn owned_refcount(c: &Ctx, owned_handle: usize) -> usize {
    let id = system_types::task::CapId::<SyncKObj>::new(system_types::task::cap_handle_index(
        owned_handle,
    ));
    c.env
        .procs
        .with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().reference_count())
        .unwrap()
}

/// Жива ли REF-запись хендла в таблице вызывающего.
fn ref_alive(c: &Ctx, handle: usize) -> bool {
    let id = system_types::task::CapId::<SyncKObj>::new(system_types::task::cap_handle_index(
        handle,
    ));
    c.env
        .procs
        .with_process_ref(c.pid, |p| p.ref_cap(id).is_some())
        .unwrap()
}

// ---------- TASK_KILL ----------

// ---------- Сериализация kill-очереди ----------
//
// `kill_flow::take_all` — ГЛОБАЛЬНАЯ очередь: параллельные тесты
// вытесняют приговоры друг друга (окно между kill и take_all). Лок
// ниже сериализует все тесты, которые читают очередь, — их немного,
// пул тестов параллельности не замечает.
pub(crate) static KILL_QUEUE_LOCK: ksync::Mutex<()> = ksync::Mutex::new(());

#[test]
fn task_kill_marks_and_queues_non_running_victim() {
    let _kill_guard = KILL_QUEUE_LOCK.lock();
    let c = setup();
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    // SCHED-право обязательно.
    let no_sched = ok(
        &c,
        abi::SYS_CAP_MINT,
        [victim, abi::CAP_KIND_OWNED, Rights::READ.bits() as usize, 0, 0, 0],
    );
    assert_eq!(
        decode_error(call(&c, abi::SYS_TASK_KILL, [no_sched, abi::CAP_KIND_REF, 0, 0, 0, 0])),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
    // Приговор: флаг + слово смерти + kill-очередь.
    assert_eq!(ok(&c, abi::SYS_TASK_KILL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    let (mut flag, mut word) = (false, 0);
    c.env
        .reg
        .update_task(tid, |rec| {
            flag = rec.task.kill_pending;
            word = rec.task.death_word;
        })
        .unwrap();
    assert!(flag, "жертва приговорена");
    assert_eq!(word, TASK_DEATH_KILL);
    let drained = crate::kill_flow::take_all();
    assert!(
        drained.contains(&(tid, TASK_DEATH_KILL)),
        "казнь жертвы в kill-очереди"
    );
    // Повторный приговор идемпотентен (вторая записи для жертвы нет).
    assert_eq!(ok(&c, abi::SYS_TASK_KILL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert!(
        !crate::kill_flow::take_all().iter().any(|(t, _)| *t == tid),
        "дублей приговора нет"
    );
    // Старт приговорённого Init-контекста — отказ.
    let fresh = spawn_victim_ext(&c, c.aspace, 60, false);
    assert_eq!(ok(&c, abi::SYS_TASK_KILL, [fresh, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert_eq!(
        decode_error(call(&c, abi::SYS_TASK_START, [fresh, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
        Some(code::TASK_KILL_PENDING)
    );
}

#[test]
fn task_kill_of_running_victim_defers_to_safe_point() {
    let _kill_guard = KILL_QUEUE_LOCK.lock();
    let c = setup();
    // Кап на СЕБЯ: вызыватель Running — путь безопасной точки (как exit).
    let cap = c
        .env
        .procs
        .with_process(c.pid, |p| {
            p.insert_owned::<TaskKObj>(CapabilityData::new(crate::task::pack_task_id(c.task)))
                .unwrap()
                .handle()
        })
        .unwrap();
    assert_eq!(ok(&c, abi::SYS_TASK_KILL, [cap, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert!(
        !crate::kill_flow::take_all().iter().any(|(t, _)| *t == c.task),
        "Running-жертва НЕ в очереди: её убьёт собственная безопасная точка"
    );
    let mut flag = false;
    c.env
        .reg
        .update_task(c.task, |rec| flag = rec.task.kill_pending)
        .unwrap();
    assert!(flag, "казнь отложена до безопасной точки");
}

#[test]
fn task_kill_of_blocked_victim_is_reapable_cross_core() {
    let _kill_guard = KILL_QUEUE_LOCK.lock();
    let c = setup_with(8);
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    // Выбор из очереди диспетчером: Ready → Running (иначе парковке BadState).
    assert_eq!(c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap().id, tid);
    // Жертва блокируется (модель парковки IPC_RECV).
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    park_on(&c, tid, qid_of(&c, h));
    assert!(c.env.reg.blocked_queue(tid).is_some());
    // Приговор → очередь → казнь через reap_any (путь drain_pending).
    assert_eq!(ok(&c, abi::SYS_TASK_KILL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    let pending = crate::kill_flow::take_all();
    assert!(pending.iter().any(|(t, _)| *t == tid), "казнь жертвы в очереди");
    // Кросс-ядерная казнь: запись припаркована, но reap_any отцепляет.
    let boxed = c.env.nt.reap_any(&c.env.reg, tid, c.env.me, &mut *c.env.queue.lock()).expect("казнь Blocked-жертвы");
    assert!(matches!(boxed.task.state, TaskState::Blocked { .. }));
    assert!(c.env.reg.shadow(tid).is_none(), "запись снята с реестра");
}

/// A victim sentenced while in user mode whose next syscall blocks: no
/// safe point comes after the park, so the sentence must reach it there.
#[test]
fn a_running_victim_that_parks_is_still_killed() {
    let _kill_guard = KILL_QUEUE_LOCK.lock();
    let c = setup_with(8);
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    assert_eq!(c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap().id, tid);
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    assert_eq!(ok(&c, abi::SYS_TASK_KILL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    let sc = c.env.syscall();
    let ctx = c.env.ctx(tid, c.pid);
    let mut f = frame(
        abi::SYS_SLEEP_WAIT,
        [h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0],
    );
    let flow = sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock());
    // Returned: the dispatcher's safe point kills it. Blocked: only the
    // kill queue can, and a second TASK_KILL must not be a no-op.
    assert_eq!(ok(&c, abi::SYS_TASK_KILL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    let queued = crate::kill_flow::take_all().iter().any(|(t, _)| *t == tid);
    let parked = c.env.reg.blocked_queue(tid).is_some();
    assert!(
        flow == SyscallFlow::Returned || queued,
        "sentenced, parked={parked}, not in the kill queue: it lives for ever"
    );
}

// ---------- EXIT_BIND / FAULT_BIND ----------

#[test]
fn exit_and_fault_bind_store_target_by_handle_type() {
    let c = setup_with(8);
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    // SyncKObj → разбудить (WAIT-право цели).
    let sleep_h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    assert_eq!(
        ok(
            &c,
            abi::SYS_TASK_EXIT_BIND,
            [victim, abi::CAP_KIND_OWNED, sleep_h, abi::CAP_KIND_OWNED, 0x77, 0]
        ),
        0
    );
    let mut bound = false;
    let sleep_q = qid_of(&c, sleep_h);
    c.env.reg.update_task(tid, |rec| {
        bound = matches!(rec.task.death_bind, Some(ExitBinding::Sleep(qid, 0x77)) if qid == sleep_q);
    }).unwrap();
    assert!(bound);
    // ChannelKObj → сообщение (READ-право цели).
    let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    let send_only = ok(
        &c,
        abi::SYS_CAP_MINT,
        [chan, abi::CAP_KIND_OWNED, Rights::WRITE.bits() as usize, 0, 0, 0],
    );
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_TASK_EXIT_BIND,
            [victim, abi::CAP_KIND_OWNED, send_only, abi::CAP_KIND_REF, 0, 0]
        )),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
    assert_eq!(
        ok(
            &c,
            abi::SYS_TASK_EXIT_BIND,
            [victim, abi::CAP_KIND_OWNED, chan, abi::CAP_KIND_OWNED, 0x11, 0]
        ),
        0
    );
    let mut bind2 = None;
    c.env.reg.update_task(tid, |rec| bind2 = rec.task.death_bind.take()).unwrap();
    let Some(ExitBinding::Channel(reservation, badge)) = bind2 else {
        panic!("a channel exit binding must reserve delivery space");
    };
    let channel = c.env.channels.get(object_of::<ChannelKObj>(&c, chan)).unwrap();
    let normal = system_types::channel::Message::plain(7, 0);
    channel.try_push(normal).unwrap();
    channel.try_push(normal).unwrap();
    assert_eq!(channel.try_push(normal), Err(normal));
    let delivered = reservation.deliver(TASK_DEATH_EXIT, badge).unwrap();
    assert!(alloc::sync::Arc::ptr_eq(&delivered, &channel));
    channel.close();
    let received = [(); 3].map(|_| channel.pop_or_closed().0.unwrap());
    assert_eq!(received.iter().filter(|msg| **msg == normal).count(), 2);
    assert!(received.contains(&system_types::channel::Message::plain(TASK_DEATH_EXIT, 0x11)));
    assert_eq!(channel.pop_or_closed(), (None, true));
    // FAULT_BIND — то же, другим полем.
    assert_eq!(
        ok(
            &c,
            abi::SYS_TASK_FAULT_BIND,
            [victim, abi::CAP_KIND_OWNED, sleep_h, abi::CAP_KIND_OWNED, 0x5, 0]
        ),
        0
    );
    let mut fbind = None;
    c.env.reg.update_task(tid, |rec| fbind = rec.task.fault_bind).unwrap();
    assert_eq!(fbind, Some(NotifyTarget::Sleep(qid_of(&c, sleep_h), 0x5)));
    // WRITE на капе задачи обязателен; чужой тип цели — отказ.
    let ro = ok(
        &c,
        abi::SYS_CAP_MINT,
        [victim, abi::CAP_KIND_OWNED, Rights::READ.bits() as usize, 0, 0, 0],
    );
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_TASK_EXIT_BIND,
            [ro, abi::CAP_KIND_REF, sleep_h, abi::CAP_KIND_OWNED, 0, 0]
        )),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_TASK_FAULT_BIND,
            [victim, abi::CAP_KIND_OWNED, victim, abi::CAP_KIND_OWNED, 0, 0]
        )),
        Some(code::BAD_CAP_TYPE)
    );
}

#[test]
fn death_word_layout_is_pinned() {
    // Слова смерти EXIT_BIND — замороженный ABI.
    assert_eq!(TASK_DEATH_EXIT | 7, (1usize << 60) | 7);
    assert_eq!(TASK_DEATH_KILL, 1usize << 61);
    assert_eq!(TASK_DEATH_FAULT | 14, (1usize << 62) | 14);
    assert!(TASK_DEATH_EXIT & TASK_DEATH_KILL == 0);
    assert!(TASK_DEATH_EXIT & TASK_DEATH_FAULT == 0);
    assert!(TASK_DEATH_KILL & TASK_DEATH_FAULT == 0);
}

// ---------- Fault как сообщение ----------

/// Остановить задачу как фолт-хук (Running → Faulted + детали + кадр).
fn fault_stop(c: &Ctx, tid: system_types::task::TaskId, vector: u32, errcode: u64, rip: u64, addr: u64) {
    c.env
        .reg
        .update_task(tid, |rec| {
            assert!(matches!(rec.task.state, TaskState::Running));
            rec.task.fault_addr = addr;
            rec.task.fault_rip = rip;
            rec.task.transition_running_to_faulted(vector, errcode);
        })
        .unwrap();
}

#[test]
fn fault_info_reads_details_of_stopped_task() {
    let c = setup();
    let uc = MemUserCopy::default();
    const BUF: usize = 0x6000_0000;
    map_user_page(&c, BUF, 0x1000);
    let victim = spawn_victim(&c, 50);
    // Запущенная жертва → выбор из очереди → Running (как диспетчер).
    let tid = tid_of(&c, victim);
    c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
    fault_stop(&c, tid, 14, 0x6, 0x401_234, 0x5000_0040);
    // Двухфазный запрос размера.
    assert_eq!(
        ok(&c, abi::SYS_TASK_FAULT_INFO, [victim, abi::CAP_KIND_OWNED, BUF, 0, 0, 0]),
        abi::INFO_BUF_BYTES
    );
    assert_eq!(
        call_uc(&c, &uc, abi::SYS_TASK_FAULT_INFO, [victim, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]),
        32
    );
    assert_eq!(user_words(&uc, 0), 14, "вектор");
    assert_eq!(user_words(&uc, 1), 0x6, "errcode");
    assert_eq!(user_words(&uc, 2), 0x401_234, "rip");
    assert_eq!(user_words(&uc, 3), 0x5000_0040, "адрес (CR2)");
    // READ-право обязательно.
    let no_read = ok(
        &c,
        abi::SYS_CAP_MINT,
        [victim, abi::CAP_KIND_OWNED, Rights::SCHED.bits() as usize, 0, 0, 0],
    );
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_TASK_FAULT_INFO,
            [no_read, abi::CAP_KIND_REF, BUF, 32, 0, 0]
        )),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
    // Не-остановленная задача — честный отказ.
    let live = spawn_victim(&c, 60);
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_TASK_FAULT_INFO,
            [live, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]
        )),
        Some(code::TASK_NOT_FAULTED)
    );
}

#[test]
fn task_resume_set_rip_and_kill_close_the_fault_cycle() {
    let _kill_guard = KILL_QUEUE_LOCK.lock();
    let c = setup_with(8);
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
    fault_stop(&c, tid, 14, 0x6, 0x401_234, 0x5000_0040);
    // Неизвестное действие.
    assert_eq!(
        decode_error(call(&c, abi::SYS_TASK_RESUME, [victim, abi::CAP_KIND_OWNED, 9, 0, 0, 0])),
        Some(code::TASK_BAD_ACTION)
    );
    // Неканонический rip: iretq дал бы #GP в CPL0.
    for rip in [0, 1 << 47, usize::MAX] {
        assert_eq!(
            decode_error(call(
                &c,
                abi::SYS_TASK_RESUME,
                [victim, abi::CAP_KIND_OWNED, abi::RESUME_SET_RIP, rip, 0, 0]
            )),
            Some(code::BAD_ARGUMENT)
        );
    }
    // SET_RIP: Faulted → Ready, новый rip в кадре (MockCtx: entry).
    const NEW_RIP: usize = 0x402_000;
    assert_eq!(
        ok(
            &c,
            abi::SYS_TASK_RESUME,
            [victim, abi::CAP_KIND_OWNED, abi::RESUME_SET_RIP, NEW_RIP, 0, 0]
        ),
        0
    );
    let mut rip = 0;
    c.env
        .reg
        .update_task(tid, |rec| rip = rec.task.ctx.entry)
        .unwrap();
    assert_eq!(rip, NEW_RIP);
    assert_eq!(c.env.reg.shadow(tid).map(|s| s.state), Some(SH_READY));
    // Полный цикл: выбор возвращает в Running.
    let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
    assert_eq!(popped.id, tid);
    assert_eq!(c.env.reg.shadow(tid).map(|s| s.state), Some(SH_RUNNING));
    // KILL: остановленная снова — приговор через RESUME.
    fault_stop(&c, tid, 6, 0, 0x1000, 0);
    assert_eq!(
        ok(
            &c,
            abi::SYS_TASK_RESUME,
            [victim, abi::CAP_KIND_OWNED, abi::RESUME_KILL, 0, 0, 0]
        ),
        0
    );
    assert!(
        crate::kill_flow::take_all().iter().any(|(t, _)| *t == tid),
        "приговор через RESUME-KILL в очереди"
    );
    // Приговорённая (казнь ещё не дренирована) — KILL_PENDING: старты и
    // возобновления приговорённой запрещены до разбора очереди.
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_TASK_RESUME,
            [victim, abi::CAP_KIND_OWNED, abi::RESUME_CONTINUE, 0, 0, 0]
        )),
        Some(code::TASK_KILL_PENDING)
    );
    // Казнь исполнена (drain диспетчера) — записи больше нет: RESUME
    // отвечает кодом реестра (кап жив, записи нет — гонка отзыва).
    let boxed = c.env.nt.reap_any(&c.env.reg, tid, c.env.me, &mut *c.env.queue.lock()).expect("казнь Faulted-жертвы");
    assert!(matches!(boxed.task.state, TaskState::Faulted { .. }));
}

// ---------- Хендлы в сообщении ----------

#[test]
fn ipc_send_moves_ref_and_receiver_gets_handle() {
    let c = setup_with(8);
    let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [4, 0, 0, 0, 0, 0]);
    let (owned, cap_ref) = seed_sync_ref(&c);
    let before = owned_refcount(&c, owned);
    assert_eq!(
        ok(
            &c,
            abi::SYS_IPC_SEND,
            [chan, abi::CAP_KIND_OWNED, 0x42, cap_ref, abi::CAP_KIND_REF, 0]
        ),
        0
    );
    assert!(!ref_alive(&c, cap_ref), "ссылка покинула таблицу отправителя");
    assert_eq!(owned_refcount(&c, owned), before, "перенос не меняет счётчик");
    // Приём без буфера — HAS_CAPS (сообщение и капы на месте).
    assert_eq!(
        decode_error(call(&c, abi::SYS_IPC_RECV, [chan, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
        Some(code::IPC_HAS_CAPS)
    );
    // Приём с буфером: слово + новый хендл в таблице приёмника.
    const BUF: usize = 0x6000_0000;
    map_user_page(&c, BUF, 0x1000);
    let uc = MemUserCopy::default();
    assert_eq!(
        flow_uc(
            &c,
            &uc,
            c.task,
            c.pid,
            abi::SYS_IPC_RECV,
            [chan, abi::CAP_KIND_OWNED, BUF, 1 + IPC_MAX_MSG_CAPS, 0, 0]
        ),
        SyscallFlow::Returned
    );
    assert_eq!(user_words(&uc, 0), 1, "один хендл в сообщении");
    let new_h = user_words(&uc, 1) as usize;
    assert_eq!(
        system_types::task::cap_handle_type(new_h),
        SyncKObj::OBJID,
        "хендл приёмника — того же типа"
    );
    assert_eq!(
        ok(&c, abi::SYS_CAP_RIGHTS, [new_h, abi::CAP_KIND_REF, 0, 0, 0, 0]),
        Rights::WAIT.union(Rights::TRANSFER).bits() as usize,
        "права переносимого капа сохранены"
    );
    assert_eq!(owned_refcount(&c, owned), before);
    // Кольцо пусто.
    assert_eq!(
        decode_error(call(&c, abi::SYS_IPC_TRY_RECV, [chan, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
        Some(code::IPC_WOULD_BLOCK)
    );
}

#[test]
fn ipc_send_copies_owned_cap_with_refcount() {
    let c = setup_with(8);
    let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [4, 0, 0, 0, 0, 0]);
    let owned = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    let before = owned_refcount(&c, owned);
    // Копия OWNED-капа: счётчик источника +1 в момент отправки.
    assert_eq!(
        ok(
            &c,
            abi::SYS_IPC_SEND,
            [chan, abi::CAP_KIND_OWNED, 7, owned, abi::CAP_KIND_OWNED, abi::IPC_CAP_COPY]
        ),
        0
    );
    assert_eq!(owned_refcount(&c, owned), before + 1);
    // Владелец продолжает держать хендл.
    assert_eq!(
        ok(&c, abi::SYS_CAP_RIGHTS, [owned, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
        SyncKObj::RIGHTS.bits() as usize
    );
    // Приём: копия в таблице приёмника, счётчик стабилен.
    const BUF: usize = 0x6000_0000;
    map_user_page(&c, BUF, 0x1000);
    let uc = MemUserCopy::default();
    assert_eq!(
        flow_uc(
            &c,
            &uc,
            c.task,
            c.pid,
            abi::SYS_IPC_RECV,
            [chan, abi::CAP_KIND_OWNED, BUF, 1 + IPC_MAX_MSG_CAPS, 0, 0]
        ),
        SyscallFlow::Returned
    );
    assert_eq!(user_words(&uc, 0), 1);
    assert_eq!(owned_refcount(&c, owned), before + 1);
}

#[test]
fn ipc_send_validates_cap_flags_and_rights() {
    let c = setup_with(8);
    let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [4, 0, 0, 0, 0, 0]);
    let owned = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    // Неизвестный бит флагов.
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_IPC_TRY_SEND,
            [chan, abi::CAP_KIND_OWNED, 1, owned, abi::CAP_KIND_OWNED, 1 << 3]
        )),
        Some(code::BAD_ARGUMENT)
    );
    // Перенос OWNED — отказ (TRANSFER есть только у ссылок).
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_IPC_TRY_SEND,
            [chan, abi::CAP_KIND_OWNED, 1, owned, abi::CAP_KIND_OWNED, 0]
        )),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
    // Копия REF без MINT — отказ (attenuation).
    let (_, no_mint) = {
        let r = ok(
            &c,
            abi::SYS_CAP_MINT,
            [owned, abi::CAP_KIND_OWNED, Rights::WAIT.bits() as usize, 0, 0, 0],
        );
        (owned, r)
    };
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_IPC_TRY_SEND,
            [chan, abi::CAP_KIND_OWNED, 1, no_mint, abi::CAP_KIND_REF, abi::IPC_CAP_COPY]
        )),
        Some(code::CAP_NOT_FOUND)
    );
    // Мусорный тип хендла капа.
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_IPC_TRY_SEND,
            [chan, abi::CAP_KIND_OWNED, 1, (system_types::kobject::OBJECT_TYPE_COUNT + 5) << 48, abi::CAP_KIND_REF, 0]
        )),
        Some(code::BAD_CAP_HANDLE)
    );
}

#[test]
fn ipc_send_full_ring_rolls_cap_back_to_sender() {
    let c = setup_with(8);
    let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    let (owned, cap_ref) = seed_sync_ref(&c);
    let before = owned_refcount(&c, owned);
    // Занимаем кольцо словами без капов.
    ok(&c, abi::SYS_IPC_TRY_SEND, [chan, abi::CAP_KIND_OWNED, 1, 0, 0, 0]);
    ok(&c, abi::SYS_IPC_TRY_SEND, [chan, abi::CAP_KIND_OWNED, 2, 0, 0, 0]);
    // Полное кольцо: перенос откатывается (кап в таблице, счётчик цел).
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_IPC_TRY_SEND,
            [chan, abi::CAP_KIND_OWNED, 3, cap_ref, abi::CAP_KIND_REF, 0]
        )),
        Some(code::IPC_WOULD_BLOCK)
    );
    assert!(ref_alive(&c, cap_ref), "кап вернулся в таблицу отправителя");
    assert_eq!(owned_refcount(&c, owned), before);
    // Слот освобождён — перенос проходит.
    assert_eq!(call(&c, abi::SYS_IPC_TRY_RECV, [chan, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 1);
    assert_eq!(
        ok(
            &c,
            abi::SYS_IPC_TRY_SEND,
            [chan, abi::CAP_KIND_OWNED, 3, cap_ref, abi::CAP_KIND_REF, 0]
        ),
        0
    );
    assert!(!ref_alive(&c, cap_ref), "кап уехал в сообщении");
}

#[test]
fn ipc_recv_small_buffer_keeps_message_in_ring() {
    let c = setup_with(8);
    let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    let (_, cap_ref) = seed_sync_ref(&c);
    ok(&c, abi::SYS_IPC_SEND, [chan, abi::CAP_KIND_OWNED, 5, cap_ref, abi::CAP_KIND_REF, 0]);
    const BUF: usize = 0x6000_0000;
    map_user_page(&c, BUF, 0x1000);
    // Буфер без слова-счёта — CAP_OVERFLOW, сообщение и капы на месте.
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_IPC_TRY_RECV,
            [chan, abi::CAP_KIND_OWNED, BUF, 1, 0, 0]
        )),
        Some(code::IPC_CAP_OVERFLOW)
    );
    let uc = MemUserCopy::default();
    assert_eq!(
        flow_uc(
            &c,
            &uc,
            c.task,
            c.pid,
            abi::SYS_IPC_TRY_RECV,
            [chan, abi::CAP_KIND_OWNED, BUF, 1 + IPC_MAX_MSG_CAPS, 0, 0]
        ),
        SyscallFlow::Returned
    );
    assert_eq!(user_words(&uc, 0), 1, "сообщение доехало со второй попытки");
}

// ---------- PI клиент → сервер ----------

#[test]
fn ipc_recv_inherits_parked_sender_priority() {
    let c = setup_with(8);
    let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    ok(&c, abi::SYS_IPC_TRY_SEND, [chan, abi::CAP_KIND_OWNED, 1, 0, 0, 0]);
    ok(&c, abi::SYS_IPC_TRY_SEND, [chan, abi::CAP_KIND_OWNED, 2, 0, 0, 0]);
    // Клиент (prio 1) блокируется на полном кольце — ждущий отправитель.
    let client = c.env.spawn_running(c.pid, 1);
    assert_eq!(
        flow_uc(
            &c,
            &MemUserCopy::default(),
            client,
            c.pid,
            abi::SYS_IPC_SEND,
            [chan, abi::CAP_KIND_OWNED, 3, 0, 0, 0]
        ),
        SyscallFlow::Blocked
    );
    // Сервер — вызыватель (база 10): приём наследует приоритет клиента.
    assert_eq!(call(&c, abi::SYS_IPC_TRY_RECV, [chan, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 1);
    let mut prio = 0;
    c.env.reg.update_task(c.task, |rec| prio = rec.prio).unwrap();
    assert_eq!(prio, 1, "сервер унаследовал приоритет ждущего клиента");
    // Снятие — при следующей блокировке приёмника (park_on пути).
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    assert_eq!(
        flow_uc(
            &c,
            &MemUserCopy::default(),
            c.task,
            c.pid,
            abi::SYS_SLEEP_WAIT,
            [h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0]
        ),
        SyscallFlow::Blocked
    );
    let mut base = 0;
    c.env.reg.update_task(c.task, |rec| base = rec.prio).unwrap();
    assert_eq!(base, 10, "парковка сняла наследование (база сервера)");
}

// ---------- Bootstrap-канал (CAP_MINT_INTO + кап-в-сообщении) ----------

#[test]
fn bootstrap_channel_hands_caps_to_new_process() {
    let c = setup_with(8);
    const BUF: usize = 0x6000_0000;
    // Ребёнок: процесс с MockVm (страница буфера — сразу в его таблицы),
    // группа root, AS-запись и owned AS-кап у ребёнка.
    let (vm, vm_state) = crate::mock::MockVm::new(0);
    vm_state.lock().entries.push((BUF, 0x1000, 0x9100_0000, MemoryFlags::empty()));
    let child = c
        .env
        .procs
        .create(system_types::task::Process::with_vm_and_group(vm, c.env.root_group))
        .unwrap();
    c.env.groups.charge(c.env.root_group, TG_QUOTA_PROCS, 1).unwrap();
    let as_obj = c.env.register_aspace(child);
    let child_as = c
        .env
        .procs
        .with_process(c.pid, |p| {
            p.insert_owned::<system_types::kobject::AddressSpaceKObj>(CapabilityData::new(as_obj))
                .unwrap()
                .handle()
        })
        .unwrap();
    // Канал: child-эндпоинт уезжает CAP_MINT_INTO (bootstrap шага 23).
    let chan = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [2, 0, 0, 0, 0, 0]);
    let child_end = ok(
        &c,
        abi::SYS_CAP_MINT_INTO,
        [child_as, abi::CAP_KIND_OWNED, chan, abi::CAP_KIND_OWNED, Rights::READ.bits() as usize, 0x5a],
    );
    // Стартовое сообщение: AS-кап ребёнка уезжает КОПИЕЙ в канале (шаг 24).
    assert_eq!(
        ok(
            &c,
            abi::SYS_IPC_SEND,
            [chan, abi::CAP_KIND_OWNED, 0x1, child_as, abi::CAP_KIND_OWNED, abi::IPC_CAP_COPY]
        ),
        0
    );
    // Ребёнок (задача в его процессе) принимает bootstrap-сообщение.
    let child_task = c.env.spawn_running(child, 5);
    let uc = MemUserCopy::default();
    assert_eq!(
        flow_uc(
            &c,
            &uc,
            child_task,
            child,
            abi::SYS_IPC_RECV,
            [child_end, abi::CAP_KIND_REF, BUF, 1 + IPC_MAX_MSG_CAPS, 0, 0]
        ),
        SyscallFlow::Returned
    );
    assert_eq!(user_words(&uc, 0), 1);
    // Хендл приехал в таблицу ребёнка и резолвится CAP_INFO-ом.
    let new_h = user_words(&uc, 1) as usize;
    assert_eq!(
        system_types::task::cap_handle_type(new_h),
        system_types::kobject::AddressSpaceKObj::OBJID
    );
    assert_eq!(
        call_uc_as(&c, &uc, child_task, child, abi::SYS_CAP_INFO, [new_h, abi::CAP_KIND_REF, BUF, 32, 0, 0]),
        32
    );
    assert_eq!(
        user_words(&uc, 1) as usize & 0xFFFF_FFFF,
        system_types::kobject::AddressSpaceKObj::RIGHTS.bits() as usize,
        "копия несёт полный набор прав типа AS"
    );
    // Слово сообщения: значение 0x1 от родителя (проверено кадром выше),
    // бейдж REF-эндпоинта (0x5a) едет в aux-регистре приёма (rdx).
}

// ---------- MEM_PROTECT ----------

#[test]
fn mem_protect_changes_rights_in_place() {
    let c = setup();
    const VA: usize = 0x4000_0000;
    c.vm.lock().entries.push((VA, 0x1000, 0x9000_0000, MemoryFlags::empty()));
    // Отображение кадра с капом R|W|X в реестре (как оставил бы MEM_MAP):
    // MEM_PROTECT сужает права только в пределах прав капа кадра.
    let space = object_of::<system_types::kobject::AddressSpaceKObj>(&c, c.aspace);
    c.env.unmap.record(
        0x77,
        space,
        VA,
        0x1000,
        Rights::READ | Rights::WRITE | Rights::EXEC,
    );
    assert_eq!(c.vm.lock().protects, 0);
    // W^X: WRITE|EXEC запрещён.
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_MEM_PROTECT,
            [c.aspace, abi::CAP_KIND_OWNED, VA, 0x1000, (Rights::WRITE | Rights::EXEC).bits() as usize, 0]
        )),
        Some(code::MAP_PERMISSION_DENIED)
    );
    // RX на месте: флаги записи заменены, отображение не переезжало.
    assert_eq!(
        ok(
            &c,
            abi::SYS_MEM_PROTECT,
            [c.aspace, abi::CAP_KIND_OWNED, VA, 0x1000, (Rights::READ | Rights::EXEC).bits() as usize, 0]
        ),
        0
    );
    let flags = c
        .vm
        .lock()
        .entries
        .iter()
        .find(|(va, _, _, _)| *va == VA)
        .map(|(_, _, _, f)| *f)
        .unwrap();
    assert_eq!(flags, MemoryFlags::READ_ONLY, "запись снята, исполнение оставлено");
    // Неотображённое — NotMapped.
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_MEM_PROTECT,
            [c.aspace, abi::CAP_KIND_OWNED, VA + 0x10_000, 0x1000, Rights::READ.bits() as usize, 0]
        )),
        Some(code::MAP_NOT_MAPPED)
    );
}

// ---------- Дешёвая группа ----------

#[test]
fn task_yield_requests_quantum_handoff() {
    let c = setup();
    assert!(!crate::yield_flow::take_on(0), "флаг чист изначально");
    assert_eq!(ok(&c, abi::SYS_TASK_YIELD, [0; 6]), 0);
    assert!(crate::yield_flow::take_on(0), "диспетчер увидит сдачу кванта");
    assert!(!crate::yield_flow::take_on(0), "слово одноразовое");
}

#[test]
fn task_set_prio_updates_record_and_shadow() {
    let _kill_guard = KILL_QUEUE_LOCK.lock();
    let c = setup();
    let victim = spawn_victim(&c, 100);
    let tid = tid_of(&c, victim);
    // Потолок полосы тени реестра.
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_TASK_SET_PRIO,
            [victim, abi::CAP_KIND_OWNED, task_manager::registry::MAX_SHADOW_PRIO + 1, 0, 0, 0]
        )),
        Some(code::BAD_ARGUMENT)
    );
    assert_eq!(ok(&c, abi::SYS_TASK_SET_PRIO, [victim, abi::CAP_KIND_OWNED, 3, 0, 0, 0]), 0);
    let (mut prio, mut base) = (0, 0);
    c.env
        .reg
        .update_task(tid, |rec| {
            prio = rec.prio;
            base = rec.base_prio;
        })
        .unwrap();
    assert_eq!((prio, base), (3, 3));
    assert_eq!(c.env.reg.shadow(tid).map(|s| s.prio), Some(3), "тень опубликована");
    // SCHED-право обязательно.
    let no_sched = ok(
        &c,
        abi::SYS_CAP_MINT,
        [victim, abi::CAP_KIND_OWNED, Rights::READ.bits() as usize, 0, 0, 0],
    );
    assert_eq!(
        decode_error(call(&c, abi::SYS_TASK_SET_PRIO, [no_sched, abi::CAP_KIND_REF, 1, 0, 0, 0])),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
    // Приговорённой задаче приоритет не меняют.
    assert_eq!(ok(&c, abi::SYS_TASK_KILL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert_eq!(
        decode_error(call(&c, abi::SYS_TASK_SET_PRIO, [victim, abi::CAP_KIND_OWNED, 1, 0, 0, 0])),
        Some(code::TASK_KILL_PENDING)
    );
}

#[test]
fn task_group_kill_marks_whole_subtree() {
    let _kill_guard = KILL_QUEUE_LOCK.lock();
    let c = setup_with(8);
    // Поддерево: root → svc-группа → процесс с двумя задачами.
    let svc = ok(&c, abi::SYS_TASK_GROUP_CREATE, [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
    let svc_obj = system_types::capability::encode_object_id(
        TaskGroupKObj::OBJID,
        system_types::task::cap_handle_index(svc),
    );
    let (vm, _st) = crate::mock::MockVm::new(0);
    let svc_proc = c
        .env
        .procs
        .create(system_types::task::Process::with_vm_and_group(vm, svc_obj))
        .unwrap();
    c.env.groups.charge(svc_obj, TG_QUOTA_PROCS, 1).unwrap();
    let as_obj = c.env.register_aspace(svc_proc);
    let svc_as = c
        .env
        .procs
        .with_process(c.pid, |p| {
            p.insert_owned::<system_types::kobject::AddressSpaceKObj>(CapabilityData::new(as_obj))
                .unwrap()
                .handle()
        })
        .unwrap();
    let v1 = spawn_victim_ext(&c, svc_as, 40, true);
    let v2 = spawn_victim_ext(&c, svc_as, 40, true);
    let outsider = spawn_victim(&c, 40);
    // WRITE-право на кап группы обязательно.
    let ro = ok(
        &c,
        abi::SYS_CAP_MINT,
        [svc, abi::CAP_KIND_OWNED, Rights::READ.bits() as usize, 0, 0, 0],
    );
    assert_eq!(
        decode_error(call(&c, abi::SYS_TASK_GROUP_KILL, [ro, abi::CAP_KIND_REF, 0, 0, 0, 0])),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
    // Приговор поддереву: обе задачи группы, внешний — нет.
    let marked = ok(&c, abi::SYS_TASK_GROUP_KILL, [svc, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
    assert_eq!(marked, 2);
    for h in [v1, v2] {
        let tid = tid_of(&c, h);
        let mut flag = false;
        c.env.reg.update_task(tid, |rec| flag = rec.task.kill_pending).unwrap();
        assert!(flag, "задача поддерева приговорена");
    }
    let mut out_flag = false;
    let out_tid = tid_of(&c, outsider);
    c.env
        .reg
        .update_task(out_tid, |rec| out_flag = rec.task.kill_pending)
        .unwrap();
    assert!(!out_flag, "вне поддерева — жива");
    // kill-очередь глобальна (параллельные тесты) — сверяем по своим жертвам.
    let drained = crate::kill_flow::take_all();
    for h in [v1, v2] {
        let tid = tid_of(&c, h);
        assert!(drained.iter().any(|(t, _)| *t == tid), "казнь в очереди");
    }
}

#[test]
fn worker_recall_marks_donated_worker_only() {
    let _kill_guard = KILL_QUEUE_LOCK.lock();
    let c = setup_with(8);
    let victim = spawn_victim(&c, 40);
    // Без доната — IPC_NO_DONATION.
    assert_eq!(
        decode_error(call(&c, abi::SYS_WORKER_RECALL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
        Some(code::IPC_NO_DONATION)
    );
    // Ступень доната (модель WORKER_DONATE) — отзыв назначен.
    let tid = tid_of(&c, victim);
    c.env
        .reg
        .update_task(tid, |rec| {
            if rec
                .task
                .donations
                .push(system_types::task::DonateFrame {
                    saved: rec.task.ctx.save_user_snapshot(),
                    from_proc: c.pid,
                    target_proc: c.pid,
                })
                .is_err()
            {
                panic!("ступень доната обязана встать");
            }
        })
        .unwrap();
    assert_eq!(ok(&c, abi::SYS_WORKER_RECALL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    let mut flag = false;
    c.env.reg.update_task(tid, |rec| flag = rec.task.recall_pending).unwrap();
    assert!(flag, "отзыв назначен до безопасной точки");
    // Повтор — идемпотентен.
    assert_eq!(ok(&c, abi::SYS_WORKER_RECALL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    // Приговорённый воркер не отзывается (казнь сильнее).
    assert_eq!(ok(&c, abi::SYS_TASK_KILL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert_eq!(
        decode_error(call(&c, abi::SYS_WORKER_RECALL, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
        Some(code::TASK_KILL_PENDING)
    );
}

#[test]
fn cap_info_reports_type_rights_badge_status() {
    let c = setup_with(8);
    let uc = MemUserCopy::default();
    const BUF: usize = 0x6000_0000;
    map_user_page(&c, BUF, 0x1000);
    // Owned SyncKObj: тип, полный набор прав, бейдж 0, счётчик 1.
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    assert_eq!(
        call_uc(&c, &uc, abi::SYS_CAP_INFO, [h, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]),
        32
    );
    assert_eq!(user_words(&uc, 0) as usize, SyncKObj::OBJID);
    assert_eq!(user_words(&uc, 1) as usize, SyncKObj::RIGHTS.bits() as usize);
    assert_eq!(user_words(&uc, 2), 0, "бейджа нет");
    assert_eq!(user_words(&uc, 3), 1, "владелец — единственный держатель");
    // REF с бейджем: род = ref (бит 32), бейдж доезжает.
    let r = ok(
        &c,
        abi::SYS_CAP_MINT,
        [h, abi::CAP_KIND_OWNED, Rights::WAIT.bits() as usize, 0x5a5a, 0, 0],
    );
    assert_eq!(
        call_uc(&c, &uc, abi::SYS_CAP_INFO, [r, abi::CAP_KIND_REF, BUF, 32, 0, 0]),
        32
    );
    assert_eq!(user_words(&uc, 1) as usize, Rights::WAIT.bits() as usize | (1 << 32));
    assert_eq!(user_words(&uc, 2), 0x5a5a);
    // TaskKObj: статус несёт код состояния задачи (биты 32+).
    let victim = spawn_victim(&c, 40);
    assert_eq!(
        call_uc(&c, &uc, abi::SYS_CAP_INFO, [victim, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]),
        32
    );
    let status = user_words(&uc, 3);
    assert_eq!((status >> 32) as u32, SH_READY, "задача Ready");
    assert_eq!(status & 0xFFFF_FFFF, 1, "владелец — держатель");
    // Несуществующий индекс — NotFound (индексные пространства owned/refs
    // независимы, поэтому сверяется именно отсутствие записи).
    let bogus = system_types::capability::encode_object_id(SyncKObj::OBJID, 1 << 20);
    assert_eq!(
        decode_error(call(&c, abi::SYS_CAP_INFO, [bogus, abi::CAP_KIND_REF, BUF, 32, 0, 0])),
        Some(code::CAP_NOT_FOUND)
    );
    assert_eq!(
        decode_error(call(&c, abi::SYS_CAP_INFO, [bogus, abi::CAP_KIND_OWNED, BUF, 32, 0, 0])),
        Some(code::CAP_NOT_FOUND)
    );
}

#[test]
fn cap_same_tells_object_identity_not_badge() {
    let c = setup_with(8);
    // Владелец и его ссылки с разными бейджами и правами — один объект.
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    let r1 = ok(&c, abi::SYS_CAP_MINT, [h, abi::CAP_KIND_OWNED, Rights::WAIT.bits() as usize, 0x11, 0, 0]);
    let r2 = ok(&c, abi::SYS_CAP_MINT, [h, abi::CAP_KIND_OWNED, Rights::SIGNAL.bits() as usize, 0x22, 0, 0]);
    let same = |a: usize, ka: usize, b: usize, kb: usize| ok(&c, abi::SYS_CAP_SAME, [a, ka, b, kb, 0, 0]);
    assert_eq!(same(h, abi::CAP_KIND_OWNED, r1, abi::CAP_KIND_REF), 1);
    assert_eq!(same(r1, abi::CAP_KIND_REF, r2, abi::CAP_KIND_REF), 1, "бейдж и права не сравниваются");
    // Другой объект того же типа — с ТЕМ ЖЕ бейджем: подделка отличима.
    let other = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    let forged = ok(&c, abi::SYS_CAP_MINT, [other, abi::CAP_KIND_OWNED, Rights::WAIT.bits() as usize, 0x11, 0, 0]);
    assert_eq!(same(r1, abi::CAP_KIND_REF, forged, abi::CAP_KIND_REF), 0);
    assert_eq!(same(h, abi::CAP_KIND_OWNED, other, abi::CAP_KIND_OWNED), 0);
    // Разные типы с совпавшим индексом — разные объекты.
    let task = spawn_victim(&c, 40);
    assert_eq!(same(h, abi::CAP_KIND_OWNED, task, abi::CAP_KIND_OWNED), 0);
    // Нет записи — NotFound, а не «не равны»; мусорный тип — BadCapHandle.
    let bogus = system_types::capability::encode_object_id(SyncKObj::OBJID, 1 << 20);
    assert_eq!(
        decode_error(call(&c, abi::SYS_CAP_SAME, [h, abi::CAP_KIND_OWNED, bogus, abi::CAP_KIND_REF, 0, 0])),
        Some(code::CAP_NOT_FOUND)
    );
    // Неверный род — BadArgument.
    assert!(decode_error(call(&c, abi::SYS_CAP_SAME, [h, 7, h, abi::CAP_KIND_OWNED, 0, 0])).is_some());
}

#[test]
fn cap_info_reports_frame_pages() {
    let c = setup_with(8);
    let uc = MemUserCopy::default();
    const BUF: usize = 0x6000_0000;
    map_user_page(&c, BUF, 0x1000);
    let pool = c.env.seed_pool(64, 4);
    let pool = c
        .env
        .procs
        .with_process(c.pid, |p| {
            p.insert_owned::<system_types::kobject::MemoryPoolKObj>(CapabilityData::new(pool))
                .unwrap()
                .handle()
        })
        .unwrap();
    // order 2 = 4 страницы: статус owned — держатели | страницы << 32.
    let frame = ok(&c, abi::SYS_MEM_ALLOC, [pool, abi::CAP_KIND_OWNED, 2, 0, 0, 0]);
    assert_eq!(
        call_uc(&c, &uc, abi::SYS_CAP_INFO, [frame, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]),
        32
    );
    assert_eq!(user_words(&uc, 0) as usize, system_types::kobject::FrameRangeKObj::OBJID);
    assert_eq!(user_words(&uc, 3) >> 32, 4, "страницы диапазона");
    // Ссылка (как у получателя кадра по каналу) видит тот же размер.
    let r = ok(
        &c,
        abi::SYS_CAP_MINT,
        [frame, abi::CAP_KIND_OWNED, Rights::READ.bits() as usize, 0, 0, 0],
    );
    assert_eq!(
        call_uc(&c, &uc, abi::SYS_CAP_INFO, [r, abi::CAP_KIND_REF, BUF, 32, 0, 0]),
        32
    );
    assert_eq!(user_words(&uc, 3) >> 32, 4);
    // The owner's view: holders (itself + the ref) and live mappings.
    ok(&c, abi::SYS_CAP_DESTROY, [r, abi::CAP_KIND_REF, 0, 0, 0, 0]);
    let r = ok(
        &c,
        abi::SYS_CAP_MINT,
        [frame, abi::CAP_KIND_OWNED, Rights::READ.union(Rights::MAP).bits() as usize, 0, 0, 0],
    );
    call_uc(&c, &uc, abi::SYS_CAP_INFO, [frame, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]);
    assert_eq!(user_words(&uc, 3) & 0xFFFF_FFFF, 2, "owner + one ref");
    assert_eq!(user_words(&uc, 2), 0, "mapped nowhere yet");
    ok(&c, abi::SYS_MEM_MAP, [r, abi::CAP_KIND_REF, c.aspace, abi::CAP_KIND_OWNED, 0x7000_0000, Rights::READ.bits() as usize]);
    call_uc(&c, &uc, abi::SYS_CAP_INFO, [frame, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]);
    assert_eq!(user_words(&uc, 2), 1, "one live mapping");
    // The ref closed, the mapping lives on: still not idle.
    ok(&c, abi::SYS_CAP_DESTROY, [r, abi::CAP_KIND_REF, 0, 0, 0, 0]);
    call_uc(&c, &uc, abi::SYS_CAP_INFO, [frame, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]);
    assert_eq!((user_words(&uc, 3) & 0xFFFF_FFFF, user_words(&uc, 2)), (1, 1));
    ok(&c, abi::SYS_MEM_UNMAP, [c.aspace, abi::CAP_KIND_OWNED, 0x7000_0000, 0x4000, 0, 0]);
    call_uc(&c, &uc, abi::SYS_CAP_INFO, [frame, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]);
    assert_eq!((user_words(&uc, 3) & 0xFFFF_FFFF, user_words(&uc, 2)), (1, 0), "idle");
}

#[test]
fn irq_unbind_releases_line_and_irq_ack_needs_seam() {
    let c = setup_with(8);
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    let irq_handle = seed_owned_irq(&c, IrqId::new(2));
    assert_eq!(
        ok(
            &c,
            abi::SYS_IRQ_BIND,
            [irq_handle, abi::CAP_KIND_OWNED, h, abi::CAP_KIND_OWNED, 1 << 3, 0]
        ),
        0
    );
    // UNBIND: линия освобождена — сигнал не наш.
    assert_eq!(ok(&c, abi::SYS_IRQ_UNBIND, [irq_handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    let handler = c.env.nt.irq_handler(&c.env.reg, c.env.me, &c.env.queue);
    assert_eq!(handler.on_irq(IrqId::new(2)), IrqResult::NotMine);
    // ACK без шва — UNAVAILABLE (host-тесты без LAPIC).
    assert_eq!(
        decode_error(call(&c, abi::SYS_IRQ_ACK, [irq_handle, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
        Some(code::UNAVAILABLE)
    );
    // ACK-право обязательно.
    let w_only = ok(
        &c,
        abi::SYS_CAP_MINT,
        [irq_handle, abi::CAP_KIND_OWNED, Rights::WRITE.bits() as usize, 0, 0, 0],
    );
    assert_eq!(
        decode_error(call(&c, abi::SYS_IRQ_ACK, [w_only, abi::CAP_KIND_REF, 0, 0, 0, 0])),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
}

fn seed_owned_irq(c: &Ctx, irq: IrqId) -> usize {
    let object_id =
        task_manager::notification::NotificationTable::<MockArch>::irq_object_id(irq);
    c.env
        .procs
        .with_process(c.pid, |p| {
            p.insert_owned::<system_types::kobject::IRQKObj>(CapabilityData::new(object_id))
                .unwrap()
                .handle()
        })
        .unwrap()
}

// ---------- Замороженные константы ABI ----------

#[test]
fn step24_abi_is_pinned() {
    // Номера (зеркалит libuserspace).
    assert_eq!(abi::SYS_MEM_PROTECT, 35);
    assert_eq!(abi::SYS_TASK_KILL, 38);
    assert_eq!(abi::SYS_TASK_EXIT_BIND, 39);
    assert_eq!(abi::SYS_TASK_FAULT_BIND, 40);
    assert_eq!(abi::SYS_TASK_FAULT_INFO, 41);
    assert_eq!(abi::SYS_TASK_RESUME, 42);
    assert_eq!(abi::SYS_TASK_YIELD, 43);
    assert_eq!(abi::SYS_TASK_SET_PRIO, 44);
    assert_eq!(abi::SYS_TASK_GROUP_KILL, 45);
    assert_eq!(abi::SYS_WORKER_RECALL, 46);
    assert_eq!(abi::SYS_CAP_INFO, 47);
    assert_eq!(abi::SYS_IRQ_UNBIND, 53);
    assert_eq!(abi::SYS_IRQ_ACK, 54);
    // Флаги/действия/буферы.
    assert_eq!(abi::IPC_CAP_COPY, 1);
    assert_eq!(abi::RESUME_CONTINUE, 0);
    assert_eq!(abi::RESUME_SET_RIP, 1);
    assert_eq!(abi::RESUME_KILL, 2);
    assert_eq!(abi::INFO_BUF_BYTES, 32);
    // Коды ошибок полосы.
    assert_eq!(SysError::Task(TaskError::NotFaulted).code(), 17);
    assert_eq!(SysError::Task(TaskError::BadAction).code(), 18);
    assert_eq!(SysError::Task(TaskError::KillPending).code(), 19);
    assert_eq!(SysError::Ipc(IpcError::CapOverflow).code(), 817);
    assert_eq!(SysError::Ipc(IpcError::HasCaps).code(), 818);
    // Права новых операций уже были в наборах типов.
    assert!(TaskKObj::RIGHTS.contains(Rights::SCHED));
    assert!(system_types::kobject::IRQKObj::RIGHTS.contains(Rights::ACK));
    // UserSlice-граница остаётся единственным путём user-копий.
    let _: fn(&crate::mock::MockVm, usize, usize) -> Result<
        UserSlice<UserWrite>,
        system_types::traits::vm::MapError,
    > = UserSlice::<UserWrite>::validate;
}



// ---------- 2026-12-08: CSPRNG (RANDOM / RANDOM_ADD) ----------

fn call_rand(c: &Ctx, uc: &MemUserCopy, rs: &crate::random::RandomState, number: usize, args: [usize; 6]) -> usize {
    let sc = c.env.syscall().with_boot(&[]).with_usercopy(uc).with_random(rs);
    let ctx = c.env.ctx(c.task, c.pid);
    let mut f = frame(number, args);
    assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Returned);
    f.result
}

#[test]
fn random_refuses_until_seeded_then_gives_fresh_bytes() {
    let c = setup_with(8);
    let uc = MemUserCopy::default();
    const BUF: usize = 0x6000_0000;
    map_user_page(&c, BUF, 0x1000);
    // Без шва — UNAVAILABLE (платформа без генератора).
    assert_eq!(decode_error(call_uc(&c, &uc, abi::SYS_RANDOM, [BUF, 16, 0, 0, 0, 0])), Some(code::UNAVAILABLE));
    let rs = crate::random::RandomState::new();
    // Шов есть, но не засеян: предсказуемый ключ хуже отказа.
    assert_eq!(decode_error(call_rand(&c, &uc, &rs, abi::SYS_RANDOM, [BUF, 16, 0, 0, 0, 0])), Some(code::UNAVAILABLE));
    assert!(uc.writes.lock().is_empty(), "ни байта до засева");
    rs.inner.lock().add(&[0x5Au8; 32], 256);
    assert_eq!(call_rand(&c, &uc, &rs, abi::SYS_RANDOM, [BUF, 48, 0, 0, 0, 0]), 48);
    assert_eq!(call_rand(&c, &uc, &rs, abi::SYS_RANDOM, [BUF, 48, 0, 0, 0, 0]), 48);
    let w = uc.writes.lock();
    assert_eq!((w[0].1.len(), w[1].1.len()), (48, 48));
    assert_ne!(w[0].1, w[1].1, "каждый вызов — новые байты");
    drop(w);
    // Границы: 0 — ноль без записи, больше 256 — BAD_ARGUMENT.
    assert_eq!(call_rand(&c, &uc, &rs, abi::SYS_RANDOM, [BUF, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        decode_error(call_rand(&c, &uc, &rs, abi::SYS_RANDOM, [BUF, 257, 0, 0, 0, 0])),
        Some(code::BAD_ARGUMENT)
    );
}

#[test]
fn random_add_needs_a_device_cap_and_credits_half() {
    let c = setup_with(8);
    let uc = MemUserCopy::default();
    const BUF: usize = 0x6000_0000;
    map_user_page(&c, BUF, 0x1000);
    let rs = crate::random::RandomState::new();
    // Чужой тип капа (sync-объект) — кредита нет.
    let sync = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    assert!(decode_error(call_rand(&c, &uc, &rs, abi::SYS_RANDOM_ADD, [sync, abi::CAP_KIND_OWNED, BUF, 32, 0, 0])).is_some());
    // Кап устройства (как у драйвера virtio-rng).
    let dev = c
        .env
        .procs
        .with_process(c.pid, |p| {
            p.insert_owned::<system_types::kobject::DeviceKObj>(CapabilityData::new(
                system_types::capability::encode_object_id(system_types::kobject::DeviceKObj::OBJID, 3),
            ))
            .unwrap()
            .handle()
        })
        .unwrap();
    // 32 байта — кредит 128 бит (половина): ещё не засеян.
    assert_eq!(call_rand(&c, &uc, &rs, abi::SYS_RANDOM_ADD, [dev, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]), 128);
    assert!(!rs.inner.lock().seeded());
    assert_eq!(call_rand(&c, &uc, &rs, abi::SYS_RANDOM_ADD, [dev, abi::CAP_KIND_OWNED, BUF, 32, 0, 0]), 128);
    assert!(rs.inner.lock().seeded(), "256 бит кредита — пересев");
    assert_eq!(
        decode_error(call_rand(&c, &uc, &rs, abi::SYS_RANDOM_ADD, [dev, abi::CAP_KIND_OWNED, BUF, 0, 0, 0])),
        Some(code::BAD_ARGUMENT)
    );
}

// ---------- TASK_INTERRUPT (2026-12-11) ----------

/// Кап SCHED на вызывающую задачу (самоприменение: она Running).
fn self_task_cap(c: &Ctx) -> usize {
    c.env
        .procs
        .with_process(c.pid, |p| {
            p.insert_owned::<TaskKObj>(CapabilityData::new(crate::task::pack_task_id(c.task)))
                .unwrap()
                .handle()
        })
        .unwrap()
}

fn latch_of(c: &Ctx, tid: system_types::task::TaskId) -> bool {
    let mut flag = false;
    c.env.reg.update_task(tid, |rec| flag = rec.task.intr_pending).unwrap();
    flag
}

#[test]
fn interrupt_wakes_a_parked_sleeper_with_the_interrupt_badge() {
    let c = setup_with(8);
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    assert_eq!(c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap().id, tid);
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    park_on(&c, tid, qid_of(&c, h));
    assert!(c.env.reg.blocked_queue(tid).is_some());
    // Без права SCHED — отказ.
    let weak = ok(
        &c,
        abi::SYS_CAP_MINT,
        [victim, abi::CAP_KIND_OWNED, Rights::READ.bits() as usize, 0, 0, 0],
    );
    assert_eq!(
        decode_error(call(&c, abi::SYS_TASK_INTERRUPT, [weak, abi::CAP_KIND_REF, 0, 0, 0, 0])),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
    assert_eq!(ok(&c, abi::SYS_TASK_INTERRUPT, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 1);
    assert!(c.env.reg.blocked_queue(tid).is_none(), "снята с очереди ожидания");
    let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
    assert_eq!((popped.id, popped.badge), (tid, abi::SLEEP_INTR_BADGE));
    assert!(!latch_of(&c, tid), "SLEEP-ожидание забрало прерывание само");
    // Второй вызов по бегущей задаче защёлкивает без пробуждения.
    assert_eq!(ok(&c, abi::SYS_TASK_INTERRUPT, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert!(latch_of(&c, tid));
}

#[test]
fn an_interrupt_before_the_wait_breaks_exactly_the_next_wait() {
    let c = setup();
    let me = self_task_cap(&c);
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    let wait = |c: &Ctx| {
        ok(c, abi::SYS_SLEEP_WAIT, [h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0, 0, 0])
    };
    assert_eq!(ok(&c, abi::SYS_TASK_INTERRUPT, [me, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert!(latch_of(&c, c.task));
    assert_eq!(wait(&c), abi::SLEEP_INTR_BADGE, "ожидание оборвано без парковки");
    assert!(!latch_of(&c, c.task), "одно прерывание — одно ожидание");
    // Накопленное слово выигрывает у защёлки, защёлка ждёт следующего.
    ok(&c, abi::SYS_SLEEP_WAKE, [h, abi::CAP_KIND_OWNED, 0b1, 0, 0, 0]);
    assert_eq!(ok(&c, abi::SYS_TASK_INTERRUPT, [me, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert_eq!(wait(&c), 0b1);
    assert!(latch_of(&c, c.task));
    assert_eq!(wait(&c), abi::SLEEP_INTR_BADGE);
}

#[test]
fn an_interrupted_ipc_recv_returns_eintr_but_data_wins() {
    let c = setup_with(8);
    let me = self_task_cap(&c);
    let ch = ok(&c, abi::SYS_IPC_CHANNEL_CREATE, [4, 0, 0, 0, 0, 0]);
    // Данные есть — приём их возвращает, защёлка остаётся.
    assert_eq!(ok(&c, abi::SYS_IPC_TRY_SEND, [ch, abi::CAP_KIND_OWNED, 9, 0, 0, 0]), 0);
    ok(&c, abi::SYS_TASK_INTERRUPT, [me, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
    assert_eq!(ok(&c, abi::SYS_IPC_RECV, [ch, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 9);
    assert!(latch_of(&c, c.task), "данные выиграли, прерывание ждёт");
    // Пусто — вместо парковки код EINTR; рестарта нет.
    assert_eq!(
        decode_error(call(&c, abi::SYS_IPC_RECV, [ch, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
        Some(code::IPC_INTERRUPTED)
    );
    assert!(!latch_of(&c, c.task));
    let mut restart = true;
    c.env.reg.update_task(c.task, |rec| restart = rec.task.ipc_turn.is_some()).unwrap();
    assert!(!restart, "рестарт снят");
}

#[test]
fn an_ipc_parked_task_keeps_the_latch_for_its_restart() {
    let c = setup_with(8);
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    assert_eq!(c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap().id, tid);
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    park_on(&c, tid, qid_of(&c, h));
    c.env.reg.update_task(tid, |rec| rec.task.ipc_turn = Some(qid_of(&c, h))).unwrap();
    assert_eq!(ok(&c, abi::SYS_TASK_INTERRUPT, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 1);
    assert!(latch_of(&c, tid), "переисполненный сисколл заберёт её сам");
    let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
    assert_eq!((popped.id, popped.badge), (tid, 0), "бейджа нет: результат даст рестарт");
}

#[test]
fn interrupt_leaves_a_doomed_task_alone_and_loses_to_a_signal() {
    let _kill_guard = KILL_QUEUE_LOCK.lock();
    let c = setup_with(8);
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    assert_eq!(c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap().id, tid);
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    park_on(&c, tid, qid_of(&c, h));
    // signal разбудил первым: прерывание не будит второй раз.
    ok(&c, abi::SYS_SLEEP_WAKE, [h, abi::CAP_KIND_OWNED, 0b10, 0, 0, 0]);
    assert_eq!(ok(&c, abi::SYS_TASK_INTERRUPT, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert!(latch_of(&c, tid), "защёлка ждёт следующего ожидания");
    let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
    assert_eq!((popped.id, popped.badge), (tid, 0b10));
    assert!(c.env.queue.lock().pop_task(&c.env.reg, c.env.me).is_none(), "ровно одна постановка");
    // Приговорённая задача: успех без эффекта.
    let doomed = spawn_victim(&c, 60);
    let dtid = tid_of(&c, doomed);
    assert_eq!(ok(&c, abi::SYS_TASK_KILL, [doomed, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert_eq!(ok(&c, abi::SYS_TASK_INTERRUPT, [doomed, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert!(!latch_of(&c, dtid), "kill сильнее");
    let _ = crate::kill_flow::take_all();
}

// ---------- PLAN 5.3: upcall / сигналы ----------

/// Разреженная пользовательская память для кадров сигналов.
#[derive(Default)]
struct SparseUc {
    mem: ksync::Mutex<alloc::collections::BTreeMap<usize, u8>>,
}

impl UserCopy for SparseUc {
    fn copy_from_user(&self, va: usize, dst: &mut [u8]) -> bool {
        let m = self.mem.lock();
        for (i, b) in dst.iter_mut().enumerate() {
            *b = *m.get(&(va + i)).unwrap_or(&0);
        }
        true
    }
    fn copy_to_user(&self, va: usize, src: &[u8]) -> bool {
        let mut m = self.mem.lock();
        for (i, b) in src.iter().enumerate() {
            m.insert(va + i, *b);
        }
        true
    }
}

fn call_sparse(c: &Ctx, uc: &SparseUc, number: usize, args: [usize; 6]) -> usize {
    let sc = c.env.syscall().with_boot(&[]).with_usercopy(uc);
    let ctx = c.env.ctx(c.task, c.pid);
    let mut f = frame(number, args);
    assert_eq!(
        sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
        SyscallFlow::Returned
    );
    f.result
}

/// (вход, блокировка, ждёт ли толчок).
fn up_state(c: &Ctx, tid: system_types::task::TaskId) -> (u64, bool, bool) {
    let mut out = (0, false, false);
    c.env
        .reg
        .update_task(tid, |rec| {
            out = (rec.task.upcall.entry, rec.task.upcall_blocked, rec.task.kick_pending)
        })
        .unwrap();
    out
}

#[test]
fn upcall_set_validates_and_unregisters() {
    let c = setup();
    let set = |e: usize, b: usize, l: usize| call(&c, abi::SYS_THREAD_UPCALL_SET, [e, b, l, 0, 0, 0]);
        assert!(decode_error(set(0xffff_8000_0000_0000, 0, 0)).is_some(), "вход в ядре");
    assert!(decode_error(set(0x402_000, 0x6000_0000, 64)).is_some(), "altstack меньше кадров");
    assert_eq!(set(0x402_000, 0x6000_0000, 0x4000), 0);
    assert_eq!(up_state(&c, c.task).0, 0x402_000);
    assert_eq!(set(0, 0, 0), 0);
    assert_eq!(up_state(&c, c.task).0, 0, "регистрация снята");
}

#[test]
fn lent_worker_neither_takes_kicks_nor_edits_the_upcall() {
    let c = setup();
    assert_eq!(call(&c, abi::SYS_THREAD_UPCALL_SET, [0x402_000, 0, 0, 0, 0, 0]), 0);
    let deliverable = || {
        let mut d = false;
        c.env.reg.update_task(c.task, |rec| {
            rec.task.kick_pending = true;
            d = rec.task.kick_ready();
        }).unwrap();
        d
    };
    assert!(deliverable());
    c.env.reg.update_task(c.task, |rec| {
        let saved = rec.task.ctx.save_user_snapshot();
        let f = system_types::task::DonateFrame { saved, from_proc: c.pid, target_proc: c.pid };
        assert!(rec.task.donations.push(f).is_ok());
    }).unwrap();
    assert!(!deliverable(), "толчок ждёт возврата домой");
    for (n, a) in [(abi::SYS_THREAD_UPCALL_SET, 0x403_000), (abi::SYS_UPCALL_BLOCK, 0), (abi::SYS_UPCALL_RETURN, 0x1000)] {
        assert!(decode_error(call(&c, n, [a, 0, 0, 0, 0, 0])).is_some());
    }
    assert_eq!(up_state(&c, c.task).0, 0x402_000, "вход прежний");
    c.env.reg.update_task(c.task, |rec| { rec.task.donations.pop(); }).unwrap();
    assert!(deliverable());
}

#[test]
fn kick_before_the_park_breaks_sleep_but_not_ipc() {
    use task_manager::notification::WaitOutcome;
    let c = setup_with(8);
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    assert_eq!(c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap().id, tid);
    c.env.reg.update_task(tid, |rec| {
        rec.task.upcall = system_types::upcall::UpcallCfg { entry: 0x402_000, alt_base: 0, alt_len: 0 }
    }).unwrap();
    // Бегущая задача: будить некого, защёлка TASK_INTERRUPT не взведена.
    assert_eq!(ok(&c, abi::SYS_TASK_KICK, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert!(!latch_of(&c, tid));
    let q = qid_of(&c, ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]));
    assert!(matches!(
        c.env.nt.wait_interruptible(&c.env.reg, q, c.env.me, tid), Ok(WaitOutcome::Interrupted)));
    assert!(matches!(
        c.env.nt.wait_ipc(&c.env.reg, q, c.env.me, tid, || false), Ok(WaitOutcome::Parked)));
}

#[test]
fn upcall_block_sets_and_returns_the_old_value() {
    let c = setup();
    let b = |on: usize| ok(&c, abi::SYS_UPCALL_BLOCK, [on, 0, 0, 0, 0, 0]);
    assert_eq!((b(1), b(1), b(0), b(0)), (0, 1, 1, 0));
    assert!(decode_error(call(&c, abi::SYS_UPCALL_BLOCK, [2, 0, 0, 0, 0, 0])).is_some());
}

#[test]
fn task_kick_wakes_only_an_open_upcall() {
    let c = setup_with(8);
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    assert_eq!(c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap().id, tid);
    let kick = || ok(&c, abi::SYS_TASK_KICK, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
    // Без upcall толчок только копится, ожидание не рвётся.
    let h = ok(&c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
    park_on(&c, tid, qid_of(&c, h));
    assert_eq!(kick(), 0);
    assert!(c.env.reg.blocked_queue(tid).is_some(), "без upcall не будит");
    assert!(up_state(&c, tid).2);
    // Поток в обработчике: толчок ждёт, ожидание цело.
    c.env.reg.update_task(tid, |rec| {
        rec.task.upcall = system_types::upcall::UpcallCfg { entry: 0x402_000, alt_base: 0, alt_len: 0 };
        rec.task.upcall_blocked = true;
    }).unwrap();
    assert_eq!(kick(), 0);
    assert!(c.env.reg.blocked_queue(tid).is_some(), "в обработчике не будит");
    // Открыт: ожидание рвётся (EINTR-бейдж), толчок ждёт доставки.
    c.env.reg.update_task(tid, |rec| rec.task.upcall_blocked = false).unwrap();
    assert_eq!(kick(), 1);
    assert!(c.env.reg.blocked_queue(tid).is_none());
    let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
    assert_eq!((popped.id, popped.badge), (tid, abi::SLEEP_INTR_BADGE));
    assert!(up_state(&c, tid).2);
    // Без права SCHED — отказ.
    let weak = ok(&c, abi::SYS_CAP_MINT, [victim, abi::CAP_KIND_OWNED, Rights::READ.bits() as usize, 0, 0, 0]);
    assert_eq!(
        decode_error(call(&c, abi::SYS_TASK_KICK, [weak, abi::CAP_KIND_REF, 0, 0, 0, 0])),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
}

/// PLAN 5.3 (2026-12-12): a kick to a task RUNNING on another CPU
/// pokes that CPU with the wake IPI (its dispatcher pass delivers the
/// kick without waiting for the tick); a local Ready target gets no
/// poke from this path (the pick itself delivers).
#[test]
fn kick_of_a_far_running_task_pokes_its_cpu() {
    let c = setup_with(8);
    let victim = spawn_victim(&c, 50);
    let tid = tid_of(&c, victim);
    // The victim runs on CPU 1 (the caller sits on CPU 0).
    c.env.reg.update_task(tid, |rec| {
        rec.home = cpu(1);
        rec.task.state = TaskState::Running;
        rec.task.upcall = system_types::upcall::UpcallCfg { entry: 0x402_000, alt_base: 0, alt_len: 0 };
    }).unwrap();
    assert_eq!(ok(&c, abi::SYS_TASK_KICK, [victim, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert_eq!(&*c.env.kick_log.lock(), &[1], "IPI ушёл на ядро бегущей");
    assert!(up_state(&c, tid).2, "толчок ждёт доставки");
    // A local Ready target: no poke (the pick delivers the kick).
    let v2 = spawn_victim(&c, 50);
    c.env.kick_log.lock().clear();
    assert_eq!(ok(&c, abi::SYS_TASK_KICK, [v2, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert!(c.env.kick_log.lock().is_empty());
}

#[test]
fn upcall_return_restores_regs_and_block_and_rejects_hostile_frames() {
    use system_types::upcall::{UpcallFrame, UserRegs, UPCALL_FRAME_SIZE};
    let c = setup();
    let uc = SparseUc::default();
    let put = |addr: usize, f: &UpcallFrame| {
        let b = unsafe { core::slice::from_raw_parts(f as *const UpcallFrame as *const u8, UPCALL_FRAME_SIZE) };
        assert!(uc.copy_to_user(addr, b));
    };
    let regs = UserRegs { rax: 77, rcx: 5, r11: 6, rip: 0x401_000, rsp: 0x7ff0_0000, rflags: 0x246, ..Default::default() };
    let frame_va = 0x7fef_0000usize;
    put(frame_va, &UpcallFrame { blocked: 1, regs, ..Default::default() });
    // Мок-кадр вызывающего не наблюдает rax — результат syscall = rax кадра.
    assert_eq!(call_sparse(&c, &uc, abi::SYS_UPCALL_RETURN, [frame_va, 0, 0, 0, 0, 0]), 77);
    let mut seen = (UserRegs::default(), false, false);
    c.env.reg.update_task(c.task, |rec| seen = (rec.task.ctx.uregs, rec.task.ctx.iret, rec.task.upcall_blocked)).unwrap();
    assert_eq!((seen.0.rip, seen.0.rcx, seen.0.r11, seen.0.rsp), (0x401_000, 5, 6, 0x7ff0_0000));
    assert!(seen.1, "iretq-маршрут");
    assert!(seen.2, "блокировка возвращена");
    // Враждебный кадр: rip в ядре — отказ, ничего не меняется.
    c.env.reg.update_task(c.task, |rec| rec.task.upcall_blocked = true).unwrap();
    put(frame_va, &UpcallFrame { regs: UserRegs { rip: 0xffff_8000_0000_1000, rsp: 0x7ff0_0000, ..regs }, ..Default::default() });
    let r = call_sparse(&c, &uc, abi::SYS_UPCALL_RETURN, [frame_va, 0, 0, 0, 0, 0]);
    assert!(decode_error(r).is_some());
    assert!(up_state(&c, c.task).1);
    // Невыровненный адрес и без usercopy.
    assert!(decode_error(call_sparse(&c, &uc, abi::SYS_UPCALL_RETURN, [frame_va + 3, 0, 0, 0, 0, 0])).is_some());
    assert!(decode_error(call(&c, abi::SYS_UPCALL_RETURN, [frame_va, 0, 0, 0, 0, 0])).is_some());
}
