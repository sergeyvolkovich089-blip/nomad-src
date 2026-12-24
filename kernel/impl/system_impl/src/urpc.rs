//! URPC-транспорт (шаг 23): донат воркера + upcall-точки.
//!
//! Идеи — User-Level RPC (Bershad, Anderson, Lazowska, Levy; ACM TOCS
//! 9(2), 1991), пересобранные под микроядро nomad:
//!
//! * **Данные — мимо ядра.** Кольцо сообщений живёт в памяти, попарно
//!   расшаренной между процессами (`MEM_ALLOC` + двойной `MEM_MAP`: AS-кап
//!   и есть «право посредника положить общее кольцо URPC в адресное
//!   пространство клиента»). Через ядро едут только управление и
//!   исполнитель: копирование данных ядром «не нужно и не достаточно»
//!   (§3.2 статьи) — типы и содержимое проверяют стабы юзерспейса.
//! * **Ядро — только реаллокация исполнителя** (Processor.Donate §3.1.2
//!   статьи): `WORKER_DONATE` переносит ТЕКУЩИЙ воркер в процесс-приёмник,
//!   `WORKER_RETURN` возвращает ровно к точке доната. Пока воркер в
//!   приёмнике, его сисколлы резолвят кап-таблицы ПРИЁМНИКА (эффективный
//!   процесс — см. `Task::effective_proc` и преамбулу диспетчера ядра),
//!   а принадлежность (kill, квоты WORKERS, счётчик задач) остаётся за
//!   владельцем-донором: донат — заём исполнителя, не переезд задачи.
//! * **Upcall-точка назначается самим приёмником**
//!   (`UPCALL_REGISTER`): донор не выбирает адрес входа — право DONATE на
//!   AS-капе даёт «зайти в чужую дверь», но не «зайти куда угодно».
//! * **Займы** — отдельная квота `TG_QUOTA_LOANS` группы ПРИЁМНИКА:
//!   принятый воркер не списывается из её WORKERS (воркер остаётся в
//!   квоте донора — work-conserving: полный WORKERS-лимит сервера не
//!   блокирует помощь клиентам), но предел займов защищает группу от
//!   донат-шторма. Глубина цепочки донатов (A→B→C) —
//!   `MAX_DONATION_DEPTH`.
//!
//! # Порядок локов
//!
//! Ячейка процесса (резолв/точка входа) -> [ОТПУСТИТЬ] -> слоты групп
//! (заряд займа; walk-up) -> [ОТПУСТИТЬ] -> лок реестра задач (стек
//! донатов + кадр) -> [ОТПУСТИТЬ] -> ячейка приёмника (CR3). Реестр задач
//! и ячейки процессов никогда не удерживаются вместе (как у `park_on`).
//! Никаких локов не удерживается через `VirtualMemory::set_as_current`
//! (загрузка CR3 под чужим локом — дедлок на shootdown).

use system_types::capability::{CapError, KernelObjectIndex, Rights, TypeRights as _};
use system_types::kobject::{AddressSpaceKObj, TaskKObj};
use system_types::process_table::ProcessError;
use system_types::task::{
    cap_handle_index, cap_handle_type, CapId, DonateFrame, IpcEntry, ProcessId,
};
use system_types::task_group::TG_QUOTA_LOANS;
use system_types::traits::arch::{Arch, TaskFrame as _};
use system_types::traits::vm::VirtualMemory as _;

use slotmap::Key as _;

use crate::abi::CapKind;
use crate::dispatch::{HandlerOutcome, Syscall, SyscallCtx};
use crate::syserr::{IpcError, SysError};

impl<'a, A: Arch> Syscall<'a, A> {
    /// `UPCALL_REGISTER(entry, user_stack)` — для СВОЕГО процесса.
    ///
    /// Валидация зеркалит `TASK_CTX_REGS` (контракт трамплина x86-64):
    /// вход ≠ 0 и выровнен на 16, стек ≠ 0. Повторная регистрация
    /// перезаписывает точку (обновление рантайма приёмника).
    pub fn ipc_upcall_register(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let (entry, stack) = (args[0], args[1]);
        let user = system_types::upcall::canonical_user;
        if !user(entry as u64) || entry & 0xF != 0 || !user(stack as u64) {
            return Err(SysError::BadArgument);
        }
        self.procs
            .with_process(ctx.proc, |p| p.set_ipc_entry(IpcEntry { entry, stack }))?;
        Ok(0)
    }

    /// `WORKER_DONATE(as_handle, as_kind)` — донат текущего воркера
    /// приёмнику (Processor.Donate статьи URPC).
    ///
    /// Фазы (каждая с полным откатом):
    /// 1. резолв AS-капа донора (право `DONATE`, бейдж едет в rdi входа);
    /// 2. приёмник — владелец AS; донат себе — `PROC_SAME_PROCESS`;
    /// 3. upcall-точка приёмника; под той же ячейкой воркер становится его
    ///    «задачей» — с этого места приёмник не умрёт до конца доната;
    /// 4. заряд займа `TG_QUOTA_LOANS` группе приёмника (walk-up);
    /// 5. снимок кадра -> стек донатов -> кадр на точку входа
    ///    (rdi = бейдж, rsi = донор);
    /// 6. CR3 приёмника — до возврата в user: sysret этого сисколла уже
    ///    исполняет код приёмника.
    ///
    /// Отказ фаз 4-5: заём и «задача» возвращаются, кадр не тронут.
    pub fn ipc_worker_donate(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<HandlerOutcome, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (space_obj, badge) = self.resolve_as_cap(ctx, args[0], kind, Rights::DONATE)?;
        let target = self
            .spaces
            .owner_of(space_obj)
            .ok_or(SysError::BadCapHandle(args[0]))?;
        if target == ctx.proc {
            // Донат себе — это обычный вызов, а не миграция: отказ
            // (модель `with_two_processes`/`CAP_MINT_INTO` — та же).
            return Err(SysError::Process(ProcessError::SameProcess));
        }
        // The thread counts as the host's task before anything is charged:
        // the last real task of the host may die right now, and a dead
        // process has no group to give the loan back to. It also keeps the
        // memory under the lent thread (аудит 2026-12-19).
        let entry = self
            .procs
            .with_process(target, |p| p.ipc_entry().inspect(|_| p.tasks_inc()))?
            .ok_or(SysError::Ipc(IpcError::NoUpcall))?;
        if let Err(e) = self.group_charge_of_proc(target, TG_QUOTA_LOANS, 1) {
            self.donation_task_dec(target, ctx.cpu);
            return Err(e);
        }
        // Кадр: снимок -> стек -> точка входа. Глубина исчерпана —
        // заём возвращается, кадр не тронут.
        let mut lent = false;
        let found = self.reg.with_task_mut(ctx.cpu, ctx.task, |rec| {
            let snapshot = rec.task.ctx.save_user_snapshot();
            let frame = DonateFrame { saved: snapshot, from_proc: ctx.proc, target_proc: target };
            if rec.task.donations.push(frame).is_ok() {
                // rdi = бейдж донат-капа (различение каналов,
                // Zircon-модель), rsi = донор — идентификация
                // передаётся ядром (как в статье: «identity of
                // the donating address space is made known to
                // the receiver by the kernel»).
                // Полигон 2026-12-06: трейс донат-перезапуска —
                // разводка «нулевых кадров» (кадр на точке входа
                // с rdi=badge: Owned-кап даёт badge=0 —
                // неотличим от «пропавших аргументов» без этого
                // трейса).
                crate::trace_point("ipc: donate-restart (rdi=badge rsi=donor)");
                rec.task
                    .ctx
                    .set_user_regs(entry.entry, entry.stack, badge as usize, donor_raw(ctx.proc));
                lent = true;
            }
        });
        if !lent {
            self.group_refund_of_proc(target, TG_QUOTA_LOANS, 1);
            self.donation_task_dec(target, ctx.cpu);
            found.map_err(SysError::Registry)?;
            return Err(SysError::Ipc(IpcError::DonateDepth));
        }
        // CR3 приёмника: с этого момента (до WORKER_RETURN) воркер
        // исполняется в AS приёмника; преамбула диспетчера подтвердит
        // CR3 на каждом следующем выборе задачи (эффективный процесс).
        self.procs.with_process(target, |p| p.vm().set_as_current())?;
        Ok(HandlerOutcome::Value(0))
    }

    /// `WORKER_RETURN(status)` — возврат воркера на один уровень доната.
    ///
    /// Снимок вершины стека восстанавливается (воркер продолжится ровно
    /// с точки доната; rax перезапишет `status` — результат этого
    /// сисколла), CR3 возвращается к процессу предыдущего уровня
    /// (`from_proc`), заём группы приёмника уровня возвращается.
    /// Вложенные донаты снимаются по одному: B, получив воркер у A и
    /// передав его C, возвращает его себе — и только потом A.
    pub fn ipc_worker_return(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<HandlerOutcome, SysError> {
        let status = args[0];
        // Снять ступень ДО всего остального: отказ — без побочных
        // эффектов (нет ступени — нет возврата).
        let mut popped: Option<(ProcessId, ProcessId)> = None;
        self.reg
            .with_task_mut(ctx.cpu, ctx.task, |rec| {
                if let Some(frame) = rec.task.donations.pop() {
                    // Вернулся сам: отзыв этой ступени исполнен.
                    rec.task.recall_pending = false;
                    rec.task.ctx.restore_user_snapshot(&frame.saved);
                    popped = Some((frame.from_proc, frame.target_proc));
                }
            })
            .map_err(SysError::Registry)?;
        let Some((from_proc, target_proc)) = popped else {
            return Err(SysError::Ipc(IpcError::NoDonation));
        };
        // Заём вернулся группе приёмника ЭТОЙ ступени.
        self.group_refund_of_proc(target_proc, TG_QUOTA_LOANS, 1);
        // CR3 — к процессу предыдущего уровня (для первого уровня —
        // владелец-донор; для вложенных — предыдущий приёмник).
        self.procs
            .with_process(from_proc, |p| p.vm().set_as_current())?;
        // Воркер покинул AS приёмника: его «задача» убывает (после
        // смены CR3 — teardown приёмника не тронет текущий контекст).
        self.donation_task_dec(target_proc, ctx.cpu);
        Ok(HandlerOutcome::Value(status))
    }

    /// `WORKER_RECALL(worker, worker_kind)` — право `SCHED` на капе задачи
    /// (шаг 24, «следующий шаг» из шага 23): принудительный отзыв
    /// одолженного воркера у приёмника.
    ///
    /// Асинхронно (safe-point модель): кадр и стек воркера принадлежат
    /// его ядру, поэтому отзыв исполняет БЕЗОПАСНАЯ ТОЧКА воркера — выход
    /// из сисколла (`dispatcher::core_syscall_impl`) или решение таймера
    /// о вытеснении (`dispatcher::maybe_preempt`): снимается верхняя
    /// ступень стека донатов (снимок кадра возвращается, воркер
    /// продолжится ровно с точки доната, rax = 0), заём `TG_QUOTA_LOANS`
    /// группы приёмника возмещается, CR3 возвращается к процессу
    /// предыдущего уровня. Повторный вызов идемпотентен; приговорённый
    /// (kill_pending) воркер не отзывается — казнь сильнее отзыва.
    pub fn worker_recall(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let object_id = self.resolve_cap_object::<TaskKObj>(ctx, args[0], kind, Rights::SCHED)?;
        let tid = crate::task::unpack_task_id(object_id).ok_or(SysError::BadCapHandle(args[0]))?;
        let mut has_donation = false;
        let mut killed = false;
        let mut scheduled = false;
        self.reg
            .update_task(tid, |rec| {
                has_donation = !rec.task.donations.is_empty();
                killed = rec.task.kill_pending;
                if has_donation && !killed && !rec.task.recall_pending {
                    rec.task.recall_pending = true;
                    scheduled = true;
                }
            })
            .map_err(SysError::Registry)?;
        if !has_donation {
            return Err(SysError::Ipc(IpcError::NoDonation));
        }
        if killed {
            return Err(SysError::Task(crate::syserr::TaskError::KillPending));
        }
        let _ = scheduled; // повторный вызов при живом флаге — идемпотентный успех
        Ok(0)
    }

    /// Ступень доната снята: воркер больше не исполняется в AS приёмника,
    /// его «задача» убывает. Была последней (процесс держался донатом) —
    /// teardown тем же швом, что смерть последней задачи.
    fn donation_task_dec(&self, target: ProcessId, cpu: system_types::traits::irq::CpuId) {
        let last = self.procs.with_process(target, |p| p.tasks_dec()).ok().flatten();
        if last.is_some()
            && let Some(teardown) = self.process_teardown
            && let Ok(Some(gone)) = self.procs.destroy_if_idle(target)
        {
            teardown(self, target, gone, cpu);
        }
    }

    /// Резолв AS-капа донора: (object id, бейдж капа) — как
    /// `resolve_channel_cap` ipc-группы, но для `AddressSpaceKObj`.
    /// Владельческий несёт весь набор типа (включая DONATE/CAPS),
    /// REF — своё сужение; бейдж REF-капа едет в rdi upcall-входа.
    fn resolve_as_cap(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        kind: CapKind,
        need: Rights,
    ) -> Result<(usize, u64), SysError> {
        if cap_handle_type(handle) != AddressSpaceKObj::OBJID {
            return Err(SysError::BadCapType {
                got: cap_handle_type(handle),
                want: AddressSpaceKObj::OBJID,
            });
        }
        let id = CapId::<AddressSpaceKObj>::new(cap_handle_index(handle));
        let found = self
            .procs
            .with_process_ref(ctx.proc, |p| match kind {
                CapKind::Owned => p
                    .owned_cap::<AddressSpaceKObj>(id)
                    .map(|d| (d.object_id(), AddressSpaceKObj::RIGHTS, 0u64)),
                CapKind::Ref => p.ref_cap::<AddressSpaceKObj>(id).map(|r| {
                    (
                        r.object_id(),
                        r.rights(),
                        r.badge().unwrap_or(0) as u64,
                    )
                }),
            })
            .map_err(SysError::Process)?;
        let Some((object_id, have, badge)) = found else {
            return Err(SysError::Cap(CapError::NotFound));
        };
        if !have.contains(need) {
            return Err(SysError::Cap(CapError::RightsMismatch));
        }
        Ok((object_id, badge))
    }
}

/// Сырой ключ ProcessId для rsi upcall-входа: стабилен на время жизни
/// процесса, диагностируется сервером (различение доноров сверх бейджа).
fn donor_raw(pid: ProcessId) -> usize {
    pid.data().as_ffi() as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi;
    use crate::dispatch::SyscallFlow;
    use crate::mock::{err, frame, ok, setup, Ctx, MockVm};
    use crate::syserr::code;
    use system_types::capability::CapabilityData;
    use system_types::task::Process;
    use system_types::task_group::TG_QUOTA_PROCS;

    /// Точка входа/стек upcall тестового сервера (требования — как у
    /// TASK_CTX_REGS: выровнен на 16, не ноль).
    const ENTRY: usize = 0x4000_0000;
    const STACK: usize = 0x7FF0_0000;

    /// ABI-кодировка ошибки (как SysResult::from_raw видит rax).
    fn encoded(c: u32) -> usize {
        usize::MAX - c as usize + 1
    }

    /// Потребление займов группы (usage) — через QUERY-кадр.
    fn loan_usage(c: &Ctx, group: usize) -> u64 {
        let sc = c.env.syscall();
        let ctx = c.env.ctx(c.task, c.pid);
        let mut f = frame(
            abi::SYS_TASK_GROUP_QUERY,
            [group, abi::CAP_KIND_OWNED, TG_QUOTA_LOANS, 0, 0, 0],
        );
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        f.aux
    }

    /// Сервер-приёмник в группе `group`: процесс, зарегистрированное AS,
    /// owned AS-кап у сервера (как если бы загрузчик отдал его создателю,
    /// а тот — серверу), задача с зарегистрированной upcall-точкой и
    /// REF(AS, DONATE, 0x42) в таблице клиента (донат-эндпоинт).
    /// Возврат: (процесс, донат-эндпоинт, owned AS-кап сервера).
    fn make_server(c: &Ctx, group: usize, entry: usize) -> (ProcessId, usize, usize) {
        let (vm, _state) = MockVm::new(0);
        let server = c
            .env
            .procs
            .create(Process::with_vm_and_group(vm, group))
            .unwrap();
        c.env.groups.charge(group, TG_QUOTA_PROCS, 1).unwrap();
        let as_obj = c.env.register_aspace(server);
        let owned = c
            .env
            .procs
            .with_process(server, |p| {
                p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(as_obj))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        // Upcall-точку регистрирует сам сервер — своим сисколлом.
        let s_task = c.env.spawn_running(server, 10);
        let s_ctx = c.env.ctx(s_task, server);
        let sc = c.env.syscall();
        let mut f = frame(abi::SYS_IPC_UPCALL_REGISTER, [entry, STACK, 0, 0, 0, 0]);
        assert_eq!(
            sc.dispatch(&s_ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        // Донат-эндпоинт клиенту: REF(server AS, DONATE, 0x42).
        let donate_cap = c
            .env
            .procs
            .with_two_processes(server, c.pid, |from, to| {
                Process::grant_reference::<AddressSpaceKObj>(
                    CapId::new(cap_handle_index(owned)),
                    from,
                    to,
                    Rights::DONATE,
                    Some(0x42),
                )
                .unwrap()
                .handle()
            })
            .unwrap();
        (server, donate_cap, owned)
    }

    /// The host dies while a thread is being lent to it: whoever comes
    /// first, its group has the loan back in the end.
    #[test]
    fn a_loan_to_a_dying_host_is_given_back() {
        let c = setup();
        let group = ok(&c, abi::SYS_TASK_GROUP_CREATE, [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0]);
        let group_object = c
            .env
            .procs
            .with_process_ref(c.pid, |p| {
                p.owned_cap(CapId::<system_types::kobject::TaskGroupKObj>::new(cap_handle_index(group))).unwrap().object_id()
            })
            .unwrap();
        for round in 0..20_000 {
            let (server, cap, _) = make_server(&c, group_object, ENTRY);
            let sc = c.env.syscall().with_process_teardown(|_, _, gone, _| drop(gone));
            let gate = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    gate.wait();
                    if c.env.procs.with_process(server, |p| p.tasks_dec()).unwrap().is_some() {
                        drop(c.env.procs.destroy_if_idle(server).unwrap());
                    }
                });
                gate.wait();
                let ctx = c.env.ctx(c.task, c.pid);
                let mut f = frame(abi::SYS_IPC_WORKER_DONATE, [cap, abi::CAP_KIND_REF, 0, 0, 0, 0]);
                sc.dispatch(&ctx, &mut f, &mut task_manager::ready_queue::ReadyQueue::new(0));
                if f.result == 0 {
                    let mut f = frame(abi::SYS_IPC_WORKER_RETURN, [0; 6]);
                    sc.dispatch(&ctx, &mut f, &mut task_manager::ready_queue::ReadyQueue::new(0));
                    assert_eq!(f.result, 0);
                }
            });
            assert_eq!(loan_usage(&c, group), 0, "round {round}: a dead host still holds a loan");
            assert!(c.env.procs.with_process_ref(server, |_| ()).is_err(), "round {round}: the host outlived its last task");
            let mut last = 0;
            while let Some((number, tid, owner)) = c.env.reg.next_task(last) {
                last = number;
                if owner == server {
                    drop(c.env.reg.exit(c.env.me, tid).unwrap());
                }
            }
            c.env.spaces.release_owned_by(server);
            c.env.groups.refund(group_object, TG_QUOTA_PROCS, 1);
            ok(&c, abi::SYS_CAP_DESTROY, [cap, 0, 0, 0, 0, 0]);
        }
    }

    /// Сервер без upcall-точки (для отказа IPC_NO_UPCALL): AS + owned-кап +
    /// донат-эндпоинт, но `UPCALL_REGISTER` не вызывался.
    fn make_silent_server(c: &Ctx) -> (ProcessId, usize, usize) {
        let (vm, _state) = MockVm::new(0);
        let server = c
            .env
            .procs
            .create(Process::with_vm_and_group(vm, c.env.root_group))
            .unwrap();
        c.env
            .groups
            .charge(c.env.root_group, TG_QUOTA_PROCS, 1)
            .unwrap();
        let as_obj = c.env.register_aspace(server);
        let owned = c
            .env
            .procs
            .with_process(server, |p| {
                p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(as_obj))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        let donate_cap = c
            .env
            .procs
            .with_two_processes(server, c.pid, |from, to| {
                Process::grant_reference::<AddressSpaceKObj>(
                    CapId::new(cap_handle_index(owned)),
                    from,
                    to,
                    Rights::DONATE,
                    Some(0x42),
                )
                .unwrap()
                .handle()
            })
            .unwrap();
        (server, donate_cap, owned)
    }

    /// Прогнать донат от имени задачи клиента; результат кадра.
    fn donate(c: &Ctx, task: system_types::task::TaskId, cap: usize, kind: usize) -> usize {
        let sc = c.env.syscall();
        let ctx = c.env.ctx(task, c.pid);
        let mut f = frame(abi::SYS_IPC_WORKER_DONATE, [cap, kind, 0, 0, 0, 0]);
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        f.result
    }

    /// Прогнать возврат от имени задачи клиента; результат кадра.
    fn worker_return(c: &Ctx, task: system_types::task::TaskId, status: usize) -> usize {
        let sc = c.env.syscall();
        let ctx = c.env.ctx(task, c.pid);
        let mut f = frame(abi::SYS_IPC_WORKER_RETURN, [status, 0, 0, 0, 0, 0]);
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        f.result
    }

    #[test]
    fn upcall_register_stores_entry_and_validates_args() {
        let c = setup();
        // Регистрация: вход/стек доезжают до процесса вызывателя.
        assert_eq!(
            ok(&c, abi::SYS_IPC_UPCALL_REGISTER, [ENTRY, STACK, 0, 0, 0, 0]),
            0
        );
        let registered = c
            .env
            .procs
            .with_process_ref(c.pid, |p| p.ipc_entry())
            .unwrap();
        assert_eq!(
            registered,
            Some(IpcEntry {
                entry: ENTRY,
                stack: STACK
            })
        );
        // Повторная регистрация перезаписывает (обновление рантайма).
        assert_eq!(
            ok(
                &c,
                abi::SYS_IPC_UPCALL_REGISTER,
                [ENTRY + 0x10, STACK, 0, 0, 0, 0]
            ),
            0
        );
        assert_eq!(
            c.env
                .procs
                .with_process_ref(c.pid, |p| p.ipc_entry())
                .unwrap()
                .map(|e| e.entry),
            Some(ENTRY + 0x10)
        );
        // Контракт трамплина: нулевой/невыровненный вход, нулевой стек.
        for bad in [
            [0usize, STACK, 0, 0, 0, 0],
            [ENTRY | 1, STACK, 0, 0, 0, 0],
            [ENTRY, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(
                err(&c, abi::SYS_IPC_UPCALL_REGISTER, bad),
                code::BAD_ARGUMENT,
                "кривые entry/stack обязаны отклоняться: {bad:?}"
            );
        }
    }

    #[test]
    fn donate_switches_frame_charges_loan_and_return_restores() {
        let c = setup();
        let (_server, donate_cap, _owned) = make_server(&c, c.env.root_group, ENTRY);
        // Донат: кадр воркера переходит на точку входа сервера,
        // rdi = бейдж эндпоинта, rsi = донор.
        assert_eq!(
            donate(&c, c.task, donate_cap, abi::CAP_KIND_REF),
            0,
            "донат обязан пройти"
        );
        let mut donor_seen = 0usize;
        c.env
            .reg
            .with_task_mut(c.env.me, c.task, |rec| {
                assert_eq!(rec.task.ctx.entry, ENTRY, "кадр — на точке входа сервера");
                assert_eq!(rec.task.ctx.user_stack, STACK, "стек — серверный");
                assert_eq!(rec.task.ctx.user_arg0, 0x42, "rdi = бейдж донат-капа");
                donor_seen = rec.task.ctx.user_arg1;
                assert_eq!(rec.task.donations.len(), 1, "ступень доната в стеке");
            })
            .unwrap();
        assert_eq!(
            donor_seen,
            donor_raw(c.pid),
            "rsi = донор (ядро передаёт идентичность)"
        );
        // Заём числится группе сервера (root — как у обоих в тесте).
        assert_eq!(loan_usage(&c, c.group), 1, "TG_QUOTA_LOANS заряжен");
        // Возврат: снимок восстановлен, rax = status, заём вернулся.
        assert_eq!(worker_return(&c, c.task, 7), 7);
        c.env
            .reg
            .with_task_mut(c.env.me, c.task, |rec| {
                assert_eq!(rec.task.donations.len(), 0, "стек донатов пуст");
                assert_eq!(
                    rec.task.ctx.entry, 0,
                    "кадр восстановлен снимком (entry донора)"
                );
            })
            .unwrap();
        assert_eq!(loan_usage(&c, c.group), 0, "заём возвращён");
    }

    #[test]
    fn donate_rejects_no_entry_no_rights_and_self() {
        let c = setup();
        // Нет upcall-точки — донат невозможен.
        let (_silent, silent_cap, _so) = make_silent_server(&c);
        assert_eq!(
            err(
                &c,
                abi::SYS_IPC_WORKER_DONATE,
                [silent_cap, abi::CAP_KIND_REF, 0, 0, 0, 0]
            ),
            code::IPC_NO_UPCALL,
            "без зарегистрированной точки входа — отказ"
        );
        // REF без права DONATE — не эндпоинт: отдельная раздача с MAP из
        // того же owned AS-капа сервера (источник общий, права разные).
        let (server, _donate_cap, owned) = make_server(&c, c.env.root_group, ENTRY);
        let map_only = c
            .env
            .procs
            .with_two_processes(server, c.pid, |from, to| {
                Process::grant_reference::<AddressSpaceKObj>(
                    CapId::new(cap_handle_index(owned)),
                    from,
                    to,
                    Rights::MAP,
                    Some(0),
                )
                .unwrap()
                .handle()
            })
            .unwrap();
        assert_eq!(
            err(
                &c,
                abi::SYS_IPC_WORKER_DONATE,
                [map_only, abi::CAP_KIND_REF, 0, 0, 0, 0]
            ),
            code::CAP_RIGHTS_MISMATCH,
            "MAP-право не даёт доната"
        );
        // Донат себе — это обычный вызов, не миграция.
        assert_eq!(
            err(
                &c,
                abi::SYS_IPC_WORKER_DONATE,
                [c.aspace, abi::CAP_KIND_OWNED, 0, 0, 0, 0]
            ),
            code::PROC_SAME_PROCESS,
            "донат в собственный AS бессмыслен"
        );
        // За отказы до фазы займа — ничего не списано.
        assert_eq!(loan_usage(&c, c.group), 0);
    }

    #[test]
    fn donate_depth_is_capped_at_two_levels() {
        let c = setup();
        let (_b, cap_b, _ob) = make_server(&c, c.env.root_group, ENTRY);
        let (_c2, cap_c, _oc) = make_server(&c, c.env.root_group, ENTRY + 0x10);
        // A -> B (уровень 1).
        assert_eq!(donate(&c, c.task, cap_b, abi::CAP_KIND_REF), 0);
        // B -> C (уровень 2; в проде — из эффективного B, механика та же).
        assert_eq!(donate(&c, c.task, cap_c, abi::CAP_KIND_REF), 0);
        assert_eq!(loan_usage(&c, c.group), 2, "два займа — два уровня");
        // Третий уровень — глубина исчерпана.
        assert_eq!(
            donate(&c, c.task, cap_c, abi::CAP_KIND_REF),
            encoded(code::IPC_DONATE_DEPTH),
            "третья ступень обязана отклоняться"
        );
        // Возвраты снимают по уровню: C -> B -> A.
        assert_eq!(worker_return(&c, c.task, 1), 1);
        assert_eq!(loan_usage(&c, c.group), 1);
        assert_eq!(worker_return(&c, c.task, 2), 2);
        assert_eq!(loan_usage(&c, c.group), 0);
        c.env
            .reg
            .with_task_mut(c.env.me, c.task, |rec| {
                assert_eq!(rec.task.donations.len(), 0);
                assert_eq!(rec.task.ctx.entry, 0, "исходный кадр в конце цепочки");
            })
            .unwrap();
    }

    #[test]
    fn return_without_donation_is_rejected() {
        let c = setup();
        assert_eq!(
            err(&c, abi::SYS_IPC_WORKER_RETURN, [0, 0, 0, 0, 0, 0]),
            code::IPC_NO_DONATION,
            "возврат без активного доната — отказ"
        );
    }

    #[test]
    fn loans_limit_denies_second_donate_until_return() {
        let c = setup();
        // Дочерняя группа с лимитом займов 1; сервер — её член.
        let g = ok(
            &c,
            abi::SYS_TASK_GROUP_CREATE,
            [c.group, abi::CAP_KIND_OWNED, 0, 0, 0, 0],
        );
        assert_eq!(
            ok(
                &c,
                abi::SYS_TASK_GROUP_LIMIT,
                [g, abi::CAP_KIND_OWNED, TG_QUOTA_LOANS, 1, 0, 0]
            ),
            0
        );
        // object id дочерней группы по хендлу создателя: индекс — в
        // младших битах хендла, тип — TaskGroupKObj.
        let child_id =
            system_types::task_group::TaskGroupTable::group_object_id(cap_handle_index(g));
        let (_server, donate_cap, _owned) = make_server(&c, child_id, ENTRY);
        assert_eq!(loan_usage(&c, g), 0);
        // Первый донат — единственный заём, второй упирается в лимит.
        assert_eq!(donate(&c, c.task, donate_cap, abi::CAP_KIND_REF), 0);
        assert_eq!(loan_usage(&c, g), 1);
        let other = c.env.spawn_running(c.pid, 5);
        assert_eq!(
            donate(&c, other, donate_cap, abi::CAP_KIND_REF),
            encoded(code::TASK_GROUP_QUOTA),
            "лимит займов дочерней группы (walk-up) обязан отказать"
        );
        // Возврат освобождает заём — ретрай проходит.
        assert_eq!(worker_return(&c, c.task, 0), 0);
        assert_eq!(loan_usage(&c, g), 0);
        assert_eq!(donate(&c, other, donate_cap, abi::CAP_KIND_REF), 0);
        assert_eq!(loan_usage(&c, g), 1);
    }

    #[test]
    fn cap_mint_into_provisions_target_and_rejects_self() {
        let c = setup();
        // Загрузчик-клиент держит owned AS-кап сервера (AS_CREATE отдал бы
        // его создателю — здесь вставлен напрямую, как в проде): право CAPS
        // на владельческом капе есть из набора типа.
        let (vm, _state) = MockVm::new(0);
        let server = c
            .env
            .procs
            .create(Process::with_vm_and_group(vm, c.env.root_group))
            .unwrap();
        c.env
            .groups
            .charge(c.env.root_group, TG_QUOTA_PROCS, 1)
            .unwrap();
        let as_obj = c.env.register_aspace(server);
        let server_as_cap = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(as_obj))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        // Раздача: REF(свой AS, MAP, 0x77) в таблицу СЕРВЕРА.
        let minted = ok(
            &c,
            abi::SYS_CAP_MINT_INTO,
            [
                server_as_cap,
                abi::CAP_KIND_OWNED,
                c.aspace,
                abi::CAP_KIND_OWNED,
                Rights::MAP.bits() as usize,
                0x77,
            ],
        );
        // Ссылка живёт в таблице сервера с сужением и бейджем.
        let found = c
            .env
            .procs
            .with_process_ref(server, |p| {
                p.ref_cap::<AddressSpaceKObj>(CapId::new(cap_handle_index(minted)))
                    .map(|r| (r.object_id(), r.rights(), r.badge()))
            })
            .unwrap();
        let own_as_obj = c
            .env
            .procs
            .with_process_ref(c.pid, |p| {
                p.owned_cap::<AddressSpaceKObj>(CapId::new(cap_handle_index(c.aspace)))
                    .map(|d| d.object_id())
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            found,
            Some((own_as_obj, Rights::MAP, Some(0x77))),
            "REF приземлился в таблицу приёмника с сужением и бейджем"
        );
        // Счётчик ссылок источника учитывает раздачу: 1 (владелец) + 1.
        let src_count = c
            .env
            .procs
            .with_process_ref(c.pid, |p| {
                p.owned_cap::<AddressSpaceKObj>(CapId::new(cap_handle_index(c.aspace)))
                    .map(|d| d.reference_count())
            })
            .unwrap()
            .unwrap();
        assert_eq!(src_count, 2, "владение + одна раздача");
        // Самому себе раздавать нечем — это обычный CAP_MINT.
        assert_eq!(
            err(
                &c,
                abi::SYS_CAP_MINT_INTO,
                [
                    c.aspace,
                    abi::CAP_KIND_OWNED,
                    c.aspace,
                    abi::CAP_KIND_OWNED,
                    Rights::MAP.bits() as usize,
                    0,
                ]
            ),
            code::PROC_SAME_PROCESS
        );
        // Кап приёмника без права CAPS — не полномочие раздачи: REF на
        // AS-кап сервера с правом MAP не открывает его таблицы.
        let no_caps = ok(
            &c,
            abi::SYS_CAP_MINT,
            [
                server_as_cap,
                abi::CAP_KIND_OWNED,
                Rights::MAP.bits() as usize,
                0,
                0,
                0,
            ],
        );
        assert_eq!(
            err(
                &c,
                abi::SYS_CAP_MINT_INTO,
                [
                    no_caps,
                    abi::CAP_KIND_REF,
                    c.aspace,
                    abi::CAP_KIND_OWNED,
                    Rights::MAP.bits() as usize,
                    0,
                ]
            ),
            code::CAP_RIGHTS_MISMATCH,
            "MAP-кап приёмника не открывает его таблицы"
        );
    }

    /// the donated frame leaves by sysretq with this rip and rsp.
    #[test]
    fn audit_upcall_register_rejects_a_non_canonical_entry() {
        let c = setup();
        assert_eq!(
            err(&c, abi::SYS_IPC_UPCALL_REGISTER, [1 << 47, 0xffff_8000_0000_1000, 0, 0, 0, 0]),
            code::BAD_ARGUMENT
        );
    }
}
