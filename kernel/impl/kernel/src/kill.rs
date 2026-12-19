//! Kill/exit (п.6/п.7 дорожной карты): смерть задачи и teardown.
//! Шаг 24: смерть — СОБЫТИЕ (EXIT_BIND), фолт — сообщение супервизору
//! (FAULT_BIND + TASK_RESUME), казнь чужой задачи — safe-point модель
//! (kill-очередь + точки в dispatcher).
//!
//! ## Фолт-контракт (п.6)
//!
//! Юзерский fault (#PF вне fault-suppression, #GP, #UD, ...) больше не
//! паникует ядро: arch-слой зовёт [`FAULT_HOOK`] с вектором и кадром;
//! ядро re'ит задачу-жертву (текущий `CURRENT`) и уходит в диспетчер
//! (idle или следующая). Ядро умирает только если fault из kernel-CS
//! (баг ядра — дамп и halt, как раньше).
//!
//! ## TASK_EXIT (п.7)
//!
//! Сисколл `SYS_TASK_EXIT(status)`:добровольный выход — тот же reap +
//! teardown ресурсов: kernel-стек (пейджер, 16К — возврат отложен в
//! idle-континуации, см. ниже), owned-капы и адресное пространство
//! процесса-владельца (если задача была последней).
//!
//! ## Порядок teardown (контракт реестра/пейджера)
//!
//! 1. `NotificationTable::reap` — отцепить wait-узлы, `registry.exit`
//!    (только home-ядро: п.18 разнесёт кросс-ядерные kill'ы через
//!    IPI-запрос + safe-point).
//! 2. `syscall::clear_current` + CURRENT=None — ДО освобождения стека
//!    (stale-слоты = use-after-free).
//! 3. Drop записи: разрушает Task (интрузивные ссылки уже отцеплены
//!    reap'ом), возвращает slab-слот.
//! 4. Отложенный возврат kernel-стека (п.10, частично): свободить стек
//!    НЕЛЬЗЯ пока на нём исполняются (пути TASK_EXIT/фолта сами на нём
//!    стоят) — физ-базис стека кладётся в per-CPU слот
//!    `pending_stack`, а idle-континуация этого CPU (уже на idle-стеке,
//!    стек задачи покинут) возвращает блок пейджеру
//!    `free_block_at`-ом. Оба kill-пути сходятся в idle_loop → оба
//!    обслужены одним потребителем.
//! 5. Процесс: счётчик живых задач (п.7 доработка: `Process::tasks_dec`)
//!    сказал «последняя» → `ProcessTable::destroy` — owned-капы дропнутся;
//!    записи SPACES снимаются (п.7; шаг 21 AS_CREATE — и по ВЛАДЕЛЬЦУ
//!    записи: у AS_CREATE-процесса нет собственного AS-капа, он у
//!    загрузчика), AS разбирается teardown'ом (п.10,
//!    шаг 11: PT-кадры — пулу); шаг 12 — чужие REF-капы на AS
//!    умирающего владельца гасятся sweep'ом под серий-локом
//!    деривации (`system_impl::cap::revoke_refs_of_dead_owner`):
//!    держатели теряют кап, а не носят инертный хендл. Шаг 14:
//!    ведро умершего AS роняется и в unmap-реестре
//!    (`UnmapRegistry::forget_space`) — места отображений мёртвого
//!    AS перестают что-либо означать, а sweep ревокации не должен
//!    искать мёртвые пространства.

use spin::Once;

use memory_allocator::page_manager::order::Order;

use system_impl::cap::revoke_refs_of_dead_owner;
use system_types::capability::KernelObjectIndex as _;
use system_types::kobject::{AddressSpaceKObj, ChannelKObj, SyncKObj};
use system_types::task::{ExitBinding, NotifyTarget, ProcessId, TaskId, TASK_DEATH_KILL};
use system_types::traits::arch::Arch;
use system_types::traits::arch::TaskFrame as _;
use system_types::traits::irq::CpuId;
use system_types::traits::vm::{PhysicalAddress, SystemPageAllocator};

use task_manager::notification::NotificationTable;
use task_manager::registry::TaskRegistry;
use task_manager::ReadyQueueOps;

// ---------- Хук фолта (вызывает arch-слой) ----------

/// Обработчик юзерского фолта: `fn(vector, errcode, rip)` — ядро
/// регистрирует на boot'е. `Err` от хука = fault в kernel-CS (паника).
pub type FaultHook = fn(vector: u32, errcode: u64, rip: u64);

static FAULT_HOOK: Once<FaultHook> = Once::new();

/// Регистрация хука (boot, до включения прерываний).
pub fn set_fault_hook(f: FaultHook) {
    FAULT_HOOK.call_once(|| f);
}



// ---------- Смерть задачи ----------

/// Контекст kill-вызова: кого убираем (текущая задача диспетчера).
/// `proc` — ЭФФЕКТИВНЫЙ процесс на момент смерти (диагностика);
/// Шаг 23 (URPC): донат-воркер исполняется в чужом AS — счётчики,
/// квоты и teardown идут по ВЛАДЕЛЬЦУ, которого kill-путь читает из
/// записи задачи (`boxed.task.owner`), не из этого поля.
pub struct KillCtx {
    pub cpu: CpuId,
    pub task: TaskId,
    pub proc: ProcessId,
}

/// Размер kernel-стека задачи в кадрах (байт — см. boot: alloc_frames(4)).
/// `pub(crate)`: спавн-клей (`crate::spawn`) сверяет свою константу с этой.
pub(crate) const KSTACK_FRAMES: usize = 4;
const KSTACK_ORDER: u8 = 2;

/// Убрать задачу: reap + слоты + teardown.
///
/// Вызывается (а) фолт-хуком для CURRENT, (б) SYS_TASK_EXIT.
/// Возврат — «задача мертва, диспетчер может выбирать дальше».
/// Паника ядра невозможна отсюда: teardown-ошибки логируются, не
/// роняют систему (задача всё равно мертва).
pub fn kill_task<A>(
    ctx: &KillCtx,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) where
    A: Arch,
    A::Context: Send + Sync,
{
    // 1. Reap: отцепить wait-узлы (если припаркована — фолт в
    //    kernel-сессии задачи: Running) и вынуть запись из реестра.
    //    Дубликат-выход (задача уже мертва) — RegistryError::Unknown,
    //    молча выходим: второй фолт того же кадра невозможен (CS
    //    проверяется до хука), но SYS_TASK_EXIT после фолта — да.
    let boxed = match nt.reap(reg, ctx.cpu, ctx.task) {
        Ok(b) => b,
        Err(_) => return,
    };
    // Retire the scheduler's entry before EXIT_BIND wakes a caller
    // that can create a new task in the same registry slot.
    queue.forget_task(ctx.task);
    teardown_dead(ctx.cpu, boxed, reg, nt, queue);
}

/// Шаг 24 (TASK_KILL): разбор приговора из kill-очереди — казнь
/// НЕ-исполняющейся задачи с ЛЮБОГО ядра (запись никем не исполняется:
/// kill_pending держит выбор мимо неё). Отличие от `kill_task` —
/// кросс-ядерный reap (`reap_any`) и НЕТ чистки CURRENT-слотов (жертва
/// не текущая). Смерть срабатывает EXIT_BIND жертвы.
///
/// `false` — CPU жертвы ещё не сошёл с её стека, казнь надо повторить.
pub fn kill_foreign<A>(
    cpu: CpuId,
    tid: TaskId,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) -> bool
where
    A: Arch,
    A::Context: Send + Sync,
{
    let boxed = match nt.reap_any(reg, tid) {
        Ok(boxed) => boxed,
        Err(task_manager::registry::RegistryError::OnCpu(_)) => return false,
        // Запись ушла (казнена другим/сама) или снова исполняется — её
        // убьёт собственный CPU.
        Err(_) => return true,
    };
    teardown_dead_impl(cpu, boxed, false, reg, nt, queue);
    true
}

/// Шаг 24: разобрать kill-очередь (диспетчер: после dispatch, idle,
/// wake-IPI). `true` — остались жертвы, чей CPU ещё на их стеке:
/// вызывающий повторяет, отпустив все локи (тот CPU доходит до свитча
/// сам, но ему нужны локи и подтверждение shootdown).
pub fn drain_pending<A>(
    cpu: CpuId,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) -> bool
where
    A: Arch,
    A::Context: Send + Sync,
{
    let mut left = false;
    for (tid, word) in system_impl::kill_flow::take_all() {
        if !kill_foreign(cpu, tid, reg, nt, queue) {
            system_impl::kill_flow::put_back(tid, word);
            left = true;
        }
    }
    left
}

/// Шаг 24: доставить событие задачи по цели привязки
/// (EXIT_BIND/FAULT_BIND). Слово — причина (`TASK_DEATH_*`|нагрузка или
/// вектор фолта), бейдж — бейдж привязки. Цель-SyncKObj — будит одного
/// ожидающего (SLEEP_WAKE-семантика); цель-ChannelKObj — сообщение в
/// канал + пробуждение ждущих получателей (мёртвый канал/очередь —
/// молча: подписчик мог умереть раньше события).
pub fn fire_task_bind<A>(
    target: &NotifyTarget,
    word: usize,
    cpu: CpuId,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) where
    A: Arch,
    A::Context: Send + Sync,
{
    match *target {
        NotifyTarget::Sleep(qid, badge) => {
            let _ = nt.signal(reg, qid, badge, cpu, queue);
        }
        NotifyTarget::Channel(object_id, badge) => {
            let Some(channels) = crate::boot::CHANNELS.get() else {
                return;
            };
            let Ok(channel) = channels.get(object_id) else {
                return;
            };
            let msg = system_types::channel::Message::plain(word, badge as u64);
            if !channel.is_closed() && !channel.is_revoked() && channel.try_push(msg).is_ok() {
                signal_task_channel(&channel, cpu, reg, nt, queue);
            }
        }
    }
}

fn signal_task_channel<A: Arch>(
    channel: &system_types::channel::KernelChannel,
    cpu: CpuId,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) where
    A::Context: Send + Sync,
{
    let _ = nt.signal(reg, channel.recv_q, 1, cpu, queue);
    if let Some((qid, badge)) = channel.notify_target() {
        let _ = nt.signal(reg, qid, badge, cpu, queue);
    }
}

/// Общий teardown мёртвой записи (оба kill-пути): займы донатов, стеки,
/// счётчики процесса, EXIT_BIND. `boxed` — запись, изъятая из реестра
/// (reap/reap_any уже отцепили интрузивные узлы).
fn teardown_dead<A>(
    cpu: CpuId,
    boxed: task_manager::registry::RecordBox<A>,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) where
    A: Arch,
    A::Context: Send + Sync,
{
    teardown_dead_impl(cpu, boxed, true, reg, nt, queue)
}

/// См. `teardown_dead`. `current` — жертва была ТЕКУЩЕЙ задачей этого
/// CPU (exit/фолт-пути): CURRENT-слоты гасим (её ctx больше не валиден).
/// Казнь из kill-очереди (`kill_foreign`) слоты НЕ трогает: текущая на
/// этом CPU — другая задача.
#[allow(clippy::too_many_arguments)]
fn teardown_dead_impl<A>(
    cpu: CpuId,
    mut boxed: task_manager::registry::RecordBox<A>,
    current: bool,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) where
    A: Arch,
    A::Context: Send + Sync,
{
    // Шаг 24: слово смерти и подписка — из записи (точки смерти пишут
    // их ДО казни: TASK_EXIT/TASK_KILL — сисколлы, фолт — хук).
    // 0 — смерти не назначали (ранний boot-путь): для наблюдателя это
    // «убита без слова» — сообщаем TASK_DEATH_KILL.
    let death_word = if boxed.task.death_word == 0 {
        TASK_DEATH_KILL
    } else {
        boxed.task.death_word
    };
    let death_bind = boxed.task.death_bind.take();
    // Шаг 23 (URPC): счётчики и teardown — по ВЛАДЕЛЬЦУ, а не по
    // эффективному процессу (донат-воркер может умирать в чужом AS;
    // слот CURRENT хранит приёмника — он тут НЕ хозяин).
    let owner = boxed.task.owner;
    // Шаг 23: незакрытые донаты — вернуть займы. Каждая ступень стека
    // заряжена группе своего приёмника (`TG_QUOTA_LOANS`); смерть
    // воркера в чужом AS — единственный путь, когда возврата не будет
    // (WORKER_RETURN уже некому звать). Группа мёртвого приёмника уже
    // могла уйти — refund сатурируется в ноль молча.
    if let (Some(procs), Some(groups)) =
        (crate::boot::PROCS.get(), crate::boot::TASK_GROUPS.get())
    {
        for frame in boxed.task.donations.iter() {
            if let Ok(Some(g)) = procs.with_process_ref(frame.target_proc, |p| p.group()) {
                groups.refund(g, system_types::task_group::TG_QUOTA_LOANS, 1);
            }
        }
    }
    // «Задачи» воркера у приёмников тоже убывают (инкремент — в
    // WORKER_DONATE): процесс, который держался донатом, разбирается.
    for frame in boxed.task.donations.iter() {
        donation_task_dec(frame.target_proc, cpu, reg, nt, queue);
    }
    // 2. Слоты: жертва была текущей — её ctx больше не валиден.
    //    Казнь из kill-очереди — текущая другая, слоты живут дальше.
    if current {
        arch_x86::syscall::clear_current();
    }
    // 3. Отложенный возврат kernel-стека (п.10): физ-базис 16К-блока —
    //    в per-CPU слот; свободит idle-континуация (шаг 4 доки модуля).
    //    TASK_EXIT-путь ещё ИСПОЛНЯЕТСЯ на этом стеке — инлайн-освобождение
    //    отдало бы кадры под чужую аллокацию поверх живого стека.
    let stack = kstack_block_of(boxed.task.kernel_stack.as_usize());
    if let Some(phys) = stack.filter(|_| current) {
        arch_x86::percpu::defer_stack_free(phys);
    }
    // 3.5 И11: XSAVE-кадр юзера — ДАННЫЕ, не исполняемый стек: возврат
    //    инлайн (запись задачи ниже дропается — ссылок на кадр больше
    //    нет; запись через HHDM от CR3 задачи не зависит).
    let fpu_area = boxed.task.ctx.fpu_frame();
    // 4. Drop записи: разрушает Task (интрузивные ссылки уже отцеплены
    //    reap'ом), возвращает slab-слот.
    drop(boxed);
    // Чужая жертва со своего стека уже ушла (не current): свободить
    // инлайн. Per-CPU слот ОДИН, а один проход казнит много задач —
    // отложенный возврат терял все стеки кроме последнего (аудит 2026-12-19).
    if let Some(phys) = stack.filter(|_| !current) {
        kstack_free(phys, KSTACK_ORDER);
    }
    free_fpu_frame(fpu_area);
    // 5. Процесс (п.7 доработка): счётчик живых задач решает — последняя?
    //    Ячейка может быть уже изъята (двойной kill-путь) — молча.
    //    Шаг 22: вместе с dec читаем ГРУППУ владельца (под той же ячейкой,
    //    лок отпускаем ДО групповых слотов — порядок локов сисколл-слоя):
    //    смерть контекста возвращает группе WORKERS, смерть последней
    //    задачи — PROCS (заряды — AS_CREATE/TASK_CTX_CREATE).
    if let Some(procs) = crate::boot::PROCS.get() {
        let died = procs.with_process(owner, |p| (p.tasks_dec(), p.group()));
        match died {
            Ok((decided, group)) => {
                // WORKERS: контекст умер — квота группы вернулась (boot-
                // спавн init не заряжался: возврат сатурируется в ноль).
                if let Some(g) = group
                    && let Some(groups) = crate::boot::TASK_GROUPS.get()
                {
                    groups.refund(g, system_types::task_group::TG_QUOTA_WORKERS, 1);
                }
                if let Some(()) = decided {
                    // Последняя задача: teardown процесса. owned-капы дропнутся
                    // с боксом; AS разбирается явно (п.10) — see ниже.
                    // Шаг 24 (фикс регрессии шага 23): разбираем ВЛАДЕЛЬЦА
                    // (донат-воркер умирает в чужом AS — ctx.proc хранит
                    // приёмника; сносил бы чужой процесс).
                    match procs.destroy_if_idle(owner) {
                        Ok(Some(gone)) => finish_process_teardown(gone, owner, procs, cpu, reg, nt, queue),
                        Ok(None) => {}
                        Err(e) => crate::boot::trace(&alloc::format!(
                            "kill: destroy процесса {:?}: {:?}",
                            owner, e
                        )),
                    }
                }
            }
            Err(_) => {} // ячейки нет — её уже разобрали
        }
    }
    // Шаг 24 (EXIT_BIND): смерть доставлена — разбудить хендл сна или
    // положить сообщение в канал (бейдж различает жертву). Вызов —
    // последним: до него все ресурсы жертвы уже разобраны, подписчик
    // видит CONSISTENT картину (последняя задача — процесс снесён).
    match death_bind {
        Some(ExitBinding::Sleep(qid, badge)) => {
            let _ = nt.signal(reg, qid, badge, cpu, queue);
        }
        Some(ExitBinding::Channel(reservation, badge)) => {
            if let Some(channel) = reservation.deliver(death_word, badge) {
                signal_task_channel(&channel, cpu, reg, nt, queue);
            }
        }
        None => {}
    }
}

/// CAP_REVOKE/CAP_DESTROY_OWNED can retire a child before its first
/// context exists. The syscall dispatcher may already hold a run queue,
/// so wakes from this teardown go through the existing mailbox path.
pub(crate) fn retire_idle_process(
    sc: &system_impl::dispatch::Syscall<'_, arch_x86::X86_64>,
    owner: ProcessId,
    gone: alloc::boxed::Box<system_types::task::Process<arch_x86::X86_64>>,
    cpu: CpuId,
) {
    let mut queue = crate::boot::MailboxWake { nt: sc.nt };
    finish_process_teardown(gone, owner, sc.procs, cpu, sc.reg, sc.nt, &mut queue);
}

/// Донат-воркер покинул AS приёмника (WORKER_RETURN, отзыв, смерть):
/// «задача» приёмника убывает. Была последней (процесс держался донатом) —
/// teardown: иначе анонимная память ушла бы в пул раньше TLB, пока в ней
/// ещё исполняется одолженный воркер (аудит 2026-12-19).
pub(crate) fn donation_task_dec<A: Arch>(
    target: ProcessId,
    cpu: CpuId,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) where
    A::Context: Send + Sync,
{
    let Some(procs) = crate::boot::PROCS.get() else { return };
    let last = procs.with_process(target, |p| p.tasks_dec()).ok().flatten();
    if last.is_some()
        && let Ok(Some(gone)) = procs.destroy_if_idle(target)
    {
        finish_process_teardown(gone, target, procs, cpu, reg, nt, queue);
    }
}

fn finish_process_teardown<A: Arch>(
    mut gone: alloc::boxed::Box<system_types::task::Process<arch_x86::X86_64>>,
    owner: ProcessId,
    procs: &system_types::process_table::ProcessTable<arch_x86::X86_64>,
    cpu: CpuId,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) where
    A::Context: Send + Sync,
{
    // Правка 2026-12-08: каналы и sync-объекты
    // мёртвого владельца умирают с ним — чужие
    // ссылки гаснут (отправитель получает отказ, а
    // не вечную парковку на канале без
    // получателя), ждущие просыпаются, слоты и
    // очереди возвращаются в таблицы.
    retire_owned_objects(&gone, owner, procs, cpu, reg, nt, queue);
    // 2026-12-09: its devices and DMA mappings —
    // IOMMU unmap + invalidation now, long before
    // `dead_frames` below hands frames back.
    retire_dead_dma(&gone, owner, procs, nt);
    // PROCS (шаг 22): процесс покинул группу — квота
    // вернулась по полю группы умершего.
    if let Some(g) = gone.group()
        && let Some(groups) = crate::boot::TASK_GROUPS.get()
    {
        groups.refund(g, system_types::task_group::TG_QUOTA_PROCS, 1);
    }
    retire_dead_tcbs(&gone, owner, procs);
    // п.7: записи SPACES умирают с процессом —
    // «запись AS обязан снимать kill-путь» (aspace.rs).
    // AS_CREATE (шаг 21): записей ДВА источника —
    // (а) за owned-капами УМИРАЮЩЕГО (смерть владельца
    // капа); (б) записи, которыми владел сам процесс
    // (кап AS у загрузчика — асимметрия владения:
    // запись принадлежит НОВОМУ процессу, а не
    // держателю капа). release выше уже опустошил
    // записи из (а), поэтому release_owned_by вернёт
    // только «беспризорные» — дублей в списке нет.
    // Правка 2026-12-19 (аудит): owned-кап умершего может именовать ЧУЖОЙ
    // AS (загрузчик держит кап ребёнка). Запись и память такого пространства
    // принадлежат живому владельцу: кап умирает с держателем, а запись,
    // реестр отображений и ссылки не трогаются — иначе смерть загрузчика
    // освобождает кадры, которые отображает живой ребёнок.
    let mut dead_as = alloc::vec::Vec::new();
    if let Some(spaces) = crate::boot::SPACES.get() {
        for oid in gone.owned_object_ids::<AddressSpaceKObj>() {
            if spaces.owner_of(oid) != Some(owner) {
                continue;
            }
            // Повторное снятие — молча.
            let _ = spaces.release(oid);
            dead_as.push(oid);
        }
        let orphaned = spaces.release_owned_by(owner);
        if !orphaned.is_empty() {
            ktrace!(
                "kill: процесс {:?} — снято AS-записей по владельцу (AS_CREATE): {}",
                owner,
                orphaned.len()
            );
        }
        dead_as.extend(orphaned);
    }
    // Шаг 14 (unmap-реестр): ведро умершего AS — в мусор:
    // teardown ниже разбирает таблицы, и места отображений
    // этого AS перестают означать что-либо (см.
    // `UnmapRegistry::forget_space`). Идемпотентно, как
    // release выше; вырывать отображения не надо — их нет.
    // `MAP_PIN` (2026-12-09): ranges whose owner is
    // gone and whose last mapping lived here come back
    // after the teardown below.
    let mut orphans = alloc::vec::Vec::new();
    if let Some(unmap) = crate::boot::UNMAP.get() {
        for oid in dead_as.iter() {
            // The space's lock: a MEM_MAP into it
            // records before this or not at all.
            let _space = system_impl::cap::OBJECT_LOCKS.lock(*oid);
            orphans.extend(unmap.forget_space(*oid));
        }
    }
    // Шаг 12 (ревокация REF, план §3.3): мёртвый
    // владелец — гасим чужие REF-капы на каждый его AS
    // sweep'ом — «revoke-by-destruction» доведён до
    // конца: держатели теряют капы, а не инертные
    // хендлы. Серий-лок деривации внутри закрывает окно
    // «mint в полёте» на другом ядре. Замапленные
    // производные гасит teardown AS ниже (юзерская
    // половина корня — в ноль).
    for oid in dead_as {
        // `procs` — статик boot'а (ProcessTable<X86_64>):
        // тип выводится по нему, а не по A kill_task.
        let revoked = revoke_refs_of_dead_owner(
            procs,
            AddressSpaceKObj::OBJID,
            oid,
        );
        if revoked != 0 {
            ktrace!(
                "kill: AS {oid:#x} — погашено чужих REF-капов: {revoked}"
            );
        }
    }
    // п.10 (шаг 11): PT-кадры AS — пулу. teardown сам
    // уходит с активного CR3 умирающего AS на корень
    // ядра (см. X86Vm::teardown), так что инлайн-вызов
    // на стеке задачи безопасен.
    // Правка 2026-12-08 (MEM_ANON): анонимные страницы
    // AS — пулу, заряд — группам, ДО разбора таблиц
    // (после него физадресов не прочесть).
    let anon = release_dead_anon(&mut gone);
    if anon != 0 {
        ktrace!(
            "kill: процесс {:?} — анонимных страниц пулу: {}",
            owner, anon
        );
    }
    let freed = gone.teardown_vm();
    ktrace!(
        "kill: процесс {:?} — AS разобран, {} кадров пулу",
        owner, freed
    );
    // Its own frame ranges (rings, buffers): they used to
    // stay allocated forever. Ranges others still map
    // become orphans; the rest go back now.
    orphans.extend(dead_frames(&gone, procs));
    release_orphans(&orphans);
    // 2026-12-18: its references into other
    // processes' objects die with it — each owner's
    // count goes down (it used to stay raised for
    // good, so an owner could never destroy an
    // object a dead process had held), and a channel
    // left with no reference closes if its owner
    // asked (`IPC_CHANNEL_ORPHAN_CLOSE`): the client
    // of a dead server stops waiting for its reply.
    // Last, after the AS is gone: an owner whose count
    // drops must not free frames the dead AS still maps.
    release_dead_refs(&gone, procs, cpu, reg, nt, queue);
    drop(gone); // owned-капы дропнуты
}

fn retire_dead_tcbs(
    gone: &system_types::task::Process<arch_x86::X86_64>,
    owner: ProcessId,
    procs: &system_types::process_table::ProcessTable<arch_x86::X86_64>,
) {
    use system_types::kobject::TcbKObj;
    let Some(tcbs) = crate::boot::TCBS.get() else { return };
    let mut released = tcbs.release_owned_by(owner);
    for object_id in gone.owned_object_ids::<TcbKObj>() {
        if let Ok(record) = tcbs.release(object_id) {
            released.push((object_id, record));
        }
    }
    for (object_id, record) in released {
        let _object = system_impl::cap::OBJECT_LOCKS.lock(object_id);
        procs.remove_owned_everywhere::<TcbKObj>(object_id);
        procs.remove_refs_everywhere(TcbKObj::OBJID, object_id);
        if let Some(group) = record.group
            && let Some(groups) = crate::boot::TASK_GROUPS.get()
        {
            groups.refund(group, system_types::task_group::TG_QUOTA_TCBS, 1);
        }
    }
}

/// Анонимная память умершего процесса (`MEM_ANON`) — пулу, заряд
/// `TG_QUOTA_MEM` — группам. Без барьера: как и PT-кадры teardown'а,
/// страницы AS, в котором не осталось ни одной задачи, ни одно ядро
/// больше не трогает по юзерским адресам. Возврат — число страниц.
fn release_dead_anon<P: Arch>(gone: &mut system_types::task::Process<P>) -> usize {
    use system_types::frames::{Fence, NoDirectMap};
    use system_types::task_group::TG_QUOTA_MEM;
    let (Some(frames), Some(pools), Some(uf)) = (
        crate::boot::FRAMES.get(),
        crate::boot::POOLS.get(),
        crate::boot::USER_FRAMES.get(),
    ) else {
        return 0;
    };
    let groups = crate::boot::TASK_GROUPS.get();
    let mut count = 0usize;
    let mut run: Option<(usize, u64)> = None;
    gone.drain_anon(|phys, owner| {
        let _ = frames.release_pages_after(pools, uf, &NoDirectMap, &[(phys, owner.pool)], Fence::Done);
        count += 1;
        let Some(group) = owner.group else { return };
        match run {
            Some((g, n)) if g == group => run = Some((g, n + 1)),
            Some((g, n)) => {
                if let Some(t) = groups {
                    t.refund(g, TG_QUOTA_MEM, n);
                }
                run = Some((group, 1));
            }
            None => run = Some((group, 1)),
        }
    });
    if let (Some((g, n)), Some(t)) = (run, groups) {
        t.refund(g, TG_QUOTA_MEM, n);
    }
    count
}

/// The frame ranges a dead process owned: references to them are
/// revoked (no new mappings), every mapping still recorded keeps its
/// range alive as an orphan ([`system_types::unmap::Keep::All`]).
/// Returns the ranges nothing maps — the caller releases them. A range
/// a device still DMAs into stays allocated (the old behaviour).
fn dead_frames<P: Arch>(
    gone: &system_types::task::Process<P>,
    procs: &system_types::process_table::ProcessTable<P>,
) -> alloc::vec::Vec<system_types::unmap::Orphan> {
    use system_types::kobject::FrameRangeKObj;
    use system_types::unmap::{Keep, Orphan};
    let mut free = alloc::vec::Vec::new();
    let (Some(unmap), Some(frames)) = (crate::boot::UNMAP.get(), crate::boot::FRAMES.get()) else {
        return free;
    };
    let dma = crate::boot::DMA.get();
    let group = gone.group();
    for oid in gone.owned_object_ids::<FrameRangeKObj>() {
        if dma.is_some_and(|d| d.mappings.maps_frame(oid)) {
            continue;
        }
        let _ = revoke_refs_of_dead_owner(procs, FrameRangeKObj::OBJID, oid);
        let pages = frames.range_info(oid).map(|(_, p, _)| p as u64);
        let orphan = Orphan { frame: oid, group, pages };
        let orphaned = unmap.sweep(oid, Keep::All, orphan).orphaned;
        ktrace!("kill: frame {oid:#x} pages={pages:?} orphaned={orphaned}");
        if !orphaned {
            free.push(orphan);
        }
    }
    free
}

/// Returns ranges nothing maps any more to their pools. Not with
/// `Fence::Done`: a server may have just unmapped the dead client's
/// ring — the registry no longer shows the mapping, but the server's
/// shootdown may not be confirmed yet, and another CPU running the
/// server could still write through a stale TLB entry. The frames wait
/// in quarantine for every flush published so far (no barrier here).
fn release_orphans(orphans: &[system_types::unmap::Orphan]) {
    if orphans.is_empty() {
        return;
    }
    let (Some(frames), Some(pools), Some(uf)) = (
        crate::boot::FRAMES.get(),
        crate::boot::POOLS.get(),
        crate::boot::USER_FRAMES.get(),
    ) else {
        return;
    };
    let groups = crate::boot::TASK_GROUPS.get();
    let fence = system_impl::pending_fence();
    for o in orphans {
        system_impl::mem::release_orphan::<arch_x86::X86_64>(
            frames,
            pools,
            uf,
            groups,
            o,
            fence,
        );
    }
}

/// The DMA a dead process leaves (2026-12-09): devices it registered
/// are retired — foreign REFs revoked, the device detached with a
/// synchronous domain-wide invalidation, every mapping into its domain
/// dropped (also those a REF holder made) — and its own mappings into
/// other devices are unmapped with their IOTLB flush. Runs before
/// `dead_frames`: a frame goes back to a pool only once no device can
/// reach it (what others still map stays pinned by `maps_frame`).
/// References to the dead mappings are not swept: their records are
/// gone, and a generation-checked id never resolves to a new one.
fn retire_dead_dma<A: Arch, P: Arch>(
    gone: &system_types::task::Process<P>,
    owner: ProcessId,
    procs: &system_types::process_table::ProcessTable<P>,
    nt: &NotificationTable<A>,
) {
    use system_types::kobject::{DeviceKObj, IRQKObj};
    let Some(dma) = crate::boot::DMA.get() else {
        return;
    };
    for oid in gone.owned_object_ids::<DeviceKObj>() {
        let _ = revoke_refs_of_dead_owner(procs, DeviceKObj::OBJID, oid);
    }
    // MSI-линии мёртвого драйвера — в пул домена: IRTE гаснет, привязка
    // снимается, чужие ссылки гаснут (аудит 2026-12-19: раньше линии
    // утекали — все 96 домена).
    for line in dma.msi.take_owner_lines(owner) {
        let _ = dma.bridge.free_msi(line);
        nt.unbind_irq(line);
        dma.msi.free(line);
        let oid = NotificationTable::<A>::irq_object_id(line);
        let _ = revoke_refs_of_dead_owner(procs, IRQKObj::OBJID, oid);
    }
    let dead = dma.retire_dead_owner(owner, gone);
    if dead == system_impl::dma::DeadDma::default() {
        return;
    }
    ktrace!(
        "kill: процесс {owner:?} — DMA: устройств {}, мап {}, не отвязано {}",
        dead.devices, dead.mappings, dead.stuck
    );
    if dead.stuck != 0 {
        crate::boot::trace(&alloc::format!(
            "kill: {owner:?} — IOMMU не отвязал устройств: {} (их кадры остаются занятыми)",
            dead.stuck
        ));
    }
}

/// The dead process's references (see the call): one owner decrement
/// each; the process is already out of the table, so references to its
/// own objects find no owner and are skipped.
fn release_dead_refs<A, P>(
    gone: &system_types::task::Process<P>,
    procs: &system_types::process_table::ProcessTable<P>,
    cpu: CpuId,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) where
    A: Arch,
    P: Arch,
{
    let channels = crate::boot::CHANNELS.get();
    for (object_type, _, object_id) in gone.refs_snapshot() {
        match channels {
            Some(channels) => {
                let _ = system_impl::retire::release_ref(procs, reg, nt, channels, object_type, object_id, cpu, queue);
            }
            None => {
                let _ = procs.release_source_raw(object_type, object_id);
            }
        }
    }
}

/// Разбор owned-каналов и sync-объектов умершего процесса (см. вызов).
fn retire_owned_objects<A, P>(
    gone: &system_types::task::Process<P>,
    owner: ProcessId,
    procs: &system_types::process_table::ProcessTable<P>,
    cpu: CpuId,
    reg: &TaskRegistry<A>,
    nt: &NotificationTable<A>,
    queue: &mut impl ReadyQueueOps,
) where
    A: Arch,
    P: Arch,
{
    let channels = crate::boot::CHANNELS.get();
    let mut retired = 0usize;
    for oid in gone.owned_object_ids::<ChannelKObj>() {
        let _ = revoke_refs_of_dead_owner(procs, ChannelKObj::OBJID, oid);
        if let Some(channels) = channels
            && system_impl::retire::retire_channel(procs, reg, nt, channels, oid, cpu, queue).is_ok()
        {
            retired += 1;
        }
    }
    // Квота каналов — группе умершего (заряд — его IPC_CHANNEL_CREATE).
    if retired != 0
        && let Some(g) = gone.group()
        && let Some(groups) = crate::boot::TASK_GROUPS.get()
    {
        groups.refund(g, system_types::task_group::TG_QUOTA_CHANNELS, retired as u64);
    }
    let mut queues = 0usize;
    for oid in gone.owned_object_ids::<SyncKObj>() {
        let _ = revoke_refs_of_dead_owner(procs, SyncKObj::OBJID, oid);
        if let Some(qid) = NotificationTable::<A>::qid_from_sync_cap(oid)
            && system_impl::retire::drain_and_free_queue(nt, reg, qid, cpu, queue)
        {
            queues += 1;
        }
    }
    if retired != 0 || queues != 0 {
        ktrace!(
            "kill: процесс {owner:?} — каналов разобрано {retired}, sync-очередей {queues}"
        );
    }
}

/// Физ-базис 16К kernel-стека по вершине (п.10). `top` — вершина стека
/// (HHDM VMA, как в `Task.kernel_stack`); базис = top − 16К;
/// физ = HHDM-вычитание. `None` — стека нет или блок не опознан.
fn kstack_block_of(top_vma: usize) -> Option<usize> {
    if top_vma == 0 {
        return None; // Entry-заглушка (idle): стека задачи нет
    }
    if let Some(phys) = crate::spawn::kstack_phys_of(top_vma) {
        return Some(phys);
    }
    // SAFETY: hhdm-объект статичен (init boot'а); ptr(0) — база HHDM
    // (чистое вычисление над указателем без разыменования).
    let hhdm_base = unsafe { arch_x86::state::hhdm().ptr(0) as usize };
    let base_vma = top_vma.checked_sub(KSTACK_FRAMES << 12)?;
    let Some(phys) = base_vma.checked_sub(hhdm_base) else {
        crate::boot::trace("kill: стек вне HHDM — возврат невозможен");
        return None;
    };
    // не выровнен на кадр — не наш блок (страховка)
    (phys & 0xFFF == 0).then_some(phys)
}

/// Потребитель отложенного освобождения (idle-континуация CPU):
/// вернуть блок пейджеру. Вызывается из dispatcher::idle_loop_inner —
/// мы на idle-стеке, стек задачи покинут, кадры свободить можно.
pub fn kstack_free_pending() {
    let Some((phys, order_no)) = arch_x86::percpu::take_deferred_stack() else {
        return;
    };
    kstack_free(phys, order_no);
}

/// Вернуть kernel-стек, на котором никто не исполняется.
fn kstack_free(phys: usize, order_no: u8) {
    let Ok(order) = Order::new(order_no) else {
        crate::boot::trace("kill: отложенный стек с кривым порядком — пропуск");
        return;
    };
    if let Some(pager) = memory_allocator::page_manager::ALLOCATOR.get() {
        crate::spawn::kstack_unmap_by_phys(phys);
        match pager.free_block_at(phys, order) {
            Ok(()) => ktrace!(
                "kill: kernel-стек {phys:#x} возвращён пейджеру"
            ),
            Err(e) => crate::boot::trace(&alloc::format!(
                "kill: возврат стека {phys:#x}: {e:?}"
            )),
        }
    }
}

/// Возврат XSAVE-кадра юзера в пул (И11/п.10): кадр — данные, а не
/// исполняемый стек, поэтому возврат ИНЛАЙН (никто на нём не
/// исполняется). Порядок scrub → free — CWE-226: FPU-данные прошлого
/// процесса не переживают возврат в пул (кадры и так выдаются
/// обнулёнными — двойная защита).
fn free_fpu_frame(area_vma: usize) {
    if area_vma == 0 {
        return; // кадра нет (FPU недоступен / заглушка / мок)
    }
    let Some(uf) = crate::boot::USER_FRAMES.get() else {
        return; // пул ещё не поднят — кадр не наш (страховка)
    };
    // vma = hhdm_base + phys (странично-выровненный кадр).
    // SAFETY: hhdm-объект статичен (init boot'а); ptr(0) — чистое
    // вычисление адреса без разыменования.
    let hhdm_base = unsafe { arch_x86::state::hhdm().ptr(0) as usize };
    let Some(phys) = area_vma.checked_sub(hhdm_base) else {
        crate::boot::trace("kill: XSAVE-кадр вне HHDM — возврат невозможен");
        return;
    };
    if phys & 0xFFF != 0 {
        return; // не выровнен на страницу — не наш кадр (страховка)
    }
    let order = arch_x86::fpu::frame_order() as usize;
    let area = PhysicalAddress::new(phys);
    uf.scrub(area, order);
    match uf.free_range(area, order) {
        Ok(()) => ktrace!(
            "kill: XSAVE-кадр {phys:#x} очищен и возвращён пулу"
        ),
        Err(_) => crate::boot::trace(&alloc::format!(
            "kill: возврат XSAVE-кадра {phys:#x} не прошёл"
        )),
    }
}
