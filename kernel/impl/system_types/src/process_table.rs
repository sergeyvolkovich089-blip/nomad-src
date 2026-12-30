//! Глобальный реестр процессов.
//!
//! Слой, который обещали doc-комментарии `crate::task` (`with_two_processes`,
//! `count_refs`, `decrement_source`, `increment_source_except`): пер-процессные
//! таблицы капов живут здесь, сисколл-слой приходит за ними по `ProcessId`.
//!
//! # Почему вектор ячеек, а не одна карта под локом
//!
//! Каждый `SLEEP_WAIT`/`SLEEP_WAKE` резолвит кап из таблицы ВЫЗЫВАЮЩЕГО
//! процесса. Общий мьютекс на всю таблицу превратил бы шторм пробуждений
//! (аудио-нагрузка: аппаратное IRQ на период буфера будит сотни потоков) в
//! конвой, поэтому директорный лок разрешён только структурным операциям
//! create/destroy, а доступ к процессу идёт прямо в ячейку по индексу слота.
//! `Arc<Mutex<Process>>` не подходит по той же причине: клонирование `Arc`
//! потребовало бы директорного лока на каждом сисколле.
//!
//! # Порядок локов
//!
//! Директория (только create/destroy) -> ячейка процесса (не более двух, в
//! порядке ВОЗРАСТАНИЯ индекса слота) -> [отпустить] -> очередь нотификаций ->
//! реестр задач -> ready-очередь. Ячейка процесса никогда не удерживается при
//! входе в подсистему задач; обратный порядок запрещён. Сканы (`count_refs`,
//! `decrement_source`, `increment_source_except`) держат не более одного лока
//! ячейки одновременно, поэтому с `with_two_processes` не циклятся.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use slotmap::{Key, SlotMap};
use ksync::Mutex;

use crate::capability::KernelObjectIndex;
use crate::task::{Process, ProcessId};
use crate::task_group::{TaskGroupTable, TG_QUOTA_MEM};
use crate::traits::arch::Arch;

/// Отказ реестра процессов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessError {
    /// Id мёртв: не создавался, уничтожен или слот уже переиспользован.
    Unknown(ProcessId),
    /// Достигнут предел `max_procs` — честный отказ, не алиасинг.
    Exhausted,
    /// Allocating the process descriptor failed, not the directory limit.
    OutOfMemory,
    /// Операция над двумя процессами вызвана с одним и тем же id:
    /// spin-mutex не реентерабелен, это защита от самоблокировки.
    SameProcess,
}

/// Индекс слота из ключа (низ 32 бит упаковки KeyData).
fn slot_of(pid: ProcessId) -> usize {
    pid.data().as_ffi() as u32 as usize
}

/// Версия ключа (верх 32 бит) — тег живучести ячейки.
fn version_of(pid: ProcessId) -> u32 {
    (pid.data().as_ffi() >> 32) as u32
}

/// Ячейка одного процесса: версия ключа плюс сам процесс в `Box`.
///
/// Процесс живёт в куче, чтобы пустые ячейки стоили восемь байт, а не весь
/// `Process<A>` (в нём `A::Vm` и две таблицы капов).
struct ProcessSlot<A: Arch> {
    version: u32,
    proc: Option<Box<Process<A>>>,
}

/// Реестр процессов: директория-аллокатор ключей плюс вектор ячеек.
pub struct ProcessTable<A: Arch> {
    /// Только структурные операции: выдать и изъять ключ. Доступ к процессу
    /// через неё не идёт — иначе она стала бы общим локом на wake-пути.
    directory: Mutex<SlotMap<ProcessId, ()>>,
    slots: Vec<Mutex<ProcessSlot<A>>>,
    /// Which slots hold a process, a bit for each: the walks over all the
    /// processes, which every copy and every drop of a reference makes, look
    /// at the living ones only. A bit changes under its slot's lock.
    live: Vec<AtomicU64>,
    max_procs: usize,
    /// Бюджет роста кап-таблиц (правка 2026-12-08): группы задач, с
    /// которых списываются страницы за рост. `None` — рост выключен
    /// (квоты фиксированы, как до правки).
    budget: Option<&'static TaskGroupTable>,
    /// CPU time per slot (2026-12-10): the dispatcher charges each run
    /// segment here without taking the slot's lock. The version tags a
    /// charge to one incarnation of the slot: a late charge for a dead
    /// process misses the reused slot.
    cpu: Vec<CpuCell>,
}

/// One slot's CPU account: the key version it belongs to and the time
/// it has run, in the dispatcher's clock (TSC ticks).
struct CpuCell {
    version: AtomicU32,
    ticks: AtomicU64,
}

impl<A: Arch> ProcessTable<A> {
    /// Таблица на `max_procs` процессов.
    pub fn new(max_procs: usize) -> Self {
        Self {
            directory: Mutex::new(SlotMap::with_capacity_and_key(max_procs)),
            // SlotMap держит сентинел в слоте 0: пользовательские индексы —
            // 1..=max_procs, поэтому ячеек на единицу больше (тот же приём,
            // что в TaskRegistry::new).
            slots: (0..max_procs + 1)
                .map(|_| {
                    Mutex::new(ProcessSlot {
                        version: 0,
                        proc: None,
                    })
                })
                .collect(),
            live: (0..(max_procs + 1).div_ceil(64)).map(|_| AtomicU64::new(0)).collect(),
            max_procs,
            budget: None,
            cpu: (0..max_procs + 1)
                .map(|_| CpuCell { version: AtomicU32::new(0), ticks: AtomicU64::new(0) })
                .collect(),
        }
    }

    /// The slots of the living processes with their indexes. One that is
    /// created or ends during the walk may be met or missed; one that lived
    /// before the walk and lives after it is met.
    fn occupied(&self) -> impl Iterator<Item = (usize, &Mutex<ProcessSlot<A>>)> {
        self.live.iter().enumerate().flat_map(move |(word, bits)| {
            let mut left = bits.load(Ordering::SeqCst);
            core::iter::from_fn(move || {
                let bit = left.trailing_zeros() as usize;
                left &= left.wrapping_sub(1);
                let index = word * 64 + bit;
                (bit < 64).then(|| (index, &self.slots[index]))
            })
        })
    }

    /// The slot's lock is held.
    fn set_live(&self, index: usize, live: bool) {
        let (word, bit) = (&self.live[index / 64], 1 << (index % 64));
        if live { word.fetch_or(bit, Ordering::SeqCst) } else { word.fetch_and(!bit, Ordering::SeqCst) };
    }

    /// Charges `ticks` of run time to `pid` (lock-free: the dispatcher's
    /// switch path). A dead or reused slot ignores the charge.
    pub fn charge_cpu(&self, pid: ProcessId, ticks: u64) {
        if let Some(c) = self.cpu.get(slot_of(pid))
            && c.version.load(Ordering::Acquire) == version_of(pid)
        {
            c.ticks.fetch_add(ticks, Ordering::Relaxed);
        }
    }

    /// The run time `pid` has been charged so far (`None`: not live).
    pub fn cpu_of(&self, pid: ProcessId) -> Option<u64> {
        let c = self.cpu.get(slot_of(pid))?;
        if !self.alive(pid) || c.version.load(Ordering::Acquire) != version_of(pid) {
            return None;
        }
        Some(c.ticks.load(Ordering::Relaxed))
    }

    /// Подключить бюджет роста кап-таблиц: процессы групп получают слоты
    /// сверх стартовой квоты, оплачивая их страницами `TG_QUOTA_MEM`.
    ///
    /// Порядок локов: ячейка процесса -> слоты групп (лист). Таблица групп
    /// не обращается к процессам, поэтому обратного порядка нет.
    pub fn with_cap_budget(mut self, groups: &'static TaskGroupTable) -> Self {
        self.budget = Some(groups);
        self
    }

    /// Дорастить кап-таблицы процесса, если запас слотов мал: заряд
    /// группе; отказ бюджета — молча, вставка упрётся в `CapError::Limit`.
    fn top_up(&self, p: &mut Process<A>) {
        let Some(groups) = self.budget else {
            return;
        };
        if let Some((group, slots, pages)) = p.cap_growth_wanted()
            && groups.charge(group, TG_QUOTA_MEM, pages).is_ok()
        {
            p.cap_grow(slots, pages);
        }
    }

    /// Зарегистрировать готовый процесс и вернуть его живой `ProcessId`.
    pub fn create(&self, proc: Process<A>) -> Result<ProcessId, ProcessError> {
        self.create_using(proc, Self::try_box)
    }

    fn try_box(proc: Process<A>) -> Result<Box<Process<A>>, Process<A>> {
        // Box::try_new is not available on the stable toolchain. Use
        // the same Global allocation layout as Box and handle null.
        let layout = core::alloc::Layout::new::<Process<A>>();
        // SAFETY: Process has nonzero size, layout is the exact Box layout.
        let ptr = unsafe { alloc::alloc::alloc(layout) }.cast::<Process<A>>();
        if ptr.is_null() {
            return Err(proc);
        }
        // SAFETY: ptr is aligned, uniquely allocated, and points to
        // enough uninitialized storage. Transfer ownership to Box.
        unsafe {
            ptr.write(proc);
            Ok(Box::from_raw(ptr))
        }
    }

    fn create_using(
        &self,
        mut proc: Process<A>,
        allocate: impl FnOnce(Process<A>) -> Result<Box<Process<A>>, Process<A>>,
    ) -> Result<ProcessId, ProcessError> {
        let pid = {
            let mut dir = self.directory.lock();
            (dir.len() < self.max_procs).then(|| dir.insert(()))
        };
        let Some(pid) = pid else {
            proc.teardown_vm();
            return Err(ProcessError::Exhausted);
        };
        let Some(cell) = self.slots.get(slot_of(pid)) else {
            // SlotMap should never allocate beyond the slot count.
            self.directory.lock().remove(pid);
            proc.teardown_vm();
            return Err(ProcessError::Exhausted);
        };
        // The reserved directory slot is not visible as a live process
        // until both its version and boxed record are published.
        let boxed = match allocate(proc) {
            Ok(p) => p,
            Err(mut p) => {
                self.directory.lock().remove(pid);
                p.teardown_vm();
                return Err(ProcessError::OutOfMemory);
            }
        };
        let mut slot = cell.lock();
        self.set_live(slot_of(pid), true);
        slot.version = version_of(pid);
        slot.proc = Some(boxed);
        if let Some(c) = self.cpu.get(slot_of(pid)) {
            c.ticks.store(0, Ordering::Relaxed);
            c.version.store(version_of(pid), Ordering::Release);
        }
        Ok(pid)
    }

    /// Изъять процесс и вернуть его владельцу: kill-путь гоняет по нему
    /// `refs_snapshot`. Берёт тот же лок ячейки, что и любой сисколл, поэтому
    /// «невидимой мутации обречённого процесса» не возникает.
    pub fn destroy(&self, pid: ProcessId) -> Result<Box<Process<A>>, ProcessError> {
        self.destroy_where(pid, |_| true)?
            .ok_or(ProcessError::Unknown(pid))
    }

    /// Remove a taskless process under the same slot lock used by
    /// TASK_CTX_CREATE to attach a context.
    pub fn destroy_if_idle(&self, pid: ProcessId) -> Result<Option<Box<Process<A>>>, ProcessError> {
        self.destroy_where(pid, |p| p.tasks_alive() == 0)
    }

    pub fn destroy_unstarted(&self, pid: ProcessId) -> Result<Option<Box<Process<A>>>, ProcessError> {
        self.destroy_where(pid, Process::is_unstarted)
    }

    fn destroy_where(
        &self,
        pid: ProcessId,
        eligible: impl FnOnce(&Process<A>) -> bool,
    ) -> Result<Option<Box<Process<A>>>, ProcessError> {
        let cell = self.slots.get(slot_of(pid)).ok_or(ProcessError::Unknown(pid))?;
        let p = {
            let mut directory = self.directory.lock();
            let mut slot = cell.lock();
            if slot.version != version_of(pid) {
                return Err(ProcessError::Unknown(pid));
            }
            let p = slot.proc.as_deref().ok_or(ProcessError::Unknown(pid))?;
            if !eligible(p) {
                return Ok(None);
            }
            directory.remove(pid).ok_or(ProcessError::Unknown(pid))?;
            slot.version = 0;
            if let Some(c) = self.cpu.get(slot_of(pid)) {
                c.version.store(0, Ordering::Release);
            }
            self.set_live(slot_of(pid), false);
            slot.proc.take().expect("process slot checked above")
        };
        if let (Some(groups), Some(group)) = (self.budget, p.group()) {
            groups.refund(group, TG_QUOTA_MEM, p.cap_pages_charged());
        }
        Ok(Some(p))
    }

    /// Жив ли процесс: версия ключа сверяется под локом ячейки.
    pub fn alive(&self, pid: ProcessId) -> bool {
        let Some(cell) = self.slots.get(slot_of(pid)) else {
            return false;
        };
        let slot = cell.lock();
        slot.version == version_of(pid) && slot.proc.is_some()
    }

    /// Доступ к процессу на запись под локом его ячейки.
    pub fn with_process<R>(
        &self,
        pid: ProcessId,
        f: impl FnOnce(&mut Process<A>) -> R,
    ) -> Result<R, ProcessError> {
        let cell = self
            .slots
            .get(slot_of(pid))
            .ok_or(ProcessError::Unknown(pid))?;
        let mut slot = cell.lock();
        if slot.version != version_of(pid) {
            return Err(ProcessError::Unknown(pid));
        }
        match slot.proc.as_mut() {
            Some(p) => {
                self.top_up(p);
                Ok(f(p))
            }
            None => Err(ProcessError::Unknown(pid)),
        }
    }

    /// Доступ к процессу на чтение под локом его ячейки.
    pub fn with_process_ref<R>(
        &self,
        pid: ProcessId,
        f: impl FnOnce(&Process<A>) -> R,
    ) -> Result<R, ProcessError> {
        let cell = self
            .slots
            .get(slot_of(pid))
            .ok_or(ProcessError::Unknown(pid))?;
        let slot = cell.lock();
        if slot.version != version_of(pid) {
            return Err(ProcessError::Unknown(pid));
        }
        match slot.proc.as_ref() {
            Some(p) => Ok(f(p)),
            None => Err(ProcessError::Unknown(pid)),
        }
    }

    /// Доступ сразу к двум процессам.
    ///
    /// Локи берутся в порядке возрастания индекса слота — защита от взаимной
    /// блокировки при встречных вызовах, — а `f` получает процессы В ПОРЯДКЕ
    /// АРГУМЕНТОВ: вызывающему не нужно знать, кто из двух младше.
    pub fn with_two_processes<R>(
        &self,
        a: ProcessId,
        b: ProcessId,
        f: impl FnOnce(&mut Process<A>, &mut Process<A>) -> R,
    ) -> Result<R, ProcessError> {
        if a == b {
            return Err(ProcessError::SameProcess);
        }
        let (ia, ib) = (slot_of(a), slot_of(b));
        // Distinct generations of the same slot cannot both be live.
        // Never acquire the same cell mutex twice on a stale key.
        if ia == ib {
            return Err(ProcessError::Unknown(if self.alive(a) { b } else { a }));
        }
        let (lo_idx, lo_pid, hi_idx, hi_pid) = if ia < ib {
            (ia, a, ib, b)
        } else {
            (ib, b, ia, a)
        };
        let lo_cell = self
            .slots
            .get(lo_idx)
            .ok_or(ProcessError::Unknown(lo_pid))?;
        let hi_cell = self
            .slots
            .get(hi_idx)
            .ok_or(ProcessError::Unknown(hi_pid))?;
        let mut lo = lo_cell.lock();
        let mut hi = hi_cell.lock();
        if lo.version != version_of(lo_pid) {
            return Err(ProcessError::Unknown(lo_pid));
        }
        if hi.version != version_of(hi_pid) {
            return Err(ProcessError::Unknown(hi_pid));
        }
        let (Some(lo_p), Some(hi_p)) = (lo.proc.as_mut(), hi.proc.as_mut()) else {
            return Err(ProcessError::Unknown(lo_pid));
        };
        self.top_up(lo_p);
        self.top_up(hi_p);
        if ia < ib {
            Ok(f(lo_p, hi_p))
        } else {
            Ok(f(hi_p, lo_p))
        }
    }

    /// Глобальный подсчёт живых ссылок на объект: сумма по всем процессам.
    pub fn count_refs<O: KernelObjectIndex>(&self, object_id: usize) -> usize {
        let mut total = 0;
        for (_, cell) in self.occupied() {
            let slot = cell.lock();
            if let Some(p) = slot.proc.as_ref() {
                total += p.count_refs_by_object::<O>(object_id);
            }
        }
        total
    }

    /// Глобальный декремент владельческой записи объекта: обход до первого
    /// процесса, где запись нашлась (владелец записи уникален).
    pub fn decrement_source<O: KernelObjectIndex>(&self, object_id: usize) -> bool {
        self.release_source::<O>(object_id).is_some()
    }

    /// [`Self::decrement_source`] со счётом: `Some(осталось)` — сколько
    /// держателей осталось у записи владельца (с самим владельцем; `1` —
    /// ссылок больше нет).
    pub fn release_source<O: KernelObjectIndex>(&self, object_id: usize) -> Option<usize> {
        for (_, cell) in self.occupied() {
            let mut slot = cell.lock();
            if let Some(p) = slot.proc.as_mut()
                && let Some(left) = p.decrement_owned_reference::<O>(object_id)
            {
                return Some(left);
            }
        }
        None
    }

    /// Глобальный инкремент владельческой записи объекта в любом процессе,
    /// КРОМЕ `except`: шаг mint/grant из уже выданной ссылки, где у самого
    /// вызывающего записи владельца может не быть.
    pub fn increment_source_except<O: KernelObjectIndex>(
        &self,
        object_id: usize,
        except: ProcessId,
    ) -> bool {
        let skip_idx = slot_of(except);
        let skip_ver = version_of(except);
        for (idx, cell) in self.occupied() {
            let mut slot = cell.lock();
            if idx == skip_idx && slot.version == skip_ver {
                continue;
            }
            if let Some(p) = slot.proc.as_mut()
                && p.increment_owned_reference::<O>(object_id)
            {
                return true;
            }
        }
        false
    }

    /// v3/п.20: глобальное гашение ссылок на объект — revoke-sweep.
    ///
    /// Обходит все процессы, изымая ссылки вида `object_type` с
    /// `object_id` (по одному локу ячейки за раз — своя ячейка НЕ
    /// удерживается). Возвращает суммарное число изъятых. Вызывается
    /// ПОСЛЕ изъятия владельческой записи: новые mint'ы падают —
    /// источника нет; сам вызов и вызывающий mint идут под серий-локом
    /// деривации в `system_impl::cap` (сериал вместо CDT — план 3.3,
    /// шаг 9), поэтому довставки после sweep не бывает.
    pub fn remove_refs_everywhere(&self, object_type: usize, object_id: usize) -> usize {
        let mut total = 0;
        for (_, cell) in self.occupied() {
            let mut slot = cell.lock();
            if let Some(p) = slot.proc.as_mut() {
                total += p.remove_refs_by_object_raw(object_type, object_id);
            }
        }
        total
    }

    /// Remove an owning cap for an object that has already died.
    /// The caller serializes this with cap derivation.
    pub fn remove_owned_everywhere<O: KernelObjectIndex>(&self, object_id: usize) {
        for (_, cell) in self.occupied() {
            if let Some(p) = cell.lock().proc.as_mut() {
                p.remove_owned_by_object::<O>(object_id);
            }
        }
    }

    /// Шаг 24 (хендлы-в-сообщении): типо-стёртый инкремент счётчика
    /// записи-владельца объекта в любом процессе КРОМЕ `except` (копия
    /// капа из ссылки, чья запись-владелец живёт в другом процессе).
    /// `true` — запись нашлась и счётчик увеличен.
    pub fn increment_source_raw(
        &self,
        object_type: usize,
        object_id: usize,
        except: ProcessId,
    ) -> bool {
        let skip_idx = slot_of(except);
        let skip_ver = version_of(except);
        for (idx, cell) in self.occupied() {
            let mut slot = cell.lock();
            if idx == skip_idx && slot.version == skip_ver {
                continue;
            }
            if let Some(p) = slot.proc.as_mut()
                && p.increment_owned_raw(object_type, object_id)
            {
                return true;
            }
        }
        false
    }

    /// Жива ли ещё владельческая запись объекта хоть в одном процессе:
    /// CAP_REVOKE изымает её, смерть владельца уносит с собой. Ссылка в
    /// полёте не должна пережить запись-источник (аудит 2026-12-19).
    pub fn owned_record_alive(&self, object_type: usize, object_id: usize) -> bool {
        for (_, cell) in self.occupied() {
            let slot = cell.lock();
            if let Some(p) = slot.proc.as_ref()
                && p.owns_raw(object_type, object_id)
            {
                return true;
            }
        }
        false
    }

    /// Шаг 24 (хендлы-в-сообщении): типо-стёртый декремент счётчика
    /// владельческой записи объекта в любом процессе (смерть капа в
    /// полёте — ревокация/сброс канала с недоставленными сообщениями).
    /// `true` — запись нашлась и декрементирована. Обход один-лок-за-раз
    /// (не циклится с двухъядерными захватами), как у
    /// [`Self::decrement_source`].
    pub fn decrement_source_raw(&self, object_type: usize, object_id: usize) -> bool {
        self.release_source_raw(object_type, object_id).is_some()
    }

    /// [`Self::decrement_source_raw`] со счётом (см. [`Self::release_source`]).
    pub fn release_source_raw(&self, object_type: usize, object_id: usize) -> Option<usize> {
        for (_, cell) in self.occupied() {
            let mut slot = cell.lock();
            if let Some(p) = slot.proc.as_mut()
                && let Some(left) = p.decrement_owned_raw(object_type, object_id)
            {
                return Some(left);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{CapabilityData, Rights};
    use crate::kobject::{SyncKObj, TaskKObj};
    use crate::mock::TestArch;
    use crate::task::CapId;
    use alloc::sync::Arc;

    const OBJ: usize = 0x6000;

    fn table() -> ProcessTable<TestArch> {
        ProcessTable::new(8)
    }

    /// Процесс с маркером-владением: по нему тест отличает один процесс от другого.
    fn marked(marker: usize) -> (Process<TestArch>, CapId<TaskKObj>) {
        let mut p = Process::new();
        let id = p
            .insert_owned::<TaskKObj>(CapabilityData::new(marker))
            .unwrap();
        (p, id)
    }

    fn ref_count(t: &ProcessTable<TestArch>, pid: ProcessId, id: CapId<SyncKObj>) -> usize {
        t.with_process_ref(pid, |p| p.owned_cap(id).unwrap().reference_count())
            .unwrap()
    }

    #[test]
    fn a_walk_meets_the_living_only() {
        let t = ProcessTable::<TestArch>::new(200);
        let pids: Vec<_> = (0..200).map(|_| t.create(Process::new()).unwrap()).collect();
        assert_eq!(t.occupied().map(|(i, _)| i).collect::<Vec<_>>(), (1..=200).collect::<Vec<_>>());
        for pid in &pids {
            if slot_of(*pid) % 3 != 0 {
                t.destroy(*pid).unwrap();
            }
        }
        let left: Vec<_> = t.occupied().map(|(i, _)| i).collect();
        assert_eq!(left, (1..=200).filter(|i| i % 3 == 0).collect::<Vec<_>>());
        let again = t.create(Process::new()).unwrap();
        assert!(t.occupied().any(|(i, _)| i == slot_of(again)));
        assert_eq!(t.occupied().count(), left.len() + 1);
    }

    /// Владелец записи в pid1 плюс ссылка, выданная в pid2.
    fn owner_and_grantee(
        t: &ProcessTable<TestArch>,
    ) -> (ProcessId, ProcessId, CapId<SyncKObj>) {
        let mut p1 = Process::new();
        let owner = p1
            .insert_owned::<SyncKObj>(CapabilityData::new(OBJ))
            .unwrap();
        let pid1 = t.create(p1).unwrap();
        let pid2 = t.create(Process::new()).unwrap();
        t.with_two_processes(pid1, pid2, |from, to| {
            Process::<TestArch>::grant_reference(owner, from, to, Rights::WAIT, None).unwrap();
        })
        .unwrap();
        (pid1, pid2, owner)
    }

    #[test]
    fn allocation_failure_retires_vm_and_recycles_directory_slot() {
        let t = ProcessTable::<TestArch>::new(1);
        let (vm, state) = crate::mock::MockVm::new(0);
        let p = Process::with_vm(vm);
        assert_eq!(t.create_using(p, Err), Err(ProcessError::OutOfMemory));
        assert_eq!(state.lock().unwrap().teardowns, 1);
        let pid = t.create(Process::new()).unwrap();
        assert!(t.alive(pid));
        // Refusal from the actual table limit is still distinct from OOM.
        assert_eq!(t.create(Process::new()), Err(ProcessError::Exhausted));
    }

    #[test]
    fn removing_retired_owned_object_reclaims_cap_quota() {
        use crate::kobject::TcbKObj;
        let t = ProcessTable::<TestArch>::new(1);
        let (vm, _) = crate::mock::MockVm::new(0);
        let pid = t.create(Process::with_vm_and_quota(vm, 1)).unwrap();
        for object in 1..=10 {
            let id = t.with_process(pid, |p| p.insert_owned::<TcbKObj>(CapabilityData::new(object))).unwrap().unwrap();
            t.remove_owned_everywhere::<TcbKObj>(object);
            t.remove_owned_everywhere::<TcbKObj>(object);
            assert!(t.with_process_ref(pid, |p| p.owned_cap(id).is_none()).unwrap());
        }
    }

    #[test]
    fn create_yields_distinct_live_ids() {
        let t = table();
        let a = t.create(Process::new()).unwrap();
        let b = t.create(Process::new()).unwrap();
        assert_ne!(a, b);
        assert!(t.alive(a) && t.alive(b));
    }

    #[test]
    fn create_beyond_max_procs_is_exhausted() {
        let t = ProcessTable::<TestArch>::new(2);
        t.create(Process::new()).unwrap();
        t.create(Process::new()).unwrap();
        assert_eq!(t.create(Process::new()), Err(ProcessError::Exhausted));
    }

    #[test]
    fn stale_id_never_aliases_recycled_slot() {
        let t = table();
        let (p, _marker) = marked(1);
        let old = t.create(p).unwrap();
        t.destroy(old).unwrap();
        let new = t.create(Process::new()).unwrap();
        assert!(!t.alive(old), "устаревший id мёртв навсегда");
        assert!(t.alive(new));
        assert!(matches!(
            t.with_process(old, |_| ()),
            Err(ProcessError::Unknown(_))
        ));
    }

    #[test]
    fn destroy_returns_the_process() {
        let t = table();
        let (p, marker) = marked(7);
        let pid = t.create(p).unwrap();
        let boxed = t.destroy(pid).unwrap();
        assert_eq!(boxed.owned_cap(marker).unwrap().object_id(), 7);
        assert!(!t.alive(pid));
        assert!(matches!(
            t.destroy(pid),
            Err(ProcessError::Unknown(_))
        ), "двойной destroy отклоняется");
    }

    #[test]
    fn with_two_processes_hands_processes_in_argument_order() {
        let t = table();
        let (pa, ca) = marked(1);
        let (pb, cb) = marked(2);
        let a = t.create(pa).unwrap();
        let b = t.create(pb).unwrap();

        let got = t
            .with_two_processes(a, b, |x, y| {
                (
                    x.owned_cap(ca).unwrap().object_id(),
                    y.owned_cap(cb).unwrap().object_id(),
                )
            })
            .unwrap();
        assert_eq!(got, (1, 2), "порядок аргументов обязан соблюдаться");

        let swapped = t
            .with_two_processes(b, a, |x, y| {
                (
                    x.owned_cap(cb).unwrap().object_id(),
                    y.owned_cap(ca).unwrap().object_id(),
                )
            })
            .unwrap();
        assert_eq!(swapped, (2, 1));
    }

    #[test]
    fn with_two_processes_rejects_same_pid() {
        let t = table();
        let a = t.create(Process::new()).unwrap();
        assert_eq!(
            t.with_two_processes(a, a, |_, _| ()).err(),
            Some(ProcessError::SameProcess)
        );
    }

    #[test]
    fn with_two_processes_rejects_stale_generation_of_same_slot() {
        let t = table();
        let old = t.create(Process::new()).unwrap();
        t.destroy(old).unwrap();
        let new = t.create(Process::new()).unwrap();
        assert_eq!(t.with_two_processes(old, new, |_, _| panic!("stale pid")).err(), Some(ProcessError::Unknown(old)));
        assert_eq!(t.with_two_processes(new, old, |_, _| panic!("stale pid")).err(), Some(ProcessError::Unknown(old)));
    }

    #[test]
    fn concurrent_two_process_ops_do_not_deadlock() {
        let t = Arc::new(table());
        let a = t.create(Process::new()).unwrap();
        let b = t.create(Process::new()).unwrap();
        std::thread::scope(|s| {
            let t1 = Arc::clone(&t);
            s.spawn(move || {
                for _ in 0..500 {
                    t1.with_two_processes(a, b, |_, _| ()).unwrap();
                }
            });
            let t2 = Arc::clone(&t);
            s.spawn(move || {
                for _ in 0..500 {
                    t2.with_two_processes(b, a, |_, _| ()).unwrap();
                }
            });
        });
    }

    #[test]
    fn scan_does_not_deadlock_against_two_process_lock() {
        // скан держит не более одного лока ячейки, поэтомусосуществует с двухлоковым захватом
        let t = Arc::new(table());
        let a = t.create(Process::new()).unwrap();
        let b = t.create(Process::new()).unwrap();
        std::thread::scope(|s| {
            let t1 = Arc::clone(&t);
            s.spawn(move || {
                for _ in 0..300 {
                    t1.with_two_processes(a, b, |_, _| ()).unwrap();
                }
            });
            for _ in 0..300 {
                let _ = t.count_refs::<SyncKObj>(OBJ);
                let _ = t.decrement_source::<SyncKObj>(OBJ);
            }
        });
    }

    #[test]
    fn count_refs_sums_across_all_processes() {
        let t = table();
        assert_eq!(t.count_refs::<SyncKObj>(OBJ), 0, "пустая таблица");
        let (pid1, _pid2, owner) = owner_and_grantee(&t);
        assert_eq!(
            t.count_refs::<SyncKObj>(OBJ),
            1,
            "ссылка в чужом процессе учтена"
        );
        assert_eq!(ref_count(&t, pid1, owner), 2);
    }

    #[test]
    fn decrement_source_finds_owner_in_foreign_process() {
        let t = table();
        let (pid1, _pid2, owner) = owner_and_grantee(&t);
        assert!(t.decrement_source::<SyncKObj>(OBJ));
        assert_eq!(ref_count(&t, pid1, owner), 1);
        assert!(
            !t.decrement_source::<SyncKObj>(0xDEAD),
            "несуществующий объект не находится"
        );
    }

    #[test]
    fn increment_source_except_skips_the_caller() {
        let t = table();
        let mut p1 = Process::new();
        let owner = p1
            .insert_owned::<SyncKObj>(CapabilityData::new(OBJ))
            .unwrap();
        let pid1 = t.create(p1).unwrap();
        assert!(
            !t.increment_source_except::<SyncKObj>(OBJ, pid1),
            "свой же процесс пропускается"
        );
        assert_eq!(ref_count(&t, pid1, owner), 1);

        let pid2 = t.create(Process::new()).unwrap();
        assert!(t.increment_source_except::<SyncKObj>(OBJ, pid2));
        assert_eq!(ref_count(&t, pid1, owner), 2);
    }

    #[test]
    fn cpu_time_follows_one_incarnation_of_a_slot() {
        let t = table();
        let pid = t.create(Process::new()).unwrap();
        assert_eq!(t.cpu_of(pid), Some(0));
        t.charge_cpu(pid, 40);
        t.charge_cpu(pid, 2);
        assert_eq!(t.cpu_of(pid), Some(42));
        t.destroy(pid).unwrap();
        assert_eq!(t.cpu_of(pid), None);
        t.charge_cpu(pid, 7); // a late charge for the dead process
        let next = t.create(Process::new()).unwrap();
        assert_eq!(t.cpu_of(next), Some(0));
    }

}
