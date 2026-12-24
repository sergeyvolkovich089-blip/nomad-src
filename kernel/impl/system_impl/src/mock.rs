//! Тестовые заглушки `system_impl`.
//!
//! Моки `system_types` и `task_manager` объявлены `pub(crate)` и из чужого
//! крейта не видны, поэтому заглушки свои. Дублирование осознанное: тестовый
//! код гарантированно остаётся вне прод-бинарника.
#![cfg(test)]

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use ksync::Mutex;

use system_types::aspace::AddressSpaceTable;
use system_types::capability::CapabilityData;
use system_types::channel::ChannelTable;
use system_types::frames::{CacheAttr, FrameTable};
use system_types::kobject::{AddressSpaceKObj, TaskGroupKObj};
use system_types::pool::PoolTable;
use system_types::process_table::ProcessTable;
use system_types::tcb::TcbTable;
use system_types::task_group::{TaskGroupTable, TG_QUOTA_PROCS};
use system_types::task::{Process, ProcessId, Task, TaskId};
use system_types::traits::arch::{Arch, SyscallFrame, TaskFrame};
use system_types::unmap::UnmapRegistry;
use system_types::traits::irq::CpuId;
use system_types::traits::vm::{
    MapError, MemoryFlags, PageSize, PhysicalAddress, SystemPageAllocator, VirtualAddress,
    VirtualMemory,
};
use task_manager::notification::{IpiKick, NotificationTable};
use task_manager::ready_queue::ReadyQueue;
use task_manager::registry::TaskRegistry;

use crate::dispatch::{Syscall, SyscallCtx, SyscallFlow};
use crate::syserr::decode_error;
use crate::task::{TaskContextResources, TaskSpawnOps};

/// Ёмкость мока аллокатора кадров, страниц 4К.
const MOCK_PAGES: usize = 4096;
/// Пределы реестров: тесты исчерпывают бюджеты пулов, а не таблицы.
const MOCK_MAX_RANGES: usize = 64;
const MOCK_MAX_POOLS: usize = 8;
const MOCK_MAX_SPACES: usize = 8;
const MOCK_MAX_CHANNELS: usize = 8;
/// Предел таблицы TCB (шаг 20): программы-контейнеры.
const MOCK_MAX_TCBS: usize = 8;
/// Предел реестра групп задач (шаг 22).
const MOCK_MAX_GROUPS: usize = 8;

/// Наблюдаемое состояние адресного пространства-заглушки.
#[derive(Default)]
pub(crate) struct MockVmState {
    /// Активные отображения: (va, len, phys, flags).
    pub(crate) entries: Vec<(usize, usize, usize, MemoryFlags)>,
    /// Вызовы `map`, включая неудачные.
    pub(crate) calls: usize,
    /// Сбить N-й вызов `map` (0 — никогда).
    pub(crate) fail_on_call: usize,
    /// Вызовы `flush`: (va, len).
    pub(crate) flushes: Vec<(usize, usize)>,
    /// Вызовы `protect` (шаг 24, MEM_PROTECT).
    pub(crate) protects: usize,
}

/// Адресное пространство-заглушка с наблюдаемым состоянием.
///
/// Группе памяти нужно видеть, какие `phys`/`len`/`flags` доехали до таблиц
/// страниц: именно там живёт проверка W^X и сужения прав по капу.
pub(crate) struct MockVm {
    pub(crate) state: Arc<Mutex<MockVmState>>,
}

impl MockVm {
    pub(crate) fn new(fail_on_call: usize) -> (Self, Arc<Mutex<MockVmState>>) {
        let state = Arc::new(Mutex::new(MockVmState {
            fail_on_call,
            ..Default::default()
        }));
        (
            Self {
                state: state.clone(),
            },
            state,
        )
    }

    /// Состояние недоступно снаружи. Для `Arch::new_vm`/`claim_current`, где
    /// процесс строит AS сам и наблюдать его не требуется.
    fn detached() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockVmState::default())),
        }
    }
}

unsafe impl VirtualMemory for MockVm {
    fn map(
        &mut self,
        virt: VirtualAddress,
        phys: PhysicalAddress,
        len: usize,
        _page: PageSize,
        flags: MemoryFlags,
    ) -> Result<(), MapError> {
        let mut st = self.state.lock();
        st.calls += 1;
        if st.calls == st.fail_on_call {
            return Err(MapError::OutOfMemory);
        }
        let v = virt.as_usize();
        let end = v.checked_add(len).ok_or(MapError::OutOfRegion)?;
        if st
            .entries
            .iter()
            .any(|(va, l, _, _)| v < va + l && *va < end)
        {
            return Err(MapError::AlreadyMapped);
        }
        st.entries.push((v, len, phys.as_usize(), flags));
        Ok(())
    }

    fn move_pages(
        &mut self, dst: Option<&mut Self>, src_va: VirtualAddress,
        dst_va: VirtualAddress, len: usize, flags: MemoryFlags,
    ) -> Result<(), MapError> {
        let src = src_va.as_usize();
        let to = dst_va.as_usize();
        let end = src.checked_add(len).ok_or(MapError::OutOfRegion)?;
        let top = to.checked_add(len).ok_or(MapError::OutOfRegion)?;
        if len == 0 { return Err(MapError::InvalidLength); }
        type Entry = (usize, usize, usize, MemoryFlags);
        let mut source = self.state.lock();
        // Build the new source and destination records as detached
        // scratch. Tests can inject a refusal at any prospective run.
        let mut kept: Vec<Entry> = Vec::new();
        kept.try_reserve(source.entries.len() + 1).map_err(|_| MapError::OutOfMemory)?;
        for &(v, l, p, f) in &source.entries {
            if v + l <= src || v >= end {
                kept.push((v, l, p, f));
            } else {
                if v < src { kept.push((v, src - v, p, f)); }
                if v + l > end { kept.push((end, v + l - end, p + end - v, f)); }
            }
        }
        let mut runs: Vec<Entry> = Vec::new();
        runs.try_reserve(len / PageSize::Kb4.bytes()).map_err(|_| MapError::OutOfMemory)?;
        let mut cursor = src;
        while cursor < end {
            let &(v, l, p, _) = source.entries.iter().find(|&&(v, l, _, _)| v <= cursor && cursor < v + l)
                .ok_or(MapError::NotMapped)?;
            let next = (v + l).min(end);
            runs.push((to + cursor - src, next - cursor, p + cursor - v, flags));
            cursor = next;
        }
        let prepare = |target: &mut MockVmState| -> Result<(), MapError> {
            if target.entries.iter().any(|&(v, l, _, _)| v < top && to < v + l) {
                return Err(MapError::AlreadyMapped);
            }
            for _ in &runs {
                target.calls += 1;
                if target.calls == target.fail_on_call {
                    return Err(MapError::OutOfMemory);
                }
            }
            Ok(())
        };
        source.flushes.try_reserve(1).map_err(|_| MapError::OutOfMemory)?;
        if let Some(dst) = dst {
            let mut target = dst.state.lock();
            prepare(&mut target)?;
            target.entries.try_reserve(runs.len()).map_err(|_| MapError::OutOfMemory)?;
            source.entries = kept;
            source.flushes.push((src, len));
            target.entries.extend(runs);
        } else {
            prepare(&mut source)?;
            kept.try_reserve(runs.len()).map_err(|_| MapError::OutOfMemory)?;
            kept.extend(runs);
            source.entries = kept;
            source.flushes.push((src, len));
        }
        Ok(())
    }

    fn unmap(&mut self, virt: VirtualAddress, len: usize) -> Result<PhysicalAddress, MapError> {
        let mut st = self.state.lock();
        if len == 0 {
            return Err(MapError::InvalidLength);
        }
        let v = virt.as_usize();
        let end = v.checked_add(len).ok_or(MapError::OutOfRegion)?;
        // Check the whole range before removing any of it. Adjacent
        // mappings can have been installed by distinct map calls.
        let mut cursor = v;
        let mut first = None;
        while cursor < end {
            let &(base, len, phys, _) = st.entries.iter()
                .find(|&&(base, len, _, _)| base <= cursor && cursor < base + len)
                .ok_or(MapError::NotMapped)?;
            first.get_or_insert(PhysicalAddress::new(phys + cursor - base));
            cursor = base + len;
        }
        let mut tails = Vec::new();
        st.entries.retain(|&(base, len, phys, flags)| {
            let top = base + len;
            if top <= v || base >= end {
                return true;
            }
            if base < v {
                tails.push((base, v - base, phys, flags));
            }
            if top > end {
                tails.push((end, top - end, phys + end - base, flags));
            }
            false
        });
        st.entries.extend(tails);
        Ok(first.expect("nonempty mapped range"))
    }

    fn translate(&self, virt: VirtualAddress) -> Option<(PhysicalAddress, MemoryFlags)> {
        let st = self.state.lock();
        let v = virt.as_usize();
        st.entries
            .iter()
            .find(|(va, len, _, _)| v >= *va && v < va + len)
            .map(|(va, _, phys, flags)| (PhysicalAddress::new(phys + (v - va)), *flags))
    }

    fn flush(&mut self, virt: VirtualAddress, len: usize) {
        self.state
            .lock()
            .flushes
            .push((virt.as_usize(), len));
    }

    /// Шаг 24 (MEM_PROTECT): смена прав на месте — диапазон обязан
    /// целиком лежать в ОДНОМ отображении (соответствие проде: частичная
    /// смена прав не допускается), флаги заменяются, окно не возникает.
    fn protect(
        &mut self,
        virt: VirtualAddress,
        len: usize,
        flags: MemoryFlags,
    ) -> Result<(), MapError> {
        let mut st = self.state.lock();
        st.protects += 1;
        if len == 0 {
            return Err(MapError::InvalidLength);
        }
        let v = virt.as_usize();
        let end = v.checked_add(len).ok_or(MapError::OutOfRegion)?;
        let Some(entry) = st
            .entries
            .iter_mut()
            .find(|(va, l, _, _)| *va <= v && end <= va + l)
        else {
            return Err(MapError::NotMapped);
        };
        // Частичная смена внутри большего отображения — UnsupportedSize
        // (в проде — huge-листы; здесь — модель «не выходим за границы»).
        if (entry.0, entry.1) != (v, len) {
            return Err(MapError::UnsupportedSize);
        }
        entry.3 = flags;
        Ok(())
    }

    fn protect_sparse(&mut self, virt: VirtualAddress, len: usize, flags: MemoryFlags) -> Result<(), MapError> {
        let v = virt.as_usize();
        let end = v.checked_add(len).ok_or(MapError::OutOfRegion)?;
        if len == 0 || len % 4096 != 0 { return Err(MapError::InvalidLength); }
        if v % 4096 != 0 { return Err(MapError::NotAligned); }
        let mut st = self.state.lock();
        st.protects += 1;
        let mut out = alloc::vec::Vec::new();
        let cache = MemoryFlags::NO_CACHE | MemoryFlags::WRITE_COMBINE;
        for &(base, len, phys, old) in &st.entries {
            let top = base + len;
            if top <= v || base >= end {
                out.push((base, len, phys, old));
                continue;
            }
            let lo = base.max(v);
            let hi = top.min(end);
            if base < lo { out.push((base, lo - base, phys, old)); }
            out.push((lo, hi - lo, phys + lo - base, (flags - cache) | (old & cache)));
            if hi < top { out.push((hi, top - hi, phys + hi - base, old)); }
        }
        st.entries = out;
        st.flushes.push((v, len));
        Ok(())
    }

    fn set_as_current(&self) {}
}

/// Кадр сискола: наполняется из теста и проверяется после `dispatch`.
/// Поля `entry`/`user_stack`/`tls`/`user_arg*` — наблюдение за швом
/// спавна и настройкой контекста (TASK_CTX_CREATE/REGS/TLS): что
/// реально доехало до кадра задачи.
#[derive(Default, Clone, Copy)]
pub(crate) struct MockCtx {
    pub number: usize,
    pub args: [usize; 6],
    pub result: usize,
    /// Второй результат-регистр (IPC_RECV): бейдж сообщения.
    pub aux: u64,
    /// Был ли вызван `set_syscall_result`: блокирующий сисколл кадр не трогает.
    pub result_set: bool,
    /// Стартовый entry, записанный `setup_entry` (CTX_CREATE: 0 — без
    /// регистров) или `set_user_regs` (TASK_CTX_REGS).
    pub(crate) entry: usize,
    /// Стартовый rsp, записанный `setup_entry` или `set_user_regs`.
    pub(crate) user_stack: usize,
    /// База TLS, записанная `set_tls` (TASK_TLS) или `setup_entry`.
    pub(crate) tls: usize,
    /// Стартовый аргумент rdi (TASK_CTX_REGS).
    pub(crate) user_arg0: usize,
    /// Стартовый аргумент rsi (TASK_CTX_REGS).
    pub(crate) user_arg1: usize,
    /// PLAN 5.3: полный кадр регистров (`load/store_user_regs`).
    pub(crate) uregs: system_types::upcall::UserRegs,
    /// `store_user_regs` вызывался (iretq-маршрут).
    pub(crate) iret: bool,
}

impl TaskFrame for MockCtx {
    fn setup_entry(&mut self, entry: usize, user_stack: usize, tls: usize) {
        self.entry = entry;
        self.user_stack = user_stack;
        self.tls = tls;
    }

    fn set_tls(&mut self, tls: usize) {
        self.tls = tls;
    }

    fn load_user_regs(&self) -> system_types::upcall::UserRegs {
        self.uregs
    }

    fn store_user_regs(&mut self, regs: &system_types::upcall::UserRegs) {
        self.uregs = *regs;
        self.iret = true;
    }

    fn set_user_regs(&mut self, entry: usize, user_stack: usize, arg0: usize, arg1: usize) {
        self.entry = entry;
        self.user_stack = user_stack;
        self.user_arg0 = arg0;
        self.user_arg1 = arg1;
    }

    /// Шаг 24 (TASK_RESUME/RESUME_SET_RIP): мок наблюдает подмену точки
    /// возобновления через то же поле entry.
    fn set_resume_rip(&mut self, rip: usize) {
        self.entry = rip;
    }

    /// Снимок пользовательской половины кадра (шаг 23, донат): мок —
    /// полное копирование полей (наблюдаемо из тестов доната).
    fn save_user_snapshot(&self) -> Self {
        *self
    }

    /// Восстановление пользовательской половины кадра: мок копирует всё
    /// (ядровой половины у мока нет).
    fn restore_user_snapshot(&mut self, snapshot: &Self) {
        *self = *snapshot;
    }

    unsafe fn switch_to(&mut self, _next: &mut Self) {}
}

impl SyscallFrame for MockCtx {
    fn syscall_number(&self) -> usize {
        self.number
    }

    fn syscall_args(&self) -> [usize; 6] {
        self.args
    }

    fn set_syscall_result(&mut self, value: usize) {
        self.result = value;
        self.result_set = true;
    }

    fn set_syscall_aux(&mut self, badge: u64) {
        self.aux = badge;
    }
}

pub(crate) struct MockArch;

impl Arch for MockArch {
    type Vm = MockVm;
    type Context = MockCtx;

    fn claim_current(_cr3: usize) -> MockVm {
        MockVm::detached()
    }

    fn vm_from_cr3(_cr3: usize) -> MockVm {
        MockVm::detached()
    }

    fn new_vm() -> MockVm {
        MockVm::detached()
    }

    /// AS_CREATE в host-тестах: пустая detached-VM без наблюдения —
    /// тестам достаточно, что процесс создался и MEM_MAP по его капу
    /// работает (записи видны через MockVm::map в его состоянии).
    fn try_new_vm() -> Result<MockVm, MapError> {
        Ok(MockVm::detached())
    }

    unsafe fn copy_anon_page(src: PhysicalAddress, dst: PhysicalAddress) -> Result<(), MapError> {
        assert_ne!(src, dst);
        Ok(())
    }

    fn set_direct_map_type(phys: PhysicalAddress, len: usize, cache: CacheAttr) -> Result<(), MapError> {
        DIRECT_MAP.with(|d| {
            let mut d = d.borrow_mut();
            if d.fail_retype {
                return Err(MapError::OutOfMemory);
            }
            d.events.push(DirectMapEvent::Retype(phys.as_usize(), len, cache));
            Ok(())
        })
    }

    fn clean_direct_map(phys: PhysicalAddress, len: usize) {
        DIRECT_MAP.with(|d| d.borrow_mut().events.push(DirectMapEvent::Clean(phys.as_usize(), len)));
    }
}

/// What the mock architecture was asked to do to the direct map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectMapEvent {
    Retype(usize, usize, CacheAttr),
    Clean(usize, usize),
}

/// The mock direct map: per test thread, as tests run in parallel.
#[derive(Default)]
pub(crate) struct DirectMapLog {
    pub(crate) events: Vec<DirectMapEvent>,
    /// Make the next retypes fail (out of frames for a split).
    pub(crate) fail_retype: bool,
}

std::thread_local! {
    pub(crate) static DIRECT_MAP: core::cell::RefCell<DirectMapLog> = core::cell::RefCell::new(DirectMapLog::default());
}

/// Takes the events logged on this thread so far.
pub(crate) fn direct_map_events() -> Vec<DirectMapEvent> {
    DIRECT_MAP.with(|d| core::mem::take(&mut d.borrow_mut().events))
}

/// Наблюдаемое состояние мока аллокатора кадров.
#[derive(Debug)]
pub(crate) struct MockAllocState {
    /// Начало «физической» памяти мока.
    pub(crate) base: usize,
    /// Ёмкость пула в страницах 4К.
    pub(crate) capacity_pages: usize,
    /// Граница уже розданного (bump-указатель).
    pub(crate) next_phys: usize,
    /// Pages left out after every allocation: no two frames are adjacent.
    pub(crate) gap: usize,
    /// Живые диапазоны: (phys, order).
    pub(crate) live: Vec<(usize, u8)>,
    pub(crate) alloc_calls: usize,
    pub(crate) free_calls: usize,
    /// Сбить следующее выделение.
    pub(crate) fail_alloc: bool,
}

/// Аллокатор кадров-заглушка: bump-раздача с выравниванием на размер диапазона.
///
/// Освобождение НЕ возвращает память в раздачу (список `live` лишь
/// укорачивается): для тестов существенно, что `free_range` позван с теми же
/// `phys`/`order`, а переиспользование кадра изображать незачем.
pub(crate) struct MockPageAllocator {
    pub(crate) state: Arc<Mutex<MockAllocState>>,
}

impl MockPageAllocator {
    pub(crate) fn new(capacity_pages: usize) -> (Self, Arc<Mutex<MockAllocState>>) {
        let base = 0x1000_0000;
        let state = Arc::new(Mutex::new(MockAllocState {
            base,
            capacity_pages,
            next_phys: base,
            gap: 0,
            live: Vec::new(),
            alloc_calls: 0,
            free_calls: 0,
            fail_alloc: false,
        }));
        (
            Self {
                state: state.clone(),
            },
            state,
        )
    }
}

impl SystemPageAllocator for MockPageAllocator {
    fn alloc_range(&self, order: usize) -> Result<PhysicalAddress, MapError> {
        if order >= usize::BITS as usize {
            return Err(MapError::UnsupportedSize);
        }
        let mut st = self.state.lock();
        st.alloc_calls += 1;
        if st.fail_alloc {
            return Err(MapError::OutOfMemory);
        }
        let bytes = (1usize << order) << 12;
        let phys = (st.next_phys + bytes - 1) & !(bytes - 1);
        let end = phys.checked_add(bytes).ok_or(MapError::OutOfMemory)?;
        if end > st.base + (st.capacity_pages << 12) {
            return Err(MapError::OutOfMemory);
        }
        st.next_phys = end + (st.gap << 12);
        st.live.push((phys, order as u8));
        Ok(PhysicalAddress::new(phys))
    }

    fn free_range(&self, phys: PhysicalAddress, order: usize) -> Result<(), MapError> {
        let mut st = self.state.lock();
        st.free_calls += 1;
        let p = phys.as_usize();
        let idx = st
            .live
            .iter()
            .position(|(q, o)| *q == p && *o as usize == order)
            .ok_or(MapError::OutOfRegion)?;
        st.live.remove(idx);
        Ok(())
    }
}

/// For calls that wake nobody.
pub(crate) struct NoQueue;

impl task_manager::ReadyQueueOps for NoQueue {
    fn enqueue_wake(
        &mut self,
        _reg: &TaskRegistry<impl Arch>,
        _cpu: CpuId,
        id: TaskId,
    ) -> Result<(), task_manager::ready_queue::EnqueueError> {
        panic!("a memory call woke {id:?}")
    }
}

pub(crate) fn cpu(n: u32) -> CpuId {
    CpuId::new(n)
}

/// Кадр сискола из номера и аргументов.
pub(crate) fn frame(number: usize, args: [usize; 6]) -> MockCtx {
    MockCtx {
        number,
        args,
        ..MockCtx::default()
    }
}

/// Новая задача указанного процесса в состоянии Init.
pub(crate) fn task_for(pid: ProcessId) -> Task<MockArch> {
    Task::new(pid)
}

/// Клей спавна-заглушка (TASK_CTX_CREATE): раздаёт псевдо-стеки,
/// собирает кадр контекста мока (БЕЗ регистров юзера — их привезёт
/// TASK_CTX_REGS) и считает выделения/откаты — состояние наблюдаемо
/// из теста. Per-окружение (не статик): тесты cargo идут параллельно,
/// общей мутабельности между ними быть не должно.
pub(crate) struct MockSpawn {
    pub(crate) state: Arc<Mutex<MockSpawnState>>,
}

/// Наблюдаемое состояние клея спавна.
#[derive(Default)]
pub(crate) struct MockSpawnState {
    /// Выделения ресурсов.
    pub(crate) allocs: usize,
    /// Возвраты ресурсов (откаты неудачного спавна).
    pub(crate) frees: usize,
    /// Живые псевдо-стеки (вершины).
    pub(crate) kstacks: Vec<usize>,
    /// Собранные кадры контекстов: kstack_top каждого.
    pub(crate) entries: Vec<usize>,
    /// Сбить следующее выделение ресурсов (имитация OOM пейджера).
    pub(crate) fail_alloc: bool,
}

impl MockSpawn {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockSpawnState::default())),
        }
    }
}

impl TaskSpawnOps<MockArch> for MockSpawn {
    fn alloc_context_resources(&self) -> Result<TaskContextResources, crate::syserr::SysError> {
        let mut st = self.state.lock();
        if st.fail_alloc {
            st.fail_alloc = false;
            return Err(crate::syserr::SysError::Map(
                system_types::traits::vm::MapError::OutOfMemory,
            ));
        }
        st.allocs += 1;
        // Псевдо-стек: 16 КиБ, вершина монотонно растёт с числом задач.
        let ks = 0x7000_0000usize + (st.allocs << 16);
        st.kstacks.push(ks);
        Ok(TaskContextResources {
            kstack_top: ks,
            fpu_area: 0,
        })
    }

    fn setup_context_frame(&self, ctx: &mut MockCtx, res: &TaskContextResources) {
        // Кадр контекста без регистров: entry/rsp нули — TASK_CTX_REGS
        // привезёт их (ядро ELF не парсит).
        TaskFrame::setup_entry(ctx, 0, 0, 0);
        self.state.lock().entries.push(res.kstack_top);
    }

    fn free_context_resources(&self, res: &TaskContextResources) {
        let mut st = self.state.lock();
        st.frees += 1;
        if let Some(pos) = st.kstacks.iter().position(|&k| k == res.kstack_top) {
            st.kstacks.remove(pos);
        }
        if let Some(pos) = st.entries.iter().position(|&k| k == res.kstack_top) {
            st.entries.remove(pos);
        }
    }
}

/// PLAN 5.3 (2026-12-12): the kick-IPI recorder — the tests read which
/// CPUs got poked (the prod adapter sends a real LAPIC IPI).
#[derive(Clone, Default)]
pub(crate) struct KickLog(pub Arc<Mutex<Vec<u32>>>);

impl IpiKick for KickLog {
    fn kick(&self, cpu: CpuId) {
        self.0.lock().push(cpu.as_u32());
    }
}

/// Всё состояние ядра на одно ядро: процессы, задачи, нотификации, память.
pub(crate) struct TestEnv {
    pub procs: ProcessTable<MockArch>,
    pub reg: TaskRegistry<MockArch>,
    pub nt: NotificationTable<MockArch>,
    pub frames: FrameTable,
    pub pools: PoolTable,
    pub spaces: AddressSpaceTable,
    /// Unmap-реестр производных отображений (шаг 14): одна копия на
    /// окружение, как в проде — статик boot'а.
    pub unmap: UnmapRegistry,
    /// Реестр IPC-каналов (шаг 15): транспорт nipc + wait-очереди.
    pub channels: ChannelTable,
    pub pages: MockPageAllocator,
    pub pages_state: Arc<Mutex<MockAllocState>>,
    pub queue: Mutex<ReadyQueue>,
    /// Клей спавна (TASK_CTX_CREATE): раздача стеков + наблюдение.
    pub spawn_mock: MockSpawn,
    /// Состояние клея спавна — для проверок из тестов.
    pub spawn_state: Arc<Mutex<MockSpawnState>>,
    /// Реестр TCB (шаг 20): программы-контейнеры для контекстов.
    pub tcbs: TcbTable,
    /// Реестр групп задач (шаг 22): контейнеры процессов с квотами.
    pub groups: &'static TaskGroupTable,
    /// Object id корневой группы (создана таблицей — как boot в проде).
    pub root_group: usize,
    pub me: CpuId,
    /// Куда ушли kick-IPI (PLAN 5.3: толчок бегущей на другом ядре).
    pub kick_log: Arc<Mutex<Vec<u32>>>,
}

impl TestEnv {
    /// What the dispatcher does before it runs a parked IPC call again.
    pub(crate) fn take_turn(&self, tid: TaskId) -> Option<system_types::task::WaitQueueId> {
        let mut turn = None;
        self.reg.update_task(tid, |rec| turn = rec.task.ipc_turn.take()).unwrap();
        turn
    }

    pub fn new(max_procs: usize, max_tasks: usize, max_queues: usize, max_irqs: usize) -> Self {
        let (pages, pages_state) = MockPageAllocator::new(MOCK_PAGES);
        let spawn_mock = MockSpawn::new();
        let spawn_state = spawn_mock.state.clone();
        // Корневая группа — как boot в проде: parent = None, лимиты
        // UNLIMITED (тесты ограничивают её сами через TASK_GROUP_LIMIT).
        // Утечка на тест: таблица процессов держит её как бюджет роста
        // кап-таблиц (`&'static`, как в ядре).
        let groups: &'static TaskGroupTable = Box::leak(Box::new(TaskGroupTable::new(MOCK_MAX_GROUPS)));
        let root_group = groups.create(None).unwrap();
        let kick_log = Arc::new(Mutex::new(Vec::new()));
        Self {
            procs: ProcessTable::new(max_procs).with_cap_budget(groups),
            reg: TaskRegistry::new(1, max_tasks),
            nt: NotificationTable::new(1, max_queues, 2, max_irqs, Box::new(KickLog(kick_log.clone()))),
            frames: FrameTable::new(MOCK_MAX_RANGES),
            pools: PoolTable::new(MOCK_MAX_POOLS),
            spaces: AddressSpaceTable::new(MOCK_MAX_SPACES),
            unmap: UnmapRegistry::new(),
            channels: ChannelTable::new(MOCK_MAX_CHANNELS),
            pages,
            pages_state,
            queue: Mutex::new(ReadyQueue::new(0)),
            spawn_mock,
            spawn_state,
            tcbs: TcbTable::new(MOCK_MAX_TCBS),
            groups,
            root_group,
            me: cpu(0),
            kick_log,
        }
    }

    /// Диспетчер, собранный из всего состояния. Единственный способ получить
    /// `Syscall` в тестах: поля обязаны совпадать с окружением.
    pub fn syscall(&self) -> Syscall<'_, MockArch> {
        Syscall::new(
            &self.procs,
            &self.reg,
            &self.nt,
            &self.frames,
            &self.pools,
            &self.spaces,
            &self.pages,
            &self.unmap,
            &self.channels,
        )
        .with_spawn(&self.spawn_mock)
        .with_tcbs(&self.tcbs)
        .with_groups(Some(self.groups))
    }

    /// Создать пул и вернуть его object id.
    pub fn seed_pool(&self, budget_pages: usize, max_order: u8) -> usize {
        self.pools.create(budget_pages, max_order).unwrap()
    }

    /// Зарегистрировать AS процесса и вернуть его object id.
    pub fn register_aspace(&self, owner: ProcessId) -> usize {
        self.spaces.register(owner).unwrap()
    }

    /// Задача в состоянии Running на нашем ядре: spawn -> enqueue -> pop.
    /// Спавн инкрементит счётчик задач процесса — контракт п.7 (как
    /// boot-спавн модуля 0): kill-путь разбирает процесс по этому
    /// счётчику, мок не имеет права тихо занижать его.
    pub fn spawn_running(&self, pid: ProcessId, prio: usize) -> TaskId {
        let id = self.reg.spawn(self.me, task_for(pid), prio).unwrap();
        self.procs
            .with_process(pid, |p| p.tasks_inc())
            .expect("процесс жив: только что создан");
        self.queue
            .lock()
            .enqueue_task(&self.reg, self.me, id)
            .unwrap();
        let popped = self.queue.lock().pop_task(&self.reg, self.me).unwrap();
        assert_eq!(
            popped.id, id,
            "pop_task обязан вернуть только что поставленную задачу"
        );
        id
    }

    pub fn ctx(&self, task: TaskId, proc: ProcessId) -> SyscallCtx<'_> {
        SyscallCtx {
            cpu: self.me,
            task,
            proc,
            _marker: core::marker::PhantomData,
        }
    }
}

// ---------- Обвязка теста одного сискола ----------

/// Окружение плюс вызывающий процесс с задачей в состоянии Running.
pub(crate) struct Ctx {
    pub env: TestEnv,
    pub pid: ProcessId,
    pub task: TaskId,
    /// Состояние AS вызывающего — наблюдаемо из теста.
    pub vm: Arc<Mutex<MockVmState>>,
    /// Хендл собственного AS-капа вызывающего. Ядро выдаёт его при создании
    /// процесса: без него процесс не смог бы отобразить даже свою память.
    pub aspace: usize,
    /// Object id AS вызывающего (регистрация SPACES): привязка TCB.
    pub as_obj: usize,
    /// Хендл владельческого капа корневой группы задач (шаг 22):
    /// вызывающий — член root (заряд PROCS при создании, как init в
    /// проде), кап выдаётся setup'ом — as_create-тесты передают его
    /// аргументом группы.
    pub group: usize,
}

/// Окружение по умолчанию: 8 процессов, 8 задач, 4 очереди, 4 линии IRQ.
pub(crate) fn setup() -> Ctx {
    setup_with(4)
}

/// То же, но с заданным пределом очередей ожидания.
pub(crate) fn setup_with(max_queues: usize) -> Ctx {
    setup_sized(8, max_queues)
}

/// The limits on tasks and wait queues given.
pub(crate) fn setup_sized(max_tasks: usize, max_queues: usize) -> Ctx {
    let env = TestEnv::new(8, max_tasks, max_queues, 4);
    let (vm, state) = MockVm::new(0);
    // Вызывающий — ЧЛЕН корневой группы (как init в проде): все его
    // MEM/CHANNELS-заряды идут через root и видны в QUERY-тестах.
    let pid = env
        .procs
        .create(Process::with_vm_and_group(vm, env.root_group))
        .unwrap();
    // Заряд PROCS за члена root — симметрично проде (boot за init).
    env.groups.charge(env.root_group, TG_QUOTA_PROCS, 1).unwrap();
    let task = env.spawn_running(pid, 10);
    let as_obj = env.register_aspace(pid);
    let aspace = env
        .procs
        .with_process(pid, |p| {
            p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(as_obj))
                .unwrap()
                .handle()
        })
        .unwrap();
    let group = env
        .procs
        .with_process(pid, |p| {
            p.insert_owned::<TaskGroupKObj>(CapabilityData::new(env.root_group))
                .unwrap()
                .handle()
        })
        .unwrap();
    Ctx {
        env,
        pid,
        task,
        vm: state,
        aspace,
        as_obj,
        group,
    }
}

/// Прогнать один сисколл через диспетчер; вернуть значение из кадра.
pub(crate) fn call(c: &Ctx, number: usize, args: [usize; 6]) -> usize {
    let sc = c.env.syscall();
    let ctx = c.env.ctx(c.task, c.pid);
    let mut f = frame(number, args);
    assert_eq!(
        sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
        SyscallFlow::Returned
    );
    f.result
}

/// Сисколл обязан завершиться успехом; вернуть значение результата.
pub(crate) fn ok(c: &Ctx, number: usize, args: [usize; 6]) -> usize {
    let v = call(c, number, args);
    assert_eq!(
        decode_error(v),
        None,
        "ожидался успех, а получен код ошибки {v:?}"
    );
    v
}

/// Сисколл обязан завершиться ошибкой; вернуть её код ABI.
pub(crate) fn err(c: &Ctx, number: usize, args: [usize; 6]) -> u32 {
    let v = call(c, number, args);
    decode_error(v).unwrap_or_else(|| panic!("ожидалась ошибка, получен успех {v}"))
}

/// Прогнать сисколл с швами v3 (boot-таблица + копия в user-память):
/// тесты `bootinfo.rs`. Таблица живёт в тесте — шов заимствует её на вызов.
pub(crate) fn call_boot(
    c: &Ctx,
    table: &[system_types::boot::ResDesc],
    usercopy: Option<&dyn system_types::traits::usercopy::UserCopy>,
    number: usize,
    args: [usize; 6],
) -> usize {
    let mut sc = Syscall::new(
        &c.env.procs,
        &c.env.reg,
        &c.env.nt,
        &c.env.frames,
        &c.env.pools,
        &c.env.spaces,
        &c.env.pages,
        &c.env.unmap,
        &c.env.channels,
    )
    .with_boot(table);
    if let Some(uc) = usercopy {
        sc = sc.with_usercopy(uc);
    }
    let ctx = c.env.ctx(c.task, c.pid);
    let mut f = frame(number, args);
    assert_eq!(
        sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
        SyscallFlow::Returned
    );
    f.result
}

mod tests {
    use super::*;
    use alloc::vec;
    use system_types::task::Process;

    #[test]
    fn spawn_running_task_is_running_on_home() {
        let env = TestEnv::new(4, 8, 4, 4);
        let pid = env.procs.create(Process::new()).unwrap();
        let id = env.spawn_running(pid, 10);
        assert_eq!(env.reg.home(id), Some(env.me));
        assert_eq!(env.reg.route(id), Some(env.me), "тень публикует home");
        assert_eq!(env.queue.lock().approx_len(), 0, "задача выбрана из очереди");
        assert_eq!(env.reg.blocked_queue(id), None, "задача не заблокирована");
    }

    #[test]
    fn mock_vm_records_what_reached_page_tables() {
        let (mut vm, st) = MockVm::new(0);
        vm.map(
            VirtualAddress::new(0x1000),
            PhysicalAddress::new(0x2000),
            4096,
            PageSize::Kb4,
            MemoryFlags::NO_EXEC,
        )
        .unwrap();
        assert_eq!(
            st.lock().entries,
            vec![(0x1000, 4096, 0x2000, MemoryFlags::NO_EXEC)]
        );
        assert_eq!(
            vm.map(
                VirtualAddress::new(0x1000),
                PhysicalAddress::new(0x3000),
                4096,
                PageSize::Kb4,
                MemoryFlags::NO_EXEC,
            ),
            Err(MapError::AlreadyMapped)
        );
        assert_eq!(vm.unmap(VirtualAddress::new(0x1000), 4096).unwrap().as_usize(), 0x2000);
        assert!(st.lock().entries.is_empty());
    }

    #[test]
    fn mock_page_allocator_aligns_and_injects_failure() {
        let (a, st) = MockPageAllocator::new(64);
        let p0 = a.alloc_range(2).unwrap();
        assert_eq!(p0.as_usize() % (4 << 12), 0, "диапазон выровнен на размер");
        assert_eq!(st.lock().live.len(), 1);
        st.lock().fail_alloc = true;
        assert_eq!(a.alloc_range(0), Err(MapError::OutOfMemory));
        st.lock().fail_alloc = false;
        assert!(a.free_range(p0, 2).is_ok());
        assert_eq!(a.free_range(p0, 2), Err(MapError::OutOfRegion));
    }
}
