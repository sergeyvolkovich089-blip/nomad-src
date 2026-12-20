//! Тестовые моки: адресные пространства, копирование user-памяти и аллокатор
//! физических кадров.
#![cfg(test)]

use alloc::sync::Arc;
use alloc::vec::Vec;
use std::sync::Mutex;

use crate::traits::arch::Arch;
use crate::traits::usercopy::UserCopy;
use crate::traits::vm::{
    MapError, MemoryFlags, PageSize, PhysicalAddress, SystemPageAllocator, VirtualAddress,
    VirtualMemory,
};

#[derive(Default)]
pub(crate) struct MockState {
    /// (va, len, phys, flags) — активные отображения.
    pub(crate) entries: Vec<(usize, usize, usize, MemoryFlags)>,
    /// Вызовы set_as_current.
    pub(crate) switches: usize,
    pub(crate) teardowns: usize,
    /// (va, len) — вызовы flush.
    pub(crate) flushes: Vec<(usize, usize)>,
    /// Вызовы protect (шаг 24, MEM_PROTECT).
    pub(crate) protects: usize,
    pub(crate) calls: usize,
    /// Сбить N-й вызов map (0 — никогда).
    pub(crate) fail_on_call: usize,
}

/// Адресное пространство-заглушка с наблюдаемым состоянием.
pub(crate) struct MockVm {
    pub(crate) state: Arc<Mutex<MockState>>,
}

impl MockVm {
    pub(crate) fn new(fail_on_call: usize) -> (Self, Arc<Mutex<MockState>>) {
        let state = Arc::new(Mutex::new(MockState {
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
}

unsafe impl VirtualMemory for MockVm {
    fn map(
        &mut self,
        virt: VirtualAddress,
        phys: PhysicalAddress,
        len: usize,
        _page: PageSize, // гранулярность прототип не использует

        flags: MemoryFlags,
    ) -> Result<(), MapError> {
        let mut st = self.state.lock().unwrap();
        st.calls += 1;
        if st.calls == st.fail_on_call {
            return Err(MapError::OutOfMemory);
        }
        let v = virt.as_usize();
        if st
            .entries
            .iter()
            .any(|(va, l, _, _)| v < va + l && *va < v + len)
        {
            return Err(MapError::AlreadyMapped);
        }
        st.entries.push((v, len, phys.as_usize(), flags));
        Ok(())
    }

    fn unmap(&mut self, virt: VirtualAddress, len: usize) -> Result<PhysicalAddress, MapError> {
        let mut st = self.state.lock().unwrap();
        let v = virt.as_usize();
        let idx = st
            .entries
            .iter()
            .position(|(va, l, _, _)| *va == v && *l == len)
            .ok_or(MapError::NotMapped)?;
        let (_, _, phys, _) = st.entries.remove(idx);
        Ok(PhysicalAddress::new(phys))
    }

    fn translate(&self, virt: VirtualAddress) -> Option<(PhysicalAddress, MemoryFlags)> {
        let st = self.state.lock().unwrap();
        let v = virt.as_usize();
        st.entries
            .iter()
            .find(|(va, len, _, _)| v >= *va && v < va + len)
            .map(|(va, _, phys, flags)| (PhysicalAddress::new(phys + (v - va)), *flags))
    }

    fn flush(&mut self, virt: VirtualAddress, len: usize) {
        self.state
            .lock()
            .unwrap()
            .flushes
            .push((virt.as_usize(), len));
    }

    /// Шаг 24 (MEM_PROTECT): смена прав на месте — наблюдаемое состояние
    /// мока (записи таблиц не моделируются, флаги записи заменяются).
    fn protect(&mut self, virt: VirtualAddress, len: usize, flags: MemoryFlags) -> Result<(), MapError> {
        let mut st = self.state.lock().unwrap();
        st.protects += 1;
        let v = virt.as_usize();
        // Диапазон обязан быть покрыт ОДНИМ отображением целиком
        // (соответствие проде: частичные смены прав не допускаются).
        let Some(entry) = st
            .entries
            .iter_mut()
            .find(|(va, l, _, _)| *va == v && *l == len)
        else {
            return Err(MapError::NotMapped);
        };
        entry.3 = flags;
        Ok(())
    }

    fn protect_sparse(&mut self, virt: VirtualAddress, len: usize, flags: MemoryFlags) -> Result<(), MapError> {
        let v = virt.as_usize();
        let end = v.checked_add(len).ok_or(MapError::OutOfRegion)?;
        if len == 0 || len % 4096 != 0 { return Err(MapError::InvalidLength); }
        if v % 4096 != 0 { return Err(MapError::NotAligned); }
        let mut st = self.state.lock().unwrap();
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

    fn set_as_current(&self) {
        self.state.lock().unwrap().switches += 1;
    }

    fn teardown(&mut self) -> usize {
        self.state.lock().unwrap().teardowns += 1;
        0
    }
}

pub(crate) struct TestArch;
impl Arch for TestArch {
    type Vm = MockVm;
    type Context = ();

    fn claim_current(_cr3: usize) -> MockVm {
        // Мок игнорирует корень: таблиц нет, состояние пустое
        MockVm {
            state: Arc::new(std::sync::Mutex::new(MockState::default())),
        }
    }

    fn vm_from_cr3(_cr3: usize) -> MockVm {
        MockVm {
            state: Arc::new(std::sync::Mutex::new(MockState::default())),
        }
    }

    fn new_vm() -> MockVm {
        MockVm {
            state: Arc::new(std::sync::Mutex::new(MockState::default())),
        }
    }
}

/// Кадр-заглушка `()` не переключается: менеджеры памяти контекст не трогают.
impl crate::traits::arch::TaskFrame for () {
    fn setup_entry(&mut self, _entry: usize, _user_stack: usize, _tls: usize) {}

    unsafe fn switch_to(&mut self, _next: &mut Self) {}

    fn save_user_snapshot(&self) -> Self {}

    fn restore_user_snapshot(&mut self, _snapshot: &Self) {}
}

impl crate::traits::arch::SyscallFrame for () {
    fn syscall_number(&self) -> usize {
        0
    }

    fn syscall_args(&self) -> [usize; 6] {
        [0; 6]
    }

    fn set_syscall_result(&mut self, _value: usize) {}
}

/// Найти регион, покрывающий `[va, va + len)`; вернуть (индекс, смещение).
fn find_region(st: &MockCopyState, va: usize, len: usize) -> Option<(usize, usize)> {
    let end = va.checked_add(len)?;
    st.regions
        .iter()
        .enumerate()
        .find(|(_, (base, bytes))| va >= *base && end <= base + bytes.len())
        .map(|(idx, (base, _))| (idx, va - *base))
}

/// Наблюдаемое состояние мока копирования user-памяти.
#[derive(Default)]
pub(crate) struct MockCopyState {
    /// Память пользователя: (начальный va, байты).
    pub(crate) regions: Vec<(usize, Vec<u8>)>,
    /// Вызовы copy_from_user.
    pub(crate) from_calls: usize,
    /// Вызовы copy_to_user.
    pub(crate) to_calls: usize,
    /// Сбить следующее копирование (имитация фолта страницы).
    pub(crate) fail: bool,
}

/// Копирование user-памяти-заглушка: диапазон вне региона — ошибка (false),
/// как фолт в реальной обвязке. Стиль тот же, что у [`MockState`]: состояние
/// наблюдаемо из теста и допускает инъекцию сбоя.
pub(crate) struct MockUserCopy {
    pub(crate) state: Arc<Mutex<MockCopyState>>,
}

impl MockUserCopy {
    pub(crate) fn new() -> (Self, Arc<Mutex<MockCopyState>>) {
        let state = Arc::new(Mutex::new(MockCopyState::default()));
        (
            Self {
                state: state.clone(),
            },
            state,
        )
    }
}

impl UserCopy for MockUserCopy {
    fn copy_from_user(&self, va: usize, dst: &mut [u8]) -> bool {
        let mut st = self.state.lock().unwrap();
        st.from_calls += 1;
        if st.fail {
            return false;
        }
        let Some((idx, off)) = find_region(&st, va, dst.len()) else {
            return false;
        };
        dst.copy_from_slice(&st.regions[idx].1[off..off + dst.len()]);
        true
    }

    fn copy_to_user(&self, va: usize, src: &[u8]) -> bool {
        let mut st = self.state.lock().unwrap();
        st.to_calls += 1;
        if st.fail {
            return false;
        }
        let Some((idx, off)) = find_region(&st, va, src.len()) else {
            return false;
        };
        st.regions[idx].1[off..off + src.len()].copy_from_slice(src);
        true
    }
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
    /// Живые диапазоны: (phys, order).
    pub(crate) live: Vec<(usize, u8)>,
    pub(crate) alloc_calls: usize,
    pub(crate) free_calls: usize,
    pub(crate) scrub_calls: usize,
    /// Сбить следующее выделение.
    pub(crate) fail_alloc: bool,
}

/// Аллокатор кадров-заглушка: bump-раздача с выравниванием на размер диапазона.
///
/// Освобождение НЕ возвращает память в раздачу (список `live` лишь
/// укорачивается): для тестов существенно, что `free_range` позван с теми же
/// `phys`/`order`, а переиспользование кадра изображать незачем. Стиль тот же,
/// что у [`MockState`]: состояние наблюдаемо из теста и допускает инъекцию сбоя.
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
            live: Vec::new(),
            alloc_calls: 0,
            free_calls: 0,
            scrub_calls: 0,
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
        // order >= 64 уронил бы сдвиг; таблица проверяет order до нас, но мок
        // зовут из тестов и напрямую.
        if order >= usize::BITS as usize {
            return Err(MapError::UnsupportedSize);
        }
        let mut st = self.state.lock().unwrap();
        st.alloc_calls += 1;
        if st.fail_alloc {
            return Err(MapError::OutOfMemory);
        }
        let bytes = (1usize << order) << 12;
        // Диапазон выровнен на свой размер, как требует контракт аллокатора.
        let phys = (st.next_phys + bytes - 1) & !(bytes - 1);
        let end = phys.checked_add(bytes).ok_or(MapError::OutOfMemory)?;
        if end > st.base + (st.capacity_pages << 12) {
            return Err(MapError::OutOfMemory);
        }
        st.next_phys = end;
        st.live.push((phys, order as u8));
        Ok(PhysicalAddress::new(phys))
    }

    fn free_range(&self, phys: PhysicalAddress, order: usize) -> Result<(), MapError> {
        let mut st = self.state.lock().unwrap();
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

    fn scrub(&self, _phys: PhysicalAddress, _order: usize) {
        self.state.lock().unwrap().scrub_calls += 1;
    }
}

