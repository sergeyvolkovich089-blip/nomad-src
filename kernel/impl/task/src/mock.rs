//! Тестовые моки: минимальная [`Arch`] для тестов реестра и очередей.
#![cfg(test)]

use system_types::task::{ProcessId, Task};
use system_types::traits::arch::{Arch, SyscallFrame, TaskFrame};
use system_types::traits::irq::CpuId;
use system_types::traits::vm::{
    MapError, MemoryFlags, PageSize, PhysicalAddress, VirtualAddress, VirtualMemory,
};

pub(crate) struct MockVm;

// SAFETY: тестовая заглушка, таблиц страниц нет.
unsafe impl VirtualMemory for MockVm {
    fn map(
        &mut self,
        _virt: VirtualAddress,
        _phys: PhysicalAddress,
        _len: usize,
        _page: PageSize,
        _flags: MemoryFlags,
    ) -> Result<(), MapError> {
        Ok(())
    }
    fn unmap(
        &mut self,
        _virt: VirtualAddress,
        _len: usize,
    ) -> Result<PhysicalAddress, MapError> {
        Err(MapError::NotMapped)
    }
    fn translate(&self, _virt: VirtualAddress) -> Option<(PhysicalAddress, MemoryFlags)> {
        None
    }
    fn flush(&mut self, _virt: VirtualAddress, _len: usize) {}
    fn set_as_current(&self) {}
}

#[derive(Default, Clone, Copy)]
pub(crate) struct MockCtx {
    /// `TaskFrame::on_cpu`: the task's CPU has not left its stack.
    pub(crate) on_cpu: bool,
}

impl TaskFrame for MockCtx {
    fn on_cpu(&self) -> bool {
        self.on_cpu
    }
    fn setup_entry(&mut self, _entry: usize, _user_stack: usize, _tls: usize) {}
    fn save_user_snapshot(&self) -> Self {
        *self
    }
    fn restore_user_snapshot(&mut self, _snapshot: &Self) {}
    unsafe fn switch_to(&mut self, _next: &mut Self) {}
}

impl SyscallFrame for MockCtx {
    fn syscall_number(&self) -> usize {
        0
    }
    fn syscall_args(&self) -> [usize; 6] {
        [0; 6]
    }
    fn set_syscall_result(&mut self, _value: usize) {}
}

pub(crate) struct MockArch;

impl Arch for MockArch {
    type Vm = MockVm;
    type Context = MockCtx;
    fn claim_current(_cr3: usize) -> MockVm {
        MockVm
    }
    fn vm_from_cr3(_cr3: usize) -> MockVm {
        MockVm
    }
    fn new_vm() -> MockVm {
        MockVm
    }
}

/// Задача в `Init` с нулевыми адресами — достаточна для тестов реестра.
pub(crate) fn task() -> Task<MockArch> {
    Task::new(ProcessId::default())
}

pub(crate) fn cpu(n: u32) -> CpuId {
    CpuId::new(n)
}
