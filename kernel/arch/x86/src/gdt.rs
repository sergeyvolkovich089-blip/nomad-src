//! GDT + TSS: сегменты ядра и юзера, TSS под будущие прерывания (п.4).
//!
//! Раскладка селекторов фиксирована и согласована с [`crate::syscall`]
//! (STAR) и trampoline ([`crate::context`]):
//! `0x00` null, `0x08` kernel CS, `0x10` kernel DS, `0x18` user CS,
//! `0x18` user DS, `0x20` user CS, `0x28` TSS. RPL3-селекторы юзера:
//! `0x1B` (DS) / `0x23` (CS). Порядок DS-до-CS — требование STAR
//! (SYSRET: CS = SS + 8; крейт: cs_sysret = ss_sysret + 16) — смоук
//! 2026-11-29: «STAR: селекторы не согласованы».
//!
//! Константы дублируют порядок `append` ниже; расхождение ловится
//! debug_assert'ом на селекторах, возвращённых append'ом.

use spin::Once;
use x86_64::PrivilegeLevel;
use x86_64::VirtAddr;
use x86_64::instructions::segmentation::{CS, DS, ES, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;

/// Kernel CS (RPL0).
pub const KERNEL_CS: u16 = 0x08;
/// Kernel DS (RPL0).
pub const KERNEL_DS: u16 = 0x10;
/// User CS с RPL3 (STAR[63:48]: CS = SS + 8; iret-кадр trampoline).
pub const USER_CS: u16 = 0x23;
/// User DS/SS с RPL3.
pub const USER_DS: u16 = 0x1B;

static TSS: Once<TaskStateSegment> = Once::new();
static GDT: Once<GlobalDescriptorTable> = Once::new();
static TSS_SELECTOR: Once<SegmentSelector> = Once::new();

fn ring0(index: u16) -> SegmentSelector {
    SegmentSelector::new(index, PrivilegeLevel::Ring0)
}

/// Загрузить GDT/TSS и перезагрузить сегментные регистры ядра.
///
/// `boot_stack_top` — вершина boot-стека ядра: TSS.privilege_stack_table[0]
/// нужен CPU при переключении ring3 -> ring0 прерыванием (п.4); syscall его
/// не юзает. FS/GS селекторы не трогаем: GS-базой управляет swapgs
/// (см. syscall.rs).
pub fn init(boot_stack_top: usize) {
    let tss = TSS.call_once(|| {
        let mut t = TaskStateSegment::new();
        t.privilege_stack_table[0] = VirtAddr::new(boot_stack_top as u64);
        t
    });

    let gdt = GDT.call_once(|| {
        let mut g = GlobalDescriptorTable::new();
        let kcs = g.append(Descriptor::kernel_code_segment());
        let kds = g.append(Descriptor::kernel_data_segment());
        // DS строго ПЕРЕД CS: SYSRET берёт CS = SS + 8 (STAR[63:48]).
        let uds = g.append(Descriptor::user_data_segment());
        let ucs = g.append(Descriptor::user_code_segment());
        let tss_sel = g.append(Descriptor::tss_segment(tss));
        // Раскладка селекторов — контракт с syscall.rs/context.rs.
        debug_assert_eq!(kcs.0, KERNEL_CS);
        debug_assert_eq!(kds.0, KERNEL_DS);
        debug_assert_eq!(uds.0, 0x18);
        debug_assert_eq!(ucs.0, 0x20);
        debug_assert_eq!(tss_sel.0, 0x28);
        g
    });
    let tss_sel = TSS_SELECTOR.call_once(|| ring0(5));

    // SAFETY: статический GDT/TSS живут до выключения; загрузка — точка boot.
    // CS::set_reg — far return на новый CS; SS/DS/ES — прямые mov.
    unsafe {
        gdt.load();
        load_tss(*tss_sel);
        CS::set_reg(ring0(KERNEL_CS >> 3));
        SS::set_reg(ring0(KERNEL_DS >> 3));
        DS::set_reg(ring0(KERNEL_DS >> 3));
        ES::set_reg(ring0(KERNEL_DS >> 3));
    }
}

/// Обновить TSS.privilege_stack_table[0] (rsp0) — kernel-стек, на
/// который CPU кладёт кадр прерывания из ring3. Диспетчер зовёт на
/// каждом выборе задачи (rsp0 = kernel-стек выбранной задачи);
/// idle-континуация — свой idle-стек.
///
/// Пишет TSS ТЕКУЩЕГО CPU (per-CPU набор, см. [`tss_for_cpu`]):
/// каждый CPU загружает свой TSS-селектор в ap_init, поэтому запись
/// чужого экземпляра ничего не меняет на этом CPU.
pub fn set_rsp0(top: usize) {
    // SAFETY: TSS этого CPU инициализирован (init/ap_init); пишет
    // только диспетчер этого CPU (IF=0 или старый rsp0 ещё валиден).
    let tss = tss_current();
    unsafe {
        (*tss).privilege_stack_table[0] = VirtAddr::new(top as u64);
    }
}

// ---------- per-CPU TSS (SMP, п.18) ----------

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

/// Exceptions that may come at any instruction and get a stack of their
/// own: at the first instructions of a syscall RSP is still the user's
/// (an NMI there would write into user memory), and a double fault mostly
/// means that the kernel stack has run out.
#[derive(Clone, Copy)]
#[repr(u16)]
pub enum OwnStack {
    DoubleFault = 0,
    Nmi = 1,
    MachineCheck = 2,
}

const OWN_STACKS: usize = 3;
/// Enough for the dump and the panic screen.
const OWN_STACK_SIZE: usize = 16 << 10;

/// One such stack. The top word is the CPU's GS base: CS does not tell
/// whose GS is loaded at an arbitrary instruction, so the stub loads the
/// kernel's from here.
#[repr(C, align(16))]
struct ExceptionStack {
    space: [u8; OWN_STACK_SIZE - 16],
    gs_base: u64,
    _pad: u64,
}

const _: () = assert!(size_of::<ExceptionStack>() == OWN_STACK_SIZE);

/// The CPU's stacks, for ever; the tops for its TSS. No box by value: 48
/// KiB would pass through the stack of the CPU that starts.
fn exception_stacks(gs_base: u64) -> [VirtAddr; OWN_STACKS] {
    let stacks = Box::<[ExceptionStack; OWN_STACKS]>::new_uninit();
    let first = Box::leak(stacks).as_mut_ptr().cast::<ExceptionStack>();
    core::array::from_fn(|i| {
        // SAFETY: three stacks behind `first`, for ever; zeroed memory is
        // a valid stack.
        unsafe {
            let stack = first.add(i);
            stack.write_bytes(0, 1);
            (*stack).gs_base = gs_base;
            VirtAddr::from_ptr(&raw const (*stack).gs_base)
        }
    })
}

/// Число TSS в наборе = перcpu::MAX_CPUS (TSS по одному на CPU).
const TSS_COUNT: usize = crate::percpu::MAX_CPUS;

/// TSS-набор: индекс = cpu_id. Каждый CPU грузит СВОЙ дескриптор
/// (`tss_sel_for_cpu`) вLTR — аппаратный rsp0 читается из него.
/// Newtype-обёртка (unsafe impl Sync для массива напрямую запрещён).
struct TssSet([UnsafeCell<Option<TaskStateSegment>>; TSS_COUNT]);

// SAFETY: каждый элемент трогает только свой CPU (контракт
// init_cpu_tss/set_rsp0); аппаратный rsp0 читается CPU из СВОЕГО
// загруженного TSS-дескриптора.
unsafe impl Sync for TssSet {}

static TSS_SET: TssSet = TssSet({
    #[allow(clippy::declare_interior_mutable_const)]
    const E: UnsafeCell<Option<TaskStateSegment>> = UnsafeCell::new(None);
    [E; TSS_COUNT]
});

/// Готовность TSS/GDT CPU (init прошёл).
static CPU_READY: [AtomicBool; TSS_COUNT] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const F: AtomicBool = AtomicBool::new(false);
    [F; TSS_COUNT]
};

/// Указатель на TSS текущего CPU (выбор по GS-номеру). До ap_init —
/// TSS CPU0 (boot-цепочка).
///
/// # Safety (для внутреннего использования)
/// Возвращает *mut: пишет только владелец-CPU.
#[allow(static_mut_refs)]
fn tss_current() -> *mut TaskStateSegment {
    let cpu = crate::percpu::current_cpu();
    // SAFETY: блок инициализирован (init/ap_init) до включения
    // прерываний; пишем только со своего CPU.
    unsafe {
        let slot = &mut *TSS_SET.0[cpu].get();
        slot.as_mut().expect("TSS этого CPU не инициализирован")
    }
}

/// Поднять сегментацию AP: свой TSS (rsp0 = idle-стек CPU) + своя
/// GDT (дескриптор TSS указывает на ТЕГ этого CPU; сегменты кода/
/// данных те же по значению — селекторы обязаны совпадать с
/// STAR/syscall-контрактом: 0x08/0x10/0x18/0x20, TSS = 0x28).
///
/// GDT AP живёт вечно (Box::leak — per-CPU объекты ядра). Вызов
/// один раз на CPU до загрузки IDT, включения прерываний и входа в
/// user; блок per-CPU уже в GS (его адрес кладётся в стеки исключений).
pub fn init_ap(cpu: usize, idle_stack_top: usize) {
    assert!(cpu < TSS_COUNT, "cpu {cpu} вне TSS-набора");
    assert!(
        !CPU_READY[cpu].swap(true, Ordering::AcqRel),
        "TSS CPU {cpu} уже инициализирован"
    );
    let tops = exception_stacks(crate::percpu::current() as *const _ as u64);
    // SAFETY: слот закреплён за этим CPU (CAS выше).
    unsafe {
        let slot = &mut *TSS_SET.0[cpu].get();
        let mut t = TaskStateSegment::new();
        t.privilege_stack_table[0] = VirtAddr::new(idle_stack_top as u64);
        let mut own = t.interrupt_stack_table;
        own[..OWN_STACKS].copy_from_slice(&tops);
        t.interrupt_stack_table = own;
        *slot = Some(t);
    }
    // per-CPU GDT в куче (навсегда): дескрипторы в том же порядке,
    // что и boot-GDT (контракт селекторов), TSS — своя.
    let mut g = GlobalDescriptorTable::new();
    let kcs = g.append(Descriptor::kernel_code_segment());
    let kds = g.append(Descriptor::kernel_data_segment());
    let uds = g.append(Descriptor::user_data_segment());
    let ucs = g.append(Descriptor::user_code_segment());
    // SAFETY: TSS этого CPU заполнен выше; GDT будет жить вечно.
    let tss_sel = g.append(unsafe {
        Descriptor::tss_segment(tss_ptr(cpu).as_ref().unwrap_unchecked())
    });
    debug_assert_eq!(kcs.0, KERNEL_CS);
    debug_assert_eq!(kds.0, KERNEL_DS);
    debug_assert_eq!(uds.0, 0x18);
    debug_assert_eq!(ucs.0, 0x20);
    debug_assert_eq!(tss_sel.0, 0x28);
    let g: &'static GlobalDescriptorTable = Box::leak(Box::new(g));
    // SAFETY: GDT статична (leak); загрузка — точка init этого CPU.
    unsafe {
        g.load();
        load_tss(tss_sel);
        CS::set_reg(ring0(KERNEL_CS >> 3));
        SS::set_reg(ring0(KERNEL_DS >> 3));
        DS::set_reg(ring0(KERNEL_DS >> 3));
        ES::set_reg(ring0(KERNEL_DS >> 3));
    }
}

/// Указатель на TSS CPU (без проверки готовности — для дескриптора).
///
/// # Safety
/// Возвращает сырой указатель; жив после init_ap(cpu, _).
unsafe fn tss_ptr(cpu: usize) -> *mut TaskStateSegment {
    // SAFETY: слот инициализирован init_ap (контракт вызывающего).
    unsafe {
        let slot = &mut *TSS_SET.0[cpu].get();
        slot.as_mut().expect("TSS этого CPU не инициализирован")
    }
}
