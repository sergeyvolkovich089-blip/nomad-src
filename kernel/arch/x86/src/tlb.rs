//! Межпроцессорный TLB-shootdown (шаг 15, план §3.3/3.6.6).
//!
//! `VirtualMemory::flush` инвалидирует TLB ТОЛЬКО текущего ядра; когда
//! умирающее отображение принадлежит AS, загруженному на других ядрах
//! (чужой vspace при ревокации живому процессу, многопоточный
//! MEM_UNMAP), их записи TLB остаются живыми — доступ к снятой
//! странице продолжает работать (доступ к освобождённой памяти на
//! уровне MMU). Директива шага 15: «TLB-shootdown (поставь qemu)» —
//! механика «переиспользовать wake_ipi, не изобретать» (план 3.6.6).
//!
//! # Протокол (seqlock-запрос + пер-CPU подтверждение)
//!
//! * Глобальный слот запроса: `(root, va, len)` под нечётным `epoch`
//!   (запись), публикация — чётным `epoch` (стабильно).
//! * Отправитель: заполняет слот, шлёт IPI вектором [`TLB_VECTOR`]
//!   всем прочим ONLINE-ядрам, локально инвалидирует сам (invlpg).
//! * Обработчик на приёмнике: читает чётный `epoch`, если собственный
//!   CR3 совпадает с корнем запроса — инвалидирует `[va, va+len)`;
//!   штампует `APPLIED[cpu] = epoch`. IPI LAPIC коалесцируются: один
//!   доставленный вектор обрабатывает запрос ПОСЛЕДНЕГО epoch и штампует
//!   его — счётчиков «ожидаемых доставок» нет, поэтому коалесценция
//!   безопасна.
//! * Барьер отправителя ([`shootdown_barrier`]): ждать, пока каждое
//!   прочее online-ядро не проштампует `APPLIED[cpu] >= epoch`.
//!   Приёмник берёт только атомики + invlpg.
//!
//! # Ожидание без ack-интеррупта: кто отвечает с IF=0
//!
//! Тело сисколла и обработчики прерываний исполняются с IF=0 (SFMASK
//! гасит IF на входе в `syscall`). Прежняя формулировка «отправитель
//! спин-ждёт с IF=1» была неверна: ядро, крутящееся в ядре, IPI не
//! принимает. Поэтому (правка 2026-12-07) каждая точка ожидания с IF=0
//! сама обслуживает запросы:
//!
//! * барьер — на каждой итерации ([`shootdown_barrier`]): два
//!   одновременных барьера подтверждают друг друга;
//! * спин на ядерном локе (`ksync::Mutex`/`RwLock`) — через хук
//!   [`service_pending`], пока хоть один барьер ждёт: держатель лока,
//!   ждущий барьер, не блокируется ядрами, ждущими этот лок.
//!
//! Без подтверждения остаётся только ядро в длинной IF=0-секции, не
//! ждущее ни лока, ни барьера; такие секции коротки по конвенции
//! (locking.md task_manager). Правило «барьер — вне локов» остаётся
//! хорошей практикой (держатель не задерживает других на время
//! барьера), но больше не условие отсутствия дедлока.
//!
//! # Конфигурация
//!
//! CPU-число и online-маску выставляет boot ядра ([`set_cpu_count`],
//! [`set_online`]): BSP — до включения SMP; каждый AP — своим
//! `ap_init` до входа в диспетчер. До старта AP broadcast уходит в
//! «никому», барьер проходит мгновенно (online-маска = BSP).

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(not(test))]
use x86_64::instructions::tlb;
#[cfg(not(test))]
use x86_64::VirtAddr;

use system_types::traits::irq::{IpiHandler, IrqId, LocalIntc as _};

use crate::pcid::AsTlb;

/// Вектор IPI shootdown: под WAKE (0xFB), рядом с таймером (0x40).
pub const TLB_VECTOR: usize = 0xFA;
/// Тот же вектор в формате IRQ-диспетчера (u8).
pub const TLB_VECTOR_U8: u8 = 0xFA;

/// Максимум ядер конфигурации (APPLIED-массив — статик).
const MAX_CPUS: usize = 64;

/// Число CPU (bootinfo; BSP до SMP-гейта, AP — ap_init).
static CPU_COUNT: AtomicUsize = AtomicUsize::new(1);

/// Online-маска (бит на CPU): AP ставит свой бит последним действием
/// своей инициализации — до этого IPI ему не шлют и барьер его не ждёт.
static ONLINE: AtomicU64 = AtomicU64::new(1); // BSP online с рождения

/// Поколение запроса: нечётное — запись, чётное — стабильно.
static GEN: AtomicUsize = AtomicUsize::new(0);

/// Сериализация издателей: два параллельных `broadcast_flush` (unmap
/// чужих процессов на разных ядрах) обязаны идти строго
/// «нечётное-запись / чётное-публикация» подряд, иначе чётный epoch
/// увидел бы чужие поля. Спин — издатели редки (unmap/ревокация).
static REQ_LOCK: ksync::Mutex<()> = ksync::Mutex::new(());

/// Корень AS запроса (CR3; сравнение после маскирования битов PCID).
static REQ_ROOT: AtomicU64 = AtomicU64::new(0);
/// Диапазон запроса.
static REQ_VA: AtomicU64 = AtomicU64::new(0);
static REQ_LEN: AtomicU64 = AtomicU64::new(0);
/// The request's address space ([`AsTlb`] id; 0 for a kernel range) and
/// the generation it advanced that address space to (PCID bookkeeping).
static REQ_ID: AtomicU64 = AtomicU64::new(0);
static REQ_ASGEN: AtomicU64 = AtomicU64::new(0);

/// The root each CPU has loaded (2026-12-09, targeted shootdown):
/// written before every CR3 load ([`note_root`]). Without PCID a CR3
/// load drops every non-global entry, so a CPU whose root differs from
/// a request's holds nothing of that address space — it needs neither
/// the IPI nor a stamp for it. With PCID it may still hold entries
/// under a PCID that is not loaded; the address space's generation,
/// advanced before the roots are read, makes its next load flush them
/// (see [`crate::pcid`]).
static CUR_ROOT: [AtomicU64; MAX_CPUS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const Z: AtomicU64 = AtomicU64::new(0);
    [Z; MAX_CPUS]
};

/// The newest request that named each CPU as a target. A CPU owes a
/// stamp only while `TARGETED_AT[cpu] > APPLIED[cpu]`, and a missed
/// slot costs it a full flush only then.
static TARGETED_AT: [AtomicUsize; MAX_CPUS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const Z: AtomicUsize = AtomicUsize::new(0);
    [Z; MAX_CPUS]
};

/// Records the root this CPU is about to load — called right before the
/// CR3 write. SeqCst against the publisher's fence: either the
/// publisher sees this root (and targets us), or our CR3 load comes
/// after its page-table change and walks the new tables.
pub fn note_root(root: u64) {
    if !crate::percpu::ready() {
        return; // early boot: only the kernel root, no user requests
    }
    let cpu = my_cpu();
    if cpu < MAX_CPUS {
        CUR_ROOT[cpu].store(root & 0x000F_FFFF_FFFF_F000, Ordering::SeqCst);
    }
}

/// The root in each CPU's CR3, written right *after* the CR3 write
/// ([`note_loaded`]); [`CUR_ROOT`] is written before it. Between the two
/// a CPU still walks the old root: a retirement waits until neither
/// names the dead one.
static LOADED: [AtomicU64; MAX_CPUS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const Z: AtomicU64 = AtomicU64::new(0);
    [Z; MAX_CPUS]
};

/// Records the root this CPU has just loaded (after the CR3 write).
pub fn note_loaded(root: u64) {
    if !crate::percpu::ready() {
        return;
    }
    let cpu = my_cpu();
    if cpu < MAX_CPUS {
        LOADED[cpu].store(root & 0x000F_FFFF_FFFF_F000, Ordering::SeqCst);
    }
}

/// Пер-CPU штамп применённого поколения: `APPLIED[cpu] >= epoch` — ядро
/// гарантированно обработало запрос `epoch` (и все более ранние).
static APPLIED: [AtomicUsize; MAX_CPUS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const Z: AtomicUsize = AtomicUsize::new(0);
    [Z; MAX_CPUS]
};

/// Число CPU конфигурации (kmain из bootinfo).
pub fn set_cpu_count(n: usize) {
    let n = n.clamp(1, MAX_CPUS);
    CPU_COUNT.store(n, Ordering::Release);
}

/// AP дошёл до диспетчера: с этого момента ему шлют shootdown-IPI.
pub fn set_online(cpu: u32) {
    if (cpu as usize) < MAX_CPUS {
        ONLINE.fetch_or(1 << cpu, Ordering::AcqRel);
    }
}

/// Собственный CPU (номер GS-блока).
///
/// Host-тесты: GS-блока нет — 0 (BSP): online-маска по умолчанию = {BSP},
/// широковещание уходит в «никому», барьер проходит мгновенно.
pub(crate) fn my_cpu() -> usize {
    #[cfg(test)]
    {
        TEST_CPU.with(|c| c.get())
    }
    #[cfg(not(test))]
    {
        crate::percpu::current_cpu()
    }
}

// Host tests: the CPU this thread plays (0 unless a test says so).
#[cfg(test)]
std::thread_local! {
    pub(crate) static TEST_CPU: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Host tests: the TLB/PCID globals are shared — tests that touch them
/// take this lock.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Физический корень активного CR3 без битов PCID/PCD/PWT.
fn active_root() -> u64 {
    #[cfg(not(test))]
    {
        (crate::regs::read_cr3() as u64) & 0x000F_FFFF_FFFF_F000
    }
    // Host tests: CR3 is privileged; the recorded root stands in.
    #[cfg(test)]
    {
        CUR_ROOT[my_cpu()].load(Ordering::Acquire)
    }
}

/// Заполнить слот и опубликовать запрос; вернуть чётный `epoch`.
/// Издатели сериализованы `REQ_LOCK` (см. структуру): поля пишутся под
/// нечётным поколением, публикация — чётным.
fn publish(sender: usize, root: u64, space: Option<&AsTlb>, va: usize, len: usize) -> (usize, u64, u64) {
    let _guard = REQ_LOCK.lock();
    let odd = GEN.fetch_add(1, Ordering::AcqRel) + 1; // нечётное: запись
    debug_assert!(odd & 1 == 1, "поколение записи обязано быть нечётным");
    // The address space's generation moves before the roots are read
    // (PCID: a CPU loading it after this flushes its old entries).
    let asgen = space.map_or(0, AsTlb::advance);
    let targets = targets_for(sender, root);
    for cpu in 0..MAX_CPUS {
        if targets & (1 << cpu) != 0 {
            TARGETED_AT[cpu].fetch_max(odd + 1, Ordering::AcqRel);
        }
    }
    REQ_ROOT.store(root, Ordering::Relaxed);
    REQ_VA.store(va as u64, Ordering::Relaxed);
    REQ_LEN.store(len as u64, Ordering::Relaxed);
    REQ_ID.store(space.map_or(0, AsTlb::id), Ordering::Relaxed);
    REQ_ASGEN.store(asgen, Ordering::Relaxed);
    // Публикация: чётное — стабильно.
    GEN.fetch_add(1, Ordering::AcqRel);
    (odd + 1, targets, asgen)
}

/// The CPUs a request must reach: every other online CPU for a kernel
/// range; for a user range only those with that root loaded now. The
/// caller changed the page tables before this point; the fence orders
/// that change before reading the roots (see [`note_root`]).
fn targets_for(sender: usize, root: u64) -> u64 {
    let others = ONLINE.load(Ordering::Acquire) & !(1u64 << sender.min(63));
    if root == KERNEL_RANGE {
        return others;
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    let mut mask = 0;
    for cpu in 0..MAX_CPUS {
        if others & (1 << cpu) != 0 && CUR_ROOT[cpu].load(Ordering::SeqCst) == root {
            mask |= 1 << cpu;
        }
    }
    mask
}

/// Широковещательный shootdown: слот + IPI всем прочим online-ядрам +
/// ЛОКАЛЬНАЯ инвалидация (вызывается из `X86Vm::flush`, лок — только
/// ячейка владельца AS; LAPIC-запись лока не берёт).
///
/// Не ждёт завершения — барьер отдельный ([`shootdown_barrier`]),
/// ВНЕ локов, перед возвратом кадров пулу.
pub fn broadcast_flush(root: u64, space: &AsTlb, va: usize, len: usize) {
    broadcast(root & 0x000F_FFFF_FFFF_F000, Some(space), va, len);
}

/// The request's root for a kernel range (the shared upper half, such
/// as the direct map): every CPU applies it whatever its CR3. Never a
/// real root, which is page-aligned.
const KERNEL_RANGE: u64 = 1;

/// [`broadcast_flush`] for a kernel range: every online CPU drops its
/// entries for `[va, va + len)`, global ones included (`invlpg` ignores
/// the G bit).
pub fn broadcast_flush_kernel(va: usize, len: usize) {
    broadcast(KERNEL_RANGE, None, va, len);
}

fn broadcast(root: u64, space: Option<&AsTlb>, va: usize, len: usize) {
    let (epoch, targets, asgen) = publish(my_cpu(), root, space, va, len);
    // Локальная инвалидация — ядро-отправитель мог само держать AS.
    // With PCID the local pass reaches only the loaded PCID: the
    // bookkeeping says which (another PCID of this address space is
    // behind its generation now and flushes on its next load). Above the
    // ceiling `invalidate` reloads CR3, which flushes the loaded PCID.
    invalidate(root, va, len);
    match space {
        Some(space) => crate::pcid::applied(space.id(), asgen),
        None => crate::pcid::kernel_range_done(),
    }
    // IPI only to the CPUs running this address space (2026-12-09; it
    // went to every online CPU for every unmap).
    if targets != 0 {
        let mask = [targets];
        let _ = crate::apic::lapic().send_ipi(&mask, IrqId::new(TLB_VECTOR as u32));
    }
    // Our own stamp follows the receivers' rule: a request published
    // between our last stamp and ours overwrote the slot before we read
    // it, so its range is unknown here — drop everything.
    let me = my_cpu();
    if me < MAX_CPUS {
        let seen = APPLIED[me].load(Ordering::Acquire);
        if missed(seen, epoch) && owes(me, seen) {
            flush_everything();
        }
        APPLIED[me].fetch_max(epoch, Ordering::AcqRel);
    }
}

/// Dead roots (2026-12-09): an address space torn down on one CPU may
/// still be in another CPU's CR3 — one mid-switch, or running the dying
/// process's last thread in the kernel. Its root and tables must not go
/// back to the pool while any CPU can walk them (a kernel walk through
/// a reused root reads garbage; a PCID keeps entries of freed tables).
///
/// No CPU waits for that. [`retire_root`] lists the root here, publishes
/// a request to the CPUs holding it and parks the frames with the
/// request's epoch; a holder leaves for the kernel root when it takes
/// the request ([`on_shootdown_ipi`], from the IPI, a syscall entry or
/// the idle loop) and stamps the epoch; [`reap_retired`] frees the
/// frames once every holder stamped it. An idle CPU never holds a user
/// root ([`park_idle`]), so nothing waits on a CPU asleep in `hlt`.
///
/// Slots are scanned lock-free by the handler; 0 marks a free one.
const DEAD_SLOTS: usize = 64;
static DEAD: [AtomicU64; DEAD_SLOTS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const Z: AtomicU64 = AtomicU64::new(0);
    [Z; DEAD_SLOTS]
};
/// Occupied [`DEAD`] slots (the handler's fast path).
static DEAD_LIVE: AtomicUsize = AtomicUsize::new(0);

/// Frames of one retired address space, freed by [`reap_retired`].
struct Retired {
    epoch: usize,
    root: u64,
    tables: alloc::vec::Vec<usize>,
    free_root: bool,
    free: fn(usize),
}

// Each dead-root mark owns one record. The records must not allocate:
// AS_CREATE can reach this path precisely because heap allocation failed.
static RETIRED: ksync::Mutex<[Option<Retired>; DEAD_SLOTS]> =
    ksync::Mutex::new([const { None }; DEAD_SLOTS]);

/// Retire page tables and, if owned, the root itself. The caller already
/// left the root on this CPU and cleared its user half. Normally returns
/// without waiting. A saturated quarantine waits for a marked root to
/// become reapable rather than freeing an unmarked, possibly loaded root.
pub fn retire_root(root: u64, tables: alloc::vec::Vec<usize>, free_root: bool, free: fn(usize)) {
    let root = root & 0x000F_FFFF_FFFF_F000;
    let me = my_cpu();
    if tables.is_empty() && !free_root {
        return;
    }
    let slot = match claim_dead_slot(root) {
        Some(slot) => slot,
        None => {
            // IF=0: service not only our own requests, but enable the
            // spin-lock service hook on other CPUs and retry their IPIs.
            WAITERS.fetch_add(1, Ordering::AcqRel);
            let mut spins = 0usize;
            let slot = loop {
                on_shootdown_ipi();
                reap_retired();
                if let Some(slot) = claim_dead_slot(root) { break slot; }
                spins = spins.wrapping_add(1);
                if spins % RESEND_EVERY == 0 {
                    resend(lagging(GEN.load(Ordering::Acquire)));
                }
                core::hint::spin_loop();
            };
            WAITERS.fetch_sub(1, Ordering::AcqRel);
            slot
        }
    };
    let (epoch, targets) = publish_dead(me, root);
    {
        let mut records = RETIRED.lock();
        debug_assert!(records[slot].is_none());
        records[slot] = Some(Retired { epoch, root, tables, free_root, free });
    }
    send(targets);
    stamp_own(epoch);
    reap_retired();
}

fn claim_dead_slot(root: u64) -> Option<usize> {
    for (idx, slot) in DEAD.iter().enumerate() {
        if slot.compare_exchange(0, root, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            DEAD_LIVE.fetch_add(1, Ordering::SeqCst);
            return Some(idx);
        }
    }
    None
}

fn release_dead_slot(root: u64) {
    for slot in &DEAD {
        if slot.compare_exchange(root, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            DEAD_LIVE.fetch_sub(1, Ordering::SeqCst);
            return;
        }
    }
}

/// A request naming the dead root, targeted at its holders: CR3 or the
/// recorded root (a CPU mid-switch away from it still walks it).
fn publish_dead(me: usize, root: u64) -> (usize, u64) {
    let _guard = REQ_LOCK.lock();
    let odd = GEN.fetch_add(1, Ordering::AcqRel) + 1;
    let targets = holders(me, root);
    for cpu in 0..MAX_CPUS {
        if targets & (1 << cpu) != 0 {
            TARGETED_AT[cpu].fetch_max(odd + 1, Ordering::AcqRel);
        }
    }
    REQ_ROOT.store(root, Ordering::Relaxed);
    REQ_VA.store(0, Ordering::Relaxed);
    REQ_LEN.store(0, Ordering::Relaxed);
    REQ_ID.store(0, Ordering::Relaxed);
    REQ_ASGEN.store(0, Ordering::Relaxed);
    GEN.fetch_add(1, Ordering::AcqRel);
    (odd + 1, targets)
}

#[cfg(not(test))]
fn send(targets: u64) {
    if targets != 0 {
        let mask = [targets];
        let _ = crate::apic::lapic().send_ipi(&mask, IrqId::new(TLB_VECTOR as u32));
    }
}

#[cfg(test)]
fn send(_targets: u64) {}

/// The sender's own stamp, as in [`broadcast`].
fn stamp_own(epoch: usize) {
    let me = my_cpu();
    if me < MAX_CPUS {
        let seen = APPLIED[me].load(Ordering::Acquire);
        if missed(seen, epoch) && owes(me, seen) {
            flush_everything();
        }
        APPLIED[me].fetch_max(epoch, Ordering::AcqRel);
    }
}

/// Frees the frames of every retired address space all its holders
/// have left. Takes no lock it would wait for; called at points that
/// hold none (syscall entry, idle loop, [`retire_root`]).
pub fn reap_retired() {
    if DEAD_LIVE.load(Ordering::Acquire) == 0 {
        return;
    }
    let Some(mut records) = RETIRED.try_lock() else {
        return;
    };
    for entry in records.iter_mut() {
        if entry.as_ref().is_some_and(|r| confirmed(r.epoch)) {
            let r = entry.take().expect("confirmed record");
            // Remove the dead mark before the owned root can re-enter
            // the allocator and be used for a new address space.
            release_dead_slot(r.root);
            for f in r.tables {
                (r.free)(f);
            }
            if r.free_root {
                (r.free)(r.root as usize);
            }
        }
    }
}

/// Address spaces retired and not yet freed (diagnostics).
pub fn retired_pending() -> usize {
    DEAD_LIVE.load(Ordering::Acquire)
}

/// Leaves a dead root for the kernel root (the handler, after reading
/// a request: a request published after a slot was claimed is seen
/// together with the slot).
fn leave_dead_root() {
    if DEAD_LIVE.load(Ordering::Acquire) == 0 {
        return;
    }
    let cur = active_root();
    if cur == 0 {
        return;
    }
    if DEAD.iter().any(|slot| slot.load(Ordering::Acquire) == cur) {
        leave_to_kernel();
    }
}

/// The idle loop, before `hlt`: an idle CPU holds no user root, so a
/// retirement never waits on a sleeping CPU. Costs a CR3 write only
/// when a user root is loaded.
#[cfg(not(test))]
pub fn park_idle() {
    let kernel = crate::state::get().kernel_root as u64;
    if active_root() != kernel {
        leave_to_kernel();
    }
}

/// Other online CPUs with `root` loaded now.
fn holders(sender: usize, root: u64) -> u64 {
    let others = ONLINE.load(Ordering::Acquire) & !(1u64 << sender.min(63));
    // Orders the caller's teardown before reading the roots (as in
    // [`targets_for`]).
    core::sync::atomic::fence(Ordering::SeqCst);
    let mut mask = 0;
    for cpu in 0..MAX_CPUS {
        if others & (1 << cpu) != 0
            && (CUR_ROOT[cpu].load(Ordering::SeqCst) == root || LOADED[cpu].load(Ordering::SeqCst) == root)
        {
            mask |= 1 << cpu;
        }
    }
    mask
}

#[cfg(not(test))]
fn leave_to_kernel() {
    // SAFETY: the kernel root is valid forever; the upper half is the
    // same in every address space, so the kernel keeps running.
    unsafe { crate::pcid::load_kernel(crate::state::get().kernel_root) };
}

/// Host tests: the kernel root is the stand-in [`TEST_KERNEL_ROOT`].
#[cfg(test)]
fn leave_to_kernel() {
    // SAFETY: host test stand-in (CR3 writes are recorded only).
    unsafe { crate::pcid::load_kernel(TEST_KERNEL_ROOT as usize) };
}

#[cfg(test)]
pub(crate) const TEST_KERNEL_ROOT: u64 = 0xF000;

/// Whether a request newer than the stamp `seen` named `cpu`.
fn owes(cpu: usize, seen: usize) -> bool {
    TARGETED_AT[cpu].load(Ordering::Acquire) > seen
}

/// Whether requests between the stamp `seen` and the request `epoch`
/// went by unread: each publication advances the generation by two.
fn missed(seen: usize, epoch: usize) -> bool {
    epoch > seen.saturating_add(2)
}

/// Drops every TLB entry of this CPU, global ones included.
fn flush_everything() {
    if crate::pcid::enabled() {
        crate::pcid::flush_all_contexts();
        #[cfg(test)]
        FULL_FLUSHES.fetch_add(1, Ordering::AcqRel);
        return;
    }
    #[cfg(not(test))]
    {
        use x86_64::registers::control::{Cr4, Cr4Flags};
        let cr4 = Cr4::read();
        if cr4.contains(Cr4Flags::PAGE_GLOBAL) {
            // SAFETY: clearing and restoring PGE flushes all entries; no
            // other state changes.
            unsafe {
                Cr4::write(cr4 - Cr4Flags::PAGE_GLOBAL);
                Cr4::write(cr4);
            }
        } else {
            tlb::flush_all();
        }
    }
    #[cfg(test)]
    FULL_FLUSHES.fetch_add(1, Ordering::AcqRel);
}

/// Host tests: how many times a CPU fell back to a full flush.
#[cfg(test)]
static FULL_FLUSHES: AtomicUsize = AtomicUsize::new(0);

/// Above this many pages one flush of the whole address space beats an
/// `invlpg` per page: each costs a few hundred cycles and the TLB holds
/// a few thousand entries at most, so past ~64 pages the refill is the
/// cheaper side (Linux draws the line at 33). An unmap of a large
/// buffer or a revoke of a big mapping went page by page before.
const INVLPG_CEILING: usize = 64;

/// Drops this CPU's entries for `[va, va + len)` of `root`: page by page
/// for a short range; past [`INVLPG_CEILING`], everything at once — a
/// CR3 reload (non-global entries of the loaded root) when `root` is the
/// one loaded here, the full flush (global entries too) for a kernel
/// range. A user range of a root not loaded here has nothing to drop:
/// the CR3 load that left it dropped its entries (and `invlpg` never
/// reaches another root's entries anyway).
fn invalidate(root: u64, va: usize, len: usize) {
    let pages = ((va & 0xFFF) + len).div_ceil(0x1000);
    if pages > INVLPG_CEILING {
        if root == KERNEL_RANGE {
            flush_everything();
            return;
        }
        if active_root() == root {
            reload_cr3();
        }
        return;
    }
    invlpg_range(va, len);
}

/// Reloads CR3 with its own value: the non-global entries of the loaded
/// root go. The raw value keeps the PCID bits; bit 63 (no-flush) always
/// reads as 0, so the reload flushes that PCID's entries.
fn reload_cr3() {
    #[cfg(not(test))]
    // SAFETY: writing CR3 back with the value it holds changes no
    // translation; only cached entries go.
    unsafe {
        core::arch::asm!("mov {0}, cr3", "mov cr3, {0}", out(reg) _, options(nostack, preserves_flags));
    }
    #[cfg(test)]
    CR3_RELOADS.fetch_add(1, Ordering::AcqRel);
}

/// Host tests: CR3 reloads by [`invalidate`].
#[cfg(test)]
static CR3_RELOADS: AtomicUsize = AtomicUsize::new(0);

fn invlpg_range(va: usize, len: usize) {
    #[cfg(test)]
    {
        // Host tests: invlpg is privileged; count the pages instead.
        INVLPGS.fetch_add(len.div_ceil(0x1000), Ordering::AcqRel);
        let _ = va;
    }
    #[cfg(not(test))]
    {
        let end = va.saturating_add(len);
        let mut a = va & !0xFFF;
        while a < end {
            tlb::flush(VirtAddr::new(a as u64));
            a += 0x1000;
        }
    }
}

/// Host tests: pages `invlpg_range` was asked to drop.
#[cfg(test)]
static INVLPGS: AtomicUsize = AtomicUsize::new(0);

/// Барьер shootdown: ждать применения запроса прочими online-ядрами.
///
/// Ожидание ОГРАНИЧЕНО (`SPIN_BUDGET`): полигон-смоук обязан завершаться
/// даже на платформе, где доставка IPI не работает (смоук 2026-12-02:
/// QEMU-TCG q35 — IPI отправлены (IPI_SENT=3), но не доставлены; LAPIC-
/// прерывания после boot'а не доставлялись вовсе — включая таймер BSP;
/// расследование доставки — отдельная задача). Продуктовая семантика —
/// дождаться всех: таймаут трассируется и оставляет ядро живым (лучше
/// вернуть кадр в пул с незавершённой инвалидацией на больной платформе,
/// чем намертво заморозить машину).
///
/// Правка 2026-12-07 (барьер — точка обслуживания):
/// * ждущий САМ применяет опубликованные запросы ([`on_shootdown_ipi`])
///   на каждой итерации. Он крутится с IF=0 (тело сисколла), и без
///   этого два одновременных барьера (revoke на CPU0, `MEM_UNMAP` на
///   CPU1) ждали бы друг друга до бюджета;
/// * пока барьер ждёт, взведён [`WAITERS`]: ядра, крутящиеся на
///   спин-локах (`ksync`), обслуживают запросы через
///   [`service_pending`] — держатель лока может ждать барьер, не
///   опасаясь ждущих этот лок;
/// * отстающим ядрам IPI посылается повторно каждые
///   [`RESEND_EVERY`] итераций (потерянная/коалесцированная доставка);
/// * бюджет — общий на весь барьер, а не на каждое ядро; таймаут не
///   обрывает проверку остальных ядер молча: он считается
///   ([`barrier_timeouts`]) и возвращается `false`.
///
/// Возврат: `true` — все online-ядра подтвердили запрос.
pub fn shootdown_barrier() -> bool {
    let epoch = GEN.load(Ordering::Acquire);
    if epoch == 0 {
        return true; // запросов не было вовсе
    }
    let self_bit = 1u64 << my_cpu();
    WAITERS.fetch_add(1, Ordering::AcqRel);
    let mut budget = SPIN_BUDGET;
    let done = loop {
        // Чужие запросы, опубликованные после нашего: их отправители
        // ждут и нас.
        on_shootdown_ipi();
        let lagging = lagging(epoch) & !self_bit;
        if lagging == 0 {
            break true;
        }
        if budget == 0 {
            break false;
        }
        if budget % RESEND_EVERY == 0 && budget != SPIN_BUDGET {
            resend(lagging);
        }
        budget -= 1;
        core::hint::spin_loop();
    };
    WAITERS.fetch_sub(1, Ordering::AcqRel);
    if !done {
        // Доставка IPI на этой платформе не работает (QEMU-TCG) либо
        // ядро застряло в длинной IF=0-секции без спина на локе.
        // Ядро продолжает работу; счётчик — для трассы вызывающего.
        TIMEOUTS.fetch_add(1, Ordering::AcqRel);
    }
    done
}

/// Online-ядра, не подтвердившие `epoch` (маска) — only those a request
/// since their stamp targeted: the others hold nothing to drop.
fn lagging(epoch: usize) -> u64 {
    let online = ONLINE.load(Ordering::Acquire);
    let mut mask = 0u64;
    for cpu in 0..MAX_CPUS {
        let seen = APPLIED[cpu].load(Ordering::Acquire);
        if online & (1 << cpu) != 0 && seen < epoch && owes(cpu, seen) {
            mask |= 1 << cpu;
        }
    }
    mask
}

/// Обслужить опубликованный запрос shootdown вне обработчика IPI —
/// хук ожидания ядерных спин-локов (`ksync::set_relax_hook`, boot).
///
/// Зовётся из любого спина, поэтому: не берёт локов, не аллоцирует,
/// тихо выходит, если барьер никто не ждёт (быстрый путь — одно
/// атомарное чтение) или per-CPU блок этого CPU ещё не включён (AP до
/// `percpu::init`, BSP до загрузки GS). Применение запроса вне IPI
/// равносильно IPI, пришедшему в эту точку при открытых прерываниях:
/// обработчик идемпотентен, а запоздавший IPI увидит свой штамп и
/// выйдет.
pub fn service_pending() {
    if WAITERS.load(Ordering::Acquire) == 0 {
        return;
    }
    if !crate::percpu::ready() {
        return;
    }
    on_shootdown_ipi();
}

/// Подтвердили ли все online-ядра поколение `epoch` к этому моменту
/// (карантин кадров, `FrameTable::drain_deferred`). Своё подтверждение
/// вызывающий даёт тут же. Без локов и без ожидания.
pub fn confirmed(epoch: usize) -> bool {
    if crate::percpu::ready() {
        on_shootdown_ipi();
    }
    lagging(epoch) == 0
}

/// Точка подтверждения, через которую ядро проходит регулярно (вход в
/// сисколл, круг idle-цикла): применить опубликованный запрос, даже
/// если его IPI потерян или пришёл при IF=0. Без этого кадры в
/// карантине ждали бы, пока до ядра дойдёт прерывание. Стоимость
/// без запросов — два атомарных чтения. Требует включённый per-CPU
/// блок (диспетчер).
pub fn quiesce() {
    on_shootdown_ipi();
    reap_retired();
}

/// Число барьеров, ждущих прямо сейчас (взводит обслуживание в
/// спинах на локах — [`service_pending`]).
static WAITERS: AtomicUsize = AtomicUsize::new(0);

/// Сколько барьеров вышло по бюджету, не дождавшись всех ядер.
static TIMEOUTS: AtomicUsize = AtomicUsize::new(0);

/// Число барьеров, вышедших по бюджету (диагностика/трасса).
pub fn barrier_timeouts() -> usize {
    TIMEOUTS.load(Ordering::Acquire)
}

/// Повторный IPI отстающим ядрам (маска).
#[cfg(not(test))]
fn resend(lagging: u64) {
    let mask = [lagging];
    let _ = crate::apic::lapic().send_ipi(&mask, IrqId::new(TLB_VECTOR as u32));
}

/// Host-тесты: LAPIC нет — считаем повторы.
#[cfg(test)]
fn resend(_lagging: u64) {
    RESENDS.fetch_add(1, Ordering::AcqRel);
}

/// Host-тесты: сколько раз барьер повторил IPI.
#[cfg(test)]
static RESENDS: AtomicUsize = AtomicUsize::new(0);

/// Бюджет ожидания барьера (полигонный таймаут; ~0.5с на 2ГГц).
#[cfg(not(test))]
const SPIN_BUDGET: usize = 1 << 22;
/// Host-тесты: тот же протокол, короткий бюджет.
#[cfg(test)]
const SPIN_BUDGET: usize = 1 << 12;

/// Период повторной отправки IPI отстающим ядрам (итерации спина).
#[cfg(not(test))]
const RESEND_EVERY: usize = 1 << 18;
#[cfg(test)]
const RESEND_EVERY: usize = 1 << 10;

/// Последнее опубликованное поколение (диагностика; 0 — запросов не было).
pub fn requested_epoch() -> usize {
    GEN.load(Ordering::Acquire)
}

/// Число online-ядер (диагностика/смоук-трасса).
pub fn online_count() -> u64 {
    ONLINE.load(Ordering::Acquire).count_ones() as u64
}

/// Дамп штампов первых 4 ядер (смоук-диагностика барьера).
pub fn applied_dump() -> [usize; 4] {
    [
        APPLIED[0].load(Ordering::Acquire),
        APPLIED[1].load(Ordering::Acquire),
        APPLIED[2].load(Ordering::Acquire),
        APPLIED[3].load(Ordering::Acquire),
    ]
}

/// Обработчик IPI вектора [`TLB_VECTOR`]: применить запрос, если CR3
/// совпадает; штамп применённого epoch. Регистрируется в IRQ-таблице
/// boot'ом рядом с wake-IPI (`bind_ipi` — `IpiHandler::execute_state`).
pub struct ShootdownIpi;

impl IpiHandler for ShootdownIpi {
    fn execute_state(&self) {
        on_shootdown_ipi();
    }
}

/// Тело обработчика (выделено для юнит-теста протокола без железа).
///
/// The slot holds only the latest request. A CPU that reads it after
/// a second publication never sees the first one's range; the gap
/// between its stamp and the epoch read shows that, and it flushes
/// everything instead (correct, merely slower). Reading during a
/// publication returns without a stamp: the publisher's own IPI
/// follows and runs this again.
fn on_shootdown_ipi() {
    let Some((root, va, len, epoch, id, asgen)) = read_stable_request() else {
        return;
    };
    // Before the stamp: a holder of a dead root leaves it, whichever
    // request this is (the dead root's own may have been overwritten).
    leave_dead_root();
    let me = my_cpu();
    let seen = if me < MAX_CPUS { APPLIED[me].load(Ordering::Acquire) } else { 0 };
    if epoch <= seen {
        return; // already applied (our own request, or a coalesced IPI)
    }
    if missed(seen, epoch) {
        // A range we never read — it matters only if it was ours.
        if owes(me, seen) {
            flush_everything();
        }
    } else if root == KERNEL_RANGE {
        invalidate(root, va, len);
        crate::pcid::kernel_range_done();
    } else if active_root() == root {
        invalidate(root, va, len);
        crate::pcid::applied(id, asgen);
    }
    stamp_applied(epoch);
}

/// Стабильный (чётный) запрос либо None — запись в полёте/запросов не
/// было. A seqlock read: the generation is checked again after the
/// fields, so they all belong to the request it names.
fn read_stable_request() -> Option<(u64, usize, usize, usize, u64, u64)> {
    let epoch = GEN.load(Ordering::Acquire);
    if epoch == 0 || epoch & 1 == 1 {
        return None;
    }
    let root = REQ_ROOT.load(Ordering::Acquire);
    let va = REQ_VA.load(Ordering::Acquire) as usize;
    let len = REQ_LEN.load(Ordering::Acquire) as usize;
    let id = REQ_ID.load(Ordering::Acquire);
    let asgen = REQ_ASGEN.load(Ordering::Acquire);
    (GEN.load(Ordering::Acquire) == epoch).then_some((root, va, len, epoch, id, asgen))
}

/// Штамп применённого поколения: монотонный (`fetch_max`) — a stamp
/// never moves back past a request this CPU already applied.
fn stamp_applied(epoch: usize) {
    let cpu = my_cpu();
    if cpu < MAX_CPUS {
        APPLIED[cpu].fetch_max(epoch, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A publication by a CPU other than this test's (the sender is
    /// offline, so CPU 0 is a target as the real receivers would be).
    fn publish_foreign(root: u64, va: usize, len: usize) -> usize {
        publish(63, root, None, va, len).0
    }

    /// Протокол shootdown без железа (глобалы теста — последовательные
    /// проверки в ОДНОЙ функции: параллельные тесты делили бы GEN/APPLIED).
    #[test]
    fn shootdown_protocol_holds_invariants() {
        // The VM tests' flushes publish into the same slot; the PCID
        // tests share the per-CPU slots. Always arena first, then tlb.
        let _arena = crate::test_support::arena_lock();
        let _tlb = test_lock();
        crate::pcid::set_enabled(false);
        // 1. Публикация: чётное поколение, монотонность, поля слота.
        let g0 = publish_foreign(0x1000, 0x4000_0000, 0x1000);
        assert_eq!(g0 % 2, 0, "публикация — чётное поколение");
        assert!(g0 > 0);
        let g1 = publish_foreign(0x2000, 0x5000_0000, 0x2000);
        assert!(g1 > g0, "поколения монотонны");
        assert_eq!(REQ_ROOT.load(Ordering::Acquire), 0x2000);

        // 2. Стабильный запрос читается целиком; полёт записи — нет.
        let req = read_stable_request();
        assert_eq!(
            req,
            Some((0x2000, 0x5000_0000, 0x2000, g1, 0, 0)),
            "стабильный запрос читается целиком"
        );
        GEN.store(g1 + 1, Ordering::Release); // имитация записи в полёте
        assert!(read_stable_request().is_none(), "полёт записи не читается");
        GEN.store(g1, Ordering::Release); // вернуть стабильность

        // 3. Штамп применённого поколения: поздний IPI старого запроса
        // (GEN уже ушёл вперёд) не приписывает себе новое поколение.
        stamp_applied(g1);
        let me = my_cpu();
        assert_eq!(APPLIED[me].load(Ordering::Acquire), g1, "штамп применён");
        GEN.store(g1 + 2, Ordering::Release); // новый запрос опубликован
        stamp_applied(g1); // поздняя доставка старого IPI
        assert_eq!(
            APPLIED[me].load(Ordering::Acquire),
            g1,
            "поздний IPI не приписывает чужое поколение"
        );
        stamp_applied(g1 + 2); // актуальная доставка
        assert_eq!(APPLIED[me].load(Ordering::Acquire), g1 + 2, "штамп идёт вперёд");
        GEN.store(g1, Ordering::Release); // вернуть для шага 4

        // 4. Барьер одного CPU: онлайн-маска = {self} → проход без
        // ожидания (host: my_cpu()=0, ONLINE=1).
        assert!(shootdown_barrier());

        // 5. Two publications before this CPU reads the slot: the first
        // range was overwritten, so it drops everything.
        GEN.store(APPLIED[me].load(Ordering::Acquire), Ordering::Release);
        let full = FULL_FLUSHES.load(Ordering::Acquire);
        let _first = publish_foreign(0x3000, 0x6000_0000, 0x1000);
        let second = publish_foreign(KERNEL_RANGE, 0x7000_0000, 0x1000);
        on_shootdown_ipi();
        assert_eq!(FULL_FLUSHES.load(Ordering::Acquire), full + 1, "a lost range means a full flush");
        assert_eq!(APPLIED[me].load(Ordering::Acquire), second);

        // 6. One publication: only its range, whatever this CPU's CR3
        // for a kernel range; a coalesced repeat does nothing.
        let pages = INVLPGS.load(Ordering::Acquire);
        let third = publish_foreign(KERNEL_RANGE, 0x8000_0000, 0x3000);
        on_shootdown_ipi();
        on_shootdown_ipi();
        assert_eq!(FULL_FLUSHES.load(Ordering::Acquire), full + 1);
        assert_eq!(INVLPGS.load(Ordering::Acquire), pages + 3, "three pages, once");
        assert_eq!(APPLIED[me].load(Ordering::Acquire), third);

        // 7. The sender's own stamp: a request since our last stamp is a
        // range we never saw — a full flush only if it named us. Another
        // address space's request (not loaded here) costs nothing; a
        // kernel range names every CPU.
        let _other = publish_foreign(0x5000, 0x9000_0000, 0x1000);
        broadcast_flush_kernel(0xA000_0000, 0x1000);
        assert_eq!(FULL_FLUSHES.load(Ordering::Acquire), full + 1, "not our address space");
        let _kernel = publish_foreign(KERNEL_RANGE, 0x9000_0000, 0x1000);
        broadcast_flush_kernel(0xA000_0000, 0x1000);
        assert_eq!(FULL_FLUSHES.load(Ordering::Acquire), full + 2);
        broadcast_flush_kernel(0xA000_0000, 0x1000);
        assert_eq!(FULL_FLUSHES.load(Ordering::Acquire), full + 2, "back to back: nothing missed");

        // 8. Правка 2026-12-07: ждущий барьер сам применяет чужой
        // запрос. Запрос «другого ядра» опубликован, IPI до нас не
        // дошёл (IF=0) — барьер его применяет и проходит.
        let pages = INVLPGS.load(Ordering::Acquire);
        let foreign = publish_foreign(KERNEL_RANGE, 0xB000_0000, 0x2000);
        assert!(APPLIED[me].load(Ordering::Acquire) < foreign);
        assert!(shootdown_barrier(), "один online-CPU: барьер проходит");
        assert_eq!(APPLIED[me].load(Ordering::Acquire), foreign, "чужой запрос применён ждущим");
        assert_eq!(INVLPGS.load(Ordering::Acquire), pages + 2);

        // 9. Обслуживание из спина на локе: без ждущих барьеров —
        // ничего (быстрый путь), при ждущем — запрос применяется.
        let pending = publish_foreign(KERNEL_RANGE, 0xC000_0000, 0x1000);
        service_pending();
        assert!(APPLIED[me].load(Ordering::Acquire) < pending, "никто не ждёт — не обслуживаем");
        WAITERS.fetch_add(1, Ordering::AcqRel);
        service_pending();
        WAITERS.fetch_sub(1, Ordering::AcqRel);
        assert_eq!(APPLIED[me].load(Ordering::Acquire), pending, "ждут — обслуживаем");

        // 10. Молчащее ядро: таймаут считается, отстающему IPI
        // повторяется, барьер сообщает `false`, ждущий снимается.
        let timeouts = barrier_timeouts();
        let resends = RESENDS.load(Ordering::Acquire);
        set_online(1);
        let _silent = publish_foreign(KERNEL_RANGE, 0xD000_0000, 0x1000);
        assert!(!shootdown_barrier(), "CPU1 молчит — барьер не завершён");
        ONLINE.fetch_and(!2, Ordering::AcqRel);
        assert_eq!(barrier_timeouts(), timeouts + 1);
        assert!(RESENDS.load(Ordering::Acquire) > resends, "отстающему IPI повторён");
        assert_eq!(WAITERS.load(Ordering::Acquire), 0);

        // 11. Подтверждение поколения для карантина: молчащее ядро —
        // нет; ответило (штамп) — да; своё ядро подтверждает само.
        set_online(1);
        let later = publish_foreign(KERNEL_RANGE, 0xE000_0000, 0x1000);
        assert!(!confirmed(later), "CPU1 не подтвердил");
        assert_eq!(APPLIED[me].load(Ordering::Acquire), later, "своё подтверждение — сразу");
        APPLIED[1].fetch_max(later, Ordering::AcqRel);
        assert!(confirmed(later));
        ONLINE.fetch_and(!2, Ordering::AcqRel);
        let next = publish_foreign(KERNEL_RANGE, 0xF000_0000, 0x1000);
        quiesce();
        assert_eq!(APPLIED[me].load(Ordering::Acquire), next, "точка подтверждения");

        // 12. Targeted shootdown (2026-12-09): a user range reaches only
        // the CPUs with that root loaded. CPU1 runs another address
        // space and stays silent — no IPI owed, the barrier and the
        // quarantine pass; once CPU1 runs the root, it is waited for.
        set_online(1);
        CUR_ROOT[1].store(0x7000, Ordering::SeqCst);
        let (quiet, targets, _) = publish(0, 0x6000, None, 0x1234_0000, 0x1000);
        assert_eq!(targets, 0, "nobody else runs root 0x6000");
        assert!(shootdown_barrier(), "a silent CPU on another AS is not waited for");
        assert!(confirmed(quiet));
        let (_busy, targets, _) = publish(0, 0x7000, None, 0x1235_0000, 0x1000);
        assert_eq!(targets, 0b10, "CPU1 runs root 0x7000");
        assert!(!shootdown_barrier(), "CPU1 owes this one");
        APPLIED[1].fetch_max(GEN.load(Ordering::Acquire), Ordering::AcqRel);
        assert!(shootdown_barrier());
        ONLINE.fetch_and(!2, Ordering::AcqRel);
        CUR_ROOT[1].store(0, Ordering::SeqCst);

        // 13. Past the invlpg ceiling: one CR3 reload for the loaded
        // root, nothing for another, a full flush for a kernel range;
        // at the ceiling, page by page.
        let (pages, reloads, full) = (
            INVLPGS.load(Ordering::Acquire),
            CR3_RELOADS.load(Ordering::Acquire),
            FULL_FLUSHES.load(Ordering::Acquire),
        );
        CUR_ROOT[me].store(0x8000, Ordering::SeqCst);
        let space = crate::pcid::AsTlb::new();
        broadcast_flush(0x8000, &space, 0x4000_0000, (INVLPG_CEILING + 1) * 0x1000);
        assert_eq!(CR3_RELOADS.load(Ordering::Acquire), reloads + 1);
        broadcast_flush(0x9000, &space, 0x4000_0000, 2 << 20);
        assert_eq!(CR3_RELOADS.load(Ordering::Acquire), reloads + 1, "not loaded here");
        broadcast_flush_kernel(0xFFFF_9000_0000_0000, 2 << 20);
        assert_eq!(FULL_FLUSHES.load(Ordering::Acquire), full + 1);
        broadcast_flush(0x8000, &space, 0x4000_0000, INVLPG_CEILING * 0x1000);
        assert_eq!(INVLPGS.load(Ordering::Acquire), pages + INVLPG_CEILING);
        CUR_ROOT[me].store(0, Ordering::SeqCst);
    }

    use crate::pcid::{self, LAST_CR3, LOADS, slot_state};

    const NOFLUSH: u64 = 1 << 63;

    /// (loads with a flush, loads without) so far.
    fn loads() -> (u64, u64) {
        let v = LOADS.load(Ordering::Relaxed);
        (v >> 32, v & 0xFFFF_FFFF)
    }

    /// This CPU's stamp catches up with the last publication: the next
    /// request is read, not missed.
    fn caught_up() {
        APPLIED[my_cpu()].fetch_max(GEN.load(Ordering::Acquire), Ordering::AcqRel);
    }

    fn load(root: usize, space: &AsTlb) {
        // SAFETY: host test — CR3 writes are recorded only.
        unsafe { pcid::load_user(root, space) };
    }

    /// PCID bookkeeping (2026-12-09): which loads flush, and why a CPU
    /// never uses an entry a shootdown dropped elsewhere.
    #[test]
    fn pcid_slots_follow_shootdowns() {
        let _arena = crate::test_support::arena_lock();
        let _tlb = test_lock();
        pcid::set_enabled(true);
        const RA: usize = 0x10_0000;
        const RB: usize = 0x20_0000;
        let a = AsTlb::new();
        let b = AsTlb::new();
        assert!(b.id() > a.id(), "ids grow");

        // 1. First load of A: a slot, with a flush; again: no CR3 write.
        let l = loads();
        load(RA, &a);
        assert_eq!(loads(), (l.0 + 1, l.1));
        let cr3 = LAST_CR3.load(Ordering::Relaxed);
        let pcid_a = cr3 & 0xFFF;
        assert!(cr3 & NOFLUSH == 0 && (1..=16).contains(&pcid_a));
        assert_eq!(cr3 & !0xFFF & !NOFLUSH, RA as u64);
        load(RA, &a);
        assert_eq!(loads(), (l.0 + 1, l.1), "loaded and fresh: no CR3 write");
        // B, then back to A: A's entries are kept (bit 63, same PCID).
        load(RB, &b);
        load(RA, &a);
        assert_eq!(loads(), (l.0 + 2, l.1 + 1));
        assert_eq!(LAST_CR3.load(Ordering::Relaxed), RA as u64 | pcid_a | NOFLUSH);
        assert_eq!(CUR_ROOT[0].load(Ordering::SeqCst), RA as u64, "the loader records its root");

        // 2. Targeted: CPU 0 runs A; CPU 1's unmap in A reaches it, its
        //    handler drops the range in A's PCID, and A's slot stays fresh.
        caught_up();
        let pages = INVLPGS.load(Ordering::Acquire);
        let (epoch, targets, asgen) = publish(1, RA as u64, Some(&a), 0x4000, 0x2000);
        assert_eq!(targets & 1, 1, "CPU 0 runs A");
        on_shootdown_ipi();
        assert_eq!(APPLIED[0].load(Ordering::Acquire), epoch);
        assert_eq!(INVLPGS.load(Ordering::Acquire), pages + 2);
        assert_eq!(slot_state(a.id()).0.unwrap().1, asgen, "the slot reflects the shootdown");
        let l = loads();
        load(RB, &b);
        load(RA, &a);
        assert_eq!(loads(), (l.0, l.1 + 2), "both still fresh");

        // 3. Lazy CPU: CPU 0 runs B now. An unmap in A does not target it
        //    (no IPI, no stamp owed), but A's slot fell behind: the next
        //    load of A flushes its PCID.
        load(RB, &b);
        caught_up();
        let pages = INVLPGS.load(Ordering::Acquire);
        let (lazy, targets, asgen) = publish(1, RA as u64, Some(&a), 0x8000, 0x1000);
        assert_eq!(targets & 1, 0, "CPU 0 does not run A: not a target");
        assert!(confirmed(lazy), "the quarantine does not wait for a lazy CPU");
        on_shootdown_ipi();
        assert_eq!(INVLPGS.load(Ordering::Acquire), pages, "B's PCID holds nothing of A");
        assert!(slot_state(a.id()).0.unwrap().1 < asgen, "A's slot is behind");
        let l = loads();
        load(RA, &a);
        assert_eq!(loads(), (l.0 + 1, l.1), "behind: the load flushes");
        assert_eq!(LAST_CR3.load(Ordering::Relaxed), RA as u64 | pcid_a, "same slot, no bit 63");
        assert_eq!(slot_state(a.id()).0.unwrap().1, asgen);

        // 4. The Dekker pair: a load after the generation moved sees it,
        //    even if the publisher read the old root (CPU 0 on B).
        load(RB, &b);
        let _ = a.advance(); // a publisher advanced A, CPU 0 not a target
        let l = loads();
        load(RA, &a);
        assert_eq!(loads(), (l.0 + 1, l.1));

        // 5. Two requests before the handler reads the slot: the first
        //    range is lost, so everything goes (every PCID); A's slot does
        //    not claim the lost generation, and loads flush once more.
        caught_up();
        let full = FULL_FLUSHES.load(Ordering::Acquire);
        let _ = publish(1, RA as u64, Some(&a), 0xA000, 0x1000);
        let (_, _, last) = publish(1, RA as u64, Some(&a), 0xB000, 0x1000);
        on_shootdown_ipi();
        assert_eq!(FULL_FLUSHES.load(Ordering::Acquire), full + 1);
        assert!(slot_state(a.id()).0.unwrap().1 < last);
        load(RB, &b);
        let l = loads();
        load(RA, &a);
        assert_eq!(loads(), (l.0 + 1, l.1));
        // A non-consecutive generation never advances a slot.
        let have = slot_state(a.id()).0.unwrap().1;
        pcid::applied(a.id(), have + 2);
        assert_eq!(slot_state(a.id()).0.unwrap().1, have, "a gap: not applied");
        pcid::applied(a.id(), have + 1);
        assert_eq!(slot_state(a.id()).0.unwrap().1, have + 1);
        pcid::applied(b.id(), 99);
        assert_eq!(slot_state(b.id()).0.unwrap().1, 0, "only the loaded slot");

        // 6. A kernel range: invlpg in the current PCID, every other PCID
        //    (and the kernel's, PCID 0) flushes on its next load.
        caught_up();
        let _ = publish(1, KERNEL_RANGE, None, 0xFFFF_8000_0000_0000, 0x1000);
        on_shootdown_ipi();
        assert!(slot_state(b.id()).0.unwrap().2, "B is stale");
        assert!(!slot_state(a.id()).0.unwrap().2, "A is loaded: not stale");
        let l = loads();
        load(RB, &b);
        assert_eq!(loads(), (l.0 + 1, l.1));
        assert!(!slot_state(b.id()).0.unwrap().2);
        // SAFETY: host test.
        unsafe { pcid::load_kernel(TEST_KERNEL_ROOT as usize) };
        assert_eq!(LAST_CR3.load(Ordering::Relaxed), TEST_KERNEL_ROOT, "PCID 0, flushed");
        // SAFETY: host test.
        unsafe { pcid::load_kernel(TEST_KERNEL_ROOT as usize) };
        assert_eq!(LAST_CR3.load(Ordering::Relaxed), TEST_KERNEL_ROOT | NOFLUSH, "then kept");

        // 7. Slot recycling: seventeen address spaces on sixteen slots.
        //    A victim is never the loaded slot; a recycled slot always
        //    loads with a flush; a reloaded victim flushes again.
        let many: alloc::vec::Vec<AsTlb> = (0..pcid::NSLOTS + 1).map(|_| AsTlb::new()).collect();
        let mut seen = std::collections::BTreeSet::new();
        for (k, sp) in many.iter().enumerate() {
            let l = loads();
            load(0x100_0000 + k * 0x1000, sp);
            assert_eq!(loads(), (l.0 + 1, l.1), "a new id always flushes");
            let (slot, cur) = slot_state(sp.id());
            assert_eq!(slot.unwrap().0, cur);
            seen.insert(cur);
        }
        assert_eq!(seen.len(), pcid::NSLOTS, "every slot used, PCIDs 1..=16");
        let resident = many.iter().filter(|sp| slot_state(sp.id()).0.is_some()).count();
        assert_eq!(resident, pcid::NSLOTS, "one was recycled");
        let gone = many.iter().find(|sp| slot_state(sp.id()).0.is_none()).unwrap();
        let l = loads();
        load(0x200_0000, gone);
        assert_eq!(loads(), (l.0 + 1, l.1), "a recycled id comes back with a flush");

        // 8. A dead address space: forget frees its slot here (not the
        //    loaded one); a new space on the same root is a new id.
        let last = many.last().unwrap();
        pcid::forget(last);
        assert!(slot_state(last.id()).0.is_none() || slot_state(last.id()).0.unwrap().0 == slot_state(0).1);
        let reborn = AsTlb::new();
        assert!(reborn.id() > many.iter().map(AsTlb::id).max().unwrap(), "ids are never reused");
        let l = loads();
        load(RA, &reborn);
        assert_eq!(loads(), (l.0 + 1, l.1), "same root, new id: a flush");

        pcid::set_enabled(false);
        LOADS.store(0, Ordering::Relaxed);
    }

    static FREED: std::sync::Mutex<alloc::vec::Vec<usize>> = std::sync::Mutex::new(alloc::vec::Vec::new());
    fn record_free(f: usize) {
        FREED.lock().unwrap().push(f);
    }
    fn freed(f: usize) -> bool {
        FREED.lock().unwrap().contains(&f)
    }

    /// A retired root's frames wait for the CPUs holding it, without the
    /// retiring CPU waiting: a holder leaves for the kernel root when it
    /// takes the request, then the frames go; a CPU running another
    /// root, or none of the dead one, is not waited for.
    #[test]
    fn retired_roots_wait_for_holders_without_spinning() {
        let _arena = crate::test_support::arena_lock();
        let _tlb = test_lock();
        const DEAD: u64 = 0x7_FFFF_0000_0000; // no arena root of a parallel vm test
        const OTHER: u64 = 0x7_FFFE_0000_0000;
        // Nobody holds it: freed at once.
        retire_root(DEAD, alloc::vec![0xA000, 0xB000], false, record_free);
        assert!(freed(0xA000) && freed(0xB000));
        assert_eq!(retired_pending(), 0);
        // The OOM rollback of an AS with no user-page tables must not
        // allocate a frames vector just to retire its root.
        const EMPTY: u64 = 0x7_FFFD_0000_0000;
        retire_root(EMPTY, alloc::vec::Vec::new(), true, record_free);
        assert!(freed(EMPTY as usize));
        assert_eq!(retired_pending(), 0);

        // CPU 1 runs the dead root, CPU 2 another one.
        set_online(1);
        set_online(2);
        CUR_ROOT[1].store(DEAD, Ordering::SeqCst);
        CUR_ROOT[2].store(OTHER, Ordering::SeqCst);
        retire_root(DEAD, alloc::vec![0xC000], false, record_free);
        assert!(!freed(0xC000), "CPU 1 has not left it yet");
        assert_eq!(retired_pending(), 1);
        reap_retired();
        assert!(!freed(0xC000));

        // CPU 2 takes the request: not a holder, stays on its root.
        TEST_CPU.with(|c| c.set(2));
        on_shootdown_ipi();
        assert_eq!(CUR_ROOT[2].load(Ordering::SeqCst), OTHER);
        // CPU 1 takes it: leaves for the kernel root and stamps.
        TEST_CPU.with(|c| c.set(1));
        on_shootdown_ipi();
        assert_eq!(CUR_ROOT[1].load(Ordering::SeqCst), TEST_KERNEL_ROOT);
        TEST_CPU.with(|c| c.set(0));
        reap_retired();
        assert!(freed(0xC000), "every holder left: the frames go");
        assert_eq!(retired_pending(), 0);

        // Mid-switch: CUR_ROOT names the next root, CR3 (LOADED) still
        // the dead one — still a holder.
        CUR_ROOT[1].store(OTHER, Ordering::SeqCst);
        LOADED[1].store(DEAD, Ordering::SeqCst);
        retire_root(DEAD, alloc::vec![0xD000], false, record_free);
        assert!(!freed(0xD000));
        LOADED[1].store(OTHER, Ordering::SeqCst);
        TEST_CPU.with(|c| c.set(1));
        on_shootdown_ipi();
        TEST_CPU.with(|c| c.set(0));
        assert_eq!(CUR_ROOT[1].load(Ordering::SeqCst), OTHER, "switched away: not moved");
        reap_retired();
        assert!(freed(0xD000));

        ONLINE.fetch_and(!6, Ordering::AcqRel);
        CUR_ROOT[1].store(0, Ordering::SeqCst);
        CUR_ROOT[2].store(0, Ordering::SeqCst);
        LOADED[1].store(0, Ordering::SeqCst);
    }

    /// Fill every retired-root slot while a simulated CPU withholds
    /// acknowledgements. An overflowing retire must wait, retain its
    /// frames, and resume when that CPU acknowledges the coalesced IPI.
    #[test]
    fn saturated_retirement_queue_waits_and_reclaims_each_frame_once() {
        let _arena = crate::test_support::arena_lock();
        let _tlb = test_lock();
        const BASE: u64 = 0x7_FFFC_0000_0000;
        let root = |idx: usize| BASE + (idx as u64) * 0x2000;
        let frame = move |idx: usize| root(idx) as usize + 0x1000;
        FREED.lock().unwrap().clear();
        assert_eq!(retired_pending(), 0);
        set_online(1);
        // Model multiple requests coalescing before CPU 1 acknowledges.
        // Its recorded root moves, but it never advances its stamp.
        for i in 0..DEAD_SLOTS {
            CUR_ROOT[1].store(root(i), Ordering::SeqCst);
            LOADED[1].store(root(i), Ordering::SeqCst);
            retire_root(root(i), alloc::vec![frame(i)], true, record_free);
            assert_eq!(retired_pending(), i + 1);
        }
        assert!(FREED.lock().unwrap().is_empty());

        let overflow = std::thread::spawn(move || {
            retire_root(root(DEAD_SLOTS), alloc::vec![frame(DEAD_SLOTS)], true, record_free);
        });
        // Observe the actual backpressure path rather than just testing
        // claim_dead_slot. Always let the waiting thread make progress
        // before asserting conditions from the saturated state.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while WAITERS.load(Ordering::Acquire) == 0 && !overflow.is_finished()
            && std::time::Instant::now() < deadline
        {
            std::thread::yield_now();
        }
        let waited = WAITERS.load(Ordering::Acquire) != 0;
        let pending = retired_pending();
        let none_freed = FREED.lock().unwrap().is_empty();
        let finished_early = overflow.is_finished();
        TEST_CPU.with(|c| c.set(1));
        on_shootdown_ipi();
        let left = CUR_ROOT[1].load(Ordering::SeqCst) == TEST_KERNEL_ROOT;
        TEST_CPU.with(|c| c.set(0));
        overflow.join().unwrap();
        reap_retired();
        ONLINE.fetch_and(!2, Ordering::AcqRel);
        CUR_ROOT[1].store(0, Ordering::SeqCst);
        LOADED[1].store(0, Ordering::SeqCst);

        assert!(waited && !finished_early, "the overflow retire must wait");
        assert_eq!(pending, DEAD_SLOTS);
        assert!(none_freed, "no unacknowledged frame is reusable");
        assert!(left, "the coalesced IPI takes the holder off its dead root");
        assert_eq!(retired_pending(), 0);
        assert_eq!(WAITERS.load(Ordering::Acquire), 0);
        let freed = FREED.lock().unwrap();
        assert_eq!(freed.len(), 2 * (DEAD_SLOTS + 1));
        for i in 0..=DEAD_SLOTS {
            assert_eq!(freed.iter().filter(|&&f| f == root(i) as usize).count(), 1);
            assert_eq!(freed.iter().filter(|&&f| f == frame(i)).count(), 1);
        }
    }

    /// Маска CR3-адресных бит: PCID/PCD/PWT отбрасываются.
    #[test]
    fn cr3_mask_drops_pcid_bits() {
        let raw = 0x00AB_CDEF_1234_5211u64; // младшие 12 бит — PCID/PCD/PWT
        assert_eq!(raw & 0x000F_FFFF_FFFF_F000, 0x000B_CDEF_1234_5000);
    }
}
