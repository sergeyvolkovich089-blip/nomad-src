//! Тесты шага 25: футекс (ключ — sync-объект), MSI-X (линии домена
//! MSI + IRTE бэкенда), IRQ affinity.
//!
//! Футекс: сверка значения по UserCopy (мок со значениями по адресам),
//! парковка/пробуждение через существующую очередь нотификаций, счёт
//! разбужденных. MSI: мост-мок наблюдает alloc/free/route по линиям,
//! кап `IRQKObj` чеканится в таблицу вызывающего, линии реюзятся LIFO.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use ksync::Mutex;

use system_types::capability::{CapabilityData, KernelObjectIndex, Rights};
use system_types::kobject::{DeviceKObj, IRQKObj};
use system_types::task::{cap_handle_index, cap_handle_type, CapId, Process};
use system_types::traits::iommu::DeviceId;
use system_types::traits::irq::{
    CpuId, IrqController, IrqError, IrqId, Polarity, TriggerMode, MSI_IRQ_BASE,
};
use system_types::traits::msix::MsiMessage;
use system_types::traits::time::OneShotTimer;
use system_types::traits::usercopy::UserCopy;

use task_manager::notification::NotificationTable;

use crate::abi;
use system_types::requesters::Requesters;
use crate::dma::{DmaBridge, DmaState, dma_code};
use crate::dispatch::SyscallFlow;
use crate::mock::{call, frame, setup, Ctx, MockArch};
use crate::syserr::{code, decode_error};

// ---------- Футекс: usercopy-мок со значениями по адресам ----------

/// UserCopy-мок футекс-слов: чтение отдаёт u32 по адресу из таблицы.
#[derive(Default)]
struct FutexUserCopy {
    words: Arc<Mutex<Vec<(usize, u32)>>>,
}

impl FutexUserCopy {
    fn put(&self, va: usize, value: u32) {
        let mut w = self.words.lock();
        match w.iter_mut().find(|(a, _)| *a == va) {
            Some(slot) => slot.1 = value,
            None => w.push((va, value)),
        }
    }
}

impl UserCopy for FutexUserCopy {
    fn copy_from_user(&self, va: usize, dst: &mut [u8]) -> bool {
        let w = self.words.lock();
        match w.iter().find(|(a, _)| *a == va) {
            Some((_, v)) => {
                dst.copy_from_slice(&v.to_le_bytes());
                true
            }
            None => false,
        }
    }
    fn copy_to_user(&self, _va: usize, _src: &[u8]) -> bool {
        true
    }
}

/// Страница футекс-слова в AS вызывающего (мок-таблицы: запись напрямую).
fn map_user_page(c: &Ctx, va: usize) {
    c.vm.lock().entries.push((
        va,
        0x1000,
        0x9000_0000,
        system_types::traits::vm::MemoryFlags::empty(),
    ));
}

/// Прогон с usercopy-швом (футекс-группа).
fn call_futex(c: &Ctx, uc: &FutexUserCopy, number: usize, args: [usize; 6]) -> usize {
    let sc = c.env.syscall().with_boot(&[]).with_usercopy(uc);
    let ctx = c.env.ctx(c.task, c.pid);
    let mut f = frame(number, args);
    assert_eq!(
        sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
        SyscallFlow::Returned
    );
    f.result
}

/// Хендл сна, созданный сисколлом (как в sleep-тестах).
fn sleep_handle(c: &Ctx) -> usize {
    ok_sleep(c, abi::SYS_SLEEP_HANDLE_CREATE, [0; 6])
}

fn ok_sleep(c: &Ctx, number: usize, args: [usize; 6]) -> usize {
    let v = call(c, number, args);
    assert_eq!(
        decode_error(v),
        None,
        "ожидался успех, получен код {v:?}"
    );
    v
}

const FUTEX_VA: usize = 0x5000_0000;

#[test]
fn futex_wait_rejects_mismatched_value() {
    let c = setup();
    let uc = FutexUserCopy::default();
    map_user_page(&c, FUTEX_VA);
    uc.put(FUTEX_VA, 7);
    let h = sleep_handle(&c);
    // Слово уже 8 (конкурент успел): EAGAIN-семантика.
    uc.put(FUTEX_VA, 8);
    assert_eq!(
        decode_error(call_futex(
            &c,
            &uc,
            abi::SYS_FUTEX_WAIT,
            [FUTEX_VA, 7, h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0]
        )),
        Some(code::FUTEX_VALUE_MISMATCH)
    );
    assert_eq!(c.env.reg.blocked_queue(c.task), None, "мисматч не паркует");
}

#[test]
fn futex_wait_parks_matching_value_and_wake_delivers() {
    let c = setup();
    let uc = FutexUserCopy::default();
    map_user_page(&c, FUTEX_VA);
    uc.put(FUTEX_VA, 7);
    let h = sleep_handle(&c);
    // Совпало — парковка (кадр не тронут, как у SLEEP_WAIT).
    let sc = c.env.syscall().with_boot(&[]).with_usercopy(&uc);
    let ctx = c.env.ctx(c.task, c.pid);
    let mut f = frame(
        abi::SYS_FUTEX_WAIT,
        [FUTEX_VA, 7, h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0],
    );
    assert_eq!(
        sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
        SyscallFlow::Blocked
    );
    assert!(!f.result_set, "блокирующий футекс кадр не трогает");
    // Пробуждение: слово FUTEX_WAKE_WORD доезжает бейджем разбуженному.
    assert_eq!(
        ok_sleep(&c, abi::SYS_FUTEX_WAKE, [h, abi::CAP_KIND_OWNED, 1, 0, 0, 0]),
        1,
        "разбужен ровно один"
    );
    let popped = c.env.queue.lock().pop_task(&c.env.reg, c.env.me).unwrap();
    assert_eq!(popped.id, c.task);
    assert_eq!(popped.badge, abi::FUTEX_WAKE_WORD, "бейдж — слово пробуждения");
}

#[test]
fn futex_wake_counts_waiters_and_stops_at_none() {
    let c = setup();
    let uc = FutexUserCopy::default();
    map_user_page(&c, FUTEX_VA);
    uc.put(FUTEX_VA, 0);
    let h = sleep_handle(&c);
    // Два ждущих: вторая задача того же процесса.
    let other = c.env.spawn_running(c.pid, 5);
    let sc = c.env.syscall().with_boot(&[]).with_usercopy(&uc);
    for tid in [c.task, other] {
        let ctx = c.env.ctx(tid, c.pid);
        let mut f = frame(
            abi::SYS_FUTEX_WAIT,
            [FUTEX_VA, 0, h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0],
        );
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Blocked
        );
    }
    // Счёт больше числа ждущих не раздувается.
    assert_eq!(
        ok_sleep(&c, abi::SYS_FUTEX_WAKE, [h, abi::CAP_KIND_OWNED, 10, 0, 0, 0]),
        2
    );
    assert_eq!(
        ok_sleep(&c, abi::SYS_FUTEX_WAKE, [h, abi::CAP_KIND_OWNED, 5, 0, 0, 0]),
        0,
        "ждущих больше нет — 0 разбуженных"
    );
}

#[test]
fn futex_wait_requires_wait_right_on_ref() {
    let c = setup();
    let uc = FutexUserCopy::default();
    map_user_page(&c, FUTEX_VA);
    uc.put(FUTEX_VA, 7);
    let h = sleep_handle(&c);
    let r = ok_sleep(
        &c,
        abi::SYS_CAP_MINT,
        [h, abi::CAP_KIND_OWNED, Rights::SIGNAL.bits() as usize, 0, 0, 0],
    );
    assert_eq!(
        decode_error(call_futex(
            &c,
            &uc,
            abi::SYS_FUTEX_WAIT,
            [FUTEX_VA, 7, r, abi::CAP_KIND_REF, abi::SLEEP_DEADLINE_FOREVER, 0]
        )),
        Some(code::CAP_RIGHTS_MISMATCH),
        "ждать по SIGNAL-only ссылке нельзя"
    );
    // Будить по той же ссылке можно (право SIGNAL).
    assert_eq!(
        ok_sleep(&c, abi::SYS_FUTEX_WAKE, [r, abi::CAP_KIND_REF, 1, 0, 0, 0]),
        0
    );
}

#[test]
fn futex_wait_requires_usercopy_and_timer_for_deadline() {
    let c = setup();
    let h = sleep_handle(&c);
    // Без шва копии — UNAVAILABLE (сверка слова невозможна).
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_FUTEX_WAIT,
            [FUTEX_VA, 0, h, abi::CAP_KIND_OWNED, abi::SLEEP_DEADLINE_FOREVER, 0]
        )),
        Some(code::UNAVAILABLE)
    );
    // Дедлайн без таймера — отказ ДО резолва капа (мусорный хендл).
    assert_eq!(
        decode_error(call(
            &c,
            abi::SYS_FUTEX_WAIT,
            [usize::MAX, 0, 0, abi::CAP_KIND_OWNED, 12345, 0]
        )),
        Some(code::UNAVAILABLE)
    );
}

#[test]
fn futex_wait_with_deadline_and_timer_parks() {
    // Таймер-шов (мок): дедлайн проходит проверку и парковку (будильник
    // — NOOP в host-тестах: снятие по сроку — интеграция impl/kernel).
    struct MockTimer(Mutex<u64>);
    impl OneShotTimer for MockTimer {
        fn set_deadline(&self, at: u64) -> Result<(), system_types::traits::time::TimerError> {
            *self.0.lock() = at;
            Ok(())
        }
        fn cancel(&self) {
            *self.0.lock() = 0;
        }
    }
    fn mock_now() -> u64 {
        100
    }
    fn mock_freq() -> u64 {
        1_000
    }
    let timer: &'static MockTimer = Box::leak(Box::new(MockTimer(Mutex::new(0))));
    let shim = crate::dispatch::TimerShim {
        realtime: ksync::Mutex::new(None),
        oneshot: timer,
        now: mock_now,
        boot_epoch: || 0,
        freq: mock_freq,
        cpu_stats: |_| None,
    };

    let c = setup();
    let uc = FutexUserCopy::default();
    map_user_page(&c, FUTEX_VA);
    uc.put(FUTEX_VA, 1);
    let h = sleep_handle(&c);
    let sc = c
        .env
        .syscall()
        .with_boot(&[])
        .with_usercopy(&uc)
        .with_timer(&shim);
    let ctx = c.env.ctx(c.task, c.pid);
    let mut f = frame(
        abi::SYS_FUTEX_WAIT,
        [FUTEX_VA, 1, h, abi::CAP_KIND_OWNED, 500, 0],
    );
    assert_eq!(
        sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()),
        SyscallFlow::Blocked,
        "таймаут-футекс паркуется (будильник NOOP в хост-тестах)"
    );
}

// ---------- MSI: мост-мок, наблюдающий линии ----------

/// Мост-мок MSI: журнал вызовов + живые линии (free/route по невыделенной
/// — NotAllocated, как настоящий бэкенд).
struct MsiBridge {
    calls: Arc<Mutex<Vec<(&'static str, u32, u32)>>>,
    live: Mutex<Vec<IrqId>>,
}

impl MsiBridge {
    fn new() -> (Self, Arc<Mutex<Vec<(&'static str, u32, u32)>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                calls: calls.clone(),
                live: Mutex::new(Vec::new()),
            },
            calls,
        )
    }

    /// Мнимое remapped-сообщение: хендл = линия (адрес как у Vtd).
    fn message(irq: IrqId) -> MsiMessage {
        MsiMessage {
            address: 0xFEE0_0000 | ((irq.as_u32() as u64) << 5) | (1 << 4),
            data: 0,
        }
    }
}

impl DmaBridge for MsiBridge {
    fn manages(&self, _dev: DeviceId) -> bool {
        true
    }
    fn attach_new_domain(
        &self,
        _who: Requesters,
    ) -> Result<
        Box<dyn system_types::traits::iommu::IommuDomain + Send>,
        crate::dma::AttachFailed,
    > {
        unreachable!("MSI-тесты домены не поднимают")
    }
    fn map(
        &self,
        _domain: &mut dyn system_types::traits::iommu::IommuDomain,
        _iova: system_types::traits::iommu::DmaAddress,
        _phys: system_types::traits::vm::PhysicalAddress,
        _len: usize,
        _flags: system_types::traits::iommu::DmaFlags,
    ) -> Result<(), system_types::traits::iommu::IommuError> {
        unreachable!("MSI-тесты мап не делают")
    }
    fn unmap(
        &self,
        _domain: &mut dyn system_types::traits::iommu::IommuDomain,
        _iova: system_types::traits::iommu::DmaAddress,
        _len: usize,
    ) -> Result<
        system_types::traits::vm::PhysicalAddress,
        system_types::traits::iommu::IommuError,
    > {
        unreachable!("MSI-тесты анмап не делают")
    }
    fn detach(
        &self,
        _who: Requesters,
        _domain: &mut dyn system_types::traits::iommu::IommuDomain,
    ) -> Result<(), system_types::traits::iommu::IommuError> {
        unreachable!("MSI-тесты домены не поднимают")
    }
    fn iova_window(&self, _dev: DeviceId) -> (system_types::traits::iommu::DmaAddress, usize) {
        (system_types::traits::iommu::DmaAddress::new(0x10_0000), 1 << 32)
    }
    fn alloc_msi(
        &self,
        who: Requesters,
        irq: IrqId,
        cpu: Option<CpuId>,
    ) -> Result<MsiMessage, system_types::traits::msix::MsiError> {
        self.calls.lock().push((
            "alloc",
            who.device().as_u32(),
            cpu.map(|c| c.as_u32()).unwrap_or(u32::MAX),
        ));
        self.live.lock().push(irq);
        Ok(Self::message(irq))
    }
    fn free_msi(&self, irq: IrqId) -> Result<(), system_types::traits::msix::MsiError> {
        self.calls.lock().push(("free", irq.as_u32(), 0));
        let mut live = self.live.lock();
        match live.iter().position(|l| *l == irq) {
            Some(pos) => {
                live.remove(pos);
                Ok(())
            }
            None => Err(system_types::traits::msix::MsiError::NotAllocated),
        }
    }
    fn route_msi(
        &self,
        irq: IrqId,
        cpu: CpuId,
    ) -> Result<(), system_types::traits::msix::MsiError> {
        self.calls.lock().push(("route", irq.as_u32(), cpu.as_u32()));
        if self.live.lock().iter().any(|l| *l == irq) {
            Ok(())
        } else {
            Err(system_types::traits::msix::MsiError::NotAllocated)
        }
    }
}

/// Контроллер-мок GSI: журнал route-вызовов и снятий маски.
struct MockIntc {
    routes: Arc<Mutex<Vec<(u32, u32)>>>,
    opened: Arc<Mutex<Vec<u32>>>,
}

impl IrqController for MockIntc {
    fn lines(&self) -> u32 {
        24
    }
    fn set_trigger(
        &self,
        _irq: IrqId,
        _mode: TriggerMode,
        _polarity: Polarity,
    ) -> Result<(), IrqError> {
        Ok(())
    }
    fn route(&self, irq: IrqId, cpu: CpuId) -> Result<(), IrqError> {
        self.routes.lock().push((irq.as_u32(), cpu.as_u32()));
        Ok(())
    }
    fn mask(&self, _irq: IrqId) -> Result<(), IrqError> {
        Ok(())
    }
    fn unmask(&self, irq: IrqId) -> Result<(), IrqError> {
        self.opened.lock().push(irq.as_u32());
        Ok(())
    }
    fn pending(&self, _irq: IrqId) -> Result<bool, IrqError> {
        Ok(false)
    }
}

/// Окружение MSI-тестов: мост + устройство (BDF 00:02.0).
struct MsiCtx {
    env: crate::mock::TestEnv,
    pid: system_types::task::ProcessId,
    task: system_types::task::TaskId,
    dma: DmaState,
    calls: Arc<Mutex<Vec<(&'static str, u32, u32)>>>,
    routes: Arc<Mutex<Vec<(u32, u32)>>>,
    opened: Arc<Mutex<Vec<u32>>>,
    dev_handle: usize,
}

fn msi_setup() -> MsiCtx {
    let env = crate::mock::TestEnv::new(8, 8, 8, 8);
    let pid = env.procs.create(Process::new()).unwrap();
    let task = env.spawn_running(pid, 10);
    let (bridge, calls) = MsiBridge::new();
    let dma = DmaState::new(Box::new(bridge), None);
    // Устройство — как seed-путь boot: register + owned-кап.
    const BDF: u32 = 0x020;
    let dev_handle = dma
        .devices
        .register(DeviceId::new(BDF))
        .map(|object_id| {
            env.procs
                .with_process(pid, |p| {
                    p.insert_owned::<DeviceKObj>(CapabilityData::new(object_id))
                        .unwrap()
                        .handle()
                })
                .unwrap()
        })
        .unwrap();
    let routes = Arc::new(Mutex::new(Vec::new()));
    MsiCtx {
        env,
        pid,
        task,
        dma,
        calls,
        routes,
        opened: Arc::default(),
        dev_handle,
    }
}

impl MsiCtx {
    /// Прогон с DMA-швом и швом маршрутизации GSI.
    fn call(&self, number: usize, args: [usize; 6]) -> usize {
        let intc = MockIntc {
            routes: self.routes.clone(),
            opened: self.opened.clone(),
        };
        let sc = self
            .env
            .syscall()
            .with_dma(&self.dma)
            .with_irq_route(&intc);
        let ctx = self.env.ctx(self.task, self.pid);
        let mut f = frame(number, args);
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut self.env.queue.lock()),
            SyscallFlow::Returned
        );
        f.result
    }

    /// MSI_ALLOC: (адрес, данные, хендл капа линии).
    fn alloc(&self, cpu: usize) -> (u64, u32, usize) {
        let sc = self.env.syscall().with_dma(&self.dma);
        let ctx = self.env.ctx(self.task, self.pid);
        let mut f = frame(
            abi::SYS_MSI_ALLOC,
            [self.dev_handle, abi::CAP_KIND_OWNED, cpu, 0, 0, 0],
        );
        assert_eq!(
            sc.dispatch(&ctx, &mut f, &mut self.env.queue.lock()),
            SyscallFlow::Returned
        );
        assert_eq!(
            decode_error(f.result),
            None,
            "MSI_ALLOC обязан успехом, получено {:#x}",
            f.result
        );
        (f.result as u64, f.aux as u32, self.last_irq_handle())
    }

    /// Хендл последнего вставленного капа линии (таблица IRQKObj
    /// отдельная от прочих типов: в этих тестах она пуста до alloc).
    fn last_irq_handle(&self) -> usize {
        self.env
            .procs
            .with_process_ref(self.pid, |p| {
                let mut handle = None;
                for i in 0..64 {
                    let id = CapId::<IRQKObj>::new(i);
                    if p.owned_cap(id).is_some() {
                        handle = Some(id.handle());
                    }
                }
                handle.expect("кап линии обязан вставиться")
            })
            .unwrap()
    }
}

/// Object id по хендлу капа линии.
fn irq_object_of(c: &MsiCtx, handle: usize) -> usize {
    c.env
        .procs
        .with_process_ref(c.pid, |p| {
            p.owned_cap(CapId::<IRQKObj>::new(cap_handle_index(handle)))
                .unwrap()
                .object_id()
        })
        .unwrap()
}

/// Посеять владельческий кап линии в таблицу вызывающего.
fn msi_seed_irq(c: &MsiCtx, irq: IrqId) -> usize {
    let object_id = NotificationTable::<MockArch>::irq_object_id(irq);
    c.env
        .procs
        .with_process(c.pid, |p| {
            p.insert_owned::<IRQKObj>(CapabilityData::new(object_id))
                .unwrap()
                .handle()
        })
        .unwrap()
}

#[test]
fn msi_alloc_returns_message_and_irq_cap() {
    let c = msi_setup();
    let (addr, data, h) = c.alloc(abi::MSI_CPU_DEFAULT);
    // Сообщение: rax = адрес, rdx (aux) = данные мока.
    let line = IrqId::new(MSI_IRQ_BASE);
    assert_eq!(addr, MsiBridge::message(line).address);
    assert_eq!(data, MsiBridge::message(line).data);
    // Бэкенд видел alloc с BDF устройства и целью по умолчанию.
    assert_eq!(c.calls.lock().as_slice(), &[("alloc", 0x020, u32::MAX)]);
    // В таблице вызывающего появился owners-кап линии (MSI-домен).
    assert_eq!(cap_handle_type(h), IRQKObj::OBJID);
    let object_id = irq_object_of(&c, h);
    assert_eq!(
        system_types::capability::decode_object_index(object_id) as u32,
        MSI_IRQ_BASE,
        "линия — база домена MSI"
    );
}

#[test]
fn msi_alloc_routes_to_requested_cpu() {
    let c = msi_setup();
    let _ = c.alloc(2);
    assert_eq!(
        c.calls.lock().as_slice(),
        &[("alloc", 0x020, 2)],
        "логический CPU доезжает до бэкенда"
    );
}

#[test]
fn msi_free_returns_line_to_pool_for_reuse() {
    let c = msi_setup();
    let (_, _, h) = c.alloc(abi::MSI_CPU_DEFAULT);
    let obj = irq_object_of(&c, h);
    // free: гасит IRTE, снимает привязку, возвращает линию в пул.
    assert_eq!(c.call(abi::SYS_MSI_FREE, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert!(c
        .calls
        .lock()
        .iter()
        .any(|(w, l, _)| *w == "free" && *l == MSI_IRQ_BASE));
    // Кап погашенной линии снят: чужой линией не управить (аудит).
    assert_eq!(
        decode_error(c.call(abi::SYS_CAP_RIGHTS, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
        Some(code::CAP_NOT_FOUND),
        "кап пережил MSI_FREE"
    );
    // LIFO-реюз: следующий alloc выдаёт ту же линию под новым именем —
    // ссылка с прошлой выдачи (в канале, в пути) её не назовёт.
    let (_, _, h2) = c.alloc(abi::MSI_CPU_DEFAULT);
    let again = irq_object_of(&c, h2);
    let line = crate::sleep::irq_from_object_id;
    assert_eq!(line(again), line(obj), "снятая линия реюзится (LIFO-пул)");
    assert_ne!(again, obj);
}

/// Кап линии ушёл общим путём (не `MSI_FREE`): линия возвращается в пул
/// и там, иначе её прерывания шли бы дальше, а сама она терялась до
/// смерти драйвера (2026-12-22).
#[test]
fn giving_up_the_line_cap_frees_the_line() {
    for number in [abi::SYS_CAP_DESTROY_OWNED, abi::SYS_CAP_REVOKE] {
        let c = msi_setup();
        let (_, _, h) = c.alloc(abi::MSI_CPU_DEFAULT);
        let obj = irq_object_of(&c, h);
        assert_eq!(decode_error(c.call(number, [h, 0, 0, 0, 0, 0])), None);
        assert_eq!(c.calls.lock().last(), Some(&("free", MSI_IRQ_BASE, 0)));
        let (_, _, h2) = c.alloc(abi::MSI_CPU_DEFAULT);
        let line = crate::sleep::irq_from_object_id;
        assert_eq!(line(irq_object_of(&c, h2)), line(obj), "линия снова выдаётся");
    }
}

/// Два снятия одной линии (два потока драйвера): второе приходит, когда
/// линия уже у следующего владельца, и не должно её тронуть.
#[test]
fn a_late_second_free_does_not_reach_the_next_owner() {
    let c = msi_setup();
    let (_, _, h) = c.alloc(abi::MSI_CPU_DEFAULT);
    let old = irq_object_of(&c, h);
    assert_eq!(c.call(abi::SYS_MSI_FREE, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    let _ = c.alloc(abi::MSI_CPU_DEFAULT);
    let calls = c.calls.lock().len();
    c.env.syscall().with_dma(&c.dma).retire_irq_object(old);
    assert_eq!(c.calls.lock().len(), calls, "IRTE новой линии не погашен");
    assert!(c.dma.msi.take(IrqId::new(MSI_IRQ_BASE)), "владелец новой линии на месте");
}

/// Бэкенд не погасил IRTE: устройство ещё может поднять линию, поэтому
/// другому драйверу она не достаётся.
#[test]
fn a_line_the_backend_did_not_clear_is_not_reused() {
    let c = msi_setup();
    let (_, _, h) = c.alloc(abi::MSI_CPU_DEFAULT);
    // Мок забыл линию: `free_msi` ответит отказом.
    c.dma.bridge.free_msi(IrqId::new(MSI_IRQ_BASE)).unwrap();
    assert!(decode_error(c.call(abi::SYS_MSI_FREE, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0])).is_some());
    let (_, _, h2) = c.alloc(abi::MSI_CPU_DEFAULT);
    let line = crate::sleep::irq_from_object_id(irq_object_of(&c, h2));
    assert_eq!(line, Some(IrqId::new(MSI_IRQ_BASE + 1)));
}

#[test]
fn msi_free_rejects_gsi_and_unknown_lines() {
    let c = msi_setup();
    // GSI-линия: free бессмысленен (линия принадлежит контроллеру).
    let gsi = msi_seed_irq(&c, IrqId::new(3));
    assert_eq!(
        decode_error(c.call(abi::SYS_MSI_FREE, [gsi, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
        Some(code::BAD_ARGUMENT)
    );
    // MSI-линия без сообщения (бэкенд не выделял) — NotAllocated.
    let orphan = msi_seed_irq(&c, IrqId::new(MSI_IRQ_BASE + 50));
    assert_eq!(
        decode_error(c.call(abi::SYS_MSI_FREE, [orphan, abi::CAP_KIND_OWNED, 0, 0, 0, 0])),
        Some(dma_code::MSI_NOT_ALLOCATED)
    );
}

#[test]
fn irq_affinity_routes_msi_and_gsi() {
    let c = msi_setup();
    // MSI: линия жива — перезапись IRTE бэкенда.
    let (_, _, h) = c.alloc(abi::MSI_CPU_DEFAULT);
    assert_eq!(
        c.call(abi::SYS_IRQ_AFFINITY, [h, abi::CAP_KIND_OWNED, 2, 0, 0, 0]),
        0
    );
    assert!(
        c.calls.lock().iter().any(|(w, l, cpu)| {
            *w == "route" && *l == MSI_IRQ_BASE && *cpu == 2
        }),
        "route_msi ушёл в бэкенд с логическим CPU"
    );
    // GSI: redirect-запись IO-APIC через шов irq_route.
    let gsi = msi_seed_irq(&c, IrqId::new(3));
    assert_eq!(
        c.call(abi::SYS_IRQ_AFFINITY, [gsi, abi::CAP_KIND_OWNED, 1, 0, 0, 0]),
        0
    );
    assert_eq!(c.routes.lock().as_slice(), &[(3, 1)]);
    // Погашенная MSI-линия: кап снят вместе с линией (аудит 2026-12-19).
    assert_eq!(c.call(abi::SYS_MSI_FREE, [h, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert_eq!(
        decode_error(c.call(abi::SYS_IRQ_AFFINITY, [h, abi::CAP_KIND_OWNED, 2, 0, 0, 0])),
        Some(code::CAP_NOT_FOUND),
        "аффинность погашенной линии — кап снят"
    );
}

/// The kernel as it boots has the IO-APIC and nothing else to connect
/// (2026-12-24: a second seam, never connected, refused every ack, and a
/// level line fired once in its life).
#[test]
fn an_ack_opens_the_line_and_leaves_a_message_alone() {
    let c = msi_setup();
    let line = msi_seed_irq(&c, IrqId::new(9));
    for _ in 0..2 {
        assert_eq!(c.call(abi::SYS_IRQ_ACK, [line, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    }
    assert_eq!(*c.opened.lock(), [9, 9]);
    let (_, _, message) = c.alloc(abi::MSI_CPU_DEFAULT);
    assert_eq!(c.call(abi::SYS_IRQ_ACK, [message, abi::CAP_KIND_OWNED, 0, 0, 0, 0]), 0);
    assert_eq!(*c.opened.lock(), [9, 9]);
}

#[test]
fn msi_alloc_requires_write_right_on_device() {
    let c = msi_setup();
    // Ссылка READ-only: векторы устройству — привилегия WRITE.
    let r = {
        let v = c.call(
            abi::SYS_CAP_MINT,
            [
                c.dev_handle,
                abi::CAP_KIND_OWNED,
                Rights::READ.bits() as usize,
                0,
                0,
                0,
            ],
        );
        assert_eq!(decode_error(v), None, "mint READ-ссылки — успех");
        v
    };
    assert_eq!(
        decode_error(c.call(
            abi::SYS_MSI_ALLOC,
            [r, abi::CAP_KIND_REF, abi::MSI_CPU_DEFAULT, 0, 0, 0]
        )),
        Some(code::CAP_RIGHTS_MISMATCH)
    );
}
