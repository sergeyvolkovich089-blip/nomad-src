//! Cap-группа сисколлов: mint, destroy, destroy_owned, rights.
//!
//! Все четыре операции — обёртки над методами `Process`, но с двумя добавками,
//! которых у самих методов нет:
//!
//! * хендл ABI распаковывается с проверкой типа (старшие 16 бит), поэтому
//!   индекс из чужой пер-типовой таблицы не резолвится в кап;
//! * род капа (владение или ссылка) задан явно — см. `crate::abi`.
//!
//! # Object locks (OBJECT_LOCKS, 2026-12-09)
//!
//! Operations that rely on ANOTHER holder's view of an object take that
//! object's striped lock ([`OBJECT_LOCKS`]; until 2026-12-09 one global
//! OBJECT_LOCKS): `CAP_REVOKE` (phases 1–2), cross-process mint from
//! a reference (phases 2–3), `CAP_MINT_INTO`, the dead owner's ref sweep
//! ([`revoke_refs_of_dead_owner`]), and `MEM_MAP`'s "map → record in
//! the unmap registry" (frame range + address space locks, `crate::mem`).
//! Keyed by object id: there is no derivation tree (CDT), and none is
//! needed at any delegation depth — every reference carries its
//! object's id, and the owner's end of the object takes that id's lock.
//! Order: object lock → process cell, never the reverse. Any future
//! path that inserts a reference to another holder's object (grant/move
//! over IPC) must hold the object's lock around "increment the source →
//! insert".
//!
//! Правка 2026-12-07 (барьер вне лока деривации): под локом запрещено
//! ждать TLB-барьер (`flush_barrier`/`DirectMap::retype`). Тело сисколла
//! исполняется с IF=0 (SFMASK гасит IF на входе в syscall), и ядро,
//! спинящее на этом локе в чужом сисколле, не ответит на shootdown-IPI:
//! барьер выйдет по бюджету (~0,5 с), не дождавшись его. Поэтому фазы
//! revoke, ждущие барьера (sweep производных отображений, возврат
//! кадров с retypом псевдонима WB), идут ПОСЛЕ отпускания лока — окно
//! закрыто изъятой фазой 1 владельческой записью: параллельный map/mint
//! по мёртвому источнику падает.
//!
//! Правка 2026-12-07 (2, спин — точка обслуживания): ожидание любого
//! ядерного лока (`ksync::Mutex`) теперь само применяет запросы
//! shootdown, пока барьер ждёт, а барьер обслуживает чужие запросы.
//! Ждущее ядро больше не «глухо» к shootdown, и правило выше — не
//! условие отсутствия дедлока, а практика: держатель лока не должен
//! задерживать других на время барьера.
//!
//! # Порядок локов
//!
//! Ячейка процесса вызывающего НИКОГДА не удерживается во время глобального
//! скана (`increment_source_except` / `decrement_source`): скан берёт по одному
//! локу ячейки за раз, и удержание своей ячейки превратило бы его в ожидание
//! самого себя. Поэтому межпроцессный mint из ссылки идёт тремя фазами с
//! откатом, а не одной операцией под локом.

use system_types::capability::{CapabilityData, CapError, KernelObjectIndex, Referenceable, Rights, TypeRights};
use system_types::kobject::{
    AddressSpaceKObj, ChannelKObj, DmaMappingKObj, DeviceKObj, FrameRangeKObj, IOPortKObj,
    IRQKObj, MemoryPoolKObj, SyncKObj, TaskGroupKObj, TaskKObj, TcbKObj, OBJECT_TYPE_COUNT,
};
use system_types::process_table::ProcessError;
use system_types::task_group::{TaskGroupError, TG_QUOTA_GROUPS, TG_QUOTA_MEM, TG_QUOTA_PROCS};
use system_types::task::{cap_handle_index, cap_handle_type, CapId, Process, ProcessId};
use system_types::traits::arch::Arch;
use system_types::userptr::{UserSlice, Write as UserWrite};

use alloc::vec::Vec;

use crate::abi::{self, CapKind};
use crate::dispatch::{Syscall, SyscallCtx};
use crate::syserr::SysError;

/// Striped per-object locks (2026-12-09), in place of the global
/// derivation lock: operations that depend on another holder's view of
/// ONE object take that object's stripe (see
/// [`system_types::objlock`]):
///
/// * frame range: `MEM_MAP`'s "resolve → map → record" against revoke,
///   destroy and the owner's death ("take owner → sweep refs/sites");
/// * any object: cross-process mint / `CAP_MINT_INTO` ("increment the
///   source → insert") against revoke's "take owner → remove refs";
/// * any object: a reference coming back into a table — from a message or
///   a refused send (`readmit_ref`) — and one leaving it for good
///   (`CAP_DESTROY`) against the same sweep;
/// * address space: "map → record" against "unmap → forget",
///   `MEM_PROTECT` and the kill path's `forget_space`.
///
/// Taken at the top of a syscall, before any process cell; at most one
/// guard (or one `lock_two`) per CPU. No TLB barrier under a guard
/// (syscall bodies run with IF=0): barrier-waiting phases run after the
/// guard is dropped. Keyed by object id, not by a star-shaped
/// derivation: deeper delegation needs no change.
pub static OBJECT_LOCKS: system_types::objlock::ObjectLocks = system_types::objlock::ObjectLocks::new();

/// Пер-типовая диспетчеризация хендла капа.
///
/// Тип из старших 16 бит хендла выбирает типизированную ветку. Список типов
/// задаёт вызывающий, потому что наборы границ у операций разные: mint требует
/// `Referenceable`, а destroy — только `KernelObjectIndex`. `$fallthrough` —
/// что вернуть, если тип зарегистрирован, но этой операцией не обслуживается.
macro_rules! by_cap_type {
    ($self:expr, $handle:expr, $typed:ident, $fallthrough:expr, $args:tt, $($t:ty),*) => {{
        let want = cap_handle_type($handle);
        $(
            if want == <$t as KernelObjectIndex>::OBJID {
                return $self.$typed::<$t> $args;
            }
        )*
        $fallthrough
    }};
}

/// Права из аргумента сискола: неизвестный бит — ошибка, а не молчаливое сужение.
pub(crate) fn rights_from_arg(bits: usize) -> Result<Rights, SysError> {
    if bits > u32::MAX as usize {
        return Err(SysError::BadArgument);
    }
    Rights::from_bits(bits as u32).ok_or(SysError::BadArgument)
}

/// Бейдж из аргумента: ноль означает «бейджа нет».
fn badge_from_arg(value: usize) -> Option<usize> {
    if value == abi::NO_BADGE {
        None
    } else {
        Some(value)
    }
}

/// Резолв одного хендла внутри УЖЕ взятого лока ячейки процесса.
///
/// Вынесено из метода, чтобы несколько капов одного сискола (например
/// `IRQ_BIND`: линия и хендл сна) резолвились под одним локом ячейки, а не
/// под двумя последовательными. Возвращает глобальный id объекта.
pub(crate) fn resolve_in_process<A: Arch, O>(
    p: &Process<A>,
    handle: usize,
    kind: CapKind,
    need: Rights,
) -> Result<usize, SysError>
where
    O: KernelObjectIndex + TypeRights,
{
    resolve_with_rights::<A, O>(p, handle, kind, need).map(|(object_id, _)| object_id)
}

/// То же, но возвращает и ФАКТИЧЕСКИЕ права капа.
///
/// Нужно `MEM_MAP`: запрошенные права обязаны быть поднабором прав капа
/// кадра, иначе ссылка, отчеканенная с одним `READ`, смогла бы отобразить
/// кадр на запись. Для владельческой записи это весь набор типа (`O::RIGHTS`),
/// для ссылки — сохранённое в ней сужение.
pub(crate) fn resolve_with_rights<A: Arch, O>(
    p: &Process<A>,
    handle: usize,
    kind: CapKind,
    need: Rights,
) -> Result<(usize, Rights), SysError>
where
    O: KernelObjectIndex + TypeRights,
{
    if cap_handle_type(handle) != O::OBJID {
        return Err(SysError::BadCapType {
            got: cap_handle_type(handle),
            want: O::OBJID,
        });
    }
    let id = CapId::<O>::new(cap_handle_index(handle));
    let found = match kind {
        CapKind::Owned => p.owned_cap::<O>(id).map(|d| (d.object_id(), O::RIGHTS)),
        CapKind::Ref => p.ref_cap::<O>(id).map(|r| (r.object_id(), r.rights())),
    };
    let Some((object_id, have)) = found else {
        return Err(SysError::Cap(CapError::NotFound));
    };
    if !have.contains(need) {
        return Err(SysError::Cap(CapError::RightsMismatch));
    }
    Ok((object_id, have))
}

impl<'a, A: Arch> Syscall<'a, A> {
    /// `CAP_MINT(src_handle, kind, rights_bits, badge) -> ref_handle`.
    ///
    /// Результат всегда рода REF: mint создаёт запись в таблице ссылок,
    /// даже когда источником была запись владения.
    pub fn cap_mint(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let handle = args[0];
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let rights = rights_from_arg(args[2])?;
        let badge = badge_from_arg(args[3]);
        if cap_handle_type(handle) >= OBJECT_TYPE_COUNT {
            return Err(SysError::BadCapHandle(handle));
        }
        by_cap_type!(
            self,
            handle,
            mint_typed,
            Err(SysError::Cap(CapError::InvalidType)),
            (ctx, handle, kind, rights, badge),
            IRQKObj,
            TaskKObj,
            MemoryPoolKObj,
            FrameRangeKObj,
            AddressSpaceKObj,
            SyncKObj,
            IOPortKObj,
            ChannelKObj,
            DeviceKObj,
            DmaMappingKObj,
            TcbKObj,
            TaskGroupKObj
        )
    }

    /// `CAP_MINT_INTO(target_as_handle, target_as_kind, src_handle, src_kind,
    /// rights_bits, badge)` (шаг 23, bootstrap-раздача) — чеканка ссылки
    /// в таблицу ДРУГОГО процесса.
    ///
    /// Полномочие — AS-кап приёмника с правом `CAPS` (модель CNode-капа
    /// seL4: держатель AS-капа может класть капы в таблицы процесса —
    /// так загрузчик раздаёт endpoint'ы и кольца ещё не исполняющимся
    /// детям). Источник — кап ВЫЗЫВАЮЩЕГО: owned — чеканка из владения
    /// (`grant_reference`), ref — из ссылки (источник обязан нести
    /// `TRANSFER` — как у межпроцессной передачи). Сужение монотонно
    /// (права ⊆ набор типа ⊆ права источника) — проверяют grant-пути
    /// `Process`. Результат — хендл в таблице ПРИЁМНИКА: вызывающий
    /// передаёт его цели собственным протоколом (`TASK_CTX_REGS` —
    /// ещё не запущенному ребёнку; живым — будущий кап-в-сообщении).
    ///
    /// Под серий-локом деривации: grant инкрементит счётчик источника,
    /// и окно «инкремент → вставка» против параллельного `CAP_REVOKE`
    /// закрывается тем же локом (план 3.3 — обязанность любого пути
    /// вставки чужой ссылки, см. док-блок модуля).
    pub fn cap_mint_into(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let target_kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let src_kind = CapKind::from_arg(args[3]).ok_or(SysError::BadArgument)?;
        let rights = rights_from_arg(args[4])?;
        let badge = badge_from_arg(args[5]);
        // Полномочие на приёмник и источник — под ОДНИМ локом ячейки
        // вызывателя (как MEM_MAP).
        let space_obj = self.procs.with_process_ref(ctx.proc, |p| {
            resolve_in_process::<A, AddressSpaceKObj>(p, args[0], target_kind, Rights::CAPS)
        })??;
        let target = self
            .spaces
            .owner_of(space_obj)
            .ok_or(SysError::BadCapHandle(args[0]))?;
        if target == ctx.proc {
            // Раздача самому себе — это обычный CAP_MINT.
            return Err(SysError::Process(ProcessError::SameProcess));
        }
        let handle = args[2];
        if cap_handle_type(handle) >= OBJECT_TYPE_COUNT {
            return Err(SysError::BadCapHandle(handle));
        }
        by_cap_type!(
            self,
            handle,
            mint_into_typed,
            Err(SysError::Cap(CapError::InvalidType)),
            (ctx, target, handle, src_kind, rights, badge),
            IRQKObj,
            TaskKObj,
            MemoryPoolKObj,
            FrameRangeKObj,
            AddressSpaceKObj,
            SyncKObj,
            IOPortKObj,
            ChannelKObj,
            DeviceKObj,
            DmaMappingKObj,
            TcbKObj,
            TaskGroupKObj
        )
    }

    /// `CAP_DESTROY(handle)` — закрыть ссылку. Последняя ссылка на канал
    /// с `IPC_CHANNEL_ORPHAN_CLOSE` закрывает его (см. `retire`).
    pub fn cap_destroy(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl crate::dispatch::ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let handle = args[0];
        if cap_handle_type(handle) >= OBJECT_TYPE_COUNT {
            return Err(SysError::BadCapHandle(handle));
        }
        by_cap_type!(
            self,
            handle,
            destroy_ref_typed,
            Err(SysError::BadCapHandle(handle)),
            (ctx, handle, queue),
            IRQKObj,
            TaskKObj,
            MemoryPoolKObj,
            FrameRangeKObj,
            AddressSpaceKObj,
            SyncKObj,
            IOPortKObj,
            ChannelKObj,
            DeviceKObj,
            DmaMappingKObj,
            TcbKObj,
            TaskGroupKObj
        )
    }

    /// `CAP_DESTROY_OWNED(handle)` — снять владение.
    pub fn cap_destroy_owned(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl crate::dispatch::ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let handle = args[0];
        if cap_handle_type(handle) >= OBJECT_TYPE_COUNT {
            return Err(SysError::BadCapHandle(handle));
        }
        // Правка 2026-12-08: канал и sync-объект — владелец снимает
        // владение = объект умирает для всех (ревокация): ссылки
        // гаснут, ждущие просыпаются, слот и очереди возвращаются.
        // Прежний отказ HasReferences оставлял канал жить вечно —
        // ни один клиент не мог закрыть свой канал ответа, пока сервер
        // держал на него ссылку.
        if cap_handle_type(handle) == ChannelKObj::OBJID {
            return self.revoke_typed::<ChannelKObj>(ctx, handle, queue).map(|_| 0);
        }
        if cap_handle_type(handle) == SyncKObj::OBJID {
            return self.revoke_typed::<SyncKObj>(ctx, handle, queue).map(|_| 0);
        }
        // За диапазоном кадров стоят физическая память и квота пула: его снятие
        // обязано вернуть и то и другое, поэтому ветка уходит в группу памяти.
        // Отдельного MEM_RELEASE нет именно поэтому — второй путь уничтожения
        // означал бы, что один из них память утечает.
        if cap_handle_type(handle) == FrameRangeKObj::OBJID {
            return self.mem_release_frame(ctx, handle);
        }
        // За TCB стоит запись программы в таблице TCB (шаг 20): снятие
        // владения гасит её — ветка уходит в task-группу
        // (`tcb_release`; созданные контексты НЕ убиваются — их
        // исполнение живёт реестром задач).
        if cap_handle_type(handle) == TcbKObj::OBJID {
            return self.tcb_release(ctx, handle);
        }
        // За капом группы стоит её запись в реестре групп (шаг 22):
        // снятие владения гасит запись — ветка уходит в группу задач
        // (`group_release`; оба пути уничтожения — TASK_GROUP_DESTROY и
        // этот — сходятся в ОДНОМ внутреннем release, расхождения
        // semantics исключены).
        if cap_handle_type(handle) == TaskGroupKObj::OBJID {
            return self.group_release(ctx, handle);
        }
        if cap_handle_type(handle) == MemoryPoolKObj::OBJID {
            return self.revoke_typed::<MemoryPoolKObj>(ctx, handle, queue).map(|_| 0);
        }
        by_cap_type!(
            self,
            handle,
            destroy_owned_typed,
            Err(SysError::BadCapHandle(handle)),
            (ctx, handle),
            IRQKObj,
            TaskKObj,
            MemoryPoolKObj,
            FrameRangeKObj,
            AddressSpaceKObj,
            SyncKObj,
            IOPortKObj,
            ChannelKObj,
            DeviceKObj,
            DmaMappingKObj,
            TcbKObj,
            TaskGroupKObj
        )
    }

    /// `CAP_RIGHTS(handle, kind) -> rights_bits`.
    pub fn cap_rights(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let handle = args[0];
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        if cap_handle_type(handle) >= OBJECT_TYPE_COUNT {
            return Err(SysError::BadCapHandle(handle));
        }
        by_cap_type!(
            self,
            handle,
            rights_typed,
            Err(SysError::BadCapHandle(handle)),
            (ctx, handle, kind),
            IRQKObj,
            TaskKObj,
            MemoryPoolKObj,
            FrameRangeKObj,
            AddressSpaceKObj,
            SyncKObj,
            IOPortKObj,
            ChannelKObj,
            DeviceKObj,
            DmaMappingKObj,
            TcbKObj,
            TaskGroupKObj
        )
    }

    /// `CAP_INFO(handle, kind, buf, len) -> скопировано_байт` (шаг 24) —
    /// инспектция капа: тип, права, бейдж, статус.
    ///
    /// Права НЕ требуются: вызывающий уже держит кап (тип他知道 и так);
    /// отладка и init-политика нуждаются в большем, чем CAP_RIGHTS.
    /// Буфер 4×u64 (little-endian):
    /// * `[0]` — тип объекта (старшие 16 бит хендла);
    /// * `[1]` — права (младшие 32) | род (бит 32: 0 owned / 1 ref);
    /// * `[2]` — бейдж (0 — бейджа нет);
    /// * `[3]` — статус: число держателей ссылки (owned); для TaskKObj
    ///   дополнительно код состояния задачи (SH_*) — биты 32..=36; для
    ///   FrameRangeKObj — число страниц отображаемого диапазона, биты 32+.
    /// `len == 0` — размер записи (32) — двухфазный запрос.
    pub fn cap_info(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let handle = args[0];
        let user_ptr = args[2];
        let len = args[3];
        if len == 0 {
            return Ok(crate::abi::INFO_BUF_BYTES);
        }
        let object_type = cap_handle_type(handle);
        if object_type >= OBJECT_TYPE_COUNT {
            return Err(SysError::BadCapHandle(handle));
        }
        let index = cap_handle_index(handle);
        // Слова 0..=2 + refcount — под локом ячейки вызывающего.
        let found: Option<[u64; crate::abi::INFO_BUF_WORDS]> =
            self.procs.with_process_ref(ctx.proc, |p| match kind {
                CapKind::Owned => p.owned_cap_raw(object_type, index).map(|(_object_id, refs)| {
                    let rights = system_types::kobject::type_rights_of(object_type)
                        .unwrap_or(Rights::empty());
                    [
                        object_type as u64,
                        rights.bits() as u64,
                        0,
                        refs as u64,
                    ]
                }),
                CapKind::Ref => p.ref_cap_raw(object_type, index).map(
                    |(rights, _object_id, badge)| {
                        [
                            object_type as u64,
                            rights.bits() as u64 | (1 << 32),
                            badge.unwrap_or(0) as u64,
                            1,
                        ]
                    },
                ),
            })?;
        let Some(mut words) = found else {
            return Err(SysError::Cap(CapError::NotFound));
        };
        // TaskKObj: состояние задачи — по реестру, ВНЕ лока ячейки
        // (порядок локов sleep.rs: реестр после ячейки, не вместе).
        // Object id — повторный чит ячейки (первый замкнут на словах 0..2).
        if object_type == system_types::kobject::TaskKObj::OBJID {
            let object_id = self.procs.with_process_ref(ctx.proc, |p| match kind {
                CapKind::Owned => p
                    .owned_cap_raw(object_type, index)
                    .map(|(oid, _)| oid),
                CapKind::Ref => p.ref_cap_raw(object_type, index).map(|(_, oid, _)| oid),
            })?;
            if let Some(oid) = object_id
                && let Some(tid) = crate::task::unpack_task_id(oid)
                && let Some(sh) = self.reg.shadow(tid)
            {
                words[3] |= (sh.state as u64) << 32;
            }
        }
        // FrameRangeKObj: статус несёт число страниц (биты 32+) — ровно
        // то, что отобразит MEM_MAP (для REF-среза — границы среза).
        // Получатель чужого кадра (кольца сессий, буферы wl_shm) обязан
        // знать настоящий размер ДО MEM_MAP: отображается весь диапазон,
        // и размер со слов протокола (слово пира) накрыл бы соседние окна.
        if object_type == FrameRangeKObj::OBJID {
            let (_, _, pages, _, _) = self.frame_range(ctx, handle, kind, Rights::empty())?;
            words[3] |= (pages as u64) << 32;
            // The owner's view (2026-12-09): word 2 — how many live user
            // mappings the range has anywhere. With the reference count
            // (word 3, low half) the owner knows when nobody can still
            // touch the pages: refs == 1 (itself) and no mapping — a
            // cache may then release the range without tearing text out
            // of a running process (srv-fs's window eviction). The owner
            // learns only a count of its own object's uses.
            if kind == CapKind::Owned {
                let object_id = self
                    .procs
                    .with_process_ref(ctx.proc, |p| p.owned_cap_raw(object_type, index).map(|(oid, _)| oid))?;
                if let Some(oid) = object_id {
                    words[2] = self.unmap.site_count(oid) as u64;
                }
            }
        }
        let copy = len.min(crate::abi::INFO_BUF_BYTES);
        let usercopy = self.usercopy.ok_or(SysError::Unavailable)?;
        // PLAN 5.4: буфер в резерве — закоммитить ДО лока ячейки.
        self.commit_user(ctx.proc, user_ptr, copy, true);
        self.procs.with_process(ctx.proc, |p| {
            let slice = UserSlice::<UserWrite>::validate(p.vm(), user_ptr, copy)
                .map_err(SysError::Map)?;
            let mut bytes = Vec::with_capacity(crate::abi::INFO_BUF_BYTES);
            for w in words {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            slice.copy_out(usercopy, &bytes).map_err(SysError::Map)?;
            Ok::<usize, SysError>(copy)
        })?
    }

    /// `CAP_SAME(h1, k1, h2, k2) -> 1 | 0` (2026-12-07) — называют ли два
    /// капа вызывающего ОДИН объект ядра (discrim KeyKOS/EROS).
    ///
    /// Права не требуются: оба капа уже в таблице вызывающего, ответ — один
    /// бит о его собственных хендлах; object id наружу не выходит (в отличие
    /// от koid Zircon). Сравнивается тождество объекта, а не окно: срез
    /// FrameRange (`MEM_SLICE`) и сам диапазон — один объект; бейдж и права
    /// не участвуют (их читает `CAP_INFO`).
    ///
    /// Зачем: сервер, получивший кап от недоверенного пира, проверяет, что
    /// это ссылка на ЕГО объект (билет наблюдения `srv-exec`, DRIVER-MODEL
    /// §4.1) — подделка «свой канал с тем же бейджем» отличима только так.
    pub fn cap_same(&self, ctx: &SyscallCtx<'a>, args: &[usize; 6]) -> Result<usize, SysError> {
        let k1 = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let k2 = CapKind::from_arg(args[3]).ok_or(SysError::BadArgument)?;
        let (h1, h2) = (args[0], args[2]);
        for h in [h1, h2] {
            if cap_handle_type(h) >= OBJECT_TYPE_COUNT {
                return Err(SysError::BadCapHandle(h));
            }
        }
        let (a, b) = self.procs.with_process_ref(ctx.proc, |p| {
            let ident = |h: usize, k: CapKind| -> Option<(usize, usize)> {
                let (t, i) = (cap_handle_type(h), cap_handle_index(h));
                let oid = match k {
                    CapKind::Owned => p.owned_cap_raw(t, i).map(|(oid, _)| oid),
                    CapKind::Ref => p.ref_cap_raw(t, i).map(|(_, oid, _)| oid),
                }?;
                Some((t, oid))
            };
            (ident(h1, k1), ident(h2, k2))
        })?;
        match (a, b) {
            (Some(a), Some(b)) => Ok(usize::from(a == b)),
            _ => Err(SysError::Cap(CapError::NotFound)),
        }
    }

    /// `CAP_REVOKE(owned_handle)` (v3/п.20) — отозвать владение и погасить
    /// ВСЕ ссылки на объект во всех процессах.
    ///
    /// Revoke БЕЗ дерева деривации (CDT исключён из модели — решение
    /// 2026-12-01, план 3.3): при глубине делегации ≤ 2 «дерево» — звезда
    /// «init → держатели», глобальный sweep по object_id покрывает её
    /// целиком. Порядок: под OBJECT_LOCKS — изъять владельческую
    /// запись (новые mint падают — источника нет) и sweep ссылок; ЗАТЕМ,
    /// после отпускания лока, — для `FrameRangeKObj` sweep производных
    /// отображений из ЖИВЫХ vspace (шаг 14: unmap-реестр) и возврат
    /// ресурса (кадры в пул, как у `CAP_DESTROY_OWNED`; seed-диапазоны —
    /// immortal, это успех).
    ///
    /// Отображения держателей вырываются ДО возврата кадров пулу — иначе
    /// pooled-кадры оставались бы замаплены в живых процессах. Держатель,
    /// обратившийся к снятой странице, получает фолт (семантика отзыва,
    /// seL4: фолт-контракт п.6 гасит задачу-жертву).
    ///
    /// Правка 2026-12-07: барьеро-ждущие фазы (2.5/3) вынесены за
    /// отпирание серий-лока — под локом нельзя ждать TLB-барьер (тело
    /// сисколла с IF=0, ждущий лок ядро не отвечает на IPI — барьер
    /// выходил по бюджету ~0,5 с). Окна не возникает: запись владельца
    /// изъята под локом, источник мёртв для каждого последующего
    /// map/mint.
    ///
    /// Оставшиеся границы (документированы, план 3.3):
    /// * TLB-инвалидация sweep'а — локальная для текущего ядра
    ///   (контракт `VirtualMemory::flush`); межпроцессорный shootdown по
    ///   маске CPU (механика wake_ipi в арсенале) — за runtime-полигоном;
    /// * атомарность против параллельного mint/map закрыта тем же
    ///   серий-локом OBJECT_LOCKS (seL4-идея: операции деривации под
    ///   одним локом).
    pub fn cap_revoke(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        queue: &mut impl crate::dispatch::ReadyQueueOps,
    ) -> Result<usize, SysError> {
        let handle = args[0];
        if cap_handle_type(handle) >= OBJECT_TYPE_COUNT {
            return Err(SysError::BadCapHandle(handle));
        }
        by_cap_type!(
            self,
            handle,
            revoke_typed,
            Err(SysError::BadCapHandle(handle)),
            (ctx, handle, queue),
            IRQKObj,
            TaskKObj,
            MemoryPoolKObj,
            FrameRangeKObj,
            AddressSpaceKObj,
            SyncKObj,
            IOPortKObj,
            ChannelKObj,
            DeviceKObj,
            DmaMappingKObj,
            TcbKObj,
            TaskGroupKObj
        )
    }

    // ---------- Пер-типовые ветки ----------
    //
    // Тип в хендле уже сверен с `O::OBJID` макросом `by_cap_type`, поэтому
    // индекс распаковывается напрямую без повторной проверки.

    fn mint_typed<O>(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        kind: CapKind,
        rights: Rights,
        badge: Option<usize>,
    ) -> Result<usize, SysError>
    where
        O: KernelObjectIndex + Referenceable + TypeRights,
    {
        let src = CapId::<O>::new(cap_handle_index(handle));
        match kind {
            CapKind::Owned => {
                let new = self
                    .procs
                    .with_process(ctx.proc, |p| p.mint_reference::<O>(src, rights, badge))??;
                Ok(new.handle())
            }
            CapKind::Ref => self.mint_from_ref::<O>(ctx, src, rights, badge),
        }
    }

    /// Типизированная чеканка в чужую таблицу (`CAP_MINT_INTO`, шаг 23):
    /// обе ячейки — под одним `with_two_processes` (локи по возрастанию
    /// слота, как у всех grant-путей); источник — у вызывателя, приёмник —
    /// `target`. Сужение и право TRANSFER (для ref-источника) проверяют
    /// `Process::grant_reference`/`grant_from_reference` с полным откатом.
    fn mint_into_typed<O>(
        &self,
        ctx: &SyscallCtx<'a>,
        target: ProcessId,
        handle: usize,
        kind: CapKind,
        rights: Rights,
        badge: Option<usize>,
    ) -> Result<usize, SysError>
    where
        O: KernelObjectIndex + Referenceable + TypeRights,
    {
        let src = CapId::<O>::new(cap_handle_index(handle));
        // The source object's lock: "increment → insert" against revoke.
        let peeked = self
            .procs
            .with_process_ref(ctx.proc, |p| resolve_with_rights::<A, O>(p, handle, kind, Rights::empty()))??
            .0;
        let _object = OBJECT_LOCKS.lock(peeked);
        if kind == CapKind::Ref {
            let (reference, local) = self.procs.with_process(ctx.proc, |p| {
                resolve_with_rights::<A, O>(p, handle, kind, Rights::TRANSFER.union(rights))?;
                let source = *p
                    .ref_cap::<O>(src)
                    .ok_or(SysError::Cap(CapError::NotFound))?;
                if source.object_id() != peeked {
                    // The handle's slot was reused meanwhile.
                    return Err(SysError::Cap(CapError::NotFound));
                }
                let local = p.increment_owned_reference::<O>(source.object_id());
                Ok::<_, SysError>((source.derive(rights, badge), local))
            })??;
            let object_id = reference.object_id();
            if !local && !self.procs.increment_source_except::<O>(object_id, ctx.proc) {
                return Err(SysError::Cap(CapError::NotFound));
            }
            let result = self.procs.with_two_processes(ctx.proc, target, |from, to| {
                // The handle must still name the object incremented above
                // (its slot may have been reused in between).
                if resolve_with_rights::<A, O>(from, handle, kind, Rights::TRANSFER.union(rights))?
                    .0
                    != object_id
                {
                    return Err(SysError::Cap(CapError::NotFound));
                }
                to.insert_reference_value::<O>(reference)
                    .map(|id| id.handle())
                    .map_err(SysError::Cap)
            });
            return match result {
                Ok(Ok(handle)) => Ok(handle),
                Ok(Err(error)) => {
                    self.procs.decrement_source::<O>(object_id);
                    Err(error)
                }
                Err(error) => {
                    self.procs.decrement_source::<O>(object_id);
                    Err(error.into())
                }
            };
        }

        let new = self
            .procs
            .with_two_processes(ctx.proc, target, |from, to| {
                if from.owned_cap::<O>(src).map(|d| d.object_id()) != Some(peeked) {
                    return Err(CapError::NotFound);
                }
                Process::grant_reference::<O>(src, from, to, rights, badge)
            })??;
        Ok(new.handle())
    }

    /// Mint из ссылки, когда владельческая запись живёт в другом процессе.
    ///
    /// Три фазы, потому что глобальный инкремент — это скан по всем процессам,
    /// а свою ячейку на время скана удерживать нельзя. Откат обязателен: без
    /// него фаза 2 оставила бы счётчик владельца завышенным навсегда.
    fn mint_from_ref<O>(
        &self,
        ctx: &SyscallCtx<'a>,
        src: CapId<O>,
        rights: Rights,
        badge: Option<usize>,
    ) -> Result<usize, SysError>
    where
        O: KernelObjectIndex + Referenceable + TypeRights,
    {
        /// Исход первой фазы: унесли хендл, нужен чужой владелец, или отказ.
        enum Phase1<O: KernelObjectIndex> {
            Minted(CapId<O>),
            Foreign(usize),
            Failed(SysError),
        }

        // Фаза 1: проверить источник и попытаться отчеканить внутри своего
        // процесса (владельческая запись может жить и здесь).
        let phase1 = self.procs.with_process(ctx.proc, |p| {
            let Some(r) = p.ref_cap::<O>(src) else {
                return Phase1::Failed(SysError::Cap(CapError::NotFound));
            };
            // `mint_foreign_reference` требует, чтобы сужение проверил
            // вызывающий; заодно это отсекает ссылку без права MINT.
            if !r.rights().contains(Rights::MINT) || !r.rights().contains(rights) {
                return Phase1::Failed(SysError::Cap(CapError::RightsMismatch));
            }
            let object_id = r.object_id();
            match p.mint_from_reference::<O>(src, rights, badge) {
                Ok(id) => Phase1::Minted(id),
                // NotFound: записи владельца в этом процессе нет.
                Err(CapError::NotFound) => Phase1::Foreign(object_id),
                Err(e) => Phase1::Failed(SysError::Cap(e)),
            }
        })?;

        match phase1 {
            Phase1::Minted(id) => Ok(id.handle()),
            Phase1::Failed(e) => Err(e),
            Phase1::Foreign(object_id) => {
                // Фазы 2–3 — под серий-локом деривации: revoke (те же три
                // фазы под тем же локом) не может врезаться между инкрементом
                // источника и вставкой ссылки — окно «довставки после sweep»
                // закрыто (план 3.3, шаг 9).
                let _object = OBJECT_LOCKS.lock(object_id);
                // Фаза 2: глобальный инкремент без удержания лока ячейки.
                if !self
                    .procs
                    .increment_source_except::<O>(object_id, ctx.proc)
                {
                    return Err(SysError::Cap(CapError::NotFound));
                }
                // Фаза 3: перепроверить источник (между фазами ссылку могли
                // уничтожить) и вставить ссылку на чужого владельца.
                let inserted = self.procs.with_process(ctx.proc, |p| {
                    insert_derived_if_same::<A, O>(p, src, object_id, rights, badge)
                });
                match inserted {
                    Ok(Ok(id)) => Ok(id.handle()),
                    Ok(Err(e)) => {
                        self.procs.decrement_source::<O>(object_id);
                        Err(SysError::Cap(e))
                    }
                    Err(e) => {
                        self.procs.decrement_source::<O>(object_id);
                        Err(SysError::Process(e))
                    }
                }
            }
        }
    }

    fn destroy_ref_typed<O>(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        queue: &mut impl crate::dispatch::ReadyQueueOps,
    ) -> Result<usize, SysError>
    where
        O: KernelObjectIndex,
    {
        let id = CapId::<O>::new(cap_handle_index(handle));
        let object_id = self
            .procs
            .with_process_ref(ctx.proc, |p| p.ref_cap::<O>(id).map(|r| r.object_id()))?
            .ok_or(SysError::Cap(CapError::NotFound))?;
        // Both halves under the object's lock: a revoke finds the reference
        // in the table or not at all. No owner's record left to count down
        // means the owner just died and its sweep is still to come.
        let left = {
            let _object = OBJECT_LOCKS.lock(object_id);
            self.procs
                .with_process(ctx.proc, |p| p.take_reference::<O>(id))?
                .ok_or(SysError::Cap(CapError::NotFound))?;
            self.procs.release_source::<O>(object_id)
        };
        if left == Some(1) {
            crate::retire::close_if_orphaned(self.reg, self.nt, self.channels, object_id, ctx.cpu, queue);
        }
        Ok(0)
    }

    /// Puts a reference that was out of every table (carried by a message,
    /// or by a send that was refused) into one: `insert`, under the object's
    /// lock and with the owner's record alive. A revoke sweeps the tables
    /// under the same lock and does not see what is out of them. `None` —
    /// the owner is gone, and the reference with it.
    pub(crate) fn readmit_ref<R>(
        &self,
        object_type: usize,
        object_id: usize,
        insert: impl FnOnce() -> R,
    ) -> Option<R> {
        let _object = OBJECT_LOCKS.lock(object_id);
        self.procs.owned_record_alive(object_type, object_id).then(insert)
    }

    fn destroy_owned_typed<O>(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
    ) -> Result<usize, SysError>
    where
        O: KernelObjectIndex,
    {
        let id = CapId::<O>::new(cap_handle_index(handle));
        // `remove_owned_capability` сам возвращает запись на место при
        // `HasReferences`, поэтому откат здесь не нужен.
        // `FrameRangeKObj` сюда не попадает: его перехватывает
        // `cap_destroy_owned` и уводит в `mem_release_frame`, потому что за
        // диапазоном стоят физическая память и квота пула.
        let removed = self
            .procs
            .with_process(ctx.proc, |p| p.remove_owned_capability::<O>(id))??;
        if O::OBJID == DmaMappingKObj::OBJID
            && let Some(dma) = self.dma.as_ref()
        {
            self.dma_unmap_record(dma, removed.object_id());
        }
        if O::OBJID == IRQKObj::OBJID {
            self.retire_irq_object(removed.object_id());
        }
        if O::OBJID == AddressSpaceKObj::OBJID {
            self.retire_idle_space(ctx, removed.object_id());
        }
        Ok(0)
    }

    fn retire_idle_space(&self, ctx: &SyscallCtx<'a>, object_id: usize) {
        let Some(teardown) = self.process_teardown else { return };
        let Some(pid) = self.spaces.owner_of(object_id) else { return };
        if pid != ctx.proc
            && let Ok(Some(process)) = self.procs.destroy_unstarted(pid)
        {
            teardown(self, pid, process, ctx.cpu);
        }
    }

    fn rights_typed<O>(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        kind: CapKind,
    ) -> Result<usize, SysError>
    where
        O: KernelObjectIndex + TypeRights,
    {
        let id = CapId::<O>::new(cap_handle_index(handle));
        let found = self.procs.with_process_ref(ctx.proc, |p| match kind {
            // Владельческий кап несёт весь набор прав типа — политика per-type.
            CapKind::Owned => p.owned_cap::<O>(id).map(|_| O::RIGHTS),
            CapKind::Ref => p.ref_cap::<O>(id).map(|r| r.rights()),
        })?;
        match found {
            Some(rights) => Ok(rights.bits() as usize),
            None => Err(SysError::Cap(CapError::NotFound)),
        }
    }

    /// Пер-типовая ветка revoke (п.20): изъять владение — глобальный sweep
    /// ссылок — sweep производных отображений (FrameRange) — вернуть
    /// ресурс (для FrameRange — в пул, как destroy_owned).
    ///
    /// Результат — число погашенных ссылок. Фазы 1–2 идут под
    /// OBJECT_LOCKS: параллельный межпроцессный mint сериализован с
    /// отзывом — довставить ссылку после sweep он не может (его фазы 2–3
    /// под тем же локом, а инкремент при отсутствии источника падает).
    ///
    /// Правка 2026-12-07 (барьер вне лока деривации): фаза 2.5 (sweep
    /// производных отображений) и фаза 3 (возврат ресурса) вынесены ЗА
    /// отпирание серий-лока. Обе ждут TLB-барьер (`unmap_sites` —
    /// shootdown снятых отображений; `frames.release` — возврат
    /// псевдонима WB в прямом отображении, `DirectMap::retype` ждёт
    /// барьер на всех ядрах), а тело сисколла исполняется с IF=0
    /// (SFMASK гасит IF на входе в syscall): ядро, спинящее на
    /// `OBJECT_LOCKS` в чужом MEM_MAP/MINT, не ответило бы на
    /// shootdown-IPI, и барьер выходил бы по бюджету (~0,5 с) без него.
    /// Окна при этом нет: владельческая запись изъята фазой 1 ПОД локом,
    /// поэтому параллельный MEM_MAP между отпиранием и release видит
    /// диапазон без владельца/записей и падает — вырванные адреса не
    /// вернутся. Порядок для остальных типов (канал: revoke с дренажом)
    /// не менялся: их фазы барьеров не ждут.
    fn revoke_typed<O>(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        queue: &mut impl crate::dispatch::ReadyQueueOps,
    ) -> Result<usize, SysError>
    where
        O: KernelObjectIndex,
    {
        let id = CapId::<O>::new(cap_handle_index(handle));
        // Непустую группу отозвать нельзя: release откажет, а изъятый
        // раньше кап оставил бы группу без владельца (аудит 2026-12-19).
        // Проверка до фазы 1; гонку с новым членом закрывает возврат
        // капа при отказе release ниже.
        if O::OBJID == TaskGroupKObj::OBJID
            && let Some(groups) = self.groups
        {
            let obj = self
                .procs
                .with_process_ref(ctx.proc, |p| p.owned_cap::<O>(id).map(|d| d.object_id()))?
                .ok_or(SysError::Cap(CapError::NotFound))?;
            if let Some(rec) = groups.record_of(obj)
                && (rec.usage[TG_QUOTA_PROCS] > 0 || rec.usage[TG_QUOTA_GROUPS] > 0)
            {
                return Err(SysError::TaskGroup(TaskGroupError::NotEmpty));
            }
        }
        // Сериал деривации: чужой mint и отзыв не перемежаются. Держится
        // ТОЛЬКО на фазах 1–2 (барьеров нет); фазы 2.5/3 — после drop.
        let (object_id, revoked, taken) = {
            // Фаза 1: изъять владельческую запись БЕЗ HasReferences-проверки —
            // смысл revoke именно в отзыве при живых ссылках. Under the
            // object's lock, with the cap still naming that object.
            let (_object, object_id, taken) =
                self.with_owned_locked::<O, _>(ctx.proc, id, |p| {
                    let taken = if O::OBJID == TaskGroupKObj::OBJID {
                        p.take_owned_pending::<O>(id)
                    } else {
                        p.take_owned_capability::<O>(id)
                    };
                    // Живая DMA-мапа держит кадр: revoke отказывает, как
                    // destroy, пока мапа не снята (DMA_UNMAP или её кап).
                    if O::OBJID == FrameRangeKObj::OBJID
                        && taken.as_ref().is_some_and(|t| {
                            self.dma.as_ref().is_some_and(|d| d.mappings.maps_frame(t.object_id()))
                        })
                    {
                        p.restore_owned_capability::<O>(id, taken.unwrap());
                        return Err(SysError::Cap(CapError::HasReferences));
                    }
                    Ok(taken)
                })?;
            let taken = taken?;
            // Фаза 2: глобальное гашение ссылок во всех процессах (включая
            // вызывающего — init мог наминтить ссылок и себе).
            let revoked = self.procs.remove_refs_everywhere(O::OBJID, object_id);
            (object_id, revoked, taken)
        };
        // Фаза 2.5 (шаг 14): производные отображения диапазона — из ЖИВЫХ
        // vspace ДО возврата кадров пулу. Для прочих типов O sweep не
        // нужен: отображения материализуются только капами FrameRange.
        // Фаза 2.5 (шаг 15): канал — close с дренажом и drain-wake обеих
        // сторон: ждущие просыпаются, рестарт даёт им `Closed`.
        // Фаза 3: вернуть ресурс. FrameRange — в пул с квотой; seed-диапазоны
        // (MMIO/сегменты) — immortal, для вызывающего это успех.
        if O::OBJID == FrameRangeKObj::OBJID {
            // Шаг 22: число страниц — ДО возврата кадров (запись реестра
            // умирает вместе с release); возврат — группе владельца капа
            // (вызывающего), как в `mem_release_frame`.
            let pages = self.frames.range_info(object_id).map(|(_, p, _)| p as u64);
            // Sweep производных отображений: захват записей реестра + фазы
            // вырывания и возврата кадров — ВНЕ серий-лока (барьер).
            // Неподтверждённый барьер — кадры в карантин (`release_swept`).
            // `MAP_PIN` (2026-12-09): pinned mappings outlive the revoke —
            // a server reading a client's ring must not fault because the
            // client took it back. The range is then an orphan, released
            // and refunded with its last pinned mapping.
            let orphan = self.orphan_of(ctx, object_id, pages);
            let sweep = self.unmap.sweep(object_id, system_types::unmap::Keep::Pinned, orphan);
            let (_unmapped, fence) = self.unmap_sites(object_id, &sweep.torn);
            if !sweep.orphaned {
                self.release_swept(object_id, fence).map_err(SysError::Frame)?;
                if let Some(pages) = pages {
                    self.group_refund_of_proc(ctx.proc, TG_QUOTA_MEM, pages);
                }
            }
        }
        if O::OBJID == DmaMappingKObj::OBJID
            && let Some(dma) = self.dma.as_ref()
        {
            self.dma_unmap_record(dma, object_id);
        }
        if O::OBJID == IRQKObj::OBJID {
            self.retire_irq_object(object_id);
        }
        if O::OBJID == AddressSpaceKObj::OBJID {
            self.retire_idle_space(ctx, object_id);
        }
        if O::OBJID == ChannelKObj::OBJID {
            let _drained = self.revoke_channel(object_id, ctx, queue)?;
        }
        // Правка 2026-12-08: очередь sync-объекта возвращается в таблицу
        // (ждущие разбужены — рестарт не найдёт капа; поколение гасит
        // копии id в привязках IRQ/EXIT_BIND).
        if O::OBJID == SyncKObj::OBJID
            && let Some(qid) = task_manager::notification::NotificationTable::<A>::qid_from_sync_cap(object_id)
            && crate::retire::drain_and_free_queue(self.nt, self.reg, qid, ctx.cpu, queue)
        {
            self.group_refund_of_proc(ctx.proc, system_types::task_group::TG_QUOTA_CHANNELS, 1);
        }
        // Шаг 20: ревокация TCB гасит запись программы (ссылки уже
        // погашены фазой 2). Созданные контексты НЕ убиваются: их
        // исполнение — записи реестра задач (см. `system_types::tcb`).
        if O::OBJID == TcbKObj::OBJID {
            self.release_tcb_record(object_id);
        }
        // Шаг 22: ревокация группы гасит её запись (ссылки уже погашены
        // фазой 2) — симметрично TCB. Заряд GROUPS родителю возвращает
        // сам release таблицы; не-пустая группа не могло быть отозвана
        // капом — её члены живы (см. инвариант живучести в доке таблицы).
        if O::OBJID == TaskGroupKObj::OBJID
            && let Some(groups) = self.groups
        {
            // Член появился между предпроверкой и release либо нет
            // памяти под остаток зарядов: вернуть кап — группа не должна
            // остаться без владельца.
            if let Err(e @ (TaskGroupError::NotEmpty | TaskGroupError::OutOfMemory)) =
                groups.release(object_id)
            {
                // Phase 2 took every reference: the owner is the only one
                // left, whatever the count was before.
                if taken.is_some() {
                    let _ = self.procs.with_process(ctx.proc, |p| {
                        p.restore_owned_capability::<O>(id, CapabilityData::new(object_id));
                    });
                }
                return Err(SysError::TaskGroup(e));
            }
        }
        if O::OBJID == TaskGroupKObj::OBJID {
            let _ = self.procs.with_process(ctx.proc, |p| p.finish_owned_pending(id));
        }
        if O::OBJID == MemoryPoolKObj::OBJID {
            self.pools.destroy(object_id);
        }
        Ok(revoked)
    }

    /// Ревокация канала (шаг 15, модель nipc `revoke_channel`): close +
    /// дренаж очереди (сообщения уничтожаются) + drain-wake обеих сторон.
    /// Слот реестра каналов снимается — ревокация финальна.
    ///
    /// Вызывается из `revoke_typed` (фаза 2.5) ПОСЛЕ отпускания
    /// серий-лока деривации (правка 2026-12-07: барьеро-ждущие фазы —
    /// вне лока; сам канал барьеров не ждёт, порядок фаз сохранён).
    /// `CAP_DESTROY_OWNED` на кап канала сюда НЕ идёт: снимать владение
    /// при живых ссылках нельзя (HasReferences), а без ссылок канал
    /// остаётся жив держателям — разрывают канал только ревокацией.
    fn revoke_channel(
        &self,
        object_id: usize,
        ctx: &SyscallCtx<'a>,
        queue: &mut impl crate::dispatch::ReadyQueueOps,
    ) -> Result<usize, SysError> {
        // Правка 2026-12-08: разбор — общий путь (`crate::retire`):
        // close + пробуждение, дренаж со списанием капов, снятие слота
        // (поколение гасит id), освобождение очередей. Повтор (второй
        // путь смерти успел первым) — пустой успех, квота уже вернулась.
        match crate::retire::retire_channel(
            self.procs, self.reg, self.nt, self.channels, object_id, ctx.cpu, queue,
        ) {
            Ok(retired) => {
                // Шаг 22: запись реестра каналов снята — квота группы
                // владельца капа (вызывающего) возвращается.
                self.group_refund_of_proc(ctx.proc, system_types::task_group::TG_QUOTA_CHANNELS, 1);
                Ok(retired.drained)
            }
            Err(_) => Ok(0),
        }
    }

    /// Runs `f` under `proc`'s cell with `id` (an owned cap) still
    /// naming the object whose lock is held; returns the guard, the
    /// object id and `f`'s result. The id is peeked first, then locked
    /// and re-checked: a slot reused in between starts over, so the
    /// operation never runs under the wrong object's lock.
    pub(crate) fn with_owned_locked<O, R>(
        &self,
        proc: ProcessId,
        id: CapId<O>,
        f: impl FnOnce(&mut Process<A>) -> R,
    ) -> Result<(system_types::objlock::ObjectGuard<'static>, usize, R), SysError>
    where
        O: KernelObjectIndex,
    {
        let mut f = Some(f);
        loop {
            let peeked = self
                .procs
                .with_process_ref(proc, |p| p.owned_cap::<O>(id).map(|d| d.object_id()))?
                .ok_or(SysError::Cap(CapError::NotFound))?;
            let guard = OBJECT_LOCKS.lock(peeked);
            let done = self.procs.with_process(proc, |p| {
                match p.owned_cap::<O>(id).map(|d| d.object_id()) {
                    Some(now) if now == peeked => Ok(f.take().map(|f| f(p))),
                    Some(_) => Ok(None),
                    None => Err(SysError::Cap(CapError::NotFound)),
                }
            })??;
            if let Some(r) = done {
                return Ok((guard, peeked, r));
            }
        }
    }

    /// Резолв хендла в глобальный id объекта под локом ОДНОЙ ячейки.
    ///
    /// `need` проверяется как подмножество имеющихся прав. Лок ячейки
    /// освобождается до возврата: результат — число, а не заимствование.
    pub(crate) fn resolve_cap_object<O>(
        &self,
        ctx: &SyscallCtx<'a>,
        handle: usize,
        kind: CapKind,
        need: Rights,
    ) -> Result<usize, SysError>
    where
        O: KernelObjectIndex + TypeRights,
    {
        self.procs
            .with_process_ref(ctx.proc, |p| {
                resolve_in_process::<A, O>(p, handle, kind, need)
            })?
    }
}

/// Phase 3 of a cross-process mint from a reference: re-check the
/// source under the caller's cell lock and insert the derived reference.
///
/// The handle must still name the object phase 2 incremented: between
/// the phases the reference may be destroyed and its table slot reused
/// for another object of the same type. Inserting a reference to that
/// other object would leave the first owner's count one too high (and
/// the second one's one too low) — so a changed object is `NotFound`,
/// and the caller rolls back its increment.
fn insert_derived_if_same<A: Arch, O>(
    p: &mut Process<A>,
    src: CapId<O>,
    object_id: usize,
    rights: Rights,
    badge: Option<usize>,
) -> Result<CapId<O>, CapError>
where
    O: KernelObjectIndex + Referenceable + TypeRights,
{
    let Some(r) = p.ref_cap::<O>(src) else {
        return Err(CapError::NotFound);
    };
    if r.object_id() != object_id {
        return Err(CapError::NotFound);
    }
    if !r.rights().contains(Rights::MINT) || !r.rights().contains(rights) {
        return Err(CapError::RightsMismatch);
    }
    let derived = r.derive(rights, badge);
    p.insert_reference_value::<O>(derived)
}

// ---------- Ревокация по смерти владельца (kill-каскад, шаг 12) ----------

/// Смерть владельца — погасить чужие REF-капы на его объект (план §3.3,
/// «revoke-by-destruction»: REF-капы на AS умирающего владельца больше
/// не «инертны» — они снимаются sweep'ом, как при `CAP_REVOKE`).
///
/// Вызывает kill-каскад ядра (`impl/kernel/src/kill.rs`) для каждого
/// owned-AS умершего процесса ПОСЛЕ `ProcessTable::destroy`: владельческой
/// записи уже нет, и sweep под серий-локом деривации закрывает окно
/// «mint в полёте» — параллельный mint из чужой ссылки идёт фазами 2–3
/// под тем же локом, а его фаза-2 инкремент источника бьётся об уже
/// изъятую запись. Сама функция сисколл-контекста не требует: реестр
/// процессов ей передаёт вызывающий.
///
/// Возвращает число погашенных ссылок. Ресурс при этом НЕ
/// возвращается — за возврат отвечает типизированный teardown
/// kill-пути (AS — `Process::teardown_vm`, PT-кадры пулу).
///
/// Границы (план §3.3, честно):
/// * отображения, замапленные чужим процессом по погашенному REF-капу
///   на AS, этим sweep'ом не снимаются — их гасит teardown самого AS:
///   юзерская половина корня уходит в ноль (`X86Vm::teardown`), так что
///   доступ умирает вместе с таблицами владельца (записи unmap-реестра
///   этого AS роняет `forget_space` kill-пути, шаг 14);
/// * kill-sweep остаётся только для `AddressSpaceKObj` (решение
///   пользователя, шаг 14): REF-капы прочих типов у умершего владельца
///   (FrameRange/Sync/IRQ/...) инертны. Отзыв живому процессу работает
///   при этом для ВСЕХ типов через `CAP_REVOKE`: FrameRange-производные
///   снимаются sweep'ом unmap-реестра (фаза 2.5), а держатели REF-капов
///   теряют хендлы фазой 2.
pub fn revoke_refs_of_dead_owner<A: Arch>(
    procs: &system_types::process_table::ProcessTable<A>,
    object_type: usize,
    object_id: usize,
) -> usize {
    let _object = OBJECT_LOCKS.lock(object_id);
    procs.remove_refs_everywhere(object_type, object_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{err, ok, setup, Ctx, MockArch};
    use crate::syserr::code;
    use system_types::task::ProcessId;

    const OBJ: usize = 0x6000;

    #[test]
    fn a_foreign_holder_forwards_a_slice_without_expanding_its_range() {
        use crate::dispatch::SyscallFlow;
        use crate::mock::{MockVm, frame};
        use system_types::traits::vm::PhysicalAddress;
        let c = setup();
        let object = c
            .env
            .frames
            .seed(PhysicalAddress::new(0x8000_0000), 4)
            .unwrap();
        let root = seed_frame_cap(&c, object);
        let slice = ok(
            &c,
            abi::SYS_MEM_SLICE,
            [root, abi::CAP_KIND_OWNED, 0x8000_1000, 4096, 0, 0],
        );
        let (vm1, _) = MockVm::new(0);
        let (vm2, state2) = MockVm::new(0);
        let first = c.env.procs.create(Process::with_vm(vm1)).unwrap();
        let second = c.env.procs.create(Process::with_vm(vm2)).unwrap();
        let first_space = c.env.register_aspace(first);
        let second_space = c.env.register_aspace(second);
        let first_as = seed_as_cap(&c, first_space);
        let conveyed = ok(
            &c,
            abi::SYS_CAP_MINT_INTO,
            [
                first_as,
                abi::CAP_KIND_OWNED,
                slice,
                abi::CAP_KIND_REF,
                FrameRangeKObj::RIGHTS.bits() as usize,
                0,
            ],
        );
        let target = c
            .env
            .procs
            .with_process(first, |p| {
                p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(second_space))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        let sc = c.env.syscall();
        let mut request = frame(
            abi::SYS_CAP_MINT_INTO,
            [
                target,
                abi::CAP_KIND_OWNED,
                conveyed,
                abi::CAP_KIND_REF,
                Rights::READ.union(Rights::MAP).bits() as usize,
                0,
            ],
        );
        assert_eq!(
            sc.dispatch(
                &c.env.ctx(c.task, first),
                &mut request,
                &mut c.env.queue.lock()
            ),
            SyscallFlow::Returned
        );
        let forwarded = request.result;
        assert!(crate::syserr::decode_error(forwarded).is_none());
        let own_as = c
            .env
            .procs
            .with_process(second, |p| {
                p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(second_space))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        let mut map = frame(
            abi::SYS_MEM_MAP,
            [
                forwarded,
                abi::CAP_KIND_REF,
                own_as,
                abi::CAP_KIND_OWNED,
                UVA,
                Rights::READ.bits() as usize,
            ],
        );
        sc.dispatch(
            &c.env.ctx(c.task, second),
            &mut map,
            &mut c.env.queue.lock(),
        );
        assert_eq!(map.result, 0);
        {
            let state = state2.lock();
            assert_eq!(
                (state.entries[0].1, state.entries[0].2),
                (4096, 0x8000_1000)
            );
        }
        ok(&c, abi::SYS_CAP_REVOKE, [root, 0, 0, 0, 0, 0]);
        assert!(state2.lock().entries.is_empty());
    }

    /// Запись владения SyncKObj в процессе вызывающего; вернуть хендл.
    fn seed_owned_sync(c: &Ctx, object_id: usize) -> usize {
        c.env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<SyncKObj>(CapabilityData::new(object_id))
                    .unwrap()
                    .handle()
            })
            .unwrap()
    }

    fn ref_count_sync(c: &Ctx, pid: ProcessId, handle: usize) -> usize {
        let id = CapId::<SyncKObj>::new(cap_handle_index(handle));
        c.env
            .procs
            .with_process_ref(pid, |p| p.owned_cap(id).unwrap().reference_count())
            .unwrap()
    }

    fn ref_count_frame(c: &Ctx, pid: ProcessId, id: CapId<FrameRangeKObj>) -> usize {
        c.env
            .procs
            .with_process_ref(pid, |p| p.owned_cap(id).unwrap().reference_count())
            .unwrap()
    }

    #[test]
    fn mint_from_owned_narrows_rights_and_bumps_refcount() {
        let c = setup();
        let owned = seed_owned_sync(&c, OBJ);
        let want = Rights::WAIT.bits() as usize;
        let new = ok(&c, abi::SYS_CAP_MINT, [owned, abi::CAP_KIND_OWNED, want, 0, 0, 0]);

        assert_eq!(cap_handle_type(new), SyncKObj::OBJID);
        assert_eq!(
            ok(&c, abi::SYS_CAP_RIGHTS, [new, abi::CAP_KIND_REF, 0, 0, 0, 0]),
            want,
            "права ссылки — запрошенный поднабор"
        );
        assert_eq!(ref_count_sync(&c, c.pid, owned), 2);
    }

    #[test]
    fn mint_rejects_rights_outside_type_set() {
        let c = setup();
        let owned = seed_owned_sync(&c, OBJ);
        // у SyncKObj нет EXEC в наборе типа
        assert_eq!(
            err(
                &c,
                abi::SYS_CAP_MINT,
                [owned, abi::CAP_KIND_OWNED, Rights::EXEC.bits() as usize, 0, 0, 0]
            ),
            code::CAP_RIGHTS_MISMATCH
        );
    }

    #[test]
    fn unknown_rights_bits_rejected_as_bad_argument() {
        let c = setup();
        let owned = seed_owned_sync(&c, OBJ);
        let bad = (Rights::all().bits() as usize) << 1;
        assert_eq!(
            err(&c, abi::SYS_CAP_MINT, [owned, abi::CAP_KIND_OWNED, bad, 0, 0, 0]),
            code::BAD_ARGUMENT,
            "неизвестный бит прав не должен молча отбрасываться"
        );
    }

    #[test]
    fn kind_is_explicit_and_never_guessed() {
        let c = setup();
        let owned = seed_owned_sync(&c, OBJ);
        // тот же хендл с родом REF не находится: фолбэка на owned нет
        assert_eq!(
            err(&c, abi::SYS_CAP_RIGHTS, [owned, abi::CAP_KIND_REF, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
        assert_eq!(
            err(&c, abi::SYS_CAP_RIGHTS, [owned, 2, 0, 0, 0, 0]),
            code::BAD_ARGUMENT
        );
        assert_eq!(
            err(
                &c,
                abi::SYS_CAP_MINT,
                [owned, 7, Rights::WAIT.bits() as usize, 0, 0, 0]
            ),
            code::BAD_ARGUMENT
        );
    }

    #[test]
    fn cap_rights_reports_type_set_for_owned() {
        let c = setup();
        let owned = seed_owned_sync(&c, OBJ);
        assert_eq!(
            ok(&c, abi::SYS_CAP_RIGHTS, [owned, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            SyncKObj::RIGHTS.bits() as usize,
            "владельческий кап несёт весь набор прав типа"
        );
    }

    #[test]
    fn mint_from_ref_inside_same_process() {
        let c = setup();
        let owned = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<FrameRangeKObj>(CapabilityData::new(OBJ))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        let src_rights = Rights::MAP.union(Rights::MINT).bits() as usize;
        let src = ok(&c, abi::SYS_CAP_MINT, [owned, abi::CAP_KIND_OWNED, src_rights, 0, 0, 0]);
        let derived = ok(
            &c,
            abi::SYS_CAP_MINT,
            [src, abi::CAP_KIND_REF, Rights::MAP.bits() as usize, 0, 0, 0]
        );
        assert_eq!(
            ok(&c, abi::SYS_CAP_RIGHTS, [derived, abi::CAP_KIND_REF, 0, 0, 0, 0]),
            Rights::MAP.bits() as usize
        );
    }

    #[test]
    fn mint_from_ref_requires_mint_right() {
        let c = setup();
        let owned = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<FrameRangeKObj>(CapabilityData::new(OBJ))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        // ссылка без MINT
        let src = ok(
            &c,
            abi::SYS_CAP_MINT,
            [owned, abi::CAP_KIND_OWNED, Rights::MAP.bits() as usize, 0, 0, 0]
        );
        assert_eq!(
            err(
                &c,
                abi::SYS_CAP_MINT,
                [src, abi::CAP_KIND_REF, Rights::MAP.bits() as usize, 0, 0, 0]
            ),
            code::CAP_RIGHTS_MISMATCH
        );
    }

    /// Владелец записи в другом процессе, ссылка выдана вызывающему.
    fn foreign_frame_ref(c: &Ctx) -> (ProcessId, CapId<FrameRangeKObj>, usize) {
        let other = c.env.procs.create(Process::new()).unwrap();
        let owner = c
            .env
            .procs
            .with_process(other, |p| {
                p.insert_owned::<FrameRangeKObj>(CapabilityData::new(OBJ))
                    .unwrap()
            })
            .unwrap();
        let granted = c
            .env
            .procs
            .with_two_processes(other, c.pid, |from, to| {
                Process::<MockArch>::grant_reference(
                    owner,
                    from,
                    to,
                    Rights::MAP.union(Rights::MINT),
                    None,
                )
            })
            .unwrap()
            .unwrap();
        (other, owner, granted.handle())
    }

    #[test]
    fn mint_from_foreign_ref_increments_owner_globally() {
        let c = setup();
        let (other, owner, src) = foreign_frame_ref(&c);
        let before = ref_count_frame(&c, other, owner);
        let derived = ok(
            &c,
            abi::SYS_CAP_MINT,
            [src, abi::CAP_KIND_REF, Rights::MAP.bits() as usize, 0, 0, 0]
        );
        assert_ne!(derived, src);
        assert_eq!(
            ref_count_frame(&c, other, owner),
            before + 1,
            "счётчик владельца в чужом процессе обязан вырасти"
        );
    }

    #[test]
    fn mint_from_foreign_ref_without_owner_record_fails_clean() {
        let c = setup();
        // ссылка на объект, владельческой записи которого нет нигде
        let orphan = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.mint_foreign_reference::<FrameRangeKObj>(
                    Rights::MAP.union(Rights::MINT),
                    0xDEAD,
                    None,
                )
                .unwrap()
                .handle()
            })
            .unwrap();
        assert_eq!(
            err(
                &c,
                abi::SYS_CAP_MINT,
                [orphan, abi::CAP_KIND_REF, Rights::MAP.bits() as usize, 0, 0, 0]
            ),
            code::CAP_NOT_FOUND
        );
    }

    #[test]
    fn destroy_ref_decrements_owner_in_other_process() {
        let c = setup();
        let (other, owner, src) = foreign_frame_ref(&c);
        let before = ref_count_frame(&c, other, owner);
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY, [src, 0, 0, 0, 0, 0]), 0);
        assert_eq!(ref_count_frame(&c, other, owner), before - 1);
    }

    /// The owner's process has left the table and its sweep is still to
    /// come: the holder's close succeeds and the handle is gone.
    #[test]
    fn destroy_ref_of_a_dead_owner_closes_the_handle() {
        let c = setup();
        let orphan = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.mint_foreign_reference::<FrameRangeKObj>(Rights::MAP, 0xDEAD, None)
                    .unwrap()
                    .handle()
            })
            .unwrap();
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY, [orphan, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            err(&c, abi::SYS_CAP_RIGHTS, [orphan, abi::CAP_KIND_REF, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
    }

    #[test]
    fn destroy_ref_twice_second_is_not_found() {
        let c = setup();
        let (_other, _owner, src) = foreign_frame_ref(&c);
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY, [src, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            err(&c, abi::SYS_CAP_DESTROY, [src, 0, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND,
            "монотонный id мёртв навсегда"
        );
    }

    #[test]
    fn destroy_owned_of_a_sync_object_revokes_its_references() {
        // Правка 2026-12-08: снятие владения sync-объектом (и каналом) —
        // ревокация: ссылки держателей гаснут, а не держат объект вечно.
        let c = setup();
        let owned = seed_owned_sync(&c, OBJ);
        let r = ok(
            &c,
            abi::SYS_CAP_MINT,
            [owned, abi::CAP_KIND_OWNED, Rights::WAIT.bits() as usize, 0, 0, 0]
        );
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY_OWNED, [owned, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            err(&c, abi::SYS_CAP_RIGHTS, [owned, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
        assert_eq!(
            err(&c, abi::SYS_CAP_RIGHTS, [r, abi::CAP_KIND_REF, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND,
            "ссылка погашена"
        );
    }

    #[test]
    fn destroy_owned_succeeds_when_last_holder() {
        let c = setup();
        let owned = seed_owned_sync(&c, OBJ);
        assert_eq!(ok(&c, abi::SYS_CAP_DESTROY_OWNED, [owned, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            err(&c, abi::SYS_CAP_RIGHTS, [owned, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
    }

    #[test]
    fn garbage_handle_type_rejected() {
        let c = setup();
        let garbage = (OBJECT_TYPE_COUNT + 5) << 48;
        assert_eq!(
            err(&c, abi::SYS_CAP_DESTROY, [garbage, 0, 0, 0, 0, 0]),
            code::BAD_CAP_HANDLE
        );
        assert_eq!(
            err(&c, abi::SYS_CAP_RIGHTS, [garbage, abi::CAP_KIND_OWNED, 0, 0, 0, 0]),
            code::BAD_CAP_HANDLE
        );
    }

    // ---------- v3/п.20: revoke + квота слотов ----------

    use crate::syserr::decode_error;
    use system_types::task::Process;

    /// Владелец в вызывающем + ссылка, выданная ДРУГОМУ процессу
    /// (глубина ≤ 2: init → сервер).
    fn owner_with_grantee(
        c: &Ctx,
        object_id: usize,
    ) -> (ProcessId, usize) {
        let owned = seed_owned_sync(c, object_id);
        let other = c
            .env
            .procs
            .create(Process::new())
            .map_err(|e| panic!("создать процесс-получателя: {e:?}"))
            .ok()
            .unwrap();
        c.env
            .procs
            .with_two_processes(c.pid, other, |from, to| {
                Process::grant_reference::<SyncKObj>(
                    system_types::task::CapId::new(cap_handle_index(owned)),
                    from,
                    to,
                    Rights::WAIT,
                    None,
                )
            })
            .map(|_| ())
            .unwrap_or_else(|e| panic!("grant: {e:?}"));
        (other, owned)
    }

    /// Ссылка в чужом процессе жива? (резолв через сисколл CAP_RIGHTS
    /// недоступен из чужого процесса — смотрим таблицу напрямую.)
    fn grantee_refs_count(c: &Ctx, other: ProcessId, object_id: usize) -> usize {
        c.env
            .procs
            .with_process_ref(other, |p| {
                p.count_refs_by_object::<SyncKObj>(object_id)
            })
            .unwrap()
    }

    /// Bug 2026-12-09: phase 3 of a cross-process mint re-read the
    /// handle but not the object behind it. A reference destroyed between
    /// the phases and its slot reused for another object made phase 3
    /// insert a reference to THAT object, while phase 2 had counted the
    /// first one.
    #[test]
    fn mint_phase3_rejects_a_reused_ref_slot() {
        type F = FrameRangeKObj;
        const OTHER: usize = OBJ + 0x1000;
        let c = setup();
        let seed = |obj: usize| {
            c.env
                .procs
                .with_process(c.pid, |p| p.insert_owned::<F>(CapabilityData::new(obj)).unwrap())
                .unwrap()
        };
        let (a, b) = (seed(OBJ), seed(OTHER));
        let other = c.env.procs.create(Process::new()).unwrap();
        let grant = |owned: CapId<F>| {
            c.env
                .procs
                .with_two_processes(c.pid, other, |from, to| {
                    Process::grant_reference::<F>(owned, from, to, Rights::MAP.union(Rights::MINT), None)
                })
                .unwrap()
                .unwrap()
        };
        let count = |id: CapId<F>| ref_count_frame(&c, c.pid, id);
        let src = grant(a);
        // Phase 1 saw OBJ; then the ref dies and its slot names OTHER.
        c.env
            .procs
            .with_process(other, |p| p.take_reference::<F>(src))
            .unwrap()
            .unwrap();
        assert!(c.env.procs.decrement_source::<F>(OBJ));
        // The slot is reused for a reference to OTHER.
        let reused = grant(b);
        c.env
            .procs
            .with_process(other, |p| {
                let r = p.take_reference::<F>(reused).unwrap();
                p.restore_reference::<F>(src.index(), r).unwrap();
            })
            .unwrap();
        let (ca, cb) = (count(a), count(b));
        let refs = |pid| {
            c.env
                .procs
                .with_process_ref(pid, |p| {
                    p.count_refs_by_object::<F>(OBJ) + p.count_refs_by_object::<F>(OTHER)
                })
                .unwrap()
        };
        let held = refs(other);
        let r = c
            .env
            .procs
            .with_process(other, |p| {
                insert_derived_if_same::<MockArch, F>(p, src, OBJ, Rights::MAP, None)
            })
            .unwrap();
        assert!(matches!(r, Err(CapError::NotFound)));
        assert_eq!(refs(other), held, "nothing inserted");
        assert_eq!((count(a), count(b)), (ca, cb));
        // The same object still mints.
        let r = c
            .env
            .procs
            .with_process(other, |p| {
                insert_derived_if_same::<MockArch, F>(p, src, OTHER, Rights::MAP, None)
            })
            .unwrap();
        assert!(r.is_ok());
    }

    #[test]
    fn revoke_extinguishes_refs_across_processes() {
        let c = setup();
        let (other, owned) = owner_with_grantee(&c, OBJ);
        assert_eq!(grantee_refs_count(&c, other, OBJ), 1, "ссылка выдана");
        assert_eq!(ref_count_sync(&c, c.pid, owned), 2);

        // Revoke: 1 ссылка в чужом процессе + 0 у владельца = погашена 1.
        let revoked = ok(
            &c,
            abi::SYS_CAP_REVOKE,
            [owned, 0, 0, 0, 0, 0],
        );
        assert_eq!(revoked, 1);
        // Ссылка в чужом процессе мертва.
        assert_eq!(grantee_refs_count(&c, other, OBJ), 0);
        // Владельческая запись снята: повторный revoke — NotFound.
        assert_eq!(
            err(&c, abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
    }

    #[test]
    fn revoke_extinguishes_own_minted_refs_too() {
        let c = setup();
        let owned = seed_owned_sync(&c, OBJ);
        // init наминтил ссылок СЕБЕ (стартовая раздача — держатель init).
        let r1 = ok(
            &c,
            abi::SYS_CAP_MINT,
            [owned, abi::CAP_KIND_OWNED, Rights::WAIT.bits() as usize, 0, 0, 0],
        );
        let _ = ok(
            &c,
            abi::SYS_CAP_MINT,
            [owned, abi::CAP_KIND_OWNED, Rights::SIGNAL.bits() as usize, 0, 0, 0],
        );
        assert_eq!(ref_count_sync(&c, c.pid, owned), 3);

        let revoked = ok(&c, abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]);
        assert_eq!(revoked, 2, "обе собственных ссылки погашены");
        // Погашенная ссылка мертва: RIGHTS по REF-хендлу — NotFound.
        assert_eq!(
            err(&c, abi::SYS_CAP_RIGHTS, [r1, abi::CAP_KIND_REF, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
        // Владельческая запись снята: повтор — NotFound.
        assert_eq!(
            err(&c, abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
    }

    #[test]
    fn revoke_rejects_ref_handle_and_garbage() {
        let c = setup();
        let owned = seed_owned_sync(&c, OBJ);
        let _r = ok(
            &c,
            abi::SYS_CAP_MINT,
            [owned, abi::CAP_KIND_OWNED, Rights::WAIT.bits() as usize, 0, 0, 0],
        );
        // ABI: род капа задаётся НОМЕРОМ сисколла — revoke принимает только
        // владение. Хендл ссылки (индексы owned/refs независимы и совпадают)
        // законно резолвится в ту же владельческую запись — это свойство
        // пространства индексов, а не ошибка. Отказ — только по мёртвому
        // индексу владения.
        let dead_owned = ((SyncKObj::OBJID) << 48) | 999;
        assert_eq!(
            err(&c, abi::SYS_CAP_REVOKE, [dead_owned, 0, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
        let garbage = (OBJECT_TYPE_COUNT + 5) << 48;
        assert_eq!(
            err(&c, abi::SYS_CAP_REVOKE, [garbage, 0, 0, 0, 0, 0]),
            code::BAD_CAP_HANDLE
        );
        // Сам owned хендл всё ещё жив (ревок выше не трогал его).
        let revoked = ok(&c, abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]);
        assert_eq!(revoked, 1, "ссылка r погашена вместе с владением");
    }

    /// Revoke гасит ссылки НЕСКОЛЬКИХ держателей разом: при глубине ≤ 2
    /// деривация — звезда «init → держатели», sweep по object_id покрывает
    /// её целиком (это и есть причина, почему CDT не нужен, план 3.3).
    #[test]
    fn revoke_extinguishes_refs_across_many_processes() {
        let c = setup();
        let owned = seed_owned_sync(&c, OBJ);
        for _ in 0..2 {
            let other = c
                .env
                .procs
                .create(Process::new())
                .map_err(|e| panic!("создать получателя: {e:?}"))
                .ok()
                .unwrap();
            c.env
                .procs
                .with_two_processes(c.pid, other, |from, to| {
                    Process::grant_reference::<SyncKObj>(
                        system_types::task::CapId::new(cap_handle_index(owned)),
                        from,
                        to,
                        Rights::WAIT,
                        None,
                    )
                })
                .unwrap_or_else(|e| panic!("grant (таблица): {e:?}"))
                .unwrap_or_else(|e| panic!("grant (кап): {e:?}"));
        }
        assert_eq!(ref_count_sync(&c, c.pid, owned), 3, "двум получателям выдано");
        let revoked = ok(&c, abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]);
        assert_eq!(revoked, 2, "ссылки обоих получателей погашены");
        assert_eq!(
            err(&c, abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]),
            code::CAP_NOT_FOUND
        );
    }

    /// Поведенческое следствие серий-лока деривации: после revoke держатель
    /// не может mint'ить из своей (погашенной sweep'ом) ссылки — источника
    /// нет. Однопоточный тест не воспроизводит само окно гонки; он фиксирует
    /// последствия закрытого окна (план 3.3, шаг 9).
    #[test]
    fn grantee_cannot_mint_after_revoke() {
        use crate::dispatch::SyscallFlow;
        let c = setup();
        // MemoryPoolKObj: Referenceable, в наборе типа есть MINT, а revoke
        // по нему не уходит в frames.release (в отличие от FrameRange).
        let owned = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<MemoryPoolKObj>(CapabilityData::new(OBJ))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        let other = c
            .env
            .procs
            .create(Process::new())
            .map_err(|e| panic!("создать получателя: {e:?}"))
            .ok()
            .unwrap();
        // получателю — ссылка с правом MINT (максимальная делегация)
        c.env
            .procs
            .with_two_processes(c.pid, other, |from, to| {
                Process::grant_reference::<MemoryPoolKObj>(
                    CapId::new(cap_handle_index(owned)),
                    from,
                    to,
                    Rights::MINT,
                    None,
                )
            })
            .unwrap_or_else(|e| panic!("grant (таблица): {e:?}"))
            .unwrap_or_else(|e| panic!("grant (кап): {e:?}"));
        // первая ссылка получателя: индекс 0 в его refs-таблице
        let src = CapId::<MemoryPoolKObj>::new(0).handle();
        let gtask = c.env.spawn_running(other, 10);
        let gctx = c.env.ctx(gtask, other);
        let sc = c.env.syscall();
        // до revoke: mint из ссылки получателя работает (глубина 2)
        let mut f = crate::mock::frame(
            abi::SYS_CAP_MINT,
            [src, abi::CAP_KIND_REF, Rights::MINT.bits() as usize, 0, 0, 0],
        );
        assert_eq!(
            sc.dispatch(&gctx, &mut f, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        assert_eq!(
            decode_error(f.result),
            None,
            "mint из чужой ссылки до revoke обязан работать"
        );
        // revoke: ссылка получателя + её производная
        let revoked = ok(&c, abi::SYS_CAP_REVOKE, [owned, 0, 0, 0, 0, 0]);
        assert_eq!(revoked, 2);
        // после revoke: mint из того же хендла — источника больше нет
        let mut f2 = crate::mock::frame(
            abi::SYS_CAP_MINT,
            [src, abi::CAP_KIND_REF, Rights::MINT.bits() as usize, 0, 0, 0],
        );
        assert_eq!(
            sc.dispatch(&gctx, &mut f2, &mut c.env.queue.lock()),
            SyscallFlow::Returned
        );
        assert_eq!(
            decode_error(f2.result),
            Some(code::CAP_NOT_FOUND),
            "mint из погашенной sweep'ом ссылки после revoke"
        );
    }

    #[test]
    fn quota_blocks_beyond_limit_and_revoke_frees_slots() {
        use system_types::task::{DEFAULT_CAP_QUOTA, ObjectTable};
        // Таблица с квотой 3: третья вставка — Limit.
        let mut table: ObjectTable<system_types::capability::CapabilityData> =
            ObjectTable::new_capped(3);
        for i in 0..3 {
            table
                .insert::<SyncKObj>(system_types::capability::CapabilityData::new(i))
                .unwrap();
        }
        let over = table.insert::<SyncKObj>(system_types::capability::CapabilityData::new(99));
        assert_eq!(over.err(), Some(CapError::Limit), "квота слотов (п.20): четвёртая запись — отказ");
        // Изъятие возвращает слот в квоту.
        let first = system_types::task::CapId::<SyncKObj>::new(0);
        assert!(table.take(first).is_some());
        assert_eq!(
            table.used(),
            2,
            "после изъятия живых записей — две"
        );
        table
            .insert::<SyncKObj>(system_types::capability::CapabilityData::new(99))
            .expect("слот освободился — вставка обязана удаться");
        assert_eq!(DEFAULT_CAP_QUOTA, 256);

        // Через сисколл: процесс с квотой 1 — второй SLEEP_HANDLE_CREATE — Limit.
        let env = crate::mock::TestEnv::new(8, 8, 4, 4);
        let (vm, _state) = crate::mock::MockVm::new(0);
        let pid = env
            .procs
            .create(Process::with_vm(vm))
            .map_err(|e| panic!("{e:?}"))
            .unwrap();
        env.procs
            .with_process(pid, |p| p.set_cap_quota(1))
            .unwrap();
        let task = env.spawn_running(pid, 10);
        let ctx = env.ctx(task, pid);
        let sc = env.syscall();
        let mut f1 = crate::mock::frame(abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
        use crate::dispatch::SyscallFlow;
        assert_eq!(
            sc.dispatch(&ctx, &mut f1, &mut env.queue.lock()),
            SyscallFlow::Returned
        );
        assert_eq!(decode_error(f1.result), None, "первый хендл влез в квоту");
        let mut f2 = crate::mock::frame(abi::SYS_SLEEP_HANDLE_CREATE, [0; 6]);
        sc.dispatch(&ctx, &mut f2, &mut env.queue.lock());
        assert_eq!(
            decode_error(f2.result),
            Some(code::CAP_LIMIT),
            "вторая запись владения — предел слотов"
        );
    }

    // ---------- Ревокация по смерти владельца (шаг 12) ----------

    /// Object id AS-записи вызывающего (setup() регистрирует AS и
    /// чеканит owned-кап: это ровно пара, с которой работает kill-путь).
    fn as_object_of(c: &Ctx) -> usize {
        let id = CapId::<AddressSpaceKObj>::new(cap_handle_index(c.aspace));
        c.env
            .procs
            .with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().object_id())
            .unwrap()
    }

    /// Выдать REF-кап на AS владельца чужому процессу; вернуть хендл в
    /// таблице получателя (индекс 0 — его единственная ссылка).
    fn grant_as_ref(c: &Ctx, to: ProcessId, rights: Rights) -> usize {
        c.env
            .procs
            .with_two_processes(c.pid, to, |from, recipient| {
                Process::grant_reference::<AddressSpaceKObj>(
                    CapId::new(cap_handle_index(c.aspace)),
                    from,
                    recipient,
                    rights,
                    None,
                )
            })
            .unwrap_or_else(|e| panic!("grant (таблица): {e:?}"))
            .unwrap_or_else(|e| panic!("grant (кап): {e:?}"))
            .handle()
    }

    /// Смерть владельца AS по образцу kill-пути (kill.rs): destroy →
    /// снятие записи SPACES → sweep чужих REF-капов. Двое получателей
    /// теряют ссылки, а не «инертный кап с мёртвым владельцем».
    #[test]
    fn dead_owner_sweep_extinguishes_foreign_refs() {
        let c = setup();
        let as_obj = as_object_of(&c);
        let a = c.env.procs.create(Process::new()).unwrap();
        let b = c.env.procs.create(Process::new()).unwrap();
        let ra = grant_as_ref(&c, a, Rights::MAP);
        let rb = grant_as_ref(&c, b, Rights::MAP);
        // Хендлы в таблицах двух получателей числово равны (индекс 0 у
        // каждого): пространство имён хендлов — пер-процессное.
        // kill-путь: владелец умер — destroy изымает его запись,
        // реестр SPACES снимается, затем sweep.
        let gone = c.env.procs.destroy(c.pid).unwrap();
        assert!(c.env.spaces.release(as_obj).is_ok());
        let revoked = revoke_refs_of_dead_owner(&c.env.procs, AddressSpaceKObj::OBJID, as_obj);
        assert_eq!(revoked, 2, "ссылки обоих получателей погашены");
        // Держатель больше не может ни снять (уже нет), ни жить с капом:
        // CAP_DESTROY REF-хендла получателя — NotFound.
        let sc = c.env.syscall();
        for (pid, h) in [(a, ra), (b, rb)] {
            let task = c.env.spawn_running(pid, 10);
            let ctx = c.env.ctx(task, pid);
            let mut f = crate::mock::frame(
                abi::SYS_CAP_DESTROY,
                [h, abi::CAP_KIND_REF, 0, 0, 0, 0],
            );
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock());
            assert_eq!(
                decode_error(f.result),
                Some(code::CAP_NOT_FOUND),
                "REF-кап погашен sweep'ом, а не инертен (процесс {pid:?}, хендл {h:#x})",
            );
        }
        // Идемпотентность: второй sweep по мёртвому владельцу — пуст.
        assert_eq!(
            revoke_refs_of_dead_owner(&c.env.procs, AddressSpaceKObj::OBJID, as_obj),
            0
        );
        drop(gone);
    }

    /// Sweep выборочен по object_id: REF-капы чужих объектов того же
    /// процесса не задеваются.
    #[test]
    fn dead_owner_sweep_leaves_unrelated_caps_alone() {
        let c = setup();
        let as_obj = as_object_of(&c);
        let a = c.env.procs.create(Process::new()).unwrap();
        let _as_ref = grant_as_ref(&c, a, Rights::MAP);
        // Та же жертва-получатель держит ещё и Sync-ссылку.
        let sync = seed_owned_sync(&c, OBJ);
        let rs = c
            .env
            .procs
            .with_two_processes(c.pid, a, |from, to| {
                Process::grant_reference::<SyncKObj>(
                    CapId::new(cap_handle_index(sync)),
                    from,
                    to,
                    Rights::WAIT,
                    None,
                )
            })
            .unwrap_or_else(|e| panic!("grant (таблица): {e:?}"))
            .unwrap_or_else(|e| panic!("grant (кап): {e:?}"))
            .handle();
        let gone = c.env.procs.destroy(c.pid).unwrap();
        let _ = c.env.spaces.release(as_obj);
        let revoked = revoke_refs_of_dead_owner(&c.env.procs, AddressSpaceKObj::OBJID, as_obj);
        assert_eq!(revoked, 1, "погашена только ссылка на AS");
        // Sync-ссылка жива: её REF-хендл резолвится с теми же правами.
        let sc = c.env.syscall();
        let task = c.env.spawn_running(a, 10);
        let ctx = c.env.ctx(task, a);
        let mut f = crate::mock::frame(
            abi::SYS_CAP_RIGHTS,
            [rs, abi::CAP_KIND_REF, 0, 0, 0, 0],
        );
        sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock());
        assert_eq!(
            decode_error(f.result),
            None,
            "посторонняя Sync-ссылка не задета sweep'ом по AS"
        );
        assert_eq!(f.result, Rights::WAIT.bits() as usize);
        drop(gone);
    }

    // ---------- Ревокация живому процессу: unmap-реестр (шаг 14) ----------

    use system_types::frames::MAX_ORDER;
    use system_types::traits::vm::PhysicalAddress;

    const UVA: usize = 0x4000_0000;
    const UVA2: usize = 0x5000_0000;

    fn bits(r: Rights) -> usize {
        r.bits() as usize
    }

    /// Права читаемо-пишущего отображения, как их передал бы userspace.
    fn rw() -> usize {
        bits(Rights::READ.union(Rights::WRITE))
    }

    /// Пул + owned-кап на него в таблице вызывающего.
    fn seed_pool_cap(c: &Ctx, object_id: usize) -> usize {
        c.env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<MemoryPoolKObj>(CapabilityData::new(object_id))
                    .unwrap()
                    .handle()
            })
            .unwrap()
    }

    /// Пул и выделенный из него диапазон: (object id пула, хендл кадра).
    fn alloc_frame(c: &Ctx, order: usize) -> (usize, usize) {
        let pool_obj = c.env.seed_pool(1024, MAX_ORDER);
        let pool = seed_pool_cap(c, pool_obj);
        let frame = ok(
            &c,
            abi::SYS_MEM_ALLOC,
            [pool, abi::CAP_KIND_OWNED, order, 0, 0, 0],
        );
        (pool_obj, frame)
    }

    /// Owned-кап FrameRange по object id (seed-диапазоны MMIO).
    fn seed_frame_cap(c: &Ctx, object_id: usize) -> usize {
        c.env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<FrameRangeKObj>(CapabilityData::new(object_id))
                    .unwrap()
                    .handle()
            })
            .unwrap()
    }

    /// Owned-кап чужого AS в таблице вызывающего (полномочие посредника).
    fn seed_as_cap(c: &Ctx, object_id: usize) -> usize {
        c.env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<AddressSpaceKObj>(CapabilityData::new(object_id))
                    .unwrap()
                    .handle()
            })
            .unwrap()
    }

    /// Object id за хендлом кадра в таблице вызывающего.
    fn frame_object_of(c: &Ctx, handle: usize) -> usize {
        let id = CapId::<FrameRangeKObj>::new(cap_handle_index(handle));
        c.env
            .procs
            .with_process_ref(c.pid, |p| p.owned_cap(id).unwrap().object_id())
            .unwrap()
    }

    /// Отобразить кадр в AS вызывающего: (va, права) — числа ABI.
    fn map_own(c: &Ctx, frame: usize, kind: usize, va: usize, rights: usize) -> usize {
        ok(
            &c,
            abi::SYS_MEM_MAP,
            [frame, kind, c.aspace, abi::CAP_KIND_OWNED, va, rights],
        )
    }

    /// Отзыв живому процессу: своя own-мапа + мапа по собственной
    /// REF-ссылке — обе производные, обе вырываются из ЖИВОГО vspace
    /// ДО возврата кадров пулу.
    #[test]
    fn revoke_unmaps_own_and_ref_derived_mappings_of_live_caller() {
        let c = setup();
        let (pool_obj, frame) = alloc_frame(&c, 0);
        assert_eq!(map_own(&c, frame, abi::CAP_KIND_OWNED, UVA, rw()), 0);
        // Ссылка себе же (посредник держит узкое право на собственный кадр).
        let _ref = ok(
            &c,
            abi::SYS_CAP_MINT,
            [frame, abi::CAP_KIND_OWNED, bits(Rights::READ.union(Rights::MAP)), 0, 0, 0],
        );
        assert_eq!(map_own(&c, _ref, abi::CAP_KIND_REF, UVA2, bits(Rights::READ)), 0);
        assert_eq!(c.env.unmap.total(), 2, "оба производных отображения в реестре");
        // Отзыв: капы гасятся, отображения вырываются, кадры и квота — назад.
        assert_eq!(
            ok(&c, abi::SYS_CAP_REVOKE, [frame, 0, 0, 0, 0, 0]),
            1,
            "погашена одна ссылка (own-мапа гасится изъятием владения)"
        );
        let st = c.vm.lock();
        assert!(st.entries.is_empty(), "оба отображения вырваны из живого vspace");
        assert_eq!(st.flushes.len(), 2, "каждое снятие инвалидирует TLB");
        drop(st);
        assert_eq!(
            c.env.pools.available(pool_obj),
            Some(1024),
            "кадры и квота вернулись в пул"
        );
        assert_eq!(c.env.unmap.total(), 0, "реестр после sweep пуст");
    }

    /// Сердце сценария §3.3: посредник отобразил диапазон в ЖИВОЙ vspace
    /// клиента — отзыв у посредника вырывает отображение из клиента,
    /// не убивая его.
    #[test]
    fn revoke_unmaps_derived_mapping_in_live_foreign_aspace() {
        let c = setup();
        let (pool_obj, frame) = alloc_frame(&c, 1);
        let (client_vm, client_as) = {
            let (vm, state) = crate::mock::MockVm::new(0);
            let pid = c.env.procs.create(Process::with_vm(vm)).unwrap();
            let obj = c.env.register_aspace(pid);
            (state, seed_as_cap(&c, obj))
        };
        assert_eq!(
            ok(
                &c,
                abi::SYS_MEM_MAP,
                [frame, abi::CAP_KIND_OWNED, client_as, abi::CAP_KIND_OWNED, UVA, rw()]
            ),
            0
        );
        assert_eq!(client_vm.lock().entries.len(), 1, "кольцо легло в AS клиента");
        assert_eq!(
            ok(&c, abi::SYS_CAP_REVOKE, [frame, 0, 0, 0, 0, 0]),
            0,
            "ссылок не было — чистый отзыв"
        );
        let st = client_vm.lock();
        assert!(
            st.entries.is_empty(),
            "отображение вырвано из ЖИВОГО адресного пространства клиента"
        );
        assert_eq!(
            st.flushes,
            alloc::vec![(UVA, 8192)],
            "TLB клиента инвалидирован по месту отображения"
        );
        drop(st);
        assert!(c.vm.lock().entries.is_empty(), "AS посредника не тронуто");
        assert_eq!(c.env.pools.available(pool_obj), Some(1024));
        assert_eq!(c.env.unmap.total(), 0);
    }

    /// `MAP_PIN`: a pinned mapping in a foreign AS outlives the owner's
    /// revoke (the server keeps reading the client's ring); the range is
    /// an orphan until that mapping goes, then frames and quota return.
    #[test]
    fn revoke_keeps_pinned_foreign_mapping_until_it_is_unmapped() {
        let c = setup();
        let (pool_obj, frame) = alloc_frame(&c, 1);
        let (server_vm, server_as) = {
            let (vm, state) = crate::mock::MockVm::new(0);
            let pid = c.env.procs.create(Process::with_vm(vm)).unwrap();
            let obj = c.env.register_aspace(pid);
            (state, seed_as_cap(&c, obj))
        };
        let pinned = rw() | abi::MAP_PIN;
        assert_eq!(
            ok(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, server_as, abi::CAP_KIND_OWNED, UVA, pinned]),
            0
        );
        assert_eq!(map_own(&c, frame, abi::CAP_KIND_OWNED, UVA2, rw()), 0);
        assert_eq!(ok(&c, abi::SYS_CAP_REVOKE, [frame, 0, 0, 0, 0, 0]), 0);
        assert_eq!(server_vm.lock().entries.len(), 1, "the pinned mapping stays");
        assert!(c.vm.lock().entries.is_empty(), "the owner's own unpinned mapping is torn");
        assert_eq!(c.env.pools.available(pool_obj), Some(1022), "frames stay out of the pool");
        // The mapper lets go: the orphan returns.
        ok(&c, abi::SYS_MEM_UNMAP, [server_as, abi::CAP_KIND_OWNED, UVA, 8192, 0, 0]);
        assert!(server_vm.lock().entries.is_empty());
        assert_eq!(c.env.pools.available(pool_obj), Some(1024), "frames and quota are back");
        assert_eq!(c.env.unmap.total(), 0);
    }

    /// Unknown bits above `MAP_PIN` are refused.
    #[test]
    fn map_word_refuses_unknown_bits() {
        let c = setup();
        let (_pool, frame) = alloc_frame(&c, 0);
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, UVA, rw() | 1 << 35]),
            code::BAD_ARGUMENT
        );
    }

    /// Seed-диапазон MMIO (immortal): отзыв живому снимает отображения,
    /// кадры в пул не возвращаются (чужая память) — успех.
    #[test]
    fn revoke_of_seeded_mmio_range_unmaps_live_holder() {
        let c = setup();
        let obj = c
            .env
            .frames
            .seed(PhysicalAddress::new(0x8000_0000), 1)
            .unwrap();
        let frame = seed_frame_cap(&c, obj);
        assert_eq!(map_own(&c, frame, abi::CAP_KIND_OWNED, UVA, rw()), 0);
        assert_eq!(ok(&c, abi::SYS_CAP_REVOKE, [frame, 0, 0, 0, 0, 0]), 0);
        let st = c.vm.lock();
        assert!(st.entries.is_empty(), "MMIO-мап живого держателя снята");
        assert_eq!(st.flushes, alloc::vec![(UVA, 4096)]);
        drop(st);
        assert_eq!(
            c.env.frames.phys_pages(obj).map(|(_, p)| p),
            Some(1),
            "immortal-диапазон не возвращается пулу, но кап и мапа сняты"
        );
        assert_eq!(c.env.pages_state.lock().free_calls, 0);
    }

    /// Sweep выборочен: отзыв одного диапазона не трогает отображения
    /// другого — ни в таблицах, ни в реестре.
    #[test]
    fn revoke_sweep_is_selective_by_frame() {
        let c = setup();
        let (_p1, f1) = alloc_frame(&c, 0);
        let (_p2, f2) = alloc_frame(&c, 0);
        let obj1 = frame_object_of(&c, f1);
        let obj2 = frame_object_of(&c, f2);
        assert_eq!(map_own(&c, f1, abi::CAP_KIND_OWNED, UVA, rw()), 0);
        assert_eq!(map_own(&c, f2, abi::CAP_KIND_OWNED, UVA2, rw()), 0);
        assert_eq!(ok(&c, abi::SYS_CAP_REVOKE, [f1, 0, 0, 0, 0, 0]), 0);
        let st = c.vm.lock();
        assert_eq!(st.entries.len(), 1, "чужое отображение живо");
        assert_eq!(st.entries[0].0, UVA2);
        assert_eq!(st.flushes, alloc::vec![(UVA, 4096)], "флашнуто только место отзыва");
        drop(st);
        assert_eq!(
            c.env.unmap.sites_of(obj2).len(),
            1,
            "реестр держит только запись живого диапазона"
        );
        assert!(c.env.unmap.sites_of(obj1).is_empty());
    }

    /// Гонка «map в полёте» закрыта серий-локом: после отзыва капа нет —
    /// Materialизация новой производной невозможна.
    #[test]
    fn map_after_revoke_fails_not_found() {
        let c = setup();
        let (_pool, frame) = alloc_frame(&c, 0);
        assert_eq!(ok(&c, abi::SYS_CAP_REVOKE, [frame, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            err(&c, abi::SYS_MEM_MAP, [frame, abi::CAP_KIND_OWNED, c.aspace, abi::CAP_KIND_OWNED, UVA, rw()]),
            code::CAP_NOT_FOUND,
            "кап изъят — отображать нечем"
        );
        assert!(c.vm.lock().entries.is_empty());
        assert_eq!(c.env.unmap.total(), 0);
    }
}
