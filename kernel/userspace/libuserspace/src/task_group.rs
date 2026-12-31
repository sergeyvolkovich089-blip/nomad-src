//! TASK_GROUP-группа (шаг 22): группы задач — контейнеры процессов
//! с квотами. Создание/удаление групп, лимиты и запросы.
//!
//! Семантика — гибрид (полный разбор — в доке `system_types::task_group`
//! ядра): иерархия как Fuchsia Jobs (процесс заводится ПОД группой —
//! [`crate::mem::as_create`]), учёт как cgroups v2 (заряд поднимается
//! по цепочке к корню, лимит проверяется на каждом уровне, usage узла —
//! потребление поддерева), группы — kernel-объекты за капабилити
//! `TaskGroupKObj` (WRITE — управление, READ — наблюдение), kill-группы
//! в ядре нет («ядро — нотариус»).
//!
//! Виды квот — именованные «символы» [`crate::abi::TG_QUOTA_MEM`]…
//! [`crate::abi::TG_QUOTA_PRIO`]; заряд идёт в точке создания ресурса,
//! возврат — в точке освобождения (пары — в доке
//! `system_impl::task_group` ядра). `TG_QUOTA_CAPS` и `TG_QUOTA_PRIO` —
//! параметры, их не заряжают.

use crate::abi::{self, CapKind};
use crate::cap::CapHandle;
use crate::SysResult;

/// Снапшот квоты группы: лимит и потребление ПОДдерева (walk-up учёт).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskGroupQuota {
    /// Установленный лимит вида (`TG_QUOTA_UNLIMITED` — без лимита).
    pub limit: u64,
    /// Потребление поддерева группы по виду.
    pub usage: u64,
}

/// `TASK_GROUP_CREATE(parent, parent_kind) -> group_handle`.
///
/// Дочерняя группа под родителем (право `WRITE` — делегирование
/// подгрупп mint'ом от init). Заряд `TG_QUOTA_GROUPS` родителю идёт
/// walk-up по всей цепочке к корню. Корневую группу заводит только boot.
pub fn task_group_create(parent: CapHandle, parent_kind: CapKind) -> SysResult {
    crate::syscall::syscall2(abi::SYS_TASK_GROUP_CREATE, parent.0, parent_kind.to_arg())
}

/// `TASK_GROUP_DESTROY(group, group_kind)`.
///
/// Строгий destroy: живые члены (процессы) или дочерние группы —
/// `TASK_GROUP_NOT_EMPTY` (kill-группы в ядре нет: смерть задач — у
/// держателей их капов; супервизор, создавший процессы, держит их
/// AS/TCB-капы и убирает сам).
pub fn task_group_destroy(group: CapHandle, group_kind: CapKind) -> SysResult {
    crate::syscall::syscall2(abi::SYS_TASK_GROUP_DESTROY, group.0, group_kind.to_arg())
}

/// `TASK_GROUP_LIMIT(group, group_kind, quota_kind, value)`.
///
/// Установить лимит вида ([`crate::abi::TG_QUOTA_MEM`]…
/// [`crate::abi::TG_QUOTA_PRIO`]); `TG_QUOTA_UNLIMITED` снимает лимит.
/// Лимит ниже текущего потребления допустим: живое не отнимается,
/// отказ получают новые заряды. Нулевой `TG_QUOTA_CAPS` — `BAD_ARGUMENT`,
/// как и `TG_QUOTA_PRIO` за полосой приоритетов (2^20-1).
pub fn task_group_limit(
    group: CapHandle,
    group_kind: CapKind,
    quota_kind: usize,
    value: u64,
) -> SysResult {
    crate::syscall::syscall4(
        abi::SYS_TASK_GROUP_LIMIT,
        group.0,
        group_kind.to_arg(),
        quota_kind,
        value as usize,
    )
}

/// `TASK_GROUP_QUERY(group, group_kind, quota_kind) -> (limit, usage)`
/// (право `READ`).
///
/// Наблюдение без мутации: usage — потребление ПОДдерева группы — едет
/// вторым результат-регистром (rdx), как бейдж `IPC_RECV`.
pub fn task_group_query(
    group: CapHandle,
    group_kind: CapKind,
    quota_kind: usize,
) -> Result<TaskGroupQuota, u32> {
    let (res, usage) = crate::syscall::syscall3_aux(
        abi::SYS_TASK_GROUP_QUERY,
        group.0,
        group_kind.to_arg(),
        quota_kind,
    );
    match res {
        SysResult::Ok(limit) => Ok(TaskGroupQuota {
            limit: limit as u64,
            usage,
        }),
        SysResult::Err(code) => Err(code),
    }
}

/// `TASK_GROUP_KILL(group, kind) -> приговорено задач` — право `WRITE`
/// (шаг 24): остановка сервиса перестала зависеть от держателей капов.
///
/// Каждая задача каждого процесса ПОДДЕРЕВА группы получает приговор
/// той же safe-point-механикой, что [`crate::task::task_kill`]:
/// не-исполняющиеся разбираются сразу, исполняющиеся — их ядрами.
/// Записи групп НЕ снимаются (квоты/структура — для разбора).
pub fn task_group_kill(group: CapHandle, group_kind: CapKind) -> SysResult {
    crate::syscall::syscall2(abi::SYS_TASK_GROUP_KILL, group.0, group_kind.to_arg())
}
