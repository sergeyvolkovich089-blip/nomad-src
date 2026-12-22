//! Реестр групп задач (`TaskGroupKObj`): контейнеры процессов с квотами.
//!
//! Шаг 22 (механизм квот, решение пользователя): имена-«символы» для
//! ограничения ресурсов на группу задач + сисколлы создания/удаления
//! групп. Семантика собрана из опыта других ОС, но подогнана под это
//! микроядро (capability-модель, «ядро — нотариус, init — кассир»,
//! план 3.3):
//!
//! * **Fuchsia Jobs** — группа это КОНТЕЙНЕР процессов: новый процесс
//!   заводится ПОД группой (`AS_CREATE` берёт кап группы с правом
//!   `WRITE`), а не наследует группу создателя молча. Явное полномочие
//!   вместо неявного наследования — иначе загрузчик с капом подгруппы
//!   не мог бы положить сервис в нужную группу.
//! * **cgroups v2** — учёт иерархический: списание поднимается по цепочке
//!   к корню (walk-up), лимит проверяется на КАЖДОМ уровне, usage узла —
//!   потребление всего поддерева. Overcommit между сиблингами допустим
//!   (лимиты детей не резервируются), но родительский лимит жёстко
//!   ограничивает всё поддерево — это дешевле и инвариантнее
//!   резервирования.
//! * **Windows Job Objects / rlimits** — значения это жёсткие счётчики
//!   с честным отказом на границе (никаких «мягких» уведомлений в ядре).
//! * **seL4** — группа это kernel-объект за капабилити: держатель WRITE
//!   меняет лимиты и заводит детей, mint с сужением калирует наблюдателя
//!   (READ). Никакой политики в ядре: kill-группы НЕТ — смерть задач
//!   остаётся у держателей их капов (создатель держит хендлы), «revoke-
//!   by-destruction» уже в руках супервизора.
//!
//! # Виды квот («символы»)
//!
//! Виды — именованные константы [`TG_QUOTA_MEM`]..[`TG_QUOTA_PRIO`]:
//! заряд идёт в точке создания ресурса, возврат — в точке освобождения
//! (см. `system_impl::task_group`, где перечислены все пары). Квоты
//! считаются в «единицах ресурса»: память — в страницах 4К, остальное —
//! штуками. [`TG_QUOTA_CAPS`] отличается по природе: это не счётчик, а
//! ПАРАМЕТР — пер-процессная квота кап-таблиц (план 3.6.2), которую
//! наследуют новые процессы группы (`AS_CREATE` применяет её к их
//! таблицам владения/ссылок). [`TG_QUOTA_PRIO`] — тоже параметр: самый
//! важный приоритет, который могут просить задачи группы.
//!
//! # Порядок локов
//!
//! Списание берёт локи всех узлов цепочки СНИЗУ ВВЕРХ (группа -> родитель
//! -> ... -> корень), проверяет лимиты и инкрементит под всем набором,
//! отпускает в обратном порядке. Дедлок-фри: два списания в разных
//! поддеревьях пересекаются только на общем предке (за ним выстраиваются
//! в очередь), никто не держит предка и не ждёт потомка. `set_limit`/
//! `record_of`/`release` берут один лок узла. Возврат (refund) — тот же
//! путь, но без проверки лимита (сатурация к нулю, как `PoolTable::refund`).
//!
//! # Инвариант живучести цепочки
//!
//! `release` отказывает при живых членах (`usage[PROCS] > 0`) или детях
//! (`usage[GROUPS] > 0`), поэтому пока в группе есть хотя бы один живой
//! процесс-член, не разрушается ни сама его группа, ни один её предок
//! (у всех по пути `usage >= 1`). Заряд всегда идёт от имени живого
//! процесса — либо это его собственная группа, либо группа-аргумент,
//! чей кап держит заряжающий — оба пути держат цепочку живой на время
//! вызова; разрушение мимо этого инварианта невозможно (см. тесты).
//!
//! # Жизненный цикл записи
//!
//! * корень заводит ТОЛЬКО boot (`create(None)` — без сисколла: у
//!   юзерспейса нет права заводить безродительские группы);
//! * `TASK_GROUP_CREATE` — [`TaskGroupTable::create`] с родителем:
//!   заряд [`TG_QUOTA_GROUPS`] родителю делает сама таблица (walk-up),
//!   откат при неудаче — возврат заряда;
//! * `TASK_GROUP_DESTROY` — [`TaskGroupTable::release`]: строгая
//!   пустота (нет членов, нет детей); слоты переиспользуются под
//!   поколением (правка 2026-12-08), id снятой группы не
//!   разрешается (CWE-672 — уцелевший кап не означит чужую группу).
//!
//! `record_of`/`owner_of` не знают про `ProcessTable`: живучесть
//! процессов проверяет вызывающий.

use alloc::vec::Vec;

use ksync::Mutex;

use crate::capability::{
    decode_object_index, decode_object_type, encode_object_id, KernelObjectIndex,
};
use crate::gen_slots::{GenGuard, GenSlots};
use crate::kobject::TaskGroupKObj;

// ---------- Виды квот («символы» для ABI) ----------

/// Физическая память: страницы 4К всех диапазонов группы
/// (заряд — `MEM_ALLOC`, возврат — снятие капа диапазона/ревокация).
pub const TG_QUOTA_MEM: usize = 0;
/// Воркеры: планировочные контексты (заряд — `TASK_CTX_CREATE`,
/// возврат — смерть контекста в kill-пути).
pub const TG_QUOTA_WORKERS: usize = 1;
/// Программы: записи TCB (заряд — `TASK_CREATE`, возврат — снятие
/// владельческого капа TCB / ревокация).
pub const TG_QUOTA_TCBS: usize = 2;
/// Процессы: члены группы (заряд — `AS_CREATE`, возврат — смерть
/// последней задачи процесса в kill-пути).
pub const TG_QUOTA_PROCS: usize = 3;
/// IPC-каналы: записи реестра каналов (заряд — `IPC_CHANNEL_CREATE`,
/// возврат — ревокация капа канала; graceful-close запись НЕ снимает).
pub const TG_QUOTA_CHANNELS: usize = 4;
/// Дочерние группы: вложенность (заряд — `TASK_GROUP_CREATE`,
/// возврат — `TASK_GROUP_DESTROY`).
pub const TG_QUOTA_GROUPS: usize = 5;
/// Пер-процессная квота кап-таблиц, наследуемая новыми процессами
/// группы (применяется в `AS_CREATE` к таблицам владения/ссылок).
/// НЕ счётчик: usage для этого вида не ведётся.
pub const TG_QUOTA_CAPS: usize = 6;
/// Одалженные воркеры (шаг 23, URPC): заряд — `WORKER_DONATE` (группе
/// ПРОЦЕССА-ПРИЁМНИКА — чужой воркер исполняется на его территории),
/// возврат — `WORKER_RETURN` и смерть донат-воркера в kill-пути.
/// Отдельный вид сознательно: заём НЕ списывается из TG_QUOTA_WORKERS
/// приёмника (воркер остаётся в квоте донора — work-conserving), но
/// ограничивает, сколько чужих воркеров группа обязана терпеть (анти-DoS).
pub const TG_QUOTA_LOANS: usize = 7;
/// Самый важный приоритет (меньше — важнее), который могут просить
/// задачи группы: `TASK_CTX_CREATE` и `TASK_SET_PRIO` с меньшим числом
/// получают отказ. Действует строжайший лимит цепочки
/// ([`TaskGroupTable::best_prio`]): держатель `WRITE` на группе не
/// ослабит лимит предка. НЕ счётчик: usage не ведётся; живые задачи
/// новый лимит не трогает, а наследование приоритета (PI) им не связано —
/// это срочность ждущего, а не просьба владельца.
pub const TG_QUOTA_PRIO: usize = 8;

/// Число видов квот.
pub const TG_QUOTA_KINDS: usize = 9;

/// «Без лимита»: значение по умолчанию для всех видов у новой группы.
pub const TG_QUOTA_UNLIMITED: u64 = u64::MAX;

/// Отказ реестра групп задач.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskGroupError {
    /// Заняты все `max_groups` слотов одновременно (слоты
    /// переиспользуются под поколением, правка 2026-12-08).
    Exhausted,
    /// Kernel scratch allocation failed before updating any quota.
    OutOfMemory,
    /// Нет такой группы: чужой тип объекта, индекс за счётчиком или
    /// запись уже снята (destroy/ревокация капа).
    NoSuchGroup(usize),
    /// Группа не пуста: живы члены (процессы) или дочерние группы —
    /// строгий destroy (kill-группы в ядре нет, план «ядро — нотариус»).
    NotEmpty,
    /// Заряд упёрся в лимит на одном из уровней цепочки (cgroups v2:
    /// лимит проверяется на каждом уровне walk-up).
    Quota {
        kind: usize,
        requested: u64,
        available: u64,
    },
    /// Неизвестный вид квоты (аргумент `quota_kind` вне TG_QUOTA_KINDS).
    BadQuota(usize),
}

/// Запись группы задач: родитель, потребление поддерева и лимиты.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskGroupRecord {
    /// Object id родителя; `None` у корневой группы (заводит boot).
    /// Поле иммутабельно: миграция групп между родителями нет —
    /// перенос живого поддерева потребовал бы пересписания всех
    /// зарядов поддерева (отдельный шаг, если понадобится).
    pub parent: Option<usize>,
    /// Потребление ПОДдерева (своя группа + все потомки) по видам:
    /// walk-up списание инкрементит каждый узел цепочки, поэтому
    /// usage узла уже содержит вклад всех потомков.
    pub usage: [u64; TG_QUOTA_KINDS],
    /// Лимиты по видам. Лимит ниже текущего usage допустим
    /// (cgroups-семантика: отказ получают новые заряды, живое не
    /// отнимается), [`TG_QUOTA_CAPS`] — параметр, а не счётчик.
    pub limit: [u64; TG_QUOTA_KINDS],
}

impl TaskGroupRecord {
    /// Лимит вида `kind` (без проверки границ — только внутреннее
    /// использование после валидации).
    pub fn limit_of(&self, kind: usize) -> u64 {
        self.limit[kind]
    }

    /// Потребление поддерева вида `kind`.
    pub fn usage_of(&self, kind: usize) -> u64 {
        self.usage[kind]
    }
}

/// Реестр групп задач: слоты с монотонными индексами (как `TcbTable`/
/// `AddressSpaceTable`).
pub struct TaskGroupTable {
    slots: GenSlots<TaskGroupRecord>,
    /// Снятые группы с непогашенными зарядами. Остаток снятой группы
    /// (кадры, пережившие процесс, MAP_PIN) возвращается предкам, а не в
    /// пустоту (аудит 2026-12-19). Надгробие живёт, пока остаток не
    /// возвращён целиком; у группы без остатка его нет.
    released: Mutex<Vec<Tombstone>>,
}

/// Снятая группа, за которой ещё числятся заряды.
struct Tombstone {
    object_id: usize,
    parent: usize,
    usage: [u64; TG_QUOTA_KINDS],
}

impl TaskGroupTable {
    /// Таблица на `max_groups` групп за всё время жизни ядра.
    pub fn new(max_groups: usize) -> Self {
        Self {
            slots: GenSlots::new(max_groups),
            released: Mutex::new(Vec::with_capacity(max_groups)),
        }
    }

    /// Object id группы для владельческой записи процесса.
    pub const fn group_object_id(index: usize) -> usize {
        encode_object_id(TaskGroupKObj::OBJID, index)
    }

    /// Обратная проекция: object id -> индекс, если это `TaskGroupKObj`.
    pub fn group_from_object_id(object_id: usize) -> Option<usize> {
        (decode_object_type(object_id) == TaskGroupKObj::OBJID)
            .then(|| decode_object_index(object_id))
    }

    /// Число выданных индексов.
    pub fn allocated(&self) -> usize {
        self.slots.frontier()
    }

    /// Завести группу под родителем. Корень (`parent == None`) заводит
    /// только boot — заряды GROUPS при этом нет.
    ///
    /// Заряд [`TG_QUOTA_GROUPS`] родителю делает сама таблица (walk-up,
    /// лимит проверяется на всей цепочке) — инвариант нельзя доверить
    /// каждому вызывающему. Отказы: лимит GROUPS у цепочки, исчерпание
    /// таблицы.
    pub fn create(&self, parent: Option<usize>) -> Result<usize, TaskGroupError> {
        // Заряд ДО занятия слота: отказ не оставляет следов.
        if let Some(p) = parent {
            self.charge(p, TG_QUOTA_GROUPS, 1)?;
        }
        let Some(mut guard) = self.slots.claim() else {
            if let Some(p) = parent {
                self.refund(p, TG_QUOTA_GROUPS, 1);
            }
            return Err(TaskGroupError::Exhausted);
        };
        *guard = Some(TaskGroupRecord {
            parent,
            usage: [0; TG_QUOTA_KINDS],
            limit: [TG_QUOTA_UNLIMITED; TG_QUOTA_KINDS],
        });
        Ok(Self::group_object_id(guard.index()))
    }

    /// Снапшот записи группы (владелец, usage, лимиты). `None` — записи
    /// нет: чужой тип, индекс за счётчиком или запись снята.
    pub fn record_of(&self, object_id: usize) -> Option<TaskGroupRecord> {
        *self.slot(object_id).ok()?
    }

    /// Шаг 24 (TASK_GROUP_KILL): поддерево группы как множество object id
    /// (своя группа + все потомки). Списки детей группы не ведёт
    /// (родительство иммутабельно, ребёнок знает родителя) — обход один
    /// проход по таблице, транзитивное замыкание по родителям. Записи
    /// снимаются между проходами редко (строгий destroy непустых
    /// запрещён) — отсутствующие родители в цепочке просто обрывают
    /// ветку.
    pub fn descendants(&self, object_id: usize) -> Vec<usize> {
        let mut out = Vec::new();
        out.push(object_id);
        // Кандидаты: (группа, родитель) — один проход, локи по одному.
        let mut table: Vec<(usize, Option<usize>)> = Vec::new();
        self.slots.for_each_live(|guard| {
            if let Some(rec) = guard.as_ref() {
                table.push((Self::group_object_id(guard.index()), rec.parent));
            }
        });
        // Транзитивное замыкание снизу вверх: ребёнок в поддереве, если
        // его родитель в поддереве. Фиксированный верхний проход — число
        // уровней вложенности ограничено глубиной таблицы, а циклы в
        // родительских цепочках исключены `create` (дерево строится
        // только сверху вниз).
        loop {
            let mut grew = false;
            for (group, parent) in table.iter() {
                let Some(parent) = parent else {
                    continue;
                };
                if out.contains(parent) && !out.contains(group) {
                    out.push(*group);
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        out
    }

    /// Установить лимит вида. Лимит ниже текущего usage допустим
    /// (cgroups-семантика: живое не отнимается, отказ получают новые
    /// заряды). [`TG_QUOTA_CAPS`] со значением 0 отвергается вызывателем
    /// (`AS_CREATE` применяет его к кап-таблицам — нулевой размер
    /// бессмысленен).
    pub fn set_limit(
        &self,
        object_id: usize,
        kind: usize,
        limit: u64,
    ) -> Result<(), TaskGroupError> {
        if kind >= TG_QUOTA_KINDS {
            return Err(TaskGroupError::BadQuota(kind));
        }
        let mut guard = self.slot(object_id)?;
        let rec = guard.as_mut().ok_or(TaskGroupError::NoSuchGroup(object_id))?;
        rec.limit[kind] = limit;
        Ok(())
    }

    /// How much of `kind` the group `object_id` can still be charged:
    /// the smallest `limit - usage` on its chain to the root (the walk
    /// `charge` checks). A snapshot, no locks held: a concurrent charge
    /// may take part of it (`POOL_QUERY`'s word, 2026-12-09).
    pub fn headroom(&self, object_id: usize, kind: usize) -> Option<u64> {
        if kind >= TG_QUOTA_KINDS {
            return None;
        }
        let path = self.chain(object_id).ok()?;
        path.iter().try_fold(u64::MAX, |least, oid| {
            let rec = self.record_of(*oid)?;
            Some(least.min(rec.limit[kind].saturating_sub(rec.usage[kind])))
        })
    }

    /// Самый важный приоритет, разрешённый задачам группы `object_id`:
    /// строжайший [`TG_QUOTA_PRIO`] на пути к корню (`0` — лимита нет).
    /// Локи по одному, без аллокаций.
    pub fn best_prio(&self, object_id: usize) -> Result<u64, TaskGroupError> {
        let mut best = 0;
        let mut current = Some(object_id);
        while let Some(oid) = current {
            let guard = self.slot(oid)?;
            let rec = guard.as_ref().ok_or(TaskGroupError::NoSuchGroup(oid))?;
            let limit = rec.limit[TG_QUOTA_PRIO];
            if limit != TG_QUOTA_UNLIMITED {
                best = best.max(limit);
            }
            current = rec.parent;
        }
        Ok(best)
    }

    /// Заряд `amount` единиц вида `kind` группе и всем её предкам
    /// (walk-up): цепочка собирается без локов (родительство иммутабельно),
    /// затем локи всех узлов берутся снизу вверх, лимиты проверяются на
    /// всей цепочке ДО инкремента — отказ не трогает ни одного счётчика.
    ///
    /// [`TG_QUOTA_CAPS`] — не счётчик: заряд этого вида — ошибка
    /// (воспитание лимитов кап-таблиц идёт через `AS_CREATE`).
    pub fn charge(
        &self,
        object_id: usize,
        kind: usize,
        amount: u64,
    ) -> Result<(), TaskGroupError> {
        if kind >= TG_QUOTA_KINDS {
            return Err(TaskGroupError::BadQuota(kind));
        }
        if amount == 0 {
            return Ok(());
        }
        let path = self.chain(object_id)?;
        // Локи всех узлов цепочки в порядке «лист -> корень» (см. доку
        // модуля): канонический порядок исключает цикл. Пропавший по
        // дороге узел (ревокация капа группы) — честный NoSuchGroup.
        let mut guards: Vec<GenGuard<'_, TaskGroupRecord>> = Vec::new();
        crate::fallible::reserve(&mut guards, path.len()).map_err(|_| TaskGroupError::OutOfMemory)?;
        for oid in &path {
            let Ok(guard) = self.slot(*oid) else {
                return Err(TaskGroupError::NoSuchGroup(*oid));
            };
            if guard.is_none() {
                return Err(TaskGroupError::NoSuchGroup(*oid));
            }
            guards.push(guard);
        }
        // Проверка лимитов на всей цепочке ДО инкремента: отказ
        // (guards дропнуты) не оставляет частичного списания.
        for guard in &guards {
            let rec = guard.as_ref().expect("живость проверена при взятии");
            let available = rec.limit[kind].saturating_sub(rec.usage[kind]);
            if available < amount {
                return Err(TaskGroupError::Quota {
                    kind,
                    requested: amount,
                    available,
                });
            }
        }
        for guard in &mut guards {
            let rec = guard.as_mut().expect("живость проверена при взятии");
            rec.usage[kind] = rec.usage[kind].saturating_add(amount);
        }
        Ok(())
    }

    /// Возврат `amount` единиц вида `kind` (walk-up, сатурация к нулю).
    ///
    /// Ошибок не сообщает (паттерн `PoolTable::refund`): возврат идёт
    /// по путям отката, где исходный сбой уже сообщён вызывающему.
    /// Превышение над зарядом невозможно при правильных парах
    /// заряд/возврат; сатурация — страховка от двойного возврата.
    pub fn refund(&self, object_id: usize, kind: usize, amount: u64) {
        if kind >= TG_QUOTA_KINDS || amount == 0 {
            return;
        }
        // Parent links are immutable. Walk one slot at a time; neither
        // a temporary path nor recursion is needed when reclaiming memory.
        let mut current = Some(object_id);
        while let Some(oid) = current {
            current = match self.slot(oid) {
                Ok(mut guard) => match guard.as_mut() {
                    Some(rec) => {
                        rec.usage[kind] = rec.usage[kind].saturating_sub(amount);
                        rec.parent
                    }
                    None => self.refund_released(oid, kind, amount),
                },
                Err(_) => self.refund_released(oid, kind, amount),
            };
        }
    }

    /// Снять запись группы; вернуть её последним содержимым.
    ///
    /// Строгая пустота: живые члены (`usage[PROCS] > 0`) или дочерние
    /// группы (`usage[GROUPS] > 0`) — [`TaskGroupError::NotEmpty`]
    /// (kill-группы в ядре нет: смерть задач — у держателей их капов,
    /// «ядро — нотариус»). Заряд GROUPS родителю возвращает сама
    /// таблица — симметрично `create`.
    ///
    /// Остаток других видов (кадры, пережившие процесс) переходит в
    /// надгробие ДО снятия записи: нет памяти под него — отказ
    /// [`TaskGroupError::OutOfMemory`], группа остаётся как была.
    pub fn release(&self, object_id: usize) -> Result<TaskGroupRecord, TaskGroupError> {
        let mut guard = self.slot(object_id)?;
        let rec = (*guard).ok_or(TaskGroupError::NoSuchGroup(object_id))?;
        if rec.usage[TG_QUOTA_PROCS] > 0 || rec.usage[TG_QUOTA_GROUPS] > 0 {
            return Err(TaskGroupError::NotEmpty);
        }
        if let Some(parent) = rec.parent {
            if rec.usage.iter().any(|&n| n > 0) {
                // Под локом ячейки: возврат, ждущий её, увидит уже надгробие.
                let mut released = self.released.lock();
                crate::fallible::reserve(&mut released, 1).map_err(|_| TaskGroupError::OutOfMemory)?;
                released.push(Tombstone { object_id, parent, usage: rec.usage });
            }
            *guard = None;
            drop(guard);
            self.refund(parent, TG_QUOTA_GROUPS, 1);
        } else {
            *guard = None;
        }
        Ok(rec)
    }

    /// Возврат заряда снятой группе: остаток в надгробии уменьшается,
    /// погашенное целиком снимается. Ответ — родитель, которому вернуть
    /// дальше; `None` — группа не снималась, была корнем или погашена.
    fn refund_released(&self, object_id: usize, kind: usize, amount: u64) -> Option<usize> {
        let mut released = self.released.lock();
        let at = released.iter().position(|t| t.object_id == object_id)?;
        let tomb = &mut released[at];
        tomb.usage[kind] = tomb.usage[kind].saturating_sub(amount);
        let parent = tomb.parent;
        if tomb.usage.iter().all(|&n| n == 0) {
            released.swap_remove(at);
        }
        Some(parent)
    }

    /// Снятых групп с непогашенным остатком (диагностика, тесты).
    pub fn residual_groups(&self) -> usize {
        self.released.lock().len()
    }

    /// Цепочка узлов «группа -> корень» (без локов: родительство
    /// иммутабельно). Каждый узел обязан существовать.
    fn chain(&self, object_id: usize) -> Result<Vec<usize>, TaskGroupError> {
        let mut path = Vec::new();
        let mut current = object_id;
        loop {
            let Some(rec) = self.record_of(current) else {
                return Err(TaskGroupError::NoSuchGroup(current));
            };
            crate::fallible::reserve(&mut path, 1).map_err(|_| TaskGroupError::OutOfMemory)?;
            path.push(current);
            match rec.parent {
                Some(parent) => current = parent,
                None => return Ok(path),
            }
        }
    }

    fn slot(&self, object_id: usize) -> Result<GenGuard<'_, TaskGroupRecord>, TaskGroupError> {
        let index = Self::group_from_object_id(object_id)
            .ok_or(TaskGroupError::NoSuchGroup(object_id))?;
        self.slots
            .lock(index)
            .ok_or(TaskGroupError::NoSuchGroup(object_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::encode_object_id;
    use crate::kobject::SyncKObj;

    fn table(max: usize) -> TaskGroupTable {
        TaskGroupTable::new(max)
    }

    /// Приоритет ограничивает строжайший лимит цепочки: потомок может
    /// ужесточить его, но не ослабить; у соседа — только общий предок.
    #[test]
    fn the_strictest_priority_on_the_chain_binds() {
        let t = table(8);
        let root = t.create(None).unwrap();
        let bound = t.create(Some(root)).unwrap();
        let child = t.create(Some(bound)).unwrap();
        let other = t.create(Some(root)).unwrap();
        t.set_limit(bound, TG_QUOTA_PRIO, 96).unwrap();
        assert_eq!(t.best_prio(child), Ok(96), "лимит предка действует");
        t.set_limit(child, TG_QUOTA_PRIO, 0).unwrap();
        assert_eq!(t.best_prio(child), Ok(96), "потомок его не ослабит");
        t.set_limit(child, TG_QUOTA_PRIO, 120).unwrap();
        assert_eq!(t.best_prio(child), Ok(120), "но ужесточит");
        assert_eq!(t.best_prio(bound), Ok(96), "предка это не касается");
        assert_eq!(t.best_prio(other), Ok(0));
        t.set_limit(child, TG_QUOTA_PRIO, TG_QUOTA_UNLIMITED).unwrap();
        assert_eq!(t.best_prio(child), Ok(96), "«без лимита» — не строжайший");
        t.release(child).unwrap();
        assert_eq!(t.best_prio(child), Err(TaskGroupError::NoSuchGroup(child)));
    }

    #[test]
    fn root_and_child_creation_charges_parent_groups() {
        let t = table(8);
        let root = t.create(None).unwrap();
        let child = t.create(Some(root)).unwrap();
        // Заряд GROUPS виден у родителя walk-up (у корня — через цепочку).
        assert_eq!(t.record_of(child).unwrap().usage[TG_QUOTA_GROUPS], 0);
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_GROUPS], 1);
        let grand = t.create(Some(child)).unwrap();
        assert_eq!(t.record_of(child).unwrap().usage[TG_QUOTA_GROUPS], 1);
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_GROUPS], 2);
        assert_eq!(t.allocated(), 3);
        // Кодировка: object id несёт тип и индекс.
        assert_eq!(
            TaskGroupTable::group_from_object_id(child),
            Some(TaskGroupTable::group_from_object_id(child).unwrap())
        );
        assert_eq!(
            TaskGroupTable::group_object_id(TaskGroupTable::group_from_object_id(child).unwrap()),
            child
        );
        let _ = grand;
        // Приоритет: у новой группы лимита нет.
        assert_eq!(t.best_prio(grand), Ok(0));
    }

    #[test]
    fn foreign_type_and_unknown_index_are_not_groups() {
        let t = table(8);
        let root = t.create(None).unwrap();
        let foreign = encode_object_id(SyncKObj::OBJID, 0);
        assert_eq!(TaskGroupTable::group_from_object_id(foreign), None);
        for bogus in [foreign, root + 5] {
            assert_eq!(
                t.record_of(bogus),
                None,
                "чужой тип/индекс за счётчиком — записи нет"
            );
            assert_eq!(
                t.charge(bogus, TG_QUOTA_MEM, 1),
                Err(TaskGroupError::NoSuchGroup(bogus))
            );
            assert_eq!(
                t.release(bogus),
                Err(TaskGroupError::NoSuchGroup(bogus))
            );
        }
    }

    #[test]
    fn charge_metadata_oom_never_partially_charges_ancestors() {
        let t = table(8);
        let root = t.create(None).unwrap();
        let child = t.create(Some(root)).unwrap();
        for n in 0..2 {
            crate::fallible::fail_growth_after(n);
            assert_eq!(t.charge(child, TG_QUOTA_MEM, 1), Err(TaskGroupError::OutOfMemory));
            assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_MEM], 0);
            assert_eq!(t.record_of(child).unwrap().usage[TG_QUOTA_MEM], 0);
        }
        t.charge(child, TG_QUOTA_MEM, 1).unwrap();
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_MEM], 1);
        assert_eq!(t.record_of(child).unwrap().usage[TG_QUOTA_MEM], 1);
    }

    #[test]
    fn charge_walking_up_checks_limit_at_every_level() {
        let t = table(8);
        let root = t.create(None).unwrap();
        let child = t.create(Some(root)).unwrap();
        let grand = t.create(Some(child)).unwrap();
        // Лимит корня ограничивает ВНУКА (walk-up), даже если у внука
        // лимита нет — cgroups v2: родитель жёстко режет поддерево.
        t.set_limit(root, TG_QUOTA_MEM, 10).unwrap();
        t.charge(grand, TG_QUOTA_MEM, 7).unwrap();
        assert_eq!(t.record_of(grand).unwrap().usage[TG_QUOTA_MEM], 7);
        assert_eq!(t.record_of(child).unwrap().usage[TG_QUOTA_MEM], 7);
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_MEM], 7);
        assert_eq!(
            t.charge(grand, TG_QUOTA_MEM, 4),
            Err(TaskGroupError::Quota {
                kind: TG_QUOTA_MEM,
                requested: 4,
                available: 3
            })
        );
        // Отказ не тронул ни одного счётчика цепочки.
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_MEM], 7);
        // Сиблинги суммируются в общего родителя (usage узла — поддерево).
        let sib = t.create(Some(root)).unwrap();
        t.charge(sib, TG_QUOTA_MEM, 3).unwrap();
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_MEM], 10);
        assert_eq!(
            t.charge(sib, TG_QUOTA_MEM, 1),
            Err(TaskGroupError::Quota {
                kind: TG_QUOTA_MEM,
                requested: 1,
                available: 0
            }),
            "перебор поддерева против корневого лимита"
        );
    }

    #[test]
    fn zero_limit_denies_everything_and_refund_restores_budget() {
        let t = table(8);
        let root = t.create(None).unwrap();
        t.set_limit(root, TG_QUOTA_WORKERS, 2).unwrap();
        t.charge(root, TG_QUOTA_WORKERS, 1).unwrap();
        t.refund(root, TG_QUOTA_WORKERS, 1);
        t.charge(root, TG_QUOTA_WORKERS, 2).unwrap();
        t.refund(root, TG_QUOTA_WORKERS, 1);
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_WORKERS], 1);
        // Двойной возврат не уводит счётчик под ноль (сатурация).
        t.refund(root, TG_QUOTA_WORKERS, 5);
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_WORKERS], 0);
        // Лимит 0 — полный запрет новых зарядов.
        t.set_limit(root, TG_QUOTA_CHANNELS, 0).unwrap();
        assert_eq!(
            t.charge(root, TG_QUOTA_CHANNELS, 1),
            Err(TaskGroupError::Quota {
                kind: TG_QUOTA_CHANNELS,
                requested: 1,
                available: 0
            })
        );
    }

    #[test]
    fn limit_below_usage_is_allowed_but_denies_new_charges() {
        let t = table(8);
        let root = t.create(None).unwrap();
        t.set_limit(root, TG_QUOTA_MEM, 4).unwrap();
        t.charge(root, TG_QUOTA_MEM, 4).unwrap();
        // Опускаем лимит ниже потребления: живое не отнимается (cgroups).
        t.set_limit(root, TG_QUOTA_MEM, 2).unwrap();
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_MEM], 4);
        assert!(t.charge(root, TG_QUOTA_MEM, 1).is_err());
        // Возврат возвращает бюджет — и снова можно заряжать до нового
        // лимита (usage 1, лимит 2).
        t.refund(root, TG_QUOTA_MEM, 3);
        assert!(t.charge(root, TG_QUOTA_MEM, 1).is_ok());
        assert!(t.charge(root, TG_QUOTA_MEM, 1).is_err());
    }

    #[test]
    fn unlimited_default_and_bad_quota_kind() {
        let t = table(4);
        let root = t.create(None).unwrap();
        assert_eq!(
            t.record_of(root).unwrap().limit[TG_QUOTA_MEM],
            TG_QUOTA_UNLIMITED
        );
        // Неизвестный вид — ошибка, а не молчаливый нулевой слот.
        assert_eq!(
            t.set_limit(root, TG_QUOTA_KINDS, 1),
            Err(TaskGroupError::BadQuota(TG_QUOTA_KINDS))
        );
        assert_eq!(
            t.charge(root, usize::MAX, 1),
            Err(TaskGroupError::BadQuota(usize::MAX))
        );
        // Нулевой заряд — no-op без проверки лимита.
        t.set_limit(root, TG_QUOTA_MEM, 0).unwrap();
        assert!(t.charge(root, TG_QUOTA_MEM, 0).is_ok());
    }

    #[test]
    fn release_is_strict_and_refunds_parent_groups() {
        let t = table(8);
        let root = t.create(None).unwrap();
        let child = t.create(Some(root)).unwrap();
        let grand = t.create(Some(child)).unwrap();
        // Живой ребёнок — NotEmpty (по GROUPS).
        assert_eq!(t.release(child), Err(TaskGroupError::NotEmpty));
        // Живой член — NotEmpty (по PROCS).
        t.charge(grand, TG_QUOTA_PROCS, 1).unwrap();
        assert_eq!(t.release(grand), Err(TaskGroupError::NotEmpty));
        t.refund(grand, TG_QUOTA_PROCS, 1);
        // Пустой лист снимается и возвращает GROUPS родителю.
        let rec = t.release(grand).unwrap();
        assert_eq!(rec.parent, Some(child));
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_GROUPS], 1);
        assert_eq!(t.release(grand), Err(TaskGroupError::NoSuchGroup(grand)));
        let _ = t.release(child).unwrap();
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_GROUPS], 0);
        // Освобождённый слот переиспользуется под новым поколением:
        // id новой группы не совпадает со снятыми, фронтир не растёт.
        let again = t.create(Some(root)).unwrap();
        assert_ne!(again, grand);
        assert_ne!(again, child);
        assert_eq!(t.record_of(grand), None);
        assert_eq!(t.allocated(), 3);
    }

    /// A released group leaves nothing behind once its charges are back:
    /// the create/destroy cycle used to add one record per round, forever.
    #[test]
    fn a_released_group_is_remembered_only_while_it_owes() {
        let t = table(4);
        let root = t.create(None).unwrap();
        for _ in 0..1000 {
            let g = t.create(Some(root)).unwrap();
            t.release(g).unwrap();
        }
        assert_eq!(t.residual_groups(), 0, "nothing owed, nothing kept");

        // Frames outlive the group: the charge still walks to the root,
        // through a released parent too, and the records go with it.
        let mid = t.create(Some(root)).unwrap();
        let leaf = t.create(Some(mid)).unwrap();
        t.charge(leaf, TG_QUOTA_MEM, 5).unwrap();
        t.release(leaf).unwrap();
        t.release(mid).unwrap();
        assert_eq!(t.residual_groups(), 2);
        // The slots are reused meanwhile: the new groups owe nothing.
        let (a, b) = (t.create(Some(root)).unwrap(), t.create(Some(root)).unwrap());
        t.refund(leaf, TG_QUOTA_MEM, 2);
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_MEM], 3);
        assert_eq!(t.residual_groups(), 2);
        t.refund(leaf, TG_QUOTA_MEM, 3);
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_MEM], 0);
        assert_eq!(t.residual_groups(), 0);
        for g in [a, b] {
            assert_eq!(t.record_of(g).unwrap().usage, [0; TG_QUOTA_KINDS]);
        }
    }

    #[test]
    fn a_release_without_memory_for_the_residue_changes_nothing() {
        let t = table(2);
        let root = t.create(None).unwrap();
        // Use up the space reserved at boot.
        for _ in 0..2 {
            let g = t.create(Some(root)).unwrap();
            t.charge(g, TG_QUOTA_MEM, 1).unwrap();
            t.release(g).unwrap();
        }
        let g = t.create(Some(root)).unwrap();
        t.charge(g, TG_QUOTA_MEM, 1).unwrap();
        crate::fallible::fail_next_growth();
        assert_eq!(t.release(g), Err(TaskGroupError::OutOfMemory));
        assert_eq!(t.record_of(g).unwrap().usage[TG_QUOTA_MEM], 1);
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_GROUPS], 1);
        t.release(g).unwrap();
    }

    #[test]
    fn exhausted_table_refunds_parent_charge() {
        let t = table(2);
        let root = t.create(None).unwrap();
        let child = t.create(Some(root)).unwrap();
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_GROUPS], 1);
        assert_eq!(t.create(Some(child)), Err(TaskGroupError::Exhausted));
        // Откат занятия слота вернул заряд GROUPS родителю.
        assert_eq!(
            t.record_of(root).unwrap().usage[TG_QUOTA_GROUPS],
            1,
            "отказ исчерпания не должен удваивать заряд"
        );
        let _ = t.release(child).unwrap();
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_GROUPS], 0);
    }

    #[test]
    fn groups_limit_denies_children_before_slot_is_taken() {
        let t = table(8);
        let root = t.create(None).unwrap();
        let child = t.create(Some(root)).unwrap();
        t.set_limit(root, TG_QUOTA_GROUPS, 1).unwrap();
        // У корня уже один ребёнок: внук запрещён корневым лимитом.
        assert_eq!(
            t.create(Some(child)),
            Err(TaskGroupError::Quota {
                kind: TG_QUOTA_GROUPS,
                requested: 1,
                available: 0
            })
        );
        assert_eq!(t.allocated(), 2, "слот не занят");
    }

    #[test]
    fn concurrent_charges_in_disjoint_subtrees_do_not_deadlock() {
        // Два поддерева под одним корнем: списания идут параллельно,
        // канонический порядок «лист -> корень» выстраивает их в
        // очередь на общем предке, взаимной блокировки нет.
        let t = alloc::sync::Arc::new(table(8));
        let root = t.create(None).unwrap();
        let left = t.create(Some(root)).unwrap();
        let right = t.create(Some(root)).unwrap();
        std::thread::scope(|s| {
            let tl = alloc::sync::Arc::clone(&t);
            s.spawn(move || {
                for _ in 0..200 {
                    tl.charge(left, TG_QUOTA_MEM, 1).unwrap();
                    tl.refund(left, TG_QUOTA_MEM, 1);
                }
            });
            for _ in 0..200 {
                t.charge(right, TG_QUOTA_MEM, 1).unwrap();
                t.refund(right, TG_QUOTA_MEM, 1);
            }
        });
        assert_eq!(t.record_of(root).unwrap().usage[TG_QUOTA_MEM], 0);
    }
}
