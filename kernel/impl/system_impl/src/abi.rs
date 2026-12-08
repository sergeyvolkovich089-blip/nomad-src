//! Пользовательский ABI сисколлов: номера и раскладка аргументов.
//!
//! Всё, что видит userspace, собрано в одном файле, чтобы поверхность можно
//! было просмотреть целиком. Аргументы приходят через
//! `SyscallFrame::syscall_args` (`[usize; 6]`), результат — через
//! `set_syscall_result`: значение при успехе и `-(код ошибки)` при отказе
//! (кодировка — `crate::syserr`).
//!
//! # Хендлы капов
//!
//! Кап-аргумент — полный хендл ABI `(тип KOBJ << 48) | индекс`
//! (`CapId::handle`). Род капа (владение или ссылка) ВСЕГДА явен: аргументом
//! `kind` либо самим номером сискола. Фолбэк «сначала owned, потом refs»
//! запрещён — индексные пространства owned и refs одного типа независимы и
//! перекрываются, поэтому `CapId::<SyncKObj>::new(3)` может быть жив в обоих
//! одновременно, и фолбэк молча взял бы не тот кап.
//!
//! # Возврат нескольких значений
//!
//! Он идёт в user-буфер через `UserSlice<Write>` (контракт границы из
//! `system_types::userptr`), а в регистре результата остаётся один хендл или
//! статус. В этой итерации таких сисколлов нет: cap- и sleep-группы — чистый
//! регистровый ABI.

/// Отчеканить производную ссылку: `CAP_MINT(src_handle, kind, rights_bits, badge) -> ref_handle`.
pub const SYS_CAP_MINT: usize = 1;
/// Закрыть ссылку: `CAP_DESTROY(handle)`.
pub const SYS_CAP_DESTROY: usize = 2;
/// Снять владение: `CAP_DESTROY_OWNED(handle)`; отказ `HasReferences`, пока живы ссылки.
pub const SYS_CAP_DESTROY_OWNED: usize = 3;
/// Спросить права: `CAP_RIGHTS(handle, kind) -> rights_bits`.
pub const SYS_CAP_RIGHTS: usize = 4;
/// v3/п.20: отозвать владение и погасить ВСЕ ссылки на объект во всех
/// процессах: `CAP_REVOKE(owned_handle)`; результат — число погашенных ссылок.
/// Минимальный revoke (глубина деривации ≤ 2: делегирует только init).
pub const SYS_CAP_REVOKE: usize = 7;

/// v3/п.19: прочитать таблицу ресурсов загрузчика:
/// `BOOT_INFO_QUERY(selector, user_ptr, len) -> скопировано_байт`.
/// `selector < badge::COUNT` — видовые записи этого бейджа;
/// `selector >= badge::COUNT` — единственная запись по индексу
/// (`selector - badge::COUNT`). `len == 0` — вернуть размер выборки в байтах
/// (двухфазный запрос без аллокации).
pub const SYS_BOOT_INFO_QUERY: usize = 6;

/// Создать хендл сна: `SLEEP_HANDLE_CREATE() -> owned_handle`.
pub const SYS_SLEEP_HANDLE_CREATE: usize = 16;
/// Уснуть на хендле: `SLEEP_WAIT(handle, kind, deadline) -> badge_word` либо блокирует.
pub const SYS_SLEEP_WAIT: usize = 17;
/// Разбудить: `SLEEP_WAKE(handle, kind, badge_word)`; биты результата — [`WAKE_WOKE`], [`WAKE_CROSS_CORE`].
pub const SYS_SLEEP_WAKE: usize = 18;
/// Добровольный выход задачи: `TASK_EXIT(status)` — не возвращается.
/// Пункт 7: kill-путь (reap + teardown) вместо возврата в юзер.
pub const SYS_TASK_EXIT: usize = 5;

// ---------- Task-группа: программы и потоки из юзерспейса ----------
//
// Прежде в ABI не было НИ ОДНОГО пути создать задачу из пользовательского
// пространства: единственную задачу процесса заводил boot (модуль 0), и
// многопоточность юзерспейса была недостижима. Группа закрывает разрыв.
//
// МОДЕЛЬ (шаг 20, решение пользователя): TCB и планировочный контекст
// РАЗДЕЛЬНЫ. Семантика — «программа с потоками»: у них общая память
// (AS процесса-владельца), но контексты со своими регистрами, стеками
// и TLS делят один TCB. Ядро ELF НЕ парсит: адрес входа и стек контекста
// сообщает пользовательский загрузчик (`TASK_CTX_REGS`).
//
// 1. `TASK_CREATE` заводит TCB (программу) — контейнер без собственного
//    исполнения: ни kernel-стека, ни кадра, ни состояния планировщика.
// 2. `TASK_CTX_CREATE` заводит планировочный контекст (поток) под TCB:
//    kernel-стек + XSAVE-кадр через arch-клей, запись реестра в Init.
//    Контекстов у одного TCB — сколько позволят ресурсы и квоты.
// 3. `TASK_CTX_REGS` настраивает стартовые регистры контекста
//    (вход/стек/аргументы) — до этого контекст нельзя запустить.
// 4. `TASK_TLS` привязывает TLS-vmap с установкой регистра базы
//    (x86-64: FS).
// 5. `TASK_START` отдаёт контекст планировщику (Init -> Ready).

/// Завести TCB (программу) в процессе-владельце AS:
/// `TASK_CREATE(as_handle, as_kind) -> tcb_handle`.
///
/// Полномочие — AS-кап с правом `MAP`: держатель решает, в чьей памяти
/// живёт программа (обычно своя таблица; посредник с REF-капом может
/// завести программу и чужому процессу — модель загрузчика модулей).
/// TCB — контейнер: контексты (потоки) заводит [`SYS_TASK_CTX_CREATE`],
/// и они ДЕЛЯТ память процесса-владельца. Результат — владельческий кап
/// `TcbKObj` у ВЫЗЫВАЮЩЕГО: создатель держит управление, mint/grant
/// передают якорь дальше.
pub const SYS_TASK_CREATE: usize = 8;

/// Завести планировочный контекст (поток) под TCB:
/// `TASK_CTX_CREATE(tcb_handle, tcb_kind, prio) -> ctx_handle`.
///
/// Полномочие — TCB-кап с правом `WRITE` (контекст меняет программу).
/// Контекст наследует процесс-владельца TCB (общая память), получает
/// собственные kernel-стек и XSAVE-кадр arch-клея и запись реестра в
/// состоянии `Init` (home = ядро вызывателя). Пользовательских
/// регистров у него ещё НЕТ — до [`SYS_TASK_CTX_REGS`] контекст
/// неотличим от неинициализированного. Счётчик задач владельца + 1
/// (контракт п.7: kill-путь владельца). Результат — владельческий кап
/// `TaskKObj` у ВЫЗЫВАЮЩЕГО. `prio <= 2^20-1` (полоса тени реестра).
pub const SYS_TASK_CTX_CREATE: usize = 9;

/// Настроить регистры контекста:
/// `TASK_CTX_REGS(ctx_handle, ctx_kind, entry, user_stack, arg0, arg1)`.
///
/// Право `WRITE` на капе контекста. Ядро ELF не парсит: адрес входа и
/// стек юзера сообщает загрузчик юзерспейса — то место, где контекст
/// начнёт исполняться. `arg0`/`arg1` — два стартовых аргумента ABI
/// (x86-64: rdi/rsi; например функция+данные потока или argc/argv
/// программы). Контракт: `entry != 0` и выровнен на 16 (трамплин),
/// `user_stack != 0`; только `Init`-контекст (после старта —
/// `TASK_NOT_INIT`: смена регистров под исполняющейся задачей — гонка).
pub const SYS_TASK_CTX_REGS: usize = 10;

/// Привязать TLS контекста: `TASK_TLS(ctx_handle, ctx_kind, tls_va)` —
/// право `WRITE`.
///
/// «Привязка vmap»: `tls_va` обязан быть живым отображением в AS
/// процесса-владельца контекста (ядро сверяет таблицы трансляцией —
/// `MEM_MAP` остаётся единственной точкой отображений; отвязка vmap
/// позже оставит контексту фолт по доступу — гасит фолт-контракт п.6).
/// Установка регистров: база сегмента TLS кладётся в кадр контекста
/// (x86-64: FS, MSR IA32_FS_BASE пишут трамплин/эпилоги на каждом
/// входе в юзер) и в поле TCB. Только для Init-контекстов: после
/// старта — `TASK_NOT_INIT` (смена базы под исполняющейся задачей —
/// гонка).
pub const SYS_TASK_TLS: usize = 11;

/// Запустить контекст: `TASK_START(ctx_handle, ctx_kind)` — право `SCHED`.
///
/// Требует настроенных регистров ([`SYS_TASK_CTX_REGS`]) — иначе
/// `TASK_NO_REGS`: ядро не парсит ELF, вход должен быть сообщён явно.
/// `Init → Ready` + постановка в ready-очередь. Контекст приписан (home)
/// ядру, где его создали: очередь у точки входа одна, поэтому вызов с
/// чужого ядра честно отклоняется `REG_NOT_OWNER`. Повторный старт уже
/// запущенного/умершего контекста — `TASK_NOT_INIT`.
pub const SYS_TASK_START: usize = 12;

// ---------- URPC-транспорт (шаг 23): донат воркера по идеям URPC ----------
//
// Модель (Bershad/Anderson/Lazowska/Levy, URPC, ACM TOCS 9(2), 1991;
// адаптация под микроядро):
//
// 1. ДАННЫЕ не ходят через ядро: кольцо сообщений живёт в памяти,
//    попарно расшаренной через `MEM_ALLOC` + двойной `MEM_MAP` (AS-кап —
//    «право посредника положить общее кольцо URPC в адресное пространство
//    клиента» — уже в ABI `MEM_MAP`). Данные и типы проверяют стабы
//    юзерспейса — копирование ядром не нужно и не достаточно (§3.2 статьи).
// 2. ЯДРО — только реаллокация исполнителя: единственная механика,
//    которой ядру положено заниматься в транспортe — перенос ВОЛНЕРА
//    в чужое адресное пространство. `WORKER_DONATE` — это
//    Processor.Donate статьи: воркер мигрирует в процесс-приёмник и
//    входит в ЗАРАНЕЕ зарегистрированную им точку (`UPCALL_REGISTER`);
//    `WORKER_RETURN` возвращает его ровно к точке доната.
// 3. ПАРНОСТЬ и авторизация: донат-эндпоинт — REF-кап AS-приёмника с
//    правом `DONATE`; кольцо — REF-капы диапазона кадров. Раздачу
//    endpoint'ов делает загрузчик (init-«кассир») через `CAP_MINT_INTO`
//    (модель CNode-капа seL4), пока дети не исполняются.
// 4. ЗАЙМЫ: принятый воркер НЕ списывается из квоты WORKERS приёмника
//    (воркер остаётся в квоте донора — work-conserving), но ограничен
//    отдельной квотой `TG_QUOTA_LOANS` группы приёмника. Глубина цепочки
//    донатов (A→B→C) — `system_types::task::MAX_DONATION_DEPTH`.

/// Зарегистрировать upcall-точку процесса:
/// `UPCALL_REGISTER(entry, user_stack)` — для СВОЕГО процесса (без капа:
/// операция над собой). Именно в эту точку ядро заводит ДОНАТ-воркеры
/// (`WORKER_DONATE`): вход получает rdi = бейдж донат-капа (различение
/// каналов/клиентов, Zircon-модель), rsi = донор (ключ ProcessId).
/// Повторная регистрация перезаписывает (обновление рантайма).
pub const SYS_IPC_UPCALL_REGISTER: usize = 13;

/// Задонатить текущий воркер приёмнику:
/// `WORKER_DONATE(as_handle, as_kind)` — REF/owned-кап AS-приёмника
/// с правом `DONATE`. Пользовательские данные едут в общей памяти (кольцо
/// URPC) — ролям регистров остаётся только адресация.
///
/// Ядро: заряд займа `TG_QUOTA_LOANS` группе приёмника → сохранить
/// пользовательский кадр воркера в стек донатов → переключить CR3 на AS
/// приёмника → выставить кадр на зарегистрированную upcall-точку
/// (rdi = бейдж капа, rsi = донор). Возврат сисколла (rax=0) происходит
/// УЖЕ в приёмнике — это и есть upcall. Пока воркер в приёмнике, его
/// сисколлы резолвят кап-таблицы ПРИЁМНИКА (изоляция: код обработчика не
/// может потратить авторитеты донора), а kill/квоты остаются за
/// владельцем-донором. Отказы: `IPC_NO_UPCALL` (точка не зарегистрирована),
/// `PROC_SAME_PROCESS` (донат себе — это обычный вызов),
/// `IPC_DONATE_DEPTH` (цепочка глубже MAX_DONATION_DEPTH),
/// `TASK_GROUP_QUOTA` (лимит займов группы приёмника).
pub const SYS_IPC_WORKER_DONATE: usize = 14;

/// Вернуть заимствованный воркер на один уровень доната:
/// `WORKER_RETURN(status)` — снимок кадра восстанавливается (воркер
/// продолжится ровно с точки доната, rax = `status`), CR3 возвращается
/// к процессу предыдущего уровня, заём `TG_QUOTA_LOANS` группы приёмника
/// возвращается. Без активного доната — `IPC_NO_DONATION`.
/// Пользовательские данные возврата — в общей памяти (кольцо URPC);
/// `status` — только код завершения обработки.
pub const SYS_IPC_WORKER_RETURN: usize = 15;

// ---------- Группы задач и квоты (шаг 22) ----------
//
// Механизм квот: иерархические группы задач (Fuchsia Jobs) + walk-up
// учёт cgroups v2 (списание поднимается к корню, лимит проверяется на
// каждом уровне, usage узла = потребление поддерева). Группа —
// kernel-объект за капабилити `TaskGroupKObj` (WRITE — дети/лимиты/
// процессы в группе, READ — наблюдение); kill-группы в ядре НЕТ —
// смерть задач остаётся у держателей их капов («ядро — нотариус»).
//
// Виды квот — именованные «символы» `TG_QUOTA_*` (зеркала — в
// `system_types::task_group` и libuserspace): память (страницы
// MEM_ALLOC-диапазонов), воркеры (планировочные контексты), программы
// (TCB), процессы, IPC-каналы, дочерние группы, пер-процессная квота
// кап-таблиц (наследуется новыми процессами группы). Заряд идёт в точке
// создания ресурса, возврат — в точке освобождения; пары перечислены
// в доке `system_impl::task_group`.

/// Завести дочернюю группу: `TASK_GROUP_CREATE(parent_handle, parent_kind)
/// -> group_handle`.
///
/// Полномочие — кап группы-родителя с правом `WRITE` (делегирование
/// подгрупп — mint с сужением от init). Заряд `TG_QUOTA_GROUPS` родителю
/// (walk-up: лимит проверяется на всей цепочке к корню) делает сама
/// таблица групп. Корневую группу заводит только boot (`create(None)` без
/// сисколла): безродительские группы в юзерспейсе заводить нельзя.
pub const SYS_TASK_GROUP_CREATE: usize = 28;

/// Удалить группу: `TASK_GROUP_DESTROY(group_handle, group_kind)` —
/// право `WRITE` (снятие владения капом).
///
/// Строгая семантика: при живых членах (процессах) или дочерних группах —
/// `TASK_GROUP_NOT_EMPTY` (kill-группы нет: смерть задач — у держателей
/// их капов; супервизор, создавший процессы, держит их AS/TCB-капы и
/// убирает их сам). Пустая группа снимается, заряд `TG_QUOTA_GROUPS`
/// родителю возвращается; индекс монотонен — устаревший хендл гасится
/// `TASK_GROUP_NO_SUCH`.
pub const SYS_TASK_GROUP_DESTROY: usize = 29;

/// Установить лимит: `TASK_GROUP_LIMIT(group_handle, group_kind, quota_kind, value)`
/// — право `WRITE`.
///
/// `quota_kind` — один из символов `TG_QUOTA_*`, `value` — `u64`;
/// `TG_QUOTA_UNLIMITED` снимает лимит. Лимит ниже текущего потребления
/// допустим (cgroups-семантика: живое не отнимается, отказ получают
/// новые заряды). Нулевой `TG_QUOTA_CAPS` — `BAD_ARGUMENT` (нулевые
/// кап-таблицы бессмысленны); лимиты прочих видов в 0 допустимы
/// (полный запрет новых зарядов).
pub const SYS_TASK_GROUP_LIMIT: usize = 30;

/// Запросить квоту: `TASK_GROUP_QUERY(group_handle, group_kind, quota_kind)`
/// -> `(rax = limit, rdx = usage)` — право `READ`.
///
/// Наблюдение без мутации (второй результат-регистр — как бейдж
/// `IPC_RECV`). `usage` — потребление ПОДдерева группы (walk-up учёт).
pub const SYS_TASK_GROUP_QUERY: usize = 31;

/// Текущее время: `TIME_NOW() -> тики` (п.8). Дедлайны SLEEP_WAIT —
/// абсолютные тики той же шкалы; частота — TIME_FREQ.
pub const SYS_TIME_NOW: usize = 20;
/// Частота шкалы времени: `TIME_FREQ() -> тиков/сек`.
pub const SYS_TIME_FREQ: usize = 21;
/// Привязать линию IRQ к хендлу сна: `IRQ_BIND(irq_handle, irq_kind, sync_handle, sync_kind, badge)`.
pub const SYS_IRQ_BIND: usize = 19;

/// Выделить диапазон кадров из пула: `MEM_ALLOC(pool_handle, pool_kind, order) -> frame_handle`.
///
/// Результат — владельческий кап `FrameRangeKObj`. Квота пула списывается
/// внутри выделения и возвращается при любом отказе.
pub const SYS_MEM_ALLOC: usize = 32;
/// Отобразить диапазон целиком: `MEM_MAP(frame_handle, frame_kind, as_handle, as_kind, va, rights_bits)`.
///
/// AS может принадлежать другому процессу — это и есть право посредника
/// положить общее кольцо URPC в адресное пространство клиента. Длина не
/// передаётся: отображается весь диапазон кадра.
pub const SYS_MEM_MAP: usize = 33;
/// Снять отображение: `MEM_UNMAP(as_handle, as_kind, va, len)`.
pub const SYS_MEM_UNMAP: usize = 34;
/// Завести пустое адресное пространство (новый процесс):
/// `AS_CREATE() -> as_handle`.
///
/// Замыкает конвейер загрузки исполняемого кода из юзерспейса (раньше
/// упирался в то, что новый процесс заводить мог только boot):
///
/// 1. `MEM_ALLOC` — диапазон кадров (память будущего кода);
/// 2. `MEM_MAP` диапазона в СВОЁ AS с `READ|WRITE` — окно загрузки:
///    загрузчик пишет код обычными stores (W^X действует на ОДНО
///    отображение: то же самое железо вправе лежать RX в чужом AS);
/// 3. `MEM_MAP` того же диапазона в НОВОЕ AS (аргумент — кап из этого
///    сисколла) с `READ|EXEC` — код программы;
/// 4. запись кода через окно, затем `MEM_UNMAP` окна;
/// 5. `TASK_CREATE(as_new)` → `TASK_CTX_CREATE` → `TASK_CTX_REGS` →
///    `TASK_TLS` → `TASK_START`.
///
/// Что заводится: запись `ProcessTable` (пустые кап-таблицы, счётчик
/// задач 0), пустое AS арх-клея (корень таблиц — кадр из системного
/// пула, верхняя половина — копия kernel-root), запись
/// `AddressSpaceTable` (владелец — НОВЫЙ процесс). Кап — ВЛАДЕЛЬЧЕСКИЙ,
/// у ВЫЗЫВАЮЩЕГО (загрузчик решает, что и куда отображать; mint
/// передаст право дальше). Новый процесс НЕ исполняется и о себе не
/// знает: контексты заводит `TASK_CREATE`/`TASK_CTX_CREATE` по капу,
/// смерть последней задачи — kill-путь (записи AS снимаются по
/// владельцу записи, AS разбирается teardown'ом).
///
/// Отказы: `MAP_OUT_OF_MEMORY` (кадр под корень таблиц), `PROC_EXHAUSTED`
/// (`max_procs`), `SPACE_EXHAUSTED` (`max_spaces`), `CAP_LIMIT` (квота
/// кап-таблиц вызывающего). Каждый — с полным откатом.
pub const SYS_AS_CREATE: usize = 36;
// Номер 35 был зарезервирован под `MEM_PROTECT` с шага 14: шов
// `VirtualMemory::protect` появился в шаге 24 — сисколл обнажён
// (смена PTE на месте + shootdown, окно без отображения не возникает).
/// Смена прав отображения на месте:
/// `MEM_PROTECT(as_handle, as_kind, va, len, rights_bits)` — №35.
///
/// Право `MAP` на AS-капе (как MEM_UNMAP). Права — поднабор READ/WRITE/EXEC
/// с W^X (`MemoryFlags::for_rights`); путь «unmap + map» не используется
/// сознательно: окно без отображения давало бы соседнему потоку того же
/// процесса фолт посреди перехода (CoW/W^X-переходы — главный клиент).
pub const SYS_MEM_PROTECT: usize = 35;

// ---------- Шаг 24: контроль над чужими задачами (супервизия) ----------
//
// Закрывает пробел «задачу может убить только она сама (TASK_EXIT) или
// фолт»: супервизору нечем остановить зависший сервис. Модель — Minix/
// Genode: смерть и фолт — СОБЫТИЯ, о которых ядро сообщает держателю
// капа задачи; модель исполнения — Zircon/seL4 (fault как сообщение).

/// Убить чужой контекст: `TASK_KILL(task, task_kind)` — право `SCHED`
/// на капе задачи.
///
/// Асинхронно (safe-point модель): НЕ-исполняющуюся задачу (Init/Ready/
/// Blocked/Faulted) диспетчер разбирает сразу после возврата сисколла
/// (kill-очередь); ИСПОЛНЯЮЩУЮСЯ на чужом ядре — её собственное ядро на
/// ближайшей безопасной точке (выход из сисколла / решение таймера о
/// вытеснении): кадр и стек жертвы принадлежат её CPU, трогать их
/// из-под другого ядра нельзя. Повторный вызов идемпотентен. Само-убийство
/// через TASK_KILL легально — путь совпадает с TASK_EXIT.
pub const SYS_TASK_KILL: usize = 38;

/// Подписаться на смерть задачи:
/// `TASK_EXIT_BIND(task, task_kind, target, target_kind, badge)` —
/// право `WRITE` на капе задачи.
///
/// По образцу IRQ_BIND: тип хендла-цели выбирает род доставки —
/// SyncKObj (право `WAIT` у вызывающего) — разбудить хендл сна бейджем;
/// ChannelKObj (право `READ`) — положить сообщение (значение — слово
/// смерти, бейдж — бейдж привязки). Слово смерти:
/// `TASK_DEATH_EXIT|статус` / `TASK_DEATH_KILL` / `TASK_DEATH_FAULT|вектор`.
/// Повторная привязка перезаписывает. Бейдж различает задачи при одной
/// очереди/канале супервизора на все сервисы (Zircon-модель) — «рестарт
/// упавшего драйвера» без опроса.
pub const SYS_TASK_EXIT_BIND: usize = 39;

/// Привязать канал/хендл фолта: `TASK_FAULT_BIND(task, task_kind, target,
/// target_kind, badge)` — право `WRITE` на капе задачи.
///
/// Фолт (вместо kill) останавливает задачу (состояние Faulted) и будит
/// обработчик тем же родом доставки, что и EXIT_BIND. Контроллер
/// супервизора НЕ требует реентерабельности: остановленная задача
/// ничего не исполняет, обработчик работает в своём контексте, решение
/// (продолжить/продолжить с новым rip/убить) — `TASK_RESUME`.
/// Сообщение: значение = вектор фолта, бейдж = бейдж привязки;
/// подробности (адрес, errcode, rip) — `TASK_FAULT_INFO`.
pub const SYS_TASK_FAULT_BIND: usize = 40;

/// Прочитать детали фолта остановленной задачи:
/// `TASK_FAULT_INFO(task, task_kind, buf, len) -> скопировано_байт` —
/// право `READ` на капе задачи.
///
/// Буфер (32 байта, 4×u64): вектор, errcode, rip, адрес (для #PF — CR2,
/// прочие векторы — 0). `len == 0` — двухфазный запрос размера.
/// Сообщение привязки несёт только вектор — подробности отдельно
/// (как и у BOOT_INFO_QUERY).
pub const SYS_TASK_FAULT_INFO: usize = 41;

/// Распорядиться остановленной фолтом задачей:
/// `TASK_RESUME(task, task_kind, action, rip)` — право `SCHED`.
///
/// * `RESUME_CONTINUE` — продолжить с rip фолта (регистры — снапшот
///   фолта, кадр полный);
/// * `RESUME_SET_RIP` — продолжить с нового rip (`rip`-аргумент;
///   регистры те же) — «прыгнуть в обработчик юзера»;
/// * `RESUME_KILL` — убить (закрывает цикл фолта; EXIT_BIND сработает
///   со словом `TASK_DEATH_KILL`).
///
/// Кросс-ядерно: не-исполняемую задачу её home-ядро ставит в ready-очередь
/// (mailbox + wake-IPI, как пробуждение с чужого ядра).
pub const SYS_TASK_RESUME: usize = 42;

/// Отдать квант добровольно: `TASK_YIELD()`.
///
/// Дешёвая точка вытеснения для длинных циклов юзера: диспетчер
/// переключает на лучшего кандидата (или возвращается к нам же).
/// Возврат — 0.
pub const SYS_TASK_YIELD: usize = 43;

/// Смена приоритета задачи: `TASK_SET_PRIO(task, task_kind, prio)` —
/// право `SCHED`.
///
/// Приоритет задаётся только при создании — хук `reprio` моста carbon
/// уже есть (boost/unboost из PI им пользуются). Меняет БАЗОВЫЙ
/// приоритет; бустнутая (PI) задача сохраняет эффективный до снятия
/// буста. На home-ядре задачи — сразу переставка ключей куч
/// (`RunQueue::reprio`); с чужого — запись и тень, ключи куч
/// переставит ближайший requeue (блок/пробуждение).
pub const SYS_TASK_SET_PRIO: usize = 44;

/// Убить всё поддерево сервиса: `TASK_GROUP_KILL(group, group_kind)` —
/// право `WRITE` на капе группы.
///
/// Остановка сервиса больше не зависит от держателей капов: группа —
/// структурный якорь поддерева (свои + дочерние группы), задача каждого
/// процесса поддерева получает kill-приговор той же safe-point-механикой,
/// что и TASK_KILL (возврат — число приговорённых задач). Записи групп
/// НЕ снимаются — квоты и структура остаются супервизору для разбора
/// (смерть последней задачи каждого процесса сработает сама).
pub const SYS_TASK_GROUP_KILL: usize = 45;

/// Принудительный отзыв воркера у приёмника: `WORKER_RECALL(worker,
/// worker_kind)` — право `SCHED` на капе задачи-воркера.
///
/// Шаг 23 записал это следующим шагом: приёмник держит чужой воркер,
/// донору нужно вернуть его против воли держателя. Асинхронно (safe-point
/// модель): безопасная точка воркера (выход из сисколла / решение
/// таймера о вытеснении) снимает верхнюю ступень стека донатов — снимок
/// кадра возвращается, заём группы приёмника возмещается, CR3 — к
/// процессу предыдущего уровня. Без активного доната — `IPC_NO_DONATION`.
pub const SYS_WORKER_RECALL: usize = 46;

/// Инспектция капа: `CAP_INFO(handle, kind, buf, len) -> скопировано_байт`.
///
/// Права НЕ требуются (вызывающий уже держит кап — тип он знает и так;
/// отладка и init-политика нуждаются в большем, чем CAP_RIGHTS).
/// Буфер (32 байта, 4×u64): тип объекта, права (u32) | род (бит 32:
/// 0 owned / 1 ref), бейдж, статус. Статус: для owned — число держателей
/// ссылки; для TaskKObj дополнительно (старшие биты) — код состояния
/// задачи (SH_*).
pub const SYS_CAP_INFO: usize = 47;

/// Снять привязку линии: `IRQ_UNBIND(irq_handle, irq_kind)` — право
/// `WRITE` (как IRQ_BIND).
///
/// Дисциплина парности: до шага 24 привязка была одноразовой — линия
/// навсегда оставалась зажатой. Снятие — только разбудить (бейдж копится
/// в очереди): ждущие пробуждаются следующей парой bind/signal.
pub const SYS_IRQ_UNBIND: usize = 53;
/// Подтвердить прерывание драйверу: `IRQ_ACK(irq_handle, irq_kind)` —
/// право `ACK` (EOI от драйвера, бит в наборе `IRQKObj::RIGHTS` с
/// первого шага — сисколла не было).
///
/// EOI локального контроллера от юзера: level-triggered линии драйвер
/// обслуживает ДЛИННО (маску сняли только после обработки в юзере),
/// kernel-диспетчер EOI делает сам сразу — этот сисколл нужен
/// level-triggered/MSI-источникам с обслуживанием вне handler'а.
pub const SYS_IRQ_ACK: usize = 54;

// ---------- Шаг 25: футекс (ключ — sync-объект), MSI-X, IRQ affinity ----------
//
// Футекс живёт НА sync-объекте ядра (хендл сна в ключе юзерспейса —
// ровно модель sleep-группы из доки `crate::sleep`): ядро добавляет
// только сверку значения слова (EAGAIN-семантика Linux) и таймаут —
// транспорт ожидания/пробуждения переиспользуется существующий.
//
// MSI-X вектор = динамическая IrqId-линия домена MSI (биекция с пулом
// векторов IDT) + IRTE бэкенда ремаппинга; драйвер программирует таблицу
// устройства сам (`MsixTable` по BAR). IRQ affinity — маршрут доставки
// линии на CPU: GSI (redirect-запись IO-APIC) или MSI (перезапись IRTE).

/// Уснуть на футекс-слове:
/// `FUTEX_WAIT(uaddr, expected, sync_handle, sync_kind, deadline)
/// -> badge_word` либо блокирует.
///
/// Слово футекса — 4 байта по `uaddr` (адрес юзера; сверка через
/// UserCopy под локом ячейки). Несовпадение со `expected` —
/// `FUTEX_VALUE_MISMATCH` (EAGAIN: конкурент успел сменить слово).
/// Пробуждение возвращает накопленный бейдж очереди; таймаут —
/// `FUTEX_TIMEOUT_BADGE` в бейдже.
pub const SYS_FUTEX_WAIT: usize = 55;
/// Разбудить ждущих футекса: `FUTEX_WAKE(sync_handle, sync_kind, count)
/// -> число разбуженных` — право `SIGNAL`.
///
/// Будит до `count` ждущих (каждый signal — ровно один, FIFO).
pub const SYS_FUTEX_WAKE: usize = 56;

/// Выделить MSI-X вектор устройства:
/// `MSI_ALLOC(device_handle, device_kind, cpu) -> (rax = msi_address,
/// rdx = msi_data)` — право `WRITE` на капе устройства.
///
/// Выделяет линию домена MSI (`IrqId`), пишет IRTE (SVT = ValidateSid
/// по BDF устройства) и возвращает сообщение для записи драйвером в
/// таблицу MSI-X устройства (`MsixRawEntry::from(MsiMessage)` создаёт
/// запись замаскированной). В таблицу вызывающего вставляется
/// владельческий кап `IRQKObj` линии — привязка к хендлу сна обычным
/// `IRQ_BIND`, EOI — `IRQ_ACK`. `cpu` — логический номер ядра-цели
/// (MSI приходит на LAPIC этого ядра); `usize::MAX` — на усмотрение
/// ядра (CPU 0).
pub const SYS_MSI_ALLOC: usize = 57;
/// Освободить MSI-X вектор: `MSI_FREE(irq_handle, irq_kind)` — право
/// `WRITE` на капе линии.
///
/// Гасит IRTE (not-present + IEC-инвалидация), возвращает хендл IRTE и
/// линию в пулы. Таблицу устройства раз маскирует драйвер сам. Кап
/// линии остаётся у вызывающего (линии глобальны — как GSI).
pub const SYS_MSI_FREE: usize = 58;
/// Перенаправить линию на CPU: `IRQ_AFFINITY(irq_handle, irq_kind, cpu)`
/// — право `WRITE` на капе линии.
///
/// GSI-линия — redirect-запись IO-APIC (вектор/триггер сохраняются);
/// MSI-линия — перезапись IRTE под новым пунктом назначения (сообщение
/// и таблица устройства НЕ меняются — ключ ремаппинга стабилен).
/// Доставка будит ждущего на ЕГО home-ядре (mailbox + wake-IPI) —
/// аффинность выбирает, ЧЬЙ LAPIC примет прерывание и чей кэш греет
/// kernel-путь.
pub const SYS_IRQ_AFFINITY: usize = 59;

/// Записать строку в boot-лог ядра: до 32 байт РЕГИСТРАМИ (4 × 8,
/// little-endian; NUL внутри — конец строки). Пользовательский указатель
/// не разыменовывается, поэтому нет ни usercopy, ни SMAP-проверок, ни
/// частичного чтения — строка целиком в словах вызова. Ответ — число
/// принятых байт. Единственный канал пользовательской диагностики до
/// появления консоли (PORT.md пробел №1): без него сервера пишут в
/// in-process кольцо, которое некому читать. Права не проверяются —
/// это отладочная плоскость, как и трассировка сисколлов ядра.
pub const SYS_LOG: usize = 60;

/// `IOPORT_READ8(cap, kind, offset)` — чтение байта по смещению внутри капа с READ.
pub const SYS_IOPORT_READ8: usize = 61;
/// `IOPORT_WRITE8(cap, kind, offset, value)` — запись байта внутри капа с WRITE.
pub const SYS_IOPORT_WRITE8: usize = 62;

/// `BOOT_CAP_LOOKUP(kind, devid, badge, phys)` — хендл уже выданного boot-капа.
pub const SYS_BOOT_CAP_LOOKUP: usize = 63;

/// `IOPORT_READ(cap, kind, offset, width)` — чтение 1/2/4 байт по смещению
/// внутри капа с READ. Весь доступ `[offset, offset + width)` обязан лежать
/// в окне капа (16-битные регистры PM1 ACPI, 32-битные — PCI CF8/CFC).
pub const SYS_IOPORT_READ: usize = 64;
/// `IOPORT_WRITE(cap, kind, offset, value, width)` — запись 1/2/4 байт
/// внутри капа с WRITE; `value` обязан помещаться в `width`.
pub const SYS_IOPORT_WRITE: usize = 65;
/// Derive a reference confined to a subwindow of I/O ports.
pub const SYS_IOPORT_SLICE: usize = 68;
/// Derive a frame reference restricted to a page-aligned subrange.
pub const SYS_MEM_SLICE: usize = 69;
/// Register MMIO, ports or IRQ resources under the boot root-group authority.
pub const SYS_RESOURCE_CLAIM: usize = 70;
/// Тождество капов (discrim): `CAP_SAME(h1, k1, h2, k2) -> 1 | 0` — называют
/// ли два капа вызывающего один объект ядра. Права не нужны; object id
/// наружу не выходит. Срез и его диапазон — один объект; бейдж и права не
/// сравниваются. Билет наблюдения `srv-exec` (DRIVER-MODEL §4.1).
pub const SYS_CAP_SAME: usize = 71;
/// Криптостойкие байты: `RANDOM(user_ptr, len) -> len` (len ≤ 256). Права не
/// нужны; не засеянный генератор — `UNAVAILABLE` (2026-12-08, random.rs).
pub const SYS_RANDOM: usize = 72;
/// Подмешать энтропию источника: `RANDOM_ADD(device, kind, user_ptr, len) ->
/// кредит_бит` — кап устройства с WRITE (virtio-rng); кредит — половина бит.
pub const SYS_RANDOM_ADD: usize = 73;
/// Анонимная память (правка 2026-12-08):
/// `MEM_ANON(pool, kinds, as, va, len, rights_bits) -> 0`,
/// `kinds = pool_kind | as_kind << 8`.
///
/// Выделить `len / 4096` страниц (любое число, `len` кратен 4К) из пула
/// (право `ALLOC`) и отобразить их подряд с `va` в AS (право `MAP`; AS
/// может быть чужим) с правами `rights_bits` (READ/WRITE/EXEC, W^X).
/// Капа нет: страницы принадлежат AS и возвращаются пулу при `MEM_UNMAP`
/// (любого поддиапазона) или разборе AS. Физически не смежны; обнулены.
/// Заряд `TG_QUOTA_MEM` — группе процесса-владельца AS. Отказ — без
/// следов (уже отображённое снимается, бюджеты возвращаются).
pub const SYS_MEM_ANON: usize = 74;
/// Перенести анонимные страницы между AS без копирования:
/// `MEM_MOVE(src_as, kinds, dst_as, src_va, dst_va, len) -> 0`,
/// `kinds = src_kind | dst_kind << 8 | rights_bits << 16`.
///
/// `[src_va, +len)` обязан целиком быть анонимной памятью src (иначе
/// `MAP_NOT_MAPPED`), `[dst_va, +len)` — целиком свободен в dst (иначе
/// `MAP_ALREADY_MAPPED`); оба AS-капа с правом `MAP`. Страницы
/// снимаются из src (барьер TLB до возврата) и ложатся в dst с правами
/// `rights_bits` (W^X); заряд `TG_QUOTA_MEM` переходит группе владельца
/// dst. Не больше [`MEM_MOVE_MAX_PAGES`] страниц за вызов (атомарно:
/// отказ возвращает всё на место). Конвейер загрузчика: `MEM_ANON` в своё
/// AS (RW), запись образа, `MEM_MOVE` в AS ребёнка (RX/R/RW).
pub const SYS_MEM_MOVE: usize = 75;
/// Потолок `MEM_MOVE` за один вызов (страниц 4К; 8 МиБ).
pub const MEM_MOVE_MAX_PAGES: usize = 2048;
/// Read UTC nanoseconds, or Unavailable before RTC synchronization.
pub const SYS_TIME_REALTIME: usize = 66;
/// Publish the RTC anchor using the HPET frame capability.
pub const SYS_TIME_SET_REALTIME: usize = 67;
/// Имена стартовых капов в поле kind (значения выше типов ResDesc).
pub const BOOT_CAP_ROOT_GROUP: usize = 0x100;
pub const BOOT_CAP_SELF_AS: usize = 0x101;
pub const BOOT_CAP_ROOT_POOL: usize = 0x102;

/// Слово пробуждения футекса: ненулевой бейдж signal'а (слово 0
/// означало бы «разбудили зря» — накопление очереди требует ненуля).
pub const FUTEX_WAKE_WORD: usize = 1;
/// Бейдж таймаута в результате `FUTEX_WAIT` (зеркало
/// `impl/kernel::alarm::TIMEOUT_BADGE`): сработал дедлайн, а не wake.
pub const FUTEX_TIMEOUT_BADGE: usize = 1 << 63;
/// `cpu` «на усмотрение ядра» для `MSI_ALLOC` (цель по умолчанию).
pub const MSI_CPU_DEFAULT: usize = usize::MAX;

/// Отчеканить ссылку в таблицу ДРУГОГО процесса (bootstrap-раздача, шаг 23):
/// `CAP_MINT_INTO(target_as_handle, target_as_kind, src_handle, src_kind,
/// rights_bits, badge) -> ref_handle_в_таблице_приёмника`.
///
/// Полномочие — AS-кап приёмника с правом `CAPS` (модель CNode-капа seL4:
/// держатель AS-капа может класть капы в таблицы процесса). Источник —
/// кап ВЫЗЫВАЮЩЕГО (owned — чеканка из владения, ref — из ссылки, источник
/// обязан нести MINT); сужение монотонно (права ⊆ набор типа ⊆ права
/// источника) — как у `CAP_MINT`. Результат вставляется в таблицу ссылок
/// ПРИЁМНИКА; вызывающему возвращается хендл-значение приёмника — тому оно
/// должно быть передано собственным протоколом раздачи (загрузчик — через
/// `TASK_CTX_REGS` arg0/arg1 ещё не запущенному ребёнку; живым — будущим
/// кап-в-сообщении). Смерть приёмника гасит ссылку sweep'ом владельца.
pub const SYS_CAP_MINT_INTO: usize = 37;
//
// Отдельного `MEM_RELEASE` нет намеренно: снятие владельческого капа диапазона
// идёт через `SYS_CAP_DESTROY_OWNED`, который для `FrameRangeKObj` возвращает
// кадры в пул и квоту в бюджет. Второй путь уничтожения означал бы, что один из
// них физическую память утечает.

/// Зарегистрировать устройство PCIe:
/// `DEVICE_REGISTER(ecam_handle, kind, bdf) -> device_handle`.
///
/// BDF — 16-битный Requester ID (bus:dev:fun); ecam_handle — кап видового
/// ECAM-спана с READ (гейт п.12: владение окном = право регистрировать
/// устройства в нём). Результат — владельческий кап `DeviceKObj`; домен
/// IOMMU создаётся лениво при `DMA_ATTACH`.
pub const SYS_DEVICE_REGISTER: usize = 48;
/// Привязать устройство к домену IOMMU: `DMA_ATTACH(device_handle, kind)`.
///
/// Лениво: арена IOVA + домен бэкенда; повторный attach — ошибка.
pub const SYS_DMA_ATTACH: usize = 49;
/// Отобразить кадр в домен устройства:
/// `DMA_MAP(device_handle, device_kind, frame_handle, frame_kind, rights_bits)
/// -> map_handle`. Rights: 1 = READ, 2 = WRITE (биты DmaFlags).
pub const SYS_DMA_MAP: usize = 50;
/// Шинный адрес мапы: `DMA_ADDRESS(map_handle, kind) -> iova` (READ-право).
pub const SYS_DMA_ADDRESS: usize = 51;
/// Разорвать мапу: `DMA_UNMAP(map_handle, kind)` (WRITE-право; снимает кап).
pub const SYS_DMA_UNMAP: usize = 52;

// ---------- IPC (шаг 15: проводка ChannelKObj ↔ nipc) ----------

/// Создать канал: `IPC_CHANNEL_CREATE(capacity) -> owned_handle`.
///
/// Транспорт — кольцо Вьюкова (крейт nipc); ёмкость — минимум 2,
/// округляется вверх до степени двойки. Результат — владельческий кап
/// `ChannelKObj` (права READ|WRITE|TRANSFER: WRITE — отправлять, READ —
/// получать; mint с сужением калирует «только отправитель»/«только
/// получатель»).
pub const SYS_IPC_CHANNEL_CREATE: usize = 22;
/// Отправить сообщение: `IPC_SEND(handle, kind, value, cap_h, cap_kind,
/// flags)`; блокирует при полном кольце (парковка через wait-очередь
/// канала; пробуждает чужой успешный `IPC_RECV`/`try`-приём). Бейдж
/// сообщения — бейдж капа, которым отправили (владельческий — 0).
///
/// Шаг 24 (хендлы-в-сообщении): `cap_h` может нести кап (0 — слово без
/// капов, как в шаге 15). Флаг `IPC_CAP_COPY` — копия (новая ссылка,
/// счётчик источника +1, права/бейдж капа-источника сохраняются;
/// REF-источник обязан нести MINT), иначе — ПЕРЕНОС (ссылка покидает
/// таблицу отправителя; REF-источник обязан нести TRANSFER). Для
/// парковки перенос/копия АТОМЫ внутри попытки: неудачная попытка
/// возвращает кап в таблицу (рестарт-протокол переисполняет сисколл
/// идемпотентно).
pub const SYS_IPC_SEND: usize = 23;
/// Получить сообщение: `IPC_RECV(handle, kind, cap_buf, cap_buf_len) ->
/// (rax=value, rdx=badge)`; блокирует при пустом кольце (пробуждает
/// чужой успешный send). После close: остаток дочитывается, затем
/// ошибка CLOSED.
///
/// Шаг 24: капы сообщения возвращаются через user-буфер `cap_buf`
/// (u64-слова: [0] — число, [1..=n] — новые хендлы приёмника),
/// `cap_buf_len` — ёмкость в словах ВКЛЮЧАЯ слово счётчика.
/// `cap_buf == 0` — старый протокол: сообщение с капами отвечает
/// ошибкой `IPC_HAS_CAPS` (не теряя капов и сообщения), приёмник
/// повторяет с буфером. Буфера мало — `IPC_CAP_OVERFLOW` (сообщение
/// остаётся в канале).
pub const SYS_IPC_RECV: usize = 24;
/// Неблокирующая отправка: `IPC_TRY_SEND(handle, kind, value, cap_h,
/// cap_kind, flags)`; полное кольцо — ошибка IPC_WOULD_BLOCK вместо
/// парковки (семантика капов — как у IPC_SEND).
pub const SYS_IPC_TRY_SEND: usize = 25;
/// Неблокирующий приём: `IPC_TRY_RECV(handle, kind, cap_buf, cap_buf_len)
/// -> (value, badge)`; пустое кольцо — IPC_WOULD_BLOCK (буфер капов —
/// как у IPC_RECV).
pub const SYS_IPC_TRY_RECV: usize = 26;
/// Закрыть канал (graceful): `IPC_CHANNEL_CLOSE(handle, kind)`.
/// Новые отправки — CLOSED, получатели дочитывают остаток, затем CLOSED.
pub const SYS_IPC_CHANNEL_CLOSE: usize = 27;

/// Значение аргумента `kind` для записи владения.
pub const CAP_KIND_OWNED: usize = 0;
/// Значение аргумента `kind` для ссылки.
pub const CAP_KIND_REF: usize = 1;

/// Бейдж не передан: нулевой бейдж неотличим от отсутствия.
pub const NO_BADGE: usize = 0;

/// `MEM_MAP`'s rights word carries the rights in bits 0..32 and the
/// requested memory type in bits 32..34; nothing above.
pub const MAP_CACHE_SHIFT: u32 = 32;
/// The range's own type (pool memory: writeback; a seeded range: its
/// res_desc attribute).
pub const MAP_CACHE_DEFAULT: usize = 0;
/// Write-combining.
pub const MAP_CACHE_WC: usize = 1;
/// Uncacheable.
pub const MAP_CACHE_UC: usize = 2;

/// Единственный поддерживаемый срок в `SLEEP_WAIT` — «ждать вечно».
///
/// Таймаутов у очередей ожидания нет: tickless-механика (`next_deadline` /
/// `on_deadline` + `OneShotTimer`) к ним не подключена, поэтому любое другое
/// значение отклоняется отдельным кодом, а не молча трактуется как вечность.
pub const SLEEP_DEADLINE_FOREVER: usize = usize::MAX;

/// Бит результата `SLEEP_WAKE`: разбужен ровно один ожидающий.
pub const WAKE_WOKE: usize = 1;
/// Бит результата `SLEEP_WAKE`: доставка шла на чужое ядро (mailbox + IPI).
pub const WAKE_CROSS_CORE: usize = 1 << 1;

// ---------- Шаг 24: флаги и слова новых сисколлов ----------

/// Флаг `IPC_SEND`/`IPC_TRY_SEND`: копия капа вместо переноса.
pub const IPC_CAP_COPY: usize = 1;

/// Действие `TASK_RESUME`: продолжить с rip фолта (снапшот кадра).
pub const RESUME_CONTINUE: usize = 0;
/// Действие `TASK_RESUME`: продолжить с новым rip (аргумент сисколла).
pub const RESUME_SET_RIP: usize = 1;
/// Действие `TASK_RESUME`: убить задачу (закрыть цикл фолта).
pub const RESUME_KILL: usize = 2;

/// Размер буфера `TASK_FAULT_INFO`/`CAP_INFO` (4 слова).
pub const INFO_BUF_WORDS: usize = 4;
pub const INFO_BUF_BYTES: usize = INFO_BUF_WORDS * 8;

/// Род капа в аргументе `kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapKind {
    /// Запись владения (`CapabilityData`).
    Owned,
    /// Ссылка (`CapabilityReference`).
    Ref,
}

impl CapKind {
    /// Разбор аргумента `kind`. Неизвестное значение — `None`, а не молчаливый
    /// `Owned`: угадывание рода дало бы операцию над чужим капом.
    pub const fn from_arg(value: usize) -> Option<Self> {
        match value {
            CAP_KIND_OWNED => Some(Self::Owned),
            CAP_KIND_REF => Some(Self::Ref),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_numbers_are_unique() {
        let all = [
            SYS_CAP_MINT,
            SYS_CAP_DESTROY,
            SYS_CAP_DESTROY_OWNED,
            SYS_CAP_RIGHTS,
            SYS_CAP_REVOKE,
            SYS_BOOT_INFO_QUERY,
            SYS_TASK_CREATE,
            SYS_TASK_CTX_CREATE,
            SYS_TASK_CTX_REGS,
            SYS_TASK_START,
            SYS_TASK_TLS,
            SYS_IPC_UPCALL_REGISTER,
            SYS_IPC_WORKER_DONATE,
            SYS_IPC_WORKER_RETURN,
            SYS_TASK_GROUP_CREATE,
            SYS_TASK_GROUP_DESTROY,
            SYS_TASK_GROUP_LIMIT,
            SYS_TASK_GROUP_QUERY,
            SYS_SLEEP_HANDLE_CREATE,
            SYS_SLEEP_WAIT,
            SYS_SLEEP_WAKE,
            SYS_IRQ_BIND,
            SYS_IRQ_UNBIND,
            SYS_IRQ_ACK,
            SYS_MEM_ALLOC,
            SYS_MEM_MAP,
            SYS_MEM_UNMAP,
            SYS_MEM_PROTECT,
            SYS_AS_CREATE,
            SYS_CAP_MINT_INTO,
            SYS_IPC_CHANNEL_CREATE,
            SYS_IPC_SEND,
            SYS_IPC_RECV,
            SYS_IPC_TRY_SEND,
            SYS_IPC_TRY_RECV,
            SYS_IPC_CHANNEL_CLOSE,
            SYS_TASK_KILL,
            SYS_TASK_EXIT_BIND,
            SYS_TASK_FAULT_BIND,
            SYS_TASK_FAULT_INFO,
            SYS_TASK_RESUME,
            SYS_TASK_YIELD,
            SYS_TASK_SET_PRIO,
            SYS_TASK_GROUP_KILL,
            SYS_WORKER_RECALL,
            SYS_CAP_INFO,
            SYS_DEVICE_REGISTER,
            SYS_DMA_ATTACH,
            SYS_DMA_MAP,
            SYS_DMA_ADDRESS,
            SYS_DMA_UNMAP,
            SYS_FUTEX_WAIT,
            SYS_FUTEX_WAKE,
            SYS_MSI_ALLOC,
            SYS_MSI_FREE,
            SYS_IRQ_AFFINITY,
            SYS_LOG,
            SYS_IOPORT_READ8,
            SYS_IOPORT_WRITE8,
            SYS_BOOT_CAP_LOOKUP,
            SYS_IOPORT_READ,
            SYS_IOPORT_WRITE,
            SYS_IOPORT_SLICE,
            SYS_MEM_SLICE,
            SYS_RESOURCE_CLAIM,
            SYS_TIME_REALTIME,
            SYS_TIME_SET_REALTIME,
            SYS_CAP_SAME,
            SYS_RANDOM,
            SYS_RANDOM_ADD,
        ];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "номера сисколлов обязаны различаться");
                }
            }
        }
    }

    #[test]
    fn cap_kind_parses_only_known_values() {
        assert_eq!(CapKind::from_arg(CAP_KIND_OWNED), Some(CapKind::Owned));
        assert_eq!(CapKind::from_arg(CAP_KIND_REF), Some(CapKind::Ref));
        assert_eq!(
            CapKind::from_arg(2),
            None,
            "неизвестный род — ошибка, а не молчаливый Owned"
        );
    }
}
