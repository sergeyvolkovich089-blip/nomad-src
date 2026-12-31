# carbon — заметки по реализации

## Шаг 5: advisor — медленный путь (гистограммы → admit → бюджеты)

Дата: 2026-12-01. Крейт: `sheduller/carbon` (workspace `kernel_o`,
`no_std`, зависимость `klsm`). Тулчейн: rustc 1.100.1, edition 2024.

Задача: подключить математику advisor'а (гистограммы, квантили,
эластичный допуск, dbf) к рантайму так, чтобы (а) не трогать данные
чужих задач, (б) не звать alloc на тик-пути, (в) решения принимались
редко и по агрегатам, а применялись всюду.

### Дизайн: статистика ездит с задачей, решения — через доску

Философия проекта (шаг 4: буст прикреплён к слоту) продолжена:

**1. Гистограммы — в данных задачи** (`task.rs: hist[MAXT]`).
Пополняет текущий владелец в `finish_job` (у него эксклюзив на данные
задачи). При миграции через L1 статистика едет со слотом — ничего не
теряется и не гоняется по межъядерным шинам на каждый сэмпл
(тест `advisor_hist_migrates_with_task`).

**2. Лестница квантилей** (`advisor.rs: Ladder`) — предвычисленный
ответ на все rho-ступени сразу: `q[тип][ступень]` по RHO_LADDER
(950→800→650→500→350 пермилей) с DKW-запасом внутри. Медленный путь
собирает лестницу ОДИН раз из гистограмм; последующее душение по
ступеням — O(1) на задачу, без повторных проходов по бинам. Это
главное отличие от прототипа (там квантили пересчитывались на каждой
итерации admit).

**3. Seqlock-доска** (`global.rs: AdviceBoard`) — общая зона обмена:
* per-CPU строки публикаций (лестницы до 16 задач): пишет только
  владелец строки, `pub_begin/pub_end` (нечётная версия = запись),
  лидер читает с верификацией версии до/после;
* `advice` (потолок rho + epoch + util) — отдельный seqlock, пишет
  только лидер, читают все;
* лидерство: `leader_take` CAS из NONE_CPU (обычно CPU 0 при старте);
* `unsafe impl Sync` с обоснованием: каждая UnsafeCell имеет ровно
  одного писателя по контракту, читатели верифицируются версией —
  стандартная seqlock-дисциплина (как в Linux).

Почему seqlock, а не mutex: читатель (release-путь) не блокируется
НИКОГДА — коллизия с писателем означает «перечитай позже», а
release-путь просто берёт прежний advice (монотонная деградация лучше
ожидания). no_std без блокировок в тик-пути.

**4. Интеграция в Cpu** (`cpu.rs`):
* `TaskCfg` per-slot таблица (типы, GOP-паттерн, prio, бюджеты) —
  регистрируется `set_srt_task` (это же задаёт SRT-периоды в L0 и
  ширину бина гистограмм: бюджет/4, чтобы квантили не липли к нулевому
  бину);
* `finish_job` инкрементирует счётчик заданий; раз в
  `Config::advisor_every_jobs` закрытий (по прототипу — «раз в N
  заданий из task-контекста», НЕ на каждом переключении) тик зовёт
  `advisor_slow`;
* `advisor_slow`: фаза 1 — лестницы своих задач на доску; фаза 2 —
  лидер читает все строки, `admit_from_ladders` (ступени вниз, пока
  суммарная утилизация <= 1 на smax; затем душилка слабых как в
  прототипе), публикует advice, применяет к своим TaskCfg;
  не-лидер применяет текущий advice к своим;
* `apply_advice`: бюджет типа = квантиль своей лестницы на ступени;
  выкинутые admit'ом (admitted=false) получают бюджет 0 — вне
  гарантий, L0 переведёт в fair обычным demote. Сопоставление cfg ↔
  TaskCfg по тройке (period_ns, prio, weight) — слоты у лидера и
  не-лидера разные;
* release-путь (`tick`/`arrive`/steal-`pick_next`): замыкание сначала
  смотрит TaskCfg (тип по GOP-паттерну `ty_at(job_index)`, бюджет из
  таблицы), затем фолбэк на внешний `ReleaseSource`. Замыкания
  захватывают `&self.task_cfg` disjoint от `&mut self.local` —
  edition 2024 (disjoint closure capture).

### Что проверяется

* seqlock-гонка: 2 писателя × 20k публикаций + лидер-читатель;
  инвариант — никогда не видеть перемешанную строку
  (`advisor_board_seqlock_race`);
* бюджеты TaskCfg реально приходят в релизы L0 (GOP-паттерн 0,1 →
  бюджеты 5k/9k, внешний источник не зывается)
  (`advisor_budget_flows_to_release`);
* гистограмма накапливается через миграцию L1 без потерь
  (`advisor_hist_migrates_with_task`);
* e2e: 3 задачи по 0.6 утилизации (ровный посев 100×600k) → лидер
  душит до ступени 4, слабейшие вне гарантий, утилизация влезает
  (`advisor_e2e_budgets_shrink_under_pressure`). При отладке найден и
  исправлен баг: `apply_advice` изначально игнорировал admitted=false
  (душимая задача продолжала получать полный бюджет) — теперь выкинутые
  получают 0.

### Ограничения / дальше

- `advisor_slow(smax, ncpus)` принимает параметры кластера; smax
  сейчас = max(khz, min_khz) своего CPU. Для AMP-кластеров (big +
  LITTLE с разными частотами) нужен конфиг кластера в Smp.
- Душение не-лидером: не-лидер применяет только rho_step (ступень),
  но не душилку по слабости — совпадение троек (period, prio, weight)
  у разных задач спутало бы вердикты. Лидер применяет точно, не-лидер
  даёт избыточную (не урезанную) гарантию — не утечка. Задокументи-
  ровано в коде.
- `pick_speeds` (DVFS) и dbf-кластеризация не подключены: бюджетная
  часть сделана, скоростная остаётся математикой advisor.rs из
  прототипа — включать её имеет смысл только при реальном DVFS-интер-
  фейсе ядра.
- MAX_PUB=16 лестниц на CPU: при большем числе SRT-задач лишние не
  попадают в admit кластера (работают по стартовым бюджетам).

## Изменения по файлам (шаг 5)

| Файл | Что изменилось |
| --- | --- |
| `task.rs` | `hist: [Hist; MAXT]` в Task (ездят со слотом) |
| `advisor.rs` | `RHO_LADDER`/`RHO_STEPS`, `Ladder::from_hists/budgets_at`, `Pub`, `Advice`, `admit_from_ladders` (ступени вниз + душилка прототипа); тесты лестницы/admit |
| `global.rs` | `AdviceBoard` (seqlock per-CPU строк + advice, `leader_take`), `Global.board`; `unsafe impl Sync` с обоснованием |
| `local.rs` | `set_srt` задаёт ширину бин гистограмм (4-й аргумент); `finish_job` сыплет циклы в `hist[job_type]` |
| `cpu.rs` | `Config::advisor_every_jobs`; `TaskCfg`-таблица + `set_srt_task`/`task_cfg(_mut)`; `finish_job` счётчик; `advisor_slow` (публикация + лидерский admit) и `apply_advice` (ступень + admitted-вердикты); cfg-aware release в `tick`/`arrive`/steal; `Cpu.board` из провайдера |

## Тесты (56, см. carbon-test-log.txt)

Юнит (30): 27 прежних + 3 advisor (лестница-ступени, пустая
гистограмма, admit по лестницам).

Интеграционные (26): 22 прежних + 4 advisor: seqlock-гонка, бюджеты в
release, миграция гистограмм, e2e-душилка.

## Запуск

```sh
cd kernel_o/kernel/sheduller/carbon
cargo test    # 30 unit + 26 integration, 0 warnings
cargo build   # no_std lib
```

klsm-rs не менялся (регрессия зелёная, 8 suites ok).

## Шаг 6: интеграция в ядро (task_manager ← carbon, kernel на мостовом API)

Дата: 2026-12-01. Крейты: `impl/task` (мост), `impl/system_impl`
(обобщение), `impl/kernel` (переключение очереди), `arch/x86`
(недостающие обёртки), `sheduller/carbon` (dispatch_skipping, геттеры).

Задача: ядро `kernel_o` диспетчеризует задачи через carbon, не ломая
контрактов реестра/shadow/IPI и сисколл-слоя.

### Архитектура моста (`impl/task/src/carbon_bridge.rs`)

**RunQueue** — per-CPU планировщик поверх `carbon::cpu::Cpu<512>` с
публичным API, зеркальным `ready_queue::ReadyQueue`:

* `enqueue_task(reg, cpu, id)` — легализация Init/Blocked → Ready
  (реестр — истина состояний) + постановка в кучи carbon;
* `pop_task(reg, cpu)` — dispatch по кучам (rt EDF → fair → wait),
  легализация Ready → Running, бейдж, `Popped`-результат;
* `put_prev` / `best_priority` / `approx_len` — те же семантики;
* новые хуки ядра: `on_block` (парковка: гасит выдачу, тик не заряжает
  спящую), `reprio` (boost/unboost: перестановка между классами),
  `forget` (exit: возврат слота арены), `tick_ns` (такт из таймера).

**Согласование peek- и pop-моделей** — главное место интеграции.
carbon живёт в peek-модели прототипа (текущая задача ОСТАЁТСЯ в куче —
иначе charge/демоция/блокировка не находят запись), а диспетчер ядра
работает в pop-модели (И9: Running в очереди не числится). Мост
разводит их так:

* выдача запоминается в `outstanding` (одна — И12);
* `pop_task` зовёт новый `Local::dispatch_skipping(skip)`: вершина-skip
  временно снимается с кучи и возвращается — порядок остальных не
  тронут, O(1) дополнительно к dispatch;
* `put_prev`/wake гасят outstanding; устаревшие записи (Zombie/умершие)
  снимаются с куч и возвращают слот (очередь самоочищается).

**Маппинг приоритетов ядра → классы carbon** (политика только здесь).
*(Устарело 2026-12-22: см. «Планировщик: одна политика» в конце файла.)*

| prio ядра | класс | механика |
| --- | --- | --- |
| 0..=15 | Sys | rt-куча, псевдо-дедлайн = prio (строгий порядок полосы) |
| 16..=95 | Srt | rt-куча EDF: период 10 мс, бюджет = слайс |
| 96+ | Fair | вес = 8 + (prio − 95)/8 — меньше prio, больше вес |

SRT-задачи регистрируются через `set_srt_task` (гистограммы advisor'а
заводятся с шириной бюджет/4): шаг 5 полностью провзаимодействован.

**TaskId ↔ слот арены**: `slot_of[слот SlotMap] → THandle` и обратно
`id_of[слот арены] → TaskId`. Слоты реестра плотные до max_tasks
(`bind_registry`), арена — 512 слотов на CPU-кластер моста.

**Куча, не стек**: `Arena<512>` ≈ 440 КБ, `Cpu<512>` ≈ 74 КБ — оба
конструируются прямо в куче (`Box::new_uninit` + `write`), стек
диспетчер-потока не касается их вовсе; libtest требует
`RUST_MIN_STACK=16М` для тестов моста.

### Обобщение system_impl (без дженерик-эпидемии)

`SyscallCtx.queue` убран: единственный потребитель — `sleep_wake`
(signal отдаёт разбуждённых). Очередь передаётся параметром
`&mut impl ReadyQueueOps` через `Syscall::dispatch` → `route` →
`sleep_wake`. Трейт `ReadyQueueOps` (task_manager::lib) реализуют
`ReadyQueue`, `RunQueue` и `MutexGuard<_>` — сигнал-пути
(notification::signal/signal_irq/wake_best/drain_wakes) принимают
любой движок. Первая попытка (Q-параметр у всех обработчиков cap/sleep/
mem/dma) споткнулась о макрос `by_cap_type!` (turbofish требует все
параметры) — откачена в пользу параметра-очереди.

### Ядро (impl/kernel)

* `boot.rs`: `QUEUE: Once<Mutex<RunQueue>>`; `RunQueue::new(0, 2ГГц)`
  + `bind_registry(4096)`; таймер-IRQ теперь и будильник, и тик
  carbon: delta из TSC (`read_tsc` — новая обёртка, inline asm rdtsc;
  в x86_64 0.15 её нет), частота — из калибровки `apic::TSC_HZ`.
* `dispatcher.rs`: `SyscallCtx` без queue, `dispatch(.., &mut QUEUE.
  lock())`, `Popped` от моста; drain_wakes/pop_task — без изменений
  (API совпадает).
* `arch/x86/regs.rs`: добавлены `read_tsc`, `enable_interrupts`,
  `idle_halt` — их вызывал boot/dispatcher, но не было определений
  (kernel-bin не собирался до этого шага вовсе; проверено откатом).

### Что проверено

* task_manager: 57 тестов (41 прежний + 16 моста: roundtrip состояний,
  порядок по приоритетам, полосы классов, wake-токены, устаревшие
  записи, put_prev, best_priority, тик заряжает current, EDF-порядок,
  reprio-boost, чужое ядро);
* system_impl: 66 (все прежние + починен устаревший тест диспетчеризации
  номеров: 5 занят SYS_TASK_EXIT, 20 — SYS_TIME_NOW);
* carbon: 56 (без изменений); klsm: 8 suites (не менялся);
* ядро: `cargo check -p nomad-kernel` (host) и
  `--features kernel-bin --target x86_64-unknown-none` — 0 ошибок,
  0 warnings; бинарник `nomad_kernel` собирается (16 МБ debug).

### Ограничения / дальше

- Один `RunQueue` = один CPU = своя арена+L1 (single-CPU фаза ядра;
  SMP-кластеризация с общей ареной и steal — отдельный шаг: ядро
  поднимет AP в п.18 дорожной карты).
- `tick_ns` зовётся из таймер-IRQ (tickless: дельта между IRQ);
  периодический тик для fair-периодов без будильников не заведён —
  сейчас IRQ приходит только по дедлайнам alarm, значит тик carbon
  срабатывает в те же моменты. Для полноценного fair-планирования
  нужен периодический перезаряжаемый тик (следующий шаг).
- Вытеснений в ядре ещё нет (И9) — put_prev/on_block подготовлены, но
  зовутся только будущим преемптивным диспетчером.
- Смоук-загрузка ядра в QEMU не выполнялась (нет в окружении): сборка
  бинарника есть, полигон — за пределами этой задачи.

## История шагов

- Шаги 1–2 (`carbon-scheduler-step12.zip`): каркас, арена, L0-порт
  SUTURE с фиксами, L1 на klsm, оркестрация.
- Шаг 3 (`carbon-scheduler-step3.zip`): AMP work-steal (маски,
  feasibility, placement-shed), закрытие гонки двойного steal.
- Шаг 4 (`carbon-scheduler-step4.zip`): межпроцессорный PI — pib-массив,
  slot-прикреплённый транспорт PiCell, self-heal, expiry, фикс фантома
  pick_next.
- Шаг 5 (`carbon-scheduler-step5.zip`): advisor — гистограммы в задаче,
  лестницы квантилей, seqlock-доска, лидерский admit, бюджеты в
  release-путь.
- Шаг 6 (этот файл): интеграция в ядро — мост RunQueue в task_manager,
  обобщение system_impl, ядро собирается и диспетчеризует через carbon.

## Шаг 7: периодический тик + SMP (п.18 дорожной карты)

Дата: 2026-12-01. Крейты: `arch/x86` (per-CPU инфраструктура),
`impl/task` (мост SMP), `impl/kernel` (boot/dispatcher/alarm),
`sheduller/carbon` (SharedCluster/IdMap/arena_task).

Задача: (а) периодический тик планировщика (справедливая деградация
fair-ключей без привязки к будильникам), (б) SMP: несколько CPU с
общим кластером carbon (арена + L1), межпроцессорные будилки.

### Ответ на вопрос: совместима ли deadline-модель с тиками

Да. carbon внутри работает с ДЕЛЬТАМИ наносекунд (`Local::tick(delta_ns)`):
число и момент прихода тиков ему безразличны. Deadline-будильники
(`Alarms`) — слой поверх: они меняют только множество готовых задач.
Ключевое решение — НЕ разводить два режима LAPIC (periodic для тика +
one-shot для дедлайнов — гонка перевзвода между обработчиками), а
эмулировать периодический тик НА one-shot: каждый таймер-IRQ
перезаряжает `min(граница очередного 1мс-тика, ближайший дедлайн)`.
Точность будильников сохраняется (дедлайн перекрывает тик), тик
приходит не реже 1 мс, гонок нет by construction. Квантование:
будильник будит в [deadline, deadline+1ms) — стандартная точность
тиковых ОС; EDF-дедлайны carbon живут в ns и пережимаются тиком.

### carbon: SharedCluster + IdMap + arena_task

* `SharedCluster<N>` (`cpu.rs`): общие на кластер арена + L1-провайдер
  + карта id; строится в куче (`new_shared`/`new_in_cluster`).
* `IdMap<N>`: «слот арены → внешний id» (u64, слой-нейтрально).
  Публикует CPU-заводитель (alloc+bind), читает steal-сторона ПОСЛЕ
  claim_global (слот эксклюзивен — гонок с bind/unbind нет: unbind
  делает retire мёртвого слота, а мёртвые записи L1 гасятся по
  поколению ещё в scan_pop).
* `arena_task(slot)`: данные задачи по слоту без хэндла (право
  владения проверяет вызывающий) — для push_back/steal-путей моста.

### Мост (task_manager/carbon_bridge): SMP-протокол

*(Устарело 2026-12-22: см. «Планировщик: одна политика» в конце файла.)*

* `RunQueue::new_shared/new_in_cluster`: все CPU кластера делят арены
  и L1; каждому — свой `Cpu` (кучи, task_cfg, фильтр краж).
* **Steal** (pop_task, фаза 2 при пустых своих кучах): `scan_pop`
  (AMP-фильтр) → CAS `claim_global` → `TaskRegistry::migrate(home→мы)`
  → легализация Ready→Running под нашим owner-локом → усыновление
  слота (slot_of/id_of). Гонка с home исключена: carbon-слот уже
  эксклюзивен после CAS, home не может диспетчеризовать параллельно.
  Попытка ОДНА на pop_task: неудача — задача в L1, ответ None
  (livelock «украл-вернул-украл» невозможен).
* **Shed**: тик carbon (`Cpu::tick` → try_shed по
  shed_period_ticks/shed_threshold=4) выталкивает избыточных в L1 —
  подбирает любой CPU (или home через ту же фазу 2).
* **push_back_to_l1**: нелегализованная (чужая/устаревшая) запись
  возвращается в L1 с feasibility-циклами.

### arch/x86: per-CPU инфраструктура

* `percpu.rs`: GS-блок `PerCpu` (cpu_id, слоты current_ctx/kstack/
  scratch, idle_ctx, current_task/dying (u128-упаковка), last_tsc,
  next_tick_tsc, lapic_bus_hz); naked-код читает по `gs:`-смещениям
  (`off::*`), Rust — `percpu::current()`. wrmsr/rdmsr/load_gs_base
  в regs.rs.
* `syscall.rs`: слоты CURRENT_* переведены с RIP-статик на `gs:`
  (swapgs-конвенция Linux: ядро GS=блок, user GS=0).
* `idt.rs`: IRQ- и fault-стабы получили УСЛОВНЫЙ swapgs (тест CPL по
  CS-слову кадра iretq): прерывание из user — своп, из ядра — нет.
  Иначе прерывание из user на AP читало бы GS=0 → крах.
* `gdt.rs`: per-CPU GDT+TSS (набор TSS_SET[MAX_CPUS], init_ap строит
  свою GDT с дескриптором на свой TSS; селекторы — тот же контракт
  STAR 0x08/0x10/0x18/0x20/0x28). `set_rsp0(top)`: диспетчер ставит
  rsp0 = kernel-стек выбранной задачи — прерывание из user кладёт
  кадр на стек ЗАДАЧИ (до этого: boot-стек, periodic-тик затирал бы
  кадры idle).
* `apic.rs`: `init_for_cpu(cpu, ...)` — per-CPU LAPIC-обёртка (база
  MMIO общая, регистры свои; калибровка шины per-CPU).
* `state.rs`: `hhdm()` акцессор; `idt::load_on_ap`.

### kernel: boot / dispatcher / alarm

* `boot.rs`: `QUEUES: Vec<Mutex<RunQueue>>` (per-CPU; кластер общий,
  idle-стеки AP 16 КиБ из пейджера); `CPU_COUNT`; `LAPIC_MMIO`;
  `TICK_NS=1мс`; per-CPU init BSP (percpu::init + load_gs_base +
  gdt::init_ap(0)); таймер-IRQ: тик этого CPU (tick_ns по TSC-дельте)
  + будильники + перевзвод min(тик, будильник); `ap_init(cpu)`:
  GS-блок → GDT/TSS → IDT → LAPIC(+калибровка) → syscall-MSR →
  границы тика → dispatch_first.
* `dispatcher.rs`: CURRENT_SLOTS/DYING/IDLE_CTX → GS-блок
  (`current_task`/`mark_dying`/`take_dying`/`idle_ctx`); выбор только
  из своей очереди (`queue_lock()`); `dispatch_preamble` ставит
  `set_rsp0(kstack)`; `dispatch_first` работает и для AP (idle-стек
  из `idle_stack_of`).
* `alarm.rs`: `next_deadline_tsc()`; `fire` будит в home-очередь
  (возможно чужую) + wake-IPI (`wake_ipi` с маской 1<<home), если
  home != текущий.

### Что проверено

* carbon: 30 unit + 26 integration ok (без изменений + новые
  SharedCluster/IdMap через мост);
* task_manager: 61 ok (57 прежних + 4 SMP-теста моста: shed→steal
  между CPU, возврат чужой записи в L1 без потерь, IdMap roundtrip,
  чужой тик не заряжает нашу задачу);
* system_impl 66, arch_x86 12, klsm 8 suites — ok;
* `cargo check --workspace` — 0 ошибок, 0 warnings;
* `cargo build --features kernel-bin --target x86_64-unknown-none` —
  бинарник собирается (16.4 МБ debug).

При отладке найдено и исправлено: зависание теста из-за livelock в
первой версии steal (украл→NotOwner→вернул→украл...) — протокол
переписан на «одна попытка за pop_task + migrate».

### Ограничения / дальше

- Вытеснение (преемптивный свитч по тику) пока не заводилось: тик
  пережимает ключи, но текущая задача дорабатывает до блокировки
  (И9). Точка встраивания — таймер-IRQ после tick_ns: сравнить ключ
  вершины с ключом текущей и выставить need_resched.
- IOMMU/intremmap на AP не поднимался (VT-d поднят только BSP; на
  QEMU без -device intel-iommu невидно).
- idle-холостой ход CPU без работы: hlt; steal из L1 проверяется
  только на таймер-IRQ (1 мс латентность кражи idle-CPU — при
  желании сократить отдельным self-IPI).
- QEMU-смоук многоядерной загрузки не выполнялся (нет QEMU в
  окружении): сборка бинарника есть; полигон — за пределами задачи.

## Обновление планов (2026-12-01): ресурсы устройств v3 + capability-модель

Проектная сессия спроектировала следующий за шагом 7 пласт: обнаружение
устройств и передачу их ресурсов в init (BootResourceTable v3:
загрузчик → ядро → init) и целевую capability-модель владения/раздачи
(«владелец прав — ядро, серверы — только держатели хэндлов»). Рабочих
правок кода НЕ делалось: зафиксирован план со всеми замечаниями сессии —
пробелы (init слеп, чеканка сид-капов зашита в boot.rs единственным
BDF 00:01.0, манифестов нет, revoke/CDT нет), формат res_desc («один
дескриптор, два транспорта»: массив в BootInfo при boot, IPC после),
манифест модулей как initial capability distribution list (файлы этого
уровня доверены и проверяются загрузчиком — решение пользователя),
этапы А/Б/В и инварианты приёмки. Полный документ: `PLAN.md`; дорожная
карта в `mem:core` дополнена пунктами п.19–п.21, п.12 уточнён (статическая
дискавери устройств уезжает в загрузчик, URPC остаётся runtime).

## Шаг 8: BootResourceTable v3 — фазы А+Б+В (реализация плана 2026-12-01)

Дата: 2026-12-01. Крейты/модули: `bootloader` (Zig: bootinfo/acpi/ecam/
pipeline/policy/manifest), `impl/system_types` (boot v3, frames cache,
task квоты), `impl/system_impl` (abi/bootinfo_query/cap revoke/mem),
`impl/kernel` (boot чеканка по таблице, dispatcher швы), `userspace`
(НОВЫЙ cargo-workspace: libuserspace + init).

Задача: реализовать PLAN.md целиком — фаза А (загрузчик: ECAM-скан BAR,
сборка таблицы, манифесты модулей), фаза Б (ядро: чеканка по таблице
вместо зашитого BDF, BOOT_INFO_QUERY=6, квоты слотов, минимальный
revoke), фаза В (libuserspace — юзерспейс-обёртка ядра + init-пример).

### Фаза А (загрузчик, Zig)

**bootinfo.zig v3**: `ResDesc` (extern struct, 48 Б, comptime-ассерты
размеров/офсетов — те же правила зеркал, что v2) + константы RES_*
(1–4), RES_CACHE_MASK 0x300 (биты 8..9: WB=0/WC=0x100/UC=0x200 —
СДВИНУТЫЕ значения, чтобы не OR-иться с правами R|W), бейджи BADGE_*
(0–8, BADGE_KIND_COUNT=9), `res_ptr`/`res_len` в BootInfo (размер
168→184). BOT_VERSION 2→3 — старое ядро честно отвергнет v3
(BadVersion).

**modules/ecam.zig (НОВЫЙ)**: энумерация шин/девайсов/функций
конфиг-пространства (через колбэки Cfg: read/write по 16-битному BDF).
Заголовки 0x0/0x1 (у bridge только BAR0/1 — 0x18+ занято окнами);
BAR'ы 0–5 + ROM 0x30; 64-битный BAR — пара регистров; размер —
классический all-ones-пробеем (запись ~0, чтение маски, НЕМЕДЛЕННОЕ
восстановление исходного значения). Декодирование: mem32/mem64 →
RES_MMIO (prefetchable → WC, иначе UC), I/O BAR → RES_IOPORT,
ROM → read-only MMIO UC. Правило fw.zig (битый ребёнок — пропуск):
нулевая база/битая маска → пропуск записи, не падение. Хост-тесты на
моке конфиг-пространства (мок моделирует железо: запись ~0 в BAR
читается маской размера).

Отладкой найдены и исправлены: (1) кодировка BDF — dev<<3, а не
dev<<5 (биты 15-8 шина, 7-3 девайс, 2-0 функция — стандартный
Requester ID; при dev<<5 биты шины заезжали в девайс); (2) размер
32-битных BAR считается в u32-арифметике — ~ в u64 давал мусор
старшими битами (0x1000 → 0xFFFF_FFFF_0000_1000); (3) у 64-битного
BAR старший dword читается ~0 (все адресные биты) — маска hi в моке
обязана быть 0xFFFF_FFFF, не 0.

**acpi.zig**: MCFG теперь парсит bus_start/bus_end (поля 52/53 первой
записи) — диапазон шин для ECAM-скана (битая запись — консервативно
весь сегмент). Parsed расширен `ecam_bus_lo`/`ecam_bus_hi`/`msix_phys`.

**pipeline.zig**: фаза 2а (после ACPI): buildSpecies — чистая,
хост-тестируемая сборка видовых записей (порядок детерминирован: lapic,
msix, ecam (окно (bus_hi-bus_lo+1)<<20), ioapic, hpet, acpi (RSDP —
WB: это RAM!), dtb, fb (RES_FB, WC), затем MMIO-спаны карты прошивки)
+ ECAM-скан через identity-адаптеры ecamRead/ecamWrite (адрес =
base|bus<<20|dev<<15|fn<<12|off). Таблица (≤256 записей) копируется на
отдельные выделенные страницы (REGION_RESERVED через consumed-учёт),
res_ptr = HHDM VMA. Манифесты: фаза 6а — «<путь>.manifest» рядом с
ELF; файл отсутствует → дефолт (service, без запросов); БИТЫЙ/сверх
типа → отказ загрузки (BadManifest).

**policy/manifest.zig (НОВЫЙ)**: построчный текстовый формат
(type/priority/request badge|bdf <r|rw>), парсер + валидатор:
легитимный потолок вида зависит от типа модуля (init — любые виды,
driver — hpet/msix + свой BDF, service — только fb), «дай всё»
(Wildcard) запрещён ВСЕМ. Отладкой исправлен порядок аргументов
запроса (значение до прав, не наоборот).

### Фаза Б (ядро, Rust)

**system_types/boot.rs**: зеркало v3 — ResDesc (repr(C), layout-тест),
константы, бейджи + COUNT, `res_ptr`/`res_len`, `resources()`-аксессор.
**system_types/frames.rs**: `CacheAttr` (Wb/Wc/Uc, from_desc);
`FrameSlot::Seeded(range, cache)`; `seed_mmio` + `range_info`
(физадрес/страницы/атрибут).

**system_types/task.rs**: квота слотов п.20 — `ObjectTable` считает
живые записи (limit/used; вставка сверх — CapError::Limit, изъятие
возвращает слот); DEFAULT_CAP_QUOTA=256 на таблицу; Process:
`set_cap_quota`/`with_vm_and_quota` (init), `take_owned_capability`
(изъятие БЕЗ HasReferences — путь revoke), `remove_refs_by_object_raw`
(drain ссылок по object_id), `map_user_attr` (map с cache-атрибутом:
UC/WC форсируют NO_CACHE — «enforcement в MMU», план 3.6.1).
**system_types/process_table.rs**: `remove_refs_everywhere` —
глобальный revoke-sweep (по одному локу ячейки за раз).

**system_impl/abi.rs**: SYS_BOOT_INFO_QUERY=6, SYS_CAP_REVOKE=7.
**system_impl/bootinfo.rs (НОВЫЙ)**: BOOT_INFO_QUERY(selector, ptr,
len) — selector < badge::COUNT → видовые записи бейджа, иначе — одна
запись по индексу (selector-COUNT); len=0 → размер выборки (двухфазный
запрос); копия через UserSlice<Write> (userptr-контракт: валидация
трансляцией под ОДНИМ локом ячейки, решение — только на кернельной
копии). Швы: Syscall::boot (таблица) + Syscall::usercopy (копия);
dispatcher ядра подключает оба.
**system_impl/cap.rs**: CAP_REVOKE(owned_handle) → число погашенных
ссылок. Фазы: (1) изъять владение (новые mint падают — источника нет),
(2) remove_refs_everywhere (все процессы, включая вызывающего),
(3) для FrameRange — release в пул (seed — immortal, успех). Род капа
задаётся НОМЕРОМ сисколла (только владение); хендл ссылки с тем же
индексом легитимно резолвится в ту же запись — свойство пространств
индексов, задокументировано в ABI и тесте.
**system_impl/mem.rs**: mem_map → range_info → map_user_attr: UC/WC
сид-диапазоны мапятся с NO_CACHE.
**mock.rs**: call_boot — сисколл с швами v3 в тестах.

**kernel/boot.rs**: зашитый BDF 00:01.0 УДАЛЁН — `seed_resource_caps`:
цикл по ResDesc: RES_MMIO/RES_FB → FRAMES::seed_mmio (immortal,
cache из дескриптора) + owned FrameRangeKObj + (видовой бейдж ≠ 0 →
mint ссылки с бейджем вида, права — полный набор типа); RES_IRQ →
owned IRQKObj (GSI < 64 — IRQ-таблица ядра поднята 16→64 линий);
RES_IOPORT → owned IOPortKObj (object_id кодирует (ports<<16)|base);
DeviceKObj по BDF при IOMMU (повторная регистрация того же BDF у
нескольких BAR — не ошибка). INIT_CAP_QUOTA=1024 (init — кассир);
RES_TABLE (Once<&'static [ResDesc]>) — шов BOOT_INFO_QUERY; лог:
`res_caps=N`. ВАЖНО: чеканка идёт ДО AS-капа и сегментов — детермизм
хендлов для syntheticInit сохранён (первый FrameRange insert = 0).

**Quota-модель**: per-процесс (таблицы owned/refs), не per-task:
таблицы капов живут в Process; документа в task.rs. Enforcement в
ObjectTable::insert — обойти нельзя ни mint, ни grant.

### Фаза В (userspace — НОВЫЙ cargo-workspace `userspace/`)

**libuserspace (крейт)**: юзерспейс-обёртка ядра: `abi` (зеркала
номеров/констант/кодов ошибок — дисциплина зеркал как bootinfo.zig),
`syscall` (стабы syscall0-6: rax=номер, rdi/rsi/rdx/r10/r8/r9,
rcx/r11 заняты rip/rflags; НА ХОСТЕ НЕ ИСПОЛНЯТЬ — это вход в ядро
Linux с нашими номерами), типизированные группы cap/boot/sleep/mem/
dma/time/task + `resproto` (runtime-протокол раздачи: ResRequest/
ResResponse — «один дескриптор, два транспорта», чистый кодек,
транспорт-трейт ResTransport под Channel/URPC п.11/п.12). SysResult —
декодер кодировки ошибок ядры (-(код) в дополнении до 2^64).

**init (бинарник, x86_64-unknown-none)**: свободностоящий ELF64 по
базе 0x40000000 (контракт modules_target: PT_LOAD по p_vaddr 4К,
entry=_start; .got втянут внутрь .data — отдельный LOAD с
нестраничным vaddr ломал бы контракт). Поток: BOOT_INFO_QUERY по
индексным селекторам → таблица в .bss (48 записей) → сводка в экспорт
INIT_SUMMARY (total/mmio/irq/ioport/fb/devices — смоук-критерий v3:
«init перечисляет устройства из BOOT_INFO_QUERY») → TIME_NOW/FREQ →
TASK_EXIT(0). Сборка: cd userspace/init && cargo build --release
(.cargo/config.toml: target + -Tinit/init.ld).

### Что проверено (2026-12-01)

```
zig build test (bootloader)              51 тест ок (v3: bootinfo 4,
                                         ecam 4, manifest 5, species/
                                         ecamAddr/manifestPathOf, прежние)
cargo check --workspace                  0 ошибок, 0 warnings
cargo check -p nomad-kernel --features kernel-bin
            --target x86_64-unknown-none 0 ошибок, 0 warnings
nomad_kernel (debug ELF, 16.8 МБ)        собирается
cargo test -p system_types              90 ок (+3: layout v3)
cargo test -p system_impl               75 ок (+9: bootinfo 5, revoke 3,
                                         quota 1)
cargo test -p task_manager              61 ок (не менялся)
cargo test -p carbon                     30 unit + 26 integration ок
cargo test -p arch_x86                   12 ок
cargo test -p klsm                       8 suites ок (не менялся)
userspace: cargo test                    13 ок (libuserspace)
userspace: init.elf                      ELF64 EXEC, entry 0x40000000,
                                         4 PT_LOAD все 4К-выровнены
```

### Ограничения / дальше (п.20–п.21)

- Revoke минимальный: отображения производных в чужих vspace НЕ
  снимаются (гасит teardown AS) — полноц. CDT + TLB shootdown отдельный
  шаг; не атомарен против параллельного mint на другом CPU (окно между
  фазой 2 и вставкой) — закрывает CDT.
- Манифесты: парсинг/валидация в загрузчике + приоритет в
  ModuleInfo; исполнение запросов (раздача по манифесту) — init п.21;
  config-file-политика (манифест как источник путей) — задел.
- libuserspace: раздача капов по IPC не подключена (transport —
  Channel/URPC п.11/п.12, которых в ядре ещё нет); init-пример
  перечисляет таблицу и уходит в TASK_EXIT — стартовая раздача
  (MEM_MAP сид-капа, mint серверу) — следующий шаг.
- QEMU-смоук v3 не выполнялся (нет QEMU в окружении): банер v3 в
  логах загрузчика/ядра, перечисление init — полигон следующий.
- BOOT_INFO_QUERY: копия по одной записи за вызов при индексном
  селекторе; badge-режим копирует пачку (двухфазность снимает
  аллокации).

## Шаг 9: пересмотр отзыва — CDT исключён, MSGPool снят (2026-12-01)

Решение пользователя: (а) пул сообщений тут не нужен; (б) пересмотреть
алгоритмы отзыва — есть ли смысл в CDT, если это десктопное микроядро;
применить идеи из других ОС. Разбор зафиксирован в PLAN.md §3.3:

* **seL4**: CDT/MDB нужен из-за произвольной глуботы деривации; у нас
  глубина ≤ 2 — «дерево» вырождено в звезду. Берём только ИДЕЮ: операции
  деривации сериализуются одним локом. **DERIVATION_LOCK** в
  `system_impl/cap.rs` (spin::Mutex<()>): revoke держит фазы 1–3,
  межпроцессный mint — фазы 2–3; порядок лока: сериал → ячейка
  процесса. Окно «параллельный mint довставляет ссылку после sweep»
  (было задокументировано в шаге 8 как «закрывает CDT») закрыто БЕЗ
  дерева.
* **NOVA**: родительские списки per-PD контейнера на глубине ≤ 2 — это
  в точности наш sweep по `object_id` (`remove_refs_everywhere`).
* **Genode**: главный путь отзыва на десктопе — revoke-by-destruction
  (перезапуск драйвера = kill + spawn; teardown гасит таблицы капов) —
  у нас уже есть (remove_refs на kill + teardown AS).
* **EROS/CHERI** (epoch-инвалидация) — отложено до TRANSFER по IPC.

**MSGPoolKObj исключён из реестра типов** (бывший № 3): индексы
FrameRange..DmaMapping сдвинулись на 1 вниз, OBJECT_TYPE_COUNT 11→10.
Допустимо до стабилизации ABI: юзерспейс кап-хендлы не разбирает
(непрозрачны), протоколы boot/IPC номеров KOBJ не переносят, зеркала
libuserspace их не содержат. Транспорт IPC (п.11) — Channel/URPC.

### Изменения по коду

* `kobject.rs`: реестр без MSGPoolKObj (комментарий фиксирует решение),
  тесты перенумерованы (10 типов).
* `cap.rs`: DERIVATION_LOCK + взятие в `revoke_typed` (все фазы) и
  `mint_from_ref` (фазы 2–3 чужого владельца); док-блоки переписаны под
  «сериал вместо CDT»; msgpool-тест удалён; новые тесты:
  `revoke_extinguishes_refs_across_many_processes` (звезда из N
  держателей), `grantee_cannot_mint_after_revoke` (следствие закрытого
  окна: mint из погашенной ссылки — NotFound).
* `sleep.rs`, `process_table.rs`: комментарии (MSGPool исключён; sweep
  под серий-локом).
* Чистка предупреждений тест-профиля: `dma.rs` (unused-импорты),
  `cap.rs` (`_r`, `mut env`), `carbon_bridge.rs` (irrefutable if-let).

### Что проверено (2026-12-01)

```
cargo test --workspace                  423 ok, 0 предупреждений
                                         (RUST_MIN_STACK=64M: песочница
                                         имеет ulimit -s 8М, debug-кадры
                                         одного теста carbon_bridge не
                                         влезали в тест-стек 2М; release
                                         проходит без флага — окружение,
                                         не код; в песочнице шага 8
                                         тест шёл и в debug)
cargo test -p system_types              90 ok
cargo test -p system_impl              76 ok (−1 msgpool, +2 revoke)
cargo test -p task_manager             61 ok
cargo check --workspace                0 ошибок, 0 предупреждений
cargo check -p nomad-kernel --features kernel-bin
            --target x86_64-unknown-none 0 ошибок, 0 предупреждений
userspace: cargo test                   13 ok (не менялся)
userspace: nomad-init                   ELF64 EXEC, entry 0x40000000,
                                         4 PT_LOAD 4К-выровнены
zig build test                          НЕ выполнялся: Zig в этой
                                         песочнице отсутствует;
                                         загрузчик шагом 9 не менялся
```

### Ограничения / дальше

- Unmap производных при отзыве ЖИВОМУ процессу — не делается (teardown
  AS на kill закрывает десктоп-сценарий; unmap-реестр — отдельный шаг,
  если понадобится).
- Epoch-инвалидация — при появлении TRANSFER по IPC (п.11/п.12).
- IPC-раздача resproto (Channel/URPC) — следующий шаг (п.21); все
  новые пути вставки чужих ссылок обязаны держать DERIVATION_LOCK на
  паре «инкремент источника → вставка» (док-блок cap.rs).
- QEMU-смоук по-прежнему не выполнялся (QEMU в окружении нет).

## Шаг 10 (2026-12-01): закрытие TODO — п.9 вытеснение, п.7/п.10 teardown, Zig-правки

Рамки (решение пользователя): IPC/URPC (п.11/п.12) — НЕ делаем; QEMU
в окружении нет — юнит-тесты только; всё остальное — на усмотрение.
Тулчейн установлен в песочку: Rust 1.100.1 (stable), Zig 0.17.1.

### п.9: вытеснение юзера из таймер-IRQ — полный путь

*(Кто уступает и кому — теперь `RunQueue::must_yield`: см. «Планировщик: одна политика» в конце файла.)*

Дизайн (раскладка «собранная из готовых механизмов»):

* **Стаб.** Вектор 0x40 получил специализированный naked-стаб
  `timer_preempt_stub`: полный кадр (16 GPR + CPU-кадр iretq) в
  `PreemptFrame` на kernel-стеке задачи. Невы-м вытеснение — разворот
  пушей + iretq (юзер прозрачен); вытеснение — свитч, разворот не
  исполняется никогда.
* **Кадр в ctx.** `Context` +3 поля: `user_rcx`/`user_r11` (у IRQ-входа
  это НАСТОЯЩИЕ юзерские значения — syscall кладёт туда rip/rflags) и
  `frame_tag` — маршрут возобновления: 0 = sysret-эпилог (syscall-вход
  пишет), 1 = iretq-эпилог (IRQ-вытеснение). `switch_to` тег не трогает;
  `resume_stub` ветвится.
* **iretq-эпилог** — новый naked: все 16 GPR из ctx (включая rcx/r11),
  fs_base задачи через wrmsr (между прерыванием и возвратом другие задачи
  могли перекрутить MSR), кадр iretq, swapgs (симметрия входу).
* **Порог.** `best_priority` моста (peek минус outstanding) строго меньше
  prio текущей → вытеснение. Fair равных prio не выживают — их разрулит
  carbon на блоках/пробуждениях; тик-вытеснение обслуживает Sys/Srt
  срочность и wake-прилёты лучшего класса.
* **Танец.** `maybe_preempt` (dispatcher): put_prev (Running→Ready) →
  pick_with_wakes под тем же локом очереди; самоповторный выбор =
  прозрачно вернуть false (pop легализовал Ready→Running обратно);
  чужой выбор → кадр в ctx, `post_badge(rax юзера)` (Running-ячейка
  пуста по построению — wake-бейджи кладутся только будимому; при
  повторном выборе преамбула вернёт бейдж=rax в user_rax — юзер rax
  переживает вытеснение), `dispatch_preamble(next)`, `switch_to` из IRQ.
  Возобновление — resume_stub → iretq-эпилог (полный кадр).
* **EOI до свитча.** Таймер-замыкание делает EOI САМО до maybe_preempt:
  не-EOI'нутый вектор глушит LAPIC (перевзвод не доставится). Таблица IRQ
  при вызове лока НЕ держится (Arc-копия обработчика): свитч без возврата
  заморозил бы лок навсегда — следующий таймер-IRQ мёртвым дедлоком.

### п.7/п.10: teardown процесса и kernel-стек

* `Process.tasks` (usize под PC-локом): spawn инкрементит, kill —
  dec; ноль на dec = «последняя задача» → `ProcessTable::destroy` —
  owned-капы дропнуты (AS жив, пока жив чей-то кап — seL4-модель).
* Kernel-стек (16К) на kill НЕ освобождается инлайн (TASK_EXIT-путь
  ещё исполняется на нём): phys-базис кладётся в per-CPU слот
  `pending_stack`, idle-континуация возвращает блок пейджеру
  (`free_block_at`) — оба kill-пути (фолт и TASK_EXIT) сходятся в idle.

### Zig-правки загрузчика

* `smp/x86.zig`: HPET-точность INIT-SIPI (период из CAPS, GCFG.ENABLE,
  ожидание на главном счётчике; нет HPET / all-ones MMIO — прежние
  delayLoops). `Plan`/`Handoff` несут `hpet_phys` (из MADT-фазы ACPI).
* `paging.zig`: деградация 1Г-листьев — `cpuHasPdpe1gb`
  (CPUID 0x80000001:EDX[26]); без PDPE1GB HHDM-окно строится 2М/4К
  (PDPT-записи без PS) — не-#PF(RSVD) на CPU без 1Г. +хост-тест.

### Чистка TODO-комментариев

lib.rs/state.rs/vm/mod.rs/main.rs/boot.rs/idt.rs: списки «TODO п.3/п.4/
п.6/п.7» устарели (реализовано шагами 6–8) — переписаны под факт;
открытое указано точно: XSAVE-кадр юзера, PT-кадры при teardown AS,
кража idle-CPU ≤1 тика, AMP-кластеры carbon.

### Что проверено (2026-12-01)

```
cargo test --workspace                  427 ok (+4 к 423)
cargo check --workspace                 0/0
nomad-kernel kernel-bin (bare)          0/0; ELF собирается
userspace                              13 ok; nomad-init ELF64
zig build test                          52 ok (+1)
zig build (BOOTX64)                     ok
```

### Ограничения / дальше (шаг 10)

- QEMU-смоук не выполнялся (нет QEMU): новый IRQ-стаб, свитч из
  таймера, iretq-эпилог и HPET-задержки ждут runtime-полигона; покрыто
  host-тестами (раскладки, танцы состояния, деградация paging).
- Вытеснение kernel-кода (IF=0) — by design нет; XSAVE-кадр юзера —
  отдельный шаг (И11).
- Unmap производных при отзыве живому, PT-кадры AS, AMP-кластеры —
  открыты (см. PLAN §3.3 и выше).
- IPC/URPC п.11/п.12 — исключено из сессии пользователем.

## Шаг 11 (2026-12-01): закрытие TODO — XSAVE-кадр юзера (И11), PT-кадры AS (п.10), AMP-кластеры carbon

Рамки (запрос пользователя): XSAVE-кадр юзера, PT-кадры AS при teardown,
AMP-кластеры. QEMU-смоука по-прежнему нет (окружение) — юнит-тесты;
интеграционные механики покрыты host-тестами и структурно (runtime-полигон
остаётся).

### И11: XSAVE-кадр юзера — `arch_x86::fpu` (новый модуль)

* **Фундамент** — контракт «ядро без SSE»: бинарник собирается под
  x86_64-unknown-none (soft-float) — LLVM не эмитит XMM-инструкций, поэтому
  на всём пути юзер→ядро→юзер регистры XMM принадлежат только задаче.
  Отсюда дешёвая схема (как XSAVE-арена seL4): кадр трогаем ТОЛЬКО на
  переключении задач.
* **Режимы по CPUID**: XSAVE (CR4.OSFXSR+OSXSAVE, XCR0 = x87|SSE|AVX-если
  есть; размер — CPUID.(0D,0).EBX ПОСЛЕ xsetbv — EBX зависит от текущего
  XCR0) / легаси FXSAVE (кадр 512Б, первый вход fninit+ldmxcsr) / off
  (недостижимо на x86-64, страховка: кадры не выдаются, юзерский FPU-код
  умирает по фолт-контракту п.6).
* **«Первого входа» нет**: кадр выделяется ОБНУЛЁННЫМ — XRSTOR из области
  с XSTATE_BV=0 кладёт init-состояние компонентов сам (проверено host-тестом
  на живом XSAVE: FCW=0x37F, XSTATE_BV=0; грязный XMM — XSTATE_BV ≠ 0).
* **Три точки свитча** (диспетчер): преамбула — выгрузка уходящей по
  GS-слоту (покрывает п.9-вытеснение и idle→задача) и загрузка приходящей;
  dispatch_until_switch — выгрузка уходящей в Blocked ПЕРВЫМ делом, ДО
  clear_current (GS-слот дальше гаснет — преамбула выбравшей задачи кадр
  уже не видит; без этого xrstor следующей затирал бы XMM заблокированной).
  Прямой syscall-путь (Returned) и IRQ-разворот кадр не трогают — задача
  возвращается к своим же регистрам.
* **Кадр в Context** (`fpu_area`/`fpu_valid`, 2×u64 — слэб-бюджет 512Б в
  силе): spawn-клей boot'а выделяет обнулённый блок из пейджера
  (порядок — по CPUID-размеру, AMX-наборы >4К покрыты), kill возвращает
  кадр пулу ИНЛАЙН (кадр — данные, не исполняемый стек): scrub → free
  (CWE-226: FPU-данные прошлого процесса не переживают возврат).
* **per-CPU часть**: init_cpu на BSP (глобальные параметры в Once) и на
  каждом AP (CR4/XCR0 — per-CPU регистры; ap_init шаг 2.5).
* **Trait-шов**: `TaskFrame::fpu_frame()` (по умолчанию 0) — kill-путь
  остаётся arch-нейтральным; `Context` отдаёт HHDM-указатель.

### п.10: PT-кадры AS при teardown — учёт и возврат

* **Учёт**: `X86Vm.tables: Vec<PhysicalAddress>` — таблицы, выделенные из
  пула вызывающего ЭТИМ VM (map_page → alloc_range; успешный map переносит
  их из rollback-списка в учёт; откат при сбое в учёт НЕ попадает —
  проверено тестом). Bootloader'овские таблицы под adopted-корнем — не наши,
  в учёте их нет.
* **`VirtualMemory::teardown()`** (новый метод трейта, по умолчанию 0 —
  моки наследуют): X86Vm —
  1) если корень — текущий CR3 (умирающий процесс — последний на этом
     CPU): уйти на корень ядра (верхняя половина у всех AS идентична —
     ядро продолжает исполняться безопасно, TLB-флаш безвреден);
  2) юзерская половина корня в ноль («стена»: переиспользованные кадры
     не читаются как таблицы);
  3) учтённые таблицы — пулу; 4) корень — пулу, если не усыновлён.
  Повторный вызов — no-op (root=0 — маркер смерти; double-free невозможен).
* **Листовые кадры ДАННЫХ не возвращаются** — seL4-модель: они принадлежат
  капам диапазонов (unmap отображения кадры не освобождает; снятие капа —
  mem_release_frame).
* **kill-каскад** (kill.rs, ветка «последняя задача»): destroy → снять
  записи SPACES owned-AS-капов (закрывает долг aspace.rs «запись AS обязан
  снимать kill-путь»; REF-капы чужих процессов на AS мёртвого владельца
  инертны — резолв через with_process = Unknown) → teardown_vm() →
  drop. Инлайн-вызов на стеке задачи безопасен: teardown сам уводит CR3.
* **Тесты** (арена пишет освобождённые кадры в список): корень+таблицы
  (ровно 4 кадра), adopted — чужой корень НЕ возвращается, наши таблицы
  возвращаются; откат OOM не марает учёт; повтор — пусто.

### AMP-кластеры carbon — `ClusterTopology` (шаг 11)

* **Проблема шага 5**: advisor'у нужен smax — МАКСИМУМ частот кластера
  (допуск задач считается «влезут ли все на самых быстрых ядрах»), а
  тик передавал `cfg.khz.max(cfg.min_khz)` (в symmetric совпадает; в
  big.LITTLE — НЕТ) и ncpus был зашит (8).
* **`ClusterTopology`** (в Global): частоты членов + маска вступивших;
  регистрация — в `Cpu::new` (вход в кластер, idempotent, cpu вне
  MAX_CPUS_BOARD игнорируется); `smax_ncpus()` читает тик advisor'а.
  symmetric — прежняя семантика (smax = общей khz); AMP — максимум
  (big). Фолбэк на старую формулу при пустой топологии.
* **Мост**: `RunQueue::new_in_cluster_with(cluster, cpu, cfg)` — точка
  входа AMP-кластеров (big/little пресеты с реальными частотами);
  `new_in_cluster` делегирует с symmetric-конфигом. Тест: big 2ГГц +
  little 300МГц в одном SharedCluster → smax=2ГГц, ncpus=2 (у ОБИХ CPU).

### Попутно: починено переполнение стека host-тестов (сборка Arena)

`Arena<512>` — 430 КБ; `Arena::new()` с by-value возвратом гнала эти
массивы через стек 3 раза (debug-временные ~МБ) — task_manager-тесты
сыпались stack overflow (замечено и на чистой базе шага 10). Новый
`Arena::new_boxed()` — placement-инициализация по элементам прямо в
куче; SharedCluster::new() строит через него. Тесты пошли без
RUST_MIN_STACK-костылей.

### Что проверено (2026-12-01, шаг 11)

```
cargo test --workspace                  441 ok (+14 к 427)
cargo check --workspace                 чисто (0 warnings)
nomad-kernel kernel-bin (bare none)     0/0; ELF собирается (FPU-asm
                                        компилируется под soft-float)
userspace                              13 ok; nomad-init ELF64 (release/none)
zig build test (bootloader)             тихо (ok); BOOTX64.efi собирается
```

Новые тесты: fpu (5: probe-матрица, порядок кадра, roundtrip XMM через
живой xsave/xrstor, zeroed-кадр init-семантика XSTATE_BV, no-op без
кадра), context (1: раскладка fpu-полей), vm teardown (3), carbon
topology (3), мост AMP (2).

### Ограничения / дальше (шаг 11)

- QEMU-смоук по-прежнему не выполнялся (нет QEMU в окружении): живые
  xsave/xrstor-инструкции и танец трёх точек свитча покрыты host-тестами
  (roundtrip на реальном XSAVE host'а) и структурно; runtime-полигон —
  как только появится эмулятор.
- Unmap производных при отзыве живому (wake-IPI-shootdown чужих отображений
  при CAP_DESTROY) и полноценная ревокация REF-капов — открыты (план 3.3).
- IRTE-освобождение по линии — обвязка за IRQ-реестром (записи VT-d
  безвредны: таблицы от boot); shutdown-теardown VT-d — вне рамок (пути
  выключения в ядре нет), образец — `X86Vm::teardown`.
- Лог событий AMD-IOMMU (4КБ-буфер): читается диагностикой; обработка его
  прерываний — интеграция с IRQ-путём, вне рамок трёх пунктов шага 11
  (amd_iommu.rs:117/169 — честные маркеры остатка).
- IPC/URPC п.11/п.12 — исключено из сессии пользователем (urpc есть).

## Шаг 12 (2026-12-02): ревокация REF-капов умершего владельца + IRTE-освобождение

Два открытых предела шага 11. Дизайн — продолжение решений шага 9
(план 3.3: серий-лок деривации вместо CDT, sweep по object_id).

### Ревокация REF: смерть владельца AS

* **Точка входа** — `system_impl::cap::revoke_refs_of_dead_owner(procs,
  type, object_id)`: DERIVATION_LOCK → `remove_refs_everywhere`. Третий
  пользователь сериала (после CAP_REVOKE и межпроцессного mint): kill-путь
  не сисколл, контекста нет — реестр передаётся параметром.
* **Порядок kill-каскада** (kill.rs): destroy → release SPACES → sweep →
  teardown_vm → drop. Существенно: sweep ПОСЛЕ destroy — параллельный
  mint из чужой ссылки в фазе-2 бьётся об изъятую запись источника
  (NotFound), а сам sweep под сериалом — довставки после него нет.
* **Счётчик ссылок**: обнулять нечего — refcount жил на владельческой
  записи, уже изъятой destroy'ем. Инвариант «у живой ссылки есть
  владельческая запись» после sweep сходится: ссылок тоже нет.
* **Замапленные производные** гасит teardown AS (юзерская половина
  корня в ноль, шаг 11): доступ умирает вместе с таблицами владельца —
  unmap-реестр нужен только для отзыва ЖИВОМУ (остаётся открытым).
* Тесты (cap.rs): `dead_owner_sweep_extinguishes_foreign_refs` (двое
  получателей; после sweep их CAP_DESTROY — NotFound; повтор — 0),
  `dead_owner_sweep_leaves_unrelated_caps_alone` (Sync-ссылка не задета,
  права резолвятся). Существующий
  `mem_map_into_dead_owner_reports_unknown_process` остаётся зелёным —
  инертность with_process теперь ВТОРАЯ линия обороны (окно между
  destroy и sweep).
* Граница: sweep только AddressSpaceKObj — REF-капы прочих типов
  умершего владельца инертны до своих teardown-путей (SyncKObj — API
  освобождения очередей; IRQKObj — линии глобальны и переживают).

### IRTE-освобождение по линии (Vtd)

* **`IrteBook`** (iommu.rs): `next` (монотонный источник), `live`
  (пары «линия → хендл»), `free` (LIFO-пул). Хендлы кратные 0x10 не
  выдаются (младшие 5 бит MSI-адреса — поле формата; унаследовано от
  прежнего alloc_handle). Предел — размер IR-таблицы 2^(IR_ORDER+1).
* **alloc_message_for**: под `irq_handles` (держим до конца — пара
  «линия ↔ хендл» атомарна) → идемпотентность (живой линии — её же
  сообщение; двойной alloc без free не течёт хендлами) → alloc →
  write_irte под `units` → insert. **Порядок локов зафиксирован**:
  irq_handles → units, обратный запрещён.
* **free_message**: take(irq) → None = `MsiError::NotAllocated`;
  иначе `VtdUnit::clear_irte` (запись `Irte::new_remapped()` — все биты
  0, present=0; IEC-инвалидация) → хендл в пул (внутри take).
  AmdVi::free_message — честный NotAllocated (его alloc всегда Exhausted
  до IR п.4; прежний Ok(()) лгал контракту).
* **Покрытие**: реестр — 6 host-тестов (пропуски 0x10/0x20, монотонность,
  исчерпание 15360 хендлов, LIFO-реюз, идемпотентность take, восстановление
  после исчерпания, адрес remapped-MSI). MMIO-часть (запись not-present,
  IEC) — структурно + смоук `irte_words` на runtime-полигоне (QEMU нет).
* Обвязка «кто зовёт alloc/free по линии из юзерспейса» — за
  IRQ-реестром/MSI-X-путём драйвера (транспорт — исключённый п.11):
  ядро теперь даёт честный жизненный цикл IRTE, потребитель появится
  с MSI-X-драйвером.

### Что проверено (2026-12-02, шаг 12)

```
cargo test --workspace                  449 ok (было 441: +2 ревокация,
                                         +6 IRTE-реестр)
cargo check --workspace                 0 предупреждений
nomad-kernel kernel-bin (bare none)     0/0; ELF собирается
zig build test (bootloader)             ok; BOOTX64.efi собирается
userspace                              13 ok
```

### Ограничения / дальше (шаг 12)

- Unmap производных при отзыве живому (unmap-реестр + wake-IPI
  TLB-shootdown) — открыт (план 3.3): teardown-by-kill + REF-sweep
  закрывают десктоп-сценарий; отзыв живому — редкий политический акт.
- Kill-sweep — только AddressSpaceKObj (см. выше); расширение — по мере
  появления teardown-путей типов.
- MMIO-часть IRTE-погашения ждёт runtime-полигона (нет QEMU).
- Лог событий AMD-IOMMU (amd_iommu.rs:117/169) — прежние честные маркеры.
- IPC/URPC п.11/п.12 — исключено из сессии пользователем (urpc есть).

## Шаг 13 (2026-12-02): IPC — отдельная библиотека nipc

Пользовательская директива: «ipc отдельная библиотека, блокирующий и
не блокирующий интерфейс на капабилити, очереди ожидания + mpmc
вьюкова». Транспорт-ядро IPC выделено в отдельный крейт `nipc`
(каталог `ipc`, workspace-член), НЕ вткнуто в ядро: проводка
`ChannelKObj` ↔ nipc — следующий шаг. Модель капабилити повторяет
шаги 9/12 (attenuation-чеканка, бейджи, ревокация со sweep без CDT,
ref-освобождение слотов).

### Слои и решения

* **`mpmc.rs` — очередь Вьюкова** (bounded MPMC, 1024cores): кольцо
  2^k слотов, у каждого свой `seq`; push — CAS tail при `seq == pos`,
  публикация `seq = pos + 1` (Release); pop — CAS head при
  `seq == pos + 1`, отпуск `seq = pos + N`. Кэш-паддинг head/tail и
  слотов (align 64; Deref-обёртка — поля видны напрямую).
  `approx_len` — только предикат парковки: завышает на
  «захвачено-но-не-опубликовано», любой реальный pop будит ждущих,
  ложных снов нет. Drop честно гасит недоизъятое: слот i содержит
  элемент <=> `seq ≡ i+1 (mod N)`; при N ≥ 2 вычеты не пересекаются —
  потому ёмкость минимум 2.
* **`waitq.rs` — очередь ожидания**: `park_until` (предикат под
  локом) / `park_until_timeout` / `notify_all_waiters` (лок + notify).
  Контракт против потерянных пробуждений: изменение состояния
  СНАЧАЛА, notify ПОТОМ под тем же локом — ждущий либо видит
  состояние в предикате, либо спит к моменту notify. no_std —
  спин-заглушка (см. ограничения).
* **`channel.rs` — ChannelCore**: очередь + send_wq/recv_wq +
  closed/revoked. close — graceful: senders получают `Closed` с
  сообщением на руках, receivers дочитывают остаток, затем `Closed`
  (поздние гонки push-vs-close сообщений не теряют — возвращают).
  revoke — жёсткий: дренаж очереди (счётчик в
  `CapInfo.channel_drained`), будит всех, идемпотентен (swap-флаг).
* **`cap.rs` — таблица капабилити**: хендл «индекс+поколение»
  (`epoch << 32 | index`); поколение инкрементится при освобождении
  слота — старые хендлы невалидны навсегда, ABA закрыт. Права
  SEND/RECV/GRANT; GRANT = чеканить производные и отзывать
  канал/close (revoke_cap своей записи GRANT не требует — локальный
  акт над одной записью). Ref-модель шага 12: acquire/release-пары,
  блокирующие операции держат ссылку на весь вызов; ревокация
  переводит запись в `Revoked { pending }`, ноль → слот в пул
  (поколение +1). Порядок локов: таблица → состояние записи, никогда
  наоборот — инверсий нет.
* **`node.rs` — фасад IpcNode**: create_channel →
  (send[SEND|GRANT], recv[RECV|GRANT]); send/try_send/send_timeout,
  recv/try_recv/recv_timeout, recv_msg — с бейджем отправителя.
  derive(from, perms, badge): только сужение (attenuation, как mint
  ядра), бейдж произвольный — метка отправителя («send/recv с бейджем»
  ChannelKObj). revoke_cap — одна запись (канал жив); revoke_channel —
  core.revoke() (дренаж + флаг + будим) → sweep всех записей канала
  (модель шага 12, без CDT). SendError ВСЕГДА возвращает сообщение
  (BadCap/PermDenied/Revoked/Closed/WouldBlock/TimedOut — все несут
  T) — транспорт значений не теряет ни на одном пути.

### Семантика, выстраданная тестами

* Отозванный слот БЕЗ внешних держателей освобождается немедленно:
  позднее использование хендла — `BadCap` (не `Revoked`): хендл мёртв
  навсегда, поколение ушло. С держателями — `Revoked`, пока держатели
  не отпустят (blocked-операции просыпаются с Revoked, отпускают,
  слот уходит). Оба поведения покрыты тестами намеренно.
* FIFO блокирующей вставки: при пробуждении местом порядок
  сохраняется — тест проверяет хвост [1,2,3,99] после блокировки
  отправителя на полном кольце.
* Гонка «mint довставляет ссылку после sweep» (п.6 приёмки плана,
  инвариант 8) — закрыта той же схемой: acquire под локом состояния
  записи, sweep переводит в Revoked — довставка мимо не проходит.

### Что проверено (2026-12-02, шаг 13)

```
cargo test -p nipc                     25 ok
cargo test --workspace                 474 ok (было 449: +25 nipc)
cargo check --workspace                0 предупреждений
cargo check -p nipc --no-default-features  no_std собирается
nomad-kernel kernel-bin (bare none)   0/0; ELF собирается
zig build test (bootloader)            ok (тулчейн 0.17.1 переустановлен
                                        после рецикла песочницы; код Zig
                                        шагом не менялся); BOOTX64.efi ок
userspace                              13 ok
```

Тесты nipc: Вьюков-кроссчек (4P × 20k × 4C: ровно один раз,
per-producer FIFO), Drop в полёте, ёмкость/граница; wait-очереди
(таймаут, notify, 300 раундов без потерянных пробуждений); блокирующие
пробуждения в обе стороны; таймауты обеих сторон; close-семантика
(будит отправителя с сообщением, остаток дочитывается); деривация
(сужение/расширение запрещено, GRANT-транзитивность, бейдж доходит);
revoke_cap точечный; revoke_channel (дренаж + счётчик Drop +
будит всех ждущих + сообщение возвращается); ref-освобождение и
переиспользование слотов с новой генерацией (LIFO, старые хендлы
мёртвы); стресс 8P × 2000 × 4C с бейджами через close.

### Ограничения / дальше (шаг 13)

- Проводка в ядро: `ChannelKObj` ↔ канал nipc, сисколлы транспорта,
  парковка через wait-каналы планировщика (сейчас спин-заглушка no_std
  — блокирующие пути в ядро как есть тащить нельзя).
- Таймауты — только сборка std (Instant); в ядре — таймеры carbon.
- QEMU-смоук не выполнялся (нет QEMU в окружении) — как и раньше.
- Сообщения — значения инлайн в слотах (как у Вьюкова): большие
  блобы поверх — отдельным слоем (транспорт буферов, позже).

## Шаг 14: unmap-реестр — отзыв живому процессу (план §3.3)

Дата: 2026-12-02. Директива пользователя: «unmap-реестр при отзыве
живому процессу; kill-sweep пока только для AddressSpaceKObj; MMIO-часть
гашения IRTE ждёт runtime-полигона». Закрывает первый открытый предел
шага 12.

### Задача

До шага 14 отзыв возвращал кадры в пул, НЕ вырывая отображения,
которые живые держатели уже намапили по REF-капам (и свои own-мапы —
при `CAP_DESTROY_OWNED`). Итог: pooled-кадры оставались замаплены в
живых процессах — доступ к освобожденной памяти на уровне MMU (та же
катастрофа, что CWE-401, но в PTE). План §3.3 это прямо требовал:
«для замапленных производных нужен unmap из чужих vspace».

### Дизайн: плоский реестр мест, никаких родителей

* `UnmapRegistry` (`system_types::unmap`) — два вложенных BTreeMap
  «AS → va → (object id диапазона, len)». Ровно то, что нужно sweep'у:
  места отображений. Без CDT/бейджей/прав — глубина делегации ≤ 2
  делает дерево звездой (решение шага 9), глобальный drain по object id
  покрывает её целиком.
* Ключ (AS, va) уникален по построению (`AlreadyMapped`); частичный
  unmap расщепляет задетые записи на левые/правые остатки с точными
  длинами — реестр всегда конгруэнтен таблицам страниц.
* Порядок локов: реестр — листовой Mutex. Записывающие пути держат
  серий-лок деривации (`DERIVATION_LOCK` в `system_impl::cap`):
  `MEM_MAP` — вокруг пары «map → record» (материализация производной
  и её учёт не расходятся во времени с отзывом на другом ядре);
  `CAP_REVOKE`/`mem_release_frame` — вокруг «drain → unmap».
  Инверсий нет: DERIVATION_LOCK → реестр → ячейка процесса, как у
  всех операций деривации.

### Пути

1. `MEM_MAP` (после успешного map): `record(frame_obj, space_obj,
   va, len)` — вся операция под DERIVATION_LOCK.
2. `MEM_UNMAP` (после успешного unmap): `forget(space, va, len)` —
   вычёркивание/расщепление; идемпотентен, гонка со sweep'ом
   сходится в ноль с обеих сторон.
3. `CAP_REVOKE` фаза 2.5 (FrameRange): `unmap_derived(object_id)` —
   drain мест, вырывание из ЖИВЫХ vspace ДО `frames.release`.
   Мёртвый владелец AS и NotMapped — молча (первое — teardown уже
   разобрал таблицы, второе — держатель успел сам).
4. `CAP_DESTROY_OWNED` на диапазоне (mem_release_frame): тот же sweep
   между снятием капа и возвратом кадров (свои own-мапы; чужих refs
   нет — remove_owned_capability отказал бы раньше).
5. Kill-каскад: `forget_space(oid)` на каждый owned-AS умершего
   процесса — гигиена реестра (таблицы разобраны teardown'ом, места
   отображений мёртвого AS — мусор; sweep не должен искать мёртвые
   пространства). Kill-sweep REF-капов остался только для
   AddressSpaceKObj — по директиве; REF-капы прочих типов у умершего
   владельца инертны, их держатели теряют отображения своим kill'ом
   или отзывом живого владельца.

Живой держатель, обратившийся к вырванной странице, получает фолт —
это семантика отзыва (seL4): фолт-контракт п.6 реит задачу-жертву.
Seed/MMIO-диапазоны: отзыв снимает мапы, кадры в пул не идут
(immortal — успех), т.е. «отдать device-память живому и забрать»
работает.

### Мелкое по пути

* `MockVm::unmap` (system_impl) научился честному частичному
  вырыванию: интервал обязан лежать в одном отображении, остатки по
  краям остаются в таблицах (как PTE-ран после прохода середины);
  прежде — exact-match, частичный unmap в моке был невозможен.
* `Syscall::new` получил 8-й аргумент `&UnmapRegistry`; статик
  `UNMAP` в boot.rs рядом с SPACES/FRAMES; kill-каскад и диспетчер
  ядра подключены.
* Восстановлены `bootloader/target/{kernel,modules}.zig` (дескрипторы
  из исходного архива; в рабочем дереве их не было — без них
  `zig build test` не собирался).

### Что проверено (2026-12-02, шаг 14)

```
cargo test --workspace                 491 ok (было 474: +9 реестр,
                                        +5 ревокация живому, +4 учёт)
cargo check --workspace                0 предупреждений
nomad-kernel kernel-bin (bare none)   0/0; ELF собирается
zig build test (bootloader)            ok (тулчейн 0.17.1, x86_64);
                                        BOOTX64.efi собирается
userspace                              13 ok
cargo check -p nipc --no-default-features  ok
```

Тесты шага: реестр (record/drain идемпотентность, коллизия-замещение,
forget точный/частичный с расщеплением/накрывающий, forget_space
идемпотентность, drain через пространства, пустые вёдра не живут);
ревокация живому (own+REF производные вырваны с флашами, квота
вернулась; ЧУЖОЕ живое AS клиента — сердце §3.3; seed-MMIO immortal
снимает мапы без возврата в пул; выборочность по object id; map после
отзыва — NotFound — окно «map в полёте» закрыто серий-локом); учёт
(MEM_MAP пишет/MEM_UNMAP вычёркивает, частичный unmap расщепляет
запись, CAP_DESTROY_OWNED вырывает own-мапы, отказ map'а не оставляет
следа в реестре).

### Ограничения / дальше (шаг 14)

- TLB-инвалидация sweep'а — локальная (контракт `VirtualMemory::flush`);
  межпроцессорный shootdown по маске CPU (механика wake_ipi в
  арсенале, план 3.6.6) — за runtime-полигоном, как и MMIO-часть
  гашения IRTE (директива пользователя).
- Kill-sweep — только AddressSpaceKObj (директива): REF-капы
  FrameRange/Sync/IRQ у умершего владельца инертны (SyncKObj — за
  API освобождения очередей).
- Гранулярность реестра — места MEM_MAP целиком; PTE-уровневой
  инвентаризации нет (и не нужно при целодиапазонных мапах ABI).
- QEMU-смоук не выполнялся (нет QEMU в окружении) — как и раньше.

## Шаг 15: проводка ChannelKObj ↔ nipc + TLB-shootdown + QEMU-полигон

Дата: 2026-12-02. Директива: «проводка ChannelKObj ↔ nipc в ядро
(парковка через wait-каналы carbon) или TLB-shootdown (поставь qemu)».
Выполнены обе части + восстановлен полигон QEMU.

### Дизайн IPC (решения)

* **Транспорт — только кольцо Вьюкова из nipc** (`MpmcQueue`,
  no-default-features): спин-парковки no_std-сборки nipc в ядро НЕ
  едут — блокирующие пути паркуются очередями нотификаций
  планировщика, ровно как SLEEP_WAIT. Права канала = права типа
  (WRITE=отправлять, READ=получать; attenuation mint'ом калирует
  роли) — отдельных бит SEND/RECV в Rights НЕ заводили.
* **parked-restart вместо «retry-кода юзерспейсу»**: сисколл,
  припаркованный IPC-путём, помечает `Task.restart_syscall` ДО
  `nt.wait` (флаг на записи ЗАДАЧИ — пер-процессный, не глобальный
  слот: гонок между задачами нет). Ядро-точка после
  `dispatch_until_switch` видит флаг и переисполняет ВЕСЬ сисколл тем
  же кадром (номер/аргументы не затёрты — преамбула диспетчера для
  рестарт-задач кадр НЕ пишет). Цикл дожимается до Returned либо новой
  парковки. SLEEP_WAIT-семантика (бейдж = результат, И4) сохранена
  (restart=false).
* **Бейдж сообщения едет вторым результат-регистром** (rdx):
  `SyscallFrame::set_syscall_aux` (defaulted) — владельческий кап
  несёт 0, REF — бейдж чеканки (Zircon-модель).
* **Накопление слова закрывает гонку «сигнал до парковки»**: сигнал
  встречной операции при отсутствии ждущих копится в очереди —
  park_on тут же возвращает Delivered и транспорт ретраится.
* **Close — graceful** (nipc-семантика): новые send — Closed,
  получатели дочитывают остаток, затем Closed. Ревокация капа канала
  (фаза 2.5 revoke_typed) — close + дренаж очереди + drain-wake + снятие
  слота реестра.

### Дизайн TLB-shootdown (решения)

* **flush НЕ ждёт чужих ядер** (вызывается под ячейкой владельца —
  ожидание = дед-лок потенциал): broadcast (IPI 0xFA) + локальный
  invlpg в flush; ожидание — ОТДЕЛЬНЫЙ барьер, вызываемый ВНЕ локов
  (`FLUSH_BARRIER_HOOK` из mem_unmap/unmap_derived — до возврата
  кадров пулу).
* **Протокол**: seqlock-запрос (чётный epoch стабилен;
  REQ_LOCK-спин сериализует издателей — два параллельных unmap чужих
  AS), приёмник сверяет СВОЙ CR3 с корнем запроса (маска PCID),
  invlpg и штамп APPLIED[cpu]≥epoch; коалесценция LAPIC безопасна
  (штампует последний видимый epoch).
* **Барьер ограничен бюджетом**: смоук обязан завершаться; на
  платформе без доставки IPI бездумный спин заморозил бы машину.
  Таймаут трассируется — честная полигонная семантика.

### Полигон: 4 регрессии, найденные смоуком (все починены)

1. boot-стек 16КБ vs крлин-кадр kmain ~148КБ → linker.ld 0x40000.
2. idle_ctx GS-поля не инициализирован (step-7 рефакторинг потерял
   запись) → PerCpu.idle: UnsafeCell<Context>, init проставляет.
3. KernelGsBase shadow=0 → первый syscall из IRED падал → shadow =
   адрес PerCpu-блока per-CPU.
4. Смоук-инициализация протухла: хендлы типов сдвинулись (9/4 → 8/3),
   SLEEP_WAIT-таймауты не существуют в текущем ABI, DMA без IOMMU
   не терпелось. Код syntheticInit теперь генерируется
   scripts/asm_full.py (авто-rel, ud2-трапы — точный rip).

### Полигонная находка (ОТКРЫТАЯ)

Доставка LAPIC-прерываний после boot'а не работает (q35/TCG/4CPU):
IPI отправлены (IPI_SENT=3, ICR записан), не доставлены; int-лог QEMU
не содержит НИ ОДНОГО прерывания после OVMF (включая таймер BSP).
Барьер проходит по бюджету. Расследование генерации LAPIC-прерываний
(SIVR/ICR/EOI/таймер) — отдельный шаг.

### Что проверено (2026-12-02, шаг 15)

```
cargo test --workspace              507 ok (было 491)
cargo check --workspace             0 предупреждений
nomad-kernel release ELF            собирается
zig build test / BOOTX64.efi        ок
userspace                           13 ok
nipc no_std check                   ок
QEMU-смоук (полный)                 см. CHANGES.md шаг 15: SMP boot,
                                    sleep-аккумулятор, IPC try-круг
                                    (бейджи/WOULD_BLOCK/CLOSED), TLB
                                    broadcast+барьер, fault-kill,
                                    teardown 2 PT-кадра, ядро живо
```

## Шаг 16 (2026-12-02): починка доставки LAPIC-прерываний + IRQ-само-дедлок

Полигон QEMU восстановлен в этой песочнице (rootless: qemu-system-x86 10.0.13
+ OVMF + seabios/ipxe ROM из .deb в work/tools/qemu-root, обёртка в PATH; Zig
0.17.1, Rust 1.100.1). Открытая находка шага 15 («доставка LAPIC-прерываний
после boot'а не работает») расследована и закрыта: НЕ эмулятор — три бага
ядра, скрытых тем, что прерывания до сих пор никогда не приходили.

### Баг 1 (корневой): LAPIC_MMIO никогда не заполнялся

`ap_init` каждого AP поднимал LAPIC по `LAPIC_MMIO.load()` — а `kmain` писал
базу только в локальную обёртку `apic::init(bi.lapic_mmio, ...)`, статик
оставался 0. Все MM-записи/чтения AP уходили в HHDM-страницу 0 (RAM):
readback своих же записей «работал» (SIVR=0x1ff, LVT=0x10040), но ID/VERSION/
CCR читали 0 — настоящий LAPIC оставался выключенным (SIVR-бит 8 не доезжал):
bus_hz=0 на всех AP, IPI копились в IRR навсегда (IPI_SENT=3, штампы барьера
[2,0,0,0]), таймер не тикал. Диагноз пойман дампом: VERSION у живого LAPIC
всегда 0x0005xxxx (BSP: 0x50014, AP: 0x0). Фикс: `LAPIC_MMIO.store(...)` в
kmain до открытия SMP-шлюза.

### Баг 2: первый дедлайн таймера никто не взводил

Периодический тик эмулируется на one-shot LAPIC: перевзвод живёт только в
обработчике IRQ, а `calibrate` гасит LVT маской — первый IRQ не приходил
ВОВСЕ (после выпиливания SLEEP-таймаутов из ABI в шаге 15 будильники тоже
не взводили). int-лог QEMU: ни одного Servicing после handoff, включая BSP.
Фикс: `arm_first_tick` (слоты last/next_tick_tsc + set_deadline(now+1мс)) в
kmain (до sti) и в ap_init (после калибровки).

### Баг 3 (проявился с тиками): IRQ-само-дедлок на лок очереди

Как только таймер затикал, машина замерла через ~1с: все 4 CPU в
cmpxchg-спине на СВОИХ очередях (дамп HMP: одинаковый RIP, IF=0). Механика:
idle-цикл берёт лок своей очереди (pick_with_wakes) при IF=1; таймер-IRQ
этого же CPU в обработчике берёт тот же лок (tick_ns/maybe_preempt) —
само-дедлок на spin::Mutex, прерванный код никогда не вернётся. Вторая
ветка того же класса: wake-IPI (0xFB) доставляется ВЛОЖЕННО в in-service
таймер (0x40; класс вектора 15 > 4), а WakeDrain блокирующе брал ту же
очередь. Фикс: тело idle_loop_inner/dispatch_first — под cli (sti только у
hlt); WakeDrain — try_lock (занято — wakes остаются в mailbox, их заберёт
ближайший круг idle-цикла).

### Попутно (правильность, найдено тем же дампом)

* ERROR-LVT маскировался записью в ESR (0x280 — read-to-clear статус), а не
  в LVT ошибок (0x370): настоящая запись оставалась со значением сброса.
* AP приходили с CR0=0xE0000011 (CD|NW от 16-битного входа трамплина, без
  WP|NE|ET|AM) и урезанным CR4 — BSP-набор никто не выравнивал. На TCG
  незаметно, на реальном железе CD|NW — некогерентные записи WB-страниц.
  Фикс: `regs::ap_normalize_system_registers()` в ap_init шагом 0.

### Баг 4 (остаточный, вскрылся после фиксов 1–3): periodic-бит в TIMER_LVT

Симптом: после IPC-круга смоук зависал в delay-loop до MEM_MAP — все CPU
замолкали разом (тики прекращались), HMP-монитор не отвечал даже с
одним соединением и `-accel tcg,thread=single`, gdbstub тоже. Дамп
`-d in_asm` локализовал последнюю свежую TB: спин `lock cmpxchgb` сразу
после вызова `alarm::fire` — это `ALARMS.lock()` в
`next_deadline_tsc()` замыкания таймера. Кто держит ALARMS вечно и почему
весь QEMU замер — вскрыл `-trace enable=apic_*`: 159 млн событий
`apic_local_deliver vector 0` (LVT-индекс 0 = таймер) — главный цикл
QEMU штормил перевзводом LAPIC-таймера.

Корень: `set_deadline` писал `TIMER_LVT = vec | (1 << 17)` с комментарием
«one-shot (биты 18:17 = 01)» — но по Intel SDM бит 17 — это PERIODIC
(18:17=01 = периодический; one-shot = 00, т.е. биты в ноль). Ядро всюду
рассчитано на one-shot (перевзвод только в обработчике, `cancel` — маской,
`arm_first_tick` — первый взвод), реально же был включён автоперевзвод
QEMU: `apic_timer` после каждого срабатывания делает
`apic_timer_update(s, s->next_time)` — перевзвод по старому графику
load_time. При джиттере TCG гостевой перевзвод ICR опаздывал, автоперевзвод
догонял пропущенные периоды по одному за итерацию главного цикла —
таймер-шторм. Шторм навсегда занимал BQL, все MMIO-записи гостей (rearm
в `Alarms::fire` пишет LVT/ICR под локом ALARMS) висли на BQL, другие
обработчики — на ALARMS. Дедлок выглядел как чисто ядерный, но был
следствием эмуляции периодического режима.

Фикс: `TIMER_LVT = vec` (бит 17 = 0 — настоящий one-shot) в `set_deadline`;
заодно снят замаскированный periodic-бит в `calibrate` (там он безвреден
из-за маски, но противоречил собственному комментарию). После фикса one-shot
гасится сам (`apic_next_timer` возвращает false после истечения) — шторм
невозможен by construction; MMIO под ALARMS-локом остаётся, но без шторма
BQL освобождается мгновенно и держатель лока не виснет.

### Баг 5 (вскрылся после one-shot): пропущенный перевзвод гасил таймер CPU

После фикса бага 4 смоук прошёл весь путь (TLB-барьер по штампам,
fault-kill, teardown), но liveness-контроль по `-d int` показал затухание:
тики AP прекращались на ~2.7k/~6.7k тиков, CPU0 — на ~35.6k (уже после
teardown), в конце тикал один CPU. В конце замыкания тика перевзвод был
условным: `if at > now { timer.set_deadline(at) }` — при джиттере
(fire+rearm под ALARMS-локом дольше остатка до сетки тика, MTTCU на 2
хост-ядрах) окно пропускалось, а one-shot к этому моменту уже сгорел:
взвода нет — следующего тика НЕ БУДЕТ никогда. В periodic-режиме бага не
было видно: автоперевзвод QEMU подхватывал.

Фикс: взвод безусловный — `let at = at.max(now + 1); timer.set_deadline(at)`.
Опоздали — взводим от now (set_deadline клампит ICR до >=1 тика): один
быстрый тик-догон, сетку 1мс нормализует следующее же срабатывание
(начало замыкания двигает next_tick от tsc). Самокоррекция, без шторма —
one-shot.

### Что проверено

QEMU-смоук (q35/TCG/4CPU): AP bus≈39МГц у всех, таймер тикает на всех CPU,
IPC try-круг, TLB broadcast+барьер с реальной доставкой IPI (штампы
APPLIED со стороны AP), fault-kill, teardown — ядро живо; `cargo test
--workspace` 507 ok (число не изменилось — фиксы в железных путях), `cargo
check` 0 warnings, ELF ядра собирается.

### Ограничения / дальше

- Барьер shootdown остаётся ограниченным бюджетом (защита от больной
  платформы); на полигоне теперь проходит по штампам.
- Кросс-CPU порядок «свою очередь отпустить до чужой» в fire-wake
  соблюдается; при будущих путях, берущих лок чужой очереди под своим —
  держать дисциплину locking.md.
- Дебаг-трасса барьера расширена (stamps в «ok»-строке) — оставить до
  стабилизации полигона.

## Шаг 23 (2026-12-03): URPC — донат воркера по идеям Bershad et al. (TOCS 1991)

Директива: «давай переработаем ipc — по идеям из документа». Статья —
URPC (User-Level Interprocess Communication for Shared Memory
Multiprocessors): три независимые компоненты кросс-AS вызова, и ядру
нужна только одна — реаллокация исполнителя (Processor.Donate). Всё
остальное — данные и потоки — пользовательская память и рантайм.

### Что именно легло на capability-модель

1. **Кольцо данных уже было**: `MEM_ALLOC` + двойной `MEM_MAP` через
   AS-капы — попарное расшаривание кадра («право посредника положить
   общее кольцо URPC в AS клиента» — формулировка жила в доке MEM_MAP
   с шага 14). Аутентификация пары — статическая (кто смапил, тот и
   собеседник), ровно как в статье.
2. **Донат воркера** — новый механизм, единственное ядро-участие в
   транспорте: `WORKER_DONATE(as, kind)` мигрирует текущий воркер в
   приёмника (AS-кап с правом DONATE), кадр ставится на
   ЗАРАНЕЕ зарегистрированную приёмником upcall-точку (rdi=бейдж капа,
   rsi=донор — «identity is made known by the kernel»), CR3 переключается
   ДО sysret (возврат сисколла уже исполняет код приёмника).
   `WORKER_RETURN(status)` снимает верхнюю ступень стека донатов:
   снимок кадра восстановлен, rax=status, CR3 к процессу предыдущего
   уровня. Вложенные донаты — по одному уровню за возврат.
3. **Эффективный процесс ≠ владелец**: пока воркер в приёмнике, его
   сисколлы резолвят таблицы ПРИЁМНИКА (слот CURRENT и CR3 преамбулы —
   по `Task::effective_proc()`), а kill/квоты/счётчик задач — за
   владельцем (`kill_task` читает owner из записи). Изоляция ABI
   seL4/Ziron: код обработчика не может потратить авторитеты донора.
4. **Займы**: заём `TG_QUOTA_LOANS` списывается группе ПРИЁМНИКА (walk-up,
   анти-DoS), но не из её WORKERS — воркер остаётся в квоте донора
   (work-conserving: сервер с полным пулом потоков всё равно получает
   помощь). Смерть донат-воркера (fault/TASK_EXIT в чужом AS, стек донатов
   непуст) возвращает все займы — kill-путь.
5. **Bootstrap** (раздача эндпоинтов детям): `CAP_MINT_INTO` — чеканка
   ссылки в таблицу ДРУГОГО процесса, полномочие — AS-кап приёмника с
   правом CAPS (модель CNode seL4). Хендл доезжает ребёнку через
   `TASK_CTX_REGS` arg0/arg1 — живым процессам нужен будущий
   кап-в-сообщении (перенос-примитивы `take_ref_raw`/`insert_ref_raw`
   в Process уже готовы с шага 13).

### Тонкие места (почему так)

- **Снапшот кадра** — только пользовательская половина (`save_user_snapshot`):
  ядровая (kernel_*, kstack, FPU-область) не переезжает — задача та же.
  XMM живые регистры НЕ сохраняются: SysV считает их caller-saved,
  донат для вызывающего кода — граница вызова (как setjmp).
- **Порядок фаз donate**: резолв → приёмник (не себе) → точка входа
  (заодно живучесть) → заём → кадр (снимок+push+set_user_regs) → CR3.
  Отказ любой фазы после займа: снимок в кадр, заём назад, CR3 вернуть —
  полный откат.
- **CR3 преамбулы**: donate переключает CR3 сам (sysret после donate —
  уже код приёмника), преамбула диспетчера подтверждает на КАЖДОМ
  выборе задачи по эффективному процессу — вытеснение донат-воркера,
  парк/рестарт в приёмнике, возврат — все пути согласованы.
- **Стек входа**: `UPCALL_REGISTER(entry, stack)` — стек обязан давать
  rsp%16==8 на входе (SysV после call); рантайм serve() регистрирует
  (aligned_top - 8).
- **KillCtx.proc стал диагностическим**: донат-воркер умирает в чужом
  AS — слот CURRENT несёт приёмника; kill-путь берёт владельца из записи.

### Что проверено (песочница)

`check_c_mirror.py` — 41 SYS + 75 кодов + 10 квот + 12 KOBJ (ядро-only
полос больше нет); `libuserspace_c_test.sh` (gcc freestanding
`-DNOMAD_HEADER_CHECK -Wall -Wextra -Werror` + hosted) — ok. Юнит-тесты
шага (7 urpc + 3 urpc-рантайм + правки зеркал) написаны под mock-
конвенции; `cargo test` в песочнице не прогнан — нет тулчейна, смоук
тулчейна/полигона за следующим шагом.

### Ограничения / дальше

- Принудительный отзыв донат-воркера владельцем (сервер зажал заём) —
  кандидат на TaskKObj+SCHED-механику (WORKER_RECALL): статья честно
  признаёт «voluntary return cannot be guaranteed», у нас квота LOANS
  уже ограничивает ущерб, отзыв — следующий шаг.
- Кап-в-сообщении для живых процессов (Ziron-модель канала с хендлами) —
  перенос-примитивы готовы, транспорт и учёт in-flight ссылок — позже.
- Лёгкие потоки юзерспейса (FastThreads статьи) поверх воркеров —
  отдельный шаг рантайма; v1 — синхронный вызов «воркер на воркер»
  (каждый вызов несёт исполнителя с собой — серверу не нужен свой поток
  на запрос, ровно как в URPC без стоянки).
- Мульти-CPU: donate синхронен на текущем ядре (как park_on IPC);
  миграция домой не нужна — очередь у точки входа одна (home правило
  сохранено).

## Шаг 24 (2026-12-03): супервизия — смерть/фолт как событие, капы-в-сообщении, MEM_PROTECT

Полная история — CHANGES.md (шаг 24). Сводка решений:

- **Safe-point модель казни**: кадр и стек жертвы принадлежат её CPU —
  TASK_KILL/GROUP_KILL/RESUME-KILL только помечают (kill_pending под
  локом реестра); не-исполняющихся разбирает kill-очередь на любом ядре
  (reap_any/exit_any), исполняющихся — их собственные безопасные точки:
  выход из каждого сисколла + решение таймера (maybe_preempt обрабатывает
  приговор/отзыв ДО решения о вытеснении — high-prio busy-loop тоже
  ловится тиком).
- **Fault как сообщение** (Zircon/seL4): Faulted-состояние + полный
  юзерский кадр фолта в записи (стабы пушат все GPR — стабы уже так
  писали, понадобился только хук с (&FaultFrame, cr2)); обработчик
  нереентерабелен по построению — остановленная задача ничего не
  исполняет. RESUME_SET_RIP — новый шов TaskFrame (прыжок в обработчик
  юзера: rip новый, регистры из фолт-кадра).
- **Кап-в-сообщении**: ссылка «в полёте» — перенос (REF+TRANSFER) или
  копия (+1 источнику; REF+MINT). Атомарность попытки отправки =
  идемпотентность рестарт-протокола: неудачный push возвращает кап в
  таблицу под тем же индексом (restore_ref_raw). Bootstrap-канал =
  CAP_MINT_INTO (эндпоинт) + сообщение со стартовыми хендлами (копия
  owned) + arg0 — конвейер шага 23 закрыт без arg1-протоколов.
- **PI клиент → сервер**: буст при доставке до лучшего из ПАРКОВАННЫХ
  отправителей (порядок: ДО wake_one — иначе очередь пуста), снятие при
  парковке приёмника — классический цикл recv→обработка→reply→recv(парк).
- **MEM_PROTECT №35**: шов VirtualMemory::protect (default отказ) +
  X86Vm (PTE на месте, huge — отказ, flush+shootdown как unmap).

Что осталось (кандидаты следующих шагов):
- Scheduling context как кап (seL4 MCS): донат уже исполняется по
  приоритету донора; контекст-кап добавит списание бюджета Srt с
  клиента, а не сервера.
- Устойчивость к переполнению kill-очереди (QUEUE_LIMIT=64): сейчас
  честный QUEUE_EXHAUSTED + повтор; накопление — drain в idle.
- IRQ_ACK: связка с маскированием level-triggered линий (mask до ACK)
  — модель обслуживания в юзере, маска/снятие — на контроллере.
- init-бинарник: duplicate _start линковки шага 23 (предсуществующая,
  воспроизводится на исходном архиве) — не тронуто.

## Шаг 25 (2026-12-03): четыре примитива поверх существующих подсистем

Директива пользователя: не реализовать в лоб — проверить, что уже
может нести каждый механизм. Разведка подтвердила: ВСЁ несётся готовым.

* **Футекс = sleep-группа.** Док-блок sleep.rs сам называет хендл сна
  «футексом для пользовательских примитивов» — ключ capability, не
  адрес (нет хеш-таблицы адресов, нет связи с mm, изоляция правами
  WAIT/SIGNAL). Ядро добавило ровно две вещи: сверку слова по uaddr
  (UserCopy; мисматч — EAGAIN-семантика) и таймаут (ALARM_HOOK/будиль-
  ник п.8 уже были подключены на boot — оставалось принять дедлайн).
  Transport парковки/буждения — nt.wait/signal без правок.
* **MSI-X = IrqBook + IRQ-полоса.** Линия домена MSI (IrqId 64..160,
  биекция с векторами 0x50..0xAF) закрывает «вектор опознаёт линию на
  приёме»: LAPIC не показывает IRTE-хендл — вектор и есть идентифика-
  тор. IRTE пишет Vtd (SVT=ValidateSid по BDF — alloc_message_for
  существовал с шага 12), драйвер программирует таблицу устройства сам
  (MsixTable — модель шага 12, не тронута). Кап линии — IRQKObj, при-
  вязка/EOI — IRQ_BIND/IRQ_ACK шага 24. Обработчик домена — ОДИН на
  все линии (bind_msi_domain), привязки решают NotificationTable.
* **IRQ affinity = маршрут, который уже был в двух местах.** IRTE dst —
  параметр alloc_message_for с шага 12; IoApic::route — готовый код
  (мёртвый с п.4). Пробел был один: таблица «логический CPU → APIC ID»
  (BootInfo.cpus[].apic_id существовал, не использовался) — теперь её
  держит мост impl/kernel. route_message — перезапись IRTE без смены
  сообщения: ключ ремаппинга стабилен, драйвер не перепрограммирует
  устройство. Home-доставка будимого — mailbox+IPI существующий.
* **LQ = снять с кольца пер-оперный лок слота.** Кольцо Вьюкова было
  lock-free, но ChannelTable брал Mutex слота на КАЖДУЮ операцию —
  конвой на горячем пути. Решение в дисциплине слотов Notification-
  Table (объекты монотонных индексов живут вечно): публикация
  spin::Once, чтение без лока, teardown = атомарный revoked + дренаж
  (структура не освобождается). Гонка push/ревокация — протокол
  push_guarded + самогашение: своё назад (откат капов), чужие — resi-
  due вызывающему (декремент); «изъято ровно один раз» — инвариант,
  зафиксирован конкурентным стресс-тестом.

Порядок локов не изменился ни в одной подсистеме (irq_handles → units
у Vtd; слот канала лока больше не берёт вовсе). Дедлок-урок WakeDrain
перенесён на MSI: обработчик домена не блокируется на локе очереди
(try_lock → mailbox home-ядра).

Смежное: NotificationTable::defer_wake (mailbox+пинок для IRQ-пути),
tests_step24 kill-тесты сериализованы (глобальная очередь флейчила на
параллелях — окно между kill и take_all). Номера 55..=59 заняты,
60+ свободны. Зеркала libuserspace/nomad.h синхронны (чекер: 59 SYS +
84 кода).

Что осталось (кандидаты следующих шагов):
- GSI-путь: bridge IO-APIC → signal_irq + program (affinity для GSI
  маршрутизирует железо уже сейчас; доставки линий ещё нет).
- AMD-Vi IR: путь готов по контракту трейта, повторит Vtd.
- Освобождение очередей SyncKObj (известный пробел sleep-группы).
- PI-футекс (FUTEX_LOCK_PI): механика park_pi/boost/wake_best готова,
  нужен помощник TaskKObj → TaskId (дока sleep.rs).

## Планировщик: одна политика (2026-12-22)

Крейты: `sheduller/carbon` (`local.rs`), `impl/task` (мост, реестр,
симулятор), `impl/kernel` (диспетчер, таймер, будильники).

Раньше решали двое. Следующую задачу выбирал carbon — по весам и
бюджетам, а текущую вытесняло сравнение чисел приоритета. Занятая задача
100 не пускала на свой CPU ни одну с числом больше, поэтому драйвер 120
рядом с ней не работал никогда. Теперь на оба вопроса отвечает carbon:
`pop_task` и `must_yield` смотрят в одни и те же кучи.

### Классы

| prio | класс | правило |
| --- | --- | --- |
| 0..=15 | Sys | строго по числу; равные чередуются каждые 3 мс |
| 16..=95 | Srt | EDF: период от 2 до 10 мс (важнее — короче), бюджет 30 % периода; потратил — до конца периода идёт как Fair с весом 1024 |
| 96 и выше | Fair | EEVDF: вес 1024, каждые 16 ступеней вдвое меньше, не ниже 8; запрос 3 мс |

Sys и Srt вместе берут не больше 8 мс из каждых 10, пока ждёт задача
Fair: занятый сервер не останавливает систему.

### Правила

* **Время.** Часы одни на все CPU (`boot::clock_ns`, TSC). Отработанное
  списывается при каждом переключении, а не по тику: задача, засыпавшая
  перед самым тиком, не платила ничего и забирала 90 % CPU.
* **Fair.** V(t) — взвешенное среднее `v_i` стоящих задач, приход и уход
  сдвигают её. Право на CPU есть у тех, кому недодано; из них первой идёт
  задача с ранним сроком. Длина запроса — обычная длина работы задачи,
  поэтому короткие обработчики отвечают раньше и ничего не отнимают.
* **Сон и переезд.** Слот арены есть только у стоящих задач. Долг, срок и
  остаток бюджета лежат в реестре (`Carry`) в единицах, которые не зависят
  от CPU. Долг гаснет за время сна, кредит ограничен 6 мс.
* **Вытеснение.** Задача Fair держит CPU, пока не выполнен её запрос, не
  пришла новая задача и не ждёт класс важнее. Проверка — на тике, на
  пробуждении из прерывания и на выходе из сисколла (`take_resched`).
* **Раздача по CPU.** Задачи отдаёт занятый CPU (`spread`), свободные
  ничего не крадут. Свободному CPU — сразу; без свободных раз в 16 тиков
  сравниваются веса занятых задач, и уходит та, что дольше всех здесь.
  Так три равные задачи на двух CPU получают по две трети. Общую очередь
  L1 (klsm) мост не использует: при занятых CPU задача оставалась в ней
  навсегда. В библиотеке carbon она есть.
* **`TASK_YIELD`** отдаёт остаток хода: задача считается отработавшей
  запрос (Srt — бюджет). Тот, кого она ждёт, может быть любого класса.
* **Смена приоритета.** `TASK_SET_PRIO` и наследование приоритета пишут
  запись в реестре, а реестр отмечает CPU задачи (`take_new_prio`). Её
  очередь переставляет свои записи на ближайшем тике или выборе. Раньше
  занятая задача сохраняла старый класс, пока не уснёт. Бюджет переживает
  и время в классе Fair: на период он один, а не на каждый запрос клиента.
* **`TASK_START`** работает с любого CPU. Раньше он требовал CPU, на
  котором создан контекст, и поток, переехавший между двумя вызовами,
  получал отказ.
* **Потолок приоритета.** Лимит группы задач `TG_QUOTA_PRIO` — самый
  важный приоритет, который могут просить её задачи. `TASK_CTX_CREATE` и
  `TASK_SET_PRIO` важнее него отвечают `TASK_GROUP_QUOTA`; судят группу
  владельца задачи, кто бы ни просил. Действует строжайший лимит цепочки,
  поэтому ставить его надо предку: держатель группы вправе снять только
  её собственный. Без лимита любая программа заводила поток с
  приоритетом 0 и забирала 8 мс из каждых 10. Наследования приоритета
  потолок не касается: это срочность того, кто ждёт.

### До и после

Симулятор на настоящем `RunQueue`, 10 с модельного времени. Доля CPU, в
скобках — самое долгое ожидание:

| нагрузка | было | стало |
| --- | --- | --- |
| занятые 100 и 120 | 100 / 0 % | 70 / 30 % |
| драйвер 120 (0,1 из 10 мс) рядом с занятой 100 | не работал | 1 % (1 мс) |
| занятые сервер 80 и приложение 100 | 100 / 0 % | 65 / 35 % |
| занятая и почти занятая (спит 0,1 из 9,6 мс) | 47 / 53 % (712 мс) | 50 / 50 % (3 мс) |
| занятая и засыпающая перед тиком | 10 / 90 % | 50 / 50 % |
| 4 потока, созданные на CPU 0 из четырёх | по 25 % | по 100 % |
| 5 потоков на 4 CPU | — | по 80 % |
| 2 CPU, 9 занятых, 10 с | от 0 до 100 % | 22,0–22,7 % |

В госте (QEMU, 4 CPU): два писателя `posix-smoke` 1040 → 60–80 мс,
загрузка до конца всех проверок 66–78 → 30–34 с.

### Как проверять

* `cargo test -p task_manager sched_sim` — доли, ожидания, раздача по CPU.
  Модель повторяет диспетчер: `spread` после каждого выбора, уступившая
  задача занята, пока не сменился стек.
* `cargo test -p task_manager report -- --nocapture --ignored` — таблица
  выше целиком.
* В госте — `check_crowd` в `posix-smoke`: вдвое больше занятых потоков,
  чем CPU, 400 мс; никто не ждёт дольше 200 мс и не получает меньше
  пятой части лучшего. Старое ядро на ней зависало.

### Ограничения

- Короткие задачи (обработчики, большинство серверов) в сравнении весов
  не участвуют: они переезжают только на свободный CPU.
- Кэш при переезде не учитывается: домен один на все CPU.

## DMA: что бывает с памятью и линиями, когда кто-то уходит (2026-12-22)

Правило одно: память и линия прерывания достаются следующему владельцу
только тогда, когда устройство до них уже не дотянется — и достаются
обязательно, не теряясь.

### Память

* `DMA_MAP` записывает мапу ещё и в реестр отображений (`UnmapRegistry`)
  — как закреплённое отображение диапазона в «пространство» домена.
  Поэтому смерть владельца буфера под чужим устройством — обычный случай
  сироты: кадры и квота возвращаются с последней мапой, DMA или
  процессорной. Раньше такой диапазон оставался занятым навсегда.
* Домен снимается целиком: устройство отвязано → кэши домена сброшены →
  страницы таблиц возвращаются в пул (`free_tree`), номер домена — в
  `DomainIds`. Раньше каждый перезапуск драйвера терял таблицы и номер, а
  у блока с 256 номерами они кончались.
* Блок не подтвердил инвалидацию (`IommuError::NotFlushed`) — ничего не
  возвращается: диапазон и его шинные адреса заняты, пока устройство не
  отвязано. У каждого ожидания своё число в статусном слове: опоздавший
  ответ прошлой команды не сойдёт за ответ новой.
* Шинные адреса, которые IOMMU не транслирует (`0xFEEx_xxxx`, у AMD ещё
  область HyperTransport под 1 ТиБ), из арены изъяты. Окно арены — не шире
  MGAW блока.

### Линии MSI

* Снимает линию тот, кто изъял запись её владельца (`MsiLines::take`):
  `MSI_FREE`, снятие или отзыв капа линии, смерть драйвера. Порядок:
  IRTE погашен → капы и привязка сняты → линия в пуле. Операции с линией
  идут под локом её объекта (`lock_irq`).
* Object id линии несёт поколение: ссылка, ждавшая в канале с прошлой
  выдачи, не назовёт линию следующего драйвера.
* Бэкенд не погасил IRTE — линия в пул не возвращается.

## VT-d на настоящих платах (2026-12-23)

QEMU прощает драйверу почти всё: в нём один блок VT-d, он видит кэш
процессора и пропускает прерывания обычного формата. Платы Intel — нет.
Драйвер (`iommu.rs`) переписан с расчётом на них. **На железе Intel он не
запускался**: проверен моделью блока (`vtd_model.rs`) и загрузками в QEMU.

### Чем плата отличается от QEMU

| Плата | Что делает драйвер |
|---|---|
| Блоков несколько: графика за своим, остальное за последним | Устройство ищет свой блок по DRHD (`dmar.rs`, `Topology::unit_of`); раньше все попадали в нулевой |
| `ECAP.C = 0`: блок не видит кэш процессора | Каждая таблица, запись контекста и IRTE выталкиваются в память (`write_back`) до инвалидации |
| При включённой ремаппинг-таблице прерывания обычного формата отбрасываются | Линии IO-APIC идут через IRTE; номер записи — номер линии (`LineRemap`) |
| Прошивка оставляет блок включённым | `take_over`: выключить всё, поставить свои таблицы, сбросить кэши целиком, снять PMEN |
| Прошивка держит устройство в памяти (RMRR) | Её области отображены и без драйвера, и в домене драйвера; арена их не выдаёт |
| Адреса в 39 бит, три уровня, нет snoop, нет точечной инвалидации | Берётся из CAP/ECAP каждого блока |
| Блок не отвечает или его нет вовсе (CAP из одних единиц) | Без его устройств; если не отвечает ни один — отказ загрузки |

Отказы DMA и прерываний читает таймер, не чаще раза в 2^28 тактов, — и у
VT-d, и у AMD-Vi. С 2026-12-24 они ещё и прерывают (последний раздел).

Таблицы обоих производителей строит один `DomainTables`
(`iommu_tables.rs`): формат записи — параметр. Операция сначала
проверяет весь диапазон и только потом пишет: неудача ничего не меняет.

Загрузчик принимает до 24 блоков (было четыре, лишние молча терялись),
берёт IO-APIC с линиями ISA, а не первый в таблице, и видит процессоры,
описанные только записью x2APIC (MADT, тип 9).

### Как проверять

* `cargo test -p arch_x86 iommu` — драйвер против модели. Модель читает
  из памяти только вытолкнутое, помнит отсутствующие записи (CM), роняет
  тест при переполнении кольца и при расхождении IO-APIC с IRTE.
* `zig build test` в `bootloader/` — разбор MADT и DMAR.
* В госте — `scripts/debug.py run` без ключей, с `--x2apic`,
  `--amd-iommu` и с обоими.

### Ограничения

- Прерывания отложенной доставки (posted) и второй уровень страниц по
  2 МиБ не используются.

## Прерывания и неисправимые исключения (2026-12-23)

**Обработчики прерываний читаются без замка.** Каждый вектор ставится
один раз (`Once`), повторная привязка — ошибка `InUse`, а не замена.

**У NMI, двойной ошибки и машинной проверки свои стеки** (`gdt.rs`,
`OwnStack`: по 16 КиБ на каждый процессор). Они приходят на любой
инструкции:

* на первой инструкции системного вызова RSP ещё пользовательский —
  NMI писал бы кадр в память программы;
* двойная ошибка чаще всего значит, что стек ядра кончился, и на том же
  стеке обработчик не запустится: машина молча перезагружалась.

По CS не видно, чей GS загружен, поэтому заглушка берёт базу ядра с
вершины своего стека. Такие исключения не возвращаются и не винят
задачу, которая случайно исполнялась. Банки машинной проверки уходят в
лог. `CR4.MCE` ядро ставит само на каждом процессоре.

**В кольце 3 база GS равна 0.** Раньше там лежал адрес блока ядра:
заплатка времён, когда вход в кольцо 3 мог обойтись без `swapgs`.

Проверено в QEMU: `mce` через монитор; испорченный RSP у процессора в
ядре; вектор 2 на первой инструкции системного вызова. LINT1 остаётся
закрытой, внешние NMI не приходят.

## Память ядра: стеки, будильники, запас (2026-12-23)

**Стеки ядра** (`kernel/src/kstack.rs`) — арена со сторожевой страницей
под каждым стеком. Освобождённые стеки (до 64) остаются отображёнными и
выдаются первыми; снятый слот занимают снова только после подтверждения
TLB всеми процессорами.

**Будильники** (`task/src/alarms.rs`) — двоичная куча на процессор с
обратным указателем; вся память берётся при старте, поэтому поставить и
снять будильник можно всегда.

**Бюджет пользователя** считается от кадров, которые были розданы при
старте (`usable_frames`), а не от размаха адресов: дыра под PCI ниже
4 ГиБ раньше считалась памятью.

**Запас кучи** (`memory/src/reserve.rs`). Освобождать тоже приходится с
выделениями: завершение, расщепление записи при `MEM_UNMAP`, пробуждение.
Таких мест много, и отказать они не могут. Поэтому:

1. При старте откладываются 4 МиБ. Куча получает их, когда у пейджера
   не осталось ничего.
2. С этого момента вызовы, которые заводят новое (`makes_something` в
   `system_impl/src/dispatch.rs`), получают `MAP_OUT_OF_MEMORY`, если в
   куче нет цельного мегабайта. Остальные работают.
3. Как только у пейджера снова есть 4 МиБ, запас восстановлен.

Пока памяти хватает, это одно чтение переменной на такой вызов. Новый
системный вызов, который что-то оставляет после себя, нужно внести в
`makes_something`.

`TASK_GROUP_KILL` и заряд квот групп памяти не просят вовсе.

## Длинные операции: одно обнуление и окна для прерываний (2026-12-23)

**Кадр обнуляется один раз — при выдаче** (`alloc_range`). До этого его
обнуляли дважды, ещё и при возврате, и смерть процесса стоила столько же,
сколько выдача всей его памяти, с закрытыми прерываниями. Кто берёт
кадры в обход `alloc_range`, чистит их сам: стеки ядра (`kstack.rs`),
куча ядра (`gallocator.rs`), таблицы IOMMU. Новый такой код обязан делать
то же: пейджер отдаёт кадр таким, каким его оставила программа.
`alloc_to_overwrite` не чистит: только для того, кто сразу пишет весь
кадр (снимок адресного пространства).

**Окна.** `ReadyQueueOps::breathe()` посреди долгой работы отпускает
очередь этого процессора, пускает ждущие прерывания и берёт очередь
снова. Звать можно только там, где не держится ни один другой замок.

* Задача при этом не меняется: `maybe_preempt` не трогает прерванное
  ядро. Кого разбудило прерывание, тот получит процессор на выходе из
  вызова (подсказка очереди); казнь, отзыв и толчок проверяются там же.
  Если простаивает другой процессор, он забирает разбуженного сразу.
* Окна есть в `MEM_ANON`, `MEM_UNMAP`, `MEM_UNRESERVE`, в снимке
  адресного пространства (по 64 страницы, замок источника между
  порциями свободен, условия проверяются заново) и в возврате памяти
  умершего процесса (по 256).
* Смерть процесса внутри `CAP_REVOKE`/`CAP_DESTROY_OWNED` окон не имеет:
  там могут держаться замки объектов, и очередь этого пути —
  `MailboxWake` — `breathe` не делает.
* Большой `MEM_ALLOC` обнуляется одним куском: он непрерывный.

Порядок «сначала вернуть всё, потом сообщить о смерти» прежний.

Замер в QEMU без KVM: смерть процесса занимает в среднем 1–1,5 мс вместо
21–27, в худшем случае 7–11 вместо 55–70; один отрезок без прерываний —
около 0,6 мс. На железе не мерили.

У `MEM_ANON` в эмуляторе остаются один-два отрезка по 50–170 мс за
загрузку. Это не ядро: первое обнуление некоторых кадров идёт там в сотни
раз дольше второго обнуления того же кадра. Похоже, в них исполнялся код,
и QEMU следит за каждой записью в такую страницу.

**Записей об отображениях** у одного адресного пространства не больше
65 536 (`MAX_SITES`): они живут в куче ядра, и никто за них не платит.
Дальше `MEM_MAP` и снятие середины отображения отвечают
`MAP_OUT_OF_MEMORY`.

**Открыто:** таблицы страниц и записи об отображениях никому не
заряжаются. Таблицы (`table_frames()`) стоит списывать на `TG_QUOTA_MEM`
группы процесса, но этот предел сейчас никто не ставит: сначала нужна
политика в init и exec. До тех пор исчерпание — отказ, а не паника.

## Что происходит при панике (2026-12-23)

Все пути (`panic!`, исключение в ядре, machine check, отказ загрузки)
сходятся в `last_words` (`impl/kernel/src/boot.rs`) или `idt::fatal`.
Порядок один:

1. **Остановить остальные процессоры** (`arch_x86::stop::others`). Им идёт
   NMI: прерывания у них могут быть закрыты навсегда, например в ожидании
   замка умирающего. NMI получают только те, у кого загружены IDT и стек
   NMI. Кто не ответил примерно за 30 мс, того не ждём. Второй умирающий
   процессор останавливается сам, его текст в лог не попадает.
2. **Текст в serial.** Здесь экран ещё не трогали: если дальше что-то
   сломается, текст уже есть.
3. **Названная запись в регистр** (`PANIC_WRITE`). Страница регистра
   отображается в последнюю запись каталога стеков ядра (`map_last_page`):
   таблица для неё заведена при загрузке, памяти на панике не нужно.
4. **Текст на загрузочный экран** и `halt`.

На этом пути нельзя брать кучу и ждать замки: их мог держать тот, кого
только что остановили.

`debug.py run --catch-panic` ловит `regs::halt` умирающего процессора.
Остальные стоят в `stop::park`, и отчёт показывает, что они делали до NMI.

**Чего нет.** Карте без VGA-половины (`virtio-gpu-pci`) возвращать нечего:
её манифест записи не называет, текст останется в serial и в GOP, если он
на другой карте. Для настоящих карт нужен второй путь: драйвер заранее
готовит буфер для паники, а ядро рисует в него.

## IOMMU и доставка прерываний: AMD-Vi, мосты PCI, номера APIC (2026-12-24)

AMD-Vi проверяли только в QEMU, а он прощает ещё больше, чем для VT-d. Теперь
у драйвера (`amd_iommu.rs`) есть модель блока такой же строгости
(`amdvi_model.rs`). **На железе не запускалось ничего из этого раздела.**

### Чем плата отличается от QEMU

| Плата | Что делает ядро |
|---|---|
| Блок AMD останавливается не сразу | Буфер команд и журнал меняют место, только когда он встал |
| Блок читает запись устройства, пока её пишут | Запись — две 128-битные записи: номер домена и корень его таблиц в разных словах |
| У первых блоков нет INVALIDATE_ALL | Сначала забываются записи устройств, потом таблицы прерываний и домены, по одному |
| Биты 10:8 сообщения MSI — его тип | В таблице прерываний 512 записей; следующая была бы SMI |
| Когерентен один блок из двух | Выталкивание в память — по признаку своего блока |
| Блок замолчал (и у VT-d) | Новых устройств и линий он не получает. Линия, запись которой он мог запомнить, не достаётся никому |
| Журнал переполняется и останавливается | Об этом сказано первой строкой, журнал перезапущен (спека, 2.5.1) |
| Номера APIC идут с дырами и бывают больше 254 | Номер целый везде: INIT/SIPI, IPI, MSI, линии IO-APIC. Процессор, который не ответил, номера не получает |
| За мостом PCIe–PCI все запросы подписаны одним номером | Группа за мостом достаётся одному устройству, см. ниже |

### Отказы прерывают

Каждый блок шлёт своё сообщение на вектор 0x41 (`faults.rs`). Блок сам его
не переназначает, поэтому настраивает его ядро: у AMD-Vi через MSI
PCI-функции блока или, с 32-битными получателями, через регистр 0x170; у
VT-d через FEDATA/FEADDR.

* Обработчик сначала закрывает источник, потом один раз читает журнал.
  Открывает источник только таймер (раз в 2^28 тактов). Сколько бы
  устройство ни сыпало отказами, прерывание одно на взгляд таймера.
* Строк в логе сразу не больше восьми, дальше около одной в секунду, с
  числом пропущенных. Если порт занят, строка остаётся только в `klog`.
* Блок без MSI или процессор, которого блок не может назвать, — остаётся
  опрос по таймеру.

### Устройства, которых IOMMU не различает

Мост PCIe–PCI подписывает запросы номером «вторичная шина, 00.0», обычный
мост PCI–PCI — своим. Номера устройства (`Requesters`) ядро находит само:
идёт по мостам от корневой шины и читает ECAM (`requesters.rs`,
`ecam.rs`). У AMD к ним добавляется псевдоним из IVRS.

Правило: **общий номер достаётся одному устройству.** Кто первым
получил домен (`DMA_ATTACH`) или линию (`MSI_ALLOC`), тот занял все свои
номера. Другому устройству с любым из них — отказ `DMA_GROUP_BUSY` (920),
пока у первого не останется ни домена, ни линий и блок это не подтвердит.
Регистрировать такое устройство можно.

* Общего домена на группу нет намеренно: два драйвера видели бы память
  друг друга.
* `srv-dev` второй драйвер и не запускает (`hotplug::signer`,
  `Dev::signer_taken`): с регистрами своей карты тот обошёлся бы без
  `DMA_ATTACH`, карта писала бы в домен первого. Отказ — `DEV_E_BUSY`, до
  первой выданной капы. Псевдонимов из IVRS `srv-dev` не видит: там
  второму драйверу отказывает только ядро, а регистры он получит.
* Номера читаются заново при каждом новом захвате, но у занятых в силе
  те, на которые запрограммирован блок.
* Путь не найден или окна ECAM нет — устройство не на шине 0 домена не
  получит.
* Прерывание из-за моста проверяется по диапазону шин за ним (SVT = 10b у
  VT-d); у AMD номер моста ведёт в таблицу того, кто его занял.

### Линии IO-APIC у AMD

Они тоже идут через таблицу прерываний. Номер записи — вектор линии: с
этим же байтом IO-APIC сравнивает EOI. Уровень в записи не хранится,
поэтому после EOI процессора ядро говорит о конце самому IO-APIC (регистр
0x40). Если IVRS не называет IO-APIC, линии идут как есть и достают
только до номеров APIC меньше 255.

### Линия по уровню срабатывала один раз

Старая ошибка, общая для обоих вендоров: `IRQ_ACK` ждал второй шов ядра
(EOI из драйвера), который никто не подключал, и всегда отвечал
`UNAVAILABLE`. srv-acpi ответ не читает, а линия, погашенная на приёме,
оставалась закрытой: SCI приходил один раз за загрузку. Шва больше нет: EOI
делает диспетчер, `IRQ_ACK` только открывает линию.

Проверить это в госте можно только на SCI: режим линии (`IRQ_MODE_SET`)
задаёт один srv-acpi. Остальные драйверы привязывают линию с нулевым
режимом (`irq_bind_kind`), она остаётся замаскированной с загрузки, и карта
без MSI работает опросом.

### Как проверять

* `cargo test -p arch_x86 -p system_types -p system_impl` — оба драйвера
  против моделей, обход мостов, захват номеров.
* `zig build test` в `bootloader/` — номера и запуск процессоров.
* В госте — `scripts/debug.py run --profile a` без ключей, с `--x2apic`,
  `--amd-iommu` и с обоими. Дыры в номерах APIC: `--smp 6,sockets=2,cores=3`.
  Карты за мостом: `--pci-bridge 1` (работает) и `--pci-bridge 2` (драйвер
  получает одна: `dev: auto drivers=00000001`). Процессор с номером 257, вместе с `--x2apic`:
  `--smp 1,sockets=5,cores=64,maxcpus=320
  --qemu '-device max-x86_64-cpu,socket-id=4,core-id=1,thread-id=0'`.
* QEMU не пишет в журнал AMD отказ устройству без домена, только промах в
  таблицах живого домена. На VT-d видно и то и другое.

### Что ждёт железа

- Всё, что выше, на настоящих платах: порядок остановки, перезапуск
  журнала, MSI блока, EOI линий по уровню у AMD.
- Мост PCI–PCI за мостом PCIe–PCI: проверен только обход, на модели.
- Прерывания не на процессор 0. Драйверы другой не просят, и обычный гость
  этого не проверяет. Временная сборка, где ядро слало MSI и SCI на второй
  процессор, прошла в QEMU у обоих вендоров, и с номером APIC 257 тоже.

### Ограничения

- Устройство, которому отказано, всё ещё на шине. Его драйвер держит BAR
  и страницу настройки, может включить bus mastering, и запросы пойдут в
  домен соседа. Ядро этого не видит. Поэтому srv-dev не должен запускать
  второй драйвер в группе; сейчас он запускает, и тот выходит с ошибкой.
- Функции одной карты и устройства под коммутатором без ACS могут
  обращаться друг к другу мимо IOMMU. Ядро такие группы не строит.
- На платах AMD IO-APIC и функция SMBus (00:14.0) носят один номер. Записи
  таблицы у них разные, но поднять чужую линию эта функция может.
- Виртуальные функции (SR-IOV) на шине, к которой не ведёт мост, домена
  не получат: их путь ядро не находит.
- Номера шин доверены тому, у кого кап окна ECAM (srv-dev).

## SMP под нагрузкой: отзыв, казнь, пробуждение, TLB (2026-12-24)

Пути отзыва, казни, IPC и снятия страниц прочитаны как гонки между
процессорами, а потом нагружены гостем (профиль `smp`). Ниже правила,
которые теперь держатся, и что было, пока они не держались.

**Ссылка не переживает отзыв, где бы она ни была.** Кап в сообщении
лежит вне таблиц, и отзыв его там не видел: получатель вставлял ссылку на
уже отозванный объект, а счётчик ссылок расходился. Теперь снятие ссылки
из таблицы, её возврат и вставка у получателя идут под замком объекта
(`OBJECT_LOCKS`) и сверяются с тем, жив ли он.
Если отзыв группы сорвался (в ней успел появиться процесс), кап
возвращается без ссылок: их к этому времени уже погасили.

**Казнь группы доходит до каждого потока.**

* Поток виден реестру только целиком: `spawn_hidden`, сборка кадра и
  учёт, потом `reveal`. Раньше казнь могла застать контекст
  наполовину собранным.
* `TASK_GROUP_KILL` повторяет проход, пока находятся новые: поток,
  созданный приговорённым соседом, иначе оставался жить.
* Место в очереди казней берётся до приговора (`kill_flow::Reserved`).
  Раньше при полной очереди приговор снимался обратно.

**Пробуждение в IPC не теряется.**

* Кого разбудила очередь канала, тот держит её «ход» (`Task::ipc_turn`)
  и обязан либо забрать новость, либо передать ход дальше. Умер или
  вышел с ошибкой, ход передаёт ядро.
* Перед сном условие проверяется ещё раз под замком очереди
  (`wait_ipc(.., ready)`).
* Сообщение, которое не удалось отдать (`put_back`), читается следующим,
  на своём месте.
* Кольцо, которое закрывают или чистят, ждёт недописанные места
  (`pop_settled`): отправитель мог взять место и ещё не положить
  сообщение.

**Остановленный фолтом поток уходит с процессора как вытесненный**
(`idle_from_frame`), а не как мёртвый. `idle_from_dead` не пишет, откуда
продолжать, и `TASK_RESUME` запускал поток с точки его прошлого запуска:
новый поток начинал с обнулёнными регистрами, разбуженный в IPC повторил
бы вызов, которого не делал. Терялись и векторные регистры.

**Заём потока возвращается, даже если хозяин умирает.** `WORKER_DONATE`
сначала записывает поток в задачи хозяина и только потом списывает
`TG_QUOTA_LOANS`: пока поток там числится, группу есть у кого спросить.

**Таблица каналов ждёт на `ksync::Mutex`.** Обычный `spin::Mutex` не
отвечает на чужие shootdown. Правило общее: замок, который берут с
закрытыми прерываниями, берётся из `ksync`. Исключение одно: замок
внутри `attachable-slab-allocator` (записи задач). Его держат несколько
команд и под ним никого не ждут.

**Кадр, который хоть миг был отображён, уходит через барьер.**
`MEM_ANON` отображает пакет кусками. Если кусок не вставал (адрес занят),
уже вставшие снимались, но кадры сразу шли в аллокатор: поток на другом
процессоре мог писать в них через свой TLB, когда у них уже новый хозяин.
Теперь отказ отдаёт их как `MEM_UNMAP`: после барьера или через карантин.

**Очередь ожидания освобождается всегда.** Раундов «разбудить →
освободить» (`FREE_ROUNDS`) не меньше, чем процессоров: после отзыва
каждый успевает уснуть в ней не больше раза. Раньше их было 8. Это
рассуждение, теста нет.

### Если барьер вышел по времени

`MEM_PROTECT` и `MEM_UNMAP` всё равно отвечают успехом. Это рассуждение,
а не проверенный факт: таймаута ни в одном прогоне не было.
Не ответить может только процессор, который стоит в ядре с закрытыми
прерываниями. Его IPI уже ждёт в LAPIC и сработает до первой команды
программы, а вход в сисколл применяет запрос сам (`quiesce`). Кадры до
подтверждения лежат в карантине. Строка `tlb: shootdown barrier TIMEOUT`
при этом означает ошибку: где-то в ядре ждут без `ksync` или слишком долго.

### Как проверять

* Host: `cargo test --offline -p system_impl -p system_types
  -p task_manager -p nipc`. Гонки собраны в `system_impl/src/tests_smp.rs`:
  настоящие потоки, тысячи кругов. До исправлений эти тесты падали. Очередь
  казней в host-сборке одна на все тесты: кто казнит, берёт
  `KILL_QUEUE_LOCK`.
* Гость: `python3 scripts/build.py image --profile smp`, затем
  `python3 scripts/smp_stress.py --cpus 2,4,8 --runs 3`.
  Программа (`user-servers/libc/tests/smp-stress.c`) гоняет всё разом и
  после каждого круга сверяет кадры, пул и квоты с первым. Скрипт
  шлёт гостю датаграммы, чтобы шли прерывания, и считает провалом
  `barrier TIMEOUT` и панику.
* Сам детектор проверен на испорченном ядре: процессор подтверждал чужой
  shootdown, но записи не сбрасывал. Программа находит и полный пропуск,
  и один пропуск из 128. Меняя `tlb.rs`, стоит повторить. Учёт памяти
  проверен так же: ядро не возвращало один диапазон кадров из 256.
* Сколько прерываний идёт под нагрузкой (4 процессора, все вместе, в
  секунду, по `log int` в мониторе QEMU, три замера по 1,5 с): таймер
  3600–4700, shootdown 1600–2300, пробуждение 950–1800, сетевая карта
  600–1100. Без датаграмм прерываний карты нет совсем.

**Открыто:**

* Гость сам нашёл только остановку на фолте (точка возврата и векторные
  регистры). Остальное найдено чтением и показано host-тестами, замок
  таблицы каналов не показан ничем.
* Железо. В QEMU без KVM гонки реже, а времена ничего не значат.
* PCID: в эмуляторе его нет, этот путь держится на host-тестах.
* Привязка к фолту и векторные регистры host-тестом не проверяются, только
  гостем (`fpu` в программе).
