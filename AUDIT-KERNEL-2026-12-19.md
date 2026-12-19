# Аудит ядра, 2026-12-19

**Статус: все пункты закрыты** (2026-12-19, ветка `work/plan-2026-12-10`, коммиты 4287013..4bd9d4e). Тесты набросков портированы в основное дерево (`tests_mem_audit`, `tests_audit_caps`, `task::audit_tests`, инлайн-тесты dma/iommu/step24/step25); хостовый прогон ядра зелёный (кроме известного doctest README llfree); стенд A в QEMU (4 CPU, VT-d): C-SMOKE-OK, DYN-SMOKE-OK, PTY-SMOKE-OK, POSIX-SMOKE-OK, POSIX-ROOT-SMOKE-OK, чистое S5. Закрытия ниже помечены [x] с указанием коммита/файла; сводка — в `GAPS.md`.

Четыре независимых прохода по ядру на коммите 4509891: планировщик и задачи, память, права и IPC, архитектурный слой и устройства. Здесь то, что подтверждено тестом или прямо видно в коде. Пути от `kernel/`.

**Тест** — есть хостовый тест, который падает на коде без исправления. **Код** — дефект виден при чтении, тестом не показан.

Тесты и наброски исправлений лежали в деревьях `.claude/worktrees/agent-*` (ветки `worktree-agent-*`); **полностью слиты в основное дерево, деревья и ветки удалены 2026-12-19**:

| Область | Бывшее дерево | Куда слито |
| --- | --- | --- |
| планировщик, задачи | `agent-a3763b934eec95a9a` | `impl/task/src/audit_tests.rs`, `tests_step24.rs`, carbon/мост/реестр/нотификации |
| память | `agent-a0c633e887f735a0c` | `impl/system_impl/src/tests_mem_audit.rs`, инлайн-тесты `dma.rs` |
| права, IPC, группы | `agent-a04d5ec39e530513a` | `impl/system_impl/src/tests_audit_caps.rs` |
| x86, устройства | `agent-a8457f7d8b78cc98e` | инлайн-тесты `arch/x86/src/iommu.rs`, `dma.rs` (прочие уже были в дереве) |

## Исправлено

- [x] Кража из L1 под именем прежней задачи слота; мёртвая запись в L1 загораживала живые (2073e81).
- [x] Неканонические rip и rsp в `TASK_CTX_REGS`, `TASK_RESUME`, `IPC_UPCALL_REGISTER`; последняя страница перед 2^47 (de0d894).
- [x] Трамплин новой задачи без `swapgs` и с адресами ядра в регистрах (de0d894).

## Открыто: изоляция

- [x] **Кадр возвращается в пул при живом DMA.** `CAP_DESTROY_OWNED` и `CAP_REVOKE` кадра не смотрят на `maps_frame` (`system_impl/src/mem.rs`, `mem_release_frame`; `cap.rs`, `revoke_typed`). Устройство пишет в память следующего владельца. Снятие капа самого DMA-отображения его тоже не рвёт. Тест. Закрыто: отказ `HasReferences` под серий-локом кадра (`mem.rs:1260`, `cap.rs:977`), снятие/отзыв капа мапы рвёт её (`cap.rs:875`, `cap.rs:1023`), `DMA_MAP` под тем же локом (`dma.rs:690`).
- [x] **`DMA_MAP` даёт устройству запись по капу «только чтение»** (`dma.rs`, права из `frame_range` отброшены). Тест. Закрыто: флаги READ/WRITE устройства требуют тех же прав капа кадра, иначе `RightsMismatch` (`dma.rs:703`).
- [x] **Смерть загрузчика освобождает кадры, которые отображает живой ребёнок** (`kernel/src/kill.rs`: `dead_as` берёт все AS-капы умершего, а не только его собственное пространство). Тест повторяет порядок `kill.rs` вручную. Закрыто: `dead_as` фильтруется по `owner_of == умерший` (`kill.rs:463`); чужой AS живёт с владельцем. Тест: `tests_mem_audit::audit_loader_death_keeps_frames_a_live_child_maps` (порядок хелпера исправлен вместе с ядром).
- [x] **`CAP_REVOKE` не достаёт ссылку внутри сообщения канала.** Порты, IRQ и AS после отзыва остаются рабочими. Тест. Закрыто: приём сверяет каждую ссылку в полёте с живучестью владельческой записи (`ProcessTable::owned_record_alive`, `process_table.rs:449`) ДО лока ячейки приёмника и гасит мёртвые (`ipc.rs:555`); слово доставляется, кап — нет. Тесты: `tests_audit_caps::revoke_reaches_a_port/space_reference_hidden_in_a_channel`.
- [x] **VT-d:** неудачный `map` оставляет устройству уже записанные страницы (в AMD-Vi то же, код); отображение только на запись нельзя снять. Тест. Закрыто: откат уже записанных PTE при сбое посреди цикла (`iommu.rs:688`, `amd_iommu.rs:795`); присутствие — READ|WRITE (`old & 0x3`), мапу только на запись можно снять (`iommu.rs:767`). Тесты: `iommu::tests::audit_write_only_mapping_can_be_unmapped`, `audit_failed_map_leaves_no_pages`.
- [x] **`MEM_MOVE` против `MEM_MAP`:** остаётся запись реестра, по которой `MEM_PROTECT` пропускает запись в чужую страницу. Тест, гонка. Закрыто: перенос под серий-локами обоих пространств (`mem.rs:965`, `lock_two` — тот же лок, что у MEM_MAP/UNMAP/PROTECT), записи реестра src-диапазона снимаются при отрыве (`mem.rs:1015`). Тест: `tests_mem_audit::audit_move_racing_a_map_leaves_no_stale_record`.
- [x] **Анонимная память умершего процесса** уходит в пул раньше TLB, если в нём исполняется одолженный воркер. Код; `WORKER_DONATE` серверы не используют. Закрыто: донат инкрементит «задачи» приёмника (`urpc.rs:167`), возврат/отзыв/откат/смерть декрементят (`urpc.rs:282`, `kill.rs:397`, `dispatcher.rs:774`); последняя «задача» — teardown тем же швом. Процесс, который держит донат, не разбирается под воркером.
- [x] **Кап MSI переживает `MSI_FREE`** и управляет линией следующего владельца; смерть драйвера линии не возвращает (их 96). Код. Закрыто: `MSI_FREE` гасит кап линии и ссылки под серий-локом (`dma.rs:913`); у линий появился владелец (`MsiLines::take_owner_lines`, `dma.rs:211`), смерть драйвера возвращает линии в пул и гасит ссылки (`kill.rs:709`). Семантика `MSI_FREE` изменена (кап больше не остаётся) — документация abi.rs/libuserspace обновлена.

## Открыто: потерянные задачи и события

- [x] **Приговорённая задача засыпает и становится неубиваемой:** `wait_with` не смотрит на `kill_pending`. Тест. Закрыто: `kill_pending` → `Interrupted` до парковки (`notification.rs:524`). Тест: `tests_step24::a_running_victim_that_parks_is_still_killed`.
- [x] **Кража спящей задачи из L1 теряет пробуждение:** `migrate` не проверяет состояние. Тест. Закрыто: `migrate` отказывает Blocked/Faulted (`registry.rs:496`), steal возвращает запись в L1. Тесты: `task::audit_tests::a_wake_racing_a_steal_is_not_lost`, `a_ready_task_behind_a_blocked_one_in_l1_is_stolen`.
- [x] **Поколение слота:** 16 бит в L1, 20 в арене, растёт и на засыпаниях; после переполнения READY-задача выпадает из очередей. Тест. Закрыто: поколение арены заворачивается по `GEN_MASK` (`arena.rs:288`), payload L1 несёт те же 20 бит (`slot:16|gen:20|cycles:28`, `global.rs:47`). Тест: `carbon::arena::tests::the_generation_wraps_into_a_live_handle`.
- [x] **Полная арена (512 слотов) теряет READY-задачу.** Тест. Закрыто: `ArenaFull` паркует задачу в `overflow`-очередь моста (`carbon_bridge.rs:441`), каждый выбор повторяет попытку (`retry_overflow`, `carbon_bridge.rs:335`). Тест: `task::audit_tests::a_full_arena_does_not_lose_a_ready_task`.
- [x] **Спящая задача на вершине кучи** отключает вытеснение таймером (`best_priority` → `None`) и прячет READY в L1. Тест. Закрыто: выбор снимает выдачу, которая больше не Running (`settle_outstanding`, `carbon_bridge.rs:394`, вызов в `pop_task` :536); спящие не держат слоты арены. Тесты: `task::audit_tests::a_blocked_task_does_not_hide_*`, `sleepers_hold_no_arena_slots`.
- [x] **Слово смерти теряется при полном канале** (`kill.rs`, `fire_task_bind`). Предложение: узел, выделенный при `EXIT_BIND`, который при полном кольце цепляется в список канала. Код. Закрыто в чекпойнте 4287013 ровно по предложению: `ExitReservation` при `EXIT_BIND`, доставка при смерти, полное кольцо → список канала (`channel.rs`, `kill.rs`). Тесты: `tests_step24` (доставка резервации), `channel::tests`.
- [x] **Получатель видит Closed, хотя сообщение лежит в кольце** (`ipc_recv`, `ipc_try_recv`): перед ответом Closed нужен ещё один `try_pop`. Тест, гонка. Закрыто в чекпойнте (`pop_or_closed`). Дополнительно: возврат вынутого сообщения в кольцо (`push_back_msg`) гонится с ревокацией через `push_back_guarded` (`channel.rs:396`, `ipc.rs:649`) — капы в полёте списываются ровно один раз; graceful-close остаток дочитывается. Тесты: `tests_audit_caps::a_message_sent_before_close_is_never_lost`, `push_back_against_revoke_releases_the_carried_cap`.
- [x] **Пробуждение застревает в mailbox занятого CPU** до следующего выбора. Код. Закрыто: `maybe_preempt` дренирует mailbox под локом очереди перед peek (`dispatcher.rs:1426`).
- [x] **Уровневая линия IO-APIC остаётся замаскированной:** `mask_if_level` стоит после обработчика. Код. Закрыто в чекпойнте 4287013: маска до пробуждения драйвера (`arch/x86/src/irq.rs`).
- [x] **`TASK_SET_PRIO` и буст** не переставляют задачу в очереди; понижение не действует. Тест. Закрыто: `rekey` меняет класс/вес/дедлайн и переставляет запись при любом изменении ключа (`carbon_bridge.rs:356`), зовётся из `reprio` и `slot_for` (:287); promote в carbon учитывает runnable (`local.rs:379`). Тесты: `task::audit_tests::set_prio_moves_a_task_within_its_class`, `a_new_prio_takes_effect_at_the_next_wake`, `tests_audit_caps::lowering_a_priority_takes_effect`. Сисколл-половина: буст читается ДО перезаписи `base_prio`, понижение не бустнутой задачи действует сразу (`task.rs:947`).
- [x] **`TASK_GROUP_KILL`** обрывается на задаче, которая умерла сама. Код. Закрыто: `Registry(Unknown)` между снимком и приговором — пропуск, обход продолжается (`task_group.rs:268`).

## Открыто: утечки

- [x] **Процесс без единой задачи не умирает:** снятие AS-капа его не разбирает. Слотов 256; `srv-exec` создаёт такой при каждом отказе загрузки. Тест. Закрыто в чекпойнте 4287013 (`retire_idle_space`/`destroy_if_idle`). Тесты: `mem::tests::dropping_an_as_cap_retires_only_taskless_processes`, `tests_mem_audit::audit_dropping_a_taskless_space_frees_it`, `tests_audit_caps::a_space_that_never_got_a_task_dies_with_its_cap`.
- [x] **TCB:** `srv-exec` (`create_context`) бросает хендл, слотов 1024, дальше запуски отказывают. Заряд `TCBS` не возвращается после смерти владельца и при `CAP_REVOKE`; смерть держателя не снимает TCB, группы и пулы. Тест. Закрыто в чекпойнте 4287013 (ядро: `TcbRecord.group`, `retire_dead_tcbs`, `release_tcb_record`) и d1ce083 (srv-exec всегда снимает хендл). Тесты: `tests_audit_caps::launches_with_the_forgotten_tcb`, `launches_with_the_tcb_dropped_after_death` (1100 запусков), `revoke_of_a_tcb_returns_its_charge`, `failed_context_allocation_returns_the_workers_charge`.
- [x] **Откат `TASK_CTX_CREATE`** теряет стек ядра (16 КиБ, `spawn.rs`, адрес берётся от базы HHDM) и заряд WORKERS. Код и тест. Закрыто в чекпойнте 4287013 (`free_context_resources`, refund WORKERS на всех путях отказа). Тест: `tests_audit_caps::failed_context_allocation_returns_the_workers_charge`.
- [x] **Казнь нескольких задач за проход** теряет все стеки, кроме последнего (`pending_stack` — один слот). Код. Закрыто: отложенный возврат — только для current (`kill.rs:310`); чужая жертва (не на своём стеке) свободится инлайн после drop записи (`kill.rs:323`, `kstack_free` :838).
- [x] **Кап задачи в сообщении** приезжает как IRQ, счётчик ссылок владельца остаётся завышен. Тест. Закрыто: слот `Message.caps` несёт тип объекта от отправителя (`channel.rs:76`), приём и списание используют его (`ipc.rs:584`, `retire.rs:132`); `release_dead_refs` передаёт тип из снимка ссылок. Тесты: `tests_audit_caps::a_task_cap_sent_through_a_channel_stays_a_task_cap`, `a_dead_holder_releases_its_task_reference`.
- [x] **Группы:** `CAP_REVOKE` непустой группы оставляет её без владельца; остаток заряда не возвращается предкам. Тест. Закрыто: предпроверка членов до изъятия капа (`cap.rs:947`), при гонке с новым членом кап возвращается (`cap.rs:1052`); снятая группа оставляет надгробие с родителем, остаточные заряды идут предкам (`task_group.rs:184`, `:389`). Тесты: `tests_audit_caps::revoke_of_a_group_with_members_does_not_orphan_it`, `a_released_group_does_not_leave_its_charges_on_the_parent`.
- [x] **`MEM_MOVE` в резерв** при отказе теряет страницы. Тест. Закрыто: перенос из резерва и в резерв отказывает ДО снятия (`mem.rs:972`) — резерв владеет учётом своих страниц, откат в зарезервированный диапазон невозможен. Тест: `tests_mem_audit::audit_refused_move_out_of_a_reserve_returns_the_pages`.

## Порядок

1. DMA и кадры, смерть загрузчика, права `DMA_MAP`: это обходы изоляции.
2. Планировщик: наброски исправлений готовы, их надо слить с 2073e81 (пересечение в `slot_for` и `pop_task`; 2073e81 снимает из L1 только мёртвые записи, живую спящую не трогает) и проверить на SMP.
3. TCB и процессы без задач: они ограничивают время работы системы.
4. Остальное.
