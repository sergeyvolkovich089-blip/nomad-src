# kernel_o — полный архив со всеми правками (шаги 1–7)

## Дополнение 2026-12-29: субпул-потолок

У `POOL_SPLIT` появился флаг `POOL_CEILING` (бит 8 в слове вида капа) и с ним пятый аргумент `keep`. Такой субпул ничего не отрезает от родителя: каждая его страница списывается и с него, и со всех над ним до первого пула с собственными страницами. `keep` страниц родителя остаются недоступны ребёнку и всем под ним. Без флага сисколл работает как раньше.

**Зачем.** `srv-exec` отдавал каждой программе половину памяти запускающего, и на четвёртом-пятом запуске подряд (оболочка, `cargo`, `rustc`, компоновщик) не оставалось ничего, хотя память была свободна. Почему в ядре: сколько занято, знает только ядро, а группы задач (`TASK_GROUP`) для этого не годятся: `TASK_GROUP_KILL` убивает всё поддерево, и вложенная группа умирала бы вместе с запустившей её программой.

**Сироты.** Ячейка пула теперь считает занятые ячейки своих детей и освобождается, только когда нет ни их, ни выданных страниц. Уничтоженный предок передаёт заряды сирот выше, но не выпускает ветку за свой прежний бюджет. Цепочка потолков не длиннее 64.

**Попутно:** заявка на последнюю ячейку таблицы могла перезаписать ячейку, которую сосед уже занял обходом; ячеек теперь 512, как групп.

**Где:** `impl/system_types/src/pool.rs` (там же случайные деревья против модели), `impl/system_impl/src/mem.rs`.

## Дополнение 2026-12-23: `PANIC_WRITE`, и паника останавливает машину

Новый сисколл `SYS_PANIC_WRITE = 94`: `PANIC_WRITE(range, OWNED, offset, size, value)`. Тот, кто запускает видеодрайвер, называет ядру одну запись в регистр устройства; ядро делает её первой, когда умирает. Для `virtio-vga` это 0 в `device_status`: карта сбрасывается и снова показывает загрузочный кадр (GOP), в который ядро рисует текст паники. Запись одна, последняя побеждает; `size = 0` забывает её, если она лежит в этом диапазоне. Диапазон должен быть памятью устройства, капом владельца и с правом `WRITE`: драйвер, у которого ссылки, запись не подменит.

**Зачем.** После передачи экрана драйверу карта показывает его буфер, и паника была видна только в serial. Почему в ядре: после паники больше никто не работает. Что запись значит, ядро не знает.

**Остановка процессоров.** Умирающий процессор первым делом останавливает остальные через NMI (`arch_x86::stop`). Раньше они продолжали работать: `srv-dev` перезапускал видеодрайвер, и он закрашивал текст паники, а файловый сервер мог писать на диск по испорченному состоянию.

**Где:** `impl/system_impl/src/panic_write.rs`, `arch/x86/src/stop.rs`, `impl/kernel/src/{boot,panic_screen,kstack}.rs`. Порядок действий при панике — в `NOTES.md`.

## Дополнение 2026-12-19: без IOMMU ядро не грузится

Если в ACPI нет ни DMAR, ни IVRS, boot завершается паникой «IOMMU не найден» на serial и экране. Раньше ядро продолжало работу без DMA, и драйверы получали `DMA_NO_IOMMU` уже в userspace. Обходного пути для DMA нет намеренно: устройство без трансляции пишет в любую память. Код `DMA_NO_IOMMU` (910) в ABI остаётся: им отвечает `DMA_ATTACH`, когда устройство не стоит за IOMMU.

**Где:** `impl/kernel/src/dma.rs` (`init`), `impl/kernel/src/boot.rs`.

## Дополнение 2026-12-18: `IPC_CHANNEL_ORPHAN_CLOSE` и ссылки умершего процесса

Новый сисколл `SYS_IPC_CHANNEL_ORPHAN_CLOSE = 93`: `IPC_CHANNEL_ORPHAN_CLOSE(handle, OWNED)`. Владелец канала просит ядро закрыть канал (graceful: получатель дочитывает остаток, затем `IPC_CLOSED`; привязанный хендл сна будится), когда уйдёт последняя ссылка на него и останется только кап владельца. Срабатывает переход, поэтому включать можно до выдачи первой ссылки; ссылка (`REF`) включить не может.

**Зачем.** Клиент отдаёт серверу единственного отправителя в свой канал ответа и ждёт ответа на нём. Раньше смерть сервера оставляла клиента ждать вечно: ядро закрывало канал только по `CLOSE` или отзыву владельцем. Почему в ядре: момент смерти ссылки, в том числе вместе с чужим процессом, знает только ядро (ROADMAP §3).

**Ссылки умершего процесса.** Найдено попутно: при разборе процесса его REF-капы выбрасывались без декремента записей владельцев, счётчик оставался завышенным навсегда — владелец не мог уничтожить объект (`HasReferences`), который держал умерший. Теперь `kill.rs::release_dead_refs` отпускает каждую ссылку (`retire::release_ref`).

**Где:** `CapabilityData::remove_reference` и `Process::decrement_owned_*` возвращают число оставшихся держателей; `ProcessTable::release_source{,_raw}` — декремент со счётом; `KernelChannel::arm_orphan_close`; `retire::{release_ref, close_if_orphaned}`; точки смерти ссылки: `CAP_DESTROY` (`destroy_ref_typed`, теперь с очередью готовности), смерть держателя (`kill.rs`), дренаж недоставленных сообщений при разборе канала (`retire_channel`). Откаты неудачных отправок и редкие гонки ревокации канал не закрывают (возврат к прежнему счёту — не смерть ссылки). Зеркала: libuserspace `abi.rs` + `ipc.rs` (`ipc_channel_orphan_close`), `nomad.h` (`nomad_ipc_channel_orphan_close`). Тесты `ipc::tests::orphan_close_*` (5): последняя ссылка, включение по выбору и только переход, только владелец, пробуждение ждущего получателя, смерть держателя в другом процессе.

## Дополнение 2026-12-08: CSPRNG — `RANDOM` / `RANDOM_ADD`

Новые сисколлы `SYS_RANDOM = 72` и `SYS_RANDOM_ADD = 73` (`impl/system_impl/src/random.rs`).

* `RANDOM(ptr, len) -> len`, `len ≤ 256`: криптостойкие байты. Права не нужны (как `getrandom`/`zx_cprng_draw`). Пока генератор не засеян — `UNAVAILABLE`; ни байта предсказуемого выхода.
* `RANDOM_ADD(device, kind, ptr, len) -> кредит_бит`: подмешать энтропию источника; полномочие — кап `DeviceKObj` с `WRITE` (драйвер шумового устройства). Кредит — половина бит входа.
* Конструкция: пул `SHA256("nomad-pool" ‖ pool ‖ вход)`; при ≥256 бит кредита — пересев `key = SHA256("nomad-reseed" ‖ key ‖ pool)`; выход — ChaCha20 с быстрым стиранием ключа (блок 0 → новый ключ до выдачи). Кредит одного входа не больше 8 бит на байт.
* SHA-256 и ChaCha20 написаны вручную на целых числах: крейт `sha2` на x86 включает SHA-NI/SSE, а ядро не сохраняет FPU-состояние пользователя на сисколлах.
* Засев на boot (`boot::seed_random`, до первого спавна): RDSEED — полный кредит, иначе RDRAND — половина; TSC подмешивается без кредита. Без RDRAND/RDSEED генератор ждёт `RANDOM_ADD`. CPUID-проверки — `arch_x86::rng`.
* Зеркала: libuserspace `abi.rs` + `random.rs` (`random`, `fill`, `u64`, `random_add`), `nomad.h` (`nomad_random`, `nomad_random_add`). Тесты: векторы FIPS 180-4 и RFC 8439, отказ до засева, потолок кредита, стирание ключа, сисколльные тесты в `tests_step24.rs`.

## Дополнение 2026-12-07 (4): `CAP_SAME` — тождество капов

Новый сисколл `SYS_CAP_SAME = 71`: `CAP_SAME(h1, k1, h2, k2) -> 1 | 0` — называют ли два капа вызывающего один объект ядра (discrim KeyKOS/EROS). Права не нужны: оба капа уже в таблице вызывающего, ответ — один бит; object id наружу не выходит (в отличие от koid Zircon). Сравнивается тождество объекта (тип + object id); срез `MEM_SLICE` и его диапазон — один объект; бейдж и права не участвуют.

**Зачем.** Сервер, получивший кап от недоверенного пира, должен проверить, что это ссылка на ЕГО объект. `CAP_INFO` отдаёт тип, права и бейдж, но подделка «свой канал с тем же бейджем» неотличима. Первый потребитель — билеты наблюдения `srv-exec` (`user-servers/DRIVER-MODEL.md` §4.1).

**Где:** `impl/system_impl/src/cap.rs` (`cap_same`), `abi.rs`, `dispatch.rs`; зеркала `userspace/libuserspace/src/{abi,cap}.rs`, `include/nomad.h`. Тест `tests_step24::cap_same_tells_object_identity_not_badge`; тест маршрутизации номеров обновлён (71 занят). `check_c_mirror.py`: 71 SYS.

## Дополнение 2026-12-07 (3): карантин кадров до подтверждения TLB

Закрывает пункт «что не закрыто» из дополнения (2) ниже. Если барьер shootdown выходил по бюджету, кадры всё равно возвращались в пул, хотя на соседнем ядре могла остаться запись TLB. Новый владелец кадра делил бы его со старым отображением — доступ к освобождённой памяти на уровне MMU. Теперь такие кадры в пул не уходят, пока все ядра не подтвердят нужное поколение shootdown.

**Как устроено.**

- `system_types::frames::Fence` — `Done` (все ядра подтвердили) или `Pending(n)` (ждать поколение `n`). Поколения монотонны, `join` берёт старшее.
- `DirectMap::retype` возвращает `Result<Fence, MapError>`, у трейта появился `confirmed(n)` (по умолчанию `true`).
- `FrameTable::release_after(…, after: Fence)` снимает запись сразу. Если `after` или барьер возврата типа WB не подтверждены, диапазон идёт в карантин: кадры не освобождены, квота пула списана, никому не выдаются. `release` = `release_after(…, Done)`, остальные вызывающие не менялись. Для диапазона посреди retype поколение едет в слоте `Dying { after }`, и `finish_retype` при освобождении ставит кадры в карантин.
- `FrameTable::drain_deferred` возвращает в пул подтвердившиеся диапазоны. Быстрый путь — одно атомарное чтение. Лок карантина — лист: под ним только проверка поколения, `scrub`/`free_range` — после него. Нет памяти под запись карантина — кадры утекают с квотой (лучше потерять память, чем отдать её при живой чужой записи TLB).
- `system_impl`: шов `SHOOTDOWN: Once<ShootdownSeam { barrier, epoch, confirmed }>` вместо `FLUSH_BARRIER_HOOK`. `flush_barrier()` возвращает `Fence`; поколение читается до барьера и покрывает все запросы вызывающего. `unmap_sites`/`unmap_derived` отдают `Fence`. Revoke и `mem_release_frame` освобождают кадры через новый `release_swept` (карантин + попутный дренаж; seed-диапазон — успех, как раньше). `MEM_ALLOC` дренирует карантин перед выдачей.
- `MEM_UNMAP`/`MEM_PROTECT` кадров не освобождают: при `Pending` кадры остаются за владельцем капа. Их будущий release ждёт барьер последнего поколения, которое покрывает и этот unmap.
- `arch_x86::tlb::confirmed(n)` — подтвердили ли все online-ядра поколение (своё подтверждение даётся тут же), без локов. `tlb::quiesce()` — точка подтверждения при входе в сисколл (`core_syscall_impl`) и на круге idle-цикла перед `hlt`. Ядро применяет запрос, даже если его IPI потерян или пришёл при IF=0, и карантин не ждёт прерывания.

**Что остаётся.**

- `finish_retype` в тип WC/UC при `Pending`: другое ядро до подтверждения видит старый тип псевдонима прямого отображения. Это несовпадение типов памяти на ядерном псевдониме, а не доступ к освобождённой памяти (диапазон занят), поэтому тип записывается как есть.
- На платформе, где IPI не доставляются вообще, а idle-ядро спит в `hlt` без таймера, карантин не опустеет. Пул там теряет освобождаемую память, вместо того чтобы отдавать её с риском. До сих пор это был полигон QEMU-TCG; признак в трассе — `tlb: shootdown barrier TIMEOUT` и растущий `FrameTable::deferred()`.

Тесты: `frames` — `fences_join_to_the_later_generation`, `unconfirmed_unmaps_keep_the_frames_out_of_the_pool`, `a_fence_confirmed_by_release_time_frees_at_once`, `an_unconfirmed_writeback_retype_quarantines_the_frames`, `a_fence_given_mid_retype_reaches_the_retype_that_frees`. `system_impl` — сквозной `unconfirmed_sweep_quarantines_frames_until_the_generation_is_confirmed` (`CAP_DESTROY_OWNED` при барьере по бюджету → карантин → `MEM_ALLOC` после подтверждения возвращает кадры). `tlb` — шаг 11 (`confirmed`, `quiesce`). Весь workspace ядра — 661 тест, host-сборка без предупреждений. Сборка под `x86_64-unknown-none` и полигон QEMU-SMP в этой сессии не прогонялись.

## Дополнение 2026-12-07 (2): спин и барьер — точки обслуживания shootdown

Правка выше вынесла барьер из-под `DERIVATION_LOCK`, но закрыла частный случай. Причина у бага общая: ядро, ждущее с IF=0, на shootdown-IPI не отвечает. Тело сисколла и обработчики прерываний всегда идут с IF=0 (SFMASK), а таких точек ожидания в ядре две — спин на локе и сам барьер. Док-блок `arch_x86::tlb` утверждал обратное («отправитель спин-ждёт с IF=1»); это было неверно.

**Что оставалось после первой правки.**

- *Два барьера одновременно.* Revoke на CPU0 и `MEM_UNMAP` на CPU1 ждали подтверждения друг от друга, оба с IF=0. Каждый выходил по бюджету (~0,5 с), и кадры возвращались в пул при живой записи TLB на соседнем ядре.
- *Любой другой лок.* Правило «не ждать барьер под локом» держалось на дисциплине и проверялось только чтением кода. Ячейки процессов, таблица кадров, реестр unmap, куча — каждый лок, под которым однажды окажется барьер, давал тот же дедлок до бюджета.
- *Таймаут молчал.* Бюджет считался на каждое ядро отдельно, по таймауту `break 'wait` прекращал проверку остальных ядер, а трасса хука печатала «barrier ok».

**Правка.**

- Новый крейт `impl/ksync`: `Mutex`/`RwLock` = `spin` с собственной стратегией ожидания `ServiceRelax`. На каждой итерации спина она зовёт хук архитектуры (`ksync::set_relax_hook`, ставит boot). Все ядерные спин-локи (`arch/x86`, `ipc`, `system_types`, `system_impl`, `task`, `kernel`, `memory` — куча тоже) переведены на `ksync`; `spin::Once`/`Lazy` остались из `spin`.
- `arch_x86::tlb::service_pending` — хук: если хоть один барьер ждёт (`WAITERS`), применяет опубликованный запрос и ставит штамп так же, как обработчик IPI. Быстрый путь — одно атомарное чтение. Хук не берёт локов и не аллоцирует. Готовность per-CPU блока проверяется через `percpu::ready()` (GS-база внутри `BLOCKS`), поэтому хук безопасен на AP до `percpu::init` и на BSP до загрузки GS.
- `shootdown_barrier`:
  - на каждой итерации сам применяет чужие запросы (`on_shootdown_ipi`);
  - держит общий бюджет на весь барьер;
  - каждые `RESEND_EVERY` итераций повторяет IPI отстающим ядрам;
  - возвращает `bool`; таймауты считаются в `barrier_timeouts()`.
- Хук барьера в `boot.rs` печатает `TIMEOUT` вместо `ok`, если барьер не дождался.

**Почему так безопасно.** Применить запрос вне IPI — то же, что получить IPI в этой точке при открытых прерываниях. Обработчик идемпотентен (`fetch_max` штампа, пропуск применённого поколения), и запоздавший IPI просто выйдет. Издатель держит `REQ_LOCK` только на время записи слота. Сервис видит нечётное поколение и выходит, так что рекурсии в этот лок нет.

**Что не закрыто.** Ядро в длинной IF=0-секции, которое не ждёт ни лока, ни барьера, по-прежнему не отвечает. Барьер выйдет по бюджету, и кадры уйдут в пул без подтверждения. Для рабочей системы следующий шаг — по `false` от барьера не освобождать кадры, а ставить их в карантин до подтверждения. На полигоне QEMU-TCG IPI не доставляются вообще, так что таймаут там остаётся штатным.

Правило «барьер — вне `DERIVATION_LOCK`» из правки выше сохранено как практика: держатель лока не задерживает других на время барьера. Условием отсутствия дедлока оно больше не является.

Тесты: `shootdown_protocol_holds_invariants` дополнен шагами 8–10: ждущий применяет чужой запрос; сервис спина работает только при ждущем барьере; при молчащем ядре барьер отдаёт `false`, считает таймаут и повторяет IPI. Новый тест `ksync::waiting_on_a_held_lock_runs_the_hook`. Весь workspace ядра зелёный (655 тестов), host-сборка без предупреждений, `cargo check -p nomad-kernel --features kernel-bin` проходит до той же ошибки `panic=unwind` хост-таргета, что и до правки. Сборка под `x86_64-unknown-none` и полигон QEMU-SMP в этой сессии не прогонялись.

## Дополнение 2026-12-07: барьер shootdown больше не ждётся под DERIVATION_LOCK

Правка закрывает пункт «известное, не исправлено» из дополнения о типах памяти в прямом отображении (ниже).

**Баг.** Путь revoke держал серий-лок деривации `DERIVATION_LOCK`, пока `unmap_derived` ждёт TLB-барьер (`flush_barrier` → `arch_x86::tlb::shootdown_barrier`), а следом под тем же локом `frames.release` возвращал псевдоним прямого отображения в WB — `DirectMap::retype` тоже ждёт барьер на всех ядрах. Но тело сисколла исполняется с IF=0: SFMASK гасит IF на входе в `syscall`, и до `sysret` прерывания не приходят. Ядро, которое в это время крутится на `DERIVATION_LOCK` в чужом сисколле (MEM_MAP, MEM_SLICE, CAP_MINT, CAP_MINT_INTO, resource_claim, ioport-слайс), на shootdown-IPI ответить не может. Барьер его не дожидался и выходил по бюджету ожидания `SPIN_BUDGET` (1<<22 итераций спина, ~0,5 с). Итог: каждый отзыв ресурса с производными отображениями стоил полсекунды простоя всех прочих ядер, а на платформе, где IPI-доставка и так не работает (полигон QEMU-TCG), таймаут наступал и без гонки — оба случая неразличимы в трассе.

**Правка.** Фазы revoke, ждущие барьер, вынесены за отпирание `DERIVATION_LOCK`; лок держит только то, что не ждёт:

- `revoke_typed` (фазы 1–2: изъятие владельческой записи + глобальный sweep ссылок) — под локом как раньше. Фаза 2.5 (sweep производных отображений `unmap_derived`) и фаза 3 (`frames.release`, возврат псевдонима WB, квота) — после отпускания.
- `mem_release_frame` (путь `CAP_DESTROY_OWNED` на диапазоне) — то же самое: снятие капа, чтение числа страниц и захват записей unmap-реестра (`drain_frame`) под локом; вырывание отображений, барьер и возврат кадров — вне лока.
- `unmap_derived` разделён на две фазы: захват записей реестра (под локом, у вызывающего) и новый `unmap_sites(&sites)` — вырывание мест из живых vspace + `flush_barrier` вне лока.
- Порядок «`DERIVATION_LOCK` → реестр (drain) → [отпустить] → ячейка процесса» инверсий не имеет; остальных держателей лока (межпроцессный mint, `MEM_MAP`, kill-sweep `revoke_refs_of_dead_owner`) правка не касается — они барьеров под локом и не ждали.

**Почему окно не открылось.** Атомарность отзыва против параллельного map/mint держится на изъятии владельческой записи фазой 1 ПОД локом: после этого источник мёртв — фаза 2 межпроцессного mint падает об отсутствующую запись, а `MEM_MAP` между отпиранием лока и `frames.release` резолвится в диапазон без владельческой записи (или уже без записи реестра) и отклоняется. Довставить производную после sweep некому. Для диапазона в середине retype всё как раньше: `frames.release` переводит слот в `Dying`, кадры освободит `finish_retype`, когда псевдоним снова WB.

Правило зафиксировано в док-блоках `system_impl::cap` и `system_impl::mem`: под `DERIVATION_LOCK` запрещено ждать TLB-барьер — как давнее правило «барьер под локом — потенциал дедлока» из шага 15, но теперь с точной причиной: ждущий лок ядро исполняется с IF=0 и не ответит на IPI.

Тесты: существующий набор покрывает семантику (`destroy_owned_sweeps_own_derived_mappings`, `frame_slices_bound_mapping_and_remain_subject_to_root_revoke`, `pool_memory_changes_type_with_its_direct_map_only_while_unmapped` и остальные) — все 201 тест `system_impl` и весь workspace проходят. SMP-гонка сама по себе (ядро в спине на локе против барьера на другом ядре) воспроизводится только на железе/QEMU-SMP — полигонная проверка, как и прежде для shootdown.

## Дополнение 2026-12-07: типы памяти в прямом отображении (HHDM)

Раньше у WC-страниц пула оставался кэшируемый псевдоним в прямом отображении ядра. Два типа памяти для одного кадра на x86 — неопределённое поведение (SDM vol. 3A §12.12.4): спекулятивное чтение через WB-псевдоним может поднять строку в кэш, пока устройство работает с кадром через WC. Теперь псевдоним получает тот же тип, как в Linux (`set_memory_wc`).

**Расщепление.** `arch/x86/src/vm/direct.rs`, `set_type(phys, len, cache)`. Загрузчик отображает RAM листами 1 GiB и 2 MiB. Смена типа идёт в две фазы:
1. Все крупные листы над диапазоном расщепляются до 4 KiB (1G → 512×2M → 512×4K). Дочерняя таблица строится целиком с теми же кадрами и флагами, бит PAT переносится с бита 12 на бит 7, затем подменяется одной записью в родителе. Верхняя половина таблиц общая для всех AS, поэтому правка сразу видна везде. Если кончились кадры, расщеплённое остаётся расщеплённым и WB, а TLB сбрасывается.
2. Переписываются биты типа 4K-листов. Аллокаций и отказов в этой фазе нет.

Обратного слияния нет: страница, однажды сменившая тип, остаётся в 4K-листах. Это одна таблица 4 KiB на каждые затронутые 2 MiB. При загрузке ядро проверяет расщепление на таблицах загрузчика: «hhdm: per-page memory types ok».

**Shootdown.** Добавлен `tlb::broadcast_flush_kernel`. Его корень `KERNEL_RANGE` применяет каждое ядро независимо от CR3, `invlpg` снимает и глобальные записи. Заодно исправлена ошибка единственного слота запроса: второй запрос затирал первый до того, как получатель его прочёл, а получатель штамповал более новый epoch, и диапазон первого запроса терялся. Теперь получатель видит пропуск в поколениях и сбрасывает TLB целиком (смена PGE). То же правило действует для собственного штампа отправителя. Чтение слота стало настоящим seqlock: поколение перепроверяется после полей. Штамп монотонный (`fetch_max`).

**Правила для памяти пула** (`FrameTable`, `MEM_MAP`):
- У диапазона пула один тип на все отображения и на псевдоним ядра (`ram`). `MEM_MAP` без запроса берёт текущий тип.
- Запрос другого типа означает смену типа. Она разрешена, только пока диапазон нигде не отображён: иначе `FRAME_BUSY` (605, новый код).
- Порядок: под `DERIVATION_LOCK` проверка unmap-реестра и `begin_retype`, затем вне локов `finish_retype` (смена типа, барьер на всех ядрах, при уходе от WB — `clflush` диапазона), затем `MEM_MAP` повторяется. Барьер вне локов обязателен: сисколлы идут с IF=0, и ядро, ждущее `DERIVATION_LOCK`, не ответило бы на IPI.
- Пока тип меняется, отображения диапазона получают `FRAME_BUSY`.
- При возврате в пул (`CAP_DESTROY_OWNED`, revoke) псевдоним сначала возвращается в WB, потом кадры чистятся и освобождаются. Если диапазон отпустили во время смены, кадры освобождает `finish_retype`, когда псевдоним снова WB.
- Диапазоны устройств (seed) по-прежнему принимают тип не слабее своего и псевдонима в прямом отображении не трогают.

Шов архитектуры — `Arch::set_direct_map_type` и `Arch::clean_direct_map` (по умолчанию ничего не делают), для `FrameTable` — трейт `DirectMap`. `VirtualMemory::clean_phys` удалён: чистка — свойство кадров, а не адресного пространства.

Правка от 2026-12-07 «барьер shootdown больше не ждётся под DERIVATION_LOCK» (секция выше) закрыла этот пункт: путь revoke и возврат псевдонима в WB ждут барьер уже вне серий-лока.

Тесты: `splitting_keeps_every_translation_and_types_only_the_range`, `type_bits_match_the_pat_layout`, расширенный `shootdown_protocol_holds_invariants` (пропуск поколения, kernel-диапазон, штамп отправителя), `pool_memory_has_one_type_and_retypes_one_at_a_time`, `a_range_released_mid_retype_is_freed_by_the_retype`, `a_range_released_before_its_retype_runs_is_freed_untouched`, `a_failed_retype_keeps_the_type_and_device_ranges_never_retype`, `pool_memory_changes_type_with_its_direct_map_only_while_unmapped`, `a_failed_retype_leaves_the_range_writeback_and_retryable`. Полигон QEMU (TCG, 4 CPU): самопроверка проходит, загрузка доходит до fs и xHCI. TCG не моделирует типы памяти, поэтому реальный эффект WC проверяется только на железе.

## Дополнение 2026-12-07: write-combining через PAT

`CacheAttr::Wc` раньше отображался как uncached. Теперь ядро программирует PAT: запись 1 (только PWT в PTE) — WC, остальные как после сброса. Раскладка та же, что у Linux, — `arch/x86/src/pat.rs`. До смены таблицы ни одно отображение не использовало PWT без PCD, поэтому смысл существующих PTE не меняется. BSP программирует PAT на шаге 6.4, до первого пользовательского отображения, каждый AP — сразу после выравнивания CR0/CR4. Порядок по SDM: CD=1, wbinvd, сброс TLB вместе с глобальными записями, wrmsr, повтор, CD=0. Без PAT WC деградирует в UC, а не в кэшируемый тип. AP с другой таблицей останавливает загрузку.

`MemoryFlags` получил `WRITE_COMBINE`, `CacheAttr` упорядочен `Wb < Wc < Uc`. `MEM_MAP` принимает тип памяти в битах 32..34 слова прав: 0 — тип диапазона, 1 — WC, 2 — UC, остальное — `BAD_ARGUMENT`. У диапазона устройства можно запросить только тип не слабее его собственного: регистры не становятся WC или WB. Память пула можно отобразить WC для буферов, которые читает устройство (правила ниже). Обёртки: `libuserspace::mem::mem_map_cache` (`MapCache`) и `nomad_mem_map_cache` с `NOMAD_MAP_CACHE_*` в `nomad.h`.

Псевдоним в прямом отображении приводится к тому же типу: см. «Дополнение 2026-12-07: типы памяти в прямом отображении» выше.

Тесты: `write_combining_selects_pat_entry_one`, `the_table_keeps_the_power_on_entries_but_one`, `pool_memory_changes_type_with_its_direct_map_only_while_unmapped`, `a_device_range_keeps_its_type_or_gets_a_stronger_one`, `unknown_memory_type_bits_are_refused`, `a_mapping_may_strengthen_its_memory_type_never_weaken_it`. Стенд OVMF/QEMU с 4 CPU: `pat: write-combining on (entry 1)`, все AP поднялись. TCG типы памяти не моделирует, поэтому реальный эффект WC проверяется только на железе.

## Дополнение 2026-12-07: размер кадра в CAP_INFO

`CAP_INFO` для `FrameRangeKObj` кладёт в слово статуса (биты 32+) число страниц, которые отобразит `MEM_MAP`; для REF-среза это границы среза. Раньше получатель чужого кадра (кольцо сессии, буфер `wl_shm`) узнавал размер только из слова протокола, а `MEM_MAP` отображает диапазон целиком, так что ложный размер накрыл бы соседние окна. Первый потребитель — `user-servers/libwayland` (`NomadLink::frame_pages`). Младшие 32 бита (число держателей) не изменились. Тест: `cap_info_reports_frame_pages`.

## Дополнение 2026-12-07: таймаут FUTEX_WAIT

`FUTEX_WAIT` с дедлайном паниковал ядро при повторном ожидании (intrusive-collections: «attempted to insert an object that is already linked»). Будильник будил задачу через `try_wake`, но не снимал её узел со списка ждущих очереди нотификаций, и следующий `wait` вставлял узел второй раз. Теперь дедлайн помнит очередь, а `alarm::fire` сначала снимает узел через `NotificationTable::cancel_wait` под локом очереди и будит задачу только при успехе. Устаревший будильник (signal успел первым или задача ждёт другую очередь) ничего не делает. `FUTEX_WAIT` ставит будильник только после фактической парковки. Хук `ALARM_HOOK` получил аргумент очереди. Тесты: `timed_out_waiter_is_unlinked_and_can_wait_again`, `stale_alarm_ignores_a_wait_on_another_queue`. Найдено на стенде `guest-usb`: demux-воркер drv-usb ждёт MSI-X с периодическим тиком.

## Дополнение 2026-12-06: PCI после загрузчика

Исторические разделы ниже описывают состояние прежних архивов. Текущий загрузчик не разбирает MCFG и не сканирует PCI: удалён `bootloader/modules/ecam.zig`, а поля BootInfo по смещениям 112 и 144 зарезервированы. Ядро проверяет MCFG, добавляет ECAM к начальным ресурсам и предоставляет корневой группе `SYS_RESOURCE_CLAIM` (70) для регистрации измеренных MMIO/IOPORT/IRQ. Проверка MMIO исключает RAM и несовместимые атрибуты кеширования. Ранний `srv-init` использует `srv-dev::bootstrap` для измерения BAR; подробный контракт и ограничения — [PCI-BOOTSTRAP.md](../PCI-BOOTSTRAP.md). Проверены Zig-тесты, Rust-тесты, сборка release и запуск OVMF/QEMU.

В следующем шаге парсер MADT стал учитывать interrupt-source override для ISA IRQ0. Таблица ресурсов теперь связывает полученный GSI с бейджем HPET; `srv-init` не содержит постоянного номера линии. Загрузка с переставленными PCI-слотами проверена в QEMU.

Дата: 2026-12-01. База: `kernel_o.zip` (оригинал от 2026-11-30).
Этот архив — **полное ядро целиком** со всеми правками порта SUTURE →
carbon, интеграцией планировщика в ядро (шаг 6), периодическим тиком
и SMP (шаг 7). Прежний `carbon-integration.zip` содержал только
затронутые крейты (46 файлов); здесь — всё дерево, включая
bootloader (zig), arch, extern, impl.

## Сводка правок относительно оригинала

29 позиций diff (исключая target/): 14 изменённых файлов + ~6500 строк
нового кода планировщика. Полная история — в `NOTES.md` (шаги 1–6).

### Новый планировщик: `sheduller/carbon` (SUTURE-порт, no_std)

| Файл | Строк | Назначение |
| --- | ---: | --- |
| `src/key.rs` | 173 | packed u64-ключ: class → vd/deadline → tiebreak (served/weight), оконная нормализация |
| `src/units.rs` | 44 | Q20-фиксированная точка (FP = 1<<20) |
| `src/task.rs` | 392 | слот-задача: бюджеты, гистограммы advisor'а (ездят со слотом) |
| `src/arena.rs` | 702 | слот-арена + generation counters: ABA-безопасность без GC |
| `src/heap.rs` | 272 | L0: per-CPU бинарная куча на packed-ключах |
| `src/local.rs` | 820 | локальные кучи rt/fair/wait, charge/demote/park, finish_job |
| `src/global.rs` | 633 | L1 на klsm + AdviceBoard (seqlock) + AMP work-steal |
| `src/cpu.rs` | 760 | движок Cpu: tick/arrive/pick_next/steal, advisor_slow/apply |
| `src/advisor.rs` | 656 | математика advisor'а: гистограммы, лестницы квантилей, admit, dbf |
| `src/lib.rs` | 127 | фасад крейта |
| `tests/integration.rs` | 1206 | 26 интеграционных тестов (вкл. seqlock-гонку, e2e-душилку) |
| `Cargo.toml` | | зависимость klsm (локальный path) |

### Изменённые файлы ядра

| Файл | ≈строк diff | Что изменилось |
| --- | ---: | --- |
| `impl/task/src/carbon_bridge.rs` | 740 (новый) | мост RunQueue: ядро ↔ carbon; peek↔pop-модель, outstanding, маппинг prio→классы, bind_registry |
| `impl/task/src/lib.rs` | +57 | трейт `ReadyQueueOps` (реализуют ReadyQueue, RunQueue, MutexGuard) |
| `impl/task/src/notification.rs` | +20 | signal-пути принимают любой движок через трейт |
| `impl/task/Cargo.toml` | +3 | зависимость carbon |
| `impl/kernel/src/boot.rs` | +34 | `QUEUE: Once<Mutex<RunQueue>>`, тик carbon из таймер-IRQ (дельта TSC) |
| `impl/kernel/src/dispatcher.rs` | +6 | SyscallCtx без queue; dispatch(.., &mut QUEUE.lock()) |
| `impl/system_impl/src/dispatch.rs` | +24 | очередь — параметр `&mut impl ReadyQueueOps` через route → sleep_wake |
| `impl/system_impl/src/sleep.rs` | +16 | sleep_wake(signal) отдаёт разбуждённых в переданную очередь |
| `impl/system_impl/src/dma.rs` | +4 | адаптация к новому сигнатурам |
| `impl/system_impl/src/mock.rs` | +7 | адаптация + починен тест номеров диспетчеризации |
| `arch/x86/src/regs.rs` | +33 | `read_tsc` (rdtsc inline asm), `enable_interrupts`, `idle_halt` |
| `extern/klsm-rs/src/klsm.rs` | +23 | `force_publish()` — бати-флаш локального LSM в L1 (hand-off точки shed/wake) |
| `sheduller/carbon/src/lib.rs` | +123 | re-экспорт модулей (был стаб) |
| `Cargo.lock` | ±4 | + carbon в граф |

### Что НЕ изменялось

bootloader (zig), arch/x86 кроме regs.rs, impl/memory, impl/system_types,
extern/iommu-rs, extern/klsm-rs кроме klsm.rs, C-файлы — нетронуты.

### Шаг 7: периодический тик + SMP (новое в этом архиве)

| Файл | Что изменилось |
| --- | --- |
| `arch/x86/src/percpu.rs` | НОВЫЙ: GS-блок PerCpu (слоты диспетчера/сисколла, idle-контекст, тик-границы), gs:-смещения для naked-asm |
| `arch/x86/src/regs.rs` | wrmsr/rdmsr/load_gs_base (GS-базы per-CPU) |
| `arch/x86/src/syscall.rs` | слоты CURRENT_* → gs:-адресация (swapgs-конвенция) |
| `arch/x86/src/idt.rs` | IRQ/fault-стабы: условный swapgs (тест CPL по CS кадра); load_on_ap |
| `arch/x86/src/gdt.rs` | per-CPU GDT/TSS (TSS_SET, init_ap, set_rsp0 = стек задачи) |
| `arch/x86/src/apic.rs` | init_for_cpu: per-CPU LAPIC (+отдельная калибровка) |
| `arch/x86/src/state.rs` | hhdm() акцессор |
| `sheduller/carbon/src/cpu.rs` | SharedCluster (общие арена+L1 на кластер), IdMap (слот→id, слой-нейтральный u64) |
| `sheduller/carbon/src/arena.rs` | arena_task(slot): данные по слоту (для steal-путей моста) |
| `impl/task/src/carbon_bridge.rs` | SMP: new_shared/new_in_cluster (общий кластер), steal = scan_pop + claim_global + migrate + усыновление (одна попытка за pop_task), push_back_to_l1, shed-порог 4; +4 SMP-теста |
| `impl/kernel/src/boot.rs` | QUEUES per-CPU + общий кластер, idle-стеки AP, TICK_NS=1мс, таймер-IRQ: тик+будильники+перевзвод min(тик,дедлайн), ap_init (GS→GDT→IDT→LAPIC→MSR→диспетчер) |
| `impl/kernel/src/dispatcher.rs` | CURRENT/DYING/IDLE_CTX → GS-блок; выбор из своей очереди; set_rsp0(kstack) в преамбуле |
| `impl/kernel/src/alarm.rs` | next_deadline_tsc; fire будит в home-очередь + wake-IPI |
| `impl/kernel/Cargo.toml` | + slotmap (упаковка TaskId для GS-слота) |

Модель времени: периодический тик 1 мс ЭМУЛИРУЕТСЯ на one-shot LAPIC
(перевзвод = min(граница тика, ближайший будильник)) — deadline-модель
будильников и тик совмещены без гонок по построению.

## Статус проверки (2026-12-01)

```
cargo check --workspace                     0 ошибок, 0 warnings
cargo check -p nomad-kernel --features kernel-bin \
            --target x86_64-unknown-none    0 ошибок, 0 warnings
nomad_kernel (debug ELF, 16 МБ)             собирается
cargo test -p carbon                         30 unit + 26 integration ok
cargo test -p task_manager                   61 ok (+4 SMP моста)
cargo test -p system_impl                    66 ok
cargo test -p arch_x86                       12 ok
cargo test -p klsm                           8 suites ok
```

Тесты с большой ареной запускать с `RUST_MIN_STACK=16777216`
(арена carbon 440 КБ; libtest-потоки иначе переполняют стек —
`core`-файлы в репо были именно от этого, в архив не включены).

## Запуск

```sh
cd kernel
cargo check --workspace
RUST_MIN_STACK=16777216 cargo test -p carbon -p task_manager -p system_impl -p klsm
cargo check -p nomad-kernel --features kernel-bin --target x86_64-unknown-none
```

Целевой бинарник: `target/x86_64-unknown-none/debug/nomad_kernel`.

## Известные ограничения (шаг 7)

- Преемптивное вытеснение не заведено: тик пережимает ключи, но
  текущая задача дорабатывает до блокировки (И9); точка встраивания —
  таймер-IRQ (need_resched по сравнению ключей).
- Кража idle-CPU из L1 латентна до 1 мс (проверка на таймер-IRQ).
- QEMU-смоук многоядерной загрузки не выполнялся (нет QEMU в
  окружении): бинарник собирается, полигон — вне задачи.

## Дерево архива

```
kernel/
├── CHANGES.md            ← этот файл
├── NOTES.md              ← история шагов 1–6 (детальный тех-журнал)
├── Cargo.toml / Cargo.lock
├── arch/x86/             + read_tsc/enable_interrupts/idle_halt
├── bootloader/           (zig, не менялся)
├── extern/               klsm-rs (+force_publish), iommu-rs (не менялся)
├── impl/
│   ├── kernel/           boot/dispatcher на мостовом RunQueue
│   ├── memory/           (не менялся)
│   ├── system_impl/      очередь как параметр (ReadyQueueOps)
│   ├── system_types/     (не менялся)
│   └── task/             carbon_bridge.rs (мост) + lib/notification
├── sheduller/carbon/     планировщик SUTURE→carbon (шаги 1–5)
└── *.c                   (не менялись)
```

## Архив 2026-12-01 (обновление планов) — только документация

Код относительно архива выше НЕ менялся. Добавлено проектной сессией
(обсуждение boot-ресурсов, манифестов и capability-модели):

| Файл | Что изменилось |
| --- | --- |
| `PLAN.md` | НОВЫЙ: обновление планов со всеми замечаниями — фактическое состояние (v2/cap-слой/ACPI-парсер), пробелы, целевая capability-модель (роли владелец/держатель/делегат, «ядро — нотариус, init — кассир», хэндлы-не-ACL, revoke/CDT с глубиной ≤ 2, ресурс-капы vs endpoint-капы), протокол BootResourceTable v3 (res_desc, ECAM-скан BAR, манифест модулей, чеканка сид-капов по таблице, BOOT_INFO_QUERY), этапы А/Б/В, инварианты приёмки |
| `NOTES.md` | + раздел «Обновление планов (2026-12-01)» — сводка сессии и указатель на PLAN.md |
| `CHANGES.md` | + этот раздел |
| `.serena/memories/core.md` | дорожная карта дополнена: п.19 BootResourceTable v3, п.20 capability-модель (квоты/CDT/revoke/GRANT), п.21 init-сервер; п.12 уточнён (статическая дискавери устройств — загрузчик, URPC — runtime) |

Исключены артефакты сборки: `kernel/target/` (Rust) и
`kernel/bootloader/.zig-cache/` — в исходный архив не входили, к
результату не относятся.

## Архив 2026-12-01 (шаг 8): BootResourceTable v3 — реализация плана

Реализованы фазы А+Б+В из `PLAN.md` (ресурсы устройств v3 + capability-
модель + юзерспейс-обёртка). Код относительно архива шага 7:

| Файл | Что изменилось |
| --- | --- |
| `bootloader/core/bootinfo.zig` | v3: `ResDesc` (extern struct, 48Б, ассерты), RES_*/BADGE_*/RES_CACHE_* (биты 8..9, СДВИНУТЫЕ значения WC=0x100/UC=0x200), `res_ptr`/`res_len` (размер BootInfo 168→184), BOOT_VERSION=3, resDesc/resCache, тесты |
| `bootloader/modules/ecam.zig` | НОВЫЙ: ECAM-энумерация (headers 0x0/0x1, BAR 0–5 + ROM, 64-битные пары, all-ones-проба размеров с восстановлением), декодирование mem32/mem64/io/rom, правило битого ребёнка, мок-тесты |
| `bootloader/modules/acpi.zig` | MCFG: bus_start/bus_end (диапазон шин ECAM) + msix_phys в Parsed |
| `bootloader/core/pipeline.zig` | фаза 2а: buildSpecies (видовые записи, детерминированный порядок) + ECAM-скан (identity-адаптеры ecamAddr/Read/Write); таблица на выделенных страницах (REGION_RESERVED); фаза 6а: манифесты модулей («<путь>.manifest», битый → BadManifest); LIMITS.RES=256; тесты |
| `bootloader/policy/manifest.zig` | НОВЫЙ: парсер/валидатор манифестов (type init/driver/service, request badge/bdf r/rw, priority), потолки легитимности по типу, Wildcard-запрет, тесты |
| `impl/system_types/src/boot.rs` | зеркало v3: ResDesc repr(C) + layout-тесты, константы, badge::COUNT, res_ptr/res_len, resources() |
| `impl/system_types/src/frames.rs` | `CacheAttr` (Wb/Wc/Uc), Seeded несёт атрибут, `seed_mmio`/`range_info` |
| `impl/system_types/src/task.rs` | квоты слотов (ObjectTable limit/used, CapError::Limit), Process::set_cap_quota/take_owned_capability/remove_refs_by_object_raw/map_user_attr, ObjectTable::drain_where |
| `impl/system_types/src/process_table.rs` | remove_refs_everywhere (глобальный revoke-sweep) |
| `impl/system_impl/src/abi.rs` | SYS_BOOT_INFO_QUERY=6, SYS_CAP_REVOKE=7 (+тест уникальности) |
| `impl/system_impl/src/bootinfo.rs` | НОВЫЙ: BOOT_INFO_QUERY (badge/index-селекторы, двухфазность, UserSlice<Write> под локом ячейки; 5 тестов) |
| `impl/system_impl/src/cap.rs` | CAP_REVOKE: изъятие владения → sweep ссылок → release FrameRange; 3 теста revoke + 1 квота |
| `impl/system_impl/src/dispatch.rs` | Syscall::boot/usercopy шовы + with_boot/with_usercopy; маршруты 6/7 |
| `impl/system_impl/src/mem.rs` | mem_map: range_info → map_user_attr (UC/WC → NO_CACHE) |
| `impl/system_impl/src/mock.rs` | call_boot — сисколл с швами v3 в тестах |
| `impl/system_impl/src/lib.rs` | pub mod bootinfo; userptr-методы принимают &dyn UserCopy |
| `impl/system_types/src/userptr.rs` | copy_in/copy_out — `&dyn UserCopy` (трейт-объекты для шва) |
| `impl/kernel/src/boot.rs` | ЗАШИТЫЙ BDF 00:01.0 УДАЛЁН: seed_resource_caps по таблице (RES_MMIO/FB→seed_mmio+owned+badged-ref, RES_IRQ→IRQKObj (GSI<64), RES_IOPORT→IOPortKObj, DeviceKObj по BDF при IOMMU); INIT_CAP_QUOTA=1024; RES_TABLE-шов; NotificationTable irq 16→64 |
| `impl/kernel/src/dispatcher.rs` | подключение швов boot+usercopy к Syscall |
| `userspace/` | НОВЫЙ cargo-workspace: `libuserspace` (обёртка: abi-зеркала, syscall-стабы, cap/boot/sleep/mem/dma/time/task, resproto-кодек; 13 тестов) + `init` (свободностоящий ELF64: BOOT_INFO_QUERY-перечисление → INIT_SUMMARY → TIME → TASK_EXIT; init.ld, .cargo/config.toml) |

Модель: BOOT_VERSION=3 (стары ядро отвергнет — BadVersion); квоты
per-процесс на обе таблицы (owned/refs) в ObjectTable::insert; revoke
минимальный (глубина ≤ 2 — делегирует только init); enforcement
cache-атрибутов — в MMU (map_user_attr).

## Статус проверки (шаг 8)

```
zig build test (bootloader)               51 ok (v3: ecam/manifest/species)
cargo check --workspace                   0 ошибок, 0 warnings
cargo check -p nomad-kernel --features kernel-bin \
            --target x86_64-unknown-none  0 ошибок, 0 warnings
nomad_kernel (debug ELF 16.8 МБ)          собирается
cargo test -p system_types               90 ok
cargo test -p system_impl                75 ok
cargo test -p task_manager               61 ok
cargo test -p carbon                      30 unit + 26 integration ok
cargo test -p arch_x86                    12 ok
cargo test -p klsm                        8 suites ok
userspace cargo test                      13 ok
userspace init.elf                        ELF64, entry 0x40000000,
                                          4 PT_LOAD 4К-выровнены
```

Известные ограничения шага 8 — в NOTES.md (revoke без unmap чужих
vspace; манифесты исполнены валидацией; IPC-раздача — п.21; QEMU-смоук
не выполнялся — нет QEMU в окружении).

## Шаг 9 (2026-12-01): CDT исключён из модели отзыва; MSGPoolKObj снят

Решение пользователя: пул сообщений не нужен; алгоритмы отзыва
пересмотрены по идеям других ОС — seL4 (сериал деривации одним локом),
NOVA (на глубине ≤ 2 родительские списки вырождаются в sweep по
object_id), Genode (revoke-by-destruction — teardown на kill как
основной десктоп-сценарий), EROS/CHERI (epoch — отложено до TRANSFER).
Дерево деривации (CDT) исключено из дорожной карты; окно гонки
«параллельный mint против revoke» закрыто глобальным серий-локом.

| Файл | Изменение |
| --- | --- |
| `impl/system_types/src/kobject.rs` | MSGPoolKObj исключён из закрытого реестра (индекс 3 изъят, младшие типы сдвинулись на 1, OBJECT_TYPE_COUNT 11→10); тесты перенумерованы; комментарий фиксирует решение |
| `impl/system_impl/src/cap.rs` | НОВОЕ: `DERIVATION_LOCK` (сериал деривации) — revoke фазы 1–3 и межпроцессный mint фазы 2–3 под одним локом (порядок: сериал → ячейка); окно «довставка после sweep» закрыто; док-блоки переписаны; msgpool-тест удалён; +2 теста: revoke по нескольким держателям (звезда), mint из погашенной ссылки — NotFound |
| `impl/system_impl/src/sleep.rs` | комментарий: MSGPool исключён из модели |
| `impl/system_types/src/process_table.rs` | док-блок remove_refs_everywhere: sweep под серий-локом |
| `impl/system_impl/src/dma.rs`, `impl/system_impl/src/cap.rs` (тесты), `impl/task/src/carbon_bridge.rs` | чистка предупреждений тест-профиля (unused-импорты, `let _r`, `mut env`, irrefutable if-let → `let Ok`) |
| `PLAN.md` | §3.3 переписан: revoke без CDT (provenance идей seL4/NOVA/Genode/EROS); §3.1/§3.4/§3.6/§4.8 без MSGPool и без дерева; §6 приёмка +п.8 (mint после revoke — NotFound); §7 п.20: revoke БЕЗ CDT |
| `userspace/` | НЕ менялся: кап-хендлы непрозрачны, номеров KOBJ в зеркалах нет; nomad-init пересобран, контракт прежний (entry 0x40000000, 4 PT_LOAD 4К) |

Проверка: `cargo test --workspace` 423 ok / 0 предупреждений
(RUST_MIN_STACK=64M — лимит стека этой песочницы, release проходит без
флага); userspace 13 ok; `cargo check -p nomad-kernel --features
kernel-bin --target x86_64-unknown-none` — 0/0. Zig/QEMU в песочнице
отсутствуют: загрузчик шагом 9 не менялся, `zig build test` не выполнялся.

## Шаг 10 (2026-12-01): п.9 вытеснение из таймер-IRQ + п.7/п.10 teardown + правки Zig

Закрыты TODO прошлых шагов (кроме исключённых пользователем: IPC/URPC п.11/п.12).
Полный IRQ-путь вытеснения юзера, teardown процесса по счётчику задач,
возврат kernel-стека, HPET-точность INIT-SIPI и деградация 1Г-листьев.

| Файл | Изменение |
| --- | --- |
| `arch/x86/src/context.rs` | +`user_rcx`/`user_r11`/`frame_tag` (30×8Б): полный юзерский кадр для IRQ-вытеснения + маршрут возобновления (0=sysret, 1=iretq); тест раскладки |
| `arch/x86/src/syscall.rs` | syscall-вход пишет `frame_tag=0`; `resume_stub` ветвится по тегу; НОВЫЙ naked `iretq_epilogue`: полный набор GPR из ctx (rcx/r11 — юзерские), fs_base через wrmsr, кадр iretq, swapgs |
| `arch/x86/src/idt.rs` | НОВЫЕ: `PreemptFrame` (repr(C), 20×8) + `timer_preempt_stub` — стаб полного кадра вектора 0x40 (полный push/pop, разворот при невы-м вытеснении) |
| `arch/x86/src/irq.rs` | таймер-обработчик = `Arc<dyn Fn(&mut PreemptFrame)>`, лок таблицы НЕ держится на время вызова (свитч без возврата не замораживает лок); EOI — обязанность замыкания ДО свитча; `handle_timer(frame)` |
| `impl/kernel/src/dispatcher.rs` | НОВОЕ: `maybe_preempt(frame)` — порог «строго лучший кандидат» (best_priority < prio текущей), `put_prev` → выбор → кадр в ctx → бейдж=rax → `dispatch_preamble` → `switch_to` из IRQ; И9 обновлён; idle_loop потребляет отложенный стек |
| `impl/kernel/src/boot.rs` | таймер-замыкание: тик → будильники → перевзвод → **EOI** → maybe_preempt; spawn инкрементит счётчик задач процесса; п.3/п.9 док-комментарии |
| `impl/kernel/src/kill.rs` | п.7 доработка: `Process::tasks_dec` на ноль → `ProcessTable::destroy` (капы дропнуты); п.10 частично: `defer_kstack_free` — phys-базис стека в per-CPU слот, возврат пейджеру из idle (`kstack_free_pending`) |
| `arch/x86/src/percpu.rs` | +`pending_stack` слот (gs:-контракт расширен в конец) + pack/unpack + defer/take API |
| `impl/system_types/src/task.rs` | `Process.tasks` счётчик + `tasks_inc/tasks_dec/tasks_alive`; тест (последняя задача, underflow-защита, возрождение) |
| `impl/task/src/carbon_bridge.rs` | +2 теста: `preempt_dance_badge_roundtrip` (бейдж=rax переживает put_prev→pop-другой→pop-обратно), `best_priority_excludes_outstanding` (peek минус выдача) |
| `arch/x86/src/lib.rs`, `state.rs`, `vm/mod.rs`, `main.rs`, `idt.rs` | устаревшие TODO-комментарии переписаны под факт: п.3/п.4/п.6/п.7(частично) сделаны; открытое указано точно (XSAVE-кадр, PT-кадры) |
| `bootloader/modules/smp/x86.zig` | HPET-точность задержек INIT-SIPI: проба HPET (период из CAPS, пуск GCFG.ENABLE), waitNs на главном счётчике; нет HPET/мусор MMIO — прежние delayLoops; Plan+Handoff несут hpet_phys |
| `bootloader/modules/paging.zig` | деградация 1Г: `g1_ok`/`setG1`/`cpuHasPdpe1gb` (CPUID 0x80000001:EDX[26]); mapWindow без PDPE1GB строит окно 2М/4К; +хост-тест (PDPT без PS, 2М-листья, сегментный 4К блок) |
| `bootloader/core/pipeline.zig`, `entry/efi.zig` | Handoff.hpet_phys; CPUID-проба при старте pipeline (лог при деградации) |

## Статус проверки (шаг 10)

```
cargo test --workspace                  427 ok (было 423: +2 preempt-теста
                                         bridge, +1 счётчик задач, +1 layout
                                         кадра), 0 предупреждений
                                         (RUST_MIN_STACK=64M — ulimit песочницы)
cargo check --workspace                  0 ошибок, 0 warnings
cargo check/build -p nomad-kernel
   --features kernel-bin
   --target x86_64-unknown-none          0/0; ELF 16.9 МБ собирается
userspace cargo test                     13 ok (не менялся)
userspace nomad-init                     ELF64 EXEC (не менялся)
zig build test                           52 ok (было 51: +тест 1G-деградации)
zig build (BOOTX64.EFI)                 собирается (ReleaseSafe)
```

Тулчейн: Rust 1.100.1 + Zig 0.17.1 установлены в песочницу; QEMU нет —
runtime-смоук НЕ выполнялся (см. ограничения).

## Известные ограничения (шаг 10)

- Вытеснение: критерий — строго лучший prio (Sys/Srt срочность,
  wake-прилёты); fair-задачи равного prio не вытесняют друг друга на тике
  (перебалансировка — на блоках/пробуждениях, как в carbon).
- Ядро под IF=0 (SFMASK) невытесняемо by design; XSAVE-кадр юзера не
  заводился (И11: ядро без SSE) — отдельный шаг с runtime-полигоном.
- Unmap производных при отзыве живому процессу — не делается (по плану
  §3.3: teardown-by-kill закрывает десктоп-сценарий; unmap-реестр —
  при появлении сценария/TRANSFER).
- PT-кадры AS при teardown — не возвращаются (п.10 остался открытым
  честно; kernel-стеки возвращаются).
- IPC/URPC (п.11/п.12) — исключено пользователем из этой сессии.
- QEMU-смоук не выполнялся (нет QEMU): новый IRQ-стаб и свитч из
  таймера ждут runtime-полигона; host-покрытие — раскладки/танцы
  состояния (см. тесты).

## Шаг 11 (2026-12-01): XSAVE-кадр юзера (И11) + PT-кадры AS при teardown (п.10) + AMP-кластеры carbon

Закрыты три открытых пункта шага 10 (исключения пользователя прежние:
IPC/URPC п.11/п.12 не делаем; QEMU нет — юнит-тесты).

| Файл | Изменение |
| --- | --- |
| `arch/x86/src/fpu.rs` | НОВЫЙ (~560 строк): режим по CPUID (XSAVE/FXSAVE/off), init_cpu (CR4.OSFXSR/OSXSAVE + XCR0 x87\|SSE\|AVX, размер CPUID.(0D,0).EBX после xsetbv), save/restore (xsave64/xrstor64/fxsave64/fxrstor64 asm), fpu_reset (fninit+ldmxcsr из статика), switch_out/switch_in (по `Context::fpu_area`), frame_order/frame_count (AMX-большие кадры); 5 host-тестов, включая живой xsave/xrstor-roundtrip XMM и init-семантику обнулённого кадра (XSTATE_BV=0) |
| `arch/x86/src/context.rs` | +`fpu_area`/`fpu_valid` (2×8Б, слэб-бюджет в силе) + `set_fpu_area`; `TaskFrame::fpu_frame()` — HHDM-адрес кадра (arch-нейтральный kill-путь); тест раскладки |
| `impl/system_types/src/traits/arch.rs` | `TaskFrame::fpu_frame()` — defaulted-метод (0 = кадра нет) |
| `impl/kernel/src/dispatcher.rs` | И11 замкнут: три точки FPU-свитча — выгрузка уходящей в преамбуле (по GS-слоту: вытеснение п.9, idle→задача), выгрузка в начале dispatch_until_switch (Blocked-путь, ДО clear_current), загрузка приходящей в преамбуле; прямые пути (Returned/IRQ-разворот) кадр не трогают; док-комментарии И11 переписаны под факт |
| `impl/kernel/src/boot.rs` | fpu::init_cpu (BSP, шаг 5.5) и в ap_init (шаг 2.5 — CR4/XCR0 per-CPU); spawn-клей: обнулённый XSAVE-кадр из пейджера (порядок по CPUID), `set_fpu_area` до enqueue; трасса режима |
| `impl/kernel/src/kill.rs` | п.10/п.7: XSAVE-кадр юзера возвращается пулу ИНЛАЙН после drop записи (scrub→free, CWE-226); смерть последней задачи → destroy → снятие записей SPACES owned-AS-капов → `teardown_vm()` (PT-кадры — пулу) → drop; док-комментарии переписаны |
| `impl/system_types/src/traits/vm.rs` | `VirtualMemory::teardown() -> usize` — defaulted (0, моки): разрушение AS, служебные кадры — пулу; листовые кадры данных — за капами (seL4-модель) |
| `arch/x86/src/vm/mod.rs` | учёт PT-кадров: `X86Vm::tables` (созданные map'ом — в учёт, откат — нет); `teardown()`: уход с активного CR3 на корень ядра → юзерская половина корня в ноль → таблицы пулу → корень пулу (если не adopted); root=0 — маркер смерти (повтор no-op); 3 теста возврата (арена фиксирует освобождённые кадры) |
| `arch/x86/src/test_support.rs` | free_range фиксирует освобождённые phys (take_freed) — для teardown-тестов |
| `impl/system_types/src/task.rs` | `Process::teardown_vm()` (санкционированный мутатор AS вне map-политики) + `owned_object_ids::<O>()` + `ObjectTable::values_of_type()` — перечисление для kill-каскада |
| `sheduller/carbon/src/global.rs` | НОВОЕ: `ClusterTopology` (частоты членов + маска, register/smax_ncpus/member_khz, idempotent) в `Global`; доступ через GHandleProvider/SharedCluster; 3 теста |
| `sheduller/carbon/src/cpu.rs` | `Cpu::new` регистрирует (cpu, khz) в топологии (вход в кластер); тик advisor'а читает (smax, ncpus) из топологии (было: своя khz + зашитая 8 — упрощение шага 5); фолбэк на прежнюю формулу при пустой топологии |
| `impl/task/src/carbon_bridge.rs` | `new_in_cluster_with(cluster, cpu, cfg)` — вход AMP-кластеров (big/little пресеты); new_in_cluster делегирует symmetric; 2 теста AMP (big 2ГГц + little 300МГц: smax=2ГГц у обоих CPU) |
| `sheduller/carbon/src/arena.rs` | ПОЧИНЕН stack overflow host-тестов: `Arena::new_boxed()` — placement-поэлементная инициализация прямо в куче (массивы 430КБ больше не едут через стек by-value транзитом; замечено и на чистой базе шага 10); SharedCluster::new строит через него — RUST_MIN_STACK больше не нужен |
| `arch/x86/src/lib.rs`, `state.rs`, `iommu.rs`, `impl/system_types/src/aspace.rs`, `vm/mod.rs` | TODO-комментарии переписаны под факт: п.7/п.10 закрыт, XSAVE закрыт, «запись AS снимает kill-путь» закрыт; VT-d-кадры — shutdown-скоп (образец — X86Vm::teardown), IRTE — за IRQ-реестром |

Проверка: `cargo test --workspace` **441 ok** (было 427: +14), БЕЗ
RUST_MIN_STACK (placement-арена починила переполнение — см. выше);
`cargo check --workspace` 0/0; `cargo build -p nomad-kernel --features
kernel-bin --target x86_64-unknown-none` — ELF собирается (FPU-asm под
soft-float); userspace 13 ok + nomad-init ELF64; `zig build test` тихо
(ok), BOOTX64.efi собирается. QEMU-смоука нет (окружение).

## Известные ограничения (шаг 11)

- QEMU-смоук не выполнялся (нет QEMU в окружении): живые инструкции
  xsave/xrstor в ядре и танец трёх точек FPU-свитча покрыты host-тестами
  (roundtrip на реальном XSAVE) и структурно; runtime-полигон ждёт
  эмулятор.
- Вытеснение: критерий — строго лучший prio; ядро под IF=0 невытесняемо
  by design (п.9, без изменений).
- REF-капы чужих процессов на AS умирающего владельца инертны (резолв
  через with_process = Unknown) — полноценная ревокация по плану §3.3
  отдельным шагом; owned-записи SPACES kill-путь снимает.
- Unmap производных при отзыве живому процессу — не делается (план §3.3;
  teardown-by-kill закрывает десктоп-сценарий).
- IRTE-освобождение по линии — обвязка за IRQ-реестром (записи безвредны);
  shutdown-teardown VT-d — вне рамок (пути выключения нет).
- IPC/URPC (п.11/п.12) — исключено пользователем из сессии (urpc есть).

## Шаг 12 (2026-12-02): ревокация REF-капов на AS умершего владельца + IRTE-освобождение по линии

Закрыты два открытых предела шага 11 (исключения пользователя прежние:
IPC/URPC п.11/п.12 не делаем — urpc есть; QEMU нет — юнит-тесты).

| Файл | Изменение |
| --- | --- |
| `impl/system_impl/src/cap.rs` | НОВОЕ: `revoke_refs_of_dead_owner(procs, type, object_id)` — гашение чужих REF-капов на объект умершего владельца под серий-локом DERIVATION_LOCK (тот же лок, что revoke/mint фазы 2–3: окно «mint в полёте» закрыто); 2 теста: sweep гасит ссылки двух получателей (CAP_DESTROY погашенного — NotFound; идемпотентность), выборочность (Sync-ссылка не задета) |
| `impl/kernel/src/kill.rs` | kill-каскад п.7: после `ProcessTable::destroy` и снятия записей SPACES — sweep чужих REF-капов на каждый owned-AS («revoke-by-destruction» доведён до конца: держатели теряют капы, а не инертные хендлы); док-комментарии модуля переписаны под факт |
| `impl/system_types/src/aspace.rs` | док «Устаревший владелец»: kill-путь гасит и REF-капы (инертность with_process = Unknown — вторая линия обороны) |
| `impl/system_impl/src/mem.rs` | комментарий пути мёртвого владельца: инертность — вторая линия обороны (окно между destroy и sweep) |
| `arch/x86/src/iommu.rs` | IRTE-освобождение: НОВЫЙ `IrteBook` — реестр «линия → хендл» + LIFO-пул свободных хендлов (чистая логика, 6 host-тестов: пропуск кратных 0x10, монотонность, исчерпание 2^(S+1), LIFO-реюз, идемпотентность per-линия, восстановление после исчерпания, адрес remapped-MSI); `Vtd::alloc_message_for` — регистрация линии + идемпотентный повторный alloc; `VtdUnit::clear_irte` — not-present запись + IEC-инвалидация; `free_message` — снятие пары, гашение IRTE, хендл в пул; `NotAllocated` на невыделенную линию; порядок локов irq_handles → units |
| `arch/x86/src/amd_iommu.rs` | `free_message` — честный `NotAllocated` (alloc всегда отказывает до IR п.4; прежний Ok(()) лгал контракту) |
| `impl/kernel/src/dma.rs` | док-комментарий IRQ_VECTOR: шаг 12 закрыл освобождение по линии; обвязка юзерспейс-вызовов — за IRQ-реестром/MSI-X-путём драйвера |

Проверка: `cargo test --workspace` **449 ok** (было 441: +2 ревокация,
+6 IRTE-реестр); `cargo check --workspace` 0 предупреждений; `cargo build
-p nomad-kernel --features kernel-bin --target x86_64-unknown-none` — ELF
собирается; `zig build test` ок, BOOTX64.EFI собирается; userspace 13 ok.
QEMU-смоук не выполнялся (окружение; MMIO-часть гашения IRTE покрыта
структурно и через `irte_words` смоуком на полигоне).

## Известные ограничения (шаг 12)

- Unmap производных при отзыве живому процессу — по-прежнему открыт
  (план §3.3: unmap-реестр отображений + TLB-shootdown; teardown-by-kill
  закрывает десктоп-сценарий, REF-капы теперь гасятся kill-sweep'ом).
- Kill-sweep пока только для AddressSpaceKObj: REF-капы на прочих типах
  умершего владельца (SyncKObj/IRQKObj/...) инертны до появления своих
  teardown-путей (SyncKObj — API освобождения очередей).
- MMIO-часть IRTE-погашения (запись not-present + IEC) без runtime-полигона:
  реестр/пул покрыты host-тестами, запись — структура `Irte::new_remapped()`.
- Обвязка «юзерспейс-драйвер зовёт alloc/free_message по линии» — за
  IRQ-реестром/MSI-X-путём (транспорт — исключённый п.11).
- IPC/URPC (п.11/п.12) — исключено пользователем из сессии (urpc есть).

## Шаг 13 (2026-12-02): IPC — отдельная библиотека nipc (очередь Вьюкова + очереди ожидания + капабилити-каналы)

Пользовательская директива: «ipc отдельная библиотека, блокирующий и
неблокирующий интерфейс на капабилити, очереди ожидания + MPMC
Вьюкова». Транспорт-ядро IPC выделено в отдельный крейт `ipc`
(пакет `nipc`, workspace-член) — НЕ в ядро: библиотека самодостаточна и
юнит-проверяема на хосте; проводка `ChannelKObj` ↔ nipc — следующий
шаг. Модель капабилити повторяет шаги 9/12: attenuation-чеканка,
бейджи, ревокация со sweep без CDT и ref-освобождением слотов.

| Файл | Назначение |
| --- | --- |
| `ipc/Cargo.toml` | пакет `nipc`, edition 2024; фичи: `std` по умолчанию (хост-тесты, кондвар-парковка, честные таймауты), `--no-default-features` = no_std |
| `ipc/src/mpmc.rs` | ограниченная MPMC-очередь Вьюкова: кольцо 2^k слотов, CAS head/tail, seq-протокол публикация/отпуск, кэш-паддинг (align 64 + Deref), честный Drop в полёте (`seq ≡ i+1 mod N`); approx-предикаты парковки |
| `ipc/src/waitq.rs` | очереди ожидания: park_until / park_until_timeout / notify_all — контракт «предикат под локом, notify после изменения состояния»: потерянных пробуждений нет; no_std — спин-заглушка |
| `ipc/src/channel.rs` | ChannelCore: очередь + две wait-очереди + closed/revoked; close — graceful (остаток дочитывается), revoke — дренаж очереди + будит всех, идемпотентен |
| `ipc/src/cap.rs` | Capability «индекс+поколение» (u64), Perms SEND/RECV/GRANT, CapTable: ref-учёт удержаний, ревокация — слот освобождается после последнего удержания (модель шага 12), порядок локов без инверсий |
| `ipc/src/node.rs` | фасад IpcNode: send/recv блокирующие, try_* неблокирующие, *_timeout; derive (сужение + бейдж), revoke_cap / revoke_channel (sweep), close, cap_ref (in-flight удержание), info/live_caps; SendError возвращает сообщение на всех путях |
| `ipc/src/lib.rs` | документация слоёв + test_support: Tracked (счётчик Drop), run_timed (таймаут-страховка блокирующих тестов) |
| `Cargo.toml` (корень) | +член `ipc` |

Проверка: `cargo test -p nipc` **25 ok** (Вьюков-кроссчек 4×20k×4,
пробуждения/таймауты обеих сторон, close-семантика, деривация-сужение,
ревокация: дренаж + будит ждущих + сообщение возвращается,
ref-освобождение и переиспользование слотов с новой генерацией,
стресс 8×2000×4 с бейджами); `cargo test --workspace` **474 ok**
(было 449); `cargo check --workspace` 0 предупреждений; `cargo check
-p nipc --no-default-features` — no_std собирается; `cargo build -p
nomad-kernel --features kernel-bin --target x86_64-unknown-none` — ELF
собирается; `zig build test` ок (тулчейн 0.17.1 переустановлен после
рецикла песочницы; Zig-код шагом не менялся), BOOTX64.EFI собирается;
userspace 13 ok. QEMU-смоук не выполнялся (окружение).

## Известные ограничения (шаг 13)

- Проводка в ядро (ChannelKObj ↔ nipc, сисколлы транспорта, парковка
  через wait-каналы планировщика) — следующий шаг; ядро библиотеку
  пока не использует.
- no_std-парковка — спин-заглушка (busy-wait): блокирующие пути
  в ядро как есть тащить нельзя — нужна интеграция паркера carbon.
- Таймауты — только сборка std (Instant); в ядре — таймеры carbon.
- QEMU-смоук не выполнялся (нет QEMU в окружении).

## Шаг 14 (2026-12-02): unmap-реестр — отзыв живому процессу

Директива пользователя: «unmap-реестр при отзыве живому процессу;
kill-sweep пока только для AddressSpaceKObj; MMIO-часть гашения IRTE
ждёт runtime-полигона». Закрыт первый открытый предел шага 12: до
сих пор `CAP_REVOKE`/`CAP_DESTROY_OWNED` возвращали кадры в пул, НЕ
вырывая отображения живых держателей — pooled-кадры оставались
замаплены в живых процессах (доступ к освобожденной памяти на уровне
PTE).

| Файл | Изменение |
| --- | --- |
| `impl/system_types/src/unmap.rs` | НОВЫЙ (~330 строк): `UnmapRegistry` — плоский реестр производных отображений «AS → va → (object id диапазона, len)» без дерева деривации (CDT исключён шагом 9); `record`/`forget` (частичный unmap расщепляет записи на остатки с точными длинами)/`forget_space` (гигиена kill-каскада)/`drain_frame` (sweep ревокации, полный проход — цена отсутствия CDT, revoke редок); листовой Mutex, 9 host-тестов |
| `impl/system_types/src/lib.rs` | + модуль `unmap` |
| `impl/system_impl/src/dispatch.rs` | `Syscall` + поле `unmap: &UnmapRegistry` (8-й аргумент конструктора) |
| `impl/system_impl/src/mem.rs` | `MEM_MAP`: вся операция под `DERIVATION_LOCK`, после успешного map — `record` (материализация производной и учёт не расходятся во времени с отзывом на другом ядре); `MEM_UNMAP`: после успешного unmap — `forget`; `mem_release_frame`: sweep `unmap_derived` МЕЖДУ снятием капа и возвратом кадров пулу; НОВЫЙ `unmap_derived` (drain мест → вырывание из живых vspace; мёртвый владелец AS и `NotMapped` — молча); модульный док переписан (реестр теперь ведётся); +4 теста учёта |
| `impl/system_impl/src/cap.rs` | `revoke_typed` фаза 2.5 (FrameRange): sweep производных ДО `frames.release`; `DERIVATION_LOCK` → `pub(crate)`; док-блоки cap_revoke/сериала/смерти владельца переписаны под факт; +5 тестов ревокации живому (в т.ч. ЧУЖОЕ живое AS клиента и seed-MMIO immortal) |
| `impl/system_impl/src/mock.rs` | TestEnv + `unmap: UnmapRegistry`; `MockVm::unmap` научился частичному вырыванию (остатки по краям, как PTE-ран; прежде exact-match) |
| `impl/kernel/src/boot.rs` | статик `UNMAP: Once<UnmapRegistry>` + инициализация в таблицах ядра |
| `impl/kernel/src/dispatcher.rs` | диспетчер передаёт `UNMAP` в `Syscall::new` |
| `impl/kernel/src/kill.rs` | kill-каскад: `forget_space(oid)` на каждый owned-AS умершего процесса (гигиена реестра; идемпотентно, как release); док модуля п.5 дополнен |
| `bootloader/target/{kernel,modules}.zig` | восстановлены из исходного архива (в рабочем дереве отсутствовали — без них `zig build test` не собирался) |
| `PLAN.md` / `NOTES.md` | §3.3 итог переписан под факт (граница — межпроцессорный TLB-shootdown); NOTES + шаг 14 |

Семантика отзыва (seL4): живой держатель, обратившийся к вырванной
странице, получает фолт — гасит фолт-контракт п.6 (задача-жертва
реится). Kill-sweep остался только для `AddressSpaceKObj` — по
директиве; MMIO-часть гашения IRTE — за runtime-полигоном, без
изменений.

Проверка: `cargo test --workspace` **491 ok** (было 474: +9 реестр,
+5 ревокация живому, +4 учёт); `cargo check --workspace` 0
предупреждений; `cargo build -p nomad-kernel --features kernel-bin
--target x86_64-unknown-none` — ELF собирается; `zig build test` ок
(тулчейн 0.17.1/x86_64 восстановлен после рецикла песочницы), BOOTX64.EFI
собирается; userspace 13 ok; `cargo check -p nipc
--no-default-features` ok. QEMU-смоук не выполнялся (окружение).

## Известные ограничения (шаг 14)

- TLB-инвалидация sweep'а — локальная для текущего ядра (контракт
  `VirtualMemory::flush`); межпроцессорный shootdown (механика
  wake_ipi, маски CPU — план 3.6.6) — за runtime-полигоном, как и
  MMIO-часть гашения IRTE.
- Kill-sweep — только для `AddressSpaceKObj` (директива): REF-капы
  прочих типов у умершего владельца инертны; их держатели теряют
  отображения своим kill'ом (teardown AS) или отзывом живого
  владельца.
- Гранулярность реестра — целые места `MEM_MAP` (ABI мапит диапазон
  целиком); PTE-уровневой инвентаризации нет.
- QEMU-смоук не выполнялся (нет QEMU в окружении).

## Шаг 15 (2026-12-02): проводка ChannelKObj ↔ nipc + TLB-shootdown + QEMU-полигон

Директива пользователя: «давай проводка ChannelKObj ↔ nipc в ядро
(парковка через wait-каналы carbon) или TLB-shootdown (поставь qemu)» —
выполнены ОБЕ части, плюс восстановлен runtime-полигон QEMU (rootless,
без root в песочнице: qemu-system-x86 10.0.13 + OVMF + seabios/ipxe
ROM из .deb-архивов, `/tmp/qemu-root`, обёртка `qemu-system-x86_64`).

### Часть 1: IPC-проводка (транспорт nipc + парковка планировщиком)

| Файл | Изменение |
| --- | --- |
| `impl/system_types/src/channel.rs` | НОВЫЙ (~290 строк): `ChannelTable` (монотонные индексы, CWE-672) + `KernelChannel` (кольцо Вьюкова `nipc::MpmcQueue` + send/recv qid + AtomicBool closed) + `Message{value, badge}`; 5 тестов |
| `impl/system_types/Cargo.toml` | + зависимость `nipc` (no_std, без фичи std: спин-парковки nipc в ядро не едут) |
| `impl/system_types/src/task.rs` | `Task.restart_syscall: bool` — parked-restart протокол IPC |
| `impl/system_types/src/traits/arch.rs` | `SyscallFrame::set_syscall_aux(u64)` (defaulted no-op) — второй результат-регистр IPC_RECV (бейдж) |
| `arch/x86/src/context.rs` | `set_syscall_aux` → `user_rdx` (бейдж сообщения параллельно значению в rax) |
| `impl/system_impl/src/ipc.rs` | НОВЫЙ (~380 строк + 9 тестов): `IPC_CHANNEL_CREATE/SEND/TRY_SEND/RECV/TRY_RECV/CHANNEL_CLOSE` (22–27); park-retry: `park_on` помечает `restart_syscall` ДО `nt.wait`, накопленный сигнал → немедленный ретрай (потерянных пробуждений нет); close — graceful (send падает Closed, recv дочитывает остаток) с drain-wake; `wake_one` — встречное пробуждение (pop будит отправителя, push — получателя) |
| `impl/system_impl/src/dispatch.rs` | `Syscall.channels` (9-й аргумент); `HandlerOutcome::ValueWithAux` (значение+бейдж в кадр); маршрутизация IPC (queue из route, как SLEEP_WAKE) |
| `impl/system_impl/src/abi.rs` / `syserr.rs` | номера 22–27 (+ тест уникальности); `IpcError{WouldBlock,Closed}` полоса 812–813; `From<ChannelError/IpcError>` |
| `impl/system_impl/src/cap.rs` | `revoke_typed` фаза 2.5 (ChannelKObj): close + дренаж + drain-wake + снятие слота (модель nipc revoke_channel); сигнатуры ревокации несут queue |
| `impl/kernel/src/boot.rs` | статик `CHANNELS: Once<ChannelTable>` (1024 канала); подключение в диспетчер |
| `impl/kernel/src/dispatcher.rs` | **blocked-restart цикл** ядра-точки: после пробуждения рестарт-задача переисполняет ВЕСЬ сисколл тем же кадром (без «retry»-кода юзерспейсу); преамбула не пишет бейдж рестарт-задачам (кадр переживает переисполнение); трасса ipc/slp syscall-групп |

### Часть 2: TLB-shootdown (план §3.3/3.6.6)

| Файл | Изменение |
| --- | --- |
| `arch/x86/src/tlb.rs` | НОВЫЙ (~290 строк): seqlock-запрос (чётный epoch стабилен, REQ_LOCK сериализует издателей), broadcast IPI вектором 0xFA всем online-ядрам + локальный invlpg; приёмник сверяет свой CR3 (маска PCID-битов) и штампует `APPLIED[cpu]`; барьер `shootdown_barrier()` — ВНЕ локов, ОГРАНИЧЕННЫЙ бюджетом (смоук обязан завершаться; бездумный спин на платформе без доставки — хуже живого ядра с трассой); 2 теста протокола |
| `arch/x86/src/vm/mod.rs` | `X86Vm::flush` = локальный invlpg + broadcast (барьер — отдельной точкой вызывающего) |
| `impl/system_types/src/traits/vm.rs` | контракт flush переписан: ПОЛНАЯ инвалидация; ожидание чужих ядер — НЕ в flush (лок!) |
| `impl/system_impl/src/lib.rs` + `mem.rs` | шов `FLUSH_BARRIER_HOOK` + `flush_barrier()`: вызовы ВНЕ локов (конец `MEM_UNMAP`, конец `unmap_derived`) — до возврата кадров пулу |
| `arch/x86/src/idt.rs` / `irq.rs` | стаб `irq_vec_fa` (0xFA) в IDT + маршрутизация `TLB_VECTOR_U8` в `handle_ipi` |
| `impl/kernel/src/boot.rs` | `set_cpu_count`, AP `set_online` (последним шагом ap_init), регистрация `ShootdownIpi`, барьер-хук с трассой (epoch/online/stamps/ipi_sent) |

### Полигон: 4 дремавшие регрессии, найденные и починенные смоуком

1. **boot-стек 16КБ vs крлин-кадр kmain ~148КБ** (release-инлайн): прба
   ушла ниже .bss в RO `.rodata` → тройной фолт ДО первого serial-вывода.
   `linker.ld`: boot-стек 0x4000 → **0x40000** (256КБ, NOLOAD).
2. **`idle_ctx` GS-поля НИКТО не инициализировал** (регрессия
   step-7-рефакторинга IDLE_CTX→GS-блок): dispatch_first писал
   kernel_rip по NULL. `PerCpu` получил встроенный `idle: Context`,
   init проставляет ссылку.
3. **`KernelGsBase` shadow = 0**: первый syscall из IRED-задачи
   swapgs'ом уводил GS в ноль → fault на `gs:0x20`. Shadow = per-CPU
   адрес блока (документирован остаток: ring3 GS-база указывает на
   блок ядра — GS-дисциплина юзера отдельный шаг; TLS едет на FS).
4. **Смоук-инициализация протухла против текущего ABI**: хендлы
   DeviceKObj/FrameRangeKObj сместились на 1 (8/3, не 9/4);
   SLEEP_WAIT-таймауты выпилены из ABI (только FOREVER) — секция
   переписана под аккумулятор-слово; DMA-секция сделана толерантной к
   -910 (без IOMMU). `tools/mkimage.zig` — код syntheticInit теперь
   генерируется `scripts/asm_full.py` (авто-вычисление rel-смещений
   прыжков; ud2-трапы для точных rip).

### Что доказано смоуком (q35/TCG/4 CPU, serial-лог)

Полная загрузка → SMP (3 AP online) → sleep-аккумулятор (wake 0b101 →
wait FOREVER → 0x5) → **IPC try-круг целиком**: create → 0x7000000000000,
send×2 → 0, recv → 0x1234, recv → 0x5678 (бейдж 0x5A REF-капа доезжает
в rdx), recv → -812 (WOULD_BLOCK), close → 0, send → -813 (CLOSED) →
**TLB**: MEM_MAP+MEM_UNMAP → broadcast (3 IPI, 4 CPU) → барьер →
фолт-kill → teardown (XSAVE + AS + 2 PT-кадра пулу) → ядро живёт.

### Открытая находка полигона (честно, за отдельным шагом)

Доставка LAPIC-прерываний после boot'а НЕ работает в этой конфигурации:
IPI отправлены (счётчик IPI_SENT=3, ICR записан), но не доставлены
(QEMU int-лог: ни одного Servicing после OVMF — включая таймер BSP);
барьер проходит по бюджету-таймауту с трассой. Транспортная часть
shootdown (запрос/барьер/стабы/маршрутизация) покрыта юнит-тестами
протокола; починка генерации прерываний LAPIC — отдельное
расследование (SIVR/ICR/EOI под q35-TCG).

Проверка: `cargo test --workspace` **507 ok** (было 491: +9 ipc, +5
реестр каналов, +2 tlb-протокол); 0 предупреждений; ELF собирается;
`zig build test` ок; userspace 13 ok; nipc no_std ok; QEMU-смоук —
выше (первый полный смоук со времён шага 7).

## Известные ограничения (шаг 15)

- Доставка LAPIC-IPI/таймера после boot'а на полигоне не работает
  (см. находку) — барьер ограничен бюджетом; межпроцессорная
  инвалидация не подтверждена runtime, только протоколом.
- Ring3 GS-база указывает на PerCpu-блок ядра (протечка на уровне
  привилегий): пользовательский TLS на FS; per-task GS + swapgs на
  IRED — отдельный шаг.
- Блокирующие IPC_SEND/RECV в смоук-инициализации не паркуются
  (однозадачный драйвер): парковка+рестарт покрыты host-тестами с
  моком диспетчер-цикла; живая парковка в QEMU — когда появится
  вторая задача (настоящий init).
- Wait-очереди нотификаций каналов не освобождаются при teardown
  (известный пробел всей таблицы нотификаций, тот же что у
  SLEEP_HANDLE_CREATE).
- Канал смерти владельца: держатели капов не будятся (kill-sweep
  только AddressSpaceKObj — директива шага 14); их пробуждение —
  их собственный kill или отзыв живого владельца.

## Шаг 16 (2026-12-02): починка доставки LAPIC + IRQ-само-дедлок

Полигон QEMU восстановлен; закрыта открытая находка шага 15 (доставка
LAPIC-прерываний). Пять багов ядра + два попутных, все — в путях, которые до
сих пор не исполнялись из-за отсутствия прерываний.

| Файл | Изменение |
| --- | --- |
| `impl/kernel/src/boot.rs` | `LAPIC_MMIO.store(bi.lapic_mmio)` в kmain (корень: статик не заполнялся — все AP программили страницу 0 вместо своего LAPIC: ver=0, bus=0, IPI в IRR навсегда); `arm_first_tick()` — взвод первого дедлайна one-shot-таймера (BSP до sti + AP в ap_init): без него тик не приходил вовсе; `WakeDrain` (wake-IPI 0xFB) — try_lock очереди: 0xFB доставляется вложенно в in-service 0x40, блокирующий lock = само-дедлок; трасса барьера теперь печатает штампы APPLIED в «ok»-строке; безусловный перевзвод one-shot в обработчике тика (at.max(now+1): при опоздании взвод «if at > now» пропускался — one-shot сгорел и таймер CPU умирал навсегда) |
| `impl/kernel/src/dispatcher.rs` | тело `idle_loop_inner`/`dispatch_first` — под cli: idle-цикл держал лок своей очереди при IF=1, таймер-IRQ того же CPU вис в нём навсегда (полигон: все 4 CPU в cmpxchg-спине, дамп HMP); sti остался только у hlt |
| `arch/x86/src/apic.rs` | маска LVT ошибок писалась в ESR (0x280), а не в LVT (0x370); + диагностический `debug_version()` (VERSION живого LAPIC всегда 0x0005xxxx — им и поймали баг); one-shot TIMER_LVT: `set_deadline`/`calibrate` ставили бит 17 «18:17=01» как one-shot, а по SDM это PERIODIC — автоперевзвод QEMU давал таймер-шторм (159 млн apic_local_deliver, BQL занят вечно, обработчики висли на MMIO под ALARMS-локом) — фиксы: бит 17 = 0 |
| `arch/x86/src/regs.rs` | `ap_normalize_system_registers()`: AP наследовал от 16-битного трамплина CR0=0xE0000011 (CD\|NW=1, без WP/NE/ET/AM) и урезанный CR4 — выравнивается к BSP-набору в ap_init шагом 0; + `disable_interrupts()` (пара к enable) |

Смоук: AP калибруются на настоящих LAPIC (bus≈39МГц), таймер тикает на
всех CPU, IPC try-круг, TLB broadcast с реальной доставкой IPI, fault-kill,
teardown — ядро живо. `cargo test --workspace` 507 ok, 0 warnings.

## Шаг 17 (2026-12-02): п.12 — гейт DEVICE_REGISTER капом видового ECAM-спана

Динамическая регистрация устройств (`DEVICE_REGISTER` 48) была доверенной:
любой процесс мог заявить любой BDF и получить `DeviceKObj` → домен IOMMU.
В PCIe «регистра устройства» как таковой нет: каждая функция адресуется
16-битным Requester ID (BDF), а её конфиг-страница лежит в ECAM-окне по
чистой математике `base + (bus - bus_lo)<<20 | dev<<15 | fn<<12` — значит,
доказательство власти над устройством = владение спаном окна. Отсюда гейт:
`DEVICE_REGISTER(ecam_handle, kind, bdf)`, где ecam_handle — кап видового
ECAM-спана с READ (identity по phys/pages: спан окна один, дробления
FrameRange нет); шина BDF обязана попадать в диапазон шин сегмента MCFG.
Seed-путь (per-BDF DeviceKObj из BootResourceTable) гейт не проходит —
капы чеканит ядро.

Проблема транспорта: диапазон шин сегмента жил только в загрузчике
(`Parsed.ecam_bus_lo/hi`, MCFG) — BootInfo и ResDesc его не несли, ядро
знало лишь спан (phys/len видовой записи BADGE_ECAM). Решение — упаковка
`bus_lo/bus_hi` в биты 48..64 `flags` видовой записи BADGE_ECAM (расширение
внутри формата v3, без bump протокола; права/cache в младших битах не
задеты).

| Файл | Изменение |
| --- | --- |
| `impl/system_impl/src/dma.rs` | `EcamWindow { base, pages, bus_lo, bus_hi }` + `DmaState::ecam: Option<EcamWindow>`; `device_register` — гейт: резолв `FrameRangeKObj` (READ) → identity спана (`DEVICE_NOT_ECAM` 905) → шина в сегменте (`DEVICE_BAD_ID`) → регистрация как прежде; без окна — `DEVICE_NO_ECAM` 904; тесты: identity (кадр из пула ≠ спан), WRITE-ref без READ → `CAP_RIGHTS_MISMATCH`, без окна, сегмент [8..10] fail-closed, прочие обновлены под новый ABI |
| `impl/system_impl/src/abi.rs` | сигнатура `DEVICE_REGISTER(ecam_handle, kind, bdf)` |
| `impl/system_impl/src/syserr.rs` | копии кодов 904/905 для тестов (рядом с существующими 900–903) |
| `impl/system_types/src/boot.rs` | `ResDesc::ecam_bus_range()` (биты 48..64, None для не-ECAM) + тест: не задевает cache/rights, старый загрузчик без бит = [0,0] |
| `impl/kernel/src/dma.rs` | `init(+ecam)` — окно прокидывается в `DmaState::new` обеих веток (VT-d/AMD-Vi) |
| `impl/kernel/src/boot.rs` | `ecam_window(bi)` из видовой записи BADGE_ECAM (до `dma::init` — он раньше seed); boot-лог `ecam окно: base=… шин=[lo..hi]` |
| `bootloader/core/pipeline.zig` | видовая запись ECAM: bus_lo/bus_hi в битах 48..64 flags + тест buildSpecies (сегмент [0x10..0x1F], права/cache не задеты) |
| `bootloader/core/bootinfo.zig` | док: `ECAM_BUS_SHIFT` — видовые данные BADGE_ECAM в flags |

Смоук (q35/OVMF, TCG): без IOMMU — `ecam окно: base=0xe0000000 шин=[0..0]`,
seed-путь цел (res_caps=24), полный цикл до fault-kill; с `-device
intel-iommu` — VT-d поднялся, окно дошло до DmaState, DMA_ATTACH/MAP/ADDRESS/
UNMAP (49–52) синтетического init прошли на реальном VT-d (rax=0 / хендл
мапы / iova / 0), res_caps=25 (+DMAR-спан таблиц). `cargo test --workspace`
512 ok (+5), `zig build test` ok.

## Шаг 18 (2026-12-02): C-API libuserspace — заголовок nomad.h

C-зеркало ABI поверх того же контракта (третья дисциплина зеркал: ядро ↔
Rust-обёртка ↔ C-заголовок). Header-only (как libsel4 у seL4): сырые
сисколл-стабы — inline asm (`syscall`, rax=номер, rdi/rsi/rdx/r10/r8/r9,
clobber rcx/r11/memory), типизированные обёртки групп, ResDesc v3,
константы/коды. Rust-staticlib для C сознательно не используется: у no_std
крейта нет panic-handler'а для чужого линка, а ABI и так C-родный.

Попутная находка: `dma.rs` Rust-обёртки всё ещё несла старую сигнатуру
`device_register(bdf)` — после п.12 разошлась с ядром (ядро ждёт
`(ecam, kind, bdf)`). Синхронизирована; DMA-полоса кодов 900..=916 + кадры
604/пулы 700-703/пространства 800-801 долиты в оба зеркала (ядро-only
осталась ровно IPC/Channel-полоса — домен отдельного крейта nipc).

| Файл | Изменение |
| --- | --- |
| `userspace/libuserspace/include/nomad.h` | НОВЫЙ: `nomad_syscall0..6` (inline asm), обёртки всех групп (cap/boot/sleep/irq/mem/dma/time/task), `nomad_resdesc_t` (+ `_Static_assert` раскладки 48 байт), хелперы `nomad_bdf`/`nomad_devid`/`nomad_resdesc_ecam_buses` (биты 48..64 flags, п.12), хендлы `type<<48|index`, права, коды ошибок; freestanding-безопасен (только stdint/stdbool/stddef) |
| `userspace/libuserspace/tests/nomad_h_test.c` | НОВЫЙ: самотест — freestanding-компиляция (сигнатурные якоря всех функций, раскладка) + хост-прогон чистых хелперов (BDF/devid, коды, ResDesc-декодеры, ECAM-диапазон шин); сисколлы не исполняются |
| `userspace/libuserspace/src/dma.rs` | `device_register(ecam, kind, bdf)` — синхронизация с п.12 (была `bdf`) |
| `userspace/libuserspace/src/abi.rs` | коды: DMA 900..=916 (+ 904/905), FRAME_IMMORTAL 604, POOL 700..=703, SPACE 800..=801 |
| `userspace/libuserspace/src/lib.rs` | док: C-зеркало и почему не staticlib |
| `scripts/libuserspace_c_test.sh`, `scripts/check_c_mirror.py` | раннер самотеста (zig cc: freestanding + hosted) и сверка зеркал (ядро ↔ nomad.h: одноимённые SYS/коды обязаны совпадать) |

Проверки: `zig cc` freestanding `-Wall -Wextra -Werror` ok; hosted-прогон
чистых хелперов ok; сверка зеркал 21 номер + 59 кодов ok (ядро-only —
ровно IPC-полоса); `cargo test` userspace 13 ok, ядро 512 ok.

## Шаг 19 (2026-12-02): task-группа — спавн задач из юзерспейса (TCB + планировочный контекст + привязка TLS)

> ПЕРЕРАБОТАН шагом 20 (того же дня): семантика «TCB+контекст одним
> вызовом» заменена раздельными TCB/контекст по решению пользователя
> (программа с потоками: общая память, контексты с общим TCB);
> номер полосы и капы — см. шаг 20. Ниже — исходное описание шага 19.

Разрыв, который закрывает шаг: в ABI не было НИ ОДНОГО пути создать задачу
из пользовательского пространства — единственную задачу процесса заводил
boot (модуль 0), многопоточность юзерспейса была недостижима. Три
сисколла (8/9/10, полоса 8–15 была свободна) строят полный поток жизни:

1. `TASK_CREATE(as, kind, entry, user_stack, prio) -> task_handle`:
   полномочие — AS-кап с правом `MAP` (владелец/посредник решает, чьи
   задачи заводить); arch-шов `TaskSpawnOps` выделяет kernel-стек и
   XSAVE-кадр, реестр получает запись (TCB, `Init`, home = ядро
   вызывателя), клей собирает стартовый кадр; счётчик задач владельца
   (п.7) инкрементится; кап `TaskKObj` — вызывающему (object_id =
   упакованный TaskId: смерть задачи гасит хендл версией слота).
   Полный откат каждой фазы (ресурсы/реестр/счётчик) при отказах.
2. `TASK_TLS(task, kind, tls_va)` (право WRITE): «привязка vmap» —
   трансляцией сверяется, что адрес жив в AS владельца задачи (MEM_MAP
   остаётся единственной точкой отображений); установка регистров —
   база сегмента FS (x86-64) в кадр задачи (`TaskFrame::set_tls`,
   MSR пишут trampoline/эпилоги на каждом входе в юзер) + поле TCB.
   Три фазы без вложенных локов; повторная сверка Init атомарна с
   записью (гонка с параллельным START закрывается отказом).
3. `TASK_START(task, kind)` (право SCHED): `Init → Ready` через
   `enqueue_wake` (легализация под локом реестра + очередь ядра);
   старт с чужого ядра — честный `REG_NOT_OWNER`.

Смерть задач — существующие пути (TASK_EXIT/фолт-контракт): kill
возвращает kernel-стек пейджеру и XSAVE-кадр пулу — симметрично
аллокациям шва. Ошибка `TASK_NOT_INIT` (код 8, полоса SysError).

| Файл | Изменение |
| --- | --- |
| `impl/system_impl/src/task.rs` | НОВЫЙ: группа + шов `TaskSpawnOps<A>`/`TaskSpawnResources`, упаковка TaskId↔object_id, 13 тестов (права MAP/SCHED/WRITE, Init-контракт, откаты OOM/квоты, версия мёртвого слота) |
| `impl/system_impl/src/dispatch.rs` | поле `spawn` + `with_spawn`, маршрутизация 8/9/10 (START — с очередью, как wake-пути) |
| `impl/system_impl/src/abi.rs` | `SYS_TASK_CREATE=8` / `SYS_TASK_START=9` / `SYS_TASK_TLS=10` + контракт аргументов; тест номеров расширен |
| `impl/system_impl/src/syserr.rs` | `TaskError::NotInit` → код 8 (`TASK_NOT_INIT`); тест-полоса all_codes +47 |
| `impl/system_impl/src/mock.rs` | MockCtx наблюдаем (entry/rsp/tls), клей `MockSpawn` per-окружение (параллельные тесты), шов в `TestEnv::syscall` |
| `impl/system_impl/Cargo.toml`, `Cargo.lock` | + slotmap (упаковка TaskId) |
| `impl/system_types/src/traits/arch.rs` | `TaskFrame::set_tls` (default no-op: арх без TLS-регистра не ломается) |
| `arch/x86/src/context.rs` | реализация: fs_base кадра; тест (перезапись базы до старта, кадр не разрушен) |
| `arch/x86/src/syscall.rs` | **fix**: sysret-эпилог теперь восстанавливает fs_base из кадра (wrmsr, как iretq-эпилог/trampoline) — раньше базу wrmsr'ом не возвращали (мир одной задачи на процесс), и возобновлённая после блокировки задача получила бы ЧУЖОЙ TLS; порядок wrmsr -> mov регистров (скретч rax/rdx/rcx до юзерских значений) |
| `impl/kernel/src/spawn.rs` | НОВЫЙ: шов x86-64 — стек 16К из пейджера ядра, XSAVE-кадр из USER_FRAMES (бюджет+scrub симметричны kill), `setup_entry`+`set_kernel_stack`+`set_fpu_area`; откат free |
| `impl/kernel/src/dispatcher.rs` | `with_spawn(&crate::spawn::GLUE)` в ядро-точке сисколла |
| `impl/kernel/src/kill.rs` | `KSTACK_FRAMES` → `pub(crate)` (сверка констант со швом) |
| `userspace/libuserspace/src/{abi,task}.rs` | зеркало: номера 8/9/10, код 8, обёртки `task_create`/`task_tls`/`task_start` |
| `userspace/libuserspace/include/nomad.h` | C-зеркало: NOMAD_SYS_TASK_*, NOMAD_E_TASK_NOT_INIT, обёртки nomad_task_* |
| `userspace/libuserspace/tests/nomad_h_test.c` | сигнатурные якоря трёх обёрток |

Границы (честно): TASK_START только на home-ядре задачи (очередь у точки
входа одна — межъядерный START через IPI-запрос, как в kill, отдельным
шагом); приоритет после создания не меняется (право SCHED на капе уже
есть — сеттер приоритета в планах); cap мёртвой задачи не гасится
глобальным sweep'ом (хендл гасится версией реестра — seL4-стиль без
CDT). Смоук полосы: `cargo test -p system_impl` (task-группа) на host.

## Шаг 20 (2026-12-02): переработка task-группы — TCB и планировочный контекст РАЗДЕЛЬНЫ + сисколл настройки регистров

Решение пользователя: семантика шага 19 («TASK_CREATE собирает TCB и
контекст одним вызовом») неверна — нужна модель «программа с потоками»:
TCB (программа) и планировочные контексты (потоки) раздельны, у них
общая память, но контексты с общим TCB несут собственные регистры, стеки
юзера и TLS. Плюс отдельный сисколл настройки регистров: ядро ELF не
парсит — вход/стек/аргументы сообщает загрузчик юзерспейса.

Пять сисколлов полосы 8..=12 (полоса 8–15 свободна; номера 8–10 шага 19
переизданы, START/TLS переехали на 12/11 — группа не покидала дерево):

1. `TASK_CREATE(as_handle, as_kind) -> tcb_handle` (право `MAP`):
   TCB — ЗАПИСЬ-КОНТЕЙНЕР (таблица `TcbTable`, как SPACES: монотонные
   индексы, никогда не перевыдаются — уцелевший кап не означит чужую
   программу). Ни kernel-стека, ни кадра, ни состояния планировщика,
   ни счётчика задач: контейнер не исполняется. Кап `TcbKObj`
   (READ|WRITE|TRANSFER, OBJID 10 в конец реестра типов) — вызывающему:
   WRITE = полномочие заводить контексты, SCHED сознательно нет — старт
   это право капа самого контекста.
2. `TASK_CTX_CREATE(tcb_handle, tcb_kind, prio) -> ctx_handle` (право
   `WRITE` на TCB-капе): планировочный контекст (поток) — ЗАПИСЬ РЕЕСТРА
   задач (Init, home = ядро вызывателя) с kernel-стеком и XSAVE-кадром
   arch-шва; владелец НАСЛЕДУЕТСЯ от TCB (общая память = vm владельца);
   счётчик задач владельца + 1 (п.7, kill-путь не менялся); кап
   `TaskKObj` — вызывающему. Регистров НЕТ: `user_stack` записи — 0
   (маркер «не настроены»), шов собирает кадр с нулевым входом
   (трамплин/rflags/kernel-стек/XSAVE на месте). Контекстов под одним
   TCB — сколько позволят реестр/квоты: тест «два контекста одного TCB»
   фиксирует общий owner + разные стеки.
3. `TASK_CTX_REGS(ctx_handle, ctx_kind, entry, user_stack, arg0, arg1)`
   (право `WRITE`): настройка РЕГИСТРОВ контекста — ядро не парсит ELF.
   entry/стек/два аргумента ABI (x86-64: rdi/rsi — функция+данные потока
   либо argc/argv) пишутся в кадр (`TaskFrame::set_user_regs`, atomic с
   Init-сверкой под локом реестра) + маркер user_stack. Валидация до
   записи: entry != 0 и выровнен на 16 (контракт трамплина),
   user_stack != 0. После старта — `TASK_NOT_INIT` (смена входа под
   исполняющимся контекстом — гонка).
4. `TASK_TLS(ctx, kind, tls_va)` (право `WRITE`, №11): без изменений по
   сути — «привязка vmap» трансляцией в AS владельца + база FS в кадр
   контекста и поле TCB; три фазы без вложенных локов, Init-only.
5. `TASK_START(ctx, kind)` (право `SCHED`, №12): Init → Ready (как в
   шаге 19) + НОВЫЙ гейт: без настроенных регистров — `TASK_NO_REGS`
   (иначе первый dispatch ушёл бы в юзер по rip=0).

Смерть TCB — `CAP_DESTROY_OWNED` над `TcbKObj` (`tcb_release` в
task-группе, ветка как у FrameRange→mem): снятие владения гасит запись
(`HasReferences` гасится раньше самим remove_owned_capability);
созданные контексты НЕ убиваются — их исполнение живёт реестром задач.
CAP_REVOKE над TcbKObj тоже гасит запись (фаза 3 ревокации). Ошибки:
`TASK_NO_REGS=9`, `TASK_NO_TCB=10`, `TASK_TCB_EXHAUSTED=11` (полоса
SysError), `SysError::Tcb(TcbError)`.

Обратная совместимость нигде не нужна: группа не покидала дерево,
зеркала userspace синхронизированы той же правкой.

| Файл | Изменение |
| --- | --- |
| `impl/system_types/src/tcb.rs` | НОВЫЙ: `TcbTable`/`TcbRecord`/`TcbError` — как aspace.rs (монотонные индексы, CWE-672), 5 тестов |
| `impl/system_types/src/kobject.rs` | `TcbKObj` в конец реестра (OBJID 10, count 11), права READ\|WRITE\|TRANSFER, Referenceable; тесты индексов/прав |
| `impl/system_types/src/traits/arch.rs` | `TaskFrame::set_user_regs` (default no-op) — регистры контекста от загрузчика |
| `impl/system_impl/src/abi.rs` | номера 8..=12 + контракты аргументов; тест номеров расширен |
| `impl/system_impl/src/syserr.rs` | `TaskError::NoRegs`, `SysError::Tcb(TcbError)`, коды 9/10/11; all_codes 49 |
| `impl/system_impl/src/dispatch.rs` | поле `tcbs` + `with_tcbs`; маршрутизация 8..=12 |
| `impl/system_impl/src/task.rs` | ПЕРЕПИСАНА группа: task_create (TCB) / task_ctx_create (контекст+откат) / task_ctx_regs / task_start (гейт NoRegs) / task_tls / tcb_release; шов `TaskSpawnOps` → `alloc_context_resources`/`setup_context_frame` (кадр БЕЗ регистров); 28 тестов (раздельность, общность TCB, откаты, права, смерть якоря) |
| `impl/system_impl/src/cap.rs` | `TcbKObj` во всех пяти `by_cap_type!`-списках; ветка destroy_owned → `tcb_release`; фаза 3 revoke гасит запись TCB |
| `impl/system_impl/src/mock.rs` | `TestEnv.tcbs` + with_tcbs; `MockCtx::set_user_regs` (entry/rsp/arg0/arg1); `MockSpawn::setup_context_frame` (кадр без регистров); `spawn_running` инкрементит счётчик задач (контракт п.7 — мок не занижал); `Ctx.as_obj` |
| `arch/x86/src/context.rs` | `set_user_regs`: user_rip/rsp/rdi/rsi (rflags/fs_base/callee не тронуты); тест «кадр без входа → настройка → перезапись» |
| `impl/kernel/src/spawn.rs` | шов переработан: `setup_context_frame` = setup_entry(0,0,0) + стеки/XSAVE (boot-порядок); fix u8→usize у frame_order (не компилировалось) |
| `impl/kernel/src/boot.rs` | `TCBS: Once<TcbTable>` (1024) + call_once в цепочке таблиц |
| `impl/kernel/src/dispatcher.rs` | `with_tcbs(TCBS.get())` в ядро-точке сисколла |
| `userspace/libuserspace/src/{abi,task}.rs` | зеркало: номера 8..=12, коды 9/10/11, обёртки `task_create`/`task_ctx_create`/`task_ctx_regs`/`task_tls`/`task_start` |
| `userspace/libuserspace/include/nomad.h` | C-зеркало: NOMAD_SYS_TASK_* 8..=12, NOMAD_E_TASK_NO_REGS/NO_TCB/TCB_EXHAUSTED, NOMAD_KOBJ_TCB, обёртки nomad_task_* (ctx_regs — syscall6) |
| `userspace/libuserspace/tests/nomad_h_test.c` | якоря пяти обёрток + проверки кодов 9/10 |

Смоук: `cargo test -p system_types -p system_impl -p task_manager -p
arch_x86` (110+128+65+32 ok), `cargo check -p nomad-kernel` (fix
u8/usize из шага 19), `cargo test -p libuserspace` 13 ok, gcc
-DNOMAD_HEADER_CHECK + hosted-прогон nomad_h_test.c ok.

Границы (честно): как в шаге 19 — START только на home-ядре (межъядерный
через IPI — отдельный шаг), приоритет после создания не меняется; НОВАЯ:
записи TCB не снимаются смертью процесса-владельца (kill-каскад до
таблицы не поднимался — известный пробел, как слоты SyncKObj; сборка
смерти владельца отдельным шагом), упор: устаревший TCB-хендл гасится
TASK_NO_TCB, подмены нет. Регистры ограничены entry/rsp/rdi/rsi: полный
GPR-набор (в т.ч. rflags и callee) сознательно не обнажён — rip=0
невозможен, остальное нулевое по ABI; расширение — отдельным шагом при
реальной потребности (варианты аргументов есть).

## Шаг 21 (2026-12-02): AS_CREATE — завод нового процесса (пустого AS) из юзерспейса; конвейер загрузки кода

Проблема шага 20: задача/контекст можно создать только в СУЩЕСТВУЮЩЕМ
процессе (AS-кап обязателен для MEM_MAP и TASK_CREATE), а заводить
процессы мог только boot — `ProcessTable::create` +
`AddressSpaceTable::register` жили в boot-цепочке. Юзерспейс-загрузчик
упирался в стену: нет нового процесса → нет AS-капа → некуда мапить код
и некому заводить TCB. `Arch::new_vm`/`X86Vm::empty` (механика пустого
AS) существовали с самого начала — комментарии прямо обещали
«sys-process.retype из юзерспейса», но сисколла не было, а OOM-путь
`empty()` паниковал.

Решение — сисколл `AS_CREATE() -> as_handle` (номер 36, MEM-полоса):
пустое AS арх-клея → запись ProcessTable → запись AddressSpaceTable
(владелец — НОВЫЙ процесс) → владельческий кап AddressSpaceKObj
ВЫЗЫВАЮЩЕМУ (загрузчику). Полный конвейер загрузки исполняемого кода
теперь выглядит так:

1. `AS_CREATE` — новый процесс, его AS-кап у загрузчика;
2. `MEM_ALLOC` — диапазон кадров («vmap», память кода);
3. `MEM_MAP` диапазона в СВОЁ AS с READ|WRITE — окно загрузки
   (W^X действует на ОДНО отображение — это документированное
   ограничение `for_rights`, remap-flip и W-тут/X-там разрешены);
4. `MEM_MAP` того же диапазона в НОВОЕ AS с READ|EXEC — код программы;
5. запись кода обычными stores через окно; при желании `MEM_UNMAP` окна;
6. стек/TLS теми же MEM_ALLOC+MEM_MAP в новое AS;
7. `TASK_CREATE` → `TASK_CTX_CREATE` → `TASK_CTX_REGS` → `TASK_TLS` →
   `TASK_START` (шаг 20 без изменений).

Отказы с полным откатом: `MAP_OUT_OF_MEMORY` (кадр под корень таблиц),
`PROC_EXHAUSTED`, `SPACE_EXHAUSTED`, `CAP_LIMIT` (квота кап-таблиц
вызывающего). Порядок шагов «ресурсы до реестров», порядок локов:
директория процессов → слот реестра AS → ячейка вызывающего (вложений
нет).

Асимметрия владения и смерть: кап AS живёт у ЗАГРУЗЧИКА, запись
реестра — у нового процесса. Kill-путь последней задачи нового
процесса доработан: записи SPACES снимаются не только за owned-капами
умирающего, но и ПО ВЛАДЕЛЬЦУ ЗАПИСИ (`AddressSpaceTable::
release_owned_by` — новый метод; дублей нет: `release` за owned-капами
уже опустошил их слоты), затем те же oid идут в `forget_space` и
REF-sweep. Держатель (загрузчик) теряет REF-капы гашением, свой
owned-кап — инертный хендл (owner_of → None → BAD_CAP_HANDLE) —
семантика отзыва, seL4-стиль.

| Файл | Изменение |
| --- | --- |
| `impl/system_types/src/traits/arch.rs` | `Arch::try_new_vm` — fallible-вариант `new_vm` (default — «механика недоступна», OOM вместо паники для сисколл-слоя) |
| `impl/system_types/src/aspace.rs` | `release_owned_by(pid) -> Vec<object_id>` — снятие записей по владельцу для kill-каскада; тест избирательности |
| `arch/x86/src/vm/mod.rs` | `X86Vm::try_empty()` — empty() делегирует с expect; тесты: OOM-отказ вместо паники, юзер-половина чиста + верхняя = kernel-root, teardown = 1 кадр |
| `arch/x86/src/lib.rs` | `impl Arch::try_new_vm for X86_64` |
| `impl/system_impl/src/abi.rs` | `SYS_AS_CREATE = 36` + контракт конвейера в доке; тест уникальности номеров расширен |
| `impl/system_impl/src/mem.rs` | обработчик `as_create` (4 шага, полный откат); 5 тестов: регистрация+кап, ПОЛНЫЙ конвейер загрузчика до TASK_START (код RX в новом AS, окно RW снято, TCB/контекст/счётчик задач нового процесса), откаты по квоте капов/процессам/AS-записям с пробой слотов |
| `impl/system_impl/src/dispatch.rs` | маршрутизация SYS_AS_CREATE |
| `impl/system_impl/src/mock.rs` | `MockArch::try_new_vm` (detached-VM — тесты конвейера видят MEM_MAP нового процесса через его состояние) |
| `impl/kernel/src/kill.rs` | смерть процесса: записи AS снимаются и ПО ВЛАДЕЛЬЦУ (release_owned_by), список dead_as гонится через forget_space + REF-sweep как единый |
| `userspace/libuserspace/src/abi.rs` | зеркало SYS_AS_CREATE = 36 |
| `userspace/libuserspace/src/mem.rs` | обёртка `as_create()` + док-конвейер загрузки; доки task.rs ссылаются на начало |
| `userspace/libuserspace/include/nomad.h` | NOMAD_SYS_AS_CREATE 36 + `nomad_as_create()` |
| `userspace/libuserspace/tests/nomad_h_test.c` | якорь nomad_as_create + код -800 (SPACE_EXHAUSTED) |

Смоук: `cargo test --workspace` — 555 ok / 0 failed (было 507:
+5 system_impl, +1 system_types, +2 arch_x86 — база окружения та же),
`cargo check -p nomad-kernel` — чисто, `cargo check --workspace` в
userspace (libuserspace + init) — чисто, `cargo test -p libuserspace` —
13 ok, gcc host-прогон nomad_h_test.c — «nomad.h: ok», freestanding
`-DNOMAD_HEADER_CHECK -c` — ок.

Границы (честно): корень таблиц берётся из системного пула кадров
(USER_FRAMES) без квоты — как XSAVE-кадры спавна; лимиты — рамки пула,
`max_procs` и `max_spaces`. Новый процесс стартует с ПУСТЫМИ кап-таблицами
(капы ему передаст п.21 — IPC-transfer, пока есть только TASK_CTX_REGS-
аргументы); вложенный загрузчик (процесс, созданный через AS_CREATE и
сам грузящий программы) не получит AS-кап собственного AS тем же
сисколлом — это осознанная асимметрия «создатель держит управление».
W^X остаётся per-mapping (документировано в for_rights): загрузчик
вправе держать W-окно и X-отображение одних кадров одновременно —
политика «загрузчик честный» на совести загрузчика.

## Шаг 22 (2026-12-03): группы задач + механизм квот — символы TG_QUOTA_*, сисколлы TASK_GROUP_*, иерархический walk-up учёт

Директива пользователя: «механизм квот — символы для ограничения
количества памяти на процесс и количества воркеров на процесс, плюс
что ещё стоит добавить; сисколлы создания/удаления групп задач; какая
семантика подойдёт, опираясь на опыт других ОС, но не забывая, что это
микроядро».

### Семантика (заимствования и адаптация)

Единица учёта — не процесс, а ГРУППА ЗАДАЧ (контейнер процессов);
процессы входят в группу при создании. Сборка из опыта других ОС,
адаптированная под capability-модель этого ядра (план 3.3 «ядро —
нотариус, init — кассир»):

* **Fuchsia Jobs** (job → process → thread): иерархия групп, процесс
  заводится ПОД группой — `AS_CREATE(group, kind)` берёт кап группы с
  правом `WRITE` (ЯВНОЕ полномочие вместо молчаливого наследования
  cgroups-fork: загрузчик с капом подгруппы сервиса кладёт процессы
  именно в неё). Корневую группу заводит только boot (`create(None)`
  без сисколла) — безродительских групп из юзерспейса не существует.
* **cgroups v2** (walk-up): списание поднимается по цепочке группа →
  корень, лимит проверяется на КАЖДОМ уровне, usage узла — потребление
  всего поддерева. Overcommit между сиблингами допустим (лимиты детей
  не резервируются — резервирование seL4-untyped-стиля потребовало бы
  бухгалтерию при set_limit), но родительский лимит жёстко режет
  поддерево. Лимит ниже текущего usage допустим: живое не отнимается,
  отказ получают новые заряды.
* **Windows Job Objects / rlimits**: значения — жёсткие счётчики с
  честным отказом на границе (`TASK_GROUP_QUOTA` с остатком в payload
  ошибки).
* **seL4 / план 3.3**: группа — kernel-объект за капабилити
  `TaskGroupKObj` (OBJID 11; WRITE — дети/лимиты/процессы, READ —
  query, TRANSFER — передача управления; mint REF = наблюдатель);
  kill-группы в ядре НЕТ — смерть задач остаётся у держателей их капов
  (создатель процессов держит их AS/TCB-капы, «revoke-by-destruction»
  уже в руках супервизора). Никакой политики в ядре.

### Символы квот (заряд/возврат — парами)

| Символ | Что считает | Заряд | Возврат |
| --- | --- | --- | --- |
| `TG_QUOTA_MEM` | страницы 4К диапазонов группы | `MEM_ALLOC` (группа владельца капа) | снятие капа диапазона (`DESTROY_OWNED`/`REVOKE`) |
| `TG_QUOTA_WORKERS` | планировочные контексты | `TASK_CTX_CREATE` (группа владельца TCB) | смерть контекста (kill-путь) |
| `TG_QUOTA_TCBS` | записи TCB | `TASK_CREATE` (группа владельца AS) | `tcb_release` (DESTROY_OWNED + REVOKE) |
| `TG_QUOTA_PROCS` | процессы-члены | `AS_CREATE` (группа-аргумент) | смерть последней задачи (kill-путь) |
| `TG_QUOTA_CHANNELS` | записи реестра каналов | `IPC_CHANNEL_CREATE` | `CAP_REVOKE` над капом канала (graceful-close запись НЕ снимает — квота отражает реальность) |
| `TG_QUOTA_GROUPS` | дочерние группы | `TASK_GROUP_CREATE` (внутри таблицы, walk-up) | `TASK_GROUP_DESTROY` |
| `TG_QUOTA_CAPS` | — (параметр, не счётчик) | `AS_CREATE` применяет к кап-таблицам нового процесса (реализация плана 3.6.2 в групповой обвязке) | — |

Правило зарядки: заряд ДО создания ресурса (deny на границе, без
следов), полный откат последующих фаз; возврат молчалив (паттерн
`PoolTable::refund`). Квота удерживается ровно пока ресурс реально
жив: известные пробелы освобождения (TCB/каналы у мёртвого владельца,
кадры owned-капов при смерти владельца) держат заряд — это честно.

### Сисколлы (полоса 28..=31) и ошибки (12..=16)

`TASK_GROUP_CREATE(parent, kind)` / `DESTROY(g, kind)` (строгая
пустота — `TASK_GROUP_NOT_EMPTY`; отказ возвращает кап на место undo-
`take`'ом), `LIMIT(g, kind, quota_kind, value)` (нулевая `CAPS` —
`BAD_ARGUMENT`), `QUERY(g, kind, quota_kind)` → `(rax=limit,
rdx=usage)` — второй результат-регистр, как бейдж `IPC_RECV`.
`CAP_DESTROY_OWNED`/`CAP_REVOKE` над капом группы сходятся в один
внутренний `group_release` — расхождения semantics исключены.
Ошибки: 12 `NOT_EMPTY`, 13 `NO_SUCH`, 14 `EXHAUSTED`, 15 `QUOTA`,
16 `BAD_QUOTA` (диагностика «символов»).

### Walk-up инварианты

Списание берёт локи цепочки «лист → корень» (канонический порядок —
дедлок-фри, покрыт гонкой в тестах), проверяет лимиты на всей цепочке
ДО инкремента (отказ не трогает счётчики). `release` отказывает при
живых членах/детях, поэтому пока жив хоть один член, не разрушается ни
его группа, ни один предок — заряд всегда идёт по живой цепочке.
Групповые локи НИКОГДА не берутся под ячейкой процесса; серий-лок
деривации → слоты групп (ревокация кадра/канала) обратного пути не
имеет.

| Файл | Изменение |
| --- | --- |
| `impl/system_types/src/task_group.rs` | НОВЫЙ: `TaskGroupTable`/`TaskGroupRecord`/`TaskGroupError` + символы `TG_QUOTA_*` (walk-up charge/refund, лимиты на цепочке, строгий release, монотонные индексы), 10 тестов |
| `impl/system_types/src/kobject.rs` | `TaskGroupKObj` в конец реестра (OBJID 11, count 12), Referenceable, TypeRights READ\|WRITE\|TRANSFER; тесты индексов/прав |
| `impl/system_types/src/task.rs` | `Process.group: Option<usize>` + `with_vm_and_group`/`with_vm_group_quota`/`group()`/`cap_quota()` + `restore_owned_capability` (undo `take`, для group_release) |
| `impl/system_types/src/lib.rs` | `pub mod task_group` |
| `impl/system_impl/src/task_group.rs` | НОВЫЙ: сисколлы CREATE/DESTROY/LIMIT/QUERY + `group_release` (общий внутренний путь) + `group_charge_of_proc`/`group_refund_of_proc`/`group_caps_quota`; таблица пар заряд/возврат в доке; 12 тестов (строгий destroy, лимиты всех видов c полными откатами, walk-up от корня, close≠revoke каналов, наследование CAPS, гонки) |
| `impl/system_impl/src/abi.rs` | `SYS_TASK_GROUP_CREATE=28` / `DESTROY=29` / `LIMIT=30` / `QUERY=31` + контракт полосы в доке |
| `impl/system_impl/src/syserr.rs` | `SysError::TaskGroup` + коды 12..=16 + `TaskGroupError`-обёртка; all_codes 54 |
| `impl/system_impl/src/dispatch.rs` | поле `groups` + `with_groups(Option<&TaskGroupTable>)`; маршрутизация 28..=31 (QUERY — ValueWithAux) |
| `impl/system_impl/src/mem.rs` | `AS_CREATE(group, kind)` — группа-аргумент (право WRITE), заряд PROCS + наследование CAPS кап-таблицами нового процесса, полный откат; `MEM_ALLOC` — заряд MEM страниц группе вызывающего; `mem_release_frame` — возврат MEM |
| `impl/system_impl/src/task.rs` | `TASK_CREATE` — заряд TCBS; `TASK_CTX_CREATE` — заряд WORKERS (откаты всех фаз возвращают); `tcb_release` — возврат TCBS группе владельца |
| `impl/system_impl/src/ipc.rs` | `IPC_CHANNEL_CREATE` — заряд CHANNELS (откаты возвращают) |
| `impl/system_impl/src/cap.rs` | `TaskGroupKObj` во всех пяти `by_cap_type!`-списках; `CAP_DESTROY_OWNED` → `group_release`; ревокация кадра — возврат MEM группе, ревокация группы — гашение записи |
| `impl/system_impl/src/mock.rs` | `TestEnv.groups` + root-группа (create(None), как boot) + `root_group`; `setup()` — вызывающий ЧЛЕН root (заряд PROCS, как init в проде), `Ctx.group` — root-кап; `syscall()` подключает `with_groups` |
| `impl/kernel/src/boot.rs` | `TASK_GROUPS: Once<TaskGroupTable>` (256) + корневая группа до init; init — член root (`with_vm_and_group` + заряд PROCS); root-кап init'у (владелец чеканки, как сид-капы) |
| `impl/kernel/src/dispatcher.rs` | `with_groups(TASK_GROUPS.get())` в ядро-точке сисколла |
| `impl/kernel/src/kill.rs` | смерть контекста — возврат WORKERS (каждый kill_task, вне локов ячейки); смерть последней задачи — возврат PROCS по полю группы умершего |
| `userspace/libuserspace/src/abi.rs` | зеркало: номера 28..=31, коды 12..=16, символы `TG_QUOTA_*` |
| `userspace/libuserspace/src/task_group.rs` | НОВЫЙ: обёртки `task_group_create/destroy/limit/query` (`TaskGroupQuota` limit+usage) |
| `userspace/libuserspace/src/syscall.rs` | `syscall3_aux` — rdx-результат (QUERY usage, как бейдж IPC_RECV) |
| `userspace/libuserspace/src/mem.rs` | `as_create(group, kind)` — синхронизация с шагом 22 |
| `userspace/libuserspace/src/lib.rs` | `pub mod task_group` |
| `userspace/libuserspace/include/nomad.h` | C-зеркало: NOMAD_SYS_TASK_GROUP_*, NOMAD_E_TASK_GROUP_*, NOMAD_TG_QUOTA_* + обёртки nomad_task_group_* (query — rdx через out-параметр); ФИКС: теги NOMAD_KOBJ_* выровнены с реестром ядра (устаревший MSG_POOL держал +1-сдвиг — декодирование реальных хендлов было сломано) |
| `userspace/libuserspace/tests/nomad_h_test.c` | якоря четырёх обёрток + as_create(группа); коды 12..=16, символы квот (уникальность/пределы), KOBJ-кодировки после фикса |
| `scripts/check_c_mirror.py`, `scripts/libuserspace_c_test.sh` | восстановлены по заявлению шага 18 (в дереве отсутствовали): сверка SYS/кодов/квот/KOBJ ядро ↔ Rust ↔ C (ядро-only — ровно IPC-полоса) и раннер самотеста (gcc freestanding + hosted) |

Смоук: `cargo test --workspace` — 577 ok / 0 failed (было 555: +11
system_types, +17 system_impl, тесты шага 21 конвейера адаптированы под
группу-аргумент и проходят), `cargo check --workspace` — 0
предупреждений; libuserspace 13 ok; gcc hosted + freestanding
`-DNOMAD_HEADER_CHECK -Wall -Wextra -Werror` — ok; `check_c_mirror.py`:
31 SYS + 72 кода + 9 квот + 12 KOBJ синхронны. QEMU-полигона в песочнице
нет (как в шагах 19–21) — смоук-прогон на полигоне остаётся за
следующим шагом.

Границы (честно): миграции процессов между группами нет
(`Process::group` иммутабелен — пересписание живых зарядов отдельным
шагом при потребности); CPU-квоты (вес/throttle) не заведены — в этом
ядре планировщик carbon уже несёт собственные веса/бюджеты, групповой
CPU-контроль требует интеграции с advisor'ом (осознанно позже);
события-уведомления о достижении лимита (OOM-нотификатор cgroups) —
тоже позже (политика наблюдения — юзерспейс: QUERY уже даёт usage).
Возвраты при смерти покрыты юнит-уровнем таблицы и код-путями kill.rs;
полигонный смоук жизненного цикла — следующий шаг.

## Шаг 23 (2026-12-03): URPC — донат воркера, upcall-точки, CAP_MINT_INTO; квота займов

Директива пользователя: «давай переработаем ipc — по идеям из документа»
(документ — Bershad, Anderson, Lazowska, Levy. User-Level Interprocess
Communication for Shared Memory Multiprocessors. ACM TOCS 9(2), 1991,
URPC). Пересборка идей статьи на capability-модели ядра.

### Семантика (что взято из статьи, как легло на микроядро)

* **Данные — мимо ядра** (§3.2: копирование ядром «не нужно и не
  достаточно»): кольцо сообщений живёт в кадре, попарно расшаренном
  `MEM_MAP`-ом через AS-капы («право посредника положить общее кольцо
  URPC в адресное пространство клиента» — уже было в ABI `MEM_MAP`).
  Слоты in-out: обработчик пишет ответ в тот же слот.
* **Ядро — только реаллокация исполнителя** (Processor.Donate, §3.1.2):
  `WORKER_DONATE` мигрирует ТЕКУЩИЙ воркер в процесс-приёмник с правом
  DONATE на его AS-капе; воркер входит в ЗАРАНЕЕ зарегистрированную
  приёмником точку (`UPCALL_REGISTER`, rdi = бейдж донат-капа — различение
  каналов, rsi = донор — идентификация передаётся ядром, как в статье).
  `WORKER_RETURN(status)` возвращает воркер ровно к точке доната
  (rax = status). Пока воркер в приёмнике, его сисколлы резолвят
  кап-таблицы ПРИЁМНИКА (эффективный процесс — изоляция: обработчик не
  может потратить авторитеты донора), а kill/квоты остаются за
  владельцем-донором.
* **Займы, не переезды** (наш ответ «voluntary return cannot be
  guaranteed» §3.1.3): принятый воркер НЕ списывается из WORKERS
  приёмника (воркер остаётся в квоте донора — work-conserving: полный
  лимит воркеров сервера не блокирует помощь клиентам), но ограничен
  отдельной квотой `TG_QUOTA_LOANS` группы приёмника (анти-DoS);
  смерть донат-воркера возвращает все займы (kill-путь). Глубина цепочки
  A→B→C — `MAX_DONATION_DEPTH = 2`.
* **Bootstrap-раздача** (модель CNode-капа seL4, план 4.8):
  `CAP_MINT_INTO(target_as, t_kind, src, s_kind, rights, badge)` —
  чеканка ссылки в таблицу ДРУГОГО процесса; полномочие — AS-кап приёмника
  с правом `CAPS`. Так загрузчик-«кассир» раздаёт донат-эндпоинты и
  кольца ещё не исполняющимся детям; хендл возвращается вызывающему и
  доезжает ребёнку стартовыми аргументами (`TASK_CTX_REGS` arg0/arg1).
* **Никаких спинов** (§3.2.1): занято — `Busy`, никогда не ждать в цикле.

### Права, квота, ошибки

`Rights::DONATE` (1<<12) и `Rights::CAPS` (1<<13) — оба на
`AddressSpaceKObj` (авторитет над «содержимым» процесса, как MAP;
attenuation mint'ом калирует endpoint-доната отдельно от раздачи и
отображения). `TG_QUOTA_LOANS = 7` (KINDS 7→8, все три зеркала). Ошибки:
814 `IPC_NO_UPCALL`, 815 `IPC_NO_DONATION`, 816 `IPC_DONATE_DEPTH`.

### Рантайм libuserspace

Модули `ipc` (полоса SYS_IPC_* пришла в обёртку из домена nipc) и
`urpc` (v1): кадр-заголовок (магия «URPCv001») + кольцо SPSC-слотов
64Б×32; `UrpcClient::call` — публикация слота → donate → чтение ответа
из того же слота; `serve` — регистрация точки + вечная стоянка
собственного воркера (каждый вызов приносит исполнителя с собой — как в
статье: серверу не нужен свой поток на запрос), `entry_loop` —
исчерпывающий дренаж кольца (амортизация одного доната на пачку —
пайплайнинг статьи). FPU-регистры не переживают донат (SysV: XMM
caller-saved) — документировано.

| Файл | Изменение |
| --- | --- |
| `impl/system_types/src/capability.rs` | `Rights::DONATE`/`CAPS` (биты 12/13) |
| `impl/system_types/src/kobject.rs` | `AddressSpaceKObj::RIGHTS` += DONATE\|CAPS |
| `impl/system_types/src/task_group.rs` | `TG_QUOTA_LOANS = 7`, KINDS = 8 |
| `impl/system_types/src/task.rs` | `DonateFrame`/`DonationStack` (стек глубины 2, без кучи) + `Task.donations`/`effective_proc()`; `Process.ipc_entry: Option<IpcEntry>` + set/get; `MAX_DONATION_DEPTH` |
| `impl/system_types/src/traits/arch.rs` | `TaskFrame::save_user_snapshot`/`restore_user_snapshot` (снимок пользовательской половины кадра; XMM — caller-saved, не входят) |
| `arch/x86/src/context.rs` | снапшоты для x86 `Context` (user_*, fs_base, frame_tag; ядровая половина — нет) |
| `impl/system_impl/src/urpc.rs` | НОВЫЙ: `UPCALL_REGISTER`(13), `WORKER_DONATE`(14, шесть фаз с полным откатом: резолв → приёмник → точка → заём → кадр → CR3), `WORKER_RETURN`(15); `resolve_as_cap`; 7 тестов (кадр/бейдж/донор, займ+возврат, отказы, глубина 2, лимит LOANS walk-up, mint_into) |
| `impl/system_impl/src/cap.rs` | `CAP_MINT_INTO`(37) + `mint_into_typed` (grant_reference/grant_from_reference под with_two_processes, серий-лок деривации) |
| `impl/system_impl/src/{abi,syserr,dispatch}.rs` | номера/коды/маршрутизация 13/14/15/37 |
| `impl/system_impl/src/{mock,task}.rs`, `impl/kernel/src/boot.rs`, `impl/task/src/mock.rs` | поле `donations` во всех сборках Task; MockCtx-снапшоты |
| `impl/kernel/src/dispatcher.rs` | преамбула: слот CURRENT и CR3 — по ЭФФЕКТИВНОМУ процессу (`Task::effective_proc`); трасса ipc-полосы 13..=15 |
| `impl/kernel/src/kill.rs` | владелец — из записи задачи (не из слота CURRENT: донат-воркер умирает в чужом AS); возврат займов всех незакрытых ступеней |
| `userspace/libuserspace/src/abi.rs` | зеркала: SYS_IPC_* 22..=27 + 13/14/15 + SYS_CAP_MINT_INTO, коды 810..=816, TG_QUOTA_LOANS/KINDS=8 |
| `userspace/libuserspace/src/ipc.rs` | НОВЫЙ: обёртки ipc_channel_create/send/recv/try_*/close (recv — rdx-бейдж), upcall_register, worker_donate/return |
| `userspace/libuserspace/src/urpc.rs` | НОВЫЙ: рантайм URPC v1 (кадр/слоты/кольцо, call, serve+entry_loop, drain); 3 хост-теста протокола |
| `userspace/libuserspace/src/cap.rs` | Rights::DONATE/CAPS (+ALL_MASK 0x3FFF), `cap_mint_into`; ФИКС: теги `kobj` выровнены с реестром ядра (список нёс изъятый MSG_POOL со сдвигом +1 — реальные хендлы декодировались неверно; ловушка была известна с шага 22, устранена) |
| `userspace/libuserspace/include/nomad.h` | NOMAD_SYS_IPC_* + NOMAD_E_IPC_* + NOMAD_TG_QUOTA_LOANS + обёртки nomad_ipc_*/nomad_worker_*/nomad_cap_mint_into; полоса больше НЕ ядро-only |
| `userspace/libuserspace/tests/nomad_h_test.c` | коды 812..=816, квоты LOANS/KINDS=8 (проверка уникальности символов — 8 видов) |
| `scripts/check_c_mirror.py` | ядро-only-полоса отменена (IPC зеркалится как остальные); зеркала: 41 SYS + 75 кодов + 10 квот + 12 KOBJ |

Смоук песочницы: `check_c_mirror.py` — ok; `libuserspace_c_test.sh`
(gcc freestanding `-DNOMAD_HEADER_CHECK -Wall -Wextra -Werror` + hosted)
— ok. Rust-тесты (`cargo test -p system_impl -p system_types -p
task_manager -p libuserspace`) не прогнаны: песочница без тулчейна —
прогон на полигоне (как смоук QEMU) остаётся за следующим шагом.

Границы (честно): один вызов в полёте на канал (параллельный издатель —
`Busy`, выравнивание — в рантайме вызывателя); один сервер-канал на
процесс (контекст входа — статическая ячейка, `serve` до старта прочих
воркеров); возврат донат-воркера ПРИНУДИТЕЛЬНОГО нет (владелец не может
отозвать зависший заём — кандидат на TaskKObj+SCHED-механику следующего
шага); XMM не переживают донат (ABI caller-saved — документировано);
мультипроцессорный CR3-свитч доната синхронен на текущем ядре (преамбула
подтверждает на каждом выборе задачи); кап-в-сообщении для ЖИВЫХ
процессов — позже (bootstrap через MINT_INTO покрывает конвейер
загрузки).

## Шаг 24 (2026-12-03): супервизия, fault как сообщение, капы-в-сообщении, MEM_PROTECT

Директива пользователя: доработать ядро — сисколы TASK_KILL (SCHED),
TASK_EXIT_BIND, TASK_FAULT_BIND, TASK_FAULT_INFO, TASK_RESUME,
MEM_PROTECT (№35), IPC_SEND/IPC_RECV с хендлом (перенос или копия),
TASK_YIELD, TASK_SET_PRIO, TASK_GROUP_KILL, WORKER_RECALL, CAP_INFO,
IRQ_UNBIND/IRQ_ACK + функционал: точки вытеснения, наследование
приоритета клиент → сервер, bootstrap-канал при создании процесса.

### 1. Смерть/фолт как СОБЫТИЕ (Minix/Genode + Zircon/seL4)

* `TASK_EXIT_BIND(task, kind, target, t_kind, badge)` — право WRITE на
  капе задачи; тип цели выбирает род доставки (как IRQ_BIND): хендл сна
  (SyncKObj, право WAIT у вызывающего) — разбудить бейджем; канал
  (ChannelKObj, право READ) — сообщение со словом смерти. Слово —
  `TASK_DEATH_*` (биты 60/61/62, попарно непересекающиеся) | причина:
  EXIT|статус, KILL, FAULT|вектор. Любой kill-путь (exit/fault/kill)
  доставляет подписку после полного teardown жертвы (ресурсы уже
  разобраны — супервизор видит консистентную картину).
* `TASK_FAULT_BIND(...)` — фолт ВМЕСТО kill: задача Running → Faulted
  (новое состояние: ни в одной очереди, как Init), ПОЛНЫЙ юзерский кадр
  фолт-хука — в запись (стабы пушат все GPR; возобновление точное),
  детали — `fault_addr`(CR2)/`fault_rip` + вектор/errcode в состоянии.
  Обработчик НЕ реентерабелен по построению: остановленная задача
  ничего не исполняет, обработчик работает в своём контексте.
* `TASK_FAULT_INFO(task, kind, buf, len)` — право READ; буфер 4×u64
  (вектор, errcode, rip, адрес); len=0 — размер (двухфазность, как
  BOOT_INFO_QUERY). Сообщение привязки несёт только вектор —
  подробности отдельно.
* `TASK_RESUME(task, kind, action, rip)` — право SCHED; закрывает цикл:
  RESUME_CONTINUE (с rip фолта, кадр полный), RESUME_SET_RIP (новый rip
  — `TaskFrame::set_resume_rip`, новый шов трейта), RESUME_KILL
  (приговор через общий kill-путь). Кросс-ядерно: Faulted→Ready под
  локом реестра; home-ядро получает задачу mailbox+wake-IPI
  (`NotificationTable::handoff_remote` — try_wake не годится: CAS только
  из Blocked).
* Фолт-хук arch (`idt::set_fault_hook`) расширен:
  `fn(vector, errcode, rip, cr2, &FaultFrame)` — #PF читает CR2; полный
  кадр едет в запись. `on_user_fault` (boot) делает cli ПЕРВЫМ делом
  (дальше спин-локи — вложенный таймер-IRQ на занятом локе с IF=0 =
  классический само-дедлок полигона 2026-12-02).

### 2. TASK_KILL / TASK_GROUP_KILL — safe-point модель

Проблема: задачу убивал только её собственный TASK_EXIT или фолт;
супервизору нечем остановить зависший сервис. Кадр и стек жертвы
принадлежат её CPU — трогать из-под чужого ядра нельзя.

* `mark_kill` (общий для TASK_KILL/GROUP_KILL/RESUME-KILL): под локом
  реестра — `kill_pending` + слово смерти; НЕ-исполняющаяся жертва
  (Init/Ready/Blocked/Faulted) → kill-очередь (`system_impl::kill_flow`,
  по образцу exit_flow; диспетчер разбирает после каждого dispatch и в
  idle, кросс-ядерно через `reap_any`/`exit_any` — новые кросс-ядерные
  варианты без owner-гейта: запись никем не исполняется, kill_pending
  держит выбор мимо неё); ИСПОЛНЮЩАЯСЯ — её собственное ядро в
  безопасной точке. Идемпотентен.
* Безопасные точки (impl/kernel/dispatcher): выход из КАЖДОГО сисколла
  (`core_syscall_impl`: дренаж kill-очереди, приговор себе, отзыв
  воркера, TASK_YIELD) и решение таймера (`maybe_preempt`: приговор/отзыв
  обрабатываются до решения о вытеснении — busy-loop без сисколлов
  всё равно тикает).
* `TASK_GROUP_KILL(group, kind)` — право WRITE: поддерево группы
  (`TaskGroupTable::descendants` — транзитивное замыкание по родителям,
  списков детей нет), процессы — `ProcessTable::group_snapshot`, задачи
  — `TaskRegistry::snapshot_tasks`; приговор каждой — общий mark_kill.
  Записи групп НЕ снимаются (квоты/структура — для разбора); смерть
  последней задачи каждого члена сработает сама.
* Фикс регрессии шага 23 (найден при рефакторинге): kill-путь разбирал
  `ctx.proc` (эффективный процесс) вместо `owner` — донат-воркер,
  умиравший в чужом AS, уносил бы процесс ПРИЁМНИКА.

### 3. WORKER_RECALL — принудительный отзыв воркера («следующий шаг» шага 23)

`WORKER_RECALL(worker, kind)` — право SCHED: `recall_pending` под локом
реестра (казнь сильнее отзыва — kill_pending не отзывается). Безопасная
точка воркера снимает верхнюю ступень донатов: снимок кадра → в запись
(воркер продолжится ровно с точки доната, rax = 0 — как успешный
WORKER_DONATE), заём TG_QUOTA_LOANS группы приёмника — обратно, CR3 — к
`from_proc`. На syscall-точке — сразу + возврат в юзер; на таймер-точке
— через `dispatch_until_switch` (преамбула выбора вернёт и CR3, и кадр;
IRQ-кадр НЕ сохраняется — снимок в записи и есть кадр возобновления).

### 4. Капы в сообщении (Zircon/Mach) + bootstrap-канал

* `Message { value, badge, caps: [Option<CapabilityReference>; 4] }` —
  ссылка «в полёте»: перенос (`take_ref_raw` — счётчик источника не
  меняется, REF обязан нести TRANSFER; owned не переносится — mint'ните
  REF) или копия (`copy_cap_raw` — счётчик +1 в момент отправки; REF
  обязан нести MINT, owned копируется полным набором прав типа).
* Каждая попытка отправки АТОМНА: неудачный push (полное кольцо)
  возвращает кап в таблицу отправителя (`restore_ref_raw` под тем же
  индексом / декремент источника) — рестарт-протокол переисполняет
  сисколл идемпотентно. Приём: all-or-nothing вставка в refs приёмника
  (`insert_ref_raw` per cap) + буфер u64-слов [число; хендлы...] через
  `UserSlice<Write>`; отказы `IPC_HAS_CAPS` (старый протокол без
  буфера) / `IPC_CAP_OVERFLOW` (мало места) — сообщение целиком
  возвращается в кольцо.
* Смерть канала с недоставленными сообщениями: капы in-flight
  списываются декрементом источника (`revoke_channel` дренирует кольцо
  ДО drop; `ProcessTable::decrement_source_raw` — типо-стёртый).
  Документированный угловой случай: кольцо, переполнившееся в окне
  отката (микроокно между pop и push-back), теряет сообщение с капами
  (капы списываются честно).
* Bootstrap-канал = существующий `CAP_MINT_INTO` (эндпоинт в таблицу
  ребёнка) + НОВОЕ: стартовые хендлы едут СООБЩЕНИЕМ в канал (копия
  owned-капа), arg0 несёт хендл эндпоинта. Вложенные загрузчики
  закрыты: ребёнок получает всё через один канал.
* PI клиент → сервер: при доставке сообщения сервер бустится до
  приоритета лучшего из припаркованных отправителей канала
  (`NotificationTable::best_waiter_prio`; буст — ДО пробуждения
  отправителя, иначе очередь пуста); снятие — при следующей парковке
  приёмника (`park_on`, `sleep_wait`) и явной сдаче кванта: цикл
  «recv → обработка → reply → recv(парк)» наследует приоритет на
  обработку и возвращает базу на ожидании.

### 5. MEM_PROTECT (№35 занят — шов держался с шага 14)

`VirtualMemory::protect(va, len, flags)` — новый шов трейта (default —
`UnsupportedSize`: пейджер без шва честно отказывает). X86Vm: предпроверка
(живые 4К-листы, huge — отказ) → переписывание флагов листовых PTE НА
МЕСТЕ (адрес не трогается — окна без отображения нет, соседний поток не
фолит; CoW/W^X-переходы) → flush (локальный invlpg + широковещательный
shootdown); барьер — сисколл-слоем ВНЕ локов (как MEM_UNMAP). Сисколл:
право MAP, W^X решает `for_rights`. Моки (system_types + system_impl)
реализуют protect с наблюдением.

### 6. Дешёвая группа

* `TASK_YIELD()` — yield_flow (по образцу exit_flow): диспетчер после
  dispatch уходит в `dispatch_until_switch` (результат уже в кадре).
  Точка вытеснения для длинных циклов юзера + снятие PI-буста.
* `TASK_SET_PRIO(task, kind, prio)` — право SCHED; меняет БАЗОВЫЙ
  приоритет (бустнутая PI-задача сохраняет эффективный до unboost);
  home-ядро — перестановка ключей куч сразу (`RunQueue::reprio`, хук
  существовал с PI-шага), чужое — запись+тень, ключи переставит
  ближайший requeue.
* `CAP_INFO(handle, kind, buf, len)` — тип/права|род/бейдж/статус
  (для TaskKObj статус несёт код состояния SH_*) — буфер 4×u64;
  права НЕ требуются (вызывающий уже держит кап).
* `IRQ_UNBIND`/`IRQ_ACK` — парность к IRQ_BIND (линия больше не
  зажата навсегда) и EOI от драйвера (бит ACK был в наборе прав с
  первого шага — сисколла не было; шов `Syscall::irq_eoi` —
  `LocalIntc`, boot подключает LAPIC).

### Права/коды/номера

Номера: 35 MEM_PROTECT, 38 TASK_KILL, 39 EXIT_BIND, 40 FAULT_BIND,
41 FAULT_INFO, 42 RESUME, 43 YIELD, 44 SET_PRIO, 45 GROUP_KILL,
46 WORKER_RECALL, 47 CAP_INFO, 53 IRQ_UNBIND, 54 IRQ_ACK. Права: без
новых битов (SCHED/WRITE/READ/MAP/ACK существовали). Коды: 17
TASK_NOT_FAULTED, 18 TASK_BAD_ACTION, 19 TASK_KILL_PENDING, 817
IPC_CAP_OVERFLOW, 818 IPC_HAS_CAPS. IPC_SEND/TRY_SEND: +3 аргумента
(cap_h, cap_kind, flags), IPC_RECV/TRY_RECV: +2 (cap_buf, cap_buf_len) —
старые вызовы = слово без капов/приём без буфера.

### Тесты

`tests_step24.rs` (system_impl, 22 теста): kill (права, очередь,
идемпотентность, Blocked-жертва кросс-ядерным reap, self-kill
safe-point), bind'ы (sync/канал, бейджи, права целей), fault-цикл
(остановка → INFO-слова → RESUME-SET_RIP → Ready → выбор → Running →
KILL), хендлы-в-сообщении (перенос: ссылка покинула таблицу, счётчик
стабилен, права сохранены; копия: +1; откат при полном кольце;
HAS_CAPS/CAP_OVERFLOW; мусорные флаги/типы; REF без MINT), PI
(наследование + снятие парковкой), bootstrap (MINT_INTO + сообщение с
AS-капом + CAP_INFO ребёнком), MEM_PROTECT (W^X, замена на месте,
NotMapped), YIELD/SET_PRIO/GROUP_KILL/RECALL/CAP_INFO/IRQ-парность,
замороженные константы ABI. Итого workspace: 606 тестов зелёные
(174 system_impl + 121 system_types + 65 task_manager + ...).

### Границы (честно)

Запуск приговорённой (Init) отклоняется — но готовые записи klsm/carbon,
поставленные ДО приговора, доживают свой квант: pop их обходит, retire
снимает (казнь дренирует очередь сразу после сисколла-вызова).
Cross-home TASK_SET_PRIO применяет ключи куч на ближайшем requeue.
TASK_RESUME с новым rip сохраняет прочие регистры фолт-кадра (точное
возобновление), но rax/rsp — из кадра фолта (SysV: после прыжка в
обработчик значения caller-saved не гарантированы — документировано).
Прекомпиляция init-бинарника (duplicate _start) — предсуществующая
проблема линковки шага 23 (проверено на исходном архиве), не тронута.
Scheduling context как кап (seL4 MCS, списание бюджета с клиента) —
следующий шаг (донат уже исполняется по приоритету донора: URPC-модель
наследования исполняется «бесплатно»; контекст-кап добавит бюджет).

## Шаг 25 (2026-12-03): футекс, MSI-X векторы, IRQ affinity, LQ-каналы

Четыре примитива ДОПИСАНЫ поверх существующего функционала (директива
пользователя: не в лоб — изучить, что уже есть). Итог: ни одного нового
механизма ожидания/будимости/маршрутизации — все четыре собрались из
готовых подсистем (sleep-группа, IrteBook/Vtd, IO-APIC route, кольцо
Вьюкова + дисциплина слотов NotificationTable).

### Футекс (SYS_FUTEX_WAIT 55 / SYS_FUTEX_WAKE 56)

Ключ — capability SyncKObj (хендл сна в ключе юзерспейса): это ДО-
кументированная модель sleep-группы (sleep.rs, док-блок модуля —
«футекс для пользовательских примитивов»). Новое к SLEEP_WAIT: сверка
значения слова 4Б по uaddr (UserCopy под локом ячейки; мисматч —
FUTEX_VALUE_MISMATCH 819, EAGAIN-семантика Linux) и таймаут (дедлайн —
АБСОЛЮТНЫЕ тики; ALARM_HOOK → будильник п.8, бейдж таймаута 1<<63).
WAKE — цикл signal со словом FUTEX_WAKE_WORD (ненулевой бейдж —
«wake до сна» доставляется без парковки), счёт до count. Права: WAIT/
SIGNAL как у sleep-группы (межпроцессный футекс — mint ссылки).

### MSI-X (SYS_MSI_ALLOC 57 / SYS_MSI_FREE 58)

Вектор = IrqId-линия домена MSI (system_types::traits::irq: 64..160,
биекция с пулом векторов IDT 0x50..0xAF — arch/x86/irq). Линия →
Vtd::alloc_message_for (IRTE, SVT=ValidateSid по BDF устройства) →
сообщение драйверу (rax=адрес, rdx=данные; MsixRawEntry::from создаёт
запись замаскированной) + владельческий кап IRQKObj линии в таблицу
вызывающего. Доставка: стабы пула (96 naked-стабов idt.rs) →
dispatch_vector → handle_msi → ОДИН обработчик домена (MsiNotify,
impl/kernel) → signal_irq привязки (IRQ_BIND драйвера, EOI — IRQ_ACK).
Приём: вектор ОПОЗНАЁТ линию (LAPIC не показывает IRTE-хендл).
Реестры: MsiLines (system_impl, LIFO-пул) + IrteBook (шаг 12, расширен
параметрами записи: sid/trigger для route_message). Дедлок-дисциплина
WakeDrain: MSI (класс 5..10) может прийти ВЛОЖЕННО в таймер-IRQ (0x40),
держащий лок очереди — MsiNotify берёт try_lock, занято — будимые
уходят в mailbox home-ядра (адаптер MailboxWake → defer_wake).

### IRQ affinity (SYS_IRQ_AFFINITY 59)

Маршрут доставки линии на CPU: MSI-линия — Vtd::route_message (пере-
запись IRTE, сообщение/таблица устройства НЕ меняются — ключ ремап-
пинга стабилен); GSI — IoApic::route (redirect-запись; существовала
как мёртвый код с п.4). Мост impl/kernel хранит таблицу «логический
CPU → APIC ID» (BootInfo.cpus — поле существовало, не использовалось;
RoutedIntc для GSI). Доставка будит ждущего на ЕГО home (mailbox+IPI):
аффинность выбирает, чей LAPIC примет прерывание.

### LQ: путь данных канала без лока слота

ChannelTable: Mutex<Option<KernelChannel>> → spin::Once (однократная
публикация, чтение БЕЗ лока — кольцо Вьюкова само атомарно). Teardown
НЕ освобождает структуру (дисциплина слотов NotificationTable: индексы
монотонны, память ограничена max_channels) — гасит канал атомарным
revoked + дренажем (revoke → Vec<Message>, капы декрементирует вызываю-
щий). Гонка «push против ревокации»: push_guarded (пред-проверка →
push → пост-проверка revoked) + самогашение reclaim_own (поиск СВОЕГО
без возврата чужих в кольцо — residue отдаётся вызывающему на декре-
мент; учёт капов ровно один раз: teardown / откат undo / residue).
Гонка с graceful-close не отслеживается сознательно: сообщение дочиты-
вается получателем (семантика close), teardown его дегарирует.
ipc_send/try_send переведены на push_guarded; revoke_channel (cap.rs)
— на revoke с декрементом residue.

### Права/коды/номера

Номера: 55 FUTEX_WAIT, 56 FUTEX_WAKE, 57 MSI_ALLOC, 58 MSI_FREE,
59 IRQ_AFFINITY (60+ свободны). Права: без новых битов (WRITE на
устройстве/линии, WAIT/SIGNAL на sync). Коды: 819 FUTEX_VALUE_MISMATCH,
917 MSI_NOT_ALLOCATED, 918 MSI_EXHAUSTED, 919 MSI_INVALID_CPU.
MsiController (traits/msix): +alloc_message_for(sid) default,
+route_message default (NotAllocated). DmaBridge: +alloc_msi/free_msi/
route_msi (default-отказы; мост impl/kernel реализует по бэкенду).
Зеркала: libuserspace/abi.rs + nomad.h (59 SYS, 84 кода — чекер
скриптов зелёный), обёртки futex_wait/wake, msi_alloc/free,
irq_affinity (+nomad_syscall3_aux для rdx-результатов).

### Тесты

`tests_step25.rs` (system_impl, 12): футекс (мисматч, парковка+
доставка бейджа WAKE_WORD, счёт ждущих, WAIT-право на REF, шовы
usercopy/timer, таймаут-парковка), MSI (alloc → сообщение + кап линии
+ CPU в бэкенде, LIFO-реюз линии, free по GSI/неизвестной — отказы,
affinity MSI+GSI через шовы, WRITE-право на устройстве). system_types/
channel.rs: реентерабельность with_channel (регрессия лока), самогаше-
ние, ревокация, конкурентный стресс (4 отправителя × ревокация, инва-
риант «каждое вставшее сообщение изъято ровно один раз»). iommu.rs:
line_of-параметры. Kill-тесты tests_step24 сериализованы локом (глоба-
льная kill-очередь флейчила на параллельном прогоне). Итого workspace:
621 тест зелёный (186 system_impl + 124 system_types + 34 arch_x86
+ ...); юзерспейс 16; kernel-bin (x86_64-unknown-none) 0 warnings.

### Границы (честно)

AMD-Vi IR — мок (соответствует прежнему состоянию: MSI на AMD-Vi отка-
зывает NotAllocated/Exhausted, путь готов — повторит Vtd по контракту
трейта). msix_phys из BootInfo не используется (таблица устройства —
через BAR/ECAM драйвером: правильно для микроядра). GSI-обработчики
(bridge IO-APIC → signal_irq) не подключены (как и до шага: линии
замаскированы) — IRQ_AFFINITY для GSI маршрутизирует железо, доставка
появится вместе с GSI-путём. Снятие таймаута из будильника при раннем
wake — дубль безвреден (fire читает бейдж только с awake, контракт
alarm.rs); очередь ожидания SyncKObj по-прежнему не освобождается
(известный пробел sleep-группы, вне рамок шага).
