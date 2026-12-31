# PORT.md — перенос Mimoza userspace на микроядро nomad

[IPC серверов](SERVER-IPC.md) · [Файловая иерархия, монтирование и сессии](FS-NAMESPACE.md)

## Дополнение 2026-12-06: раннее обнаружение PCI

`srv-init` теперь вызывает `srv-dev::bootstrap` до запуска драйверов: отображает ECAM, обходит функции, измеряет BAR при выключенном декодировании и восстанавливает configuration space. Для найденных ресурсов он получает owned capabilities через `SYS_RESOURCE_CLAIM` и передаёт их существующему конвейеру запуска. Загрузчик больше не поставляет PCI BAR/IRQ. Библиотека выбирает UART и virtio-net по PCI identity; BDF и IRQ NIC больше не заданы в `srv-init`, драйверах и фактах `devreg`. Линия HPET поступает из MADT ISO через ресурс с бейджем HPET. Самостоятельный `srv-dev` пока не заменил ранний вызов библиотеки. Контракт ядра, ограничения и проверка со сменой PCI-слотов — [PCI-BOOTSTRAP.md](PCI-BOOTSTRAP.md).

Дата: 2026-12-03. База: `mimoza-userspace.zip` (старое ядро Mimoza,
invocation-ABI) → `kernel.zip` (новое ядро nomad, capability-модель,
каналы + донат воркера, см. PLAN.md ядра).

Статус: **итерация 6 — DEEP-WIRE (глубокая проводка стенда) ЗАВЕРШЕНА ПО
КОДУ: Kit-порт drv-net (драйвер парсит транш напрямую — весь ECAM-спан
одним мапом, слайс функции вычисляет сам: `EcamWindow::function_offset`,
srv-serial дисциплина; `Kit::discover` из композиции ушёл, kit.rs остался
drv-ahci) + Dev-реестр клейма NIC (srv-dev/standreg.rs — join-половина
DEV_ABI: CLAIM/CLAIM_CLASS, тонкий бинарь devreg в обоих гостях, грант
двери `devs` в srv-net) — 937 хост-тестов, 0 провалов (итерация 5: 926);
11 boot-бинарей. QEMU-прогон ждёт сид-капа пула (№5 — статус) +
верификации копии капа в ответе (пункт отчёта).** Итерация 5 —
AUTH-REMOTE раунд 2: Kerberos-клиент целиком (krbabi: DER-подмножество
RFC 4120 + kdc.rs AS→TGS-проход + sso.rs AP-REQ-крыло с replay-книгой +
kdcref.rs эталон), композиция main по `auth.source`, NSOCK v2
(LISTEN/SEND_TO), бинари authrem/kdcref/smoke-auth + boot-bundle +
QEMU-стенд. Итерация 4 (раунд 1): сокет-плоскость srv-net заморожена
(netsockabi + poll_once), AUTHR-протокол целиком + третий Gate с
деградацией, крипто RFC 8009 (все векторы App. A) — 880 тестов. Итерация 3:
Пробел №4 закрыт в порте вторым контекстом сервера (`lib/libnomad/src/demux.rs`
+ проводка drv-net/drv-ahci; дизайн — DEMUX-WORKER.md, запросы ядру —
KERNEL-REQUESTS.md). Итерация 2: Брифы BATCH-{A..D} исполнены; srv-fs закрыт
по внебрифовому решению.
Статус: **итерация 7 — PQ + ЖИВУЧЕСТЬ (post-quantum AUTHR + dead-client/death
plane)**. AUTHR-PQ: ML-KEM-768 (FIPS 203, аудированный крейт ml-kem 0.3.4,
no_std) в `srv-auth/src/pq.rs`; вire OP_PQAUTH (`authrabi` v2, DGRAM_MAX
240→1472 — один NSOCK-кадр): клиент инкапсулирует под ek из факта
`auth.pqek` (энтропия m — HMAC под string2key(пароль): у стенда нет
источника энтропии, KERNEL-REQUESTS §7 — открытая заявка), сервер
(`auth.pqseed` → dk) декапсулирует и **заворачивает слово сессии**
(AES-256-CBC-CS3 + HMAC по RFC 8009 под HKDF от K_pq, соль — nonce
сервера) — раньше слово ехало по проводу открытым текстом; подменённый
ek → E_PQ_REFUSED, никогда тихая деградация; старый сервер → честный
откат на классический walk. In-tree реализация ML-KEM (Keccak/NTT/кодек
сошлись с векторами FIPS 202 и школьной свёрткой) не достигла
байтового совпадения keygen с эталоном — крейт-адаптер вместо неё,
урок в отчёте. Живучесть: `ServerLoop` маршрутизирует слова
TASK_DEATH_* (биты 60..62) в `Handler::notify` под бейджем арминга
(раньше — Err(Protocol), сервер умирал) + DONE/TRAIN на мёртвый
reply-канал → teardown сессии + `disconnected`, а не смерть сервера;
perm/dev вооружают `TASK_EXIT_BIND` на свой дверной канал (gap закрыт);
srv-timer спавнит demux-воркера на ROLE_IRQ (degrade — прежняя
дисциплина опроса); srv-fs: часы плоскости мутаций — лестница
SYS_TIME_NOW → таймер-коннект → синтетика. Зеркало: cap/mem/sleep
синхронизированы с libuserspace дословно, `From<SysResult>` уехал в
ядро, гейт `tools/mirror-check.sh`. Тесты: 945 хост-тестов (итерация
6: 937).

Статус: **итерация 8 — POSIX (libposix + fs-abi v4)**. Новая
библиотека `libposix` (mimoza-libposix) — POSIX-половина процесса над
srv-fs: fd-таблица (двухуровневая, Linux fs/file.c: слот → file
description, дескрипторы dup'а делят курсор; lowest-free аллокация,
EMFILE при бюджете 64), errno-ряд musl 1.2.5 (архив выверен, ни строки
musl не компилируется — числа и семантика), O_\*-плоскость
(CREAT/EXCL/TRUNC/APPEND/DIRECTORY/NOFOLLOW; EXCL-вердикт только на
существующую цель), лексические `.`/`..` против CWD, трейлинг-симлинки
(SYMLOOP_MAX=40 → ELOOP), раскладки musl x86-64: `struct stat` 144Б +
упакованный dirent (getdents-страницы, резюм по куке), stdio 0/1/2
(вывод → ядерный лог, ввод → EOF, ESPIPE на lseek), `struct stat`
0777+S_IF\* (права сессионные — EACCES, не режим-биты). Эталонные
расхождения задокументированы (POSIX.md §3: `..` после симлинка —
лексически, физика = заявка). C-поверхность `posix_*` (синглтон,
`posix_init` из транша) + boot-бинарь `posix-demo` (весь ряд на
x86_64-unknown-none). fs-abi v4: `valid_target`/`decode_name_and_target`
— цели симлинков POSIX-формы (абсолютные/многосоставные, без `.`/`..`,
≤4096), RamFs-walk целей по цепочке (hops-бокс), серверных изменений
минимум: POSIX жил в клиенте. Тесты: **979 хост-тестов** (итерация 7:
945) — +17 юнит libposix, +16 интеграционных (FakeVfs над настоящим
FsServer+RamFs через тот же Vfs-шов, что и RealVfs на цели), +1
серверный v4. Зеркало: 13 файлов, гейт чист.

Одиннадцать boot-бинарей собираются под `x86_64-unknown-none`:
`crt-demo`, `drv-net`, `drv-ahci`, `srv-net`, `srv-link`, `srv-fs`,
`srv-auth`, `authrem`, `kdcref`, `smoke-auth`, `devreg` (последний —
раунд 6; `srv-init` собирается с гостевыми фичами через
`tools/build-bundle`, `srv-dev` — собственным манифестом). Остаются
интеграционные пробелы (§4: транш для модуля 0) — ядро за итерацию
закрыло шагом 25 пробелы №3 (MSI-X) и №7 (futex), зеркала
синхронизированы, пробел №2 (геометрия) закрыт протоколом (размер едет
словами ответа).

## 1. Что стало архитектурой порта

### 1.1 libnomad — рантайм-фундамент (новый крейт)

**Реэкспортирует** syscall-обёртку ядра (`sys/userspace/libuserspace`:
`abi/syscall/cap/mem/sleep/time/task/task_group/ipc/urpc/dma/boot/
resproto` + `SysResult`) — path-зависимость на соседнее дерево, никакой
вендоренной копии. До 2026-12-05 эти модули зеркалировались байт-в-байт,
дисциплину держал гейт `tools/mirror-check.sh`; копия разъехалась
(`cap.rs`, `urpc.rs`), гейт был красным, и ловил это только он — поэтому
зеркало убрано совсем. Источник истины один, зеркальная дисциплина
осталась тройной и проверяется `sys/scripts/check_c_mirror.py`
(`abi.rs` ядра ↔ `libuserspace` ↔ `include/nomad.h`). Цена связки:
Пользовательская часть больше не собирается без ядра в `sys/`.

Плюс **порт-слой** (новый код, английские доки):

| модуль | роль |
|---|---|
| `wire` | формат провода: `MsgRegs` (десять регистров — байт-в-байт старый wire, все кодеки `include/abi/*` живы без правок), слово-дверной-звонок, «кольцо разговоров» (in-out слоты, Vyukov-дисциплина head/tail), кодек `SlotFrame` |
| `session` | `ClientSession` (connect/call/send) и `SessionTable`+`ServerSession` (таблица сессий по бейджу — прежние brand-keyed сессии) |
| `server` | **генерический серверный цикл** `ServerLoop` — одна точка паркинга для ВСЕХ серверов (старое дерево писало один и тот же цикл 8 раз, с дрейфом — фантомные exit'ы disk-цикла родом оттуда); сервер остаётся только со своим `Handler` (request/notify/irq) |
| `window` | `WindowManager` — scratch/pinned-отображения, free-list, пул-выдачи, поверх шва `WindowSys`; честная дисциплина рода AS-капа (Ref для conveyed-серверов, Owned для модуля 0) |
| `tranche` | **birthright-транш**: страница, которую загрузчик запекает ребёнку (роли ROLE_SELF_AS/POOL/DOORBELL/MMIO/IRQ/…), VA приходит в `arg0`. Замена SYS_CAP_ENUM-дискавери старого ядра |
| `loader` | конвейер порождения процессов `AS_CREATE → MEM_ALLOC/MEM_MAP (W^X) → TASK_CREATE → TASK_CTX_CREATE → TASK_CTX_REGS → TASK_START` поверх шва `LoaderSys` |
| `log` | честный in-process лог-ринг (у nomad нет SYS_LOG — пробел, см. §4) |

### 1.2 Гибридный IPC-транспорт (выбор пользователя)

Канал (`IPC_*`, кольцо nipc) — **дверной звонок и труба капов**;
«кольцо разговоров» (общая память, `MEM_ALLOC` + двойной `MEM_MAP`) —
**поток полезной нагрузки**. Синхронный вызов: публикация кадра в
слот (userspace, без сисколла) → `IPC_SEND` (+ «поезд капов» для
conveyed-фреймов) → сервер дренирует слот, пишет ответ в тот же
in-out слот → `DONE` на reply-канал клиента → клиент читает. Батчинг:
один звонок может покрыть пачку опубликованных слотов. Нуль-копи
data-plane: клиентские буферы — фрейм-капы, едут поездом, сервер
мапит их через `WindowManager` (GIO/FS-wire без изменений).

Бейдж каждого сообщения = бейдж минтованного отправителя → сессии
сервера ключуются бейджем, подделка чужой идентичности невозможна
(нужен кап, отминченный с этим бейджем).

### 1.3 Общий порт-паттерн (зафиксирован в PORTING-GUIDE.md)

Домашнее правило выжило: **логика серверов не тронута**, переписаны
только Real-адаптеры, циклы входа и composition roots. Эталон —
`libexec/servers/disk` (цикл на ServerLoop, root на транше) и
`lib/gio-device/src/real.rs` (клиент на ClientSession).

## 2. Карта соответствия ABI (старое → nomad)

| старое ядро Mimoza | nomad |
|---|---|
| `SYS_CALL`/`SYS_RETURN` (10 рег., resume-cap) | кольцо разговоров + дверной звонок REQ/DONE (+ поезд капов) |
| `SYS_SEND`/`SYS_WAIT` | `ClientSession::send` / `ipc_recv` на дверном звонке |
| endpoint + brand | канал; бейдж отправителя = brand |
| фрейм-капы в слотах сообщения | cap-in-message (`IPC_SEND` MOVE/COPY) — «поезд» |
| pool-cap, `SYS_POOL_ALLOC` | `MEM_ALLOC(pool, order)` → `FrameRangeKObj` |
| `SYS_MAP`/`SYS_UNMAP` (по phys) | `MEM_MAP`/`MEM_UNMAP` (по VA; род AS-капа явен) |
| `SYS_CAP_ENUM` (birthright-дискавери) | boot-транш (`arg0`, роли; см. `tranche`) |
| `SYS_TASK_CREATE`+`SYS_TASK_START(ip,sp,arg)` | конвейер `loader.rs` (AS→frames→TCB→ctx→regs→start) |
| keeper / fault-доставка | `TASK_FAULT_BIND/INFO/RESUME` + `TASK_EXIT_BIND` (супервизия srv-init) |
| `SYS_LOG` | **пробел ядра** → `nomad::log` (ринг в процессе) |
| `SYS_IRQ_CREATE`/`BIND` → украденное сообщение на endpoint | сид-IRQ-капы + `IRQ_BIND(irq, sleep_handle, badge)`; v1: серверы поллят на границах запросов (demux-воркер — v2, см. §4) |
| `SYS_DMA_MAP(dev, iova, phys, pages)` | `DEVICE_REGISTER` → `DMA_ATTACH` → `DMA_MAP(frame)` → `DMA_ADDRESS` → `DMA_UNMAP` — дескрипторы несут **iova**, не phys |
| `SYS_FRAME_INFO` (геометрия фрейма) | **пробел ядра** → размер едет протоколом (GIO `count`-контракт) |
| MSI-X векторы | **пробел ядра** (только drv-net) — честные заглушки |
| LQ-очереди / futex | **пробел ядра** — include/abi/futex хранит шов, бэкенда нет |

## 3. Статус по крейтам (35 в workspace)

### Зелёные — все 35 (840 тестов)

Итерация 1 (27, без правок): include/abi/* (14, elfobj/futex/bootcfg/pcicfg),
gio-device, hlfs, hlfs-tools, ioserver-disk, mimoza-sign, authcore,
srv-auth, srv-dev, srv-init, srv-exec, srv-perm, srv-serial, srv-timer,
libnomad, libpam, include/abi/permgate.
`include/abi/bootcfg` — один фикс: `#![no_std]` (аудит итерации 2: типы
core-совместимы, std был только в тестах).

Итерация 2 (8 портировано, +314 тестов):

| крейт | тесты | суть перешива |
|---|---|---|
| libcrt | 4 | exit→`TASK_EXIT`; фаннел `mimoza_syscall4` → сырой `syscall4` nomad; entry-аргументы rdi/rsi (was r12/r13); куча — `ROLE_POOL`+`ROLE_SELF_AS` из транша arg0; demo на ClientSession |
| libshared | 71 | invoke-фаннел → типизированный шов (draw/map/unmap/destroy); RealFs на ClientSession; геометрия едет протоколом (READ_WINDOW result0 + покрытие — отказом map); broker на новом шве (GRANTS = страница-за-шагом) |
| libdrv | 31 | kit: SYS_CAP_ENUM → транш (ROLE_*, badge=база/линия, aux=страницы); serve: ServerLoop + полл на границах; frame: WindowManager; dma: DMA_ATTACH/MAP/ADDRESS/UNMAP, лимит адресуемости — по выданному ядром iova |
| drv-net | 26 | Hal на DMA-плоскости nomad (один непрерывный ран, iova назначает ядро); **MSI-X — РЕАЛЬНЫЕ `SYS_MSI_ALLOC`** + запись сообщения в таблицу MSI-X устройства по BAR (находка аудита: пробел №3 ядро закрыло шагом 25) |
| drv-ahci | 20 | слэб — один order-N ран + kernel-issued iova; run → ServerLoop (бейдж = resume-ключ тикета, полл-дрейн до готовности своего тикета); SINK-адаптеры rdif-block восстановлены |
| srv-net | 7 | сессионная книга (статик, ClientSession); FramePool на mem_alloc/mem_map; expiry — собственный notify-канал с минтованным сендером (badge = тег, контракт портированного srv-timer); doorbell дренится без блокировки; фолбэк — `TASK_YIELD`-полл |
| srv-link | 66 | шов = реэкспорт libshared; ServerLoop; транш-композиция; LOAD-план — именованный отказ (KERNEL GAP: task-плоскость за лифтом `nomad::loader`) |
| srv-fs | 89 | KernelSeam на глаголах nomad (минт окна — целый диапазон, спан едет словами ответа); run → ServerLoop; транш (ROLE_SERVICE по бейджам, ROLE_MODULE с aux-геометрией); таймер — ClientSession |

Итерация 5 (AUTH-REMOTE раунд 2, +46 тестов):

| крейт | тесты | суть перешива |
|---|---|---|
| krbabi (новый) | 17 | DER-минимум RFC 4120 (TLV, definite-length, APPLICATION-теги [10]/[11]/[12]/[13]/[14]/[1]/[3]/[2]/[25]/[26]/[30], one-component PrincipalName, GeneralizedTime по Хиннанту); fix раунда: `KdcReq::decode` — or_else-баг (v1-читатель не двигался при TGS-обёртке), `KrbError.ctime` пинится обязательным (универсальные теги не отличают опциональный ctime от обязательного stime) |
| srv-auth | 54 (45+9) | `netpool.rs` (фаза 0′: NetPool/NetBook из ROLE_POOL, шов NsCall + NsTransport с ленивым DIAL и дедлайном 500 мс); `vars.rs` — remote_facts (source-словарь, тройка Kerberos обязательна, hostkey-гекс); `remote.rs` — FallbackGate<R: Gate, L: Gate> генерик + лог-слово деградации; `kdc.rs` — AS→TGS-проход за швом KdcTransport + KdcGate (usage-таблица 1/2/3/6/7/8/11, SKEW ±5 мин константой, мапинг KRB-ERROR → BadCredential/NoSuchPrincipal/Refused); `sso.rs` — AP-REQ-валидатор (дешифровка Ticket usage 2 → сервисный ключ → Authenticator usage 11 → replay-книга → Identity); `kdcref.rs` — эталонный KDC (проверка PA-ENC-TS окном, cksum usage 6, билеты под ключом хоста usage 2, закрытый словарь ошибок {6, 24}); main.rs — композиция Gate по `auth.source` (4 ветки) + wiring-проверки (NET_SERVICE_BRAND-грант/ROLE_POOL → boot_fail(1)) |
| srv-net | 13 (11+2) | NSOCK v2: `LISTEN(tag, port)→handle` (bind без dst) и `SEND_TO` (длина+origin упакованы в одно слово аргумента — 16 бит длины, 48 бит origin), Entry.dst → Option, смешение aimed/listen-лейн = отказ; host-тесты поверх реального smoltcp Loopback: listen-лейна отвечает двум origin'ам |
| srv-init | 17 (15+2) | BOOT_SET растёт (BootRole: Timer/Serial/DrvNet/SrvNet/SrvAuth/Authrem/Kdcref/SmokeAuth), образы через include_bytes! под гостевыми фичами guest-a/guest-b (build-bundle пишет их в servers/init/images/), факты-страницы — свежий фрейм из пула + копия VarTable + RO-минт в транш (дисциплина srv-fs), сервис-двери — минт сендеров с бейджами брендов (nsrv/asrv/tsrv/gio), discovery NIC по BDF слота 3 |

Инструменты итерации 5: `tools/build-bundle` (std, 1 тест — VarTable-писатель прогоняет реальный `VarWindow::open`), `tools/stand-facts/` (читаемые манифесты гостей A/B), `tools/qemu-smoke.sh` (два гостя через `-netdev socket`, честные статусы).

Итерация 6 (DEEP-WIRE, +11 тестов):

| крейт | тесты | суть перешива |
|---|---|---|
| drv-net | 26 (логика) | **Kit-порт**: композиционный корень парсит транш напрямую (srv-serial дисциплина) — ROLE_MMIO[0] = весь ECAM-спан (мап целиком), слайс функции = `EcamWindow::function_offset` (номад минтует подокна — слот-математика в драйвере), [1..] BAR-фреймы; `DEVICE_REGISTER` гейтится капом спана; `dispatch::Authority` {service_ep, as_cap, irqs} вместо Kit; libdrv `spawn_demux_lines` (новый pub) — тот же демукс без Kit'а |
| srv-dev | 107 (96+11) | **Dev-реестр стенда**: `standreg.rs` — таблица {ecam_id, класс, дверь} + `serve(req, badge)` (CLAIM/CLAIM_CLASS join-половина: дверь поднятого драйвера в ответе; холодные плоскости → DEV_E_REFUSED; дверь — бренд `devs`) + `class_rows` (факты `dev.N.id`/`dev.N.class`, плотно от нуля); бинарь `devreg` (транш: двери `drvs`-бейджем с aux=ecam_id, джойн по id — порядок-независимый) |
| srv-init | 17 (тесты — wiring) | гранты DrvNet += ECAM-спан; BootRole::Devreg (факты + дверь drv-net `drvs`-бейджем с aux=ecam_id); SrvNet += дверь `devs` — клейм-плоскость замкнута; BOOT_SET: A=7, B=6 записей (devreg между drv-net и srv-net) |

### Остались

**Нет** — по крейтам порт закрыт. Остаются интеграционные пробелы
ядра (§4); QEMU-стенд глубокой проводкой замкнут по коду (Kit-порт
drv-net + Dev-реестр клейма — слова PORT.md §4 №8 и AUTH-REMOTE-DESIGN
§6 п.5 исполнены), сам прогон ждёт сид-капа пула (№5) и верификации
копии капа в ответе (первый целевой прогон).

## 4. Пробелы ядра nomad (актуализировано по kernel_src, шаг 25)

Итерация 2 проверила таблицу по коду ядра: два пробела ЗАКРЫТЫ самим
ядром (шаг 25), один закрыт протоколом. Зеркала libnomad синхронизированы
дословно.

| # | состояние | что сделано в порте | предложение ядру |
|---|---|---|---|
| 1 | **открыт** — нет SYS_LOG | `nomad::log` (in-process ринг) | `SYS_LOG(r1..r4 = 32Б, регистры)` |
| 2 | **закрыт ПРОТОКОЛОМ** — CAP_INFO (шаг 24) даёт тип/права/бейдж/refcount, без phys/pages | размер едет словами wire-протокола (GIO `count`, FS `result0`), покрытие — отказом `MEM_MAP`; геометрия транша — aux-словами | (для отладки) `CAP_INFO` для FrameRangeKObj: phys/pages в статус-слове |
| 3 | **ЗАКРЫТ ЯДРОМ** (шаг 25): `SYS_MSI_ALLOC/FREE`, коды 917–919 | drv-net: реальные глаголы — сообщение в таблицу MSI-X устройства по BAR, размыскание линии CAP_INFO-пробом (IRQKObj OBJID=0), привязка — за демукс-воркером | — (исполнено) |
| 4 | **ЗАКРЫТ В ПОРТЕ (итерация 3)** — IRQ будит sleep-handle, не канал | демукс-воркер: второй контекст процесса (TASK_CREATE на SELF-AS) спит на хендле (SLEEP_WAIT, OR-накопление слов линий) и пересылает `wire::door::IRQ`-слова в дверь сервера; отказ спавна — откат + деградация на полл (см. DEMUX-WORKER.md) | упрощение (не блокер): `IRQ_BIND` на канал — см. KERNEL-REQUESTS.md §4 |
| 5 | **открыт** — у модуля 0 нет пула в сид-капах | srv-init реконструирует birthright из сид-капов (v1) | сид-кап MemoryPoolKObj в чеканку модуля 0 |
| 6 | **открыт** — нет транша для модуля 0 | эвристики (см. srv-init итерации 1) | BootResourceTable → страница-транш для init |
| 7 | **ЗАКРЫТ ЯДРОМ** (шаг 25): `SYS_FUTEX_WAIT/WAKE`, FUTEX_VALUE_MISMATCH | include/abi/futex: можно вешать реальный бэкенд (не сделано — приоритет: dlopen-среда однопоточна) | — (исполнено) |
| 8 | **проводка ЗАКРЫТА ПО КОДУ (итерация 6)**; сам прогон ждёт №5 | `tools/build-bundle.rs` + `stand-facts/` (два гостя A/B) + `tools/qemu-smoke.sh`; образы в init (include_bytes) на `loader::layout::IMAGE_BASE`, факты-страницы — фрейм из пула + RO-минт; **Kit-порт drv-net**: транш напрямую, весь ECAM-спан + слот-математика драйвера (номад минтует подокна — пробел №3-сужение); **Dev-реестр клейма NIC**: devreg (join-половина DEV_ABI) + грант `devs` в srv-net — клейм-плоскость замкнута; пункты верификации первого прогона — №5 и копия капа в ответе (ipc-зеркало требует MINT у REF-источника при копии — дом-конвенция ServerLoop/минт-ответов идёт копией по этому же пути; стенд решит вопрос для всего порта) | — (исполняется при пуле) |

## 5. VFS-оптимизации (итерация 1)

### 5.1 Сделано: адаптивный readahead (упреждающее чтение)

`libexec/servers/disk/src/readahead.rs` (политика, чистая, 6 тестов) +
интеграция в `BlockCache::read` (+5 интеграционных тестов):

* промах, продолжающий прошлый запрос (последовательность) — окно
  **удваивается** (2→4→8→16 блоков) и доезжает тем же одним
  коалесцированным чтением устройства (слот virtio-очереди — дефицит);
* случайный промах — окно сбрасывается на пол (2);
* **детектор видит и хиты**: прогулка по prefetched-хвосту продолжает
  считаться последовательной (`observe_hit`), окно растёт ровно тогда,
  когда prefetch оказался прав;
* честные зажимы: не дальше конца устройства; **никогда не выселяет
  живую линию ради спекулятивного блока** (только spare-room кэша);
  **никогда не перезаписывает закэшированную (возможно dirty) линию**
  media-байтами — потеря записи исключена конструкцией;
* prefetch-строки входят clean; строчный буфер переиспользуется между
  промахами (дисциплина bounded-lifetime — аллокация по high-water, не
  на чтение);
* `CacheStats.prefetch_blocks` — видимый счётчик; тесты LRU-механики
  переведены на `BlockCache::without_readahead` (их нарратив — порядок
  выселения, а не политика prefetch); composition root disk-сервера
  получает readahead автоматически (`BlockCache::new`).

### 5.2 План следующих оптимизаций (не в этой итерации)

1. **кэш резолва путей / dentry-кэш** в srv-fs (`namespace.rs`:
   longest-prefix уже есть — добавить кэш отрицательных резолвов и
   кэш атрибутов с устареванием по эпохе записи);
2. zero-copy READ_WINDOW поверх готового `mint_ro_subwindow`
   (механика уже в KernelSeam — дожидается порта srv-fs);
3. write-clustering в BlockCache (сортировка dirty-хвоста при flush
   по LBA уже есть; добавить отложенные слияния соседних dirty-линий);
4. двойная буферизация колец разговоров (сейчас один издатель на
   кольцо — `publish_lock`; второй слот-банк снимет ограничение).

## 6. Как продолжать

1. `PORTING-GUIDE.md` — контракт порта (паттерн, правила тестов);
2. `briefs/BATCH-D.md` — бриф на весь остаток (fs, link, net, libdrv,
   libshared, libcrt, drv-net, drv-ahci);
3. эталоны: `libexec/servers/disk` (сервер), `lib/gio-device/src/real.rs`
   (клиент), `libexec/servers/init/src/spawn.rs` (порождение);
4. `cargo test -p <crate>` — критерий готовности; фейки — приёмочные
   тесты;
5. после порта srv-fs — вернуться к §5.2.

## 7. Известные упрощения итерации 1 (честно)

* один издатель на кольцо разговоров (v1-правило, как у kernel-URPC);
* IRQ — поллинг на границах запросов (demux-воркер — v2);
* init: политика рестарта супервизии = равномерный `RESUME_KILL` +
  бюджет перезапусков; «Resume»-вердикт (pager) отложен;
* PT_TLS отказывается план-парсером (серверы без thread_local);
* boot-bundle (вшивка образов в init) — шаг сборки, не написан.
