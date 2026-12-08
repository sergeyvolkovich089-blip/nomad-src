# Отчёт итерации 6 — DEEP-WIRE: глубокая проводка стенда (BRIEF-6)

Дата: 2026-12-04. Workspace: `mimoza-userspace` (Rust edition 2024).
Заказ: «давай глубокая проводка стенда (Kit-порт drv-net, Dev-реестр) —
за следующим раундом» — PORT.md §4 №8 остаток + AUTH-REMOTE-DESIGN §6 п.5.
Прогон: `cargo test --workspace` = **937 хост-тестов, 0 провалов**
(итерация 5: 926; прирост +11 — все в `standreg`). Boot-бинарей **×11**
зелёные под `x86_64-unknown-none`: `crt-demo`, `drv-net`, `drv-ahci`,
`srv-net`, `srv-link`, `srv-fs`, `srv-auth`, `authrem`, `kdcref`,
`smoke-auth`, `devreg` (новый; `srv-init` — гостевыми фичами через
`build-bundle`, `srv-dev` — собственным манифестом; тот же список
собирает `tools/build-bundle` для обоих гостей A/B).

## 0. Две правды сверки (принятые, не «поправленные обратно»)

1. **Kit v2-слайс не существует на nomad.** `Kit::discover` ждёт 4 КиБ
   config-слайс как отдельный фрейм (ROLE_DEVICE обязателен) — ядро не
   минтует подокна (`CAP_MINT` сужает права, не спаны; KERNEL-REQUESTS
   §3). Старая композиция drv-net получила бы слайс «мапом первой
   страницы ECAM» — функция 0:0.0, не NIC: латентный баг, который стенд
   никогда не доходил проверить. Честный ответ — дисциплина srv-serial:
   весь ECAM-спан одним мапом, смещение слайса вычисляет драйвер.
2. **Копия капа в ответе сессии — предмет QEMU-сверки.** Зеркало
   ipc.rs: копия (copy=true) с REF-источника требует у источника право
   `MINT`; переданные лоадером ROLE_SERVICE-рефы несут только
   WRITE|TRANSFER. Дом-конвенция (srv-auth минт-ответы LOGON, srv-dev
   клейм-ответы, ServerLoop-поезд) идёт копией по этому пути — раунд
   принял конвенцию (клейм-ответ devreg той же формы) и честно вносит
   вопрос в список пунктов QEMU-верификации: первый целевой прогон
   ответит для srv-auth/srv-dev/devreg alike.

## 1. Фаза A — Kit-порт drv-net (траншейная дисциплина)

### `drivers/net/src/main.rs` (композиционный корень, перешит)

| шаг | что |
|---|---|
| парсинг | `Kit::discover_page` → `Tranche::parse` напрямую (srv-serial precedent): ROLE_SELF_AS/DOORBELL/POOL, ROLE_MMIO в порядке лоадера, ROLE_IRQ |
| конфиг-мир | весь ECAM-спан одним мапом (`Mapper::map`, aux-страницы); `FunctionWindow::new(va + EcamWindow::function_offset(BDF), …)` — слайс внутри мапа, fail-closed тройка сохранена; забор `offset + ECAM_FUNCTION_LEN ≤ спан` → exit 2 |
| BDF | константа стенда `NIC_BDF (0,3,0)` — «manifest round replaces it», стойка SMOKE_BFD у serial |
| регистрация | `DEVICE_REGISTER` гейтится капом видового ECAM-спана — именно `spans[0]`; `DMA_ATTACH` → устройство |
| BAR-книга | [1..] мапуются целиком, `Bars::add(phys, pages·4K, va)` |
| MSI-X / транспорт | `command_enable`/`NicConfig`/`msix::wire`/`PciTransport` — без изменений: FunctionWindow сохраняет форму |

Таблица выходов переработана: 1 — транш неполон (нет ролей/MMIO);
2 — спан конфига короток для функции; 3 — проб отказал; 4 — эффект
ядра отказал (пул/мап/регистрация устройства).

### `drivers/net/src/dispatch.rs` (только параметр run)

`pub struct Authority { service_ep, as_cap, irqs: Vec<IrqLine> }`
(транш-производное слово вместо Kit) + `IrqLine { cap, line }`;
`run(volume, resolver, &Authority, msix)`; `NetHandler::irq` ищет линию
в Authority; строки демукса собираются тут же. 26 хост-тестов drv-net
не тронуты (Volume/adapter/msix — ноль правок).

### `libdrv/src/serve.rs` (одно добавление)

`pub fn spawn_demux_lines(as_cap, service_ep, lines) -> bool` —
транш-парсенный близнец `spawn_demux` (те же строки+claims, то же
разваливание в полл-деградацию); `spawn_demux(kit, extra)` делегирует
ему. **libnomad не тронут ни строчки** (добавление живёт в libdrv).
`libdrv/src/kit.rs` не тронут (остаётся drv-ahci — его дисциплина
отдельным раундом).

## 2. Фаза B — Dev-реестр клейма NIC

### `servers/dev/src/standreg.rs` (новый host-модуль, 11 тестов)

Таблица `{device_id, class, door}` фикс-массив (ROWS_MAX=4) +
`serve(req, badge)`:
- дверь клейма — badge == `DEV_BRAND_SERVICE` («devs»; чужой бренд →
  DEV_E_REFUSED, полный Dev claim_brands-рул в однословной форме);
- `validate()` вперёд (замороженный порядок: LOAD без fs_cap →
  DEV_E_IO — пинится тестом);
- **CLAIM по id / CLAIM_CLASS по роли** — join-половина: дверь
  поднятого драйвера в `Reply::claimed` (result0 и out_cap);
- роли никто не служит → DEV_E_CLASS; слот не найден → DEV_E_BAD_DEVICE;
- холодные плоскости (ENUM/RELEASE/EVENTS) → **DEV_E_REFUSED** —
  «the authority absent»: у стенда нет ни ECAM-walk авторитета, ни
  FS-сессии (полный srv-dev + FS-цепочка — раунд целой машины);
- `class_rows(window)` — факты `dev.N.id`/`dev.N.class` плотно от нуля:
  строка без класса / таблица мимо бюджета → Err (wiring-ложь, никогда
  угаданное/обрезанное); плотный стоп — честно.

Тесты: join-формы обеих клейм, класс-отказ, слот-отказ, чужой бренд,
холодные плоскости (+LOAD-слово валидации), фикс-бюджет с громким
переполнением, пин словаря (devs/drvs/NET/ecam_id(0,3,0)=0x18),
три факта-ридера (плотное чтение, id-без-класса, переполнение).

### `servers/dev/src/bin/devreg.rs` (новый тонкий бинарь, authrem-форма)

Транш: ROLE_CONFIG факты (`facts-devreg.bin`) → строки; ROLE_SERVICE
с badge `DRIVER_EP_BRAND` («drvs») и aux = ecam_id — двери поднятых
драйверов. Джойн по id (порядок-независимый): строка без двери /
дверь без строки → boot_fail (wiring-ложь). `ServerLoop::bind_conveyed`
+ handler → `devabi::Reply::encode` → `Reply::Sync` — дверь едет
копией ответного поезда (дом-конвенция §0.2). Bump-куча 64 КиB (authrem
дисциплина). Таблица выходов в доке бинаря.

### `servers/init` (гранты — глубокая проводка)

- **DrvNet**: гранты += весь ECAM-спан (`ROLE_MMIO` badge=phys,
  aux=pages) — [0] спан, [1..] BAR + IRQ; бюджет 6: 5 занято.
- **BootRole::Devreg** (новый, оба гостя, между drv-net и srv-net):
  PARENT/POOL + ROLE_CONFIG(факты devreg) + ROLE_SERVICE(дверь drv-net
  минтована `mint_sender(door, DRIVER_EP_BRAND)`, aux = ecam_id 0x18).
- **SrvNet**: гранты += ROLE_SERVICE(дверь devreg, badge «devs») —
  `find_ep_by_brand(DEV_BRAND_SERVICE)` теперь находит дверь, клейм
  `CLAIM_CLASS(net)` едет в devreg, ответ приносит дверь drv-net:
  **клейм-плоскость замкнута** (srv-net больше не умирает exit(2)).
- BOOT_SET: A=7 (timer, serial, drv-net, **devreg**, srv-net, srv-auth,
  smoke-auth), B=6 (+devreg перед srv-net); doors[8] хватает.
- devabi добавлен в зависимости srv-init (бренды/ecam_id/классы — только
  чтение констант; сам devabi не тронут — заморожен v1, ноль правок).

### `tools/` (сборка стенда)

| файл | что |
|---|---|
| `build-bundle` | CRATE_BINS += («srv-dev», [«devreg»]); оба гостя += bin «devreg» + факты («devreg», «devreg.txt»); прогон `-- both` зелёный (7+6 образов, 3+3 факта-страницы) |
| `stand-facts/devreg.txt` | `u64 dev.0.id 24`, `u64 dev.0.class 3` (ecam_id(0,3,0)=0x18=24; DEV_CLASS_NET) |
| `qemu-smoke.sh` | шапка: списки гостей с devreg; статусы: №5 (пул) + новый пункт верификации (копия капа в ответе) — «the stand's run settles it for the whole port» |

## 3. Замороженные ABI / libnomad — ноль правок

- **devabi**: не тронут ни на строчку (CLAIM_CLASS/бренды/классы —
  только чтение; заморожен v1).
- **netsockabi / authrabi / authcore / crypto.rs**: не тронуты.
- **libnomad**: не тронут ни строчку. Добавление раунда — `libdrv`
  `spawn_demux_lines` (новый pub, spawn_demux делегирует — отчёт выше).

## 4. Ядро-пробелы и статусы

| № | статус раунда |
|---|---|
| 3 (сужение окон) | эвристика проявила себя на drv-net: слайс конфигурации считается в юзерспейсе (`function_offset`); KERNEL-REQUESTS §3 остаётся запросом (минт части диапазона) |
| 5 | **ждёт пула** — init честно логирует `no pool seed`; стенд докладывает «stand ready, waiting for kernel pool seed» (статус, не провал) |
| 6 | открыт (транш для модуля 0) — без изменений |
| 8 | **глубокая проводка закрыта по коду**: Kit-порт drv-net + Dev-реестр клейма (слова PORT.md §4 №8 и AUTH-REMOTE-DESIGN §6 п.5 исполнены); пункты верификации первого прогона — №5 и копия капа в ответе |

## 5. QEMU-стенд: статус и точная команда

Стенд собран и запускается; прогон ждёт ядра с сид-капом пула (№5)
и самого образа ядра (сборка ядра — вне брифа):

```text
cd mimoza-userspace && source ~/.cargo/env
cargo run -p build-bundle -- both        # 13 образов + 6 фактов → init (A/B)
tools/qemu-smoke.sh <путь-к-ядру>        # ядро — аргументом
```

Скрипт поднимает гостя B (authrem на 8899 + devreg за drv-net) и гостя
A (smoke-auth за srv-auth ← клейм ← devreg ← drv-net); наблюдаемый
сигнал — маркер `AUTH-SMOKE-OK`/`AUTH-SMOKE-FAIL` в
`download/qemu-stand-guest-a.log`. Честный статус без ядерного пула:
init логирует `no pool seed`, скрипт выходит 0 со словом «stand ready,
waiting for kernel pool seed». Новый пункт верификации первого прогона:
копия капа в ответе сессии (§0.2) — если ядро требует MINT у
REF-источника, клейм-ответ devreg (и минт-ответы srv-auth, и клеймы
srv-dev alike) услышит отказ — отказ будет громким (LoopError::Kernel),
не молчанием; вопрос тогда уходит в KERNEL-REQUESTS (право MINT у
ROLE_SERVICE-минтов или слово смещения в CAP_MINT).

## 6. Счёт тестов по тронутым крейтам

| крейт | было | стало |
|---|---|---|
| srv-dev | 96 | 107 (+11 standreg: 8 клейм-плоскость, 3 факты-ридер; LOAD-слово валидации пинится внутри холодного теста) |
| drv-net | 26 | 26 (логика не тронута — только композиция и run-параметр) |
| mimoza-drv (libdrv) | 31 | 31 (spawn_demux_lines — target-only, делегирование) |
| srv-init | 17 | 17 (тесты словаря ролей/брендов обновлены: 9 ролей, +devs/drvs пины) |
| **весь workspace** | **926** | **937 / 0 провалов** |

Прочие крейты не тронуты; devabi/netsockabi/authrabi/authcore/crypto.rs
(замороженные) — ни строчки.
