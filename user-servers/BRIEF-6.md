# BRIEF-6 — DEEP-WIRE: глубокая проводка стенда (Kit-порт drv-net, Dev-реестр)

Workspace: `/home/z/my-project/work/userspace-iter1/mimoza-userspace`
(Rust edition 2024; `source ~/.cargo/env` в каждом bash). Task ID: **BRIEF-6**
= PORT.md §4 №8 остаток + AUTH-REMOTE-DESIGN §6 п.5: «Kit-дискавери drv-net
(его порт в libdrv-раунде), Dev-реестр для клейма NIC srv-net (srv-dev +
FS-цепочка — раунд целой машины)». Заказ пользователя: «давай глубокая
проводка стенда (Kit-порт drv-net, Dev-реестр) — за следующим раундом».

## 0. Опора (проверено по коду iter5) и владение

Опора: 926 хост-тестов / 0 провалов; 10 boot-бинарей; build-bundle +
stand-facts + qemu-smoke (REPORT-ITER5). Эталон проводки — **srv-serial**
(`drivers/serial/src/main.rs`): драйвер уже портирован на траншейную
дисциплину — ROLE_MMIO[0] = весь ECAM-спан, срез функции вычисляется
драйвером (`EcamWindow::function_offset`), BAR-фреймы по span-покрытию.
devabi v1 заморожен (CLAIM_CLASS=6, классы, бренды «devs»/«drvs») — ноль
правок. Хост-библиотеки drv-net (adapter/dispatch/msix, 26 тестов) —
композиция не меняет ни строчки их логики.

**Владение (тронуть можно только это):** `drivers/net/src/main.rs`
(композиционный корень — Kit-порт), `drivers/net/src/dispatch.rs` (только
параметр `run`/`NetHandler` — замена Kit на Authority), `libdrv/src/serve.rs`
(один новый pub: `spawn_demux_lines`; `spawn_demux` делегирует), 
`servers/dev/src/standreg.rs` + `servers/dev/src/bin/devreg.rs` (новые),
`servers/dev/Cargo.toml` (новый bin), `servers/init/src/main.rs` + `facts.rs`
(гранты DrvNet/Devreg/SrvNet, BOOT_SET), `tools/build-bundle`,
`tools/stand-facts/devreg.txt` (новый), `tools/qemu-smoke.sh` (слова статусов).
Запрещено: libnomad (ни строчки), devabi (заморожен), authrabi/authcore,
netsockabi v1-слова, `libdrv/src/kit.rs` (остаётся drv-ahci — его раунд
отдельный), существующие сигнатуры libnomad.

## 1. Две правды сверки (принять, не «поправить обратно»)

1. **Kit v2-слайс не существует на nomad.** `Kit::discover` ждёт
   4 КиБ config-слайс как отдельный фрейм (ROLE_DEVICE обязателен) — ядро
   не минтует подокна (`CAP_MINT` сужает права, не спаны — KERNEL-REQUESTS
   §3). Раньше drv-net получил бы слайс «мапом первой страницы ECAM» —
   неправильная функция. Честный ответ — дисциплина srv-serial: весь
   ECAM-спан одним мапом, смещение слайса вычисляет драйвер. Kit из
   композиции drv-net уходит; kit.rs остаётся в libdrv для drv-ahci.
2. **Копия капа в ответе сессии — предмет QEMU-сверки.** Зеркало ipc.rs
   пишет: копия (copy=true) с REF-источника требует у источника право
   `MINT`; переданные лоадером ROLE_SERVICE-рефы несут только
   WRITE|TRANSFER. Дом-конвенция (srv-auth минт-ответы LOGON, srv-dev
   клейм-ответы, ServerLoop-поезд) идёт копией по этому пути — раунд
   принимает конвенцию и честно вносит вопрос в отчёт как пункт
   QEMU-верификации (первый целевой прогон ответит для всех трёх alike).

## 2. Фаза A — Kit-порт drv-net (траншейная дисциплина)

* `drivers/net/src/main.rs`: `Kit::discover_page` умирает; парсинг транша
  напрямую (как srv-serial): ROLE_MMIO в порядке лоадера — [0] весь ECAM-спан
  (badge = phys, aux = страницы), [1..] BAR-фреймы NIC; ROLE_IRQ = линия GSI;
  ROLE_POOL/DOORBELL/SELF_AS как раньше. BDF — константа стенда (NIC_BDF
  0:3:0, «manifest round replaces it» — та же стойка, что SMOKE_BDF у
  serial).
* Конфиг-мир: весь спан одним мапом (Mapper::map, aux-страницы; территория
  MMIO_WINDOW); `FunctionWindow::new(va + function_offset(bus,dev,fn), …)` —
  срез внутри мапа, fail-closed тройка сохранена; забор: `function_offset +
  4 КиБ ≤ спан` (слайс короток — отказ, exit 2).
* `DEVICE_REGISTER` гейтится капом видового ECAM-спана — именно спан [0];
  `DMA_ATTACH` → устройство; слэб/RealContigSys — без изменений.
  `command_enable`/`NicConfig`/`msix::wire`/транспорт — без изменений
  (FunctionWindow сохраняет форму).
* `dispatch.rs`: `pub struct Authority { service_ep, as_cap, irqs }` (строки
  ROLE_IRQ: cap + линия); `run(volume, resolver, &Authority, msix)`;
  `NetHandler` ищет линию в Authority; `spawn_demux_lines` (новый pub libdrv)
  вместо `spawn_demux(kit,…)` — те же строки+claims.
* Таблица выходов: 1 — транш неполон (нет ролей/MMIO); 2 — спан конфига
  короток для функции; 3 — проб отказал (транспорт/ядро bring-up); 4 —
  эффект ядра отказал (пул/мап).

## 3. Фаза B — Dev-реестр (клейм-плоскость стенда)

* `servers/dev/src/standreg.rs` (host, alloc-free): таблица строк
  `{device_id, class, door}` (фикс-массив), `serve(req, badge)` —
  CLAIM по id, CLAIM_CLASS по роли (join-половина: дверь поднятого драйвера
  в `Reply::claimed`); LOAD/RELEASE/EVENTS/ENUM → `DEV_E_REFUSED` (холодные
  плоскости — раунд целой машины: у стенда нет ни FS-цепочки, ни ECAM-walk
  авторитета — «the authority absent» честное слово); `validate()` вперёд.
  Дверь клейма: badge == `DEV_BRAND_SERVICE` («devs» — бренд минта init);
  чужой бренд → DEV_E_REFUSED.
* `bin/devreg.rs`: транш = ROLE_SERVICE с badge `DRIVER_EP_BRAND` («drvs»)
  и aux = ecam_id — двери поднятых драйверов; ROLE_CONFIG факты
  (`devreg.txt`: `dev.0.id`/`dev.0.class`) → строки; джойн по id — строка
  без двери = wiring-ложь → boot_fail. ServerLoop::bind_conveyed поверх
  DOORBELL/SELF_AS; ответ — `devabi::Reply::encode` → `Reply::Sync`
  (поезд копии — дом-конвенция §1.2).
* `srv-init`: BootRole::Devreg (после drv-net, до srv-net — в обоих гостях);
  гранты: PARENT/POOL + ROLE_SERVICE(дверь drv-net, badge «drvs», aux=ecam)
  + ROLE_CONFIG(факты); **SrvNet += ROLE_SERVICE(дверь devreg, badge
  «devs»)** — srv-net больше не умирает exit(2) на клейме.
* `grants_for` бюджет 6: DrvNet = PARENT+POOL+MMIO(ecam)+MMIO(bar)+IRQ = 5 ✓;
  SrvNet = PARENT+POOL+MODULE(facts)+SERVICE(tsrv)+SERVICE(devs) = 5 ✓;
  Devreg = PARENT+POOL+CONFIG(facts)+SERVICE(drv-net) = 4 ✓; doors[8]: A=7, B=6 ✓.

## 4. Сборка стенда и прогон

* `build-bundle`: CRATE_BINS += («srv-dev», [«devreg»]); оба гостя
  += bin «devreg» + факты («devreg», «devreg.txt»).
* `stand-facts/devreg.txt`: `u64 dev.0.id 24` (ecam_id(0,3,0)),
  `u64 dev.0.class 3` (DEV_CLASS_NET).
* `qemu-smoke.sh`: списки ролей гостей в шапке (+devreg в обоих), статусы
  честно (№5 — пул; новый пункт: копия-кап в ответе — QEMU-верификация).
* Прогон: `cargo test -p <crate>` по каждому тронутому + весь workspace;
  boot-сборки всех 11 бинарей (10 + devreg) + `build-bundle both`.
  Ожидаемый счёт: ~926 + 10±2; планка 0 провалов.
* Доки: PORT.md (статус-абзац, §3 строка drv-net/srv-dev, §4 №8 — остаток
  закрыт по коду, прогон ждёт №5), REPORT-ITER6.md + zip
  `mimoza-userspace-nomad-port-iter6.zip` в download/.

## 5. Правила

Английские комментарии; логика хост-библиотек не тронута; тесты не
ослаблять; выравнивание — по соседним модулям; devabi/netsockabi —
замороженные, ноль правок; libnomad — ноль правок (spawn_demux_lines живёт
в libdrv — добавление, в отчёт); каждая правка wire-слов пинится тестом
на константы.
