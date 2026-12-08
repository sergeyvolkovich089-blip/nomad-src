# nomad — анализ недостающего функционала (GAPS)

**Дата:** 2026-12-05
**Решения и порядок работ с 2026-12-07** — в [ROADMAP.md](ROADMAP.md): этот документ остаётся инвентарём.
**Источники:** код `kernel/` + `user-servers/` (433 файла Rust/Zig, без `target/`), документация `PORT.md`, `POSIX.md`, `KERNEL-REQUESTS.md`, `REPORT-ITER5.md`, `REPORT-ITER6.md`, `AUDIT-ITER2.md`, `BRIEF-6.md`, `DEMUX-WORKER.md`, `kernel/PLAN.md`, `kernel/CHANGES.md`, `kernel/NOTES.md`.
**Метод:** три параллельных прохода (ядро / userspace / документация) + точечная сверка grep-ом. Ниже помечено, что проверено в коде, а что взято из документации.
**Обновлено 2026-12-06:** первый сквозной прогон стенда A↔B (§3 «Закрыто 2026-12-06»), чистка предупреждений (0 во всех целях: host, тесты, `x86_64-unknown-none --features boot`; кроме `libpam` — отдельный пакет вне workspace), план до полноценной ОС переписан (§4–§5). Тесты: ядро 625, `user-servers` 1108 (+2 `hlfs`, падающих без образа `demo.hfs`, и тесты вендорного `dlmalloc` — см. §3 «Открыто»).
**Обновлено 2026-12-06 (PCI):** загрузчик больше не сканирует PCI и не декодирует MCFG; ядро получает окно ECAM из ACPI, ранний `srv-init` вызывает библиотеку `srv-dev` для измерения BAR и регистрации прав через `SYS_RESOURCE_CLAIM`. Контракт, ограничения и проверка — в [PCI-BOOTSTRAP.md](PCI-BOOTSTRAP.md).
**Обновлено 2026-12-05 (второй прогон дня):** сверка сборкой и тестами — `user-servers`: 968/968 host-тестов, boot-бинарники `x86_64-unknown-none --features boot` 13/13 плюс `srv-init`; `kernel`: 621/621. Дефекты, закрытые этим прогоном, — §3 «Закрыто 2026-12-05».

---

## 1. Контекст

**nomad** — десктопное микроядро: ядро на Rust (`no_std`, x86_64), загрузчик на Zig (UEFI/OVMF, QEMU), userspace — портированный Mimoza (35 крейтов, `x86_64-unknown-none`). Серверы общаются через capability-каналы (`nipc`, lock-free MPMC), данные — через разделяемую память (zero-copy). Планировщик `sheduller/carbon` (SUTURE-порт): 2 уровня, per-CPU очереди, миграция, AMP. Итерации порта 1–8 закрыты по коду (926/937/979 host-тестов). Сверка 2026-12-05: фактически в дереве 968 host-тестов userspace и 621 тест ядра, все зелёные; расхождение с заявленными 979 не расследовано.

## 2. Явно заявленные пробелы (из документации проекта)

| Пробел | Источник | Статус |
|---|---|---|
| **`SYS_LOG`** — нет сисколла логирования; userspace пишет в in-process ring | `PORT.md:206`, `PORT.md:140`; `KERNEL-REQUESTS.md:7` (приоритет высокий) | **Закрыт** — `SYS_LOG` в `kernel/impl/system_impl/src/abi.rs`, вывод через `LOG_SINK` в serial (стенд 2026-12-06 читает логи серверов) |
| **Пул + транш для модуля 0** — `srv-init` не получает seed-памяти | `PORT.md:210-211` (пробелы №5, №6) | **Закрыт** — стенд 2026-12-06 поднимает 11 серверов из `srv-init` энд-то-энд |
| **Сужение окна при минте капа** — нельзя выдать поддиапазон фреймов | `KERNEL-REQUESTS.md:3`; `REPORT-ITER6.md:137` | **Закрыт**: `SYS_MEM_SLICE`/`SYS_IOPORT_SLICE` сохраняют границы в capability reference, проверяют их при map/передаче |
| **`IRQ_BIND` на канал** — упрощение привязки прерываний | `KERNEL-REQUESTS.md:46` | На будущее, не блокер |
| **QEMU-чеканка копирования капов в сообщениях** | `PORT.md` | Не закрыто |
| **POSIX §7 открытые пункты** — физический `..` после симлинка, stdin/энтропия, `llvm-libc` OSUtil-обёртка, `FD_CLOEXEC`/fork-плоскость, fd-бюджет 64 | `POSIX.md:112-122` | Открыты |

## 3. Проверено в коде (уточнения)

### Реализовано (вопреки первому впечатлению от кода/доков)
- **`MEM_PROTECT` (сисколл №35)** — реализован: `kernel/impl/system_impl/src/mem.rs:214` (смена прав на месте, W^X, без unmap+map), диспетч `kernel/impl/system_impl/src/dispatch.rs:350`. Шаг 24.
- **TLB-shootdown** — реализован и подключён: `kernel/arch/x86/src/tlb.rs` (broadcast IPI 0xFA + `shootdown_barrier`), вызовы из `kernel/arch/x86/src/vm/mod.rs:560-564,624` и барьер в `mem.rs` при `MEM_UNMAP` (вне локов). Шаг 15.
- **Futex / MSI / IRQ affinity** — сисколлы 55–59 присутствуют в `kernel/impl/system_impl/src/abi.rs:476-512` (шаг 25).

### Закрыто 2026-12-05 (дефекты, вскрытые прогоном тестов и сборкой под таргет)

- **Длина значения xattr не передавалась по проводу `FS_OP_XSET`** (проверено в коде). Сервер брал значение от NUL имени до конца страницы кадра, а клиент писал `name NUL value` в переиспользуемый scratch-кадр, не очищая хвост (`user-servers/libposix/src/real.rs:311-314`) — на таргете `setxattr` сохранял значение плюс остаток предыдущей операции, и `getxattr` возвращал его как есть (`result0` честный, содержимое — нет). Хост-тест это ловил (ожидал точные 2 байта), но до правки провал маскировался более ранним assert-ом того же теста — чтением строки из кадра предыдущего `GETATTR`, хотя `SETATTR` по ABI (`user-servers/abi/fs/src/lib.rs:249-253`) строку в ответ не пишет. Закрыто: старшая половина `offset` несёт длину значения — `xattr_offset`/`xattr_flags`/`xattr_value_len` (`user-servers/abi/fs/src/lib.rs:295-313`), валидатор проверяет обе половины (флаги → `FS_E_BAD_PATH`, длина сверх кадра → `FS_E_BOUNDS`; `user-servers/abi/fs/src/lib.rs:1107-1121`), сервер режет ровно заявленную длину (`user-servers/servers/fs/src/serve.rs:739,758-765`), клиент длину передаёт (`user-servers/libposix/src/real.rs:315-316`). NUL разделителем значения не является — двоичные значения с нулевыми байтами (`security.capability`) работают.
  **Это правка замороженного wire-ABI** — осознанное отступление от правила `user-servers/PORTING-GUIDE.md` («порт не меняет кодексы `abi/*`»): клиент, собранный до правки, читается новым сервером как длина 0, пересборка обеих сторон обязательна.
- **Координата death-watch в `srv-exec` была рассогласована** (проверено в коде). Ветка запуска передавала в `watch_ctx` proc cap (`user-servers/servers/exec/src/launch.rs:398`), ветки respawn — `task_id` (`user-servers/servers/exec/src/serve.rs:280,301`). Контракт шва — proc/AS-кап: `ctx_of(as_cap)` (`user-servers/servers/exec/src/main.rs:375`, вызов `main.rs:726`). Реальный `load_suspended` возвращает child AS handle в оба слота кортежа (`main.rs:1022-1030`), поэтому на таргете расхождение было невидно — ловил его только фейк с различающимися `task_id`/`proc_cap`. Закрыто: обе ветки respawn переведены на `old.proc_cap`.
- **`srv-net` не собирался под таргет** (проверено сборкой). `user-servers/servers/net/src/main.rs:75,208` читает VarTable (`net.ip`/`net.prefix`/`net.gw`) через `boot_protocol`, но зависимость в `servers/net/Cargo.toml` отсутствовала (у `srv-fs`, `srv-perm`, `srv-timer`, `srv-dev`, `srv-auth`, `srv-init`, `libshared` она есть). Хост-тесты этого не видели: бинарник закрыт `required-features = ["boot"]`. Закрыто.
- **Гонка в host-тестах `srv-serial`** (проверено прогоном, тестовая инфраструктура). `PROBES` — глобальный атомик (`user-servers/drivers/serial/src/plugin.rs:46`), оба probe-теста идут параллельными потоками harness, и дельта `before + 1` в тесте на отказ ловила инкремент соседа — флаки с 2026-12-03, в изоляции тест проходил всегда. Закрыто мьютексом в тестовом модуле.

Методическое: `cargo build --workspace --target x86_64-unknown-none` — некорректная команда сверки (тянет под bare-metal хост-утилиты `build-bundle`/`hlfs-tools`/`mimoza-sign` и std-фичи — `hlfs` имеет `default = ["std"]`, плюс `ed25519-compact`/`crypto-common`; ~115 ложных ошибок). Правильный прогон — по бинарникам, как делает `user-servers/tools/build-bundle`.

### Закрыто 2026-12-06 (первый сквозной прогон стенда A↔B, `AUTH-SMOKE-OK` без деграда)

Стенд: два гостя q35 + OVMF + `-device intel-iommu`, `virtio-net-pci` с `iommu_platform=on,disable-legacy=on`, кабель — unix-stream. Итог: HELLO → Nonce, PQAUTH (1160 Б) → PqSession, финальный раунд — все три в обе стороны; строки `auth: authr down, local path` в логе A нет.

- **drv-net не согласовывал `VIRTIO_F_ACCESS_PLATFORM`** (проверено прогоном + трассой QEMU). Очереди несут IOVA ядра (`DMA_ADDRESS`), а `virtio-drivers` 0.13 бит 33 не принимает. Без `iommu_platform` QEMU читал IOVA как GPA (`iova 0x4c000` вместо `gpa 0x2c28c000`) — TX не поп-ался; с ним — `virtio_validate_features` отклонял `FEATURES_OK`, статус застревал на 3. Закрыто: `user-servers/drivers/net/src/platform.rs` (`PlatformTransport` над `PciTransport`, 2 host-теста), подключение в `drivers/net/src/main.rs`. **Стенд обязан запускать NIC с `iommu_platform=on`.**
- **Факт `auth.authr_ip` в порядке байт `net.*`** (проверено). `tools/stand-facts/auth-a.txt`: `167772162` (0x0A000002) распаковывался `netsockabi::ip_unpack` как 2.0.0.10 → вне подсети → ARP на несуществующий шлюз 10.0.0.254. Закрыто: `33554442` (0x0200000A). Две конвенции упаковки IPv4 в проекте остаются: `net.*` — первый октет в старшем байте, `netsockabi`/`auth.*` — в младшем.
- **`TASK_YIELD` терял задачу** (проверено). Диспетчер уходил в `dispatch_until_switch` без возврата Running-задачи в очередь — её никто не будил (authrem висел после первого POLL). Закрыто: `put_prev` перед выбором (`kernel/impl/kernel/src/dispatcher.rs`, ветка `yield_flow`), флаг `yield_flow` — per-CPU (`kernel/impl/system_impl/src/lib.rs`, та же гонка, что у `exit_flow` 2026-12-05).
- **NSOCK-клиент srv-auth передавал OWNED-кап фрейма как REF-перенос** (проверено: `IPC_SEND` → `CAP_NOT_FOUND`=101 на B; на A переносился чужой REF того же индекса). Закрыто: `user-servers/servers/auth/src/netpool.rs` `NsClient::call` чеканит одноразовый REF (READ|WRITE|MAP|TRANSFER) на вызов — дисциплина `mint_frame_ref` из `servers/net/src/client.rs`; srv-net уничтожает перенесённый REF после копии (`FrameIo::release`, `servers/net/src/sockets.rs`), `RECV` — peek → запись во фрейм → dequeue (отказ фрейма больше не теряет датаграмму). Чинит и `bin/authrem.rs`, и `bin/kdcref.rs`.
- **`TIME_NOW` читался как наносекунды** (проверено). Ядро отдаёт тики TSC (`kernel/userspace/libuserspace/src/time.rs`: «TIME_NOW() -> тики», есть `TIME_FREQ`); `/ 1_000_000` при TSC 2 ГГц давало «мс» вдвое короче — дедлайны шли вдвое быстрее. Закрыто в srv-auth: `netpool.rs` `target_now_ms`, `bin/authrem.rs` и `bin/kdcref.rs` `now_ms` — пересчёт через `TIME_FREQ`. Дедлайн ответа AUTHR `RECV_TIMEOUT_MS` 500 → 2000 мс (оценка цепочки NSOCK — 4–6 периодов srv-net по 100 мс).

- **srv-fs: часы и признак жизни** (проверено прогоном). `kernel_time_now` реального адаптера (`user-servers/servers/fs/src/transport.rs`) отдавал тики TSC под контрактом «ns» — теперь `TIME_NOW * 1e9 / TIME_FREQ`. Строки «up» у srv-fs не было вовсе (не отказ — так написан `main.rs`): добавлены `fs: tranche ok`, `fs: constfs ok`, `fs: up (nomad tranche, <мир>)`. Стенд: srv-fs жив на обоих гостях, мир — `ramfs` (`/tmp`; гранта `gio` на стенде нет).
- **authrem: ошибки цикла** (проверено в коде, стенд зелёный). `user-servers/servers/auth/src/bin/authrem.rs`: отказ `RECV` — лог `authrem: recv <код>` + `task_yield` (раньше — молчаливый горячий цикл); отказ `POLL` — лог + yield, `boot_fail(4)` только после `POLL_FAILS_MAX` = 64 отказов подряд (раньше — первый же); не-AUTHR датаграмма — лог `authrem: bad dg <len>`. srv-net: датаграмма сверх потолка (`Truncated`) снимается из сокета (после перехода `RECV` на peek она заклинила бы лейн навсегда).
- **libposix передавал OWNED-фреймы как REF-перенос** (проверено в коде; проверен target compile). В `libposix/src/real.rs` добавлен одноразовый REF mint на вызов для FS, GIO и NET scratch-фреймов, включая FS-сессию `PmClient`; при отказе вызова клиент удаляет вернувшийся REF. Получатель освобождает входящие refs после обработки: `srv-fs` — после CALL/NOTIFY, serial GIO — после запроса (включая ранние отказы); `srv-net` уже освобождал кадр после копии.

- **Чистка предупреждений и отладочного кода** (проверено сборкой во всех целях + стенд run19 зелёный). Найденное по дороге:
  - **KDC: `_MSG_TGS_REQ` был образцом-привязкой, а не константой** (`servers/auth/src/kdcref.rs`) — любой тип кроме AS-REQ уходил в TGS-ветку, ветка отказа была недостижима. Сейчас маскируется декодером (пропускает только AS/TGS). Закрыто: импорт `MSG_TGS_REQ`.
  - **Гонка в `libposix/tests/posix_signal_battery.rs`**: общий `static CAUGHT` у параллельных тестов — флаки `blocked_signals_wait`/`alarm_fires_at_the_poll_point`. Закрыто мьютексом в `rig()`.
  - Удалены одноразовые трассы полигона 2026-12-05 (`system_impl/src/task.rs` regs/start, `drv-net` дамп транша и `auth ep`, `libnomad` `loop door`), мёртвые константы старого цикла `srv-net`, поле `RealDev::enabled` (дублировало `session.is_some()`), `ServerLoop::as_cap`.
  - Зависимости, нужные только boot-бинарникам, стали `optional` под фичей `boot` (`srv-auth`, `srv-fs`, `srv-net`, `srv-init` — у последнего они же в `dev-dependencies` для тестов, `libcrt` — `fs` для `crt-demo`); реально неиспользуемая `devabi` у `servers/disk` удалена.
  - Пометки «полигон» в комментариях, объясняющие *почему* код устроен так (дедлоки, IPI, атомарный вход в userspace), сохранены сознательно — это история решений, не мусор.

### Закрыто 2026-12-06: платформенная шина (шаг 1), `rtc` и `power`

Устройства платформы ищутся по PnP-ID (EISA-слово `_HID` ACPI), а не по адресам: при смене чипа меняется драйвер за ролью, клиенты остаются прежними. Проверено на стенде: время госта совпало с хостом (04:26:51 против 04:26:52), гость A сам выключился через S5, весь стенд прошёл за 13 с при таймауте 120 с, `AUTH-SMOKE-OK` без деграда.

- **ABI записи** (`kernel/impl/system_types/src/boot.rs`, зеркала `libuserspace/src/boot.rs`, `bootloader/core/bootinfo.zig`): `devid = DEVID_PLATFORM (1<<63) | eisa<<16 | uid`, доп. слово записи в битах 48..64 `flags`. `PNP0B00` (CMOS RTC): доп. слово = индекс регистра века. `NMD0001` (ACPI fixed hardware): младший байт — роль окна (PM1a/PM1b_CNT/RESET) | `VALUE_VALID`, старший — `SLP_TYP` S5 или байт сброса.
- **Источник записей — FADT** (`bootloader/modules/acpi.zig` `parseFadt`, `findS5`; `core/pipeline.zig` `pushPlatform`): PM1a/b_CNT (X_-поля в приоритете), регистр сброса (только I/O-пространство), CENTURY, флаг «нет CMOS» (IAPC_BOOT_ARCH), `\_S5` — байтовым поиском по DSDT (`NameOp _S5_ PackageOp …`), без AML-интерпретатора. Позже источником станет uACPI-сервер (тот же формат записей).
- **Ядро**: `SYS_IOPORT_READ`/`SYS_IOPORT_WRITE` (64/65), ширина 1/2/4; весь доступ обязан лежать в окне.
- **Userspace**: `abi/platabi` (роли `rtc`/`power`, бренды `rtcs`/`pwrs`, календарь UTC↔UNIX), `drivers/rtc` (CMOS: UIP, устойчивые снимки, BCD/бинарный, 12/24 ч, век; ядро за швом `Cmos`, хост-тесты), `drivers/power` (S5: `SLP_TYP`, затем `SLP_EN` по PM1a/PM1b; сброс: регистр FADT; шов `Ports`). `srv-init`: роль `BootRole::Platform { hid }` отдаёт драйверу все записи устройства с данным PnP-ID; если устройства нет, запись загрузки пропускается. `smoke-auth`: эпилог читает RTC и выключает машину.
- **Стек корневого процесса 16 → 64 КиБ** (`bootloader/target/modules.zig` `USER_STACK_PAGES`): кадр `Loader::spawn` с пробами ≈12 КиБ, при росте `World` init падал с `#PF` в прологе `spawn`.

### Открыто после стенда 2026-12-06

- **Маркер `AUTH-SMOKE-OK` не доказывает удалённую аутентификацию** (проверено). При недоступном AUTHR `FallbackGate` молча уходит в локальное хранилище (`servers/auth/src/remote.rs:120-127`), smoke смотрит только на `AUTH_OK` — прогоны 12–13 стенда дали `OK` через деград. Честный критерий: `AUTH-SMOKE-OK` **и** отсутствие `auth: authr down, local path` в логе A. `tools/qemu-smoke.sh` этого не проверяет.
- **`tools/qemu-smoke.sh` устарел** (проверено). Грузит ядро через `-kernel`/`-initrd`, без OVMF, без `intel-iommu`, без `iommu_platform=on` у NIC, `-netdev socket` — стенд в таком виде не поднимается. Рабочая схема: `mkimage` (`kernel/bootloader`, `zig build mkimage`) → GPT/ESP-образ на гостя, q35 + OVMF pflash + `-device intel-iommu`, `virtio-net-pci,...,iommu_platform=on,disable-legacy=on`, `-netdev stream` (unix), `pci-serial` для маркеров. Маркер smoke идёт в `pci-serial`, не в лог ядра (COM1).
- **Запись MSI-X попадает в PBA** (наблюдение QEMU `-d guest_errors`): `PCI [0000:00:00:03.0] attempt to write to MSI-X PBA at 0x0/0x4` во время подъёма drv-net. Кто пишет (drv-net `msix.rs::wire` или ядро в `MSI_ALLOC`), не установлено; работают ли MSI-X-векторы очередей — не проверено (стенд живёт на поллинге srv-net с периодом 100 мс).
- **Образ `fs/hlfs/demo/demo.hfs` отсутствует в дереве** (проверено): падают `hlfs` `tests/demo_budget.rs` и `tests/demo_smoke.rs` (`open demo.hfs: NotFound`), генератора в репозитории не найдено — либо вернуть образ, либо научить тест собирать его через `hlfs-tools`.
- **Host-тесты вендорного `dlmalloc` падают** (6 шт., `set_granularity`/`treemap`): `vendor/dlmalloc/src/dummy.rs:39` отдаёт `page_size() == 1`, тесты ждут реальную страницу. На таргет не влияет; исключать `-p dlmalloc` из host-прогона или поправить dummy-платформу.
- **Ядро трассирует каждый IPC/DMA/MEM-сисколл безусловно** (`kernel/impl/kernel/src/dispatcher.rs:255-290`, `format!` + serial на каждый вызов; urpc donate-restart `system_impl/src/urpc.rs`). Для отладки стенда незаменимо, для рабочей системы — главный тормоз и шум; спрятать за cargo-фичу `kernel-trace` (по образцу `kernel-diag` у klsm).
- **QEMU 11.1.3: `x-query-virtio-status` (QMP/HMP) роняет QEMU** (`qapi-visit-core.c:52` assertion) — для отладки использовать `info virtio-queue-status`.

### Подтверждённые отсутствия
- **HPET-драйвера нет** — HPET только парсится (ACPI/MCFG) и фигурирует как имя бэкенда в конфиге (`user-servers/abi/timerabi`, `user-servers/abi/bootcfg`); время — TSC + LAPIC (`kernel/arch/x86/src/apic.rs:18,284`).
- **Графики/GPU нет** — `FramebufferInfo` есть в `BootInfo` (`kernel/impl/system_types/src/boot.rs:256`), ядро мапит его при загрузке (`kernel/impl/kernel/src/boot.rs:243-250`), но драйвера framebuffer/GPU нет ни в ядре, ни в userspace.
- **Сети в ядре нет** (по дизайну микроядра); в userspace — `srv-net` на smoltcp, но без утилит.
- **Сигналы — только клиентская эмуляция** в `libposix` на poll-точках (`user-servers/libposix/src/signal.rs:23`, KERNEL GAP).
- **ELF-загрузчик в ядре отсутствует по дизайну** — regs ставит userspace-загрузчик (`kernel/impl/system_impl/src/task.rs:113`).

## 4. Чего не хватает до полноценной ОС (без графической оболочки)

Сверка 2026-12-06: grep по коду + стенд. Графика/оконная система/композитор — отдельная работа владельца проекта и здесь не планируется; ниже — всё, на что она будет опираться. «Есть» — проверено в коде; «нет» — grep пуст или только имена в манифестах.

### 4.1 Ядро и базовые механизмы
| Что | Состояние | Где / почему важно |
|---|---|---|
| Источник энтропии | **есть** (2026-12-08): ядерный CSPRNG `SYS_RANDOM=72`/`SYS_RANDOM_ADD=73` (`kernel/impl/system_impl/src/random.rs`: SHA-256-пул, ChaCha20 с быстрым стиранием ключа; засев RDSEED/RDRAND на boot). `/dev/urandom`/`getrandom`/`getentropy` (libposix) и srv-auth (PQ `m`, конфаундеры, nonce AUTHR, сессионные ключи и nonce KDC) берут из него | Осталось: драйвер virtio-rng (машины без RDRAND) — нужен автозапуск драйвера в srv-dev (сейчас только по CLAIM); ASLR в srv-link/srv-exec; `/dev/random`-блокировка не нужна (неготовый генератор отвечает EAGAIN) |
| Часы реального времени | **подключены** | `srv-timer` берёт начальное UTC от роли `rtc`; `SYS_TIME_REALTIME` и `CLOCK_REALTIME` возвращают часы RTC + монотонный ход. Проверено в QEMU |
| Питание: shutdown/reboot | **S5 и сброс есть** (роль `power`, `drivers/power`) | Без AML: `_S5` найден байтовым поиском, нет `_PTS`/`_TTS`, нет suspend (S3), нет кнопки питания (SCI/GPE). Полностью закроет uACPI-сервер (§5, этап 1 п. 8а) |
| Обнаружение устройств платформы | **PCI вынесен из загрузчика; остальное частично** | Ядро читает MCFG, библиотека `srv-dev` измеряет BAR и выбирает UART/NIC по PCI identity через `srv-init`; фиксированные BDF и IRQ NIC удалены. HPET GSI берётся из MADT ISO для ISA IRQ0. `bus="platform" hid=…`, классы rtc/power и сужение IOPORT реализованы в ABI/парсере, запуск platform-драйверов по этим правилам ещё не доведён |
| IOMMU и платформа | частично | RMRR из DMAR парсится (`iommu-rs` `dmar.rs`), но ядром **не применяется** (USB-legacy/iGPU на железе сломаются); проверка, что SCI/IRQ8 идут через IOAPIC с interrupt remapping, не сделана |
| Ядерная трасса за фичей | трассирует всё | см. §3 «Открыто» |
| `fork` | эмуляция: перезапуск модуля по `argv[0]` (`libposix/src/api.rs:2582-2611`) | Нет копирования адресного пространства/COW — программы, зависящие от состояния после `fork`, ломаются. Нужны COW-примитив в ядре (MEM_CLONE/AS_FORK) либо честный отказ + `posix_spawn` |
| Сигналы | клиентская эмуляция на poll-точках (`libposix/src/signal.rs:23`) | Нет асинхронной доставки (прерывание блокирующего вызова, `SIGSEGV` по фолту, `SIGCHLD`). Нужен ядерный upcall/notification на задачу |
| Подкачка/вытеснение | **нет** | Вся память резидентна; для десктопа приемлемо на первом этапе, но нет и учёта OOM на уровне системы |
| Многопоточность | есть (pthread в `libposix`, futex — сисколлы 55–59) | — |

### 4.2 Драйверы и устройства
| Что | Состояние | Примечание |
|---|---|---|
| Ввод: клавиатура/мышь | **сервер есть, драйвера-источника ещё нет** | `srv-input` + `abi/inputabi` готовы (2026-12-08: протокол, usage/evdev/ps2, кольца, маршрутизатор). Первый источник — virtio-input **загружаемой библиотекой** (D8, INPUT.md §12: дескриптор `inputabi::plugin` готов; далее PlatformTransport, хост в srv-input, DEVICE_HANDOFF). Затем PS/2 (таблица готова), USB HID |
| USB (xHCI) | **mass storage есть** (`drivers/usb`, стенд `guest-usb`, до 8 носителей, hot-plug) | Нет HID (ввод). Разделы GPT/MBR и FAT/exFAT разбирает `srv-fs` (2026-12-07). xHCI на MSI-X (таблица должна быть в BAR0, иначе тик 100 мс). Не проверено на реальном железе |
| Хранилище | AHCI (`drivers/ahci`), virtio-blk/NVMe-заготовки в `servers/disk` | virtio-blk — та же проблема `VIRTIO_F_ACCESS_PLATFORM`, что была у NIC (§3 «Открыто»: не проверено); на стенде диска нет, `srv-fs` живёт на `ramfs` |
| Сеть | virtio-net + `srv-net` (smoltcp, UDP; TCP-операции в `netsockabi` 8–13) | Нет DHCP, DNS-резолвера, IPv6 (smoltcp собран IPv4-only); TCP через `libposix` не проверялся на стенде (`netsock.rs`: поле `stream` нигде не читается). Нет драйверов реальных NIC (e1000/rtl8139) |
| MSI-X | векторы выделяются, но работа не проверена; запись в PBA (§3 «Открыто») | `srv-net` живёт поллингом 100 мс — латентность и CPU |
| Framebuffer/GPU | `FramebufferInfo` в `BootInfo`, драйвера нет | Нижний слой для оболочки: сервер, раздающий фреймбуфер (GOP), затем virtio-gpu |
| Звук | **нет** | HDA/virtio-sound — после ввода и графики |

### 4.3 Файловая система и хранение
- On-target ФС: `hlfs`, FAT12/16/32 и exFAT на чтение и запись (hadris внутри `srv-fs`, 2026-12-07), плюс `ramfs`/`constfs`. Таблицы разделов GPT/MBR читаются и пишутся (`FS_OP_PARTITION`), форматирование поддерживает HLFS, FAT и exFAT. Нет NTFS, ISO 9660, APFS: их план — внешние серверы за FUSE-подобным бэкендом. Нет `mount`/`umount` на таргете, нет жёстких ссылок и квот.
- Нет постоянной корневой ФС на стенде: `/etc`, `/home`, конфиги живут в фактах `srv-init` (`tools/stand-facts/*.txt`) — нужен диск с hlfs-корнем и загрузка конфигурации с него.
- Ограничение wire-ABI: путь в `OPEN` — 15 байт + NUL (`servers/fs/src/main.rs`, комментарий про `/v`) — для настоящей иерархии каталогов нужен длинный путь через кадр.

### 4.4 Пользовательское окружение (не графическое)
- Нет интерактивного шелла и coreutils на таргете (`hlfs-shell` — хост-инструмент).
- Нет TTY/PTY-сервера (`libposix/src/tty.rs` — эмуляция над serial, grep `pty`/`ptmx` пуст) — без PTY не будет терминального эмулятора в оболочке.
- Нет `getpw*`/`getgr*`, `/etc/passwd`-плоскости и NSS; пользователи — только в фактах `srv-auth`. PAM — один модуль.
- Нет управления сервисами кроме статического плана `srv-init` (нет запуска/остановки/рестарта по запросу, нет журналирования логов в файл).

### 4.5 Сборка и распространение ПО
- C-программы: `llvm-libc` + `libposix` + `libcrt`. Нет порта Rust `std` (target `x86_64-unknown-nomad`) — каждая Rust-программа пишется под `no_std` + `libnomad`.
- Динамическая линковка — модель Windows (загрузчик внутри процесса, без `PT_INTERP`/`ld.so`): `libshared` связывает всё при загрузке (`-z now`, ленивого PLT нет), запечатывает `PT_GNU_RELRO` через `MEM_PROTECT`, ищет символы только в самом объекте и его `DT_NEEDED`, страницы RX/RO берёт общими из кэша FS (`FS_OP_CACHE_PAGE`), RW/GOT/BSS — свои; `srv-dev`/`srv-exec` готовят стартовый пакет, `libcrt` вызывает `libshared::entry::link`. Брокерный `dlopen` и сервер `srv-link` удалены. Открыто: (1) не проверено в QEMU — нет настоящей `.so` и smoke-теста с `DT_NEEDED`; (2) тулчейн не собирает `.so` (`nomad-clang` умеет только `link --dynamic`, компиляция `-fPIE` + `-ftls-model=local-exec`, нужен режим `-fPIC`/`-shared`/`-soname`); (3) список библиотек и sha256-пины из манифеста (`servers/exec/src/manifest.rs`) не проверяются — `DT_NEEDED` ищется как `/lib/<soname>` в FS-сессии процесса; (4) Rust-программы (`nomad-rt`) динамически не линкуются. Нет пакетного менеджера и установки ПО на диск.
- Нет кросс-тулчейна/sysroot как артефакта сборки — порт стороннего ПО невозможен без него.

### 4.6 Инфраструктура разработки
- `tools/qemu-smoke.sh` устарел (§3 «Открыто»); рабочий цикл стенда пока живёт вне репозитория. Нужен воспроизводимый скрипт стенда в `tools/` с честным критерием (маркер **и** отсутствие деграда).
- ~~Проект не под git~~ — закрыто: репозиторий ведётся (коммиты сессий).

## 5. Порядок работ

**Этап 0 — гигиена (дни):**
1. `git init` + первый коммит текущего состояния.
2. Скрипт стенда в `tools/` (OVMF + IOMMU + `iommu_platform=on` + проверка деграда), замена `qemu-smoke.sh`.
3. Ядерная трасса за фичей `kernel-trace`.
4. Образ `demo.hfs` / генератор; dummy-платформа `dlmalloc`.

**Этап 1 — база, без которой «настоящая» ОС невозможна:**
5. ~~Энтропия: `SYS_RANDOM` (RDSEED/RDRAND) → `/dev/urandom`, `getrandom`, `srv-auth`.~~ Сделано 2026-12-08; virtio-rng и ASLR — хвосты.
6. Реальное время: RTC/UEFI-время → `CLOCK_REALTIME`.
7. Диск на стенде: virtio-blk с `ACCESS_PLATFORM` (по образцу `drv-net`), hlfs-корень, конфигурация с диска вместо фактов.
8. ~~Shutdown/reboot~~ (S5/сброс через FADT сделаны 2026-12-06); RTC → `CLOCK_REALTIME`.
8а. uACPI-сервер (C): AML-namespace как источник платформенных записей (`_HID`/`_CRS`), `_PTS`/`_S5` по правилам, SCI/GPE (кнопка питания), затем S3. RMRR в ядре, проверка IR для SCI.

**Этап 2 — то, на что встанет оболочка:**
9. Ввод: virtio-input → PS/2 → (позже) xHCI + HID.
10. Framebuffer-сервер (GOP) с раздачей буфера по капу; затем virtio-gpu.
11. PTY-сервер + шелл + минимальные coreutils (проверка `srv-fs`/`srv-exec` вживую).
12. MSI-X в `drv-net` (уйти от поллинга), DHCP + DNS.

**Этап 3 — полноценность:**
13. Асинхронные сигналы и настоящий `fork` (COW) — или осознанный отказ от `fork` в пользу `posix_spawn`.
14. Пользователи: `/etc/passwd`, `getpw*`, PAM-модули, NSS.
15. Порт Rust `std`, sysroot/тулчейн, динамическая загрузка `.so`, установка ПО.
16. FAT, `mount`/`umount`, xHCI-накопители, звук, реальные NIC.

## 6. Как обновлять документ

- Новые находки дописывать в §3/§4 с указанием `file:line` и даты.
- Явно помечать: «проверено в коде» / «из документации» / «предположение».
- При закрытии пункта — переносить строку в §3 «Реализовано» с ссылкой на шаг/коммит.
