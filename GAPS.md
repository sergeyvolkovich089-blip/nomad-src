# nomad — анализ недостающего функционала (GAPS)

**Обновлено:** 2026-12-10
**Решения и порядок работ** — в [ROADMAP.md](ROADMAP.md): этот документ содержит только ещё не закрытые пробелы и открытые дефекты, сверенные с текущим деревом (`kernel/`, `user-servers/`, `scripts/`).

---

## 1. Явно заявленные пробелы (из документации проекта)

| Пробел | Источник | Статус |
|---|---|---|
| **`IRQ_BIND` на канал** — упрощение привязки прерываний (сейчас привязка к sync-хендлу) | `KERNEL-REQUESTS.md:46` | На будущее, не блокер |
| **QEMU-чеканка копирования капов в сообщениях** | `PORT.md` | Не закрыто |
| **POSIX §7 открытые пункты** — физический `..` после симлинка, `stdin` (до tty-раунда), `fork`-плоскость | `POSIX.md:112-122` | Открыты (`FD_CLOEXEC`, `fd`-бюджет `FD_MAX=1024`, `/dev/urandom` → `SYS_RANDOM` и `llvm-libc` OSUtil-обёртка уже закрыты) |

## 2. Открытые дефекты и подтверждённые отсутствия

- **Маркер `AUTH-SMOKE-OK` не доказывает удалённую аутентификацию:** при недоступном AUTHR `FallbackGate` молча уходит в локальное хранилище (`user-servers/servers/auth/src/remote.rs:120-127`). Честный критерий: `AUTH-SMOKE-OK` **и** отсутствие `auth: authr down, local path` в логе гостя A. Старый `user-servers/tools/qemu-smoke.sh` устарел (заменён на `scripts/build.py` и `scripts/debug.py`).
- **Запись MSI-X попадает в PBA** (наблюдение QEMU `-d guest_errors`): `PCI [0000:00:00:03.0] attempt to write to MSI-X PBA at 0x0/0x4` во время подъёма `drv-net`. Работа MSI-X-векторов очередей не проверена (`srv-net` живёт на поллинге 100 мс).
- **QEMU 11.1.3:** `x-query-virtio-status` (QMP/HMP) роняет QEMU (`qapi-visit-core.c:52` assertion) — для отладки использовать `info virtio-queue-status`.
- **HPET-драйвера нет** — HPET только парсится (ACPI/MCFG) и фигурирует как имя бэкенда в конфиге (`user-servers/abi/timerabi`, `user-servers/abi/bootcfg`); время — TSC + LAPIC.

## 3. Чего не хватает до полноценной ОС (без графической оболочки)

### 3.1 Ядро и базовые механизмы
| Что | Состояние | Где / почему важно |
|---|---|---|
| Автозапуск `drv-rng` | частично | `rng.drv` и `drv-rng` готовы, но автозапуск `drv-rng` в `srv-dev` без `CLAIM` ещё не сделан |
| Питание: S3 и кнопка питания | S5 и сброс есть | Без AML: `_S5` найден байтовым поиском, нет `_PTS`/`_TTS`, нет suspend (S3), нет кнопки питания (SCI/GPE). Полностью закроет uACPI-сервер (§4, этап 1 п. 1а) |
| Обнаружение устройств платформы | частично | `bus="platform" hid=…`, классы `rtc`/`power` и сужение `IOPORT` реализованы в ABI/парсере, но запуск platform-драйверов по этим правилам в `srv-dev` ещё не доведён |
| IOMMU и платформа | частично (RMRR применяется в `kernel/impl/kernel/src/dma.rs`) | Не сделана проверка, что SCI/IRQ8 идут через IOAPIC с interrupt remapping |
| `fork` | эмуляция: перезапуск модуля по `argv[0]` (`libposix/src/api.rs`) | Нет копирования адресного пространства/COW — программы, зависящие от состояния после `fork`, ломаются. Нужны COW-примитив в ядре (`MEM_CLONE`/`AS_FORK`) либо честный отказ + `posix_spawn` |
| Сигналы | клиентская эмуляция на poll-точках (`libposix/src/signal.rs:23`) | Нет асинхронной доставки (прерывание блокирующего вызова, `SIGSEGV` по фолту, `SIGCHLD`). Нужен ядерный upcall/notification на задачу |
| Подкачка/вытеснение | **нет** | Вся память резидентна; нет учёта OOM на уровне системы |

### 3.2 Драйверы и устройства
| Что | Состояние | Примечание |
|---|---|---|
| Ввод: `virtio-input` | `srv-input`, `drivers/ps2` и USB HID (`drivers/usb/src/hid.rs`) есть | Нет `virtio-input` (загружаемая библиотека / `PlatformTransport`, `DEVICE_HANDOFF`) |
| USB (xHCI) | mass storage + HID есть | Не проверено на реальном железе |
| Хранилище | `drivers/ahci`, заготовки `virtio-blk`/NVMe в `servers/disk` | `virtio-blk` с `VIRTIO_F_ACCESS_PLATFORM` не проверен на стенде; нет NVMe |
| Сеть | `virtio-net` + `srv-net` (smoltcp, UDP; TCP-операции в `netsockabi` 8–13) | Нет DHCP, DNS-резолвера, IPv6 (smoltcp собран IPv4-only); TCP через `libposix` не проверялся на стенде (`netsock.rs`: поле `stream` нигде не читается). Нет драйверов реальных NIC (`e1000`/`rtl8139`) |
| MSI-X | векторы выделяются, но работа не проверена; запись в PBA (§2) | `srv-net` живёт поллингом 100 мс — латентность и CPU |
| GPU / `virtio-gpu` | `srv-display` (GOP) есть в `user-servers/servers/display` | Нет `virtio-gpu` (2D/3D), не доведена роль композитора в `srv-init` и прогон в QEMU |
| Звук | **нет** | HDA/`virtio-sound` — после ввода и графики |

### 3.3 Файловая система и хранение
- Нет NTFS, ISO 9660, APFS (план — внешние серверы за FUSE-подобным бэкендом).
- Нет `mount`/`umount` на таргете, нет жёстких ссылок (`FS_OP_LINK`) и дисковых квот.

### 3.4 Пользовательское окружение (не графическое)
- Шелл и утилиты: ядро `nsh` (`user-servers/native/nsh`) и базовые нативные утилиты (`ld`, `catf`, `cpf`, `crd`, `dlf`, `mvf`, `chn`, `lvolfs`, `date`, `shut`, `load`, `tasks`, `usr` в `user-servers/native/utils`) есть; нет интеграции Lua 5.4 в `nsh` и оставшихся утилит (`chpass`, `invol`, `salvol`, `pst`, `sigp`), не проверено вживую на стенде.
- Нет TTY/PTY-сервера (`libposix/src/tty.rs` — эмуляция над serial, `pty`/`ptmx` отсутствуют) — без PTY не будет терминального эмулятора в оболочке.
- Нет `getpw*`/`getgr*`, `/etc/passwd`-плоскости и NSS; пользователи — только в фактах `srv-auth`. PAM — один модуль.
- Нет управления сервисами кроме статического плана `srv-init` (нет запуска/остановки/рестарта по запросу, нет журналирования логов в файл).

### 3.5 Сборка и распространение ПО
- Порт Rust `std` (`x86_64-unknown-nomad.json`, `nomad-rt`, `tools/toolchain/rust-std/`): базовый старт, аллокатор, вывод, время, энтропия и futex есть, но `std::fs`, сеть, запуск дочерних процессов и создание потоков ещё не реализованы.
- Динамическая линковка (`libshared`, `srv-exec`, `libcrt`): открыто — (1) не проверено в QEMU (нет настоящей `.so` и smoke-теста с `DT_NEEDED`); (2) `nomad-clang` не собирает `.so` (умеет только `link --dynamic`, компиляция `-fPIE` + `-ftls-model=local-exec`, нужен режим `-fPIC`/`-shared`/`-soname`); (3) список библиотек и sha256-пины из манифеста (`servers/exec/src/manifest.rs`) не проверяются; (4) Rust-программы (`nomad-rt`) динамически не линкуются.
- Нет пакетного менеджера и установки ПО на диск.

## 4. Порядок оставшихся работ

**Этап 1 — завершение базы:**
1. Автозапуск `drv-rng` в `srv-dev` без `CLAIM`; `virtio-blk` с `ACCESS_PLATFORM`.
1а. uACPI-сервер (C): AML-namespace как источник платформенных записей (`_HID`/`_CRS`), `_PTS`/`_S5` по правилам, SCI/GPE (кнопка питания), затем S3; проверка IR для SCI.

**Этап 2 — то, на что встанет оболочка:**
2. `virtio-input` (плагин `srv-input`); `virtio-gpu` и подключение композитора к `srv-display`.
3. PTY-сервер + Lua 5.4 в `nsh` + оставшиеся утилиты (`chpass`, `invol`, `salvol`, `pst`, `sigp`).
4. MSI-X в `drv-net` (уйти от поллинга), DHCP + DNS, проверка TCP через `libposix`.

**Этап 3 — полноценность:**
5. Асинхронные сигналы и настоящий `fork` (COW) — или осознанный отказ от `fork` в пользу `posix_spawn`.
6. Пользователи: `/etc/passwd`, `getpw*`, PAM-модули, NSS.
7. Расширение Rust `std` (`fs`, `net`, `thread`, `process`), сквозная динамическая загрузка `.so` (`nomad-clang` + `libshared`), установка ПО.
8. `mount`/`umount`, звук (HDA/`virtio-sound`), реальные NIC (`e1000`/`rtl8139`), NVMe.
