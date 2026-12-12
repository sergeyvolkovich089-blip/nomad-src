# nomad — анализ недостающего функционала (GAPS)

**Обновлено:** 2026-12-10
**Решения и порядок работ** — в [ROADMAP.md](ROADMAP.md): этот документ содержит только ещё не закрытые пробелы и открытые дефекты, сверенные с текущим деревом (`kernel/`, `user-servers/`, `scripts/`).

---

## 1. Явно заявленные пробелы (из документации проекта)

| Пробел | Источник | Статус |
|---|---|---|
| **`IRQ_BIND` на канал** — упрощение привязки прерываний (сейчас привязка к sync-хендлу) | `KERNEL-REQUESTS.md:46` | На будущее, не блокер |
| **QEMU-чеканка копирования капов в сообщениях** | `PORT.md` | Не закрыто |
| **POSIX §7 открытые пункты** — `stdin` (до tty-раунда), `fork`-плоскость | `POSIX.md:112-122` | Открыты; физический `..` после симлинка закрыт 2026-12-12 (B.1: `Posix::resolve_physical`, тела симлинков с `.`/`..` — `valid_symlink_body`; host-тесты, на стенде не проверено) |

## 2. Открытые дефекты и подтверждённые отсутствия

- **Маркер `AUTH-SMOKE-OK` не доказывает удалённую аутентификацию:** при недоступном AUTHR `FallbackGate` молча уходит в локальное хранилище (`user-servers/servers/auth/src/remote.rs:120-127`). Честный критерий: `AUTH-SMOKE-OK` **и** отсутствие `auth: authr down, local path` в логе гостя A. Старый `user-servers/tools/qemu-smoke.sh` устарел (заменён на `scripts/build.py` и `scripts/debug.py`).
- **QEMU 11.1.3:** `x-query-virtio-status` (QMP/HMP) роняет QEMU (`qapi-visit-core.c:52` assertion) — для отладки использовать `info virtio-queue-status`.

## 3. Чего не хватает до полноценной ОС (без графической оболочки)

### 3.1 Ядро и базовые механизмы
| Что | Состояние | Где / почему важно |
|---|---|---|
| Питание: сон (s2idle) и кнопка питания | S5 и сброс есть | Без AML: `_S5` найден байтовым поиском, нет `_PTS`/`_TTS`, нет сна (s2idle/S0ix: D3 устройств + глубокий idle; S3 не делаем), нет кнопки питания (SCI/GPE). `_PTS`, SCI/GPE и ACPI-часть сна закроет `srv-acpi` (§4, этап 1), остальное — D3 в драйверах и idle ядра |
| IOMMU и платформа | частично (RMRR применяется в `kernel/impl/kernel/src/dma.rs`) | Не сделана проверка, что SCI/IRQ8 идут через IOAPIC с interrupt remapping |
| `fork` | эмуляция: перезапуск модуля по `argv[0]` (`libposix/src/api.rs`) | COW в ядре не делаем (ROADMAP §2). Заменить эмуляцию на `ENOSYS` и довести `posix_spawn` (PLAN B.3) |
| Сигналы | фолты и асинхронные сигналы через upcall (PLAN 5.3, B.3); `siglongjmp`/`SA_SIGINFO`/`SA_RESTART` и door-sync парковка есть (2026-12-12, host-тесты + стенд) | Нет прерывания `read`/IPC-ожидания, `SIGALRM` в цикле без вызовов, `SIGCHLD`; счётчик вызовов libposix не по потокам; ucontext в `SA_SIGINFO` = NULL |
| Нехватка памяти (OOM) | **нет** | Нет учёта OOM на уровне системы; подкачку не делаем (ROADMAP §2) |
| x2APIC | **нет** | Ядро в режиме xAPIC, APIC ID 8-битные; нужен и EIME в IOMMU. После `srv-acpi` |

### 3.2 Драйверы и устройства
| Что | Состояние | Примечание |
|---|---|---|
| Ввод: `virtio-input` | `srv-input`, `drivers/ps2` и USB HID (`drivers/usb/src/hid.rs`) есть | Нет `virtio-input` (загружаемая библиотека / `PlatformTransport`, `DEVICE_HANDOFF`) |
| USB (xHCI) | mass storage + HID есть | Не проверено на реальном железе |
| Хранилище | `drivers/ahci`, `servers/disk` (`virtio-blk` с `ACCESS_PLATFORM`) | `virtio-blk` собран для таргета и покрыт unit-тестами; `disk.elf` ещё не включён в `build-bundle` для сквозного QEMU-стенда (`--virtio-disk`); нет NVMe |
| Сеть | `virtio-net`/`e1000`/`RTL8168` + `srv-net` (smoltcp: UDP, TCP, DHCPv4, резолвер `NS_OP_DNS_*`, `IFACE_INFO`); libposix: `getaddrinfo`/`freeaddrinfo` (2026-12-12), `shutdown`/`SO_ERROR` (локальные), `SOCK_NONBLOCK`/`CLOEXEC`, bind port 0 | Нет IPv6 (IPv4-only); DNS-запрос и TCP через `libposix` не проверены на стенде; `shutdown` без FIN на проводе; `drv-nic`/`drv-rng` ещё на `Bump`-куче |
| MSI-X | векторы выделяются, порядок включения исправлен; `srv-net` просыпается по уведомлению драйвера (сон до `poll_delay`) | Работа под нагрузкой не проверена |
| GPU / `virtio-gpu` | `srv-display` (GOP) есть в `user-servers/servers/display` | Нет `virtio-gpu` (2D/3D), не доведена роль композитора в `srv-init` и прогон в QEMU |
| Звук | **нет** | HDA/`virtio-sound` — после ввода и графики |

### 3.3 Файловая система и хранение
- Нет NTFS, ISO 9660 (отложены; план — внешние серверы за FUSE-подобным бэкендом).
- `mount`/`umount` в libposix (2026-12-12) — только bind поверх существующего каталога в пространстве имён сессии (`FS_OP_MOUNT`/`UMOUNT`, host-тесты; на стенде не проверено); полноценного mount с fstype/флагами нет. Жёсткие ссылки есть (`FS_OP_LINK`, `posix_link` в libposix; кросс-томный отказ — `FS_E_XDEV`=20, FS v9). Нет дисковых квот.

### 3.4 Пользовательское окружение (не графическое)
- Шелл и утилиты: ядро `nsh` (`user-servers/native/nsh`) и базовые нативные утилиты (`ld`, `catf`, `cpf`, `crd`, `dlf`, `mvf`, `chn`, `lvolfs`, `date`, `shut`, `load`, `tasks`, `usr`, `chpass`, `pst`, `invol`, `salvol` в `user-servers/native/utils`) есть; нет интеграции Lua 5.4 в `nsh`; `invol`/`salvol` работают только на размонтированных томах (утилитный eject — решение за пользователем), `FSCK` выполняется синхронно в цикле srv-fs (уровень 2 на большом томе задерживает остальных клиентов); не проверено вживую на стенде.
- Нет TTY/PTY-сервера (`libposix/src/tty.rs` — эмуляция над serial, `pty`/`ptmx` отсутствуют) — без PTY не будет терминального эмулятора в оболочке.
- Нет `getpw*`/`getgr*`, `/etc/passwd`-плоскости; пользователи — только в фактах `srv-auth`. NSS и новых модулей PAM не делаем: `libpam` — только для POSIX-программ.
- Нет управления сервисами кроме статического плана `srv-init` (нет запуска/остановки/рестарта по запросу, нет журналирования логов в файл).

### 3.5 Сборка и распространение ПО
- Порт Rust `std` (`x86_64-unknown-nomad.json`, `nomad-rt`, `tools/toolchain/rust-std/`): базовый старт, аллокатор, вывод, время, энтропия и futex есть, но `std::fs`, сеть, запуск дочерних процессов и создание потоков ещё не реализованы.
- Динамическая линковка (`libshared`, `srv-exec`, `libcrt`, `nomad-clang`): C/PIE-линковка `.so` с проверкой манифестных `<lib name="..." pin="..."/>` SHA-256 пинов и QEMU smoke (`DYN-SMOKE-OK`) работают. Rust-программы линкуются статически (ROADMAP §2).
- Нет пакетного менеджера и установки ПО на диск.

## 4. Порядок оставшихся работ

**Этап 1 — завершение базы:**
1. **Приоритет: сервер описания железа `srv-acpi`** (C, uACPI + device tree; начат — `user-servers/native/srv-acpi`): AML-namespace как источник платформенных записей (`_HID`/`_CRS`), `_PTS`/`_S5` по правилам, SCI/GPE (кнопка питания); проверка IR для SCI. **Следом — x2APIC в ядре.** Параллельно: подключение `disk.elf` в `build-bundle` и стендовая проверка `virtio-blk`.

**Этап 2 — то, на что встанет оболочка:**
2. `virtio-input` (плагин `srv-input`); `virtio-gpu` и подключение композитора к `srv-display`.
3. PTY-сервер + Lua 5.4 в `nsh`.
4. Проверка DNS-запроса и TCP на стенде (`getaddrinfo` в libposix есть с 2026-12-12, host-тесты).

**Этап 3 — полноценность:**
5. Остатки доставки сигналов (PLAN 5.3 и B.3: списки «Осталось») и память для боксов (PLAN 5.4: guard, ленивый коммит, рост стека) — общий фундамент POSIX-сигналов и будущего LWin32X (SEH, `SuspendThread`, `PAGE_GUARD`); отказ от `fork` в пользу `posix_spawn`.
   Заметка для LWin32X (не приоритет): реалистичен только Win64 (ядро без compat-режима/32-битных сегментов); не хватает также share-режимов и блокировок диапазонов в srv-fs, проверки `TASK_TLS` (FS или GS под TEB) и доступа к чужому AS; прямые syscall-инструкции в обход ntdll не поддерживаются.
   QEMU-прогоны проверять только после `python3 scripts/build.py image --guest <g>`: `debug.py` образ не пересобирает.
6. Пользователи: `getpw*`/`getgr*` для портов.
7. Расширение Rust `std` (`fs`, `net`, `thread`, `process`), установка ПО.
8. Полноценный `mount` (fstype/флаги; bind-only есть с 2026-12-12), звук (HDA/`virtio-sound`), NVMe, сон s2idle.
