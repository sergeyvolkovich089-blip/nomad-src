# PLAN — план продолжения работ Nomad

**Дата:** 2026-12-10  
**Связанные документы:** [GAPS.md](GAPS.md) (текущие пробелы), [ROADMAP.md](ROADMAP.md) (общая дорожная карта)

## Архитектурный контекст

Nomad — нативная capability-ОС с моделью боксов (в духе MorphOS / Quark), где приложения могут использовать разнородные API-боксы поверх единого ядра и системных серверов.

- **POSIX (`libposix`) — опциональное расширение (один из боксов), а не основа ОС.**
- **Ядро не перегружается Unix-спецификой:** без COW `fork`, без Unix signal-фреймов на стеке пользователя и без `SYS_SIGRETURN`. В ядро добавляются только общие capability-примитивы, полезные всем боксам (`SYS_IRQ_BIND` на канал, `SYS_TASK_INTERRUPT`).
- **Приоритет:** сначала нативная база (драйверы, `.so`, сеть, нативные утилиты, ФС с изоляцией боксов), затем доводка POSIX-бокса в пределах его слоя.

---

## Состояние рабочего дерева перед стартом

> **Важно:** в рабочем дереве присутствуют незакоммиченные изменения прошлых сессий (`drv-nic` с `e1000`/`rtl8168`, `drv-rng`, `srv-display`, исправление офсетов `msix.rs`, правки `GAPS.md`/`ROADMAP.md` и др.). Перед началом Фазы 1 рекомендуется сделать контрольный коммит текущего состояния.

---

## Ключевые находки и скрытые баги (проверено в коде)

1. **MSI-X PBA (`user-servers/drivers/net/src/msix.rs:122-127, 363-391`):**
   - Офсеты `REG_MSIX_CTRL = 0` и `REG_MSIX_TABLE = 4` (вместо прежних сдвинутых `4`/`8`, из-за которых запись попадала в PBA) **уже исправлены в незакоммиченном рабочем дереве**.
   - **Остаются дефекты:** на строке `363` используется не-volatile `*control = MSIX_VEC_MASKED`, 64-битная запись `claim.addr` делается одним `write_volatile` (надёжнее разбить на две 32-битные), MSI-X в PCI config space включается после записи векторов, отсутствует `COMMAND_INTX_DISABLE`, вектор запрашивается на жёстко заданный `cpu = 0` вместо `MSI_CPU_DEFAULT`, а тест `FakeCfg` не выставляет бит 4 PCI Status (ветка включения MSI-X не покрыта).
2. **Критическая ошибка слотов и смешения протоколов в `srv-net` (`user-servers/servers/net/src/sockets.rs:92-114, 221, 271, 304, 354`):**
   - При переиспользовании слота из `free_slot` новый сокет кладётся в освобождённый индекс, но получает монотонно растущий `id`, тогда как `SocketPlane::find()` ищет по `entries[handle - 1]`. После закрытия любого сокета все последующие созданные сокеты ломаются (`E_BAD_HANDLE` или попадание в чужой слот).
   - UDP-методы `send`, `send_to`, `recv`, `poll` не проверяют `entry.kind == Kind::Dgram` и **паникуют** в `smoltcp::AnySocket` при вызове на TCP-хендле.
   - `stream_state` отклоняет `Kind::Listen` с `E_NOT_STREAM`, поэтому `poll(POLLIN)` на слушающем TCP-сокете никогда не срабатывает.
3. **Баг в `libshared` (`user-servers/libshared/src/transport.rs:190`):**
   - `RealKernel::map_run` проверяет `info.status != 1` (скопировано из `map_page`), из-за чего `MEM_MAP_RANGE` падает для **любого многостраничного `.so`** и молча откатывается на постраничный `FS_OP_CACHE_PAGE`.
4. **Утечка кучи в `drv-net` (`user-servers/drivers/net/src/dispatch.rs:378, 391` + `user-servers/drivers/net/src/main.rs:98-159`):**
   - `dispatch.rs` вызывает `alloc::format!` на каждые 8 пустых RX-проверок и каждый RX-кадр, тогда как `drv-net` использует 512 КиБ `Bump`-аллокатор без `dealloc`.
5. **Блокеры в `servers/disk` (`user-servers/servers/disk/src/virtio.rs:289-297`, `user-servers/servers/disk/src/main.rs:94-168`):**
   - `VirtioHal::mmio_phys_to_virt` делает identity-каст вместо поиска по замапленным BAR.
   - `main.rs` хардкодит `SMOKE_DEVICE_FUNCTION = (0, 5, 0)`, передаёт `CapKind::Owned` вместо `CapKind::Ref` для `as_cap` и всегда вызывает `device_register` вместо использования `ROLE_DEVICE` из транша.
6. **Жёсткие ссылки и HLFS (`user-servers/fs/hlfs/src/fsck.rs:398`, `user-servers/fs/hlfs/src/format/head.rs:124-142`):**
   - Ондисковый формат `HLH1` не содержит поля `nlink`, а `fsck` проверяет инвариант `I7` (ровно одна ссылка на живой объект). Поэтому `FS_OP_LINK` в `HlfsBackend` должен честно возвращать `FS_E_UNSUPPORTED`.
7. **Запуск динамических бинарников в QEMU (`user-servers/servers/init/src/main.rs:978`):**
   - `srv-init` не вызывает `libshared::entry::prepare` и не готовит `ROLE_STARTUP_LINK` — это делают только `srv-exec` и `srv-dev`. Поэтому QEMU smoke-тест с `.so` должен запускаться через `srv-exec` (`PM_OP_LAUNCH`).

---

## Чеклист работ

### Блок A. Нативное ядро и системные серверы (база для всех боксов)

#### Фаза 1. База драйверов и `srv-dev` *(выполнено 2026-12-10, ветка `work/plan-2026-12-10`)*
- [x] **1.1 Автозапуск `drv-rng` в `srv-dev` без `CLAIM`:**
  - [x] Добавить `pub autostart: bool` и парсинг `<autostart/>` в `user-servers/servers/dev/src/manifest.rs`.
  - [x] Добавить `<autostart/>` в `user-servers/drivers/net/rng.drv`.
  - [x] Реализовать `start_autostart(&mut self)` в `user-servers/servers/dev/src/serve.rs` (через `spawn_unclaimed` / `best_match` с `claimer = 0`) и вызвать после `start_media()` в `user-servers/servers/dev/src/main.rs` (подняв лимит `manifest_paths` с `8` до `16`).
  - [x] Добавить опцию `--rng` (`-device virtio-rng-pci,iommu_platform=on,disable-legacy=on,addr=06.0`) в `scripts/debug.py`.
- [x] **1.2 Запуск `bus="platform" hid=...` драйверов из `srv-dev`:**
  - [x] Делегировать `world.platform` капы (`ROLE_IOPORT`/`ROLE_MMIO`/`ROLE_IRQ` с `GRANT_DELEGATE`) и RO-страницу с метаданными (`PLAT`: `eisa, uid, kind, aux, phys, len`) из `user-servers/servers/init/src/main.rs` (`BootRole::Dev`) в `srv-dev`. В ходе QEMU-верификации исправлен `CAP_RIGHTS_MISMATCH (0x68)`: добавлено право `Rights::MINT` в `IRQKObj::RIGHTS` (`kernel/impl/system_types/src/kobject.rs`) и удалён дубль из `BootRole::SrvPerm`.
  - [x] Добавить `"input" => DEV_CLASS_INPUT` в `parse_serving_class` (`user-servers/servers/dev/src/manifest.rs`).
  - [x] Добавить `PlatformDeviceRecord`, `best_platform_match` / `best_platform_match_of_class` и интеграцию в `enum_devices`, `claim_class`, `release`, `note_death_at`, `start_autostart` в `user-servers/servers/dev/src/registry.rs`.
  - [x] Добавить platform-ветку спавна в `user-servers/servers/dev/src/spawn.rs` и `transport.rs` (без `ROLE_DEVICE`/ECAM/BARs, с сохранением `plat_aux << PLAT_AUX_SHIFT` в `aux` для `ROLE_IOPORT`/`ROLE_MMIO`/`ROLE_IRQ`).
  - [x] Добавить `.drv`-манифесты для `drv-rtc` (`PNP0B00`), `drv-power` (`NMD0001`), `drv-ps2` (`PNP0303`) и сохранить корректный порядок старта `srv-timer`.
- [x] **1.3 `virtio-blk` с `VIRTIO_F_ACCESS_PLATFORM` и доводка `servers/disk`:**
  - [x] Подключить `PlatformTransport` в `user-servers/servers/disk/src/platform.rs` (+ `zerocopy`).
  - [x] Обернуть `PciTransport` в `PlatformTransport::new(transport)` в `user-servers/servers/disk/src/virtio.rs`.
  - [x] Исправить `VirtioHal::mmio_phys_to_virt` (`virtio.rs`) через таблицу `BAR_MAP` и перевести `dma_attach_kind`/`mem_alloc_kind`/`dma_map_kind` на `CapKind::Ref`.
  - [x] Убрать хардкод `SMOKE_DEVICE_FUNCTION = (0, 5, 0)` и исправить `as_cap` (`CapKind::Ref`)/`ROLE_DEVICE` в `user-servers/servers/disk/src/main.rs`.
  - [x] Добавить `disk.drv` (`1af4:1042`/`1001`, `<media/>`) и опцию `--virtio-disk` в `scripts/debug.py` (`virtio-blk-pci,iommu_platform=on,disable-legacy=on`). *(Примечание: `ioserver-disk` 52/52 unit-тестов + таргет-сборка `x86_64-unknown-none --release` пройдены; включение `disk.elf` в `build-bundle` для сквозного QEMU-прогона остаётся при добавлении дискового сценария.)*
- [x] **1.4 Доводка MSI-X в `drv-net`:**
  - [x] Заменить `*control = MSIX_VEC_MASKED` на `write_volatile` (`msix.rs`) и разбить запись `claim.addr` на две 32-битные `write_volatile`.
  - [x] Включать MSI-X в PCI config space и вызывать `intx_off` до записи `OFF_MSIX_CONFIG`/`OFF_QUEUE_MSIX`, использовать `MSI_CPU_DEFAULT` вместо `cpu = 0`.
  - [x] Обновить `FakeCfg` в тестах `msix.rs` (бит 4 PCI Status + `write32`) для покрытия ветки включения MSI-X (`drv-net`: 45/45, `srv-dev`: 129/129, `kernel`: все unit/doc тесты пройдены; QEMU `--guest a --rng --catch-panic`: `dev: auto drivers=00000001`, `drv-rng: seeded kernel CSPRNG`, `C-SMOKE-OK`, `AUTH-SMOKE-OK`, `power: S5 (off)` без `spawn refused` и паник).

#### Фаза 2. Динамическая линковка `.so` *(выполнено 2026-12-10, ветка `work/plan-2026-12-10`)*
- [x] **2.1 Тулчейн `user-servers/tools/toolchain/nomad-clang`:**
  - [x] Добавить `compile --pic` (`-fPIC`, `-ftls-model=global-dynamic`).
  - [x] Добавить `shared` и `link --shared --soname NAME`: `zig ld.lld -shared [-soname NAME] -z max-page-size=4096 -z noexecstack -z separate-code -z now -z relro` без `-static`, `-pie`, `-e _start`, `crt1.o`, `libc.a`.
- [x] **2.2 Фиксы `libshared` и экспорты рантайма:**
  - [x] Исправить `RealKernel::map_run`, `map`, `map_page` (`user-servers/libshared/src/transport.rs`) и `entry::prepare` (`entry.rs`): `SYS_CAP_INFO` для `FrameRangeKObj` упакован как `refs | (pages << 32)` (`frame_pages(&info) = info.status >> 32`); добавлен `valid_run_window` + unit-тест.
  - [x] Экспортировать `__stack_chk_guard` и `__stack_chk_fail` через `RuntimeVtable` в `user-servers/libmalloc/c/src/lib.rs` и `user-servers/libposix/c/src/lib.rs`.
- [x] **2.3 Проверка списка библиотек и SHA-256 пинов манифеста:**
  - [x] Согласовано правило `/lib/<soname>` и `<lib name="libfoo.so" pin="<64 hex>"/>` между `servers/exec/src/manifest.rs` и `libshared`.
  - [x] Передан `&manifest.libs` в `load_suspended` (`servers/exec/src/launch.rs`, `main.rs`, `serve.rs`, `shim.rs`), проверяются `DT_NEEDED` и запекается RO-страница `ROLE_LIB_PINS` (`LPIN`, окно `LIB_PINS_COPY_WINDOW = 0x0000_6900_0000_0000`, `LIB_PINS_VA`).
  - [x] В `libshared` (`sha2`) при наличии `ROLE_LIB_PINS` проверяется путь под `/lib/<soname>`, объявление в манифесте и SHA-256 байтов объекта (`entry.rs`, `env.rs` + unit-тесты).
- [x] **2.4 Smoke-тесты `.so`:**
  - [x] Добавлены `user-servers/libc/tests/libsmoke.c` и `dyn-smoke.c` + host-тест `nomad_clang_shared_and_dynamic_pie_smoke` в `libshared/src/toolchain.rs` (`libshared` 56/56, `srv-exec` 60/60, `build-bundle` 1/1).
  - [x] Добавлен QEMU smoke (`libsmoke.so` в `/lib/libsmoke.so` + `/system/bin/dyn-smoke` + `/system/bin/dyn-smoke.mf` с `<lib ... pin="..."/>`), запускаемый из `smoke-auth` через `srv-exec` (`PM_OP_LAUNCH` + `PM_WAIT_FLAG_PARK`). Проверено в QEMU (`DYN-SMOKE-OK`, `smoke: dyn-smoke ok`, `C-SMOKE-OK`, `AUTH-SMOKE-OK`, `power: S5 (off)` без `spawn refused` и паник).

#### Фаза 3. Сеть (без 100 мс поллинга, DHCP, DNS, багфиксы `srv-net`) *(выполнено 2026-12-11, ветка `work/plan-2026-12-10`; открытое — в конце фазы)*
- [x] **3.1 Событийное пробуждение `drv-net` → `srv-net`:**
  - [x] Реализовать неблокирующий `RealNotifyRoute::send` (`user-servers/drivers/net/src/dispatch.rs:127-150`), освобождать старый `notify_ep` в `op_bind`, убрать `alloc::format!` на горячем пути RX / перевести `drv-net` с `Bump` на `libmalloc`.
  - [x] В `user-servers/servers/net/src/main.rs` создать `SyncKObj`, привязать `doorbell` и `nic_notify` через `ipc_channel_notify`, вызывать `phy.client.bind(nic_notify)` и заменить 100 мс `srv-timer` + `ipc_recv_buf` на `sleep_wait_until(sync, iface.poll_delay(...))`.
- [x] **3.2 Критические фиксы `user-servers/servers/net/src/sockets.rs`:**
  - [x] Исправить рассинхрон `free_slot`/`find` (хранить `id` в `Entry` / `BTreeMap` или generation-таблице) + добавить регрессионный тест `dial → close → dial → send/recv`.
  - [x] Проверять `entry.kind == Kind::Dgram` в UDP-методах (`send`, `send_to`, `recv`, `poll`), возвращая `E_NOT_STREAM` вместо паники.
  - [x] Поддержать `stream_state` на `Kind::Listen` (отдавать `STREAM_READABLE` при наличии входящего соединения).
- [x] **3.3 DHCPv4 и DNS:**
  - [x] Включить `socket-dhcpv4`, `socket-dns`, `dns-max-server-count-4`, `dns-max-result-count-4` для `smoltcp 0.14.0` в `user-servers/servers/net/Cargo.toml`.
  - [x] Сделать статические `net.ip`/`net.prefix`/`net.gw` опциональными в `servers/net/src/main.rs`; при отсутствии фактов запускать `dhcpv4::Socket` и применять конфигурацию по `dhcpv4::Event::Configured`.
  - [x] Добавить v4-опкоды `NS_OP_DNS_START`, `NS_OP_DNS_POLL`, `NS_OP_IFACE_INFO` в `user-servers/abi/netsockabi/src/lib.rs` и их обработчики в `srv-net`.

> **Как сделано и что осталось открытым (фаза 3):**
> - `BIND` теперь отвечает флагом `NIC_BIND_IRQ`: `srv-net` спит до `poll_delay` (не дольше 1 с), только если у драйвера есть линия прерываний; иначе просыпается раз в 100 мс. Таймер-сервер `srv-net` больше не использует; `phy.receive` пропускает отфильтрованный плагином кадр, а не обрывает приём.
> - Статические `net.*` необязательны: без `facts=` в `boot.plan` включается DHCPv4 (`NOMAD_NET_DHCP=1 build.py image --guest a`). QEMU: `static 10.0.0.1/24` и `dhcp 10.0.2.15/24`, оба прогона без паник, `DYN-SMOKE-OK`, `power: S5 (off)`.
> - `drv-net` переведён с `Bump` на `libmalloc` (QEMU гость `a`: чисто, квота пула хватает). `drv-nic`/`drv-rng` пока на `Bump` (горячий путь без аллокаций).
> - **Не проверено вживую:** сам DNS-запрос (`DNS_START`/`DNS_POLL`) — только host-тесты; реальное пробуждение по RX под нагрузкой и TCP через `libposix` на стенде. Клиентов `NS_OP_DNS_*` и `getaddrinfo` ещё нет (Блок B.2).
> - `auth: authr down` в гостe A одиночного запуска ожидаем (нет гостя B).


#### Фаза 4. Нативные утилиты и ФС (под модель боксов)
- [x] **4.1 Нативные утилиты (`user-servers/native/utils/`, `build-utils.sh`):**
  - [x] Добавить `chpass` поверх `NM_USERS_OP_USER_PASSWORD` и `pst` (снапшот `NM_PM_OP_LIST`/`INFO` без 500 мс паузы). *(2026-12-11, `d968610`; собраны и положены в образ консоли, на живой консоли не запускались.)*
  - [x] *(2026-12-11, `c0c36f7`: `NM_PM_OP_SIGNAL` в `nm.h`, `sigp` в `nsh` + `lwsyslogin`.)* Добавить `NM_PM_OP_SIGNAL = 7` в `user-servers/native/libnomad-c/include/nomad/nm.h`, реализовать `sigp` как встроенную команду `nsh`. *(2026-12-12: межбоксовое расширение готово — `PM_OP_SIGNAL` v8: `caps[0]` = ссылка на proc-cap цели, `CAP_SAME` против рычага строки реестра вне зависимости от бренда (`servers/exec/src/serve.rs:460-537`, seam `proc_same` в `launch.rs`/`main.rs`); ссылка тратится попыткой (дисциплина билета), pid-аргумент — только деталь отказа; `PM_VERSION` 7→8. Тест `a_conveyed_proc_cap_signals_across_brands` (`serve.rs:1731`): чужой бренд сигналит/убивает по капу, подделка и потраченная ссылка → `NO_TASK`. `srv-exec` 62/62, `mimoza-permabi` 6/6; на стенде не проверено — клиентов, передающих proc-cap, пока нет, `sigp` остаётся на бренд-пути.)*
  - [x] Добавить `FS_OP_MEDIA_LIST` и `FS_OP_FSCK` (на базе `hlfs::fsck::fsck_level0`/`fsck_level2`) в `proto/fs.nidl`, `abi/fs`, `servers/fs/src/media.rs`, `serve.rs`.
  - [x] Манифестный грант `<grant service="media"/>` (2026-12-11): Init даёт srv-exec делегируемую дверь FS под `PM_MEDIA_BRAND`, exec чеканит приложению бейдж `fm<<48|pid`; srv-fs пускает его только к `MEDIA_LIST`, `FSCK`, `FORMAT` (не файловая сессия: файловые слова → `E_PERM`). Утилиты `salvol [-p|-a] [ТОМ]` и `invol --yes ТОМ [hlfs|fat|exfat [МЕТКА]]` — только для размонтированных томов (eject/mount остаются у srv-dev; `E_BUSY` → подсказка). Не проверено вживую на консоли; проверка идёт синхронно в цикле srv-fs.
- [x] **4.2 `FS_OP_MOUNT` / `FS_OP_UMOUNT` (per-session под модель боксов):** *(закрыто 2026-12-12: C-заголовок и libposix подключены, см. B.2.)*
  - [x] Опкоды `FS_OP_MOUNT`=22 / `FS_OP_UMOUNT`=23 в `abi/fs/src/lib.rs` (путь цели в кадре). *(2026-12-12: добавлены в рукописный C-заголовок `include/nomad/fsfile.h` + список `check_ring_mirror.py` — mirror OK.)*
  - [x] *(2026-12-11, host-тест; на стенде не проверено; bind только поверх существующего видимого каталога, UMOUNT только своих привязок.)* Реализовать в `servers/fs/src/server.rs` (`Vfs::mount`/`umount`): при первом `MOUNT` клонировать `Vfs::ns` в `session.namespace` (изолированное пространство имён бокса), с защитой `/`, `//system/configs/fs.db` и проверкой `FS_E_BUSY`.
- [x] **4.3 Жёсткие ссылки (`FS_OP_LINK`):** *(закрыто 2026-12-12: libposix/C подключены, см. B.2.)*
  - [x] *(2026-12-11, host-тесты + QEMU гость a; `FS_OP_LINK`=24: handle=файл, offset=каталог-приёмник, имя в кадре.)* Добавить `FS_OP_LINK` в `abi/fs/src/lib.rs`, `FsBackend::link` (дефолт `Unsupported` для `HlfsBackend`/`HadrisBackend`, `ReadOnly` для `ConstFs`) и проброс в `SharedBackend`. *(2026-12-12: кросс-томный отказ переведён с `FS_E_UNSUPPORTED` на новый `FS_E_XDEV`=20 — FS v9, отклонение от ABI-заморозки аддитивное: статус append-only, `proto/fs.nidl` + регенерация `nidl`, пин `FS_VERSION` 8→9.)*
  - [x] В `servers/fs/src/ramfs.rs`: добавить `nlink` и мульти-родительский учёт для `mark_dirty`, ставить `detached = true` только при `nlink == 0`, починить no-op `rename` на тот же `NodeId`, отдавать честный `nlink` в `attr_row`, в `Vfs::remove_entry` слать `FS_EVT_GONE` только при `nlink == 0`.

#### Фаза 5. Общие примитивы ядра (box-agnostic)
- [x] **5.1 `SYS_IRQ_BIND` на IPC-канал:**
  - [x] Перевести `IrqBinding` (`kernel/impl/task/src/notification.rs`) на `system_types::task::NotifyTarget`.
  - [x] Использовать `resolve_notify_target_in_process` в `Syscall::irq_bind` (`kernel/impl/system_impl/src/sleep.rs`), проверяя живость канала.
  - [x] Добавить IRQ-безопасные `try_get` / `try_notify_target` (на `try_lock`) в `ChannelTable`, в `IrqNotify::on_irq` (`kernel/impl/kernel/src/boot.rs:1538-1564`) доставлять `Message::plain(irq, badge)`, будить `recv_q` и цепочку `notify_target()`.
  - [x] Добавить host-тесты в `kernel/impl/system_impl/src/tests_step25.rs`.
  - *(2026-12-11: вместо `NotifyTarget` привязка хранит `IrqTarget::{Sleep, Channel(Arc<KernelChannel>)}` — IRQ-путь не берёт слот-лок таблицы каналов и не клонирует `Arc`; нотификация приёмника канала стала двумя атомиками (раньше Mutex). Host-тесты + QEMU гость a; на реальном IRQ-под-нагрузкой не проверено. Потребители (srv-net/drv-nic) пока на старом пути.)*
- [x] **5.2 `SYS_TASK_INTERRUPT` (отмена блокирующих ожиданий для любого бокса):**
  - [x] Добавить сисколл на базе `NotificationTable::cancel_wait` + `try_wake` + `INTR_BADGE`, плюс проверку флага отмены перед авто-перезапуском `IPC_RECV`/`IPC_SEND` в `kernel/impl/kernel/src/dispatcher.rs:401-410`.
  - *(2026-12-11, `SYS_TASK_INTERRUPT`=83, право SCHED. Отличие от плана: правки `dispatcher.rs` не понадобились — защёлка `intr_pending` на задаче и прерываемая парковка (`wait_interruptible`) проверяются в `park_on`/SLEEP_WAIT/FUTEX_WAIT под тем же апдейтом записи, что переводит в Blocked, и покрывают оба пути рестарта. SLEEP/FUTEX → бейдж `SLEEP_INTR_BADGE`=1<<62, IPC → `IPC_INTERRUPTED`=819; готовые данные выигрывают, защёлка переживает до следующего ожидания. Не прерывает бегущую задачу и не запускает обработчики. Host-тесты + QEMU гость a; на реальном EINTR-потребителе (libposix) не проверено.)*

- [~] **5.3 Доставка сигналов и исключений в поток (upcall; общий для POSIX-сигналов и будущего SEH/LWin32X — LWin32X не приоритет):**
  - *Что уже есть (проверено по коду 2026-12-11):* ядро и так хранит ПОЛНЫЙ пользовательский кадр задачи в её записи (`ctx.user_*`, `frame_tag = 1` — iretq-эпилог) и при фолте (`on_user_fault`, `boot.rs`), и при вытеснении (`dispatcher.rs`); `TASK_RESUME(SET_RIP)` прыгает в обработчик, но только для Faulted и без сохранения прежнего кадра для возврата; `TASK_CTX_REGS` работает лишь в состоянии Init; `TASK_INTERRUPT` (5.2) обрывает только ожидание. Эмуляция через помощника-потока (`FAULT_BIND` + `RESUME`) для синхронных сигналов возможна, но не даёт возврата в прерванный код и не работает для асинхронных.
  - [x] ABI: `THREAD_UPCALL_SET(entry, altstack_base, altstack_len, flags)` на поток и `UPCALL_RETURN(frame)` (восстановить контекст из кадра, вернуть маску). Решить: один кадр-формат (ucontext-подобный: GPR, rip, rsp, rflags, указатель на XSAVE-область, слово причины + `fault_addr`/вектор) на оба потребителя.
  - [x] Синхронная доставка: в `on_user_fault`, если у потока есть upcall и он не внутри такого же фолта на том же стеке (защита от рекурсии — иначе kill), собрать кадр на пользовательском (или альтернативном) стеке (пропустить red zone 128 Б, выравнивание 16), поставить `rip = entry`; без upcall — прежний путь (`fault_bind`/kill).
  - [x] Асинхронная доставка: расширить `TASK_INTERRUPT` словом причины/номера сигнала: Blocked — как сейчас (EINTR), затем доставка по возврату; Ready/вытесненная — вписать кадр при постановке на исполнение; Running на другом ядре — IPI вытеснения, дальше как вытесненная. Маска блокировки и очередь ожидающих сигналов — в записи задачи.
  - [ ] Необязательно, как оптимизация: страница потока, которую пишет ядро (`intr_pending`, биты ожидающих сигналов), чтобы обёртки syscall и точки отмены `libposix` проверяли её без вызова ядра.
  - [x] Тесты: host (раскладка кадра через мок-usercopy, рекурсия фолта, red zone, маска) + QEMU-смоук: поток с фолтом, обработчик чинит и возвращается; бегущий цикл прерывается и возвращается.
  - *(2026-12-11, ядро готово; libposix подключён — см. B.3; асинхронная доставка проверена в QEMU.* Сисколлы 84 `THREAD_UPCALL_SET(entry, alt_base, alt_len)` (для себя), 85 `UPCALL_RETURN(frame)`, 86 `TASK_SIGNAL(task, kind, signo)` (SCHED), 87 `UPCALL_MASK(how, set)`; кадр `SigFrame` (`system_types::upcall`, `nomad_sigframe` в `nomad.h`): signo, fault_addr, old_mask, reason, полный набор регистров; вход как `call` (rsp%16==8, адрес возврата 0), red zone 128 Б, altstack. Отличия от наброска: вместо булевого «внутри upcall» — МАСКА (на доставке бит сигнала блокируется, `UPCALL_RETURN` возвращает старую маску; `siglongjmp` не залипает); заблокированный синхронный сигнал / нечитаемый стек → прежний путь (fault-bind/kill); upcall приоритетнее fault-bind; без IPI — асинхронный сигнал бегущему потоку доходит на ближайшем тике или выходе из сисколла; доставка из syscall-exit и тика через iretq (`iretq_epilogue` теперь pub), из фолта — тем же эпилогом. `UPCALL_RETURN` проверяет rip/rsp (каноничные <2^47) и чистит rflags. Проверено: host-тесты (кадр, altstack, враждебный кадр, TASK_SIGNAL/маска), QEMU гость a: c-smoke — NULL-фолт → обработчик на altstack → `UPCALL_RETURN` ×2, маска вернулась. НЕ проверено в QEMU: асинхронная доставка (выход из сисколла/тик) и пробуждение ожидания по TASK_SIGNAL — нет кап на себя в C; FPU/SSE в кадр не входит. Дальше: libposix (`sigaction`/`kill`/`raise`/`sigprocmask`/`siglongjmp`, Ctrl-C), IPI для бегущего на другом ядре.)*
  - **Осталось по 5.3 (2026-12-11):**
    - [ ] Тест в QEMU на одолженный поток: толчок во время `WORKER_DONATE` ждёт возврата (сейчас только host-тест).
    - [ ] Тест в QEMU на результат сисколла, вытесненного на выходе (`seal_syscall_frame`), и на SSE-регистры через обработчик фолта, который вернулся обычным путём.
    - [x] *(2026-12-11) Отзыв воркера на тике терял задачу (Running без очереди) — теперь она сразу возвращается в юзер кадром доната; отметка отзыва снимается и при возврате самим воркером; после DONATE/RETURN/RECALL обновляется CURRENT (раньше код приёмника мог работать с капами донора до следующего выбора).*
    - [ ] Тест в QEMU на DONATE/RETURN/RECALL: ни один сервер их не использует, проверено только чтением и сборкой.
    - *(2026-12-11, упрощение: ядро больше не знает сигналов. `TASK_SIGNAL(signo)` → 86 `TASK_KICK(task, kind)`, `UPCALL_MASK` → 87 `UPCALL_BLOCK(on)`; вместо 64-битных маски и очереди — два бита (`kick_pending`, `upcall_blocked`). Вход `entry(reason, frame, fault_addr)`, reason = вектор x86 или `UPCALL_KICK`; перевод вектора в SIG* — в libposix (`signal_of_vector`). Описания `TASK_SIGNAL`/`UPCALL_MASK`/`SigFrame` выше — прежние имена.)*
    - [x] *(2026-12-12: `deliver` возвращает `kick_pending` при неудачной записи кадра (`dispatcher.rs`) — следующий выход из сисколла/тик/выбор повторит попытку; трасса «толчок отложен». Host-сборка + QEMU гость a без регрессий; отдельного QEMU-теста на отказ записи пока нет.)* Толчок теряется, если кадр не записать на стек потока.
    - [x] *(2026-12-12: `TASK_KICK` бегущей на ДРУГОМ ядре задачи шлёт wake-IPI на её home (`task_kick` → `NotificationTable::kick_cpu`); `WakeDrain` при ожидающем толчке CURRENT-задачи форсирует проход диспетчера (`timer_fire_now`). Host-тест `kick_of_a_far_running_task_pokes_its_cpu` (tests_step24, рекордер `KickLog` в mock); system_impl 248/248, kernel-workspace зелёный, таргет собран, QEMU гость a: C/DYN/POSIX-SMOKE-OK, S5, без паник. Реальная гонка на 4 ядрах под нагрузкой не проверена.)* IPI для потока, бегущего на другом ядре.
    - [ ] Страница потока (`intr_pending`/биты сигналов без сисколла) — необязательная оптимизация, см. выше.
    - [ ] Стенд: `debug.py run --catch-panic` изредка (2 из 8) даёт пустой serial.log, прошивка не стартует; без GDB 6 из 6. Причина не выяснена. После такого сбоя QEMU снимать по PID.
- [ ] **5.4 Память для боксов (guard-страницы, ленивый коммит, рост стека):**
  - [ ] Флаги `MEM_MAP`/`MEM_PROTECT`: резерв без backing-памяти, guard-страница, рост вниз; фолт на таких страницах — коммит из пула (с учётом квоты) либо upcall (5.3). Нужен для `PAGE_GUARD`/стековых проб (Win32), `PROT_NONE` guard-страниц и автороста главного стека (POSIX), `MAP_NORESERVE` (огромные резервы кучи у Go/JVM).
  - [ ] Проверить, можно ли отображать/читать память ЧУЖОГО AS по капу (`ReadProcessMemory`, `process_vm_readv`, отладчики).

---

#### Фаза 6.5. x2APIC (2026-12-11, сделано на QEMU)

- [x] LAPIC через MSR (`0x800 + смещение/16`), 32-битные APIC ID, IPI одним 64-битным MSR с `mfence` перед ним. Режим выбирает `apic::select_mode` до первого обращения к LAPIC: x2APIC включается, если CPU умеет его и IOMMU принимает 32-битные адреса (EIM) либо IOMMU нет; прошивочный x2APIC остаётся. AP переключается в `init_for_cpu`.
- [x] VT-d: `EIME` при поддержке EIM; заодно исправлено: при EIME=0 адресат IRTE писался не в биты 47:40, и любой MSI шёл на CPU 0.
- [x] Стенд: `debug.py run --x2apic` (`intel-iommu,eim=on`); без флага — xAPIC. Оба режима проходят guest `a`; кнопка питания проверена под x2APIC.
- [ ] Реальное железо: (а) при EIME=1 IO-APIC-линии (HPET, SCI) идут в совместимом формате, который VT-d может блокировать — нужны RTE в формате remapping; (б) `send_ipi` берёт индекс CPU за APIC ID — на машинах с разреженными ID нужна таблица CPU→APIC (как у MSI-моста); (в) проверить, что загрузчик читает записи MADT типа 9 (local x2APIC); (г) AMD-Vi — x2APIC при XTSup (8.8), на железе не проверено.

#### Фаза 6. Сервер описания железа `srv-acpi` (приоритет с 2026-12-11; затем x2APIC)
- [x] **6.1 Хост-слой uACPI** (`native/srv-acpi/src/host.c`, `backend_nomad.c`). Порты, память и PCI config выдаёт `srv-init` по одному окну; политика — `abi/platabi/src/window.rs`. Ядро не отдаёт через `RESOURCE_CLAIM` регистры IOMMU. Host-тесты: `native/srv-acpi/host-test.sh [target]`; на стенде `a` AML QEMU загружается (`acpi: up`).
- [x] **6.2 Обход AML:** `_HID`/`_CID`/`_UID`/`_STA`/`_CRS` → таблица `PLTB` (`native/srv-acpi/src/discover.c`); `_PRT` из формата убран; без ACPI таблица берётся из device tree (`fdt.c`, только host-тест: на x86 его нет).
- [x] **6.3 Подключение:** `srv-acpi` шлёт таблицу в `srv-dev` (`DEV_OP_PLATFORM`, дверь `devp`); что пускать — `servers/dev/src/platform.rs`; ресурс забирается, только когда нашёлся драйвер. В планах `a` и `console`, QEMU проверен.
- [~] **6.4 Питание.** Сделано 2026-12-11 (QEMU, консольный гость): GSI-линии ядро заранее программирует замаскированными; `IRQ_BIND` с шестым словом `IRQ_MODE_*` задаёт срабатывание и размаскирует линию; уровневую линию приём маскирует до EOI, `IRQ_ACK` на GSI размаскирует; доступ к окну IO-APIC под локом; режим SCI srv-acpi берёт из MADT. Кнопка (`system_powerdown`) → SCI → `_PTS` → S5, машина выключается (`debug.py run --monitor <сокет>`). Причина отказа линии 9: у типа IRQ OBJID 0, первый REF получал хендл 0, который IPC читает как «капа нет» (теперь индекс 0 для IRQ пропускается). Выключение по запросу роли `power` идёт через srv-acpi (`_PTS`, S5): drv-power шлёт слово корню, корень кладёт его в командный канал srv-acpi; если машина не выключилась за 3 с, drv-power пишет в PM1 сам. Осталось: сама роль (PLAT_ABI, `pwrs`) и перезагрузка в srv-acpi, drv-power тогда уйдёт; заявка фиксированного набора init'у одним пакетом (линия SCI, PM1/GPE, сброс); IO-APIC за interrupt remapping на реальном железе (RTE в compat-формате).
- [ ] **6.5 Политика на реальном железе:** OpRegion в памяти, помеченной прошивкой Reserved, ядро отклоняет; BAR чужих устройств политика не различает.

#### Фаза 7. Манифесты драйверов и автозагрузка *(2026-12-11)*
- [x] **7.1** `exec` — только имя файла; каталог драйверов `//system/drv` знает `srv-dev` (`manifest::DRIVER_DIR`). Список `dev.manifest.N` убран: `srv-dev` сам обходит каталог.
- [x] **7.2** Автозагрузка при обнаружении: раз в `dev.rewalk.ms` (2 с) `srv-dev` обходит шины, карте, вставленной на ходу, размещает BAR в окне моста (`servers/dev/src/hotplug.rs`), берёт её ресурсы и запускает драйвер с `<autostart/>` или грантом `media`. Ушедшей карте останавливает драйвер. QEMU: `debug.py run --hotplug --monitor …`, `device_add virtio-rng-pci,bus=hp0,…` → `drv-rng: seeded`. Извлечение проверено только тестами (QEMU ждёт подтверждения слота PCIe).
- [x] **7.3** Подпись манифеста: форк `nomad.driver` — текст + Ed25519 над `SHA-256(образ) ‖ SHA-256(текст)` (страница `mimoza-sign app-sidecar`); ключ — факты `dev.key.w0..w3`, `build-bundle` подписывает ключом `user-servers/sign/driver.key`. Без ключа или подписи драйвер не ставится; образ пиннится, спавн перепроверяет. Дверь `DEV_OP_LOAD` подпись пока не требует (она закрыта по умолчанию).
- [x] **7.4** Общий `<grant service="…"/>` с закрытым списком (`manifest::GRANTABLE`: `dev`, `media`); `<media/>` заменён. `dev` даёт драйверу дверь каталога (drv-usb → провайдер `input` для HID).
- [x] **7.5** `<irq msi="preferred|required"/>`: `preferred` — линия INTx только если есть маршрут (заменил `optional="yes"`), `required` — без линии.
- [ ] **7.6** USB-сопоставление `<match bus="usb" class=… id=…/>` — когда классы USB выйдут из `drv-usb` в библиотеки или задачи.
- [ ] **7.7** `shape="library"` + `DEVICE_HANDOFF` (DRIVER-MODEL.md).
- [x] **7.8** `<drain/>` — объявление поддержки DRAIN; включать рукопожатие только таким драйверам. *(2026-12-12: `Manifest::drain` (элемент без атрибутов, один раз); RELEASE PCI и платформы зовёт `drain_before_kill` только при `manifest.drain`, прочие — kill сразу даже при `dev.drain.deadline_ms`≠0. Тесты `drain_is_declared_once_and_off_by_default`, `an_undeclared_driver_is_released_without_the_handshake`, `the_drain_handshake_bounded_by_the_deadline` (с флагом); srv-dev 140/140. DRAIN пока не умеет ни один драйвер — флага нет ни в одном `.drv`.)*
- [ ] **7.9** Питание: объявление D3/возврата для s2idle (сейчас только аварийный `<quiesce>`). *(2026-12-12: не начато — пути s2idle ещё нет (ни в srv-acpi, ни в ядре), объявлять D3 не для кого; делать вместе со сном, GAPS §3.1.)*
- [x] **7.10** Память отдельно от DMA: квота кучи/пула и квота DMA раздельно (`usb.drv` берёт 8192 страниц DMA ради кучи). *(2026-12-12: `<memory pages="N"/>` — фонд кучи отдельным вырезом (`cut_heap`, через кеш вырезов), выдаётся после всех позиционных грантов как второй `ROLE_POOL` с бейджем `tranche::POOL_BADGE_HEAP` (`heap`); позиционный пул остаётся DMA-фондом (раскладка v3 не тронута). `Tranche::heap_pool`/`dma_pool`: libmalloc и `grow.rs` берут кучу, `libdrv::Kit` — DMA; без `<memory>` один пул на всё, как раньше. drv-usb: куча — heap, слэбы DMA — dma; `usb.drv`: `dma 2048` + `memory 6144` (сумма прежняя; DMA: слэб — одна выборка порядка 6, 16 × ~65 ≈ 1040 страниц, запас ~2×). Тесты `memory_is_a_fund_apart_from_dma`, `a_memory_fund_is_cut_apart_and_granted_badged`, `the_heap_and_dma_pools_are_told_apart_by_badge`; QEMU консоль + USB-диск + USB-клавиатура: xHCI на MSI-X, носитель объявлен, `usb.1`/`usb.2` смонтированы, HID подключён. Платформенные драйверы получают heap-пул тем же путём (только тест сборки).)*
- [x] **7.11** Для новых служб в `GRANTABLE` (таймер, журнал, ввод, srv-display) `srv-dev` должен держать их отправители. *(2026-12-12: `timer` — Init даёт srv-dev отправитель SRV.Timer делегируемым, srv-dev хранит его в `TIMER_SENDER` и по `<grant service="timer"/>` чеканит драйверу `ROLE_SERVICE` с брендом `tsrv` (`timer_grant`, шаг спавна 13). QEMU гость a `--rng` с временным грантом в `rng.drv`: драйвер стартует, `seeded`, отказа гранта нет; грант из `rng.drv` убран (драйверу не нужен). Журнал/ввод/дисплей в `GRANTABLE` не добавлены намеренно: у srv-log нет двери (читает кольцо ядра), драйверы ввода и дисплея служат через каталог (`PROVIDE`/`CLAIM_CLASS`), а клиентские бренды srv-input/srv-display драйверу не положены. Если появится сторона «для драйвера» — служба стартует после srv-dev, понадобится заранее созданная дверь в Init (`spawn_with` создаёт её сам).)*
- [x] **7.12** Утилита дерева устройств (`devtree`, по запросу 2026-12-11): шины PCI с мостами, функции (BDF, vendor:device, класс), устройства платформы из srv-acpi, какой драйвер на каком устройстве и в каком состоянии, провайдеры классов (input, stream…); источник — `DEV_OP_ENUM`/`DESCRIBE` srv-dev. *(2026-12-12: новый `DEV_OP_TREE`=11 — страница `DevTreeHeader`+`DevTreeRecord` (80 Б, ≤48 записей, `total` честен): PCI-функции под мостом, чья вторичная шина их (`hotplug::secondaries` через окно скана), платформа и провайдеры под корнем, имя и задача драйвера, имя экземпляра (`net0`). Чтение — грант приложения `devices` (`permabi::SERVICE_DEVICES`, `RIGHT_DEVICES`=32): Init даёт srv-exec дверь srv-dev под `dvpm`, exec чеканит бейдж `dv<<48|pid`; srv-dev такому бренду отвечает только `ENUM`/`DESCRIBE`/`EVENTS`/`TREE` (`dev_viewer_may`), остальное `E_REFUSED`. C: `nm_dev_open`/`nm_dev_tree` в `libnomad-c`, утилита `devtree [-l]` (`native/utils/dev.c`), в `NATIVE_COMMANDS`. Тесты `the_tree_hangs_the_card_under_its_bridge_with_its_driver`, `a_viewer_reads_the_catalog_and_acts_on_nothing`, `devices_rides_the_managers_dev_door`; QEMU гость a: C/DYN/POSIX-SMOKE-OK, S5. Сама `devtree` на живой консоли не запускалась.)*

#### Фаза 8. AMD-Vi до полноценного *(запрос 2026-12-11; реальное железо Zen+ B450)*
- [x] **8.0** Исправлено 2026-12-11: Device Table на 65536 DeviceID (была одна страница = шина 0 → DMA_NO_IOMMU для устройств за мостами), алиасы IVHD 42h/43h, сдвиги уровней NPT (39/30/21/12, были 48/39/30/21 → DMA_ALREADY_MAPPED), NextLevel по спецификации, IR/IW в DTE и PDE, полный сброс домена адресом 7FFF_FFFF_FFFF_F000 + PDE (адрес 0 сбрасывал 8 КиБ).
- [x] **8.1** Запрет по умолчанию (2026-12-11): все 65536 DTE — V=1,TV=1,Mode=0; detach возвращает запрет (или домен IVMD); IVMD Unity/ExclusionRange — тождественные домены. QEMU: `debug.py --amd-iommu` (теперь `dma-remap=on`: без него QEMU не транслирует DMA эмулируемых устройств, тесты AMD были недействительны).
- [x] **8.2** MSI через IRT (2026-12-12): IRT на устройство (1024 × 32-бит IRTE, страница), IV=1/IntTabLen=10/IntCtl=10b в DTE (и алиасе), сохраняется при attach/detach; INVALIDATE_INTERRUPT_TABLE; alloc/free/route_message. QEMU `--amd-iommu` = `dma-remap=on,intremap=on`: xHCI на MSI-X, ввод при тике 60 с проходит. Остатки закрыты в 8.6/8.8; EventIntEn — 8.3.
- [~] **8.3** Журнал событий: разбор в журнал ядра сделан (map/unmap/attach/detach + таймер раз в ~0.1 с, try_lock, без кучи, переполнение сбрасывается). Не сделано: EventIntEn — MSI самого IOMMU программируется через его PCI config (у QEMU — только так; MMIO-регистры IntCapXT 0x170 QEMU не эмулирует), опрос остаётся.
- [x] **8.4** Точечный сброс (2026-12-12): `InvalidateIommuPages::range` / `inval_range` в крейте (наименьший выровненный блок 2^n, после бита 51 — весь домен; host-тесты на границах). После unmap — листья диапазона (PDE=0), после map — диапазон с PDE=1: NpCache лежит в PCI-заголовке блока, его не читаем, поэтому сброс после map остаётся. Сброс идёт только в блоки, к которым домен привязан; непривязанный домен не сбрасывается.
- [x] **8.5** Несколько блоков (2026-12-12): один IVHD на MMIO-базу (старший из 10h/11h/40h), устройство → блок по диапазонам IVHD своего сегмента, иначе первый блок сегмента (`manages` не строже прежнего); DID общий, домен помнит маску блоков; MSI — через блок устройства. QEMU даёт один блок — многоблочный путь проверен только сборкой.
- [x] **8.6** Полный разбор IVHD (2026-12-12): `Ivhd::device_ranges` — 01h, 02h, 03h/04h, 42h, 43h/04h, 46h, 47h/04h, 48h (DeviceID из байтов 5–6, раньше читался 0), F0h; dte_setting → SysMgt (q1) и INIT/EInt/NMI/Lint0/Lint1 Pass (q2). Если каждый IO-APIC из MADT есть в 48h и южный IO-APIC стоит на 00:14.0 (как `check_ioapic_information` у Linux): всем DTE IV=1, IntCtl=00b (MSI устройств без драйвера отклоняются), IO-APIC/HPET — IV=0; иначе запрет выключен и причина пишется в журнал (у прошивок Ryzen бывает `IOAPIC not in IVRS`). QEMU: без PS/2 (`i8042=off`) и с тиком drv-usb 60 с ввод идёт только через MSI-X → IRTE — проходит и в xAPIC, и в x2APIC. IVMD: отрезки DeviceID с одинаковым набором областей → свой тождественный домен до включения блока; области без прав пропускаются (раньше валили init); области IVMD держатся и в домене драйвера (`dma.rs`, как RMRR: цель `IdRange`, права области).
- [x] **8.7** Флаги IVHD и EFR (2026-12-12): HtTunEn/PassPW/ResPassPW/Isoc/Coherent → CONTROL, тайм-аут инвалидации 1 с, сброс IOMMU_EN, оставленного прошивкой, INVALIDATE_IOMMU_ALL при IASup, HATS 11b — отказ. Блок без Coherent (QEMU) — таблицы, IRTE, команды и журнал выталкиваются clflush. PPR не включается (не нужен).
- [x] **8.8** x2APIC (2026-12-12): при XTSup+GASup у всех блоков — GAEn+XTEn, IRTE 128 бит (4 страницы на устройство, запись cmpxchg16b), получатель 32 бита; `dma.rs` включает x2APIC. QEMU: `debug.py run --amd-iommu --x2apic` (= `xtsup=on`). На Zen+ не проверено.
- [ ] **8.9** Реальное железо (Zen+ B450), 2026-12-11: при включении IOMMU устройства без драйвера (оба xHCI, RTL8168) ещё читают буферы прошивки (0x44000, 0x20000) → IO_PAGE_FAULT dom=0, безвредно. drv-usb на 01:00.0 (два хаба подряд) падал по тайм-ауту перебора (5 с на весь probe) → лимит перебора 30 с, журнал crab-usb (warn + info hub/kcore), строки `usbXXXX:`. Зависание экрана на железе — не дедлок: drv-usb ждал в `task_yield`, а yield отдаёт CPU лишь равным/старшим — младшие задачи стояли весь перебор; теперь 200 мкс yield, затем сон по 1 мс, задержки crab-usb — сон до дедлайна. Падение по тайм-ауту убивает весь драйвер — перебор должен отказываться от одного устройства, а не от контроллера.

### Блок B. Опциональный POSIX-бокс (`user-servers/libposix`)

- [x] **B.1 Физический `..` после симлинка:** *(2026-12-12, host-тесты; на стенде не проверено.)*
  - [x] Заменить лексическое схлопывание в `libposix/src/path.rs` + `api.rs` на покомпонентный резолвер `Posix::resolve_physical` поверх `vfs.walk` + `readlink` (чинит также `realpath(3)` и `chdir(2)`). *(Пути без `..` остаются лексическими — это точно; с `..` — физический walk, `..` выталкивает физический стек, бюджет SYMLOOP_MAX; chdir/realpath всегда физические, CWD — реальное слово; трейлинг-follow с `..`-целью сначала физически резолвит родителя линка; линк в синтетику/remote — лексический откат хвоста.)*
  - [x] Разделить `valid_target` для тела симлинка (разрешить `.`/`..` при `CREATE(SYMLINK)`) и валидацию wire-путей `OPEN` в `abi/fs/src/lib.rs`. *(Новый `fs::valid_symlink_body`; `decode_name_and_target`, `server.rs create_node`, `ramfs.rs create_symlink` — на него; ramfs `resolve_dir` шагает `.`/`..` физически (корень — свой пол). Тест `dotdot_after_a_symlink_resolves_physically` (posix_battery) + обновлённые пины no-dots; весь workspace user-servers зелёный, таргет `mimoza-libposix-c` проверен.)*
- [x] **B.2 Сеть и ФС в `libposix`:** *(2026-12-12, host-тесты; на стенде не проверено.)*
  - [x] Удалить мёртвое поле `Sock.stream`, поддержать `SOCK_NONBLOCK`/`SOCK_CLOEXEC` в `socket()`, `port == 0` в `bind_port`, `EAGAIN`/ожидание при полном TX-буфере в `posix_sendto`, не вызывать `stream_connect_pending` на UDP, добавить `shutdown()` и `getsockopt(SO_ERROR)`. *(Kind сокета — в `Description.kind`, поле удалено; флаги — musl-значения `0o4000`/`0o2000000`; port 0 → эфемерный и в dgram-`bind`; `posix_connect` проверяет вид клиентски (`sock_is_stream`); `shutdown` — локальный half-close (FIN на проводе нет: SHUT_RD → EOF, SHUT_WR → EPIPE); `SO_ERROR` — строка `so_error` (отказ dial/мёртвый probe), take-and-clear; `sendto`/`recvfrom` обёртки в `net.c` + объявления в `sys/socket.h`. Тесты: `the_socket_flag_bits_and_local_words`, `the_local_half_close_and_error_words`.)*
  - [x] Добавить `posix_getaddrinfo` / `getaddrinfo` / `freeaddrinfo` поверх `NS_OP_DNS_*`. *(IPv4, числовые сервисы; нулевой socktype → две записи STREAM+DGRAM; `AI_PASSIVE`/`AI_CANONNAME`/`AI_NUMERICHOST`; EAI-ряд musl; цепочка аллоцируется Rust-стороной (`AddrInfo` в `netsock.rs`), `freeaddrinfo` освобождает; `gai_strerror` в `net.c`; `netdb.h` расширен. Тест `getaddrinfo_numeric_chain_and_refusals` (числовой путь без состояния); резолвер-половина — на таргете через `RealNet.dns_start/dns_poll`.)*
  - [x] *(2026-12-12, host-тесты; на стенде не проверено.)* Подключить `posix_link` в `libposix/c/names.c` (`EXDEV` между бэкендами — через новый `FS_E_XDEV`=20, FS v9; `EPERM` для каталогов — клиентская проверка вида; источник-симлинк не разыменовывается, правило Linux) и `mount`/`umount` поверх `FS_OP_MOUNT`/`UMOUNT` (bind-only, `MS_BIND`; новый `libposix/include/sys/mount.h`). Seam `Vfs::link/mount/umount` (`libposix/src/vfs.rs`, дефолт `Unsupported`), `RealVfs` (`real.rs`), `Posix::link/mount/umount` (`api.rs:1552,1586,1604`), C-экспорты `posix_link/posix_mount/posix_umount` (`real.rs:5607,5630,5664`), проводка `names.c:235-242`. Тесты: `link_adds_a_name_and_the_payload_survives_unlink`, `mount_binds_and_umount_restores_the_session_view` (posix_battery), `link_across_volumes_refuses_xdev` (srv-fs), пин `Errno::XDev`=18; `mimoza-libposix`/`mimoza-fs`/`srv-fs` host-тесты пройдены, `names.c` компилируется с `-Werror`, таргет-сборка `mimoza-libposix-c` проверена `cargo check`.
- [~] **B.3 Сигналы и процессы в POSIX-боксе:**
  - [x] *(2026-12-11, синхронные: `posix_upcall_entry` — SIGSEGV/SIGILL/SIGFPE/SIGBUS/SIGTRAP в брокер немедленно, catch-обработчик на altstack, иначе exit(128+sig); армится в `posix_init_full` и в трамплине потоков; QEMU гость a: `posix-smoke` (C над libposix, `--posix`, запускается smoke-auth через srv-exec) — NULL-фолт ×2 → SIGSEGV в обработчик → longjmp, `POSIX-SMOKE-OK`.)*
  - *(2026-12-11, асинхронные + проверка кода: `PM_OP_SIGNAL` шлёт слово в дверь (неблокирующе; полна → `PM_E_RESOURCES`) и звонит `TASK_SIGNAL(64)`; вне вызова libposix поток уходит в трамплин и доставляет сигнал на своём стеке, внутри вызова — у точек опроса. `posix-smoke`: SIGWINCH в цикл без вызовов libposix. Решения: сигнал рвёт SLEEP/FUTEX, но НЕ IPC (обрыв рассинхронизирует протокол) — значит `read`, ждущий сервер, пока не получает EINTR; одолженный воркер (`WORKER_DONATE`) сигналов не принимает и upcall не меняет; доставка и при выборе диспетчером (возобновление идёт мимо выхода из сисколла); SSE сохраняет вход upcall. Не сделано: счётчик вызовов libposix общий на процесс (потоки), `siglongjmp`.)*
  - [x] *(2026-12-12, host-тесты + QEMU гость a: C/DYN/POSIX-SMOKE-OK, S5, без паник.)* Привязать `self.door` к локальному `SyncKObj` через `IPC_CHANNEL_NOTIFY` + `sleep_wait_until` (убрать busy-loop в `pause`/`nanosleep`/`poll`). *(Дверь binds к wake-sync при рождении `RealTask` (`bind_door_sync`, глобальный `DOOR_SYNC`); `RealSleeper::park_door_ns` = `SLEEP_WAIT` на sync с дедлайном (сигнал будит сразу, таймаут — пол каденции), fallback на timed futex; `park_slice` (все блокирующие C-ряды: poll/connect/accept/recv/send), `pause` (пол 20мс), `nanosleep` — door-aware; трейт `Sleeper::wait_door_ms` (дефолт = sleep_ms, фейки целы). `EINTR` через poll_gate; `SYS_TASK_INTERRUPT` рвёт SLEEP/FUTEX. Тест `pause_answers_eintr` обновлён под каденцию 20мс. Осталось: `SA_RESTART` (см. ниже); синхронные/асинхронные сигналы уже поверх upcall 5.3.)*
  - **Осталось по сигналам (2026-12-11):**
    - [ ] `read`/IPC-ожидание не прерывается сигналом. Решить: libposix ждёт дверь и ответ вместе (пункт выше) либо ядро перезапускает IPC-сисколл после обработчика.
    - [ ] `LIB_DEPTH` (вызовы libposix в полёте) общий на процесс: сделать по потокам, вместе с доступом потоков к глобальному состоянию.
      *(Разбор 2026-12-12: поодиночке не делается. Состояние — синглтон `POSIX` без замка (`state()` отдаёт `&'static mut`), так что два потока в libposix уже сейчас делят `&mut` — это существующая проблема, не только сигналов. Глобальный `LIB_DEPTH` — единственное, что не пускает асинхронный трамплин одного потока в состояние, пока другой поток посреди вызова; по-поточный счётчик без замка открыл бы алиасинг. Один глобальный (рекурсивный) замок на всё тоже нельзя: поток, блокированный в `read`/`poll`/`nanosleep`/`waitpid`, держал бы его, и второй поток (писатель в тот же пайп) встал бы навсегда. Нужно: разрезать `Posix` на части с собственными замками (таблица fd + описания, сигналы, окружение, дочерние процессы), блокирующие ряды отпускают замок на время парковки, `LIB_DEPTH` — `#[thread_local]` (PT_TLS есть с этапа 1), трамплин проверяет только свой поток.)*
    - [ ] Сигнал во время вызова libposix ждёт точки опроса; `SIGALRM` в цикле без вызовов не срабатывает.
    - [x] *(2026-12-12, host-тесты + QEMU гость a: POSIX-SMOKE-OK с SA_SIGINFO/siglongjmp, S5, без паник.)* `siglongjmp` (с возвратом маски брокера), `SA_SIGINFO`, `SA_RESTART`. *(`SigHandler::CatchInfo` + `SigInfo` (musl siginfo_t 128Б, si_signo/si_code/si_addr для фолта, SI_USER для kill); `set_action` принимает SA_SIGINFO; `deliver_fault(sig,code,addr)`; `sigsetjmp`/`siglongjmp` обёртки над setjmp/longjmp + `posix_sigmask_save/restore` (брокер `restore_mask` — хендлер, ушедший long-jump, не запускал свой restore); `SA_RESTART` — подсказка `take_restart`, data-ряды read/write/recvfrom/sendto/accept перезапускаются на EINTR; pause/nanosleep/poll не перезапускаются (POSIX). Тесты `sa_siginfo_delivers_the_siginfo`, `sa_restart_sets_the_takeable_hint`, `restore_mask_unwinds_the_handlers_mask`; posix-smoke расширен SA_SIGINFO+siglongjmp.)*
  - [~] Зафиксировать честный отказ `fork()` → `ENOSYS` вместо эмуляции перезапуска `argv[0]` и довести `posix_spawn` + `fd_map` (файлы, пайпы, сокеты, `CLOEXEC`).
    - [x] *(2026-12-12)* `fork()` → `ENOSYS` и в Rust-слое (`Posix::fork`, `posix_fork`), C-обёртка `names.c` так и отвечала `nosys`. Убраны защёлка `fork_latch`, маркер `LIBPOSIX_FORK_PID` (`FORK_MARK_ENV`, `Environ::take_fork_mark`, вставка в envp у `RealTask`), поле `SpawnRequest.fork`, `fork_request`; строка `LIBPOSIX_FORK_PID` в окружении теперь обычные данные. `posix_fork_battery` переписан на `posix_spawn` (pid, карта fd, CLOEXEC, алиасы при reap, execve, waitpid/SIGCHLD, kill) + `fork_refuses_enosys_and_launches_nothing`. Весь workspace зелёный; QEMU гость a: C/DYN/POSIX-SMOKE-OK, S5.
    - [x] Файлы и `CLOEXEC` в `fd_map` (сделано раньше, раунд fdmap: DUP в родителе, `O_CLOEXEC`/`FD_CLOEXEC`/`F_DUPFD_CLOEXEC` пропускаются).
    - [ ] Пайпы и сокеты через границу процесса: пайпы — `VecDeque` внутри процесса, сокеты srv-net привязаны к бейджу приложения (`nt<<48|pid`). Нужны сервер пайпов (или пайп как канал ядра с передачей капы) и передача сокета между бейджами в srv-net; сейчас такие строки честно не едут (`posix_spawn` с `Open` непереносимой плоскости → `ENOSYS`).

---

## Команды верификации

```bash
# 1. Host-тесты ядра и userspace
cargo test --manifest-path kernel/Cargo.toml
cargo test --manifest-path user-servers/Cargo.toml --workspace

# 2. Сборка C SDK и нативных утилит
python3 user-servers/libc/build.py --sdk user-servers/target/sdk
sh user-servers/native/build-utils.sh

# 3. Сборка загрузочных образов
python3 scripts/build.py image --guest a
python3 scripts/build.py usb --guest console

# 4. Прогоны в QEMU
python3 scripts/debug.py run --guest a --catch-panic
python3 scripts/debug.py run --guest console --usb-disk <path/to/nomad-console-usb.img> --catch-panic
```

При проверке стенда `a`: убедиться в автозапуске `drv-rng`, отсутствии `attempt to write to MSI-X PBA`, работе `dyn-smoke` (`.so` через `srv-exec`) и отсутствии строки деграда `auth: authr down, local path`.

---

## Как возобновлять работу после прерывания сессии

1. Отметить выполненные пункты в этом файле (`- [ ]` → `- [x]`) сразу после завершения и проверки каждого подпункта.
2. По завершении фазы удалить закрытые пробелы из [GAPS.md](GAPS.md).
3. При старте новой сессии прочитать `PLAN.md` и продолжить с первого незакрытого `- [ ]` пункта.
