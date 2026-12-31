# libwayland — Wayland поверх IPC ядра nomad

Дата: 2026-12-07. Крейт: `lib/libwayland` (lib `wayland`, `no_std + alloc`).

## Что сохранено и что заменено

Протокол Wayland сохранён байт в байт. Это заголовок `object id` + `size << 16 | opcode`, аргументы с выравниванием на 4, правила id (клиент `1..0xFEFFFFFF`, сервер `0xFF000000..`, `wl_map_insert_at`), семантика `wl_display` и `wl_registry`, зомби-объекты и `delete_id`. Таблицы интерфейсов лежат в C-раскладке `struct wl_interface` / `struct wl_message`. Генератор `tools/wl-scan/wl_scan.py` строит их из XML. Все 133 сигнатуры ядра протокола совпадают с выводом `wayland-scanner private-code`.

Заменён только транспорт:

| Linux | nomad |
|---|---|
| сокет `$XDG_RUNTIME_DIR/wayland-0` | **публичная дверь**: sender-кап на слушающий канал композитора (badge `PUBLIC_BADGE`) |
| `connect`/`accept` | `CONNECT` / `ACCEPT`: композитор чеканит **личную дверь** с badge `CLIENT_BADGE_TAG \| id` |
| байтовый поток сокета | два SPSC-кольца в одном frame-капе, отображённом в оба процесса |
| `poll(2)`, POLLIN/POLLOUT | дверной звонок канала (`KICK`) с подавлением и запросом места (`want_space`) |
| `SCM_RIGHTS` | аргумент `h` — **кап**, идёт по каналу словом `CAP` в порядке сообщений |
| `memfd` + `mmap(MAP_SHARED)` для `wl_shm` | frame-кап; композитор узнаёт размер у ядра (`CAP_INFO`) и делает `MEM_MAP` |

Один слушающий канал обслуживает всех клиентов: badge отличает клиента, как номер fd в `epoll`. Поэтому событийный цикл композитора — это один блокирующий `IPC_RECV`.

## Кадр соединения

Кадр выделяет клиент (`MEM_ALLOC`, порядок 4 = 64 КиБ), сервер отображает его у себя.

```text
0      FrameHeader  magic "NMDWL001", version, order, capacity
64     RingCtl c2s  head, tail, notify, closed, want_space
256    RingCtl s2c
4096   данные c2s   capacity = ((len - 4096) / 2) & !63  (30 КиБ при 64 КиБ)
4096+capacity  данные s2c
```

Позиции 64-битные и монотонные. Производитель владеет `head`, потребитель — `tail`.

- **Подавление пинков.** Производитель шлёт `KICK`, только если сам перевёл `notify` из 0 в 1. Потребитель сбрасывает `notify` до чтения (SeqCst), поэтому потерять пробуждение нельзя. В тесте одна запись на полное кольцо (~1200 сообщений) стоит одного сообщения ядра.
- **Обратное давление.** Если кольцо полно, производитель ставит `want_space` и повторяет запись. Потребитель после чтения шлёт `KICK` обратно. Если полон канал ядра, капы ждут в `out_caps`, а пинок снимается для повтора.
- **Недоверие.** На каждом доступе проверяется `head - tail <= capacity`. Байты копируются из кольца до разбора. `capacity` пересчитывается по длине отображения, а не берётся из заголовка. Нарушение означает разрыв с клиентом.

## Слова звонка

Слово канала: `kind << 56 | aux`, плюс не больше одного капа.

| kind | направление | кап | смысл |
|---|---|---|---|
| 1 `CONNECT` | клиент → публичная дверь | sender канала событий клиента (MOVE) | открыть соединение; `aux` = протокол в кольце: 0 — Wayland, 1 — Giraffa |
| 2 `ACCEPT` | сервер → канал событий | личная дверь (MOVE) | `aux` = id клиента |
| 3 `FRAME` | клиент → личная дверь | кадр (COPY) | `aux` = страницы (сервер не верит, спрашивает ядро) |
| 4 `KICK` | оба | — | в кольце есть байты или освободилось место |
| 5 `CAP` | оба | аргумент `h` (COPY) | в очередь fd получателя |
| 6 `BYE` | оба | — | отправитель ушёл |
| 7 `REFUSE` | сервер → канал событий | — | `aux` = причина |

Капы сообщения уходят **до** его байтов. Если получатель нашёл в кольце сообщение без капа, ему достаточно ещё раз осушить канал (`ConnError::NeedCaps`), и кап найдётся. `COPY` повторяет семантику `SCM_RIGHTS`: fd отправителя остаётся открытым.

Разметка кадра и слова описаны схемой `include/proto/stream.nidl`. Транспорт не зависит от протокола внутри: на C его даёт `nomad/stream.h` из `libnomad.a`, им пользуется GiraffaDesktop для своих приложений ([DISPLAY.md](../../share/doc/DISPLAY.md) §11).

## Рукопожатие

```text
клиент                                     композитор
IPC_CHANNEL_CREATE events; CAP_MINT sender
── CONNECT (sender, MOVE) ───────────────▶  CAP_MINT personal (badge WL|id)
◀─ ACCEPT  (personal, MOVE), aux=id ──────
MEM_ALLOC frame; MEM_MAP; Frame::init
── FRAME   (frame, COPY) ────────────────▶  CAP_INFO → страницы; MEM_MAP; Frame::attach
                                            ServerEvent::Connected
```

Обмен требует ответа сервера посередине, поэтому у клиента две фазы: `Connecting::start` и `finish`. `Display::connect` вызывает их подряд.

## API

**Клиент** (`client::Display<L: Link>`), нетипизированный уровень под будущий C ABI `wl_proxy_*`:

- `send(object, opcode, args, child)`: new_id выделяются как в `wl_proxy_marshal_flags`; `child` задаёт интерфейс нетипизированного new_id;
- `bind(registry, name, iface, version)`;
- `flush`, `dispatch(block)`, `next_event`, `roundtrip`;
- `destroy(id)`: зомби до `delete_id` либо немедленно, если `delete_id` уже пришёл;
- `error()`, `disconnect()`.

**Сервер** (`server::Server<L: Link>`):

- `public_door()`, `create_global`, `remove_global` (рассылка `global`/`global_remove` уже привязанным registry);
- `dispatch(block)` и `next_event()`: `Connected`, `Bind`, `Request` (с готовыми ресурсами для new_id), `Disconnected`;
- `send_event` (new_id в событии создаёт серверный объект), `destroy_resource` (с `delete_id`), `post_error` (разрыв после flush), `disconnect`, `next_serial`.

Ядро протокола обрабатывается внутри: `sync`, `get_registry`, проверка `bind` по имени, интерфейсу и версии, проверка object-аргументов и `since`, ошибки `invalid_object`/`invalid_method`.

**Seam** `link::Link` содержит все эффекты ядра. Реализации:

- `NomadLink` (`IPC_TRY_SEND`/`IPC_RECV` с буфером капов, `CAP_MINT`, `MEM_ALLOC`/`MEM_MAP`, `CAP_INFO`, окна из `VaArena` с guard-страницей);
- `HostKernel`/`HostLink` — модель ядра для хост-тестов: отдельные таблицы хендлов на «процесс», ограниченные каналы, общие кадры.

## C ABI (`lib/libwayland/c`, крейт `wayland-c`)

C-программа собирается со **стоковыми заголовками** libwayland 1.26 (`c/include/`, MIT, правка одна: `<sys/types.h>` в `wayland-server-core.h` под `__has_include`, т.к. нативный мир — чистый ISO C) и с выводом стокового `wayland-scanner`. Набор экспортируемых `wl_*` совпадает с `libwayland-client.so` + `libwayland-server.so` (проверено `nm` по системным библиотекам).

- **Rust-половина** (`src/`) — rlib, входит в `libposix.a` и `libmalloc.a` (два Rust staticlib в одной линковке невозможны: у каждого свой core). `__nomad_link_startup` обоих архивов зовёт `wayland_c::startup(tranche)`.
- **C-половина** `wayland-c.c` — variadic-входы (`wl_proxy_marshal_flags`, `wl_resource_post_event`, `post_error`…: в stable Rust нет C variadics), `wl_list_*`, `wl_array_*`, `wl_signal_emit_mutable`, лог-хендлеры. Сборка SDK компилирует её nomad-clang и добавляет в оба архива, заголовки кладёт в `sdk/include`.
- **Таблицы интерфейсов** ядра протокола — те же Rust-статики, экспортированные под C-именами (`wl_surface_interface`; фича `c-abi`, `wl_scan.py --c-names`). Таблицы расширений (xdg-shell…) программа приносит сама из `wayland-scanner private-code`, как и на Linux.
- **Вызов слушателей** без libffi: все аргументы Wayland целочисленного класса, функция зовётся как `f(a0, a1, w0..w19)` по x86-64 SysV (лишние слова игнорируются вызываемой стороной). На другой архитектуре крейт не собирается намеренно.

Отличия от Linux (`wayland-nomad.h`):

- `wl_display_get_fd`/`wl_event_loop_get_fd` → -1; ждать через `wl_display_dispatch_timeout` / `wl_event_loop_dispatch(timeout)` (ядро: sleep-хендл, привязанный `IPC_CHANNEL_NOTIFY` к входящему каналу, + `SLEEP_WAIT_UNTIL`). `prepare_read`/`read_events` работают, `read_events` блокирует.
- `wl_event_loop_add_fd`/`add_signal` → NULL; idle и таймеры есть.
- `h`-аргумент — кап за дескриптором собственной таблицы (с `0x40000000`, не пересекается с libposix): `wl_nomad_fd_from_cap`, `_cap`, `_take`, `_close`. Полученный дескриптор закрывает программа; отправленный остаётся у неё. Временное решение до memfd↔кап в libposix.
- Подключение: `WAYLAND_DISPLAY=cap:N` или грант спаунера `ROLE_SERVICE` с брендом `wayl`; `wl_nomad_display_connect_door(cap)`. Сервер: `wl_display_add_socket*` ничего не биндят, двери раздаёт `wl_nomad_display_public_door()`.
- `wl_client_get_credentials` → нули, `wl_client_create(fd)` → NULL.
- `wl_shm` сервера: пул отображается **pinned** (`MEM_MAP_PIN`), размер пула проверяется по реальному числу страниц кадра, `resize` — только в пределах кадра. Поэтому `begin_access`/`end_access` — пустышки: SIGBUS-аналога нет.
- Версия 0, которую сгенерированный код передаёт для объектов от `wl_display`, приравнивается к 1 (upstream пропускает проверки для 0).

Ядро для этого получило: `Link::recv_until` (таймаут), pinned `NomadLink::map`, `Display::{dispatch_until, reserve}` (legacy `wl_proxy_create`), `Server::{dispatch_until, create_resource, resources, set_global_filter, serial}`, `NewId(id≠0)` в `send_event` для ресурса, созданного заранее (порядок libwayland-server), модуль `shm` (общий для Rust- и C-композиторов), idle-хук `HostKernel::set_idle` — блокирующий приём на пустом канале сначала прокачивает другую сторону, так клиент и сервер живут в одном потоке теста.

Проверено: `tests/e2e.c` (собирается build.rs системным cc со стоковыми заголовками) — C-композитор (`wl_compositor` + `wl_shm`) и C-клиент в одном потоке: registry/bind с версиями, форматы shm, пул из frame-капа, чтение пикселя композитором на commit, `wl_buffer.release`, frame-callback, `wl_resource_post_error` → `-1`/`EPROTO`/код/интерфейс/id у клиента, destroy-listener клиента. Под nomad: SDK собирается, клиент с xdg-shell линкуется и в native, и в `--posix` без неразрешённых символов. В QEMU не запускалось.

## Кросс-сборка POSIX-клиентов

SDK, собранный командой `python3 scripts/build.py sdk`, публикует
`wayland-client.pc` и `wayland-server.pc`. Оба пакета ссылаются на
`libposix.a`, в который уже входит C ABI Wayland. Протоколы
`wayland-protocols` (stable, staging, unstable) сборка берёт из архива,
закреплённого в `build/versions.toml`, а не с машины сборки.

Для `wayland-utils 1.3.0` нужны Meson ≥ 1.3, Ninja, Clang, Zig,
`pkg-config`, нативный `wayland-scanner` с его `.pc`-файлом и
`wayland-protocols` ≥ 1.44. Из каталога исходников `wayland-utils`:

```sh
meson setup build-nomad --cross-file "$SDK/nomad-posix.cross" -Ddrm=disabled
meson compile -C build-nomad
```

В `$SDK` указывается абсолютный путь к собранному SDK. Для этой сборки
используйте путь без пробелов: `pkgconf` экранирует пробелы в
`pkgdatadir`, а Meson передаёт значение дальше с экранированием. Cross-файл
ищет целевые пакеты в `$SDK/lib/pkgconfig`. Сканер исполняется на
машине сборки. Результат `build-nomad/wayland-info/wayland-info` —
статический PIE для Nomad.

## Изменение ядра

`CAP_INFO` для `FrameRangeKObj` теперь отдаёт число страниц в битах 32+ слова статуса (см. `sys/CHANGES.md`, 2026-12-07). Без этого композитор узнавал бы размер буфера клиента только из протокола. `MEM_MAP` же отображает диапазон целиком, и ложный размер накрыл бы соседние окна.

## Проверено

Хост-тесты: 18 в крейте (плюс сквозной C-тест в `wayland-c`). Среди них:

- байты `wl_registry.global` совпадают с libwayland;
- рукопожатие, registry и `sync`, повторное использование id после `delete_id`;
- поздние `global`/`global_remove`;
- `bind` и наследование версии;
- передача frame-капа через `wl_shm.create_pool` с чтением пикселей композитором;
- серверные объекты в событиях (`wl_data_device.data_offer`);
- ошибки протокола с разрывом;
- 4000 запросов через полное кольцо без потерь и по порядку, один пинок на кольцо;
- освобождение капов при отключении;
- пять клиентов на одном слушателе;
- `shm`: размер пула против реального кадра, рост только в пределах кадра, проверка буферов.

Сборка `--target x86_64-unknown-none` чистая. Тест ядра: `cap_info_reports_frame_pages`.

На стенде QEMU не запускалось: композитора и клиента под nomad ещё нет.

## Дальше

1. ~~C ABI~~ — сделано (раздел выше). Осталось: запуск в QEMU; потокобезопасность (сейчас один дисплей — один поток за раз, как libwayland без своих замков).
2. **libposix: fd ↔ кап.** Тогда таблица дескрипторов wayland-c уходит в libposix. Нужны `memfd_create` → frame-кап, `ftruncate`, `mmap(MAP_SHARED)` по этому fd, и fd-строка типа «кап» для `h`-аргументов. Сейчас `MAP_SHARED` с файлом даёт `ENOSYS`, а межпроцессного shm в libposix нет. Это блокер для C-клиентов `wl_shm`.
3. **Где клиент берёт публичную дверь.** Аналог `WAYLAND_DISPLAY`: кап в наборе сервисов сессии (srv-auth `BUNDLE_CAP`) или в траншe при запуске через srv-exec.
4. ~~xdg-shell~~ — `src/protocol/xdg_shell.rs` сгенерирован; прочие расширения так же.
5. **Типизированные Rust-обёртки** поверх `send`/`Event`.
6. **Смерть клиента.** Сейчас её замечают по `IPC_CLOSED` при следующей отправке в канал событий. Подписка на смерть задачи через srv-exec дала бы немедленную уборку.
7. **Освобождение кадра клиентом.** `CAP_DESTROY_OWNED` отказывает, пока у сервера жива ссылка. После `BYE` сервер ссылку снимает, но клиент мог уже выйти. Нужен повтор или `CAP_REVOKE` при закрытии.
