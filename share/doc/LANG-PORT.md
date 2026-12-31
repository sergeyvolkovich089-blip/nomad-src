# LANG-PORT — Clang, C++, Rust и Zig для Nomad

Низкоуровневый ABI описан в [LOWLEVEL.md](LOWLEVEL.md), C-рантайм в [LIBC.md](LIBC.md), дальнейшие этапы Rust `std` в [STD-PORT.md](STD-PORT.md).

## Сборка

Команды выполняются из корня проекта. Версии Zig и Rust закреплены ([сборка](../../scripts/README.md)). SDK использует Clang 22.1.8 и LLD из дистрибутива Zig. При первой сборке Cargo может загрузить зависимости sysroot.

```sh
python3 scripts/build.py sdk
out/common/sdk/bin/nomad-clang compile -O2 prog.c -o prog.o
out/common/sdk/bin/nomad-clang link prog.o -o prog
# Экспериментальный нативный shared CRT:
out/common/sdk/bin/nomad-clang compile --pic -O2 prog.c -o prog-pic.o
out/common/sdk/bin/nomad-clang link --libc-shared prog-pic.o -o prog-shared
out/common/sdk/bin/nomad-clang compile --cxx -O2 prog.cpp -o prog.o
out/common/sdk/bin/nomad-clang link --cxx prog.o -o prog
out/common/sdk/bin/nomad-zig prog.zig -o prog
# из корня дерева
python3 tools/toolchain/rust-std/prepare.py --core -p nomad-rt --features smoke --bin rust-smoke --release
python3 tools/toolchain/rust-std/prepare.py --manifest-path tools/toolchain/rust-std/smoke/Cargo.toml --release
```

Rust использует `x86_64-unknown-nomad.json`. Без `--core` драйвер накладывает PAL на отдельную копию `rust-src` в `out/common/cargo/user/` и вызывает Cargo с `-Zbuild-std`. Приложение пишет обычную `fn main()`. PAL делегирует старт, аллокатор, вывод, время, энтропию, futex, создание и join потоков в `nomad-rt`. `args_os()` читает блоб рождения. UTC доступно после публикации часов сервером времени. `std::fs` использует нативный `FS_ABI` через сессию `srv-fs` (абсолютные и относительные UTF-8 пути, файлы, каталоги, метаданные и позиционный ввод-вывод). Общий с C/C++ клиент и разрешение путей находятся в `nomad-rt`. `std::env` читает аргументы и окружение из birth blob, поддерживает локальные изменения окружения и текущий каталог оттуда же. Нативный `std::process` через `srv-exec` реализует `Command::spawn/status`, поиск PATH, наследование argv/env/cwd, `Child::wait/try_wait/kill`. Исполняемый путь разрешается относительно cwd родителя, независимо от каталога ребёнка. Нужны выданные загрузчиком FS и PM-сессии; потомок не получает больше прав родителя. Нативный stdio через `nomad-rt` поддерживает console/EOF, Null и переданные pipe-капы: `std::io::pipe`, `Stdio::piped`, `Command::output`, `Child::wait_with_output`, передачу pipe в `Stdio`. C/C++ и Zig используют тот же контекст потоков без POSIX-дескрипторов. Создание pipe требует управления srv-exec; прямое назначение файла в Stdio, пустые аргументы и birth blob больше 2048 байт пока не поддержаны. `std::net` работает через `srv-net` (`lib/nomad-rt/src/net.rs`): TCP, UDP и разрешение имён, только IPv4, программе нужен сервис `net`; половинное закрытие, `peek`, multicast, TTL и linger отвечают `Unsupported`. Проверка — `rust-net-smoke` с `net_peer.py` на другой стороне. Доступ к самой системе даёт `std::os::nomad::rt` (это `nomad-rt`) под `#![feature(nomad_ext, rustc_private)]`: связать `libnomad` второй раз нельзя, она уже внутри std. `rt::exec::scope` оставляет запускаемым программам только названные каталоги, `rt::exec::withhold` отнимает службы; обратного хода нет, проверка — `rust-scope-smoke`. `prepare.py --sysroot DIR` собирает готовую std для SDK. `current_exe`, закрепление cwd хендлом, блокировки файлов и полноценный unwind остаются отдельными этапами. Оба языка независимы от `libposix`.

C++20/23: SDK собирает `libc++.a` из libc++, libc++abi и libunwind закреплённого Zig. Вариант `--cxx` линкует `crt1.o`, нативные `libc.a`, `libmalloc.a` и `libc++.a`; `compile --cxx --pic` + `link --cxx --libc-shared` использует нативные DSO (`libcxx.so` и `libc.so`); драйвер `nomad-c++` также поддерживает компиляцию с линковкой за один вызов. Потоки, futex и TLS — через тот же нативный рантайм. `fstream` использует ISO C FILE, а `std::filesystem` — нативные операции той же сессии srv-fs через служебный ABI libc; терминальная часть пока выключена. Подробности и ограничения в [lib/libcxx/README.md](../../lib/libcxx/README.md).

Zig-программа экспортирует C-совместимую `main`, точку входа даёт `crt1.o`. Пример подключает `nomad.std_options`, `nomad.io`, `nomad.cwd` и обработчик паники. В `std.Io` реализованы создание, открытие и удаление обычных файлов, позиционное чтение и запись, размер, вывод, часы и энтропия. Текущий каталог доступен через `std.Io` (путь и специальный cwd-handle); он использует C-провода того же нативного рантайма. Доступ к файлам требует выданной загрузчиком двери `fses`. `-lc` при сборке `.o` выбирает целочисленный тип хендла в Zig 0.17.1. Финальная линковка использует архивы SDK Nomad.

### Проверка в QEMU

```sh
python3 scripts/build.py image --profile toolchain
python3 scripts/debug.py run --profile toolchain
```

В журнале `serial.log` должны появиться `C-SMOKE-OK`, `ZIG-SMOKE-OK`, `RUST-SMOKE-OK`, `RUST-STD-SMOKE-OK`, `RUST-NATIVE-CHILD-OK`, `RUST-NATIVE-PROCESS-OK`, `RUST-NATIVE-BUSY-LAUNCH-OK`, а для динамических нативных рантаймов — `DYN-THREAD-TLS-OK`, `SHARED-CRT-THREAD-TLS-OK`, `SHARED-CRT-SMOKE-OK`, `SHARED-CRT-ATEXIT-OK`, `SHARED-CRT-EXIT-OK`, `CXX-SHARED-SMOKE-OK` и `CXX-SHARED-EXIT-OK`.

Независимая приёмка нативных языков (профиль не включает POSIX-программы и `libposix.so`):

```sh
CARGO_NET_OFFLINE=true python3 scripts/build.py image --profile native-toolchain
python3 scripts/debug.py run --profile native-toolchain --cpus 4
```

Приёмочные маркеры: `RUST-STD-FS-OK`, `RUST-STD-SMOKE-OK`, `CXX-SMOKE-OK`, завершение C++ со статусом 64 (0x40). Время и тесты контеншена требуют рабочей публикации UTC. В этом профиле архивы Rust std/C++ статические; DSO-профиль `toolchain` отдельно проверяет `libshared`, нативные `libc.so` и `libcxx.so` без обязательной зависимости от POSIX. Rust std пока статический. Подробности и текущие ограничения: [LIBC.md §7.1](LIBC.md#71-нативная-динамическая-линковка-2026-12-19).

## Проектирование

Разделы ниже описывают исходные варианты и работу за пределами первой реализации.

## 1. Главный вывод

**libc из SDK не может служить ОС-слоем ни для Rust std, ни для Zig std.** Она реализует только ISO C, а обе библиотеки, когда идут «через libc», ждут POSIX:

- Rust std на unix-платформах ходит через крейт `libc` к `pthread_*`, `open`, `mmap`, `poll`, …
- Zig std при `link_libc` берёт `std.posix.system = std.c`, а это тот же POSIX.

Значит, у каждого языка два пути:

1. **через libposix** — притвориться unix-подобной ОС;
2. **нативно** — свой ОС-слой поверх ядра и сервисов.

Нативный путь короче по слоям и быстрее: нет эмуляции файловых дескрипторов и fork-семантики. Он же ближе к модели nomad (капы, сессии, бренды сервисов). При этом **кирпичи у нативного пути общие** с libc, и большая их часть уже есть.

## 2. Что любому рантайму нужно от nomad и где это уже есть

| Потребность | Rust (крейты) | C (SDK) |
|---|---|---|
| вход, выравнивание стека, init/fini | `libcrt` | `crt1.o` |
| куча | `libmalloc` (`GlobalAlloc`) | `libmalloc.a` (`malloc` и др.) |
| TLS главного и новых потоков | `libnomad::tls` (`PT_TLS` с 2026-12-07) | загрузчик + `ROLE_TLS` |
| потоки | `TASK_CTX_*`; готовые блоки — в libposix (`pthread`) | — |
| синхронизация | `FUTEX_WAIT/WAKE` на sync-объекте; спин + `TASK_YIELD` | `Mutex` в libc |
| время | `TIME_NOW/FREQ/REALTIME` | там же |
| случайность | `SYS_RANDOM` | там же |
| консоль | лог ядра (`SYS_LOG`); tty-сессия — в libposix | лог ядра |
| файлы | `libnomad::session` + `include/abi/fs` | `fs.cpp` в libc, провода `ring.h`/`fsfile.h` |
| argv, окружение | birth blob (`ROLE_ARGV`) | там же |
| сеть | `netsockabi` (srv-net), сокеты libposix | — |
| процессы | srv-exec; нативные запуск, ожидание, kill в nomad-rt | Rust PAL |
| выход, код возврата | `TASK_EXIT` | там же |

Чего нет ни у кого: асинхронной доставки сигналов в программу и процессорного времени задачи. Остальные пробелы со стороны ядра перечислены в [STD-PORT.md](STD-PORT.md) §4 (K1–K8).

## 3. Rust std

**Механизм.** У Rust нет точки расширения для «чужой ОС» в собранном std. Нужен таргет (`x86_64-unknown-nomad`, `target_os = "nomad"`) и модуль `std::sys::pal::nomad` в самом std. До принятия в rustc его собирают с `-Zbuild-std` и патченым std. Образец — Motor OS: PAL почти целиком проксирует вызовы во внешний крейт `moto-rt` (STD-PORT.md §0–§1).

**Рекомендация:** нативный PAL поверх одного крейта `nomad-rt`, который собирает уже существующее:

- `libnomad` — вызовы, сессии, транш, TLS;
- `libmalloc` — `GlobalAlloc`;
- общий нативный клиент FS, разрешение путей и cwd в `nomad-rt`, C-провода для libc и Zig; POSIX-адаптер пока использует собственные сессии и fd-семантику;
- потоки и `Mutex`/`Condvar`/`Once` на futex (варианты синхронизации — в шапке STD-PORT.md).

Опции таргета:

| Опция | Значение | Почему |
|---|---|---|
| `has_thread_local` | `true` | `PT_TLS` есть |
| `panic_strategy` | `abort` | |
| `relocation-model` | `pie`, static | |
| вход | `_start` из `nomad-rt` | |
| `main_needs_argc_argv` | | по birth blob |
| `stack_probes` | `inline` | |

В реализации выбран нативный PAL по образцу Motor OS. Вариант поверх libposix обсуждался 2026-12-07 и остаётся справочным.

## 4. Zig std (0.17.1)

У Zig, в отличие от Rust, **ОС-слой подключается без форка компилятора**. Проверено по исходникам 0.17.1:

- Ввод-вывод, файлы, каталоги, сеть, время, сон, случайность, процессы и асинхронность идут через интерфейс **`std.Io`**: таблица примерно из ста функций (`dirOpenFile`, `fileReadPositional`, `fileWritePositional`, `now`, `sleep`, `randomSecure`, `futexWait`, `futexWake`, `processSpawn`, `netConnectIp`, `async`, `await`, …). Реализации в std — `Threaded`, `Uring`, `Kqueue`, `Dispatch`. Своя реализация — это просто ещё одна таблица.
- Корень программы переопределяет:
  - `std_options` — `logFn`, `queryPageSize`, `page_size_min/max`, …;
  - `std_options_debug_io` — `Io` для отладочного вывода;
  - `std_options_cwd` — текущий каталог;
  - `panic` — обработчик паники.

**Рекомендация:** таргет `x86_64-freestanding`, **без** `link_libc` (иначе `std.posix` уйдёт в POSIX-объявления `std.c`), и пакет `nomad` для Zig:

1. `_start`: `export fn _start` с выравниванием и разбором транша либо `crt1.o` из SDK (тогда точка входа — `main`).
2. `std.mem.Allocator` над `libmalloc.a`: `extern fn malloc/free/aligned_alloc` — это обычные C-символы, libc для них не нужна.
3. `NomadIo` — реализация `std.Io`:
   - файлы — FS-сессия (провода — `include/nomad/ring.h`, `fsfile.h` через `@cImport` или переписанные константы);
   - время — `TIME_*`, случайность — `SYS_RANDOM`, futex — `FUTEX_*`;
   - лог — `logFn`;
   - асинхронность — сначала синхронная (`async` выполняет сразу); потоки позже.

   Операции, которых нет (права владельца, жёсткие ссылки, mmap файлов), возвращают `error.Unsupported` или его аналог в данном вызове.
4. Системные вызовы — через `@cImport("nomad.h")` (header-only, inline asm, работает и в Zig) или через свои `asm volatile` по таблице из LOWLEVEL.md §2.

Ограничение: то, что в std завязано на `builtin.os.tag` мимо `std.Io` (`std.Thread`, часть `std.process`, `std.heap.page_allocator`), на freestanding недоступно. Эти места обходятся через `NomadIo` и свой аллокатор, а не через std напрямую. Для полноценного `std.Thread` в итоге понадобится `os.tag = .nomad` в самом Zig — это уже правка компилятора, как в Rust.

## 5. Порядок работ (предложение)

1. Общий нативный клиент FS в `nomad-rt` используется Rust, C/C++ и Zig; унификация с POSIX не требуется для нативного SDK.
2. Zig: пакет `nomad` (аллокатор, `_start`, `logFn`, `NomadIo` с файлами и временем) и пример на стенде, как `c-smoke`. Это дешевле всего и проверяет провода третьей реализацией.
3. Rust: расширять нативный `nomad-rt` и PAL по STD-PORT.md §2–§5.
