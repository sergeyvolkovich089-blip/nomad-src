# STD-PORT — порт Rust `std` для Nomad

Обновлено 2026-12-08. Выбран нативный PAL по образцу Motor OS. Команды сборки и текущий объём реализации в [LANG-PORT.md](LANG-PORT.md). Ниже сохранены исходные этапы и разбор следующих работ.

> Историческое решение от 2026-12-07.
> 1. Сначала — `PT_TLS` в загрузчике (`ROADMAP.md`, этап 1): без него ни нативный `#[thread_local]`, ни std.
> 2. Затем std рассматривается **поверх `libposix`** (unix-подобный PAL), а не как нативный `sys::nomad`.
> 3. Нативный код, работающий с железом и системой напрямую, пишется на C (`libnomad-c`, см. `SHELL.md` §4).
>
> Ниже — разбор нативного варианта. Он остаётся справочным: таблица модулей `std::sys` (§3), пробелы K1–K8 (§4) и замечание о вёдрах `abi/futex` пригодятся и для порта поверх `libposix`.

**Синхронизация без futex** (итог обсуждения). Futex в std не обязателен: std выбирает реализацию для каждой платформы. Варианты для nomad:

- futex по адресу в ядре (K1);
- futex по адресу в рантайме поверх объектов сна потоков — таблица «адрес → ждущие», пробуждаются только ждущие этого адреса;
- без futex: парковщик потока по образцу `thread_parking/id.rs` на собственном объекте сна, `queue`-реализации `Once` и `RwLock`, свои `Mutex` и `Condvar`.

## Исходный план (нативный `sys::nomad`, справочно)

Выбор на момент написания: нативный PAL поверх `libnomad`, без прослойки POSIX. Таргет — `x86_64-unknown-nomad`, `target_os = "nomad"`.

Цель: обычная Rust-программа (`fn main`, `std::fs`, `std::thread`, `std::net`, `std::process`, `HashMap`) собирается под nomad без `no_std` и без ручного рантайма. Сейчас каждая Rust-программа пишется под `no_std` + `libnomad` (GAPS §4.5).

## 0. Прецедент: Motor OS

Ближайший образец — Motor OS, Rust-ОС для виртуальных машин:

- Сначала таргет `x86_64-unknown-motor` вошёл в rustc как no-std таргет уровня 3 (PR rust-lang/rust#146848), затем отдельным PR — std (#147000).
- PAL в std почти целиком проксирует вызовы в тонкий рантайм-крейт `moto-rt` с crates.io. Нетривиальный код (например, `thread::spawn`) близок к коду других платформ.
- Команда libs согласилась принять std, потому что таргет поддерживает всю основную функциональность.
- Опции таргета: `panic_strategy: Abort`, `has_thread_local: false` (TLS на уровне ОС, а не загрузки ELF), вход `-e motor_start`, `main_needs_argc_argv`, `stack_probes: Inline`.
- На ревью попросили:
  - `current_exe()` должен возвращать абсолютный путь;
  - нужны `last_os_error()` / `from_raw_os_error()`;
  - нужно объяснить, почему не работает стандартный `panic::set_hook`.

Требования к таргету уровня 3:

- есть назначенный мейнтейнер;
- имя согласовано с уже существующими таргетами;
- лицензия `MIT OR Apache-2.0`, никаких новых лицензионных требований для пользователей Rust;
- std реализован насколько возможно — заглушки допустимы;
- одобрение члена команды компилятора; изменения общего кода одобряет владелец этого кода;
- страница в `platform-support` о том, как собрать и запустить.

## 1. Архитектура: тонкий PAL + `nomad-rt`

```text
  программа на Rust
        │  std::fs, std::thread, std::net, …
  std  ─┴─ library/std/src/sys/<модуль>/nomad.rs   ← тонкие прокси, без логики ОС
        │
  nomad-rt  (крейт, фича rustc-dep-of-std)          ← вся логика nomad
        ├─ сисколлы (из libuserspace)
        ├─ рождение: транш, блоб argv/envp/fd-карта
        ├─ транспорт сессий и «звонок» (из libnomad)
        ├─ клиенты протоколов: srv-fs, srv-net, srv-exec, srv-timer, консоль
        └─ аллокатор, futex, потоки, TLS
        │
  ядро nomad (сисколлы) + серверы (IPC)
```

**Почему так.**

- Диф в std маленький и стабильный, ревьюеры Rust видят знакомые прокси.
- Всё, что меняется вместе с ОС (протоколы, транспорт), живёт в `nomad-rt` и обновляется без пересборки форка.
- Тот же крейт используют `no_std`-серверы: `nomad-rt` вырастает из `libnomad`, а не дублирует его.
- `libposix` + `llvm-libc` для C-программ остаётся параллельной веткой над тем же `nomad-rt`. Std от POSIX-эмуляции не зависит и её ограничения (`fork`, сигналы) не наследует.

**Условие для `nomad-rt`:** `no_std`, зависимости только `core`/`alloc` через `rustc-std-workspace-*` и `compiler_builtins` под фичей `rustc-dep-of-std` — как у `moto-rt`. Сейчас это выполнимо: `libnomad` зависит только от `libuserspace`, ABI-крейты (`abi/fs`, `abi/netsockabi` и др.) — вообще без зависимостей.

## 2. Таргет `x86_64-unknown-nomad`

| Опция | Значение | Почему |
|---|---|---|
| `llvm_target` | `x86_64-unknown-none-elf` | Как у Motor; ELF уже грузит `libnomad::loader` |
| `os` | `nomad` | `cfg(target_os = "nomad")` в std |
| Релокации | static PIE, как у нынешних серверов на `x86_64-unknown-none` | Загрузчик уже это умеет |
| Линкер | `rust-lld` (ld.lld) | Без внешнего тулчейна |
| `panic_strategy` | `Abort` на этапах 1–4 | Раскрутка — этап 5 (§5) |
| `has_thread_local` | `false` на этапах 1–3 | Загрузчик отказывает `PT_TLS` (`libnomad/src/loader.rs`, «No TLS in v1»). TLS — ключами через блок по базе FS (§3, `thread_local`) |
| Вход | `-e nomad_start` | Разбор транша и блоба рождения, инициализация `nomad-rt`, `main(argc, argv)` |
| `main_needs_argc_argv` | `true` | argv из блоба рождения |
| `stack_probes` | `Inline` | Защитная страница стека ловит переполнение |
| `frame_pointer` | `NonLeaf` | Дешёвые бэктрейсы до раскрутки по DWARF |

**Путь сборки.** Форк `rust-lang/rust`, закреплённый на версии, которой собирается проект. Таргет in-tree в форке с первого дня (`rustc_target/spec/targets/x86_64_unknown_nomad.rs`, `Os::Nomad`). Сборка — `x.py build library --target x86_64-unknown-nomad`, затем `rustup toolchain link nomad`.

JSON-таргет с `-Zbuild-std` годится только для быстрых опытов с `core`/`alloc`. Для JSON-таргетов std официально не поддерживается и помечается `restricted_std`.

## 3. Модули `std::sys` → источники в nomad

Состав модулей — по `library/std/src/sys/mod.rs` текущего nightly.

| Модуль | Источник в nomad | Состояние |
|---|---|---|
| `alloc` | dlmalloc поверх `MEM_ALLOC` + `MEM_MAP` из пула транша (`ROLE_POOL`). `vendor/dlmalloc` уже есть; у крейта dlmalloc есть фича `rustc-dep-of-std` | Готово к переносу |
| `args` | Строки argv блоба рождения (`ROLE_ARGV`, формат в `libposix/src/task.rs`) | Есть |
| `env` | envp из того же блоба; таблица внутри процесса | Есть |
| `exit` | `TASK_EXIT` с кодом; родитель получает его через `srv-exec` (`PM_OP_WAIT`) | Есть |
| `os_str`, `path` | Байтовые строки и пути `/` — как у unix (`os_str::bytes`) | Тривиально |
| `fs` | Протокол `srv-fs`: `OPENAT`, `READ`/`WRITE` через кадры, `STAT`/`GETATTR`/`SETATTR`, `READDIR`, `CREATE` (в т. ч. симлинк), `REMOVE`, `RENAME`, `TRUNCATE`, `FSYNC`, `DUP` | В основном есть. Нет жёстких ссылок и блокировок файлов |
| `io`, коды ошибок | `RawOsError = i32`, errno-совместимые коды — таблица `libposix/src/errno.rs`. Статусы серверов → `io::ErrorKind` | Сделать (S2). На ревью Motor это требовали |
| `stdio` | Сейчас консоль поверх `srv-serial` (GIO-поток), затем терминал восстановления / PTY | Есть (serial) |
| `pipe` и `Stdio::piped()` | Нативный клиент `nomad-rt::pipe` использует общий кадр и два канала srv-exec (`pipeabi`). Поддержаны `std::io::pipe`, `Stdio::piped`, `Stdio::from(PipeReader/PipeWriter)`, EOF, BrokenPipe и захват вывода без libposix | Реализовано (K3); только для управляемых процессов |
| `process` | `srv-exec`: `PM_OP_LAUNCH`/`ARGV`/`WAIT`/`KILL`/`STATUS`/`SIGNAL`. Карта fd ребёнка — блоб рождения в дисциплине `posix_spawn` (`SPAWN-FDMAP-REWORK.md`). Без `fork` по построению | Есть, включая pipe; кроме file-based Stdio и `current_exe` (K5) |
| `thread` | `TASK_CTX_CREATE` → `TASK_TLS` → `TASK_CTX_REGS` → `TASK_START`; стек — `MEM_ALLOC`+`MEM_MAP` с дырой-защитой ниже. `join` — `TASK_EXIT_BIND` на канал. `sleep` — `FUTEX_WAIT` с дедлайном на собственном слове (без IPC). `yield` — `TASK_YIELD` | Есть |
| `thread_local` | Этап 1: ключи (`has_thread_local = false`), таблица ключей в блоке потока по базе FS. Этап 4: `PT_TLS` в загрузчике → нативный `#[thread_local]` | K2 |
| `sync` | Примитивы std на futex (`Mutex`, `Condvar`, `RwLock`, `Once`, park). Ядерный futex с таймаутом есть (55/56), но **ключ — хендл sync-объекта, а не адрес**; std передаёт только адрес | K1 |
| `time` | `Instant` — `TIME_NOW` (тики TSC) → нс через `TIME_FREQ`. `SystemTime` — `SYS_TIME_REALTIME` (66) | Есть. Тики ≠ нс: эта ошибка уже дважды ловилась (GAPS §3) |
| `random` | Этап 1: `RDRAND`/`RDSEED` прямо в userspace (инструкции непривилегированные, проверка CPUID). Нужны и для ключей `HashMap`. Позже — `SYS_RANDOM` / сервер virtio-rng (в virtio-drivers 0.13 есть `VirtIORng`) | K4 |
| `net` | `netsockabi`: TCP (`STREAM_*`), UDP (`DIAL`/`LISTEN`/`SEND_TO`/`RECV`), неблокирующий режим и таймауты через `POLL`. Только IPv4; IPv6 → `Unsupported`. Имена хостов не резолвятся | K6 |
| `backtrace`, `personality` | Этап 5: раскрутка по DWARF | K7 |
| `platform_version`, `env_consts`, `cmath` | Константы, общие реализации | Тривиально |
| `std::os::nomad` | Нестабильное расширение (`nomad_ext`): сырые хендлы капов, доступ к траншу | Минимально |

## 4. Пробелы вне std (ядро, загрузчик, серверы)

| № | Что | Зачем std | Предложение |
|---|---|---|---|
| K1 | **Futex по адресу** | `futex_wait(&AtomicU32, expected, timeout)` / `futex_wake(&AtomicU32)` | Ядро: `FUTEX_WAIT(uaddr, expected, deadline)` / `FUTEX_WAKE(uaddr, count)` с хешем по (AS, va), как приватный futex Linux. Временно — таблица вёдер в `nomad-rt`, но с `wake` → разбудить всех в ведре (см. ниже) |
| K2 | `PT_TLS` в `libnomad::loader` | Быстрый `thread_local!` (`#[thread_local]`, модель local-exec для статического бинарника) | Блок TLS при создании потока, база FS — `TASK_TLS` |
| K3 | Межпроцессные каналы | `Stdio::piped()`, `std::io::pipe` | Кольцо `pipeabi` в общем кадре, DATA/ROOM, учёт держателей в srv-exec; передача через PM_OP_PIPE_PASS, birth context и отдельную tranche role 24 |
| K4 | Энтропия ядра | `random` безопасного качества | `RDRAND` для старта; `SYS_RANDOM` — блокер безопасности по GAPS §4.1 |
| K5 | `current_exe()`, текущий каталог | С 2026-12-20 `env::current_dir` и `set_current_dir` используют нативный cwd из birth blob (строка в namespace). | `srv-exec` должен ещё передать достоверный абсолютный путь образа; закрепить cwd хендлом файловой сессии и автоматически наследовать его в spawn. |
| K6 | DNS-резолвер | `ToSocketAddrs` для имён | Резолвер в `srv-net` (в GAPS — этап 2, п. 12) |
| K7 | Раскрутка | `panic=unwind`, `catch_unwind`, бэктрейсы | `PT_GNU_EH_FRAME` в загрузчике + llvm libunwind |
| K8 | Сообщение о переполнении стека | «thread … has overflowed its stack» | Фолт на защитной странице через `TASK_FAULT_BIND` (уже есть) — необязательно |

**Внимание к K1.** В `abi/futex` есть таблица вёдер (`Futexes`): слова из одного среза адресов делят одну очередь. Её `wake(addr, count)` будит `count` ждущих ведра, а не слова. `wake(1)` может разбудить ждущего *другого* слова: тот перепроверит своё слово и снова уснёт, а настоящий ждущий не проснётся. Это потерянное пробуждение, и std на нём зависнет. Сейчас крейт никем не используется (и описывает очереди старого ядра). Для `nomad-rt` в этой схеме любое пробуждение должно будить всех ждущих ведра, либо нужен K1.

## 5. Этапы

**Этап 0 — тулчейн.**

- Форк `rust-lang/rust`, закреплённый на версии компилятора проекта.
- Таргет как no-std: `core` и `alloc`.
- Проверка: один существующий сервер собирается этим тулчейном вместо `x86_64-unknown-none` и поднимается на стенде. Так подтверждаются линкер и загрузчик.

**Этап 1 — `nomad-rt`.**

- Новый крейт: сисколлы, рождение, транспорт сессий — из `libnomad`; клиенты `srv-fs`/`srv-net`/`srv-exec`/`srv-timer`/консоли — из `libposix/src/real.rs`.
- Фича `rustc-dep-of-std`. Host-тесты переезжают вместе с кодом.
- `libnomad` и `libposix` начинают зависеть от `nomad-rt`, а не держать свои копии.
- Решение S1: один самодостаточный крейт (сгенерированный nidl wire-код внутри) — его проще подключить к std, чем граф ABI-крейтов.

**Этап 2 — минимальный std.**

- Модули: `alloc`, `args`/`env`, `exit`, `stdio` (serial), `time`, `random` (`RDRAND`), `sync` (вёдра с «разбудить всех»), `thread_local` (ключи), `thread::sleep`; `panic=abort`.
- Критерий: на стенде печатают и не падают hello world, коллекции, `HashMap`, `Instant` / `SystemTime`, `format!`.

**Этап 3 — fs, потоки, процессы.**

- `std::fs` поверх `srv-fs`, `thread::spawn`/`join`, `process::Command` с нативным перехватом stdout/stderr.
- Прогон тестов std на nomad: порт `remote-test-server` (поверх TCP `srv-net` или serial), чтобы `x.py test library/std --target x86_64-unknown-nomad` гонял тесты в QEMU (Motor тоже запускает собранные тестовые бинарники в своих ВМ; механизм `remote-test-server` — штатный для кросс-таргетов rustc).

**Этап 4 — сеть и закрытие пробелов.**

- `std::net` (TCP/UDP IPv4).
- K1 (futex по адресу), K2 (`PT_TLS`, переход на `has_thread_local = true`), K5; K3 реализован через srv-exec (без libposix).

**Этап 5 — раскрутка и апстрим.**

- K7: `panic=unwind`, бэктрейсы; `std::os::nomad`.
- Апстрим по образцу Motor: сначала PR с no-std таргетом уровня 3 и страницей `platform-support/nomad.md`, затем PR со std. Нужны мейнтейнер таргета и `nomad-rt` на crates.io.

## 6. Решения на согласование

| № | Вопрос | Предложение |
|---|---|---|
| S1 | Форма рантайма | Один крейт `nomad-rt` с `rustc-dep-of-std`. `libnomad` — его `no_std`-фасад для серверов |
| S2 | Коды ошибок | errno-совместимые `i32` из таблицы `libposix` — общий язык с C-миром (`llvm-libc`) |
| S3 | Линковка | Только статическая; динамические библиотеки Rust не нужны (брокерная линковка `srv-link` остаётся для C `.so`) |
| S4 | `OsString` | Байтовая строка, как у unix; пути через `/` |
| S5 | Апстрим или форк | Начинаем в форке. Для апстрима нужны мейнтейнер и лицензия `MIT OR Apache-2.0` на то, что входит в `rust-lang/rust` и `nomad-rt` |
| S6 | Порядок с K1/K2 | Не ждать ядро: этапы 2–3 на временных решениях (вёдра, ключевой TLS), K1/K2 — к этапу 4 |

### Нативные стандартные потоки

Назначения stdin/stdout/stderr в birth context: default, null, pipe ID. Сам ID не является полномочием: рантайм проверяет выданные frame/DATA/ROOM caps и направления. Счётчик Arc локальных копий конца отделён от списка процессов-держателей в srv-exec; последние закрытия и гибель процесса дают EOF/BrokenPipe. Захват двух выходных потоков использует отдельный поток чтения, чтобы объём данных не ограничивался кольцом. При конкуренции за привязку каналов уведомления дополнены ограниченным повторным ожиданием (20 мс). Роль pipe изменена с 20 на 24, чтобы не пересекаться с ROLE_LIB_PINS (20); PM v16, старые приложения должны быть пересобраны.

Приёмка (2026-12-20, QEMU 4 CPU): 35 повторных созданий/удалений каналов, локальные копии конца, BrokenPipe, 96 КиБ на stdout и stderr каждый, 96 КиБ echo stdin → stdout, объединение потоков и EOF при kill. Rust запускает динамически связанный C++ и захватывает оба его потока (`CXX-NATIVE-PIPE-CAPTURE-OK`); `POSIX-SMOKE-OK`, `RUST-STD-BIRTH-EXIT-OK` и штатный power-off. Для динамических запусков из приложения srv-fs разрешает read-only clone полной сессии с теми же namespace, пользователем, метками и квотой; read-only clone не может напрямую клонировать новый read-only сеанс. Zig использует тот же stdio ABI, его базовый smoke проходит; запуск Zig с pipe ещё не проверен (лимит метаданных образа).
