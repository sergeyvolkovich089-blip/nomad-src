# LIBC — C-рантайм nomad (llvm-libc, только ISO C)

Дата: 2026-12-08. Библиотека собирается (491 объект, 481 функция ISO, 147 пробелов). Пример `c-smoke` проходит в OVMF/QEMU. Связанные документы: [LOWLEVEL.md](LOWLEVEL.md), [LANG-PORT.md](LANG-PORT.md), [POSIX.md](POSIX.md), [STD-PORT.md](STD-PORT.md).

## 1. Политика

libc реализует **стандартную библиотеку ISO C (C23) и ничего больше**: ни POSIX, ни GNU, ни BSD.

- Список функций задаёт `lib/libc/iso-c.txt` (функции C23 по заголовкам, Annex B). Тег `stdc` в yaml llvm-libc не годится как источник: под ним лежат и POSIX/BSD-имена.
- Публичный заголовок объявляет только функции из этого списка, для которых есть реализация, и только типы стандарта (`STD_TYPES` в `contents.py`).
- Внутренние имена — только зарезервированные (`__nomad_*`, пространство имён `__llvm_libc_22_1_8_`).
- `errno.h` дополнен кодами `ENAMETOOLONG`, `ENOSYS`, `ENOTEMPTY`, `ELOOP`, `ENOTSUP` с линуксовыми номерами. ISO резервирует за `errno.h` все имена `E[0-9A-Z]*`, так что за стандарт это не выходит.
- Нет: `threads.h`, `complex.h`, Annex K, десятичной плавающей точки.

POSIX — отдельная библиотека libposix. Программа берёт её поверх libc, если нужно.

## 2. Слои

```
программа на C
   │
   ├── libc.a ──────────────┐   ISO C: llvm-libc + системный слой nomad
   │     │                  │
   │     ├── <nomad.h>      │   системные вызовы ядра (inline asm)
   │     └── нативный ABI ──┐
   │                        │
   └── libmalloc.a ─────────┘   куча + nomad-rt
             └── FS-протокол ──▶ srv-fs (сессия: кольцо + doorbell)
```

libc **не зависит от libposix**. Ей нужны только ABI ядра (`nomad.h`) и libmalloc, в который для C SDK входит нативный `nomad-rt`. Системный код, без которого не работает стандарт, лежит в самой libc, в каталоге `lib/libc/nomad/src/__support/OSUtil/nomad/`:

| Файл | Что делает |
|---|---|
| `sys.h/.cpp` | Транш при старте: пул, своё AS, FS-сервис (`ROLE_SERVICE` с брендом `fses`), birth blob (`ROLE_ARGV`) → `argv`/`envp` на куче. Консоль = лог ядра (строка на `\n`, куски по 31 байт). |
| `fs.h/.cpp` | C-адаптер общего клиента FS в `nomad-rt` и вызовы `fs_open/read/write/size/close/remove/rename`. |
| `io.h/.cpp` | `write_to_stderr` и др. для внутренней диагностики llvm-libc (assert). |
| `exit.cpp` | `internal::exit` → `TASK_EXIT` (младший байт кода). |
| `stack_chk.cpp` | `__stack_chk_guard` (засевается из `SYS_RANDOM` в crt1) и `__stack_chk_fail`: запись в лог и `TASK_EXIT(134)`; обработчик сигнала на разрушенном стеке не запускается. |

Поверх него — платформенный `File` (`lib/libc/nomad/src/__support/File/nomad/`) и функции ISO, которым нужна ОС (`lib/libc/nomad/src/{stdio,stdlib,time,signal}/`).

### 2.1 Общий нативный рантайм

Первоначально системный код был прямо в libc. С 2026-12-20 транспорт FS, resolver и cwd перенесены в общий нативный `nomad-rt`:

- C-программа линкует три файла и не тянет POSIX даже транзитивно;
- libposix остаётся независимой надстройкой;
- ISO C, C++ и Zig используют C-провода общего рантайма, Rust — его Rust API; POSIX сохраняет собственные fd- и namespace-семантику.

### 2.2 Проверка синхронности проводов

Числа проводов в C продублированы вручную в двух заголовках:

- `include/nomad/ring.h` — кольцо сессии, слова doorbell (зеркало `lib/libnomad/src/wire.rs`);
- `include/nomad/fsfile.h` — файловая часть FS-протокола: коды операций, виды узлов, бренд, смещения в записи stat (зеркало `include/abi/fs/src/lib.rs`).

Коды статуса FS берутся из сгенерированного `include/nomad/proto/fs.h`.

`tools/ring-mirror/check_ring_mirror.py` сверяет каждое число с исходниками на Rust и падает при расхождении. Его нужно запускать при любой правке `wire.rs` или `include/abi/fs`, как `sys/scripts/check_c_mirror.py` для ABI ядра.

## 3. Рождение программы (crt1.o)

Загрузчик запускает `_start` с VA транша в `rdi` и хендлом своего AS в `rsi`. `crt1.o` (`lib/libc/nomad/startup/crt1.cpp`):

0. `_start` на ассемблере выравнивает стек, обнуляет `rbp` и вызывает `__nomad_start`.
1. Канарейка защиты стека: 8 байт из `SYS_RANDOM`, младший байт обнулён. Сама `__nomad_start` собрана без защиты стека.
2. `start_ticks` — эпоха для `clock()`.
3. Куча: `__nomad_malloc_init(pool, self_as)` по `ROLE_POOL`/`ROLE_SELF_AS`.
4. `adopt_tranche`: FS-сервис, `argv`/`envp` и cwd из birth blob (общий кодек `libnomad::birth`, нативный контекст `nomad-context-v1`; без него cwd = `/`). Строки копируются в кучу, потому что ISO требует изменяемых `argv`. Строка libposix `LIBPOSIX_FORK_PID=…` из окружения убирается.
5. Порядок выхода по ISO: сначала обработчики `atexit` программы, затем `.fini_array`, затем сброс потоков. Регистрируется в обратном порядке: `flush_streams`, потом `run_fini`.
6. `.preinit_array`, `.init_array`.
7. `exit(main(argc, argv, envp))`.

`_Exit` и `quick_exit` идут мимо сброса потоков, как и требует стандарт.

## 4. Ввод-вывод

### 4.1 Стандартные потоки

| Поток | Куда | Буферизация |
|---|---|---|
| `stdout` | лог ядра (`SYS_LOG`) | строчная, 1 КиБ |
| `stderr` | лог ядра | **строчная**, 256 Б. ISO требует лишь «не полностью буферизован»; строчная буферизация держит лог по строкам. |
| `stdin` | всегда конец файла | — |

Это поведение по умолчанию. Нативный birth context может вместо него назначить null или pipe каждому стандартному потоку. ISO C FILE и C++ iostream обращаются к `nomad-rt` через `__nomad_native_stdio_*`; слабые POSIX hooks по-прежнему используются только если явно подключён libposix. Настоящая консоль (поток tty) — следующий шаг, см. §8.

### 4.2 Файлы (`fopen` и др.)

- Сессия с srv-fs открывается **при первом обращении**: программа без файлов не платит за подключение.
- Страницы libc лежат по фиксированным VA ниже арены libmalloc (`0x7E00_0000_0000`): кольцо в `0x7D00_0000_0000` (2 страницы), кадр запроса в `+0x10000`, окно чтения в `+0x20000`.
- Один вызов FS переносит не больше страницы, поэтому у файлового потока буфер в одну страницу (4 КиБ, а не 1 КиБ, как в llvm-libc по умолчанию).
- Путь. Относительный путь берётся от текущего каталога процесса (из нативного контекста birth blob, при его отсутствии корень; изменить можно через нативный рантайм, например C++ `std::filesystem::current_path`). Компоненты, включая `.`, `..` и символьные ссылки, разрешаются в порядке обхода, до 40 переходов по ссылкам, дальше `ELOOP`. ISO C, C++ и Zig используют одну сессию; Rust PAL опирается на тот же клиент. Cwd пока хранится строкой, а не хендлом; автоматическая передача контекста дочерним процессам будет частью нативного spawn.
- Режимы:
  - `r` — открыть;
  - `w` — создать или усечь (`TRUNCATE`);
  - `a` — создать; каждая запись идёт в конец, размер перечитывается через `STAT`, так что дописывание корректно и при других писателях;
  - `x` (C11) — исключительное создание, `EEXIST`.
- Создание: `CREATE` в родительском каталоге. Если параллельный создатель успел первым, для режима без `x` открытие повторяется один раз.
- Чтение: два вида ответа сервера — данные в кадре запроса или окно только для чтения (отображается в окно, копируется, снимается).
- `remove` удаляет саму ссылку, а не цель; `rename` работает через родительские каталоги обоих путей.
- Каждый вызов FS идёт под одним мьютексом клиента (сессия синхронная, один кадр в полёте).
- При выходе сбрасываются все открытые потоки: список открытых файлов, затем `stdout` и `stderr`.

### 4.3 Коды ошибок

| FS | errno |
|---|---|
| `NOT_FOUND` | `ENOENT` |
| `BAD_HANDLE` | `EBADF` |
| `BOUNDS`, `BAD_PATH`, `BAD_OPCODE` | `EINVAL` |
| `READ_ONLY` | `EROFS` |
| `NAME_TOO_LONG` | `ENAMETOOLONG` |
| `EXISTS` | `EEXIST` |
| `NOT_DIR` / `NOT_FILE` | `ENOTDIR` / `EISDIR` |
| `DIR_NOT_EMPTY` | `ENOTEMPTY` |
| `PERM` | `EACCES` |
| `UNSUPPORTED` | `ENOTSUP` |
| `NOSPC` | `ENOSPC` |
| `BUSY` | `EBUSY` |
| транспорт, прочее | `EIO` |
| нет FS-сервиса в транше | `ENOSYS` |

## 5. Остальное, что зависит от ОС

| Функция | Реализация |
|---|---|
| `getenv` | `envp` из birth blob |
| `time`, `timespec_get(TIME_UTC)` | `TIME_REALTIME` (нс Unix). Пока часы никто не опубликовал: `(time_t)-1` / `0`. |
| `timespec_getres` (C23) | разрешение шкалы `TIME_FREQ`, ≥ 1 нс. Объявление — `lib/libc/nomad/include/time.yaml`. |
| `clock` | время с начала программы: у ядра нет счётчика процессорного времени задачи, а ISO просит «наилучшее приближение» |
| `signal`, `raise` | **синхронные**: таблица обработчиков, `raise` вызывает обработчик в своём потоке. Перед вызовом обработчик сбрасывается в `SIG_DFL` (7.14.1.1). Действие по умолчанию — `TASK_EXIT(128 + sig)`. Асинхронных сигналов ядро C-программе пока не доставляет. |
| `abort` | `raise(SIGABRT)`; если обработчик вернулся, всё равно `TASK_EXIT(134)`. Потоки не сбрасываются. |
| `system` | `system(NULL) == 0` (нет командного процессора), иначе `-1`/`ENOSYS` |
| `malloc` и др. | libmalloc: `malloc`, `calloc`, `realloc`, `free`, `aligned_alloc`, C23 `free_sized`, `free_aligned_sized` |

Номера сигналов линуксовые (`SIGINT 2`, `SIGILL 4`, `SIGABRT 6`, `SIGFPE 8`, `SIGSEGV 11`, `SIGTERM 15`), те же, что у libposix (`lib/libc/nomad/include/llvm-libc-macros/signal-macros.h`).

## 6. Сборка

Состав библиотеки описывает `lib/libc/contents.py`, шаги выполняет общий граф (`python3 scripts/build.py sdk`). Компилятор — clang 22.1.8 из zig 0.17.1, той же версии, что исходники.

- `contents.py` читает `iso-c.txt` и ищет исходник каждой функции: сначала overlay `lib/libc/nomad/src/<заголовок>/<имя>.cpp`, затем vendor `generic/`, `x86_64/`, плоский каталог;
- он же генерирует заголовки через hdrgen с фильтром `-e`. Заголовок, где ещё нет ни одной функции, объявляет ноль функций (сторожевое имя `__nomad_none__`, иначе hdrgen вывел бы всё);
- каждый объект — отдельный шаг графа с зависимостями от `-MD`; флаги — `-fstack-protector-strong`, `-ftrivial-auto-var-init=pattern`, `-ffunction-sections -fdata-sections`;
- результат в `out/common/libc/`: `include/`, `gaps.txt`; `libc.a` и `crt1.o` ложатся сразу в SDK.

Правки vendor-кода перечислены в `contrib/llvm-libc/NOMAD.md`. Их две:

- в `src/__support/threads/mutex.h` добавлена ветка `LIBC_TARGET_OS_IS_NOMAD` для своего `Mutex` (CAS, после 64 попыток — `TASK_YIELD`);
- `src/__support/OSUtil/io.h` подменён копией из overlay: overlay идёт первым в пути включения.

## 7. SDK

`python3 scripts/build.py sdk` собирает SDK в `out/common/sdk` (ниже — DIR). Этим каталогом пользуется сама сборка. Рядом, в `out/sdk`, ложится [набор целиком](../../tools/sdk/README.md): то же вместе с окнами рабочего стола, инструментами и примерами.

```
DIR/include/     заголовки libc, <nomad.h>, <nomad/ring.h>, <nomad/fsfile.h>, <nomad/proto/*.h>
DIR/lib/crt1.o   вход статической программы
DIR/lib/crt1-shared.o  ранний вход динамической программы
DIR/lib/libc.a
DIR/lib/libc.so  PIC, ISO C и зарезервированный ABI CRT
DIR/lib/libc.exports  список экспортов для линковки DSO
DIR/lib/libmalloc.a   (крейт lib/libmalloc/c, staticlib: C-символы libmalloc + обработчик паники)
```

`include/nomad/session.h` в SDK не входит: это C-транспорт libposix.

Компиляция и линковка программы:

```sh
zig clang --target=x86_64-unknown-none-elf -ffreestanding -nostdinc \
    -isystem DIR/include -isystem "$(zig env | sed -n 's/.*lib_dir = "\(.*\)".*/\1/p')/include" \
    -fPIE -O2 -fstack-protector-strong -c prog.c -o prog.o
zig ld.lld -static -pie --no-dynamic-linker -z max-page-size=4096 -z noexecstack \
    --gc-sections DIR/lib/crt1.o prog.o DIR/lib/libc.a DIR/lib/libmalloc.a -o prog
```

Получается static-PIE ELF, в котором из релокаций есть только `R_X86_64_RELATIVE` (их применяет загрузчик). Есть сегмент `PT_TLS` (`errno` хранится в TLS потока). Сборка разворачивает такой ELF в плоский образ так же, как образы на Rust.

### 7.1 Нативная динамическая линковка (2026-12-19)

```sh
out/common/sdk/bin/nomad-clang compile --pic -O2 prog.c -o prog.o
out/common/sdk/bin/nomad-clang link --libc-shared prog.o -o prog
readelf -d prog
```

Результат — ELF PIE с `DT_NEEDED: libc.so`, без `PT_INTERP` и без обязательной зависимости от `libposix`. Исполняемый файл содержит `crt1-shared.o`, один `libmalloc.a` и ранний загрузчик `libshared`; `libc.a` при этом не линкуется. После релокаций и установки TLS приватная точка `__nomad_libc_run` в `libc.so` принимает транш, запускает конструкторы программы, `main` и завершение с `atexit`. Защита стека и куча принадлежат раннему контуру, состояние stdio, `errno` и таблица завершения — libc.so. Арифметические builtins compiler-rt внутри DSO скрыты; необязательные слабые хуки адаптера POSIX остаются совместимыми со статической libc, но не требуют её загрузки.

Компонент `shared-crt-smoke` устанавливается по профилю `a` (и унаследованному `toolchain`) вместе с `/lib/libc.so`; манифест содержит пин библиотеки. Проверено в QEMU (4 CPU): конструктор, аргументы, malloc/free, форматирование, TLS `errno` стартового и нативных рабочих потоков, файловый ввод-вывод, `atexit`, выход 0. Маркеры: `SHARED-CRT-THREAD-TLS-OK`, `SHARED-CRT-SMOKE-OK`, `SHARED-CRT-ATEXIT-OK`, `SHARED-CRT-EXIT-OK`. Дополнительно `dyn-smoke` проверяет независимые инициализированные блоки DSO и повторный spawn/join (`DYN-THREAD-TLS-OK`).

TLS стартовых DSO поддерживается в нативных потоках: загрузчик сохраняет релокированный шаблон для каждого модуля, рантайм копирует его в индивидуальное отображение по тем же смещениям относительно TP. TLS поздних библиотек (2026-12-31, `lib/libshared/src/late_tls.rs`): блок появляется у потока при первом обращении через `__tls_get_addr`, список блоков лежит на странице TCB самого потока и освобождается вместе с ней; потоки `pthread_create` подключены к загрузчику наравне с нативными. Деструкторы переменных библиотеки (`__cxa_thread_atexit`) в чужих потоках не вызываются, `R_X86_64_TPOFF64` к собственному блоку поздней библиотеки отклоняется (нужна `-ftls-model=global-dynamic`). Отдельный динамический аллокатор не включён. Статическая сборка остаётся штатной для ранних серверов и ядра.

## 8. Проверка и пробелы

**Стенд.** `lib/libc/tests/c-smoke.c` проверяет:

- форматирование и `math`;
- кучу (в том числе большие блоки и `aligned_alloc`);
- сигналы и `setjmp`;
- `clock`, `timespec_getres`;
- файлы: запись в несколько страниц, `fseek`/`ftell`/`EOF`, дописывание, `wx`, `rename` с `.`, `remove`. Короткие записи отправляются через `FS_OP_WRITE_BUF`, где длина полезных данных передаётся в кадре.

В конце печатает `C-SMOKE-OK` или `C-SMOKE-FAIL`. Он входит в профиль `a`. `srv-init` выдаёт ему дверь FS. Общий прогон примеров описан в [LANG-PORT.md](LANG-PORT.md).

**Пробелы** (`out/common/libc/gaps.txt`, 147):

| Область | Чего нет |
|---|---|
| `math` | варианты с 80-битным `long double` (`atan2l` и др.) |
| `stdio` | `tmpfile`, `tmpnam`, `freopen`, `fgetpos`, `fsetpos`, `rewind` |
| `wchar` | широкий stdio (25 функций), `wcscoll`, `wcsxfrm`, `wcsftime` |
| `uchar` | все 6 |
| `wctype` | 17 |
| `fenv` | `fegetmode`, `fesetmode` |
| `inttypes` | `wcstoimax`, `wcstoumax` |
| `stdlib` | `mblen` |
| `time` | `timegm` (C23) |

**Дальше:**

- консоль для `stdin`, когда появится поток tty;
- асинхронные сигналы, если ядро научится их доставлять;
- `tmpfile` поверх `/tmp`;
- закрыть пробелы выше.
