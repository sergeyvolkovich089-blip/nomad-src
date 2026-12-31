# Nomad SDK

Всё, что нужно, чтобы собрать программу для Nomad на другой машине (x86_64).

| Где | Что |
| --- | --- |
| `include`, `lib` | libc (ISO C23), `libmalloc`, `libc++` и `libposix`; `libnomad.a` — двери системы, файлы, сеть, запуск программ; `libpad.a` — текст и таблицы в окне оболочки; `libconsole.a` — сама консоль для `nsh` |
| `posix/include`, `lib/pkgconfig`, `nomad-posix.cross` | мир POSIX и Wayland, файл кросс-сборки Meson |
| `include/foundation` | Foundation — основа для программ на C++20: значения и JSON, объекты со свойствами, файлы, настройки, HTTP, DataTypes |
| `include/giraffa`, `lib/giraffa`, `lib/cmake/Giraffa` | окна GiraffaDesktop; Foundation и окна вместе — пакет CMake `Giraffa` |
| `bin` | компиляторы и `nomad-bundle`, который пишет манифест программы |
| `rust`, `share/rust` | готовая `std` Rust для Nomad; крейты `nomad-pad` (окно оболочки), `ring` (порт для TLS), `libloading` и `nomad-dl` (загрузка библиотек) |
| `share/cmake/nomad.cmake` | файл инструментов CMake |
| `share/nomad/zig` | модуль для Zig |
| `share/examples` | примеры |

Компилятор — Clang из Zig. Нужна версия из `share/zig-version`: в `PATH` или в переменной `ZIG`. Обёртки написаны на Python 3. Для примера с окном нужны ещё CMake 3.28 или новее и Ninja, для Rust — `rustc` и `cargo` той версии, что в `share/rust-version`.

## Примеры

```sh
SDK=/путь/к/sdk
cd $SDK/share/examples

# Нативная программа на C
$SDK/bin/nomad-clang compile -std=c23 -O2 c/hello.c -o /tmp/hello.o
$SDK/bin/nomad-clang link /tmp/hello.o $SDK/lib/libpad.a $SDK/lib/libnomad.a -o /tmp/hello

# C++20
$SDK/bin/nomad-clang compile --cxx -O2 cxx/hello.cxx -o /tmp/hello-cxx.o
$SDK/bin/nomad-clang link --cxx /tmp/hello-cxx.o -o /tmp/hello-cxx

# POSIX
$SDK/bin/nomad-cc -O2 posix/list.c -o /tmp/list

# Rust: std с файлами, потоками, процессами и сетью
$SDK/bin/nomad-cargo build --release --manifest-path rust/Cargo.toml

# Окно на рабочем столе
cmake -S window -B /tmp/window -G Ninja -DCMAKE_TOOLCHAIN_FILE=$SDK/share/cmake/nomad.cmake
cmake --build /tmp/window

# Foundation: файлы, форматы и сеть в программе для оболочки
cmake -S foundation -B /tmp/foundation -G Ninja -DCMAKE_TOOLCHAIN_FILE=$SDK/share/cmake/nomad.cmake
cmake --build /tmp/foundation
```

`sh $SDK/share/examples/build.sh КАТАЛОГ` собирает их все.

## Куда попадает вывод

`stdout` и `stderr` программы, запущенной из `nsh`, видны в её окне, на каком бы языке она ни была написана. Открывает окно среда выполнения (`nomad-rt`) при первом выводе. Текст показывается целыми строками, строка без конца — при выходе программы.

- `libpad` и `nomad-pad` нужны для таблиц, стилей и скрытого ввода. Обычный `printf` рядом с ними попадает в то же окно.
- Программа, запущенная из другой программы без перенаправления, печатает в окно той, что её запустила. Если та вышла раньше, остаток идёт в журнал.
- Файл, который программа POSIX дала вместо `stdin`, `stdout` или `stderr` (`posix_spawn_file_actions_*`), получает и нативная программа, если в её манифесте есть `fs`.
- Чтение `stdin` спрашивает у пользователя строку (до 255 байт); вопрос — незаконченная строка вывода. Escape — конец ввода. Пустой `stdin` у программы, которую запустила другая программа, у первой программы конвейера и у программы на C, пока открыт `libpad`: она спрашивает через `pad_console_ask`.
- Без окна (серверы, программы из плана загрузки) вывод идёт в системный журнал. Туда же пишут сообщение проваленного `assert` и нативная программа, запущенная через `!`.

Программе POSIX, которая сама управляет экраном, нужен терминал: `!list /system` открывает его в том же окне. Он закрывается вместе с программой, а при ненулевом коде возврата ждёт клавиши. `fork` в программе с терминалом пока отвечает `ENOSYS`.

## Foundation

Библиотека играет ту же роль, что Foundation у Apple: берёт на себя всё, что нужно программе, кроме окон. Подключается так: `find_package(Giraffa)`, `Giraffa::foundation`, `#include <foundation/foundation.hxx>`. Она не зависит от рабочего стола и работает в программах для оболочки.

| Заголовок | Что в нём |
| --- | --- |
| `value`, `json` | `Value`, `Dict`, `Array`, `Data`; чтение и запись JSON |
| `object`, `archive` | классы, свойства которых видны по именам: чтение и запись по пути `a.b.c`, наблюдение за изменениями, сохранение объектов вместе со связями |
| `datatypes` | файл любого известного системе формата открывается как объект: `TextObject`, `PictureObject`, `SoundObject`, `RecordObject` |
| `result` | `Result<T>`: значение или `Error`. Исключений библиотека не бросает |
| `files`, `preferences`, `bundle` | файлы и папки пользователя, настройки программы (их же показывает приложение «Настройки»), ресурсы и переводы |
| `run_loop`, `notifications` | цикл событий, таймеры, работа в других потоках, известия внутри программы |
| `net`, `http`, `url` | TCP, HTTP/1.1, загрузка файлов. HTTPS пока нет: такой адрес вернёт `Unsupported` |
| `date`, `locale` | даты, числа и размеры на языке пользователя |
| `process`, `log` | запуск программ, журнал |

Для сети программе нужен сервис `net`, для файлов — `fs`. Подробнее — `giraffa/toolkit/foundation/README.md` в дереве Nomad.

## Rust

`nomad-cargo` — это `cargo` с целью `x86_64-unknown-nomad` и готовой `std` из SDK. Библиотека подходит только к одной версии компилятора, другую `nomad-cargo` отклонит. Поставить нужную: `rustup toolchain install 1.100.0`, затем `nomad-cargo +1.100.0 build`.

- В профилях программы нужен `panic = "abort"`.
- Таблицы, стили и вопросы в окне оболочки — крейт `nomad-pad`: `nomad-pad = { path = "$SDK/share/rust/nomad-pad" }`.
- `std::net` работает по IPv4, программе нужен сервис `net` в манифесте. Половинное закрытие (`shutdown(Write)`), `peek` и часть настроек сокета отвечают `Unsupported`.
- Крейтам поверх `ring` (например, `rustls`) нужны порт из SDK и источник случайных чисел. Порт подключает `[patch.crates-io] ring = { path = "$SDK/share/rust/ring" }`, источник — `getrandom` 0.2 с признаком `custom`, см. `share/rust/ring/NOMAD-PATCHES.md`.
- Библиотеки `.so` на Rust (`crate-type = ["cdylib"]`) собираются как обычно. Загружает их `libloading` 0.9 из SDK: `[patch.crates-io] libloading = { path = "$SDK/share/rust/libloading" }`. Каталоги, из которых программе можно загружать, перечисляет её манифест: `nomad-bundle manifest … --plugin-dir /apps/имя/plugins`. Программу и библиотеку собирают одной версией SDK и компилятора, иначе загрузчик откажет. Библиотека на C, которой нужна libc, в программу на Rust не загрузится. `close` код не выгружает.
- Вызовы самой системы — в `std::os::nomad::rt`, под `#![feature(nomad_ext, rustc_private)]`. Этот интерфейс ещё меняется.
- Код C внутри крейтов (`cc`) собирает `nomad-rust-cc`, ему доступны только заголовки libc и функции `mem*`.

## Манифест

`srv-exec` запускает программу только с манифестом. В нём сервисы, которые она получит, и хеши её библиотек:

```sh
$SDK/bin/nomad-bundle manifest hello.mf hello --grant fs
```

Программе с окном нужен сервис `wayland`. Место манифеста — форк программы `nomad.manifest`. Файл `<программа>.mf` рядом с ней — старый способ, он тоже работает. Как поставить программу в образ, описано в `ports/README.md` дерева Nomad.
