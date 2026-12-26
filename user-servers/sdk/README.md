# Nomad SDK

Всё, что нужно, чтобы собрать программу для Nomad на другой машине (x86_64).

| Где | Что |
| --- | --- |
| `include`, `lib` | libc (ISO C23), `libmalloc`, `libc++` и `libposix`; `libnomad.a` — двери системы, файлы, запуск программ; `libpad.a` — текст и таблицы в окне оболочки; `libconsole.a` — сама консоль для `nsh` |
| `posix/include`, `lib/pkgconfig`, `nomad-posix.cross` | мир POSIX и Wayland, файл кросс-сборки Meson |
| `include/giraffa`, `lib/giraffa`, `lib/cmake/Giraffa` | окна GiraffaDesktop: пакет CMake `Giraffa` |
| `bin` | компиляторы и `nomad-bundle`, который пишет манифест программы |
| `rust`, `share/rust` | готовая `std` Rust для Nomad; крейты `nomad-pad` (окно оболочки) и `ring` (порт для TLS) |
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
```

`sh $SDK/share/examples/build.sh КАТАЛОГ` собирает их все.

## Куда попадает вывод

У нативной программы `stdout` и `stderr` (в C++ `std::cout` и `std::cerr`) — это системный журнал: в окне `nsh` их текста не видно. В окно пишет `libpad`, как в примере `c/hello.c`. Программе POSIX, собранной `nomad-cc`, нужен терминал: `!list /system` открывает его в том же окне. Он закрывается вместе с программой, а при ненулевом коде возврата ждёт клавиши. `fork` в программе с терминалом пока отвечает `ENOSYS`.

## Rust

`nomad-cargo` — это `cargo` с целью `x86_64-unknown-nomad` и готовой `std` из SDK. Библиотека подходит только к одной версии компилятора, другую `nomad-cargo` отклонит. Поставить нужную: `rustup toolchain install 1.100.0`, затем `nomad-cargo +1.100.0 build`.

- В профилях программы нужен `panic = "abort"`.
- `println!` пишет в системный журнал. В окно оболочки пишет крейт `nomad-pad`: `nomad-pad = { path = "$SDK/share/rust/nomad-pad" }`.
- `std::net` работает по IPv4, программе нужен сервис `net` в манифесте. Половинное закрытие (`shutdown(Write)`), `peek` и часть настроек сокета отвечают `Unsupported`.
- Крейтам поверх `ring` (например, `rustls`) нужны порт из SDK и источник случайных чисел. Порт подключает `[patch.crates-io] ring = { path = "$SDK/share/rust/ring" }`, источник — `getrandom` 0.2 с признаком `custom`, см. `share/rust/ring/NOMAD-PATCHES.md`.
- Вызовы самой системы — в `std::os::nomad::rt`, под `#![feature(nomad_ext, rustc_private)]`. Этот интерфейс ещё меняется.
- Код C внутри крейтов (`cc`) собирает `nomad-rust-cc`, ему доступны только заголовки libc и функции `mem*`.

## Манифест

`srv-exec` запускает программу только с манифестом. В нём сервисы, которые она получит, и хеши её библиотек:

```sh
$SDK/bin/nomad-bundle manifest hello.mf hello --grant fs
```

Программе с окном нужен сервис `wayland`. Место манифеста — форк программы `nomad.manifest`. Файл `<программа>.mf` рядом с ней — старый способ, он тоже работает. Как поставить программу в образ, описано в `user-servers/ports/README.md` дерева Nomad.
