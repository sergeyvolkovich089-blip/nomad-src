# Nomad SDK

Всё, что нужно, чтобы собрать программу для Nomad на другой машине (x86_64).

| Где | Что |
| --- | --- |
| `include`, `lib` | libc (ISO C23), `libmalloc`, `libc++` и `libposix`; `libnomad.a` — двери системы, файлы, запуск программ; `libpad.a` — текст и таблицы в окне оболочки; `libconsole.a` — сама консоль для `nsh` |
| `posix/include`, `lib/pkgconfig`, `nomad-posix.cross` | мир POSIX и Wayland, файл кросс-сборки Meson |
| `include/giraffa`, `lib/giraffa`, `lib/cmake/Giraffa` | окна GiraffaDesktop: пакет CMake `Giraffa` |
| `bin` | компиляторы и `nomad-bundle`, который пишет манифест программы |
| `share/cmake/nomad.cmake` | файл инструментов CMake |
| `share/nomad/zig` | модуль для Zig |
| `share/examples` | примеры |

Компилятор — Clang из Zig. Нужна версия из `share/zig-version`: в `PATH` или в переменной `ZIG`. Обёртки написаны на Python 3. Для примера с окном нужны ещё CMake 3.28 или новее и Ninja.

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

# Окно на рабочем столе
cmake -S window -B /tmp/window -G Ninja -DCMAKE_TOOLCHAIN_FILE=$SDK/share/cmake/nomad.cmake
cmake --build /tmp/window
```

`sh $SDK/share/examples/build.sh КАТАЛОГ` собирает их все.

## Куда попадает вывод

У нативной программы `stdout` и `stderr` (в C++ `std::cout` и `std::cerr`) — это системный журнал: в окне `nsh` их текста не видно. В окно пишет `libpad`, как в примере `c/hello.c`. Программе POSIX, собранной `nomad-cc`, нужен терминал: `!list /system` открывает его в том же окне. Он закрывается вместе с программой, а при ненулевом коде возврата ждёт клавиши. `fork` в программе с терминалом пока отвечает `ENOSYS`.

## Манифест

`srv-exec` запускает программу только с манифестом. В нём сервисы, которые она получит, и хеши её библиотек:

```sh
$SDK/bin/nomad-bundle manifest hello.mf hello --grant fs
```

Программе с окном нужен сервис `wayland`. Место манифеста — форк программы `nomad.manifest`. Файл `<программа>.mf` рядом с ней — старый способ, он тоже работает. Как поставить программу в образ, описано в `user-servers/ports/README.md` дерева Nomad.
