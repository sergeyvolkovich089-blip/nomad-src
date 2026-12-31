#!/bin/sh
# libuserspace_c_test.sh — самотест C-зеркала nomad.h в двух режимах:
#   1) freestanding -c -DNOMAD_HEADER_CHECK — синтаксис/типы/раскладка
#      зеркала + сигнатуры всех обёрток (без хоста);
#   2) нативный прогон — чистые хелперы (BDF/devid, ResDesc-декодеры,
#      коды ошибок, хендлы, символы квот). Сисколл-стабы НЕ вызываются.
#
# Компилятор: gcc (или $CC). Zig cc отсутствует — freestanding-режим
# хватает и gcc (-ffreestanding -nostdlib): заголовку нужен только
# stdint/stdbool/stddef.
set -eu

DIR="$(cd "$(dirname "$0")/.." && pwd)"
INC="$DIR/userspace/libuserspace/include"
TEST="$DIR/userspace/libuserspace/tests/nomad_h_test.c"
CC="${CC:-cc}"

echo "== nomad.h: freestanding -DNOMAD_HEADER_CHECK =="
"$CC" -std=c11 -ffreestanding -nostdlib -Wall -Wextra -Werror \
    -DNOMAD_HEADER_CHECK -I"$INC" -c "$TEST" -o /tmp/nomad_hdr.o

echo "== nomad.h: hosted прогон =="
"$CC" -std=c11 -Wall -Wextra -Werror -I"$INC" "$TEST" -o /tmp/nomad_h_test
/tmp/nomad_h_test

echo "nomad.h: ok"
