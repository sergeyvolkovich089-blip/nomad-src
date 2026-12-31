#!/bin/sh
# Host build of the native C cores (libgfx, libpad, lwsyslogin, desklogin, nsh) and
# their tests, with the host compiler in strict ISO C23 and sanitizers.
#
#   native/host-test.sh            build and run the tests
#   native/host-test.sh demo DIR   also draw the screens into DIR/*.ppm
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${TMPDIR:-/tmp}/nomad-native-host
mkdir -p "$out"
CC=${CC:-cc}
flags="-std=c23 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wvla -g -O1 -fno-omit-frame-pointer"
# ASan + UBSan when the host has their runtimes; else UBSan as traps.
echo 'int main(void){return 0;}' > "$out/probe.c"
if $CC -fsanitize=address,undefined "$out/probe.c" -o "$out/probe" 2>/dev/null; then
    flags="$flags -fsanitize=address,undefined"
else
    flags="$flags -fsanitize=undefined -fsanitize-undefined-trap-on-error"
    echo "host-test: no ASan runtime; UBSan in trap mode" >&2
fi
inc="-I$here/libkeymap/include -I$here/liblogon/src -I$here/libconsole/src -I$here/libconsole/include -I$here/libnomad-c/include -I$here/libgfx/include -I$here/libpad/include -I$here/../include"
src="$here/libgfx/src/gfx.c $here/libgfx/src/font8x16.c $here/libpad/src/pad.c $here/libpad/src/wire.c $here/libpad/src/draw.c $here/liblogon/src/form.c $here/liblogon/src/clock.c $here/lwsyslogin/src/login.c $here/desklogin/src/ask.c $here/desklogin/src/view.c $here/desklogin/src/font.c $here/libconsole/src/panel.c $here/libconsole/src/keymap.c $here/libkeymap/src/keymap.c $here/libkeymap/src/layouts.c $here/libconsole/src/term.c $here/nsh/src/nsh.c"

# shellcheck disable=SC2086
$CC $flags $inc $src "$here/tests/test_native.c" -o "$out/test_native"
"$out/test_native"

# libnomad-c's connections, over a model of the kernel (tests/fake).
# shellcheck disable=SC2086
$CC $flags -I"$here/tests/fake" $inc -I"$here/libnomad-c/include" "$here/libnomad-c/src/stream.c" \
    "$here/tests/test_stream.c" -o "$out/test_stream"
"$out/test_stream"

# Its network client, over a model of srv-net.
# shellcheck disable=SC2086
$CC $flags -I"$here/tests/fake" $inc "$here/libnomad-c/src/net.c" "$here/libnomad-c/src/netconf.c" \
    "$here/tests/test_net.c" -o "$out/test_net"
"$out/test_net"

# Sound of any rate as 48 kHz.
# shellcheck disable=SC2086
$CC $flags $inc "$here/libnomad-c/src/rate.c" "$here/tests/test_rate.c" -lm -o "$out/test_rate"
"$out/test_rate"

# libinstall's engine, over a model of the file server.
# shellcheck disable=SC2086
$CC $flags -I"$here/libinstall/include" $inc "$here/libinstall/src/install.c" "$here/libinstall/src/places.c" \
    "$here/tests/test_install.c" -o "$out/test_install"
"$out/test_install"

if [ "${1:-}" = demo ]; then
    # shellcheck disable=SC2086
    $CC $flags $inc $src "$here/tests/demo.c" -o "$out/demo"
    "$out/demo" "${2:-.}"
fi
