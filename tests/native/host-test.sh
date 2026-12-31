#!/bin/sh
# Host build of the native C cores (libgfx, libpad, lwsyslogin, desklogin, nsh) and
# their tests, with the host compiler in strict ISO C23 and sanitizers.
#
#   tests/native/host-test.sh            build and run the tests
#   tests/native/host-test.sh demo DIR   also draw the screens into DIR/*.ppm
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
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
inc="-I$root/lib/libkeymap/include -I$root/lib/liblogon/src -I$root/lib/libconsole/src -I$root/lib/libconsole/include -I$root/lib/libnomad-c/include -I$root/lib/libgfx/include -I$root/lib/libpad/include -I$root/include"
src="$root/lib/libgfx/src/gfx.c $root/lib/libgfx/src/font8x16.c $root/lib/libpad/src/pad.c $root/lib/libpad/src/wire.c $root/lib/libpad/src/draw.c $root/lib/liblogon/src/form.c $root/lib/liblogon/src/clock.c $root/sbin/lwsyslogin/src/login.c $root/sbin/desklogin/src/ask.c $root/sbin/desklogin/src/view.c $root/sbin/desklogin/src/font.c $root/lib/libconsole/src/panel.c $root/lib/libconsole/src/keymap.c $root/lib/libkeymap/src/keymap.c $root/lib/libkeymap/src/layouts.c $root/lib/libconsole/src/term.c $root/bin/nsh/src/nsh.c"

# shellcheck disable=SC2086
$CC $flags $inc $src "$here/test_native.c" -o "$out/test_native"
"$out/test_native"

# libnomad-c's connections, over a model of the kernel (fake).
# shellcheck disable=SC2086
$CC $flags -I"$here/fake" $inc -I"$root/lib/libnomad-c/include" "$root/lib/libnomad-c/src/stream.c" \
    "$here/test_stream.c" -o "$out/test_stream"
"$out/test_stream"

# Its network client, over a model of srv-net.
# shellcheck disable=SC2086
$CC $flags -I"$here/fake" $inc "$root/lib/libnomad-c/src/net.c" "$root/lib/libnomad-c/src/netconf.c" \
    "$here/test_net.c" -o "$out/test_net"
"$out/test_net"

# Sound of any rate as 48 kHz.
# shellcheck disable=SC2086
$CC $flags $inc "$root/lib/libnomad-c/src/rate.c" "$here/test_rate.c" -lm -o "$out/test_rate"
"$out/test_rate"

# libinstall's engine, over a model of the file server.
# shellcheck disable=SC2086
$CC $flags -I"$root/lib/libinstall/include" $inc "$root/lib/libinstall/src/install.c" "$root/lib/libinstall/src/places.c" \
    "$here/test_install.c" -o "$out/test_install"
"$out/test_install"

if [ "${1:-}" = demo ]; then
    # shellcheck disable=SC2086
    $CC $flags $inc $src "$here/demo.c" -o "$out/demo"
    "$out/demo" "${2:-.}"
fi
