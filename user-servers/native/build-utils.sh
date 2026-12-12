#!/bin/sh
# Build standalone C23 utilities with the Nomad C SDK.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname -- "$here")
sdk=${NOMAD_SDK:-"$root/target/sdk"}
out=${1:-"$root/target/native/bin"}
mkdir -p -- "$out"
work=$(mktemp -d -- "$out/.build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

driver="$sdk/bin/nomad-clang"
if [ ! -x "$driver" ]; then
    printf '%s\n' "Nomad C SDK missing at $sdk. Run python3 user-servers/libc/build.py --sdk $sdk" >&2
    exit 1
fi
export NOMAD_SDK="$sdk"
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-"$root/target/zig-cache"}"

compile() {
    "$driver" compile -std=c23 -O2 -Wall -Wextra -Werror -Wvla -ffunction-sections -fdata-sections \
        -I"$here/libgfx/include" -I"$here/libpad/include" -I"$here/libnomad-c/include" -I"$root/include" "$@"
}

compile "$here/libgfx/src/gfx.c" -o "$work/gfx.o"
compile "$here/libpad/src/pad.c" -o "$work/pad.o"
compile "$here/libpad/src/wire.c" -o "$work/wire.o"
compile "$here/libpad/src/console.c" -o "$work/console.o"
compile "$here/libnomad-c/src/nm.c" -o "$work/nm.o"
compile "$here/utils/files.c" -o "$work/files.o"
compile "$here/utils/sha256.c" -o "$work/sha256.o"
compile "$here/utils/system.c" -o "$work/system.o"
compile "$here/utils/network.c" -o "$work/network.o"
compile "$here/utils/proc.c" -o "$work/proc.o"
compile "$here/utils/usr.c" -o "$work/usr.o"
compile "$here/utils/disk.c" -o "$work/disk.o"
compile "$here/utils/dev.c" -o "$work/dev.o"

commands="ld catf cpf crd dlf mvf chn lvolfs date shut load tasks pst usr chpass salvol invol devtree part df uptime free logread stat head tail grep wc hexdump netstat find du resolve tcpcheck sha256sum"
for cmd in $commands; do
    entry=$cmd
    case $cmd in
        date | free | stat) entry=nomad_$cmd ;;
    esac
    compile -DNOMAD_UTILITY="$entry" "$here/utils/main.c" -o "$work/main.o"
    "$driver" link "$work/main.o" "$work/files.o" "$work/sha256.o" "$work/system.o" "$work/network.o" "$work/proc.o" "$work/usr.o" "$work/disk.o" "$work/dev.o" "$work/nm.o" "$work/pad.o" "$work/wire.o" "$work/console.o" "$work/gfx.o" \
        -o "$work/$cmd"
    case $cmd in
        shut) ;; # srv-exec's manifest supports fs, net and timer; power is a platform grant.
        usr | chpass) printf '<app name="%s"><grant service="auth"/></app>\n' "$cmd" > "$work/$cmd.xml" ;;
        devtree) printf '<app name="%s"><grant service="devices"/></app>\n' "$cmd" > "$work/$cmd.xml" ;;
        salvol | invol | part) printf '<app name="%s"><grant service="media"/></app>\n' "$cmd" > "$work/$cmd.xml" ;;
        netstat | resolve | tcpcheck) printf '<app name="%s"><grant service="net"/></app>\n' "$cmd" > "$work/$cmd.xml" ;;
        date | load | tasks | pst | uptime | free) printf '<app name="%s"></app>\n' "$cmd" > "$work/$cmd.xml" ;;
        *) printf '<app name="%s"><grant service="fs"/></app>\n' "$cmd" > "$work/$cmd.xml" ;;
    esac
done

for cmd in $commands; do
    mv -f -- "$work/$cmd" "$out/$cmd"
    if [ -f "$work/$cmd.xml" ]; then
        mv -f -- "$work/$cmd.xml" "$out/$cmd.xml"
    fi
    printf '%s\n' "$out/$cmd"
done
