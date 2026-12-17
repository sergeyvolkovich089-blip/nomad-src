#!/bin/sh
# Host tests of srv-acpi: uACPI (third_party/uacpi) over src/host.c on a
# fake machine. `target` as the argument also compiles the target sources
# with the Nomad C SDK.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
uacpi="$root/../third_party/uacpi"
dtb="$root/../third_party/libdtb"
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
CC=${CC:-cc}
strict="-std=c23 -Wall -Wextra -Werror -Wshadow -Wvla"
san="-g -O1 -fsanitize=address,undefined"
echo 'int main(void){return 0;}' > "$out/probe.c"
# shellcheck disable=SC2086
if ! $CC $san "$out/probe.c" -o "$out/probe" 2>/dev/null; then
    if clang $san "$out/probe.c" -o "$out/probe" 2>/dev/null; then
        CC=clang
    else
        san="-g -O1"
        echo "host-test: no sanitizer runtimes" >&2
    fi
fi
# uACPI is foreign code: its own warnings and packed accesses are not ours.
for f in "$uacpi"/source/*.c "$dtb"/src/*.c; do
    # shellcheck disable=SC2086
    $CC -std=c11 $san -fno-sanitize=alignment -w -I"$uacpi/include" -I"$dtb/include" -c "$f" -o "$out/$(basename "$f").o"
done
# shellcheck disable=SC2086
$CC $strict $san -fno-sanitize=alignment -I"$here/include" -isystem "$uacpi/include" \
    -isystem "$dtb/include" "$here/src/host.c" "$here/src/discover.c" "$here/src/fdt.c" "$here/src/gpu.c" \
    "$here/tests/test_acpi.c" "$out"/*.c.o -o "$out/test_acpi"
"$out/test_acpi" "$dtb/dtbfiles/qemu-a64virt.dtb"

if [ "${1:-}" = target ]; then
    sdk=${NOMAD_SDK:-"$root/../out/common/sdk"}
    export NOMAD_SDK="$sdk" ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-"$root/../out/common/zig-cache"}"
    for f in "$here"/src/*.c "$uacpi"/source/*.c "$dtb"/src/*.c; do
        case $f in "$here"/*) warn="-Wall -Wextra -Werror" ;; *) warn="-w" ;; esac
        # shellcheck disable=SC2086
        "$sdk/bin/nomad-clang" compile -std=c23 -O2 $warn -I"$here/include" -I"$uacpi/include" -I"$root/../third_party/libdtb/include" \
            -I"$root/native/libnomad-c/include" -I"$root/include" "$f" -o "$out/target.o"
    done
    echo "srv-acpi target compile: ok"
fi
