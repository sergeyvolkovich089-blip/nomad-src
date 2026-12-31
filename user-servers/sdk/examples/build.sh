#!/bin/sh
# Builds every example into a directory: sh build.sh DIR
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
sdk=$(CDPATH='' cd -- "$here/../.." && pwd)
mkdir -p "${1:?usage: build.sh DIR}"
out=$(CDPATH='' cd -- "$1" && pwd)
clang=$sdk/bin/nomad-clang

"$clang" compile -std=c23 -O2 -Wall -Wextra "$here/c/hello.c" -o "$out/hello.o"
"$clang" link "$out/hello.o" "$sdk/lib/libpad.a" "$sdk/lib/libnomad.a" -o "$out/hello"
"$clang" compile --cxx -O2 -Wall -Wextra "$here/cxx/hello.cxx" -o "$out/hello-cxx.o"
"$clang" link --cxx "$out/hello-cxx.o" -o "$out/hello-cxx"
"$sdk/bin/nomad-cc" -O2 -Wall -Wextra "$here/posix/list.c" -o "$out/list"
CARGO_TARGET_DIR=$out/rust "$sdk/bin/nomad-cargo" build --release --offline --manifest-path "$here/rust/Cargo.toml"
cp "$out/rust/x86_64-unknown-nomad/release/hello-rust" "$out/hello-rust"
if [ -d "$sdk/lib/cmake/Giraffa" ]; then
    for example in window foundation; do
        cmake -S "$here/$example" -B "$out/$example" -G Ninja -DCMAKE_BUILD_TYPE=Release \
            -DCMAKE_TOOLCHAIN_FILE="$sdk/share/cmake/nomad.cmake"
        cmake --build "$out/$example"
    done
    "$sdk/bin/nomad-bundle" manifest "$out/hello-window.mf" hello_window --grant wayland
    "$sdk/bin/nomad-bundle" manifest "$out/describe.mf" describe --grant fs --grant net
fi
"$sdk/bin/nomad-bundle" manifest "$out/hello.mf" hello --grant fs
"$sdk/bin/nomad-bundle" manifest "$out/hello-rust.mf" hello-rust --grant fs --grant net
