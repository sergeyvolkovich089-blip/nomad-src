#!/usr/bin/env bash
# Builds GiraffaDesktop for this machine and runs its tests.
#
#   tools/ci.sh          fast: incremental build in out/giraffa-host + ctest
#   tools/ci.sh --full   fast + ASan/UBSan build in out/giraffa-asan + ctest
#
# The third-party sources are the ones the Nomad build has downloaded: the
# port is prepared first if they are not there yet.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(cd "$ROOT/.." && pwd)/out"
EXTERN="$OUT/common/ports/giraffa/work/extern"
JOBS="$(nproc 2>/dev/null || echo 4)"
FULL=0

for arg in "$@"; do
  case "$arg" in
    --full) FULL=1 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "ci.sh: unknown argument: $arg" >&2; exit 2 ;;
  esac
done

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

run_suite() { # <build-dir> [extra cmake args...]
  local dir="$1"; shift
  if [[ ! -f "$dir/CMakeCache.txt" ]]; then
    step "Configure $dir"
    cmake -S "$ROOT" -B "$dir" -G Ninja -DGIRAFFA_EXTERN_DIR="$EXTERN" -DGIRAFFA_BUILD_TESTS=ON "$@" >/dev/null
  fi
  step "Build $dir"
  cmake --build "$dir" -j"$JOBS"
  step "Test $dir"
  ctest --test-dir "$dir" --output-on-failure -j"$JOBS"
}

# Not there yet, or the recipe or a patch of it is newer.
PREPARED="$OUT/common/ports/giraffa/prepared.stamp"
if [[ ! -f "$PREPARED" || -n "$(find "$ROOT/../ports/giraffa" -type f -newer "$PREPARED")" ]]; then
  step "Prepare the port"
  python3 "$ROOT/../scripts/build.py" port giraffa
fi

run_suite "$OUT/giraffa-host"

if [[ "$FULL" == 1 ]]; then
  # Fail early with a hint instead of hundreds of linker errors.
  probe="$(mktemp -d)"
  echo 'int main(){return 0;}' > "$probe/t.cc"
  if ! "${CXX:-c++}" -fsanitize=address,undefined "$probe/t.cc" -o "$probe/t" 2>/dev/null; then
    rm -rf "$probe"
    echo "ci.sh: sanitizer runtime not found (ASan/UBSan)." >&2
    echo "       Fedora: sudo dnf install libasan libubsan" >&2
    exit 1
  fi
  rm -rf "$probe"
  export ASAN_OPTIONS="detect_leaks=1:abort_on_error=1"
  export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
  run_suite "$OUT/giraffa-asan" -DCMAKE_BUILD_TYPE=Debug -DGIRAFFA_SANITIZE=ON
fi

step "CI passed"
