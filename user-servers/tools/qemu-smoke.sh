#!/bin/sh
# qemu-smoke — the stand (BRIEF-5 §4, deep-wired by BRIEF-6): two
# guests over a QEMU socket cable.
#
#   Guest A (the client side): init, srv-timer, srv-serial, drv-net,
#   devreg, srv-net [the NIC claim through the Dev registry's door],
#   srv-auth [auth.source=authr], smoke-auth — the LOGON's verdict
#   marker rides COM1 (`-serial stdio`): AUTH-SMOKE-OK /
#   AUTH-SMOKE-FAIL.
#
#   Guest B (the AUTHR reference side): init, srv-timer, srv-serial,
#   drv-net, devreg, srv-net, authrem on 8899.
#
# Usage:
#   tools/qemu-smoke.sh <kernel-image> [qemu-binary]
#
# The kernel image is the argument (the kernel's build is outside the
# brief); the guests' init images are the `build-bundle` step's own
# output (`cargo run -p build-bundle -- both` — this script runs it).
#
# The honest statuses (BRIEF-6's own words):
#   * the kernel seeds no pool cap into module 0 (PORT.md gap №5) —
#     init logs `no pool seed` and the stand reports
#     "stand ready, waiting for kernel pool seed" — a STATUS, not a
#     failure;
#   * the deep wiring is CLOSED by BRIEF-6: drv-net parses its birthright
#     tranche directly (the whole ECAM span grant, the driver's own
#     function-slot math — srv-serial's discipline) and srv-net claims
#     the NIC through the stand's Dev registry (devreg: the
#     CLAIM_CLASS(net) plane over the raised driver's door);
#   * the first target run will also answer the reply-train's copy
#     semantics (the ipc mirror's doc demands MINT on a REF source
#     for a copy; the conveyed door refs carry WRITE|TRANSFER — the
#     same path every server's cap-bearing reply rides, and the
#     stand's run settles it for the whole port) — a verification
#     item, stated in the iteration's report.
#
# The IRQ circuit the stand must eventually pass (virtio-net MSI-X +
# the demux worker, §4 №8) rides the same honesty: whatever boots far
# enough, the serial log is the record.

set -u

KERNEL=${1:-}
QEMU=${2:-qemu-system-x86_64}
# The 2026-12-06 fix: the workspace root is the user-servers tree
# (this script lives in user-servers/tools/ — `../..` landed one
# level TOO HIGH, on nomad/, where no Cargo.toml speaks, so every
# `cargo run -p build-bundle` refused and the stand never raised).
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/download"
mkdir -p "$OUT"

if [ -z "$KERNEL" ] || [ ! -f "$KERNEL" ]; then
    echo "qemu-smoke: no kernel image (usage: tools/qemu-smoke.sh <kernel-image> [qemu-binary])"
    echo "qemu-smoke: the kernel's build is outside the brief (BRIEF-5 §4)"
    exit 2
fi

if ! command -v "$QEMU" >/dev/null 2>&1; then
    echo "qemu-smoke: $QEMU not found"
    exit 2
fi

# 1. The bundles (guest A and guest B: the boot binaries, the facts
#    pages, the init images with the guest features).
echo "qemu-smoke: building the bundles (guest A + B)..."
if ! (cd "$ROOT" && cargo run -p build-bundle -- both >/dev/null 2>&1); then
    echo "qemu-smoke: build-bundle refused (see cargo's own words)"
    exit 1
fi
INIT_A="$ROOT/target/x86_64-unknown-none/debug/srv-init"

# Guest A's init carries the guest-a images; guest B's the guest-b
# ones — the bundle step rebuilds init per guest, so the stand runs
# guest B's bundle first (its image is the last built), then guest
# A's. The order below builds B, runs B, builds A, runs A.
if ! (cd "$ROOT" && cargo run -p build-bundle -- b >/dev/null 2>&1); then
    echo "qemu-smoke: build-bundle (guest B) refused"
    exit 1
fi
INIT_B="$ROOT/target/x86_64-unknown-none/debug/srv-init"
cp "$INIT_B" "$OUT/qemu-stand-guest-b-init"

# 2. Guest B first (the AUTHR reference side on 10.0.0.2:8899): the
#    socket cable's listening end. The serial rides a log file (the
#    marker is guest A's own word).
echo "qemu-smoke: guest B up (authrem on 8899, serial -> $OUT/qemu-stand-guest-b.log)"
"$QEMU" -m 64M -display none \
    -kernel "$KERNEL" -initrd "$INIT_B" \
    -netdev socket,id=net0,listen=127.0.0.1:44445 \
    -device virtio-net-pci,bus=pci.0,addr=0x3,netdev=net0 \
    -serial file:"$OUT/qemu-stand-guest-b.log" \
    -monitor none &
GUEST_B_PID=$!

# 3. Guest A (the client side on 10.0.0.1): the socket cable's
#    connecting end; the verdict marker rides stdio.
sleep 1
if ! (cd "$ROOT" && cargo run -p build-bundle -- a >/dev/null 2>&1); then
    echo "qemu-smoke: build-bundle (guest A) refused"
    kill $GUEST_B_PID 2>/dev/null
    exit 1
fi
INIT_A="$ROOT/target/x86_64-unknown-none/debug/srv-init"
cp "$INIT_A" "$OUT/qemu-stand-guest-a-init"

echo "qemu-smoke: guest A up (smoke-auth, serial -> $OUT/qemu-stand-guest-a.log)"
timeout 30 "$QEMU" -m 64M -display none \
    -kernel "$KERNEL" -initrd "$INIT_A" \
    -netdev socket,id=net0,connect=127.0.0.1:44445 \
    -device virtio-net-pci,bus=pci.0,addr=0x3,netdev=net0 \
    -serial file:"$OUT/qemu-stand-guest-a.log" \
    -monitor none >/dev/null 2>&1
GUEST_A_EXIT=$?
kill $GUEST_B_PID 2>/dev/null
wait $GUEST_B_PID 2>/dev/null

# 4. The honest statuses (the brief's own words).
A_LOG="$OUT/qemu-stand-guest-a.log"
B_LOG="$OUT/qemu-stand-guest-b.log"
if grep -q "no pool seed" "$B_LOG" 2>/dev/null || grep -q "no pool seed" "$A_LOG" 2>/dev/null; then
    echo "qemu-smoke: stand ready, waiting for kernel pool seed (PORT.md gap 5) — a status, not a failure"
    exit 0
fi
if grep -q "AUTH-SMOKE-OK" "$A_LOG" 2>/dev/null; then
    echo "qemu-smoke: AUTH-SMOKE-OK (the stand's verdict)"
    exit 0
fi
if grep -q "AUTH-SMOKE-FAIL" "$A_LOG" 2>/dev/null; then
    echo "qemu-smoke: AUTH-SMOKE-FAIL (the stand's verdict)"
    exit 1
fi
echo "qemu-smoke: no marker, no pool-seed word — the kernel's own boot is the stand's stop (see the serial logs)"
exit 3
