#!/usr/bin/env python3
"""Run the SMP stress guest (profile `smp`) and judge it.

One guest per call by default: `--cpus 2,4,8 --runs 3` runs nine. The guest
prints its own verdict (SMP-STRESS-OK/FAIL); a barrier timeout, a panic or a
silent guest in the kernel's log fails the run too. Meanwhile the host sends
UDP datagrams to the guest, so its network card keeps interrupting."""

import argparse
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
BAD = re.compile(r"shootdown barrier TIMEOUT|PANIC|panicked|kernel fault|double fault|SMP-STRESS-FAIL", re.I)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def monitor(path, line):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(str(path))
        s.recv(4096)
        s.sendall(line.encode() + b"\n")
        time.sleep(0.2)


def said(text):
    """The guest program's own lines: parts "~+…" and a last "~.…"."""
    line = ""
    for part in re.findall(r"~([+.][^\n]*)", text):
        line += part[1:]
        if part[0] == ".":
            yield line
            line = ""


def one_run(profile, cpus, limit, flood):
    with tempfile.TemporaryDirectory(prefix="smp") as sockets:
        control = Path(sockets) / "monitor"
        guest = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts/debug.py"), "run", "--profile", profile, "--cpus", str(cpus),
             "--net", "--monitor", str(control)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        log = Path(guest.stdout.readline().split(": ", 1)[1].strip()) / "serial.log"
        out, port, sent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), None, 0
        begun, text, why = time.monotonic(), "", None
        try:
            while why is None:
                if guest.poll() is not None:
                    why = "the guest is gone"
                elif time.monotonic() - begun > limit:
                    why = f"no verdict in {limit} s"
                text = log.read_text(errors="replace") if log.exists() else ""
                if "SMP-STRESS-OK" in text or BAD.search(text):
                    time.sleep(1)  # the rest of the message
                    text = log.read_text(errors="replace")
                    break
                if flood and port is None and "~." in text:
                    port = free_port()
                    monitor(control, f"hostfwd_add stand udp:127.0.0.1:{port}-10.0.2.15:9")
                # One by one, so that each may interrupt: some 2000 a second.
                end = time.monotonic() + 0.5
                while port is not None and time.monotonic() < end:
                    out.sendto(b"x" * 64, ("127.0.0.1", port))
                    sent += 1
                    time.sleep(0.0004)
                if port is None:
                    time.sleep(0.5)
        finally:
            if guest.poll() is None:
                try:
                    monitor(control, "quit")
                    guest.wait(10)
                except (OSError, subprocess.TimeoutExpired):
                    guest.kill()
    bad = sorted({m.group(0) for m in BAD.finditer(text)})
    if why is None and not bad and f"on {cpus} CPUs" not in " ".join(said(text)):
        why = "not every CPU took part"
    ok = "SMP-STRESS-OK" in text and not bad and why is None
    print(f"{'OK  ' if ok else 'FAIL'} cpus={cpus} {time.monotonic() - begun:.0f} s, datagrams {sent}, {log}"
          + (f" — {why or ', '.join(bad)}" if not ok else ""), flush=True)
    for line in said(text):
        print("    " + line, flush=True)
    for line in text.splitlines():
        if not ok and BAD.search(line):
            print("    log: " + line[:220], flush=True)
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", default="smp")
    parser.add_argument("--cpus", default="4", help="comma-separated: 2,4,8")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--limit", type=int, default=400, help="seconds before a silent guest is a failure")
    parser.add_argument("--no-flood", action="store_true", help="no datagrams to the guest")
    args = parser.parse_args()
    results = [one_run(args.profile, int(cpus), args.limit, not args.no_flood)
               for _ in range(args.runs) for cpus in args.cpus.split(",")]
    print(f"{sum(results)} of {len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
