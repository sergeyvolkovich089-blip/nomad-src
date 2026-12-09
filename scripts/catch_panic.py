"""GDB script for `debug.py run --catch-panic`: break on the kernel's
one fatal sink (`arch_x86::regs::halt`) and write what every CPU was
doing to $NOMAD_PANIC_LOG.

A plain backtrace stops at the exception frame, and a panic on a
garbage `rip` has no frame to unwind at all. So besides `bt` this dumps
each CPU's registers and a stack scan: the words on the stack that point
into kernel text, with their symbols — the return addresses that led
there.
"""
import os

import gdb

LOG = os.environ.get("NOMAD_PANIC_LOG", "panic.log")
SCAN_WORDS = 512


def text_symbol(addr):
    try:
        sym = gdb.execute(f"info symbol {addr:#x}", to_string=True).strip()
    except gdb.error:
        return None
    return None if sym.startswith("No symbol") else sym


def dump(out):
    out.write("=== nomad panic: all CPUs ===\n")
    for thread in gdb.selected_inferior().threads():
        thread.switch()
        out.write(f"\n--- CPU thread {thread.num} ---\n")
        for cmd in ("bt 32", "info registers rip rsp rbp rax rdi rsi cr2 cr3"):
            try:
                out.write(gdb.execute(cmd, to_string=True))
            except gdb.error as e:
                out.write(f"{cmd}: {e}\n")
        out.write("stack scan (words pointing into kernel text):\n")
        try:
            rsp = int(gdb.parse_and_eval("$rsp")) & ~7
            mem = gdb.selected_inferior().read_memory(rsp, SCAN_WORDS * 8)
            raw = bytes(mem)
        except (gdb.error, gdb.MemoryError) as e:
            out.write(f"  unreadable: {e}\n")
            continue
        for i in range(SCAN_WORDS):
            word = int.from_bytes(raw[i * 8:i * 8 + 8], "little")
            if word >> 47 != 0x1ffff:
                continue
            sym = text_symbol(word)
            if sym:
                out.write(f"  [rsp+{i * 8:#05x}] {word:#x}  {sym}\n")


class PanicStop(gdb.Breakpoint):
    def stop(self):
        with open(LOG, "w") as out:
            dump(out)
        print(f"nomad: panic caught, see {LOG}", flush=True)
        gdb.post_event(lambda: gdb.execute("kill"))
        gdb.post_event(lambda: gdb.execute("quit 1"))
        return True


gdb.execute("set pagination off")
gdb.execute("set confirm off")
PanicStop("arch_x86::regs::halt", type=gdb.BP_HARDWARE_BREAKPOINT)
gdb.execute("continue")
