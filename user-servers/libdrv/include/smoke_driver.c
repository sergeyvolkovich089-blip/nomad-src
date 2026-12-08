/* smoke_driver.c — the veneer's compile check and the minimal C
 * driver example, in one.
 *
 *   cc -std=c11 -Wall -Wextra -I.. -c include/smoke_driver.c
 *
 * (linked against libdrv's Rust objects for the symbols; the QEMU
 * composition links the whole driver — see docs/servers.md §6a.)
 */

#include <stddef.h>
#include <stdint.h>
#include "drv.h"
#include "netbsd_compat.h"

/* The driver's whole state: the mapped register file. */
static struct my_uart {
    uint8_t *regs;
} u;

/* The ops: the NetBSD vocabulary over the veneer's accessors. */
static int my_probe(void *ctx) {
    struct my_uart *d = ctx;
    /* comattach's first witness: the scratch keeps a byte. */
    bus_space_write_1(0, d->regs, 7, 0x5A);
    return bus_space_read_1(0, d->regs, 7) == 0x5A ? 0 : 1;
}

static size_t my_read(void *ctx, uint8_t *buf, size_t len) {
    (void)ctx; (void)buf;
    return len; /* the real driver drains its ring */
}

static size_t my_write(void *ctx, const uint8_t *buf, size_t len) {
    (void)ctx; (void)buf;
    return len; /* the real driver pushes to THR */
}

static int my_flush(void *ctx) {
    (void)ctx;
    return 1;
}

static void my_intr(void *ctx, uint64_t line) {
    (void)ctx; (void)line;
    /* the real driver drains RBR while LSR says DR */
}

/* The entry: the runtime's loop, the driver's table. */
int my_drv_main(void) {
    drv_ops_t ops = { DRV_OPS_VERSION, my_probe, my_read, my_write, my_flush, my_intr };
    drv_kit_t kit;
    if (drv_discover(&kit) != 0) {
        return 1;
    }
    /* The register file: the BAR window mapped through the kit's
     * frames (the Rust composition does the mapping; a C driver maps
     * through drv_serve's discovery or its own SYS_MAP — the QEMU
     * path's composition choice). */
    u.regs = (uint8_t *)(uintptr_t)kit.config_base;
    return (int)drv_serve(&ops, &u, 256);
}
