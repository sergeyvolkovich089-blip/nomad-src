/* drv.h — the C veneer of libdrv (mirrors userspace/libdrv/src/capi.rs;
 * the layouts are pinned from both sides — these static_asserts and the
 * crate's const asserts must agree).
 *
 * A Mimoza driver in C is:
 *
 *   1. an ops table (drv_ops_t) — the whole hardware surface;
 *   2. drv_serve() — the runtime's loop: discovery, probe, IRQ bind,
 *      GIO-stream dispatch; the C side never writes a loop.
 *
 * The Rust runtime speaks the same GIO-stream convention the Rust
 * drivers do (INFO/READ/WRITE/FLUSH, the frame in the request's first
 * capability slot).
 */

#ifndef MIMOZA_DRV_H
#define MIMOZA_DRV_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The ops table's version this runtime speaks. */
#define DRV_OPS_VERSION 1u

/* The IRQ caps a kit may convey (devabi's birthright bound). */
#define DRV_IRQ_MAX 4

/* ---- the ops table ------------------------------------------------ */

typedef struct drv_ops {
    uint64_t version;                 /* must be DRV_OPS_VERSION */
    /* int (*)(void *ctx) — bring the device up; nonzero = refuse. */
    int (*probe)(void *ctx);
    /* size_t (*)(void *ctx, uint8_t *buf, size_t len) — drain up to
     * len received bytes; returns how many (0 = nothing pending). */
    size_t (*read)(void *ctx, uint8_t *buf, size_t len);
    /* size_t (*)(void *ctx, const uint8_t *buf, size_t len) — push up
     * to len bytes; returns how many (the transmitter's bound). */
    size_t (*write)(void *ctx, const uint8_t *buf, size_t len);
    /* int (*)(void *ctx) — drain the transmitter; nonzero = done. */
    int (*flush)(void *ctx);
    /* void (*)(void *ctx, uint64_t line) — the interrupt branch's
     * body; the runtime does the ACK after it returns. */
    void (*intr)(void *ctx, uint64_t line);
} drv_ops_t;

_Static_assert(sizeof(drv_ops_t) == 48, "drv_ops_t layout drifted");
_Static_assert(offsetof(drv_ops_t, version) == 0, "drv_ops_t.version drifted");
_Static_assert(offsetof(drv_ops_t, probe) == 8, "drv_ops_t.probe drifted");
_Static_assert(offsetof(drv_ops_t, read) == 16, "drv_ops_t.read drifted");
_Static_assert(offsetof(drv_ops_t, write) == 24, "drv_ops_t.write drifted");
_Static_assert(offsetof(drv_ops_t, flush) == 32, "drv_ops_t.flush drifted");
_Static_assert(offsetof(drv_ops_t, intr) == 40, "drv_ops_t.intr drifted");

/* ---- the discovered endowment ------------------------------------- */

typedef struct drv_kit {
    uint64_t as_cap;          /* self-mappings (tranche ROLE_SELF_AS) */
    uint64_t service_ep;      /* WAIT here (brand "drvs") */
    uint64_t device_cap;      /* exactly one function */
    uint64_t device_ecam_id;  /* (bus << 8) | (device << 3) | function */
    uint64_t pool_cap;        /* the DMA pool (delegable) */
    uint64_t config_cap;      /* 4 KiB config-space frame, 0 when absent */
    uint64_t config_base;     /* the window's physical base */
    uint64_t config_len;      /* the window's length (4096) */
    uint64_t irq_count;       /* how many of DRV_IRQ_MAX are real */
    uint64_t irq_caps[DRV_IRQ_MAX];  /* manifest order */
    uint64_t irq_lines[DRV_IRQ_MAX]; /* the GSI numbers */
} drv_kit_t;

_Static_assert(sizeof(drv_kit_t) == 9 * 8 + 2 * DRV_IRQ_MAX * 8,
               "drv_kit_t layout drifted");
_Static_assert(offsetof(drv_kit_t, irq_caps) == 9 * 8, "drv_kit_t.irq_caps drifted");
_Static_assert(offsetof(drv_kit_t, irq_lines) == 9 * 8 + DRV_IRQ_MAX * 8,
               "drv_kit_t.irq_lines drifted");

/* ---- the entries ---------------------------------------------------*/

/* The birthright tranche (the boot page the loader baked at the C
 * main's own arg0) into `out`. Returns 0, or 1 when a mandatory
 * authority is missing (exit: the supervisor counts the failure). */
int drv_discover(drv_kit_t *out, uint64_t tranche_va);

/* The whole driver: discover (off the tranche page), probe, serve.
 * Returns the loop's raw exit word (nonzero = the supervisor's cue).
 * `rx_capacity` is the INFO answer — the C driver's receive ring, in
 * bytes; `tranche_va` the boot page the loader baked at arg0. */
int64_t drv_serve(const drv_ops_t *ops, void *ctx, uint32_t rx_capacity,
                  uint64_t tranche_va);

/* ---- the register files (volatile, little-endian) -------------------*/

/* `base` names device memory valid for `off + width` — the driver's
 * burden (Rust's Mmio carries the same one). */

uint8_t  drv_mmio_r8(const uint8_t *base, uint64_t off);
void     drv_mmio_w8(uint8_t *base, uint64_t off, uint8_t v);
uint16_t drv_mmio_r16(const uint16_t *base, uint64_t off);
void     drv_mmio_w16(uint16_t *base, uint64_t off, uint16_t v);
uint32_t drv_mmio_r32(const uint32_t *base, uint64_t off);
void     drv_mmio_w32(uint32_t *base, uint64_t off, uint32_t v);

#ifdef __cplusplus
}
#endif

#endif /* MIMOZA_DRV_H */
