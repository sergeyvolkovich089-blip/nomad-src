/* The firmware-window lane to srv-init, mirrored from
 * include/abi/platabi/src/window.rs (which describes it). */
#ifndef NOMAD_ACPI_WINDOW_H
#define NOMAD_ACPI_WINDOW_H

#include <stdint.h>

#define WINDOW_TAG (UINT64_C(1) << 59)
#define WINDOW_KIND(k) (WINDOW_TAG | (uint64_t)(k) << 56)

#define WINDOW_OK UINT64_C(0)
#define WINDOW_OK_RO UINT64_C(1)
#define WINDOW_E_DENIED UINT64_C(16)
#define WINDOW_E_BUDGET UINT64_C(17)
#define WINDOW_E_BAD UINT64_C(18)

#define WINDOW_MAX_PAGES 0xFFFFu

static inline uint64_t window_mem(uint64_t page, uint64_t pages) {
    return WINDOW_KIND(0) | page | pages << 40;
}
static inline uint64_t window_ports(uint32_t base, uint32_t count) {
    return WINDOW_KIND(1) | base | (uint64_t)count << 16;
}
static inline uint64_t window_config(uint16_t bdf) { return WINDOW_KIND(2) | bdf; }
static inline uint64_t window_irq(uint32_t line) { return WINDOW_KIND(3) | (line & 0xFFFFu); }
static inline uint64_t window_rsdp(void) { return WINDOW_KIND(4); }
static inline uint64_t window_dtb(void) { return WINDOW_KIND(5); }
static inline uint64_t window_sync(void) { return WINDOW_KIND(6) | 1; }
static inline uint64_t window_cmd_lane(void) { return WINDOW_KIND(7); }

#endif
