/* Flattened Device Tree (FDT / DTB) binary parser for srv-acpi (2026-12-11).
 *
 * Parses an FDT v17+ blob in memory with strict bounds validation (safe on
 * untrusted/corrupted firmware blobs) and emits platform device MMIO/IRQ
 * records into a `struct pltb_table`. */
#ifndef NOMAD_FDT_H
#define NOMAD_FDT_H

#include "plat_table.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FDT_OK             0
#define FDT_ERR_BAD_MAGIC  (-1)
#define FDT_ERR_TRUNCATED  (-2)
#define FDT_ERR_STRUCTURE  (-3)
#define FDT_ERR_DEPTH      (-4)

/* Scans `blob` (`max_len` bytes mapped) and appends enabled device nodes'
 * `reg` (MMIO) and `interrupts` (IRQ) resources to `out`.
 * Sets `PLTB_FLAG_DTB` in `out->flags` on valid FDT header.
 * Returns `FDT_OK` (0) or a negative `FDT_ERR_*` code. */
int fdt_scan_into_pltb(const void *blob, size_t max_len, struct pltb_table *out);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_FDT_H */
