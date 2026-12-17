/* What srv-acpi knows about display adapters: the video BIOS the firmware
 * keeps in the VFCT table for adapters whose ROM is not on the card (AMD
 * APUs). The parsing is pure, so it is tested on bytes. */
#ifndef NOMAD_ACPI_GPU_H
#define NOMAD_ACPI_GPU_H

#include <stddef.h>
#include <stdint.h>

/* One function: PCI address and ids. */
struct gpu_id {
    uint8_t bus, dev, fn;
    uint16_t vendor, device;
};

/* Finds the image of `id` in a VFCT table of `len` bytes. Only an image
 * that names this very function (bus, device, function, vendor, device)
 * and lies whole inside the table is returned; an image for another card
 * is never handed out. Returns the image length and points `*image` into
 * the table, or 0 (no such image, a table that does not parse). */
size_t vfct_image(const uint8_t *table, size_t len, const struct gpu_id *id, const uint8_t **image);

#endif
