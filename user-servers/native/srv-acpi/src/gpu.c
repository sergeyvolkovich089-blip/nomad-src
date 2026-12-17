#include "gpu.h"

#include <string.h>

#define ACPI_HDR 36u
/* ACPI header, TableUUID[16], VBIOSImageOffset, Lib1ImageOffset, 4 reserved. */
#define VFCT_FIXED (ACPI_HDR + 16u + 4u + 4u + 16u)
/* PCIBus, PCIDevice, PCIFunction, VendorID, DeviceID, SSVID, SSID, Revision, ImageLength. */
#define IMG_HDR 28u

static uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

size_t vfct_image(const uint8_t *table, size_t len, const struct gpu_id *id, const uint8_t **image) {
    if (len < VFCT_FIXED || memcmp(table, "VFCT", 4) != 0)
        return 0;
    size_t total = le32(table + 4);
    if (total > len || total < VFCT_FIXED)
        return 0;
    size_t at = le32(table + ACPI_HDR + 16);
    if (at < VFCT_FIXED)
        return 0;
    /* Images follow one another; each is a header and its bytes. */
    while (at <= total && total - at >= IMG_HDR) {
        const uint8_t *h = table + at;
        size_t n = le32(h + 24);
        if (n > total - at - IMG_HDR)
            return 0;
        if (le32(h) == id->bus && le32(h + 4) == id->dev && le32(h + 8) == id->fn &&
            le16(h + 12) == id->vendor && le16(h + 14) == id->device && n != 0) {
            *image = h + IMG_HDR;
            return n;
        }
        at += IMG_HDR + n;
    }
    return 0;
}
