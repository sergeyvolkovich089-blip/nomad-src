/* The platform device table ("PLTB") srv-acpi sends to srv-dev.
 * Mirror: include/abi/devabi/src/pltb.rs.
 *
 * Pure C header: included by both the target server and host unit tests. */
#ifndef NOMAD_PLAT_TABLE_H
#define NOMAD_PLAT_TABLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- The way to srv-dev (mirror include/abi/devabi) ------------------------------ */

#define DEV_BRAND_PLATFORM   UINT64_C(0x70766564) /* "devp" */
#define DEV_OP_PLATFORM      UINT64_C(10)

/* --- Resource kinds (mirror system_types::boot::RES_*) ----------------- */

#define PLTB_RES_MMIO        1u
#define PLTB_RES_IRQ         2u
#define PLTB_RES_IOPORT      3u

/* --- IRQ trigger/polarity flags in pltb_res.irq_flags ------------- */

#define PLTB_IRQ_LEVEL       (1u << 0) /* 0 = Edge, 1 = Level */
#define PLTB_IRQ_ACTIVE_LOW  (1u << 1) /* 0 = ActiveHigh, 1 = ActiveLow */
#define PLTB_IRQ_SHARED      (1u << 2)
#define PLTB_IRQ_FROM_DTB    (1u << 3)

/* --- Discovery table page ("PLTB", 4096 bytes) ------------------------- *
 *
 * [0..16]   struct pltb_header
 * [16..]    res_count * struct pltb_res (32 bytes each) */

#define PLTB_MAGIC           UINT32_C(0x42544C50) /* "PLTB" LE */
#define PLTB_VERSION         1u
#define PLTB_FLAG_ACPI       (1u << 0)
#define PLTB_FLAG_DTB        (1u << 1)

#define PLTB_MAX_RES         127u
#define PLTB_PAGE_BYTES      4096u

struct pltb_header {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint16_t res_count;
    uint16_t reserved;
    uint32_t sci_gsi;
};

struct pltb_res {
    uint32_t hid;       /* EISA PnP ID (bit 7 == 0) or FNV-1a32 | 0x80 */
    uint16_t uid;
    uint8_t  kind;      /* PLTB_RES_* */
    uint8_t  irq_flags; /* PLTB_IRQ_* */
    uint16_t aux;       /* role / extra word */
    uint16_t reserved;
    uint32_t cid;       /* compatible ID, encoded as hid; 0 = none */
    uint64_t phys;      /* base physical address (or GSI for IRQ) */
    uint64_t len;       /* byte/port length (1 for IRQ) */
};

struct pltb_table {
    uint16_t flags;
    uint32_t sci_gsi;
    uint16_t res_count;
    struct pltb_res res[PLTB_MAX_RES];
};

/* Standard 7-char EISA PnP-ID ("PNP0B00" -> 0x000BD041). Note that byte 0
 * is `(l0 << 2) | (l1 >> 3)` where l0 in 1..26, so `(id & 0x80) == 0` for
 * every valid EISA ID! Returns 0 if `s` is not 7-char `AAAXXXX`. */
static inline uint32_t plat_eisa_id(const char *s, size_t len) {
    if (len != 7)
        return 0;
    uint32_t l[3];
    for (size_t i = 0; i < 3; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'a' && c <= 'z')
            c = (unsigned char)(c - ('a' - 'A'));
        if (c < 'A' || c > 'Z')
            return 0;
        l[i] = (uint32_t)(c - 0x40u);
    }
    uint32_t h[4];
    for (size_t j = 0; j < 4; j++) {
        unsigned char c = (unsigned char)s[3 + j];
        if (c >= '0' && c <= '9')
            h[j] = (uint32_t)(c - '0');
        else if (c >= 'A' && c <= 'F')
            h[j] = (uint32_t)(c - 'A' + 10u);
        else if (c >= 'a' && c <= 'f')
            h[j] = (uint32_t)(c - 'a' + 10u);
        else
            return 0;
    }
    uint32_t b0 = (l[0] << 2) | (l[1] >> 3);
    uint32_t b1 = ((l[1] & 7u) << 5) | l[2];
    uint32_t b2 = (h[0] << 4) | h[1];
    uint32_t b3 = (h[2] << 4) | h[3];
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}

/* Encodes any platform hardware ID (ACPI _HID/_CID or DTB `compatible`
 * string) into the canonical 32-bit `hid` word shared with srv-dev:
 *   1. Exact 7-char EISA IDs keep their ACPI EISA encoding (`hid & 0x80 == 0`).
 *   2. Well-known DTB compatible aliases map to standard EISA IDs so existing
 *      platform drivers match across ACPI and DTB without duplicate manifests.
 *   3. Arbitrary strings (e.g. "ACPI0007", "QEMU0002", "virtio,mmio") hash
 *      via FNV-1a 32 with bit 7 set (`hid | 0x80`), guaranteeing zero
 *      collisions with EISA IDs and non-zero result. */
static inline bool plat_str_eq(const char *a, size_t alen, const char *lit) {
    size_t i = 0;
    while (lit[i] != '\0') {
        if (i >= alen || a[i] != lit[i])
            return false;
        i++;
    }
    return i == alen;
}

static inline uint32_t plat_hid_encode(const char *s, size_t len) {
    if (!s || len == 0)
        return 0;
    uint32_t eisa = plat_eisa_id(s, len);
    if (eisa != 0)
        return eisa;
    if (plat_str_eq(s, len, "ns16550a") || plat_str_eq(s, len, "ns16550") ||
        plat_str_eq(s, len, "snps,dw-apb-uart"))
        return plat_eisa_id("PNP0501", 7);
    if (plat_str_eq(s, len, "motorola,mc146818") || plat_str_eq(s, len, "pnpPNP,b00"))
        return plat_eisa_id("PNP0B00", 7);
    if (plat_str_eq(s, len, "i8042"))
        return plat_eisa_id("PNP0303", 7);

    uint32_t hash = UINT32_C(0x811c9dc5);
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        hash ^= (uint32_t)c;
        hash *= UINT32_C(0x01000193);
    }
    return hash | UINT32_C(0x80);
}

static inline bool pltb_add_res(struct pltb_table *t, struct pltb_res r) {
    if (!t || r.hid == 0 || r.len == 0)
        return false;
    /* Deduplicate identical records (e.g. FADT + AML or repeated walk). */
    for (uint16_t i = 0; i < t->res_count; i++) {
        const struct pltb_res *e = &t->res[i];
        if (e->hid == r.hid && e->uid == r.uid && e->kind == r.kind &&
            e->phys == r.phys && e->len == r.len)
            return true;
    }
    if (t->res_count >= PLTB_MAX_RES)
        return false;
    t->res[t->res_count++] = r;
    return true;
}

/* Serializes `t` into a 4096-byte page in explicit little-endian format. */
static inline void pltb_put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void pltb_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void pltb_put64(uint8_t *p, uint64_t v) {
    pltb_put32(p, (uint32_t)(v & 0xFFFFFFFFu));
    pltb_put32(p + 4, (uint32_t)(v >> 32));
}

static inline size_t pltb_encode_page(const struct pltb_table *t, uint8_t out[PLTB_PAGE_BYTES]) {
    for (size_t i = 0; i < PLTB_PAGE_BYTES; i++)
        out[i] = 0;
    uint16_t rc = t->res_count <= PLTB_MAX_RES ? t->res_count : PLTB_MAX_RES;
    pltb_put32(out + 0, PLTB_MAGIC);
    pltb_put16(out + 4, PLTB_VERSION);
    pltb_put16(out + 6, t->flags);
    pltb_put16(out + 8, rc);
    pltb_put32(out + 12, t->sci_gsi);

    size_t off = 16;
    for (uint16_t i = 0; i < rc; i++) {
        const struct pltb_res *r = &t->res[i];
        pltb_put32(out + off + 0, r->hid);
        pltb_put16(out + off + 4, r->uid);
        out[off + 6] = r->kind;
        out[off + 7] = r->irq_flags;
        pltb_put16(out + off + 8, r->aux);
        pltb_put32(out + off + 12, r->cid);
        pltb_put64(out + off + 16, r->phys);
        pltb_put64(out + off + 24, r->len);
        off += 32;
    }
    return off;
}

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_PLAT_TABLE_H */
