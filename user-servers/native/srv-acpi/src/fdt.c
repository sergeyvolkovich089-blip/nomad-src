/* Device Tree discovery built on vendored libdtb (third_party/libdtb, 2026-12-11).
 *
 * Pre-validates FDT header and structure bounds against `max_len`, then walks
 * the tree through libdtb (`dtb_fromptr`, `dtb_find`, `dtb_foreach_child`,
 * `dtb_foreach_property`, `dtb_reg_start`, `dtb_reg_size`) to populate
 * `pltb_table` with platform MMIO (`reg`) and IRQ (`interrupts`) records. */
#include "fdt.h"
#include <dtb/dtb.h>
#include <string.h>

#define FDT_MAGIC_VAL    UINT32_C(0xd00dfeed)
#define FDT_MAX_DEPTH    16
#define FDT_MAX_RANGES   8
#define FDT_MAX_REGS     8
#define FDT_MAX_IRQS     8

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

struct bus_range {
    uint64_t child_base;
    uint64_t parent_base;
    uint64_t length;
};

struct bus_ctx {
    uint8_t addr_cells;
    uint8_t size_cells;
    uint8_t irq_cells;   /* of the interrupt parent its children inherit */
    uint32_t irq_parent; /* that parent's phandle; 0 = unknown */
    bool    has_ranges;
    bool    identity_ranges;
    uint8_t range_count;
    struct bus_range ranges[FDT_MAX_RANGES];
};

static uint64_t translate_bus_addr(const struct bus_ctx *stack, int depth, uint64_t addr) {
    for (int d = depth; d >= 0; d--) {
        const struct bus_ctx *b = &stack[d];
        if (!b->has_ranges || b->identity_ranges)
            continue;
        for (uint8_t i = 0; i < b->range_count; i++) {
            const struct bus_range *r = &b->ranges[i];
            if (addr >= r->child_base && r->length > 0 && addr - r->child_base < r->length) {
                addr = r->parent_base + (addr - r->child_base);
                break;
            }
        }
    }
    return addr;
}

static uint32_t hid_from_compatible_prop(dtb_property prop) {
    uint32_t plen = dtb_property_length(prop);
    const char *base = dtb_property_string(prop);
    const char *end = base + plen;
    uint32_t first_hid = 0;

    for (const char *s = base; s < end;) {
        size_t slen = 0;
        while (s + slen < end && s[slen] != '\0')
            slen++;
        if (slen > 0) {
            if (!plat_str_eq(s, slen, "simple-bus") &&
                !plat_str_eq(s, slen, "simple-mfd") &&
                !plat_str_eq(s, slen, "isa")) {
                uint32_t h = plat_hid_encode(s, slen);
                if (h != 0) {
                    if ((h & 0x80u) == 0)
                        return h; /* Exact EISA / canonical alias match wins. */
                    if (first_hid == 0)
                        first_hid = h;
                }
            }
        }
        s += slen + 1;
    }
    return first_hid;
}

/* `#interrupt-cells` of the controller with that phandle; 0 = none. */
static uint8_t irq_cells_of(dtb *tree, uint32_t phandle) {
    dtb_node node = phandle ? dtb_find_by_phandle(tree, phandle) : DTB_NULL;
    if (node == DTB_NULL)
        return 0;
    dtb_foreach_property(node, prop) {
        if (strcmp(dtb_property_name(tree, prop), "#interrupt-cells") == 0 && dtb_property_length(prop) == 4) {
            uint32_t v = dtb_property_uint32(prop);
            return v <= 4 ? (uint8_t)v : 0;
        }
    }
    return 0;
}

static void walk_dtb_node(dtb *tree, dtb_node node, struct bus_ctx *stack, int depth,
                          struct pltb_table *out) {
    if (!node || depth >= FDT_MAX_DEPTH - 1)
        return;

    const struct bus_ctx *parent_bus = &stack[depth];
    struct bus_ctx child_bus = {
        .addr_cells = 2,
        .size_cells = 1,
        .irq_cells = parent_bus->irq_cells,
        .irq_parent = parent_bus->irq_parent,
        .has_ranges = false,
        .identity_ranges = false,
        .range_count = 0,
    };

    bool disabled = false;
    bool is_intc = false;
    uint32_t hid = 0;
    dtb_property reg_prop = DTB_NULL;
    dtb_property irq_prop = DTB_NULL;
    dtb_property ranges_prop = DTB_NULL;

    dtb_foreach_property(node, prop) {
        const char *name = dtb_property_name(tree, prop);
        uint32_t plen = dtb_property_length(prop);
        if (strcmp(name, "#address-cells") == 0 && plen == 4) {
            uint32_t v = dtb_property_uint32(prop);
            if (v <= 4)
                child_bus.addr_cells = (uint8_t)v;
        } else if (strcmp(name, "#size-cells") == 0 && plen == 4) {
            uint32_t v = dtb_property_uint32(prop);
            if (v <= 4)
                child_bus.size_cells = (uint8_t)v;
        } else if (strcmp(name, "interrupt-parent") == 0 && plen == 4) {
            child_bus.irq_parent = dtb_property_uint32(prop);
            child_bus.irq_cells = irq_cells_of(tree, child_bus.irq_parent);
        } else if (strcmp(name, "interrupt-controller") == 0) {
            is_intc = true;
        } else if (strcmp(name, "status") == 0 && plen > 0) {
            const char *s = dtb_property_string(prop);
            size_t slen = 0;
            while (slen < plen && s[slen] != '\0')
                slen++;
            if (!plat_str_eq(s, slen, "okay") && !plat_str_eq(s, slen, "ok"))
                disabled = true;
        } else if (strcmp(name, "compatible") == 0 && plen > 0) {
            hid = hid_from_compatible_prop(prop);
        } else if (strcmp(name, "reg") == 0 && plen > 0) {
            reg_prop = prop;
        } else if (strcmp(name, "interrupts") == 0 && plen >= 4) {
            irq_prop = prop;
        } else if (strcmp(name, "ranges") == 0) {
            ranges_prop = prop;
        }
    }

    if (disabled)
        return;

    if (ranges_prop != DTB_NULL) {
        child_bus.has_ranges = true;
        uint32_t plen = dtb_property_length(ranges_prop);
        if (plen == 0) {
            child_bus.identity_ranges = true;
        } else if ((child_bus.addr_cells == 1 || child_bus.addr_cells == 2) &&
                   (parent_bus->addr_cells == 1 || parent_bus->addr_cells == 2) &&
                   (child_bus.size_cells == 1 || child_bus.size_cells == 2)) {
            uint32_t stride_cells =
                (uint32_t)child_bus.addr_cells + parent_bus->addr_cells + child_bus.size_cells;
            uint32_t count = plen / (stride_cells * 4u);
            if (count > FDT_MAX_RANGES)
                count = FDT_MAX_RANGES;
            child_bus.range_count = (uint8_t)count;
            dtb_u32 *cells = (dtb_u32 *)dtb_property_array(ranges_prop);
            for (uint32_t i = 0; i < count; i++) {
                dtb_u32 *entry = cells + (size_t)i * stride_cells;
                child_bus.ranges[i].child_base = dtb_reg_start(entry, child_bus.addr_cells);
                child_bus.ranges[i].parent_base =
                    dtb_reg_start(entry + child_bus.addr_cells, parent_bus->addr_cells);
                child_bus.ranges[i].length = dtb_reg_size(
                    entry + child_bus.addr_cells, parent_bus->addr_cells, child_bus.size_cells);
            }
        }
    }

    /* Emit device records for non-root, non-interrupt-controller peripheral nodes. */
    if (depth > 0 && !is_intc && hid != 0) {
        uint16_t uid = 0;
        for (uint16_t i = 0; i < out->res_count; i++) {
            if (out->res[i].hid == hid && out->res[i].uid >= uid)
                uid = (uint16_t)(out->res[i].uid + 1u);
        }

        if (reg_prop != DTB_NULL &&
            (parent_bus->addr_cells == 1 || parent_bus->addr_cells == 2) &&
            (parent_bus->size_cells == 1 || parent_bus->size_cells == 2)) {
            uint32_t stride_cells = (uint32_t)parent_bus->addr_cells + parent_bus->size_cells;
            uint32_t count = dtb_property_length(reg_prop) / (stride_cells * 4u);
            if (count > FDT_MAX_REGS)
                count = FDT_MAX_REGS;
            dtb_u32 *cells = (dtb_u32 *)dtb_property_array(reg_prop);
            for (uint32_t i = 0; i < count; i++) {
                dtb_u32 *entry = cells + (size_t)i * stride_cells;
                uint64_t raw_addr = dtb_reg_start(entry, parent_bus->addr_cells);
                uint64_t length =
                    dtb_reg_size(entry, parent_bus->addr_cells, parent_bus->size_cells);
                if (length == 0)
                    continue;
                uint64_t phys = translate_bus_addr(stack, depth, raw_addr);
                struct pltb_res r = {
                    .hid = hid,
                    .uid = uid,
                    .kind = PLTB_RES_MMIO,
                    .irq_flags = PLTB_IRQ_FROM_DTB,
                    .aux = (uint16_t)(phys & 0xFFFu),
                    .phys = phys,
                    .len = length,
                };
                pltb_add_res(out, r);
            }
        }

        /* Only lines of the machine's own controller: a number at another
         * (a GPIO block's) would be taken for one of these. */
        if (irq_prop != DTB_NULL && (depth == 0 || child_bus.irq_parent == stack[1].irq_parent)) {
            uint32_t plen = dtb_property_length(irq_prop);
            uint32_t ic = child_bus.irq_cells;
            if (ic == 0)
                ic = (plen % 12u == 0) ? 3u : ((plen % 8u == 0) ? 2u : 1u);
            uint32_t stride = ic * 4u;
            uint32_t count = plen / stride;
            if (count > FDT_MAX_IRQS)
                count = FDT_MAX_IRQS;
            const uint8_t *raw = (const uint8_t *)dtb_property_array(irq_prop);
            for (uint32_t i = 0; i < count; i++) {
                const uint8_t *entry = raw + (size_t)i * stride;
                uint32_t gsi = 0;
                uint32_t dt_flags = 4u;
                if (ic >= 3) {
                    uint32_t kind = rd_be32(entry);
                    uint32_t num = rd_be32(entry + 4);
                    dt_flags = rd_be32(entry + 8);
                    gsi = (kind == 0) ? (num + 32u) : (kind == 1 ? (num + 16u) : num);
                } else if (ic == 2) {
                    gsi = rd_be32(entry);
                    dt_flags = rd_be32(entry + 4);
                } else {
                    gsi = rd_be32(entry);
                }
                uint8_t irq_flags = PLTB_IRQ_FROM_DTB;
                if ((dt_flags & 0xCu) != 0)
                    irq_flags |= PLTB_IRQ_LEVEL;
                if ((dt_flags & 0xAu) != 0)
                    irq_flags |= PLTB_IRQ_ACTIVE_LOW;
                struct pltb_res r = {
                    .hid = hid,
                    .uid = uid,
                    .kind = PLTB_RES_IRQ,
                    .irq_flags = irq_flags,
                    .aux = 0,
                    .phys = gsi,
                    .len = 1,
                };
                pltb_add_res(out, r);
            }
        }
    }

    stack[depth + 1] = child_bus;
    dtb_foreach_child(node, child) {
        walk_dtb_node(tree, child, stack, depth + 1, out);
    }
}

/* Structural bounds check before handing `blob` to libdtb (since libdtb assumes
 * a structurally complete FDT token stream terminated by DTB_END). */
static int validate_fdt_bounds(const uint8_t *b, size_t max_len) {
    if (max_len < 40)
        return FDT_ERR_TRUNCATED;
    if (rd_be32(b + 0) != FDT_MAGIC_VAL)
        return FDT_ERR_BAD_MAGIC;
    uint32_t totalsize = rd_be32(b + 4);
    uint32_t off_struct = rd_be32(b + 8);
    uint32_t off_strings = rd_be32(b + 12);
    uint32_t size_strings = rd_be32(b + 32);
    uint32_t size_struct = rd_be32(b + 36);
    if (totalsize < 40 || (size_t)totalsize > max_len)
        return FDT_ERR_TRUNCATED;
    if (off_struct >= totalsize || (off_struct & 3u) != 0 ||
        size_struct < 8 || size_struct > totalsize - off_struct || (size_struct & 3u) != 0)
        return FDT_ERR_STRUCTURE;
    if (off_strings > totalsize || size_strings > totalsize - off_strings)
        return FDT_ERR_STRUCTURE;

    const uint8_t *st = b + off_struct;
    size_t pos = 0;
    int depth = 0;
    while (pos + 4 <= size_struct) {
        uint32_t tok = rd_be32(st + pos);
        pos += 4;
        if (tok == 4u) { /* FDT_NOP */
            continue;
        } else if (tok == 1u) { /* FDT_BEGIN_NODE */
            while (pos < size_struct && st[pos] != 0)
                pos++;
            if (pos >= size_struct)
                return FDT_ERR_STRUCTURE;
            pos = ((pos + 1u) + 3u) & ~(size_t)3u;
            depth++;
            if (depth > FDT_MAX_DEPTH)
                return FDT_ERR_DEPTH;
        } else if (tok == 3u) { /* FDT_PROP */
            if (depth <= 0 || pos + 8 > size_struct)
                return FDT_ERR_STRUCTURE;
            uint32_t plen = rd_be32(st + pos);
            uint32_t nameoff = rd_be32(st + pos + 4);
            pos += 8;
            if (plen > size_struct - pos || nameoff >= size_strings)
                return FDT_ERR_STRUCTURE;
            /* Ensure property name is NUL-terminated inside strings block. */
            const uint8_t *strs = b + off_strings;
            uint32_t np = nameoff;
            while (np < size_strings && strs[np] != 0)
                np++;
            if (np >= size_strings)
                return FDT_ERR_STRUCTURE;
            pos += ((size_t)plen + 3u) & ~(size_t)3u;
        } else if (tok == 2u) { /* FDT_END_NODE */
            if (depth <= 0)
                return FDT_ERR_STRUCTURE;
            depth--;
        } else if (tok == 9u) { /* FDT_END */
            return (depth == 0) ? FDT_OK : FDT_ERR_STRUCTURE;
        } else {
            return FDT_ERR_STRUCTURE;
        }
    }
    return FDT_ERR_TRUNCATED;
}

int fdt_scan_into_pltb(const void *blob, size_t max_len, struct pltb_table *out) {
    if (!blob || !out || ((uintptr_t)blob & 3u) != 0)
        return FDT_ERR_TRUNCATED;
    int err = validate_fdt_bounds((const uint8_t *)blob, max_len);
    if (err != FDT_OK)
        return err;

    dtb *tree = dtb_fromptr((void *)(uintptr_t)blob);
    if (tree == DTB_NULL)
        return FDT_ERR_BAD_MAGIC;

    out->flags |= PLTB_FLAG_DTB;
    dtb_node root = dtb_find(tree, "/");
    if (root == DTB_NULL)
        return FDT_ERR_STRUCTURE;

    struct bus_ctx stack[FDT_MAX_DEPTH];
    memset(stack, 0, sizeof(stack));
    stack[0].addr_cells = 2;
    stack[0].size_cells = 1;
    walk_dtb_node(tree, root, stack, 0, out);
    return FDT_OK;
}
