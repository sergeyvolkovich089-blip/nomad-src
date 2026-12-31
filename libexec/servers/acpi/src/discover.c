#include "discover.h"

#include <string.h>
#include <uacpi/acpi.h>
#include <uacpi/namespace.h>
#include <uacpi/resources.h>
#include <uacpi/tables.h>
#include <uacpi/utilities.h>

/* Not devices for a driver: the kernel, srv-dev or this server runs them,
 * or their resources only say "taken". */
static const char *const skipped[] = {
    "PNP0000", "PNP0001", /* PIC */
    "PNP0100",            /* PIT */
    "PNP0103",            /* HPET */
    "PNP0200",            /* ISA DMA */
    "PNP0A05", "PNP0A06", /* containers and hotplug blocks: AML runs them */
    "PNP0A03", "PNP0A08", /* PCI roots: their _CRS is windows for children */
    "PNP0C01", "PNP0C02", /* motherboard resources */
    "PNP0C04",            /* the x87 error line */
    "PNP0C09",            /* the embedded controller: AML itself drives it */
    "PNP0C0F",            /* interrupt links */
};

struct device {
    struct pltb_table *table;
    struct pltb_res id; /* hid, cid, uid: the common part of its records */
    bool full;
};

static void add(struct device *d, uint8_t kind, uint8_t irq_flags, uint64_t phys, uint64_t len) {
    if (len == 0)
        return;
    struct pltb_res r = d->id;
    r.kind = kind;
    r.irq_flags = irq_flags;
    r.phys = phys;
    r.len = len;
    if (!pltb_add_res(d->table, r))
        d->full = true;
}

static uint8_t line_flags(uint8_t triggering, uint8_t polarity, uint8_t sharing) {
    return (uint8_t)((triggering == UACPI_TRIGGERING_LEVEL ? PLTB_IRQ_LEVEL : 0) |
                     (polarity == UACPI_POLARITY_ACTIVE_LOW ? PLTB_IRQ_ACTIVE_LOW : 0) |
                     (sharing == UACPI_SHARED ? PLTB_IRQ_SHARED : 0));
}

static void add_address(struct device *d, const uacpi_resource_address_common *c, uint64_t base, uint64_t len) {
    if (c->direction == UACPI_PRODUCER) /* a bridge's window, not a register block */
        return;
    if (c->type == UACPI_RANGE_MEMORY)
        add(d, PLTB_RES_MMIO, 0, base, len);
    else if (c->type == UACPI_RANGE_IO)
        add(d, PLTB_RES_IOPORT, 0, base, len);
}

static uacpi_iteration_decision on_resource(void *user, uacpi_resource *r) {
    struct device *d = user;
    switch (r->type) {
    case UACPI_RESOURCE_TYPE_IO:
        add(d, PLTB_RES_IOPORT, 0, r->io.minimum, r->io.length);
        break;
    case UACPI_RESOURCE_TYPE_FIXED_IO:
        add(d, PLTB_RES_IOPORT, 0, r->fixed_io.address, r->fixed_io.length);
        break;
    case UACPI_RESOURCE_TYPE_MEMORY32:
        add(d, PLTB_RES_MMIO, 0, r->memory32.minimum, r->memory32.length);
        break;
    case UACPI_RESOURCE_TYPE_FIXED_MEMORY32:
        add(d, PLTB_RES_MMIO, 0, r->fixed_memory32.address, r->fixed_memory32.length);
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS16:
        add_address(d, &r->address16.common, (uint64_t)r->address16.minimum + r->address16.translation_offset,
                    r->address16.address_length);
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS32:
        add_address(d, &r->address32.common, (uint64_t)r->address32.minimum + r->address32.translation_offset,
                    r->address32.address_length);
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS64:
        add_address(d, &r->address64.common, r->address64.minimum + r->address64.translation_offset,
                    r->address64.address_length);
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS64_EXTENDED:
        add_address(d, &r->address64_extended.common,
                    r->address64_extended.minimum + r->address64_extended.translation_offset,
                    r->address64_extended.address_length);
        break;
    case UACPI_RESOURCE_TYPE_IRQ:
        for (unsigned i = 0; i < r->irq.num_irqs; i++)
            add(d, PLTB_RES_IRQ, line_flags(r->irq.triggering, r->irq.polarity, r->irq.sharing), r->irq.irqs[i], 1);
        break;
    case UACPI_RESOURCE_TYPE_EXTENDED_IRQ:
        for (unsigned i = 0; i < r->extended_irq.num_irqs; i++)
            add(d, PLTB_RES_IRQ,
                line_flags(r->extended_irq.triggering, r->extended_irq.polarity, r->extended_irq.sharing),
                r->extended_irq.irqs[i], 1);
        break;
    default: /* GPIO, I2C and the like have no drivers here */
        break;
    }
    return d->full ? UACPI_ITERATION_DECISION_BREAK : UACPI_ITERATION_DECISION_CONTINUE;
}

static bool is_skipped(const char *hid) {
    for (size_t i = 0; i < sizeof skipped / sizeof skipped[0]; i++)
        if (strcmp(hid, skipped[i]) == 0)
            return true;
    return false;
}

/* _UID as a number; 0 when it is anything else. */
static uint16_t uid_of(const uacpi_namespace_node_info *info) {
    if (!(info->flags & UACPI_NS_NODE_INFO_HAS_UID))
        return 0;
    uint32_t v = 0;
    for (const char *s = info->uid.value; *s; s++) {
        if (*s < '0' || *s > '9' || (v = v * 10 + (uint32_t)(*s - '0')) > UINT16_MAX)
            return 0;
    }
    return (uint16_t)v;
}

static void add_device(struct pltb_table *out, uacpi_namespace_node *node, const uacpi_namespace_node_info *info) {
    struct device d = {.table = out};
    d.id.hid = plat_hid_encode(info->hid.value, strlen(info->hid.value));
    if (d.id.hid == 0)
        return;
    if (info->flags & UACPI_NS_NODE_INFO_HAS_CID && info->cid.num_ids > 0)
        d.id.cid = plat_hid_encode(info->cid.ids[0].value, strlen(info->cid.ids[0].value));
    /* (hid, uid) names the device from here on, so it must be its alone. */
    uint16_t before = out->res_count;
    d.id.uid = uid_of(info);
    for (uint16_t i = 0; i < before; i++) {
        if (out->res[i].hid == d.id.hid && out->res[i].uid == d.id.uid) {
            d.id.uid++;
            i = UINT16_MAX; /* again from the first */
        }
    }
    if (uacpi_for_each_device_resource(node, "_CRS", on_resource, &d) != UACPI_STATUS_OK || d.full)
        out->res_count = before;
}

static uacpi_iteration_decision on_device(void *user, uacpi_namespace_node *node, uacpi_u32 depth) {
    (void)depth;
    uacpi_u32 sta = 0;
    if (uacpi_eval_sta(node, &sta) != UACPI_STATUS_OK)
        return UACPI_ITERATION_DECISION_NEXT_PEER;
    if (!(sta & ACPI_STA_RESULT_DEVICE_PRESENT)) /* absent, but maybe with children */
        return sta & ACPI_STA_RESULT_DEVICE_FUNCTIONING ? UACPI_ITERATION_DECISION_CONTINUE
                                                        : UACPI_ITERATION_DECISION_NEXT_PEER;
    uacpi_namespace_node_info *info;
    if (uacpi_get_namespace_node_info(node, &info) != UACPI_STATUS_OK)
        return UACPI_ITERATION_DECISION_CONTINUE;
    if (info->flags & UACPI_NS_NODE_INFO_HAS_HID && !is_skipped(info->hid.value))
        add_device(user, node, info);
    uacpi_free_namespace_node_info(info);
    return UACPI_ITERATION_DECISION_CONTINUE;
}

uacpi_status acpi_discover(struct pltb_table *out) {
    struct acpi_fadt *fadt;
    out->flags |= PLTB_FLAG_ACPI;
    if (uacpi_table_fadt(&fadt) == UACPI_STATUS_OK)
        out->sci_gsi = fadt->sci_int;
    return uacpi_namespace_for_each_child(uacpi_namespace_root(), on_device, UACPI_NULL, UACPI_OBJECT_DEVICE_BIT,
                                          UACPI_MAX_DEPTH_ANY, out);
}
