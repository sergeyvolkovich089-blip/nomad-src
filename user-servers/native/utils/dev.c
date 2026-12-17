/* devtree: the machine's devices as SRV.Dev's catalog sees them — PCI
 * functions under the bridges whose bus they sit on, platform devices (from
 * srv-acpi), software providers; each with its state, its driver and its
 * catalog name (net0, input1). Read-only: the manifest grants "devices",
 * whose badge SRV.Dev answers only the catalog words.
 *
 *   devtree          the tree
 *   devtree -l       one flat table (every column, no indentation)
 */
#include "utils.h"

#include <nomad/nm.h>
#include <nomad/pad.h>
#include <stdio.h>
#include <string.h>

/* Clear of the pad ring and the other utilities' windows. */
#define DEV_RING_VA UINT64_C(0x660000000000)
#define DEV_PAGE_VA UINT64_C(0x660000100000)

/* The deepest bridge nesting drawn (a deeper chain is cut, not looped). */
#define DEPTH_MAX 8

static const char *state_text(uint8_t s) {
    switch (s) {
    case NM_DEV_STATE_PRESENT: return "present";
    case NM_DEV_STATE_RUNNING: return "running";
    case NM_DEV_STATE_DEAD: return "dead";
    default: return "?";
    }
}

/* The PCI base class (and the common subclasses) in words. */
static const char *pci_class_text(uint32_t code) {
    unsigned base = code >> 16 & 0xFF, sub = code >> 8 & 0xFF;
    switch (base) {
    case 0x01: return sub == 0x06 ? "SATA" : sub == 0x08 ? "NVMe" : "storage";
    case 0x02: return "network";
    case 0x03: return "display";
    case 0x04: return "multimedia";
    case 0x05: return "memory";
    case 0x06: return sub == 0x00 ? "host bridge" : sub == 0x01 ? "ISA bridge" : sub == 0x04 ? "PCI bridge" : "bridge";
    case 0x07: return "comm";
    case 0x08: return "system";
    case 0x09: return "input";
    case 0x0C: return sub == 0x03 ? "USB" : sub == 0x05 ? "SMBus" : "serial bus";
    case 0x0D: return "wireless";
    case 0x10: return "crypto";
    case 0x11: return "signal";
    case 0xFF: return "other";
    default: return "?";
    }
}

static const char *serving_text(uint32_t class, char *buf, size_t cap) {
    switch (class) {
    case 0: return "";
    case NM_DEV_CLASS_STREAM: return "stream";
    case NM_DEV_CLASS_BLOCK: return "block";
    case NM_DEV_CLASS_NET: return "net";
    case NM_DEV_CLASS_RTC: return "rtc";
    case NM_DEV_CLASS_POWER: return "power";
    case NM_DEV_CLASS_INPUT: return "input";
    case NM_DEV_CLASS_DISPLAY: return "display";
    default: snprintf(buf, cap, "%04x:%04x", class >> 16, class & 0xFFFF); return buf;
    }
}

/* A PnP id from its compressed EISA word ("PNP0B00"); hex when it is not one. */
static void eisa_text(uint32_t id, char out[12]) {
    uint8_t b0 = (uint8_t)id, b1 = (uint8_t)(id >> 8), b2 = (uint8_t)(id >> 16), b3 = (uint8_t)(id >> 24);
    char c1 = (char)('@' + (b0 >> 2 & 0x1F)), c2 = (char)('@' + ((b0 & 3) << 3 | b1 >> 5)), c3 = (char)('@' + (b1 & 0x1F));
    if (c1 < 'A' || c1 > 'Z' || c2 < 'A' || c2 > 'Z' || c3 < 'A' || c3 > 'Z') {
        snprintf(out, 12, "%08x", id);
        return;
    }
    snprintf(out, 12, "%c%c%c%02X%02X", c1, c2, c3, b2, b3);
}

/* A NUL-padded fixed field as a string. */
static void field(const char *src, char out[NM_DEV_NAME_LEN + 1]) {
    memcpy(out, src, NM_DEV_NAME_LEN);
    out[NM_DEV_NAME_LEN] = '\0';
}

/* The node's identity: BDF, PnP id with _UID, or the provider's index. */
static void id_text(const struct nm_dev_tree_record *r, char *out, size_t cap) {
    if (r->source == NM_DEV_SOURCE_PCI) {
        snprintf(out, cap, "%02x:%02x.%u", (unsigned)(r->id >> 8 & 0xFF), (unsigned)(r->id >> 3 & 0x1F),
                 (unsigned)(r->id & 7));
    } else if (r->source == NM_DEV_SOURCE_PLATFORM) {
        char pnp[12];
        eisa_text((uint32_t)(r->id >> 16), pnp);
        snprintf(out, cap, "%s/%u", pnp, (unsigned)(r->id & 0xFFFF));
    } else {
        snprintf(out, cap, "provider %u", (unsigned)(r->id & 0xFFFFFFFF));
    }
}

/* The node's "what": vendor:device and class, or the source. */
static void what_text(const struct nm_dev_tree_record *r, char *out, size_t cap) {
    if (r->source == NM_DEV_SOURCE_PCI) {
        if (r->header_type == 1 && r->secondary_bus)
            snprintf(out, cap, "%04x:%04x %s -> bus %02x", r->vendor, r->device, pci_class_text(r->class_code),
                     r->secondary_bus);
        else
            snprintf(out, cap, "%04x:%04x %s", r->vendor, r->device, pci_class_text(r->class_code));
    } else {
        snprintf(out, cap, "%s", r->source == NM_DEV_SOURCE_PLATFORM ? "platform" : "software");
    }
}

static void driver_text(const struct nm_dev_tree_record *r, char *out, size_t cap) {
    char name[NM_DEV_NAME_LEN + 1];
    field(r->driver, name);
    if (!name[0])
        snprintf(out, cap, "-");
    else if (r->driver_task)
        snprintf(out, cap, "%s (task %llu)", name, (unsigned long long)r->driver_task);
    else
        snprintf(out, cap, "%s", name);
}

static void row(struct pad *out, const struct nm_dev_tree_record *r, unsigned depth) {
    char id[40], indented[64], what[64], drv[48], role[24], cls[16], name[NM_DEV_NAME_LEN + 1];
    id_text(r, id, sizeof id);
    snprintf(indented, sizeof indented, "%*s%s", (int)(depth * 2), "", id);
    what_text(r, what, sizeof what);
    driver_text(r, drv, sizeof drv);
    field(r->name, name);
    const char *serving = serving_text(r->serving_class, cls, sizeof cls);
    if (name[0])
        snprintf(role, sizeof role, "%s", name);
    else
        snprintf(role, sizeof role, "%s", serving[0] ? serving : "-");
    pad_table_row(out, (const char *[]){indented, what, state_text(r->state), drv, role});
}

/* Depth-first: the children of `parent`, each followed by its own. */
static void walk(struct pad *out, const struct nm_dev_tree_record *recs, unsigned count, uint64_t parent,
                 unsigned depth) {
    if (depth > DEPTH_MAX)
        return;
    for (unsigned i = 0; i < count; i++) {
        if (recs[i].parent != parent)
            continue;
        row(out, &recs[i], depth);
        if (recs[i].source == NM_DEV_SOURCE_PCI && recs[i].header_type == 1)
            walk(out, recs, count, recs[i].id, depth + 1);
    }
}

int devtree(struct pad *out, int argc, char **argv) {
    bool flat = false;
    if (argc == 1 && strcmp(argv[0], "-l") == 0) {
        flat = true;
    } else if (argc != 0) {
        pad_text(out, PAD_ERROR, "usage: devtree [-l]");
        return 2;
    }
    struct nm_session s;
    if (nm_dev_open(&s, DEV_RING_VA) != 0) {
        pad_text(out, PAD_ERROR, "devtree: no device catalog door (the manifest grants service \"devices\")");
        return 1;
    }
    const struct nm_dev_tree_header *head;
    const struct nm_dev_tree_record *recs;
    int64_t st = nm_dev_tree(&s, DEV_PAGE_VA, &head, &recs);
    if (st != (int64_t)NM_DEV_OK) {
        pad_text(out, PAD_ERROR, "devtree: %s",
                 st < 0                                 ? "the device manager did not answer"
                 : st == (int64_t)NM_DEV_E_REFUSED      ? "refused"
                 : st == (int64_t)NM_DEV_E_NO_MEMORY    ? "the device manager is out of memory"
                                                        : "the device manager does not know this word (too old)");
        nm_session_close(&s);
        return 1;
    }
    if (!head) {
        pad_text(out, PAD_DIM, "no devices");
        nm_session_close(&s);
        return 0;
    }
    unsigned count = (unsigned)head->count;
    if (pad_table_begin(out, 5, (const char *[]){"DEVICE", "WHAT", "STATE", "DRIVER", "NAME"}) == 0) {
        if (flat) {
            for (unsigned i = 0; i < count; i++)
                row(out, &recs[i], 0);
        } else {
            walk(out, recs, count, NM_DEV_TREE_ROOT, 0);
            /* A node whose parent is not in the page (cut off by the page's
             * size) is still shown, at the root. */
            for (unsigned i = 0; i < count; i++) {
                bool found = recs[i].parent == NM_DEV_TREE_ROOT;
                for (unsigned j = 0; j < count && !found; j++)
                    found = recs[j].id == recs[i].parent;
                if (!found)
                    row(out, &recs[i], 0);
            }
        }
        pad_table_end(out);
    }
    if (head->total > head->count)
        pad_text(out, PAD_DIM, "%llu more not shown", (unsigned long long)(head->total - head->count));
    nm_unmap(DEV_PAGE_VA, 4096);
    nm_session_close(&s);
    return 0;
}
