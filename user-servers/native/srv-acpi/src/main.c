/* srv-acpi: brings uACPI up on the machine's tables, tells srv-dev what
 * devices they describe, and keeps the ACPI events running. On a machine
 * with a device tree instead of ACPI it only does the telling. */
#include "acpi_backend.h"
#include "acpi_host.h"
#include "discover.h"
#include "fdt.h"

#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/ring.h>
#include <stdio.h>
#include <string.h>
#include <uacpi/event.h>
#include <uacpi/sleep.h>
#include <uacpi/acpi.h>
#include <uacpi/tables.h>
#include <uacpi/uacpi.h>

#define ACPI_CMD_OFF 1 /* platabi::ACPI_CMD_OFF */
#define PAGE_VA UINT64_C(0x590000000000)
#define SESSION_VA UINT64_C(0x591000000000)

static bool step(uacpi_status st, const char *what) {
    if (st == UACPI_STATUS_OK)
        return true;
    nm_log(what);
    nm_log(uacpi_status_to_string(st));
    return false;
}

/* The table as a reference to a page srv-dev may only read. 0: failed. */
static uint64_t table_page(const struct pltb_table *table) {
    int64_t frame = nm_frame_alloc(0);
    if (frame < 0)
        return 0;
    if (nm_map((uint64_t)frame, 1, PAGE_VA, NOMAD_MAP_CACHE_DEFAULT) < 0)
        return 0;
    pltb_encode_page(table, (uint8_t *)(uintptr_t)PAGE_VA);
    nm_unmap(PAGE_VA, PLTB_PAGE_BYTES);
    int64_t ref = nomad_cap_mint((uint64_t)frame, NOMAD_CAP_OWNED,
                                 NOMAD_RIGHT_READ | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
    return ref < 0 ? 0 : (uint64_t)ref;
}

static void tell_srv_dev(const struct pltb_table *table) {
    const struct nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, DEV_BRAND_PLATFORM, 0);
    struct nm_session s;
    uint64_t page = door ? table_page(table) : 0;
    if (page == 0 || nm_session_open(&s, door->handle, SESSION_VA) != 0) {
        nm_log("acpi: no way to srv-dev");
        return;
    }
    uint64_t data[4] = {DEV_OP_PLATFORM, 1, 0, 0}, reply[4] = {0};
    uint64_t caps[4] = {page, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    char line[64];
    if (nm_session_call(&s, data, caps, NULL, reply, NULL) != 0)
        snprintf(line, sizeof line, "acpi: srv-dev does not answer");
    else
        snprintf(line, sizeof line, "acpi: table sent st=%u new=%u", (unsigned)reply[1], (unsigned)reply[2]);
    nm_log(line);
    nm_session_close(&s);
}

#define VFCT_MAX_BYTES (1u << 20)

/* The firmware's VFCT (the video BIOS of adapters with no ROM of their
 * own) as a copy in a frame srv-dev may only read; srv-dev picks the
 * image of each function itself. Nothing to send when there is no VFCT. */
static void send_vfct(void) {
    uacpi_table vfct;
    if (uacpi_table_find_by_signature("VFCT", &vfct) != UACPI_STATUS_OK)
        return;
    uint32_t len = vfct.hdr->length;
    const struct nm_entry *door = nm_tranche_find(NM_ROLE_SERVICE, DEV_BRAND_PLATFORM, 0);
    unsigned order = 0;
    while (((uint64_t)PLTB_PAGE_BYTES << order) < len)
        order++;
    int64_t frame = door && len >= 64 && len <= VFCT_MAX_BYTES ? nm_frame_alloc(order) : -1;
    if (frame >= 0 && nm_map((uint64_t)frame, (uint64_t)1 << order, PAGE_VA, NOMAD_MAP_CACHE_DEFAULT) < 0)
        frame = -1;
    if (frame < 0) {
        uacpi_table_unref(&vfct);
        return;
    }
    memcpy((void *)(uintptr_t)PAGE_VA, vfct.ptr, len);
    uacpi_table_unref(&vfct);
    nm_unmap(PAGE_VA, (uint64_t)PLTB_PAGE_BYTES << order);
    int64_t ref = nomad_cap_mint((uint64_t)frame, NOMAD_CAP_OWNED,
                                 NOMAD_RIGHT_READ | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
    struct nm_session s;
    if (ref < 0 || nm_session_open(&s, door->handle, SESSION_VA) != 0)
        return;
    uint64_t data[4] = {DEV_OP_PLATFORM, 2, 1, len}, reply[4] = {0};
    uint64_t caps[4] = {(uint64_t)ref, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    nm_log(nm_session_call(&s, data, caps, NULL, reply, NULL) == 0 && reply[1] == 0 ? "acpi: vfct sent"
                                                                                       : "acpi: vfct refused");
    nm_session_close(&s);
}

static bool from_device_tree(struct pltb_table *table) {
    uint64_t phys = be_dtb();
    if (phys == 0)
        return false;
    uint64_t page = phys / PLTB_PAGE_BYTES, off = phys % PLTB_PAGE_BYTES;
    const uint8_t *head = be_map(page, 1);
    if (!head || off > PLTB_PAGE_BYTES - 8)
        return false;
    const uint8_t *size_at = head + off + 4;
    uint64_t size = (uint64_t)size_at[0] << 24 | size_at[1] << 16 | size_at[2] << 8 | size_at[3];
    size_t pages = (size_t)((off + size + PLTB_PAGE_BYTES - 1) / PLTB_PAGE_BYTES);
    const uint8_t *all = be_map(page, pages);
    return all && fdt_scan_into_pltb(all + off, size, table) == FDT_OK;
}

/* The file server's time to put the volumes on their media. */
#define SYNC_MS 30000

static volatile bool power_button;

/* Runs where the main thread waits for the SCI: only notes the press. */
static uacpi_interrupt_ret on_power_button(uacpi_handle ctx) {
    (void)ctx;
    power_button = true;
    return UACPI_INTERRUPT_HANDLED;
}

/* The firmware's way off: _PTS, then the S5 value into PM1x_CNT. Returns
 * only when the machine stayed on. */
static void power_off(void) {
    nm_log("acpi: power off");
    if (step(uacpi_prepare_for_sleep_state(UACPI_SLEEP_STATE_S5), "acpi: _PTS failed"))
        (void)step(uacpi_enter_sleep_state(UACPI_SLEEP_STATE_S5), "acpi: S5 failed");
}

int main(void) {
    static struct pltb_table table;
    if (be_rsdp() == 0) {
        if (!from_device_tree(&table)) {
            nm_log("acpi: neither ACPI nor a device tree");
            return 1;
        }
        tell_srv_dev(&table);
        return 0;
    }
    if (!step(uacpi_initialize(0), "acpi: initialize failed") ||
        !step(uacpi_namespace_load(), "acpi: namespace load failed") ||
        !step(uacpi_namespace_initialize(), "acpi: namespace init failed"))
        return 1;
    nm_log("acpi: up");
    if (step(acpi_discover(&table), "acpi: discovery failed")) {
        char line[64];
        for (uint16_t i = 0; i < table.res_count; i++) {
            const struct pltb_res *r = &table.res[i];
            snprintf(line, sizeof line, "acpi: %08x.%u k%u %llx", (unsigned)r->hid, r->uid, r->kind,
                     (unsigned long long)r->phys);
            nm_log(line);
        }
        tell_srv_dev(&table);
    }
    send_vfct();
    if (!step(uacpi_install_fixed_event_handler(UACPI_FIXED_EVENT_POWER_BUTTON, on_power_button, NULL),
              "acpi: no power button"))
        nm_log("acpi: the power button is not ours");
    for (;;) {
        (void)acpi_host_poll(60000);
        uint64_t word;
        bool off = false;
        while (be_command(&word))
            off |= word == ACPI_CMD_OFF; /* the asker has synced the volumes */
        if (power_button) {
            power_button = false;
            off = true;
            if (!be_sync_volumes(SYNC_MS))
                nm_log("acpi: the volumes did not sync in time");
        }
        if (off)
            power_off();
    }
}
