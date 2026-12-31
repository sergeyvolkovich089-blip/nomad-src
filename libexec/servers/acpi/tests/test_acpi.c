/* uACPI over src/host.c on a fake machine: tables and AML written by hand,
 * a policy that refuses the keyboard port, and a power-off to watch. */
#include "acpi_backend.h"
#include "acpi_host.h"
#include "discover.h"
#include "fdt.h"
#include "gpu.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uacpi/acpi.h>
#include <uacpi/event.h>
#include <uacpi/kernel_api.h>
#include <uacpi/sleep.h>
#include <uacpi/uacpi.h>

#define CHECK(x)                                                         \
    do {                                                                 \
        if (!(x)) {                                                      \
            fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #x); \
            exit(1);                                                     \
        }                                                                \
    } while (0)
#define OK(x)                                                                                              \
    do {                                                                                                   \
        uacpi_status st_ = (x);                                                                            \
        if (st_ != UACPI_STATUS_OK) {                                                                      \
            fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #x, uacpi_status_to_string(st_));        \
            exit(1);                                                                                       \
        }                                                                                                  \
    } while (0)

/* --- The fake machine ------------------------------------------------------ */

#define RAM_PHYS UINT64_C(0x1000000)
#define RAM_BYTES 0x10000u
#define RSDP_OFF 0x14u /* as OVMF: not page-aligned */
#define XSDT_OFF 0x1000u
#define FADT_OFF 0x2000u
#define FACS_OFF 0x3000u
#define DSDT_OFF 0x4000u
#define NVS_OFF 0x5000u
#define NVS_VALUE 0xC0DEF00Du

static _Alignas(4096) uint8_t ram[RAM_BYTES];
static _Alignas(4096) uint8_t config[4096];
static unsigned map_calls, unmap_calls, pts_value, sci_acks;
static uint16_t pm1_sts, pm1_en, pm1_cnt, slept_with;
static bool sci_pending;
static char last_log[200];

uint64_t be_rsdp(void) { return RAM_PHYS + RSDP_OFF; }
uint64_t be_dtb(void) { return 0; }

void *be_map(uint64_t page, size_t pages) {
    map_calls++;
    uint64_t base = page * 4096;
    if (base < RAM_PHYS || base + pages * 4096 > RAM_PHYS + RAM_BYTES)
        return NULL;
    return ram + (base - RAM_PHYS);
}

void be_unmap(void *va, size_t pages) {
    (void)va;
    (void)pages;
    unmap_calls++;
}

int64_t be_io_open(uint16_t base, uint32_t count) {
    (void)count;
    return base == 0x60 ? -1 : base;
}

bool be_io_read(int64_t io, uint32_t offset, unsigned width, uint32_t *value) {
    (void)width;
    switch (io + offset) {
    case 0x600: *value = pm1_sts; break;
    case 0x602: *value = pm1_en; break;
    case 0x604: *value = pm1_cnt; break;
    default: *value = 0;
    }
    return true;
}

bool be_io_write(int64_t io, uint32_t offset, unsigned width, uint32_t value) {
    (void)width;
    switch (io + offset) {
    case 0x500: pts_value = value; break;
    case 0x600: pm1_sts &= (uint16_t)~value; break; /* write 1 to clear */
    case 0x602: pm1_en = (uint16_t)value; break;
    case 0x604:
        pm1_cnt = (uint16_t)value;
        if (value & 1u << 13) /* SLP_EN */
            slept_with = (uint16_t)value;
        break;
    default: break;
    }
    return true;
}

volatile void *be_config(uint16_t bdf, bool *read_only) {
    *read_only = true;
    return bdf == 0 ? config : NULL;
}

bool be_command(uint64_t *word) { (void)word; return false; }
bool be_irq_attach(uint32_t gsi, bool level, bool low) { (void)level; (void)low; return gsi == 9; }
bool be_irq_wait(uint32_t ms) {
    if (!sci_pending && ms)
        be_sleep_ms(ms);
    bool fired = sci_pending;
    sci_pending = false;
    return fired;
}
void be_irq_done(void) { sci_acks++; }

/* A clock of its own: uACPI waits ten seconds for a power-off. */
static uint64_t clock_ns;
uint64_t be_now_ns(void) { return clock_ns += 10000; }
void be_sleep_ms(uint64_t ms) { clock_ns += ms * 1000000; }
void be_log(const char *line) {
    snprintf(last_log, sizeof last_log, "%s", line);
    fprintf(stderr, "  %s\n", line);
}

/* --- Its tables -------------------------------------------------------------- */

static void checksum(void *table, size_t len, uint8_t *sum) {
    uint8_t s = 0;
    *sum = 0;
    for (size_t i = 0; i < len; i++)
        s = (uint8_t)(s + ((uint8_t *)table)[i]);
    *sum = (uint8_t)-s;
}

static void finish(struct acpi_sdt_hdr *h, const char *sig, size_t len, uint8_t rev) {
    memcpy(h->signature, sig, 4);
    h->length = (uint32_t)len;
    h->revision = rev;
    memcpy(h->oemid, "NOMAD ", 6);
    checksum(h, len, &h->checksum);
}

#define DWORD(v) (uint8_t)(v), (uint8_t)((v) >> 8), (uint8_t)((v) >> 16), (uint8_t)((v) >> 24)

static const uint8_t aml[] = {
    /* Name (_S5, Package () {5, 5, 0, 0}) */
    0x08, '_', 'S', '5', '_', 0x12, 0x08, 0x04, 0x0A, 5, 0x0A, 5, 0x00, 0x00,
    /* OperationRegion (OKIO, SystemIO, 0x500, 0x10); Field: FLD0, 8 */
    0x5B, 0x80, 'O', 'K', 'I', 'O', 0x01, 0x0B, 0x00, 0x05, 0x0A, 0x10,
    0x5B, 0x81, 0x0B, 'O', 'K', 'I', 'O', 0x01, 'F', 'L', 'D', '0', 8,
    /* Method (_PTS, 1) {Store (Arg0, FLD0)} */
    0x14, 0x0C, '_', 'P', 'T', 'S', 0x01, 0x70, 0x68, 'F', 'L', 'D', '0',
    /* OperationRegion (KBIO, SystemIO, 0x60, 1); Field: KBDF, 8; TKBD */
    0x5B, 0x80, 'K', 'B', 'I', 'O', 0x01, 0x0A, 0x60, 0x01,
    0x5B, 0x81, 0x0B, 'K', 'B', 'I', 'O', 0x01, 'K', 'B', 'D', 'F', 8,
    0x14, 0x0B, 'T', 'K', 'B', 'D', 0x00, 0xA4, 'K', 'B', 'D', 'F',
    /* OperationRegion (NVSM, SystemMemory, ..., 0x10); Field: NVSF, 32; TNVS */
    0x5B, 0x80, 'N', 'V', 'S', 'M', 0x00, 0x0C, DWORD(RAM_PHYS + NVS_OFF), 0x0A, 0x10,
    0x5B, 0x81, 0x0B, 'N', 'V', 'S', 'M', 0x03, 'N', 'V', 'S', 'F', 32,
    0x14, 0x0B, 'T', 'N', 'V', 'S', 0x00, 0xA4, 'N', 'V', 'S', 'F',
    /* OperationRegion (FARM, SystemMemory, 0x80000000, 0x10); TFAR */
    0x5B, 0x80, 'F', 'A', 'R', 'M', 0x00, 0x0C, DWORD(0x80000000u), 0x0A, 0x10,
    0x5B, 0x81, 0x0B, 'F', 'A', 'R', 'M', 0x03, 'F', 'A', 'R', 'F', 32,
    0x14, 0x0B, 'T', 'F', 'A', 'R', 0x00, 0xA4, 'F', 'A', 'R', 'F',
#define HID(a, b) 0x08, '_', 'H', 'I', 'D', 0x0C, 0x41, 0xD0, a, b
#define CRS_MEM(base, len)                                                                           \
    0x08, '_', 'C', 'R', 'S', 0x11, 0x11, 0x0A, 14, 0x86, 0x09, 0x00, 0x01, DWORD(base), DWORD(len), 0x79, 0x00
    /* Device (SER0): PNP0501, _UID 2, ports 0x2F8..0x2FF, IRQ 4 */
    0x5B, 0x82, 0x2C, 'S', 'E', 'R', '0', HID(0x05, 0x01), 0x08, '_', 'U', 'I', 'D', 0x0A, 2,
    0x08, '_', 'C', 'R', 'S', 0x11, 0x10, 0x0A, 13,
    0x47, 0x01, 0xF8, 0x02, 0xF8, 0x02, 0x01, 0x08, 0x22, 0x10, 0x00, 0x79, 0x00,
    /* Device (GONE): the same _HID, _STA 0 */
    0x5B, 0x82, 0x2C, 'G', 'O', 'N', 'E', HID(0x05, 0x01), 0x08, '_', 'S', 'T', 'A', 0x00,
    CRS_MEM(0xFEBF0000u, 0x1000),
    /* Device (VIRT): "LNRO0005" compatible with PNP0D15 */
    0x5B, 0x82, 0x35, 'V', 'I', 'R', 'T', 0x08, '_', 'H', 'I', 'D', 0x0D, 'L', 'N', 'R', 'O', '0', '0', '0', '5', 0,
    0x08, '_', 'C', 'I', 'D', 0x0C, 0x41, 0xD0, 0x0D, 0x15, CRS_MEM(0xFEBF1010u, 0x20),
    /* Device (VIR2): the same two again: its _UID must be told apart */
    0x5B, 0x82, 0x35, 'V', 'I', 'R', '2', 0x08, '_', 'H', 'I', 'D', 0x0D, 'L', 'N', 'R', 'O', '0', '0', '0', '5', 0,
    0x08, '_', 'C', 'I', 'D', 0x0C, 0x41, 0xD0, 0x0D, 0x15, CRS_MEM(0xFEBF2000u, 0x20),
    /* Device (MBRD): PNP0C02, not for drivers */
    0x5B, 0x82, 0x26, 'M', 'B', 'R', 'D', HID(0x0C, 0x02), CRS_MEM(0xFEBF3000u, 0x1000),
};

static void build_machine(void) {
    struct acpi_rsdp *rsdp = (void *)(ram + RSDP_OFF);
    memcpy(rsdp->signature, "RSD PTR ", 8);
    memcpy(rsdp->oemid, "NOMAD ", 6);
    rsdp->revision = 2;
    rsdp->length = sizeof *rsdp;
    rsdp->xsdt_addr = RAM_PHYS + XSDT_OFF;
    checksum(rsdp, 20, &rsdp->checksum);
    checksum(rsdp, sizeof *rsdp, &rsdp->extended_checksum);

    struct acpi_xsdt *xsdt = (void *)(ram + XSDT_OFF);
    uint64_t fadt_at = RAM_PHYS + FADT_OFF;
    memcpy((uint8_t *)xsdt + sizeof(struct acpi_sdt_hdr), &fadt_at, 8);
    finish(&xsdt->hdr, "XSDT", sizeof(struct acpi_sdt_hdr) + 8, 1);

    struct acpi_fadt *fadt = (void *)(ram + FADT_OFF);
    fadt->x_dsdt = RAM_PHYS + DSDT_OFF;
    fadt->x_firmware_ctrl = RAM_PHYS + FACS_OFF;
    fadt->sci_int = 9;
    fadt->pm1a_evt_blk = 0x600;
    fadt->pm1_evt_len = 4;
    fadt->pm1a_cnt_blk = 0x604;
    fadt->pm1_cnt_len = 2;
    fadt->pm_tmr_blk = 0x608;
    fadt->pm_tmr_len = 4;
    finish(&fadt->hdr, "FACP", sizeof *fadt, 6);

    struct acpi_facs *facs = (void *)(ram + FACS_OFF);
    memcpy(facs->signature, "FACS", 4);
    facs->length = sizeof *facs;

    uint8_t *dsdt = ram + DSDT_OFF;
    memcpy(dsdt + sizeof(struct acpi_sdt_hdr), aml, sizeof aml);
    finish((struct acpi_sdt_hdr *)dsdt, "DSDT", sizeof(struct acpi_sdt_hdr) + sizeof aml, 2);

    uint32_t v = NVS_VALUE;
    memcpy(ram + NVS_OFF, &v, 4);
    pm1_cnt = 1; /* SCI_EN: the firmware left ACPI mode on */
}

/* --- Tests ---------------------------------------------------------------------- */

static void test_mapping_is_cached(void) {
    unsigned before = map_calls;
    uint8_t *a = uacpi_kernel_map(RAM_PHYS + 0x9010, 0x10);
    CHECK(a == ram + 0x9010);
    uint8_t *b = uacpi_kernel_map(RAM_PHYS + 0x9FF0, 0x10);
    CHECK(b == ram + 0x9FF0 && map_calls == before + 1);
    uacpi_kernel_unmap(a, 0x10);
    uacpi_kernel_unmap(b, 0x10);
    CHECK(unmap_calls == 0);
    CHECK(uacpi_kernel_map(RAM_PHYS + 0x9000, 1) == ram + 0x9000 && map_calls == before + 1);
    uacpi_kernel_unmap(ram + 0x9000, 1);
    /* A range that crosses a page takes both. */
    CHECK(uacpi_kernel_map(RAM_PHYS + 0xAFFF, 2) == ram + 0xAFFF);
    uacpi_kernel_unmap(ram + 0xAFFF, 2);
    CHECK(uacpi_kernel_map(0x1000, 4) == UACPI_MAP_FAILED);
    CHECK(uacpi_kernel_map(UINT64_MAX - 4, 16) == UACPI_MAP_FAILED);
    CHECK(uacpi_kernel_map(RAM_PHYS, SIZE_MAX) == UACPI_MAP_FAILED);
}

static void test_ports_stay_inside(void) {
    uacpi_handle io, again;
    uacpi_u32 v32;
    uacpi_u8 v8;
    OK(uacpi_kernel_io_map(0x700, 4, &io));
    OK(uacpi_kernel_io_map(0x700, 4, &again));
    CHECK(io == again);
    OK(uacpi_kernel_io_read32(io, 0, &v32));
    CHECK(uacpi_kernel_io_read32(io, 1, &v32) == UACPI_STATUS_INVALID_ARGUMENT);
    CHECK(uacpi_kernel_io_read8(io, 4, &v8) == UACPI_STATUS_INVALID_ARGUMENT);
    CHECK(uacpi_kernel_io_write8(io, SIZE_MAX, 0) == UACPI_STATUS_INVALID_ARGUMENT);
    CHECK(uacpi_kernel_io_map(0xFFFF, 2, &io) == UACPI_STATUS_INVALID_ARGUMENT);
    CHECK(uacpi_kernel_io_map(0x60, 1, &io) == UACPI_STATUS_DENIED);
}

static void test_config_space(void) {
    uacpi_handle dev;
    uacpi_u16 v = 0;
    uacpi_u32 v32;
    config[0] = 0x86;
    config[1] = 0x80;
    OK(uacpi_kernel_pci_device_open((uacpi_pci_address){0}, &dev));
    OK(uacpi_kernel_pci_read16(dev, 0, &v));
    CHECK(v == 0x8086);
    CHECK(uacpi_kernel_pci_read16(dev, 1, &v) == UACPI_STATUS_INVALID_ARGUMENT);
    CHECK(uacpi_kernel_pci_read32(dev, 4096, &v32) == UACPI_STATUS_INVALID_ARGUMENT);
    CHECK(uacpi_kernel_pci_write16(dev, 4, 7) == UACPI_STATUS_DENIED && config[4] == 0);
    CHECK(uacpi_kernel_pci_device_open((uacpi_pci_address){.bus = 5}, &dev) == UACPI_STATUS_DENIED);
    CHECK(uacpi_kernel_pci_device_open((uacpi_pci_address){.segment = 1}, &dev) == UACPI_STATUS_NOT_FOUND);
}

static char order[8];
static uacpi_handle item_a, item_b;

static void second(uacpi_handle ctx) { strcat(order, ctx); }
static void first(uacpi_handle ctx) {
    strcat(order, ctx);
    /* A handler may reuse its own item and schedule more. */
    uacpi_kernel_schedule_work(UACPI_WORK_NOTIFICATION, item_a, second, "c");
}

static void test_work_runs_in_order(void) {
    item_a = uacpi_kernel_create_work_item();
    item_b = uacpi_kernel_create_work_item();
    uacpi_kernel_schedule_work(UACPI_WORK_GPE_EXECUTION, item_a, first, "a");
    uacpi_kernel_schedule_work(UACPI_WORK_NOTIFICATION, item_b, second, "b");
    CHECK(order[0] == 0);
    CHECK(acpi_host_poll(1000)); /* pending work: no sleep */
    CHECK(strcmp(order, "abc") == 0);
    CHECK(!acpi_host_poll(0));
    uacpi_kernel_free_work_item(item_a);
    uacpi_kernel_free_work_item(item_b);
}

static void test_semaphore(void) {
    uacpi_handle sem = uacpi_kernel_create_semaphore(1);
    OK(uacpi_kernel_wait_for_semaphore(sem, 0));
    CHECK(uacpi_kernel_wait_for_semaphore(sem, 0) == UACPI_STATUS_TIMEOUT);
    uint64_t t = be_now_ns();
    CHECK(uacpi_kernel_wait_for_semaphore(sem, 20) == UACPI_STATUS_TIMEOUT);
    CHECK(be_now_ns() - t >= 20000000);
    uacpi_kernel_signal_semaphore(sem);
    OK(uacpi_kernel_wait_for_semaphore(sem, 0xFFFF));
    uacpi_kernel_free_semaphore(sem);
}

static void test_discovery(void) {
    static struct pltb_table t;
    OK(acpi_discover(&t));
    CHECK(t.flags == PLTB_FLAG_ACPI && t.sci_gsi == 9);
    CHECK(t.res_count == 4);
    const struct pltb_res *r = t.res;
    uint32_t uart = plat_eisa_id("PNP0501", 7), virt = plat_hid_encode("LNRO0005", 8);
    CHECK(r[0].hid == uart && r[0].uid == 2 && r[0].kind == PLTB_RES_IOPORT && r[0].phys == 0x2F8 && r[0].len == 8);
    CHECK(r[1].hid == uart && r[1].uid == 2 && r[1].kind == PLTB_RES_IRQ && r[1].phys == 4 && r[1].irq_flags == 0);
    CHECK(r[2].hid == virt && r[2].uid == 0 && r[2].cid == plat_eisa_id("PNP0D15", 7));
    CHECK(r[2].kind == PLTB_RES_MMIO && r[2].phys == 0xFEBF1010 && r[2].len == 0x20);
    CHECK(r[3].hid == virt && r[3].uid == 1 && r[3].phys == 0xFEBF2000);

    /* The bytes include/abi/devabi/src/pltb.rs reads. */
    uint8_t page[PLTB_PAGE_BYTES];
    CHECK(pltb_encode_page(&t, page) == 16 + 4 * 32);
    CHECK(memcmp(page, "PLTB\1\0\1\0\4\0\0\0\x09\0\0\0", 16) == 0);
    CHECK(memcmp(page + 16 + 64 + 12, "\x41\xD0\x0D\x15\x10\x10\xBF\xFE", 8) == 0);

    /* Too little room for a device: none of it goes in. */
    t.res_count = PLTB_MAX_RES - 1;
    for (uint16_t i = 0; i < t.res_count; i++)
        t.res[i] = (struct pltb_res){.hid = 1, .kind = PLTB_RES_IRQ, .phys = i, .len = 1};
    OK(acpi_discover(&t));
    CHECK(t.res_count == PLTB_MAX_RES);
    CHECK(t.res[PLTB_MAX_RES - 1].hid == virt);
}

static void test_device_tree(const char *path) {
    static _Alignas(8) uint8_t blob[1 << 20];
    static struct pltb_table t;
    FILE *f = fopen(path, "rb");
    CHECK(f);
    size_t n = fread(blob, 1, sizeof blob, f);
    fclose(f);
    CHECK(fdt_scan_into_pltb(blob, n, &t) == FDT_OK);
    CHECK(t.flags == PLTB_FLAG_DTB && t.res_count > 0);
    bool uart = false, line = false; /* QEMU's arm64 virt: the PL011 at 0x9000000, SPI 1 */
    for (uint16_t i = 0; i < t.res_count; i++)
        if (t.res[i].hid == plat_hid_encode("arm,pl011", 9)) {
            uart |= t.res[i].kind == PLTB_RES_MMIO && t.res[i].phys == 0x9000000;
            line |= t.res[i].kind == PLTB_RES_IRQ && t.res[i].phys == 33;
        }
    CHECK(uart && line);
    CHECK(fdt_scan_into_pltb(blob, n / 2, &t) != FDT_OK);
}

static unsigned presses;
static uacpi_interrupt_ret on_button(uacpi_handle ctx) {
    (void)ctx;
    presses++;
    return UACPI_INTERRUPT_HANDLED;
}

/* A VFCT with two adapters' images: the one asked for, nobody else's. */
static void test_vfct(void) {
    static uint8_t t[512];
    memset(t, 0, sizeof t);
    memcpy(t, "VFCT", 4);
    uint32_t at = 36 + 16 + 4 + 4 + 16;
    t[36 + 16] = (uint8_t)at; /* VBIOSImageOffset */
    struct { uint8_t bus, dev, fn; uint16_t ven, dev_id; uint32_t n; } imgs[2] = {
        {0, 1, 0, 0x1002, 0x15D8, 0x40},
        {6, 0, 0, 0x1002, 0x1638, 0x30},
    };
    uint32_t off = at;
    for (int i = 0; i < 2; i++) {
        uint8_t *h = t + off;
        h[0] = imgs[i].bus; h[4] = imgs[i].dev; h[8] = imgs[i].fn;
        h[12] = imgs[i].ven & 0xFF; h[13] = imgs[i].ven >> 8;
        h[14] = imgs[i].dev_id & 0xFF; h[15] = imgs[i].dev_id >> 8;
        h[24] = (uint8_t)imgs[i].n;
        memset(h + 28, 0x10 + i, imgs[i].n);
        off += 28 + imgs[i].n;
    }
    t[4] = (uint8_t)off; t[5] = off >> 8;
    const uint8_t *img = NULL;
    struct gpu_id b = {6, 0, 0, 0x1002, 0x1638};
    CHECK(vfct_image(t, sizeof t, &b, &img) == 0x30 && img[0] == 0x11 && img == t + 28 + at + 0x40 + 28);
    struct gpu_id a = {0, 1, 0, 0x1002, 0x15D8};
    CHECK(vfct_image(t, sizeof t, &a, &img) == 0x40 && img[0] == 0x10);
    /* Right slot, wrong silicon; wrong slot; another vendor. */
    struct gpu_id no[] = {{6, 0, 0, 0x1002, 0x15D8}, {6, 0, 1, 0x1002, 0x1638}, {6, 0, 0, 0x10DE, 0x1638}};
    for (unsigned i = 0; i < 3; i++)
        CHECK(vfct_image(t, sizeof t, &no[i], &img) == 0);
    /* An image that runs past the table is no image. */
    uint8_t cut[512];
    memcpy(cut, t, sizeof cut);
    cut[4] = (uint8_t)(off - 8);
    CHECK(vfct_image(cut, sizeof cut, &b, &img) == 0);
    /* Not a VFCT. */
    memcpy(cut, "SSDT", 4);
    CHECK(vfct_image(cut, sizeof cut, &a, &img) == 0);
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    build_machine();
    test_mapping_is_cached();
    test_ports_stay_inside();
    test_config_space();
    test_work_runs_in_order();
    test_semaphore();
    test_vfct();

    OK(uacpi_initialize(0));
    OK(uacpi_namespace_load());
    OK(uacpi_namespace_initialize());

    uacpi_u64 v = 0;
    OK(uacpi_eval_simple_integer(NULL, "\\TNVS", &v));
    CHECK(v == NVS_VALUE);

    /* Refused windows are AML errors, and the interpreter lives on. */
    CHECK(uacpi_eval_simple_integer(NULL, "\\TKBD", &v) != UACPI_STATUS_OK);
    CHECK(uacpi_eval_simple_integer(NULL, "\\TFAR", &v) != UACPI_STATUS_OK);
    OK(uacpi_eval_simple_integer(NULL, "\\TNVS", &v));

    test_discovery();
    test_device_tree(argv[1]);

    /* The power button through the SCI. */
    OK(uacpi_install_fixed_event_handler(UACPI_FIXED_EVENT_POWER_BUTTON, on_button, NULL));
    CHECK(pm1_en & 1u << 8);
    pm1_sts |= 1u << 8;
    sci_pending = true;
    acpi_host_poll(0);
    CHECK(presses == 1 && sci_acks == 1 && !(pm1_sts & 1u << 8));

    /* Power off: _PTS (5) first, then SLP_TYP 5 with SLP_EN. */
    OK(uacpi_prepare_for_sleep_state(UACPI_SLEEP_STATE_S5));
    CHECK(pts_value == 5 && slept_with == 0);
    /* The fake machine stays up, which is the timeout. */
    CHECK(uacpi_enter_sleep_state(UACPI_SLEEP_STATE_S5) == UACPI_STATUS_HARDWARE_TIMEOUT);
    CHECK((slept_with >> 10 & 7) == 5);

    puts("srv-acpi host tests: ok");
    return 0;
}
