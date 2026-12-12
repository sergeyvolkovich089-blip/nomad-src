/* uACPI's kernel API over acpi_backend.h. One thread; see acpi_host.h. */
#include "acpi_backend.h"
#include "acpi_host.h"

#include <stdlib.h>
#include <string.h>
#include <uacpi/acpi.h>
#include <uacpi/kernel_api.h>
#include <uacpi/tables.h>

#define PAGE 4096u
#define THE_THREAD ((uacpi_thread_id)1)
#define A_LOCK ((uacpi_handle)1)

/* --- Memory ------------------------------------------------------------- *
 * uACPI maps and unmaps the same tables and registers over and over, and
 * each fresh window costs a round trip to srv-init. So a mapping outlives
 * its last user and serves the next one; a full table evicts an idle one. */

#define MAPS 128u
/* Larger than any table or register block; also the bound on page counts. */
#define MAP_BYTES_MAX (UINT64_C(64) << 20)

struct map {
    uint64_t page;
    size_t pages; /* 0: free */
    uint8_t *va;
    unsigned users;
};

static struct map maps[MAPS];

static struct map *map_slot(void) {
    struct map *idle = NULL;
    for (size_t i = 0; i < MAPS; i++) {
        if (maps[i].pages == 0)
            return &maps[i];
        if (maps[i].users == 0)
            idle = &maps[i];
    }
    if (idle) {
        be_unmap(idle->va, idle->pages);
        *idle = (struct map){0};
    }
    return idle;
}

void *uacpi_kernel_map(uacpi_phys_addr addr, uacpi_size len) {
    if (len == 0)
        len = 1;
    if (len > MAP_BYTES_MAX || addr + len < addr || (addr + len) >> 52 != 0)
        return UACPI_MAP_FAILED;
    uint64_t page = addr / PAGE;
    size_t pages = (size_t)((addr + len - 1) / PAGE - page + 1);
    for (size_t i = 0; i < MAPS; i++) {
        struct map *m = &maps[i];
        if (m->pages != 0 && page >= m->page && page + pages <= m->page + m->pages) {
            m->users++;
            return m->va + (addr - m->page * PAGE);
        }
    }
    struct map *m = map_slot();
    uint8_t *va = m ? be_map(page, pages) : NULL;
    if (!va)
        return UACPI_MAP_FAILED;
    *m = (struct map){.page = page, .pages = pages, .va = va, .users = 1};
    return va + addr % PAGE;
}

void uacpi_kernel_unmap(void *addr, uacpi_size len) {
    (void)len;
    uintptr_t at = (uintptr_t)addr;
    for (size_t i = 0; i < MAPS; i++) {
        struct map *m = &maps[i];
        uintptr_t va = (uintptr_t)m->va;
        if (m->pages != 0 && at >= va && at - va < m->pages * PAGE) {
            if (m->users > 0)
                m->users--;
            return;
        }
    }
}

uacpi_status uacpi_kernel_get_rsdp(uacpi_phys_addr *out) {
    *out = be_rsdp();
    return *out ? UACPI_STATUS_OK : UACPI_STATUS_NOT_FOUND;
}

void *uacpi_kernel_alloc(uacpi_size size) { return malloc(size); }
void uacpi_kernel_free(void *mem) { free(mem); }

/* --- Ports --------------------------------------------------------------- *
 * Kept for good: a machine has few distinct windows. */

struct io {
    struct io *next;
    uint32_t base, count;
    int64_t handle;
};

static struct io *ios;

uacpi_status uacpi_kernel_io_map(uacpi_io_addr base, uacpi_size len, uacpi_handle *out) {
    if (len == 0 || len > 0xFFFF || base > 0xFFFF || base + len > 0x10000)
        return UACPI_STATUS_INVALID_ARGUMENT;
    for (struct io *io = ios; io; io = io->next) {
        if (io->base == base && io->count == len) {
            *out = io;
            return UACPI_STATUS_OK;
        }
    }
    struct io *io = malloc(sizeof *io);
    if (!io)
        return UACPI_STATUS_OUT_OF_MEMORY;
    int64_t handle = be_io_open((uint16_t)base, (uint32_t)len);
    if (handle < 0) {
        free(io);
        return UACPI_STATUS_DENIED;
    }
    *io = (struct io){.next = ios, .base = (uint32_t)base, .count = (uint32_t)len, .handle = handle};
    ios = io;
    *out = io;
    return UACPI_STATUS_OK;
}

void uacpi_kernel_io_unmap(uacpi_handle handle) { (void)handle; }

static uacpi_status io_read(const struct io *io, uacpi_size offset, unsigned width, uint32_t *value) {
    if (offset >= io->count || width > io->count - offset)
        return UACPI_STATUS_INVALID_ARGUMENT;
    return be_io_read(io->handle, (uint32_t)offset, width, value) ? UACPI_STATUS_OK : UACPI_STATUS_INTERNAL_ERROR;
}

static uacpi_status io_write(const struct io *io, uacpi_size offset, unsigned width, uint32_t value) {
    if (offset >= io->count || width > io->count - offset)
        return UACPI_STATUS_INVALID_ARGUMENT;
    return be_io_write(io->handle, (uint32_t)offset, width, value) ? UACPI_STATUS_OK : UACPI_STATUS_INTERNAL_ERROR;
}

#define IO_ACCESS(bits)                                                                              \
    uacpi_status uacpi_kernel_io_read##bits(uacpi_handle h, uacpi_size offset, uacpi_u##bits *out) { \
        uint32_t value = 0;                                                                          \
        uacpi_status st = io_read(h, offset, bits / 8, &value);                                      \
        if (st == UACPI_STATUS_OK)                                                                   \
            *out = (uacpi_u##bits)value;                                                             \
        return st;                                                                                   \
    }                                                                                                \
    uacpi_status uacpi_kernel_io_write##bits(uacpi_handle h, uacpi_size offset, uacpi_u##bits in) {  \
        return io_write(h, offset, bits / 8, in);                                                    \
    }
IO_ACCESS(8)
IO_ACCESS(16)
IO_ACCESS(32)

/* --- PCI configuration space ---------------------------------------------- */

struct fn {
    struct fn *next;
    volatile uint8_t *config;
    uint16_t bdf;
    bool read_only;
};

static struct fn *fns;

uacpi_status uacpi_kernel_pci_device_open(uacpi_pci_address at, uacpi_handle *out) {
    if (at.segment != 0 || at.device > 31 || at.function > 7)
        return UACPI_STATUS_NOT_FOUND;
    uint16_t bdf = (uint16_t)(at.bus << 8 | at.device << 3 | at.function);
    for (struct fn *f = fns; f; f = f->next) {
        if (f->bdf == bdf) {
            *out = f;
            return UACPI_STATUS_OK;
        }
    }
    struct fn *f = malloc(sizeof *f);
    if (!f)
        return UACPI_STATUS_OUT_OF_MEMORY;
    bool read_only = true;
    volatile uint8_t *config = be_config(bdf, &read_only);
    if (!config) {
        free(f);
        return UACPI_STATUS_DENIED;
    }
    *f = (struct fn){.next = fns, .config = config, .bdf = bdf, .read_only = read_only};
    fns = f;
    *out = f;
    return UACPI_STATUS_OK;
}

void uacpi_kernel_pci_device_close(uacpi_handle handle) { (void)handle; }

#define PCI_ACCESS(bits)                                                                               \
    uacpi_status uacpi_kernel_pci_read##bits(uacpi_handle h, uacpi_size offset, uacpi_u##bits *out) {  \
        const struct fn *f = h;                                                                        \
        if (offset > PAGE - bits / 8 || offset % (bits / 8) != 0)                                      \
            return UACPI_STATUS_INVALID_ARGUMENT;                                                      \
        *out = *(const volatile uacpi_u##bits *)(f->config + offset);                                  \
        return UACPI_STATUS_OK;                                                                        \
    }                                                                                                  \
    uacpi_status uacpi_kernel_pci_write##bits(uacpi_handle h, uacpi_size offset, uacpi_u##bits in) {   \
        const struct fn *f = h;                                                                        \
        if (offset > PAGE - bits / 8 || offset % (bits / 8) != 0)                                      \
            return UACPI_STATUS_INVALID_ARGUMENT;                                                      \
        if (f->read_only)                                                                              \
            return UACPI_STATUS_DENIED;                                                                \
        *(volatile uacpi_u##bits *)(f->config + offset) = in;                                          \
        return UACPI_STATUS_OK;                                                                        \
    }
PCI_ACCESS(8)
PCI_ACCESS(16)
PCI_ACCESS(32)

/* --- Time ------------------------------------------------------------------ */

uacpi_u64 uacpi_kernel_get_nanoseconds_since_boot(void) { return be_now_ns(); }

void uacpi_kernel_stall(uacpi_u8 usec) {
    uint64_t until = be_now_ns() + (uint64_t)usec * 1000;
    while (be_now_ns() < until) {
    }
}

void uacpi_kernel_sleep(uacpi_u64 msec) { be_sleep_ms(msec); }

/* --- Interrupts and deferred work ------------------------------------------ */

struct irq {
    struct irq *next;
    uacpi_interrupt_handler handler;
    uacpi_handle ctx;
};

struct work {
    struct work *next;
    uacpi_work_handler handler;
    uacpi_handle ctx;
};

static struct irq *irqs;
static uint32_t irq_line;
static bool irq_live;
static struct work *work_head, **work_tail = &work_head;

/* The SCI's ISA line as the machine wires it: the MADT's interrupt source
 * override says the GSI and how it fires; with none, the ISA line is the
 * GSI and the SCI is level, active low (ACPI 6.5 5.2.15.5). */
static void sci_route(uint32_t isa, uint32_t *gsi, bool *level, bool *low) {
    *gsi = isa;
    *level = true;
    *low = true;
    uacpi_table table;
    if (uacpi_table_find_by_signature(ACPI_MADT_SIGNATURE, &table) != UACPI_STATUS_OK)
        return;
    const struct acpi_madt *madt = table.ptr;
    const uint8_t *p = (const uint8_t *)madt->entries, *end = (const uint8_t *)madt + madt->hdr.length;
    while (p + sizeof(struct acpi_entry_hdr) <= end && ((const struct acpi_entry_hdr *)p)->length >= 2) {
        const struct acpi_entry_hdr *h = (const struct acpi_entry_hdr *)p;
        if (p + h->length > end)
            break;
        if (h->type == ACPI_MADT_ENTRY_TYPE_INTERRUPT_SOURCE_OVERRIDE &&
            h->length >= sizeof(struct acpi_madt_interrupt_source_override)) {
            const struct acpi_madt_interrupt_source_override *o = (const void *)p;
            if (o->bus == 0 && o->source == isa) {
                *gsi = o->gsi;
                unsigned trigger = o->flags & ACPI_MADT_TRIGGERING_MASK, pol = o->flags & ACPI_MADT_POLARITY_MASK;
                if (trigger != ACPI_MADT_TRIGGERING_CONFORMING)
                    *level = trigger == ACPI_MADT_TRIGGERING_LEVEL;
                if (pol != ACPI_MADT_POLARITY_CONFORMING)
                    *low = pol == ACPI_MADT_POLARITY_ACTIVE_LOW;
                break;
            }
        }
        p += h->length;
    }
    uacpi_table_unref(&table);
}

uacpi_status uacpi_kernel_install_interrupt_handler(uacpi_u32 line, uacpi_interrupt_handler handler, uacpi_handle ctx,
                                                    uacpi_handle *out) {
    if (irq_live && line != irq_line)
        return UACPI_STATUS_UNIMPLEMENTED;
    struct irq *irq = malloc(sizeof *irq);
    if (!irq)
        return UACPI_STATUS_OUT_OF_MEMORY;
    /* No line costs the power button and GPEs, but not the device
     * description or power-off: go on without it. */
    if (!irq_live) {
        uint32_t gsi;
        bool level, low;
        sci_route(line, &gsi, &level, &low);
        irq_live = be_irq_attach(gsi, level, low);
        irq_line = line;
        if (!irq_live)
            be_log("acpi: no SCI line, events are off");
    }
    *irq = (struct irq){.next = irqs, .handler = handler, .ctx = ctx};
    irqs = irq;
    *out = irq;
    return UACPI_STATUS_OK;
}

uacpi_status uacpi_kernel_uninstall_interrupt_handler(uacpi_interrupt_handler handler, uacpi_handle handle) {
    (void)handler;
    for (struct irq **at = &irqs; *at; at = &(*at)->next) {
        if (*at == handle) {
            struct irq *irq = *at;
            *at = irq->next;
            free(irq);
            return UACPI_STATUS_OK;
        }
    }
    return UACPI_STATUS_NOT_FOUND;
}

uacpi_handle uacpi_kernel_create_work_item(void) { return calloc(1, sizeof(struct work)); }
void uacpi_kernel_free_work_item(uacpi_handle handle) { free(handle); }

void uacpi_kernel_schedule_work(uacpi_work_type type, uacpi_handle item, uacpi_work_handler handler, uacpi_handle ctx) {
    (void)type;
    struct work *w = item;
    *w = (struct work){.handler = handler, .ctx = ctx};
    *work_tail = w;
    work_tail = &w->next;
}

static bool run_work(void) {
    bool any = false;
    while (work_head) {
        struct work *w = work_head;
        work_head = w->next;
        if (!work_head)
            work_tail = &work_head;
        uacpi_work_handler handler = w->handler;
        uacpi_handle ctx = w->ctx;
        handler(ctx); /* may free or reuse the item */
        any = true;
    }
    return any;
}

static bool run_irq(uint32_t ms) {
    if (!be_irq_wait(ms) || !irq_live)
        return false;
    for (struct irq *irq = irqs, *next; irq; irq = next) {
        next = irq->next;
        irq->handler(irq->ctx);
    }
    be_irq_done();
    return true;
}

bool acpi_host_poll(uint32_t ms) {
    if (work_head)
        ms = 0;
    bool fired = run_irq(ms);
    return run_work() || fired;
}

uacpi_status uacpi_kernel_wait_for_work_completion(void) {
    (void)run_irq(0);
    (void)run_work();
    return UACPI_STATUS_OK;
}

uacpi_interrupt_state uacpi_kernel_disable_interrupts(void) { return 0; }
void uacpi_kernel_restore_interrupts(uacpi_interrupt_state state) { (void)state; }

/* --- Locks ------------------------------------------------------------------ *
 * One thread, so a lock is never contended. A semaphore may still have to
 * wait: for the interrupt that says the firmware let go of the global
 * lock, or for a Notify handler. */

uacpi_handle uacpi_kernel_create_spinlock(void) { return A_LOCK; }
void uacpi_kernel_free_spinlock(uacpi_handle lock) { (void)lock; }
uacpi_cpu_flags uacpi_kernel_lock_spinlock(uacpi_handle lock) {
    (void)lock;
    return 0;
}
void uacpi_kernel_unlock_spinlock(uacpi_handle lock, uacpi_cpu_flags flags) {
    (void)lock;
    (void)flags;
}

uacpi_thread_id uacpi_kernel_get_thread_id(void) { return THE_THREAD; }

uacpi_handle uacpi_kernel_create_semaphore(uacpi_u32 units) {
    uint32_t *sem = malloc(sizeof *sem);
    if (sem)
        *sem = units;
    return sem;
}

void uacpi_kernel_free_semaphore(uacpi_handle sem) { free(sem); }
void uacpi_kernel_signal_semaphore(uacpi_handle sem) { ++*(uint32_t *)sem; }

uacpi_status uacpi_kernel_wait_for_semaphore(uacpi_handle handle, uacpi_u16 timeout) {
    uint32_t *sem = handle;
    uint64_t until = be_now_ns() + (uint64_t)timeout * 1000000;
    for (;;) {
        if (*sem > 0) {
            --*sem;
            return UACPI_STATUS_OK;
        }
        uint64_t now = be_now_ns();
        if (timeout != 0xFFFF && now >= until)
            return UACPI_STATUS_TIMEOUT;
        /* Deferred work is not run here: it may want the very locks the
         * waiting code holds. An interrupt handler never does. */
        uint64_t left = timeout == 0xFFFF ? 1000 : (until - now) / 1000000 + 1;
        (void)run_irq((uint32_t)left);
    }
}

/* --- The rest ---------------------------------------------------------------- */

uacpi_status uacpi_kernel_handle_firmware_request(uacpi_firmware_request *req) {
    be_log(req->type == UACPI_FIRMWARE_REQUEST_TYPE_FATAL ? "acpi: firmware says Fatal" : "acpi: firmware breakpoint");
    return UACPI_STATUS_OK;
}

void uacpi_kernel_log(uacpi_log_level level, const uacpi_char *text) {
    if (level > UACPI_LOG_INFO) /* the larger, the chattier */
        return;
    char line[160] = "acpi: ";
    size_t n = strlen(text);
    if (n > 0 && text[n - 1] == '\n')
        n--;
    if (n > sizeof line - 7)
        n = sizeof line - 7;
    memcpy(line + 6, text, n);
    line[6 + n] = 0;
    be_log(line);
}
