/* acpi_backend.h on nomad: every window comes from srv-init over the
 * ROLE_PARENT lane (acpi_window.h). */
#include "acpi_backend.h"
#include "acpi_window.h"

#include <nomad.h>
#include <nomad/nm.h>
#include <stdio.h>

#define ROLE_PARENT 7
#define PAGE 4096u
#define IRQ_BIT UINT64_C(1)
#define IRQ_MODE_SET 1u /* IRQ_BIND's sixth word, as in the kernel's abi.rs */
#define IRQ_MODE_LEVEL 2u
#define IRQ_MODE_LOW 4u

/* Our own stretch of the address space for firmware windows; addresses
 * are not reused (the host layer keeps its mappings). */
static uint64_t next_va = UINT64_C(0x5A0000000000);

static int64_t reply_chan = -1;
static struct nm_waiter waiter;
static bool waiter_up;
static uint64_t irq_cap;

/* Sends one request. Returns the reply word or a negative failure; the
 * granted cap (a reference) lands in *cap. */
static int64_t ask(uint64_t request, uint64_t *cap) {
    const struct nm_entry *parent = nm_tranche_find(ROLE_PARENT, 0, 0);
    *cap = 0;
    if (!parent)
        return -1;
    if (reply_chan < 0 && (reply_chan = nomad_ipc_channel_create(4)) < 0)
        return -1;
    int64_t sender =
        nomad_cap_mint((uint64_t)reply_chan, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    if (sender < 0)
        return -1;
    if (nomad_ipc_send_cap(parent->handle, NOMAD_CAP_REF, request, (uint64_t)sender, NOMAD_CAP_REF, 0) < 0) {
        nomad_cap_destroy((uint64_t)sender);
        return -1;
    }
    uint64_t caps[5] = {0}, badge;
    int64_t word = nomad_ipc_recv_buf((uint64_t)reply_chan, NOMAD_CAP_OWNED, (uint64_t)(uintptr_t)caps, 5, &badge);
    if (word >= 0 && caps[0] >= 1)
        *cap = caps[1];
    return word;
}

/* Asks for a window that comes with a cap. */
static bool ask_cap(uint64_t request, uint64_t *cap, bool *read_only) {
    int64_t word = ask(request, cap);
    *read_only = word == (int64_t)WINDOW_OK_RO;
    return (word == (int64_t)WINDOW_OK || *read_only) && *cap != 0;
}

uint64_t be_rsdp(void) {
    uint64_t cap;
    int64_t word = ask(window_rsdp(), &cap);
    return word > 0 ? (uint64_t)word : 0;
}

uint64_t be_dtb(void) {
    uint64_t cap;
    int64_t word = ask(window_dtb(), &cap);
    return word > 0 ? (uint64_t)word : 0;
}

static bool map_at(uint64_t request, uint64_t va, bool *read_only) {
    uint64_t cap;
    if (!ask_cap(request, &cap, read_only))
        return false;
    uint64_t self = nm_tranche_find(NM_ROLE_SELF_AS, 0, 0)->handle;
    unsigned rights = *read_only ? NOMAD_RIGHT_READ : NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE;
    if (nomad_mem_map(cap, NOMAD_CAP_REF, self, NOMAD_CAP_REF, va, rights) < 0) {
        nomad_cap_destroy(cap);
        return false;
    }
    return true; /* the cap stays: the mapping lives by it */
}

void *be_map(uint64_t page, size_t pages) {
    if (pages == 0 || pages > WINDOW_MAX_PAGES)
        return NULL;
    uint64_t va = next_va;
    next_va += (uint64_t)(pages + 1) * PAGE; /* and an unmapped page between */
    bool ro;
    if (map_at(window_mem(page, pages), va, &ro))
        return (void *)(uintptr_t)va;
    /* The range may cross from one firmware span into the next. */
    for (size_t i = 0; pages > 1 && i < pages; i++) {
        if (!map_at(window_mem(page + i, 1), va + i * PAGE, &ro)) {
            if (i > 0)
                nm_unmap(va, i * PAGE);
            return NULL;
        }
    }
    return pages > 1 ? (void *)(uintptr_t)va : NULL;
}

void be_unmap(void *va, size_t pages) { nm_unmap((uint64_t)(uintptr_t)va, (uint64_t)pages * PAGE); }

int64_t be_io_open(uint16_t base, uint32_t count) {
    uint64_t cap;
    bool ro;
    return ask_cap(window_ports(base, count), &cap, &ro) ? (int64_t)cap : -1;
}

bool be_io_read(int64_t io, uint32_t offset, unsigned width, uint32_t *value) {
    int64_t r = nomad_syscall4(NOMAD_SYS_IOPORT_READ, (uint64_t)io, NOMAD_CAP_REF, offset, width);
    if (r < 0)
        return false;
    *value = (uint32_t)r;
    return true;
}

bool be_io_write(int64_t io, uint32_t offset, unsigned width, uint32_t value) {
    return nomad_syscall5(NOMAD_SYS_IOPORT_WRITE, (uint64_t)io, NOMAD_CAP_REF, offset, value, width) >= 0;
}

volatile void *be_config(uint16_t bdf, bool *read_only) {
    uint64_t va = next_va;
    next_va += 2 * PAGE;
    return map_at(window_config(bdf), va, read_only) ? (volatile void *)(uintptr_t)va : NULL;
}

#define CMD_BIT UINT64_C(2)

static int64_t cmd_chan = -1;

/* The waiter serves the SCI and the command lane alike; the lane is
 * opened with the root once, the first time the waiter is built. */
static bool waiter_ready(void) {
    if (waiter_up)
        return true;
    if (nm_waiter_init(&waiter) != 0)
        return false;
    waiter_up = true;
    const struct nm_entry *parent = nm_tranche_find(ROLE_PARENT, 0, 0);
    int64_t chan = nomad_ipc_channel_create(4);
    int64_t sender =
        chan < 0 ? -1 : nomad_cap_mint((uint64_t)chan, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
    if (parent && sender >= 0 && nm_waiter_watch(&waiter, (uint64_t)chan, 1, CMD_BIT) >= 0 &&
        nomad_ipc_send_cap(parent->handle, NOMAD_CAP_REF, window_cmd_lane(), (uint64_t)sender, NOMAD_CAP_REF, 0) >= 0)
        cmd_chan = chan;
    else
        nm_log("acpi: no command lane");
    return true;
}

bool be_command(uint64_t *word) {
    uint64_t badge;
    if (cmd_chan < 0)
        return false;
    int64_t value = nomad_ipc_try_recv((uint64_t)cmd_chan, NOMAD_CAP_OWNED, &badge);
    if (value < 0)
        return false;
    *word = (uint64_t)value;
    return true;
}

bool be_irq_attach(uint32_t line, bool level, bool low) {
    bool ro;
    if (!ask_cap(window_irq(line), &irq_cap, &ro)) {
        nm_log("acpi: SCI line refused");
        return false;
    }
    if (!waiter_ready() ||
        nomad_syscall6(NOMAD_SYS_IRQ_BIND, irq_cap, NOMAD_CAP_REF, waiter.sync, NOMAD_CAP_OWNED, IRQ_BIT,
                       IRQ_MODE_SET | (level ? IRQ_MODE_LEVEL : 0) | (low ? IRQ_MODE_LOW : 0)) < 0) {
        nm_log("acpi: SCI line does not bind");
        return false;
    }
    return true;
}

bool be_irq_wait(uint32_t ms) {
    if (!waiter_ready()) {
        be_sleep_ms(ms);
        return false;
    }
    return (nm_waiter_wait(&waiter, nm_deadline_ms(ms)) & IRQ_BIT) != 0;
}

void be_irq_done(void) { (void)nomad_irq_ack(irq_cap, NOMAD_CAP_REF); }

/* On a lane of its own: an answer after the deadline must not meet the next
 * window request. */
bool be_sync_volumes(uint32_t ms) {
    const struct nm_entry *parent = nm_tranche_find(ROLE_PARENT, 0, 0);
    int64_t lane = parent ? nomad_ipc_channel_create(2) : -1; /* the least there is */
    if (lane < 0)
        return false;
    uint64_t end = nm_deadline_ms(ms);
    bool asked = false, synced = false;
    while (!synced && (uint64_t)nomad_time_now() < end) {
        if (!asked) {
            int64_t reply =
                nomad_cap_mint((uint64_t)lane, NOMAD_CAP_OWNED, NOMAD_RIGHT_WRITE | NOMAD_RIGHT_TRANSFER, 0);
            if (reply < 0)
                break;
            asked = nomad_ipc_send_cap(parent->handle, NOMAD_CAP_REF, window_sync(), (uint64_t)reply, NOMAD_CAP_REF,
                                       0) >= 0;
            if (!asked)
                nomad_cap_destroy((uint64_t)reply);
        }
        uint64_t badge;
        int64_t word = nomad_ipc_try_recv((uint64_t)lane, NOMAD_CAP_OWNED, &badge);
        synced = word == (int64_t)WINDOW_OK;
        if (word > 0)
            asked = false; /* the file server's queue was full */
        if (!synced)
            be_sleep_ms(10);
    }
    nomad_cap_destroy_owned((uint64_t)lane);
    return synced;
}

uint64_t be_now_ns(void) {
    uint64_t freq = (uint64_t)nomad_time_freq(), now = (uint64_t)nomad_time_now();
    return freq == 0 ? 0 : now / freq * UINT64_C(1000000000) + now % freq * UINT64_C(1000000000) / freq;
}

void be_sleep_ms(uint64_t ms) { nm_sleep_ms(ms > 0x7FFFFFFF ? 0x7FFFFFFF : (unsigned)ms); }

void be_log(const char *line) { nm_log(line); }
