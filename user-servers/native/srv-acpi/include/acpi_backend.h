/* What the uACPI host layer (src/host.c) needs of the system under it:
 * src/backend_nomad.c on the target, a fake machine in the host tests.
 *
 * Every window may be refused (srv-init's policy): a refusal reaches AML
 * as an ordinary error. */
#ifndef NOMAD_ACPI_BACKEND_H
#define NOMAD_ACPI_BACKEND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Physical address of the RSDP; 0 when there is no ACPI. */
uint64_t be_rsdp(void);
/* And of the device tree; 0 when there is none. */
uint64_t be_dtb(void);

/* `pages` pages from physical page `page`, contiguous; NULL when refused. */
void *be_map(uint64_t page, size_t pages);
void be_unmap(void *va, size_t pages);

/* A port window's handle, or negative. Offsets stay inside the window. */
int64_t be_io_open(uint16_t base, uint32_t count);
bool be_io_read(int64_t io, uint32_t offset, unsigned width, uint32_t *value);
bool be_io_write(int64_t io, uint32_t offset, unsigned width, uint32_t value);

/* A function's configuration page (bus << 8 | dev << 3 | fn), or NULL. */
volatile void *be_config(uint16_t bdf, bool *read_only);

/* Starts listening to an interrupt line; only one is ever asked for. */
/* The next word on the server's door (a command from a neighbour). */
bool be_command(uint64_t *word);
bool be_irq_attach(uint32_t gsi, bool level, bool low);
/* Sleeps up to `ms` for that line. True when it fired: the caller then
 * runs the handlers and calls be_irq_done. */
bool be_irq_wait(uint32_t ms);
void be_irq_done(void);

/* Before the machine stops: every volume on its medium. False when that
 * did not happen within `ms`. */
bool be_sync_volumes(uint32_t ms);

uint64_t be_now_ns(void);
void be_sleep_ms(uint64_t ms);
void be_log(const char *line);

#endif
