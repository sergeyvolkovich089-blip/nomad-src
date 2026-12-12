/* The uACPI host layer's own face, for the server's main loop. The server
 * is one thread: interrupts and deferred work run only where that thread
 * waits (here, in a semaphore wait, in a wait for work). */
#ifndef NOMAD_ACPI_HOST_H
#define NOMAD_ACPI_HOST_H

#include <stdbool.h>
#include <stdint.h>

/* Waits up to `ms` for an interrupt, runs its handlers, then all deferred
 * work. True when something ran. */
bool acpi_host_poll(uint32_t ms);

#endif
