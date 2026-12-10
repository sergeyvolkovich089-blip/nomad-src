/*
 * wayland-nomad.h — what libwayland on nomad adds to the stock API.
 *
 * Differences from Linux (see WAYLAND.md):
 *
 *  - A connection is a kernel channel pair and a shared frame, not a
 *    socket. wl_display_get_fd() and wl_event_loop_get_fd() return -1;
 *    wait with wl_display_dispatch_timeout() / wl_event_loop_dispatch().
 *  - wl_event_loop_add_fd() and wl_event_loop_add_signal() return NULL.
 *  - An `h` (fd) argument is a capability behind a descriptor of
 *    libwayland's own table (wl_nomad_fd_*), numbered from 0x40000000.
 *    A descriptor received in an event or request is the program's to
 *    close; one the program sends stays the program's.
 *  - Clients find the compositor by WAYLAND_DISPLAY=cap:N (a capability
 *    word of the process) or the spawner's grant (ROLE_SERVICE, brand
 *    "wayl"). wl_display_add_socket*() bind no name; the compositor
 *    hands out wl_nomad_display_public_door() to the processes it
 *    starts.
 */
#ifndef WAYLAND_NOMAD_H
#define WAYLAND_NOMAD_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct wl_display;

/* The void capability word. */
#define WL_NOMAD_CAP_VOID UINT64_MAX

/* Files a capability the program owns; returns its descriptor (-1 for
 * the void cap). Use it for wl_shm.create_pool's fd (a frame). */
int wl_nomad_fd_from_cap(uint64_t cap);
/* The capability behind a descriptor (still filed), or the void cap. */
uint64_t wl_nomad_fd_cap(int fd);
/* Unfiles a descriptor; the capability is the caller's from now on. */
uint64_t wl_nomad_fd_take(int fd);
/* Closes a descriptor and drops its capability. 0, or -1. */
int wl_nomad_fd_close(int fd);

/* Client: connects through a public door capability word. */
struct wl_display *wl_nomad_display_connect_door(uint64_t door);

/* Server: mints a new public door (a send capability) to hand to a
 * process that may connect; the void cap on failure. */
uint64_t wl_nomad_display_public_door(struct wl_display *display);

#ifdef __cplusplus
}
#endif

#endif
