/* nomad/net.h: TCP connections, host names and the interface's set-up
 * through srv-net (include/abi/netsockabi). IPv4 only.
 *
 * A program needs the service "net" in its manifest. One `nm_net` is one
 * thread's: a program that downloads from several threads opens several.
 * Addresses are packed as on the wire: the first octet is the lowest byte. */
#ifndef NOMAD_NET_H
#define NOMAD_NET_H

#include <nomad/netconf.h>
#include <nomad/nm.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The address span nm_net_open maps into: the ring and the data page. */
#define NM_NET_SPAN (UINT64_C(16) * 4096)

/* What a call may answer besides what it is for. */
enum nm_net_error {
    NM_NET_E_LINK = -1,      /* no network service, or it is gone */
    NM_NET_E_TIMEOUT = -2,
    NM_NET_E_REFUSED = -3,   /* the peer did not take the connection */
    NM_NET_E_NOT_FOUND = -4, /* no such host */
    NM_NET_E_CLOSED = -5,    /* the connection was cut */
    NM_NET_E_BAD_ARGS = -6,
    NM_NET_E_DENIED = -7, /* for an administrator's programs only */
};

struct nm_net {
    struct nm_session s;
    struct nm_waiter wait;
    uint64_t va;
    uint64_t frame; /* the data page (owned) */
    int64_t lane;   /* srv-net's wake-ups land here */
    uint64_t tag;
    uint32_t salt;  /* where the search for a free local port starts */
};

struct nm_net_info {
    uint32_t address, gateway, dns; /* 0: none */
    unsigned prefix;
    int configured, dhcp;
};

/* Whether this program was given the network at all. */
int nm_net_granted(void);
/* `va`: NM_NET_SPAN free bytes. 0, or NM_NET_E_LINK. */
int nm_net_open(struct nm_net *n, uint64_t va);
void nm_net_close(struct nm_net *n);

int nm_net_info(struct nm_net *n, struct nm_net_info *out);

/* The interface's set-up (nomad/netconf.h). */
int nm_net_state(struct nm_net *n, struct nm_net_state *out);

/* Whether this program may change it: the service "netconf" in its manifest,
 * started by an administrator of the accounts. */
int nm_net_may_configure(void);
/* It holds at once. `kept` (or NULL): whether the next start will have it. 0,
 * or an error. */
int nm_net_configure(struct nm_net *n, const struct nm_net_config *config, int *kept);

/* `deadline` is absolute (nm_deadline_ms) in all of these. */

/* The first address of a host, or of "10.0.0.1" itself. 0 or an error. */
int nm_net_resolve(struct nm_net *n, const char *host, uint32_t *address, uint64_t deadline);
/* A connection's handle (above 0), or an error. */
int64_t nm_net_connect(struct nm_net *n, uint32_t address, uint16_t port, uint64_t deadline);
/* Bytes taken, at least one, or an error. */
int64_t nm_net_send(struct nm_net *n, int64_t handle, const void *data, size_t len, uint64_t deadline);
/* Bytes given; 0: the peer has said all; or an error. */
int64_t nm_net_recv(struct nm_net *n, int64_t handle, void *data, size_t len, uint64_t deadline);
void nm_net_hang_up(struct nm_net *n, int64_t handle);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_NET_H */
