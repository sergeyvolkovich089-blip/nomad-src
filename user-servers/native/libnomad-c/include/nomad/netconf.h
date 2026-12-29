/* nomad/netconf.h: what a network interface is set up with, and what makes a
 * set-up wrong. Plain data and arithmetic, for any system; nomad/net.h talks
 * to srv-net. IPv4 only; the first octet of an address is the lowest byte. */
#ifndef NOMAD_NETCONF_H
#define NOMAD_NETCONF_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NM_NET_DNS_MAX 3
struct nm_net_config {
    int manual;       /* 0: the network gives the address (DHCP) */
    uint32_t address; /* the next three are 0 unless manual */
    unsigned prefix;
    uint32_t gateway;             /* 0: none */
    uint32_t dns[NM_NET_DNS_MAX]; /* no gaps; none at all: the network's own */
};
struct nm_net_state {
    struct nm_net_config config; /* what it was asked to be */
    int kept;                    /* the next start will have it too */
    unsigned char mac[6];
    /* What it has now; not configured: nothing yet. */
    int configured;
    uint32_t address, gateway, dns[NM_NET_DNS_MAX];
    unsigned prefix;
};

/* What is wrong with a set-up: srv-net refuses it for the same. */
enum nm_net_config_part {
    NM_NET_CONFIG_GOOD = 0,
    NM_NET_CONFIG_ADDRESS,
    NM_NET_CONFIG_PREFIX,
    NM_NET_CONFIG_GATEWAY,
    NM_NET_CONFIG_DNS,
};
enum nm_net_config_part nm_net_config_check(const struct nm_net_config *config);

/* "10.0.0.1" and nothing else: 1 and the address, or 0. */
int nm_net_parse_address(const char *text, uint32_t *address);
void nm_net_format_address(uint32_t address, char out[16]);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_NETCONF_H */
