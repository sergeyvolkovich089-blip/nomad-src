/* netcfg set: changes the network interface at once and for the next starts. */
#include "utils.h"

#include <nomad/net.h>
#include <nomad/pad.h>
#include <stdlib.h>
#include <string.h>

#define NET_VA UINT64_C(0x660000020000)

/* "ADDRESS/PREFIX". */
static bool network(const char *text, struct nm_net_config *config) {
    char address[16] = "";
    const char *slash = strchr(text, '/');
    if (!slash || (size_t)(slash - text) >= sizeof address)
        return false;
    memcpy(address, text, (size_t)(slash - text));
    char *end = nullptr;
    config->prefix = slash[1] >= '0' && slash[1] <= '9' ? (unsigned)strtoul(slash + 1, &end, 10) : 0;
    return end && !*end && nm_net_parse_address(address, &config->address);
}

static int usage(struct pad *out) {
    pad_text(out, PAD_ERROR, "usage: netcfg set auto [DNS...] | netcfg set IP/PREFIX [GATEWAY | -] [DNS...]");
    return 2;
}

int netset(struct pad *out, int argc, char **argv) {
    struct nm_net_config config = {0};
    if (argc < 1)
        return usage(out);
    int at = 1;
    if (strcmp(argv[0], "auto") != 0) {
        config.manual = 1;
        if (!network(argv[0], &config))
            return usage(out);
        if (at < argc && strcmp(argv[at++], "-") != 0 && !nm_net_parse_address(argv[at - 1], &config.gateway))
            return usage(out);
    }
    if (argc - at > NM_NET_DNS_MAX) {
        pad_text(out, PAD_ERROR, "netcfg: at most %d DNS servers", NM_NET_DNS_MAX);
        return 2;
    }
    for (int i = 0; at < argc; i++, at++)
        if (!nm_net_parse_address(argv[at], &config.dns[i]))
            return usage(out);
    static const char *const wrong[] = {
        [NM_NET_CONFIG_ADDRESS] = "no host can have this address in its network",
        [NM_NET_CONFIG_PREFIX] = "the prefix is 1 to 32",
        [NM_NET_CONFIG_GATEWAY] = "the gateway must be another address of the same network",
        [NM_NET_CONFIG_DNS] = "a DNS server is at the address of a host",
    };
    const enum nm_net_config_part part = nm_net_config_check(&config);
    if (part != NM_NET_CONFIG_GOOD) {
        pad_text(out, PAD_ERROR, "netcfg: %s", wrong[part]);
        return 2;
    }
    struct nm_net net;
    int kept = 0;
    int error = nm_net_open(&net, NET_VA);
    if (error == 0) {
        error = nm_net_configure(&net, &config, &kept);
        nm_net_close(&net);
    }
    if (error != 0) {
        pad_text(out, PAD_ERROR, "netcfg: %s",
                 error == NM_NET_E_DENIED ? "only an administrator may change the network"
                                          : "the network service did not take it");
        return 1;
    }
    pad_text(out, PAD_STRONG, config.manual ? "The interface has its new address" : "The network is asked for an address");
    if (!kept)
        pad_text(out, PAD_NORMAL, "It could not be kept: the next start will not have it.");
    return 0;
}
