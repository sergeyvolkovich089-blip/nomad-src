/* A network interface's set-up: the same rules as include/abi/netsockabi's NetConfig. */
#include <nomad/netconf.h>

/* An address a host can have: not this network, the machine itself, multicast
 * or reserved. */
static int is_host(uint32_t address) {
    const uint32_t first = address & 0xFF;
    return first != 0 && first != 127 && first < 224;
}

/* In the order of reading, so that a prefix is a mask of the top bits. */
static uint32_t number(uint32_t address) {
    return address << 24 | (address & 0xFF00) << 8 | (address >> 8 & 0xFF00) | address >> 24;
}

enum nm_net_config_part nm_net_config_check(const struct nm_net_config *c) {
    if (c->manual) {
        if (!is_host(c->address))
            return NM_NET_CONFIG_ADDRESS;
        if (c->prefix == 0 || c->prefix > 32)
            return NM_NET_CONFIG_PREFIX;
        const uint32_t own = number(c->address), gate = number(c->gateway);
        const uint32_t hosts = c->prefix == 32 ? 0 : UINT32_MAX >> c->prefix;
        /* The network's number and its broadcast are nobody's. */
        if (c->prefix < 31 && ((own & hosts) == 0 || (own & hosts) == hosts))
            return NM_NET_CONFIG_ADDRESS;
        if (c->gateway && (!is_host(c->gateway) || gate == own || (gate & ~hosts) != (own & ~hosts)))
            return NM_NET_CONFIG_GATEWAY;
    } else if (c->address || c->prefix) {
        return NM_NET_CONFIG_ADDRESS;
    } else if (c->gateway) {
        return NM_NET_CONFIG_GATEWAY;
    }
    for (unsigned i = 0; i < NM_NET_DNS_MAX; i++)
        if (c->dns[i] && (!is_host(c->dns[i]) || (i > 0 && !c->dns[i - 1])))
            return NM_NET_CONFIG_DNS;
    return NM_NET_CONFIG_GOOD;
}

void nm_net_format_address(uint32_t address, char out[16]) {
    for (unsigned part = 0; part < 4; part++) {
        const unsigned octet = address >> (8 * part) & 0xFF;
        if (octet >= 100)
            *out++ = (char)('0' + octet / 100);
        if (octet >= 10)
            *out++ = (char)('0' + octet / 10 % 10);
        *out++ = (char)('0' + octet % 10);
        *out++ = part < 3 ? '.' : '\0';
    }
}

int nm_net_parse_address(const char *s, uint32_t *address) {
    uint32_t value = 0;
    for (unsigned part = 0; part < 4; part++) {
        unsigned octet = 0, digits = 0;
        while (*s >= '0' && *s <= '9' && digits < 3) {
            octet = octet * 10 + (unsigned)(*s++ - '0');
            digits++;
        }
        if (digits == 0 || octet > 255 || *s != (part < 3 ? '.' : '\0'))
            return 0;
        value |= (uint32_t)octet << (8 * part);
        s++;
    }
    *address = value;
    return 1;
}
