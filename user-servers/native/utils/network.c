#include "utils.h"

#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <nomad/ring.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* netsockabi request words and reply states. */
enum net_word {
    NET_CLOSE = 4, NET_STREAM_DIAL = 8, NET_STREAM_STATE = 13,
    NET_DNS_START = 14, NET_DNS_POLL = 15, NET_IFACE_INFO = 16,
    NET_OK = 0, NET_EMPTY = 4, NET_CONNECTING = 1, NET_ESTABLISHED = 2,
};

#define NET_RING UINT64_C(0x660000000000)
#define NET_FRAME (NET_RING + 0x10000)

/* The whole command's wall budget (U3): a silent server, a full lane
 * or a slow lookup cannot hold resolve/tcpcheck past it — the
 * connection, every call and every poll share one absolute deadline. */
#define NET_WALL_MS 10000u

static void ipv4_text(char *out, size_t len, uint64_t addr) {
    snprintf(out, len, "%u.%u.%u.%u", (unsigned)(addr & 255),
             (unsigned)(addr >> 8 & 255), (unsigned)(addr >> 16 & 255),
             (unsigned)(addr >> 24 & 255));
}

static int net_open(struct nm_session *session, struct pad *out, const char *command, uint64_t deadline) {
    const struct nm_entry *door;
    for (unsigned i = 0; (door = nm_tranche_find(NM_ROLE_SERVICE, 0, i)); ++i) {
        if (door->badge == NM_TAG('n', 's', 'r', 'v') || door->badge >> 48 == ('n' | 't' << 8))
            break;
    }
    if (!door || nm_session_open_deadline(session, door->handle, NET_RING, deadline) != 0) {
        pad_text(out, PAD_ERROR, "%s: network service unavailable", command);
        return -1;
    }
    return 0;
}

static int64_t ask(struct nm_session *session, enum net_word op, uint64_t a, uint64_t b,
                   uint64_t cap, uint64_t result[2], uint64_t deadline) {
    uint64_t seq = session->seq;
    const uint64_t data[4] = {op, seq, a, b};
    const uint64_t caps[4] = {cap, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    uint64_t reply[4];
    if (nm_session_call_deadline(session, data, caps, nullptr, reply, nullptr, deadline) != 0) {
        if (cap != NM_VOID_CAP)
            nomad_cap_destroy(cap);
        return -1;
    }
    if (reply[0] != seq)
        return -1;
    if (result) {
        result[0] = reply[2];
        result[1] = reply[3];
    }
    return (int64_t)reply[1];
}

/* Poll until the state settles or the command's deadline passes. The
 * network server drives I/O while we sleep. */
static int64_t poll_net(struct nm_session *session, enum net_word op, uint64_t handle,
                        uint64_t result[2], uint64_t deadline) {
    int64_t timer = nomad_sleep_handle_create();
    int64_t frequency = nomad_time_freq();
    if (timer < 0 || frequency <= 0) {
        if (timer >= 0)
            nomad_cap_destroy_owned((uint64_t)timer);
        return -1;
    }
    int64_t status = NET_EMPTY;
    for (;;) {
        status = ask(session, op, handle, 0, NM_VOID_CAP, result, deadline);
        if (op == NET_STREAM_STATE && status == NET_OK && result[0] == NET_CONNECTING)
            status = NET_EMPTY;
        if (status != NET_EMPTY)
            break;
        int64_t now = nomad_time_now();
        if (now < 0) {
            status = -1;
            break;
        }
        uint64_t until = (uint64_t)now + (uint64_t)frequency / 20; /* the old 50 ms beat */
        if (until > deadline)
            until = deadline;
        if ((uint64_t)now >= deadline ||
            nomad_sleep_wait_until((uint64_t)timer, NOMAD_CAP_OWNED, until) < 0) {
            status = -1;
            break;
        }
    }
    nomad_cap_destroy_owned((uint64_t)timer);
    return status;
}

static int lookup(struct nm_session *session, const char *name, uint64_t *address, uint64_t deadline) {
    unsigned octet[4];
    char after;
    if (sscanf(name, "%3u.%3u.%3u.%3u%c", &octet[0], &octet[1], &octet[2], &octet[3], &after) == 4 &&
        octet[0] <= 255 && octet[1] <= 255 && octet[2] <= 255 && octet[3] <= 255) {
        *address = octet[0] | (uint64_t)octet[1] << 8 |
                   (uint64_t)octet[2] << 16 | (uint64_t)octet[3] << 24;
        return 0;
    }
    size_t len = strlen(name);
    if (!len || len > 255)
        return -1;
    int64_t frame = nm_frame_alloc(0);
    if (frame < 0)
        return -1;

    uint64_t reply[2];
    int64_t status = -1;
    if (nm_map((uint64_t)frame, 1, NET_FRAME, NOMAD_MAP_CACHE_DEFAULT) >= 0) {
        memcpy((void *)(uintptr_t)NET_FRAME, name, len);
        int64_t ref = nomad_cap_mint((uint64_t)frame, NOMAD_CAP_OWNED,
                                     NOMAD_RIGHT_READ | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
        if (ref >= 0)
            status = ask(session, NET_DNS_START, len, 0, (uint64_t)ref, reply, deadline);
        nm_unmap(NET_FRAME, 4096);
    }
    nomad_cap_destroy_owned((uint64_t)frame);
    if (status != NET_OK)
        return -1;
    uint64_t handle = reply[0];
    status = poll_net(session, NET_DNS_POLL, handle, reply, deadline);
    if (status != NET_OK) {
        ask(session, NET_CLOSE, handle, 0, NM_VOID_CAP, nullptr, deadline);
        return -1;
    }
    if (reply[0] == 0)
        return -1;
    *address = reply[1];
    return 0;
}

int netstat(struct pad *out, int argc, char **argv) {
    (void)argv;
    if (argc != 0) {
        pad_text(out, PAD_ERROR, "usage: netstat");
        return 2;
    }
    struct nm_session session;
    uint64_t deadline = nm_deadline_ms(NET_WALL_MS);
    if (net_open(&session, out, "netstat", deadline) != 0)
        return 1;
    uint64_t reply[2];
    int64_t status = ask(&session, NET_IFACE_INFO, 0, 0, NM_VOID_CAP, reply, deadline);
    nm_session_close(&session);
    if (status != NET_OK) {
        pad_text(out, PAD_ERROR, "netstat: interface query failed");
        return 1;
    }
    if (!(reply[0] & (UINT64_C(1) << 40))) {
        pad_text(out, PAD_NORMAL, "IPv4 interface unconfigured");
        return 0;
    }
    char address[16], gateway[16], dns[16];
    ipv4_text(address, sizeof address, reply[0]);
    ipv4_text(gateway, sizeof gateway, reply[1]);
    ipv4_text(dns, sizeof dns, reply[1] >> 32);
    pad_text(out, PAD_NORMAL, "IPv4 %s/%u (%s)", address,
             (unsigned)(reply[0] >> 32 & 255),
             reply[0] & (UINT64_C(1) << 41) ? "DHCP" : "static");
    if ((uint32_t)reply[1])
        pad_text(out, PAD_NORMAL, "Gateway %s", gateway);
    if (reply[1] >> 32)
        pad_text(out, PAD_NORMAL, "DNS %s", dns);
    return 0;
}

int resolve(struct pad *out, int argc, char **argv) {
    if (argc != 1) {
        pad_text(out, PAD_ERROR, "usage: resolve NAME");
        return 2;
    }
    uint64_t deadline = nm_deadline_ms(NET_WALL_MS);
    struct nm_session session;
    if (net_open(&session, out, "resolve", deadline) != 0)
        return 1;
    uint64_t address;
    int rc = lookup(&session, argv[0], &address, deadline);
    nm_session_close(&session);
    if (rc != 0) {
        pad_text(out, PAD_ERROR, "resolve: lookup failed for %s", argv[0]);
        return 1;
    }
    char text[16];
    ipv4_text(text, sizeof text, address);
    pad_text(out, PAD_NORMAL, "%s", text);
    return 0;
}

int tcpcheck(struct pad *out, int argc, char **argv) {
    char *end = nullptr;
    unsigned long port = argc == 2 && argv[1][0] >= '0' && argv[1][0] <= '9'
        ? strtoul(argv[1], &end, 10) : 0;
    if (port == 0 || port > 65535 || *end) {
        pad_text(out, PAD_ERROR, "usage: tcpcheck HOST PORT");
        return 2;
    }
    uint64_t deadline = nm_deadline_ms(NET_WALL_MS);
    struct nm_session session;
    if (net_open(&session, out, "tcpcheck", deadline) != 0)
        return 1;
    uint64_t address, reply[2];
    int64_t status = -1;
    if (lookup(&session, argv[0], &address, deadline) == 0) {
        uint64_t seed = (uint64_t)nomad_time_now();
        status = ask(&session, NET_STREAM_DIAL, address, port | ((49152 + (seed & 16383)) << 32),
                     NM_VOID_CAP, reply, deadline);
        if (status == NET_OK) {
            uint64_t handle = reply[0];
            status = poll_net(&session, NET_STREAM_STATE, handle, reply, deadline);
            if (status == NET_OK && reply[0] != NET_ESTABLISHED)
                status = -1;
            /* The cleanup is bounded too: an expired deadline makes the
             * close fail fast instead of waiting on the server. */
            ask(&session, NET_CLOSE, handle, 0, NM_VOID_CAP, nullptr, deadline);
        }
    }
    nm_session_close(&session);
    if (status != NET_OK) {
        pad_text(out, PAD_ERROR, "tcpcheck: %s:%lu did not connect", argv[0], port);
        return 1;
    }
    pad_text(out, PAD_NORMAL, "%s:%lu connected", argv[0], port);
    return 0;
}
