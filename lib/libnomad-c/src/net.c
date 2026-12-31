/* TCP, host names and the interface through srv-net; the words are
 * include/abi/netsockabi's. */
#include <nomad/net.h>

#include <nomad.h>
#include <nomad/ring.h>
#include <string.h>

#define PAGE UINT64_C(4096)
/* nm_session's ring takes the first two pages of the span. */
#define DATA_AT (UINT64_C(4) * PAGE)
#define CONFIG_AT (UINT64_C(8) * PAGE) /* the configurator's ring */

#define OP_CLOSE UINT64_C(4)
#define OP_STREAM_DIAL UINT64_C(8)
#define OP_STREAM_SEND UINT64_C(11)
#define OP_STREAM_RECV UINT64_C(12)
#define OP_STREAM_STATE UINT64_C(13)
#define OP_DNS_START UINT64_C(14)
#define OP_DNS_POLL UINT64_C(15)
#define OP_IFACE_INFO UINT64_C(16)
#define OP_SET_WAKE UINT64_C(17)
#define OP_CONFIG_GET UINT64_C(22)
#define OP_CONFIG_SET UINT64_C(23)

#define S_OK UINT64_C(0)
#define S_EMPTY UINT64_C(4)
#define S_REFUSED UINT64_C(5)
#define S_CLOSED UINT64_C(8)
#define S_NOT_FOUND UINT64_C(10)
#define S_IN_USE UINT64_C(11)
#define S_DENIED UINT64_C(12)

/* The configuration on the wire and in srv-net's file. */
#define CONFIG_BYTES 32u
#define STATE_BYTES 72u
#define MODE_AUTO 1
#define MODE_MANUAL 2
#define STATE_CONFIGURED 1u
#define STATE_KEPT 2u

#define STATE_CONNECTING UINT64_C(1)
#define STATE_ESTABLISHED UINT64_C(2)
#define IFACE_CONFIGURED (UINT64_C(1) << 40)
#define IFACE_DHCP (UINT64_C(1) << 41)

#define WAKE_NET UINT64_C(1)
/* A wake-up that was lost costs no more than this. */
#define LOOK_AGAIN_MS 250u
#define PORT_FIRST 49152u
#define PORT_COUNT 16384u
#define NAME_MAX_BYTES 255u

static uint64_t door(void) {
    for (unsigned i = 0;; i++) {
        const struct nm_entry *e = nm_tranche_find(NM_ROLE_SERVICE, 0, i);
        if (!e)
            return NM_VOID_CAP;
        if ((e->badge >> 48) == (uint64_t)('n' | 't' << 8) || e->badge == NM_TAG('n', 's', 'r', 'v'))
            return e->handle;
    }
}

static uint64_t config_door(void) {
    for (unsigned i = 0;; i++) {
        const struct nm_entry *e = nm_tranche_find(NM_ROLE_SERVICE, 0, i);
        if (!e)
            return NM_VOID_CAP;
        if ((e->badge >> 48) == (uint64_t)('n' | 'c' << 8))
            return e->handle;
    }
}

int nm_net_may_configure(void) { return config_door() != NM_VOID_CAP; }

int nm_net_granted(void) { return door() != NM_VOID_CAP; }

static unsigned char *page_of(const struct nm_net *n) { return (unsigned char *)(uintptr_t)(n->va + DATA_AT); }

/* One call through `s`; `cap` (moved) or NM_VOID_CAP. The status word, or
 * UINT64_MAX. */
static uint64_t call_on(struct nm_net *n, struct nm_session *s, uint64_t op, uint64_t a, uint64_t b, uint64_t cap,
                        uint64_t out[2]) {
    const uint64_t data[4] = {op, ++n->tag, a, b};
    const uint64_t caps[4] = {cap, NM_VOID_CAP, NM_VOID_CAP, NM_VOID_CAP};
    uint64_t reply[4] = {0};
    if (nm_session_call(s, data, caps, nullptr, reply, nullptr) != 0 || reply[0] != data[1])
        return UINT64_MAX;
    out[0] = reply[2];
    out[1] = reply[3];
    return reply[1];
}

static uint64_t call(struct nm_net *n, uint64_t op, uint64_t a, uint64_t b, uint64_t cap, uint64_t out[2]) {
    return call_on(n, &n->s, op, a, b, cap, out);
}

/* The same with the data page. */
static uint64_t call_page_on(struct nm_net *n, struct nm_session *s, uint64_t op, uint64_t a, uint64_t b,
                             uint64_t out[2]) {
    const int64_t ref = nomad_cap_mint(
        n->frame, NOMAD_CAP_OWNED, NOMAD_RIGHT_READ | NOMAD_RIGHT_WRITE | NOMAD_RIGHT_MAP | NOMAD_RIGHT_TRANSFER, 0);
    return ref < 0 ? UINT64_MAX : call_on(n, s, op, a, b, (uint64_t)ref, out);
}

static uint64_t call_page(struct nm_net *n, uint64_t op, uint64_t a, uint64_t b, uint64_t out[2]) {
    return call_page_on(n, &n->s, op, a, b, out);
}

static int over(uint64_t deadline) { return (uint64_t)nomad_time_now() >= deadline; }

/* Until srv-net says "look again", or the deadline. */
static void rest(struct nm_net *n, uint64_t deadline) {
    const uint64_t again = nm_deadline_ms(LOOK_AGAIN_MS);
    if (n->lane <= 0) { /* an older server: ask it often */
        nm_sleep_ms(5);
        return;
    }
    (void)nm_waiter_wait(&n->wait, deadline < again ? deadline : again);
    (void)nm_drain((uint64_t)n->lane);
}

int nm_net_open(struct nm_net *n, uint64_t va) {
    memset(n, 0, sizeof *n);
    n->va = va;
    const uint64_t service = door();
    if (service == NM_VOID_CAP || nm_waiter_init(&n->wait) != 0)
        return NM_NET_E_LINK;
    const int64_t frame = nm_frame_alloc(0);
    if (frame <= 0)
        goto no_frame;
    n->frame = (uint64_t)frame;
    if (nm_map(n->frame, 1, va + DATA_AT, NOMAD_MAP_CACHE_DEFAULT) < 0)
        goto no_map;
    if (nm_session_open(&n->s, service, va) != 0)
        goto no_session;
    (void)nomad_random(&n->salt, sizeof n->salt);
    uint64_t sender = NM_VOID_CAP, out[2];
    n->lane = nm_wake_lane(&n->wait, WAKE_NET, &sender);
    if (n->lane > 0 && call(n, OP_SET_WAKE, 0, 0, sender, out) != S_OK) {
        (void)nomad_cap_destroy_owned((uint64_t)n->lane);
        n->lane = 0;
    }
    return 0;
no_session:
    nm_unmap(va + DATA_AT, PAGE);
no_map:
    (void)nomad_cap_destroy_owned(n->frame);
no_frame:
    (void)nomad_cap_destroy_owned(n->wait.sync);
    return NM_NET_E_LINK;
}

void nm_net_close(struct nm_net *n) {
    if (!n->frame)
        return;
    nm_session_close(&n->s);
    nm_unmap(n->va + DATA_AT, PAGE);
    (void)nomad_cap_destroy_owned(n->frame);
    if (n->lane > 0)
        (void)nomad_cap_destroy_owned((uint64_t)n->lane);
    (void)nomad_cap_destroy_owned(n->wait.sync);
    memset(n, 0, sizeof *n);
}

int nm_net_info(struct nm_net *n, struct nm_net_info *out) {
    uint64_t r[2];
    memset(out, 0, sizeof *out);
    if (call(n, OP_IFACE_INFO, 0, 0, NM_VOID_CAP, r) != S_OK)
        return NM_NET_E_LINK;
    out->address = (uint32_t)r[0];
    out->prefix = (unsigned)(r[0] >> 32 & 0xFF);
    out->configured = (r[0] & IFACE_CONFIGURED) != 0;
    out->dhcp = (r[0] & IFACE_DHCP) != 0;
    out->gateway = (uint32_t)r[1];
    out->dns = (uint32_t)(r[1] >> 32);
    return 0;
}

static uint32_t get32(const unsigned char *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void put32(unsigned char *p, uint32_t v) {
    for (unsigned i = 0; i < 4; i++)
        p[i] = (unsigned char)(v >> (8 * i));
}

int nm_net_state(struct nm_net *n, struct nm_net_state *out) {
    uint64_t r[2];
    memset(out, 0, sizeof *out);
    const uint64_t st = call_page(n, OP_CONFIG_GET, PAGE, 0, r);
    if (st != S_OK)
        return NM_NET_E_LINK; /* an older srv-net does not know the word */
    unsigned char p[STATE_BYTES];
    memcpy(p, page_of(n), sizeof p);
    out->config.manual = p[3] == MODE_MANUAL;
    out->config.address = get32(p + 4);
    out->config.prefix = get32(p + 8);
    out->config.gateway = get32(p + 12);
    const uint32_t flags = get32(p + 32);
    out->configured = (flags & STATE_CONFIGURED) != 0;
    out->kept = (flags & STATE_KEPT) != 0;
    memcpy(out->mac, p + 36, sizeof out->mac);
    out->address = get32(p + 44);
    out->prefix = get32(p + 48);
    out->gateway = get32(p + 52);
    for (unsigned i = 0; i < NM_NET_DNS_MAX; i++) {
        out->config.dns[i] = get32(p + 16 + 4 * i);
        out->dns[i] = get32(p + 56 + 4 * i);
    }
    return 0;
}

int nm_net_configure(struct nm_net *n, const struct nm_net_config *c, int *kept) {
    if (nm_net_config_check(c) != NM_NET_CONFIG_GOOD)
        return NM_NET_E_BAD_ARGS;
    const uint64_t service = config_door();
    if (service == NM_VOID_CAP)
        return NM_NET_E_DENIED;
    struct nm_session s;
    if (nm_session_open(&s, service, n->va + CONFIG_AT) != 0)
        return NM_NET_E_LINK;
    unsigned char *p = page_of(n);
    memset(p, 0, CONFIG_BYTES);
    memcpy(p, "NC1", 3);
    p[3] = c->manual ? MODE_MANUAL : MODE_AUTO;
    put32(p + 4, c->address);
    put32(p + 8, c->prefix);
    put32(p + 12, c->gateway);
    for (unsigned i = 0; i < NM_NET_DNS_MAX; i++)
        put32(p + 16 + 4 * i, c->dns[i]);
    uint64_t r[2] = {0};
    const uint64_t st = call_page_on(n, &s, OP_CONFIG_SET, CONFIG_BYTES, 0, r);
    nm_session_close(&s);
    if (kept)
        *kept = st == S_OK && r[0] != 0;
    return st == S_OK ? 0 : st == S_DENIED ? NM_NET_E_DENIED : st == UINT64_MAX ? NM_NET_E_LINK : NM_NET_E_BAD_ARGS;
}

int nm_net_resolve(struct nm_net *n, const char *host, uint32_t *address, uint64_t deadline) {
    if (nm_net_parse_address(host, address))
        return 0;
    const size_t len = strlen(host);
    if (len == 0 || len > NAME_MAX_BYTES)
        return NM_NET_E_BAD_ARGS;
    uint64_t out[2], done[2];
    memcpy(page_of(n), host, len);
    uint64_t st = call_page(n, OP_DNS_START, len, 0, out);
    if (st != S_OK)
        return st == UINT64_MAX ? NM_NET_E_LINK : NM_NET_E_NOT_FOUND;
    const uint64_t query = out[0];
    for (;;) {
        st = call(n, OP_DNS_POLL, query, 0, NM_VOID_CAP, out);
        if (st == S_OK) {
            *address = (uint32_t)out[1];
            return 0;
        }
        if (st != S_EMPTY)
            return st == UINT64_MAX ? NM_NET_E_LINK : NM_NET_E_NOT_FOUND;
        if (over(deadline)) {
            (void)call(n, OP_CLOSE, query, 0, NM_VOID_CAP, done);
            return NM_NET_E_TIMEOUT;
        }
        rest(n, deadline);
    }
}

int64_t nm_net_connect(struct nm_net *n, uint32_t address, uint16_t port, uint64_t deadline) {
    uint64_t out[2] = {0}, st = S_IN_USE;
    if (port == 0 || address == 0)
        return NM_NET_E_BAD_ARGS;
    for (unsigned step = 0; step < 64 && st == S_IN_USE; step++) {
        const uint64_t local = PORT_FIRST + (n->salt++ % PORT_COUNT);
        st = call(n, OP_STREAM_DIAL, address, (uint64_t)port | local << 32, NM_VOID_CAP, out);
    }
    if (st != S_OK)
        return st == UINT64_MAX ? NM_NET_E_LINK : NM_NET_E_REFUSED;
    const int64_t handle = (int64_t)out[0];
    for (;;) {
        st = call(n, OP_STREAM_STATE, (uint64_t)handle, 0, NM_VOID_CAP, out);
        if (st == S_OK && out[0] == STATE_ESTABLISHED)
            return handle;
        const int waiting = st == S_OK && out[0] == STATE_CONNECTING;
        if (!waiting || over(deadline)) {
            nm_net_hang_up(n, handle);
            return st == UINT64_MAX ? NM_NET_E_LINK : waiting ? NM_NET_E_TIMEOUT : NM_NET_E_REFUSED;
        }
        rest(n, deadline);
    }
}

int64_t nm_net_send(struct nm_net *n, int64_t handle, const void *data, size_t len, uint64_t deadline) {
    if (len == 0)
        return 0;
    if (len > PAGE)
        len = PAGE;
    memcpy(page_of(n), data, len);
    for (;;) {
        uint64_t out[2];
        const uint64_t st = call_page(n, OP_STREAM_SEND, (uint64_t)handle, len, out);
        if (st == S_OK && out[0] > 0)
            return out[0] <= len ? (int64_t)out[0] : NM_NET_E_LINK;
        if (st != S_OK && st != S_EMPTY)
            return st == UINT64_MAX ? NM_NET_E_LINK : NM_NET_E_CLOSED;
        if (over(deadline))
            return NM_NET_E_TIMEOUT;
        rest(n, deadline);
    }
}

int64_t nm_net_recv(struct nm_net *n, int64_t handle, void *data, size_t len, uint64_t deadline) {
    if (len == 0)
        return 0;
    if (len > PAGE)
        len = PAGE;
    for (;;) {
        uint64_t out[2];
        const uint64_t st = call_page(n, OP_STREAM_RECV, (uint64_t)handle, len, out);
        if (st == S_OK) {
            if (out[0] > len)
                return NM_NET_E_LINK;
            memcpy(data, page_of(n), (size_t)out[0]);
            return (int64_t)out[0];
        }
        if (st != S_EMPTY)
            return st == UINT64_MAX ? NM_NET_E_LINK : NM_NET_E_CLOSED;
        if (over(deadline))
            return NM_NET_E_TIMEOUT;
        rest(n, deadline);
    }
}

void nm_net_hang_up(struct nm_net *n, int64_t handle) {
    uint64_t out[2];
    if (handle > 0)
        (void)call(n, OP_CLOSE, (uint64_t)handle, 0, NM_VOID_CAP, out);
}
