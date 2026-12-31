/* net.c over a model of srv-net: the bytes of a configuration are those of
 * include/abi/netsockabi, whose own tests pin the same places. */
#include <nomad/net.h>

#include <nomad.h>
#include <nomad/ring.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks, failed;
#define CHECK(x)                                                                                         \
    do {                                                                                                 \
        checks++;                                                                                        \
        if (!(x)) {                                                                                      \
            failed++;                                                                                    \
            printf("%s:%d: %s\n", __FILE__, __LINE__, #x);                                              \
        }                                                                                                \
    } while (0)

#define PAGE 4096u
#define IP(a, b, c, d) ((uint32_t)(a) | (uint32_t)(b) << 8 | (uint32_t)(c) << 16 | (uint32_t)(d) << 24)

/* ---- the program's surroundings ---- */
static struct nm_entry doors[2];
static unsigned door_count;
static unsigned char *span;
/* What srv-net was last asked, through which door, and what it answers. */
static uint64_t opened, asked[4], answer[4];
static unsigned char sent[PAGE], reply_page[PAGE];

const struct nm_entry *nm_tranche_find(uint64_t role, uint64_t badge, unsigned index) {
    (void)role, (void)badge;
    return index < door_count ? &doors[index] : nullptr;
}
int nm_waiter_init(struct nm_waiter *w) { return memset(w, 0, sizeof *w), 0; }
uint64_t nm_waiter_wait(struct nm_waiter *w, uint64_t deadline) { return (void)w, (void)deadline, 0; }
int64_t nm_wake_lane(struct nm_waiter *w, uint64_t bit, uint64_t *sender) { return (void)w, (void)bit, (void)sender, 0; }
unsigned nm_drain(uint64_t chan) { return (void)chan, 0; }
int64_t nm_frame_alloc(unsigned order) { return (void)order, 5; }
int64_t nm_map(uint64_t cap, int owned, uint64_t va, uint32_t rights) { return (void)cap, (void)owned, (void)va, (void)rights, 0; }
void nm_unmap(uint64_t va, uint64_t len) { (void)va, (void)len; }
void nm_sleep_ms(unsigned ms) { (void)ms; }
uint64_t nm_deadline_ms(unsigned ms) { return ms; }
int64_t nomad_time_now(void) { return 0; }
int64_t nomad_random(void *buf, uint64_t len) { return memset(buf, 1, len), 0; }
int64_t nomad_cap_destroy_owned(nomad_cap_t cap) { return (void)cap, 0; }
int64_t nomad_cap_mint(nomad_cap_t src, enum nomad_cap_kind kind, uint32_t rights, uint64_t badge) {
    return (void)src, (void)kind, (void)rights, (void)badge, 6;
}
int nm_session_open(struct nm_session *s, uint64_t door, uint64_t ring_va) {
    memset(s, 0, sizeof *s);
    s->seq = door; /* whose the session is */
    CHECK(ring_va == (uint64_t)(uintptr_t)span || ring_va == (uint64_t)(uintptr_t)span + 8 * PAGE);
    return 0;
}
void nm_session_close(struct nm_session *s) { (void)s; }
int nm_session_call(struct nm_session *s, const uint64_t data[4], const uint64_t caps[4], const int modes[4],
                    uint64_t reply[4], uint64_t *reply_cap) {
    (void)modes, (void)reply_cap;
    opened = s->seq;
    memcpy(asked, data, sizeof asked);
    CHECK(caps[0] == 6);
    memcpy(sent, span + 4 * PAGE, PAGE);
    memcpy(span + 4 * PAGE, reply_page, PAGE);
    memcpy(reply, answer, sizeof answer);
    reply[0] = data[1];
    return 0;
}

static struct nm_net_config manual(uint32_t address, unsigned prefix, uint32_t gateway) {
    return (struct nm_net_config){.manual = 1, .address = address, .prefix = prefix, .gateway = gateway};
}

static void test_check(void) {
    const uint32_t me = IP(192, 168, 1, 20), gate = IP(192, 168, 1, 1), dns = IP(9, 9, 9, 9);
    const struct {
        struct nm_net_config config;
        enum nm_net_config_part wrong;
    } cases[] = {
        {{0}, NM_NET_CONFIG_GOOD},
        {{.dns = {dns, gate}}, NM_NET_CONFIG_GOOD},
        {manual(me, 24, gate), NM_NET_CONFIG_GOOD},
        {manual(IP(10, 0, 0, 1), 8, 0), NM_NET_CONFIG_GOOD},
        {manual(IP(10, 0, 0, 0), 31, IP(10, 0, 0, 1)), NM_NET_CONFIG_GOOD},
        {manual(IP(10, 0, 0, 0), 32, 0), NM_NET_CONFIG_GOOD},
        {manual(IP(10, 0, 1, 0), 22, IP(10, 0, 3, 254)), NM_NET_CONFIG_GOOD},
        {manual(0, 24, 0), NM_NET_CONFIG_ADDRESS},
        {manual(IP(127, 0, 0, 1), 8, 0), NM_NET_CONFIG_ADDRESS},
        {manual(IP(239, 1, 1, 1), 24, 0), NM_NET_CONFIG_ADDRESS},
        {manual(IP(192, 168, 1, 0), 24, 0), NM_NET_CONFIG_ADDRESS},
        {manual(IP(192, 168, 1, 255), 24, 0), NM_NET_CONFIG_ADDRESS},
        {manual(IP(10, 0, 3, 255), 22, 0), NM_NET_CONFIG_ADDRESS},
        {manual(me, 0, 0), NM_NET_CONFIG_PREFIX},
        {manual(me, 33, 0), NM_NET_CONFIG_PREFIX},
        {manual(me, 24, me), NM_NET_CONFIG_GATEWAY},
        {manual(me, 24, IP(192, 168, 2, 1)), NM_NET_CONFIG_GATEWAY},
        {manual(IP(10, 0, 0, 5), 32, IP(10, 0, 0, 1)), NM_NET_CONFIG_GATEWAY},
        {{.address = me}, NM_NET_CONFIG_ADDRESS},
        {{.gateway = gate}, NM_NET_CONFIG_GATEWAY},
        {{.dns = {0, dns}}, NM_NET_CONFIG_DNS},
        {{.dns = {dns, 0, dns}}, NM_NET_CONFIG_DNS},
        {{.dns = {IP(0, 1, 1, 1)}}, NM_NET_CONFIG_DNS},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        const enum nm_net_config_part found = nm_net_config_check(&cases[i].config);
        if (found != cases[i].wrong)
            printf("case %zu: %d\n", i, (int)found);
        CHECK(found == cases[i].wrong);
    }
}

static void test_addresses(void) {
    char text[16];
    uint32_t address = 0;
    for (unsigned i = 0; i < 256; i++) {
        const uint32_t made = IP(i, 255 - i, i / 2, 9);
        nm_net_format_address(made, text);
        CHECK(nm_net_parse_address(text, &address) && address == made);
    }
    nm_net_format_address(IP(255, 255, 255, 255), text);
    CHECK(strcmp(text, "255.255.255.255") == 0);
    const char *bad[] = {"", "1.2.3", "1.2.3.", "1.2.3.4.", "1.2.3.4.5", "1.2.3.256", "1..3.4", " 1.2.3.4", "1.2.3.4 ",
                         "1.2.3.0004", "a.b.c.d", "1.2.3.-4"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(!nm_net_parse_address(bad[i], &address));
}

static void test_configuration(void) {
    struct nm_net n;
    struct nm_net_state state;
    const uint64_t va = (uint64_t)(uintptr_t)span;
    doors[0] = (struct nm_entry){.badge = (uint64_t)('n' | 't' << 8) << 48 | 12, .handle = 70};
    doors[1] = (struct nm_entry){.badge = (uint64_t)('n' | 'c' << 8) << 48 | 12, .handle = 71};
    door_count = 0;
    CHECK(!nm_net_granted() && nm_net_open(&n, va) == NM_NET_E_LINK);
    door_count = 1;
    CHECK(nm_net_granted() && !nm_net_may_configure() && nm_net_open(&n, va) == 0);

    /* The state, as the test of include/abi/netsockabi has it. */
    static const unsigned char bytes[72] = {
        'N', 'C', '1', 2, 10, 0, 0, 7, 24, 0, 0, 0, 10, 0, 0, 1, 9, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3, 0, 0, 0, 0x52, 0x54, 0, 0x12, 0x34, 0x56, 0, 0, 10, 0, 0, 8, 25, 0, 0, 0, 10, 0, 0, 2, 9, 9, 9, 9, 8, 8, 8, 8,
    };
    memcpy(reply_page, bytes, sizeof bytes);
    CHECK(nm_net_state(&n, &state) == 0 && opened == 70 && asked[0] == 22 && asked[2] == PAGE);
    CHECK(state.config.manual && state.config.address == IP(10, 0, 0, 7) && state.config.prefix == 24);
    CHECK(state.config.gateway == IP(10, 0, 0, 1) && state.config.dns[0] == IP(9, 9, 9, 9) && !state.config.dns[1]);
    CHECK(state.configured && state.kept && state.mac[0] == 0x52 && state.mac[5] == 0x56);
    CHECK(state.address == IP(10, 0, 0, 8) && state.prefix == 25 && state.gateway == IP(10, 0, 0, 2));
    CHECK(state.dns[0] == IP(9, 9, 9, 9) && state.dns[1] == IP(8, 8, 8, 8) && !state.dns[2]);

    struct nm_net_config config = state.config;
    int kept = 7;
    CHECK(nm_net_configure(&n, &config, &kept) == NM_NET_E_DENIED);
    door_count = 2;
    CHECK(nm_net_may_configure());
    answer[2] = 1;
    CHECK(nm_net_configure(&n, &config, &kept) == 0 && kept == 1);
    CHECK(opened == 71 && asked[0] == 23 && asked[2] == 32 && memcmp(sent, bytes, 32) == 0);
    answer[2] = 0;
    config = (struct nm_net_config){.dns = {IP(1, 1, 1, 1)}};
    CHECK(nm_net_configure(&n, &config, &kept) == 0 && kept == 0 && sent[3] == 1 && sent[16] == 1 && sent[4] == 0);
    CHECK(nm_net_configure(&n, &config, nullptr) == 0);
    answer[1] = 12;
    CHECK(nm_net_configure(&n, &config, nullptr) == NM_NET_E_DENIED);
    answer[1] = 1;
    CHECK(nm_net_state(&n, &state) == NM_NET_E_LINK);
    config.address = 5;
    asked[0] = 0;
    CHECK(nm_net_configure(&n, &config, nullptr) == NM_NET_E_BAD_ARGS && asked[0] == 0);
    nm_net_close(&n);
}

int main(void) {
    span = aligned_alloc(PAGE, NM_NET_SPAN);
    if (!span)
        return 2;
    memset(span, 0, NM_NET_SPAN);
    test_check();
    test_addresses();
    test_configuration();
    free(span);
    printf("net: %u checks, %u failed\n", checks, failed);
    return failed != 0;
}
