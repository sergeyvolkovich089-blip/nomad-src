#include "utils.h"
#include <nomad.h>

#include <nomad/nm.h>
#include <nomad/pad.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* The power role in abi/platabi/src/lib.rs. */
#define POWER_BRAND NM_TAG('p', 'w', 'r', 's')
#define POWER_OFF UINT64_C(1)
#define POWER_REBOOT UINT64_C(2)
#define POWER_RING_VA UINT64_C(0x620000000000)

int nomad_date(struct pad *out, int argc, char **argv) {
    (void)argv;
    if (argc != 0) {
        pad_text(out, PAD_ERROR, "usage: date");
        return 2;
    }
    time_t now = time(nullptr);
    struct tm utc;
    if (now == (time_t)-1 || !gmtime_r(&now, &utc)) {
        pad_text(out, PAD_ERROR, "date: wall clock unavailable");
        return 1;
    }
    pad_text(out, PAD_NORMAL, "%04d-%02d-%02d %02d:%02d:%02d UTC", utc.tm_year + 1900,
             utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec);
    return 0;
}

int shut(struct pad *out, int argc, char **argv) {
    if (argc != 1 || (strcmp(argv[0], "off") != 0 && strcmp(argv[0], "reboot") != 0)) {
        pad_text(out, PAD_ERROR, "usage: shut off|reboot");
        return 2;
    }
    const struct nm_entry *e = nm_tranche_find(NM_ROLE_SERVICE, POWER_BRAND, 0);
    if (!e) {
        pad_text(out, PAD_ERROR, "shut: power capability unavailable");
        return 1;
    }
    struct nm_session power;
    if (nm_session_open(&power, e->handle, POWER_RING_VA) != 0) {
        pad_text(out, PAD_ERROR, "shut: cannot connect to power service");
        return 1;
    }
    const uint64_t data[4] = {strcmp(argv[0], "off") == 0 ? POWER_OFF : POWER_REBOOT, 1, 0, 0};
    uint64_t reply[4];
    int rc = nm_session_call(&power, data, nullptr, nullptr, reply, nullptr);
    nm_session_close(&power);
    if (rc != 0 || reply[0] != data[1]) {
        pad_text(out, PAD_ERROR, "shut: power service did not reply");
        return 1;
    }
    /* A successful power request terminates the machine. */
    pad_text(out, PAD_ERROR, "shut: power service returned status %llu", (unsigned long long)reply[1]);
    return 1;
}

int uptime(struct pad *out, int argc, char **argv) {
    (void)argv;
    if (argc != 0) {
        pad_text(out, PAD_ERROR, "usage: uptime");
        return 2;
    }
    /* U4: время с входа в ядро, а не сырой TSC — аппаратный счётчик на
     * входе обычно не ноль, и деление давало смещение в годах. */
    int64_t ticks = nomad_time_boot();
    int64_t frequency = nomad_time_freq();
    if (ticks < 0 || frequency <= 0) {
        pad_text(out, PAD_ERROR, "uptime: monotonic clock unavailable");
        return 1;
    }
    uint64_t seconds = (uint64_t)(ticks / frequency);
    pad_text(out, PAD_NORMAL, "%llu days %02llu:%02llu:%02llu",
             (unsigned long long)(seconds / 86400),
             (unsigned long long)(seconds / 3600 % 24),
             (unsigned long long)(seconds / 60 % 60),
             (unsigned long long)(seconds % 60));
    return 0;
}

int nomad_free(struct pad *out, int argc, char **argv) {
    (void)argv;
    if (argc != 0) {
        pad_text(out, PAD_ERROR, "usage: free");
        return 2;
    }
    const struct nm_entry *pool = nm_tranche_find(NM_ROLE_POOL, 0, 0);
    int64_t available = pool ? nomad_pool_query(pool->handle, NOMAD_CAP_REF) : -1;
    if (available < 0) {
        pad_text(out, PAD_ERROR, "free: process pool unavailable");
        return 1;
    }
    pad_text(out, PAD_NORMAL, "Process pool available: %llu KiB (%llu pages)",
             (unsigned long long)available * 4, (unsigned long long)available);
    return 0;
}
