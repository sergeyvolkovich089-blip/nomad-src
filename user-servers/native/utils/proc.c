/* load and tasks: the machine's load and the process view.
 *
 * load reads the kernel's own accounts (CPU_STATS: busy and idle time
 * per core, the user frame budget) and draws one bar per core over a
 * sampling window. tasks walks SRV.Exec's process view (PM_OP_LIST /
 * PM_OP_INFO over the "psrv" door every app is born with): every app,
 * its name, state and run time. Both only read: stopping an app is the
 * launcher's word (nsh's kill builtin). */
#include "utils.h"

#include <nomad.h>
#include <nomad/nm.h>
#include <nomad/pad.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef NOMAD_SYS_CPU_STATS
#define NOMAD_SYS_CPU_STATS 80
#endif
#ifndef NOMAD_STATS_MEMORY
#define NOMAD_STATS_MEMORY (UINT64_MAX - 1)
#endif

/* Clear of the pad ring (0x63...) and the power ring (0x62...). */
#define PM_RING_VA UINT64_C(0x640000000000)

#define MAX_CPUS 64
#define BAR 24

static int64_t cpu_stats(uint64_t which, uint64_t *second) {
    return nomad_syscall3_aux(NOMAD_SYS_CPU_STATS, which, 0, 0, second);
}

static void bar(char out[BAR + 1], unsigned permille) {
    unsigned fill = (permille * BAR + 500) / 1000;
    for (unsigned i = 0; i < BAR; i++)
        out[i] = i < fill ? '#' : '.';
    out[BAR] = 0;
}

static unsigned parse_count(const char *s, unsigned max) {
    char *end;
    unsigned long v = strtoul(s, &end, 10);
    if (*s == 0 || *end != 0 || v == 0 || v > max)
        return 0;
    return (unsigned)v;
}

/* --- load ------------------------------------------------------------ */

struct sample {
    uint64_t busy[MAX_CPUS];
    uint64_t idle[MAX_CPUS];
};

static unsigned take(struct sample *s, unsigned cpus) {
    unsigned n = 0;
    for (unsigned c = 0; c < cpus; c++) {
        uint64_t idle = 0;
        int64_t busy = cpu_stats(c, &idle);
        s->busy[c] = busy < 0 ? 0 : (uint64_t)busy;
        s->idle[c] = busy < 0 ? 0 : idle;
        n += busy >= 0;
    }
    return n;
}

int load(struct pad *out, int argc, char **argv) {
    unsigned rounds = 1;
    if (argc > 1 || (argc == 1 && (rounds = parse_count(argv[0], 3600)) == 0)) {
        pad_text(out, PAD_ERROR, "usage: load [seconds]");
        return 2;
    }
    uint64_t ignored = 0;
    int64_t count = cpu_stats(UINT64_MAX, &ignored);
    if (count <= 0) {
        pad_text(out, PAD_ERROR, "load: the kernel keeps no load accounts");
        return 1;
    }
    unsigned cpus = count > MAX_CPUS ? MAX_CPUS : (unsigned)count;
    static struct sample a, b;
    take(&a, cpus);
    for (unsigned r = 0; r < rounds; r++) {
        nm_sleep_ms(1000);
        take(&b, cpus);
        unsigned total_permille = 0;
        for (unsigned c = 0; c < cpus; c++) {
            uint64_t busy = b.busy[c] - a.busy[c];
            uint64_t span = busy + (b.idle[c] - a.idle[c]);
            unsigned permille = span ? (unsigned)(busy * 1000 / span) : 0;
            total_permille += permille;
            char line[BAR + 1];
            bar(line, permille);
            pad_text(out, permille >= 800 ? PAD_STRONG : PAD_NORMAL, "cpu%-2u [%s] %3u.%u%%", c, line,
                     permille / 10, permille % 10);
        }
        uint64_t total_frames = 0;
        int64_t free_frames = cpu_stats(NOMAD_STATS_MEMORY, &total_frames);
        if (free_frames >= 0 && total_frames > 0) {
            uint64_t used = total_frames - (uint64_t)free_frames;
            char line[BAR + 1];
            bar(line, (unsigned)(used * 1000 / total_frames));
            pad_text(out, PAD_NORMAL, "mem   [%s] %llu / %llu MiB", line, (unsigned long long)(used / 256),
                     (unsigned long long)(total_frames / 256));
        }
        unsigned avg = total_permille / cpus;
        pad_text(out, PAD_DIM, "all %u.%u%% over %u core(s)", avg / 10, avg % 10, cpus);
        a = b;
    }
    return 0;
}

/* --- tasks ----------------------------------------------------------- */

#define TASKS_MAX 64

struct row {
    uint64_t pid;
    uint64_t flags;
    uint64_t cpu0, cpu1;
    char name[17];
};

/* One walk of the process view: pid, flags, name, CPU ticks. */
static unsigned snapshot(struct nm_pm *pm, struct row *rows, unsigned max) {
    unsigned n = 0;
    uint64_t reply[2];
    uint64_t cursor = 0;
    while (n < max && nm_pm_call(pm, NM_PM_OP_LIST, cursor, 0, reply) == 0 && reply[0] != 0) {
        struct row *r = &rows[n++];
        *r = (struct row){.pid = reply[0], .flags = reply[1]};
        cursor = reply[1] & UINT64_C(0xFFFFFFFF);
        if (nm_pm_call(pm, NM_PM_OP_INFO, r->pid, NM_PM_INFO_NAME, reply) == 0)
            memcpy(r->name, reply, 16);
        if (r->name[0] == 0)
            strcpy(r->name, "?");
        if (nm_pm_call(pm, NM_PM_OP_INFO, r->pid, NM_PM_INFO_CPU, reply) == 0)
            r->cpu0 = reply[0];
    }
    return n;
}

static void state_text(char *state, size_t cap, const struct row *r) {
    /* "own": this console launched it, so nsh's kill can stop it. */
    snprintf(state, cap, "%s%s", r->flags & NM_PM_LIST_ALIVE ? "running" : "exited",
             r->flags & NM_PM_LIST_MINE ? ", own" : "");
}

static void time_text(char *time, size_t cap, uint64_t ticks, uint64_t freq) {
    uint64_t ms = ticks / (freq / 1000 ? freq / 1000 : 1);
    snprintf(time, cap, "%llu.%03llus", (unsigned long long)(ms / 1000), (unsigned long long)(ms % 1000));
}

/* pst: the process view at one instant — no sampling window, so it
 * answers at once (tasks adds the CPU share over half a second). */
int pst(struct pad *out, int argc, char **argv) {
    (void)argv;
    if (argc != 0) {
        pad_text(out, PAD_ERROR, "usage: pst");
        return 2;
    }
    struct nm_pm pm;
    if (nm_pm_open(&pm, PM_RING_VA) != 0) {
        pad_text(out, PAD_ERROR, "pst: cannot connect to the process manager");
        return 1;
    }
    static struct row rows[TASKS_MAX];
    unsigned n = snapshot(&pm, rows, TASKS_MAX);
    nm_pm_close(&pm);
    uint64_t freq = (uint64_t)nomad_time_freq();
    if (freq == 0)
        freq = 1;
    if (pad_table_begin(out, 4, (const char *[]){"PID", "NAME", "STATE", "CPU TIME"}) != 0)
        return 1;
    pad_table_align(out, 0, PAD_RIGHT);
    pad_table_align(out, 3, PAD_RIGHT);
    for (unsigned i = 0; i < n; i++) {
        const struct row *r = &rows[i];
        char pid[24], state[16], time[32];
        snprintf(pid, sizeof pid, "%llu", (unsigned long long)r->pid);
        state_text(state, sizeof state, r);
        time_text(time, sizeof time, r->cpu0, freq);
        pad_table_row(out, (const char *[]){pid, r->name, state, time});
    }
    pad_table_end(out);
    if (n == 0)
        pad_text(out, PAD_DIM, "no apps");
    return 0;
}

int tasks(struct pad *out, int argc, char **argv) {
    (void)argv;
    if (argc != 0) {
        pad_text(out, PAD_ERROR, "usage: tasks");
        return 2;
    }
    struct nm_pm pm;
    if (nm_pm_open(&pm, PM_RING_VA) != 0) {
        pad_text(out, PAD_ERROR, "tasks: cannot connect to the process manager");
        return 1;
    }
    static struct row rows[TASKS_MAX];
    unsigned n = snapshot(&pm, rows, TASKS_MAX);
    uint64_t reply[2];
    /* The share column: a second reading half a second later. */
    uint64_t t0 = (uint64_t)nomad_time_now();
    nm_sleep_ms(500);
    for (unsigned i = 0; i < n; i++)
        rows[i].cpu1 = nm_pm_call(&pm, NM_PM_OP_INFO, rows[i].pid, NM_PM_INFO_CPU, reply) == 0 ? reply[0] : rows[i].cpu0;
    uint64_t window = (uint64_t)nomad_time_now() - t0;
    nm_pm_close(&pm);

    uint64_t freq = (uint64_t)nomad_time_freq();
    if (freq == 0)
        freq = 1;
    if (pad_table_begin(out, 5, (const char *[]){"PID", "NAME", "STATE", "CPU TIME", "CPU"}) != 0)
        return 1;
    pad_table_align(out, 0, PAD_RIGHT);
    pad_table_align(out, 3, PAD_RIGHT);
    pad_table_align(out, 4, PAD_RIGHT);
    for (unsigned i = 0; i < n; i++) {
        const struct row *r = &rows[i];
        char pid[24], state[16], time[32], share[16];
        snprintf(pid, sizeof pid, "%llu", (unsigned long long)r->pid);
        state_text(state, sizeof state, r);
        time_text(time, sizeof time, r->cpu1, freq);
        uint64_t used = r->cpu1 > r->cpu0 ? r->cpu1 - r->cpu0 : 0;
        unsigned permille = window ? (unsigned)(used * 1000 / window) : 0;
        snprintf(share, sizeof share, "%u.%u%%", permille / 10, permille % 10);
        pad_table_row(out, (const char *[]){pid, r->name, state, time, share});
    }
    pad_table_end(out);
    if (n == 0)
        pad_text(out, PAD_DIM, "no apps");
    return 0;
}
