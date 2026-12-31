/* load and tasks: the machine's load and the process view.
 *
 * load reads the kernel's own accounts (CPU_STATS: busy and idle time
 * per core, the user frame budget) and draws one bar per core over a
 * sampling window. tasks walks SRV.Exec's process view (PM_OP_LIST /
 * PM_OP_INFO over the "psrv" door every app is born with): every app,
 * its name, state and run time. Both only read: stopping an app is the
 * launcher's word (nsh's kill builtin). */
#include "utils.h"
#include "visual.h"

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

struct row {
    uint64_t pid;
    uint64_t flags;
    uint64_t cpu0, cpu1;
    char name[17];
    bool cpu_valid;
};

struct table {
    struct row *rows;
    unsigned n, room;
};

/* A row more, or NULL: the memory is spent. */
static struct row *add_row(struct table *t) {
    if (t->n == t->room) {
        unsigned room = t->room ? t->room * 2 : 64;
        struct row *rows = realloc(t->rows, room * sizeof *rows);
        if (!rows)
            return nullptr;
        t->rows = rows;
        t->room = room;
    }
    return &t->rows[t->n++];
}

/* One walk of the process view into `t`: pid, flags, name, CPU ticks.
 * False: some of it is missing. */
static bool snapshot(struct nm_pm *pm, struct table *t) {
    t->n = 0;
    uint64_t reply[2];
    uint64_t cursor = 0;
    for (;;) {
        if (nm_pm_call(pm, NM_PM_OP_LIST, cursor, 0, reply) != 0)
            return false;
        if (reply[0] == 0)
            return true;
        struct row *r = add_row(t);
        if (!r)
            return false;
        *r = (struct row){.pid = reply[0], .flags = reply[1]};
        cursor = reply[1] & UINT64_C(0xFFFFFFFF);
        if (nm_pm_call(pm, NM_PM_OP_INFO, r->pid, NM_PM_INFO_NAME, reply) == 0)
            memcpy(r->name, reply, 16);
        if (r->name[0] == 0)
            strcpy(r->name, "?");
        r->cpu_valid = nm_pm_call(pm, NM_PM_OP_INFO, r->pid, NM_PM_INFO_CPU, reply) == 0;
        if (r->cpu_valid)
            r->cpu0 = reply[0];
    }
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
    struct table table = {0};
    snapshot(&pm, &table);
    struct row *rows = table.rows;
    unsigned n = table.n;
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
    free(rows);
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
    struct table table = {0};
    snapshot(&pm, &table);
    struct row *rows = table.rows;
    unsigned n = table.n;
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
    free(rows);
    if (n == 0)
        pad_text(out, PAD_DIM, "no apps");
    return 0;
}

struct monitor {
    struct table apps;
    struct sample cores;
    int load[MAX_CPUS];
    int average;
    uint64_t memory_used, memory_total;
    int memory_load;
    int64_t stamp;
    unsigned cpus;
    bool complete;
};

#define HISTORY_SAMPLES 60

struct load_point {
    int cpu, memory; /* permille; -1 means there is no reading */
};

struct load_history {
    struct load_point points[HISTORY_SAMPLES];
    unsigned next, count;
};

static void record_load(struct load_history *history, const struct monitor *view) {
    history->points[history->next] = (struct load_point){view->average, view->memory_load};
    history->next = (history->next + 1) % HISTORY_SAMPLES;
    if (history->count < HISTORY_SAMPLES)
        ++history->count;
}

static uint64_t delta(uint64_t now, uint64_t prev) {
    return now >= prev ? now - prev : 0;
}

static unsigned permille(uint64_t used, uint64_t span) {
    return (unsigned)((double)used * 1000.0 / (double)span);
}

static void refresh(struct monitor *now, const struct monitor *prev, struct nm_pm *pm) {
    now->stamp = nomad_time_now();
    int64_t window = now->stamp - prev->stamp;
    uint64_t busy_total = 0, span_total = 0;
    uint64_t unused = 0;
    int64_t count = cpu_stats(UINT64_MAX, &unused);
    now->cpus = count <= 0 ? 0 : count > MAX_CPUS ? MAX_CPUS : (unsigned)count;
    take(&now->cores, now->cpus);
    for (unsigned c = 0; c < now->cpus; ++c) {
        uint64_t busy = delta(now->cores.busy[c], prev->cores.busy[c]);
        uint64_t idle = delta(now->cores.idle[c], prev->cores.idle[c]);
        bool valid = c < prev->cpus && busy + idle > 0;
        now->load[c] = valid ? (int)permille(busy, busy + idle) : -1;
        if (valid) {
            busy_total += busy;
            span_total += busy + idle;
        }
    }
    now->average = span_total ? (int)permille(busy_total, span_total) : -1;
    uint64_t total = 0;
    int64_t free = cpu_stats(NOMAD_STATS_MEMORY, &total);
    bool has_memory = free >= 0 && (uint64_t)free <= total && total > 0;
    now->memory_used = has_memory ? total - (uint64_t)free : 0;
    now->memory_total = has_memory ? total : 0;
    now->memory_load = has_memory ? (int)permille(now->memory_used, total) : -1;
    now->complete = snapshot(pm, &now->apps);
    for (unsigned i = 0; i < now->apps.n; ++i) {
        struct row *r = &now->apps.rows[i];
        r->cpu1 = UINT64_MAX;
        if (!r->cpu_valid || window <= 0 || prev->stamp <= 0 || !(r->flags & NM_PM_LIST_ALIVE))
            continue;
        for (unsigned j = 0; j < prev->apps.n; ++j) {
            const struct row *old = &prev->apps.rows[j];
            if (old->pid == r->pid && old->cpu_valid && r->cpu0 >= old->cpu0) {
                r->cpu1 = permille(r->cpu0 - old->cpu0, (uint64_t)window);
                break;
            }
        }
    }
}

enum monitor_sort { SORT_CPU, SORT_PID, SORT_NAME };
static enum monitor_sort sort_order;

static int compare_rows(const void *a, const void *b) {
    const struct row *left = a, *right = b;
    if (sort_order == SORT_NAME) {
        int name = strcmp(left->name, right->name);
        if (name)
            return name;
    }
    if (sort_order == SORT_CPU && left->cpu1 != right->cpu1) {
        if (left->cpu1 == UINT64_MAX)
            return 1;
        if (right->cpu1 == UINT64_MAX)
            return -1;
        return left->cpu1 > right->cpu1 ? -1 : 1;
    }
    return (left->pid > right->pid) - (left->pid < right->pid);
}

static void meter(const char *label, int value, int width) {
    printf("%-5s [", label);
    int fill = value < 0 ? 0 : (value * width + 500) / 1000;
    fputs("\033[1;92m", stdout);
    for (int i = 0; i < fill; ++i)
        putchar('=');
    fputs(VIS_DIM, stdout);
    for (int i = fill; i < width; ++i)
        putchar('.');
    if (value < 0)
        fputs("]     --", stdout);
    else
        printf("] %3d.%d%%", value / 10, value % 10);
}

static void chart_row(const struct load_history *history, int width, int height, int y, bool memory) {
    int scale = height - 1;
    const char *axis = y == scale ? "100%|" : y == scale / 2 ? " 50%|" : y == 0 ? "  0%|" : "    |";
    bool grid = y == scale || y == scale / 2 || y == 0;
    fputs(VIS_DIM, stdout);
    fputs(axis, stdout);
    fputs(memory ? "\033[1;96;40m" : "\033[1;92;40m", stdout);
    static const char cells[] = "_-=+#";
    unsigned index = (history->next + HISTORY_SAMPLES - (unsigned)width) % HISTORY_SAMPLES;
    for (int x = 0; x < width; ++x) {
        const struct load_point *point = &history->points[index];
        int value = memory ? point->memory : point->cpu;
        if ((unsigned)(width - x) > history->count || value < 0) {
            putchar(grid ? '.' : ' ');
        } else {
            int level = (value * (scale * 4) + 500) / 1000 - y * 4;
            putchar(level < 0 ? (grid ? '.' : ' ') : cells[level > 4 ? 4 : level]);
        }
        index = (index + 1) % HISTORY_SAMPLES;
    }
}

static int draw_history(const struct load_history *history, int row, int cols, int height) {
    int width = (cols - 12) / 2; /* two percentage axes and a two-cell gap */
    if (width > HISTORY_SAMPLES)
        width = HISTORY_SAMPLES;
    visual_row(row++, VIS_BODY);
    printf(VIS_DIM "     %-*s       Memory history", width, "CPU history");
    for (int y = height - 1; y >= 0; --y) {
        visual_row(row++, VIS_BODY);
        chart_row(history, width, height, y, false);
        fputs("  ", stdout);
        chart_row(history, width, height, y, true);
    }
    return row;
}

static unsigned draw_monitor(const struct monitor *view, const struct load_history *history,
                             unsigned *offset, int64_t frequency) {
    int rows, cols;
    visual_size(&rows, &cols);
    visual_row(1, VIS_TITLE);
    if (cols < 46 || rows < 8) {
        visual_text("vistaskmgr: need 46x8; Q Quit", cols);
        fflush(stdout);
        return 1;
    }
    char title[80];
    snprintf(title, sizeof title, " vistaskmgr  |  %u apps  |  %s", view->apps.n,
             sort_order == SORT_CPU ? "CPU" : sort_order == SORT_PID ? "PID" : "Name");
    visual_text(title, cols);
    visual_row(2, VIS_DIM);
    meter("CPU", view->average, 12);
    printf("  %u cores", view->cpus);
    visual_row(3, VIS_DIM);
    meter("Mem", view->memory_load, 12);
    if (view->memory_total) {
        char memory[64];
        snprintf(memory, sizeof memory, "  %llu/%llu MiB",
                 (unsigned long long)(view->memory_used / 256), (unsigned long long)(view->memory_total / 256));
        visual_text(memory, cols - 27);
    }
    // Keep at least two table rows while displaying as many cores as fit.
    unsigned per_line = (unsigned)cols / 23;
    int chart_height = rows >= 22 ? 7 : rows >= 16 ? 5 : 0;
    int spare_rows = rows - 8 - (chart_height ? chart_height + 1 : 0);
    unsigned max_lines = spare_rows > 4 ? 4u : (unsigned)spare_rows;
    unsigned shown = view->cpus < per_line * max_lines ? view->cpus : per_line * max_lines;
    int row = 4;
    for (unsigned c = 0; c < shown; ++c) {
        if (c % per_line == 0)
            visual_row(row++, VIS_DIM);
        char label[8];
        snprintf(label, sizeof label, "c%u", c);
        meter(label, view->load[c], 6);
        fputs("  ", stdout);
    }
    if (chart_height)
        row = draw_history(history, row, cols, chart_height);
    visual_row(row++, VIS_TITLE);
    visual_text("       PID   CPU %    STATE      CPU TIME  NAME", cols);

    unsigned page = (unsigned)(rows - row);
    unsigned last = view->apps.n > page ? view->apps.n - page : 0;
    if (*offset > last)
        *offset = last;
    for (unsigned i = 0; i < page; ++i) {
        visual_row(row + (int)i, VIS_BODY);
        if (i + *offset >= view->apps.n)
            continue;
        const struct row *task = &view->apps.rows[i + *offset];
        char cpu[16] = "--", time[32] = "--";
        if (task->cpu1 != UINT64_MAX)
            snprintf(cpu, sizeof cpu, "%llu.%llu",
                     (unsigned long long)(task->cpu1 / 10), (unsigned long long)(task->cpu1 % 10));
        if (frequency > 0 && task->cpu_valid && (task->flags & NM_PM_LIST_ALIVE))
            time_text(time, sizeof time, task->cpu0, (uint64_t)frequency);
        printf("%10llu %7s    %-7s %10s   ", (unsigned long long)task->pid, cpu,
               task->flags & NM_PM_LIST_ALIVE ? "running" : "exited", time);
        visual_text(task->name, cols - 43);
    }
    visual_row(rows, VIS_STATUS);
    visual_text(view->complete ? " Q Quit  C CPU  P PID  N Name  Up/Down Scroll"
                               : " Process list unavailable or incomplete  Q Quit", cols);
    fflush(stdout);
    return page;
}

int vistaskmgr(int argc, char **argv) {
    if (argc != 1) {
        puts("usage: vistaskmgr");
        return argc == 2 && !strcmp(argv[1], "--help") ? 0 : 2;
    }
    struct nm_pm pm;
    if (nm_pm_open(&pm, PM_RING_VA) != 0) {
        fputs("vistaskmgr: cannot connect to the process manager\n", stderr);
        return 1;
    }
    if (!visual_open()) {
        fputs("vistaskmgr: a terminal is required\n", stderr);
        nm_pm_close(&pm);
        return 1;
    }
    static struct monitor buffers[2];
    struct monitor *view = &buffers[0], *previous = &buffers[1];
    int64_t frequency = nomad_time_freq();
    unsigned offset = 0;
    struct load_history history = {0};
    refresh(view, previous, &pm);
    record_load(&history, view);
    for (;;) {
        qsort(view->apps.rows, view->apps.n, sizeof view->apps.rows[0], compare_rows);
        unsigned page = draw_monitor(view, &history, &offset, frequency);
        int64_t now = nomad_time_now();
        bool timed = frequency > 0 && view->stamp > 0 && now >= view->stamp;
        int wait = 1000;
        if (timed) {
            int64_t remaining = frequency - (now - view->stamp);
            wait = remaining > 0 ? 1 + (int)((double)remaining / (double)frequency * 999.0) : 0;
        }
        int key = visual_key(wait);
        if (key == 'q' || key == 'Q' || key == 17 || key == 3 || key == VIS_EOF || ferror(stdout))
            break;
        switch (key) {
        case 'c': case 'C': sort_order = SORT_CPU; offset = 0; break;
        case 'p': case 'P': sort_order = SORT_PID; offset = 0; break;
        case 'n': case 'N': sort_order = SORT_NAME; offset = 0; break;
        case VIS_UP: if (offset) --offset; break;
        case VIS_DOWN: if (offset < view->apps.n) ++offset; break;
        case VIS_HOME: offset = 0; break;
        case VIS_END: offset = view->apps.n; break;
        case VIS_PAGE_UP: offset = offset > page ? offset - page : 0; break;
        case VIS_PAGE_DOWN: offset += page; break;
        }
        if (timed ? nomad_time_now() - view->stamp >= frequency : key == VIS_TIMEOUT) {
            struct monitor *next = previous;
            refresh(next, view, &pm);
            previous = view;
            view = next;
            record_load(&history, view);
        }
    }
    visual_close();
    nm_pm_close(&pm);
    return ferror(stdout) ? 1 : 0;
}
