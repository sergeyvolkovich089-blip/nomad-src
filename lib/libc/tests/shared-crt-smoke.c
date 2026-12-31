// The ISO C implementation must come from libc.so; malloc is intentionally
// resident in the early native loader. One errno TLS block, one stdio state.
#include <errno.h>
#include <nomad.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern uintptr_t __nomad_c_thread_spawn(void (*)(uintptr_t), uintptr_t);
extern int __nomad_c_thread_join(uintptr_t);
static _Thread_local int local = 123;
static unsigned go;
struct job { int value; int ok; uintptr_t slot; };
static void worker(uintptr_t arg) {
    struct job *j = (struct job *)arg;
    j->slot = (uintptr_t)&errno;
    int initial = errno == 0 && local == 123;
    errno = j->value;
    local = j->value + 100;
    while (!__atomic_load_n(&go, __ATOMIC_ACQUIRE))
        nomad_task_yield();
    j->ok = initial && errno == j->value && local == j->value + 100;
}
static int threads(void) {
    errno = EINVAL;
    local = 999;
    uintptr_t main_slot = (uintptr_t)&errno;
    for (int round = 0; round < 3; ++round) {
        struct job a = { EIO, 0, 0 }, b = { ENOENT, 0, 0 };
        __atomic_store_n(&go, 0, __ATOMIC_RELEASE);
        uintptr_t x = __nomad_c_thread_spawn(worker, (uintptr_t)&a);
        uintptr_t y = __nomad_c_thread_spawn(worker, (uintptr_t)&b);
        __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
        int xok = x && !__nomad_c_thread_join(x);
        int yok = y && !__nomad_c_thread_join(y);
        if (!xok || !yok || !a.ok || !b.ok ||
            a.slot == b.slot || a.slot == main_slot || b.slot == main_slot ||
            errno != EINVAL || local != 999)
            return 0;
    }
    return 1;
}

static int initialized;
static void __attribute__((constructor)) init(void) { initialized = 17; }
static void finish(void) { puts("SHARED-CRT-ATEXIT-OK"); }

int main(int argc, char **argv) {
    if (initialized != 17 || argc < 1 || !argv[0] || atexit(finish))
        return 1;
    char *text = malloc(64);
    if (!text)
        return 2;
    if (snprintf(text, 64, "%s %d", "native", 42) != 9 || strcmp(text, "native 42"))
        return 3;
    volatile int *slot = &errno;
    *slot = EINVAL;
    if (errno != EINVAL)
        return 4;
    FILE *f = fopen("/tmp/shared-crt-smoke.txt", "w+");
    if (!f || fwrite(text, 1, 9, f) != 9 || fflush(f) || fseek(f, 0, SEEK_SET))
        return 5;
    char found[10] = {0};
    if (fread(found, 1, 9, f) != 9 || strcmp(found, text) || fclose(f))
        return 6;
    free(text);
    if (remove("/tmp/shared-crt-smoke.txt"))
        return 7;
    if (!threads())
        return 8;
    puts("SHARED-CRT-THREAD-TLS-OK");
    puts("SHARED-CRT-SMOKE-OK");
    return 0;
}
