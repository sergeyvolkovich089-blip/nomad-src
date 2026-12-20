#include <stdio.h>
#include <stdint.h>

typedef unsigned long u64;

extern u64 smoke_add(u64 a, u64 b);
extern u64 smoke_dispatch(u64 i, u64 a, u64 b);
extern u64 smoke_stack_sum(u64 n);
extern u64 smoke_tls_bump(u64 delta);

extern uintptr_t __nomad_c_thread_spawn(void (*)(uintptr_t), uintptr_t);
extern int __nomad_c_thread_join(uintptr_t);
static void worker(uintptr_t arg) {
    u64 *result = (u64 *)arg;
    *result = smoke_tls_bump(3) == 43 && smoke_tls_bump(1) == 44;
}

int main(void) {
    if (smoke_add(6, 7) != 13) {
        puts("DYN-SMOKE-FAIL: add");
        return 1;
    }
    if (smoke_dispatch(0, 10, 20) != 30 || smoke_dispatch(1, 10, 20) != 50) {
        puts("DYN-SMOKE-FAIL: dispatch");
        return 2;
    }
    if (smoke_stack_sum(10) != 45) {
        puts("DYN-SMOKE-FAIL: stack_sum");
        return 3;
    }
    if (smoke_tls_bump(2) != 42 || smoke_tls_bump(5) != 47) {
        puts("DYN-SMOKE-FAIL: tls_bump");
        return 4;
    }
    for (unsigned i = 0; i < 3; ++i) {
        u64 result = 0;
        uintptr_t thread = __nomad_c_thread_spawn(worker, (uintptr_t)&result);
        if (!thread || __nomad_c_thread_join(thread) || !result || smoke_tls_bump(0) != 47) {
            puts("DYN-SMOKE-FAIL: thread TLS");
            return 5;
        }
    }
    puts("DYN-THREAD-TLS-OK");
    puts("DYN-SMOKE-OK");
    return 0;
}
