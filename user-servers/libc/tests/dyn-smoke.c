#include <stdio.h>

typedef unsigned long u64;

extern u64 smoke_add(u64 a, u64 b);
extern u64 smoke_dispatch(u64 i, u64 a, u64 b);
extern u64 smoke_stack_sum(u64 n);
extern u64 smoke_tls_bump(u64 delta);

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
    puts("DYN-SMOKE-OK");
    return 0;
}
