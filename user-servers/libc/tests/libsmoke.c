typedef unsigned long u64;

static __thread u64 tls_acc = 40;

u64 smoke_add(u64 a, u64 b) {
    return a + b;
}

static u64 table_mul3(u64 a, u64 b) {
    return a * 3 + b;
}

/* .data.rel.ro table: tests R_X86_64_RELATIVE + RELRO sealing. */
static u64 (*const table[2])(u64, u64) = { smoke_add, table_mul3 };

u64 smoke_dispatch(u64 i, u64 a, u64 b) {
    return table[i & 1](a, b);
}

/* Exercises -fstack-protector-strong (__stack_chk_guard / __stack_chk_fail). */
__attribute__((noinline))
u64 smoke_stack_sum(u64 n) {
    volatile unsigned char buf[64];
    u64 count = n < 64 ? n : 64;
    for (u64 i = 0; i < count; ++i) {
        buf[i] = (unsigned char)i;
    }
    u64 sum = 0;
    for (u64 i = 0; i < count; ++i) {
        sum += buf[i];
    }
    return sum;
}

/* Exercises -ftls-model=global-dynamic (__tls_get_addr + DTPMOD64/DTPOFF64). */
u64 smoke_tls_bump(u64 delta) {
    tls_acc += delta;
    return tls_acc;
}
