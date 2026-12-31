/* nomad_h_test.c — самотест заголовка include/nomad.h.
 *
 * Компилируется scripts/libuserspace_c_test.sh в двух режимах:
 *   1) x86_64-freestanding -c -DNOMAD_HEADER_CHECK — синтаксис/типы/
 *      раскладка зеркала + сигнатуры всех обёрток (без хоста);
 *   2) нативный прогон — чистые хелперы (BDF/devid, ResDesc-декодеры,
 *      коды ошибок, хендлы). Сисколл-стабы НЕ вызываются: якоря берут
 *      адреса, не входя в ядро хоста.
 *
 * Это НЕ cargo-тест: файл живёт рядом с заголовком для дисциплины зеркал
 * (правка nomad.h/ABI ядра — синхронная правка здесь).
 */

#include "nomad.h"

#ifndef NOMAD_HEADER_CHECK
#include <stdio.h>
#endif

/* Сигнатурные якоря ВСЕХ функций заголовка: взятие адресов и вызовы
 * чистых арифметических хелперов. used — якоря живут даже в
 * freestanding-компиляции без main. Сисколлы не исполняются. */
__attribute__((used)) static void nomad_h_anchor(void)
{
    /* Сырые стабы. */
    int64_t (*volatile s0)(uint64_t) = nomad_syscall0;
    int64_t (*volatile s1)(uint64_t, uint64_t) = nomad_syscall1;
    int64_t (*volatile s2)(uint64_t, uint64_t, uint64_t) = nomad_syscall2;
    int64_t (*volatile s3)(uint64_t, uint64_t, uint64_t, uint64_t)
        = nomad_syscall3;
    int64_t (*volatile s4)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t)
        = nomad_syscall4;
    int64_t (*volatile s5)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                           uint64_t) = nomad_syscall5;
    int64_t (*volatile s6)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                           uint64_t, uint64_t) = nomad_syscall6;

    /* Cap-группа. */
    int64_t (*volatile cm)(nomad_cap_t, enum nomad_cap_kind, nomad_rights_t,
                           uint64_t) = nomad_cap_mint;
    int64_t (*volatile cd)(nomad_cap_t) = nomad_cap_destroy;
    int64_t (*volatile cdo)(nomad_cap_t) = nomad_cap_destroy_owned;
    int64_t (*volatile cr)(nomad_cap_t, enum nomad_cap_kind) = nomad_cap_rights;
    int64_t (*volatile cv)(nomad_cap_t) = nomad_cap_revoke;

    /* BOOT_INFO_QUERY. */
    int64_t (*volatile qs)(uint64_t) = nomad_boot_info_query_size;
    int64_t (*volatile qi)(uint64_t, void *, uint64_t)
        = nomad_boot_info_query_into;

    /* Sleep/IRQ. */
    int64_t (*volatile sc)(void) = nomad_sleep_handle_create;
    int64_t (*volatile sw)(nomad_cap_t, enum nomad_cap_kind) = nomad_sleep_wait;
    int64_t (*volatile wk)(nomad_cap_t, enum nomad_cap_kind, uint64_t)
        = nomad_sleep_wake;
    int64_t (*volatile ib)(nomad_cap_t, nomad_cap_t, uint64_t) = nomad_irq_bind;

    /* MEM. */
    int64_t (*volatile ma)(nomad_cap_t, uint64_t) = nomad_mem_alloc;
    int64_t (*volatile mm)(nomad_cap_t, enum nomad_cap_kind, nomad_cap_t,
                           enum nomad_cap_kind, uint64_t, nomad_rights_t)
        = nomad_mem_map;
    int64_t (*volatile mu)(nomad_cap_t, uint64_t, uint64_t) = nomad_mem_unmap;
    int64_t (*volatile ac)(nomad_cap_t, enum nomad_cap_kind) = nomad_as_create;

    /* DMA (п.12: device_register(ecam, kind, bdf)). */
    int64_t (*volatile dr)(nomad_cap_t, enum nomad_cap_kind, uint32_t)
        = nomad_device_register;
    int64_t (*volatile da)(nomad_cap_t) = nomad_dma_attach;
    int64_t (*volatile dm)(nomad_cap_t, nomad_cap_t, uint64_t) = nomad_dma_map;
    int64_t (*volatile daddr)(nomad_cap_t) = nomad_dma_address;
    int64_t (*volatile du)(nomad_cap_t) = nomad_dma_unmap;

    /* TIME/TASK. */
    int64_t (*volatile tn)(void) = nomad_time_now;
    int64_t (*volatile tf)(void) = nomad_time_freq;
    void (*volatile te)(uint64_t) = nomad_task_exit;
    int64_t (*volatile tcr)(nomad_cap_t, enum nomad_cap_kind) =
        nomad_task_create;
    int64_t (*volatile tcc)(nomad_cap_t, enum nomad_cap_kind, uint64_t) =
        nomad_task_ctx_create;
    int64_t (*volatile tcrs)(nomad_cap_t, enum nomad_cap_kind, uint64_t,
                             uint64_t, uint64_t, uint64_t) =
        nomad_task_ctx_regs;
    int64_t (*volatile tt)(nomad_cap_t, enum nomad_cap_kind, uint64_t) =
        nomad_task_tls;
    int64_t (*volatile ts)(nomad_cap_t, enum nomad_cap_kind) =
        nomad_task_start;

    /* Группы задач и квоты (шаг 22). */
    int64_t (*volatile tgc)(nomad_cap_t, enum nomad_cap_kind) =
        nomad_task_group_create;
    int64_t (*volatile tgd)(nomad_cap_t, enum nomad_cap_kind) =
        nomad_task_group_destroy;
    int64_t (*volatile tgl)(nomad_cap_t, enum nomad_cap_kind, uint64_t,
                            uint64_t) = nomad_task_group_limit;
    int64_t (*volatile tgq)(nomad_cap_t, enum nomad_cap_kind, uint64_t,
                            uint64_t *) = nomad_task_group_query;

    /* Чистые хелперы: вызов безопасен и на хосте (без syscall).
     * Хелперы НЕ NULL-safe (как и Rust-зеркало) — чистый дескриптор. */
    static const nomad_resdesc_t zero;
    volatile uint64_t sink = nomad_bdf(0, 1, 0);
    sink += nomad_devid(2, 3, 2);
    sink += NOMAD_CAP_MAKE(NOMAD_KOBJ_DEVICE, 0);
    sink += nomad_resdesc_cache(&zero);
    volatile bool b = nomad_is_err(-905);
    b |= !nomad_resdesc_ecam_buses(&zero, NULL, NULL); /* badge 0 — false */
    volatile uint32_t code = nomad_err_code(-905);

    (void)s0; (void)s1; (void)s2; (void)s3; (void)s4; (void)s5; (void)s6;
    (void)cm; (void)cd; (void)cdo; (void)cr; (void)cv; (void)qs; (void)qi;
    (void)sc; (void)sw; (void)wk; (void)ib; (void)ma; (void)mm; (void)mu;
    (void)ac;
    (void)dr; (void)da; (void)dm; (void)daddr; (void)du; (void)tn; (void)tf;
    (void)te; (void)tcr; (void)tcc; (void)tcrs; (void)tt; (void)ts;
    (void)tgc; (void)tgd; (void)tgl; (void)tgq;
    (void)sink; (void)b; (void)code;
}

#ifndef NOMAD_HEADER_CHECK

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,     \
                    #cond);                                            \
            return 1;                                                   \
        }                                                               \
    } while (0)

int main(void)
{
    nomad_h_anchor();

    /* ---------- коды ошибок: ядро кодирует отказы как -(код) ---------- */
    CHECK(nomad_is_err(-905));
    CHECK(!nomad_is_err(0));
    CHECK(!nomad_is_err((int64_t)NOMAD_CAP_MAKE(NOMAD_KOBJ_DEVICE, 0)));
    CHECK(nomad_err_code(-905) == NOMAD_E_DEVICE_NOT_ECAM);
    CHECK(nomad_err_code(-1) == NOMAD_E_BAD_SYSCALL);
    CHECK(nomad_err_code(-104) == NOMAD_E_CAP_RIGHTS_MISMATCH);
    CHECK(nomad_err_code(-9) == NOMAD_E_TASK_NO_REGS);
    CHECK(nomad_err_code(-10) == NOMAD_E_TASK_NO_TCB);
    CHECK(nomad_err_code(-12) == NOMAD_E_TASK_GROUP_NOT_EMPTY);
    CHECK(nomad_err_code(-15) == NOMAD_E_TASK_GROUP_QUOTA);
    CHECK(nomad_err_code(-16) == NOMAD_E_TASK_GROUP_BAD_QUOTA);
    CHECK(nomad_err_code(-800) == NOMAD_E_SPACE_EXHAUSTED);
    /* Полоса IPC (шаг 23): пришла в C-зеркало из домена nipc. */
    CHECK(nomad_err_code(-812) == NOMAD_E_IPC_WOULD_BLOCK);
    CHECK(nomad_err_code(-813) == NOMAD_E_IPC_CLOSED);
    CHECK(nomad_err_code(-814) == NOMAD_E_IPC_NO_UPCALL);
    CHECK(nomad_err_code(-815) == NOMAD_E_IPC_NO_DONATION);
    CHECK(nomad_err_code(-816) == NOMAD_E_IPC_DONATE_DEPTH);
    CHECK(nomad_err_code(0) == 0);

    /* ---------- хендлы: type<<48 | index ---------- */
    CHECK(NOMAD_CAP_KOBJ(NOMAD_CAP_MAKE(NOMAD_KOBJ_FRAME_RANGE, 7))
          == NOMAD_KOBJ_FRAME_RANGE);
    CHECK(NOMAD_CAP_INDEX(NOMAD_CAP_MAKE(NOMAD_KOBJ_FRAME_RANGE, 7)) == 7);
    /* Детерминизм чеканки seed-капа DeviceKObj#0 (смоук; шаг 22: теги
     * зеркала выровнены с реестром ядра — DEVICE теперь честно 8). */
    CHECK(NOMAD_CAP_MAKE(NOMAD_KOBJ_DEVICE, 0) == 0x0008000000000000ull);
    /* Группа задач: тег 11 — за TCB (10), кодировка та же. */
    CHECK(NOMAD_CAP_MAKE(NOMAD_KOBJ_TASK_GROUP, 3)
          == 0x000B000000000003ull);
    CHECK(NOMAD_CAP_KOBJ(NOMAD_CAP_MAKE(NOMAD_KOBJ_TASK_GROUP, 3))
          == NOMAD_KOBJ_TASK_GROUP);

    /* ---------- виды квот: символы (шаг 22/23) ---------- */
    CHECK(NOMAD_TG_QUOTA_MEM == 0 && NOMAD_TG_QUOTA_WORKERS == 1);
    CHECK(NOMAD_TG_QUOTA_TCBS == 2 && NOMAD_TG_QUOTA_PROCS == 3);
    CHECK(NOMAD_TG_QUOTA_CHANNELS == 4 && NOMAD_TG_QUOTA_GROUPS == 5);
    CHECK(NOMAD_TG_QUOTA_CAPS == 6);
    /* Шаг 23: одалженные воркеры — отдельный вид за CAPS. */
    CHECK(NOMAD_TG_QUOTA_LOANS == 7 && NOMAD_TG_QUOTA_KINDS == 8);
    CHECK(NOMAD_TG_QUOTA_UNLIMITED == UINT64_MAX);
    /* Символы не пересекаются и не выходят за пределы. */
    for (uint64_t q = 0; q < NOMAD_TG_QUOTA_KINDS; q++) {
        volatile int seen_once = 0;
        uint64_t vals[] = {NOMAD_TG_QUOTA_MEM,   NOMAD_TG_QUOTA_WORKERS,
                           NOMAD_TG_QUOTA_TCBS,   NOMAD_TG_QUOTA_PROCS,
                           NOMAD_TG_QUOTA_CHANNELS, NOMAD_TG_QUOTA_GROUPS,
                           NOMAD_TG_QUOTA_CAPS,  NOMAD_TG_QUOTA_LOANS};
        for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++)
            if (vals[i] == q)
                seen_once++;
        CHECK(seen_once == 1);
        (void)seen_once;
    }

    /* ---------- BDF/devid ---------- */
    CHECK(nomad_bdf(0, 1, 0) == 0x08);
    CHECK(nomad_bdf(2, 3, 2) == 0x21A);
    CHECK(nomad_bdf(0xFF, 0x1F, 7) == 0xFFFF);
    CHECK(nomad_devid(2, 3, 2) == ((2ull << 20) | (3ull << 15) | (2ull << 12)));

    /* ---------- ResDesc: пер-устройственная запись ---------- */
    nomad_resdesc_t bar = {
        .kind = NOMAD_RES_MMIO,
        .phys = 0xE1100000,
        .len = 0x1000,
        .flags = NOMAD_RES_R | NOMAD_RES_W | NOMAD_RES_CACHE_UC,
        .devid = nomad_devid(2, 3, 2),
        .badge = 0,
    };
    CHECK(nomad_resdesc_cache(&bar) == NOMAD_RES_CACHE_UC);
    CHECK((uint32_t)nomad_resdesc_bdf(&bar) == 0x21A);
    CHECK(!nomad_resdesc_ecam_buses(&bar, NULL, NULL));

    /* ---------- ResDesc: видовая запись ECAM с диапазоном шин (п.12) ---- */
    nomad_resdesc_t ecam = {
        .kind = NOMAD_RES_MMIO,
        .phys = 0xE0000000,
        .len = 16ull << 20,
        .flags = NOMAD_RES_R | NOMAD_RES_W | NOMAD_RES_CACHE_UC
            | (0x10ull << NOMAD_ECAM_BUS_SHIFT)
            | (0x1Full << (NOMAD_ECAM_BUS_SHIFT + 8)),
        .devid = 0,
        .badge = NOMAD_BADGE_ECAM,
    };
    uint8_t lo = 0, hi = 0;
    CHECK(nomad_resdesc_ecam_buses(&ecam, &lo, &hi));
    CHECK(lo == 0x10 && hi == 0x1F);
    /* Биты шин не задевают cache-атрибут младших бит. */
    CHECK(nomad_resdesc_cache(&ecam) == NOMAD_RES_CACHE_UC);
    /* Видовая запись: BDF-источника нет. */
    CHECK(nomad_resdesc_bdf(&ecam) == -1);
    /* Старый загрузчик без бит: ровный диапазон [0,0]. */
    nomad_resdesc_t old = ecam;
    old.flags = NOMAD_RES_R | NOMAD_RES_W | NOMAD_RES_CACHE_UC;
    CHECK(nomad_resdesc_ecam_buses(&old, &lo, &hi) && lo == 0 && hi == 0);
    /* Не-ECAM вид: тот же диапазон шин в flags — false по бейджу. */
    nomad_resdesc_t lapic = ecam;
    lapic.badge = NOMAD_BADGE_LAPIC;
    CHECK(!nomad_resdesc_ecam_buses(&lapic, &lo, &hi));

    /* ---------- селекторы BOOT_INFO_QUERY ---------- */
    CHECK(NOMAD_INDEX_SELECTOR(2) == NOMAD_BADGE_COUNT + 2);
    CHECK(NOMAD_INDEX_SELECTOR(0) > NOMAD_BADGE_DTB);

    puts("nomad.h: ok");
    return 0;
}

#endif /* NOMAD_HEADER_CHECK */
