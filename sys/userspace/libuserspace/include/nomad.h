/* nomad.h — C-API юзерспейса ядра nomad (C-зеркало libuserspace).
 *
 * Один самодостаточный заголовок (header-only, как libsel4 у seL4):
 * сырые сисколл-стабы — inline asm, типизированные обёртки групп,
 * константы/коды/структуры. Никакой библиотеки не линкуется: ABI ядра
 * и есть C-API (дисциплина зеркал — третья после
 * impl/system_impl/src/abi.rs и userspace/libuserspace/src/abi.rs;
 * правка ядра — синхронная правка всех трёх).
 *
 * Ограничения: x86-64 (инструкция `syscall`), компилятор clang/gcc-семейства
 * (расширенный asm, __builtin_unreachable). Freestanding-безопасно:
 * только <stdint.h>/<stdbool.h>/<stddef.h>.
 *
 * НЕ вызывать стабы на обычном Linux: `syscall` уйдёт в ядро хоста с
 * нашими номерами. На цели LSTAR указывает на вход ядра nomad.
 *
 * # Результат сисколла
 *
 * int64_t: >= 0 — значение (хендлы капов кодируются как type<<48|index,
 * всегда положительны); < 0 — отказ, -код (`nomad_err_code`, полоса
 * кодов <= NOMAD_MAX_CODE). Помощники: nomad_is_err/nomad_err_code.
 *
 * # Пример (драйвер устройства, п.12)
 *
 *     nomad_cap_t ecam;  // seed-кап видового ECAM-спана
 *     int64_t dev = nomad_device_register(ecam, NOMAD_CAP_OWNED,
 *                                        nomad_bdf(0, 3, 2));
 *     if (nomad_is_err(dev)) { ... }   // dev = -(NOMAD_E_код)
 *     nomad_dma_attach((nomad_cap_t)dev);
 */

#ifndef NOMAD_H
#define NOMAD_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Результат: >= 0 — значение, < 0 — -(код ошибки)                    */
/* ------------------------------------------------------------------ */

/** Максимальный код ошибки ABI (зеркало MAX_CODE ядра). */
#define NOMAD_MAX_CODE 0xFFFF

/** Отказ ли результат. */
static inline bool nomad_is_err(int64_t r) { return r < 0; }

/** Код ошибки при отказе (0 при успехе; коды <= NOMAD_MAX_CODE). */
static inline uint32_t nomad_err_code(int64_t r)
{
    return r < 0 ? (uint32_t)(-r) : 0u;
}

/* ------------------------------------------------------------------ */
/* Типы                                                               */
/* ------------------------------------------------------------------ */

/** Хендл капа: `(тип KOBJ << 48) | индекс` (положителен всегда). */
typedef uint64_t nomad_cap_t;

/** Права capability (биты; зеркало system_types::capability::Rights). */
typedef uint32_t nomad_rights_t;

/** Род капа в аргументе `kind` (пространства owned/refs независны —
 *  род всегда задан явно, фолбэка нет). */
enum nomad_cap_kind {
    NOMAD_CAP_OWNED = 0, /* запись владения */
    NOMAD_CAP_REF = 1,   /* ссылка */
};

/** Дескриптор ресурса v3: repr(C) 6 x u64 = 48 байт (зеркало
 *  ResDesc в system_types/boot.rs == bootinfo.zig). */
typedef struct nomad_resdesc {
    uint64_t kind;   /* NOMAD_RES_* */
    uint64_t phys;   /* базовый физадрес (для IRQ — GSI) */
    uint64_t len;    /* длина в байтах (для IRQ — 0) */
    uint64_t flags;  /* права + cache + видовые данные ECAM */
    uint64_t devid;  /* BDF (bus<<20|dev<<15|fn<<12) или 0 для видового */
    uint64_t badge;  /* видовой бейдж (NOMAD_BADGE_*; 0 — вид/периферия) */
} nomad_resdesc_t;

/* ------------------------------------------------------------------ */
/* Номера сисколлов (зеркало impl/system_impl/src/abi.rs)              */
/* ------------------------------------------------------------------ */

#define NOMAD_SYS_CAP_MINT           1
#define NOMAD_SYS_CAP_DESTROY        2
#define NOMAD_SYS_CAP_DESTROY_OWNED  3
#define NOMAD_SYS_CAP_RIGHTS         4
#define NOMAD_SYS_TASK_EXIT          5
#define NOMAD_SYS_BOOT_INFO_QUERY    6
#define NOMAD_SYS_CAP_REVOKE         7
#define NOMAD_SYS_TASK_CREATE        8
#define NOMAD_SYS_TASK_CTX_CREATE    9
#define NOMAD_SYS_TASK_CTX_REGS      10
#define NOMAD_SYS_TASK_TLS           11
#define NOMAD_SYS_TASK_START         12
#define NOMAD_SYS_SLEEP_HANDLE_CREATE 16
#define NOMAD_SYS_SLEEP_WAIT         17
#define NOMAD_SYS_SLEEP_WAKE         18
#define NOMAD_SYS_IRQ_BIND           19
#define NOMAD_SYS_TIME_NOW           20
#define NOMAD_SYS_TIME_FREQ          21
#define NOMAD_SYS_TIME_BOOT          90 /* тики с входа в ядро (U4) */
#define NOMAD_SYS_MEM_ALLOC          32
#define NOMAD_SYS_MEM_MAP            33
#define NOMAD_SYS_MEM_UNMAP          34
#define NOMAD_SYS_AS_CREATE          36
#define NOMAD_SYS_CAP_MINT_INTO      37 /* шаг 23: раздача капов детям */
#define NOMAD_SYS_DEVICE_REGISTER    48
#define NOMAD_SYS_DMA_ATTACH         49
#define NOMAD_SYS_DMA_MAP            50
#define NOMAD_SYS_DMA_ADDRESS        51
#define NOMAD_SYS_DMA_UNMAP          52
/* Шаг 24: супервизия (смерть/фолт/приоритет), инспектция, парность IRQ,
 * смена прав на месте (№35 держался за швом protect с шага 14). */
#define NOMAD_SYS_MEM_PROTECT        35
#define NOMAD_SYS_TASK_KILL          38
#define NOMAD_SYS_TASK_EXIT_BIND     39
#define NOMAD_SYS_TASK_FAULT_BIND    40
#define NOMAD_SYS_TASK_FAULT_INFO    41
#define NOMAD_SYS_TASK_RESUME        42
#define NOMAD_SYS_TASK_YIELD         43
#define NOMAD_SYS_TASK_SET_PRIO      44
#define NOMAD_SYS_TASK_GROUP_KILL    45
#define NOMAD_SYS_WORKER_RECALL      46
#define NOMAD_SYS_CAP_INFO           47
#define NOMAD_SYS_IRQ_UNBIND         53
#define NOMAD_SYS_IRQ_ACK            54
/* Шаг 25: футекс (ключ — sync-объект ядра), MSI-X (линии домена MSI +
 * IRTE бэкенда), IRQ affinity (маршрут доставки линии на CPU). */
#define NOMAD_SYS_FUTEX_WAIT         55 /* uaddr, expected, sync, kind, deadline */
#define NOMAD_SYS_FUTEX_WAKE         56 /* sync, kind, count -> n_woke */
#define NOMAD_SYS_MSI_ALLOC          57 /* device, kind, cpu -> (addr, data) */
#define NOMAD_SYS_MSI_FREE           58 /* irq, kind: гасит IRTE, линия в пул */
#define NOMAD_SYS_IRQ_AFFINITY       59 /* irq, kind, cpu: MSI — IRTE, GSI — IO-APIC */
#define NOMAD_SYS_LOG                60 /* 4 слова: до 32 байт строки (LE, NUL) -> n байт */
#define NOMAD_SYS_IOPORT_READ8       61
#define NOMAD_SYS_IOPORT_WRITE8      62
#define NOMAD_SYS_IOPORT_READ       64
#define NOMAD_SYS_IOPORT_WRITE      65
#define NOMAD_SYS_IOPORT_SLICE      68
#define NOMAD_SYS_MEM_SLICE         69
#define NOMAD_SYS_RESOURCE_CLAIM    70
#define NOMAD_SYS_CAP_SAME          71
#define NOMAD_SYS_RANDOM            72
#define NOMAD_SYS_RANDOM_ADD        73
#define NOMAD_SYS_MEM_ANON          74 /* pool, kinds, as, va, len, rights: anon pages, no cap */
#define NOMAD_SYS_MEM_MOVE          75 /* src_as, kinds|rights<<16, dst_as, src_va, dst_va, len */
#define NOMAD_MEM_MOVE_MAX_PAGES    2048
#define NOMAD_SYS_IPC_CHANNEL_NOTIFY 76 /* ch, ch_kind, sync, sync_kind, badge */
#define NOMAD_IPC_NOTIFY_NONE       UINT64_MAX
#define NOMAD_SYS_MEM_MAP_RANGE     77 /* frame, kinds, as, va, word, first|pages<<32 */
#define NOMAD_SYS_MEM_SLICE_AT      78 /* frame, kind, byte_off, len */
#define NOMAD_SYS_POOL_QUERY        79 /* pool, kind -> pages left */
#define NOMAD_SYS_CPU_STATS         80 /* cpu -> busy, rdx = idle (MAX: count) */
#define NOMAD_SYS_AS_CPU_TIME       81 /* as, kind -> ticks the process ran */
#define NOMAD_SYS_POOL_SPLIT        82 /* parent, kind, pages, max_order, keep -> owned subpool */
#define NOMAD_POOL_CEILING          0x100 /* with the kind: nothing is taken until used, `keep` pages stay the parent's */
#define NOMAD_SYS_TASK_INTERRUPT    83 /* task, kind -> 1 woke a parked wait, 0 latched */
#define NOMAD_SYS_THREAD_UPCALL_SET 84 /* entry, alt_base, alt_len: exceptions/kicks of THIS thread */
#define NOMAD_SYS_UPCALL_RETURN     85 /* frame: restore regs + block from a (possibly edited) frame */
#define NOMAD_SYS_TASK_KICK         86 /* task, kind */
#define NOMAD_SYS_UPCALL_BLOCK      87 /* on (0/1) -> old */
#define NOMAD_SYS_MEM_RESERVE       88 /* pool, kinds, as, va, len, rights: commit on first touch */
#define NOMAD_SYS_MEM_UNRESERVE     89 /* as, kind, va, len: drop reserves + their committed pages */
#define NOMAD_SYS_AS_SNAPSHOT       91 /* source, destination, pool, kind, skip_page: copy the private pages */
#define NOMAD_SYS_AS_SNAPSHOT_RANGE 92 /* source, destination, pool, kind, start, end */
#define NOMAD_STATS_MEMORY          (UINT64_MAX - 1) /* CPU_STATS: free, rdx = total frames */
#define NOMAD_SYS_TIME_REALTIME     66
#define NOMAD_SYS_TIME_SET_REALTIME 67
#define NOMAD_SYS_BOOT_CAP_LOOKUP    63
#define NOMAD_BOOT_CAP_ROOT_GROUP   0x100
#define NOMAD_BOOT_CAP_SELF_AS      0x101
#define NOMAD_BOOT_CAP_ROOT_POOL    0x102

/* Футекс (шаг 25): слово пробуждения signal'а очереди и бейдж
 * таймаута в результате FUTEX_WAIT (сработал дедлайн, не wake). */
#define NOMAD_FUTEX_WAKE_WORD        1
#define NOMAD_FUTEX_TIMEOUT_BADGE    (1ull << 63)
#define NOMAD_SLEEP_INTR_BADGE       (1ull << 62) /* SLEEP_WAIT/FUTEX_WAIT broken by TASK_INTERRUPT */
/* `cpu` «на усмотрение ядра» для MSI_ALLOC (цель по умолчанию). */
#define NOMAD_MSI_CPU_DEFAULT        UINT64_MAX
/* Группы задач (шаг 22): создание/удаление/лимиты/запросы квот. */
#define NOMAD_SYS_TASK_GROUP_CREATE  28
#define NOMAD_SYS_TASK_GROUP_DESTROY 29
#define NOMAD_SYS_TASK_GROUP_LIMIT   30
#define NOMAD_SYS_TASK_GROUP_QUERY   31
/* IPC (шаг 15/23): каналы + донат воркера — полоса пришла в C-зеркало
 * шагом 23 (раньше была доменом крейта nipc: транспорт стал первым
 * классом libuserspace вместе с URPC-рантаймом). */
#define NOMAD_SYS_IPC_CHANNEL_CREATE   22
#define NOMAD_SYS_IPC_SEND             23
#define NOMAD_SYS_IPC_RECV            24
#define NOMAD_SYS_IPC_TRY_SEND        25
#define NOMAD_SYS_IPC_TRY_RECV        26
#define NOMAD_SYS_IPC_CHANNEL_CLOSE   27
#define NOMAD_SYS_IPC_CHANNEL_ORPHAN_CLOSE 93 /* 2026-12-18: закрыть, когда ссылок не останется */
#define NOMAD_SYS_PANIC_WRITE         94 /* 2026-12-23: the register store a dying kernel does first */
#define NOMAD_SYS_IPC_UPCALL_REGISTER  13 /* шаг 23: точка входа доната */
#define NOMAD_SYS_IPC_WORKER_DONATE   14 /* шаг 23: Processor.Donate (URPC) */
#define NOMAD_SYS_IPC_WORKER_RETURN   15 /* шаг 23: возврат воркера */

/* ------------------------------------------------------------------ */
/* Коды ошибок (зеркало system_impl::syserr::code)                     */
/* ------------------------------------------------------------------ */

/* Общие (1..=8). */
#define NOMAD_E_BAD_SYSCALL          1
#define NOMAD_E_BAD_ARGUMENT         2
#define NOMAD_E_BAD_CAP_HANDLE       3
#define NOMAD_E_BAD_CAP_TYPE         4
#define NOMAD_E_UNSUPPORTED_DEADLINE 5
#define NOMAD_E_QUEUE_EXHAUSTED      6
#define NOMAD_E_UNAVAILABLE          7
/* Task-группа: операция требует Init-контекст (старт/привязка
 * TLS/регистры). */
#define NOMAD_E_TASK_NOT_INIT        8
/* Task-группа: контекст без регистров (TASK_CTX_REGS до TASK_START). */
#define NOMAD_E_TASK_NO_REGS         9
/* TCB-записи нет (снята CAP_DESTROY_OWNED над TcbKObj). */
#define NOMAD_E_TASK_NO_TCB          10
/* Реестр TCB исчерпан. */
#define NOMAD_E_TASK_TCB_EXHAUSTED   11
/* Группа задач не пуста (живы члены/дети; kill-группы в ядре нет). */
#define NOMAD_E_TASK_GROUP_NOT_EMPTY 12
/* Группы нет (чужой тип/индекс или запись снята). */
#define NOMAD_E_TASK_GROUP_NO_SUCH   13
/* Реестр групп исчерпан. */
#define NOMAD_E_TASK_GROUP_EXHAUSTED 14
/* Заряд упёрся в лимит группы (walk-up: на одном из уровней цепочки). */
#define NOMAD_E_TASK_GROUP_QUOTA     15
/* Неизвестный вид квоты (аргумент вне NOMAD_TG_QUOTA_KINDS). */
#define NOMAD_E_TASK_GROUP_BAD_QUOTA 16
/* Шаг 24: фолт-цикл/приговоры/капы-в-сообщении. */
#define NOMAD_E_TASK_NOT_FAULTED      17 /* RESUME/INFO требуют Faulted */
#define NOMAD_E_TASK_BAD_ACTION       18 /* действие TASK_RESUME вне RESUME_* */
#define NOMAD_E_TASK_KILL_PENDING     19 /* задача приговорена (kill_pending) */

/* Cap-группа (100..=109). */
#define NOMAD_E_CAP_INVALID_TYPE     100
#define NOMAD_E_CAP_NOT_FOUND        101
#define NOMAD_E_CAP_HAS_REFERENCES   102
#define NOMAD_E_CAP_REFERENCE_LIMIT  103
#define NOMAD_E_CAP_RIGHTS_MISMATCH  104
#define NOMAD_E_CAP_ALREADY_MAPPED   105
#define NOMAD_E_CAP_LIMIT            106
#define NOMAD_E_CAP_ALLOCATOR        107
#define NOMAD_E_CAP_IN_USE           108
#define NOMAD_E_CAP_TABLE_EXHAUSTED  109

/* MEM-группа (200..=208). */
#define NOMAD_E_MAP_ALREADY_MAPPED    200
#define NOMAD_E_MAP_OUT_OF_MEMORY     201
#define NOMAD_E_MAP_NOT_ALIGNED       202
#define NOMAD_E_MAP_UNSUPPORTED_SIZE  203
#define NOMAD_E_MAP_INVALID_LENGTH    204
#define NOMAD_E_MAP_OUT_OF_REGION     205
#define NOMAD_E_MAP_NOT_MAPPED        206
#define NOMAD_E_MAP_PERMISSION_DENIED 207
#define NOMAD_E_MAP_COPY_FAULT        208

/* Нотификации (300..=302). */
#define NOMAD_E_NOTIFY_NO_QUEUE    300
#define NOMAD_E_NOTIFY_NO_BINDING  301
#define NOMAD_E_NOTIFY_BAD_STATE   302

/* Реестры (400..=402). */
#define NOMAD_E_REG_EXHAUSTED  400
#define NOMAD_E_REG_NOT_OWNER 401
#define NOMAD_E_REG_UNKNOWN   402

/* Процессы (500..=502). */
#define NOMAD_E_PROC_UNKNOWN      500
#define NOMAD_E_PROC_EXHAUSTED    501
#define NOMAD_E_PROC_SAME_PROCESS 502

/* Кадры (600..=605). */
#define NOMAD_E_FRAME_EXHAUSTED      600
#define NOMAD_E_FRAME_NO_SUCH_FRAME  601
#define NOMAD_E_FRAME_ORDER_TOO_LARGE 602
#define NOMAD_E_FRAME_EMPTY          603
/* Сид-диапазон MMIO (immortal): CAP_DESTROY_OWNED — успех без возврата. */
#define NOMAD_E_FRAME_IMMORTAL       604
#define NOMAD_E_FRAME_BUSY           605

/* Пулы (700..=703): MEM_ALLOC-семейство. */
#define NOMAD_E_POOL_EXHAUSTED       700
#define NOMAD_E_POOL_NO_SUCH_POOL    701
#define NOMAD_E_POOL_QUOTA           702
#define NOMAD_E_POOL_ORDER_TOO_LARGE 703

/* Адресные пространства (800..=801): MEM_MAP/UNMAP. */
#define NOMAD_E_SPACE_EXHAUSTED      800
#define NOMAD_E_SPACE_NO_SUCH_SPACE 801

/* Каналы/IPC (шаг 15/23): 810..=829. Полоса пришла в C-зеркало шагом 23
 * (раньше была доменом крейта nipc): транспорт стал первым классом
 * libuserspace вместе с URPC-рантаймом. */
#define NOMAD_E_CHANNEL_EXHAUSTED       810
#define NOMAD_E_CHANNEL_NO_SUCH_CHANNEL 811
#define NOMAD_E_IPC_WOULD_BLOCK        812
#define NOMAD_E_IPC_CLOSED             813
#define NOMAD_E_IPC_NO_UPCALL          814 /* шаг 23: донат без точки входа */
#define NOMAD_E_IPC_NO_DONATION        815 /* шаг 23: возврат без доната */
#define NOMAD_E_IPC_DONATE_DEPTH       816 /* шаг 23: цепочка A->B->C и глубже */
#define NOMAD_E_IPC_CAP_OVERFLOW       817 /* буфер хендлов мал (шаг 24) */
#define NOMAD_E_IPC_HAS_CAPS           818 /* сообщение с капами — приёмнику без буфера */
#define NOMAD_E_IPC_INTERRUPTED        819 /* блокирующий SEND/RECV прерван TASK_INTERRUPT */
#define NOMAD_E_FUTEX_VALUE_MISMATCH   819 /* шаг 25: слово сменили до парковки (EAGAIN) */

/* DMA/устройства (900..=916; п.12 — гейт ECAM). */
#define NOMAD_E_DEVICE_EXHAUSTED    900
#define NOMAD_E_DEVICE_NOT_FOUND    901
#define NOMAD_E_DEVICE_DUPLICATE    902
#define NOMAD_E_DEVICE_BAD_ID       903
#define NOMAD_E_DEVICE_NO_ECAM      904 /* окна ECAM нет — регистрация закрыта */
#define NOMAD_E_DEVICE_NOT_ECAM     905 /* кап — не видовой ECAM-спан */
#define NOMAD_E_DMA_NO_IOMMU        910
#define NOMAD_E_DMA_ALREADY_ATTACHED 911
#define NOMAD_E_DMA_NOT_ATTACHED    912
#define NOMAD_E_DMA_ALREADY_MAPPED  913
#define NOMAD_E_DMA_EXHAUSTED       914
#define NOMAD_E_DMA_NOT_MAPPED      915
#define NOMAD_E_DMA_IOMMU           916
/* MSI (шаг 25): 917..=919 — сообщения/линии домена MSI. */
#define NOMAD_E_MSI_NOT_ALLOCATED   917 /* free/route по невыделенной линии */
#define NOMAD_E_MSI_EXHAUSTED       918 /* домен MSI-линий исчерпан (пул) */
#define NOMAD_E_MSI_INVALID_CPU     919 /* целевой CPU недопустим */
/* DMA_ATTACH, MSI_ALLOC: another device behind the same PCI bridge, which
   the IOMMU cannot tell from this one, has a domain or interrupts. */
#define NOMAD_E_DMA_GROUP_BUSY      920

/* ------------------------------------------------------------------ */
/* Права, теги KOBJ, хендлы                                            */
/* ------------------------------------------------------------------ */

/** Права capability (14 бит; неизвестные биты ядро отвергает). */
#define NOMAD_RIGHT_READ    (1u << 0)
#define NOMAD_RIGHT_WRITE   (1u << 1)
#define NOMAD_RIGHT_EXEC    (1u << 2)
#define NOMAD_RIGHT_MAP     (1u << 3)
#define NOMAD_RIGHT_TRANSFER (1u << 4)
#define NOMAD_RIGHT_SHARE   (1u << 5)
#define NOMAD_RIGHT_ALLOC   (1u << 6)
#define NOMAD_RIGHT_MINT    (1u << 7)
#define NOMAD_RIGHT_WAIT    (1u << 8)
#define NOMAD_RIGHT_SIGNAL  (1u << 9)
#define NOMAD_RIGHT_ACK     (1u << 10)
#define NOMAD_RIGHT_SCHED   (1u << 11)
#define NOMAD_RIGHT_DONATE  (1u << 12) /* на AS-капе: nomad_worker_donate */
#define NOMAD_RIGHT_CAPS    (1u << 13) /* на AS-капе: nomad_cap_mint_into */
/** Маска всех известных прав ядра. */
#define NOMAD_RIGHT_ALL     0x3FFFu

/** Тип KOBJ из хендла (старшие 16 бит). */
#define NOMAD_CAP_KOBJ(h)   ((uint64_t)(h) >> 48)
/** Индекс в пер-типовой таблице. */
#define NOMAD_CAP_INDEX(h)  ((uint64_t)(h) & 0x0000FFFFFFFFFFFFull)
/** Собрать хендл из типа и индекса (для тестов/протоколов). */
#define NOMAD_CAP_MAKE(kobj, index) \
    (((uint64_t)(kobj) << 48) | ((uint64_t)(index) & 0x0000FFFFFFFFFFFFull))

/** Теги KOBJ (зеркало закрытого реестра kobject.rs; новые — только в конец).
 *
 *  Шаг 22: сдвиг устранён — реестр зеркала теперь ТОЧЕН (до этого
 *  устаревший NOMAD_KOBJ_MSG_POOL держал младшие теги на +1 от ядра,
 *  удалённого из модели 2026-12-01; «хендлы непрозрачны» больше не
 *  оправдание — декодирование реальных хендлов по типу было сломано).
 *  Порядок совпадает с kobject.rs. */
#define NOMAD_KOBJ_IRQ          0
#define NOMAD_KOBJ_TASK         1
#define NOMAD_KOBJ_MEMORY_POOL  2
#define NOMAD_KOBJ_FRAME_RANGE  3
#define NOMAD_KOBJ_ADDRESS_SPACE 4
#define NOMAD_KOBJ_SYNC         5
#define NOMAD_KOBJ_IO_PORT      6
#define NOMAD_KOBJ_CHANNEL      7
#define NOMAD_KOBJ_DEVICE       8
#define NOMAD_KOBJ_DMA_MAPPING  9
/* TCB программы (шаг 20): контейнер планировочных контекстов. */
#define NOMAD_KOBJ_TCB          10
/* Группа задач (шаг 22): контейнер процессов с квотами. */
#define NOMAD_KOBJ_TASK_GROUP   11

/* ------------------------------------------------------------------
 * Виды квот групп задач («символы», шаг 22): заряд — в точке создания
 * ресурса, возврат — в точке освобождения (пары — в доке
 * system_impl::task_group). Зеркало system_types::task_group.
 * ------------------------------------------------------------------ */
/* Физпамять: страницы 4К всех MEM_ALLOC-диапазонов группы. */
#define NOMAD_TG_QUOTA_MEM       0
/* Воркеры: планировочные контексты (потоки). */
#define NOMAD_TG_QUOTA_WORKERS   1
/* Программы: записи TCB. */
#define NOMAD_TG_QUOTA_TCBS       2
/* Процессы: члены группы (AS_CREATE). */
#define NOMAD_TG_QUOTA_PROCS      3
/* IPC-каналы: записи реестра каналов. */
#define NOMAD_TG_QUOTA_CHANNELS  4
/* Дочерние группы (вложенность). */
#define NOMAD_TG_QUOTA_GROUPS     5
/* Пер-процессная квота кап-таблиц, наследуемая членами (AS_CREATE).
 * Не счётчик: usage для вида не ведётся. */
#define NOMAD_TG_QUOTA_CAPS       6
/* Одалженные воркеры (шаг 23, URPC): заряд — IPC_WORKER_DONATE (группе
 * ПРИЁМНИКА), возврат — IPC_WORKER_RETURN / смерть донат-воркера. Не
 * списывается из WORKERS приёмника: воркер остаётся в квоте донора
 * (work-conserving), но предел займов защищает группу от донат-шторма. */
#define NOMAD_TG_QUOTA_LOANS      7
/* Самый важный приоритет (меньше — важнее), который могут просить задачи
 * группы (TASK_CTX_CREATE, TASK_SET_PRIO). Действует строжайший лимит
 * цепочки. Не счётчик: usage для вида не ведётся. */
#define NOMAD_TG_QUOTA_PRIO       8
/* Число видов. */
#define NOMAD_TG_QUOTA_KINDS      9
/* «Без лимита» (значение по умолчанию). */
#define NOMAD_TG_QUOTA_UNLIMITED  UINT64_MAX
/* Шаг 24: флаги и слова новых сисколлов. */
#define NOMAD_IPC_CAP_COPY        1   /* SEND: копия капа вместо переноса */
#define NOMAD_RESUME_CONTINUE     0   /* RESUME: продолжить с rip фолта */
#define NOMAD_RESUME_SET_RIP      1   /* RESUME: продолжить с новым rip */
#define NOMAD_RESUME_KILL         2   /* RESUME: убить (закрыть цикл) */
#define NOMAD_INFO_BUF_BYTES     32   /* FAULT_INFO/CAP_INFO: 4 x u64 */
#define NOMAD_TASK_DEATH_EXIT    (1ULL << 60) /* + статус */
#define NOMAD_TASK_DEATH_KILL    (1ULL << 61)
#define NOMAD_TASK_DEATH_FAULT   (1ULL << 62) /* + вектор фолта */
#define NOMAD_IPC_MAX_MSG_CAPS   4    /* потолок капов в сообщении */

/* ------------------------------------------------------------------ */
/* res_desc v3: константы и хелперы                                    */
/* ------------------------------------------------------------------ */

/** Размер записи таблицы (repr(C): 6 x u64). */
#define NOMAD_RES_DESC_SIZE 48

/* Kinds. */
#define NOMAD_RES_MMIO    1
#define NOMAD_RES_IRQ     2
#define NOMAD_RES_IOPORT  3
#define NOMAD_RES_FB      4

/* Права в flags (младшие биты). */
#define NOMAD_RES_R 1
#define NOMAD_RES_W 2

/* Cache-атрибут в flags (биты 8..9; значения уже на месте). */
#define NOMAD_RES_CACHE_MASK 0x300
#define NOMAD_RES_CACHE_WB   0
#define NOMAD_RES_CACHE_WC   (1 << 8)
#define NOMAD_RES_CACHE_UC   (2 << 8)

/* Видовые бейджи (зеркало badge::). */
#define NOMAD_BADGE_MMIO_SPAN 0
#define NOMAD_BADGE_FB        1
#define NOMAD_BADGE_LAPIC     2
#define NOMAD_BADGE_MSIX      3
#define NOMAD_BADGE_ECAM      4
#define NOMAD_BADGE_IOAPIC    5
#define NOMAD_BADGE_HPET      6
#define NOMAD_BADGE_ACPI      7
#define NOMAD_BADGE_DTB       8
/** Число видовых бейджей: селектор BOOT_INFO_QUERY ниже — вид, выше — индекс. */
#define NOMAD_BADGE_COUNT     9

/** Селектор индекса записи (index -> selector). */
#define NOMAD_INDEX_SELECTOR(index) (NOMAD_BADGE_COUNT + (index))

/** Диапазон шин сегмента ECAM видовой записи: биты 48..64 flags (п.12). */
#define NOMAD_ECAM_BUS_SHIFT 48

/** Cache-атрибут дескриптора (значение на месте: WB/WC/UC). */
static inline uint64_t nomad_resdesc_cache(const nomad_resdesc_t *d)
{
    return d->flags & NOMAD_RES_CACHE_MASK;
}

/** 16-битный Requester ID из тройки (bus, dev, fn). */
static inline uint32_t nomad_bdf(uint32_t bus, uint32_t dev, uint32_t fn)
{
    return ((bus & 0xFF) << 8) | ((dev & 0x1F) << 3) | (fn & 0x7);
}

/** devid дескриптора из тройки (расширенный BDF: bus<<20|dev<<15|fn<<12). */
static inline uint64_t nomad_devid(uint32_t bus, uint32_t dev, uint32_t fn)
{
    return ((uint64_t)(bus & 0xFF) << 20) | ((uint64_t)(dev & 0x1F) << 15)
        | ((uint64_t)(fn & 0x7) << 12);
}

/** BDF-источник дескриптора как 16-битный Requester ID;
 *  -1 — видовая запись (devid == 0). */
static inline int32_t nomad_resdesc_bdf(const nomad_resdesc_t *d)
{
    if (d->devid == 0)
        return -1;
    return (int32_t)nomad_bdf((uint32_t)(d->devid >> 20),
                             (uint32_t)((d->devid >> 15) & 0x1F),
                             (uint32_t)((d->devid >> 12) & 0x7));
}

/** Диапазон шин сегмента ECAM видовой записи BADGE_ECAM (биты 48..64
 *  flags, п.12); false — запись не ECAM. Выход через lo/hi. */
static inline bool nomad_resdesc_ecam_buses(const nomad_resdesc_t *d,
                                            uint8_t *lo, uint8_t *hi)
{
    if (d->badge != NOMAD_BADGE_ECAM)
        return false;
    if (lo)
        *lo = (uint8_t)((d->flags >> NOMAD_ECAM_BUS_SHIFT) & 0xFF);
    if (hi)
        *hi = (uint8_t)((d->flags >> (NOMAD_ECAM_BUS_SHIFT + 8)) & 0xFF);
    return true;
}

/* ------------------------------------------------------------------ */
/* Сырые сисколл-стабы: rax = номер, rdi/rsi/rdx/r10/r8/r9 = аргументы */
/* (rcx/r11 затираются syscall'ом; memory — барьер компилятора для     */
/*  сисколлов, пишущих память буфера)                                  */
/* ------------------------------------------------------------------ */

static inline int64_t nomad_syscall0(uint64_t nr)
{
    uint64_t ret;
    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(nr)
                         : "rcx", "r11", "memory");
    return (int64_t)ret;
}

static inline int64_t nomad_syscall1(uint64_t nr, uint64_t a0)
{
    uint64_t ret;
    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(nr), "D"(a0)
                         : "rcx", "r11", "memory");
    return (int64_t)ret;
}

static inline int64_t nomad_syscall2(uint64_t nr, uint64_t a0, uint64_t a1)
{
    uint64_t ret;
    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(nr), "D"(a0), "S"(a1)
                         : "rcx", "r11", "memory");
    return (int64_t)ret;
}

static inline int64_t nomad_syscall3(uint64_t nr, uint64_t a0, uint64_t a1,
                                     uint64_t a2)
{
    uint64_t ret;
    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
                         : "rcx", "r11", "memory");
    return (int64_t)ret;
}

static inline int64_t nomad_syscall4(uint64_t nr, uint64_t a0, uint64_t a1,
                                     uint64_t a2, uint64_t a3)
{
    register uint64_t r10 __asm__("r10") = a3;
    uint64_t ret;
    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10)
                         : "rcx", "r11", "memory");
    return (int64_t)ret;
}

static inline int64_t nomad_syscall5(uint64_t nr, uint64_t a0, uint64_t a1,
                                     uint64_t a2, uint64_t a3, uint64_t a4)
{
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8 __asm__("r8") = a4;
    uint64_t ret;
    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10),
                           "r"(r8)
                         : "rcx", "r11", "memory");
    return (int64_t)ret;
}

static inline int64_t nomad_syscall6(uint64_t nr, uint64_t a0, uint64_t a1,
                                     uint64_t a2, uint64_t a3, uint64_t a4,
                                     uint64_t a5)
{
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8 __asm__("r8") = a4;
    register uint64_t r9 __asm__("r9") = a5;
    uint64_t ret;
    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10),
                           "r"(r8), "r"(r9)
                         : "rcx", "r11", "memory");
    return (int64_t)ret;
}

/** Сырой сисколл с вторым результат-регистром rdx (IPC_RECV/MSI_ALLOC:
 *  rax = значение, rdx = бейдж/данные). */
static inline int64_t nomad_syscall3_aux(uint64_t nr, uint64_t a0,
                                         uint64_t a1, uint64_t a2,
                                         uint64_t *aux)
{
    register uint64_t r10 __asm__("r10") = 0;
    register uint64_t r8 __asm__("r8") = 0;
    register uint64_t r9 __asm__("r9") = 0;
    uint64_t ret, rdx;
    __asm__ __volatile__("syscall"
                         : "=a"(ret), "=d"(rdx)
                         : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10),
                           "r"(r8), "r"(r9)
                         : "rcx", "r11", "memory");
    *aux = rdx;
    return (int64_t)ret;
}

/* ------------------------------------------------------------------ */
/* Cap-группа                                                          */
/* ------------------------------------------------------------------ */

/** `CAP_MINT(src, kind, rights, badge) -> ref_handle` — ссылка с сужением
 *  прав (attenuation: поднабор прав источника и типа). */
static inline int64_t nomad_cap_mint(nomad_cap_t src,
                                     enum nomad_cap_kind kind,
                                     nomad_rights_t rights, uint64_t badge)
{
    return nomad_syscall4(NOMAD_SYS_CAP_MINT, src, (uint64_t)kind,
                          (uint64_t)rights, badge);
}

/** Инспектция капа (шаг 24): 4 x u64 = 32 байта. */
typedef struct nomad_cap_info {
    uint64_t object_type;  /* тип KOBJ (старшие 16 бит хендла) */
    uint64_t rights_kind;  /* права | род (бит 32: 0 owned / 1 ref) */
    uint64_t badge;        /* бейдж ссылки (0 — нет) */
    uint64_t status;       /* держатели; TaskKObj: состояние SH_* (биты 32+) */
} nomad_cap_info_t;

/** `CAP_INFO(handle, kind, buf, len) -> байт` (шаг 24): права НЕ нужны —
 *  вызывающий уже держит кап; len=0 — размер записи (32). */
static inline int64_t nomad_cap_info(nomad_cap_t handle,
                                      enum nomad_cap_kind kind,
                                      void *buf, uint64_t len)
{
    return nomad_syscall4(NOMAD_SYS_CAP_INFO, handle, (uint64_t)kind,
                          (uint64_t)(uintptr_t)buf, len);
}

/** `CAP_SAME(h1, k1, h2, k2) -> 1 | 0`: называют ли два капа вызывающего
 *  один объект ядра (discrim). Права не нужны; object id не раскрывается. */
static inline int64_t nomad_cap_same(nomad_cap_t h1, enum nomad_cap_kind k1,
                                     nomad_cap_t h2, enum nomad_cap_kind k2)
{
    return nomad_syscall4(NOMAD_SYS_CAP_SAME, h1, (uint64_t)k1, h2, (uint64_t)k2);
}

/** `RANDOM(buf, len) -> len` (len <= 256): криптостойкие байты ядерного
 *  CSPRNG; права не нужны; не засеян — NOMAD_E_UNAVAILABLE. */
static inline int64_t nomad_random(void *buf, uint64_t len)
{
    return nomad_syscall2(NOMAD_SYS_RANDOM, (uint64_t)(uintptr_t)buf, len);
}

/** `RANDOM_ADD(device, kind, buf, len) -> кредит_бит`: подмешать энтропию
 *  источника (кап устройства с WRITE). */
static inline int64_t nomad_random_add(nomad_cap_t device, enum nomad_cap_kind kind,
                                       const void *buf, uint64_t len)
{
    return nomad_syscall4(NOMAD_SYS_RANDOM_ADD, device, (uint64_t)kind,
                          (uint64_t)(uintptr_t)buf, len);
}

/** `CAP_DESTROY(handle)` — закрыть ссылку. */
static inline int64_t nomad_cap_destroy(nomad_cap_t handle)
{
    return nomad_syscall2(NOMAD_SYS_CAP_DESTROY, handle, 0);
}

/** `CAP_DESTROY_OWNED(handle)` — снять владение (отказ при живых ссылках;
 *  FrameRange возвращает кадры в пул). */
static inline int64_t nomad_cap_destroy_owned(nomad_cap_t handle)
{
    return nomad_syscall2(NOMAD_SYS_CAP_DESTROY_OWNED, handle, 0);
}

/** `CAP_RIGHTS(handle, kind) -> rights_bits`. */
static inline int64_t nomad_cap_rights(nomad_cap_t handle,
                                       enum nomad_cap_kind kind)
{
    return nomad_syscall3(NOMAD_SYS_CAP_RIGHTS, handle, (uint64_t)kind, 0);
}

/** v3/п.20: `CAP_REVOKE(owned_handle) -> число погашенных ссылок` —
 *  отзыв владения гасит ВСЕ ссылки во всех процессах. */
static inline int64_t nomad_cap_revoke(nomad_cap_t handle)
{
    return nomad_syscall2(NOMAD_SYS_CAP_REVOKE, handle, 0);
}

/* ------------------------------------------------------------------ */
/* BOOT_INFO_QUERY (двухфазный: размер, затем дескрипторы в буфер)      */
/* ------------------------------------------------------------------ */

/** Фаза 1: размер выборки по селектору (байты; вид — селектор
 *  < NOMAD_BADGE_COUNT, индекс записи — NOMAD_INDEX_SELECTOR(i)). */
static inline int64_t nomad_boot_info_query_size(uint64_t selector)
{
    return nomad_syscall3(NOMAD_SYS_BOOT_INFO_QUERY, selector, 0, 0);
}

/** Фаза 2: прочитать дескрипторы в буфер (кратно NOMAD_RES_DESC_SIZE);
 *  возвращает число скопированных байт. */
static inline int64_t nomad_boot_info_query_into(uint64_t selector,
                                                 void *buf, uint64_t len)
{
    return nomad_syscall3(NOMAD_SYS_BOOT_INFO_QUERY, selector,
                          (uint64_t)(uintptr_t)buf, len);
}

/* ------------------------------------------------------------------ */
/* Sleep/IRQ                                                           */
/* ------------------------------------------------------------------ */

/** «Ждать вечно» для SLEEP_WAIT (иначе — абсолютный дедлайн TIME_NOW). */
#define NOMAD_SLEEP_DEADLINE_FOREVER UINT64_MAX

/** Бит результата SLEEP_WAKE: разбужен ровно один ожидающий. */
#define NOMAD_WAKE_WOKE 1
/** Бит результата SLEEP_WAKE: доставка на чужое ядро (mailbox + IPI). */
#define NOMAD_WAKE_CROSS_CORE (1 << 1)

/** `SLEEP_HANDLE_CREATE() -> owned_handle` (SyncKObj). */
static inline int64_t nomad_sleep_handle_create(void)
{
    return nomad_syscall0(NOMAD_SYS_SLEEP_HANDLE_CREATE);
}

/** `SLEEP_WAIT(handle, kind, FOREVER) -> badge_word` — либо блокирует;
 *  проснувшись, задача получает бейдж побудки. */
static inline int64_t nomad_sleep_wait(nomad_cap_t handle,
                                       enum nomad_cap_kind kind)
{
    return nomad_syscall3(NOMAD_SYS_SLEEP_WAIT, handle, (uint64_t)kind,
                         NOMAD_SLEEP_DEADLINE_FOREVER);
}

/** `SLEEP_WAIT` с абсолютным дедлайном (тики TIME_NOW); истечение —
 *  слово с битом NOMAD_FUTEX_TIMEOUT_BADGE. */
static inline int64_t nomad_sleep_wait_until(nomad_cap_t handle,
                                             enum nomad_cap_kind kind,
                                             uint64_t deadline)
{
    return nomad_syscall3(NOMAD_SYS_SLEEP_WAIT, handle, (uint64_t)kind, deadline);
}

/** `SLEEP_WAKE(handle, kind, badge_word)`; биты результата — WAKE_*. */
static inline int64_t nomad_sleep_wake(nomad_cap_t handle,
                                       enum nomad_cap_kind kind,
                                       uint64_t badge)
{
    return nomad_syscall3(NOMAD_SYS_SLEEP_WAKE, handle, (uint64_t)kind, badge);
}

/** `IRQ_BIND(irq, OWNED, sync, OWNED, badge, mode = 0)`: линия IRQ (GSI)
 *  получает право будить очередь ожидания; её режим не трогается. */
static inline int64_t nomad_irq_bind(nomad_cap_t irq, nomad_cap_t sync,
                                     uint64_t badge)
{
    return nomad_syscall6(NOMAD_SYS_IRQ_BIND, irq, NOMAD_CAP_OWNED, sync,
                          NOMAD_CAP_OWNED, badge, 0);
}

/** `IRQ_UNBIND(irq, kind)` (право WRITE; шаг 24): парность к
 *  nomad_irq_bind — линия освобождается (раньше зажималась навсегда). */
static inline int64_t nomad_irq_unbind(nomad_cap_t irq,
                                        enum nomad_cap_kind kind)
{
    return nomad_syscall2(NOMAD_SYS_IRQ_UNBIND, irq, (uint64_t)kind);
}

/** `IRQ_ACK(irq, kind)` (право ACK): драйвер обслужил устройство,
 *  уровневая линия открывается снова. EOI ядро сделало само; у MSI
 *  открывать нечего, ответ — 0. */
static inline int64_t nomad_irq_ack(nomad_cap_t irq,
                                     enum nomad_cap_kind kind)
{
    return nomad_syscall2(NOMAD_SYS_IRQ_ACK, irq, (uint64_t)kind);
}

/* ---------- Шаг 25: футекс, IRQ affinity ---------- */

/** `FUTEX_WAIT(uaddr, expected, sync, kind, deadline) -> badge_word` —
 *  уснуть на футекс-слове, живущем на sync-объекте ядра (хендл сна — в
 *  ключе юзерспейса). Слово не совпало — NOMAD_E_FUTEX_VALUE_MISMATCH
 *  (EAGAIN); пробуждение — NOMAD_FUTEX_WAKE_WORD, таймаут —
 *  NOMAD_FUTEX_TIMEOUT_BADGE в бейдже. Дедлайн — абсолютные тики
 *  TIME_NOW. */
static inline int64_t nomad_futex_wait(uint64_t uaddr, uint64_t expected,
                                       nomad_cap_t sync,
                                       enum nomad_cap_kind kind,
                                       uint64_t deadline)
{
    return nomad_syscall5(NOMAD_SYS_FUTEX_WAIT, uaddr, expected, sync,
                         (uint64_t)kind, deadline);
}

/** `FUTEX_WAKE(sync, kind, count) -> число разбуженных` (право SIGNAL):
 *  будит до count ждущих (FIFO). */
static inline int64_t nomad_futex_wake(nomad_cap_t sync,
                                       enum nomad_cap_kind kind,
                                       uint64_t count)
{
    return nomad_syscall3(NOMAD_SYS_FUTEX_WAKE, sync, (uint64_t)kind, count);
}

/** `IRQ_AFFINITY(irq, kind, cpu)` (право WRITE; шаг 25): маршрут
 *  доставки линии на CPU — MSI: перезапись IRTE (сообщение/таблица
 *  устройства не меняются), GSI: redirect-запись IO-APIC. */
static inline int64_t nomad_irq_affinity(nomad_cap_t irq,
                                         enum nomad_cap_kind kind,
                                         uint64_t cpu)
{
    return nomad_syscall3(NOMAD_SYS_IRQ_AFFINITY, irq, (uint64_t)kind, cpu);
}

/** Найти собственный boot-кап по ключу ресурса (kind, devid, badge, phys). */
static inline int64_t nomad_boot_cap_lookup(uint64_t kind, uint64_t devid,
                                            uint64_t badge, uint64_t phys)
{
    return nomad_syscall4(NOMAD_SYS_BOOT_CAP_LOOKUP, kind, devid, badge, phys);
}

/** Байтовый доступ по смещению внутри диапазона I/O-капа. */
static inline int64_t nomad_ioport_read8(nomad_cap_t range,
                                        enum nomad_cap_kind kind,
                                        uint16_t offset)
{
    return nomad_syscall3(NOMAD_SYS_IOPORT_READ8, range, (uint64_t)kind, offset);
}

static inline int64_t nomad_ioport_write8(nomad_cap_t range,
                                         enum nomad_cap_kind kind,
                                         uint16_t offset, uint8_t value)
{
    return nomad_syscall4(NOMAD_SYS_IOPORT_WRITE8, range, (uint64_t)kind,
                          offset, value);
}

/** `LOG(w0..w3)` — строка (до 32 байт) в boot-лог ядра: четыре слова
 *  регистрами, little-endian, NUL внутри — конец строки. Возвращает число
 *  принятых байт. Пользовательский указатель ядру не передаётся вовсе. */
static inline int64_t nomad_log(const char *line)
{
    uint64_t w[4] = {0, 0, 0, 0};
    uint8_t *bytes = (uint8_t *)w;
    for (unsigned i = 0; i < 32 && line[i] != '\0'; i++)
        bytes[i] = (uint8_t)line[i];
    return nomad_syscall4(NOMAD_SYS_LOG, w[0], w[1], w[2], w[3]);
}

/* ------------------------------------------------------------------ */
/* MEM-группа                                                          */
/* ------------------------------------------------------------------ */

/** `MEM_ALLOC(pool, OWNED, order) -> frame_handle` — 2^order кадров 4К;
 *  квота пула списывается внутри выделения. */
static inline int64_t nomad_mem_alloc(nomad_cap_t pool, uint64_t order)
{
    return nomad_syscall3(NOMAD_SYS_MEM_ALLOC, pool, NOMAD_CAP_OWNED, order);
}

/** `MEM_MAP(frame, f_kind, as, a_kind, va, rights)`: отображается весь
 *  диапазон кадра; AS может быть чужим (право посредника). */
static inline int64_t nomad_mem_map(nomad_cap_t frame,
                                    enum nomad_cap_kind frame_kind,
                                    nomad_cap_t aspace,
                                    enum nomad_cap_kind aspace_kind,
                                    uint64_t va, nomad_rights_t rights)
{
    return nomad_syscall6(NOMAD_SYS_MEM_MAP, frame, (uint64_t)frame_kind,
                          aspace, (uint64_t)aspace_kind, va,
                          (uint64_t)rights);
}

/** `MEM_ANON(pool, kinds, as, va, len, rights)` (2026-12-08): `len/4096`
 *  zeroed pages mapped at `va`, any count, no capability. The pages belong
 *  to the address space and return to the pool on `MEM_UNMAP` of any
 *  subrange or when the process dies. */
static inline int64_t nomad_mem_anon(nomad_cap_t pool,
                                     enum nomad_cap_kind pool_kind,
                                     nomad_cap_t aspace,
                                     enum nomad_cap_kind aspace_kind,
                                     uint64_t va, uint64_t len,
                                     nomad_rights_t rights)
{
    return nomad_syscall6(NOMAD_SYS_MEM_ANON, pool,
                          (uint64_t)pool_kind | ((uint64_t)aspace_kind << 8),
                          aspace, va, len, (uint64_t)rights);
}

/** `MEM_RESERVE(pool, kinds, as, va, len, rights)` (PLAN 5.4): reserve
 *  addresses without memory; a page is committed zeroed from `pool` (quota
 *  charged) on its first touch. No budget: an ordinary fault. Committed
 *  pages are anonymous (`MEM_UNMAP` returns them, the reserve stays).
 *
 *  The kernel commits pages for upcall frames and the first 16 pages
 *  touched by supported syscall buffers, subject to reserve rights and
 *  quota. Output: BOOT_INFO_QUERY, CAP_INFO, TASK_FAULT_INFO, RANDOM,
 *  and IPC_RECV/IPC_TRY_RECV cap buffers. Input: RANDOM_ADD and
 *  FUTEX_WAIT. Prepare memory before other copies or beyond that limit. */
static inline int64_t nomad_mem_reserve(nomad_cap_t pool,
                                        enum nomad_cap_kind pool_kind,
                                        nomad_cap_t aspace,
                                        enum nomad_cap_kind aspace_kind,
                                        uint64_t va, uint64_t len,
                                        nomad_rights_t rights)
{
    return nomad_syscall6(NOMAD_SYS_MEM_RESERVE, pool,
                          (uint64_t)pool_kind | ((uint64_t)aspace_kind << 8),
                          aspace, va, len, (uint64_t)rights);
}

/** `MEM_UNRESERVE(as, kind, va, len)`: drop the reserves in the range and
 *  return their committed pages to the pool. */
static inline int64_t nomad_mem_unreserve(nomad_cap_t aspace,
                                          enum nomad_cap_kind aspace_kind,
                                          uint64_t va, uint64_t len)
{
    return nomad_syscall4(NOMAD_SYS_MEM_UNRESERVE, aspace,
                          (uint64_t)aspace_kind, va, len);
}

/** `MEM_MOVE` (2026-12-08): move anonymous pages `[src_va, +len)` of `src`
 *  to `dst_va` in `dst` with `rights`, without copying; at most
 *  `NOMAD_MEM_MOVE_MAX_PAGES` pages per call, atomic on error.
 *  Destination publication follows source TLB acknowledgement; timeout
 *  returns UNAVAILABLE and preserves source translations and rights. */
static inline int64_t nomad_mem_move(nomad_cap_t src,
                                     enum nomad_cap_kind src_kind,
                                     nomad_cap_t dst,
                                     enum nomad_cap_kind dst_kind,
                                     uint64_t src_va, uint64_t dst_va,
                                     uint64_t len, nomad_rights_t rights)
{
    return nomad_syscall6(NOMAD_SYS_MEM_MOVE, src,
                          (uint64_t)src_kind | ((uint64_t)dst_kind << 8) |
                              ((uint64_t)rights << 16),
                          dst, src_va, dst_va, len);
}

/* MEM_MAP, bit 34 of the rights word: the mapping outlives the frame
 * owner's revoke or death (map a peer's frame with it, or a peer that
 * takes its memory back faults you). */
#define NOMAD_MAP_PIN (UINT64_C(1) << 34)

/* MEM_MAP memory type: bits 32..34 of the rights word. */
#define NOMAD_MAP_CACHE_SHIFT   32
#define NOMAD_MAP_CACHE_DEFAULT 0u /* the range's own (pool: WB) */
#define NOMAD_MAP_CACHE_WC      1u /* write-combining */
#define NOMAD_MAP_CACHE_UC      2u /* uncacheable */

/** `MEM_MAP` with a memory type (`NOMAD_MAP_CACHE_*`). A type weaker
 *  than the range's is refused (registers never become WB or WC); pool
 *  memory mapped WC/UC is cleaned of the kernel's cached alias first. */
static inline int64_t nomad_mem_map_cache(nomad_cap_t frame,
                                          enum nomad_cap_kind frame_kind,
                                          nomad_cap_t aspace,
                                          enum nomad_cap_kind aspace_kind,
                                          uint64_t va, nomad_rights_t rights,
                                          uint32_t cache)
{
    return nomad_syscall6(NOMAD_SYS_MEM_MAP, frame, (uint64_t)frame_kind,
                          aspace, (uint64_t)aspace_kind, va,
                          (uint64_t)rights |
                              ((uint64_t)cache << NOMAD_MAP_CACHE_SHIFT));
}

/** `MEM_UNMAP(as, OWNED, va, len)`. */
static inline int64_t nomad_mem_unmap(nomad_cap_t aspace, uint64_t va,
                                      uint64_t len)
{
    return nomad_syscall4(NOMAD_SYS_MEM_UNMAP, aspace, NOMAD_CAP_OWNED, va,
                         len);
}

/** `MEM_PROTECT(aspace, kind, va, len, rights)` — №35 (шаг 24): смена
 *  прав НА МЕСТЕ (CoW/W^X-переходы; окно без отображения не возникает).
 *  WRITE|EXEC — NOMAD_E_MAP_PERMISSION_DENIED. In a live reserve,
 *  absent pages stay absent and first-touch uses the new rights. */
static inline int64_t nomad_mem_protect(nomad_cap_t aspace, uint64_t va,
                                          uint64_t len,
                                          nomad_rights_t rights)
{
    return nomad_syscall5(NOMAD_SYS_MEM_PROTECT, aspace, NOMAD_CAP_OWNED,
                         va, len, (uint64_t)rights);
}

/** `AS_CREATE(group, g_kind) -> as_handle`: пустое AS (новый процесс) в
 *  ГРУППЕ (шаг 22; WRITE на капе группы) и AS-кап — вызывающему. Первый
 *  шаг конвейера загрузки исполняемого кода: MEM_ALLOC → окно RW в
 *  своём AS → RX в новое AS → TASK_CREATE → … → START. */
static inline int64_t nomad_as_create(nomad_cap_t group,
                                       enum nomad_cap_kind group_kind)
{
    return nomad_syscall2(NOMAD_SYS_AS_CREATE, group,
                          (uint64_t)group_kind);
}

/* ------------------------------------------------------------------ */
/* DMA-группа (п.12: регистрация гейтится капом видового ECAM-спана)   */
/* ------------------------------------------------------------------ */

/** Права DMA-мапы (биты DmaFlags). */
#define NOMAD_DMA_READ  1
#define NOMAD_DMA_WRITE 2

/** `DEVICE_REGISTER(ecam, kind, bdf) -> device_handle` (п.12).
 *
 * Регистрация гейтится капом видового ECAM-спана с READ: владение окном
 * = право регистрировать устройства в нём (конфиг-страница функции
 * лежит в окне: base + (bus-bus_lo)<<20 | dev<<15 | fn<<12). bdf —
 * 16-битный Requester ID (nomad_bdf). Отказы: DEVICE_NO_ECAM (окна на
 * платформе нет), DEVICE_NOT_ECAM (кап не видовой спан), DEVICE_BAD_ID
 * (шина вне сегмента), DEVICE_DUPLICATE, DMA_NO_IOMMU. */
static inline int64_t nomad_device_register(nomad_cap_t ecam,
                                            enum nomad_cap_kind kind,
                                            uint32_t bdf)
{
    return nomad_syscall3(NOMAD_SYS_DEVICE_REGISTER, ecam, (uint64_t)kind,
                          (uint64_t)bdf);
}

/** `DMA_ATTACH(device, OWNED)` — ленивый домен IOMMU (повтор — отказ). */
static inline int64_t nomad_dma_attach(nomad_cap_t device)
{
    return nomad_syscall3(NOMAD_SYS_DMA_ATTACH, device, NOMAD_CAP_OWNED, 0);
}

/** `DMA_ATTACH` с шириной DMA-адреса устройства (16..=63 бита; 0 — всё
 *  окно): арена IOVA сжимается до `1 << bits`. */
static inline int64_t nomad_dma_attach_bits(nomad_cap_t device, uint64_t kind,
                                            uint64_t bits)
{
    return nomad_syscall3(NOMAD_SYS_DMA_ATTACH, device, kind, bits);
}

/** `DMA_MAP(device, OWNED, frame, OWNED, rights) -> map_handle`:
 *  IOVA из арены устройства, отображение кадра в домен. Адрес выровнен
 *  на степень двойки не меньше длины диапазона. */
static inline int64_t nomad_dma_map(nomad_cap_t device, nomad_cap_t frame,
                                   uint64_t rights)
{
    return nomad_syscall5(NOMAD_SYS_DMA_MAP, device, NOMAD_CAP_OWNED, frame,
                          NOMAD_CAP_OWNED, rights);
}

/** `DMA_ADDRESS(map, REF) -> iova` (READ-право мапы). */
static inline int64_t nomad_dma_address(nomad_cap_t map)
{
    return nomad_syscall3(NOMAD_SYS_DMA_ADDRESS, map, NOMAD_CAP_OWNED, 0);
}

/** `DMA_UNMAP(map, REF)` — разрыв мапы (WRITE-право). */
static inline int64_t nomad_dma_unmap(nomad_cap_t map)
{
    return nomad_syscall2(NOMAD_SYS_DMA_UNMAP, map, NOMAD_CAP_OWNED);
}

/* ---------- Шаг 25: MSI-X ---------- */

/** `MSI_ALLOC(device, kind, cpu) -> (msi_address, msi_data)` (право
 *  WRITE на устройстве): выделяет линию домена MSI + IRTE (SVT =
 *  ValidateSid по BDF); сообщение — драйверу для таблицы MSI-X
 *  устройства (запись создаётся замаскированной), кап линии — в
 *  таблицу вызывающего (привязка nomad_irq_bind).
 *  cpu — логический номер ядра-цели (NOMAD_MSI_CPU_DEFAULT — на
 *  усмотрение ядра). rax = адрес, *aux = данные сообщения. */
static inline int64_t nomad_msi_alloc(nomad_cap_t device,
                                      enum nomad_cap_kind kind,
                                      uint64_t cpu, uint64_t *aux)
{
    return nomad_syscall3_aux(NOMAD_SYS_MSI_ALLOC, device,
                              (uint64_t)kind, cpu, aux);
}

/** `MSI_FREE(irq, kind)` (право WRITE; шаг 25): гасит IRTE, снимает
 *  привязку, возвращает линию в пул. Таблицу устройства раз маскирует
 *  драйвер сам; кап линии и ссылки на неё гаснут (линия может уйти
 *  другому драйверу). То же делают nomad_cap_destroy_owned и
 *  nomad_cap_revoke капа линии. */
static inline int64_t nomad_msi_free(nomad_cap_t irq,
                                     enum nomad_cap_kind kind)
{
    return nomad_syscall2(NOMAD_SYS_MSI_FREE, irq, (uint64_t)kind);
}

/* ------------------------------------------------------------------ */
/* TIME / TASK                                                         */
/* ------------------------------------------------------------------ */

/** `TIME_NOW() -> тики` (TSC-шкала ядра). */
static inline int64_t nomad_time_now(void)
{
    return nomad_syscall0(NOMAD_SYS_TIME_NOW);
}

/** `TIME_FREQ() -> тиков/сек`. */
static inline int64_t nomad_time_freq(void)
{
    return nomad_syscall0(NOMAD_SYS_TIME_FREQ);
}

/** `TIME_BOOT() -> тики с входа в ядро` (U4): та же шкала, что
 *  TIME_NOW, но от эпохи запуска — «сколько прошло с загрузки» для
 *  uptime/CLOCK_BOOTTIME. Абсолютные дедлайны остаются в тиках
 *  TIME_NOW. */
static inline int64_t nomad_time_boot(void)
{
    return nomad_syscall0(NOMAD_SYS_TIME_BOOT);
}

/** `CPU_STATS(cpu) -> busy`, `*idle` — тики TIME_FREQ с старта ядра;
 *  `cpu = UINT64_MAX` — число ядер. < 0 — номер вне ядер. */
static inline int64_t nomad_cpu_stats(uint64_t cpu, uint64_t *idle)
{
    return nomad_syscall3_aux(NOMAD_SYS_CPU_STATS, cpu, 0, 0, idle);
}

/** `AS_CPU_TIME(as, kind) -> тики` процесса-владельца AS (право READ). */
static inline int64_t nomad_as_cpu_time(uint64_t as, uint64_t kind)
{
    return nomad_syscall2(NOMAD_SYS_AS_CPU_TIME, as, kind);
}

/** `TASK_EXIT(status)` — не возвращается (kill-путь: reap + teardown). */
_Noreturn static inline void nomad_task_exit(uint64_t status)
{
    (void)nomad_syscall1(NOMAD_SYS_TASK_EXIT, status);
    __builtin_unreachable();
}

/* Шаг 24: супервизия — смерть/фолт/приоритет чужих задач. */

/** `TASK_KILL(task, kind)` (право SCHED): убить чужой контекст.
 *  Асинхронно (safe-point модель): не-исполняющуюся жертву диспетчер
 *  разбирает сразу, исполняющуюся — её ядро на ближайшей безопасной
 *  точке. Идемпотентен; смерть сработает EXIT_BIND жертвы. */
static inline int64_t nomad_task_kill(nomad_cap_t task,
                                       enum nomad_cap_kind kind)
{
    return nomad_syscall2(NOMAD_SYS_TASK_KILL, task, (uint64_t)kind);
}

/** `TASK_INTERRUPT(task, kind)` (право SCHED): оборвать ОДНО блокирующее
 *  ожидание задачи (SLEEP_WAIT/FUTEX_WAIT -> NOMAD_SLEEP_INTR_BADGE,
 *  IPC_SEND/IPC_RECV -> NOMAD_E_IPC_INTERRUPTED; готовые данные
 *  выигрывают). Защёлкивается: пришедшее до парковки оборвёт ближайшее
 *  ожидание. Не останавливает бегущую задачу, обработчиков не запускает.
 *  Возврат: 1 — задача разбужена из парковки, 0 — иначе. */
static inline int64_t nomad_task_interrupt(nomad_cap_t task,
                                            enum nomad_cap_kind kind)
{
    return nomad_syscall2(NOMAD_SYS_TASK_INTERRUPT, task, (uint64_t)kind);
}

/* ---- Exceptions and kicks: the thread upcall (PLAN 5.3) ------------
 *
 * The kernel knows neither POSIX nor SEH. A thread registers one entry
 * point; on a synchronous fault or a TASK_KICK from another thread the
 * kernel pushes a nomad_upcall_frame on the thread's stack (or the alt
 * stack, skipping the 128-byte red zone) and enters
 *     void entry(uint64_t reason, nomad_upcall_frame *frame, uint64_t fault_addr)
 * as if called (rsp % 16 == 8, return address 0): the handler must not
 * return, it calls nomad_upcall_return(frame) — after editing the frame
 * if it wants to resume elsewhere (siglongjmp, SetThreadContext, fix-up).
 * Entering blocks further entries until return; a handler that leaves
 * otherwise calls nomad_upcall_block(0). Kicks merge into one bit (what
 * happened is the library's business) and arrive at the next syscall
 * exit, dispatch or timer tick; they break a SLEEP/FUTEX wait, not an
 * IPC one. FPU/SSE state is NOT in the frame: a handler that touches it
 * saves it itself. A fault while blocked, or with an unwritable stack,
 * takes the old path (fault-bind / kill). */
#define NOMAD_UPCALL_KICK 0xFFFFFFFFull
typedef struct nomad_user_regs {
    uint64_t rax, rcx, rdx, rbx, rbp, rsi, rdi;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t rip, rsp, rflags;
} nomad_user_regs;

typedef struct nomad_upcall_frame {
    uint64_t reason;       /* low 32: x86 vector or NOMAD_UPCALL_KICK, high 32: error code */
    uint64_t fault_addr;   /* CR2 for a page fault, else 0 */
    uint64_t blocked;      /* restored by nomad_upcall_return */
    uint64_t reserved;
    nomad_user_regs regs;
} nomad_upcall_frame;

static inline int64_t nomad_thread_upcall_set(const void *entry, void *alt_base,
                                               uint64_t alt_len)
{
    return nomad_syscall3(NOMAD_SYS_THREAD_UPCALL_SET, (uint64_t)entry,
                          (uint64_t)alt_base, alt_len);
}

/* Does not return on success. */
static inline int64_t nomad_upcall_return(const nomad_upcall_frame *frame)
{
    return nomad_syscall1(NOMAD_SYS_UPCALL_RETURN, (uint64_t)frame);
}

static inline int64_t nomad_task_kick(nomad_cap_t task,
                                       enum nomad_cap_kind kind)
{
    return nomad_syscall2(NOMAD_SYS_TASK_KICK, task, (uint64_t)kind);
}

/* Returns the previous value. */
static inline int64_t nomad_upcall_block(uint64_t on)
{
    return nomad_syscall1(NOMAD_SYS_UPCALL_BLOCK, on);
}

/** `TASK_EXIT_BIND(task, kind, target, target_kind, badge)` (право
 *  WRITE): смерть жертвы будит хендл сна (SyncKObj) или кладёт
 *  сообщение в канал (ChannelKObj); бейдж различает жертвы. */
static inline int64_t nomad_task_exit_bind(nomad_cap_t task,
                                            enum nomad_cap_kind kind,
                                            nomad_cap_t target,
                                            enum nomad_cap_kind target_kind,
                                            uint64_t badge)
{
    return nomad_syscall5(NOMAD_SYS_TASK_EXIT_BIND, task, (uint64_t)kind,
                          target, (uint64_t)target_kind, badge);
}

/** `TASK_FAULT_BIND(...)` (право WRITE): фолт ВМЕСТО kill останавливает
 *  задачу и будит обработчика (значение = вектор, бейдж = привязка).
 *  Решение — nomad_task_resume. */
static inline int64_t nomad_task_fault_bind(nomad_cap_t task,
                                             enum nomad_cap_kind kind,
                                             nomad_cap_t target,
                                             enum nomad_cap_kind target_kind,
                                             uint64_t badge)
{
    return nomad_syscall5(NOMAD_SYS_TASK_FAULT_BIND, task, (uint64_t)kind,
                          target, (uint64_t)target_kind, badge);
}

/** Детали фолта (буфер nomad_task_fault_info: 32 байта, 4 x u64). */
typedef struct nomad_fault_info {
    uint64_t vector;  /* вектор исключения (14 = #PF) */
    uint64_t errcode; /* код ошибки CPU */
    uint64_t rip;     /* точка отказа */
    uint64_t addr;    /* адрес фолта (CR2 для #PF, 0 прочее) */
} nomad_fault_info_t;

/** `TASK_FAULT_INFO(task, kind, buf, len) -> байт` (право READ); len=0 —
 *  размер записи (32). */
static inline int64_t nomad_task_fault_info(nomad_cap_t task,
                                              enum nomad_cap_kind kind,
                                              void *buf, uint64_t len)
{
    return nomad_syscall4(NOMAD_SYS_TASK_FAULT_INFO, task, (uint64_t)kind,
                          (uint64_t)(uintptr_t)buf, len);
}

/** `TASK_RESUME(task, kind, action, rip)` (право SCHED): закрыть цикл
 *  фолта. Действия: NOMAD_RESUME_*. */
static inline int64_t nomad_task_resume(nomad_cap_t task,
                                          enum nomad_cap_kind kind,
                                          uint64_t action, uint64_t rip)
{
    return nomad_syscall4(NOMAD_SYS_TASK_RESUME, task, (uint64_t)kind,
                         action, rip);
}

/** `TASK_YIELD()` — отдать квант добровольно. */
static inline int64_t nomad_task_yield(void)
{
    return nomad_syscall0(NOMAD_SYS_TASK_YIELD);
}

/** `TASK_SET_PRIO(task, kind, prio)` (право SCHED): базовый приоритет.
 *  Важнее, чем разрешено группе задачи (NOMAD_TG_QUOTA_PRIO), —
 *  TASK_GROUP_QUOTA. */
static inline int64_t nomad_task_set_prio(nomad_cap_t task,
                                           enum nomad_cap_kind kind,
                                           uint64_t prio)
{
    return nomad_syscall3(NOMAD_SYS_TASK_SET_PRIO, task, (uint64_t)kind,
                          prio);
}

/** `WORKER_RECALL(worker, kind)` (право SCHED): принудительный отзыв
 *  воркера у приёмника (safe-point: снимок кадра возвращается, CR3 — к
 *  донору; без доната — NOMAD_E_IPC_NO_DONATION). */
static inline int64_t nomad_worker_recall(nomad_cap_t worker,
                                           enum nomad_cap_kind kind)
{
    return nomad_syscall2(NOMAD_SYS_WORKER_RECALL, worker, (uint64_t)kind);
}

/** `TASK_CREATE(as, a_kind) -> tcb_handle`: TCB (программа) в
 *  процессе-владельце AS; право MAP на AS-капе — полномочие заводить
 *  программы. Контейнер НЕ исполняется: потоки заводит
 *  nomad_task_ctx_create. Результат — владельческий кап TcbKObj. */
static inline int64_t nomad_task_create(nomad_cap_t aspace,
                                        enum nomad_cap_kind aspace_kind)
{
    return nomad_syscall2(NOMAD_SYS_TASK_CREATE, aspace,
                          (uint64_t)aspace_kind);
}

/** `TASK_CTX_CREATE(tcb, t_kind, prio) -> ctx_handle`: планировочный
 *  контекст (поток) под TCB; право WRITE на TCB-капе. Контекст наследует
 *  общую память программы, приходит в Init БЕЗ регистров — до
 *  nomad_task_ctx_regs его нельзя запускать (TASK_NO_REGS). Результат —
 *  владельческий кап TaskKObj. prio <= 2^20-1. */
static inline int64_t nomad_task_ctx_create(nomad_cap_t tcb,
                                            enum nomad_cap_kind tcb_kind,
                                            uint64_t prio)
{
    return nomad_syscall3(NOMAD_SYS_TASK_CTX_CREATE, tcb,
                          (uint64_t)tcb_kind, prio);
}

/** `TASK_CTX_REGS(ctx, t_kind, entry, user_stack, arg0, arg1)`
 *  (WRITE-право): стартовые регистры контекста — ядро ELF не парсит,
 *  вход/стек сообщает загрузчик юзерспейса. arg0/arg1 — два стартовых
 *  аргумента ABI (x86-64: rdi/rsi). Только для Init-контекстов.
 *  Контракт: entry != 0 и выровнен на 16, user_stack != 0. */
static inline int64_t nomad_task_ctx_regs(nomad_cap_t ctx,
                                          enum nomad_cap_kind ctx_kind,
                                          uint64_t entry, uint64_t user_stack,
                                          uint64_t arg0, uint64_t arg1)
{
    return nomad_syscall6(NOMAD_SYS_TASK_CTX_REGS, ctx,
                          (uint64_t)ctx_kind, entry, user_stack, arg0, arg1);
}

/** `TASK_TLS(ctx, t_kind, tls_va)` (WRITE-право): привязка TLS-vmap —
 *  адрес обязан быть живым отображением в AS владельца контекста; база
 *  сегмента FS (x86-64) пишется в кадр контекста. Только для
 *  Init-контекстов. */
static inline int64_t nomad_task_tls(nomad_cap_t ctx,
                                     enum nomad_cap_kind ctx_kind,
                                     uint64_t tls_va)
{
    return nomad_syscall3(NOMAD_SYS_TASK_TLS, ctx, (uint64_t)ctx_kind,
                          tls_va);
}

/** `TASK_START(ctx, t_kind)` (SCHED-право): требует настроенных
 *  регистров (иначе TASK_NO_REGS); Init -> Ready + постановка в
 *  ready-очередь ядра, где контекст создан (чужое ядро —
 *  REG_NOT_OWNER). */
static inline int64_t nomad_task_start(nomad_cap_t ctx,
                                       enum nomad_cap_kind ctx_kind)
{
    return nomad_syscall2(NOMAD_SYS_TASK_START, ctx, (uint64_t)ctx_kind);
}

/* ------------------------------------------------------------------ */
/* Группы задач и квоты (шаг 22)                                      */
/* ------------------------------------------------------------------ */

/** `TASK_GROUP_CREATE(parent, p_kind) -> group_handle`: дочерняя группа
 *  (WRITE на родителе); заряд NOMAD_TG_QUOTA_GROUPS родителю — walk-up
 *  по всей цепочке к корню. Корень заводит только boot. */
static inline int64_t nomad_task_group_create(
    nomad_cap_t parent, enum nomad_cap_kind parent_kind)
{
    return nomad_syscall2(NOMAD_SYS_TASK_GROUP_CREATE, parent,
                          (uint64_t)parent_kind);
}

/** `TASK_GROUP_DESTROY(g, g_kind)`: строгий destroy — при живых членах
 *  или дочерних группах TASK_GROUP_NOT_EMPTY (kill-группы в ядре нет:
 *  смерть задач — у держателей их капов). */
static inline int64_t nomad_task_group_destroy(
    nomad_cap_t group, enum nomad_cap_kind group_kind)
{
    return nomad_syscall2(NOMAD_SYS_TASK_GROUP_DESTROY, group,
                          (uint64_t)group_kind);
}

/** `TASK_GROUP_LIMIT(g, g_kind, quota_kind, value)` (WRITE): лимит
 *  вида NOMAD_TG_QUOTA_*; UNLIMITED снимает. Лимит ниже текущего
 *  потребления допустим (новые заряды отклоняются, живое не
 *  отнимается). Нулевой NOMAD_TG_QUOTA_CAPS — BAD_ARGUMENT. */
static inline int64_t nomad_task_group_limit(nomad_cap_t group,
                                             enum nomad_cap_kind group_kind,
                                             uint64_t quota_kind,
                                             uint64_t value)
{
    return nomad_syscall4(NOMAD_SYS_TASK_GROUP_LIMIT, group,
                          (uint64_t)group_kind, quota_kind, value);
}

/** `TASK_GROUP_QUERY(g, g_kind, quota_kind, &usage) -> limit` (READ):
 *  usage — потребление ПОДдерева группы — едет вторым результат-регистром
 *  (rdx), как бейдж IPC_RECV. */
static inline int64_t nomad_task_group_query(
    nomad_cap_t group, enum nomad_cap_kind group_kind, uint64_t quota_kind,
    uint64_t *usage)
{
    uint64_t rax, rdx;
    __asm__ volatile(
        "syscall"
        : "=a"(rax), "=d"(rdx)
        : "a"((uint64_t)NOMAD_SYS_TASK_GROUP_QUERY), "D"(group),
          "S"((uint64_t)group_kind), "d"(quota_kind)
        : "rcx", "r11", "memory");
    *usage = rdx;
    return (int64_t)rax;
}

/** `TASK_GROUP_KILL(group, kind) -> приговорено` (право WRITE; шаг 24):
 *  каждая задача каждого процесса ПОДДЕРЕВА группы получает приговор
 *  (safe-point модель, как nomad_task_kill). Записи групп не снимаются. */
static inline int64_t nomad_task_group_kill(nomad_cap_t group,
                                             enum nomad_cap_kind kind)
{
    return nomad_syscall2(NOMAD_SYS_TASK_GROUP_KILL, group, (uint64_t)kind);
}

/* ------------------------------------------------------------------ */
/* IPC: каналы (шаг 15) + донат воркера (шаг 23, URPC)                  */
/* ------------------------------------------------------------------ */

/** `IPC_CHANNEL_CREATE(capacity) -> owned_handle`: READ — получать,
 *  WRITE — отправлять, TRANSFER — делегировать; mint с сужением калирует
 *  роли. Транспорт — кольцо Вьюкова; ёмкость 2..=4096, степень двойки. */
static inline int64_t nomad_ipc_channel_create(uint64_t capacity)
{
    return nomad_syscall1(NOMAD_SYS_IPC_CHANNEL_CREATE, capacity);
}

/** `IPC_SEND(chan, kind, value)` — блокирующая отправка; бейдж капа едет
 *  с сообщением (владельческий — 0, REF — бейдж чеканки).
 *  Полигон 2026-12-05: хвосты (r10/r8/r9) зануляются явно — контракт
 *  «cap_h == 0 — без капа» не должен зависеть от регистрового мусора. */
static inline int64_t nomad_ipc_send(nomad_cap_t chan,
                                     enum nomad_cap_kind kind,
                                     uint64_t value)
{
    return nomad_syscall6(NOMAD_SYS_IPC_SEND, chan, (uint64_t)kind, value,
                          0, 0, 0);
}

/** `IPC_RECV(chan, kind, &badge) -> value` — блокирующий приём; бейдж
 *  отправившего капа — вторым результат-регистром (rdx). */
static inline int64_t nomad_ipc_recv(nomad_cap_t chan,
                                      enum nomad_cap_kind kind,
                                      uint64_t *badge)
{
    uint64_t rax, rdx;
    __asm__ volatile(
        "syscall"
        : "=a"(rax), "=d"(rdx)
        : "a"((uint64_t)NOMAD_SYS_IPC_RECV), "D"(chan), "S"((uint64_t)kind),
          "d"(0)
        : "rcx", "r11", "memory");
    *badge = rdx;
    return (int64_t)rax;
}

/** `IPC_TRY_SEND(chan, kind, value)` — полное кольцо: NOMAD_E_IPC_WOULD_BLOCK.
 *  Полигон 2026-12-05: нулевые хвосты — как у nomad_ipc_send. */
static inline int64_t nomad_ipc_try_send(nomad_cap_t chan,
                                         enum nomad_cap_kind kind,
                                         uint64_t value)
{
    return nomad_syscall6(NOMAD_SYS_IPC_TRY_SEND, chan, (uint64_t)kind,
                          value, 0, 0, 0);
}

/** `IPC_TRY_RECV(chan, kind, &badge) -> value` — пустое кольцо: WOULD_BLOCK. */
static inline int64_t nomad_ipc_try_recv(nomad_cap_t chan,
                                          enum nomad_cap_kind kind,
                                          uint64_t *badge)
{
    uint64_t rax, rdx;
    __asm__ volatile(
        "syscall"
        : "=a"(rax), "=d"(rdx)
        : "a"((uint64_t)NOMAD_SYS_IPC_TRY_RECV), "D"(chan),
          "S"((uint64_t)kind), "d"(0)
        : "rcx", "r11", "memory");
    *badge = rdx;
    return (int64_t)rax;
}

/** `IPC_SEND(chan, kind, value, cap, cap_kind, copy)` — отправка с
 *  капом-в-сообщении (шаг 24). copy=0 — перенос (REF с TRANSFER),
 *  copy=1 — копия (REF обязан нести MINT; owned копируется свободно). */
static inline int64_t nomad_ipc_send_cap(nomad_cap_t chan,
                                          enum nomad_cap_kind kind,
                                          uint64_t value,
                                          nomad_cap_t cap,
                                          enum nomad_cap_kind cap_kind,
                                          int copy)
{
    return nomad_syscall6(NOMAD_SYS_IPC_SEND, chan, (uint64_t)kind, value,
                          cap, (uint64_t)cap_kind,
                          copy ? NOMAD_IPC_CAP_COPY : 0);
}

/** `IPC_RECV(chan, kind, cap_buf, cap_buf_len, &badge) -> value` — приём
 *  с буфером хендлов (шаг 24): cap_buf — u64-слова
 *  [0]=число, [1..=n]=новые хендлы приёмника. */
static inline int64_t nomad_ipc_recv_buf(nomad_cap_t chan,
                                          enum nomad_cap_kind kind,
                                          uint64_t cap_buf,
                                          uint64_t cap_buf_len,
                                          uint64_t *badge)
{
    register uint64_t r10 __asm__("r10") = cap_buf_len;
    uint64_t rax, rdx;
    __asm__ volatile(
        "syscall"
        : "=a"(rax), "=d"(rdx)
        : "a"((uint64_t)NOMAD_SYS_IPC_RECV), "D"(chan), "S"((uint64_t)kind),
          "d"(cap_buf), "r"(r10)
        : "rcx", "r11", "memory");
    *badge = rdx;
    return (int64_t)rax;
}

/** `IPC_TRY_RECV(chan, kind, cap_buf, cap_buf_len, &badge) -> value` — то же
 *  без ожидания: пустое кольцо — NOMAD_E_IPC_WOULD_BLOCK. */
static inline int64_t nomad_ipc_try_recv_buf(nomad_cap_t chan,
                                              enum nomad_cap_kind kind,
                                              uint64_t cap_buf,
                                              uint64_t cap_buf_len,
                                              uint64_t *badge)
{
    register uint64_t r10 __asm__("r10") = cap_buf_len;
    uint64_t rax, rdx;
    __asm__ volatile(
        "syscall"
        : "=a"(rax), "=d"(rdx)
        : "a"((uint64_t)NOMAD_SYS_IPC_TRY_RECV), "D"(chan),
          "S"((uint64_t)kind), "d"(cap_buf), "r"(r10)
        : "rcx", "r11", "memory");
    *badge = rdx;
    return (int64_t)rax;
}

/** `IPC_CHANNEL_NOTIFY`: доставки в канал и его close будят хендл сна
 *  `sync` словом `badge` (ненулевым) — wait-any по многим каналам. */
static inline int64_t nomad_ipc_channel_notify(nomad_cap_t chan,
                                               enum nomad_cap_kind chan_kind,
                                               nomad_cap_t sync,
                                               enum nomad_cap_kind sync_kind,
                                               uint64_t badge)
{
    return nomad_syscall5(NOMAD_SYS_IPC_CHANNEL_NOTIFY, chan, (uint64_t)chan_kind,
                          sync, (uint64_t)sync_kind, badge);
}

/** `IPC_CHANNEL_CLOSE(chan, kind)` — graceful: новые отправки CLOSED,
 *  получатели дочитывают остаток, затем CLOSED. Право READ: закрывает
 *  приёмная сторона, не отправитель. */
static inline int64_t nomad_ipc_channel_close(nomad_cap_t chan,
                                               enum nomad_cap_kind kind)
{
    return nomad_syscall2(NOMAD_SYS_IPC_CHANNEL_CLOSE, chan, (uint64_t)kind);
}

/** `IPC_CHANNEL_ORPHAN_CLOSE(chan, OWNED)` — ядро закроет канал (graceful),
 *  когда уйдёт последняя ссылка на него и останется только кап владельца
 *  (смерть держателя, `CAP_DESTROY`). Срабатывает переход: включать можно
 *  до выдачи первой ссылки. Клиент так узнаёт о смерти сервера. */
static inline int64_t nomad_ipc_channel_orphan_close(nomad_cap_t chan)
{
    return nomad_syscall2(NOMAD_SYS_IPC_CHANNEL_ORPHAN_CLOSE, chan, (uint64_t)NOMAD_CAP_OWNED);
}

/** `UPCALL_REGISTER(entry, stack)` (шаг 23): точка входа доната СВОЕГО
 *  процесса. Вход получает rdi = бейдж донат-капа, rsi = донор; стек —
 *  SysV-выровнен (вход через прыжок: rsp % 16 == 8, как после call). */
static inline int64_t nomad_ipc_upcall_register(uint64_t entry,
                                                 uint64_t stack)
{
    return nomad_syscall2(NOMAD_SYS_IPC_UPCALL_REGISTER, entry, stack);
}

/** `WORKER_DONATE(as, kind)` (шаг 23, Processor.Donate из URPC): задонатить
 *  ТЕКУЩИЙ воркер приёмнику — AS-кап с правом DONATE. Воркер мигрирует в
 *  зарегистрированную приёмником точку; данные едут в общей памяти. */
static inline int64_t nomad_worker_donate(nomad_cap_t aspace,
                                           enum nomad_cap_kind as_kind)
{
    return nomad_syscall2(NOMAD_SYS_IPC_WORKER_DONATE, aspace,
                          (uint64_t)as_kind);
}

/** `WORKER_RETURN(status)` (шаг 23): вернуть заимствованный воркер на один
 *  уровень доната — воркер продолжится с точки доната, rax = status. */
static inline int64_t nomad_worker_return(uint64_t status)
{
    return nomad_syscall1(NOMAD_SYS_IPC_WORKER_RETURN, status);
}

/** `CAP_MINT_INTO(target_as, t_kind, src, s_kind, rights, badge)` (шаг 23):
 *  чеканка ссылки в таблицу ДРУГОГО процесса — AS-кап приёмника с правом
 *  CAPS (модель CNode seL4). Хендл возвращается вызывающему: приёмник
 *  узнаёт его стартовыми аргументами (TASK_CTX_REGS arg0/arg1). */
static inline int64_t nomad_cap_mint_into(nomad_cap_t target,
                                          enum nomad_cap_kind target_kind,
                                          nomad_cap_t src,
                                          enum nomad_cap_kind src_kind,
                                          uint64_t rights, uint64_t badge)
{
    return nomad_syscall6(NOMAD_SYS_CAP_MINT_INTO, target,
                          (uint64_t)target_kind, src, (uint64_t)src_kind,
                          rights, badge);
}

/* UTC publication and bounded resource references. */
static inline int64_t nomad_time_realtime(void)
{
    return nomad_syscall0(NOMAD_SYS_TIME_REALTIME);
}

static inline int64_t nomad_time_set_realtime(uint64_t clock, enum nomad_cap_kind kind,
                                             uint64_t unix_ns, uint64_t ticks)
{
    return nomad_syscall4(NOMAD_SYS_TIME_SET_REALTIME, clock, (uint64_t)kind, unix_ns, ticks);
}

static inline int64_t nomad_ioport_slice(uint64_t range, enum nomad_cap_kind kind,
                                        uint64_t offset, uint64_t ports)
{
    return nomad_syscall4(NOMAD_SYS_IOPORT_SLICE, range, (uint64_t)kind, offset, ports);
}

/* Pages [first, first+pages) of the cap's own window at va. */
static inline int64_t nomad_mem_map_range(nomad_cap_t frame,
                                          enum nomad_cap_kind frame_kind,
                                          nomad_cap_t aspace,
                                          enum nomad_cap_kind aspace_kind,
                                          uint64_t va, nomad_rights_t rights,
                                          uint64_t first, uint64_t pages)
{
    return nomad_syscall6(NOMAD_SYS_MEM_MAP_RANGE, frame,
                          (uint64_t)frame_kind | ((uint64_t)aspace_kind << 8),
                          aspace, va, (uint64_t)rights,
                          (first & 0xFFFFFFFFull) | (pages << 32));
}

/* A REF over [byte_off, byte_off+len) of the cap's own window. */
static inline int64_t nomad_mem_slice_at(uint64_t range, enum nomad_cap_kind kind,
                                         uint64_t byte_off, uint64_t bytes)
{
    return nomad_syscall4(NOMAD_SYS_MEM_SLICE_AT, range, (uint64_t)kind, byte_off, bytes);
}

/* The 4 KiB pages the caller can still draw from the pool. */
static inline int64_t nomad_pool_query(uint64_t pool, enum nomad_cap_kind kind)
{
    return nomad_syscall2(NOMAD_SYS_POOL_QUERY, pool, (uint64_t)kind);
}

static inline int64_t nomad_mem_slice(uint64_t range, enum nomad_cap_kind kind,
                                     uint64_t physical_base, uint64_t bytes)
{
    return nomad_syscall4(NOMAD_SYS_MEM_SLICE, range, (uint64_t)kind, physical_base, bytes);
}

/* The register store the kernel does first when it dies: the one that takes
 * the screen back from a video driver, so that the panic text can be seen.
 * `range` is an owned range of device memory; `offset` counts from its start
 * and is aligned by `size` (1, 2, 4 or 8). One record for the machine, the
 * last wins; `size` = 0 forgets it if it lies in `range`. */
static inline int64_t nomad_panic_write(uint64_t range, uint64_t offset, uint64_t size, uint64_t value)
{
    return nomad_syscall5(NOMAD_SYS_PANIC_WRITE, range, (uint64_t)NOMAD_CAP_OWNED, offset, size, value);
}

/* The boot root group registers a measured device resource. */
static inline int64_t nomad_resource_claim(uint64_t root_group,
                                           enum nomad_cap_kind group_kind,
                                           uint64_t resource_kind,
                                           uint64_t physical_base,
                                           uint64_t bytes,
                                           uint64_t flags)
{
    return nomad_syscall6(NOMAD_SYS_RESOURCE_CLAIM, root_group,
                          (uint64_t)group_kind, resource_kind,
                          physical_base, bytes, flags);
}

/* ------------------------------------------------------------------ */
/* Контроль раскладки зеркала (fail fast при рассинхронизации)         */
/* ------------------------------------------------------------------ */

_Static_assert(sizeof(nomad_resdesc_t) == 48, "ResDesc: 6 x u64");
_Static_assert(offsetof(nomad_resdesc_t, kind) == 0, "ResDesc.kind");
_Static_assert(offsetof(nomad_resdesc_t, phys) == 8, "ResDesc.phys");
_Static_assert(offsetof(nomad_resdesc_t, len) == 16, "ResDesc.len");
_Static_assert(offsetof(nomad_resdesc_t, flags) == 24, "ResDesc.flags");
_Static_assert(offsetof(nomad_resdesc_t, devid) == 32, "ResDesc.devid");
_Static_assert(offsetof(nomad_resdesc_t, badge) == 40, "ResDesc.badge");

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_H */
