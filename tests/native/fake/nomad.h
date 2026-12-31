/* A model of the kernel calls libnomad-c's stream.c and net.c make, for host
 * tests: channels, frames and the capabilities to them. One process plays both
 * ends, so every handle lives in one table. */
#ifndef FAKE_NOMAD_H
#define FAKE_NOMAD_H

#include <stdint.h>

typedef uint64_t nomad_cap_t;
enum nomad_cap_kind { NOMAD_CAP_OWNED = 0, NOMAD_CAP_REF = 1 };

typedef struct nomad_cap_info {
    uint64_t object_type, rights_kind, badge, status;
} nomad_cap_info_t;

#define NOMAD_SYS_MEM_MAP 33
#define NOMAD_SYS_IPC_TRY_SEND 25
#define NOMAD_E_IPC_WOULD_BLOCK 812
#define NOMAD_E_IPC_CLOSED 813
#define NOMAD_IPC_CAP_COPY 1
#define NOMAD_KOBJ_FRAME_RANGE 3
#define NOMAD_RIGHT_READ (1u << 0)
#define NOMAD_RIGHT_WRITE (1u << 1)
#define NOMAD_RIGHT_MAP (1u << 3)
#define NOMAD_RIGHT_TRANSFER (1u << 4)
#define NOMAD_MAP_PIN (UINT64_C(1) << 34)
#define NOMAD_MAP_CACHE_DEFAULT 0u

int64_t nomad_syscall6(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5);
int64_t nomad_ipc_try_send(nomad_cap_t chan, enum nomad_cap_kind kind, uint64_t value);
int64_t nomad_ipc_try_recv_buf(nomad_cap_t chan, enum nomad_cap_kind kind, uint64_t buf, uint64_t len,
                               uint64_t *badge);
int64_t nomad_ipc_channel_create(uint64_t capacity);
int64_t nomad_ipc_channel_orphan_close(nomad_cap_t chan);
int64_t nomad_cap_mint(nomad_cap_t src, enum nomad_cap_kind kind, uint32_t rights, uint64_t badge);
int64_t nomad_cap_destroy(nomad_cap_t cap);
int64_t nomad_cap_destroy_owned(nomad_cap_t cap);
int64_t nomad_random(void *buf, uint64_t len);
int64_t nomad_cap_revoke(nomad_cap_t cap);
int64_t nomad_cap_info(nomad_cap_t cap, enum nomad_cap_kind kind, void *buf, uint64_t len);
int64_t nomad_time_now(void);

#endif /* FAKE_NOMAD_H */
