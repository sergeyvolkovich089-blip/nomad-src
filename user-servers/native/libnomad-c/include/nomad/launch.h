/* nomad/launch.h: starting a program through srv-exec from a file session
 * the caller holds (abi/permabi, LAUNCH). */
#ifndef NOMAD_LAUNCH_H
#define NOMAD_LAUNCH_H

#include <nomad/fsc.h>
#include <nomad/nm.h>
#include <nomad/ring.h> /* NM_VOID_CAP */
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct nm_launch_request {
    const char *image;       /* its path in the file session */
    const char *const *argv; /* to a null pointer, as envp */
    const char *const *envp;
    uint64_t op;             /* NM_PM_OP_LAUNCH, _LAUNCH_PAD or _LAUNCH_TERMINAL */
    uint64_t sender;         /* the pad's or the terminal's, moved; else NM_VOID_CAP */
    uint64_t withheld;       /* services the program must not get, whatever its manifest says */
};

/* `fs` is connected through `fs_door`: the program is read in that session
 * and gets a copy of it (its `fs` grant), and draws on a part of this
 * process's pool. So a program of srv-init's starts others: a system
 * console, the desktop.
 *
 * A program that srv-exec itself started passes NM_VOID_CAP for the door:
 * srv-exec knows its file session and its pool. `fs` is then connected as
 * nm_fs_connect does it.
 *
 * The pid, or a negative PM status; `sender` is spent either way. */
int64_t nm_launch(struct nm_pm *pm, struct nm_fs *fs, uint64_t fs_door, const struct nm_launch_request *what);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_LAUNCH_H */
