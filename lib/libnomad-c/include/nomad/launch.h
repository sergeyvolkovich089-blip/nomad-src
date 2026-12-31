/* nomad/launch.h: starting a program through srv-exec from a file session
 * the caller holds (include/abi/permabi, LAUNCH). */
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
    uint64_t op;             /* NM_PM_OP_LAUNCH, _LAUNCH_PAD, _LAUNCH_TERMINAL or _LAUNCH_DESKTOP */
    uint64_t sender;         /* the pad's or the terminal's, moved; else NM_VOID_CAP */
    uint64_t withheld;       /* services the program must not get, whatever its manifest says */
    uint64_t seat;           /* _LAUNCH_DESKTOP, moved: the owner's door of seat0; `sender` is the master's of the screen */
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
 * The pid, or a negative PM status; `sender` and a desktop's `seat` are spent
 * either way. */
int64_t nm_launch(struct nm_pm *pm, struct nm_fs *fs, uint64_t fs_door, const struct nm_launch_request *what);

/* A script: a text file whose first line is `#!INTERPRETER [ARGUMENT]`. The
 * interpreter is started with ARGUMENT, the script's path and the script's
 * own arguments; it may be a script itself. /bin and /usr/bin are
 * /system/posix/bin. nm_launch does so by itself. */
enum { NM_SCRIPTS_MAX = 4, NM_SCRIPT_WORDS = 2 * NM_SCRIPTS_MAX + 1 };
struct nm_script {
    const char *program; /* the path of what to start */
    /* Its argv in the place of the script's argv[0]; `path` is one of them. */
    const char *const *words;
    size_t count;
    const char *room[NM_SCRIPT_WORDS];
    struct {
        char line[256], interpreter[256];
    } level[NM_SCRIPTS_MAX];
};
bool nm_script(struct nm_fs *fs, const char *path, struct nm_script *script);

/* The services this program has itself, bits as in `withheld`. srv-exec
 * refuses a program whose manifest asks for more than its launcher has; with
 * `withheld = ~nm_services_held()` it starts, without them. */
uint64_t nm_services_held(void);

#ifdef __cplusplus
}
#endif

#endif /* NOMAD_LAUNCH_H */
