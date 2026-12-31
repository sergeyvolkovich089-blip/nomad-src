/* Reserved native runtime ABI: the standard streams and the children of a
 * C or C++ program (lib/nomad-rt/src/c.rs). Not POSIX: no descriptors, no fork.
 * Functions that return int return an errno value, 0 on success. */
#ifndef NOMAD_NATIVE_PROCESS_H
#define NOMAD_NATIVE_PROCESS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Where the launcher sent stream `slot` (0, 1, 2). */
enum nm_native_stream {
    NM_NATIVE_CONSOLE, /* it said nothing: the console's log */
    NM_NATIVE_NOWHERE,
    NM_NATIVE_PIPE,
};
int __nomad_native_stdio_kind(int slot);
/* The bytes moved, or -1 with an errno value in *err. */
ptrdiff_t __nomad_native_stdio_read(int slot, void *, size_t, int *err);
ptrdiff_t __nomad_native_stdio_write(int slot, const void *, size_t, int *err);

/* Starts `image` in this program's directory; argv and envp end with NULL.
 * What it writes goes where this program's output goes, or, with `output`,
 * to a pipe whose reading end is stored there. */
int __nomad_rt_spawn(const char *image, const char *const *argv, const char *const *envp, uintptr_t *output,
                     uint32_t *pid);
/* The next bytes; 0: the child, and all it started, has ended. */
ptrdiff_t __nomad_rt_output_read(uintptr_t output, void *, size_t);
void __nomad_rt_output_close(uintptr_t output);
/* Waits for the child's end, or with `now` only looks. *code: its exit
 * code, -1 (killed) or -2 (a fault). */
int __nomad_rt_wait(uint32_t pid, bool now, bool *done, int *code);
int __nomad_rt_kill(uint32_t pid);
uint32_t __nomad_rt_pid(void);

#ifdef __cplusplus
}
#endif
#endif
