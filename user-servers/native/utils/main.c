#include "utils.h"

#include <nomad/pad.h>
#include <nomad/padconsole.h>
#include <stdio.h>

/* Where the console's pad ring maps (64 KiB, clear of files.c's windows). */
#define PAD_RING_VA UINT64_C(0x630000000000)

/* The build selects one entry point for each ELF. */
static void write_text(void *ctx, const char *text, size_t len) {
    (void)ctx;
    (void)fwrite(text, 1, len, stdout);
}

int main(int argc, char **argv) {
    struct pad out;
    /* Launched by the console's shell: records go to its transcript.
     * Otherwise plain text on stdout. */
    bool console = pad_console_open(&out, PAD_RING_VA) == 0;
    if (!console)
        pad_open_text(&out, (struct pad_sink){write_text, nullptr});
    int status = NOMAD_UTILITY(&out, argc > 0 ? argc - 1 : 0, argc > 0 ? argv + 1 : nullptr);
    int closed = pad_close(&out);
    if (console)
        pad_console_close(&out);
    if (closed != 0 || fflush(stdout) != 0 || ferror(stdout))
        return 1;
    return status;
}
