/* A native program: ISO C, and libpad for the shell's window. Without a
 * shell that shows records the text goes to stdout, and stdout of a
 * native program is the system log. */
#include <nomad/pad.h>
#include <nomad/padconsole.h>
#include <stdio.h>
#include <time.h>

/* Where the 64 KiB shared with the console are mapped: any free place. */
#define RING_VA UINT64_C(0x630000000000)

static void to_stdout(void *ctx, const char *text, size_t len) {
    (void)ctx;
    (void)fwrite(text, 1, len, stdout);
}

int main(int argc, char **argv) {
    struct pad out;
    bool console = pad_console_open(&out, RING_VA) == 0;
    if (!console)
        pad_open_text(&out, (struct pad_sink){to_stdout, nullptr});

    time_t now = time(nullptr);
    char stamp[32];
    strftime(stamp, sizeof stamp, "%F %T", gmtime(&now));
    pad_text(&out, PAD_NORMAL, "hello from %s, it is %s UTC", argc > 0 ? argv[0] : "hello", stamp);

    static const char *const head[] = {"argument", "text"};
    if (argc > 1 && pad_table_begin(&out, 2, head) == 0) {
        for (int i = 1; i < argc; i++) {
            char number[12];
            snprintf(number, sizeof number, "%d", i);
            (void)pad_table_row(&out, (const char *const[]){number, argv[i]});
        }
        (void)pad_table_end(&out);
    }

    int lost = pad_close(&out);
    if (console)
        pad_console_close(&out);
    return lost != 0 || fflush(stdout) != 0;
}
