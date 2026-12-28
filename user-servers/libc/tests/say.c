/* What a program prints, seen from the shell (profile `output`). One source,
 * two programs: say-c is native, say-posix links libposix.
 *
 *   say-c              a line on each stream and a line without its end
 *   say-c many         more than the window's ring holds
 *   say-c dies         a line, then abort()
 *   say-c reads        its stdin, line by line
 *   say-c asks         questions to the user, by fgets, scanf and fread
 *   say-posix polls    the same by poll() and read()
 *   say-c pad          printf among the records of libpad (native only)
 *   say-c late         the same, but the window is stdio's already
 *   say-posix starts PROGRAM [ARGUMENT]
 *                      its lines stand around those of PROGRAM */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef SAY_POSIX
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#define NAME "say-posix"
extern char **environ;
#else
#include <nomad/pad.h>
#include <nomad/padconsole.h>
#define NAME "say-c"

static void to_stdout(void *ctx, const char *text, size_t len) {
    (void)ctx;
    fwrite(text, 1, len, stdout);
}

static int beside_records(bool late) {
    struct pad out;
    if (late)
        printf(NAME ": 0 printf\n");
    int opened = pad_console_open(&out, UINT64_C(0x630000000000));
    if (opened != 0)
        pad_open_text(&out, (struct pad_sink){to_stdout, nullptr});
    pad_text(&out, PAD_STRONG, NAME ": 1 record, open=%d", opened);
    printf(NAME ": 2 printf without its end");
    pad_text(&out, PAD_NORMAL, NAME ": 3 record");
    printf(NAME ": 4 printf\n");
    static const char *const head[] = {"row", "text"};
    pad_table_begin(&out, 2, head);
    pad_table_row(&out, (const char *const[]){"5", "first"});
    printf(NAME ": 7 printf from inside the table\n");
    pad_table_row(&out, (const char *const[]){"6", "second"});
    pad_table_end(&out);
    printf(NAME ": 8 printf, the last");
    pad_close(&out);
    if (opened == 0)
        pad_console_close(&out);
    return 0;
}
#endif

static int asks(void) {
    char name[64], rest[32];
    printf(NAME ": your name? ");
    if (!fgets(name, sizeof name, stdin))
        strcpy(name, "nobody");
    name[strcspn(name, "\n")] = 0;
    printf(NAME ": hello, %s\n" NAME ": two numbers? ", name);
    int a = 0, b = 0, got = scanf("%d %d", &a, &b);
    printf(NAME ": %d numbers, the sum is %d\n", got, a + b);
    /* The newline scanf left, then lines until Escape or 32 bytes. */
    size_t n = fread(rest, 1, sizeof rest, stdin);
    printf(NAME ": then %zu bytes, end=%d\n", n, feof(stdin) != 0);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "many")) {
        for (int i = 1; i <= 3000; i++)
            printf(NAME " line %4d ........................................\n", i);
        printf(NAME ": 3000 lines\n");
        return 0;
    }
    if (!strcmp(mode, "reads")) {
        char line[128];
        int lines = 0;
        for (; fgets(line, sizeof line, stdin); lines++)
            if (lines < 5)
                printf(NAME " got: %.*s\n", (int)strcspn(line, "\n"), line);
        printf(NAME ": %d lines\n", lines);
        return fflush(NULL);
    }
    if (!strcmp(mode, "asks"))
        return asks();
    if (!strcmp(mode, "dies")) {
        printf(NAME ": the last words\n");
        fflush(stdout);
        abort();
    }
#ifndef SAY_POSIX
    if (!strcmp(mode, "pad") || !strcmp(mode, "late"))
        return beside_records(mode[0] == 'l');
#else
    if (!strcmp(mode, "polls")) {
        char line[64];
        ssize_t n;
        do {
            struct pollfd in = {.fd = 0, .events = POLLIN};
            int looked = 1;
            printf(NAME ": a line? ");
            fflush(stdout);
            while (poll(&in, 1, 300) == 0)
                looked++;
            n = read(0, line, sizeof line);
            printf(NAME ": %zd bytes, waited: %s\n", n, looked > 1 ? "yes" : "no");
        } while (n > 0);
        return 0;
    }
    if (!strcmp(mode, "starts") && argc > 2) {
        printf(NAME ": before\n");
        fflush(stdout);
        pid_t pid;
        int status = -1, err = posix_spawn(&pid, argv[2], NULL, NULL, argv + 2, environ);
        if (err || waitpid(pid, &status, 0) != pid)
            printf(NAME ": not started: %s\n", strerror(err));
        printf(NAME ": after, exit %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return 0;
    }
#endif
    printf(NAME ": stdout\n");
    fflush(stdout);
    fprintf(stderr, NAME ": stderr\n");
    printf("10%%\r20%%\r" NAME ":\ttab and Ukrainian: їжак");
    return 0;
}
