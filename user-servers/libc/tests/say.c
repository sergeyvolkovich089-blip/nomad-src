/* What a program prints, seen from the shell (profile `output`). One source,
 * two programs: say-c is native, say-posix links libposix.
 *
 *   say-c              a line on each stream and a line without its end
 *   say-c many         more than the window's ring holds
 *   say-c dies         a line, then abort()
 *   say-c reads        its stdin, line by line
 *   say-posix starts PROGRAM [ARGUMENT]
 *                      its lines stand around those of PROGRAM */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef SAY_POSIX
#include <spawn.h>
#include <sys/wait.h>
#define NAME "say-posix"
extern char **environ;
#else
#define NAME "say-c"
#endif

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
    if (!strcmp(mode, "dies")) {
        printf(NAME ": the last words\n");
        fflush(stdout);
        abort();
    }
#ifdef SAY_POSIX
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
