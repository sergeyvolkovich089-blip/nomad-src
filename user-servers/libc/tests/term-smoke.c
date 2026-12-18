/* The shared terminal on the console (ROADMAP Г3), run by hand from nsh
 * as `!term-smoke`: a parent and its child write one screen in turn, a
 * background group that reads is stopped by SIGTTIN, the foreground
 * group is the terminal's, and Ctrl+C reaches a process that computes
 * and reads nothing. Each step prints its own OK or FAIL line. */
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static char *env[] = {"TERM=linux", NULL};

static volatile sig_atomic_t interrupted;

static void on_int(int sig) {
    (void)sig;
    interrupted = 1;
}

static pid_t spawn_self(const char *mode, bool own_group) {
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    if (own_group) {
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
        posix_spawnattr_setpgroup(&attr, 0);
    }
    char *argv[] = {"term-smoke", (char *)mode, NULL};
    pid_t pid = -1;
    int err = posix_spawn(&pid, "/system/binaries/term-smoke", NULL, &attr, argv, env);
    posix_spawnattr_destroy(&attr);
    if (err) {
        printf("spawn %s: %s\n", mode, strerror(err));
        return -1;
    }
    return pid;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "child")) {
        /* Writes in the middle of the parent's line, in its colors. */
        printf("child");
        fflush(stdout);
        bool fg = tcgetpgrp(0) == getpgrp() && tcgetsid(0) == getsid(0);
        printf(" %s\n", fg ? "TERM-CHILD-FG-OK" : "TERM-CHILD-FG-FAIL");
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "reader")) {
        char c;
        (void)read(0, &c, 1); /* stopped here, never returns */
        printf("TERM-BG-READ-RETURNED\n");
        return 0;
    }

    printf("\x1b[1mparent\x1b[0m+");
    fflush(stdout);
    pid_t pid = spawn_self("child", false);
    int status = 0;
    if (pid > 0)
        waitpid(pid, &status, 0);
    printf("parent again %s\n", WIFEXITED(status) && WEXITSTATUS(status) == 0 ? "TERM-SHARE-OK" : "TERM-SHARE-FAIL");

    pid = spawn_self("reader", true);
    if (pid > 0) {
        pid_t got = waitpid(pid, &status, WUNTRACED);
        bool stopped = got == pid && WIFSTOPPED(status) && WSTOPSIG(status) == SIGTTIN;
        printf("%s\n", stopped ? "TERM-BG-TTIN-OK" : "TERM-BG-TTIN-FAIL");
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }

    printf("%s\n", tcsetpgrp(0, getpgrp()) == 0 && tcgetpgrp(0) == getpgrp() ? "TERM-TCSETPGRP-OK"
                                                                              : "TERM-TCSETPGRP-FAIL");

    struct sigaction sa = {.sa_handler = on_int};
    sigaction(SIGINT, &sa, NULL);
    printf("spinning: press Ctrl+C\n");
    fflush(stdout);
    volatile unsigned long n = 0;
    while (!interrupted)
        n++;
    printf("TERM-CTRL-C-OK\n");
    fflush(stdout);
    sleep(20); /* the window closes with the program: time to look */
    return 0;
}
