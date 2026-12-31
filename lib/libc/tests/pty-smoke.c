/* pty-smoke: pseudo-terminals (libposix's pty.rs), run by posix-smoke.
 *
 * The parent opens a PTY and plays the terminal emulator through the
 * master; a child started in a session of its own on the slave is the
 * program. Checked: a cooked line and its echo, the slave as the child's
 * controlling terminal, ^C written to the master reaching a child that
 * computes, TIOCSWINSZ's SIGWINCH, a background read stopped by SIGTTIN,
 * the master's close giving the child SIGHUP and the end of its input.
 * Prints PTY-SMOKE-OK, exits 0. */
#include <errno.h>
#include <fcntl.h>
#include <pty.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define SELF "/system/bin/pty-smoke"

static char *env[] = {"TERM=linux", NULL};
static volatile sig_atomic_t got_int, got_winch, got_hup;

static void on_int(int s) { (void)s; got_int = 1; }
static void on_winch(int s) { (void)s; got_winch = 1; }
static void on_hup(int s) { (void)s; got_hup = 1; }

static void nap(void) {
    struct timespec t = {0, 5 * 1000 * 1000};
    nanosleep(&t, NULL);
}

static void say(const char *s) {
    (void)write(1, s, strlen(s));
}

/* The program on the slave. */
static int child(void) {
    bool fg = isatty(0) && tcgetpgrp(0) == getpgrp() && tcgetsid(0) == getsid(0) && getsid(0) == getpid();
    say(fg ? "child: fg ok\n" : "child: fg FAIL\n");
    char line[64];
    ssize_t n = read(0, line, sizeof line - 1);
    if (n <= 0)
        return 2;
    line[n] = 0;
    char out[96];
    snprintf(out, sizeof out, "got:%s", line);
    say(out);

    struct sigaction sa = {.sa_handler = on_int};
    sigaction(SIGINT, &sa, NULL);
    say("spin\n");
    volatile unsigned long k = 0;
    while (!got_int)
        k++;
    say("int\n");

    sa.sa_handler = on_winch;
    sigaction(SIGWINCH, &sa, NULL);
    say("wait-winch\n");
    while (!got_winch)
        nap();
    struct winsize ws;
    ioctl(0, TIOCGWINSZ, &ws);
    snprintf(out, sizeof out, "winch %ux%u\n", ws.ws_row, ws.ws_col);
    say(out);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&attr, 0);
    char *argv[] = {"pty-smoke", "reader", NULL};
    pid_t r = -1;
    int status = 0;
    if (posix_spawn(&r, SELF, NULL, &attr, argv, env) == 0) {
        bool stopped = waitpid(r, &status, WUNTRACED) == r && WIFSTOPPED(status) && WSTOPSIG(status) == SIGTTIN;
        say(stopped ? "ttin ok\n" : "ttin FAIL\n");
        kill(r, SIGKILL);
        waitpid(r, &status, 0);
    } else {
        say("ttin FAIL (spawn)\n");
    }

    sa.sa_handler = on_hup;
    sigaction(SIGHUP, &sa, NULL);
    say("wait-hup\n");
    for (;;) {
        n = read(0, line, sizeof line);
        if (n == 0)
            break;
        if (n < 0 && errno != EINTR)
            return 4;
    }
    return got_hup ? 0 : 3;
}

/* The master's side: what the slave wrote so far. */
static char seen[8192];
static size_t seen_len, seen_at;

static bool expect(int m, const char *what, int secs) {
    for (int i = 0; i < secs * 200; i++) {
        char buf[256];
        ssize_t n = read(m, buf, sizeof buf);
        if (n > 0 && seen_len + (size_t)n < sizeof seen - 1) {
            memcpy(seen + seen_len, buf, (size_t)n);
            seen_len += (size_t)n;
            seen[seen_len] = 0;
        }
        char *hit = strstr(seen + seen_at, what);
        if (hit) {
            seen_at = (size_t)(hit - seen) + strlen(what);
            return true;
        }
        if (n <= 0)
            nap();
    }
    printf("pty-smoke: no \"%s\" in \"%s\"\n", what, seen + seen_at);
    return false;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "child"))
        return child();
    if (argc > 1 && !strcmp(argv[1], "reader")) {
        char c;
        (void)read(0, &c, 1);
        return 9;
    }

    int m, s;
    char name[32];
    if (openpty(&m, &s, name, NULL, NULL) != 0 || strncmp(name, "/dev/pts/", 9) != 0) {
        printf("pty-smoke: openpty e=%d\n", errno);
        puts("PTY-SMOKE-FAIL");
        return 1;
    }
    int failures = 0;

    /* In one process: a cooked line, and its echo once read. */
    char buf[64];
    (void)write(m, "abc\n", 4);
    ssize_t n = read(s, buf, sizeof buf);
    if (n != 4 || memcmp(buf, "abc\n", 4) != 0)
        failures++, printf("pty-smoke: slave read %d\n", (int)n);
    n = read(m, buf, sizeof buf);
    if (n != 5 || memcmp(buf, "abc\r\n", 5) != 0)
        failures++, printf("pty-smoke: echo %d\n", (int)n);
    (void)write(s, "out\n", 4);
    n = read(m, buf, sizeof buf);
    if (n != 5 || memcmp(buf, "out\r\n", 5) != 0)
        failures++, printf("pty-smoke: output %d\n", (int)n);
    if (!failures)
        puts("pty-smoke: line ok");

    /* The program in a session of its own on the slave. */
    fcntl(m, F_SETFD, FD_CLOEXEC);
    fcntl(m, F_SETFL, fcntl(m, F_GETFL) | O_NONBLOCK);
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, s, 0);
    posix_spawn_file_actions_adddup2(&fa, s, 1);
    posix_spawn_file_actions_adddup2(&fa, s, 2);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
    char *cargv[] = {"pty-smoke", "child", NULL};
    pid_t pid = -1;
    int err = posix_spawn(&pid, SELF, &fa, &attr, cargv, env);
    close(s);
    if (err) {
        printf("pty-smoke: spawn %d\n", err);
        puts("PTY-SMOKE-FAIL");
        return 1;
    }
    struct winsize ws = {.ws_row = 30, .ws_col = 100};
    bool ok = expect(m, "child: fg ok\r\n", 20);
    ok = ok && write(m, "hello\n", 6) == 6 && expect(m, "got:hello\r\n", 20);
    ok = ok && expect(m, "spin\r\n", 20) && write(m, "\x03", 1) == 1 && expect(m, "int\r\n", 20);
    ok = ok && expect(m, "wait-winch\r\n", 20) && ioctl(m, TIOCSWINSZ, &ws) == 0 && expect(m, "winch 30x100\r\n", 20);
    ok = ok && expect(m, "ttin ok\r\n", 20) && expect(m, "wait-hup\r\n", 20);
    if (ok)
        puts("pty-smoke: session ok");
    else
        failures++;
    close(m);
    int status = 0;
    for (int i = 0; i < 20 * 200; i++) {
        if (waitpid(pid, &status, WNOHANG) == pid)
            break;
        if (i == 20 * 200 - 1) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
        }
        nap();
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("pty-smoke: child status %#x\n", status);
        failures++;
    } else {
        puts("pty-smoke: hangup ok");
    }
    puts(failures ? "PTY-SMOKE-FAIL" : "PTY-SMOKE-OK");
    return failures ? 1 : 0;
}
