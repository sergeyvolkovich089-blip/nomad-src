/* A pipeline by hand from nsh: `pipe-smoke out 9000 | pipe-smoke pass |
 * pipe-smoke in 9000`. "out N" writes N numbered lines, "pass" copies its
 * input, "in N" wants exactly those N lines and then the end. */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    long want = argc > 2 ? atol(argv[2]) : 0;
    if (argc > 1 && !strcmp(argv[1], "out")) {
        for (long i = 0; i < want; i++)
            if (printf("line %ld\n", i) < 0)
                return 3;
        return fflush(stdout) == 0 ? 0 : 3;
    }
    if (argc > 1 && !strcmp(argv[1], "pass")) {
        char buf[700];
        ssize_t n;
        while ((n = read(0, buf, sizeof buf)) > 0)
            for (ssize_t at = 0; at < n;) {
                ssize_t put = write(1, buf + at, (size_t)(n - at));
                if (put <= 0)
                    return 4;
                at += put;
            }
        return n == 0 ? 0 : 4;
    }
    if (argc > 1 && !strcmp(argv[1], "in")) {
        char line[64], expect[64];
        long i = 0;
        while (fgets(line, sizeof line, stdin)) {
            snprintf(expect, sizeof expect, "line %ld\n", i);
            if (strcmp(line, expect) != 0)
                break;
            i++;
        }
        bool ok = i == want && feof(stdin);
        printf("%s: %ld lines\n", ok ? "PIPE-SMOKE-OK" : "PIPE-SMOKE-FAIL", i);
        return ok ? 0 : 5;
    }
    fputs("usage: pipe-smoke out N | pipe-smoke pass | pipe-smoke in N\n", stderr);
    return 2;
}
