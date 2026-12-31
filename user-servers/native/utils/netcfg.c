#include "utils.h"

#include <errno.h>
#include <fcntl.h>
#include <nomad/pad.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool number(const char **text, unsigned max) {
    const char *p = *text;
    if (*p < '0' || *p > '9' || (*p == '0' && p[1] >= '0' && p[1] <= '9'))
        return false;
    unsigned n = 0;
    do {
        n = n * 10 + (unsigned)(*p++ - '0');
        if (n > max)
            return false;
    } while (*p >= '0' && *p <= '9');
    *text = p;
    return true;
}

static bool ipv4(const char *text, bool cidr) {
    if (*text == '0' || *text == '.')
        return false;
    for (int i = 0; i < 4; ++i) {
        if (!number(&text, i == 0 ? 223 : 255))
            return false;
        if (i < 3 && *text++ != '.')
            return false;
    }
    if (cidr && (*text++ != '/' || !number(&text, 32)))
        return false;
    return *text == 0;
}

static bool optional_ip(const char *text) {
    return !strcmp(text, "-") || ipv4(text, false);
}

static int profile(struct pad *out, const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) {
        pad_text(out, PAD_ERROR, "netcfg: %s: %s", path, strerror(errno));
        return 1;
    }
    int error = 0;
    size_t len = strlen(text);
    for (size_t at = 0; at < len;) {
        ssize_t n = write(fd, text + at, len - at);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            error = n < 0 ? errno : EIO;
            break;
        }
        at += (size_t)n;
    }
    if (close(fd) < 0 && !error)
        error = errno;
    if (error) {
        (void)unlink(path);
        pad_text(out, PAD_ERROR, "netcfg: cannot save %s: %s", path, strerror(error));
        return 1;
    }
    pad_text(out, PAD_STRONG, "Saved boot network profile %s", path);
    pad_text(out, PAD_NORMAL, "Use the profile with build.py --net-profile when building the next image.");
    return 0;
}

int netcfg(struct pad *out, int argc, char **argv) {
    if (!argc || (argc == 1 && !strcmp(argv[0], "show")))
        return netstat(out, 0, nullptr);
    if (!strcmp(argv[0], "dns"))
        return resolve(out, argc - 1, argv + 1);
    if (!strcmp(argv[0], "tcp"))
        return tcpcheck(out, argc - 1, argv + 1);
    if (!strcmp(argv[0], "set"))
        return netset(out, argc - 1, argv + 1);
    if (argc == 2 && !strcmp(argv[0], "dhcp"))
        return profile(out, argv[1], "dhcp\n");
    if (argc == 5 && !strcmp(argv[0], "static")) {
        if (!ipv4(argv[2], true) || !optional_ip(argv[3]) || !optional_ip(argv[4])) {
            pad_text(out, PAD_ERROR, "netcfg: give IPv4/PREFIX, then gateway and DNS (use - to omit either)");
            return 2;
        }
        char body[72];
        snprintf(body, sizeof body, "static %s %s %s\n", argv[2], argv[3], argv[4]);
        return profile(out, argv[1], body);
    }
    bool help = argc == 1 && !strcmp(argv[0], "--help");
    pad_text(out, help ? PAD_NORMAL : PAD_ERROR,
             "usage: netcfg [show | set auto [DNS...] | set IP/PREFIX [GATEWAY | -] [DNS...] |"
             " dns NAME | tcp HOST PORT | dhcp FILE | static FILE IP/PREFIX GATEWAY DNS]");
    return help ? 0 : 2;
}
