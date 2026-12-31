/* The network half of the POSIX names: BSD sockets and select/poll over
 * libposix's posix_* exports, host names over the network service's
 * resolver. IPv4 only. */
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/uio.h>

int posix_errno(void);
int posix_socket(int domain, int type, int protocol);
int posix_socketpair(int domain, int type, int protocol, int fds[2]);
long posix_send(int fd, const void *buf, size_t n, int flags);
long posix_recv(int fd, void *buf, size_t n, int flags);
int posix_connect(int fd, const void *addr, size_t len);
int posix_bind(int fd, const void *addr, size_t len);
int posix_listen(int fd, int backlog);
int posix_accept(int fd, void *addr, size_t len);
long posix_read(int fd, void *buf, size_t n);
long posix_write(int fd, const void *buf, size_t n);
int posix_poll(struct pollfd *fds, size_t n, int timeout);
int posix_resolve4(const char *name, unsigned char out[4]);
long posix_sendto(int fd, const void *buf, size_t n, int flags, const void *addr, size_t alen);
long posix_recvfrom(int fd, void *buf, size_t n, int flags, void *addr, size_t alen);
int posix_shutdown(int fd, int how);
int posix_getsockopt(int fd, int level, int name, void *value, unsigned *len);
int posix_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res);
void posix_freeaddrinfo(struct addrinfo *ai);

#define CHECK(expr)                                                                                                    \
    do {                                                                                                               \
        long r_ = (long)(expr);                                                                                        \
        if (r_ < 0)                                                                                                    \
            errno = posix_errno();                                                                                     \
        return r_;                                                                                                     \
    } while (0)
static int no(int e) {
    errno = e;
    return -1;
}

int socket(int domain, int type, int protocol) { CHECK(posix_socket(domain, type, protocol)); }
int socketpair(int domain, int type, int protocol, int fds[2]) {
    CHECK(posix_socketpair(domain, type, protocol, fds));
}
int connect(int fd, const struct sockaddr *addr, socklen_t len) { CHECK(posix_connect(fd, addr, len)); }
int bind(int fd, const struct sockaddr *addr, socklen_t len) { CHECK(posix_bind(fd, addr, len)); }
int listen(int fd, int backlog) { CHECK(posix_listen(fd, backlog)); }
int accept(int fd, struct sockaddr *addr, socklen_t *len) {
    struct sockaddr_in peer;
    int got = posix_accept(fd, &peer, sizeof peer);
    if (got < 0)
        return no(posix_errno());
    if (addr && len) {
        memcpy(addr, &peer, *len < sizeof peer ? *len : sizeof peer);
        *len = sizeof peer;
    }
    return got;
}
ssize_t send(int fd, const void *buf, size_t n, int flags) { CHECK(posix_send(fd, buf, n, flags)); }
ssize_t recv(int fd, void *buf, size_t n, int flags) { CHECK(posix_recv(fd, buf, n, flags)); }

/* The iovec gathered into one buffer: one write, whole up to PIPE_BUF. */
static ssize_t gather_send(int fd, const struct iovec *iov, int count, int flags) {
    if (count < 0 || count > IOV_MAX)
        return no(EINVAL);
    size_t total = 0;
    for (int i = 0; i < count; i++) {
        if (iov[i].iov_len > (size_t)-1 / 2 - total)
            return no(EINVAL);
        total += iov[i].iov_len;
    }
    if (count == 1)
        return send(fd, iov[0].iov_base, iov[0].iov_len, flags);
    unsigned char *buf = malloc(total ? total : 1);
    if (!buf)
        return no(ENOMEM);
    size_t at = 0;
    for (int i = 0; i < count; i++) {
        memcpy(buf + at, iov[i].iov_base, iov[i].iov_len);
        at += iov[i].iov_len;
    }
    ssize_t r = send(fd, buf, total, flags);
    int e = errno;
    free(buf);
    errno = e;
    return r;
}

/* One read into the first buffers in turn (stops at a short read). */
static ssize_t scatter_recv(int fd, const struct iovec *iov, int count, int flags) {
    if (count < 0 || count > IOV_MAX)
        return no(EINVAL);
    ssize_t got = 0;
    for (int i = 0; i < count; i++) {
        if (iov[i].iov_len == 0)
            continue;
        ssize_t r = recv(fd, iov[i].iov_base, iov[i].iov_len, got ? (flags | MSG_DONTWAIT) & ~MSG_WAITALL : flags);
        if (r < 0)
            return got ? got : -1;
        got += r;
        if ((size_t)r < iov[i].iov_len)
            break;
    }
    return got;
}

ssize_t writev(int fd, const struct iovec *iov, int count) {
    /* A plain write path for files: send() on a regular file is write(). */
    return gather_send(fd, iov, count, 0);
}
ssize_t readv(int fd, const struct iovec *iov, int count) { return scatter_recv(fd, iov, count, 0); }

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
    if (!msg)
        return no(EFAULT);
    if (msg->msg_controllen)
        return no(EOPNOTSUPP);
    if (msg->msg_name && msg->msg_namelen) {
        if (msg->msg_iovlen != 1)
            return no(EOPNOTSUPP);
        return sendto(fd, msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len, flags, msg->msg_name,
                      msg->msg_namelen);
    }
    return gather_send(fd, msg->msg_iov, msg->msg_iovlen, flags);
}
ssize_t recvmsg(int fd, struct msghdr *msg, int flags) {
    if (!msg)
        return no(EFAULT);
    msg->msg_flags = 0;
    msg->msg_controllen = 0;
    msg->msg_namelen = 0;
    return scatter_recv(fd, msg->msg_iov, msg->msg_iovlen, flags);
}
ssize_t sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr, socklen_t len) {
    if (flags)
        return no(EOPNOTSUPP);
    CHECK(posix_sendto(fd, buf, n, flags, addr, len));
}
ssize_t recvfrom(int fd, void *buf, size_t n, int flags, struct sockaddr *addr, socklen_t *len) {
    if (flags)
        return no(EOPNOTSUPP);
    struct sockaddr_in peer;
    long got = posix_recvfrom(fd, buf, n, flags, addr ? &peer : nullptr, sizeof peer);
    if (got < 0)
        return no(posix_errno());
    if (addr && len) {
        memcpy(addr, &peer, *len < sizeof peer ? *len : sizeof peer);
        *len = sizeof peer;
    }
    return got;
}
/* SO_ERROR takes and clears the pending socket error (B.2); the rest
 * of the option row refuses EOPNOTSUPP. */
int getsockopt(int fd, int level, int name, void *value, socklen_t *len) {
    CHECK(posix_getsockopt(fd, level, name, value, len));
}
/* The stack has no options to set: accepted, without effect. */
int setsockopt(int fd, int level, int name, const void *value, socklen_t len) {
    (void)fd, (void)level, (void)name, (void)value, (void)len;
    return 0;
}
int getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd, (void)addr, (void)len;
    return no(EOPNOTSUPP);
}
int getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd, (void)addr, (void)len;
    return no(EOPNOTSUPP);
}
/* The local half-close (B.2): SHUT_RD reads EOF, SHUT_WR sends EPIPE;
 * the wire has no FIN word yet, close() ends both directions. */
int shutdown(int fd, int how) { CHECK(posix_shutdown(fd, how)); }

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    return posix_getaddrinfo(node, service, hints, res);
}
void freeaddrinfo(struct addrinfo *ai) { posix_freeaddrinfo(ai); }
const char *gai_strerror(int errcode) {
    switch (errcode) {
    case 0: return "Success";
    case EAI_BADFLAGS: return "Invalid flags";
    case EAI_NONAME: return "Name does not resolve";
    case EAI_AGAIN: return "Temporary failure in name resolution";
    case EAI_FAIL: return "Non-recoverable failure in name resolution";
    case EAI_FAMILY: return "Address family not supported";
    case EAI_SOCKTYPE: return "Socket type not supported";
    case EAI_SERVICE: return "Service not supported";
    case EAI_MEMORY: return "Out of memory";
    case EAI_SYSTEM: return "System error";
    case EAI_OVERFLOW: return "Buffer overflow";
    default: return "Unknown error";
    }
}

uint16_t htons(uint16_t v) { return __builtin_bswap16(v); }
uint16_t ntohs(uint16_t v) { return __builtin_bswap16(v); }
uint32_t htonl(uint32_t v) { return __builtin_bswap32(v); }
uint32_t ntohl(uint32_t v) { return __builtin_bswap32(v); }

int inet_aton(const char *text, struct in_addr *out) {
    unsigned char bytes[4];
    for (int i = 0; i < 4; i++) {
        unsigned v = 0;
        int digits = 0;
        while (*text >= '0' && *text <= '9' && digits < 3) {
            v = v * 10 + (unsigned)(*text++ - '0');
            digits++;
        }
        if (!digits || v > 255 || *text != (i < 3 ? '.' : '\0'))
            return 0;
        text++;
        bytes[i] = (unsigned char)v;
    }
    memcpy(&out->s_addr, bytes, 4);
    return 1;
}
in_addr_t inet_addr(const char *text) {
    struct in_addr a;
    return inet_aton(text, &a) ? a.s_addr : INADDR_NONE;
}
char *inet_ntoa(struct in_addr addr) {
    static char text[16];
    unsigned char b[4];
    memcpy(b, &addr.s_addr, 4);
    snprintf(text, sizeof text, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    return text;
}

int h_errno;
struct hostent *gethostbyname(const char *name) {
    static char kept[256];
    static struct in_addr addr;
    static char *none[1], *list[2];
    static struct hostent host;
    if (strlen(name) >= sizeof kept) {
        h_errno = HOST_NOT_FOUND;
        return nullptr;
    }
    if (!inet_aton(name, &addr) && posix_resolve4(name, (unsigned char *)&addr.s_addr) < 0) {
        errno = posix_errno();
        h_errno = errno == ENOENT ? HOST_NOT_FOUND : TRY_AGAIN;
        return nullptr;
    }
    strcpy(kept, name);
    list[0] = (char *)&addr;
    host = (struct hostent){kept, none, AF_INET, 4, list};
    return &host;
}
/* No services table: programs fall back to their known ports. */
struct servent *getservbyname(const char *name, const char *proto) {
    (void)name, (void)proto;
    return nullptr;
}

int poll(struct pollfd *fds, nfds_t n, int timeout) { CHECK(posix_poll(fds, n, timeout)); }

int select(int n, fd_set *r, fd_set *w, fd_set *e, struct timeval *timeout) {
    struct pollfd fds[FD_SETSIZE];
    if (n < 0 || n > FD_SETSIZE)
        return no(EINVAL);
    nfds_t count = 0;
    for (int fd = 0; fd < n; fd++) {
        short events = (short)((r && FD_ISSET(fd, r) ? POLLIN : 0) | (w && FD_ISSET(fd, w) ? POLLOUT : 0));
        if (events || (e && FD_ISSET(fd, e)))
            fds[count++] = (struct pollfd){fd, events, 0};
    }
    int ms = -1;
    if (timeout) {
        long long want = (long long)timeout->tv_sec * 1000 + (timeout->tv_usec + 999) / 1000;
        ms = want > 0x7fffffff ? 0x7fffffff : (int)want;
    }
    if (posix_poll(fds, count, ms) < 0)
        return no(posix_errno());
    int ready = 0;
    for (nfds_t i = 0; i < count; i++) {
        int fd = fds[i].fd;
        short got = fds[i].revents;
        if (got & POLLNVAL)
            return no(EBADF);
        /* A dead descriptor is ready both ways: the next call says why. */
        bool in = (fds[i].events & POLLIN) && (got & (POLLIN | POLLHUP | POLLERR));
        bool out = (fds[i].events & POLLOUT) && (got & (POLLOUT | POLLHUP | POLLERR));
        if (r && !in)
            FD_CLR(fd, r);
        if (w && !out)
            FD_CLR(fd, w);
        if (e)
            FD_CLR(fd, e);
        ready += in + out;
    }
    return ready;
}
