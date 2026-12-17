#ifndef _NOMAD_POSIX_SYS_UIO_H
#define _NOMAD_POSIX_SYS_UIO_H
/* Scatter/gather IO (musl's layout). writev gathers into one write, so
 * a pipe or socket pair sees it whole up to PIPE_BUF. */
#include <sys/types.h>

struct iovec {
    void *iov_base;
    size_t iov_len;
};

#define UIO_MAXIOV 1024
#define IOV_MAX 1024

ssize_t readv(int fd, const struct iovec *iov, int count);
ssize_t writev(int fd, const struct iovec *iov, int count);
#endif
