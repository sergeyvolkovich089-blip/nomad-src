#ifndef _NOMAD_POSIX_ERRNO_H
#define _NOMAD_POSIX_ERRNO_H
/* The libc's codes, then the socket ones (lib/libposix/src/errno.rs's
 * numbers). */
#include_next <errno.h>
#define EWOULDBLOCK EAGAIN
#define EOPNOTSUPP 95
#define ENOTSOCK 88
#define EMSGSIZE 90
#define EPROTONOSUPPORT 93
#define EAFNOSUPPORT 97
#define ENETUNREACH 101
#define ECONNRESET 104
#define EISCONN 106
#define ENOTCONN 107
#define ETIMEDOUT 110
#define ECONNREFUSED 111
#define EADDRINUSE 112 /* libposix's own number */
#define EHOSTUNREACH 113
#define EALREADY 114
#define EINPROGRESS 115
#ifndef EDEADLK
#define EDEADLK 35
#endif
#ifndef ENOLCK
#define ENOLCK 37
#endif
#endif
