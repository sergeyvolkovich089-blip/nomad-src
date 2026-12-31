#ifndef _NOMAD_POSIX_ARPA_INET_H
#define _NOMAD_POSIX_ARPA_INET_H
#include <netinet/in.h>
in_addr_t inet_addr(const char *text);
int inet_aton(const char *text, struct in_addr *out);
char *inet_ntoa(struct in_addr addr);
#endif
