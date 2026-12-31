/* The two functions of <strings.h> that the bundled C libraries call: the
 * Nomad SDK's libc is ISO C. */
#ifndef GIRAFFA_NOMAD_STRINGS_H
#define GIRAFFA_NOMAD_STRINGS_H

#include <ctype.h>
#include <stddef.h>

static inline int strncasecmp(const char *a, const char *b, size_t n) {
    for (; n != 0; a++, b++, n--) {
        int d = tolower((unsigned char)*a) - tolower((unsigned char)*b);
        if (d != 0 || *a == '\0')
            return d;
    }
    return 0;
}

static inline int strcasecmp(const char *a, const char *b) {
    return strncasecmp(a, b, (size_t)-1);
}

#endif
