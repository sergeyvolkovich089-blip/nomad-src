/* liblogon: the wall clock a login screen shows. */
#ifndef LIBLOGON_CLOCK_H
#define LIBLOGON_CLOCK_H

#include <stdint.h>

struct lw_clock {
    int year, mon, day; /* mon 1..12 */
    int hour, min;
};

/* The time `seconds` after 1970 (UTC: there is no time zone yet). */
void lw_clock_at(struct lw_clock *c, int64_t seconds);

#endif /* LIBLOGON_CLOCK_H */
