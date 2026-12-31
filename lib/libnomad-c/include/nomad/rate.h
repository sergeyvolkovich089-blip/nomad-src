/* nomad/rate.h: sound of any rate as 48 kHz stereo, what srv-audio plays.
 *
 * A windowed sinc: 32 crossings to each side, more when the rate goes
 * down. What the lower rate cannot carry is filtered out. Works in small
 * pieces; the delay is made up for at both ends, so the result begins with
 * the first frame and has count * 48000 / rate frames. */
#ifndef NOMAD_RATE_H
#define NOMAD_RATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct nm_rate;

/* `rate`: 4000 to 384000. NULL: another one, or no memory. */
struct nm_rate *nm_rate_new(uint32_t rate, unsigned channels /* 1 or 2 */);
void nm_rate_free(struct nm_rate *r);

/* Takes frames of the source from *in (count in *left, both moved on) and
 * makes up to `max` frames; returns how many. After the last frame of the
 * source call it with `end` until it returns 0. */
size_t nm_rate_run(struct nm_rate *r, const int16_t **in, size_t *left, int end, int16_t *out, size_t max);

#ifdef __cplusplus
}
#endif

#endif
