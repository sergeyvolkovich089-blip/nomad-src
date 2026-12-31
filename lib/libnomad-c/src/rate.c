/* The windowed sinc of nomad/rate.h, as a table of phases. */
#include <nomad/rate.h>

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define OUT 48000u
#define CROSSINGS 32u
#define PHASES_MAX 1024u
#define BLOCK 1024u /* frames of the source kept beyond the filter's length */

struct nm_rate {
    uint32_t in, out;   /* the rates without their common divisor */
    uint32_t part;      /* where the next frame lies after `at`, in 1/out */
    unsigned channels, taps, phases;
    size_t at, held;    /* frames in `past`: the filter's start, and the end */
    size_t due;         /* silent frames still to go in behind the last one */
    float *table;       /* phases + 1 rows of `taps` */
    float *past;        /* always two channels */
};

static uint32_t divisor(uint32_t a, uint32_t b) {
    while (b) {
        const uint32_t rest = a % b;
        a = b;
        b = rest;
    }
    return a;
}

static double sinc(double x) {
    const double pi = 3.14159265358979323846;
    return fabs(x) < 1e-9 ? 1.0 : sin(pi * x) / (pi * x);
}

/* The Bessel function I0. */
static double bessel(double x) {
    double sum = 1.0, term = 1.0;
    for (unsigned k = 1; term > 1e-12 * sum; k++) {
        term *= x / (2.0 * k) * (x / (2.0 * k));
        sum += term;
    }
    return sum;
}

/* Kaiser's over -1..1: the side lobes are about 90 dB down. */
static double window(double x) {
    const double beta = 9.0;
    return fabs(x) >= 1.0 ? 0.0 : bessel(beta * sqrt(1.0 - x * x)) / bessel(beta);
}

struct nm_rate *nm_rate_new(uint32_t rate, unsigned channels) {
    if (rate < 4000 || rate > 384000 || channels < 1 || channels > 2)
        return nullptr;
    struct nm_rate *r = calloc(1, sizeof *r);
    if (!r)
        return nullptr;
    const uint32_t common = divisor(rate, OUT);
    r->in = rate / common;
    r->out = OUT / common;
    r->channels = channels;
    r->phases = r->out < PHASES_MAX ? r->out : PHASES_MAX;
    /* The pass band ends a little below half of the lower rate, so that the
     * filter's slope lies under it. */
    const double cut = (rate > OUT ? (double)OUT / rate : 1.0) * (rate == OUT ? 1.0 : 0.92);
    const unsigned half = (unsigned)ceil(CROSSINGS / cut);
    r->taps = 2 * half;
    r->table = malloc(((size_t)r->phases + 1) * r->taps * sizeof *r->table);
    r->past = calloc((size_t)r->taps + BLOCK, 2 * sizeof *r->past);
    if (!r->table || !r->past) {
        nm_rate_free(r);
        return nullptr;
    }
    for (unsigned p = 0; p <= r->phases; p++) {
        float *row = r->table + (size_t)p * r->taps;
        double sum = 0;
        for (unsigned t = 0; t < r->taps; t++) {
            const double x = (double)t - (half - 1) - (double)p / r->phases;
            const double value = sinc(x * cut) * window(x / half);
            row[t] = (float)value;
            sum += value;
        }
        for (unsigned t = 0; t < r->taps; t++) /* silence stays level */
            row[t] = (float)(row[t] / sum);
    }
    /* The first frame lies under the middle of the filter. */
    r->held = half - 1;
    r->due = half;
    return r;
}

void nm_rate_free(struct nm_rate *r) {
    if (!r)
        return;
    free(r->table);
    free(r->past);
    free(r);
}

static int16_t whole(float x) {
    return x >= 32767.0f ? INT16_MAX : x <= -32768.0f ? INT16_MIN : (int16_t)lrintf(x);
}

size_t nm_rate_run(struct nm_rate *r, const int16_t **in, size_t *left, int end, int16_t *out, size_t max) {
    size_t made = 0;
    for (;;) {
        while (made < max && r->at + r->taps <= r->held) {
            const unsigned phase = (unsigned)(((uint64_t)r->part * r->phases + r->out / 2) / r->out);
            const float *row = r->table + (size_t)phase * r->taps;
            const float *from = r->past + 2 * r->at;
            float sum[2] = {0, 0};
            for (unsigned t = 0; t < r->taps; t++) {
                sum[0] += row[t] * from[2 * t];
                sum[1] += row[t] * from[2 * t + 1];
            }
            out[2 * made] = whole(sum[0]);
            out[2 * made + 1] = whole(sum[1]);
            made++;
            r->part += r->in;
            r->at += r->part / r->out;
            r->part %= r->out;
        }
        if (made == max)
            return made;
        /* What the filter has passed goes; `at` may lie beyond the end when
         * the rate goes down steeply. */
        const size_t passed = r->at < r->held ? r->at : r->held;
        memmove(r->past, r->past + 2 * passed, 2 * (r->held - passed) * sizeof *r->past);
        r->held -= passed;
        r->at -= passed;
        const size_t space = r->taps + BLOCK - r->held;
        size_t n = *left ? *left : end ? r->due : 0;
        if (n > space)
            n = space;
        if (n == 0)
            return made;
        float *to = r->past + 2 * r->held;
        if (*left) {
            for (size_t i = 0; i < n; i++) {
                to[2 * i] = (*in)[i * r->channels];
                to[2 * i + 1] = (*in)[i * r->channels + r->channels - 1];
            }
            *in += n * r->channels;
            *left -= n;
        } else {
            memset(to, 0, 2 * n * sizeof *to);
            r->due -= n;
        }
        r->held += n;
    }
}
