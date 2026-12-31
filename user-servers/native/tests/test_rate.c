/* rate.c: tones of many rates come out as tones of 48 kHz. */
#include <nomad/rate.h>

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

static unsigned checks, failed;
#define CHECK(x, ...)                                                                                    \
    do {                                                                                                 \
        checks++;                                                                                        \
        if (!(x)) {                                                                                      \
            failed++;                                                                                    \
            printf("%s:%d: %s: ", __FILE__, __LINE__, #x);                                              \
            printf(__VA_ARGS__);                                                                         \
            putchar('\n');                                                                               \
        }                                                                                                \
    } while (0)

static const double pi = 3.14159265358979323846;

/* A second of a tone through the converter in pieces of `piece` frames. */
static size_t convert(uint32_t rate, unsigned channels, double hertz, size_t piece, int16_t *out, size_t max) {
    struct nm_rate *r = nm_rate_new(rate, channels);
    if (!r)
        return 0;
    int16_t *in = malloc((size_t)rate * channels * sizeof *in);
    for (size_t i = 0; i < rate; i++)
        for (unsigned c = 0; c < channels; c++)
            in[i * channels + c] = (int16_t)lrint((c ? -1 : 1) * 16000 * sin(2 * pi * hertz * (double)i / rate));
    size_t made = 0;
    for (size_t at = 0; at < rate;) {
        size_t left = piece < rate - at ? piece : rate - at;
        const int16_t *from = in + at * channels;
        at += left;
        do
            made += nm_rate_run(r, &from, &left, 0, out + 2 * made, max - made < 100 ? max - made : 100);
        while (left && made < max);
    }
    const int16_t *none = nullptr;
    size_t left = 0, n;
    while ((n = nm_rate_run(r, &none, &left, 1, out + 2 * made, max - made < 100 ? max - made : 100)) != 0)
        made += n;
    free(in);
    nm_rate_free(r);
    return made;
}

/* How far the middle of `out` is from the tone, in decibels below it. */
static double noise(const int16_t *out, size_t frames, unsigned channel, double hertz) {
    double wrong = 0, right = 0;
    for (size_t i = 1000; i + 1000 < frames; i++) {
        const double want = (channel ? -1 : 1) * 16000 * sin(2 * pi * hertz * (double)i / 48000);
        const double off = out[2 * i + channel] - want;
        wrong += off * off;
        right += want * want;
    }
    return 10 * log10(right / (wrong + 1e-9));
}

int main(void) {
    enum { MAX = 60000 };
    int16_t *out = malloc(2 * MAX * sizeof *out);
    static const uint32_t rates[] = {8000, 11025, 16000, 22050, 32000, 44056, 44100, 48000, 88200, 96000, 192000};
    for (size_t i = 0; i < sizeof rates / sizeof *rates; i++)
        for (unsigned channels = 1; channels <= 2; channels++) {
            const size_t made = convert(rates[i], channels, 1000, channels == 1 ? 7 : 5000, out, MAX);
            CHECK(made >= 47999 && made <= 48001, "%u Hz: %zu frames", rates[i], made);
            for (unsigned c = 0; c < 2; c++) {
                const double clean = noise(out, made, channels == 1 ? 0 : c, 1000);
                CHECK(clean > (rates[i] == 44056 ? 60 : 80), "%u Hz, %u channels: %.1f dB", rates[i], channels, clean);
            }
        }
    /* A high tone the source still carries. */
    size_t made = convert(44100, 2, 18000, 4096, out, MAX);
    CHECK(noise(out, made, 0, 18000) > 70, "18 kHz: %.1f dB", noise(out, made, 0, 18000));
    /* One that 48 kHz cannot carry must not come back as another. */
    made = convert(96000, 1, 30000, 4096, out, MAX);
    int loudest = 0;
    for (size_t i = 1000; i + 1000 < made; i++)
        loudest = abs(out[2 * i]) > loudest ? abs(out[2 * i]) : loudest;
    CHECK(loudest <= 2, "30 kHz comes out at %d", loudest);
    CHECK(!nm_rate_new(3999, 1) && !nm_rate_new(384001, 1) && !nm_rate_new(44100, 3), "refusals");
    free(out);
    printf("rate: %u checks, %u failed\n", checks, failed);
    return failed != 0;
}
