/* play: a WAV file or a tone, through srv-audio; and what the sound comes
 * out of. */
#include "files.h"
#include "utils.h"

#include <math.h>
#include <nomad.h>
#include <nomad/pad.h>
#include <nomad/proto/fs.h>
#include <nomad/rate.h>
#include <nomad/sound.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SOUND_VA UINT64_C(0x670000000000)
#define RATE 48000u
#define PIECE 1024u /* frames */
/* The sound card's driver starts with the first sound. */
#define START_MS 15000u
/* A card that plays takes from the ring all the time. */
#define LOOK_MS 500u
#define STANDS_AFTER 6 /* looks */

/* Where the frames come from. */
struct source {
    /* A tone: the turn of the wave now and per frame, the frames left. */
    double turn, step;
    uint64_t left;
    /* Or a file. */
    struct nm_fs *fs;
    uint64_t file, at, end;
    unsigned channels;
    struct nm_rate *rate;
    int16_t raw[2 * PIECE]; /* read, and not converted yet */
    const int16_t *next;
    size_t waiting;
    uint64_t status;
};

static uint32_t le32(const unsigned char *b) {
    return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}
static unsigned le16(const unsigned char *b) { return (unsigned)b[0] | (unsigned)b[1] << 8; }

/* `n` bytes of the file, or fewer at its end. */
static size_t read_at(struct source *s, uint64_t at, void *to, size_t n) {
    size_t done = 0;
    while (done < n) {
        size_t len;
        s->status = nm_fs_read_page(s->fs, s->file, at + done, &len);
        if (s->status != NM_FS_OK || len == 0)
            break;
        if (len > n - done)
            len = n - done;
        memcpy((unsigned char *)to + done, s->fs->page, len);
        done += len;
    }
    return done;
}

/* Finds the sound in a WAV file. NULL, or what is wrong with it. */
static const char *wav_open(struct source *s) {
    unsigned char b[40];
    if (read_at(s, 0, b, 12) != 12 || memcmp(b, "RIFF", 4) != 0 || memcmp(b + 8, "WAVE", 4) != 0)
        return "not a WAV file";
    uint32_t rate = 0;
    for (uint64_t at = 12; read_at(s, at, b, 8) == 8;) {
        const uint32_t size = le32(b + 4);
        if (memcmp(b, "fmt ", 4) == 0) {
            const size_t got = read_at(s, at + 8, b, size < sizeof b ? size : sizeof b);
            const unsigned kind = got >= 16 ? le16(b) : 0;
            /* 0xFFFE: the kind stands further on. */
            if (kind != 1 && !(kind == 0xFFFE && got >= 26 && le16(b + 24) == 1))
                return "compressed sound";
            s->channels = le16(b + 2);
            rate = le32(b + 4);
            if (le16(b + 14) != 16 || s->channels < 1 || s->channels > 2)
                return "only 16 bits and one or two channels";
        } else if (memcmp(b, "data", 4) == 0) {
            if (!rate)
                return "no format before the sound";
            s->at = at + 8;
            s->end = s->at + size / (2 * s->channels) * (2 * s->channels);
            s->rate = nm_rate_new(rate, s->channels);
            return s->rate ? nullptr : "a rate out of range";
        }
        at += 8 + (uint64_t)size + (size & 1);
    }
    return "no sound in it";
}

/* Up to `max` frames of 48 kHz stereo; 0: that was all. */
static size_t produce(struct source *s, int16_t *out, size_t max) {
    if (!s->fs) {
        const double full_turn = 6.28318530717958647693;
        size_t n = s->left < max ? (size_t)s->left : max;
        for (size_t i = 0; i < n; i++) {
            out[2 * i] = out[2 * i + 1] = (int16_t)lrint(12000 * sin(full_turn * s->turn));
            s->turn += s->step;
            s->turn -= floor(s->turn);
        }
        s->left -= n;
        return n;
    }
    for (;;) {
        const size_t made = nm_rate_run(s->rate, &s->next, &s->waiting, s->at >= s->end, out, max);
        if (made || s->at >= s->end)
            return made;
        size_t want = sizeof s->raw / (2 * s->channels) * (2 * s->channels);
        if (want > s->end - s->at)
            want = (size_t)(s->end - s->at);
        const size_t got = read_at(s, s->at, s->raw, want) / (2 * s->channels) * (2 * s->channels);
        s->next = s->raw;
        s->waiting = got / (2 * s->channels);
        /* A file shorter than it says ends where it ends. */
        s->at = got ? s->at + got : s->end;
    }
}

static const char *refusal(int64_t status) {
    if (status == NM_AUDIO_E_NO_CARD)
        return "no sound card with an analog output";
    if (status == NM_AUDIO_E_RESOURCES)
        return "too many sounds at once";
    return nm_sound_granted() ? "the sound server does not answer" : "this system has no sound, or keeps it from this program";
}

static int open_sound(struct pad *out, struct nm_sound *sound, struct nm_waiter *waiter) {
    if (nm_waiter_init(waiter) != 0)
        return 1;
    const int64_t opened = nm_sound_open(sound, SOUND_VA, waiter, 1, nm_deadline_ms(START_MS));
    if (opened != 0)
        pad_text(out, PAD_ERROR, "play: %s", refusal(opened));
    return opened != 0;
}

static int show(struct pad *out) {
    struct nm_waiter waiter;
    struct nm_sound sound;
    if (open_sound(out, &sound, &waiter) != 0)
        return 1;
    uint64_t jacks, latency;
    const int failed = nm_sound_info(&sound, &jacks, &latency);
    if (!failed)
        pad_text(out, PAD_NORMAL, "Outputs:%s%s%s. %llu ms behind the program.",
                 jacks & NM_AUDIO_BACKEND_JACK_LINE_OUT ? " line out" : "",
                 jacks & NM_AUDIO_BACKEND_JACK_SPEAKER ? " speaker" : "",
                 jacks & NM_AUDIO_BACKEND_JACK_HEADPHONE ? " headphones" : "",
                 (unsigned long long)(latency * 1000 / RATE));
    nm_sound_close(&sound);
    return failed != 0;
}

static int run(struct pad *out, struct source *from, unsigned percent) {
    struct nm_waiter waiter;
    struct nm_sound sound;
    if (open_sound(out, &sound, &waiter) != 0)
        return 1;
    static int16_t piece[2 * PIECE];
    size_t have = 0, given = 0;
    uint64_t frames = 0, gaps = 0, before = 0;
    unsigned still = 0;
    bool ended = false;
    enum nm_sound_state state = NM_SOUND_ON;
    int failed = percent < 100 ? nm_sound_volume(&sound, NM_AUDIO_GAIN_ONE * percent / 100) : 0;
    for (bool playing = false; !failed && state == NM_SOUND_ON; state = nm_sound_look(&sound)) {
        while (!ended) {
            if (given == have) {
                given = 0;
                have = produce(from, piece, PIECE);
                if (!have) {
                    nm_sound_end(&sound);
                    ended = true;
                }
            }
            const size_t took = nm_sound_write(&sound, piece + 2 * given, have - given);
            given += took;
            if (given < have)
                break;
        }
        if (!playing)
            failed = nm_sound_play(&sound);
        playing = true;
        /* A word may be lost: look again after a while. */
        if (nm_waiter_wait(&waiter, nm_deadline_ms(LOOK_MS)) != NM_WAIT_TIMEOUT) {
            still = 0;
            continue;
        }
        failed = failed || nm_sound_position(&sound, &frames, &gaps) != 0;
        still = frames == before ? still + 1 : 0;
        before = frames;
        if (still == STANDS_AFTER) {
            pad_text(out, PAD_ERROR, "play: the card stands still after %llu frames", (unsigned long long)frames);
            nm_sound_close(&sound);
            return 1;
        }
    }
    if (!failed && state == NM_SOUND_OVER && nm_sound_position(&sound, &frames, &gaps) == 0 && gaps)
        pad_text(out, PAD_NORMAL, "play: the sound had to wait %llu times", (unsigned long long)gaps);
    nm_sound_close(&sound);
    if (failed || state == NM_SOUND_LOST) {
        pad_text(out, PAD_ERROR, "play: the sound card is gone");
        return 1;
    }
    return 0;
}

static int usage(struct pad *out) { return fs_usage(out, "play [-v PERCENT] FILE.wav | -t HERTZ [SECONDS], play -i"); }

static bool number(const char *text, double least, double most, double *value) {
    char *end;
    *value = strtod(text, &end);
    return *text && !*end && *value >= least && *value <= most;
}

int play(struct pad *out, int argc, char **argv) {
    if (argc == 1 && strcmp(argv[0], "-i") == 0)
        return show(out);
    double percent = 100;
    if (argc >= 2 && strcmp(argv[0], "-v") == 0) {
        if (!number(argv[1], 0, 100, &percent))
            return usage(out);
        argc -= 2;
        argv += 2;
    }
    static struct source from;
    if (argc >= 2 && argc <= 3 && strcmp(argv[0], "-t") == 0) {
        double hertz, seconds = 1;
        if (!number(argv[1], 20, 20000, &hertz) || (argc == 3 && !number(argv[2], 0.01, 86400, &seconds)))
            return usage(out);
        from.step = hertz / RATE;
        from.left = (uint64_t)(seconds * RATE);
        return run(out, &from, (unsigned)percent);
    }
    if (argc != 1 || argv[0][0] == '-')
        return usage(out);
    struct nm_fs fs;
    if (fs_connect(&fs, out, "play") != 0)
        return 1;
    from.fs = &fs;
    int code = 1;
    from.status = fs_open(&fs, argv[0], strlen(argv[0]), &from.file);
    if (from.status == NM_FS_OK) {
        const char *wrong = wav_open(&from);
        if (!wrong)
            code = run(out, &from, (unsigned)percent);
        else if (from.status == NM_FS_OK)
            pad_text(out, PAD_ERROR, "play: %s: %s", argv[0], wrong);
        nm_rate_free(from.rate);
        nm_fs_close(&fs, from.file);
    }
    nm_fs_disconnect(&fs);
    if (from.status != NM_FS_OK)
        return fs_report(out, "play", argv[0], from.status);
    return code;
}
