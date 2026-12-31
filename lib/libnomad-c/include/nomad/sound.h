/* nomad/sound.h: playing sound through srv-audio (include/proto/audio.nidl).
 *
 * 48 kHz, two channels, 16-bit samples; nomad/rate.h converts what has
 * another rate. A program writes frames until there is no more room, and
 * sleeps in its waiter until the bit says to look again:
 *
 *     nm_sound_open(&s, va, &waiter, BIT, nm_deadline_ms(12000));
 *     nm_sound_play(&s);
 *     while (more) {
 *         more = write(&s, ...);   // nm_sound_write until it takes less
 *         nm_waiter_wait(&waiter, ...);
 *         nm_sound_look(&s);
 *     }
 *     nm_sound_end(&s);            // look until it says NM_SOUND_OVER
 *     nm_sound_close(&s);
 *
 * One thread's at a time. */
#ifndef NOMAD_SOUND_H
#define NOMAD_SOUND_H

#include <nomad/nm.h>
#include <nomad/proto/audio.h>
#include <nomad/proto/audio_backend.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The address span a stream takes. */
#define NM_SOUND_SPAN (UINT64_C(128) * 1024)

struct nm_sound {
    struct nm_session session;
    uint64_t frame, lane; /* the ring's frame and the events' channel (owned) */
    uint64_t va, capacity;
    uint64_t stream;
    int over;
};

enum nm_sound_state {
    NM_SOUND_ON,   /* write, if there is room */
    NM_SOUND_OVER, /* the last frame before nm_sound_end has been played */
    NM_SOUND_LOST, /* no server or no card any more: close it, and open another */
};

/* The service "audio" of this program's manifest. */
int nm_sound_granted(void);

/* A new stream, paused. `va`: NM_SOUND_SPAN free bytes. The first program
 * waits while the card's driver starts. 0; NM_AUDIO_E_*; or -1 without the
 * service, the server or memory. */
int64_t nm_sound_open(struct nm_sound *s, uint64_t va, struct nm_waiter *w, uint64_t bit, uint64_t deadline);
void nm_sound_close(struct nm_sound *s);

/* Puts up to `count` frames into the ring; returns how many it took. When
 * less, the waiter's bit comes once there is room. */
size_t nm_sound_write(struct nm_sound *s, const int16_t *frames, size_t count);
/* No frame will follow. */
void nm_sound_end(struct nm_sound *s);

/* 0, or -1. */
int nm_sound_play(struct nm_sound *s);
int nm_sound_pause(struct nm_sound *s);
int nm_sound_volume(struct nm_sound *s, uint64_t gain); /* to NM_AUDIO_GAIN_ONE */
/* The frames taken from the ring, and the holes for want of them. */
int nm_sound_position(struct nm_sound *s, uint64_t *frames, uint64_t *gaps);
/* The card's analog outputs (NM_AUDIO_BACKEND_JACK_*, plugged in or not),
 * and the frames between the ring and the ear. */
int nm_sound_info(struct nm_sound *s, uint64_t *jacks, uint64_t *latency);

/* What became of the stream since; after each wake. */
enum nm_sound_state nm_sound_look(struct nm_sound *s);

#ifdef __cplusplus
}
#endif

#endif
