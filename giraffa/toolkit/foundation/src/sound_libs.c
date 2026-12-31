/* The decoders of others, in one place (extern/dr_libs, extern/stb). */

/* Their assertions are off in every build: a broken file is no reason to stop
 * the program that opens it. */
#ifndef NDEBUG
#define NDEBUG
#endif
#include <assert.h>

#define DR_MP3_IMPLEMENTATION
#define DR_MP3_NO_STDIO
#include "dr_mp3.h"

/* The places of an MP3's seconds, for drmp3_bind_seek_table, and its length;
 * 0: there is no sound. `points`: room for `*count`, an even number, one for
 * each second; when they run out every other one is dropped.
 *
 * drmp3_calculate_seek_points does not do: it reads the file twice, and goes
 * out of its bounds when the second time the file ends earlier. */
drmp3_uint64 sound_mp3_index(drmp3 *mp3, drmp3_seek_point *points, drmp3_uint32 *count) {
    enum { KEPT = DRMP3_SEEK_LEADING_MP3_FRAMES + 1 };
    struct {
        drmp3_uint64 byte, pcm, mp3;
    } past[KEPT];
    const drmp3_uint32 room = *count;
    drmp3_uint64 n = 0, pcm = 0, frames = 0, every = mp3->sampleRate, target = every;
    drmp3_uint32 used = 0;
    *count = 0;
    if (!drmp3_seek_to_start_of_stream(mp3))
        return 0;
    for (;;) {
        /* What is in the buffer has been read, and not looked at. */
        const drmp3_uint64 byte = mp3->streamCursor - mp3->dataSize;
        const drmp3_uint32 got = drmp3_decode_next_frame_ex(mp3, NULL, NULL, NULL);
        if (got == 0)
            break;
        past[n % KEPT].byte = byte;
        past[n % KEPT].pcm = pcm;
        past[n % KEPT].mp3 = frames;
        const drmp3_uint64 now = n++ % KEPT, first = n > KEPT ? n % KEPT : 0;
        frames += 1 + mp3->mp3FramesSkipped;
        pcm += got;
        while (target < pcm) {
            if (used == room) {
                used /= 2;
                for (drmp3_uint32 i = 0; i < used; i++)
                    points[i] = points[2 * i + 1];
                every *= 2;
                target = (used + 1) * every;
                continue;
            }
            points[used].seekPosInBytes = past[first].byte;
            points[used].pcmFrameIndex = target;
            points[used].mp3FramesToDiscard = (drmp3_uint16)(past[now].mp3 - past[first].mp3);
            points[used].pcmFramesToDiscard = (drmp3_uint16)(target - past[now].pcm);
            used++;
            target += every;
        }
    }
    *count = used;
    return mp3->totalPCMFrameCount != DRMP3_UINT64_MAX ? drmp3_get_pcm_frame_count(mp3) : pcm;
}

#define DR_FLAC_IMPLEMENTATION
#define DR_FLAC_NO_STDIO
#define DR_FLAC_NO_OGG
#include "dr_flac.h"

#if !defined(__linux__) && !defined(alloca)
#define alloca __builtin_alloca
#endif
#define STB_VORBIS_NO_PUSHDATA_API
#include "stb_vorbis.c"
