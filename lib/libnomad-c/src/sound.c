/* A program's stream at srv-audio: the client of include/proto/audio.nidl. The
 * ring is lib/libnomad/src/ring.rs' event frame, with this side writing. */
#include <nomad/sound.h>

#include <nomad.h>
#include <string.h>

#define MAGIC UINT64_C(0x3130304752444D4E) /* "NMDRG001" */
#define DATA 4096u
#define FRAME NM_AUDIO_FRAME_BYTES
#define RING_BYTES (UINT64_C(4096) << NM_AUDIO_RING_ORDER)

struct header {
    uint64_t magic;
    uint32_t version, order;
    uint64_t capacity;
};

struct control {
    uint64_t head, tail;
    uint32_t notify, closed, want_space;
};

static struct control *control(const struct nm_sound *s) { return (struct control *)(uintptr_t)(s->va + 64); }

static int64_t call(struct nm_sound *s, uint64_t op, uint64_t a, uint64_t b, const uint64_t caps[4], const int modes[4],
                    uint64_t out[2], uint64_t deadline) {
    const uint64_t data[4] = {op, 0, a, b};
    uint64_t reply[4];
    if (nm_session_call_deadline(&s->session, data, caps, modes, reply, nullptr, deadline) != 0 ||
        s->session.generation != 0) /* a new server knows no stream of ours */
        return -1;
    if (out)
        memcpy(out, &reply[2], 2 * sizeof *out);
    return (int64_t)reply[1];
}

static const struct nm_entry *granted(void) {
    const struct nm_entry *e;
    for (unsigned i = 0; (e = nm_tranche_find(NM_ROLE_SERVICE, 0, i)); i++)
        if (e->badge >> 48 == ('s' | 'o' << 8))
            return e;
    return nullptr;
}

int nm_sound_granted(void) { return granted() != nullptr; }

int64_t nm_sound_open(struct nm_sound *s, uint64_t va, struct nm_waiter *w, uint64_t bit, uint64_t deadline) {
    *s = (struct nm_sound){0};
    const struct nm_entry *door = granted();
    if (!door || nm_session_open_deadline(&s->session, door->handle, va + RING_BYTES, deadline) != 0)
        return -1;
    uint64_t sender;
    const int64_t lane = nm_wake_lane(w, bit, &sender);
    if (lane < 0) {
        nm_session_close(&s->session);
        return -1;
    }
    s->lane = (uint64_t)lane;
    const int64_t frame = nm_frame_alloc((unsigned)NM_AUDIO_RING_ORDER);
    if (frame < 0) {
        (void)nomad_cap_destroy(sender);
        nm_sound_close(s);
        return -1;
    }
    s->frame = (uint64_t)frame;
    if (nm_map(s->frame, 1, va, NOMAD_MAP_CACHE_DEFAULT) < 0) {
        (void)nomad_cap_destroy(sender);
        nm_sound_close(s);
        return -1;
    }
    s->va = va;
    const uint64_t caps[4] = {sender, s->frame, NM_VOID_CAP, NM_VOID_CAP};
    const int modes[4] = {NM_CAP_MOVE_REF, NM_CAP_COPY_OWNED, 0, 0};
    uint64_t out[2];
    const int64_t status = call(s, NM_AUDIO_OP_OPEN, 0, 0, caps, modes, out, deadline);
    const struct header *h = (const struct header *)(uintptr_t)va;
    if (status != NM_AUDIO_OK || h->magic != MAGIC || h->capacity > RING_BYTES - DATA || h->capacity % FRAME) {
        nm_sound_close(s);
        return status != NM_AUDIO_OK ? status : -1;
    }
    s->capacity = h->capacity;
    s->stream = out[0];
    return 0;
}

void nm_sound_close(struct nm_sound *s) {
    /* The server ends the stream with its connection. */
    nm_session_close(&s->session);
    if (s->lane) {
        (void)nomad_cap_revoke(s->lane);
        (void)nomad_cap_destroy_owned(s->lane);
    }
    if (s->va)
        nm_unmap(s->va, RING_BYTES);
    if (s->frame) {
        (void)nomad_cap_revoke(s->frame);
        (void)nomad_cap_destroy_owned(s->frame);
    }
    *s = (struct nm_sound){0};
}

static size_t room(const struct nm_sound *s, uint64_t head) {
    const uint64_t used = head - __atomic_load_n(&control(s)->tail, __ATOMIC_SEQ_CST);
    return used > s->capacity ? 0 : (size_t)((s->capacity - used) / FRAME);
}

size_t nm_sound_write(struct nm_sound *s, const int16_t *frames, size_t count) {
    if (!s->capacity)
        return 0;
    struct control *ctl = control(s);
    uint64_t head = __atomic_load_n(&ctl->head, __ATOMIC_RELAXED);
    size_t done = 0;
    for (int asked = 0; done < count;) {
        size_t n = room(s, head);
        if (n == 0) {
            if (asked++)
                break;
            /* Ask, and look once more: the server may have made room before
             * it saw the question. */
            __atomic_store_n(&ctl->want_space, 1, __ATOMIC_SEQ_CST);
            continue;
        }
        if (n > count - done)
            n = count - done;
        const uint64_t at = head % s->capacity;
        if (n > (s->capacity - at) / FRAME)
            n = (size_t)((s->capacity - at) / FRAME);
        memcpy((unsigned char *)(uintptr_t)(s->va + DATA) + at, frames + done * NM_AUDIO_CHANNELS, n * FRAME);
        head += n * FRAME;
        done += n;
        __atomic_store_n(&ctl->head, head, __ATOMIC_SEQ_CST);
    }
    return done;
}

void nm_sound_end(struct nm_sound *s) {
    if (s->capacity)
        __atomic_store_n(&control(s)->closed, 1, __ATOMIC_RELEASE);
}

static int ask(struct nm_sound *s, uint64_t op, uint64_t b, uint64_t out[2]) {
    return call(s, op, s->stream, b, nullptr, nullptr, out, nm_deadline_ms(2000)) == NM_AUDIO_OK ? 0 : -1;
}

int nm_sound_play(struct nm_sound *s) { return ask(s, NM_AUDIO_OP_START, 0, nullptr); }
int nm_sound_pause(struct nm_sound *s) { return ask(s, NM_AUDIO_OP_PAUSE, 0, nullptr); }
int nm_sound_volume(struct nm_sound *s, uint64_t gain) { return ask(s, NM_AUDIO_OP_GAIN, gain, nullptr); }

static int two(struct nm_sound *s, uint64_t op, uint64_t *a, uint64_t *b) {
    uint64_t out[2];
    if (ask(s, op, 0, out) != 0)
        return -1;
    *a = out[0];
    *b = out[1];
    return 0;
}

int nm_sound_position(struct nm_sound *s, uint64_t *frames, uint64_t *gaps) {
    return two(s, NM_AUDIO_OP_POSITION, frames, gaps);
}
int nm_sound_info(struct nm_sound *s, uint64_t *jacks, uint64_t *latency) {
    return two(s, NM_AUDIO_OP_INFO, jacks, latency);
}

enum nm_sound_state nm_sound_look(struct nm_sound *s) {
    uint64_t badge;
    int64_t word;
    while (!s->over && s->lane && (word = nomad_ipc_try_recv(s->lane, NOMAD_CAP_OWNED, &badge)) >= 0) {
        if (((uint64_t)word & UINT32_MAX) != s->stream)
            continue;
        if ((uint64_t)word >> 32 == NM_AUDIO_EVENT_ENDED)
            s->over = NM_SOUND_OVER;
        else if ((uint64_t)word >> 32 == NM_AUDIO_EVENT_LOST)
            s->over = NM_SOUND_LOST;
    }
    return s->over ? (enum nm_sound_state)s->over : NM_SOUND_ON;
}
