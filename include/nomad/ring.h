/*
 * The session ring and doorbell wire (C mirror of lib/libnomad/src/wire.rs).
 *
 * A client session is an 8 KiB frame shared with the server (a 128-byte
 * header, then 32 slots of 128 bytes) plus a doorbell word sent on the
 * server's channel. tools/check_ring_mirror.py keeps these numbers equal
 * to the Rust side; change both together.
 */
#ifndef NOMAD_RING_H
#define NOMAD_RING_H

#include <stdint.h>

/* "MZRING02", little-endian. */
#define NM_RING_MAGIC        UINT64_C(0x3230474e49525a4d)
#define NM_RING_SLOT_BYTES   128
#define NM_RING_SLOT_WORDS   (NM_RING_SLOT_BYTES / 8)
#define NM_RING_SLOTS        32
#define NM_RING_HEADER_BYTES 128
#define NM_RING_ORDER        1
#define NM_RING_PAGES        (1 << NM_RING_ORDER)

/* Slot flag (word 0, bits 32..47). */
#define NM_SLOT_F_NO_REPLY   1

/* The cap word marking an empty cap slot. */
#define NM_VOID_CAP          UINT64_MAX

/* Doorbell kinds (bits 56..63 of the doorbell word). */
#define NM_DOOR_CONNECT       1
#define NM_DOOR_CONNECT_REPLY 2
#define NM_DOOR_REQ           3
#define NM_DOOR_TRAIN         4
#define NM_DOOR_NOTIFY        5
#define NM_DOOR_DONE          6
#define NM_DOOR_IRQ           7
#define NM_DOOR_BYE           8  /* either way: the sender ended the connection */
#define NM_DOOR_ACCEPT        9  /* server → reply lane: the connection's own sender (caps 1), aux 1 = refused */
#define NM_DOOR_PROBE         10 /* server → reply lane: liveness probe, dropped by the client */

/* The ring header: the first 128 bytes of the frame. */
struct nm_ring_header {
    uint64_t magic;
    uint64_t slots;
    uint64_t slot_bytes;
    uint64_t head;         /* atomic: advanced by the consumer */
    uint64_t tail;         /* atomic: advanced by the publisher */
    uint64_t publish_lock; /* atomic: 0 free, 1 held */
    uint64_t reserved[10];
};

/* kind:8 | caps:8 | seq:16 | aux:32 */
static inline uint64_t nm_doorbell(uint64_t kind, uint64_t caps, uint64_t seq, uint64_t aux)
{
    return ((kind & 0xFF) << 56) | ((caps & 0xFF) << 48) | ((seq & 0xFFFF) << 32) |
           (aux & 0xFFFFFFFFu);
}

static inline uint64_t nm_doorbell_kind(uint64_t w) { return (w >> 56) & 0xFF; }
static inline uint64_t nm_doorbell_caps(uint64_t w) { return (w >> 48) & 0xFF; }
static inline uint64_t nm_doorbell_seq(uint64_t w) { return (w >> 32) & 0xFFFF; }
static inline uint64_t nm_doorbell_aux(uint64_t w) { return w & 0xFFFFFFFFu; }

#endif /* NOMAD_RING_H */
