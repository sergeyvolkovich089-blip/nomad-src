#ifndef NOMAD_UTILS_SHA256_H
#define NOMAD_UTILS_SHA256_H

#include <stddef.h>
#include <stdint.h>

struct sha256 {
    uint32_t h[8];
    uint64_t bytes;
    unsigned char block[64];
    size_t used;
};

void sha256_init(struct sha256 *state);
void sha256_update(struct sha256 *state, const unsigned char *data, size_t len);
void sha256_final(struct sha256 *state, unsigned char hash[32]);

#endif
