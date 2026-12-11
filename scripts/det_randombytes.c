/* det_randombytes.c - DETERMINISTIC test-only randomness for the harnesses.
 *
 * Implements the `randombytes(out, outlen)` interface used by the
 * pq-crystals reference implementations, backed by a fixed-seed
 * SHA-256 counter DRBG (counter || seed, hashed, concatenated).
 *
 * WARNING: test-only. The seed is fixed and public (0x00..0x1f), so
 * output is fully predictable. Never use for production keys.
 * Purpose: make the failure battery and the constant-time spot check
 * bit-for-bit reproducible, so their logs are digest-verifiable.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>
#include <string.h>
#include <openssl/sha.h>

static const uint8_t det_seed[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};

static uint64_t det_counter = 0;

void
randombytes(uint8_t *out, size_t outlen)
{
    uint8_t block[SHA256_DIGEST_LENGTH];
    uint8_t in[32 + 8];
    size_t done = 0;

    memcpy(in, det_seed, 32);
    while (done < outlen) {
        size_t chunk = outlen - done;
        uint64_t c = det_counter++;
        int i;
        for (i = 0; i < 8; i++)
            in[32 + i] = (uint8_t)(c >> (8 * i));
        SHA256(in, sizeof(in), block);
        if (chunk > SHA256_DIGEST_LENGTH)
            chunk = SHA256_DIGEST_LENGTH;
        memcpy(out + done, block, chunk);
        done += chunk;
    }
}
