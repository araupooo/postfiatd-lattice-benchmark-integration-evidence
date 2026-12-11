/* hybrid_sig_part.c - ML-DSA-65 reference calls for the hybrid-edge
 * failure battery. Kept in its own translation unit because the kyber
 * and dilithium reference headers share the PARAMS_H include guard and
 * cannot both be included in one file.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stddef.h>
#include <stdint.h>

#include "sign.h"
#include "hybrid_parts.h"

#if DILITHIUM_MODE != 3
#error "hybrid battery is built for DILITHIUM_MODE=3 (ML-DSA-65)"
#endif

int
hyb_sig_keypair(uint8_t *pk, uint8_t *sk)
{
    return crypto_sign_keypair(pk, sk);
}

int
hyb_sig_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
             const uint8_t *sk)
{
    return crypto_sign_signature(sig, siglen, m, mlen, NULL, 0, sk);
}

int
hyb_sig_verify(const uint8_t *sig, size_t siglen, const uint8_t *m,
               size_t mlen, const uint8_t *pk)
{
    return crypto_sign_verify(sig, siglen, m, mlen, NULL, 0, pk);
}
