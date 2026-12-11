/* hybrid_kem_part.c - ML-KEM-768 reference calls for the hybrid-edge
 * failure battery. Kept in its own translation unit because the kyber
 * and dilithium reference headers share the PARAMS_H include guard and
 * cannot both be included in one file.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>

#include "kem.h"
#include "hybrid_parts.h"

#if KYBER_K != 3
#error "hybrid battery is built for KYBER_K=3 (ML-KEM-768)"
#endif

int
hyb_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins)
{
    return crypto_kem_keypair_derand(pk, sk, coins);
}

int
hyb_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                   const uint8_t *coins)
{
    return crypto_kem_enc_derand(ct, ss, pk, coins);
}

int
hyb_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
    return crypto_kem_dec(ss, ct, sk);
}
