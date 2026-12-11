/* hybrid_parts.h - shared declarations for failure_battery_hybrid.c.
 *
 * The pq-crystals kyber and dilithium reference implementations both
 * use the include guard PARAMS_H for their params.h, so their headers
 * cannot be included in the same translation unit. The vendor calls
 * therefore live in separate translation units (hybrid_kem_part.c,
 * hybrid_sig_part.c) behind these wrappers; this header carries the
 * prototypes and the fixed sizes for ML-KEM-768 / ML-DSA-65.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef HYBRID_PARTS_H
#define HYBRID_PARTS_H

#include <stddef.h>
#include <stdint.h>

/* ML-KEM-768 (FIPS 203 Table 3) */
#define HYB_KEM_PK 1184
#define HYB_KEM_SK 2400
#define HYB_KEM_CT 1088
#define HYB_KEM_SS 32
/* ML-DSA-65 (FIPS 204 Table 2) */
#define HYB_SIG_PK 1952
#define HYB_SIG_SK 4032
#define HYB_SIG_BYTES 3309

int hyb_kem_keypair_derand(uint8_t *pk, uint8_t *sk,
                           const uint8_t *coins);
int hyb_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                       const uint8_t *coins);
int hyb_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

int hyb_sig_keypair(uint8_t *pk, uint8_t *sk);
int hyb_sig_sign(uint8_t *sig, size_t *siglen, const uint8_t *m,
                 size_t mlen, const uint8_t *sk);
int hyb_sig_verify(const uint8_t *sig, size_t siglen, const uint8_t *m,
                   size_t mlen, const uint8_t *pk);

#endif /* HYBRID_PARTS_H */
