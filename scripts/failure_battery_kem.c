/* failure_battery_kem.c - decapsulation-failure and malformed-input battery
 * for the pq-crystals Kyber (ML-KEM) reference implementation.
 *
 * Built with -DKYBER_K=3 (ML-KEM-768). Fully deterministic: keypair and
 * encapsulation use the *_derand APIs with fixed coins documented below,
 * so every byte printed (and every SHA-256 digest) is reproducible.
 *
 * What is tested:
 *   1. round-trip correctness (encaps/decaps agree);
 *   2. bit-flipped / all-zero / all-0xFF ciphertexts: decapsulation must
 *      still return success (implicit rejection, FIPS 203 Algorithm 18)
 *      and must return a shared secret DIFFERENT from the original;
 *   3. malformed encapsulation/decapsulation keys: the KEM API does not
 *      authenticate keys, so these are recorded as observed behaviour;
 *   4. caller-side length validation (FIPS 203 section 7.2/7.3 type
 *      checks) via a checked_decaps() wrapper: truncated/oversized
 *      ciphertexts and wrong-length decapsulation keys are refused
 *      before the fixed-buffer API is called.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>

#include "kem.h"

#if KYBER_K != 3
#error "failure battery is built for KYBER_K=3 (ML-KEM-768)"
#endif

/* Fixed coins: keypair coins are bytes 0x00..0x3f, encaps coins 0x00..0x1f. */
static uint8_t keypair_coins[64];
static uint8_t enc_coins[32];

static void
sha256_hex(const uint8_t *data, size_t len, char out[65])
{
    uint8_t digest[SHA256_DIGEST_LENGTH];
    static const char hex[] = "0123456789abcdef";
    int i;
    SHA256(data, len, digest);
    for (i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        out[2 * i] = hex[digest[i] >> 4];
        out[2 * i + 1] = hex[digest[i] & 0xf];
    }
    out[64] = '\0';
}

static int n_pass = 0, n_fail = 0;

static void
check(const char *name, int cond)
{
    if (cond) {
        printf("PASS: %s\n", name);
        n_pass++;
    } else {
        printf("FAIL: %s\n", name);
        n_fail++;
    }
}

/* Caller-side length validation (the FIPS 203 section 7.2/7.3 type
 * checks): the reference API takes fixed-length buffers and performs
 * no input checking, so length validation is the caller's
 * responsibility. This wrapper demonstrates the check and is tested
 * in section 4 below. The section 7.2 modulus check and the section
 * 7.3 decapsulation-key hash check are FIPS-specified but are not
 * performed by the reference API and are not implemented in this
 * wrapper; they are listed as not verified in the report. */

static int
checked_decaps(uint8_t *ss, const uint8_t *ct, size_t ct_len,
               const uint8_t *sk, size_t sk_len)
{
    if (ct_len != CRYPTO_CIPHERTEXTBYTES)
        return -1;
    if (sk_len != CRYPTO_SECRETKEYBYTES)
        return -1;
    return crypto_kem_dec(ss, ct, sk);
}

int
main(void)
{
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    uint8_t ct[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ct_bad[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ss[CRYPTO_BYTES];
    uint8_t ss2[CRYPTO_BYTES];
    uint8_t zero_pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t zero_sk[CRYPTO_SECRETKEYBYTES];
    char hex[65];
    size_t i;
    int rc;

    for (i = 0; i < sizeof(keypair_coins); i++)
        keypair_coins[i] = (uint8_t)i;
    for (i = 0; i < sizeof(enc_coins); i++)
        enc_coins[i] = (uint8_t)i;

    printf("implementation: pq-crystals/kyber reference (KYBER_K=3)\n");
    printf("parameter_set: ML-KEM-768\n");
    printf("commit: %s\n", KYBER_COMMIT);
    printf("determinism: keypair_derand coins 0x00..0x3f, "
           "enc_derand coins 0x00..0x1f (fixed, documented)\n");
    printf("sizes_bytes: public_key=%d secret_key=%d ciphertext=%d "
           "shared_secret=%d\n",
           CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES,
           CRYPTO_CIPHERTEXTBYTES, CRYPTO_BYTES);

    rc = crypto_kem_keypair_derand(pk, sk, keypair_coins);
    check("keypair_derand returns 0", rc == 0);
    rc = crypto_kem_enc_derand(ct, ss, pk, enc_coins);
    check("enc_derand returns 0", rc == 0);
    rc = crypto_kem_dec(ss2, ct, sk);
    check("decaps returns 0 on valid ciphertext", rc == 0);
    check("round-trip shared secrets match",
          memcmp(ss, ss2, CRYPTO_BYTES) == 0);

    sha256_hex(pk, sizeof(pk), hex);
    printf("sha256(public_key) = %s\n", hex);
    sha256_hex(sk, sizeof(sk), hex);
    printf("sha256(secret_key) = %s\n", hex);
    sha256_hex(ct, sizeof(ct), hex);
    printf("sha256(ciphertext) = %s\n", hex);
    sha256_hex(ss, sizeof(ss), hex);
    printf("sha256(shared_secret) = %s\n", hex);

    /* 2. Bit-flip battery: each corrupted ciphertext must decapsulate
     * without error (implicit rejection) to a DIFFERENT shared secret. */
    {
        static const size_t bitpos[] = {0, 1, 7, 8, 100, 500, 4000, 8703};
        size_t b;
        for (b = 0; b < sizeof(bitpos) / sizeof(bitpos[0]); b++) {
            char name[128];
            memcpy(ct_bad, ct, sizeof(ct));
            ct_bad[bitpos[b] / 8] ^= (uint8_t)(1u << (bitpos[b] % 8));
            rc = crypto_kem_dec(ss2, ct_bad, sk);
            snprintf(name, sizeof(name),
                     "bit-flip ct bit %zu: decaps rc==0 (implicit rejection)",
                     bitpos[b]);
            check(name, rc == 0);
            snprintf(name, sizeof(name),
                     "bit-flip ct bit %zu: shared secret differs",
                     bitpos[b]);
            check(name, memcmp(ss, ss2, CRYPTO_BYTES) != 0);
        }
    }
    /* All-zero and all-0xFF ciphertexts. */
    memset(ct_bad, 0, sizeof(ct_bad));
    sha256_hex(ct_bad, sizeof(ct_bad), hex);
    printf("sha256(all-zero ciphertext) = %s\n", hex);
    rc = crypto_kem_dec(ss2, ct_bad, sk);
    check("all-zero ct: decaps rc==0 (implicit rejection)", rc == 0);
    check("all-zero ct: shared secret differs",
          memcmp(ss, ss2, CRYPTO_BYTES) != 0);
    memset(ct_bad, 0xFF, sizeof(ct_bad));
    sha256_hex(ct_bad, sizeof(ct_bad), hex);
    printf("sha256(all-0xFF ciphertext) = %s\n", hex);
    rc = crypto_kem_dec(ss2, ct_bad, sk);
    check("all-0xFF ct: decaps rc==0 (implicit rejection)", rc == 0);
    check("all-0xFF ct: shared secret differs",
          memcmp(ss, ss2, CRYPTO_BYTES) != 0);

    /* 3. Malformed keys: observed behaviour (the KEM API does not
     * authenticate encapsulation or decapsulation keys). */
    memset(zero_pk, 0, sizeof(zero_pk));
    rc = crypto_kem_enc_derand(ct_bad, ss2, zero_pk, enc_coins);
    printf("OBSERVED: encaps with all-zero public key returns rc=%d "
           "(no key validation at this API layer)\n",
           rc);
    check("encaps with all-zero pk: decaps under real sk gives "
          "different shared secret",
          crypto_kem_dec(ss2, ct_bad, sk) == 0 &&
              memcmp(ss, ss2, CRYPTO_BYTES) != 0);

    memset(zero_sk, 0, sizeof(zero_sk));
    rc = crypto_kem_dec(ss2, ct, zero_sk);
    check("decaps with all-zero secret key: rc==0 (implicit rejection)",
          rc == 0);
    check("decaps with all-zero secret key: shared secret differs",
          memcmp(ss, ss2, CRYPTO_BYTES) != 0);

    /* 4. Caller-side length validation (FIPS 203 section 7.2/7.3 type
     * checks). The fixed-buffer API cannot be called with a short
     * buffer without an out-of-bounds read; the wrapper refuses
     * before calling it. */
    check("length check: truncated ciphertext (1087 B) refused",
          checked_decaps(ss2, ct, CRYPTO_CIPHERTEXTBYTES - 1, sk,
                         CRYPTO_SECRETKEYBYTES) != 0);
    check("length check: oversized ciphertext (1089 B) refused",
          checked_decaps(ss2, ct, CRYPTO_CIPHERTEXTBYTES + 1, sk,
                         CRYPTO_SECRETKEYBYTES) != 0);
    check("length check: wrong decapsulation-key length refused",
          checked_decaps(ss2, ct, CRYPTO_CIPHERTEXTBYTES, sk,
                         CRYPTO_SECRETKEYBYTES - 1) != 0);
    check("length check: correct lengths proceed, secret matches",
          checked_decaps(ss2, ct, CRYPTO_CIPHERTEXTBYTES, sk,
                         CRYPTO_SECRETKEYBYTES) == 0 &&
              memcmp(ss, ss2, CRYPTO_BYTES) == 0);

    /* Scope note: the reference API takes fixed-length buffers and
     * performs no input checking, so a truncated ciphertext cannot be
     * passed to it directly; length validation is the caller's
     * responsibility and is tested above at the wrapper layer. The
     * FIPS 203 section 7.2 modulus check and section 7.3 hash check
     * are specified but not implemented here. Note the modulus check
     * would NOT reject an all-zero public key: all-zero coefficients
     * are in the valid range [0, q-1], so it passes that check -- the
     * observed rc=0 encaps with an all-zero key above is consistent
     * with the standard, not a violation of it. */
    printf("SCOPE: length validation is tested above at the wrapper "
           "layer; the FIPS 203 section 7.2 modulus check and section "
           "7.3 hash check are specified but not implemented here.\n");

    printf("summary: %d PASS, %d FAIL\n", n_pass, n_fail);
    printf("status: %s\n", n_fail == 0 ? "PASS" : "FAIL");
    return n_fail == 0 ? 0 : 1;
}
