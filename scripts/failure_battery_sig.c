/* failure_battery_sig.c - malformed-input battery for the pq-crystals
 * Dilithium (ML-DSA) reference implementation.
 *
 * Built with -DDILITHIUM_MODE=3 (ML-DSA-65). Fully deterministic:
 * randomness comes from det_randombytes.c (fixed-seed SHA-256 counter
 * DRBG, test-only), and the message / context strings are fixed.
 *
 * What is tested:
 *   1. round-trip sign/verify, including the empty message;
 *   2. bit-flipped, truncated and all-zero signatures must be rejected;
 *   3. wrong message / wrong public key / wrong context must be rejected;
 *   4. context longer than 255 bytes must be refused at signing time
 *      (FIPS 204, Section 5 / Algorithm 2 precondition).
 *
 * SPDX-License-Identifier: MIT
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>

#include "sign.h"

#if DILITHIUM_MODE != 3
#error "failure battery is built for DILITHIUM_MODE=3 (ML-DSA-65)"
#endif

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

int
main(void)
{
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    uint8_t sig[CRYPTO_BYTES];
    uint8_t sig_bad[CRYPTO_BYTES];
    uint8_t msg[64];
    uint8_t msg_bad[64];
    uint8_t zero_pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t ctx256[256];
    size_t siglen = 0;
    char hex[65];
    size_t i;
    int rc;

    memset(msg, 0xA5, sizeof(msg));
    memset(ctx256, 0x43, sizeof(ctx256));

    printf("implementation: pq-crystals/dilithium reference "
           "(DILITHIUM_MODE=3)\n");
    printf("parameter_set: ML-DSA-65\n");
    printf("commit: %s\n", DILITHIUM_COMMIT);
    printf("determinism: det_randombytes.c fixed-seed SHA-256 counter "
           "DRBG (test-only); message is 64 bytes of 0xA5\n");
    printf("sizes_bytes: public_key=%d secret_key=%d signature=%d\n",
           CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES, CRYPTO_BYTES);

    rc = crypto_sign_keypair(pk, sk);
    check("keypair returns 0", rc == 0);
    rc = crypto_sign_signature(sig, &siglen, msg, sizeof(msg), NULL, 0, sk);
    check("sign returns 0", rc == 0);
    check("signature length equals CRYPTO_BYTES", siglen == CRYPTO_BYTES);
    rc = crypto_sign_verify(sig, siglen, msg, sizeof(msg), NULL, 0, pk);
    check("verify returns 0 on valid signature", rc == 0);

    sha256_hex(pk, sizeof(pk), hex);
    printf("sha256(public_key) = %s\n", hex);
    sha256_hex(sk, sizeof(sk), hex);
    printf("sha256(secret_key) = %s\n", hex);
    sha256_hex(msg, sizeof(msg), hex);
    printf("sha256(message) = %s\n", hex);
    sha256_hex(sig, siglen, hex);
    printf("sha256(signature) = %s\n", hex);

    /* 2. Bit-flipped signatures must be rejected. */
    {
        static const size_t bytepos[] = {0, 100, 1000, CRYPTO_BYTES - 1};
        size_t b;
        for (b = 0; b < sizeof(bytepos) / sizeof(bytepos[0]); b++) {
            char name[128];
            memcpy(sig_bad, sig, siglen);
            sig_bad[bytepos[b]] ^= 0x01;
            rc = crypto_sign_verify(sig_bad, siglen, msg, sizeof(msg),
                                    NULL, 0, pk);
            snprintf(name, sizeof(name),
                     "bit-flip sig byte %zu: verify rejects (rc!=0)",
                     bytepos[b]);
            check(name, rc != 0);
        }
    }
    /* All-zero signature. */
    memset(sig_bad, 0, sizeof(sig_bad));
    rc = crypto_sign_verify(sig_bad, siglen, msg, sizeof(msg), NULL, 0, pk);
    check("all-zero signature: verify rejects", rc != 0);

    /* 3. Truncated signatures must be rejected. */
    rc = crypto_sign_verify(sig, siglen - 1, msg, sizeof(msg), NULL, 0, pk);
    check("truncated signature (siglen-1): verify rejects", rc != 0);
    rc = crypto_sign_verify(sig, siglen - 100, msg, sizeof(msg), NULL, 0,
                            pk);
    check("truncated signature (siglen-100): verify rejects", rc != 0);
    rc = crypto_sign_verify(sig, 0, msg, sizeof(msg), NULL, 0, pk);
    check("empty signature (siglen 0): verify rejects", rc != 0);
    rc = crypto_sign_verify(sig, siglen + 100, msg, sizeof(msg), NULL, 0,
                            pk);
    check("oversized signature length (siglen+100): verify rejects",
          rc != 0);

    /* Wrong message / wrong public key. */
    memcpy(msg_bad, msg, sizeof(msg));
    msg_bad[0] ^= 0x01;
    rc = crypto_sign_verify(sig, siglen, msg_bad, sizeof(msg_bad), NULL, 0,
                            pk);
    check("wrong message (1 bit flipped): verify rejects", rc != 0);
    memset(zero_pk, 0, sizeof(zero_pk));
    rc = crypto_sign_verify(sig, siglen, msg, sizeof(msg), NULL, 0,
                            zero_pk);
    check("all-zero public key: verify rejects", rc != 0);

    /* Empty message round-trip, and cross-check against non-empty. */
    rc = crypto_sign_signature(sig, &siglen, NULL, 0, NULL, 0, sk);
    check("sign empty message returns 0", rc == 0);
    rc = crypto_sign_verify(sig, siglen, NULL, 0, NULL, 0, pk);
    check("verify empty-message signature returns 0", rc == 0);
    rc = crypto_sign_verify(sig, siglen, msg, sizeof(msg), NULL, 0, pk);
    check("empty-message signature vs non-empty message: verify rejects",
          rc != 0);
    /* Re-sign the original message for the context tests below. */
    rc = crypto_sign_signature(sig, &siglen, msg, sizeof(msg), NULL, 0, sk);
    check("re-sign original message returns 0", rc == 0);

    /* 4. Context handling: ctx longer than 255 bytes must be refused. */
    rc = crypto_sign_signature(sig, &siglen, msg, sizeof(msg), ctx256,
                               sizeof(ctx256), sk);
    check("sign with 256-byte context: refused (rc!=0)", rc != 0);
    {
        static const uint8_t ctx_a[] = "postfiatd-ctx-A";
        static const uint8_t ctx_b[] = "postfiatd-ctx-B";
        rc = crypto_sign_signature(sig, &siglen, msg, sizeof(msg), ctx_a,
                                   sizeof(ctx_a) - 1, sk);
        check("sign with context A returns 0", rc == 0);
        rc = crypto_sign_verify(sig, siglen, msg, sizeof(msg), ctx_a,
                                sizeof(ctx_a) - 1, pk);
        check("verify with matching context A returns 0", rc == 0);
        rc = crypto_sign_verify(sig, siglen, msg, sizeof(msg), ctx_b,
                                sizeof(ctx_b) - 1, pk);
        check("verify with different context B rejects", rc != 0);
    }

    printf("summary: %d PASS, %d FAIL\n", n_pass, n_fail);
    printf("status: %s\n", n_fail == 0 ? "PASS" : "FAIL");
    return n_fail == 0 ? 0 : 1;
}
