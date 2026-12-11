/* bench_ref_sig.c - fixed-iteration benchmark of the pq-crystals Dilithium
 * (ML-DSA) reference implementation, one parameter set per build.
 *
 * Compile with -DDILITHIUM_MODE=2 (ML-DSA-44), 3 (ML-DSA-65) or 5 (ML-DSA-87).
 * Signing uses the HEDGED (randomised) variant: the pinned dilithium
 * ref/config.h defines DILITHIUM_RANDOMIZED_SIGNING, so sign.c draws
 * fresh randomness via ref randombytes.c (/dev/urandom) on every sign
 * (FIPS 204 section 3.4: the hedged variant is the default; the fully
 * deterministic variant is opt-in). The message is a fixed 64-byte
 * buffer. Timings are machine-specific and are NOT expected to be
 * byte-identical across runs.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "sign.h"

#define N_KEYPAIR 500
#define N_SIGN 500
#define N_VERIFY 1000
#define MSG_LEN 64

#if DILITHIUM_MODE == 2
#define PARAM_NAME "ML-DSA-44"
#elif DILITHIUM_MODE == 3
#define PARAM_NAME "ML-DSA-65"
#elif DILITHIUM_MODE == 5
#define PARAM_NAME "ML-DSA-87"
#else
#error "DILITHIUM_MODE must be 2, 3 or 5"
#endif

static uint64_t t_keypair[N_KEYPAIR];
static uint64_t t_sign[N_SIGN];
static uint64_t t_verify[N_VERIFY];

int
main(void)
{
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    uint8_t sig[CRYPTO_BYTES];
    uint8_t msg[MSG_LEN];
    size_t siglen = 0;
    size_t i;
    uint64_t t0;

    memset(msg, 0xA5, sizeof(msg));

    printf("implementation: pq-crystals/dilithium reference "
           "(DILITHIUM_MODE=%d)\n",
           DILITHIUM_MODE);
    printf("parameter_set: %s\n", PARAM_NAME);
    printf("commit: %s\n", DILITHIUM_COMMIT);
    printf("iterations: keypair=%d sign=%d verify=%d message_len=%d\n",
           N_KEYPAIR, N_SIGN, N_VERIFY, MSG_LEN);
    printf("sizes_bytes: public_key=%d secret_key=%d signature=%d\n",
           CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES, CRYPTO_BYTES);

    if (crypto_sign_keypair(pk, sk) != 0) {
        fprintf(stderr, "FATAL: keypair failed\n");
        return 1;
    }
    if (crypto_sign_signature(sig, &siglen, msg, MSG_LEN, NULL, 0, sk) != 0) {
        fprintf(stderr, "FATAL: sign failed\n");
        return 1;
    }
    if (siglen != CRYPTO_BYTES) {
        fprintf(stderr, "FATAL: unexpected signature length %zu\n", siglen);
        return 1;
    }
    if (crypto_sign_verify(sig, siglen, msg, MSG_LEN, NULL, 0, pk) != 0) {
        fprintf(stderr, "FATAL: verify failed (round-trip)\n");
        return 1;
    }
    printf("round_trip: OK\n");

    for (i = 0; i < N_KEYPAIR; i++) {
        t0 = bench_now_ns();
        if (crypto_sign_keypair(pk, sk) != 0) {
            fprintf(stderr, "FATAL: keypair failed at iteration %zu\n", i);
            return 1;
        }
        t_keypair[i] = bench_now_ns() - t0;
    }
    for (i = 0; i < N_SIGN; i++) {
        t0 = bench_now_ns();
        if (crypto_sign_signature(sig, &siglen, msg, MSG_LEN, NULL, 0, sk) !=
            0) {
            fprintf(stderr, "FATAL: sign failed at iteration %zu\n", i);
            return 1;
        }
        t_sign[i] = bench_now_ns() - t0;
    }
    for (i = 0; i < N_VERIFY; i++) {
        t0 = bench_now_ns();
        if (crypto_sign_verify(sig, siglen, msg, MSG_LEN, NULL, 0, pk) != 0) {
            fprintf(stderr, "FATAL: verify failed at iteration %zu\n", i);
            return 1;
        }
        t_verify[i] = bench_now_ns() - t0;
    }

    bench_print_table_header();
    bench_print_row("keypair", t_keypair, N_KEYPAIR);
    bench_print_row("sign", t_sign, N_SIGN);
    bench_print_row("verify", t_verify, N_VERIFY);
    printf("status: PASS\n");
    return 0;
}
