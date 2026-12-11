/* bench_ref_kem.c - fixed-iteration benchmark of the pq-crystals Kyber
 * (ML-KEM) reference implementation, one parameter set per build.
 *
 * Compile with -DKYBER_K=2 (ML-KEM-512), 3 (ML-KEM-768) or 4 (ML-KEM-1024).
 * Randomness comes from the reference randombytes.c (/dev/urandom);
 * iteration counts are fixed. Timings are machine-specific and are
 * NOT expected to be byte-identical across runs; sizes, counts and
 * the table shape are.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "kem.h"

#define N_KEYPAIR 1000
#define N_ENC 1000
#define N_DEC 1000

#if KYBER_K == 2
#define PARAM_NAME "ML-KEM-512"
#elif KYBER_K == 3
#define PARAM_NAME "ML-KEM-768"
#elif KYBER_K == 4
#define PARAM_NAME "ML-KEM-1024"
#else
#error "KYBER_K must be 2, 3 or 4"
#endif

static uint64_t t_keypair[N_KEYPAIR];
static uint64_t t_enc[N_ENC];
static uint64_t t_dec[N_DEC];

int
main(void)
{
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    uint8_t ct[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ss_e[CRYPTO_BYTES];
    uint8_t ss_d[CRYPTO_BYTES];
    size_t i;
    uint64_t t0;

    printf("implementation: pq-crystals/kyber reference (KYBER_K=%d)\n",
           KYBER_K);
    printf("parameter_set: %s\n", PARAM_NAME);
    printf("commit: %s\n", KYBER_COMMIT);
    printf("iterations: keypair=%d encaps=%d decaps=%d\n",
           N_KEYPAIR, N_ENC, N_DEC);
    printf("sizes_bytes: public_key=%d secret_key=%d ciphertext=%d "
           "shared_secret=%d\n",
           CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES,
           CRYPTO_CIPHERTEXTBYTES, CRYPTO_BYTES);

    if (crypto_kem_keypair(pk, sk) != 0) {
        fprintf(stderr, "FATAL: keypair failed\n");
        return 1;
    }
    if (crypto_kem_enc(ct, ss_e, pk) != 0) {
        fprintf(stderr, "FATAL: encaps failed\n");
        return 1;
    }
    if (crypto_kem_dec(ss_d, ct, sk) != 0) {
        fprintf(stderr, "FATAL: decaps failed\n");
        return 1;
    }
    if (memcmp(ss_e, ss_d, CRYPTO_BYTES) != 0) {
        fprintf(stderr, "FATAL: shared secrets differ (round-trip)\n");
        return 1;
    }
    printf("round_trip: OK\n");

    for (i = 0; i < N_KEYPAIR; i++) {
        t0 = bench_now_ns();
        if (crypto_kem_keypair(pk, sk) != 0) {
            fprintf(stderr, "FATAL: keypair failed at iteration %zu\n", i);
            return 1;
        }
        t_keypair[i] = bench_now_ns() - t0;
    }
    for (i = 0; i < N_ENC; i++) {
        t0 = bench_now_ns();
        if (crypto_kem_enc(ct, ss_e, pk) != 0) {
            fprintf(stderr, "FATAL: encaps failed at iteration %zu\n", i);
            return 1;
        }
        t_enc[i] = bench_now_ns() - t0;
    }
    for (i = 0; i < N_DEC; i++) {
        t0 = bench_now_ns();
        if (crypto_kem_dec(ss_d, ct, sk) != 0) {
            fprintf(stderr, "FATAL: decaps failed at iteration %zu\n", i);
            return 1;
        }
        t_dec[i] = bench_now_ns() - t0;
    }
    if (memcmp(ss_e, ss_d, CRYPTO_BYTES) != 0) {
        fprintf(stderr, "FATAL: shared secrets differ after benchmark\n");
        return 1;
    }

    bench_print_table_header();
    bench_print_row("keypair", t_keypair, N_KEYPAIR);
    bench_print_row("encaps", t_enc, N_ENC);
    bench_print_row("decaps", t_dec, N_DEC);
    printf("status: PASS\n");
    return 0;
}
