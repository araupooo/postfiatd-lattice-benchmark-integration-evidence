/* ct_spotcheck_kem.c - fixed-vs-random decapsulation timing spot check
 * for the pq-crystals Kyber (ML-KEM) reference implementation.
 *
 * Built with -DKYBER_K=3 (ML-KEM-768). Deterministic key and fixed
 * ciphertext from the *_derand APIs with fixed coins.
 *
 * Arm A ("valid"): decapsulate the SAME valid ciphertext N times.
 * Arm B ("rejected"): decapsulate N fresh uniformly-random byte strings
 * of ciphertext length (re-encryption check fails -> implicit rejection).
 *
 * This is a COARSE spot check, not a constant-time proof: it compares
 * medians/means only, on one machine, with no cache or power analysis.
 * A ratio near 1.0 means no timing difference was detected at this
 * resolution; it does NOT prove the implementation is constant-time.
 * (Background: KyberSlash, CVE-2024-14041, showed secret-dependent
 * division timing in this same code family on some platforms.)
 *
 * Sampling policy (noise-aware): a warm-up pass first (WARMUP untimed
 * iterations per arm, discarded), then the N timed iterations are taken
 * in interleaved, counterbalanced batches: BATCHES batches of N/BATCHES
 * samples each, even batches run arm A then arm B, odd batches arm B
 * then arm A, which reduces susceptibility to order/drift confounding
 * compared with all-A-then-all-B sampling. Per-batch medians
 * are printed and retained, so a later reader can see drift instead of
 * only a single pooled number. Repeated measurements are retained, not
 * discarded: a FAIL is a measurement anomaly to investigate (re-run
 * with the per-batch medians, check for ambient load/drift, compare
 * against the retained follow-ups), never "rerun until green".
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_common.h"
#include "kem.h"
#include "randombytes.h"

#if KYBER_K != 3
#error "spot check is built for KYBER_K=3 (ML-KEM-768)"
#endif

#define N 20000
#define WARMUP 1000
#define BATCHES 10
#define BATCH_N (N / BATCHES)

static uint64_t t_valid[N];
static uint64_t t_rejected[N];

/* median of n samples copied out of src (src left unsorted) */
static double
batch_median(const uint64_t *src, size_t n)
{
    uint64_t *tmp = malloc(n * sizeof(uint64_t));
    double med;
    if (tmp == NULL) {
        fprintf(stderr, "FATAL: out of memory\n");
        exit(1);
    }
    memcpy(tmp, src, n * sizeof(uint64_t));
    qsort(tmp, n, sizeof(uint64_t), cmp_u64);
    med = (double)tmp[n / 2];
    free(tmp);
    return med;
}

int
main(void)
{
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    uint8_t ct[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ct_rnd[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ss[CRYPTO_BYTES];
    uint8_t ss2[CRYPTO_BYTES];
    uint8_t keypair_coins[64];
    uint8_t enc_coins[32];
    size_t i, b, j;
    uint64_t t0;
    double mean_a = 0.0, mean_b = 0.0, med_a, med_b;

    for (i = 0; i < sizeof(keypair_coins); i++)
        keypair_coins[i] = (uint8_t)i;
    for (i = 0; i < sizeof(enc_coins); i++)
        enc_coins[i] = (uint8_t)i;

    printf("implementation: pq-crystals/kyber reference (KYBER_K=3)\n");
    printf("parameter_set: ML-KEM-768\n");
    printf("commit: %s\n", KYBER_COMMIT);
    printf("iterations_per_arm: %d\n", N);
    printf("warmup_iterations_per_arm: %d (untimed, discarded)\n", WARMUP);
    printf("sampling: interleaved counterbalanced batches "
           "(batches=%d, batch_size=%d; even batches A-then-B, "
           "odd batches B-then-A)\n",
           BATCHES, BATCH_N);
    printf("scope: COARSE spot check only - median/mean comparison, "
           "not a constant-time proof\n");

    if (crypto_kem_keypair_derand(pk, sk, keypair_coins) != 0 ||
        crypto_kem_enc_derand(ct, ss, pk, enc_coins) != 0) {
        fprintf(stderr, "FATAL: setup failed\n");
        return 1;
    }
    if (crypto_kem_dec(ss2, ct, sk) != 0 ||
        memcmp(ss, ss2, CRYPTO_BYTES) != 0) {
        fprintf(stderr, "FATAL: round-trip failed\n");
        return 1;
    }
    printf("setup: round-trip OK\n");

    /* warm-up: untimed, discarded (caches, branch predictors, CPU
     * frequency settle before timed sampling starts) */
    for (i = 0; i < WARMUP; i++) {
        if (crypto_kem_dec(ss2, ct, sk) != 0) {
            fprintf(stderr, "FATAL: decaps failed in warm-up A\n");
            return 1;
        }
        randombytes(ct_rnd, sizeof(ct_rnd));
        if (crypto_kem_dec(ss2, ct_rnd, sk) != 0) {
            fprintf(stderr, "FATAL: decaps failed in warm-up B\n");
            return 1;
        }
    }

    for (b = 0; b < BATCHES; b++) {
        size_t base = b * BATCH_N;
        if ((b % 2) == 0) {
            /* even batch: A then B */
            for (j = 0; j < BATCH_N; j++) {
                t0 = bench_now_ns();
                if (crypto_kem_dec(ss2, ct, sk) != 0) {
                    fprintf(stderr, "FATAL: decaps failed in arm A\n");
                    return 1;
                }
                t_valid[base + j] = bench_now_ns() - t0;
            }
            for (j = 0; j < BATCH_N; j++) {
                randombytes(ct_rnd, sizeof(ct_rnd));
                t0 = bench_now_ns();
                if (crypto_kem_dec(ss2, ct_rnd, sk) != 0) {
                    fprintf(stderr, "FATAL: decaps failed in arm B\n");
                    return 1;
                }
                t_rejected[base + j] = bench_now_ns() - t0;
            }
        } else {
            /* odd batch: B then A (counterbalanced order) */
            for (j = 0; j < BATCH_N; j++) {
                randombytes(ct_rnd, sizeof(ct_rnd));
                t0 = bench_now_ns();
                if (crypto_kem_dec(ss2, ct_rnd, sk) != 0) {
                    fprintf(stderr, "FATAL: decaps failed in arm B\n");
                    return 1;
                }
                t_rejected[base + j] = bench_now_ns() - t0;
            }
            for (j = 0; j < BATCH_N; j++) {
                t0 = bench_now_ns();
                if (crypto_kem_dec(ss2, ct, sk) != 0) {
                    fprintf(stderr, "FATAL: decaps failed in arm A\n");
                    return 1;
                }
                t_valid[base + j] = bench_now_ns() - t0;
            }
        }
        printf("batch %zu: median_A_us=%.3f median_B_us=%.3f\n",
               b,
               batch_median(t_valid + base, BATCH_N) / 1000.0,
               batch_median(t_rejected + base, BATCH_N) / 1000.0);
    }

    qsort(t_valid, N, sizeof(uint64_t), cmp_u64);
    qsort(t_rejected, N, sizeof(uint64_t), cmp_u64);
    for (i = 0; i < N; i++) {
        mean_a += (double)t_valid[i];
        mean_b += (double)t_rejected[i];
    }
    mean_a /= (double)N;
    mean_b /= (double)N;
    med_a = (double)t_valid[N / 2];
    med_b = (double)t_rejected[N / 2];

    printf("arm A (valid ciphertext, same ct %d times):\n", N);
    printf("  median_us=%.3f mean_us=%.3f min_us=%.3f max_us=%.3f\n",
           med_a / 1000.0, mean_a / 1000.0, t_valid[0] / 1000.0,
           t_valid[N - 1] / 1000.0);
    printf("arm B (random ciphertext bytes, implicit rejection):\n");
    printf("  median_us=%.3f mean_us=%.3f min_us=%.3f max_us=%.3f\n",
           med_b / 1000.0, mean_b / 1000.0, t_rejected[0] / 1000.0,
           t_rejected[N - 1] / 1000.0);
    printf("median_ratio_B_over_A=%.4f\n", med_b / med_a);
    printf("mean_ratio_B_over_A=%.4f\n", mean_b / mean_a);
    /* Status semantics: PASS means this check completed and no median
     * timing difference outside +/-5% was detected at this resolution.
     * It is NOT a constant-time proof (see the header comment). A
     * detected difference fails the run so it cannot pass silently.
     * A FAIL is a measurement anomaly to investigate (per-batch
     * medians above, ambient load/drift, retained follow-up runs) —
     * not a prompt to rerun until green, and not by itself proof of a
     * secret-dependent leak. */
    {
        double ratio = med_b / med_a;
        if (ratio > 0.95 && ratio < 1.05) {
            printf("verdict: NO timing difference detected at this resolution "
                   "(median ratio within +/-5%%). Spot check only.\n");
            printf("status: PASS\n");
            return 0;
        }
        printf("verdict: TIMING DIFFERENCE DETECTED (median ratio outside "
               "+/-5%%) - investigate before any deployment use.\n");
        printf("status: FAIL\n");
        return 1;
    }
}
