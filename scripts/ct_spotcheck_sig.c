/* ct_spotcheck_sig.c - fixed-vs-random verify timing spot check for the
 * pq-crystals Dilithium (ML-DSA) reference implementation.
 *
 * Built with -DDILITHIUM_MODE=3 (ML-DSA-65). Deterministic key and
 * signature (det_randombytes.c fixed-seed DRBG, test-only).
 *
 * Arm A ("valid"): verify the SAME valid signature N_ITER times.
 * Arm B ("rejected"): verify N_ITER signatures with one byte flipped
 * (verification rejects).
 *
 * COARSE spot check only: median/mean comparison on one machine, not a
 * constant-time proof. A ratio near 1.0 means no timing difference was
 * detected at this resolution.
 *
 * Sampling policy (noise-aware): a warm-up pass first (WARMUP untimed
 * iterations per arm, discarded), then the N_ITER timed iterations are
 * taken in interleaved, counterbalanced batches: BATCHES batches of
 * N_ITER/BATCHES samples each, even batches run arm A then arm B, odd
 * batches arm B then arm A, which reduces susceptibility to
 * order/drift confounding compared with all-A-then-all-B sampling.
 * Per-batch medians are printed and retained, so a later reader can see
 * drift instead of only a single pooled number. Repeated measurements
 * are retained, not discarded: a FAIL is a measurement anomaly to
 * investigate (re-run with the per-batch medians, check for ambient
 * load/drift, compare against the retained follow-ups), never "rerun
 * until green".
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

#if DILITHIUM_MODE != 3
#error "spot check is built for DILITHIUM_MODE=3 (ML-DSA-65)"
#endif

#define N_ITER 10000
#define WARMUP 1000
#define BATCHES 10
#define BATCH_N (N_ITER / BATCHES)
#define MSG_LEN 64

static uint64_t t_valid[N_ITER];
static uint64_t t_rejected[N_ITER];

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
    uint8_t sig[CRYPTO_BYTES];
    uint8_t sig_bad[CRYPTO_BYTES];
    uint8_t msg[MSG_LEN];
    size_t siglen = 0;
    size_t i, b, j;
    uint64_t t0;
    double mean_a = 0.0, mean_b = 0.0, med_a, med_b;

    memset(msg, 0xA5, sizeof(msg));

    printf("implementation: pq-crystals/dilithium reference "
           "(DILITHIUM_MODE=3)\n");
    printf("parameter_set: ML-DSA-65\n");
    printf("commit: %s\n", DILITHIUM_COMMIT);
    printf("iterations_per_arm: %d\n", N_ITER);
    printf("warmup_iterations_per_arm: %d (untimed, discarded)\n", WARMUP);
    printf("sampling: interleaved counterbalanced batches "
           "(batches=%d, batch_size=%d; even batches A-then-B, "
           "odd batches B-then-A)\n",
           BATCHES, BATCH_N);
    printf("scope: COARSE spot check only - median/mean comparison, "
           "not a constant-time proof\n");

    if (crypto_sign_keypair(pk, sk) != 0 ||
        crypto_sign_signature(sig, &siglen, msg, MSG_LEN, NULL, 0, sk) !=
            0 ||
        crypto_sign_verify(sig, siglen, msg, MSG_LEN, NULL, 0, pk) != 0) {
        fprintf(stderr, "FATAL: setup failed\n");
        return 1;
    }
    printf("setup: round-trip OK\n");

    memcpy(sig_bad, sig, siglen);
    sig_bad[100] ^= 0x01;

    /* warm-up: untimed, discarded (caches, branch predictors, CPU
     * frequency settle before timed sampling starts) */
    for (i = 0; i < WARMUP; i++) {
        if (crypto_sign_verify(sig, siglen, msg, MSG_LEN, NULL, 0, pk) !=
            0) {
            fprintf(stderr, "FATAL: verify failed in warm-up A\n");
            return 1;
        }
        if (crypto_sign_verify(sig_bad, siglen, msg, MSG_LEN, NULL, 0,
                               pk) == 0) {
            fprintf(stderr, "FATAL: corrupted signature accepted in "
                            "warm-up B\n");
            return 1;
        }
    }

    for (b = 0; b < BATCHES; b++) {
        size_t base = b * BATCH_N;
        if ((b % 2) == 0) {
            /* even batch: A then B */
            for (j = 0; j < BATCH_N; j++) {
                t0 = bench_now_ns();
                if (crypto_sign_verify(sig, siglen, msg, MSG_LEN, NULL,
                                       0, pk) != 0) {
                    fprintf(stderr, "FATAL: verify failed in arm A\n");
                    return 1;
                }
                t_valid[base + j] = bench_now_ns() - t0;
            }
            for (j = 0; j < BATCH_N; j++) {
                t0 = bench_now_ns();
                if (crypto_sign_verify(sig_bad, siglen, msg, MSG_LEN,
                                       NULL, 0, pk) == 0) {
                    fprintf(stderr, "FATAL: corrupted signature accepted "
                                    "in arm B\n");
                    return 1;
                }
                t_rejected[base + j] = bench_now_ns() - t0;
            }
        } else {
            /* odd batch: B then A (counterbalanced order) */
            for (j = 0; j < BATCH_N; j++) {
                t0 = bench_now_ns();
                if (crypto_sign_verify(sig_bad, siglen, msg, MSG_LEN,
                                       NULL, 0, pk) == 0) {
                    fprintf(stderr, "FATAL: corrupted signature accepted "
                                    "in arm B\n");
                    return 1;
                }
                t_rejected[base + j] = bench_now_ns() - t0;
            }
            for (j = 0; j < BATCH_N; j++) {
                t0 = bench_now_ns();
                if (crypto_sign_verify(sig, siglen, msg, MSG_LEN, NULL,
                                       0, pk) != 0) {
                    fprintf(stderr, "FATAL: verify failed in arm A\n");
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

    qsort(t_valid, N_ITER, sizeof(uint64_t), cmp_u64);
    qsort(t_rejected, N_ITER, sizeof(uint64_t), cmp_u64);
    for (i = 0; i < N_ITER; i++) {
        mean_a += (double)t_valid[i];
        mean_b += (double)t_rejected[i];
    }
    mean_a /= (double)N_ITER;
    mean_b /= (double)N_ITER;
    med_a = (double)t_valid[N_ITER / 2];
    med_b = (double)t_rejected[N_ITER / 2];

    printf("arm A (valid signature, same sig %d times):\n", N_ITER);
    printf("  median_us=%.3f mean_us=%.3f min_us=%.3f max_us=%.3f\n",
           med_a / 1000.0, mean_a / 1000.0, t_valid[0] / 1000.0,
           t_valid[N_ITER - 1] / 1000.0);
    printf("arm B (one byte flipped, verification rejects):\n");
    printf("  median_us=%.3f mean_us=%.3f min_us=%.3f max_us=%.3f\n",
           med_b / 1000.0, mean_b / 1000.0, t_rejected[0] / 1000.0,
           t_rejected[N_ITER - 1] / 1000.0);
    printf("median_ratio_B_over_A=%.4f\n", med_b / med_a);
    printf("mean_ratio_B_over_A=%.4f\n", mean_b / mean_a);
    /* Status semantics: PASS means this check completed and no median
     * timing difference outside +/-5% was detected at this resolution.
     * It is NOT a constant-time proof (see the header comment). A
     * detected difference fails the run so it cannot pass silently.
     * Note the scope: verification is a public-input operation, so
     * this says nothing about secret-key signing-side timing; and the
     * check targets the reference implementation only, not liboqs.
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
