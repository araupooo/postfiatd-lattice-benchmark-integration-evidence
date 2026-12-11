/* x25519_timing.c - standalone X25519 keypair-generation and derive
 * timing through the same OpenSSL EVP calls the hybrid benchmark uses.
 *
 * Purpose: substantiate the classical-component cost behind the hybrid
 * ML-KEM-768 + X25519 timings in benchmark_liboqs.log. The hybrid
 * encaps does one fresh ephemeral X25519 keypair generation plus one
 * derive per encapsulation; the hybrid decaps does one derive. This
 * harness times exactly those two operations, 500 iterations each,
 * with the same EVP call sequence as bench_liboqs.c.
 *
 * Timing log only (values vary per run); not covered by SHA256SUMS.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "bench_common.h"

#define N 500

static uint64_t t_keygen[N];
static uint64_t t_derive[N];

static void
die(const char *msg)
{
    fprintf(stderr, "FATAL: %s\n", msg);
    exit(1);
}

static EVP_PKEY *
x25519_keygen(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY *key = NULL;
    if (ctx == NULL)
        return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_keygen(ctx, &key) <= 0)
        key = NULL;
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int
x25519_derive(EVP_PKEY *priv, EVP_PKEY *peer_pub, uint8_t *ss,
              size_t *sslen)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
    int ok = 0;
    if (ctx == NULL)
        return 0;
    if (EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_derive_set_peer(ctx, peer_pub) > 0 &&
        EVP_PKEY_derive(ctx, ss, sslen) > 0)
        ok = 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

int
main(void)
{
    EVP_PKEY *a_priv = NULL, *a_pub = NULL, *b_priv = NULL, *b_pub = NULL;
    uint8_t pub[32], ss[32], ss_rev[32];
    size_t publen, sslen, sslen_rev;
    size_t i;
    uint64_t t0;

    printf("implementation: OpenSSL EVP X25519 (same calls as the "
           "hybrid benchmark in bench_liboqs.c)\n");
    printf("openssl: %s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("iterations: keygen=%d derive=%d\n", N, N);
    printf("sizes_bytes: public_key=32 secret=32\n");

    a_priv = x25519_keygen();
    b_priv = x25519_keygen();
    if (a_priv == NULL || b_priv == NULL)
        die("X25519 keygen failed in setup");
    publen = sizeof(pub);
    if (EVP_PKEY_get_raw_public_key(a_priv, pub, &publen) != 1)
        die("X25519 public export failed in setup");
    a_pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub,
                                        publen);
    publen = sizeof(pub);
    if (EVP_PKEY_get_raw_public_key(b_priv, pub, &publen) != 1)
        die("X25519 public export failed in setup");
    b_pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub,
                                        publen);
    if (a_pub == NULL || b_pub == NULL)
        die("X25519 public import failed in setup");
    /* Both directions must derive the same shared secret: a_priv
     * with b_pub, and b_priv with a_pub. Comparing the full 32-byte
     * secrets (not just the return code or length) is what makes this
     * a genuine round-trip check rather than a one-way derive smoke
     * test. */
    sslen = sizeof(ss);
    sslen_rev = sizeof(ss_rev);
    if (!x25519_derive(a_priv, b_pub, ss, &sslen) || sslen != 32)
        die("X25519 derive failed in setup");
    if (!x25519_derive(b_priv, a_pub, ss_rev, &sslen_rev) ||
        sslen_rev != 32)
        die("X25519 reverse derive failed in setup");
    if (memcmp(ss, ss_rev, 32) != 0)
        die("X25519 derived secrets disagree in setup");
    printf("setup: round-trip OK (both derives agree, 32/32 bytes)\n");

    for (i = 0; i < N; i++) {
        EVP_PKEY *tmp;
        t0 = bench_now_ns();
        tmp = x25519_keygen();
        t_keygen[i] = bench_now_ns() - t0;
        if (tmp == NULL)
            die("X25519 keygen failed");
        EVP_PKEY_free(tmp);
    }
    for (i = 0; i < N; i++) {
        t0 = bench_now_ns();
        sslen = sizeof(ss);
        if (!x25519_derive(a_priv, b_pub, ss, &sslen) || sslen != 32)
            die("X25519 derive failed");
        t_derive[i] = bench_now_ns() - t0;
    }

    printf("%-28s %6s %12s %12s %12s %12s %12s\n", "operation", "n",
           "min_us", "mean_us", "median_us", "p95_us", "max_us");
    bench_print_row("x25519-keygen", t_keygen, N);
    bench_print_row("x25519-derive", t_derive, N);
    printf("status: PASS\n");
    EVP_PKEY_free(a_priv);
    EVP_PKEY_free(a_pub);
    EVP_PKEY_free(b_priv);
    EVP_PKEY_free(b_pub);
    return 0;
}
