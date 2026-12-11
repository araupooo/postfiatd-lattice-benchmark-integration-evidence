/* bench_liboqs.c - fixed-iteration benchmark of liboqs (the maintained
 * integration/prototyping library) ML-KEM / ML-DSA, plus ledger-relevant
 * hybrid combinations. Upstream states liboqs is not recommended for
 * production or sensitive data (README.md: "WE DO NOT CURRENTLY
 * RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT");
 * production readiness is unresolved -- liboqs is measured here as an
 * integration library, not a production approval.
 *
 *   hybrid KEM: ML-KEM-768 encaps/decaps combined with X25519
 *               (OpenSSL), shared secret = SHA-256(ML-KEM ss || X25519 ss)
 *   hybrid SIG: ML-DSA-65 sign/verify combined with Ed25519 (OpenSSL),
 *               signature = ML-DSA sig || Ed25519 sig, both must verify
 *
 * The combiner is a simple concatenation combiner for measurement only;
 * it is NOT a standardised combiner (e.g. X-Wing) and its security is
 * not claimed here. Timings are machine-specific.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <oqs/oqs.h>

#include "bench_common.h"

#define N_KEM 1000
#define N_SIG_KEYPAIR 500
#define N_SIG_SIGN 500
#define N_SIG_VERIFY 1000
#define N_HYB 500
#define MSG_LEN 64

static uint64_t t1[N_KEM];
static uint64_t t2[N_KEM];
static uint64_t t3[N_KEM];

static void
die(const char *what)
{
    fprintf(stderr, "FATAL: %s\n", what);
    exit(1);
}

static void
bench_kem(const char *name)
{
    OQS_KEM *kem = OQS_KEM_new(name);
    uint8_t *pk, *sk, *ct, *ss_e, *ss_d;
    size_t i;
    uint64_t t0;

    if (kem == NULL)
        die("OQS_KEM_new failed (algorithm not enabled?)");
    pk = malloc(kem->length_public_key);
    sk = malloc(kem->length_secret_key);
    ct = malloc(kem->length_ciphertext);
    ss_e = malloc(kem->length_shared_secret);
    ss_d = malloc(kem->length_shared_secret);
    if (!pk || !sk || !ct || !ss_e || !ss_d)
        die("malloc failed");

    printf("parameter_set: %s\n", name);
    printf("sizes_bytes: public_key=%zu secret_key=%zu ciphertext=%zu "
           "shared_secret=%zu\n",
           kem->length_public_key, kem->length_secret_key,
           kem->length_ciphertext, kem->length_shared_secret);
    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS)
        die("keypair failed");
    if (OQS_KEM_encaps(kem, ct, ss_e, pk) != OQS_SUCCESS)
        die("encaps failed");
    if (OQS_KEM_decaps(kem, ss_d, ct, sk) != OQS_SUCCESS)
        die("decaps failed");
    if (memcmp(ss_e, ss_d, kem->length_shared_secret) != 0)
        die("round-trip shared secrets differ");
    printf("round_trip: OK\n");

    for (i = 0; i < N_KEM; i++) {
        t0 = bench_now_ns();
        if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS)
            die("keypair failed in loop");
        t1[i] = bench_now_ns() - t0;
    }
    for (i = 0; i < N_KEM; i++) {
        t0 = bench_now_ns();
        if (OQS_KEM_encaps(kem, ct, ss_e, pk) != OQS_SUCCESS)
            die("encaps failed in loop");
        t2[i] = bench_now_ns() - t0;
    }
    for (i = 0; i < N_KEM; i++) {
        t0 = bench_now_ns();
        if (OQS_KEM_decaps(kem, ss_d, ct, sk) != OQS_SUCCESS)
            die("decaps failed in loop");
        t3[i] = bench_now_ns() - t0;
    }
    if (memcmp(ss_e, ss_d, kem->length_shared_secret) != 0)
        die("round-trip shared secrets differ after benchmark");

    bench_print_table_header();
    bench_print_row("keypair", t1, N_KEM);
    bench_print_row("encaps", t2, N_KEM);
    bench_print_row("decaps", t3, N_KEM);

    free(pk);
    free(sk);
    free(ct);
    free(ss_e);
    free(ss_d);
    OQS_KEM_free(kem);
}

static void
bench_sig(const char *name)
{
    OQS_SIG *sig = OQS_SIG_new(name);
    uint8_t *pk, *sk, *signature, msg[MSG_LEN];
    size_t siglen = 0;
    size_t i;
    uint64_t t0;

    if (sig == NULL)
        die("OQS_SIG_new failed (algorithm not enabled?)");
    memset(msg, 0xA5, sizeof(msg));
    pk = malloc(sig->length_public_key);
    sk = malloc(sig->length_secret_key);
    signature = malloc(sig->length_signature);
    if (!pk || !sk || !signature)
        die("malloc failed");

    printf("parameter_set: %s\n", name);
    printf("sizes_bytes: public_key=%zu secret_key=%zu signature=%zu\n",
           sig->length_public_key, sig->length_secret_key,
           sig->length_signature);
    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS)
        die("keypair failed");
    if (OQS_SIG_sign(sig, signature, &siglen, msg, MSG_LEN, sk) !=
        OQS_SUCCESS)
        die("sign failed");
    if (siglen != sig->length_signature)
        die("unexpected signature length");
    if (OQS_SIG_verify(sig, msg, MSG_LEN, signature, siglen, pk) !=
        OQS_SUCCESS)
        die("verify failed (round-trip)");
    printf("round_trip: OK\n");

    for (i = 0; i < N_SIG_KEYPAIR; i++) {
        t0 = bench_now_ns();
        if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS)
            die("keypair failed in loop");
        t1[i] = bench_now_ns() - t0;
    }
    for (i = 0; i < N_SIG_SIGN; i++) {
        t0 = bench_now_ns();
        if (OQS_SIG_sign(sig, signature, &siglen, msg, MSG_LEN, sk) !=
            OQS_SUCCESS)
            die("sign failed in loop");
        t2[i] = bench_now_ns() - t0;
    }
    for (i = 0; i < N_SIG_VERIFY; i++) {
        t0 = bench_now_ns();
        if (OQS_SIG_verify(sig, msg, MSG_LEN, signature, siglen, pk) !=
            OQS_SUCCESS)
            die("verify failed in loop");
        t3[i] = bench_now_ns() - t0;
    }

    bench_print_table_header();
    bench_print_row("keypair", t1, N_SIG_KEYPAIR);
    bench_print_row("sign", t2, N_SIG_SIGN);
    bench_print_row("verify", t3, N_SIG_VERIFY);

    free(pk);
    free(sk);
    free(signature);
    OQS_SIG_free(sig);
}

/* --- hybrid KEM: ML-KEM-768 + X25519 ---
 *
 * Protocol measured (a real KEM-shaped hybrid round-trip):
 *   - recipient long-term keypair: ML-KEM-768 (pk, sk) + static X25519
 *     keypair (x_priv, x_pub; x_pub is the recipient's published key);
 *   - encapsulation: fresh ephemeral X25519 keypair per encapsulation;
 *     the ephemeral PUBLIC key (32 bytes) is exported -- that is the
 *     value actually transmitted -- and the X25519 secret is derived
 *     from (ephemeral private, recipient public);
 *   - decapsulation: the transmitted ephemeral public key is IMPORTED
 *     (no key generation on the decaps side); the X25519 secret is
 *     derived from (recipient private, imported ephemeral public);
 *   - combined secret = SHA-256(ML-KEM ss || X25519 ss), compared in
 *     full for every timed iteration. The round-trip check therefore
 *     validates the combined secret, not only the ML-KEM component.
 *
 * The combiner is a simple concatenation combiner for measurement only;
 * it is NOT a standardised combiner (e.g. X-Wing) and its security is
 * not claimed here. The combiner is transcript-blind by construction;
 * see the report for the downgrade analysis.
 */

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
x25519_export_pub(EVP_PKEY *key, uint8_t *pub, size_t *publen)
{
    return EVP_PKEY_get_raw_public_key(key, pub, publen) == 1;
}

static EVP_PKEY *
x25519_import_pub(const uint8_t *pub, size_t publen)
{
    return EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pub, publen);
}

static int
x25519_derive(EVP_PKEY *priv, EVP_PKEY *peer_pub, uint8_t *ss, size_t *sslen)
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

#define N_HYB_CT 1088 /* ML-KEM-768 ciphertext bytes */

static void
bench_hybrid_kem(void)
{
    OQS_KEM *kem = OQS_KEM_new("ML-KEM-768");
    uint8_t *pk, *sk;
    /* Per-iteration transmitted values, so decapsulation uses exactly
     * what encapsulation sent: the ciphertext and the ephemeral public
     * key. Combined secrets are stored per iteration and compared in
     * full after the timing loops. */
    static uint8_t ct[N_HYB][N_HYB_CT];
    static uint8_t eph_pub[N_HYB][32];
    static uint8_t combined_e[N_HYB][32];
    static uint8_t combined_d[N_HYB][32];
    uint8_t ss_e[32], ss_d[32];
    EVP_PKEY *x_priv = NULL, *x_pub = NULL;
    uint8_t x_ss[32];
    size_t x_sslen = sizeof(x_ss);
    size_t i;
    uint64_t t0;

    if (kem == NULL)
        die("OQS_KEM_new ML-KEM-768 failed");
    pk = malloc(kem->length_public_key);
    sk = malloc(kem->length_secret_key);
    if (!pk || !sk)
        die("malloc failed");
    if (kem->length_ciphertext != N_HYB_CT ||
        kem->length_shared_secret != 32)
        die("unexpected ML-KEM-768 sizes");

    printf("parameter_set: hybrid ML-KEM-768 + X25519 "
           "(concat combiner, SHA-256)\n");
    printf("sizes_bytes: pq_public_key=%zu pq_ciphertext=%zu "
           "x25519_public_key=32 x25519_shared_secret=32 "
           "combined_shared_secret=32\n",
           kem->length_public_key, kem->length_ciphertext);

    /* one combined keypair: ML-KEM keypair + recipient static X25519 */
    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS)
        die("keypair failed");
    x_priv = x25519_keygen();
    if (x_priv == NULL)
        die("X25519 keygen failed");
    {
        size_t publen = 32;
        uint8_t pub[32];
        if (!x25519_export_pub(x_priv, pub, &publen) || publen != 32)
            die("X25519 public export failed");
        x_pub = x25519_import_pub(pub, 32);
        if (x_pub == NULL)
            die("X25519 public import failed");
    }

    /* hybrid-keypair timing: fresh recipient keypair per iteration */
    for (i = 0; i < N_HYB; i++) {
        size_t publen = 32;
        uint8_t pub[32];
        t0 = bench_now_ns();
        if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS)
            die("keypair failed in loop");
        EVP_PKEY_free(x_priv);
        EVP_PKEY_free(x_pub);
        x_priv = x25519_keygen();
        if (x_priv == NULL)
            die("X25519 keygen failed in loop");
        if (!x25519_export_pub(x_priv, pub, &publen) || publen != 32)
            die("X25519 public export failed in loop");
        x_pub = x25519_import_pub(pub, 32);
        if (x_pub == NULL)
            die("X25519 public import failed in loop");
        t1[i] = bench_now_ns() - t0;
    }
    /* hybrid-encaps timing: ML-KEM encaps + fresh ephemeral X25519
     * keypair; the ephemeral public key is exported (transmitted). */
    for (i = 0; i < N_HYB; i++) {
        uint8_t buf[64];
        EVP_PKEY *eph = NULL;
        size_t publen = 32;
        t0 = bench_now_ns();
        if (OQS_KEM_encaps(kem, ct[i], ss_e, pk) != OQS_SUCCESS)
            die("encaps failed in loop");
        eph = x25519_keygen();
        if (eph == NULL)
            die("X25519 keygen failed in loop");
        if (!x25519_export_pub(eph, eph_pub[i], &publen) || publen != 32)
            die("X25519 ephemeral export failed in loop");
        x_sslen = sizeof(x_ss);
        if (!x25519_derive(eph, x_pub, x_ss, &x_sslen))
            die("X25519 derive failed in loop");
        EVP_PKEY_free(eph);
        memcpy(buf, ss_e, 32);
        memcpy(buf + 32, x_ss, x_sslen);
        SHA256(buf, 32 + x_sslen, combined_e[i]);
        t2[i] = bench_now_ns() - t0;
    }
    /* hybrid-decaps timing: ML-KEM decaps + IMPORT of the transmitted
     * ephemeral public key (no key generation on this side) + derive. */
    for (i = 0; i < N_HYB; i++) {
        uint8_t buf[64];
        EVP_PKEY *eph_pub_key = NULL;
        t0 = bench_now_ns();
        if (OQS_KEM_decaps(kem, ss_d, ct[i], sk) != OQS_SUCCESS)
            die("decaps failed in loop");
        eph_pub_key = x25519_import_pub(eph_pub[i], 32);
        if (eph_pub_key == NULL)
            die("X25519 ephemeral import failed in loop");
        x_sslen = sizeof(x_ss);
        if (!x25519_derive(x_priv, eph_pub_key, x_ss, &x_sslen))
            die("X25519 derive failed in loop");
        EVP_PKEY_free(eph_pub_key);
        memcpy(buf, ss_d, 32);
        memcpy(buf + 32, x_ss, x_sslen);
        SHA256(buf, 32 + x_sslen, combined_d[i]);
        t3[i] = bench_now_ns() - t0;
    }
    /* Full combined-secret comparison, every timed iteration. */
    for (i = 0; i < N_HYB; i++) {
        if (memcmp(combined_e[i], combined_d[i], 32) != 0)
            die("round-trip combined secrets differ");
    }
    printf("round_trip: OK (combined secrets match, %d/%d iterations)\n",
           N_HYB, N_HYB);

    bench_print_table_header();
    bench_print_row("hybrid-keypair", t1, N_HYB);
    bench_print_row("hybrid-encaps", t2, N_HYB);
    bench_print_row("hybrid-decaps", t3, N_HYB);

    EVP_PKEY_free(x_priv);
    EVP_PKEY_free(x_pub);
    free(pk);
    free(sk);
    OQS_KEM_free(kem);
}

/* --- hybrid SIG: ML-DSA-65 + Ed25519 --- */

static EVP_PKEY *
ed25519_keygen(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *key = NULL;
    if (ctx == NULL)
        return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_keygen(ctx, &key) <= 0)
        key = NULL;
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void
bench_hybrid_sig(void)
{
    OQS_SIG *sig = OQS_SIG_new("ML-DSA-65");
    uint8_t *pk, *sk, *signature, msg[MSG_LEN];
    EVP_PKEY *ed_key = NULL;
    uint8_t ed_sig[64];
    size_t ed_siglen = sizeof(ed_sig);
    size_t siglen = 0;
    size_t i;
    uint64_t t0;

    if (sig == NULL)
        die("OQS_SIG_new ML-DSA-65 failed");
    memset(msg, 0xA5, sizeof(msg));
    pk = malloc(sig->length_public_key);
    sk = malloc(sig->length_secret_key);
    signature = malloc(sig->length_signature);
    if (!pk || !sk || !signature)
        die("malloc failed");

    printf("parameter_set: hybrid ML-DSA-65 + Ed25519 "
           "(concatenated signatures, both must verify)\n");
    printf("sizes_bytes: pq_public_key=%zu pq_signature=%zu "
           "ed25519_public_key=32 ed25519_signature=64 "
           "combined_signature=%zu\n",
           sig->length_public_key, sig->length_signature,
           sig->length_signature + 64);

    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS)
        die("keypair failed");
    ed_key = ed25519_keygen();
    if (ed_key == NULL)
        die("Ed25519 keygen failed");

    for (i = 0; i < N_SIG_KEYPAIR; i++) {
        t0 = bench_now_ns();
        if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS)
            die("keypair failed in loop");
        EVP_PKEY_free(ed_key);
        ed_key = ed25519_keygen();
        if (ed_key == NULL)
            die("Ed25519 keygen failed in loop");
        t1[i] = bench_now_ns() - t0;
    }
    for (i = 0; i < N_SIG_SIGN; i++) {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        size_t l = sizeof(ed_sig);
        t0 = bench_now_ns();
        if (OQS_SIG_sign(sig, signature, &siglen, msg, MSG_LEN, sk) !=
            OQS_SUCCESS)
            die("sign failed in loop");
        if (EVP_DigestSignInit(md, NULL, NULL, NULL, ed_key) <= 0 ||
            EVP_DigestSign(md, ed_sig, &l, msg, MSG_LEN) <= 0)
            die("Ed25519 sign failed in loop");
        ed_siglen = l;
        EVP_MD_CTX_free(md);
        t2[i] = bench_now_ns() - t0;
    }
    for (i = 0; i < N_SIG_VERIFY; i++) {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        t0 = bench_now_ns();
        if (OQS_SIG_verify(sig, msg, MSG_LEN, signature, siglen, pk) !=
            OQS_SUCCESS)
            die("verify failed in loop");
        if (EVP_DigestVerifyInit(md, NULL, NULL, NULL, ed_key) <= 0 ||
            EVP_DigestVerify(md, ed_sig, ed_siglen, msg, MSG_LEN) <= 0)
            die("Ed25519 verify failed in loop");
        EVP_MD_CTX_free(md);
        t3[i] = bench_now_ns() - t0;
    }
    printf("round_trip: OK\n");

    bench_print_table_header();
    bench_print_row("hybrid-keypair", t1, N_SIG_KEYPAIR);
    bench_print_row("hybrid-sign", t2, N_SIG_SIGN);
    bench_print_row("hybrid-verify", t3, N_SIG_VERIFY);

    EVP_PKEY_free(ed_key);
    free(pk);
    free(sk);
    free(signature);
    OQS_SIG_free(sig);
}

int
main(void)
{
    OQS_init();
    printf("implementation: liboqs %s\n", OQS_VERSION_TEXT);
    printf("commit: %s\n", LIBOQS_COMMIT);
    printf("iterations: kem=%d sig_keypair=%d sig_sign=%d sig_verify=%d "
           "hybrid=%d message_len=%d\n",
           N_KEM, N_SIG_KEYPAIR, N_SIG_SIGN, N_SIG_VERIFY, N_HYB, MSG_LEN);

    bench_kem("ML-KEM-512");
    bench_kem("ML-KEM-768");
    bench_kem("ML-KEM-1024");
    bench_sig("ML-DSA-44");
    bench_sig("ML-DSA-65");
    bench_sig("ML-DSA-87");
    bench_hybrid_kem();
    bench_hybrid_sig();

    printf("status: PASS\n");
    OQS_destroy();
    return 0;
}
