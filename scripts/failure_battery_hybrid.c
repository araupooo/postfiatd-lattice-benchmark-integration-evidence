/* failure_battery_hybrid.c - hybrid-edge failure battery for the
 * concatenation combiners measured in bench_liboqs.c:
 *
 *   hybrid KEM: ML-KEM-768 + X25519, combined = SHA-256(ML-KEM ss || X25519 ss)
 *   hybrid SIG: ML-DSA-65 + Ed25519, signature = ML-DSA sig || Ed25519 sig,
 *               both components must verify
 *
 * Fully deterministic: ML-KEM uses the *_derand APIs with fixed coins,
 * ML-DSA uses det_randombytes.c (fixed-seed SHA-256 counter DRBG,
 * test-only), and the X25519/Ed25519 keys are OpenSSL raw keys from
 * fixed 32-byte seeds, so every byte printed (and every SHA-256 digest)
 * is reproducible.
 *
 * What is tested (each case must be DETECTED -- a combined-secret
 * mismatch, a verification failure, or an explicit combiner refusal):
 *   KEM: corrupted PQ ciphertext, tampered transmitted ephemeral public
 *        key, wrong ML-KEM decapsulation key, wrong X25519 recipient
 *        key, all-zero ephemeral public key, all-zero ciphertext,
 *        omitted classical component, omitted PQ component,
 *        classical-only fallback, PQ-only fallback;
 *   SIG: wrong Ed25519 key, flipped ML-DSA signature byte, flipped
 *        Ed25519 signature byte, "either verifies" policy (valid
 *        ML-DSA + invalid Ed25519 must NOT verify).
 *
 * This battery tests the combiner logic and its failure detection, not
 * the security of the concatenation combiner itself: the combiner is a
 * measurement vehicle, transcript-blind by construction, and is not
 * claimed to be a standardised combiner (e.g. X-Wing).
 *
 * SPDX-License-Identifier: MIT
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

#include "hybrid_parts.h"

/* Fixed coins: keypair coins are bytes 0x00..0x3f, encaps coins 0x00..0x1f. */
static uint8_t keypair_coins[64];
static uint8_t enc_coins[32];
/* Fixed seeds for the OpenSSL raw keys (test-only, public). */
static uint8_t x25519_recip_seed[32];
static uint8_t x25519_eph_seed[32];
static uint8_t x25519_wrong_seed[32];
static uint8_t ed25519_seed[32];
static uint8_t ed25519_wrong_seed[32];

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

/* Combiner policy: both components are required. Returns 0 on success,
 * -1 if either component is missing (length 0). */
static int
hybrid_combine(const uint8_t *ss_pq, size_t ss_pq_len,
               const uint8_t *ss_x, size_t ss_x_len, uint8_t out[32])
{
    uint8_t buf[64];
    if (ss_pq_len == 0 || ss_x_len == 0)
        return -1;
    if (ss_pq_len != 32 || ss_x_len != 32)
        return -1;
    memcpy(buf, ss_pq, 32);
    memcpy(buf + 32, ss_x, 32);
    SHA256(buf, 64, out);
    return 0;
}

static EVP_PKEY *
raw_priv(int type, const uint8_t *seed32)
{
    return EVP_PKEY_new_raw_private_key(type, NULL, seed32, 32);
}

static int
x25519_derive_raw(EVP_PKEY *priv, EVP_PKEY *peer_pub,
                  uint8_t *ss, size_t *sslen)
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

static int
ed25519_sign(EVP_PKEY *key, const uint8_t *msg, size_t msglen,
             uint8_t *sig, size_t *siglen)
{
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = 0;
    if (md == NULL)
        return 0;
    if (EVP_DigestSignInit(md, NULL, NULL, NULL, key) > 0 &&
        EVP_DigestSign(md, sig, siglen, msg, msglen) > 0)
        ok = 1;
    EVP_MD_CTX_free(md);
    return ok;
}

static int
ed25519_verify(EVP_PKEY *key, const uint8_t *msg, size_t msglen,
               const uint8_t *sig, size_t siglen)
{
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = 0;
    if (md == NULL)
        return 0;
    if (EVP_DigestVerifyInit(md, NULL, NULL, NULL, key) > 0 &&
        EVP_DigestVerify(md, sig, siglen, msg, msglen) > 0)
        ok = 1;
    EVP_MD_CTX_free(md);
    return ok;
}

/* Hybrid signature verify under the both-must-verify policy: returns 1
 * only if the ML-DSA component AND the Ed25519 component both verify. */
static int
hybrid_sig_verify(const uint8_t *msg, size_t msglen,
                  const uint8_t *sig_pq, size_t sig_pq_len,
                  const uint8_t *sig_ed, size_t sig_ed_len,
                  const uint8_t *pk_pq, EVP_PKEY *ed_key)
{
    if (hyb_sig_verify(sig_pq, sig_pq_len, msg, msglen, pk_pq) != 0)
        return 0;
    if (!ed25519_verify(ed_key, msg, msglen, sig_ed, sig_ed_len))
        return 0;
    return 1;
}

int
main(void)
{
    uint8_t pk[HYB_KEM_PK];
    uint8_t sk[HYB_KEM_SK];
    uint8_t sk_wrong[HYB_KEM_SK];
    uint8_t ct[HYB_KEM_CT];
    uint8_t ct_bad[HYB_KEM_CT];
    uint8_t ss[HYB_KEM_SS];
    uint8_t ss2[HYB_KEM_SS];
    uint8_t combined_e[32], combined_d[32], combined_bad[32];
    uint8_t x_ss_e[32], x_ss_d[32];
    size_t x_sslen;
    char hex[65];
    size_t i;
    int rc;

    EVP_PKEY *x_recip = NULL, *x_recip_pub = NULL, *x_eph = NULL;
    EVP_PKEY *x_wrong = NULL, *x_eph_pub = NULL;
    uint8_t eph_pub[32];
    size_t publen = 32;
    EVP_PKEY *ed_key = NULL, *ed_wrong = NULL;
    uint8_t sig_pq[HYB_SIG_BYTES];
    uint8_t sig_pq_bad[HYB_SIG_BYTES];
    uint8_t sig_ed[64];
    uint8_t sig_ed_bad[64];
    size_t sig_pq_len = 0, sig_ed_len = sizeof(sig_ed);
    uint8_t sig_pk[HYB_SIG_PK];
    uint8_t sig_sk[HYB_SIG_SK];
    uint8_t msg[64];

    for (i = 0; i < sizeof(keypair_coins); i++)
        keypair_coins[i] = (uint8_t)i;
    for (i = 0; i < sizeof(enc_coins); i++)
        enc_coins[i] = (uint8_t)i;
    for (i = 0; i < 32; i++) {
        x25519_recip_seed[i] = (uint8_t)(0x20 + i);
        x25519_eph_seed[i] = (uint8_t)(0x40 + i);
        x25519_wrong_seed[i] = (uint8_t)(0x60 + i);
        ed25519_seed[i] = (uint8_t)(0x80 + i);
        ed25519_wrong_seed[i] = (uint8_t)(0xa0 + i);
    }
    memset(msg, 0xA5, sizeof(msg));

    printf("implementation: pq-crystals/kyber + dilithium reference "
           "(KYBER_K=3, DILITHIUM_MODE=3) + OpenSSL X25519/Ed25519\n");
    printf("parameter_set: hybrid ML-KEM-768 + X25519, "
           "hybrid ML-DSA-65 + Ed25519\n");
    printf("commit: kyber %s, dilithium %s\n", KYBER_COMMIT,
           DILITHIUM_COMMIT);
    printf("determinism: keypair_derand coins 0x00..0x3f, enc_derand "
           "coins 0x00..0x1f; det_randombytes.c fixed-seed DRBG; "
           "X25519/Ed25519 raw keys from fixed seeds (test-only)\n");

    /* ---- setup: recipient keys, ephemeral key, hybrid KEM round-trip */
    rc = hyb_kem_keypair_derand(pk, sk, keypair_coins);
    if (rc != 0) {
        fprintf(stderr, "FATAL: keypair_derand failed\n");
        return 1;
    }
    /* a second, wrong ML-KEM keypair (different fixed coins) */
    {
        uint8_t wrong_coins[64];
        uint8_t pk_wrong[HYB_KEM_PK];
        for (i = 0; i < sizeof(wrong_coins); i++)
            wrong_coins[i] = (uint8_t)(0x40 + i);
        if (hyb_kem_keypair_derand(pk_wrong, sk_wrong, wrong_coins) != 0) {
            fprintf(stderr, "FATAL: wrong keypair_derand failed\n");
            return 1;
        }
    }
    x_recip = raw_priv(EVP_PKEY_X25519, x25519_recip_seed);
    x_eph = raw_priv(EVP_PKEY_X25519, x25519_eph_seed);
    x_wrong = raw_priv(EVP_PKEY_X25519, x25519_wrong_seed);
    if (!x_recip || !x_eph || !x_wrong) {
        fprintf(stderr, "FATAL: X25519 raw key creation failed\n");
        return 1;
    }
    if (EVP_PKEY_get_raw_public_key(x_recip, eph_pub, &publen) != 1 ||
        publen != 32) {
        fprintf(stderr, "FATAL: X25519 public export failed\n");
        return 1;
    }
    /* recipient public key object (imported, as a peer would receive it) */
    x_recip_pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                              eph_pub, 32);
    if (x_recip_pub == NULL) {
        fprintf(stderr, "FATAL: X25519 public import failed\n");
        return 1;
    }
    /* ephemeral public key, exported for transmission */
    publen = 32;
    if (EVP_PKEY_get_raw_public_key(x_eph, eph_pub, &publen) != 1 ||
        publen != 32) {
        fprintf(stderr, "FATAL: ephemeral public export failed\n");
        return 1;
    }
    x_eph_pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                            eph_pub, 32);
    if (x_eph_pub == NULL) {
        fprintf(stderr, "FATAL: ephemeral public import failed\n");
        return 1;
    }

    /* encaps side: ML-KEM encaps + X25519 derive (ephemeral, recipient pub) */
    rc = hyb_kem_enc_derand(ct, ss, pk, enc_coins);
    if (rc != 0) {
        fprintf(stderr, "FATAL: enc_derand failed\n");
        return 1;
    }
    x_sslen = sizeof(x_ss_e);
    if (!x25519_derive_raw(x_eph, x_recip_pub, x_ss_e, &x_sslen) ||
        x_sslen != 32) {
        fprintf(stderr, "FATAL: encaps X25519 derive failed\n");
        return 1;
    }
    if (hybrid_combine(ss, 32, x_ss_e, 32, combined_e) != 0) {
        fprintf(stderr, "FATAL: combiner refused valid inputs\n");
        return 1;
    }
    /* decaps side: ML-KEM decaps + X25519 derive (recipient priv,
     * imported ephemeral pub) */
    rc = hyb_kem_dec(ss2, ct, sk);
    if (rc != 0) {
        fprintf(stderr, "FATAL: decaps failed\n");
        return 1;
    }
    x_sslen = sizeof(x_ss_d);
    if (!x25519_derive_raw(x_recip, x_eph_pub, x_ss_d, &x_sslen) ||
        x_sslen != 32) {
        fprintf(stderr, "FATAL: decaps X25519 derive failed\n");
        return 1;
    }
    if (hybrid_combine(ss2, 32, x_ss_d, 32, combined_d) != 0) {
        fprintf(stderr, "FATAL: combiner refused valid inputs\n");
        return 1;
    }

    sha256_hex(combined_e, 32, hex);
    printf("sha256(combined_shared_secret) = %s\n", hex);
    sha256_hex(ss, 32, hex);
    printf("sha256(mlkem_shared_secret) = %s\n", hex);
    sha256_hex(x_ss_e, 32, hex);
    printf("sha256(x25519_shared_secret) = %s\n", hex);
    sha256_hex(ct, sizeof(ct), hex);
    printf("sha256(ciphertext) = %s\n", hex);
    sha256_hex(eph_pub, 32, hex);
    printf("sha256(ephemeral_public_key) = %s\n", hex);

    check("hybrid KEM round-trip: combined secrets match",
          memcmp(combined_e, combined_d, 32) == 0);

    /* ---- hybrid KEM negative edges: every corruption must be detected
     * (combined secret differs from the encapsulator's, or the combiner
     * refuses the input). */
    /* H1: corrupted ML-KEM ciphertext (bit flip) */
    memcpy(ct_bad, ct, sizeof(ct));
    ct_bad[100] ^= 0x01;
    rc = hyb_kem_dec(ss2, ct_bad, sk);
    check("corrupted ciphertext: decaps rc==0 (implicit rejection)",
          rc == 0);
    if (hybrid_combine(ss2, 32, x_ss_d, 32, combined_bad) != 0) {
        fprintf(stderr, "FATAL: combiner refused valid inputs\n");
        return 1;
    }
    check("corrupted ciphertext: combined secret differs (detected)",
          memcmp(combined_e, combined_bad, 32) != 0);
    /* H2: tampered transmitted ephemeral public key (bit flip) */
    {
        uint8_t eph_bad[32];
        EVP_PKEY *eph_bad_pub = NULL;
        uint8_t x_ss_bad[32];
        size_t l = sizeof(x_ss_bad);
        memcpy(eph_bad, eph_pub, 32);
        eph_bad[0] ^= 0x01;
        eph_bad_pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                  eph_bad, 32);
        check("tampered ephemeral public key: import succeeds",
              eph_bad_pub != NULL);
        if (eph_bad_pub != NULL) {
            int ok = x25519_derive_raw(x_recip, eph_bad_pub, x_ss_bad, &l);
            check("tampered ephemeral public key: combined secret differs "
                  "(detected)",
                  !ok || l != 32 ||
                      (hybrid_combine(ss, 32, x_ss_bad, 32, combined_bad) ==
                           0 &&
                       memcmp(combined_e, combined_bad, 32) != 0));
            EVP_PKEY_free(eph_bad_pub);
        }
    }
    /* H3: wrong ML-KEM decapsulation key */
    rc = hyb_kem_dec(ss2, ct, sk_wrong);
    check("wrong ML-KEM decapsulation key: decaps rc==0 (implicit "
          "rejection)",
          rc == 0);
    if (hybrid_combine(ss2, 32, x_ss_d, 32, combined_bad) != 0) {
        fprintf(stderr, "FATAL: combiner refused valid inputs\n");
        return 1;
    }
    check("wrong ML-KEM decapsulation key: combined secret differs "
          "(detected)",
          memcmp(combined_e, combined_bad, 32) != 0);
    /* H4: wrong X25519 recipient key */
    x_sslen = sizeof(x_ss_d);
    if (!x25519_derive_raw(x_wrong, x_eph_pub, x_ss_d, &x_sslen) ||
        x_sslen != 32) {
        fprintf(stderr, "FATAL: wrong-recipient derive failed\n");
        return 1;
    }
    if (hybrid_combine(ss, 32, x_ss_d, 32, combined_bad) != 0) {
        fprintf(stderr, "FATAL: combiner refused valid inputs\n");
        return 1;
    }
    check("wrong X25519 recipient key: combined secret differs (detected)",
          memcmp(combined_e, combined_bad, 32) != 0);
    /* H5/H6: omitted component -- the combiner refuses. */
    check("omitted classical component: combiner refuses (rc!=0)",
          hybrid_combine(ss, 32, NULL, 0, combined_bad) != 0);
    check("omitted PQ component: combiner refuses (rc!=0)",
          hybrid_combine(NULL, 0, x_ss_e, 32, combined_bad) != 0);
    /* H7/H8: single-component fallback is not the combined secret and
     * the combiner policy refuses it (both components required). */
    check("classical-only fallback: X25519 secret != combined secret",
          memcmp(x_ss_e, combined_e, 32) != 0);
    check("classical-only fallback: combiner refuses single component",
          hybrid_combine(NULL, 0, x_ss_e, 32, combined_bad) != 0);
    check("PQ-only fallback: ML-KEM secret != combined secret",
          memcmp(ss, combined_e, 32) != 0);
    check("PQ-only fallback: combiner refuses single component",
          hybrid_combine(ss, 32, NULL, 0, combined_bad) != 0);
    /* H13: all-zero ephemeral public key (broken classical component) */
    {
        uint8_t zero_pub[32];
        EVP_PKEY *zero_pub_key = NULL;
        uint8_t x_ss_bad[32];
        size_t l = sizeof(x_ss_bad);
        memset(zero_pub, 0, 32);
        zero_pub_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                   zero_pub, 32);
        check("all-zero ephemeral public key: import succeeds",
              zero_pub_key != NULL);
        if (zero_pub_key != NULL) {
            int ok = x25519_derive_raw(x_recip, zero_pub_key, x_ss_bad, &l);
            check("all-zero ephemeral public key: combined secret differs "
                  "or derive fails (detected)",
                  !ok || l != 32 ||
                      (hybrid_combine(ss, 32, x_ss_bad, 32, combined_bad) ==
                           0 &&
                       memcmp(combined_e, combined_bad, 32) != 0));
            EVP_PKEY_free(zero_pub_key);
        }
    }
    /* H14: all-zero ML-KEM ciphertext (broken PQ component) */
    memset(ct_bad, 0, sizeof(ct_bad));
    rc = hyb_kem_dec(ss2, ct_bad, sk);
    check("all-zero ciphertext: decaps rc==0 (implicit rejection)",
          rc == 0);
    /* restore the genuine X25519 secret for this comparison */
    x_sslen = sizeof(x_ss_d);
    if (!x25519_derive_raw(x_recip, x_eph_pub, x_ss_d, &x_sslen) ||
        x_sslen != 32) {
        fprintf(stderr, "FATAL: decaps X25519 derive failed\n");
        return 1;
    }
    if (hybrid_combine(ss2, 32, x_ss_d, 32, combined_bad) != 0) {
        fprintf(stderr, "FATAL: combiner refused valid inputs\n");
        return 1;
    }
    check("all-zero ciphertext: combined secret differs (detected)",
          memcmp(combined_e, combined_bad, 32) != 0);

    /* ---- hybrid signature setup + positive control */
    ed_key = raw_priv(EVP_PKEY_ED25519, ed25519_seed);
    ed_wrong = raw_priv(EVP_PKEY_ED25519, ed25519_wrong_seed);
    if (!ed_key || !ed_wrong) {
        fprintf(stderr, "FATAL: Ed25519 raw key creation failed\n");
        return 1;
    }
    rc = hyb_sig_keypair(sig_pk, sig_sk);
    if (rc != 0) {
        fprintf(stderr, "FATAL: ML-DSA keypair failed\n");
        return 1;
    }
    rc = hyb_sig_sign(sig_pq, &sig_pq_len, msg, sizeof(msg), sig_sk);
    if (rc != 0 || sig_pq_len != HYB_SIG_BYTES) {
        fprintf(stderr, "FATAL: ML-DSA sign failed\n");
        return 1;
    }
    sig_ed_len = sizeof(sig_ed);
    if (!ed25519_sign(ed_key, msg, sizeof(msg), sig_ed, &sig_ed_len) ||
        sig_ed_len != 64) {
        fprintf(stderr, "FATAL: Ed25519 sign failed\n");
        return 1;
    }
    sha256_hex(sig_pq, sig_pq_len, hex);
    printf("sha256(mldsa_signature) = %s\n", hex);
    sha256_hex(sig_ed, sig_ed_len, hex);
    printf("sha256(ed25519_signature) = %s\n", hex);

    check("hybrid signature round-trip: both components verify",
          hybrid_sig_verify(msg, sizeof(msg), sig_pq, sig_pq_len,
                            sig_ed, sig_ed_len, sig_pk, ed_key));

    /* ---- hybrid signature negative edges */
    check("wrong Ed25519 key: hybrid signature fails to verify",
          !hybrid_sig_verify(msg, sizeof(msg), sig_pq, sig_pq_len,
                             sig_ed, sig_ed_len, sig_pk, ed_wrong));
    memcpy(sig_pq_bad, sig_pq, sig_pq_len);
    sig_pq_bad[100] ^= 0x01;
    check("flipped ML-DSA signature byte: hybrid signature fails",
          !hybrid_sig_verify(msg, sizeof(msg), sig_pq_bad, sig_pq_len,
                             sig_ed, sig_ed_len, sig_pk, ed_key));
    memcpy(sig_ed_bad, sig_ed, sig_ed_len);
    sig_ed_bad[10] ^= 0x01;
    check("flipped Ed25519 signature byte: hybrid signature fails",
          !hybrid_sig_verify(msg, sizeof(msg), sig_pq, sig_pq_len,
                             sig_ed_bad, sig_ed_len, sig_pk, ed_key));
    check("'either verifies' policy rejected: valid ML-DSA + invalid "
          "Ed25519 must NOT verify",
          !hybrid_sig_verify(msg, sizeof(msg), sig_pq, sig_pq_len,
                             sig_ed_bad, sig_ed_len, sig_pk, ed_key));

    EVP_PKEY_free(x_recip);
    EVP_PKEY_free(x_recip_pub);
    EVP_PKEY_free(x_eph);
    EVP_PKEY_free(x_wrong);
    EVP_PKEY_free(x_eph_pub);
    EVP_PKEY_free(ed_key);
    EVP_PKEY_free(ed_wrong);

    printf("summary: %d PASS, %d FAIL\n", n_pass, n_fail);
    printf("status: %s\n", n_fail == 0 ? "PASS" : "FAIL");
    return n_fail == 0 ? 0 : 1;
}
