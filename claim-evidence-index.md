# Claim–Evidence Index

Every substantive claim in `benchmark-report.md` and
`integration-decision-record.md`, mapped to the script and unedited
output that produced it, or to the pinned primary source that states it.
Log hashes are the full SHA-256 values from `scripts/outputs/SHA256SUMS`
(deterministic logs). Timing logs do not print their own digests and
are not self-hashed: timing artifacts are protected by the immutable
publication commit, not by this manifest (see `run_all.sh` digest
policy). Timing values are machine-specific and differ per run; only
the shipped reference-run values are cited in the report.

Deterministic logs (digest-verified by `run_all.sh --verify-digests`):

| Log | SHA-256 |
|---|---|
| `scripts/outputs/kat_check.log` | `07ed74cef643ab62b42cd3f7c3e30d9f06a5e5da9dff3334c8f6f3098668df26` |
| `scripts/outputs/failure_battery_kem.log` | `67501128c72d69ab2582403db515c1323d38dbff95000ebe1a496860dca0e7cf` |
| `scripts/outputs/failure_battery_sig.log` | `2b1952cf068b116726bfed69a07cff5d3f75203100990f2cf484a9c36b354fd2` |
| `scripts/outputs/failure_battery_hybrid.log` | `f48d9de11acfab29272e1871d90c4f66b54b7fcf431ef13b1dc3448ee5ff90af` |

## 1. Measured claims (script + unedited output)

| # | Claim | Evidence |
|---|---|---|
| M-1 | ML-KEM-512/768/1024 reference timings (keypair/encaps/decaps, median/p95) and sizes 800/1184/1568 pk, 1632/2400/3168 sk, 768/1088/1568 ct | `scripts/bench_ref_kem.c`, `scripts/outputs/benchmark_ref.log` |
| M-2 | ML-DSA-44/65/87 reference timings (keypair/sign/verify, median/p95) and sizes 1312/1952/2592 pk, 2560/4032/4896 sk, 2420/3309/4627 sig | `scripts/bench_ref_sig.c`, `scripts/outputs/benchmark_ref.log` |
| M-3 | liboqs 0.16.0 timings for all six parameter sets, and ~6.7x (ML-KEM-768 decaps) / ~4.6x (ML-DSA-65 verify) speed-up over the reference | `scripts/bench_liboqs.c`, `scripts/outputs/benchmark_liboqs.log` |
| M-4 | Hybrid ML-KEM-768+X25519 timings (median encaps 128.032 µs, decaps 82.409 µs; p95 154.582 / 93.981 µs) and sizes (ct 1088+32, combined ss 32); full combined secret compared for all 500 iterations, round trip OK | `scripts/bench_liboqs.c`, `scripts/outputs/benchmark_liboqs.log` |
| M-5 | Hybrid ML-DSA-65+Ed25519 timings (median sign 170.375 µs, verify 182.734 µs) and combined signature 3,373 B | `scripts/bench_liboqs.c`, `scripts/outputs/benchmark_liboqs.log` |
| M-6 | ML-DSA sign p95 ≈ 3x median (reference ML-DSA-65: 778.328 µs median, 2472.481 µs p95) | `scripts/outputs/benchmark_ref.log`, `scripts/outputs/benchmark_liboqs.log` |
| M-7 | All six KAT single-count and all-count hashes match liboqs `kats.json`; pq-crystals count-0 blocks byte-identical to liboqs single output | `scripts/kat_check.sh`, `scripts/outputs/kat_check.log` (sha256 `07ed74ce…`); KAT hashes: ML-KEM-512 single `c70041a761e01cd6426fa60e9fd6a4412c2be817386c8d0f3334898082512782`, ML-KEM-768 single `5352539586b6c3df58be6158a6250aeff402bd73060b0a3de68850ac074c17c3`, ML-KEM-1024 single `f580d851e5fb27e6876e5e203fa18be4cdbfd49e05d48fec3d3992c8f43a13e6`, ML-DSA-44 single `9a196e7fb32fbc93757dc2d8dc1924460eab66303c0c08aeb8b798fb8d8f8cf3`, ML-DSA-65 single `7cb96242eac9907a55b5c84c202f0ebd552419c50b2e986dc2e28f07ecebf072`, ML-DSA-87 single `4537905d2aabcf302fab2f242baed293459ecda7c230e6a67063b02c7e2840ed` |
| M-8 | ML-KEM-768 failure battery: 31 checks, 31 PASS — bit flips, all-zero/all-0xFF ciphertexts decapsulate with rc=0 to a different shared secret; truncated/oversized ciphertexts and wrong-length decapsulation keys refused by the `checked_decaps()` wrapper before the fixed-buffer API | `scripts/failure_battery_kem.c`, `scripts/outputs/failure_battery_kem.log` (sha256 `67501128…`); artifact hashes in-log, e.g. sha256(public_key) `0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9` |
| M-9 | KEM API does not authenticate keys: encaps with all-zero public key returns rc=0 | `scripts/outputs/failure_battery_kem.log`, OBSERVED line |
| M-10 | ML-DSA-65 failure battery: 23 checks, 23 PASS — malformed/truncated/oversized signatures rejected; 256-byte context refused; context mismatch rejected | `scripts/failure_battery_sig.c`, `scripts/outputs/failure_battery_sig.log` (sha256 `2b1952cf…`); artifact hashes in-log, e.g. sha256(signature) `5b908260163641bcc3131f32a0f78b346a9250ce01c51c322637c995bf2904d0` |
| M-11 | Constant-time spot check: ML-KEM-768 decaps median ratio 1.0004 (20,000/arm); ML-DSA-65 verify median ratio 0.9998 (10,000/arm); no difference detected at this resolution. Sampling is noise-aware (warm-up, interleaved counterbalanced A/B batches, per-batch medians retained). One measurement anomaly is on record: during independent pre-submit review a second full run failed the KEM spot check under the old all-A-then-all-B sampling (ratio 0.9344) while three bounded follow-ups passed (1.0007 / 0.9958 / 1.0036); the failure was retained and the sampling changed. The revised sampling was exercised in the two neutral-path re-runs (ratios 1.0018 / 0.9930 and 1.0006 / 0.9935, both PASS — see `two-run-comparison.txt`). Revised-sampling per-batch logs are now shipped separately, with all ten batch rows each: `scripts/outputs/ct_spotcheck_kem_batches.log` (sha256 `145e6c8ffad5fc8270fb422dd2c010e5490b08017ec39beeffb3e57a1b2cb80a`, median ratio 1.0002, standalone run `20261211T173802Z-14087`) and `scripts/outputs/ct_spotcheck_sig_batches.log` (sha256 `ed4058e4cdd73ad933bcf58252b6c5d69d56fe42adec479f832a0a4d8c1342b2`, median ratio 0.9993, standalone run `20261211T173808Z-14087`). The `ct_spotcheck_*.log` files above remain the original reference run's (old sampling, no batch rows), kept with that provenance | `scripts/ct_spotcheck_kem.c`, `scripts/ct_spotcheck_sig.c`, `scripts/outputs/ct_spotcheck_kem.log`, `scripts/outputs/ct_spotcheck_sig.log`, `scripts/outputs/ct_spotcheck_kem_batches.log`, `scripts/outputs/ct_spotcheck_sig_batches.log` |
| M-12 | Environment: AMD EPYC 9D25, Ubuntu 24.04, kernel 7.0.0-56-generic, gcc 13.3.0, OpenSSL 3.0.13, cmake 3.28.3; liboqs effective build config (compiler `/usr/bin/cc`, base `CMAKE_C_FLAGS` none set, `CMAKE_C_FLAGS_RELEASE=-O3 -DNDEBUG`, `OQS_DIST_BUILD=ON` — configured runtime CPU dispatch + available CPU features (AVX2 present); the implementation actually selected per operation was not observed) | `scripts/outputs/environment.txt` |
| M-13 | Two consecutive full runs from a neutral technical-only build path produced byte-identical `SHA256SUMS` (run_ids `20261211T174641Z-21694` and `20261211T174720Z-22779`); per-run deterministic hashes are recorded in `two-run-comparison.txt` | `scripts/outputs/run_all_run1.log`, `scripts/outputs/run_all_run2.log`, `scripts/outputs/two-run-comparison.txt` (transcripts of two consecutive `run_all.sh --verify-digests` runs and their `SHA256SUMS` diff) |
| M-15 | Standalone X25519 timing through the same OpenSSL EVP calls as the hybrid benchmark: keypair-generation median 53.470 µs, derive median 56.615 µs (500 iterations each; cross-run range keypair 53.290–53.620 µs, derive 56.595–57.586 µs over four standalone runs with the updated two-direction setup check, all four logs shipped). Setup now derives in both directions (a_priv×b_pub and b_priv×a_pub) and compares the full 32-byte shared secrets before timing | `scripts/x25519_timing.c`, `scripts/outputs/x25519_timing.log` (sha256 `c597b53d2f2c98c5c0dc9e2e79048b1fef797054d514a09c8facb05ae7a2a111`), `scripts/outputs/x25519_timing_run2.log` (sha256 `829e946b9bd650332d71aae63f6c266a1bc1382b214d53d4837ef2b498209e07`, 20261211T175903Z, medians 53.620/57.586), `scripts/outputs/x25519_timing_run3.log` (sha256 `0def0f19295cb34190c5833136ac081dbd6f016319e9177288af3ba036334455`, 20261211T175904Z, medians 53.290/56.625), `scripts/outputs/x25519_timing_run4.log` (sha256 `ab3f1d23b55b6fda7312774d465c2f9fff0d313e2f444d82513f5ce0c316ba03`, 20261211T175904Z, medians 53.540/56.595) |
| M-14 | Hybrid-edge failure battery: 23 checks, 23 PASS — corrupted PQ ciphertext, tampered ephemeral public key, wrong ML-KEM secret key, wrong X25519 recipient key, all-zero ephemeral public key, all-zero ciphertext, omitted classical/PQ component (combiner refuses), classical-only and PQ-only fallback (refused), wrong Ed25519 key, flipped ML-DSA/Ed25519 signature bytes; "either component verifies" policy rejected | `scripts/failure_battery_hybrid.c`, `scripts/outputs/failure_battery_hybrid.log` (sha256 `f48d9de1…`); ML-KEM ss hash `0118707c…` and ct hash `39826fe4…` match the KEM battery; ML-DSA sig hash `5b908260…` matches the SIG battery |

## 2. Standards claims (primary source)

| # | Claim | Evidence |
|---|---|---|
| S-1 | ML-KEM parameter sets (Table 2, §8) and sizes (Table 3, §8): pk 800/1184/1568, sk 1632/2400/3168, ct 768/1088/1568, ss 32 | FIPS 203, §8, Tables 2–3 (NIST CSRC, `NIST.FIPS.203.pdf`, sha256 `fe1f12f3…`) |
| S-2 | Decapsulation failure rates 2^-138.8 / 2^-164.8 / 2^-174.8 for ML-KEM-512/768/1024 | FIPS 203, §3.2, Table 1 |
| S-3 | Implicit rejection: decapsulation of an invalid ciphertext returns a hash of the ciphertext with the secret rejection value `z`, with no error signal (Algorithm 18, §6.3) | FIPS 203, §6.3, Algorithm 18 |
| S-4 | ML-DSA parameter sets (Table 1, §4) and sizes (Table 2, §4): pk 1312/1952/2592, sk 2560/4032/4896, sig 2420/3309/4627 | FIPS 204, §4, Tables 1–2 (NIST CSRC, `NIST.FIPS.204.pdf`, sha256 `57239b9f…`) |
| S-5 | Expected signing repetitions 4.25 / 5.1 / 3.85 for ML-DSA-44/65/87 | FIPS 204, Table 1 |
| S-6 | ML-DSA context string is "a byte string of 255 or fewer bytes" | FIPS 204, Algorithm 2 (ML-DSA.Sign) |
| S-7 | Hedged vs deterministic signing: the hedged variant is the FIPS 204 default (§3.4) and is what was measured here — the pinned `dilithium/ref/config.h:5` defines `DILITHIUM_RANDOMIZED_SIGNING`, so the reference benchmarks sign hedged; the deterministic variant is opt-in; only the hedged variant is needed for interoperability; the hedged randomness `rnd` is covered by §3.6.1 (ideally from an approved RBG; other fresh-random methods may be used) | FIPS 204, §3.4 and §3.6.1; `dilithium/ref/config.h:5`, `dilithium/ref/sign.c:227-228` |
| S-8 | RBG strength required: 128 / 192 / 256 bits for ML-KEM-512/768/1024 | FIPS 203, Table 2 (§8) and §3.3 |
| S-9 | Type checks: §7.2 requires an encapsulation-key length check and modulus check; §7.3 requires a ciphertext length check, a decapsulation-key length check, and a hash check. Only the length checks are tested in this pack (via the `checked_decaps()` wrapper); the modulus check and hash check are FIPS-specified but not implemented or tested here | FIPS 203, §7.2 and §7.3 |

## 3. postfiatd call-site claims (pinned commit `0085a1ff885d6a446369cf73a4430f75af22be55`)

| # | Claim | Evidence |
|---|---|---|
| P-1 | Only two signature schemes: `KeyType::secp256k1 = 0`, `ed25519 = 1` | `include/xrpl/protocol/KeyType.h:29-30` |
| P-2 | `ripple::verify` / `verifyDigest` declared; secp256k1 DER 8–72 B; Ed25519 sig exactly 64 B; secp256k1 pk 33 B compressed; Ed25519 pk `0xED` + 32 B | `include/xrpl/protocol/PublicKey.h:239-262`; `src/libxrpl/protocol/PublicKey.cpp:145,172-175`; `include/xrpl/protocol/PublicKey.h:49-58` |
| P-3 | `ripple::sign` / `signDigest` declared | `include/xrpl/protocol/SecretKey.h:153-180` |
| P-4 | `STValidation::isValid()` asserts secp256k1-only and calls `verifyDigest` | `src/libxrpl/protocol/STValidation.cpp:123-165` |
| P-5 | Peer transaction path: `checkSignature` true by default, skipped only for trusted cluster peers; check queued as `jtTRANSACTION` | `src/xrpld/overlay/detail/PeerImp.cpp:1411-1457` |
| P-6 | Consensus proposals signed with `signDigest` and relayed with signature attached; amendment/fee votes collected in `doValidation` | `src/xrpld/app/consensus/RCLConsensus.cpp:186-187,240-243,903-909` |
| P-7 | `Manifest::verify()` verifies master and ephemeral signatures; signature checks noted expensive and skipped on second pass | `src/xrpld/app/misc/detail/Manifest.cpp:196-213,398-427` |
| P-8 | `ValidatorList::verify()` verifies publisher list signature with `ripple::verify` | `src/xrpld/app/misc/detail/ValidatorList.cpp:1376-1406` |
| P-9 | Amendment voting: `doValidation()` collects supported amendments; `doVoting()` tallies validations | `src/xrpld/app/misc/detail/AmendmentTable.cpp:813-838,847+` |
| P-10 | TLS setup: SSLv2/v3/TLS 1.0/1.1 disabled; default cipher list `TLSv1.2:!CBC:!DSS:!PSK:!eNULL:!aNULL` (applies to pre-TLS-1.3 suites only — TLS 1.3 suites remain available); renegotiation disabled; `make_SSLContext()` sets `verify_none` | `src/libxrpl/basics/make_SSLContext.cpp:104,349-359,365,375,391-392` |
| P-11 | Peer handshake: `makeSharedValue` derives the shared value from both TLS Finished messages; `signDigest` signs it, Base64-encoded into an HTTP header; `verifyDigest` verifies inside `verifyHandshake()`; HTTP overlay headers are not covered by the signature | `src/xrpld/overlay/detail/Handshake.cpp:146-175,203-205,227,318`; called from `src/xrpld/overlay/detail/ConnectAttempt.cpp:359` and `src/xrpld/overlay/detail/OverlayImpl.cpp:255` |

## 4. External failure cases (primary sources, accessed 2026-12-11/12)

Each case below was verified against its primary source on 2026-12-11/12
(paper/advisory/blog text or NVD record); verbatim extracts with hashes
are kept with the pack's research notes. No case is asserted from memory
or from secondary coverage alone.

| ID | Case | Primary source |
|---|---|---|
| C-1A | KyberSlash — secret-dependent division timing in Kyber/ML-KEM, secret-key recovery in minutes (KyberSlash2) to a few hours (KyberSlash1) on the tested platforms; CVE-2024-14041 covers Bouncy Castle Java 1.73–<1.78; the ePrint paper shows the same flaw class in several implementations including the reference code. Verified against the paper text (abstract, §1.1–1.2, Appendix A: November 2023 reference code, patches Dec 2023) and the NVD CVE record (Bouncy Castle Java 1.73 to before 1.78; routines Poly.toMsg, Poly.compressPoly, PolyVec.compressPolyVec). The paper itself never names Bouncy Castle — the version interval comes from the CVE record, not the paper. Full paper PDF + extracted text retained with the pack's research notes (`research/external/kyberslash-2024-1049.pdf`, sha256 `606e89b4…`, and `kyberslash-2024-1049.txt`, sha256 `cb34e5b5…`); "within 4 minutes" is the paper's wording for KyberSlash2, not a strict <4-minute inequality | Bernstein et al., "KyberSlash", IACR ePrint 2024/1049, https://eprint.iacr.org/2024/1049; CVE-2024-14041 (NVD) |
| C-1B | liboqs FrodoKEM FO implicit-rejection cache-timing oracle; CVE-2026-44519, fixed in liboqs 0.16.0. Affects FrodoKEM reference variants; manifests under Clang 17+ at certain optimization levels, notably `-Os`; default `-O3` builds do not exhibit it; ML-KEM already ships a value barrier. Verified against the advisory text (GHSA-5c97-hp95-vg56 description: "certain optimization levels (notably `-Os`)" and "`-Os` or other optimization levels that produce conditional-move code generation") | GitHub Security Advisory GHSA-5c97-hp95-vg56, https://github.com/open-quantum-safe/liboqs/security/advisories/GHSA-5c97-hp95-vg56 |
| C-1C | FO-transform ciphertext-comparison timing attack on FrodoKEM, key recovery in ~2^30 decapsulations | Guo, Johansson & Nilsson, IACR ePrint 2020/743, https://eprint.iacr.org/2020/743 |
| C-2A | Decryption-failure (failure-boosting) attacks on lattice schemes — a generic framework, demonstrated with an attack on ss-ntru-pke | D'Anvers et al., PKC 2019, LNCS 11443, pp. 565–598, DOI 10.1007/978-3-030-17259-6_19 |
| C-2B | Directional failure boosting; schemes should be designed so it is hard to obtain even one decryption failure | D'Anvers, Rossi & Virdia, EUROCRYPT 2020 / IACR ePrint 2019/1399, https://eprint.iacr.org/2019/1399 |
| C-3A | Post-quantum DNSSEC: ML-DSA-44 signature 2,420 B exceeds the 1,232 B UDP ceiling, forces TCP retry | Cloudflare Blog, 2026-09-10, https://blog.cloudflare.com/post-quantum-dnssec-1111 |
| C-3B | BSC post-quantum migration report: tx 110 B → ~2.5 KB, block ~130 KB → ~2 MB at 2,000 TPS, throughput −40%, finality P99 2 → 11 slots. A migration report / test result, not a live production failure | BNB Chain Blog, 2026-05-14, https://www.bnbchain.org/en/blog/bsc-post-quantum-cryptography-migration-report |
| C-3C | Post-quantum authentication in TLS 1.3: large PQ certificate chains exceed the initial congestion window, add round trips (in their experiment the largest schemes did; Dilithium II did not incur extra round trips) | Sikeridis, Kampanakis & Devetsikiotis, NDSS 2020, DOI 10.14722/ndss.2020.24203, https://www.ndss-symposium.org/wp-content/uploads/2020/02/24203.pdf |
| C-4A | IKEv2/IPsec quantum downgrade attack: each party signs only its outbound messages, never the full transcript, so an attacker can strip the ML-KEM proposal and force classical-only key agreement; stripping alone makes authentication fail — completing the attack additionally needs identity misbinding or compromised credentials | Cloudflare Blog, 2026-09-29, https://blog.cloudflare.com/ipsec-downgrade-protection/ ; draft-ietf-ipsecme-ikev2-downgrade-prevention |
| C-4B | Transcript-bound combiners: in their game-based model (Definition 1, downgrade game with an active man-in-the-middle adversary) a hybrid combiner that ignores the negotiation transcript is downgraded with certainty — Theorem 3(i) gives adversary advantage 1 — while a transcript-binding combiner blocks it up to a negligible term (Theorem 3(ii): advantage ≤ q_H/2^n + Adv^euf-cma_MAC; the paper's <2^−190 figure covers only the classical hash/query term q_H/2^n at n=256 under a realistic query budget (q_H < 2^66), with the MAC-forgery term additional — it is not a bound on the whole advantage. The result is stated in the paper's authenticated setting: entity authentication by the embedding protocol or pre-shared credentials, an active adversary that does not break the underlying primitives and makes at most q_H random-oracle queries, in the random-oracle model; for quantum adversaries the paper reads 2^n as 2^(n/2) in the worst case). A game-based proof corroborated by the authors' executed reference implementation, not a field experiment or a deployed-incident report. Verified against the paper text (abstract, Definition 1, Theorem 3; assumptions at `gupta-rana-2609.21273.txt:310-312,314-319,321-327,374-377,413-418,420-423`) | Gupta & Rana, arXiv:2609.21273, http://arxiv.org/pdf/2609.21273v1.pdf |

## 5. Derived claims (arithmetic on measured values)

| # | Claim | Derivation |
|---|---|---|
| D-1 | Validation crypto payload ≤105 B today → 5,261 B with ML-DSA-65 (50x) | 33 B pk + ≤72 B DER sig (`PublicKey.cpp:145`, `PublicKey.h:49-56`) vs 1,952 B pk + 3,309 B sig (M-2) |
| D-2 | ML-DSA-65 sig 3,309 B is 52x Ed25519 (64 B) and 46x secp256k1 DER (≤72 B); pk 1,952 B is 59x secp256k1 (33 B) | M-2 ÷ P-2 sizes |
| D-3 | Hybrid encaps ~8.1x ML-KEM-768-only encaps (128.032 µs vs 15.814 µs median); hybrid decaps ~4.4x ML-KEM-768-only decaps (82.409 µs vs 18.578 µs median) | M-4 ÷ M-3 |
| D-4 | liboqs ~6.7x faster than reference on ML-KEM-768 decaps (18.578 vs 124.838 µs); ~4.6x on ML-DSA-65 verify (47.321 vs 216.926 µs) | M-3 ÷ M-1/M-2 |

## 6. Not verified (listed here, never asserted in the report)

- HTTP header size limits on the postfiatd peer handshake path, and
  whether a 4,412-byte (or 4,500-byte hybrid) Base64 session-signature
  header value fits them.
- Validation/proposal gossip volume at production validator counts,
  and the aggregate bandwidth cost of 5,261-byte validations.
- Constant-time behaviour beyond the coarse median spot check (no
  cache-timing, power, or fault analysis performed). The spot checks
  target the reference implementation only, not liboqs, and the
  signature spot check covers verification (a public-input operation),
  not secret-key signing timing.
- The FIPS 203 §7.2 modulus check and §7.3 hash check: specified by the
  standard, but not implemented or tested in this pack (only the
  length/type checks are tested, via the `checked_decaps()` wrapper).
- No classical ECDSA verification baseline was measured, so no
  classical-vs-PQ timing comparison is stated.
- Official NIST ACVP/CAVP validation vectors and certification: the KATs
  here are implementation hash checks and cross-implementation
  comparison, not official-vector conformance.
- Production readiness of liboqs or of the concatenation combiner:
  liboqs is measured as a maintained integration/prototyping library
  (upstream advises against production use), and the combiner's
  security is not analysed — only its timings and its failure detection
  are measured.
- No actual postfiatd post-quantum integration, handshake negotiation
  test, or demonstrated downgrade attack on postfiatd was performed.
- No liboqs failure battery or liboqs constant-time battery was run; the
  failure batteries and spot checks target the reference implementations
  (the hybrid-edge battery uses the reference implementations plus
  OpenSSL for the classical components).
- Performance on any machine other than the measurement machine, and
  performance under concurrent load (all benchmarks single-threaded).
- Amendment activation timeline for a signature migration. The generic
  rule (threshold max(1, floor(N*r)) with r = 204/256 before `fixAmendmentMajorityCalc` and r = 67/100
  after it, `>=` for the legacy branch or a one-validator set and strictly `>` for the fixed branch otherwise,
  two-week default holding period) is verified; which threshold branch
  is active on a live network was not determined, and the
  migration-specific timeline is not decided or measured.
- Reference-implementation behaviour under compilers or optimisation
  levels other than gcc 13.3.0 `-O3`.
- No verified primary-source case was found of a live production ledger
  actually failing on ML-DSA/ML-KEM sizes (BSC is a migration report /
  test result; the Solana / XRPL size items appeared only in secondary
  news coverage and are not cited as cases).
