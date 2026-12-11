# Post-Quantum Lattice Benchmark and Integration Evidence: ML-KEM and ML-DSA for postfiatd

**Measured:** 2026-12-11, on `AMD EPYC 9D25` (4 vCPU), Ubuntu 24.04, kernel
`7.0.0-56-generic`, gcc 13.3.0 (`-O3`), OpenSSL 3.0.13, cmake 3.28.3.
Full environment record: `scripts/outputs/environment.txt`.

**Pinned sources**

| Component | Pin |
|---|---|
| postfiatd (call-site mapping) | commit `0085a1ff885d6a446369cf73a4430f75af22be55` |
| FIPS 203 (ML-KEM) | NIST CSRC, `NIST.FIPS.203.pdf`, sha256 `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac` |
| FIPS 204 (ML-DSA) | NIST CSRC, `NIST.FIPS.204.pdf`, sha256 `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b` |
| pq-crystals/kyber (reference) | commit `3edd5af5991927164edd4aacebfcbee00b8064e7` |
| pq-crystals/dilithium (reference) | commit `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be` |
| open-quantum-safe/liboqs (maintained integration/prototyping library — upstream advises against production use; see §2.2) | tag `0.16.0`, commit `5a1a854b0dc9f2141bdc771c555ee60c37950183` |

**Claim labels.** Every substantive claim carries one label, per the
three-type rule: [FAKTA] = measured here or stated in a cited primary
source; [ESTIMASI] = modelled number, never a measured fact; [ANALISIS] =
interpretation, never a fact.

**How to verify.** `sh scripts/run_all.sh --verify-digests` rebuilds every
harness from the pinned sources, re-runs them, and checks the deterministic
logs against the checked-in expected manifest
`scripts/outputs/SHA256SUMS` (read-only comparison; the manifest is
regenerated only behind the explicit `--update-digests` operation, and a
negative test proves a tampered log fails verification). Two consecutive
full runs on 2026-12-11 produced byte-identical deterministic logs; both
transcripts and their comparison are saved as
`scripts/outputs/run_all_run1.log`, `scripts/outputs/run_all_run2.log`
and `scripts/outputs/two-run-comparison.txt`. See `fresh-clone-repro.md`.

---

## 1. What was measured

[FAKTA] Six parameter sets, two implementations each, plus two hybrid
combinations, all with fixed iteration counts. Reference implementation:
ML-KEM keypair/encaps/decaps 1,000 iterations each; ML-DSA keypair/sign
500, verify 1,000; 64-byte fixed message. liboqs: same counts; hybrid
keypair/sign/encaps/decaps 500, hybrid verify 1,000. Every harness round-trips
(encaps/decaps agree, sign/verify agree) before timing, and exits non-zero
on any failure.

[FAKTA] NIST-style known-answer tests: for all six parameter sets, the
liboqs KAT output (single count and all 100 counts) hashes exactly to the
pinned hashes in liboqs `tests/KATs/{kem,sig}/kats.json`, and the
pq-crystals reference KAT generators produce a count-0 block byte-identical
to the liboqs single-count output. This is an implementation KAT/hash
check plus cross-implementation comparison using the NIST KAT procedure
(AES-256-CTR DRBG); it is not a run against independently sourced official
NIST ACVP/CAVP validation vectors and not certification. Full hashes and
pass/fail lines: `scripts/outputs/kat_check.log` (sha256
`07ed74cef643ab62b42cd3f7c3e30d9f06a5e5da9dff3334c8f6f3098668df26` —
see `SHA256SUMS`).

| KAT check | Single-count sha256 (liboqs output) |
|---|---|
| ML-KEM-512 | `c70041a761e01cd6426fa60e9fd6a4412c2be817386c8d0f3334898082512782` |
| ML-KEM-768 | `5352539586b6c3df58be6158a6250aeff402bd73060b0a3de68850ac074c17c3` |
| ML-KEM-1024 | `f580d851e5fb27e6876e5e203fa18be4cdbfd49e05d48fec3d3992c8f43a13e6` |
| ML-DSA-44 | `9a196e7fb32fbc93757dc2d8dc1924460eab66303c0c08aeb8b798fb8d8f8cf3` |
| ML-DSA-65 | `7cb96242eac9907a55b5c84c202f0ebd552419c50b2e986dc2e28f07ecebf072` |
| ML-DSA-87 | `4537905d2aabcf302fab2f242baed293459ecda7c230e6a67063b02c7e2840ed` |

[FAKTA] Failure batteries: ML-KEM-768, 31 checks, 31 PASS, 0 FAIL
(`scripts/outputs/failure_battery_kem.log` — includes 4 caller-side
length-validation checks at a `checked_decaps()` wrapper); ML-DSA-65,
23 checks, 23 PASS, 0 FAIL (`scripts/outputs/failure_battery_sig.log`);
hybrid edges (ML-KEM-768+X25519 and ML-DSA-65+Ed25519 combiners), 23
checks, 23 PASS, 0 FAIL (`scripts/outputs/failure_battery_hybrid.log` —
corrupted/tampered/mismatched/omitted components and fallback attempts,
all detected). Constant-time spot checks: ML-KEM-768 decapsulation,
20,000 iterations per arm, median ratio (rejected/valid) **1.0004**;
ML-DSA-65 verification, 10,000 iterations per arm, median ratio
**0.9998**. Both verdicts: no timing difference detected at this
resolution — a coarse spot check only, not a constant-time proof (see
finding F-3). PASS here means the check completed with no median
difference outside ±5%; a detected difference fails the run. The
signature spot check compares fixed valid versus fixed bit-flipped
signature verification, a public-input operation — it says nothing
about secret-key signing-side timing — and both spot checks target
the reference implementation only, not liboqs. Sampling is
noise-aware: a warm-up pass, then interleaved counterbalanced A/B
batches with per-batch medians retained in the log
(`scripts/ct_spotcheck_kem.c`, `scripts/ct_spotcheck_sig.c`), which
reduces susceptibility to order/drift confounding. A FAIL is a
measurement anomaly to investigate, never "rerun until green" — one
is on record: during independent pre-submit review, a second full run
failed the KEM spot check under the old all-A-then-all-B sampling
(median ratio 0.9344, run exited 1) while three bounded follow-ups
with the same binary passed (1.0007 / 0.9958 / 1.0036); the failure
was retained, not hidden, and the sampling was changed because
all-A-then-all-B sampling invites ambient drift. The shipped
spot-check logs are the original reference run's (old sampling, ratios
1.0004 / 0.9998); the revised sampling was exercised in the two
neutral-path re-runs
(`scripts/outputs/two-run-comparison.txt`: ratios 1.0018 / 0.9930
and 1.0006 / 0.9935, both PASS), and its per-batch logs are now shipped
separately with all ten batch rows each —
`scripts/outputs/ct_spotcheck_kem_batches.log` (median ratio 1.0002,
standalone run `20261211T173802Z-14087`) and
`scripts/outputs/ct_spotcheck_sig_batches.log` (median ratio 0.9993,
standalone run `20261211T173808Z-14087`); see `claim-evidence-index.md`
M-11 for their hashes.

---

## 2. Benchmark results

### 2.1 Reference implementations (pq-crystals, `-O3`, no AVX2)

Median / p95 in microseconds. Sizes in bytes. Unedited tables:
`scripts/outputs/benchmark_ref.log`.

| Operation | ML-KEM-512 median / p95 | ML-KEM-768 median / p95 | ML-KEM-1024 median / p95 |
|---|---|---|---|
| keypair | 54.386 / 69.605 | 90.055 / 102.093 | 140.335 / 162.494 |
| encaps | 61.182 / 79.790 | 97.617 / 111.237 | 138.378 / 159.309 |
| decaps | 81.162 / 115.403 | 124.838 / 148.603 | 173.410 / 205.989 |
| pk / sk / ct / ss | 800 / 1632 / 768 / 32 | 1184 / 2400 / 1088 / 32 | 1568 / 3168 / 1568 / 32 |

| Operation | ML-DSA-44 median / p95 | ML-DSA-65 median / p95 | ML-DSA-87 median / p95 |
|---|---|---|---|
| keypair | 124.853 / 143.225 | 235.458 / 255.954 | 348.508 / 392.389 |
| sign | 453.426 / 1288.904 | 778.328 / 2472.481 | 1061.162 / 2842.105 |
| verify | 134.552 / 226.410 | 216.926 / 262.284 | 356.906 / 428.784 |
| pk / sk / sig | 1312 / 2560 / 2420 | 1952 / 4032 / 3309 | 2592 / 4896 / 4627 |

[FAKTA] All sizes match FIPS 203 Table 3 (§8) and FIPS 204 Table 2 (§4)
exactly. [FAKTA] ML-DSA signing p95 is ~3x its median (e.g. ML-DSA-65:
778.328 µs median vs 2472.481 µs p95) — expected rejection sampling:
FIPS 204 Table 1 lists expected signing repetitions 4.25 / 5.1 / 3.85 for
ML-DSA-44/65/87. Latency budgets must use p95, not median.

### 2.2 Integration library (liboqs 0.16.0, AVX2)

Unedited tables: `scripts/outputs/benchmark_liboqs.log`.

[FAKTA] liboqs is the maintained integration/prototyping library
measured here — not a production approval. Upstream states liboqs is
not recommended for production or sensitive data
(`README.md`: "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY
IN A PRODUCTION ENVIRONMENT OR TO PROTECT ANY SENSITIVE DATA"); it is
intended for research and prototyping. Production readiness of any
post-quantum integration is unresolved by this pack.

| Operation | ML-KEM-512 median / p95 | ML-KEM-768 median / p95 | ML-KEM-1024 median / p95 |
|---|---|---|---|
| keypair | 9.634 / 10.265 | 15.113 / 15.743 | 19.579 / 20.891 |
| encaps | 11.247 / 11.337 | 15.814 / 15.914 | 20.761 / 20.902 |
| decaps | 12.438 / 12.489 | 18.578 / 18.658 | 24.927 / 31.848 |

| Operation | ML-DSA-44 median / p95 | ML-DSA-65 median / p95 | ML-DSA-87 median / p95 |
|---|---|---|---|
| keypair | 27.962 / 36.335 | 47.200 / 56.655 | 68.984 / 78.598 |
| sign | 78.292 / 202.864 | 115.178 / 324.176 | 140.000 / 348.373 |
| verify | 29.374 / 37.827 | 47.321 / 56.745 | 68.643 / 78.357 |

[FAKTA] liboqs (AVX2-optimised) is ~6.7x faster than the reference on
ML-KEM-768 decapsulation (median 18.578 µs vs 124.838 µs) and ~4.6x faster
on ML-DSA-65 verification (47.321 µs vs 216.926 µs) on this machine. The
reference implementation is a correctness baseline, not a performance
target; any deployment timing must use the integration library's numbers.

### 2.3 Hybrid combinations (liboqs + OpenSSL 3.0.13)

Combiner: concatenation combiner, shared secret =
SHA-256(ML-KEM ss ‖ X25519 ss); signature = ML-DSA sig ‖ Ed25519 sig, both
must verify. This combiner is a measurement vehicle, not a standardised
combiner (e.g. X-Wing); no security claim is made for it.

| Hybrid operation | median / p95 (µs) | Wire sizes (bytes) |
|---|---|---|
| ML-KEM-768 + X25519 keypair | 73.420 / 84.096 | pk 1184 + 32 |
| ML-KEM-768 + X25519 encaps | 128.032 / 154.582 | ct 1088 + 32 |
| ML-KEM-768 + X25519 decaps | 82.409 / 93.981 | combined ss 32 |
| ML-DSA-65 + Ed25519 keypair | 101.903 / 112.519 | pk 1952 + 32 |
| ML-DSA-65 + Ed25519 sign | 170.375 / 350.035 | sig 3309 + 64 = 3373 |
| ML-DSA-65 + Ed25519 verify | 182.734 / 204.397 | — |

[FAKTA] The hybrid KEM round-trip is validated on the FULL combined
secret: the ephemeral X25519 public key is exported by the encapsulator
and imported by the decapsulator (no key generation on the decaps side),
and the SHA-256 combined secret is compared for all 500 timed iterations
(`benchmark_liboqs.log`: `round_trip: OK (combined secrets match,
500/500 iterations)`).

[ANALISIS] Hybrid encaps costs ~8.1x the ML-KEM-768-only encaps (128.032 µs
vs 15.814 µs median) and hybrid decaps ~4.4x the ML-KEM-768-only decaps
(82.409 µs vs 18.578 µs). The lattice operation is not the cause: the
dominant cost is the classical X25519 work through the OpenSSL EVP API on
this machine — a standalone timing of the same calls
(`scripts/x25519_timing.c`, `scripts/outputs/x25519_timing.log`, 500
iterations each) measured median 53.470 µs for an X25519 keypair
generation and 56.615 µs for a derive (cross-run range over four
standalone runs with the updated two-direction setup check, all four logs shipped: `scripts/outputs/x25519_timing.log` and `x25519_timing_run2/3/4.log`: keypair median 53.290–53.620 µs, derive median
56.595–57.586 µs), against ~16–19 µs for the ML-KEM operations. A
deployment that reuses one classical keypair across encapsulations would
measure differently — but that would also change the security
properties, so the per-encapsulation ephemeral cost is the honest
number for a KEM-shaped hybrid.

---

## 3. Where postfiatd would pay these costs (file:line map)

Pinned postfiatd commit `0085a1ff885d6a446369cf73a4430f75af22be55`. Every
line below was verified with `grep -n` on the local checkout.

### 3.1 Signature verification entry points

[FAKTA] Today postfiatd verifies exactly two signature schemes, both
keyed by `KeyType` (`include/xrpl/protocol/KeyType.h:29-30`:
`secp256k1 = 0`, `ed25519 = 1`).

- `ripple::verify` / `verifyDigest` — declared at
  `include/xrpl/protocol/PublicKey.h:239-262`. Implemented in
  `src/libxrpl/protocol/PublicKey.cpp`: secp256k1 DER signatures are
  accepted only at 8–72 bytes (`PublicKey.cpp:145`); Ed25519 signatures
  must be exactly 64 bytes (`PublicKey.cpp:172-175`). Public-key sizes:
  secp256k1 33-byte compressed (`PublicKey.h:49-58`); Ed25519 a `0xED`
  prefix byte plus 32 bytes.
- `ripple::sign` / `signDigest` — declared at
  `include/xrpl/protocol/SecretKey.h:153-180`.
- `STValidation::isValid()` — `src/libxrpl/protocol/STValidation.cpp:123-165`:
  asserts the signer key is secp256k1 (`:127-129`) and calls
  `verifyDigest` (`:136`). This is the per-validation cost centre: one
  `verifyDigest` per received validation. With ML-DSA-65 that call would
  cost 216.926 µs median (reference) / 47.321 µs (liboqs) instead of the
  classical ECDSA verify (no classical baseline was measured here; see
  §6), and the validation would carry a 1,952-byte
  public key plus a 3,309-byte signature instead of 33 + ≤72 bytes.
- Transaction signature checks on the peer path —
  `src/xrpld/overlay/detail/PeerImp.cpp:1411-1457`: `checkSignature` is
  `true` by default and is only skipped for trusted cluster peers
  (`:1411-1430`); the check is queued as a `jtTRANSACTION` job (`:1444-1457`).
  Eligible, non-suppressed transactions can incur one verification:
  transactions the node has seen recently are suppressed by the hash
  router (`:1388-1406`), and a cluster peer that is not a validator skips
  the check (`:1421-1427`); the actual verification runs in
  `checkTransaction` (`:3068-3097`).
- Consensus proposals — `src/xrpld/app/consensus/RCLConsensus.cpp`:
  proposals are signed with `signDigest` (`:240-243`) and relayed with
  the signature attached (`:186-187`); amendment and fee votes are
  collected from validations in `doValidation` (`:903-909`).

### 3.2 Validator and amendment paths

- `Manifest::verify()` — `src/xrpld/app/misc/detail/Manifest.cpp:196-213`:
  verifies the master signature and the ephemeral signing-key signature
  with `ripple::verify`. Manifest signature checks are explicitly noted
  as "somewhat expensive" and are skipped on the second `prewriteCheck`
  pass (`Manifest.cpp:398-427`).
- `ValidatorList::verify()` —
  `src/xrpld/app/misc/detail/ValidatorList.cpp:1376-1406`: verifies the
  publisher list signature with `ripple::verify` (`:1406`).
- `AmendmentTableImpl::doValidation()` —
  `src/xrpld/app/misc/detail/AmendmentTable.cpp:813-838` collects the
  amendments this node votes for; `doVoting()` (`:847+`) tallies
  validations. Amendment activation itself is a vote count over
  validations — it inherits the per-validation signature cost, it does
  not add a new signature operation.
- [ANALISIS] Any ML-DSA migration must touch `STValidation::isValid()`
  first (its secp256k1-only assertion at `STValidation.cpp:127-129`
  would reject an ML-DSA validation outright), then the key-type
  registry (`KeyType.h`), then the manifest/validator-list verifiers.
  The amendment mechanism needs no cryptographic change — it counts
  votes — but its activation rule is threshold-and-duration based, not
  a single "80%" number: the threshold is rule-dependent,
  max(1, floor(N*r)) with r = 204/256
  (79.6875%) before the `fixAmendmentMajorityCalc` amendment activates
  and r = 67/100 (67%) after it (`SystemParameters.h:83,85`), selected in
  `AmendmentTable.cpp:326-340`; the comparison is `>=` for the legacy
  branch or a one-validator set and strictly `>` for the fixed branch
  otherwise
  (`AmendmentTable.cpp:372-376`). The "slightly less than 80%" text at
  `AmendmentTable.cpp:368` is an outdated explanatory comment about
  the old comparison, not the threshold definition. The two-week
  default holding period is verified (`SystemParameters.h:88`,
  `weeks{2}`). Which threshold branch is active on a live network was
  not determined here — that needs separate evidence — so no claim is
  made about the live threshold. A hybrid (dual-signature)
  transition period is one design option for crossing that boundary
  without forking; it is an unimplemented design proposal, not a
  demonstrated migration path, and other transition designs were not
  evaluated here.

### 3.3 Transport / TLS handshake path

- `make_SSLContext()` — `src/libxrpl/basics/make_SSLContext.cpp:385-392`:
  builds the TLS context. The context disables SSLv2, SSLv3, TLS 1.0 and
  TLS 1.1 (`:349-359`) but does NOT disable TLS 1.3. The default cipher
  list string is `TLSv1.2:!CBC:!DSS:!PSK:!eNULL:!aNULL` (`:104`), applied
  via `SSL_CTX_set_cipher_list` (`:365`) — that call configures the
  pre-TLS-1.3 cipher suites only; TLS 1.3 suites are governed separately
  and remain available (verified with a local OpenSSL cipher check:
  the TLS 1.3 suites `TLS_AES_256_GCM_SHA384`,
  `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256` are listed
  with the default suites). Renegotiation is disabled (`:375`). The
  actually negotiated TLS version was not measured. There is no TLS 1.3
  hybrid KEM group configured anywhere in this path — a post-quantum
  transport migration starts here, not in the handshake code.
- Peer handshake — `src/xrpld/overlay/detail/Handshake.cpp`: the shared
  value is derived from both TLS Finished messages
  (`makeSharedValue`, `:146-175`); each Finished message is computed over
  the handshake transcript, so the shared value binds the negotiated TLS
  handshake. The node signs that shared value with `signDigest` (`:203`)
  and Base64-encodes the signature (`:205`); the peer verifies it with
  `verifyDigest` (`:318`) inside `verifyHandshake()` (`:227`), called from
  `ConnectAttempt.cpp:359` and `OverlayImpl.cpp:255`. [ANALISIS] The
  session signature therefore authenticates the TLS handshake transcript
  indirectly, through the Finished messages — but it does NOT
  authenticate the HTTP overlay headers carried alongside it
  (`Public-Key`, `Network-Time`, `Closed-Ledger`, `Previous-Ledger`,
  `Server-Domain`, `Remote-IP`, `Local-IP`), which are not covered by
  the signature. A hybrid transport design must bind those headers too,
  or state explicitly that they are unauthenticated. No postfiatd
  downgrade attack is demonstrated here; the downgrade analysis in
  finding F-2 concerns the measured transcript-blind combiner, not a
  demonstrated attack on this handshake.
- [FAKTA] Replacing the session signature with ML-DSA-65 would put a
  3,309-byte signature into an HTTP handshake header — 4,412 bytes once
  Base64-encoded (`Handshake.cpp:205`: `ceil(3309/3)*4`), and 4,500 bytes
  for the 3,373-byte hybrid signature (`ceil(3373/3)*4`), before any header
  framing or public-key encoding. HTTP header size limits on the peer path
  were not measured here and are listed as not verified (§6). A migration
  must also address the key-format boundaries, not just sizes:
  `PublicKey.cpp:224-235` recognises only 33-byte keys, `verifyDigest`
  requires secp256k1 (`PublicKey.cpp:245-246`), and `verifyHandshake`
  rejects any public key that is not secp256k1 (`Handshake.cpp:294-295`).
- [FAKTA] `make_SSLContext()` sets `verify_none`
  (`make_SSLContext.cpp:391`): peer TLS certificates are not verified
  at this layer; authentication rests on the handshake signature above.
  A hybrid transport migration must therefore protect the handshake
  signature, not just the TLS key exchange.

---

## 4. Failure behaviour (measured)

Three distinct failure categories must not be conflated:

1. **Malformed-input rejection (caller-visible, length/type checks).**
   FIPS 203 §7.2 requires an encapsulation-key type check (exact length)
   and modulus check, and §7.3 requires a ciphertext length check, a
   decapsulation-key length check, and a hash check. The pq-crystals
   reference API takes fixed-length buffers and performs none of these
   checks itself, so they are the caller's responsibility. What was
   measured: a `checked_decaps()` wrapper that refuses truncated
   (1,087 B), oversized (1,089 B) ciphertexts and wrong-length
   decapsulation keys before calling the fixed-buffer API
   (`failure_battery_kem.log`, 31/31 PASS). NOT verified here: the §7.2
   modulus check and the §7.3 hash check are FIPS-specified but not
   implemented or tested in this pack. Note the modulus check would NOT
   reject an all-zero public key: all-zero coefficients are in the valid
   range [0, q−1], so it passes that check — the observed rc=0
   encapsulation with an all-zero key below is consistent with the
   standard. Key authenticity (is this key a genuine `KeyGen` output
   from a trusted party?) is a separate, caller-side provenance question
   that no FIPS encoding check answers.
2. **Internal implicit rejection (invisible by design).** FIPS 203 §6.3,
   Algorithm 18: decapsulation of an invalid ciphertext returns a hash
   of the ciphertext with the secret rejection value `z`, with no error
   signal — the API returns success (rc=0) and a different shared
   secret. [FAKTA] Confirmed in the reference implementation: all 8
   single-bit flips, the all-zero ciphertext and the all-0xFF ciphertext
   decapsulate with return code 0 and yield a shared secret different
   from the original (`failure_battery_kem.log`, 31/31 PASS). There is
   no observable "decapsulation failure" at this API layer at all —
   for the internal implicit-rejection outcome, after input validation.
   Caller-visible validation failures (wrong lengths) are a separate
   category above and remain observable and must be handled.
   Decapsulation failure rates for honestly generated inputs per FIPS
   203 Table 1 (§3.2) are 2^-138.8 / 2^-164.8 / 2^-174.8 for
   ML-KEM-512/768/1024 — for honestly generated ciphertexts under an
   honestly generated key, a failure should effectively never occur.
   Attacker-corrupted ciphertexts are not "failures" in this sense:
   they are implicitly rejected with rc=0, as designed.
3. **Protocol/key-confirmation failure (public, later layer).** A caller
   that compares the decapsulated secret against an expected value
   (key confirmation, transcript MAC) CAN observe a mismatch — that is
   a protocol-level event, not an API decapsulation failure, and
   counting or retrying on it per peer can create a failure oracle (see
   finding F-4). An ordinary key-confirmation failure does not by
   itself prove a secret-dependent failure oracle: whether an oracle
   exists, and what response policy it needs, requires
   protocol-specific analysis — no such attack on postfiatd was
   demonstrated here. The guidance in this pack scopes accordingly:
   never log, count, retry on, or branch on a *decapsulation outcome*
   after input validation (there is none to observe), and treat a
   *key-confirmation* mismatch as a security event, not a retryable
   error. Caller-visible validation (length/type checks) and API errors
   remain the caller's responsibility and must still be handled; the
   "no observable outcome" shorthand applies only to the internal
   implicit-rejection outcome after input validation, never to
   validation or API errors.

[FAKTA] The KEM API does not authenticate keys: encapsulation with an
all-zero, correctly sized public key returns rc=0
(`failure_battery_kem.log`, OBSERVED line). The all-zero key passes the
FIPS 203 §7.2 modulus check (see category 1); what is missing is key
provenance, not encoding validation. Callers must validate key
provenance out of band.

[FAKTA] ML-DSA verification rejects every malformed input tested:
bit-flipped signatures at 4 positions, all-zero signature, truncated
(siglen-1, siglen-100, 0), oversized (siglen+100), wrong message,
all-zero public key (`failure_battery_sig.log`, 23/23 PASS). A context
string longer than 255 bytes is refused at signing time, matching FIPS 204
Algorithm 2 (context string "of 255 or fewer bytes"). A signature made
under context A fails verification under context B and succeeds under A.

[FAKTA] ML-DSA signing in the reference implementation as built here is
HEDGED (randomised), not deterministic: the pinned
`dilithium/ref/config.h:5` defines `DILITHIUM_RANDOMIZED_SIGNING`, so
`sign.c:227-228` draws fresh randomness via `randombytes` on every sign.
That matches FIPS 204 §3.4, where the hedged variant is the default and
the fully deterministic variant is opt-in (only the hedged variant is
needed for interoperability). A deterministic-mode comparison was not
measured; it would need an explicit separate build with the
configuration disabled. The failure battery and spot check use a
fixed-seed test DRBG (`det_randombytes.c`) for reproducibility, which
makes their outputs reproducible without changing the algorithm into
the FIPS deterministic-signing variant.

---

## 5. Findings register

Severity = impact on a postfiatd integration if the finding is ignored.
Evidence = this pack's logs or a cited primary source. Remediation =
concrete next step, not a slogan.

| ID | Sev | Finding | Evidence | Remediation |
|---|---|---|---|---|
| F-1 | HIGH | **Size pressure.** ML-DSA-65 signature 3,309 B vs 64 B Ed25519 (52x) and ≤72 B secp256k1 DER (46x); public key 1,952 B vs 33 B (59x). A validation's crypto payload grows from ≤105 B to 5,261 B (50x). Validations, proposals and the handshake session signature carry these bytes — not every peer message carries a validation key and signature. | Benchmark tables §2; `PublicKey.cpp:145,172-175`; external: BSC migration measured tx 110 B → ~2.5 KB and throughput −40% (case C-3B); Cloudflare measured a 2,420 B ML-DSA-44 signature exceeding the 1,232 B UDP ceiling and forcing TCP fallback (case C-3A). | Budget wire size before any signature migration: measure validation/proposal gossip volume at current validator counts, set a per-message byte budget, and prefer ML-DSA-44 (2,420 B sig) where category-2 security suffices. Do not deploy ML-DSA-87 (4,627 B sig) on the peer path without a fragmentation/transport plan. |
| F-2 | HIGH | **Hybrid downgrade.** The measured concatenation combiner has no transcript binding. In the Gupta–Rana game-based model a combiner that ignores the negotiation transcript is downgraded with certainty (case C-4B); IKEv2 had the same design flaw — each party signs only its outbound messages, never the full transcript — and needed an IETF full-transcript-authentication extension (case C-4A). postfiatd's handshake binds the TLS transcript indirectly through the Finished messages (`Handshake.cpp:146-175`) but does not authenticate the HTTP overlay headers. | Case C-4A, C-4B; `Handshake.cpp:146-175,203-205,227,318`. | Any hybrid deployment must bind the session key and the confirmation tag to a hash of the full negotiation transcript (including the overlay headers, or state explicitly that they are unauthenticated), and must fail closed (refuse the connection) if the peer does not offer the post-quantum option — never silently fall back to classical-only. |
| F-3 | MEDIUM | **Timing/cache side channels.** The reference code measured here is in the same family as KyberSlash (CVE-2024-14041, secret-dependent division timing, full key recovery in the Bouncy Castle Java implementation; the ePrint paper shows the same flaw class in several implementations including the reference code; case C-1A) and liboqs had its own FO-path cache-timing oracle in FrodoKEM reference variants, fixed in 0.16.0 (CVE-2026-44519, case C-1B — manifests under Clang 17+ at certain optimization levels, notably `-Os`; default `-O3` builds do not exhibit it). Our spot check found no median difference (ratios 1.0004 / 0.9998), but that is a coarse median comparison on one machine, not a constant-time proof. | Cases C-1A–C-1C; `ct_spotcheck_kem.log`, `ct_spotcheck_sig.log`. | Never deploy the pq-crystals reference in production as a deployment candidate: the kyber repository states it is no longer actively maintained and recommends mlkem-native (its README); the dilithium repository carries no maintenance statement, and neither is a deployment candidate. Use liboqs ≥ 0.16.0 or mlkem-native for integration/prototyping work, keep the toolchain's constant-time barriers intact (no `-O` changes without re-running the spot check), and commission a real constant-time audit (cache-timing, not median timing) before any deployment. liboqs itself is not recommended by upstream for production or sensitive data; production readiness is unresolved. |
| F-4 | MEDIUM | **Decapsulation-failure oracles.** Implicit rejection works as specified (§4, category 2): corrupted ciphertexts return rc=0 with a different secret — there is no observable decapsulation failure at the API layer after input validation. The oracle risk lives one layer up: a caller that branches, logs, retries, or errors differently on a key-confirmation mismatch can create a failure oracle; whether an ordinary key-confirmation failure proves an oracle needs protocol-specific analysis, and no such attack on postfiatd was demonstrated here. Failure-boosting attacks recovered keys from decryption failures (cases C-2A, C-2B). The nominal honest-input failure rate (2^-164.8 for ML-KEM-768) concerns honestly generated ciphertexts only; it says nothing about attacker-corrupted inputs, which are implicitly rejected by design. | `failure_battery_kem.log` (31/31); FIPS 203 Table 1 failure rates; cases C-2A, C-2B. | Treat the internal implicit-rejection outcome as unobservable from the caller's side after input validation: never log, count, retry on, or branch on a decapsulation outcome. Caller-visible validation (length/type checks) and API errors must still be handled — the guidance covers only the internal outcome, not validation. Treat a key-confirmation mismatch as a security event (an honestly generated ciphertext effectively never fails key confirmation at 2^-164.8), not a retryable error, and never count key-confirmation failures per peer in telemetry an unprivileged observer can read. |
| F-5 | MEDIUM | **Unauthenticated encapsulation keys.** The KEM API accepts a correctly sized all-zero public key (it passes the FIPS 203 §7.2 modulus check, since all-zero coefficients are in [0, q−1]) and encapsulates with rc=0 (`failure_battery_kem.log`, OBSERVED). Encoding validation and key provenance are different things: the §7.2/§7.3 checks cannot tell a genuine `KeyGen` output from attacker bytes. A postfiatd transport that accepts a peer-supplied encapsulation key without a trust anchor would encapsulate to an attacker key. | `failure_battery_kem.log`; FIPS 203 §7.2. | Bind every encapsulation key to the existing trust anchors before use: validator manifests (`Manifest.cpp:196-213`) and the validator list (`ValidatorList.cpp:1376-1406`). Never encapsulate to a key learned from an unauthenticated peer message. |
| F-6 | LOW | **Context-string ceiling.** ML-DSA refuses contexts over 255 bytes (verified). A domain-separation context that grows past 255 bytes (e.g. a long chain-id + version string) would fail closed at signing time. | `failure_battery_sig.log`; FIPS 204 Algorithm 2. | Keep the signing context short and fixed-length (e.g. a 32-byte domain hash), and test the exact context string in CI. |
| F-7 | LOW | **Signing latency variance.** ML-DSA-65 sign p95 is 3.2x its median (reference) and 2.8x (liboqs) because of rejection sampling (FIPS 204 Table 1: 5.1 expected repetitions). A validator that signs once per ledger close can absorb this; a path that signs per transaction cannot budget on the median. | Benchmark tables §2; FIPS 204 Table 1. | Budget signing latency at p95 or higher, and measure sign latency under the actual signing cadence before committing to a per-transaction signature design. |

---

## 6. Not verified (do not assert)

- HTTP header size limits on the postfiatd peer handshake path, and
  whether a 4,412-byte (or 4,500-byte hybrid) Base64 session-signature
  header value fits them. Not measured; the handshake code was mapped,
  the transport limits were not.
- Validation/proposal gossip volume at production validator counts, and
  the resulting bandwidth cost of 5,261-byte validations. The per-message
  sizes are measured; the aggregate is modelled, not measured.
- Constant-time behaviour of either implementation beyond the coarse
  median spot check (§1). No cache-timing, power, or fault analysis was
  performed. The spot checks target the reference implementation only,
  not liboqs, and the signature spot check covers verification (a
  public-input operation), not secret-key signing timing.
- The FIPS 203 §7.2 modulus check and §7.3 hash check: specified by the
  standard, but not implemented or tested in this pack (only the
  length/type checks are tested, via the `checked_decaps()` wrapper).
- Performance on any machine other than the one in `environment.txt`,
  and performance under concurrent load (all benchmarks are single-threaded).
- Any claim about which amendment activates a signature migration, in
  what order, or on what rollback path. The generic activation rule is
  verified (threshold max(1, floor(N*r)) with r = 204/256 before `fixAmendmentMajorityCalc` and
  r = 67/100 after it, `>=` for the legacy branch or a one-validator set and strictly `>` for the fixed branch otherwise,
  two-week default holding period — see §3.2); which threshold branch
  is active on a live network was not determined, and the
  migration-specific timeline is not decided or measured.
- No classical ECDSA verification baseline was measured, so no
  classical-vs-PQ timing comparison is stated.
- The kyber/dilithium reference implementations' behaviour under
  `-O0` or other compilers; only gcc 13.3.0 `-O3` was built.
- Official NIST ACVP/CAVP validation vectors and certification: the KATs
  here are implementation hash checks and cross-implementation
  comparison, not official-vector conformance.
- Production readiness of liboqs or of the concatenation combiner: liboqs
  is measured as a maintained integration/prototyping library (upstream
  advises against production use), and the combiner's security is not
  analysed — only its timings and its failure detection are measured.
- No actual postfiatd post-quantum integration, handshake negotiation
  test, or demonstrated downgrade attack on postfiatd was performed.
- No liboqs failure battery or liboqs constant-time battery was run; the
  failure batteries and spot checks target the reference implementations
  (the hybrid-edge battery uses the reference implementations plus
  OpenSSL for the classical components).

---

## 7. Comparison with external failure cases

| Class | External case (primary source) | What it shows | What this pack measured |
|---|---|---|---|
| Timing / cache side channels | C-1A KyberSlash, CVE-2024-14041 (ePrint 2024/1049): secret-dependent division timing in Kyber/ML-KEM. The CVE covers Bouncy Castle Java 1.73–<1.78; the ePrint paper shows the same flaw class in several implementations including the official reference code, with secret keys recovered within minutes (KyberSlash2) to a few hours (KyberSlash1) on the tested platforms | Reference-family code can leak through timing even when the algorithm is sound | Median timing ratio 1.0004 (valid vs rejected decaps, n=20,000/arm) — no difference detected at this resolution; not a proof |
| Timing / cache side channels | C-1B liboqs FrodoKEM, CVE-2026-44519 (GHSA-5c97-hp95-vg56): missing value barrier in the FO implicit-rejection path (`ct_select`), cache oracle. Affects FrodoKEM reference variants, manifests under Clang 17+ at certain optimization levels, notably `-Os`; default `-O3` builds do not exhibit it; ML-KEM already ships a barrier. Fixed in liboqs 0.16.0, the version measured here | The implicit-rejection path itself needs constant-time barriers | liboqs 0.16.0 used throughout; KATs pass |
| Timing / cache side channels | C-1C Guo et al., ePrint 2020/743: FO ciphertext-comparison timing, key recovery in ~2^30 decapsulations | The re-encryption comparison must be constant-time even though it handles no secret data directly | Same comparison path exercised in the spot check (valid vs random ciphertexts) |
| Decapsulation failure | C-2A D'Anvers et al., PKC 2019: failure boosting, a generic framework for secret-key recovery from decryption failures, demonstrated with an attack on ss-ntru-pke | Failure oracles are exploitable; failure probability is a security parameter | FIPS 203 failure rates 2^-138.8/2^-164.8/2^-174.8; implicit rejection verified, rc=0 on all corrupted inputs |
| Decapsulation failure | C-2B D'Anvers et al., EUROCRYPT 2020 / ePrint 2019/1399: directional failure boosting; the schemes should be designed so it is hard to obtain even one decryption failure | Even one observed failure matters; design so failures are unobtainable | Same conclusion: treat any observed key-confirmation failure as a security event (F-4) |
| Size pressure | C-3A Cloudflare PQ DNSSEC (2026-09-10): ML-DSA-44 sig 2,420 B exceeds the 1,232 B UDP ceiling, forces TCP retry | A single PQ signature can exceed a transport's datagram limit | ML-DSA-44 sig 2,420 B confirmed by measurement; postfiatd peer-transport datagram limits not measured (§6) |
| Size pressure | C-3B BSC PQ migration report (2026-05-14): tx 110 B → ~2.5 KB, block 130 KB → ~2 MB at 2,000 TPS, throughput −40%, finality P99 2 → 11 slots. A migration report / test result, not a live production failure | On a ledger, signature size becomes the binding constraint (byte budget, not gas) | Validation crypto payload ≤105 B → 5,261 B (50x) computed from measured sizes; aggregate gossip cost not measured (§6) |
| Size pressure | C-3C Sikeridis et al., NDSS 2020: large PQ certificate chains exceed the initial TCP congestion window, add round trips (in their experiment the largest schemes did; Dilithium II did not incur extra round trips) | Large PQ artifacts degrade handshake time, not just bandwidth | Handshake session-signature size computed (3,309 B raw / 4,412 B Base64; 3,373 B / 4,500 B hybrid); handshake transport limits not measured (§6) |
| Hybrid downgrade | C-4A Cloudflare / IETF IKEv2 downgrade (2026-09-29): each party signs only its outbound messages, never the full transcript, so an attacker can strip the ML-KEM proposal and force classical-only key agreement; completing the attack additionally needs identity misbinding or compromised credentials (stripping alone makes authentication fail). Fixed by an IETF full-transcript-authentication extension, rolled out in beta | A hybrid without transcript authentication is silently downgraded | postfiatd handshake binds the TLS transcript via the Finished messages but not the HTTP overlay headers (F-2); no postfiatd downgrade demonstrated |
| Hybrid downgrade | C-4B Gupta & Rana, arXiv:2609.21273: in their game-based model (Definition 1, downgrade game with an active man-in-the-middle adversary) a transcript-blind combiner is downgraded with certainty — Theorem 3(i) gives adversary advantage 1 — while a transcript-binding combiner blocks it up to a negligible term (Theorem 3(ii): advantage ≤ q_H/2^n + Adv^euf-cma_MAC; the paper's <2^−190 figure covers only the classical hash/query term q_H/2^n at n=256 under a realistic query budget (q_H < 2^66), with the MAC-forgery term additional — it is not a bound on the whole advantage. The result is stated in the paper's authenticated setting: entity authentication by the embedding protocol or pre-shared credentials, an active adversary that does not break the underlying primitives and makes at most q_H random-oracle queries, in the random-oracle model; for quantum adversaries the paper reads 2^n as 2^(n/2) in the worst case). A game-based proof corroborated by the authors' executed reference implementation, not a field experiment or a deployed-incident report | The combiner layer, not the KEM, decides downgrade resistance | Measured combiner is transcript-blind by construction; flagged as measurement-only (F-2); hybrid-edge battery confirms corrupted/tampered/omitted components are detected, not that the combiner resists downgrade |

---

## 8. Reproduction

`sh scripts/run_all.sh --verify-digests` — see `fresh-clone-repro.md`
for exact commands, expected outputs and full hashes.
