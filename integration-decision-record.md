# Integration Decision Record — ML-KEM / ML-DSA in postfiatd

**Scope:** what this record decides, and what it explicitly does not.
This record is an evidence pack for the measured costs and failure
behaviour of ML-KEM and ML-DSA against the postfiatd codebase at commit
`0085a1ff885d6a446369cf73a4430f75af22be55`. It is not a deployment plan,
not a migration schedule, and not an approval to change any production
code. Every decision below is conditional on the evidence cited; where
evidence is missing, the decision is "do not proceed until measured"
(see §6 of `benchmark-report.md`).

## 1. Decisions

### D-1. Parameter-set recommendation (conditional)

- **Transport / handshake KEM, if a hybrid is ever deployed:**
  ML-KEM-768. Rationale: category 3, decapsulation failure rate 2^-164.8
  (FIPS 203 Table 1), median decaps 124.838 µs reference / 18.578 µs
  liboqs — the middle of the measured range, with no size penalty over
  ML-KEM-512 that matters at these magnitudes (ciphertext 1,088 B vs
  768 B) and a full category step over ML-KEM-512.
- **Validator / ledger signatures, if a migration is ever deployed:**
  ML-DSA-65. Rationale: category 3, verify median 216.926 µs reference /
  47.321 µs liboqs, signature 3,309 B. ML-DSA-44 (2,420 B) is the fallback
  if the wire-size budget (§3) cannot absorb ML-DSA-65; ML-DSA-87
  (4,627 B signature) is excluded from the peer path until a
  fragmentation/transport plan exists (finding F-1).
- **Status:** recommendation only. No code change is authorised by this
  record.

### D-2. Implementation choice

- Use liboqs ≥ 0.16.0 (or an equivalent maintained implementation such
  as mlkem-native) for integration/prototyping work. The pq-crystals
  reference implementations are the correctness baseline for this pack
  only: the kyber repository states it is no longer actively maintained
  and recommends mlkem-native, and liboqs 0.16.0 is the version that
  fixes CVE-2026-44519. liboqs is a maintained integration/prototyping
  library, not a production approval: upstream states it is not
  recommended for production or sensitive data, and production readiness
  is unresolved by this pack.
- Do not vendor the reference implementations into postfiatd. The
  measured liboqs build is ~6.7x faster on ML-KEM-768 decapsulation and
  ~4.6x faster on ML-DSA-65 verification than the reference on the
  measurement machine; deployment timing must use integration-library
  numbers.

### D-3. Hybrid shape (conditional)

- Any hybrid must bind the session key and the confirmation tag to a
  hash of the full negotiation transcript, and must fail closed if the
  peer does not offer the post-quantum option (finding F-2). The
  concatenation combiner measured in this pack is transcript-blind by
  construction and is a measurement vehicle only — it must not be
  deployed as-is.
- Hybrid signatures are concatenated (both must verify). A single
  "either verifies" rule is a downgrade path and is excluded.

### D-4. Signing variant

- Use the hedged (randomised) ML-DSA signing variant (FIPS 204 §3.4).
  The hedged variant is the default in FIPS 204 and is what was measured
  here: the pinned `dilithium/ref/config.h:5` defines
  `DILITHIUM_RANDOMIZED_SIGNING`, so the reference benchmarks sign
  hedged. A deterministic-mode comparison was not measured; it would
  need an explicit separate build with the configuration disabled.

### D-5. What is NOT decided here

- No decision on whether postfiatd migrates at all, or when. That
  decision needs the missing measurements in §6 of
  `benchmark-report.md` (handshake header limits, aggregate gossip
  cost, constant-time audit).
- No decision on the amendment/activation mechanism for a signature
  migration. The amendment path was mapped
  (`AmendmentTable.cpp:813-838`, `doVoting()` at `:847+`), but its
  activation timing was not measured.

## 2. Scope and exclusions

**In scope:** ML-KEM-512/768/1024 key generation, encapsulation,
decapsulation; ML-DSA-44/65/87 key generation, signing, verification;
the two hybrid combinations in §2.3 of `benchmark-report.md`;
failure behaviour of the reference implementations; call-site mapping
for signature verification, validator/amendment paths, and the
transport/TLS handshake in postfiatd at the pinned commit.

**Excluded:** SLH-DSA (not measured); stateful hash-based signatures;
any change to postfiatd source code; any performance claim under
concurrent load (all benchmarks are single-threaded); any claim about
machines other than the measurement machine; any production deployment
or key generation for real use. All keys in this pack are disposable
test keys and must never be used to sign or encapsulate anything real.
Their randomness is NOT all fixed-seed: the KAT generators, failure
batteries and the signature spot check use fixed public coins or a
fixed-seed test DRBG (`det_randombytes.c`) for reproducibility, but the
reference benchmarks (`bench_ref_kem.c`, `bench_ref_sig.c`) draw their
keys from OS randomness — the vendor `randombytes.c` reads
`/dev/urandom` via the `getrandom` syscall on Linux — and the liboqs
benchmarks draw theirs from the library's system RNG (OpenSSL
`RAND_bytes` by default in this build). Hedged signing likewise draws
fresh randomness on every sign. Fixed-seed reproducibility in the
test-only harnesses is a test property, not a property of the keys:
nothing here is deterministic key generation for real use.

## 3. Deployment assumptions (all must hold for the numbers to apply)

1. The deployment uses liboqs ≥ 0.16.0 (or equivalent) built with the
   same optimisation level as measured (AVX2 enabled, `-O3`).
   The reference-implementation timings are a correctness baseline,
   not a deployment budget.
2. Signing latency is budgeted at p95 or higher, not the median
   (finding F-7): ML-DSA-65 sign p95 is 3.2x its median in the
   reference implementation (2472.481 / 778.328 µs) and 2.8x in liboqs
   (324.176 / 115.178 µs).
3. The per-message byte budget for validations, proposals and handshake
   headers is set before migration (finding F-1), and ML-DSA-87 is
   excluded from the peer path until a fragmentation plan exists.
4. Encapsulation keys are bound to the existing trust anchors
   (validator manifests, validator list) before use (finding F-5).
5. The signing context string is short and fixed-length (finding F-6);
   contexts over 255 bytes fail closed at signing time.
6. The RNG used for key generation and encapsulation meets the FIPS 203
   §3.3 strength for the chosen parameter set (128 / 192 / 256 bits for
   ML-KEM-512/768/1024). The randomness used in hedged signing
   (`rnd`) is covered by FIPS 204 §3.6.1, which says it should ideally
   come from an approved RBG but that other methods for generating
   fresh random values may be used, since its purpose is to blunt
   side-channel and fault attacks on deterministic signatures.

## 4. Logging and telemetry limits

- **Never log** a decapsulation outcome, a shared secret, a private key,
  a seed, or a signature's raw bytes beyond a truncated hash. There is
  no observable decapsulation outcome at the API layer by design for
  the internal implicit-rejection outcome after input validation (FIPS
  203 Algorithm 18 returns rc=0 with either the real or the implicit-
  rejection secret), so there is nothing to log about that outcome —
  and a caller that exposes a decapsulation outcome anyway has built
  an oracle. Caller-visible validation failures (wrong lengths) and
  API errors are different: they remain observable, must still be
  handled, and may be logged as input-validation events (never with
  the failing input bytes). A key-confirmation mismatch is a separate,
  protocol-level event: never count it per peer in a metric that an
  unprivileged observer can read (finding F-4).
- **Never log** timing measurements of individual cryptographic
  operations in production; aggregate only, and only over windows
  large enough that a single operation's timing is not recoverable.
- **May log:** parameter set in use, operation counts per minute,
  p50/p95 latency aggregates per operation, verification-failure counts
  for signatures (a signature verification failure is a public,
  expected event, unlike a decapsulation failure — but log the count
  only, never the failing input).
- Telemetry that records per-peer failure counts must be treated as
  sensitive: a peer that can observe its own failure count can use it
  as an oracle. This applies to key-confirmation failures, not to
  signature-verification failures.

## 5. Retry and rollback coverage

- **Decapsulation:** no retry on the internal implicit-rejection
  outcome. After input validation, a decapsulation either returns a
  shared secret or the implicit-rejection value; both are returned
  with the same success code by design (FIPS 203 Algorithm 18). There
  is nothing to retry, and retrying on an observed key-confirmation
  mismatch would risk creating an oracle (finding F-4). Input
  validation failures are caller errors, not decapsulation outcomes,
  and are handled (and fixed) at the call site, not retried. If a
  key-confirmation mismatch is ever observed for an honestly generated
  ciphertext, treat it as a security event and rotate the affected key
  material (the nominal honest-input failure rate is 2^-164.8 for
  ML-KEM-768). An ordinary key-confirmation failure does not by itself
  prove a secret-dependent failure oracle; that needs protocol-specific
  analysis.
- **Signing:** no retry on a signing failure. ML-DSA signing failure
  (other than an invalid input, which is a caller bug) indicates a
  broken implementation or RNG, not a transient condition.
- **Verification failure:** a failed signature verification means the
  message is rejected. No retry, no fallback to the other scheme in a
  hybrid pair (a hybrid signature verifies only if both components
  verify, decision D-3).
- **Rollback:** a hybrid deployment must be able to roll back to
  classical-only operation by configuration, but the rollback must be
  an operator action recorded in the amendment/consensus log — never
  an automatic fallback triggered by a peer's offer (that is the
  downgrade in finding F-2). Rollback does not delete already-accepted
  hybrid signatures from the ledger; they remain valid under the rules
  in force when they were accepted.
- **Key compromise response:** ML-KEM decapsulation keys and ML-DSA
  signing keys are long-lived validator identity material. Compromise
  of a validator's signing key is handled through the existing manifest
  revocation path (`Manifest::verify()`,
  `src/xrpld/app/misc/detail/Manifest.cpp:196-213`); a post-quantum
  migration changes what that path carries — key and signature sizes,
  and the key-format boundaries (`PublicKey.cpp:224-235` recognises
  only 33-byte keys, `verifyDigest` requires secp256k1 at
  `PublicKey.cpp:245-246`, `verifyHandshake` rejects non-secp256k1 keys
  at `Handshake.cpp:294-295`, and `STValidation::isValid()` asserts
  secp256k1-only at `STValidation.cpp:127-129`) — not just the sizes.

## 6. Open questions (unresolved by this pack)

1. Do the postfiatd peer handshake HTTP headers accept a 4,412-byte
   (or 4,500-byte hybrid) Base64 session-signature header value?
   Not measured.
2. What is the aggregate gossip bandwidth of 5,261-byte validations at
   production validator counts? Not measured.
3. Is the chosen integration library (liboqs) constant-time under
   cache-timing analysis, not just median timing? Not measured. (The
   spot checks here target the reference implementation only.)
4. Which amendment activates a signature migration, and on what
   timeline? Not decided. (The generic rule — threshold max(1, floor(N*r))
   with r = 204/256 before `fixAmendmentMajorityCalc` and r = 67/100 after it, `>=`
   for the legacy branch or a one-validator set and strictly `>` for the fixed branch
   otherwise, two-week default holding period — is verified; which threshold branch is active on
   a live network was not determined, and the migration-specific
   timeline is not.)
5. Are the FIPS 203 §7.2 modulus check and §7.3 hash check implemented
   by the chosen integration, and is the deterministic-signing variant
   ever needed? Not measured here.
