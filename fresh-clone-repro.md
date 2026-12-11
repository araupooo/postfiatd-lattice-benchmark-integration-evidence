# Fresh-Clone Reproduction

Reproduce every result in `benchmark-report.md` from a fresh clone of
this repository. No step needs an account, a credential, or a payment.
Timings are machine-specific and will differ from the reference run;
sizes, KAT hashes, failure-battery outcomes and the digest verification
must match exactly.

## 1. Environment

- Linux x86_64 (reference run: Ubuntu 24.04, kernel 7.0.0-56-generic,
  AMD EPYC 9D25, 4 vCPU, 8 GB RAM).
- Toolchain: `cc` / `gcc` ≥ 12, `cmake` ≥ 3.25, `make`, `git`,
  `python3` ≥ 3.10, `openssl` (CLI) for SHA-256, `libssl-dev`
  (OpenSSL headers + `libcrypto.so`).
- Network access to `github.com` and `nvlpubs.nist.gov` at build time
  (the Makefile clones the pinned sources). No other network access is
  needed at run time.

Reference-run toolchain (recorded 2026-12-11, `scripts/outputs/environment.txt`):

```
cc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0
cmake version 3.28.3
Python 3.12.3
OpenSSL 3.0.13 30 Jan 2024
```

## 2. Pinned dependencies

| Dependency | Pin | How the build verifies it |
|---|---|---|
| pq-crystals/kyber | commit `3edd5af5991927164edd4aacebfcbee00b8064e7` | `make vendor` checks `git rev-parse HEAD` after checkout |
| pq-crystals/dilithium | commit `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be` | same |
| open-quantum-safe/liboqs | tag `0.16.0`, commit `5a1a854b0dc9f2141bdc771c555ee60c37950183` | same (`--depth 1 --branch 0.16.0`) |
| FIPS 203 | `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf` | sha256 `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac` |
| FIPS 204 | `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf` | sha256 `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b` |

The postfiatd checkout is **not** part of this repository. For the
call-site mapping, clone it next to the repository and check out the
pinned commit:

```
git clone https://github.com/postfiatorg/postfiatd.git postfiatd-0085a1f
git -C postfiatd-0085a1f checkout 0085a1ff885d6a446369cf73a4430f75af22be55
git -C postfiatd-0085a1f rev-parse HEAD
# expected: 0085a1ff885d6a446369cf73a4430f75af22be55
```

## 3. Commands

The published repository is https://github.com/araupooo/postfiatd-lattice-benchmark-integration-evidence — clone it into `lattice-benchmark` and check out the immutable pack commit `17aad2b5c8611e3c36347cfc229e598fd9bde018` (the commit containing the complete evidence set). Then:

```
cd lattice-benchmark
sh scripts/run_all.sh --verify-digests
```

`run_all.sh` builds the harnesses (including a minimal liboqs build:
ML-KEM-512/768/1024 + ML-DSA-44/65/87 only), runs every harness, writes
unedited logs to `scripts/outputs/`, and verifies the deterministic
digests. Expected final lines:

```
run_all: verifying deterministic digests
kat_check.log: OK
failure_battery_kem.log: OK
failure_battery_sig.log: OK
failure_battery_hybrid.log: OK
run_all: digests OK
run_all: ALL HARNESSES PASSED
```

Total run time on the reference machine: a warm-cache re-run takes
~40 s; a first run takes ~110 s total (clean minimal liboqs build
~60 s, benchmarks ~15 s, the rest is KAT generation and harness
overhead). The liboqs build dominates the first run.

## 4. Expected outputs

### 4.1 Deterministic logs — must match exactly

`scripts/outputs/SHA256SUMS` after a successful run:

```
07ed74cef643ab62b42cd3f7c3e30d9f06a5e5da9dff3334c8f6f3098668df26  kat_check.log
67501128c72d69ab2582403db515c1323d38dbff95000ebe1a496860dca0e7cf  failure_battery_kem.log
2b1952cf068b116726bfed69a07cff5d3f75203100990f2cf484a9c36b354fd2  failure_battery_sig.log
f48d9de11acfab29272e1871d90c4f66b54b7fcf431ef13b1dc3448ee5ff90af  failure_battery_hybrid.log
```

Verify with:

```
cd scripts/outputs && sha256sum -c SHA256SUMS
# expected: kat_check.log: OK / failure_battery_kem.log: OK / failure_battery_sig.log: OK / failure_battery_hybrid.log: OK
```

`environment.txt` is **not** covered by `SHA256SUMS`: it records the
machine (CPU model, kernel, toolchain), which differs per machine by
design.

### 4.2 KAT hashes — must match exactly

From `scripts/outputs/kat_check.log` (all 18 checks PASS, including 6
cross-implementation byte-identical count-0 blocks):

```
liboqs kat_kem ML-KEM-512 (single) sha256 = c70041a761e01cd6426fa60e9fd6a4412c2be817386c8d0f3334898082512782
liboqs kat_kem ML-KEM-512 (--all)  sha256 = 74b470e797cbdbd589a31d387d36c72aad5033446ab5159bf4014c24652b1173
liboqs kat_kem ML-KEM-768 (single) sha256 = 5352539586b6c3df58be6158a6250aeff402bd73060b0a3de68850ac074c17c3
liboqs kat_kem ML-KEM-768 (--all)  sha256 = e5d6911117c708d8342702db222f66bef5ac5b0314fb8bc36eb22a536c9b34fb
liboqs kat_kem ML-KEM-1024 (single) sha256 = f580d851e5fb27e6876e5e203fa18be4cdbfd49e05d48fec3d3992c8f43a13e6
liboqs kat_kem ML-KEM-1024 (--all)  sha256 = 81d1ae0468f62154885b6f2a293c0eb48f9339645357a88bbbc186c57ab0ace0
liboqs kat_sig ML-DSA-44 (single) sha256 = 9a196e7fb32fbc93757dc2d8dc1924460eab66303c0c08aeb8b798fb8d8f8cf3
liboqs kat_sig ML-DSA-44 (--all)  sha256 = 54322d25c05b96941aec73eb3ee27a975d38a34bfb53ef4cb9fd4a8e9cab554c
liboqs kat_sig ML-DSA-65 (single) sha256 = 7cb96242eac9907a55b5c84c202f0ebd552419c50b2e986dc2e28f07ecebf072
liboqs kat_sig ML-DSA-65 (--all)  sha256 = 47e1ca6d4a45e9853e381954cf97206eca22993deade3cade45bd9d9457c93f9
liboqs kat_sig ML-DSA-87 (single) sha256 = 4537905d2aabcf302fab2f242baed293459ecda7c230e6a67063b02c7e2840ed
liboqs kat_sig ML-DSA-87 (--all)  sha256 = 12382114979d5b64436aebfe6db02d61c07859429233105e936752cb77cc585a
```

Reference KAT response files generated during the check (hashes recorded
in `kat_check.log`):

```
pq-crystals PQCkemKAT_1632.rsp sha256 = a30184edee53b3b009356e1e31d7f9e93ce82550e3c622d7192e387b0cc84f2e
pq-crystals PQCkemKAT_2400.rsp sha256 = 729367b590637f4a93c68d5e4a4d2e2b4454842a52c9eec503e3a0d24cb66471
pq-crystals PQCkemKAT_3168.rsp sha256 = 3fba7327d0320cb6134badf2a1bcb963a5b3c0026c7dece8f00d6a6155e47b33
pq-crystals PQCsignKAT_Dilithium2.rsp sha256 = 1d29c3b4ec68e3455f87f49b3386a2a6fc5e167c76e476c4770317ffbb97d242
pq-crystals PQCsignKAT_Dilithium3.rsp sha256 = 3c9427c9939788031cbaf2cdfa3e49c1e69ead5584516ad513567a4880fa64b6
pq-crystals PQCsignKAT_Dilithium5.rsp sha256 = 8f35a98d3672e89fe8b4d461ff62a145edfe972e515a9bccec248b7899b718ec
```

### 4.3 Failure batteries — must match exactly

```
scripts/outputs/failure_battery_kem.log: summary: 31 PASS, 0 FAIL
scripts/outputs/failure_battery_sig.log: summary: 23 PASS, 0 FAIL
scripts/outputs/failure_battery_hybrid.log: summary: 23 PASS, 0 FAIL
```

Key artifact hashes (fixed coins / fixed-seed test DRBG, so these are
reproducible):

```
sha256(public_key) ML-KEM-768   = 0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9
sha256(ciphertext) ML-KEM-768   = 39826fe40dc54a3fef68b7c228ed8fb22931012b6fa3bd3e7f204d54db0ac1e1
sha256(shared_secret) ML-KEM-768 = 0118707cb4fee1ea9004263262448f62d25696336983f298091637c25f1a12dd
sha256(signature) ML-DSA-65     = 5b908260163641bcc3131f32a0f78b346a9250ce01c51c322637c995bf2904d0
```

### 4.4 Timing logs — shape must match, values will differ

`scripts/outputs/benchmark_ref.log` must contain all six parameter
sets (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-44`,
`ML-DSA-65`, `ML-DSA-87`), each with a `round_trip: OK` and a `status:
PASS` line, and the sizes in §2 of `benchmark-report.md` must match
exactly (sizes are deterministic; only timings vary).
`scripts/outputs/benchmark_liboqs.log` must additionally contain the
two hybrid parameter sets (`hybrid ML-KEM-768 + X25519`,
`hybrid ML-DSA-65 + Ed25519`).
`scripts/outputs/ct_spotcheck_kem.log` and `ct_spotcheck_sig.log` must
each end with `status: PASS` and a verdict line; the median ratios on
the reference machine were 1.0004 and 0.9998 — on another machine the
ratios will differ, and no near-1.0 value is promised there; only the
shipped reference-machine values are recorded here. Sampling is
noise-aware (warm-up, interleaved counterbalanced A/B batches,
per-batch medians in the log); a FAIL is a measurement anomaly to
investigate, never "rerun until green" (see `run_all.sh` and
`benchmark-report.md` §1 for the retained anomaly on record).
`scripts/outputs/x25519_timing.log` must contain the `x25519-keygen`
and `x25519-derive` rows, the two-direction setup line
(`setup: round-trip OK (both derives agree, 32/32 bytes)`), and end
with `status: PASS`; the reference medians were 53.470 µs (keygen) and
56.615 µs (derive) — timing values vary per run, so these are
order-of-magnitude references, not pass/fail thresholds.

Reference-machine medians (for order-of-magnitude comparison only, not
for pass/fail): ML-KEM-768 decaps 124.838 µs (reference) / 18.578 µs
(liboqs); ML-DSA-65 verify 216.926 µs (reference) / 47.321 µs (liboqs);
hybrid encaps 128.032 µs; hybrid verify 182.734 µs.

## 5. Troubleshooting

- `make vendor` fails on the liboqs clone: the full liboqs history is
  large; the Makefile uses `--depth 1 --branch 0.16.0` (shallow). If the
  clone still fails, retry — the failure is network, not the pack.
- Vendor pin / cleanliness failure (`make check-pins`): `run_all.sh`
  asserts the three pinned commits AND that no tracked vendor file is
  modified or staged. A dirty vendor tree fails the run; restore the
  pinned checkout (`git -C scripts/vendor/<name> checkout -- .` and
  re-check the commit) instead of building from changed sources.
  Pristine checkouts are required.
- Dependency rebuild: if vendor source, the compiler, or the CMake
  configuration changes, incremental reuse is NOT valid — run
  `make rebuild-deps` (wipes `vendor/liboqs/build` and the KAT
  generators, then rebuilds them) before re-running the suite. The
  effective liboqs build configuration (compiler, base and release
  flags, configured runtime CPU dispatch + available CPU features —
  the implementation actually selected per operation was not observed)
  is recorded in `scripts/outputs/environment.txt`.
- Stale outputs: `run_all.sh` deletes every log it regenerates before
  running anything, so an aborted run can never leave an earlier run's
  log in place to be mistaken for fresh evidence. If a run aborts, the
  missing logs fail the structural checks — re-run, do not copy old
  logs back in.
- `OQS_KEM_new failed`: the liboqs minimal build must use the internal
  identifiers `KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87`
  (see `scripts/Makefile`). Display names such as `ML-KEM-512` match
  nothing in the filter and silently disable every algorithm.
- Digest mismatch on a re-run: check that no harness output was edited
  and that the vendor checkouts are at the pinned commits
  (`git -C scripts/vendor/kyber rev-parse HEAD`, etc.). Timing logs are
  never compared by hash; only the four deterministic logs are.
- `kat_check.sh` failures: confirm the liboqs build produced
  `vendor/liboqs/build/tests/kat_kem` and `kat_sig`, and that
  `vendor/kyber/ref/nistkat/PQCgenKAT_kem*` and
  `vendor/dilithium/ref/nistkat/PQCgenKAT_sign*` exist (`make kat`).
