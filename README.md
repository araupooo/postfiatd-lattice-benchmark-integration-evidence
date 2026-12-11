# Post-Quantum Lattice Benchmark: ML-KEM and ML-DSA for postfiatd

Fixed-iteration benchmarks, NIST-style implementation KAT/hash checks
and cross-implementation comparison (not ACVP/CAVP, not certification),
constant-time spot checks and failure-handling batteries for ML-KEM
(FIPS 203) and ML-DSA (FIPS 204), using the pq-crystals reference
implementations and liboqs 0.16.0, translated into file:line-specific
integration guidance for the postfiatd codebase (transport, amendment
and validator paths).

## Results (reference run, 2026-12-11, AMD EPYC 9D25, gcc 13.3 `-O3`)

| Operation (median) | ML-KEM-768 | ML-DSA-65 |
|---|---|---|
| keypair | 90.1 µs (ref) / 15.1 µs (liboqs) | 235.5 µs (ref) / 47.2 µs (liboqs) |
| encaps / sign | 97.6 µs / 15.8 µs | 778.3 µs / 115.2 µs |
| decaps / verify | 124.8 µs / 18.6 µs | 216.9 µs / 47.3 µs |
| sizes (pk / sk / ct-or-sig) | 1184 / 2400 / 1088 B | 1952 / 4032 / 3309 B |

Hybrid (liboqs + OpenSSL): ML-KEM-768+X25519 encaps 128.0 µs median,
decaps 82.4 µs median (full combined secret compared for all 500
iterations, round trip OK); ML-DSA-65+Ed25519 verify 182.7 µs median,
combined signature 3,373 B. Standalone X25519 timing
(`scripts/outputs/x25519_timing.log`): keypair-generation median
53.470 µs, derive median 56.615 µs.
All six KAT single-count and all-count hashes match liboqs `kats.json`,
and the reference KAT generators agree byte-for-byte. Failure batteries:
31/31 (ML-KEM-768), 23/23 (ML-DSA-65) and 23/23 (hybrid edge cases)
PASS. Spot checks: no timing
difference detected (median ratios 1.0004 / 0.9998 — coarse check only).

Headline findings: a validation's crypto payload grows from ≤105 B to
5,261 B with ML-DSA-65 (50x); in the Gupta–Rana game-based model a
transcript-blind hybrid combiner is downgraded with certainty (Theorem
3(i), advantage 1), so any hybrid must bind the negotiation transcript;
use liboqs ≥ 0.16.0 (or an equivalent maintained implementation) for
integration/prototyping work, never the reference code — the kyber
repository states it is no longer actively maintained (its README
recommends mlkem-native), the dilithium repository carries no
maintenance statement, and neither is a deployment candidate — liboqs
itself is not recommended by upstream for production use, so production
readiness is unresolved by this pack.

## Documents

- `benchmark-report.md` — results, postfiatd call-site map, severity-ranked
  findings register, comparison with external failure cases.
- `integration-decision-record.md` — scope, deployment assumptions,
  logging/telemetry limits, retry/rollback coverage.
- `claim-evidence-index.md` — every claim mapped to a script + unedited
  output or a pinned primary source; unverifiable claims listed separately.
- `fresh-clone-repro.md` — exact reproduction steps with full hashes.
- `index.html` — landing summary (HTML) of the results and findings.

## Reproduce

```
sh scripts/run_all.sh --verify-digests
```

Rebuilds every harness from the pinned sources, re-runs them, and checks
the deterministic logs against `scripts/outputs/SHA256SUMS`. Two
consecutive runs on the reference machine produced byte-identical digests.
See `fresh-clone-repro.md` for pins, expected hashes and troubleshooting.

## Layout

```
scripts/            harnesses (C + shell), Makefile, run_all.sh
scripts/outputs/    unedited logs + SHA256SUMS + environment record
scripts/vendor/     pinned sources, cloned by `make vendor` (build artifact)
scripts/bin/        compiled harnesses (build artifact)
```

All keys in this repository are disposable test keys. Their randomness
is NOT all fixed-seed: the KAT generators, failure batteries and the
signature spot check use fixed, public coins or a fixed-seed test DRBG
for reproducibility, but the reference KEM and signature benchmarks
(`bench_ref_kem.c`, `bench_ref_sig.c`) draw their keys from OS
randomness (`/dev/urandom` via `getrandom`), and the liboqs benchmarks
draw theirs from the library's system RNG (OpenSSL `RAND_bytes` by
default). Hedged signing draws fresh randomness on every sign. Never
use any of them to sign or encapsulate anything real.
