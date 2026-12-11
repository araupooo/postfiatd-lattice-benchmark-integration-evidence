#!/bin/sh
# kat_check.sh - NIST known-answer test verification.
#
# Two independent checks, both printed with full SHA-256 digests:
#   1. liboqs KAT: run liboqs kat_kem / kat_sig (single count and --all),
#      SHA-256 the stdout, compare against the pinned hashes in
#      liboqs tests/KATs/{kem,sig}/kats.json (the same check liboqs runs
#      in its own tests/test_kat.py).
#   2. Cross-implementation: run the pq-crystals PQCgenKAT generators and
#      diff the count=0 block byte-for-byte against the liboqs single
#      output. Both generators implement the same NIST KAT procedure
#      (AES-256-CTR DRBG, entropy input 0..47), so agreement means two
#      independent implementations produce identical KAT vectors.
#
# Usage: sh kat_check.sh [workdir]
# Exit code is non-zero on any mismatch. All output goes to stdout so the
# caller (run_all.sh) can capture it unedited as kat_check.log.
#
# Working-file isolation: the pq-crystals generators write their .rsp /
# .req files into a script-owned temporary child directory of the work
# directory (removed by trap on exit); this script never globs for or
# deletes files in a caller-supplied directory, and it operates only on
# the exact response filenames below. The liboqs single/all outputs and
# the extracted count-0 blocks are written to the work directory itself
# (they are shipped KAT artifacts, see scripts/kat-work/).
#
# SPDX-License-Identifier: MIT
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
VENDOR="$SCRIPT_DIR/vendor"
WORKDIR=${1:-"$SCRIPT_DIR/kat-work"}
LIBOQS_BUILD="$VENDOR/liboqs/build"
FAIL=0

mkdir -p "$WORKDIR"
cd "$WORKDIR"
TMPD=$(mktemp -d "$WORKDIR/.kat-tmp.XXXXXX")
trap 'rm -rf "$TMPD"' EXIT INT TERM

echo "kat_check: NIST known-answer tests"
echo "liboqs: vendor/liboqs @ 0.16.0 (5a1a854b0dc9f2141bdc771c555ee60c37950183)"
echo "kyber ref: vendor/kyber @ 3edd5af5991927164edd4aacebfcbee00b8064e7"
echo "dilithium ref: vendor/dilithium @ d35ba3fe5449bee3e6d43e1f296c3ca818bd36be"

check_kem() {
    # $1 = liboqs alg name, $2 = ref KAT binary basename (e.g. PQCgenKAT_kem768)
    # $3 = exact response filename the generator produces (e.g. PQCkemKAT_2400.rsp)
    alg=$1
    gen=$2
    rsp=$3
    echo "--- KEM $alg ---"
    "$LIBOQS_BUILD/tests/kat_kem" "$alg" > "liboqs-$alg-single.txt"
    "$LIBOQS_BUILD/tests/kat_kem" "$alg" --all > "liboqs-$alg-all.txt"
    single_hash=$(sha256sum "liboqs-$alg-single.txt" | cut -d' ' -f1)
    all_hash=$(sha256sum "liboqs-$alg-all.txt" | cut -d' ' -f1)
    echo "liboqs kat_kem $alg (single) sha256 = $single_hash"
    echo "liboqs kat_kem $alg (--all)  sha256 = $all_hash"
    want_single=$(python3 -c "import json;print(json.load(open('$VENDOR/liboqs/tests/KATs/kem/kats.json'))['$alg']['single'])")
    want_all=$(python3 -c "import json;print(json.load(open('$VENDOR/liboqs/tests/KATs/kem/kats.json'))['$alg']['all'])")
    echo "kats.json $alg single expected = $want_single"
    echo "kats.json $alg all    expected = $want_all"
    if [ "$single_hash" = "$want_single" ]; then
        echo "PASS: liboqs $alg single KAT hash matches kats.json"
    else
        echo "FAIL: liboqs $alg single KAT hash MISMATCH"
        FAIL=1
    fi
    if [ "$all_hash" = "$want_all" ]; then
        echo "PASS: liboqs $alg --all KAT hash matches kats.json"
    else
        echo "FAIL: liboqs $alg --all KAT hash MISMATCH"
        FAIL=1
    fi
    # Cross-implementation: pq-crystals reference generator. The
    # generator writes into the script-owned temp directory only.
    (cd "$TMPD" && "$VENDOR/kyber/ref/nistkat/$gen" > /dev/null 2>&1)
    [ -f "$TMPD/$rsp" ] || { echo "FAIL: pq-crystals $gen produced no $rsp"; FAIL=1; return; }
    echo "pq-crystals $gen produced $rsp"
    echo "pq-crystals $rsp sha256 = $(sha256sum "$TMPD/$rsp" | cut -d' ' -f1)"
    # Extract the count=0 block (through the ss = line) and compare.
    awk '/^count = 0$/{f=1} f{print} /^ss = /{if(f) exit}' "$TMPD/$rsp" > "ref-$alg-count0.txt"
    if cmp -s "ref-$alg-count0.txt" "liboqs-$alg-single.txt"; then
        echo "PASS: pq-crystals $alg count=0 block byte-identical to liboqs single KAT"
    else
        echo "FAIL: pq-crystals $alg count=0 block DIFFERS from liboqs single KAT"
        diff "ref-$alg-count0.txt" "liboqs-$alg-single.txt" | head -20 || true
        FAIL=1
    fi
}

check_sig() {
    # $1 = liboqs alg name, $2 = ref KAT binary basename (e.g. PQCgenKAT_sign3)
    # $3 = exact response filename the generator produces
    alg=$1
    gen=$2
    rsp=$3
    echo "--- SIG $alg ---"
    "$LIBOQS_BUILD/tests/kat_sig" "$alg" > "liboqs-$alg-single.txt"
    "$LIBOQS_BUILD/tests/kat_sig" "$alg" --all > "liboqs-$alg-all.txt"
    single_hash=$(sha256sum "liboqs-$alg-single.txt" | cut -d' ' -f1)
    all_hash=$(sha256sum "liboqs-$alg-all.txt" | cut -d' ' -f1)
    echo "liboqs kat_sig $alg (single) sha256 = $single_hash"
    echo "liboqs kat_sig $alg (--all)  sha256 = $all_hash"
    want_single=$(python3 -c "import json;print(json.load(open('$VENDOR/liboqs/tests/KATs/sig/kats.json'))['$alg']['single'])")
    want_all=$(python3 -c "import json;print(json.load(open('$VENDOR/liboqs/tests/KATs/sig/kats.json'))['$alg']['all'])")
    echo "kats.json $alg single expected = $want_single"
    echo "kats.json $alg all    expected = $want_all"
    if [ "$single_hash" = "$want_single" ]; then
        echo "PASS: liboqs $alg single KAT hash matches kats.json"
    else
        echo "FAIL: liboqs $alg single KAT hash MISMATCH"
        FAIL=1
    fi
    if [ "$all_hash" = "$want_all" ]; then
        echo "PASS: liboqs $alg --all KAT hash matches kats.json"
    else
        echo "FAIL: liboqs $alg --all KAT hash MISMATCH"
        FAIL=1
    fi
    (cd "$TMPD" && "$VENDOR/dilithium/ref/nistkat/$gen" > /dev/null 2>&1)
    [ -f "$TMPD/$rsp" ] || { echo "FAIL: pq-crystals $gen produced no $rsp"; FAIL=1; return; }
    echo "pq-crystals $gen produced $rsp"
    echo "pq-crystals $rsp sha256 = $(sha256sum "$TMPD/$rsp" | cut -d' ' -f1)"
    awk '/^count = 0$/{f=1} f{print} /^sm = /{if(f) exit}' "$TMPD/$rsp" > "ref-$alg-count0.txt"
    if cmp -s "ref-$alg-count0.txt" "liboqs-$alg-single.txt"; then
        echo "PASS: pq-crystals $alg count=0 block byte-identical to liboqs single KAT"
    else
        echo "FAIL: pq-crystals $alg count=0 block DIFFERS from liboqs single KAT"
        diff "ref-$alg-count0.txt" "liboqs-$alg-single.txt" | head -20 || true
        FAIL=1
    fi
}

check_kem ML-KEM-512 PQCgenKAT_kem512 PQCkemKAT_1632.rsp
check_kem ML-KEM-768 PQCgenKAT_kem768 PQCkemKAT_2400.rsp
check_kem ML-KEM-1024 PQCgenKAT_kem1024 PQCkemKAT_3168.rsp
check_sig ML-DSA-44 PQCgenKAT_sign2 PQCsignKAT_Dilithium2.rsp
check_sig ML-DSA-65 PQCgenKAT_sign3 PQCsignKAT_Dilithium3.rsp
check_sig ML-DSA-87 PQCgenKAT_sign5 PQCsignKAT_Dilithium5.rsp

if [ "$FAIL" = 0 ]; then
    echo "kat_check: ALL CHECKS PASSED"
    exit 0
else
    echo "kat_check: FAILURES PRESENT"
    exit 1
fi
