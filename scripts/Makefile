# Makefile - lattice benchmark harnesses
#
# Pinned dependencies (verified 2026-12-11):
#   pq-crystals/kyber     commit 3edd5af5991927164edd4aacebfcbee00b8064e7
#   pq-crystals/dilithium commit d35ba3fe5449bee3e6d43e1f296c3ca818bd36be
#   open-quantum-safe/liboqs tag 0.16.0
#                          commit 5a1a854b0dc9f2141bdc771c555ee60c37950183
#   FIPS 203 / FIPS 204 PDFs: nvlpubs.nist.gov (sha256 recorded in
#   fresh-clone-repro.md)
#
# `make vendor` clones the pinned sources into scripts/vendor/.
# `make all` builds every harness. `make kat` builds the NIST KAT
# generators. Run the suite with ./run_all.sh, not by hand.
#
# Build-integrity policy (S2): `make check-pins` asserts the pinned
# commits AND that no tracked vendor file is modified or staged, so a
# dirty checkout fails the run instead of silently building from
# changed sources. `liboqs` and `kat` are phony targets: every build
# invokes the dependency build systems' own incremental checks
# (cmake --build / the reference Makefiles), which decide what to
# rebuild. If vendor source, the compiler, or the CMake configuration
# changes, incremental reuse is NOT valid: run `make rebuild-deps`
# for a full dependency rebuild (wipes vendor/liboqs/build and the
# KAT generators) before re-running the suite.
#
# SPDX-License-Identifier: MIT

CC ?= cc
CFLAGS ?= -O3 -Wall -Wextra -fomit-frame-pointer
ROOT := $(CURDIR)
VENDOR := $(ROOT)/vendor
BIN := $(ROOT)/bin

KYBER_COMMIT := 3edd5af5991927164edd4aacebfcbee00b8064e7
DILITHIUM_COMMIT := d35ba3fe5449bee3e6d43e1f296c3ca818bd36be
LIBOQS_TAG := 0.16.0
LIBOQS_COMMIT := 5a1a854b0dc9f2141bdc771c555ee60c37950183

KYBER_REF := $(VENDOR)/kyber/ref
DILITHIUM_REF := $(VENDOR)/dilithium/ref
LIBOQS := $(VENDOR)/liboqs
LIBOQS_BUILD := $(LIBOQS)/build

KYBER_SOURCES := kem.c indcpa.c polyvec.c poly.c ntt.c cbd.c reduce.c \
	verify.c fips202.c symmetric-shake.c
DILITHIUM_SOURCES := sign.c packing.c polyvec.c poly.c ntt.c reduce.c \
	rounding.c fips202.c symmetric-shake.c

.PHONY: all vendor liboqs kat check-pins clean rebuild-deps

all: $(BIN)/bench_ref_kem512 $(BIN)/bench_ref_kem768 \
	$(BIN)/bench_ref_kem1024 $(BIN)/bench_ref_sig2 \
	$(BIN)/bench_ref_sig3 $(BIN)/bench_ref_sig5 \
	$(BIN)/failure_battery_kem $(BIN)/failure_battery_sig \
	$(BIN)/failure_battery_hybrid \
	$(BIN)/ct_spotcheck_kem $(BIN)/ct_spotcheck_sig \
	$(BIN)/bench_liboqs $(BIN)/x25519_timing

# check-pins: assert the vendor checkouts are at the pinned commits
# AND that no tracked vendor file is modified or staged, before any
# build. The vendor clone rules only assert on initial clone; an
# existing vendor/ directory bypasses them, so this target is the
# enforcement point (run_all.sh calls it before building). A dirty
# vendor tree fails here instead of building from changed sources;
# pristine checkouts are required (see the build-integrity policy in
# the header comment).
.PHONY: check-pins
check-pins: $(VENDOR)/kyber $(VENDOR)/dilithium $(VENDOR)/liboqs
	test "$$(git -C $(VENDOR)/kyber rev-parse HEAD)" = "$(KYBER_COMMIT)"
	test "$$(git -C $(VENDOR)/dilithium rev-parse HEAD)" = "$(DILITHIUM_COMMIT)"
	test "$$(git -C $(VENDOR)/liboqs rev-parse HEAD)" = "$(LIBOQS_COMMIT)"
	git -C $(VENDOR)/kyber diff --quiet HEAD --
	git -C $(VENDOR)/kyber diff --cached --quiet HEAD --
	git -C $(VENDOR)/dilithium diff --quiet HEAD --
	git -C $(VENDOR)/dilithium diff --cached --quiet HEAD --
	git -C $(VENDOR)/liboqs diff --quiet HEAD --
	git -C $(VENDOR)/liboqs diff --cached --quiet HEAD --

vendor: $(VENDOR)/kyber $(VENDOR)/dilithium $(VENDOR)/liboqs

$(VENDOR)/kyber:
	git clone https://github.com/pq-crystals/kyber.git $@
	git -C $@ checkout $(KYBER_COMMIT)
	test "$$(git -C $@ rev-parse HEAD)" = "$(KYBER_COMMIT)"

$(VENDOR)/dilithium:
	git clone https://github.com/pq-crystals/dilithium.git $@
	git -C $@ checkout $(DILITHIUM_COMMIT)
	test "$$(git -C $@ rev-parse HEAD)" = "$(DILITHIUM_COMMIT)"

$(VENDOR)/liboqs:
	git clone --depth 1 --branch $(LIBOQS_TAG) \
		https://github.com/open-quantum-safe/liboqs.git $@
	test "$$(git -C $@ rev-parse HEAD)" = "$(LIBOQS_COMMIT)"

# liboqs / kat are PHONY: every build runs the dependency build
# systems' own incremental checks (cmake --build / the reference
# Makefiles), which decide what to rebuild. A directory prerequisite
# alone would make these no-ops after the first build and let stale
# dependency binaries survive a source change.
liboqs: $(VENDOR)/liboqs
	if [ ! -d $(LIBOQS_BUILD) ]; then \
		cmake -S $(LIBOQS) -B $(LIBOQS_BUILD) \
			-DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87" \
			-DCMAKE_BUILD_TYPE=Release -DOQS_BUILD_ONLY_LIB=OFF; \
	fi
	cmake --build $(LIBOQS_BUILD) -j4
	test -f $(LIBOQS_BUILD)/lib/liboqs.a
	test -x $(LIBOQS_BUILD)/tests/kat_kem
	test -x $(LIBOQS_BUILD)/tests/kat_sig

kat: $(VENDOR)/kyber $(VENDOR)/dilithium
	$(MAKE) -C $(KYBER_REF) nistkat/PQCgenKAT_kem512
	$(MAKE) -C $(KYBER_REF) nistkat/PQCgenKAT_kem768
	$(MAKE) -C $(KYBER_REF) nistkat/PQCgenKAT_kem1024
	$(MAKE) -C $(DILITHIUM_REF) nistkat/PQCgenKAT_sign2
	$(MAKE) -C $(DILITHIUM_REF) nistkat/PQCgenKAT_sign3
	$(MAKE) -C $(DILITHIUM_REF) nistkat/PQCgenKAT_sign5

# Full dependency rebuild: required when vendor source, the compiler,
# or the CMake configuration changes (incremental reuse is only valid
# when none of those changed). run_all.sh does NOT call this; it is an
# explicit operator step, documented in fresh-clone-repro.md.
rebuild-deps: clean
	rm -rf $(LIBOQS_BUILD) \
		$(KYBER_REF)/nistkat/PQCgenKAT_kem512 \
		$(KYBER_REF)/nistkat/PQCgenKAT_kem768 \
		$(KYBER_REF)/nistkat/PQCgenKAT_kem1024 \
		$(DILITHIUM_REF)/nistkat/PQCgenKAT_sign2 \
		$(DILITHIUM_REF)/nistkat/PQCgenKAT_sign3 \
		$(DILITHIUM_REF)/nistkat/PQCgenKAT_sign5
	$(MAKE) liboqs kat

$(BIN):
	mkdir -p $(BIN)

# --- reference KEM benchmarks (randombytes from /dev/urandom) ---
$(BIN)/bench_ref_kem512: bench_ref_kem.c bench_common.h $(VENDOR)/kyber | $(BIN)
	$(CC) $(CFLAGS) -DKYBER_K=2 \
		-DKYBER_COMMIT='"$(KYBER_COMMIT)"' \
		-I$(KYBER_REF) $(addprefix $(KYBER_REF)/,$(KYBER_SOURCES)) \
		$(KYBER_REF)/randombytes.c bench_ref_kem.c -o $@
$(BIN)/bench_ref_kem768: bench_ref_kem.c bench_common.h $(VENDOR)/kyber | $(BIN)
	$(CC) $(CFLAGS) -DKYBER_K=3 \
		-DKYBER_COMMIT='"$(KYBER_COMMIT)"' \
		-I$(KYBER_REF) $(addprefix $(KYBER_REF)/,$(KYBER_SOURCES)) \
		$(KYBER_REF)/randombytes.c bench_ref_kem.c -o $@
$(BIN)/bench_ref_kem1024: bench_ref_kem.c bench_common.h $(VENDOR)/kyber | $(BIN)
	$(CC) $(CFLAGS) -DKYBER_K=4 \
		-DKYBER_COMMIT='"$(KYBER_COMMIT)"' \
		-I$(KYBER_REF) $(addprefix $(KYBER_REF)/,$(KYBER_SOURCES)) \
		$(KYBER_REF)/randombytes.c bench_ref_kem.c -o $@

# --- reference SIG benchmarks (hedged/randomised signing: the pinned
# dilithium ref/config.h defines DILITHIUM_RANDOMIZED_SIGNING, so sign.c
# draws fresh randomness via ref randombytes.c (/dev/urandom) per FIPS 204
# section 3.4; NOT deterministic signing) ---
$(BIN)/bench_ref_sig2: bench_ref_sig.c bench_common.h $(VENDOR)/dilithium | $(BIN)
	$(CC) $(CFLAGS) -DDILITHIUM_MODE=2 \
		-DDILITHIUM_COMMIT='"$(DILITHIUM_COMMIT)"' \
		-I$(DILITHIUM_REF) \
		$(addprefix $(DILITHIUM_REF)/,$(DILITHIUM_SOURCES)) \
		$(DILITHIUM_REF)/randombytes.c bench_ref_sig.c -o $@
$(BIN)/bench_ref_sig3: bench_ref_sig.c bench_common.h $(VENDOR)/dilithium | $(BIN)
	$(CC) $(CFLAGS) -DDILITHIUM_MODE=3 \
		-DDILITHIUM_COMMIT='"$(DILITHIUM_COMMIT)"' \
		-I$(DILITHIUM_REF) \
		$(addprefix $(DILITHIUM_REF)/,$(DILITHIUM_SOURCES)) \
		$(DILITHIUM_REF)/randombytes.c bench_ref_sig.c -o $@
$(BIN)/bench_ref_sig5: bench_ref_sig.c bench_common.h $(VENDOR)/dilithium | $(BIN)
	$(CC) $(CFLAGS) -DDILITHIUM_MODE=5 \
		-DDILITHIUM_COMMIT='"$(DILITHIUM_COMMIT)"' \
		-I$(DILITHIUM_REF) \
		$(addprefix $(DILITHIUM_REF)/,$(DILITHIUM_SOURCES)) \
		$(DILITHIUM_REF)/randombytes.c bench_ref_sig.c -o $@

# --- failure batteries (deterministic) ---
$(BIN)/failure_battery_kem: failure_battery_kem.c $(VENDOR)/kyber | $(BIN)
	$(CC) $(CFLAGS) -DKYBER_K=3 \
		-DKYBER_COMMIT='"$(KYBER_COMMIT)"' \
		-I$(KYBER_REF) $(addprefix $(KYBER_REF)/,$(KYBER_SOURCES)) \
		$(KYBER_REF)/randombytes.c failure_battery_kem.c -lcrypto -o $@
$(BIN)/failure_battery_sig: failure_battery_sig.c det_randombytes.c $(VENDOR)/dilithium | $(BIN)
	$(CC) $(CFLAGS) -DDILITHIUM_MODE=3 \
		-DDILITHIUM_COMMIT='"$(DILITHIUM_COMMIT)"' \
		-I$(DILITHIUM_REF) \
		$(addprefix $(DILITHIUM_REF)/,$(DILITHIUM_SOURCES)) \
		det_randombytes.c failure_battery_sig.c -lcrypto -o $@

# --- hybrid-edge failure battery (deterministic) ---
# The kyber and dilithium reference headers share the PARAMS_H include
# guard, so the vendor calls live in separate translation units
# (hybrid_kem_part.c, hybrid_sig_part.c) behind hybrid_parts.h.
$(BIN)/failure_battery_hybrid: failure_battery_hybrid.c hybrid_kem_part.c hybrid_sig_part.c hybrid_parts.h det_randombytes.c $(VENDOR)/kyber $(VENDOR)/dilithium | $(BIN)
	$(CC) $(CFLAGS) -DKYBER_K=3 -DDILITHIUM_MODE=3 \
		-DKYBER_COMMIT='"$(KYBER_COMMIT)"' \
		-DDILITHIUM_COMMIT='"$(DILITHIUM_COMMIT)"' \
		-I$(KYBER_REF) -I$(DILITHIUM_REF) \
		$(addprefix $(KYBER_REF)/,$(KYBER_SOURCES)) \
		$(addprefix $(DILITHIUM_REF)/,$(DILITHIUM_SOURCES)) \
		det_randombytes.c failure_battery_hybrid.c \
		hybrid_kem_part.c hybrid_sig_part.c -lcrypto -o $@

# --- constant-time spot checks ---
$(BIN)/ct_spotcheck_kem: ct_spotcheck_kem.c bench_common.h $(VENDOR)/kyber | $(BIN)
	$(CC) $(CFLAGS) -DKYBER_K=3 \
		-DKYBER_COMMIT='"$(KYBER_COMMIT)"' \
		-I$(KYBER_REF) $(addprefix $(KYBER_REF)/,$(KYBER_SOURCES)) \
		$(KYBER_REF)/randombytes.c ct_spotcheck_kem.c -o $@
$(BIN)/ct_spotcheck_sig: ct_spotcheck_sig.c bench_common.h det_randombytes.c $(VENDOR)/dilithium | $(BIN)
	$(CC) $(CFLAGS) -DDILITHIUM_MODE=3 \
		-DDILITHIUM_COMMIT='"$(DILITHIUM_COMMIT)"' \
		-I$(DILITHIUM_REF) \
		$(addprefix $(DILITHIUM_REF)/,$(DILITHIUM_SOURCES)) \
		det_randombytes.c ct_spotcheck_sig.c -lcrypto -o $@

# --- liboqs benchmark + hybrids ---
$(BIN)/bench_liboqs: bench_liboqs.c bench_common.h liboqs | $(BIN)
	$(CC) $(CFLAGS) -DLIBOQS_COMMIT='"$(LIBOQS_COMMIT)"' \
		-I$(LIBOQS_BUILD)/include bench_liboqs.c \
		$(LIBOQS_BUILD)/lib/liboqs.a -lcrypto -o $@

# --- standalone X25519 timing (classical component of the hybrid) ---
$(BIN)/x25519_timing: x25519_timing.c bench_common.h | $(BIN)
	$(CC) $(CFLAGS) x25519_timing.c -lcrypto -o $@

clean:
	rm -rf $(BIN)
