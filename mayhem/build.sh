#!/usr/bin/env bash
# mayhem/build.sh — builds libimobiledevice out of tree:
#   mayhem/build-fuzz : sanitized + SanCov-instrumented static library and tools
#                       -> libFuzzer harnesses (+ -standalone), incl. ideviceprovision dump
# Upstream ships no test suite (no check_PROGRAMS/TESTS, CI only builds), so there is no
# functional-test build and no mayhem/test.sh.
# Dependencies (libplist, libimobiledevice-glue, libusbmuxd, libtatsu, OpenSSL) are
# Debian packages installed by mayhem/Dockerfile, so this re-runs offline.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

SRC="${SRC:-/mayhem}"
cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"

# Generate configure in the source tree (all generated files are gitignored upstream).
NOCONFIGURE=1 ./autogen.sh

COMMON_CONF=(--disable-shared --enable-static --without-cython)

# 1) Sanitized, coverage-instrumented library + tools.
mkdir -p mayhem/build-fuzz
(
  cd mayhem/build-fuzz
  "$SRC/configure" "${COMMON_CONF[@]}" CC="$CC" \
    CFLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1" \
    LDFLAGS="$SANITIZER_FLAGS"
  make -j"$MAYHEM_JOBS"
)
LIB="$SRC/mayhem/build-fuzz/src/.libs/libimobiledevice-1.0.a"
# The harnesses link a fake libusbmuxd (mayhem/harnesses/fake_usbmuxd.c) instead of the
# real one: the device's replies come from the fuzz input.
DEPLIBS="$(pkg-config --libs libplist-2.0 libimobiledevice-glue-1.0 libtatsu-1.0 openssl) -lpthread"
INC=(-I"$SRC/include" -I"$SRC/mayhem/harnesses" $(pkg-config --cflags libplist-2.0 libusbmuxd-2.0))

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS "${INC[@]}" -c "$SRC/mayhem/harnesses/fake_usbmuxd.c" -o "$OUT/fake_usbmuxd.o"

for t in lockdown afc restore debugserver instproxy mobilesync mobilebackup2 services streams devicelist ostrace; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "${INC[@]}" -c "$SRC/mayhem/harnesses/fuzz_$t.c" -o "$OUT/fuzz_$t.o"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz_$t.o" "$OUT/fake_usbmuxd.o" \
    "$OUT/lsan_off.o" "$LIB" $DEPLIBS -o "$OUT/fuzz_$t"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/fuzz_$t.o" "$OUT/fake_usbmuxd.o" \
    "$OUT/lsan_off.o" "$LIB" $DEPLIBS -o "$OUT/fuzz_$t-standalone"
done

# ideviceprovision: libFuzzer harness around the tool's own main() (`dump FILE`),
# compiled against the sanitized build's config.h. UBSan's alignment check is relaxed for
# this one compile (tools/ideviceprovision.c only): asn1_item_get_size reads DER lengths
# with unaligned *(uint16_t*)/*(uint32_t*) loads, harmless on x86, and halting on them
# stopped nearly every profile before the embedded plist was reached. ASan and the
# rest of UBSan stay on and halting.
$CC $SANITIZER_FLAGS -fno-sanitize=alignment -fsanitize=fuzzer-no-link $DEBUG_FLAGS -DHAVE_CONFIG_H \
  -I"$SRC/mayhem/build-fuzz" "${INC[@]}" \
  -c "$SRC/mayhem/harnesses/fuzz_ideviceprovision.c" -o "$OUT/fuzz_ideviceprovision.o"
PROVLIBS="$(pkg-config --libs libusbmuxd-2.0) $DEPLIBS"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz_ideviceprovision.o" \
  "$OUT/lsan_off.o" "$LIB" $PROVLIBS -o "$OUT/fuzz_ideviceprovision"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/fuzz_ideviceprovision.o" \
  "$OUT/lsan_off.o" "$LIB" $PROVLIBS -o "$OUT/fuzz_ideviceprovision-standalone"

echo "build.sh: done"
