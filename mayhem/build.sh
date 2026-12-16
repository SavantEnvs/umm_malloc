#!/usr/bin/env bash
#
# mayhem/build.sh — build umm_malloc's fuzz harnesses and its CppUTest suite.
#
# umm_malloc is one translation unit (src/umm_malloc.c #includes umm_info.c, umm_integrity.c and
# umm_poison.c); its options are compile-time, selected by a config header named in
# UMM_MALLOC_CFGFILE. Each harness compiles umm_malloc.c with its own config from mayhem/cfg/ and
# with $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS, so the allocator itself is instrumented.
#
# The test suite is upstream's cpputest/ tests, built with normal flags once per configuration in
# upstream's adaptabuild_product.mak PRODUCT_LIST (src/options/*.h), against the apt cpputest
# library. Upstream builds the tests with adaptabuild (a git submodule, not vendored); this compiles
# the same sources directly. g++ with -fpermissive is needed because the tests compare pointers to
# integers (test_Poison.cpp) and narrow ints in initialisers (test_TooBigMalloc.cpp); _FORTIFY_SOURCE
# is off because support_umm_malloc.cpp's strncat(test_msg, ..., 256) trips the fortify check.
#
# Outputs (all under build/, which upstream's .gitignore ignores):
#   build/fuzz_umm_{malloc,poison,multi}[-standalone]   build/tests/<config>/umm_tests
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${TEST_CXX:=g++}"
: "${STANDALONE_FUZZ_MAIN:?STANDALONE_FUZZ_MAIN must be set (the base image provides it)}"

cd "$SRC"
OUT="$SRC/build"
mkdir -p "$OUT/obj" "$OUT/tests"

# SanCov for the allocator and the harness, always (also with SANITIZER_FLAGS empty): -fsanitize=fuzzer
# on the link line only adds libFuzzer's runtime, it does not instrument objects already compiled.
COV_FLAGS="-fsanitize=fuzzer-no-link"

# 1) + 2) Fuzz harnesses: allocator + harness instrumented, libFuzzer and standalone links.
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$OUT/obj/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/obj/standalone_main.o"

build_harness() { # <name> <config header>
  local name="$1" cfg="$2"
  local flags=(-Isrc -Imayhem/cfg -Imayhem/harnesses "-DUMM_MALLOC_CFGFILE=\"$cfg\"")
  "$CC" $SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS "${flags[@]}" -c src/umm_malloc.c -o "$OUT/obj/umm_$name.o"
  "$CC" $SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS "${flags[@]}" -c "mayhem/harnesses/$name.c" -o "$OUT/obj/$name.o"
  "$CC" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/obj/$name.o" "$OUT/obj/umm_$name.o" \
    "$OUT/obj/lsan_off.o" -lm -o "$OUT/$name"
  # The standalone reproducer has no libFuzzer runtime to define the SanCov symbols (and no sanitizer
  # runtime either when SANITIZER_FLAGS is empty), so it links its own copies built without coverage.
  "$CC" $SANITIZER_FLAGS $DEBUG_FLAGS "${flags[@]}" -c src/umm_malloc.c -o "$OUT/obj/umm_$name-sa.o"
  "$CC" $SANITIZER_FLAGS $DEBUG_FLAGS "${flags[@]}" -c "mayhem/harnesses/$name.c" -o "$OUT/obj/$name-sa.o"
  "$CC" $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/obj/standalone_main.o" "$OUT/obj/$name-sa.o" "$OUT/obj/umm_$name-sa.o" \
    "$OUT/obj/lsan_off.o" -lm -o "$OUT/$name-standalone"
}
build_harness fuzz_umm_malloc fuzz_default.h
build_harness fuzz_umm_poison fuzz_poison.h
build_harness fuzz_umm_multi fuzz_multi_first_fit.h

# 3) Upstream CppUTest suite, normal flags, one runner per upstream configuration.
for cfg in default enable_umm_info enable_critical_depth_check enable_inline_metrics \
           enable_integrity_check enable_poison_check enable_first_fit; do
  d="$OUT/tests/$cfg"
  mkdir -p "$d"
  def="-DUMM_MALLOC_CFGFILE=\"options/$cfg.h\""
  "$CC" -O1 $COVERAGE_FLAGS -Isrc "$def" -include stdio.h -c src/umm_malloc.c -o "$d/umm_malloc.o"
  "$TEST_CXX" -O1 $COVERAGE_FLAGS -w -fpermissive -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
    -Isrc -Icpputest "$def" -include stdio.h cpputest/*.cpp "$d/umm_malloc.o" \
    -lCppUTest -lCppUTestExt -lm -o "$d/umm_tests"
done
echo "build.sh: done"
