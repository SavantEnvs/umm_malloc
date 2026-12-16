#!/usr/bin/env bash
#
# mayhem/test.sh — run upstream's CppUTest suite (built by mayhem/build.sh) for every upstream
# option configuration (src/options/*.h). The tests assert exact block layouts, free-list links,
# metrics and poison behaviour of the allocator.
#
# Each test group runs in its own process (-sg <group>): upstream's Init tests leave the shared
# umm_test_heap_config pointing at a rejected (NULL) heap, so later groups that inspect it crash
# when the groups share one process.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

CONFIGS="default enable_umm_info enable_critical_depth_check enable_inline_metrics enable_integrity_check enable_poison_check enable_first_fit"
GROUPS_="Init FirstMalloc TooBigMalloc Free Realloc MultiMalloc Metrics Poison Stress"
passed=0 failed=0 skipped=0
for cfg in $CONFIGS; do
  bin="$SRC/build/tests/$cfg/umm_tests"
  if [ ! -x "$bin" ]; then
    echo "FAIL: $bin missing (mayhem/build.sh should have built it)" >&2
    failed=$((failed + 1)); continue
  fi
  for g in $GROUPS_; do
    out=$("$bin" -sg "$g" 2>&1); rc=$?
    summary=$(printf '%s\n' "$out" | grep -E '^(OK|Errors) \(' | tail -1)
    # OK (71 tests, 7 ran, 85 checks, 0 ignored, 64 filtered out, 0 ms)
    # Errors (2 failures, 71 tests, 7 ran, 85 checks, 0 ignored, 64 filtered out, 0 ms)
    ran=$(sed -nE 's/.* ([0-9]+) ran,.*/\1/p' <<<"$summary")
    ign=$(sed -nE 's/.* ([0-9]+) ignored,.*/\1/p' <<<"$summary")
    nf=$(sed -nE 's/^Errors \(([0-9]+) failures?,.*/\1/p' <<<"$summary")
    if [ -z "$ran" ] || [ "${ran:-0}" -eq 0 ]; then
      echo "FAIL: $cfg/$g produced no test summary (rc=$rc)"; printf '%s\n' "$out" | tail -5
      failed=$((failed + 1)); continue
    fi
    nf=${nf:-0}
    if [ "$rc" -ne 0 ] && [ "$nf" -eq 0 ]; then nf=1; fi
    echo "$cfg/$g: $summary"
    passed=$((passed + ran - nf)); failed=$((failed + nf)); skipped=$((skipped + ${ign:-0}))
  done
done
emit_ctrf "cpputest" "$passed" "$failed" "$skipped"
