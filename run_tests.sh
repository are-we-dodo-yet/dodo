#!/bin/bash
# Run spec tests with output truncation and summary.
# Usage: ./run_tests.sh [filter] [timeout_seconds]
#   filter  - cargo test filter (e.g. "specs::install::package_json_engines")
#   timeout - per-test timeout in seconds (default 120)

set -o pipefail

FILTER="${1:-}"
TIMEOUT="${2:-120}"
TOTAL_TIMEOUT="${3:-600}"
LOGFILE="/tmp/dodo_test_$(date +%s).log"

echo "=== Running tests ==="
echo "Filter: ${FILTER:-all}"
echo "Per-test timeout: ${TIMEOUT}s"
echo "Total timeout: ${TOTAL_TIMEOUT}s"
echo "Log: ${LOGFILE}"
echo ""

# Run cargo test with total timeout, tee to log
# Build cargo args
CARGO_ARGS="--package specs_tests --test specs"

# Parse args: treat --skip as exclusion pattern for test name filter
# Since cargo doesn't have --skip, we use negative test name matching
# by running specific categories instead of all
if [ -n "$FILTER" ]; then
    timeout "$TOTAL_TIMEOUT" bash -c "cargo test $CARGO_ARGS $FILTER 2>&1" | tee "$LOGFILE"
else
    # Run each spec category individually, skipping upgrade
    > "$LOGFILE"
    EXIT_CODE=0
    for category in add audit bench build bump_version bundle cache cert check cli compile cpu_prof coverage deploy doc eval flags fmt fs help import_map init inspector install jupyter link lint lockfile mod npm outdated pack permission publish remove repl run schema serve task test transpile transpile_declaration_custom_lib vendor watch worker workspaces x; do
        timeout "$TOTAL_TIMEOUT" bash -c "cargo test $CARGO_ARGS specs::$category 2>&1" | tee -a "$LOGFILE"
        if [ ${PIPESTATUS[0]} -ne 0 ]; then
            EXIT_CODE=1
        fi
    done
fi

EXIT_CODE=$?

echo ""
echo "=== Test Summary ==="

# Extract pass/fail counts from "N tests passed" lines
PASSED=$(grep -o '[0-9]\+ tests passed' "$LOGFILE" 2>/dev/null | awk '{s+=$1} END {print s+0}')
FAILED=$(grep -c 'FAILED$' "$LOGFILE" 2>/dev/null || true)
FAILED=${FAILED:-0}

echo "Passed: $PASSED"
echo "Failed: $FAILED"
echo "Exit code: $EXIT_CODE"

if [ "$FAILED" -gt 0 ]; then
    echo ""
    echo "=== Failures ==="
    grep "FAILED$" "$LOGFILE" | head -50
    echo ""
    echo "=== Last 200 lines ==="
    tail -200 "$LOGFILE"
fi

echo ""
echo "=== Done ==="
