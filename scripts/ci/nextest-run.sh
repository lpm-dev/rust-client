#!/bin/bash
# Runs `cargo nextest run` with the given arguments, then annotates the run
# with every test that failed and passed on its retry, and exits with
# nextest's status. Each run overwrites the profile's JUnit report, so a job
# that runs nextest several times needs the report read after each run.
set -uo pipefail

report="${CARGO_TARGET_DIR:-target}/nextest/${NEXTEST_PROFILE:-default}/junit.xml"
rm -f "$report"

cargo nextest run "$@"
status=$?

python=python3
command -v python3 >/dev/null 2>&1 || python=python
"$python" "$(dirname "${BASH_SOURCE[0]}")/report-flaky-tests.py" "$report" || true
exit "$status"
