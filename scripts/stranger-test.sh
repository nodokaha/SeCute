#!/bin/sh
# Stranger test: pretend you have never seen this repository.
#
# Copies the tree to a clean directory, then follows only what
# the README tells a newcomer to do:
#   1. install the test dependencies in a fresh virtualenv
#   2. run the test suite
#   3. build the scanner image and scan the positive-control
#      sample, asserting the planted problems are detected
# Step 3 needs Docker; where Docker is unavailable it is reported
# as SKIP (never as pass) — CI runs that half on every push
# (.github/workflows/ci.yml, "scanner" job).
#
# Usage: sh scripts/stranger-test.sh
set -u

SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
FAILED=0

echo "== stranger test"
echo "source: $SRC"
echo "clean copy: $WORK/repo"

cp -r "$SRC" "$WORK/repo"
find "$WORK/repo" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null
cd "$WORK/repo" || exit 1

echo
echo "== step 1: fresh virtualenv + test dependencies (per README)"
python3 -m venv .venv-stranger || FAILED=1
.venv-stranger/bin/pip install -q -r tests/requirements.txt || FAILED=1

echo
echo "== step 2: test suite"
if ! .venv-stranger/bin/python -m pytest -q; then
    FAILED=1
fi

echo
echo "== step 3: scanner image + positive-control scan"
if command -v docker >/dev/null 2>&1; then
    if docker build -f harness/Dockerfile.scanner \
            -t secute-scanner harness \
        && python3 harness/seccheck.py run \
            --target examples/positive-control \
            --profile full --out stranger-results --network bridge \
        && python3 scripts/assert_positive_control.py \
            stranger-results/*/report.json; then
        echo "scanner half: PASS"
    else
        echo "scanner half: FAIL"
        FAILED=1
    fi
else
    echo "SKIP: docker is not available in this environment."
    echo "This half is covered by CI (.github/workflows/ci.yml)."
fi

echo
if [ "$FAILED" -eq 0 ]; then
    echo "stranger test: PASS (copy kept at $WORK/repo)"
else
    echo "stranger test: FAIL (copy kept at $WORK/repo)"
fi
exit "$FAILED"
