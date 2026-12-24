#!/bin/sh
# Exercise the same wrapper as CI under /bin/sh, without requiring Qt or GDB.
set -eu
check=$(cd "$(dirname "$0")" && pwd)/smoke-test.sh
work=$(mktemp -d)
trap 'rm -f "$work/smoke.txt"; rmdir "$work"' EXIT
(
    cd "$work"
    sh "$check" sh -c 'echo "SMOKE OK: normal shutdown"' >/dev/null
    status=0
    sh "$check" sh -c 'echo "SMOKE OK: failed shutdown"; exit 23' >/dev/null || status=$?
    test "$status" -eq 23
    grep -q 'failed shutdown' smoke.txt
    if sh "$check" sh -c 'echo "no success marker"' >/dev/null; then
        echo "Smoke test passed without its success marker" >&2
        exit 1
    fi
)
echo "PASS smoke test requires both the success marker and a clean exit"
