#!/bin/sh
# A successful screenshot is reported before shutdown. Also check the process
# status, even on CI runners whose shell has no pipefail option.
set -eu
if [ "$#" -eq 0 ]; then
    set -- target/debug/cutegdb
fi
status=0
"$@" -platform offscreen -style Fusion --smoke-test smoke.png -- /bin/true > smoke.txt || status=$?
cat smoke.txt
if [ "$status" -ne 0 ]; then
    exit "$status"
fi
grep -Eq '^SMOKE OK(:|$)' smoke.txt
