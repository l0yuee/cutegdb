#!/bin/bash
# After cargo build, run with bash scripts/search-cancel-test.sh. Send real keys
# to cutegdb on a private display, leaving the user's window and settings alone.
set -eu
if [[ ${1:-} != --private-display ]]; then
    exec xvfb-run -a -s "-screen 0 1440x900x24" bash "$0" --private-display
fi
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
pid=
cleanup() {
    if [[ -n $pid ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    if [[ -f "$work/app.log" ]]; then
        cat "$work/app.log"
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

# A large zero-filled mapping keeps the search active through its first
# progress message without allocating a large file or touching every page.
gcc -g -O0 -x c -o "$work/search_target" - <<'C'
unsigned char bytes[256 * 1024 * 1024];
int main(void) { return bytes[0]; }
C
export XDG_DATA_HOME="$work/data" XDG_CONFIG_HOME="$work/config"
export QT_QPA_PLATFORM=xcb CUTEGDB_UI_LOG=1
"${CARGO_TARGET_DIR:-$root/target}/debug/cutegdb" "$work/search_target" >"$work/app.log" 2>&1 &
pid=$!
wait_log() {
    for _ in {1..300}; do
        if grep -Fq "$1" "$work/app.log"; then return; fi
        kill -0 "$pid" || break
        sleep 0.1
    done
    echo "Missing log message: $1" >&2
    exit 1
}
keys() { python3 "$root/scripts/xkey.py" "$@"; }
wait_log "System breakpoint reached!"
wid=$(timeout 10 xdotool search --sync --onlyvisible --name "^cutegdb - search_target")
xdotool windowfocus --sync "$wid"
keys Control_L+Return
xdotool type --delay 10 "findallmem 0, 811327fc649912e7"
keys Return
wait_log "Searching memory:"
keys F12
wait_log "[action] Pause"
wait_log "Memory search stopped after"
wait_log 'Pattern "811327fc649912e7"'
# Once results are published the process is still paused. Another F12
# must not trigger Pause. Wait for a subsequent shortcut to be handled.
keys F12 Control_L+Return
xdotool type --delay 10 "log search_done"
keys Return
wait_log "search_done"
keys Alt_L+x
wait "$pid"
pid=
test "$(grep -Fc '[action] Pause' "$work/app.log")" -eq 1
echo "PASS F12 stopped the memory search and was disabled again"
