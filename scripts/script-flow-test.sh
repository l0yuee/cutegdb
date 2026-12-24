#!/bin/bash
# Exercise script output and both trace commands in an isolated Qt window.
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
        tail -30 "$work/app.log"
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

# Stay in user code for arbitrarily many trace steps.
gcc -g -O0 -nostdlib -no-pie -x c -o "$work/script_target" - <<'C'
volatile unsigned count;
void _start(void) { for (;;) ++count; }
C
python3 - >"$work/flow.txt" <<'PY'
for n in range(50000):
    print(f'log "event-{n}"')
    if n == 1024:
        print('log "mixed {{text}}"')
        print("pause")
PY
export XDG_DATA_HOME="$work/data" XDG_CONFIG_HOME="$work/config"
export QT_QPA_PLATFORM=xcb CUTEGDB_UI_LOG=1 LC_ALL=C.UTF-8
"${CARGO_TARGET_DIR:-$root/target}/debug/cutegdb" "$work/script_target" >"$work/app.log" 2>&1 &
pid=$!
mark=1
wait_log() {
    for ((i=0; i<${2:-300}; i++)); do
        if tail -n +"$mark" "$work/app.log" | grep -Fq "$1"; then return; fi
        kill -0 "$pid" || break
        sleep 0.05
    done
    echo "Missing log message: $1" >&2
    exit 1
}
keys() { python3 "$root/scripts/xkey.py" "$@"; }
wait_log 'System breakpoint reached!'
wid=$(timeout 10 xdotool search --sync --onlyvisible --name '^cutegdb - script_target')
xdotool windowfocus --sync "$wid"
keys Alt_L+i Control_L+o
dialog=$(timeout 10 xdotool search --sync --onlyvisible --name '^Open script$')
xdotool windowfocus --sync "$dialog"
xdotool type --delay 10 "$work/flow.txt"
keys Return
wait_log '[action] Script loaded'
xdotool windowfocus --sync "$wid"
keys space
wait_log 'Script paused'
keys space
wait_log 'event-1025'
keys Escape
wait_log 'Script aborted' 40
keys space
wait_log 'Script finished' 600
python3 - "$work/app.log" <<'PY'
import pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
events = [int(s[6:]) for s in lines if s.startswith('event-')]
assert events == list(range(50000)), 'missing, duplicated or reordered events'
pause = next(i for i, s in enumerate(lines) if s.startswith('Script paused'))
assert lines.index('event-1024') < lines.index('mixed {text}') < pause < lines.index('event-1025')
assert lines.index('event-1025') < lines.index('Script aborted') < lines.index('event-49999') < lines.index('Script finished')
PY
echo 'PASS all 50000 messages in order across pause, Escape and resume'

for cmd in ticnd tocnd; do
    mark=$(($(wc -l <"$work/app.log") + 1))
    keys Control_L+Return
    xdotool type --delay 10 "$cmd 0, .50000"
    keys Return
    wait_log '[action] Tracing: '
    keys F12
    wait_log 'Trace finished after '
    wait_log '[action] Trace view: '
    tail -n +"$mark" "$work/app.log" | grep -E '^\[action\] Tracing: [1-9]'
    echo "PASS $cmd showed live progress before F12 stopped the trace"
done
keys Alt_L+x
wait "$pid"
pid=
