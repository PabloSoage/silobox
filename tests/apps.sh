#!/usr/bin/env bash
# Tries `silobox app` with programs that have windows, in an X server that nobody sees.
# Usage: tests/apps.sh path/to/silobox
# Needs xvfb and xdotool, and ANDROID_HOME for the application of Android.
set -euo pipefail
if [ -z "${2:-}" ]; then
    exec xvfb-run -a -s '-screen 0 1024x768x24' "$0" "$1" inside
fi
s=$(realpath "$1"); here=$(realpath "$(dirname "$0")"); work=$(mktemp -d); bad=0
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT
export LIBGL_ALWAYS_SOFTWARE=1; unset WAYLAND_DISPLAY
# Waits for a window, or says what the program has said.
window() {
    for _ in $(seq 240); do
        id=$(xdotool search --onlyvisible --name "$1" 2>/dev/null | tail -1) || true
        [ -z "$id" ] || { echo "ok    window $1"; return; }
        sleep 0.5
    done
    echo "FAIL  window $1"; tail -20 "$work/log"; bad=1
}

cd "$work"
printf 'start /wait notepad.exe\r\n' > a.bat
"$s" app a.bat > log 2>&1 </dev/null &
window Notepad
"$s" ps -q | xargs -r "$s" rm -f >/dev/null; wait || true

# The tools of Android are only for x86-64.
tools=$(ls -d "${ANDROID_HOME:-/none}"/build-tools/* 2>/dev/null | sort -V | tail -1) || true
if [ -n "$tools" ] && "$tools/aapt2" version >/dev/null 2>&1; then
    platform=$(ls -d "$ANDROID_HOME"/platforms/android-*/android.jar | sort -V | tail -1)
    javac -nowarn --release 11 -cp "$platform" -d classes "$here/apk/Main.java"
    "$tools/d8" --min-api 26 --lib "$platform" --output . $(find classes -name '*.class')
    "$tools/aapt2" link -o hello.apk -I "$platform" --manifest "$here/apk/AndroidManifest.xml"
    jar uf hello.apk classes.dex
    "$s" app hello.apk > log 2>&1 </dev/null &
    window dev.silobox.hello
    sleep 3; xdotool mousemove 100 110 click 1; sleep 2
    for word in started "pressed 1"; do
        if grep -aq "hello .*: $word" log; then echo "ok    $word"; else echo "FAIL  $word"; bad=1; fi
    done
    [ $bad = 0 ] || tail -30 log
    "$s" ps -q | xargs -r "$s" rm -f >/dev/null; wait || true
else
    echo "      without an application of Android: there are no tools to make it"
fi
exit $bad
