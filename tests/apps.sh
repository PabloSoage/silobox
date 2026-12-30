#!/usr/bin/env bash
# Tries `silobox app` with programs that have windows, in an X server that nobody sees.
# Usage: tests/apps.sh path/to/silobox
# Needs xvfb, xdotool, imagemagick and xclip, silobox-gui beside silobox, and for the application of Android,
# ANDROID_HOME or aapt, dalvik-exchange and libandroid-23-java.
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
LC_ALL=en_US.UTF-8 "$s" app a.bat > log 2>&1 </dev/null &
window Notepad
"$s" ps -q | xargs -r "$s" rm -f >/dev/null 2>&1 || true; wait || true

# The same in the window of silobox, with what is written in it, and closed as any other.
echo -n '' > t.txt; printf 'start /wait notepad.exe t.txt\r\n' > own.bat
LC_ALL=es_ES.UTF-8 "$s" app --screen own.bat > log 2>&1 </dev/null &
window '^own$'
# Nobody gives the keyboard to windows here.
xdotool windowfocus "$id"
for _ in $(seq 120); do
    sleep 0.5
    # When it is there, something more than the bottom is seen.
    [ "$(import -window "$id" -crop 600x400+0+0 -unique-colors txt:- 2>/dev/null | wc -l)" -gt 3 ] && break
done
sleep 2; xdotool mousemove 200 200 click 1; sleep 1
LC_ALL=C.UTF-8 xdotool type --delay 150 'aB1 @ñ€'; xdotool key Left x ctrl+s; sleep 2
# What is copied goes in and comes out with all its letters.
if command -v xclip >/dev/null; then
    paste() { printf '%s' "$1" | xclip -selection clipboard; }
    paste 'łódź 漢字 €'; xdotool key ctrl+a ctrl+v; sleep 2; paste other
    xdotool key ctrl+a ctrl+c
    for _ in $(seq 40); do
        sleep 0.5; got=$(timeout 5 xclip -selection clipboard -o) || true
        [ "$got" = other ] || break
    done
    if [ "$got" = 'łódź 漢字 €' ]; then echo "ok    copied"; else echo "FAIL  copied: $got"; bad=1; fi
    xdotool key ctrl+z ctrl+s; sleep 1
fi
xdotool key alt+F4; sleep 1
for _ in $(seq 40); do kill -0 %% 2>/dev/null || break; sleep 0.5; done
# As the letters of Windows are written there.
if [ "$(od -An -c t.txt | tr -d ' \n')" = 'aB1@361x200' ]; then echo "ok    written"; else echo "FAIL  written: $(od -c t.txt | head)"; tail -5 log; bad=1; fi
if [ -z "$("$s" ps -q)" ] && ! xdotool search --name '^own$' >/dev/null 2>&1; then
    echo "ok    closed"
else
    echo "FAIL  closed"; "$s" ps; bad=1
fi
"$s" ps -q | xargs -r "$s" rm -f >/dev/null 2>&1 || true; wait || true

# Programs of Windows for Intel, also on another processor.
for kind in x86_64 i686; do
    command -v $kind-w64-mingw32-gcc >/dev/null || continue
    $kind-w64-mingw32-gcc -O2 -static -o pc.exe "$here/speed/pc.c"
    said=$(timeout 300 "$s" app pc.exe calls turns points </dev/null 2>log) || true
    if [ "$(tr -d '0-9 \r\n' <<< "$said")" = pointscallsturns ]; then echo "ok    $kind:" $said; else echo "FAIL  $kind: $said"; tail -5 log; bad=1; fi
done

# A package for Debian, that needs another one, and does not say which of its programs is the one.
if command -v dpkg-deb >/dev/null; then
    mkdir -p deb/DEBIAN deb/usr/bin deb/usr/share/applications
    printf 'Package: silobox-hello\nVersion: 1.0\nArchitecture: all\nDepends: x11-apps\nMaintainer: none\nDescription: hello\n' > deb/DEBIAN/control
    printf '#!/bin/sh\necho "said: $1"\nexec xclock -name hello -title "Hello of Debian"\n' > deb/usr/bin/zz-hello
    printf '#!/bin/sh\necho not this one\n' > deb/usr/bin/aa-other
    chmod 755 deb/usr/bin/*
    printf '[Desktop Entry]\nType=Application\nName=Hello\nExec=zz-hello "of the package" %%U\n' > deb/usr/share/applications/hello.desktop
    dpkg-deb --root-owner-group -b deb silobox-hello_1.0_all.deb >/dev/null
    for how in "" --screen; do
        "$s" app $how silobox-hello_1.0_all.deb > log 2>&1 </dev/null &
        if [ -z "$how" ]; then window "Hello of Debian"; else window '^silobox-hello_1.0_all$'; fi
        if grep -q "said: of the package" log; then echo "ok    package $how"; else echo "FAIL  package"; tail -20 log; bad=1; fi
        "$s" ps -q | xargs -r "$s" rm -f >/dev/null 2>&1 || true; wait || true
    done
else
    echo "      without a package: there is no dpkg-deb"
fi

# Those of Debian also are for ARM, but do not have the last platform.
tools=$(ls -d "${ANDROID_HOME:-/none}"/build-tools/* 2>/dev/null | sort -V | tail -1) || true
if [ -n "$tools" ] && "$tools/aapt2" version >/dev/null 2>&1; then
    platform=$(ls -d "$ANDROID_HOME"/platforms/android-*/android.jar | sort -V | tail -1)
    dex() { "$tools/d8" --min-api 26 --lib "$platform" --output . $(find classes -name '*.class'); }
    link() { "$tools/aapt2" link -o "$1" -I "$platform" --manifest "$here/apk/AndroidManifest.xml"; }
elif command -v aapt dalvik-exchange >/dev/null; then
    platform=$(ls /usr/lib/android-sdk/platforms/android-*/android.jar | tail -1)
    dex() { dalvik-exchange --dex --min-sdk-version=26 --output=classes.dex classes; }
    link() { aapt package -f -F "$1" -I "$platform" -M "$here/apk/AndroidManifest.xml"; }
else
    platform=
fi
# Waits, up to 30 s, until the program has said something.
told() { for _ in $(seq 60); do ! grep -aq "$1" log || return 0; sleep 0.5; done; }
# Opens one, presses its button, and looks for what it has to say.
application() {
    "$s" app "$1" > log 2>&1 </dev/null &
    window dev.silobox.hello
    told 'hasFocus: true'
    sleep 3; xdotool mousemove 100 110 click 1; told "hello .*: pressed 1"
    for word in "$2" started "pressed 1"; do
        if grep -aq "hello .*: $word" log; then echo "ok    $word"; else echo "FAIL  $word"; bad=1; fi
    done
    [ $bad = 0 ] || tail -30 log
    "$s" ps -q | xargs -r "$s" rm -f >/dev/null 2>&1 || true; wait || true
}
if [ -n "$platform" ]; then
    javac -nowarn --release 8 -cp "$platform" -d classes "$here/apk/Main.java"
    dex; link hello.apk; jar uf hello.apk classes.dex
    application hello.apk "without a library"
    # One that only has libraries for ARM of 32 bits.
    if [ "$(uname -m)" = aarch64 ] && command -v arm-linux-gnueabihf-gcc >/dev/null; then
        mkdir -p lib/armeabi-v7a
        echo 'int Java_dev_silobox_hello_Main_bits(void) { return 8 * sizeof(void *); }' > hello.c
        arm-linux-gnueabihf-gcc -march=armv7-a -mfloat-abi=softfp -shared -fPIC -nostdlib hello.c -o lib/armeabi-v7a/libhello.so
        cp hello.apk narrow.apk; jar uf narrow.apk lib/armeabi-v7a/libhello.so
        application narrow.apk "its library says 32"
    fi
else
    echo "      without an application of Android: there are no tools to make it"
fi

# A program of macOS, as its authors publish it. Only those for Intel, on the same.
if [ "$(uname -m)" = x86_64 ]; then
    curl -sSfL -o jq https://github.com/jqlang/jq/releases/download/jq-1.8.1/jq-macos-amd64
    echo "e80dbe0d2a2597e3c11c404f03337b981d74b4a8504b70586c354b7697a7c27f  jq" | sha256sum -c --quiet
    echo '{"a": [1, 2]}' > a.json
    said=$("$s" app ./jq '.a | add' a.json 2> log; echo $?; echo '{"b": 5}' | "$s" app ./jq .b 2>> log)
    if [ "$(echo $said)" = "3 0 5" ]; then echo "ok    of macOS"; else echo "FAIL  of macOS: $said"; tail -20 log; bad=1; fi
    # The same as an application, in its folder and in an archive.
    mkdir -p Adds.app/Contents/MacOS; cp jq Adds.app/Contents/MacOS/adder
    printf '<plist><dict>\n<key>CFBundleExecutable</key>\n<string>adder</string>\n</dict></plist>\n' > Adds.app/Contents/Info.plist
    python3 -c 'import shutil; shutil.make_archive("Adds", "zip", ".", "Adds.app")'
    said=$(for one in Adds.app Adds.zip; do echo '{"b": 5}' | "$s" app "$one" .b 2>> log; done)
    if [ "$(echo $said)" = "5 5" ]; then echo "ok    applications of macOS"; else echo "FAIL  applications of macOS: $said"; tail -20 log; bad=1; fi
    if lld=$(command -v ld64.lld || ls /usr/bin/ld64.lld-* 2> /dev/null | tail -1) && [ -n "$lld" ] && command -v clang > /dev/null; then
        names=$(printf '_%s, ' alarm close dprintf dup getaddrinfo kevent kqueue open recv send shutdown socketpair usleep pthread_{create,join} \
            pthread_mutex_{lock,unlock} pthread_cond_{signal,wait,timedwait_relative_np})dyld_stub_binder
        printf '%s\n' '--- !tapi-tbd' 'tbd-version: 4' 'targets: [ x86_64-macos ]' "install-name: '/usr/lib/libSystem.B.dylib'" \
            'exports:' '  - targets: [ x86_64-macos ]' "    symbols: [ $names ]" '...' > libSystem.tbd
        clang -w -O2 -ffreestanding -fno-stack-protector -target x86_64-apple-macos10.12 -c "$here/mac-threads.c" -o threads.o
        "$lld" -arch x86_64 -platform_version macos 10.12 10.12 -o threads threads.o libSystem.tbd
        said=$("$s" app ./threads 2> log; code=$?; [ $code = 0 ] || echo "code $code")
        if [ "$said" = "turns 60 names 0 event 1 7 ends 0 1" ]; then echo "ok    threads of macOS"; else echo "FAIL  threads of macOS: $said"; tail -20 log; bad=1; fi
    else
        echo "      without threads of macOS: there are no clang and lld"
    fi
fi
exit $bad
