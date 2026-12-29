#!/bin/bash
# Installs an application made with SILOBOX_TEST=1 and tests its containers in it:
# run.sh APK [SCRIPT]. It needs adb and only one device, or the one of ANDROID_SERIAL.
set -eo pipefail
here=$(dirname "$0"); script=${2:-$here/containers.sh}
# An emulator that has just started takes a while to have a network. It is enough to know the address,
# as in some places nobody answers.
for _ in $(seq 60); do
    adb shell ping -c 1 -W 2 registry-1.docker.io 2>&1 | grep -q "^PING" && break
    sleep 2
done
adb uninstall dev.silobox >/dev/null 2>&1 || true
adb install "$1" | tail -1
as() { MSYS_NO_PATHCONV=1 adb shell "run-as dev.silobox $1"; }
MSYS_NO_PATHCONV=1 adb shell "run-as dev.silobox sh -c 'mkdir -p files; cat > files/script'" < "$script"
MSYS_NO_PATHCONV=1 adb shell "run-as dev.silobox sh -c 'cat > files/escape.c'" < "$here/../escape.c"
hello=$(dirname "$1")/hello.apk
# As text: adb for Windows ends what it reads at the first byte 26.
[ ! -f "$hello" ] || base64 "$hello" |
    MSYS_NO_PATHCONV=1 adb shell "run-as dev.silobox sh -c 'base64 -d > files/hello.apk'"
MSYS_NO_PATHCONV=1 adb shell am start -n dev.silobox/.Test --es script script >/dev/null
for _ in $(seq 450); do
    sleep 2
    [ -n "$(as 'cat files/done' 2>/dev/null)" ] && break
done
as "cat files/out"
code=$(as "cat files/done" | tr -d '\r')
echo "it has ended with ${code:-nothing in fifteen minutes}"
[ "$code" = 0 ] && exit
# What Android says of the programs that it has ended.
adb logcat -d -b crash,main | grep -E "seccomp|Cmdline|signal [0-9]+ \(|#0[0-5] pc" | grep -vE "Zygote|minijail" | tail -40
adb logcat -d -b all | grep -iE "lowmemorykiller|lmkd|PhantomProcess|am_kill.*silobox" | tail -20
exit 1
