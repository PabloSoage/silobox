#!/bin/bash
# Checks what `run --sandbox` closes, and what each of its parts does alone. Usage: tests/sandbox.sh SILOBOX
# With SILOBOX_PLAIN, on Linux without namespaces, as in Android.
s=$1 failed=0
here=$(cd "$(dirname "$0")" && pwd)
command -v cygpath >/dev/null && here=$(cygpath -m "$here")
clean() {
    "$s" rm -f box >/dev/null 2>&1
    "$s" network rm -f box-in box-out >/dev/null 2>&1
    "$s" volume rm box box-bin >/dev/null 2>&1
}
trap clean EXIT; clean
for image in alpine python:3.13-alpine; do "$s" run --rm $image true >/dev/null 2>&1; done
check() { # name, wanted, got
    # shellcheck disable=SC2053
    if [[ $3 == $2 ]]; then echo "ok   $1"; else echo "FAIL $1: wanted [$2], got [$3]"; failed=1; fi
}
run() { "$s" run --rm "$@" 2>&1 | grep -v "nothing limits what"; }
changes='for c in "touch /new" "rm /etc/motd" "mv /etc/motd /tmp/m" "chmod 777 /etc/passwd" "ln /etc/passwd /etc/p" "mkdir /home/d" "truncate -s 0 /etc/passwd"; do
    $c 2>/tmp/e && echo "$c: done"; grep -qi "read-only" /tmp/e || cat /tmp/e; done
echo x 2>/dev/null >> /etc/passwd && echo "it was written"; wc -l < /etc/passwd | grep -q "^0" && echo empty
touch /tmp/a /dev/shm/a && echo x > /dev/null && mkdir /tmp/d && mv /tmp/a /tmp/d/b && rm -r /tmp/d && echo "the rest works"'
if [ -z "$SILOBOX_PLAIN" ]; then
    check "read only" "the rest works" "$(run --read-only --tmpfs /tmp alpine sh -c "$changes")"
    check "read only, as another user" "the rest works" "$(run --read-only --tmpfs /tmp -u 1000 alpine sh -c "$changes" | grep -viE 'denied|not permitted')"
    check "volumes are open" "x" "$(run --read-only -v box:/v alpine sh -c 'echo x > /v/a; cat /v/a')"
    check "few processes" "*fork*" "$(run --pids-limit 5 alpine sh -c 'for i in 1 2 3 4 5 6 7 8; do sleep 1 & done; wait')"
    check "no more rights" "*NoNewPrivs:*1*" "$(run --security-opt no-new-privileges alpine grep NoNewPrivs /proc/self/status)"
else
    # Who is not root cannot be alone.
    check "only read, alone" "*only --sandbox*" "$(run --read-only -u 1000 alpine true)"
fi
# All of it.
check "sandbox: files" "the rest works" "$(run --sandbox alpine sh -c "$changes")"
check "sandbox: volumes" "x" "$(run --sandbox -v box:/v alpine sh -c 'echo x > /v/a; cat /v/a')"
check "sandbox: closed volumes" "*ead-only*" "$(run --sandbox -v box:/v:ro alpine sh -c 'echo x > /v/a')"
check "sandbox: few processes" "*fork*" "$(run --sandbox --pids-limit 5 alpine sh -c 'for i in 1 2 3 4 5 6 7 8; do sleep 1 & done; wait')"
check "sandbox: enough processes" "fine" "$(run --sandbox --pids-limit 5 alpine sh -c 'for i in 1 2 3 4 5 6 7 8 9; do (true); /bin/true; done; echo fine')"
check "sandbox: rights" "*NoNewPrivs:*1*" "$(run --sandbox alpine grep NoNewPrivs /proc/self/status)"
check "sandbox: network" "alone" "$(run --sandbox alpine sh -c 'nc -w 2 1.1.1.1 80 </dev/null 2>/dev/null || nc -w 2 host.docker.internal 22 </dev/null 2>/dev/null || echo alone')"
check "sandbox: mount" "*ermi*" "$(run --sandbox alpine mount -t tmpfs none /tmp)"
check "sandbox: open network" "*--internal*" "$(run --sandbox --network nat alpine true)"
check "sandbox: ports" "*no ports*" "$(run --sandbox -p 8080:80 alpine true)"
if [ "$(uname)" = Linux ]; then
    check "sandbox: usb" "*does not go with*" "$(run --sandbox --usb all alpine true)"
fi
check "sandbox: signals" "143" "$(run --sandbox alpine sh -c 'exec 2>/dev/null; sleep 9 & kill $!; wait $!; echo $?')"
check "sandbox: pipes with a name" "through" "$(run --sandbox alpine sh -c 'mkfifo /tmp/p; echo through > /tmp/p & cat /tmp/p')"
check "sandbox: sockets that are files" "hello" "$(run --sandbox python:3.13-alpine python3 -c '
import os, socket
s = socket.create_server("/tmp/s", family=socket.AF_UNIX)
if os.fork() == 0:
    c = socket.socket(socket.AF_UNIX); c.connect("/tmp/s"); c.send(b"hello"); os._exit(0)
print(s.accept()[0].recv(9).decode())')"
# What somebody would try from inside.
run -v "$here:/t:ro" -v box-bin:/b alpine sh -c 'apk add -q gcc musl-dev && gcc -O1 -static -DMARK_VALUE=0x5e1f0b0c5110b0c5 -o /b/escape /t/escape.c' >/dev/null
check "sandbox: ways out" "done" "$(run --sandbox -v box-bin:/b:ro alpine /b/escape)"
check "sandbox: ways out, as another user" "done" "$(run --sandbox -u 1000 -v box-bin:/b:ro alpine /b/escape)"
if [ -z "$SILOBOX_PLAIN" ]; then
    "$s" network create --internal box-in >/dev/null; "$s" network create box-out >/dev/null
    "$s" run -d --name box --sandbox --network box-in alpine nc -lk -p 80 -e echo hello >/dev/null; sleep 1
    check "sandbox: internal network" "hello" "$(run --sandbox --network box-in alpine nc -w 2 box 80 </dev/null)"
    check "sandbox: it is not opened later" "*--internal*" "$("$s" network connect box-out box 2>&1)"
else
    "$s" run -d --name box --sandbox alpine sleep 100 >/dev/null
fi
check "sandbox: exec" "*ead-only*" "$("$s" exec box touch /new 2>&1)"
if [ "$(uname -s)" = Linux ] && [ -z "$SILOBOX_PLAIN" ]; then
    check "sandbox: capabilities" "0000000000000000 0000000000000000" "$(echo $(run --sandbox alpine sh -c "grep -E 'CapEff|CapBnd' /proc/self/status | cut -f 2"))"
    check "sandbox: calls" "1 1 1 1" "$(echo $(run --sandbox python:3.13-alpine python3 -c '
import ctypes, platform, socket
c = ctypes.CDLL(None, use_errno=True)
arm = platform.machine() == "aarch64"
for n in ((117, 0) if arm else (101, 206)):
    c.syscall(n, 0, 0, 0, 0); print(ctypes.get_errno())
for kind in ((16, 3), (17, 3)):
    try: socket.socket(*kind); print("open")
    except OSError as e: print(e.errno)'))"
fi
exit $failed