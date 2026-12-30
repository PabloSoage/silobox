#!/bin/bash
# Containers with a kernel of their own: machines.sh SILOBOX
# `silobox-kernel` and `silobox-machine` have to be beside it, and the computer has to let programs have machines.
export MSYS_NO_PATHCONV=1
silobox=$1; good=0; bad=0; name=machine-$$; port=$((20000 + RANDOM % 9000))
work=$(mktemp -d "$HOME/machines.XXXXXX"); here=$work; command -v cygpath > /dev/null && here=$(cygpath -m "$work")
clean() { "$silobox" rm -f "$name" "$name-2"; "$silobox" volume rm "$name"; rm -r "$work"; }
trap 'clean > /dev/null 2>&1' EXIT
check() { case "$3" in $2) good=$((good+1)); echo "ok   $1";; *) bad=$((bad+1)); echo "BAD  $1: wanted [$2], got [$3]";; esac; }
run() { timeout 60 "$silobox" run --rm --isolation vm "$@" 2>&1 | tr -d '\r'; }
"$silobox" pull alpine > /dev/null 2>&1; for image in alpine python:3-alpine; do "$silobox" run --rm "$image" true; done > /dev/null 2>&1

check "it has a Linux of its own" "6.18.*" "$(run alpine uname -r < /dev/null)"
run alpine true < /dev/null > /dev/null; timeout 60 "$silobox" run --rm --isolation vm alpine sh -c 'exit 7' < /dev/null
check "how it ends" 7 $?
check "what comes in" "$(head -c 30000000 /dev/zero | md5sum | cut -c1-32)*" "$(head -c 30000000 /dev/zero | run -i alpine md5sum)"
check "output and errors apart" "out" "$("$silobox" run --rm --isolation vm alpine sh -c 'echo out; echo err >&2' < /dev/null 2> /dev/null | tr -d '\r')"
check "memory" "[2-3]?????" "$(run -m 256m alpine sh -c 'cat /sys/fs/cgroup/memory.max 2>/dev/null | head -c 6; grep -o "[0-9]*" /proc/meminfo | head -1' < /dev/null | tail -1)"
check "more memory than there is before the devices" "1" "$(run -m 5g python:3-alpine python3 -c '
import hashlib
size, step = 3600 << 20, 16 << 20
memory = bytearray(size)
for i in range(0, size, step): memory[i:i+step] = hashlib.sha256(i.to_bytes(8, "little")).digest() * (step // 32)
print(int(all(memory[i:i+step] == hashlib.sha256(i.to_bytes(8, "little")).digest() * (step // 32) for i in range(0, size, step))))' < /dev/null)"
check "names, and the way out" "*latest-stable*" "$(run alpine wget -T 20 -qO- http://dl-cdn.alpinelinux.org/alpine/ < /dev/null)"
safe='grep -h . /sys/devices/system/cpu/vulnerabilities/* | grep -c "^Mitigation"'
check "it takes care of the faults of processors" "[1-9]*" "$(run alpine sh -c "$safe" < /dev/null)"
check "unless it is told not to" "0" "$(run --security-opt mitigations=off alpine sh -c "$safe" < /dev/null)"
check "no network" "1" "$(run --network none alpine sh -c 'ls /sys/class/net | wc -l' < /dev/null)"

mkdir "$work/shared"; echo from outside > "$work/shared/a"
check "a folder" "from outside" "$(run -v "$here/shared:/s" alpine sh -c 'cat /s/a; echo from inside > /s/b; ln -s a /s/c; mkdir /s/d' < /dev/null)"
check "what it writes in it" "from inside" "$(cat "$work/shared/b")"
check "only to be read" "*Read-only*" "$(run -v "$here/shared:/s:ro" alpine touch /s/e < /dev/null)"
"$silobox" volume create "$name" > /dev/null
run -v "$name:/v" alpine sh -c 'seq 200000 > /v/n; sync' < /dev/null
check "a volume" "$(seq 200000 | md5sum | cut -c1-32)*" "$("$silobox" run --rm -v "$name:/v" alpine md5sum /v/n < /dev/null)"

"$silobox" run -d --name "$name" --isolation vm -p "$port:80" alpine sh -c \
    'trap "echo bye; exit 3" TERM; [ -f /kept ] || echo kept > /kept; echo one; nc -lk -p 80 -e echo pong & while :; do sleep 0.1; done' > /dev/null < /dev/null
for _ in $(seq 50); do "$silobox" logs "$name" 2> /dev/null | grep -q one && break; sleep 0.1; done
check "another program in it" "kept" "$("$silobox" exec "$name" cat /kept < /dev/null 2>&1 | tr -d '\r')"
"$silobox" exec "$name" sh -c 'exit 5' < /dev/null
check "how that one ends" 5 $?
check "a port" "pong" "$(exec 3<> "/dev/tcp/127.0.0.1/$port" && timeout 9 cat <&3)"
check "its programs" "*nc -lk*" "$("$silobox" top "$name")"
check "what it uses" "*MB*" "$("$silobox" stats --no-stream "$name")"
check "what it has changed" "*A /kept*" "$("$silobox" diff "$name")"
"$silobox" pause "$name" > /dev/null
check "it is stopped" "" "$(timeout 2 bash -c "exec 3<> /dev/tcp/127.0.0.1/$port && cat <&3" 2> /dev/null)"
"$silobox" unpause "$name" > /dev/null
check "and goes on" "pong" "$(exec 3<> "/dev/tcp/127.0.0.1/$port" && timeout 9 cat <&3)"
"$silobox" stop "$name" > /dev/null
check "it is asked to end" "*bye*" "$("$silobox" logs "$name")"
check "and how it did" "*(3)*" "$("$silobox" ps -a --filter "name=$name")"
"$silobox" start "$name" > /dev/null; sleep 1
check "what it changed is kept" "kept" "$("$silobox" exec "$name" cat /kept < /dev/null 2>&1 | tr -d '\r')"
for _ in 1 2 3 4; do timeout 60 "$silobox" run --rm --isolation vm alpine echo here < /dev/null & done > "$work/many" 2>&1
wait
check "many at once" "4" "$(grep -c here "$work/many")"
check "what does not go with it" "*does not go with*" "$(run --gpus all alpine true < /dev/null)"

echo "$good good, $bad bad"; [ $bad = 0 ]
