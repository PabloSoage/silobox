#!/bin/bash
# Checks `silobox debug`: a gdb that is in one container looks at the programs of another, that has none.
# Usage: tests/debugger.sh SILOBOX [PLATFORM]
s=$1
case $(uname -m) in aarch64 | arm64) own=linux/arm64 ;; *) own=linux/amd64 ;; esac
# macOS has no `timeout`.
command -v timeout >/dev/null || timeout() { perl -e 'alarm shift; exec @ARGV' "$@"; }
platform=${2:-$own}
port=$((20000 + RANDOM % 10000)) failed=0
folder=$(cd "$(dirname "$0")" && pwd)
ends() { "$s" rm -f seen looker >/dev/null 2>&1; }
trap ends EXIT; ends
# Runs gdb with these commands, against `debug` with what is before `:`.
look() {
    local what=(); while [ "$1" != : ]; do what+=("$1"); shift; done; shift
    "$s" debug -p $port seen "${what[@]}" 2>/dev/null & local server=$!
    sleep 1
    local orders=(); for one in "$@"; do orders+=(-ex "$one"); done
    seen=$(timeout 60 "$s" exec looker timeout -s KILL ${patience:-40} gdb -q -batch \
        -ex 'set debuginfod enabled off' -ex "target remote host.docker.internal:$port" "${orders[@]}" 2>&1)
    for _ in $(seq 50); do kill -0 $server 2>/dev/null || return; sleep 0.1; done
    echo "FAIL debug goes on"; failed=1; kill $server
}
check() {
    if grep -qE -- "$2" <<<"$seen"; then echo "ok   $1"; else echo "FAIL $1: $seen"; failed=1; fi
}
"$s" run -d --name looker --platform "$platform" -v "$folder:/tests:ro" -v debugger-shared:/shared alpine sh -c \
    'apk add -q gdb gcc musl-dev && gcc -g -O0 -static -pthread -o /shared/t /tests/debug.c && touch /ready; exec sleep 1000' >/dev/null
for _ in $(seq 120); do "$s" exec looker test -e /ready 2>/dev/null && break; sleep 1; done
"$s" run -d --name seen --platform "$platform" -u 1000:1000 -v debugger-shared:/shared:ro alpine /shared/t wait >/dev/null
sleep 1
look 1 : bt 'watch count' continue delete 'stepi 3' detach
check "one that runs, by another user" 'New value = '
check "and it goes on" 'detached'
# More than the processor has: the others are looked at one instruction after another.
look 1 : 'watch -l *(int *)((long)main & -16)' 'watch -l *((int *)((long)main & -16) + 1)' 'watch -l *((int *)((long)main & -16) + 2)' 'watch -l *((int *)((long)main & -16) + 3)' 'watch count' continue delete detach
check "a fifth variable" 'New value = '
look -- /shared/t : 'break add' continue 'info registers' delete 'handle SIGUSR1 nostop' continue
check "a new one stops" 'Breakpoint 1, add \(a=1, b=0\)'
check "and ends" 'exited with code 07'
look -- /shared/t : 'break work' continue 'info threads' delete 'handle SIGUSR1 nostop' continue
check "threads" 'Breakpoint 1, work'
look -- /nothing : 'info threads'
check "one that is not there" 'error|closed|Connection|disconnected'
# With breakpoints put, and nobody to take them out but silobox.
patience=4 look 1 : 'break usleep' continue 'shell sleep 60'
sleep 1
look 1 : 'print count' 'print stop_now=1' detach
check "it survives that the debugger is killed" '\$1 = [0-9]+'
for _ in 1 2 3 4 5; do sleep 1; seen=$("$s" inspect -f '{{.State.Status}} {{.State.ExitCode}}' seen); [[ $seen == exited* ]] && break; done
check "and ends well" 'exited 0'
ends; "$s" volume rm debugger-shared >/dev/null 2>&1
[ $failed = 0 ] && echo "debugger: 0 failed"; exit $failed