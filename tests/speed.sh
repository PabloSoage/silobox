#!/bin/bash
# How long things take in containers, with silobox and with others: speed.sh PROGRAM...
# Each program is called as `docker` is. In macOS that of Docker Desktop or of Colima is
# `docker --context desktop-linux` or `docker --context colima`.
# A folder of the user, as in macOS the others only show those to their virtual machines.
shared=$(mktemp -d "$HOME/speed.XXXXXX"); trap "rm -rf '$shared'" EXIT
# In Windows the programs want its own paths, and `python3` may be only an advertisement.
command -v cygpath >/dev/null && shared=$(cygpath -m "$shared")
python=python3; $python -c "" 2>/dev/null || python=python
# Times a command some times. In Python, as `date` of macOS may not know of less than a second.
repeat() { # times, command...
    $python -c '
import subprocess, sys, time
all = []
for _ in range(int(sys.argv[1])):
    start = time.monotonic()
    done = subprocess.run(sys.argv[2:], stdin=subprocess.DEVNULL, capture_output=True)
    all.append((time.monotonic() - start) * 1000)
    if done.returncode: sys.exit(print("failed:", done.stderr[-200:]))
all.sort()
print("%.0f ms (%.0f to %.0f)" % (all[len(all) // 2], all[0], all[-1]))' "$@"
}
# What the shell in the container says that something takes, the median of 5.
inside() { # program, command
    for _ in 1 2 3 4 5; do $1 exec speed sh -c "time -p sh -c '$2' >/dev/null" 2>&1 | awk '/^real/ {print $2}'; done |
        sort -n | awk '{a[NR]=$1} END {if (NR < 5) print "failed"; else print a[3] " s (" a[1] " to " a[5] ")"}'
}
# What the disk itself takes, in the same folder and without any container.
echo "$shared" | grep -q " " || for _ in 1 2 3 4 5; do
    ( time -p sh -c "mkdir $shared/m; i=0; while [ \$i -lt 2000 ]; do echo \$i > $shared/m/\$i; i=\$((i+1)); done; cat $shared/m/*; rm -r $shared/m" >/dev/null ) 2>&1 | awk '/^real/ {print $2}'
done | sort -n | awk '{a[NR]=$1} END {print "outside: 2000 files in the folder " a[3] " s (" a[1] " to " a[5] ")"}'
for p in "$@"; do
    case $p in docker*) d=${p##* } ;; *) d=$(basename "${p%% *}") ;; esac
    say() { printf '%s: %-24s %s\n' "$d" "$1" "$2"; }
    $p pull alpine >/dev/null 2>&1; $p rm -f speed >/dev/null 2>&1
    say 'start and end' "$(repeat 20 $p run --rm alpine true)"
    say 'without network' "$(repeat 20 $p run --rm --network none alpine true)"
    $p run -d --name speed -p 18099:5201 -v "$shared:/shared" alpine sleep 3000 >/dev/null
    say 'exec' "$(repeat 20 $p exec speed true)"
    say '2 M system calls' "$(inside "$p" 'dd if=/dev/zero of=/dev/null bs=1 count=1000000')"
    say '500 programs' "$(inside "$p" 'i=0; while [ $i -lt 500 ]; do /bin/true; i=$((i+1)); done')"
    say '500 forks' "$(inside "$p" 'i=0; while [ $i -lt 500 ]; do (:); i=$((i+1)); done')"
    say '200 pipelines' "$(inside "$p" 'i=0; while [ $i -lt 200 ]; do echo a | cat | cat; i=$((i+1)); done')"
    say 'calculating' "$(inside "$p" 'i=0; while [ $i -lt 1000000 ]; do i=$((i+1)); done')"
    for where in /m /shared/m; do
        say "2000 files in $where" "$(inside "$p" "mkdir $where; i=0; while [ \$i -lt 2000 ]; do echo \$i > $where/\$i; i=\$((i+1)); done; cat $where/*; rm -r $where")"
        say "256 MB in $where" "$(inside "$p" "dd if=/dev/zero of=$where bs=1M count=256; cat $where; rm $where")"
    done
    if $p exec speed apk add -q iperf3 redis >/dev/null 2>&1; then
        $p exec speed redis-server --daemonize yes --save "" >/dev/null 2>&1; sleep 1
        say 'redis, no pipeline' "$($p exec speed redis-benchmark -q -t set,get -n 100000 2>/dev/null | tr '\r' '\n' | grep 'requests per second' | sed 's/ requests.*//' | tr '\n' ' ')"
        say 'redis, 16 at once' "$($p exec speed redis-benchmark -q -t set,get -n 1000000 -P 16 2>/dev/null | tr '\r' '\n' | grep 'requests per second' | sed 's/ requests.*//' | tr '\n' ' ')"
        $p exec speed sh -c 'iperf3 -s -D' >/dev/null 2>&1; sleep 1
        command -v iperf3 >/dev/null && say 'to a published port' "$(iperf3 -c 127.0.0.1 -p 18099 -t 3 -J |
            $python -c 'import json, sys; print("%.1f Gbit/s" % (json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"] / 1e9))' 2>&1 | tail -1)"
    fi
    say 'end' "$(repeat 1 $p rm -f speed)"
done