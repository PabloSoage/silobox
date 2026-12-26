#!/bin/bash
# How long containers take with silobox and with others: speed.sh PROGRAM...
# Each program is called as `docker` is.
stats() { sort -n | awk '{a[NR]=$1} END {printf "%.0f ms (%.0f to %.0f)\n", a[int((NR+1)/2)], a[1], a[NR]}'; }
now() { echo $(($(date +%s%N)/1000)); }
repeat() { # times, command...
    local n=$1 i a; shift
    for i in $(seq "$n"); do a=$(now); "$@" >/dev/null 2>&1; echo $((($(now)-a)/10)) | awk '{print $1/100}'; done | stats
}
for p in "$@"; do
    d=$(basename "${p%% *}")
    $p pull alpine >/dev/null 2>&1; $p rm -f speed >/dev/null 2>&1
    echo "$d: start and end          $(repeat 20 $p run --rm alpine true)"
    echo "$d: without network        $(repeat 20 $p run --rm --network none alpine true)"
    $p run -d --name speed -p 18099:5201 alpine sleep 1000 >/dev/null
    echo "$d: exec                   $(repeat 20 $p exec speed true)"
    $p exec speed apk add iperf3 >/dev/null 2>&1; $p exec -d speed iperf3 -s >/dev/null 2>&1 || ($p exec speed iperf3 -s >/dev/null 2>&1 &)
    sleep 1
    if command -v iperf3 >/dev/null; then
        echo "$d: to a published port    $(iperf3 -c 127.0.0.1 -p 18099 -t 3 -J | grep -A8 sum_received | grep bits_per | grep -oE '[0-9]+' | head -1 | awk '{print $1/1e9}') Gbit/s"
    fi
    echo "$d: many small files       $($p exec speed sh -c 'mkdir /m; cd /m; a=$(cut -d" " -f1 /proc/uptime); i=0; while [ $i -lt 20000 ]; do echo $i > $i; i=$((i+1)); done; rm -r /m; b=$(cut -d" " -f1 /proc/uptime); echo "$a $b"' | awk '{print $2-$1}') s"
    echo "$d: write 1 GB             $($p exec speed sh -c 'dd if=/dev/zero of=/big bs=1M count=1024 2>&1 | tail -1; rm /big')"
    echo "$d: end                    $(a=$(now); $p rm -f speed >/dev/null 2>&1; echo $((($(now)-a)/1000))) ms"
done