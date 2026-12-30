#!/bin/bash
# Checks that networks are closed to each other, and the internal ones to all. Usage: tests/networks.sh SILOBOX
s=$1 failed=0
clean() {
    "$s" rm -f net-0 net-1 net-2 net-3 net-4 >/dev/null 2>&1
    "$s" network rm -f net-a net-b net-in >/dev/null 2>&1
}
trap clean EXIT; clean
check() { # name, wanted, got
    # shellcheck disable=SC2053
    if [[ $3 == $2 ]]; then echo "ok   $1"; else echo "FAIL $1: wanted [$2], got [$3]"; failed=1; fi
}
"$s" run -d --name net-0 alpine sh -c "apk add -q socat && touch /ready; exec sleep 100" >/dev/null
for _ in $(seq 60); do "$s" exec net-0 test -e /ready 2>/dev/null && break; sleep 1; done
"$s" commit net-0 net-test >/dev/null; "$s" rm -f net-0 >/dev/null
"$s" network create net-a >/dev/null; "$s" network create net-b >/dev/null
"$s" network create --internal net-in >/dev/null
check twice "*already*" "$("$s" network create net-a 2>&1)"
# Each says its number to those that come, by a connection and by a packet.
up() { # number, options
    local n=$1; shift
    "$s" run -d --name "net-$n" "$@" net-test sh -c "socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:'echo $n' & socat UDP-LISTEN:53,fork SYSTEM:'echo $n'" >/dev/null
}
up 0; up 1 --network net-a; up 2 --network net-b; up 3 --network net-in; up 4 --network net-a --network net-b --network net-in
# Until both answer in each.
for n in 0 1 2 3 4; do
    "$s" exec "net-$n" sh -c 'for _ in $(seq 40); do
        [ "$(nc -w 1 127.0.0.1 80 </dev/null 2>/dev/null)" ] && [ "$(echo | socat -t 1 - UDP:127.0.0.1:53 2>/dev/null)" ] && break
        sleep 0.5; done'
    addresses+=" $("$s" exec "net-$n" sh -c 'hostname -i | tr " " "\n" | grep 172.30.0 | sed -n 1p')"
done
# Whom one can reach, by their addresses.
reaches() {
    # shellcheck disable=SC2016
    "$s" exec "net-$1" sh -c 'for a in '"$addresses"'; do
        t=$(nc -w 1 $a 80 </dev/null 2>/dev/null); u=$(echo | socat -t 2 - UDP:$a:53 2>/dev/null | sed -n 1p)
        # A busy computer takes longer.
        [ -n "$t" ] && [ -z "$u" ] && u=$(echo | socat -t 9 - UDP:$a:53 2>/dev/null | sed -n 1p)
        [ -n "$t$u" ] && printf "%s/%s " "$t" "$u"; done'
}
matrix() { for n in 0 1 2 3 4; do echo "$n: $(reaches $n)"; done; }
wanted() { local n=$1; shift; printf '%s:' "$n"; for m in "$@"; do printf ' %s/%s' "$m" "$m"; done; echo ' '; }
check "who reaches whom" "$(wanted 0 0; wanted 1 1 4; wanted 2 2 4; wanted 3 3 4; wanted 4 1 2 3 4)" "$(matrix)"
check "by its name" 4 "$("$s" exec net-3 nc -w 1 net-4 80 </dev/null)"
check "others have no name" "*bad address*" "$("$s" exec net-1 nc -w 1 net-2 80 2>&1 </dev/null)"
way() { "$s" exec "$1" sh -c 'nc -w 3 1.1.1.1 80 </dev/null 2>/dev/null && echo out; nslookup example.com 2>&1 | grep -c "^Address: "'; }
check "an internal one has no way out" "0" "$(way net-3)"
check "nor to this computer" "1" "$("$s" exec net-3 sh -c 'nc -w 2 host.docker.internal 22 </dev/null >/dev/null 2>&1; echo $?')"
check "what is in another one too does" "out*" "$(way net-4)"
"$s" network connect net-b net-1
check "connect" "2 2" "$(echo $("$s" exec net-1 nc -w 1 net-2 80 </dev/null; "$s" exec net-1 sh -c "echo | socat -t 3 - UDP:net-2:53 | sed -n 1p"))"
"$s" exec -d net-2 socat TCP-LISTEN:81 "SYSTEM:while sleep 0.2; do echo x; done"
"$s" exec -d net-1 sh -c "sleep 0.3; socat -u TCP:net-2:81 - > /long"
sleep 1.5
"$s" network disconnect net-b net-1; sleep 1
size() { "$s" exec net-1 sh -c "wc -c < /long"; }
before=$(size); sleep 1; after=$(size)
check "a line that was open is cut" "yes" "$([ "$before" -gt 0 ] && [ "$before" = "$after" ] && echo yes || echo "$before $after")"
check "disconnect" "$(wanted 1 1 4)" "1: $(reaches 1)"
check "a way out does not close while it runs" "*stop it first*" "$("$s" network connect net-in net-1; "$s" network disconnect net-a net-1 2>&1)"
check "the last one stays" "*only network*" "$("$s" network disconnect net-b net-2 2>&1)"
check "one in use stays" "*is used by*" "$("$s" network rm net-b 2>&1)"
check "ip" "172.30.0.77" "$("$s" run --rm --ip 172.30.0.77 alpine hostname -i)"
check "inspect" "true" "$("$s" network inspect -f '{{.Internal}}' net-in)"
clean
"$s" rmi net-test >/dev/null
check "gone" "*no such network*" "$("$s" network rm net-in 2>&1)"
exit $failed