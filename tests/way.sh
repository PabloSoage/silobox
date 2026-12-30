#!/bin/bash
# What a container is told about names, and going out by a proxy without knowing it: way.sh SILOBOX [OPTION OF RUN...]
silobox=$1; shift; options=("$@"); good=0; bad=0; here=$(dirname "$0")
python=$(command -v python3 || command -v python); port=$((20000 + RANDOM % 9000)); work=way-work; mkdir -p $work
check() { case "$3" in $2) good=$((good+1)); echo "ok   $1";; *) bad=$((bad+1)); echo "BAD  $1: wanted [$2], got [$3]";; esac; }
run() { "$silobox" run --rm "${options[@]}" "$@" 2>&1 | tr -d '\r' | grep -v "^silobox: \(downloading\|unpacking\) "; }
"$python" "$here/proxy.py" "$port" "$work/log" > "$work/ready" & proxy=$!
trap 'kill $proxy 2>/dev/null; wait $proxy 2>/dev/null; rm -r "$work"' EXIT
for _ in $(seq 50); do grep -q ready "$work/ready" && break; sleep 0.1; done
asked() { grep -c "^$kind $1$" "$work/log"; }

for image in alpine debian:stable-slim python:3-alpine; do "$silobox" pull "$image" > /dev/null 2>&1; done

echo "--- names"
r="--dns-rule"
check "a name with a rule" "10.9.8.7*" "$(run $r host.example=10.9.8.7 alpine getent hosts host.example)"
check "all that end so" "10.9.8.7*" "$(run $r '*.example=10.9.8.7' alpine getent hosts a.b.Example)"
check "one that is not there" "gone" "$(run $r 'dl-cdn.alpinelinux.org=none' alpine sh -c 'getent hosts dl-cdn.alpinelinux.org || echo gone')"
check "by another server" "*10.9.8.7*" "$(run $r host.example=10.9.8.7 alpine nslookup -type=a host.example 1.1.1.1)"
check "of the sixth version" "*fd00::7*" "$(run $r host.example=fd00::7 alpine nslookup -type=aaaa host.example)"
check "another C library" "10.9.8.7*" "$(run $r host.example=10.9.8.7 debian:stable-slim getent hosts host.example)"
check "by a connection too" "*10.9.8.7*" "$(run $r host.example=10.9.8.7 alpine sh -c 'apk add -q bind-tools && dig +tcp +short +time=5 +tries=1 host.example')"
check "without rules, by a connection" "[1-9]*" "$(run alpine sh -c 'apk add -q bind-tools && dig +tcp +short +time=5 +tries=1 dl-cdn.alpinelinux.org | wc -l')"
check "a rule that is wrong" "*not an address*" "$(run $r a.com=b alpine true)"

check "a name that is not whole" "10.9.8.7*" "$(run $r host.example=10.9.8.7 --dns-search nowhere.invalid --dns-search example alpine getent hosts host)"
check "how it is looked for" "search a.b options ndots:3 timeout:1" "$(run --dns-search a.b --dns-option ndots:3 --dns-option timeout:1 alpine grep -E '^(search|options)' etc/resolv.conf | xargs)"
check "and who is asked stays" "[1-9]*" "$(run --dns-search a.b alpine grep -c ^nameserver etc/resolv.conf)"

for kind in http socks5; do
    echo "--- $kind"
    printf '%s\n' "$kind://me:it%20is%3A%20secret@127.0.0.1:$port" > "$work/proxy"
    p="--proxy @$work/proxy"
    check "a name that only it knows" "by the proxy" "$(run $p alpine wget -T 9 -qO- http://only.the.proxy.knows/)"
    check "it has been asked for the name" "1" "$(asked only.the.proxy.knows:80)"
    check "the internet" "*latest-stable*" "$(run $p alpine wget -T 20 -qO- http://dl-cdn.alpinelinux.org/alpine/)"
    check "by its name, not by its address" "[1-9]*" "$(asked dl-cdn.alpinelinux.org:80)"
    check "an address goes too" "" "$(run $p alpine sh -c 'nc -w 3 192.0.2.7 81 </dev/null')"
    check "and has been seen" "1" "$(asked 192.0.2.7:81)"
    check "nobody there" "wget: *" "$(run $p alpine wget -T 9 -qO- http://127-is-not-here.invalid/)"
    check "packets do not go out" "not sent" "$(run $p python:3-alpine python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try: s.sendto(b"x", ("1.1.1.1", 443)); print("sent")
except OSError as e: print("not sent" if e.errno in (1, 111) else e)')"
    check "nor pings" "none" "$(run $p alpine sh -c 'ping -c 1 -W 2 1.1.1.1 2>/dev/null | grep -q "bytes from" && echo some || echo none' | tail -1)"
    check "an address of no name" "wget: *" "$(run $p alpine sh -c 'wget -T 5 -qO- http://198.18.77.7/')"
    if [ -n "$AUDIT" ]; then # Where the engine of the other systems is.
        run $p --audit "$work/out" alpine wget -T 9 -qO- http://only.the.proxy.knows/ > /dev/null
        check "what is looked at has names" "[1-9]*" "$("$silobox" audit --all "$work/out" | grep -c "only.the.proxy.knows")"; rm -rf "$work/out"
    fi
    check "a name that does not go by it" "*latest-stable*" "$(run $p --no-proxy '*.alpinelinux.org' alpine wget -T 20 -qO- http://uk.alpinelinux.org/alpine/)"
    check "and it has not been asked" "0" "$(asked uk.alpinelinux.org:80)"
    check "this computer, without the proxy" "wget: server returned error: HTTP/1.* 407*" "$(run $p alpine wget -T 5 -qO- "http://host.docker.internal:$port/")"
    "$silobox" network create --internal way-inside > /dev/null
    # Without namespaces there cannot be one, and it is said.
    check "an internal network stays closed" "closed" "$(run $p --network way-inside alpine wget -T 5 -qO- http://only.the.proxy.knows/ | grep -q "by the proxy" && echo open || echo closed)"
    "$silobox" network rm way-inside > /dev/null
    check "itself" "own" "$(run $p alpine sh -c 'echo own | nc -l -p 99 & sleep 0.5; nc -w 2 localhost 99 < /dev/null')"
    check "who waits for no answer" "InProgress ok" "$(run $p python:3-alpine python3 -c '
import socket, select
s = socket.socket(); s.setblocking(False)
r = s.connect_ex((socket.gethostbyname("only.the.proxy.knows"), 80))
w = select.select([], [s], [], 9)[1]
print("InProgress" if r == 115 else r, "ok" if w and s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0 else "bad")')"
    if [ -n "$TCP_PORT" ]; then # Not where only the engine of the other systems is.
        "$silobox" run -d --name way-served "${options[@]}" $p -p "127.0.0.1:$TCP_PORT:80" alpine sh -c 'while true; do printf "HTTP/1.0 200 OK\r\n\r\nserved" | nc -l -p 80; done' > /dev/null
        sleep 1; check "what it publishes" "served" "$(curl -s -m 5 "http://127.0.0.1:$TCP_PORT/")"; "$silobox" rm -f way-served > /dev/null
    fi
done
printf '%s\n' "socks5://me:other@127.0.0.1:$port" > "$work/proxy"
check "a wrong password" "wget: *" "$(run --proxy "@$work/proxy" alpine wget -T 5 -qO- http://only.the.proxy.knows/)"
check "a proxy that is not there" "wget: *" "$(run --proxy "http://127.0.0.1:1" alpine wget -T 5 -qO- http://1.1.1.1/)"
check "and it does not say the password" "" "$("$silobox" run --rm --proxy "ftp://me:hidden@h" alpine true 2>&1 | grep hidden)"
echo "$good good, $bad bad"; [ $bad = 0 ]
