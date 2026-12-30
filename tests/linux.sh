#!/bin/bash
# Containers of Linux images in Linux: everything that silobox does, for real.
# Usage: linux.sh SILOBOX
# With ISOLATION=kernel, with the engine that does not let programs reach the kernel. What is only of the
# kernel is then not tried.
s=$(realpath "$1"); bad=0; good=0
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
if [ "${ISOLATION:-}" = kernel ]; then
    without=" filtered device same-network "
    printf '#!/bin/sh\ncase "$1" in run|create) what=$1; shift; exec "%s" "$what" --isolation kernel "$@" ;; esac\nexec "%s" "$@"\n' "$s" "$s" > "$work/silobox"
    chmod +x "$work/silobox"; s=$work/silobox
fi
check() { # name, wanted, got
    [[ "${without:-}" == *" $1 "* ]] && return
    if [[ "$3" == $2 ]]; then good=$((good+1)); else bad=$((bad+1)); echo "FAIL $1: wanted [$2], got [$3]"; fi
}
clean() { $s rm -f nt1 nt2 nt3 nt4 nt5 >/dev/null 2>&1; $s rmi nt-image nt-build >/dev/null 2>&1; }
clean
$s pull alpine >/dev/null 2>&1
check code 7 "$($s run alpine sh -c 'exit 7'; echo $?)"
check signal 137 "$($s run alpine sh -c 'kill -9 $$' ; $s run alpine sh -c 'sh -c "kill -9 \$\$"; exit $?'; echo $?)"
check missing "*not found*127" "$($s run alpine nothing-like-this 2>&1; echo $?)"
check forbidden "*cannot be run*126" "$($s run alpine /etc/passwd 2>&1; echo $?)"
check input "HELLO" "$(echo hello | $s run -i alpine tr a-z A-Z)"
check streams "e" "$($s run alpine sh -c 'echo o; echo e >&2' 2>&1 >/dev/null)"
check big "104857600" "$($s run alpine head -c 104857600 /dev/zero | wc -c)"
check user "1000:1000" "$($s run -u 1000:1000 alpine sh -c 'echo $(id -u):$(id -g)')"
check directory "/some/where" "$($s run -w /some/where alpine pwd)"
check variable "b c" "$($s run -e 'A=b c' alpine sh -c 'echo $A')"
check host "nt.host" "$($s run --hostname nt.host alpine hostname)"
check root-is-not "nobody" "$($s run alpine stat -c %U /proc/1 | sed s/root/nobody/)"
# What is not allowed.
check mount "*denied*" "$($s run alpine mount -t tmpfs x /mnt 2>&1)"
check namespaces "*not permitted*" "$($s run alpine unshare -U true 2>&1)"
check settings "*ead-only*" "$($s run alpine sh -c 'echo 1 > /proc/sys/kernel/panic' 2>&1)"
check sysrq "*ead-only*" "$($s run alpine sh -c 'echo h > /proc/sysrq-trigger' 2>&1)"
check keys "" "$($s run alpine cat /proc/keys 2>&1)"
check devices "" "$($s run alpine sh -c 'ls /dev | grep -E "^(sd|loop|kmsg|mem|dxg)"')"
check processes 2 "$($s run alpine sh -c 'ls /proc > /tmp/all; grep -c "^[0-9]" /tmp/all')"
check reads-image "*denied*" "$($s run -u 1000 alpine sh -c 'cat /etc/shadow' 2>&1)"
# Folders and volumes.
mkdir "$work/d"; echo one > "$work/d/f"
check folder "one" "$($s run -v "$work/d:/d" alpine cat /d/f)"
$s run -v "$work/d:/d" alpine sh -c 'echo two > /d/g'
check writes "two $(id -un)" "$(cat "$work/d/g") $(stat -c %U "$work/d/g")"
check only-read "*ead-only*" "$($s run -v "$work/d:/d:ro" alpine sh -c 'echo x > /d/h' 2>&1)"
check a-file "one" "$($s run -v "$work/d/f:/etc/f" alpine cat /etc/f)"
$s run -v nt-volume:/etc/apk alpine true
check fills "*repositories*" "$($s run -v nt-volume:/x alpine ls /x)"
$s volume rm nt-volume >/dev/null
check tmpfs "tmpfs" "$($s run --tmpfs /x alpine sh -c 'grep " /x " /proc/mounts | cut -d" " -f1' | sed s/none/tmpfs/)"
# Limits.
check memory "$((64<<20))" "$($s run -m 64m alpine cat /sys/fs/cgroup/memory.max)"
check too-much 137 "$($s run -m 32m alpine sh -c 'tail /dev/zero' 2>/dev/null; echo $?)"
check processor "150??? 100000" "$($s run --cpus 1.5 alpine cat /sys/fs/cgroup/cpu.max)"
check processes-limit "*fork*" "$($s run --pids-limit 5 alpine sh -c 'for i in 1 2 3 4 5 6 7 8; do sleep 1 & done' 2>&1)"
check swap "$((32<<20))" "$($s run -m 64m --memory-swap 96m alpine cat /sys/fs/cgroup/memory.swap.max)"
check ulimit "100 200" "$($s run --ulimit nofile=100:200 alpine sh -c 'echo $(ulimit -Sn) $(ulimit -Hn)')"
check processors 2 "$($s run --cpuset-cpus 0-1 alpine nproc)"
check shared "134217728" "$($s run --shm-size 128m alpine sh -c 'echo $(($(stat -f -c "%b*%S" /dev/shm)))')"
# Rights.
rights() { $s run "$@" alpine sh -c 'grep CapEff /proc/self/status | cut -f2'; }
check rights-usual 00000000a80425fb "$(rights)"
check rights-none 0000000000000000 "$(rights --cap-drop ALL)"
check rights-one 0000000000001000 "$(rights --cap-drop all --cap-add NET_ADMIN)"
check rights-all 000001ffffffffff "$(rights --privileged)"
check rights-user 0000000000000000 "$(rights -u 1000 --cap-add SYS_ADMIN)"
check privileged-mounts 0 "$($s run --privileged alpine mount -t tmpfs x /mnt; echo $?)"
check privileged-is-not-root "*" "$($s run --privileged alpine sh -c 'echo 1 > /proc/sys/kernel/panic' 2>&1)"
check settled 1 "$($s run --security-opt no-new-privileges alpine sh -c 'grep NoNewPrivs /proc/self/status | cut -f2')"
# The computer may already filter everything, as WSL does.
filters() { grep Seccomp_filters /proc/self/status | cut -f2; }
check unfiltered "$(filters)" "$($s run --security-opt seccomp=unconfined alpine sh -c 'grep Seccomp_filters /proc/self/status | cut -f2')"
check filtered "$(($(filters)+1))" "$($s run alpine sh -c 'grep Seccomp_filters /proc/self/status | cut -f2')"
check kills "still running: 0" "$($s run --rm -v "$PWD/$(dirname "$0")/kills.sh:/k.sh:ro" alpine sh /k.sh 2>/dev/null)"
# Where a program has its things is not known before.
where() { $s run --rm alpine grep -E 'stack|heap|busybox' /proc/self/maps | cut -d- -f1; }
check scattered "" "$( (where; where) | sort | uniq -d)"
check no-such-right "*no such right*" "$($s run --cap-add NOTHING alpine true 2>&1)"
check closed "*ead-only*" "$($s run --read-only alpine touch /x 2>&1)"
check closed-but "ok" "$($s run --read-only --tmpfs /tmp alpine sh -c 'touch /tmp/x /dev/shm/x && echo ok')"
check setting 1 "$($s run --sysctl net.ipv4.ip_forward=1 alpine cat /proc/sys/net/ipv4/ip_forward)"
check setting-of-all "*whole computer*" "$($s run --sysctl kernel.panic=1 alpine true 2>&1)"
check groups "*2000*" "$($s run --group-add 2000 alpine id)"
check device "crw*" "$($s run --device /dev/fuse alpine ls -l /dev/fuse)"
check dns "nameserver 9.9.9.9" "$($s run --dns 9.9.9.9 alpine grep nameserver /etc/resolv.conf)"
$s run -d --network host --name same alpine sleep 1000 >/dev/null; check same-network-exec in "$($s exec same echo in)"; $s rm -f same >/dev/null
check same-network "$(ls /sys/class/net | tr '\n' ' ')" "$($s run --network host alpine ls /sys/class/net | tr '\n' ' ')"
$s run -d --name same --network host alpine sh -c 'echo hello | nc -l -s 127.0.0.1 -p 48217' >/dev/null
check same-network-in hello "$(for i in 1 2 3 4 5 6 7 8 9; do sleep 0.3; $s run --network host alpine nc -w 3 127.0.0.1 48217 </dev/null 2>/dev/null && break; done)"; $s rm -f same >/dev/null
# With another program first, nobody is left dead and it can be ended.
check first "1 0" "$($s run --init alpine sh -c 'sh -c "sleep 0.1 & exit" ; sleep 0.4; echo $(ps | grep -c "^ *1 root") $(ps | grep -c "\[sleep\]")')"
check first-code 7 "$($s run --init alpine sh -c 'exit 7'; echo $?)"
$s run -d --init --name nt1 alpine sleep 1000 >/dev/null; $s stop nt1 >/dev/null; check first-stop 143 "$($s wait nt1)"; $s rm nt1
check first-signal 143 "$($s run --rm --init alpine sh -c '(sleep 0.3; kill 1) & sleep 5; echo no'; echo $?)"
# A file put in a folder leaves the folder as it was.
mkdir -p /tmp/nt-into; echo x > /tmp/nt-into/f
printf 'FROM alpine\nRUN adduser -D me; chown me:me /srv\nCOPY f /tmp/f\nCOPY f /srv/f\n' > /tmp/nt-into/Dockerfile
$s build -q -t nt-into /tmp/nt-into >/dev/null
check folder-of-copy "1777 root 755 me" "$(echo $($s run nt-into stat -c '%a %U' /tmp /srv))"
$s rmi nt-into >/dev/null; rm -r /tmp/nt-into
# Commands in a system that stays, which sees the folder of the user.
mkdir -p "$HOME/of linux"
echo one two | (cd "$HOME/of linux"; $s linux --distro alpine sh -c 'cat > made; echo stays > /etc/mine' 2>/dev/null)
check linux "$HOME/of linux one two stays 6" "$(cd "$HOME/of linux"; echo $($s linux --distro alpine sh -c 'pwd; cat made /etc/mine; exit 6'; echo $?))"
$s rm -f silobox-linux-alpine >/dev/null; rm -r "$HOME/of linux"
# The usual first program of many images waits for the signals without a handler.
# It is ready for them when it has started its own: before, the kernel does not give them to a first program.
$s run -d --name nt1 alpine sh -c 'apk add tini >/dev/null; exec tini sleep 1000' >/dev/null
for i in $(seq 600); do $s exec nt1 sh -c 'grep -q tini /proc/1/comm && pidof sleep >/dev/null' && break; sleep 0.1; done
$s stop nt1 >/dev/null; check tini-stop 143 "$($s wait nt1)"; $s rm nt1 >/dev/null
# Behind.
id=$($s run -d --name nt1 alpine sh -c 'trap "echo bye; exit 3" TERM; echo hi; while :; do sleep 0.1; done')
check identifier "????????????*" "$id"
check runs "nt1" "$($s ps --format '{{.Names}}' | grep nt1)"
check exec "0" "$($s exec nt1 true; echo $?)"
check exec-code 9 "$($s exec nt1 sh -c 'exit 9'; echo $?)"
check exec-input "abc" "$(echo abc | $s exec -i nt1 cat)"
check exec-missing 127 "$($s exec nt1 nothing-like-this 2>/dev/null; echo $?)"
$s exec -d nt1 sh -c 'sleep 0.2; echo late > /late'; check exec-behind-returns "*o such file*" "$($s exec nt1 cat /late 2>&1)"
sleep 0.4; check exec-behind late "$($s exec nt1 cat /late)"
for i in $(seq 200); do $s exec nt1 true || echo no; done > "$work/many" 2>&1; check exec-many "" "$(cat "$work/many")"
for i in $(seq 40); do $s exec nt1 true || echo no & done > "$work/many" 2>&1; wait; check exec-together "" "$(cat "$work/many")"
check top "*sleep*" "$($s top nt1; sleep 0.05; $s top nt1)"
$s exec nt1 sh -c 'echo new > /new; rm /etc/motd'
check diff "*A /new*" "$($s diff nt1)"
check diff-gone "*D /etc/motd*" "$($s diff nt1)"
check stats "*nt1*" "$($s stats --no-stream nt1)"
$s pause nt1; check paused "*aused*" "$($s ps | grep nt1)"; $s unpause nt1
echo from-out > "$work/in"; $s cp "$work/in" nt1:/tmp/in; check cp-in "from-out" "$($s exec nt1 cat /tmp/in)"
$s cp nt1:/new "$work/out"; check cp-out "new" "$(cat "$work/out")"
$s commit nt1 nt-image >/dev/null; check commit "new" "$($s run nt-image cat /new)"
check commit-gone "*o such file*" "$($s run nt-image cat /etc/motd 2>&1)"
check export "new" "$($s export nt1 | tar -xO new)"
$s stop nt1 >/dev/null; check stop 3 "$($s wait nt1)"
check logs "hi bye" "$($s logs nt1 | tr '\n' ' ' | sed 's/ $//')"
$s rmi nt-image >/dev/null; $s commit nt1 nt-image >/dev/null; check commit-ended "new" "$($s run nt-image cat /new)"
# All its processes are killed at once, as when the computer loses its power.
id=$($s run -d --name nt5 alpine sh -c 'if [ -e /kept ]; then cat /kept /new; [ -e /etc/motd ] || echo gone; exit; fi; echo one > /kept; sleep 7; echo two > /new; rm /etc/motd; sleep 1000')
sleep 16; pkill -9 -f "supervise linux $id"; sleep 1
check killed "one two gone" "$($s start -a nt5 2>/dev/null | xargs)"; $s rm -f nt5 >/dev/null
$s start nt1; check start "new" "$($s exec nt1 cat /new)"
$s kill nt1; $s rm nt1; check gone "" "$($s ps -a --format '{{.Names}}' | grep nt1)"
# Without a handler it ends at once.
$s run -d --name nt1 alpine sleep 1000 >/dev/null; a=$(date +%s%N); $s stop nt1 >/dev/null
check stops-now yes "$([ $(( ($(date +%s%N)-a)/1000000 )) -lt 1500 ] && echo yes || echo no)"; $s rm nt1
# What a program changes in a folder is told once, and not again when the disk tells about it.
check told-once 1 "$($s run -v "$work/d:/data" alpine sh -c 'inotifyd - /data:w > /told & sleep 0.5; : > /data/own; sleep 1.5; grep -c own /told')"
# Network.
check internet "*latest-stable*" "$($s run alpine wget -qO- https://dl-cdn.alpinelinux.org/alpine/)"
check no-network "*bad address*" "$($s run --network none alpine wget -T 3 -qO- http://example.com 2>&1)"
$s run -d --name nt1 -p 18080:80 -v "$work/d:/www" alpine sh -c 'apk add busybox-extras >/dev/null 2>&1; httpd -f -h /www' >/dev/null
for i in $(seq 100); do curl -s localhost:18080/f >/dev/null && break; sleep 0.1; done
check port "one" "$(curl -s localhost:18080/f)"
check port-taken "*125" "$($s run -p 18080:80 alpine true 2>&1; echo $?)"
(cd "$work/d" && exec python3 -m http.server 18081 --bind 127.0.0.1 >/dev/null 2>&1) & py=$!
sleep 0.7
check to-the-computer "one" "$($s run alpine wget -qO- http://host.docker.internal:18081/f)"
check not-to-the-computer "no*" "$($s run --no-host alpine sh -c 'wget -T 3 -qO- http://host.docker.internal:18081/f || echo no' 2>/dev/null)"
check but-out "*latest-stable*" "$($s run --no-host alpine wget -qO- https://dl-cdn.alpinelinux.org/alpine/)"
kill $py
ip=$($s inspect nt1 | grep -m1 -oE '172\.30\.0\.[0-9]+')
check between "one" "$($s run alpine wget -qO- http://$ip/f)"
check ping "*0% packet loss*" "$($s run alpine ping -c1 $ip)"
timeout 5 $s capture -w "$work/p" nt1 2>"$work/said" & for i in $(seq 40); do grep -q capturing "$work/said" && break; sleep 0.1; done; curl -s localhost:18080/f >/dev/null; wait $!
check capture yes "$([ $(grep -ac "GET /f" "$work/p") = 1 ] && echo yes)"
$s rm -f nt1; check port-free "one" "$($s run -d --name nt2 -p 18080:80 -v "$work/d:/www" alpine sh -c 'apk add busybox-extras >/dev/null 2>&1; httpd -f -h /www' >/dev/null; for i in $(seq 100); do curl -s localhost:18080/f && break; sleep 0.1; done)"
$s rm -f nt2
# Terminal.
check terminal "*/dev/pts/0*24 80*" "$(script -qec "$s run -it alpine sh -c 'tty; stty size'" /dev/null </dev/null | tr -d '\r')"
# Building.
mkdir "$work/b"; cat > "$work/b/Dockerfile" <<'END'
FROM alpine AS one
RUN echo built > /built && adduser -D me
COPY --chown=me run.sh link /app/
FROM one
WORKDIR /app
USER me
RUN --mount=type=cache,target=/c id -un > /tmp/who
ENV A=1
CMD ["./run.sh"]
END
printf '#!/bin/sh\necho "$(cat /built) $(cat /tmp/who) $(stat -c %%U:%%a run.sh) $A"\n' > "$work/b/run.sh"; chmod 750 "$work/b/run.sh"; ln -s run.sh "$work/b/link"
check build 0 "$($s build -q -t nt-build "$work/b" >/dev/null; echo $?)"
check built "built me me:750 1" "$($s run nt-build)"
# What files say besides, and the rights that programs give.
check extras "" "$($s build -q -t nt-build "$(dirname "$0")/extras" 2>&1 >/dev/null; mkdir "$work/x"; chmod 777 "$work/x"
    $s run --rm nt-build 2>&1; for i in 1 2; do $s run --rm -v "$work/x:/tmp" nt-build 2>&1; done)"
# Compose.
mkdir "$work/c"; cat > "$work/c/compose.yaml" <<'END'
services:
  web:
    image: alpine
    command: sh -c 'while :; do echo -e "HTTP/1.0 200 OK\r\n\r\nfrom-web" | nc -l -p 80; done'
    healthcheck: { test: "true", interval: 1s }
  ask:
    image: alpine
    depends_on: { web: { condition: service_healthy } }
    command: sh -c 'wget -qO- http://web/; sleep 100'
END
(cd "$work/c"; $s compose -p ntc up -d >/dev/null 2>&1; sleep 1.5; check compose "*from-web*" "$($s compose -p ntc logs ask)"; $s compose -p ntc down >/dev/null 2>&1; echo "$bad $good" > "$work/n")
read bad good < "$work/n"
# Programs of Windows.
mkdir "$work/e"; printf 'type %%1\r\ncd\r\nexit 5\r\n' > "$work/e/a.bat"; echo of-windows > "$work/e/f.txt"
check windows "*of-windows*files*5" "$(cd "$work/e"; $s app a.bat f.txt 2>&1 </dev/null; echo $?)"
# What a command writes. If it takes more than ten minutes, also what was running then.
part() {
    "$@" >"$work/part" 2>&1 & local one=$!
    for _ in $(seq 600); do kill -0 $one 2>/dev/null || break; sleep 1; done
    if kill -0 $one 2>/dev/null; then
        echo "TOO LONG: $*"; cat "$work/part"; ps -eo pid,ppid,etime,wchan:24,args | tail -n 70; kill $one
    fi
    wait $one 2>/dev/null; cat "$work/part"
}
bash "$(dirname "$0")/profile.sh" "$s" || bad=$((bad+1))
check debuggers "" "$(part $s run -v "$(cd "$(dirname "$0")" && pwd):/tests:ro" alpine sh /tests/debug.sh | grep -v "^ok ")"
check networks "" "$(part bash "$(dirname "$0")/networks.sh" "$s" | grep -v "^ok ")"
if [ "$(id -u)" = 0 ]; then
    if modprobe -a macvlan ipvlan 8021q dummy 2>/dev/null; then
        check "networks of a card" "" "$(part bash "$(dirname "$0")/lan.sh" "$s" | grep -v "^ok ")"
    else
        echo "note: this Linux has no macvlan, ipvlan or VLAN, so the networks of a card are not tried"
    fi
fi
check sandbox "" "$(part bash "$(dirname "$0")/sandbox.sh" "$s" | grep -v "^ok ")"
check volumes "" "$(part bash "$(dirname "$0")/volumes.sh" "$s" | grep -v "^ok ")"
# Only the machines of GitHub are thrown away after this.
servers=
[ "$(id -u)" != 0 ] || [ -z "${SERVERS:-}" ] || servers=--servers
check mounts "" "$(part bash "$(dirname "$0")/mounts.sh" "$s" $servers 2>&1 | grep -v "^ok ")"
check trust "" "$(part bash "$(dirname "$0")/trust.sh" "$s" | grep -v "^ok ")"
check copy-attacks "" "$(part bash "$(dirname "$0")/copy-attacks.sh" "$s" | grep -v "^ok ")"
check build-attacks "" "$(part bash "$(dirname "$0")/build-attacks.sh" "$s" | grep -v "^ok ")"
check scan "" "$(part bash "$(dirname "$0")/scan.sh" "$s" | grep -v "^ok ")"
check attacks "" "$(part bash "$(dirname "$0")/attacks.sh" "$s" | grep -vE "^ok |good, 0 bad$")"
if [ "${ISOLATION:-}" = kernel ]; then
    # What here is not of Linux itself, but of the engine.
    own() { # name, wanted, how to compile it
        check "$1" "$2" "$($s run --rm -v "$PWD/$(dirname "$0")/$1.c:/x.c:ro" alpine sh -c "apk add -q gcc musl-dev && gcc $3 -pthread -o /x /x.c && /x" 2>&1 | tr '\n' ' ')"
    }
    own vectors "alone 0 0 signals 0 0 1 threads 0 " -O2
    own forks "* 60 forks, 0 without memory " -O2
    own overflow "recovered 3 times the child, 3 the threads, 12 without a handler, signal 11 " -O1
    own zeros "zeros ok " -O2
    own holes "good " "-O2 -DCOPIES"
    own leftovers "nothing left " -O1
    own crowd "all together " -O2
    own detached "ended 300 " -O1
    check java "*21.*" "$($s run --rm eclipse-temurin:21-alpine java -version 2>&1)"
    check node "42" "$($s run --rm node:22-alpine node -e "console.log(6*7)" 2>&1 | tail -n 1)"
fi
check debugger "" "$(part bash "$(dirname "$0")/debugger.sh" "$s" | grep -vE "^ok |^debugger: 0 failed")"
clean
# Nothing is left.
check left "" "$(pgrep -af 'pasta.*ns/net' | grep -v pgrep)"
check left-groups "" "$(find /sys/fs/cgroup -name 'silobox-*' 2>/dev/null)"
echo "$good good, $bad bad"; [ $bad = 0 ]