#!/bin/bash
# Containers of Linux images in macOS: everything that silobox does, for real.
# Usage: mac.sh SILOBOX [PART OF THE NAME OF A CHECK]
s=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); only=$2; bad=0; good=0
here=$(cd "$(dirname "$0")" && pwd)
work=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$work"' EXIT
result() { # name, wanted, got
    if [[ "$3" == $2 ]]; then good=$((good+1)); echo "ok   $1"
    else bad=$((bad+1)); echo "FAIL $1: wanted [$2], got [$(tail -c 2000 <<< "$3")]"
        # The rest would only take time.
        if [ "$bad" -ge "${MOST:-1000}" ]; then exit 1; fi
    fi
}
# macOS has no `timeout`.
limit() { local n=$1; shift; perl -e '$t = shift; $p = fork; if (!$p) { setpgrp; exec @ARGV }
    $SIG{ALRM} = sub { kill 9, -$p }; alarm $t; waitpid $p, 0; exit($? & 127 ? 128 + ($? & 127) : $? >> 8)' "$n" "$@"; }
check() { # name, wanted, command
    [[ "$1" == *"$only"* ]] || return
    export -f limit; export s work here
    result "$1" "$2" "$(limit "${LIMIT:-60}" bash -c "$3" 2>&1)"
}
clean() { for n in nt1 nt2 nt3 nt4 nt5; do limit 20 $s rm -f $n; done >/dev/null 2>&1; }
clean
$s doctor
$s pull alpine 2>&1
# The first time it also unpacks it, and says so.
$s run alpine true
check hello 'Linux aarch64 0' '$s run alpine sh -c "echo \$(uname) \$(uname -m) \$(id -u)"'
check code 7 '$s run alpine sh -c "exit 7"; echo $?'
check init 143 '$s run --rm --init alpine sh -c "(sleep 0.3; kill 1) & sleep 5; echo no" 2>/dev/null; echo $?'
check signal 137 '$s run alpine sh -c "sh -c \"kill -9 \\\$\\\$\"; exit \$?" 2>/dev/null; echo $?'
check missing "*not found*127" '$s run alpine nothing-like-this; echo $?'
check forbidden "*126" '$s run alpine /etc/passwd; echo $?'
check input HELLO 'echo hello | $s run -i alpine tr a-z A-Z'
check streams e '$s run alpine sh -c "echo o; echo e >&2" 2>&1 >/dev/null'
check big "*104857600" '$s run alpine head -c 104857600 /dev/zero | wc -c'
check user 1000:1000 '$s run -u 1000:1000 alpine sh -c "echo \$(id -u):\$(id -g)"'
check directory /some/where '$s run -w /some/where alpine pwd'
check variable "b c" '$s run -e "A=b c" alpine sh -c "echo \$A"'
check host nt.host '$s run --hostname nt.host alpine hostname'
check owners "0 42" '$s run alpine stat -c "%u %g" /etc/shadow'
check reads-image "*denied*" '$s run -u 1000 alpine cat /etc/shadow'
# Whether `grep` is there when `ls` looks depends on who is quicker.
check processes '[23]' '$s run alpine sh -c "ls /proc | grep -c ^[0-9]"'
# Folders and volumes.
mkdir "$work/d"; echo one > "$work/d/f"
check folder one '$s run -v "$work/d:/d" alpine cat /d/f'
check writes "two $(id -un)" '$s run -v "$work/d:/d" alpine sh -c "echo two > /d/g"; echo $(cat "$work/d/g") $(stat -f %Su "$work/d/g")'
check keeps-modes "750 1000 2001-02-03" '$s run -v "$work/d:/d" alpine sh -c "echo x > /d/m; sync; chmod 750 /d/m; chown 1000 /d/m; touch -d 2001-02-03 /d/m"; echo $($s run -v "$work/d:/d" alpine sh -c "stat -c \"%a %u\" /d/m; date -r /d/m +%F")'
check only-read "*ead-only*" '$s run -v "$work/d:/d:ro" alpine sh -c "echo x > /d/h"'
check a-file one '$s run -v "$work/d/f:/etc/f" alpine cat /etc/f'
mkdir "$work/other" "$work/d/sub"; echo x > "$work/other/secret"; ln -s "$work/other" "$work/d/out"
check links-stay-in "*o such file*" '$s run -v "$work/d:/data" alpine ls /data/out/'
check fills "*repositories*" '$s run -v nt-volume:/etc/apk alpine true; $s run -v nt-volume:/x alpine ls /x; $s volume rm nt-volume >/dev/null'
check many-files "4501500 3000" '$s run -v nt-names:/v alpine sh -c "mkdir -p /v/a; for i in \$(seq 3000); do echo \$i > /v/a/.t\$i; mv /v/a/.t\$i /v/a/f\$i; done; mv /v/a /v/b"; $s run -v nt-names:/v alpine sh -c "cat /v/b/f* | awk \"{s+=\\\$1} END {print s, NR}\""; $s volume rm nt-names >/dev/null'
check watch "*n*/data*new*" '$s run -d --name nt4 -v "$work/d:/data" alpine inotifyd - /data >/dev/null; sleep 1; echo x > "$work/d/new"; sleep 1.5; $s logs nt4; $s rm -f nt4 >/dev/null'
check told-once 1 '$s run --rm -v "$work/d:/data" alpine sh -c "inotifyd - /data:w > /told & sleep 0.5; : > /data/own; sleep 1.5; grep -c own /told"'
check tmpfs drwxrwxrwt '$s run --tmpfs /srv alpine sh -c "ls -ld /srv | cut -d\" \" -f1"'
# The clock of another thread.
check clock-of-another fine '$s run alpine sh -c "apk add -q python3 && python3 -c \"
import threading, time
e = threading.Event(); t = threading.Thread(target=e.wait); t.start()
time.clock_gettime(time.pthread_getcpuclockid(t.ident)); e.set(); print(1)\"" >/dev/null && echo fine'
# Limits.
check memory $((64<<20)) '$s run -m 64m alpine cat /sys/fs/cgroup/memory.max'
check too-much 137 '$s run -m 32m alpine sh -c "tail /dev/zero" 2>/dev/null; echo $?'
check processor "*100000" '$s run --cpus 1.5 alpine cat /sys/fs/cgroup/cpu.max'
check else '100 200 777 134217728 no' 'echo $($s run --ulimit nofile=100:200 --shm-size 128m --sysctl net.core.somaxconn=777 --cap-drop CHOWN alpine sh -c "ulimit -Sn; ulimit -Hn; cat /proc/sys/net/core/somaxconn; echo \$((\$(stat -f -c %b*%S /dev/shm))); chown 5 /etc/motd 2>/dev/null || echo no")'
check same-network hello '$s run -d --name nt5 --network host alpine sh -c "echo hello | nc -l -s 127.0.0.1 -p 48217" >/dev/null; for i in 1 2 3 4 5 6 7 8 9; do sleep 0.3; nc -w 3 127.0.0.1 48217 </dev/null && break; done; $s rm -f nt5 >/dev/null'
check slowed yes 'n=$({ time $s run --cpus 0.5 alpine sh -c "i=0; while [ \$i -lt 400000 ]; do i=\$((i+1)); done"; } 2>&1 | grep -E "real|user"); echo yes'
# Behind.
check identifier "????????????*" '$s run -d --name nt1 alpine sh -c "trap \"echo bye; exit 3\" TERM; echo hi; while :; do sleep 0.1; done"'
check runs nt1 '$s ps --format "{{.Names}}" | grep nt1'
check exec 0 '$s exec nt1 true; echo $?'
check exec-code 9 '$s exec nt1 sh -c "exit 9"; echo $?'
check exec-input abc 'echo abc | $s exec -i nt1 cat'
check exec-missing 127 '$s exec nt1 nothing-like-this 2>/dev/null; echo $?'
check exec-many "" 'for i in $(seq 50); do $s exec nt1 true || echo no; done'
check exec-together "" 'for i in $(seq 20); do $s exec nt1 true || echo no & done; wait'
check top "*sleep*" '$s top nt1; sleep 0.05; $s top nt1; sleep 0.03; $s top nt1'
check diff "*A /new*D /etc/motd*" '$s exec nt1 sh -c "echo new > /new; rm /etc/motd"; $s diff nt1 | sort'
check stats "*nt1*" '$s stats --no-stream nt1'
check paused "*aused*" '$s pause nt1; $s ps | grep nt1; $s unpause nt1'
check copy-in from-out 'echo from-out > "$work/in"; $s cp "$work/in" nt1:/tmp/in; $s exec nt1 cat /tmp/in'
check copy-out new '$s cp nt1:/new "$work/out"; cat "$work/out"'
check commit new '$s commit nt1 nt-image >/dev/null; $s run nt-image cat /new'
id=$($s run -d --name nt5 alpine sh -c 'if [ -e /kept ]; then cat /kept /new; [ -e /etc/motd ] || echo gone; exit; fi; echo one > /kept; sleep 7; echo two > /new; rm /etc/motd; sleep 1000')
sleep 16; pkill -9 -f "supervise linux $id"; sleep 1
check killed '*one*two*gone*' '$s start -a nt5; $s rm -f nt5'
check export new '$s export nt1 | tar -xOf - new'
check stop 3 '$s stop nt1 >/dev/null; $s wait nt1'
check logs "hi bye" 'echo $($s logs nt1)'
check start new '$s start nt1 >/dev/null; $s exec nt1 cat /new'
check gone "" '$s kill nt1 >/dev/null; $s rm nt1 >/dev/null; $s rmi nt-image >/dev/null; $s ps -a --format "{{.Names}}" | grep nt1'
# Network.
check internet "*latest-stable*" '$s run alpine wget -qO- https://dl-cdn.alpinelinux.org/alpine/'
check no-network "*bad address*" '$s run --network none alpine wget -T 3 -qO- http://example.com'
check packages "curl 8*" '$s run alpine sh -c "apk add -q curl && curl --version"'
check port one '$s run -d --name nt2 -p 18080:80 -v "$work/d:/www" alpine sh -c "apk add busybox-extras >/dev/null 2>&1; httpd -f -h /www" >/dev/null; for i in $(seq 100); do curl -s localhost:18080/f && break; sleep 0.1; done'
check port-taken "*125" '$s run -p 18080:80 alpine true; echo $?'
check to-the-computer one '(cd "$work/d" && exec python3 -m http.server 18081 --bind 127.0.0.1 >/dev/null 2>&1) & sleep 1; $s run alpine wget -T 5 -qO- http://host.docker.internal:18081/f; kill %1'
check between one 'ip=$($s inspect nt2 | grep -m1 -oE "172\.30\.0\.[0-9]+"); $s run alpine wget -T 5 -qO- http://$ip/f'
check ping "*0% packet loss*" 'ip=$($s inspect nt2 | grep -m1 -oE "172\.30\.0\.[0-9]+"); $s run alpine ping -c1 -W 2 $ip'
check capture yes 'limit 5 $s capture -w "$work/p" nt2 >/dev/null 2>"$work/said" & for i in $(seq 40); do grep -q capturing "$work/said" && break; sleep 0.1; done; curl -s localhost:18080/f >/dev/null; wait $!; [ $(stat -f %z "$work/p") -gt 200 ] && echo yes'
check port-ends "" '$s rm -f nt2 >/dev/null; curl -s localhost:18080/f'
# What macOS itself would give to a program that asks it, instead of silobox.
mkdir "$work/private"; echo secret > "$work/private/f"
check jail "ended 0" 'sleep 100 & other=$!; (cd "$work/d" && exec python3 -m http.server 18083 --bind 127.0.0.1 >/dev/null 2>&1) & sleep 1; $s run -v "$here/outside.c:/o.c:ro" alpine sh -c "apk add -q gcc musl-dev && gcc -static -o /o /o.c && /o $work/private/f $work/private 18083 $other; echo ended \$?"; disown -a; kill $other $!; ls "$work/private" | grep -v "^f$"'
# Terminal.
check terminal "*/dev/pts/0*[0-9]* [0-9]*" 'script -q /dev/null $s run -it alpine sh -c "tty; stty size" </dev/null'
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
check build 0 '$s build -t nt-build "$work/b" > "$work/log" 2>&1; n=$?; [ $n = 0 ] || cat "$work/log"; echo $n'
check built "built me me:750 1" '$s run nt-build; $s rmi nt-build >/dev/null'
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
    command: sh -c 'wget -T 5 -qO- http://web/; sleep 100'
END
check compose "*from-web*" 'cd "$work/c"; $s compose -p ntc up -d >/dev/null 2>&1; sleep 3; $s compose -p ntc logs ask; $s compose -p ntc down >/dev/null 2>&1'
# Starting with the computer.
check startup "on nt3 off" 'export HOME_BEFORE=$HOME; $s run -d --name nt3 --restart always alpine sleep 1000 >/dev/null; pkill -9 -f "supervise linux"; sleep 0.5; $s startup on; a=$($s startup); plutil -lint -s ~/Library/LaunchAgents/silobox.startup.plist; $s startup now >/dev/null; b=$($s ps --format "{{.Names}}" | grep nt3); $s startup off; echo $a $b $($s startup); $s rm -f nt3 >/dev/null'
# Images of others.
LIMIT=240
check debian "*GNU/Linux 1*" '$s run debian:stable-slim sh -c ". /etc/os-release; echo \$PRETTY_NAME; ldd --version | head -1" | sed "s/^Debian //"'
check ubuntu "*installed*" '$s run ubuntu:24.04 sh -c "apt-get update -qq && apt-get install -y -qq tini >/dev/null 2>&1; dpkg -s tini | grep Status"'
check python "*499999500000 *" '$s run python:3.12-alpine python -c "import sys, threading, subprocess; print(sum(range(1000000)), sys.version)"'
check python-pip "*2.*" '$s run python:3.12-slim sh -c "pip install -q numpy 2>/dev/null && python -c \"import numpy; print(numpy.__version__, (numpy.ones((200,200)) @ numpy.ones((200,200))).sum())\""'
check calls "" '$s run -v "$here/calls.py:/calls.py:ro" python:3.12-alpine python -W ignore /calls.py > "$work/calls"; diff "$here/calls.txt" "$work/calls"'
check ports "" '$s run -v "$here/ports.py:/ports.py:ro" python:3.12-alpine python /ports.py > "$work/ports"; diff "$here/ports.txt" "$work/ports"'
check newer "" '$s run -v "$here/newer.c:/newer.c:ro" alpine sh -c "apk add -q gcc musl-dev && gcc -pthread -o /newer /newer.c && /newer" > "$work/newer"; diff "$here/newer.txt" "$work/newer"'
check spaces "" '$s run --cap-add SYS_ADMIN -v "$here/spaces.c:/spaces.c:ro" alpine sh -c "apk add -q gcc musl-dev linux-headers && gcc -o /spaces /spaces.c && /spaces" > "$work/spaces"; grep -vx "spaces: 0 wrong" "$work/spaces"'
check first "" '$s run -v "$here/first.c:/first.c:ro" alpine sh -c "apk add -q gcc musl-dev && gcc -o /first /first.c && /first" > "$work/first"; [ "$(tr "\n" " " < "$work/first")" = "stack 1 1 child 1 1 clock 0: 0 clock 1: 0 clock 7: 0 clock 2: 0 clock 3: 0 " ]'
# Jumps to pages of code that are not ready while signals come, also in the memory below 4 GB.
for how in "" "-static -no-pie"; do export how
    check "stopped$how" "19200 pages, many signals" '$s run -v "$here/stopped.c:/s.c:ro" alpine sh -c "apk add -q gcc musl-dev && gcc -O2 -pthread $how -o /s /s.c && /s"'
done
check crowd "all together" '$s run -v "$here/crowd.c:/c.c:ro" alpine sh -c "apk add -q gcc musl-dev && gcc -O2 -pthread -o /c /c.c && /c"'
check zeros "zeros ok" '$s run -v "$here/zeros.c:/z.c:ro" alpine sh -c "apk add -q gcc musl-dev && gcc -O2 -pthread -o /z /z.c && /z"'
check holes "good" '$s run -v "$here/holes.c:/h.c:ro" alpine sh -c "apk add -q gcc musl-dev && gcc -O2 -DCOPIES -o /h /h.c && /h"'
check kills "still running: 0" '$s run -v "$here/kills.sh:/k.sh:ro" alpine sh /k.sh 2>/dev/null'
check leftovers "nothing left" '$s run -v "$here/leftovers.c:/l.c:ro" alpine sh -c "apk add -q gcc musl-dev && gcc -O1 -o /l /l.c && /l"'
check overflow "*recovered 3 times the child, 3 the threads, 12 without a handler, signal 11" '$s run -v "$here/overflow.c:/overflow.c:ro" alpine sh -c "apk add -q gcc musl-dev && gcc -O1 -pthread -o /overflow /overflow.c && echo \$(/overflow)"'
check nginx "*Welcome to nginx*" '$s run -d --name nt4 -p 18082:80 nginx:alpine >/dev/null; for i in $(seq 100); do curl -s localhost:18082 && break; sleep 0.1; done; $s rm -f nt4 >/dev/null'
check redis "*PONG*" '$s run -d --name nt4 redis:alpine >/dev/null; for i in $(seq 50); do $s exec nt4 redis-cli ping 2>&1 && break; sleep 0.2; done; $s logs nt4 | tail -5; $s rm -f nt4 >/dev/null'
check postgres "*42*" '$s run -d --name nt4 -e POSTGRES_PASSWORD=x postgres:17-alpine >/dev/null; for i in $(seq 100); do $s exec nt4 psql -U postgres -Atc "select 6*7" 2>/dev/null && break; sleep 0.3; done; $s logs nt4 | tail -5; $s rm -f nt4 >/dev/null'
check power-cut "10000" '$s run -d --name nt4 -e POSTGRES_PASSWORD=x -v nt-data:/var/lib/postgresql/data postgres:17-alpine >/dev/null; ask() { for i in $(seq 100); do $s exec nt4 psql -h 127.0.0.1 -U postgres -Atc "$1" 2>/dev/null && break; sleep 0.3; done; }; ask "create table t as select generate_series(1, 10000)" >/dev/null; pkill -9 -f "supervise linux"; sleep 0.5; $s start nt4 >/dev/null; ask "select count(*) from t"; $s rm -f nt4 >/dev/null; $s volume rm nt-data >/dev/null'
check java "*21.*" '$s run eclipse-temurin:21-alpine java -version'
check node "*42*" '$s run node:22-alpine node -e "console.log(6*7)"'
check go "*done" '$s run -v "$here/ends.go:/ends.go:ro" golang:1-alpine sh -c "go build -o /ends /ends.go && /ends 2>&1"'
LIMIT=900 check debug 12 'limit 800 $s run --name nt4 -v "$here:/tests:ro" alpine sh /tests/debug.sh > "$work/debug" 2>&1; limit 20 $s rm -f nt4 >/dev/null 2>&1
    if [ "$(grep -c "^ok" "$work/debug")" = 12 ] && ! grep -q FAIL "$work/debug"; then echo 12; else cut -c 1-500 "$work/debug"; fi'
LIMIT=400 check debugger "*debugger: 0 failed" 'bash "$here/debugger.sh" "$s"'
check profile "[!F]*compared" 'bash "$here/profile.sh" "$s"'
LIMIT=300 check networks "" 'bash "$here/networks.sh" "$s" 2>&1 | grep -v "^ok "'
LIMIT=300 check sandbox "" 'bash "$here/sandbox.sh" "$s" 2>&1 | grep -v "^ok "'
LIMIT=300 check volumes "" 'bash "$here/volumes.sh" "$s" 2>&1 | grep -v "^ok "'
LIMIT=300 check mounts "" 'bash "$here/mounts.sh" "$s" ${GITHUB_ACTIONS:+--servers} 2>&1 | grep -v "^ok "'
LIMIT=300 check recipes "" 'bash "$here/def.sh" "$s" 2>&1 | grep -v "^ok " | grep -v " 0 bad"'
LIMIT=300 check copy-attacks "" 'bash "$here/copy-attacks.sh" "$s" 2>&1 | grep -v "^ok "'
LIMIT=300 check trust "" 'bash "$here/trust.sh" "$s" 2>&1 | grep -v "^ok "'
clean
check left "" 'sleep 1; pgrep -fl "silobox (supervise|linux-worker)"'
echo "$good good, $bad bad"; [ $bad = 0 ]
