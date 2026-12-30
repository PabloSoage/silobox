# What containers do in Android, from inside an application. `$s` is silobox.
good=0; bad=0; work=$PWD/w; rm -rf $work; mkdir -p $work
check() { case "$3" in $2) good=$((good+1));; *) bad=$((bad+1)); echo "FAIL $1: wanted [$2], got [$3]";; esac; }
check code 7 "$($s run --rm alpine sh -c 'exit 7'; echo $?)"
check signal 137 "$($s run --rm alpine sh -c 'sh -c "kill -9 \$\$"; exit $?'; echo $?)"
check missing "*not found*127" "$($s run --rm alpine nothing-like-this 2>&1; echo $?)"
check forbidden "*cannot be run*126" "$($s run --rm alpine /etc/passwd 2>&1; echo $?)"
check input "HELLO" "$(echo hello | $s run --rm -i alpine tr a-z A-Z)"
check big "104857600" "$($s run --rm alpine head -c 104857600 /dev/zero | wc -c)"
check user "1000:1000" "$($s run --rm -u 1000:1000 alpine sh -c 'echo $(id -u):$(id -g)')"
check directory "/some/where" "$($s run --rm -w /some/where alpine pwd)"
check reads-image "*denied*" "$($s run --rm -u 1000 alpine sh -c 'cat /etc/shadow' 2>&1)"
mkdir $work/d; echo one > $work/d/f
check folder "one" "$($s run --rm -v $work/d:/d alpine cat /d/f)"
check only-read "*ead-only*" "$($s run --rm -v $work/d:/d:ro alpine sh -c 'echo x > /d/h' 2>&1)"
$s run --rm -v pt-volume:/etc/apk alpine true
check fills "*repositories*" "$($s run --rm -v pt-volume:/x alpine ls /x)"
$s run -d --name pt1 alpine sh -c 'echo up; echo kept > /kept; exec sleep 100' >/dev/null; sleep 0.3
check exec "kept" "$($s exec pt1 cat /kept)"
check top "*sleep 100*" "$($s top pt1)"
check changes "*A /kept*" "$($s diff pt1)"
echo in > $work/in; $s cp $work/in pt1:/tmp/in; check copied "in" "$($s exec pt1 cat /tmp/in)"
$s stop -t 1 pt1 >/dev/null; $s start pt1 >/dev/null; sleep 0.3; check again "kept" "$($s exec pt1 cat /kept)"
$s exec pt1 rm -r /etc/apk; $s exec pt1 chown 7:8 /kept; $s exec pt1 chmod 4640 /kept
$s commit pt1 pt-image >/dev/null
check kept "7 8 4640 no" "$($s run --rm pt-image sh -c 'echo $(stat -c "%u %g %a" /kept) $([ -e /etc/apk ] && echo yes || echo no)')"
$s rm -f pt1 >/dev/null
mkdir $work/b; echo 'FROM alpine
RUN apk add --no-cache gcc musl-dev python3 && adduser -D me
COPY --chown=me a.c /
RUN gcc -O2 /a.c -o /usr/bin/a && chmod 4755 /usr/bin/a && rm /a.c
USER me
CMD ["a"]' > $work/b/Dockerfile
echo '#include <stdio.h>
#include <unistd.h>
int main(){printf("built %d %d",getuid(),geteuid());puts("");}' > $work/b/a.c
time $s build --no-cache -t pt-build $work/b >$work/log 2>&1 || tail -15 $work/log
check built "built 1000 0" "$($s run --rm pt-build)"
# Only the one of alpine, that is all of its image: the others are already together. Where a file can
# have two names, all of them stay, as they take nothing more.
layers=1; echo > $work/one; ln $work/one $work/two 2>/dev/null && layers=5
check layers $layers "$(ls ${XDG_DATA_HOME:-$HOME/.local/share}/silobox/layers | grep -c 'pack$')"
check python "4950 3" "$($s run --rm pt-build python3 -c 'import subprocess,threading;print(sum(range(100)),len(subprocess.run(["echo","ok"],capture_output=True).stdout))')"
# Names, and a proxy, that programs do not know about.
check rule "10.9.8.7*" "$($s run --rm --dns-rule '*.example=10.9.8.7' alpine getent hosts a.example)"
printf '%s\n' 'import socket
l = socket.create_server(("127.0.0.1", 18999))
while True:
    c = l.accept()[0]; asked = c.recv(4096)
    print(asked.split()[1].decode(), flush=True)
    c.sendall(b"HTTP/1.1 200 OK\r\n\r\n"); c.recv(4096)
    c.sendall(b"HTTP/1.0 200 OK\r\n\r\nby the proxy\n"); c.close()' > $work/p.py
$s run -d --name pt-proxy -p 127.0.0.1:18999:18999 -v $work/p.py:/p.py pt-build python3 /p.py >/dev/null; sleep 2
check proxy "by the proxy" "$($s run --rm --proxy http://127.0.0.1:18999 alpine wget -T 9 -qO- http://only.the.proxy.knows/ 2>&1)"
check proxied "only.the.proxy.knows:80" "$($s logs pt-proxy 2>&1)"
$s rm -f pt-proxy >/dev/null
check debian "Debian*" "$($s run --rm debian:stable-slim sh -c '. /etc/os-release; echo $NAME' 2>/dev/null)"
$s run --rm debian:stable-slim sh -c 'apt-get update && apt-get install -y --no-install-recommends file && file /bin/sh' >$work/log 2>&1; r=$?
check apt 0 $r; [ $r = 0 ] || tail -12 $work/log
check names "2 2" "$($s run --rm alpine sh -c 'echo a > /tmp/a; ln /tmp/a /tmp/b; stat -c %h /tmp/a /tmp/b' | xargs)"
check group "some:x:101:" "$($s run --rm debian:testing-slim sh -c 'groupadd -g 101 some && tail -1 /etc/group' 2>&1 | tail -n 1)"
check internet "*latest-stable*" "$($s run --rm alpine wget -qO- https://dl-cdn.alpinelinux.org/alpine/ 2>&1)"
serve='while true; do echo -e "HTTP/1.0 200 OK\n\nother" | nc -l -p 80; done'
$s run -d --name pt2 -p 127.0.0.1:18080:80 alpine sh -c "$serve" >/dev/null; sleep 1
check port "other" "$($s run --rm --network host alpine wget -T 5 -qO- http://127.0.0.1:18080/)"
$s run -d --name pt3 alpine sh -c "$serve" >/dev/null; sleep 1
check own "other" "$($s exec pt3 wget -T 5 -qO- http://localhost/)"
$s rm -f pt2 pt3 >/dev/null
# Programs of Windows.
mkdir $work/e; printf 'type %%1\r\ncd\r\nexit 5\r\n' > $work/e/a.bat; echo of-windows > $work/e/f.txt
check windows "*of-windows*files*5" "$(cd $work/e; $s app a.bat f.txt 2>&1 </dev/null; echo $?)"
# One of Android, in a screen that nobody looks at.
if [ -f hello.apk ]; then
    ($s app hello.apk; echo "ended with $?") >$work/apk 2>&1 </dev/null &
    i=0; while [ $i -lt 400 ] && ! grep -aqE 'hello .*: started|^ended with' $work/apk; do sleep 1; i=$((i+1)); done
    check apk "*: started*" "$(tr '\0' ' ' < $work/apk | grep -a hello)"; [ $bad = 0 ] || tail -20 $work/apk
    for c in $($s ps -q); do $s rm -f $c >/dev/null; done; wait
fi
# Closed by what sees each call before Linux does.
check sandbox "kept" "$($s run --rm --sandbox -v pt-volume:/v alpine sh -c "echo kept > /v/a; echo x 2>/dev/null > /etc/passwd && echo written; cat /v/a" 2>&1 | grep -v "nothing limits")"
if [ -f escape.c ]; then
    $s run --rm -v $PWD/escape.c:/e.c:ro -v pt-volume:/v pt-build gcc -O1 -static -DMARK_VALUE=0x5e1f0b0c5110b0c5 -o /v/escape /e.c >$work/log 2>&1 || cat $work/log
    check ways-out "done" "$($s run --rm --sandbox -v pt-volume:/v:ro alpine /v/escape 2>&1 | grep -v "nothing limits")"
fi
# What some versions of Android do not have for applications: it is not there, and that is all.
check close-range "*ok" "$(timeout 20 $s run --rm pt-build python3 -c 'import ctypes;ctypes.CDLL(None).syscall(436,50,60,4);ctypes.CDLL(None).syscall(436,50,60,0);print("ok")' 2>&1)"
# Programs for ARM of 32 bits, that many telephones cannot run any more.
if [ "$(uname -m)" = aarch64 ]; then
    check narrow "armv[78]l 32 6765" "$($s run --rm --platform linux/arm/v7 alpine sh -c 'a=0; b=1; for i in $(seq 20); do c=$((a+b)); a=$b; b=$c; done; echo $(uname -m) $(getconf LONG_BIT) $a' 2>/dev/null)"
fi
# What Android does not let applications see.
check hidden "cpu *Linux version*" "$($s run --rm alpine sh -c 'cat /proc/stat /proc/loadavg /proc/version' 2>&1)"
check tools "*load average*" "$($s run --rm alpine uptime 2>&1)"
$s rmi -f pt-image pt-build >/dev/null 2>&1; $s volume rm pt-volume >/dev/null
i=0; time while [ $i -lt 20 ]; do $s run --rm alpine true; i=$((i+1)); done
echo "$good good, $bad bad"
[ $bad = 0 ]
