#!/bin/bash
# Containers without namespaces, as in Android: what they do, and what they cannot.
# Usage: plain.sh SILOBOX, with silobox-guest beside it.
# Nothing here uses much of anything: there may be nothing to limit it.
export SILOBOX_PLAIN=1
s=$(realpath "$1"); bad=0; good=0
here=$(realpath "$(dirname "$0")")
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
check() { # name, wanted, got
    if [[ "$3" == $2 ]]; then good=$((good+1)); else bad=$((bad+1)); echo "FAIL $1: wanted [$2], got [$3]"; fi
}
clean() { $s rm -f pt1 pt2 pt3 >/dev/null 2>&1; $s rmi pt-image pt-build >/dev/null 2>&1; }
clean
$s pull alpine >/dev/null 2>&1
check code 7 "$($s run --rm alpine sh -c 'exit 7'; echo $?)"
check signal 137 "$($s run --rm alpine sh -c 'sh -c "kill -9 \$\$"; exit $?'; echo $?)"
check missing "*not found*127" "$($s run --rm alpine nothing-like-this 2>&1; echo $?)"
check forbidden "*cannot be run*126" "$($s run --rm alpine /etc/passwd 2>&1; echo $?)"
check input "HELLO" "$(echo hello | $s run --rm -i alpine tr a-z A-Z)"
check streams "e" "$($s run --rm alpine sh -c 'echo o; echo e >&2' 2>&1 >/dev/null)"
check big "104857600" "$($s run --rm alpine head -c 104857600 /dev/zero | wc -c)"
check user "1000:1000" "$($s run --rm -u 1000:1000 alpine sh -c 'echo $(id -u):$(id -g)')"
check only-its-own "no no no 640" "$($s run --rm -u 1000 alpine sh -c 'cd /tmp; echo > a; for w in "chown 5 a" "chown 1000 /etc/motd" "chmod 777 /etc/motd" "chmod 640 a"; do $w 2>/dev/null || echo no; done; stat -c %a a' | xargs)"
check its-own-outside "750 700" "$($s run --rm -u 1000 -v pt-its:/v python:3.13-alpine python3 -c 'import os;f=os.open("/v/a",os.O_CREAT|os.O_WRONLY);os.fchmod(f,0o750);print(oct(os.stat("/v/a").st_mode)[-3:],end=" ");os.chmod("/v/a",0o700);print(oct(os.stat("/v/a").st_mode)[-3:])' 2>&1 | tail -n 1)"; $s volume rm pt-its >/dev/null
check directory "/some/where" "$($s run --rm -w /some/where alpine pwd)"
check variable "b c" "$($s run --rm -e 'A=b c' alpine sh -c 'echo $A')"
check changes-with-no-mask "640 new 755" "$($s run --rm alpine sh -c 'umask 0777; echo new > /etc/shadow; chmod 755 /var/empty; umask 022; stat -c %a /etc/shadow; cat /etc/shadow; stat -c %a /var/empty' 2>&1 | xargs)"
check host "nt.host" "$($s run --rm --hostname nt.host alpine hostname)"
check mount "*denied*" "$($s run --rm alpine mount -t tmpfs x /mnt 2>&1)"
check reads-image "*denied*" "$($s run --rm -u 1000 alpine sh -c 'cat /etc/shadow' 2>&1)"
check terminal "*/dev/pts/*" "$(script -qec "$s run --rm -it alpine tty" /dev/null)"
check image-is-kept "no" "$($s run --rm alpine rm /etc/motd; $s run --rm alpine sh -c '[ -e /etc/motd ] || echo gone; echo no')"
# One shell asks again and again, so that it knows the folder, and others change it meanwhile.
check changes "1 0 new 0 file 0 again 0 through 1 " "$($s run --rm alpine sh -c '
    f=/etc/apk/keys k=$(ls /etc/apk/keys | head -1)
    is() { [ -e "$f/$1" ] && r=1 || r=0; printf "%s " $r; }
    for i in 1 2 3 4 5 6; do [ -e $f/$k ]; read x < $f/$k; done; is $k
    rm $f/$k; is $k
    echo new > $f/$k; read x < $f/$k; printf "%s " $x
    rm -r $f; is $k
    echo file > $f; read x < $f; printf "%s " $x; is $k
    rm $f; mkdir $f; echo again > $f/a; read x < $f/a; printf "%s " $x; is $k
    rm -r /etc/apk; mkdir -p /other/keys; echo through > /other/keys/$k; ln -s /other /etc/apk; read x < $f/$k; printf "%s " $x; is $k')"
# Who only reads its image can have namespaces even where Linux is old.
if unshare -Ur true 2>/dev/null; then
    mkdir -p "$work/v"; echo in > "$work/v/f"
    closed() { $s run --rm --read-only "$@" 2>&1; }
    check closed "1 nt.host" "$(closed --hostname nt.host alpine sh -c 'echo $$ $(hostname)')"
    check closed-files "0" "$(closed alpine sh -c 'for f in /a /etc/a /usr/a /etc/apk/a /etc/passwd /proc/sys/kernel/domainname /sys/fs/cgroup/a; do (echo x > $f) 2>/dev/null && echo "wrote $f"; done; echo 0')"
    check closed-mounts "" "$(closed alpine sh -c 'grep -E " /(sys|proc/sys|etc|usr|lib|bin)[ /]" /proc/mounts | grep -v -E "[ ,]ro[, ]| /etc/(hosts|hostname|resolv.conf) "')"
    check closed-volumes "in out ro tmp" "$(echo $(closed -v "$work/v:/new/deep" -v "$work/v:/usr/share/none/ro:ro" --tmpfs /tmp alpine sh -c 'cat /new/deep/f; echo out > /new/deep/g; cat /usr/share/none/ro/g; (echo x > /usr/share/none/ro/h) 2>/dev/null || echo ro; echo tmp > /tmp/a; cat /tmp/a'))"
    check closed-alone "1" "$(closed --network none alpine sh -c 'ping -c1 -W1 127.0.0.1 >/dev/null && ls /sys/class/net | wc -l' | tail -1)"
    $s run -d --name pt3 --read-only alpine sleep 60 >/dev/null
    check closed-exec "sleep closed" "$($s exec pt3 sh -c 'cat /proc/1/comm; (touch /q) 2>/dev/null || echo closed' | xargs)"
    $s rm -f pt3 >/dev/null
fi
check owner "1000:1000" "$($s run --rm -u 1000:1000 alpine sh -c 'touch /tmp/a; mkdir /tmp/b; stat -c %u:%g /tmp/a')"
check forbids "*denied*" "$($s run --rm -u 1000 alpine touch /etc/new 2>&1)"
check groups "10 12" "$($s run --rm -u 1000:10 --group-add 12 alpine id -G)"
# Folders and volumes.
mkdir "$work/d"; echo one > "$work/d/f"
check folder "one" "$($s run --rm -v "$work/d:/d" alpine cat /d/f)"
$s run --rm -v "$work/d:/d" alpine sh -c 'echo two > /d/g'
check writes "two $(id -un)" "$(cat "$work/d/g") $(stat -c %U "$work/d/g")"
check only-read "*ead-only*" "$($s run --rm -v "$work/d:/d:ro" alpine sh -c 'echo x > /d/h' 2>&1)"
check a-file "one" "$($s run --rm -v "$work/d/f:/etc/f" alpine cat /etc/f)"
$s run --rm -v pt-volume:/etc/apk alpine true
check fills "*repositories*" "$($s run --rm -v pt-volume:/x alpine ls /x)"
$s volume rm pt-volume >/dev/null
check tmpfs "0" "$($s run --rm --tmpfs /x alpine sh -c 'touch /x/a; rm /x/a; ls /x | wc -l')"
check ulimit "100 200" "$($s run --rm --ulimit nofile=100:200 alpine sh -c 'echo $(ulimit -Sn) $(ulimit -Hn)')"
# Its life.
$s run -d --name pt1 alpine sh -c 'echo up; echo kept > /kept; exec sleep 100' >/dev/null
check running "pt1" "$($s ps --filter name=pt1 --format '{{.Names}}')"
check exec "kept" "$($s exec pt1 cat /kept)"
check exec-user "405" "$($s exec -u guest pt1 id -u)"
check top "*sleep 100*" "$($s top pt1)"
check logs "up" "$($s logs pt1)"
echo in > "$work/in"; $s cp "$work/in" pt1:/tmp/in
check copied "in" "$($s exec pt1 cat /tmp/in)"
$s cp pt1:/kept "$work/out"; check taken "kept" "$(cat "$work/out")"
check changes "*A /kept*" "$($s diff pt1)"
$s stop -t 1 pt1 >/dev/null; $s start pt1 >/dev/null
check again "kept" "$($s exec pt1 cat /kept)"
$s exec pt1 rm -r /etc/apk; $s exec pt1 chown 7:8 /kept; $s exec pt1 chmod 4640 /kept
$s commit pt1 pt-image >/dev/null
check kept "7 8 4640 no" "$($s run --rm pt-image sh -c 'echo $(stat -c "%u %g %a" /kept) $([ -e /etc/apk ] && echo yes || echo no)')"
$s kill pt1 >/dev/null 2>&1; $s rm -f pt1 >/dev/null
check nothing-left "" "$(pgrep -f '^sleep 100$')"
$s run --rm --name pt1 alpine sh -c 'setsid sleep 101 & sleep 0.2'
check nothing-lost "" "$(pgrep -f '^sleep 101$')"
# Building.
mkdir "$work/b"; printf 'FROM alpine\nRUN apk add --no-cache gcc musl-dev && adduser -D me\nCOPY --chown=me a.c /\nRUN gcc -O2 /a.c -o /usr/bin/a && chmod 4755 /usr/bin/a && rm /a.c\nUSER me\nCMD ["a"]\n' > "$work/b/Dockerfile"
cat > "$work/b/a.c" <<'END'
#include <stdio.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main() {
    struct sockaddr_un to = {AF_UNIX, "/tmp/socket"};
    char got[8] = "";
    int a = socket(AF_UNIX, SOCK_DGRAM, 0), b = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (bind(a, (void *)&to, sizeof to) || sendto(b, "sent", 4, 0, (void *)&to, sizeof to) != 4 || recv(a, got, 7, 0) != 4)
        perror("socket");
    printf("built %d %d %s\n", getuid(), geteuid(), got);
}
END
$s build -t pt-build "$work/b" >"$work/log" 2>&1 || tail -5 "$work/log"
check built "built 1000 0 sent" "$($s run --rm pt-build)"
check built-without "*No such file*" "$($s run --rm pt-build ls /a.c 2>&1)"
# Who sends a message, and to where, as with namespaces.
if gcc -O2 -static "$here/senders.c" -o "$work/d/senders" 2>/dev/null; then
    check senders "$(cat "$here/senders.txt")" "$($s run --rm -v "$work/d:/d" alpine /d/senders 2>&1)"
fi
# Linux seen from inside. Those that are not said are not the same as with namespaces.
if gcc -O2 -static -pthread "$here/stopped.c" -o "$work/d/stopped" 2>/dev/null; then
    check stopped "*many signals*" "$(timeout 60 $s run --rm -v "$work/d:/d" alpine /d/stopped 2>&1)"
fi
cp "$here/ends.go" "$here/newer.c" "$work/d/"
check go "*done*" "$(timeout 300 $s run --rm -v "$work/d:/d" -w /d golang:1.25-alpine sh -c 'go build -o /tmp/e ends.go && /tmp/e' 2>&1 | tail -3)"
check glibc "Debian*" "$($s run --rm debian:stable-slim sh -c '. /etc/os-release; echo $NAME' 2>/dev/null)"
# With `umask` everything can be taken away, also from who makes it.
check umask "0 0 100 40 640 640" "$($s run --rm debian:stable-slim sh -c 'cd /tmp; umask 777; >a; mkdir b; umask 200; mkdir -m 100 c; umask 0; mkdir -m 40 d; groupadd -g 101 some && echo $(stat -c %a a b c d /etc/gshadow /etc/gshadow-)' 2>&1)"
check apt "0" "$($s run --rm debian:stable-slim sh -c 'apt-get update && apt-get install -y --no-install-recommends file && file /bin/sh' >"$work/log" 2>&1; echo $?)"
[[ -s "$work/log" ]] && grep -E "^(E|W|dpkg)" "$work/log" | head -5
# Programs of Windows.
mkdir "$work/e"; printf 'type %%1\r\ncd\r\nexit 5\r\n' > "$work/e/a.bat"; echo of-windows > "$work/e/f.txt"
check windows "*of-windows*files*5" "$(cd "$work/e"; $s app a.bat f.txt 2>&1 </dev/null; echo $?)"
# The network.
check internet "*latest-stable*" "$($s run --rm alpine wget -qO- https://dl-cdn.alpinelinux.org/alpine/ 2>&1)"
check no-network "*bad address*" "$($s run --rm --network none alpine wget -T 3 -qO- http://dl-cdn.alpinelinux.org/ 2>&1)"
$s run -d --name pt1 -p 127.0.0.1:18080:80 alpine sh -c 'while true; do echo -e "HTTP/1.0 200 OK\n\none" | nc -l -p 80; done' >/dev/null
sleep 1; check port "one" "$(curl -s --max-time 5 http://127.0.0.1:18080/)"
# Only where all the addresses that start with 127 are of the computer. In WSL they may not be.
if python3 - <<'END'
import socket
s = socket.create_server(("127.30.0.5", 0)); socket.create_connection(s.getsockname(), 2)
END
then
    serve='while true; do echo -e "HTTP/1.0 200 OK\n\nother" | nc -l -p 80; done'
    $s run -d --name pt2 alpine sh -c "$serve" >/dev/null; sleep 1
    check own "other" "$($s exec pt2 wget -T 5 -qO- http://localhost/)"
    $s network create pt-net >/dev/null 2>&1
    $s run -d --name pt3 --network pt-net alpine sh -c "$serve" >/dev/null; sleep 1
    check by-name "other" "$($s run --rm --network pt-net alpine wget -T 5 -qO- http://pt3/)"
    $s rm -f pt2 pt3 >/dev/null; $s network rm pt-net >/dev/null 2>&1
fi
bash "$here/profile.sh" "$s" || bad=$((bad+1))
bash "$here/sandbox.sh" "$s" || bad=$((bad+1))
clean
echo "$good good, $bad bad"
[ $bad -eq 0 ]
