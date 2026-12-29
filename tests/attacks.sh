#!/bin/bash
# What has let programs out of containers elsewhere, tried here: attacks.sh SILOBOX
# On Linux with namespaces. Each one says which fault of others it is like.
s=$1; good=0; bad=0
folder=$(mktemp -d); trap 'rm -rf "$folder"; $s volume rm attacks >/dev/null 2>&1; $s rmi attacks >/dev/null 2>&1' EXIT
check() { # name, what has to be there, what there is
    case $3 in
        *$2*) good=$((good+1)); echo "ok   $1" ;;
        *) bad=$((bad+1)); echo "FAIL $1: wanted $2, got $3" ;;
    esac
}
run() { timeout 60 $s run --rm "$@" 2>&1; }
cat > "$folder/Dockerfile" <<'E'
FROM alpine
RUN mkdir /v /own && ln -s /dev /to-dev && ln -s /proc /to-proc && ln -s /proc/sys /to-sys && ln -s /own /to-own \
 && ln -s /proc/sys/kernel/core_pattern /v/null && ln -s /proc/sys/kernel/core_pattern /v/console \
 && for i in zero full random urandom tty; do touch /v/$i; done \
 && ln -s ../../../../../../../../etc /up && rm -rf /srv && ln -s /proc/self/fd /srv
E
(cd "$folder" && $s build -q -t attacks . >/dev/null) || exit 1
run -v attacks:/w attacks cp -a /v/. /w/
# A link of the image takes a volume over what closes the rest (CVE-2025-31133, CVE-2025-52881).
for to in to-dev to-proc to-sys; do
    check "a volume over $to" 'nothing can be over' "$(run -v attacks:/$to attacks true)"
done
check 'one over /proc' 'nothing can be over' "$(run -v attacks:/proc attacks true)"
check 'memory over a link' 'nothing can be over' "$(run --tmpfs /to-dev attacks true)"
check 'other links go on working' fine "$(run -v attacks:/to-own attacks sh -c 'ls -d /own/null >/dev/null && echo fine')"
# `/dev` of somebody else, where the null device is a link (CVE-2025-31133).
# Where programs do not reach the kernel it is only a link.
[ "${ISOLATION:-}" = kernel ] || check 'a false null' 'what it says' "$(run -v attacks:/dev attacks true)"
if command -v script >/dev/null; then
    # The same with the terminal (CVE-2025-52565).
    seen=$(script -qec "timeout 60 $s run --rm -t -v attacks:/dev attacks grep -c core_pattern /proc/mounts" /dev/null 2>&1)
    case $seen in 0*|*silobox:*) check 'a false console' '' '' ;; *) check 'a false console' none "$seen" ;; esac
fi
# A directory to start in that is one that silobox has open (CVE-2024-21626).
out=
for i in $(seq 3 24); do out+=$(run -w "/proc/self/fd/$i" attacks sh -c 'ls ../../../../etc/hostname && echo OUT'); done
case $out in *OUT*) check 'the directory of silobox' none "$out" ;; *) check 'the directory of silobox' '' '' ;; esac
out=$(for i in $(seq 3 24); do run -w "/srv/$i" attacks sh -c 'ls ../../../../etc/hostname && echo OUT'; done)
case $out in *OUT*) check 'the same through a link' none "$out" ;; *) check 'the same through a link' '' '' ;; esac
# The program of silobox, seen from inside (CVE-2019-5736).
cat > "$folder/look" <<'E'
i=0; while [ $i -lt 400 ]; do i=$((i+1)); for p in /proc/[0-9]*; do
    case $(readlink $p/exe) in *silobox*) (: >> $p/exe) 2>/dev/null && echo WRITTEN ;; esac
done; done; echo looked
E
$s run -d --name attacks -v "$folder:/f:ro" attacks sh -c 'sh /f/look > /tmp/out; sleep 100' >/dev/null
for i in $(seq 40); do $s exec attacks true; done
for i in $(seq 100); do seen=$($s exec attacks cat /tmp/out); [ -n "$seen" ] && break; sleep 0.2; done
$s rm -f attacks >/dev/null 2>&1
check 'the program of silobox' looked "$(echo "$seen" | sort -u | tr '\n' ' ' | sed 's/.*WRITTEN.*/it can be written/')"
# What is of the computer in /proc and /sys, and what changes it.
check 'the settings of the kernel' closed "$(run attacks sh -c 'for f in /proc/sys/kernel/core_pattern /proc/sysrq-trigger /proc/kcore /sys/fs/cgroup/cgroup.procs /sys/kernel/uevent_helper; do (: >> $f) 2>/dev/null && test "$(wc -c < /proc/kcore)" != 0 && echo "$f"; done; echo closed')"
# Parts of the kernel that have had many faults, and that no container needs: new users, and with
# them the rules of packets (CVE-2024-1086, CVE-2026-23111), and its ciphers (CVE-2026-31431).
check 'new users' ermitted "$(run attacks unshare -U true)"
check 'ciphers of the kernel' 'refused' "$(run python:3.13-alpine python3 -c '
import socket
try: socket.socket(38, 5, 0); print("open")
except OSError as e: print(e.errno, "refused")')"
# The same for programs of 32 bits of Intel, that ask for sockets in another way. WSL already uses what
# this needs in all its processes, and Linux only has one.
if [ "$(uname -m)" = x86_64 ] && [ "${ISOLATION:-}" != kernel ] && ! grep -qi microsoft /proc/version; then
    here=$(cd "$(dirname "$0")" && pwd)
    for user in 0 1000; do
        [ $user = 0 ] && raw=raw || raw='not raw'
        seen=$(run -u $user --platform linux/386 -v "$here/sockets.pl:/s.pl:ro" debian:stable-slim perl /s.pl | grep -vE 'unpacking|downloading')
        [ "$seen" = "$(printf "talks hello\npair\nnetlink\n$raw\nmany")" ] && seen=fine
        check "sockets of 32 bits, user $user" fine "$seen"
    done
    $s run -d --name attacks --platform linux/386 debian:stable-slim sleep 100 >/dev/null
    check 'the same in exec' fine "$($s exec attacks perl -MSocket -e 'socket(S, PF_INET, SOCK_STREAM, 0) and print "fine"')"
    $s rm -f attacks >/dev/null 2>&1
fi
echo "$good good, $bad bad"
[ "$bad" = 0 ]