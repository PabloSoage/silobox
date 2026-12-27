#!/bin/bash
# Programs for ARM of 32 bits, in a computer with a processor of ARM of 64.
# Usage: arm.sh SILOBOX, with silobox-guest and silobox-arm beside it. SILOBOX_TRANSLATE=1 for them to
# go through silobox-arm where the processor could run them itself; SILOBOX_PLAIN=1 without namespaces.
# MORE has more words for all, such as "--network host".
set -u
s=$1; ok=0; bad=0; run="$s run --rm ${MORE:-} --platform linux/arm/v7"
is() { # NAME WANTED COMMAND...
    local name=$1 wanted=$2 out; shift 2
    out=$(timeout 300 "$@" 2>&1 < /dev/null)
    if [[ "$out" == $wanted ]]; then echo "ok   $name"; ok=$((ok + 1))
    else echo "BAD  $name: $out"; bad=$((bad + 1)); fi
}
musl="$run alpine"
glibc="$run debian:stable-slim"
# What it says while it brings them is not of the programs.
$musl true; $glibc true
is "a program" "armv7" $musl cat /etc/apk/arch
is "the processor" "armv[78]l" $musl uname -m
is "a word has 32 bits" "32" $musl getconf LONG_BIT
is "one that starts others" "1" $musl sh -c 'echo one | cat | grep -c one'
is "a script" "yes" $musl sh -c 'printf "#!/bin/sh\necho yes\n" > /x; chmod +x /x; /x'
is "how it ends" "*7" bash -c "$musl sh -c 'exit 7'; echo \$?"
is "not there" "*127" bash -c "$musl nothing; echo \$?"
is "its own name" "/bin/busybox" $musl readlink /proc/self/exe
is "its own arguments" "cat /proc/self/cmdline " $musl sh -c 'cat /proc/self/cmdline | tr "\0" " "'
is "a signal" "got it" $musl sh -c 'trap "echo got it; exit" TERM; kill $$; sleep 1'
is "floats" "0.3333333" $musl awk 'BEGIN { printf "%.7f\n", 1 / 3 }'
is "another C library" "armhf" $glibc dpkg --print-architecture
is "perl" "3.1622776601684" $glibc perl -e 'printf "%.13f\n", sqrt 10'
is "another user" "1000" $run -u 1000 alpine id -u
is "packages" "*OK*" $musl sh -c 'apk add --no-progress python3 | tail -1'
$s rm -f narrow > /dev/null 2>&1
$s run -d ${MORE:-} --name narrow --platform linux/arm/v7 alpine sleep 600 > /dev/null
is "to go in" "armv[78]l" $s exec narrow uname -m
$s rm -f narrow > /dev/null
folder=$(mktemp -d)
printf 'FROM alpine\nRUN --network=none uname -m > /which\nCMD cat /which\n' > "$folder/Dockerfile"
is "a build" "*0" bash -c "$s build -q --platform linux/arm/v7 -t narrow $folder; echo \$?"
is "what was built" "armv[78]l" $s run --rm ${MORE:-} narrow
$s rmi narrow > /dev/null 2>&1; rm -r "$folder"
echo "$ok ok, $bad failed"
[ "$bad" = 0 ]
