#!/bin/sh
# Checks what `silobox run --audit` tells, and that programs see nothing different.
# Usage: audit.sh SILOBOX [OPTIONS OF RUN...]
silobox=$1; shift
here=$(mktemp -d)
trap 'rm -rf "$here"' EXIT
good=0 bad=0
check() { # NAME RESULT
    if [ "$2" = 0 ]; then good=$((good + 1)); else bad=$((bad + 1)); echo "BAD: $1"; fi
}
tells() { # NAME PATTERN
    grep -qE -- "$2" "$here/report"
    check "$1" $?
}
silent() { # NAME PATTERN
    # Not in the arguments of the programs.
    ! sed '1d;/^PROGRAMS/,/^$/d' "$here/report" | grep -qE -- "$2"
    check "$1" $?
}
audit() { # OPTIONS AND COMMAND
    rm -rf "$here/out" "$here/out.code"
    "$silobox" run --rm --audit "$here/out" "$@" > "$here/said" 2>&1
    code=$?
    "$silobox" audit --all "$here/out" > "$here/report"
    check "a report of $*" $?
    return $code
}

mkdir "$here/data"
for name in a b c d; do
    i=0
    while [ $i -lt 300 ]; do echo "line $i of $name, that anybody can read"; i=$((i + 1)); done > "$here/data/$name.txt"
done

# What a program that asks for money does, and the marks that it leaves.
audit "$@" -v "$here/data:/data" alpine sh -c '
    cat /.dockerenv
    head -c 9000 /dev/urandom > /data/a.txt
    for n in b c d; do head -c 9000 /dev/urandom > /data/$n.locked; rm /data/$n.txt; done
    cat /data/none; mv /data/b.locked /data/b.new
    exit 7'
[ $? = 7 ]; check "the code of the program" $?
tells "a file that is encrypted" '^!! .*a\.txt: what was there could be read'
tells "files that are changed for others" '^!! .*3 files that could be read are deleted'
tells "a file that is deleted" '^! .*c\.txt: deletes'
tells "another name" 'b\.locked: is now called .*b\.new'
tells "that it looks where it is" '^! .*looks whether it is in a container'
tells "its programs" '/bin/(rm|busybox): rm /data/c\.txt'
tells "how it ended" 'ended with code 7'
silent "nothing else that does harm" '^!! .*(b|c|d)\.txt: what was'

# Which function did it: that of the C library, and the one of the program that called it.
tells "who asked" 'delete /data/c\.txt \[/bin/(busybox|rm)\]'
tells "its function" '(unlink|\?|\[0x[0-9a-f]+\]) \(/lib/ld-musl-.*:0x[0-9a-f]+\)'
tells "its instructions" '^ +> [0-9a-f]+  (call|bl) '

# Code that is only in memory is kept.
audit "$@" python:3-alpine python3 -c '
import ctypes, mmap, platform
code = b"\xb8\x05\0\0\0\xc3" if platform.machine() == "x86_64" else b"\xa0\0\x80\x52\xc0\x03\x5f\xd6"
page = mmap.mmap(-1, 1 << 16, prot=3)
page.write(code)
at = ctypes.addressof(ctypes.c_char.from_buffer(page))
assert ctypes.CDLL(None).mprotect(ctypes.c_void_p(at), 1 << 16, 5) == 0
assert ctypes.CFUNCTYPE(ctypes.c_int)(at)() == 5'
check "code that is made" $?
tells "code that is in no file" 'which is in no file: it is in [0-9]+-[0-9a-f]+-1\.bin'
[ "$(head -c 1 "$here"/out.code/*-1.bin | od -An -tx1 | tr -d ' \n')" != 00 ]; check "its bytes" $?

# What does no harm is not told as if it did.
audit "$@" -v "$here/data:/data:ro" alpine sh -c 'cat /data/a.txt > /dev/null; echo x > /data/z; echo y > /tmp/y'
tells "nothing that stands out" 'Nothing that stands out'
silent "what stays inside" '/tmp/y$|tmp/y:'

# The network.
audit "$@" alpine sh -c 'wget -q -T 5 -O /dev/null http://example.com/some; nc -w 1 192.0.2.1 9 < /dev/null; ping -c 1 -W 1 127.0.0.1'
tells "a name" 'example\.com: asks for its address'
tells "what it asks to the web" 'asks GET /some of example\.com \(not encrypted\)'
tells "somebody who is not there" '192\.0\.2\.1:9: gets no answer'
silent "what stays inside" '127\.0\.0\.1'
[ "$(head -c 4 "$here/out.pcapng" | od -An -tx1 | tr -d ' \n')" = 0a0d0d0a ]; check "a file for Wireshark" $?
grep -q 'GET /some' "$here/out.pcapng"; check "its bytes" $?

# With what is not to be trusted.
audit "$@" --sandbox alpine sh -c 'nc -w 1 1.1.1.1 80 < /dev/null; mount -t tmpfs x /mnt; true'
tells "a way out that it does not have" '^! .*connect 1\.1\.1\.1:80: it has no way there'
tells "what it was not let" '^! .*mount: not permitted'

# The program cannot see that somebody looks.
look='env | grep -v HOSTNAME | sort; ls /proc/self /dev /sys /run /; cat /proc/mounts /proc/self/maps /proc/self/limits /proc/self/cgroup /proc/uptime;
      for f in /proc/[0-9]*; do cat $f/cmdline | tr "\0" " "; ls -l $f/fd; done; ls -a /tmp; grep -v -i "ctxt\|vm\|rss" /proc/self/status'
# Addresses, times, sizes and numbers of pipes are other ones each time.
same() { sed -E 's/[0-9a-f]{5,}/N/g; s/[0-9]+/N/g; s/ +/ /g' | sort | uniq; }
# In Linux it is always this mode.
base=; [ "$(uname)" = Linux ] && base='--isolation kernel'
# shellcheck disable=SC2086
"$silobox" run --rm $base "$@" alpine sh -c "$look" 2>&1 | same > "$here/before"
"$silobox" run --rm "$@" --audit "$here/out" alpine sh -c "$look" 2>&1 | same > "$here/after"
[ "$(wc -l < "$here/before")" -gt 50 ]; check "there is something to compare" $?
diff "$here/before" "$here/after"; check "the program sees the same" $?

# It could write over what is told of it.
! "$silobox" run --rm "$@" --audit "$here/data/out" -v "$here/data:/data" alpine true 2> /dev/null
check "a file that the container can change" $?
# Nobody can make a report that does something.
"$silobox" audit --html "$here/page" "$here/out"; check "a page" $?
! grep -qi '<script' "$here/page"; check "that runs nothing" $?

echo "$good good, $bad bad"
[ $bad = 0 ]
