#!/bin/bash
# What `silobox profile` tells of a program that is known. In Linux and macOS, from the other tests.
# Usage: profile.sh SILOBOX
s=$1; bad=0
here=$(cd "$(dirname "$0")" && pwd)
work=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$work"' EXIT
check() { # name, wanted, got
    if [[ "$3" == $2 ]]; then echo "ok   profile: $1"; else bad=1; echo "FAIL profile: $1: wanted [$2], got [$3]"; fi
}
# Whether each function has about the part of the time that its name says.
parts() {
    awk '$5 == "sixty" { a = $1 } $5 == "thirty" { b = $1 } $5 == "ten" { c = $1 }
        END { print (a > 50 && a < 70 && b > 20 && b < 40 && c > 4 && c < 17) ? "right" : "sixty " a " thirty " b " ten " c }'
}
mkdir "$work/d"; cp "$here/profile.c" "$work/d/p.c"
$s run --rm -v "$work/d:/d" alpine sh -c 'apk add -q gcc musl-dev && gcc -O2 -pthread -o /d/p /d/p.c && gcc -O2 -pthread -s -o /d/q /d/p.c'
$s run --rm -v "$work/d:/d" --profile "$work/a.json" alpine /d/p 3 >/dev/null
check functions right "$($s profile --read "$work/a.json" | parts)"
check callers "*[0-9][0-9].? % *middle*" "$($s profile --read "$work/a.json" | grep " middle ")"
if [ "$(uname)" = Linux ]; then
    SILOBOX_PROFILE=ptrace $s run --rm -v "$work/d:/d" --profile "$work/b.json" alpine /d/p 3 >/dev/null
    check stopped right "$($s profile --read "$work/b.json" | parts)"
    # Everything goes on as without it: signals, children that end, and the code of the end.
    check goes-on "woke 0 7" "$(echo $(SILOBOX_PROFILE=ptrace $s run --rm --profile "$work/c.json" alpine sh -c 'for i in $(seq 100); do (exit 3); done; sleep 0.2 & kill -STOP $!; kill -CONT $!; wait $!; echo woke $?; exit 7'; echo $?))"
fi
$s run -d --name nt-profile -v "$work/d:/d" alpine /d/p 60 x >/dev/null
check running "*sixty*" "$($s profile -t 1 -n 1 -o "$work/a.svg" nt-profile 2>/dev/null)"
check graph "*</svg>" "$(tail -c 7 "$work/a.svg")"
check one-ends "nt-profile" "$($s rm -f nt-profile)"
# One without names still tells its functions apart.
$s run --rm -v "$work/d:/d" --profile "$work/q.json" alpine /d/q 1 >/dev/null
check without-names "*[[]0x*" "$($s profile --read "$work/q.json" -n 3)"
check compared "*sixty*" "$($s profile --compare "$work/a.json" "$work/q.json")"
exit $bad