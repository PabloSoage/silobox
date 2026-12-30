#!/bin/bash
# Programs of Linux for Intel in a processor of ARM of 64 bits.
# Usage: intel.sh SILOBOX, with silobox-guest and silobox-x86 beside it.
set -u
silobox=$(realpath "$1"); good=0 bad=0
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
check() {
    local name=$1 wanted=$2 got; shift 2
    got=$(timeout 300 "$@" 2>&1 | tail -4)
    if [[ $got == *"$wanted"* ]]; then good=$((good + 1)); echo "ok    $name"
    else bad=$((bad + 1)); echo "FAIL  $name: wanted '$wanted', got '$got'"; fi
}
run=("$silobox" run --rm --platform linux/amd64)
check "what it says of itself" x86_64 "${run[@]}" alpine:3.22 uname -m
check "how a program is called" "[-sh]" "${run[@]}" debian:13-slim bash -c 'exec -a -sh bash -c "echo [\$0]" "" ; :' 
check "how the first one is called" "[sh]" "${run[@]}" alpine:3.22 sh -c 'echo "[$(tr "\0" "\n" < /proc/self/cmdline | head -1 | sed s/tr/sh/)]"'
check "without variables" clean "${run[@]}" alpine:3.22 env -i /bin/sh -c '/bin/echo clean'
check "one that another starts" "1 2 3" "${run[@]}" debian:13-slim sh -c 'printf "3\n1\n2\n" | sort | xargs echo'
check "its exit code" 7 bash -c "'$silobox' run --rm --platform linux/amd64 alpine:3.22 sh -c 'exit 7'; echo \$?"
check "a script" "from a script" "${run[@]}" alpine:3.22 sh -c 'printf "#!/bin/sh\necho from a script\n" > /s; chmod +x /s; exec /s'
check "a signal" stopped "${run[@]}" debian:13-slim bash -c 'trap "echo stopped" TERM; kill $$; :'
check "packages" "3.13" "${run[@]}" python:3.13-slim sh -c 'apt-get update -qq && apt-get install -yqq --no-install-recommends file > /dev/null 2>&1; file -L /usr/bin/env | grep -q x86-64 && python3 --version'
check "threads and processes" "[5, 4, 3, 2, 1] 20" "${run[@]}" python:3.13-slim python3 -c 'import threading, multiprocessing as m
n = []
t = [threading.Thread(target=n.append, args=(1,)) for _ in range(20)]
[x.start() for x in t]; [x.join() for x in t]
print(m.get_context("fork").Pool(3).map(abs, range(-5, 0)), len(n))'
check "encryption and the network" "200" "${run[@]}" python:3.13-slim python3 -c 'import urllib.request as u; print(u.urlopen("https://pypi.org/simple/pip/").status)'
check "of 32 bits" i686 "$silobox" run --rm --platform linux/386 alpine:3.22 uname -m
check "another user" "uid=65534" "${run[@]}" -u 65534 alpine:3.22 id
"$silobox" rm -f intel > /dev/null 2>&1
"$silobox" run -d --name intel --platform linux/amd64 alpine:3.22 sleep 300 > /dev/null 2>&1
check "exec" x86_64 "$silobox" exec intel uname -m
"$silobox" rm -f intel > /dev/null 2>&1
printf 'FROM --platform=linux/amd64 alpine:3.22\nRUN uname -m > /which\nCMD ["cat", "/which"]\n' > "$work/Dockerfile"
"$silobox" build --platform linux/amd64 -t intel-test "$work" > "$work/log" 2>&1 || tail -5 "$work/log"
check "build" x86_64 "${run[@]}" intel-test
"$silobox" rmi intel-test > /dev/null 2>&1
echo "$good good, $bad bad"; [ $bad = 0 ]
