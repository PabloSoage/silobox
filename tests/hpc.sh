#!/bin/bash
# What matters where many people share many computers, with silobox and with others: hpc.sh PROGRAM...
# Each program is called as `docker` is.
image=${IMAGE:-python:3.13-slim}
work=$(mktemp -d "${WORK:-$HOME}/hpc.XXXXXX"); trap 'rm -rf "$work"' EXIT
cat > "$work/t.py" <<'P'
import subprocess, sys, time
# times, how many at once, command: the median, and the whole range.
times, once = int(sys.argv[1]), int(sys.argv[2])
all = []
for _ in range(times):
    start = time.monotonic()
    them = [subprocess.Popen(sys.argv[3:], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) for _ in range(once)]
    for one in them:
        said = one.communicate()[1]
        if one.returncode: sys.exit(print("failed:", said[-300:]))
    all.append((time.monotonic() - start) * 1000)
all.sort()
print("%.0f ms (%.0f to %.0f)" % (all[len(all) // 2], all[0], all[-1]))
P
# Every module of Python that can be read: thousands of small files.
cat > "$work/imports.py" <<'P'
import os, sys, time
start = time.monotonic()
total = files = 0
for base, _, names in os.walk(os.path.dirname(os.__file__)):
    for name in names:
        with open(os.path.join(base, name), "rb") as f: total += len(f.read())
        files += 1
print("%.0f" % ((time.monotonic() - start) * 1000), files, total)
P
cat > "$work/count.py" <<'P'
import time
start = time.monotonic()
primes = [n for n in range(2, 60000) if all(n % d for d in range(2, int(n ** 0.5) + 1))]
print("%.0f" % ((time.monotonic() - start) * 1000))
P
middle() { sort -n | awk '{a[NR] = $1} END {if (NR) print a[int(NR / 2) + 1] " ms (" a[1] " to " a[NR] ")"; else print "failed"}'; }
for p in "$@"; do
    d=$(basename "${p%% *}" .sh)
    say() { printf '%s: %-30s %s\n' "$d" "$1" "$2"; }
    start=$(date +%s.%N); $p pull "$image" >/dev/null 2>&1; say 'to get the image' "$(echo "$(date +%s.%N) $start" | awk '{printf "%.1f s", $1 - $2}')"
    $p run --rm "$image" true 2>&1 | tail -3
    say 'start and end' "$(python3 "$work/t.py" 20 1 $p run --rm "$image" true)"
    say 'python, start and end' "$(python3 "$work/t.py" 20 1 $p run --rm "$image" python3 -c pass)"
    say 'python with many modules' "$(python3 "$work/t.py" 10 1 $p run --rm "$image" python3 -c 'import asyncio, email, http.client, json, multiprocessing, sqlite3, ssl, unittest, xml.dom.minidom')"
    for many in 8 32; do say "$many at once" "$(python3 "$work/t.py" 5 $many $p run --rm "$image" python3 -c pass)"; done
    say 'files of Python, all read' "$(for _ in 1 2 3 4 5; do $p run --rm -v "$work:/w" "$image" python3 /w/imports.py; done 2>/dev/null | middle)"
    say 'calculating' "$(for _ in 1 2 3 4 5; do $p run --rm -v "$work:/w" "$image" python3 /w/count.py; done 2>/dev/null | middle)"
    # From the disk and not from memory, if that can be asked for.
    if sudo -n true 2>/dev/null; then
        say 'python, nothing in memory' "$(for _ in 1 2 3 4 5; do sync; echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null; python3 "$work/t.py" 1 1 $p run --rm "$image" python3 -c 'import asyncio, email, json, ssl' | awk '{print $1}'; done | middle)"
    fi
done
