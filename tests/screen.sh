#!/bin/bash
# Checks the screen that a container has with `run --screen`, that nobody has to look at, and the ways to
# see it: as a picture, in the terminal, in a browser and from another computer.
# With SSH=ssh://USER@COMPUTER[:PORT] it is also looked at from there, where `silobox` has to be this one.
# Usage: screen.sh SILOBOX
silobox=$(realpath "$1")
from=$PWD here=$(mktemp -d); cd "$here" || exit 1
name=screen-test-$$
good=0 bad=0
check() { if [ "$2" = 0 ]; then good=$((good + 1)); else bad=$((bad + 1)); echo "BAD: $1"; fi; }
clean() { [ -n "$web" ] && kill "$web" 2>/dev/null; "$silobox" rm -f "$name" "$name-2" >/dev/null 2>&1; rm -rf "$here"; }
trap clean EXIT

cat > Dockerfile <<'END'
FROM alpine
RUN apk add -q xterm font-dejavu xsetroot mesa-utils mesa-dri-gallium mesa-gl
END
"$silobox" build -q -t screen-test . >/dev/null; check "an image" $?
# What there is in a picture: its size, and how many points are of a color.
cat > look.py <<'END'
import re, struct, sys, zlib
data = open(sys.argv[1], "rb").read()
assert data[:8] == b"\x89PNG\r\n\x1a\n"
at, body = 8, b""
while at < len(data):
    size, kind = struct.unpack(">I4s", data[at:at + 8])
    part = data[at + 8:at + 8 + size]
    assert zlib.crc32(kind + part) == struct.unpack(">I", data[at + 8 + size:at + 12 + size])[0]
    if kind == b"IHDR": width, height = struct.unpack(">II", part[:8])
    if kind == b"IDAT": body += part
    at += 12 + size
rows, row = zlib.decompress(body), width * 3 + 1
points = b"".join(rows[i * row + 1:(i + 1) * row] for i in range(height))
color = bytes.fromhex(sys.argv[2])
if len(sys.argv) > 4: # How much there is of what is much more red than the rest, in the lower half.
    points = points[len(points) // 2 // 3 * 3:]
    count = sum(points[i] > 2 * max(points[i + 1], points[i + 2], 20) for i in range(0, len(points), 3))
    print(count); sys.exit(count < len(points) // 3 * float(sys.argv[3]))
count = sum(points[i:i + 3] == color for i in range(0, len(points), 3))
print(width, height, count)
sys.exit(count < width * height * float(sys.argv[3]))
END
shows() { # COLOR PART [TARGET [red]]
    for _ in $(seq 40); do
        "$silobox" screen --shot shot.png "${3:-$name}" 2> said && python3 look.py shot.png "$1" "$2" $4 > size && return 0
        sleep 0.5
    done
    cat said size
    # So that it can be known why, where it cannot be looked at.
    cp shot.png "$from/bad-$bad.png"; "$silobox" logs "${3:-$name}" 2>&1 | tail -20; "$silobox" top "${3:-$name}"; "$silobox" ps -a | head -5
    "$silobox" exec "${3:-$name}" sh -c 'cat /proc/loadavg; for p in /proc/[0-9]*; do echo "$p $(cat $p/comm) $(cat $p/wchan 2>/dev/null)"; done' 2>&1 | head -40
    return 1
}

echo "--- one that nobody looks at"
"$silobox" run -d --name "$name" --screen -u nobody -e HOME=/tmp screen-test \
    sh -c 'exec xterm -maximized -bg "#123456" -fg white -e sh -c "read a; xsetroot -solid \"#\$a\"; exec sleep 1000"' > id
check "it starts" $?
own=screen-of-$(cut -c1-12 id)
shows 123456 0.8; check "a picture, of a user that is not root" $?

"$silobox" exec "$name" sh -c "glxinfo -B" > gl 2>&1; grep -q "OpenGL renderer string: llvmpipe" gl; check "OpenGL without a card" $?

echo "--- one that draws with EGL"
printf 'FROM debian:testing-slim\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends mesa-utils-extra libgl1-mesa-dri >/dev/null 2>&1; command -v es2gears_x11\n' > Gears
"$silobox" build -q -t screen-gears -f Gears . > /dev/null; check "its image" $?
"$silobox" run -d --name "$name-2" --screen screen-gears es2gears_x11 > /dev/null
# Its window begins with 300 of height, and has all the screen at once. Its red wheel comes down to the end.
shows 000000 0.1 "$name-2" red; check "its window is drawn whole" $?
"$silobox" rm -f "$name-2" > /dev/null

echo "--- in the terminal"
cat > terminal.py <<'END'
import fcntl, os, pty, select, signal, struct, sys, termios, time
signal.alarm(60)
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.execv(sys.argv[1], sys.argv[1:])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
def take(until, limit=20):
    out, end = b"", time.time() + limit
    while time.time() < end and until not in out:
        if select.select([fd], [], [], 0.1)[0]:
            try: out += os.read(fd, 1 << 20)
            except OSError: break
    return out
# The color of the window, above and below.
assert b"\x1b[38;2;18;52;86;48;2;18;52;86m" in take(b"\x1b[38;2;18;52;86;48;2;18;52;86m")
os.write(fd, b"\x1d")
assert b"\x1b[?1049l" in take(b"\x1b[?1049l")
assert os.waitpid(pid, 0)[1] == 0
END
python3 terminal.py "$silobox" screen --term --draw blocks "$name"; check "in letters" $?

echo "--- in a browser"
"$silobox" screen --web "$name" > address & web=$!
for _ in $(seq 100); do [ -s address ] && break; sleep 0.1; done
address=$(tr -d '\r\n' < address); site=${address%%\?*}
size() { [ -f "$1" ] && wc -c < "$1" || echo 0; }
ask() { curl -s --noproxy '*' -m 20 -o answer -w '%{http_code}' "$@"; }
[ "$(ask "$site")" = 403 ]; check "nobody gets in without the key" $?
[ "$(ask -c jar "$address")" = 303 ]; check "the key is good" $?
[ "$(ask "$address")" = 403 ]; check "but only once" $?
[ "$(ask -b jar "$site")" = 200 ] && grep -q page.js answer; check "the page" $?
[ "$(ask -b jar -H 'Host: other.example' "$site")" = 403 ]; check "not by another name" $?
[ "$(ask -b jar -H 'Origin: http://other.example' -d '[]' "${site}say")" = 403 ]; check "not from another page" $?
# Points come while the page is there, and what is typed gets to the program.
curl -sN --noproxy '*' -m 30 -b jar -o stream "${site}see" & see=$!
for _ in $(seq 100); do [ "$(size stream)" -gt 100 ] && break; sleep 0.1; done
keys='["drawn"],["mouse",200,200,1],["mouse",200,200,0]'
for key in f e d c b a Enter; do keys+=",[\"key\",\"$key\",true],[\"key\",\"$key\",false]"; done
[ "$(ask -b jar -d "[$keys]" "${site}say")" = 204 ]; check "keys and the mouse" $?
"$silobox" exec "$name" sh -c 'for i in $(seq 50); do pgrep -f "sleep 1000" && exit; sleep 0.1; done; exit 1' > /dev/null
check "they get to the program" $?
kill $see; [ "$(size stream)" -gt 100000 ]; check "the points" $?
kill "$web"; wait "$web" 2>/dev/null; web=

echo "--- from another computer"
if [ -n "$SSH" ]; then
    shows 123456 0.8 "$SSH/$name"; check "through ssh" $?
fi
! "$silobox" screen --shot shot.png "ssh://host/a;b" 2> said && grep -q "it has to be" said; check "no strange names" $?

echo "--- it lives as long as the container"
"$silobox" ps | grep -q "$own"; check "it is there" $?
"$silobox" stop -t 1 "$name" > /dev/null
for _ in $(seq 50); do "$silobox" ps -a | grep -q "$own" || break; sleep 0.1; done
! "$silobox" ps -a | grep "$own"; check "it is not left behind" $?
! "$silobox" screen --shot shot.png "$name" 2> said && grep -q "is not running" said; check "it says so" $?
"$silobox" start "$name" > /dev/null; shows 123456 0.8; check "a new one when it starts again" $?
"$silobox" run -d --name "$name-2" screen-test sleep 100 > /dev/null
! "$silobox" screen --shot shot.png "$name-2" 2> said && grep -q "run --screen" said; check "one without it" $?
! "$silobox" run --rm --screen --network none screen-test true 2> said && grep -q "needs a network" said
check "not without a network" $?

echo "$good good, $bad bad"
[ $bad = 0 ]
