# Runs real Linux images, which it downloads. It needs no administrator, and leaves nothing but
# the images: tests\linux.ps1 [path of silobox.exe]
param([string]$Silobox = "$PSScriptRoot\..\target\release\silobox.exe")
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$program = (Resolve-Path $Silobox).Path
$folder = Join-Path ([IO.Path]::GetTempPath()) "silobox-test-$PID"
New-Item -ItemType Directory $folder | Out-Null
$failed = 0
function Test($name, $expected, $answer) {
    $good = "$answer" -match $expected
    if (!$good) { $script:failed++ }
    "$($good ? 'ok   ' : 'FAIL ') $name$($good ? '' : ": $answer")"
}
function Wait-For($expected, $ask) {
    foreach ($i in 1..100) {
        $answer = "$(& $ask)"
        if ($answer -match $expected) { break }
        Start-Sleep -Milliseconds 100
    }
    $answer
}
function sb { & $program @args 2>&1 }

try {
    foreach ($image in 'alpine', 'nginx:alpine', 'golang:1-alpine', 'postgres:17-alpine') {
        sb pull $image | Out-Null
        Test "pull $image" '^0$' $LASTEXITCODE
    }
    # The first one says that it unpacks the image.
    sb run --rm alpine true | Out-Null
    Test 'run' '^Linux 0$' (sb run --rm alpine sh -c 'echo $(uname) $(id -u)')
    sb run --rm alpine sh -c 'exit 7' | Out-Null
    Test 'exit code' '^7$' $LASTEXITCODE
    Test 'owners in an image' '^0 42$' (sb run --rm alpine stat -c '%u %g' /etc/shadow)
    Test 'input' '^3$' ('a', 'b', 'c' | & $program run --rm -i alpine wc -l)
    Test 'memory' '^67108864$' (sb run --rm -m 64m alpine cat /sys/fs/cgroup/memory.max)
    Test 'no network' 'unreachable' (sb run --rm --network none alpine wget -T 2 http://1.1.1.1)
    Test 'interfaces' 'eth0.*172\.30\.0\.' (sb run --rm alpine ip addr)
    Test 'ping' ' 0% packet loss' (sb run --rm alpine sh -c 'ping -c 1 -W 2 $(hostname)')
    Test 'host name' '^me 172\.30\.0\.\d+\s+me$' (sb run --rm --hostname me alpine sh -c 'echo $(hostname) $(grep me /etc/hosts | tail -n 1)')
    # Files of one that does not run.
    sb create --name test-made alpine cat /in/a /etc/b | Out-Null
    New-Item -ItemType Directory "$folder\in" | Out-Null
    'one' | Set-Content -NoNewline "$folder\in\a"
    sb cp "$folder\in" test-made:/ | Out-Null
    sb cp "$folder\in\a" test-made:/etc/b | Out-Null
    sb start test-made | Out-Null
    sb wait test-made | Out-Null
    Test 'cp before starting' '^oneone$' (sb logs test-made)
    sb cp test-made:/etc/b "$folder\back" | Out-Null
    sb cp test-made:/in/. "$folder\back-in" | Out-Null
    Test 'cp after ending' '^one one$' "$(Get-Content "$folder\back") $(Get-Content "$folder\back-in\a")"
    sb rm test-made | Out-Null
    # What Docker calls the same.
    $run = '-dit', '--name', 'test-many', '-l', 'kind=test', '-p', '127.0.0.1:0:80', '--tmpfs', '/srv', '--network', 'test-net'
    sb run @run alpine sh | Out-Null
    Test 'a shell alone goes on' '^running true kind=test$' (sb inspect -f '{{.State.Status}} {{.Config.Tty}} kind={{.Config.Labels.kind}}' test-many)
    Test 'ps by label' '^test-many 127\.0\.0\.1:\d+:80/tcp$' (sb ps --filter label=kind=test --format '{{.Names}} {{.Ports}}')
    Test 'top' 'PID.* 1 +0 +0 .*sh' (sb top test-many)
    sb run -d --name test-late --network test-net alpine sleep 100 | Out-Null
    Test 'a new name is known at once' '^1$' (sb exec test-many grep -c test-late /etc/hosts)
    sb rm -f test-late | Out-Null
    Test 'a network with a name' ' 0% packet loss' (sb run --rm --network test-net alpine ping -c 1 -W 2 test-many)
    sb exec test-many sh -c 'echo a > /new; rm /etc/motd; echo x >> /etc/issue; ln /new /same; ln -s /new /link' | Out-Null
    $changes = '^C /etc C /etc/issue D /etc/motd A /link A /new A /same$'
    Test 'diff' $changes ((sb diff test-many) -join ' ')
    Test 'commit' 'test-image:latest$' (sb commit -m 'by hand' test-many test-image)
    Test 'what commit makes' '^a a gone 1777$' (sb run --rm test-image sh -c 'echo $(cat /same /link) $(test -e /etc/motd || echo gone) $(stat -c %a /tmp)')
    Test 'history' 'by hand' (sb history test-image)
    sb export -o "$folder\all.tar" test-many | Out-Null
    Test 'export' '^3$' (tar -tf "$folder\all.tar" | Select-String '^(new|same|link)$').Count
    sb stop -t 0 test-many | Out-Null
    Test 'diff of one that has ended' 'A /new' (sb diff test-many)
    sb start test-many | Out-Null
    Test 'tmpfs' '^drwxrwxrwt ' (sb exec test-many ls -ld /srv)
    sb rm -f test-many | Out-Null
    sb rmi test-image | Out-Null
    $sockets = 'apk add -q iproute2; nc -l -p 99 & sleep 0.3; ss -tlnH; grep -c "eth0: *[1-9]" /proc/net/dev'
    Test 'sockets and counts' '^LISTEN.*:99 .* 1$' ((sb run --rm alpine sh -c $sockets) -join ' ')
    # The address comes from the name: without one, now and then it would be the one it asks for.
    Test 'nobody there' '100% packet loss' (sb run --rm --name test-ping alpine ping -c 1 -W 2 172.30.0.254)
    Test 'packages' 'curl \d' (sb run --rm alpine sh -c 'apk add -q curl && curl --version')

    if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {
        $cards = @(nvidia-smi -L).Count
        Test 'graphics cards' "^$cards$" (sb run --rm --gpus all debian sh -c 'nvidia-smi -L | grep -c UUID')
        Test 'one graphics card' '^1$' (sb run --rm --gpus device=0 debian sh -c 'nvidia-smi -L | grep -c UUID')
        # What it says while it downloads is not of the test.
        sb pull python:3.12-slim | Out-Null
        Test 'shared memory of a card' '^shared: 0 wrong$' `
            (sb run --rm --gpus all -v "${PSScriptRoot}:/tests:ro" python:3.12-slim python /tests/cards.py)
    }

    sb run -d --name test-web -p 127.0.0.1:18080:80 nginx:alpine | Out-Null
    $get = { curl.exe -s -m 2 http://127.0.0.1:18080/ }
    Test 'published port' 'Welcome to nginx' (Wait-For 'Welcome' $get)
    $ask = 'wget -T 5 -qO- http://host.docker.internal:18080/ || echo closed'
    Test 'to the computer' 'Welcome to nginx' (sb run --rm alpine sh -c $ask)
    Test 'not to the computer' '\bclosed\b' (sb run --rm --no-host alpine sh -c $ask)
    Test 'exec' 'nginx' (sb exec test-web cat /etc/hostname /proc/1/cmdline)
    Test 'logs' 'start worker process' (sb logs test-web)
    $capture = Start-Process $silobox 'capture', '-w', "`"$folder\web.pcap`"", 'test-web' -PassThru -NoNewWindow `
        -RedirectStandardError "$folder\capture"
    Wait-For 'capturing' { Get-Content "$folder\capture" } | Out-Null
    & $get | Out-Null
    sb rm -f test-web | Out-Null
    Test 'capture ends with the container' '^True$' $capture.WaitForExit(10000)
    Test 'capture' 'GET / HTTP/1.1[\s\S]*Welcome to nginx' ([IO.File]::ReadAllText("$folder\web.pcap"))
    Test 'tcpdump' 'Flags \[S\][\s\S]*Flags \[R\.\]' (sb run --rm alpine sh -c `
            'apk add -q tcpdump; tcpdump -nn -c 2 -i lo tcp port 7777 2>&1 & sleep 1; nc -z 127.0.0.1 7777; wait')

    New-Item -ItemType Directory "$folder\shared" | Out-Null
    sb run --rm -v "$folder\shared:/data" alpine sh -c 'echo kept > /data/file' | Out-Null
    Test 'folder' '^kept$' (Get-Content "$folder\shared\file")

    New-Item -ItemType Directory "$folder\other", "$folder\shared\sub" | Out-Null
    Set-Content "$folder\other\secret", "$folder\shared\sub\near" 'x'
    New-Item -ItemType Junction "$folder\shared\out" -Target "$folder\other" | Out-Null
    New-Item -ItemType Junction "$folder\shared\in" -Target "$folder\shared\sub" | Out-Null
    Test 'links of Windows do not lead out' '^near ls: /data/out/: No such file' (sb run --rm -v "$folder\shared:/data" alpine sh -c `
            '(ls /data/in; ls /data/out/) 2>&1')
    sb run -d --name test-watch -v "$folder\shared:/data" alpine inotifyd - /data | Out-Null
    Start-Sleep 1
    Set-Content "$folder\shared\new" 'x'
    Test 'changes from Windows are told' 'n\s+/data\s+new' (Wait-For 'new' { sb logs test-watch })
    sb rm -f test-watch | Out-Null
    # Its cache asks for memory below 2 GB, and for huge pages.
    Test 'PHP with its cache' '\bkept$' (sb run php:8.3-cli sh -c 'docker-php-ext-enable opcache; echo "<?php echo opcache_is_script_cached(__FILE__) ? \"kept\" : 0;" > /a.php; php -d opcache.enable_cli=1 -d opcache.file_update_protection=0 /a.php')

    New-Item -ItemType Directory "$folder\project" | Out-Null
    'hidden' | Set-Content "$folder\project\key.txt"
    @"
services:
  one:
    image: alpine
    command: sh -c 'cat /run/secrets/key /etc/conf; ls /code/more; ls /etc/apk | head -1; trap "echo asked; exit" INT; while :; do sleep 0.1; done'
    secrets: [key]
    configs: [{source: conf, target: /etc/conf}]
    volumes: [".:/code", "./made:/code/more", /etc/apk]
    stop_signal: SIGINT
secrets:
  key: {file: key.txt}
configs:
  conf: {file: ./key.txt}
"@ | Set-Content "$folder\project\compose.yaml"
    $compose = "$folder\project\compose.yaml"
    sb compose -f $compose up -d 2>$null
    $volumes = @(sb volume ls).Count
    Wait-For 'arch' { sb compose -f $compose logs 2>$null } | Out-Null
    sb compose -f $compose stop 2>$null
    Test 'secrets, configs, and a signal' 'hidden[\s\S]*hidden[\s\S]*arch[\s\S]*asked' ((sb compose -f $compose logs 2>$null) -join "`n")
    sb compose -f $compose down -v 2>$null
    # The files of one in memory go with the last container that has it.
    sb volume create -o type=tmpfs test-memory | Out-Null
    Test 'a volume in memory' '^a$' (sb run --rm -v test-memory:/v alpine sh -c 'echo a > /v/a; cat /v/a')
    Test 'and its files' '^0$' (sb run --rm -v test-memory:/v alpine sh -c 'ls /v | wc -l')
    sb volume rm test-memory | Out-Null
    if ($env:GITHUB_ACTIONS) {
        # Shared by another computer, that here is this one, for a user that only has that.
        $shared = Join-Path $folder far
        New-Item -ItemType Directory $shared | Out-Null
        $secret = 'Tq7' + [guid]::NewGuid().ToString('N').Substring(0, 10)
        net user test-share $secret /add | Out-Null
        icacls $shared /grant 'test-share:(OI)(CI)F' | Out-Null
        New-SmbShare -Name test-share -Path $shared -FullAccess test-share | Out-Null
        sb volume create -o type=cifs -o "o=username=test-share,password=$secret" -o device=//localhost/test-share test-far | Out-Null
        Test 'a volume of another computer' '^b$' (sb run --rm -v test-far:/v alpine sh -c 'echo b > /v/b; cat /v/b')
        Test 'its files' '^b$' (Get-Content "$shared\b" -ErrorAction Ignore)
        Test 'its password' '^False$' ("$(sb volume inspect test-far)".Contains($secret))
        sb volume rm test-far | Out-Null
        Test 'its files after' '^b$' (Get-Content "$shared\b" -ErrorAction Ignore)
        Remove-SmbShare test-share -Force; net user test-share /delete | Out-Null
    }
    Test 'volumes with no name' '^1$' ($volumes - @(sb volume ls).Count)

    # Files that get their names while they are being written.
    $names = 'mkdir -p /v/a; for i in $(seq 3000); do echo $i > /v/a/.t$i; mv /v/a/.t$i /v/a/f$i; done; mv /v/a /v/b'
    Test 'names changed in a hurry' '^$' ((sb run --rm -v test-names:/v alpine sh -c $names) -join "`n")
    Test 'nothing is lost' '^4501500 3000$' (sb run --rm -v test-names:/v alpine sh -c 'cat /v/b/f* | awk "{s+=\$1} END {print s, NR}"')
    # A volume in another folder gets what the image has there, although the folder hides it.
    New-Item -ItemType Directory -Force "$folder\outer" | Out-Null
    $inner = 'ls /etc/apk | grep -c repositories; ls /etc | wc -l'
    Test 'a volume in a folder' '^1 1$' ((sb run --rm -v "$folder\outer:/etc" -v /etc/apk alpine sh -c $inner) -join ' ')

    # What allocators and databases ask of a Linux: addresses in many places, and clocks of the processor.
    $asks = @"
import ctypes, mmap, time, threading
libc = ctypes.CDLL(None, use_errno=True); libc.mmap.restype = ctypes.c_size_t
libc.mmap.argtypes = [ctypes.c_size_t, ctypes.c_size_t] + [ctypes.c_int] * 3 + [ctypes.c_long]
for mark in range(8):
    places = [top << 45 | mark << 42 | 1 << 30 for top in range(4)]
    good = [p for p in places if libc.mmap(p, 1 << 21, 3, 0x100022, -1, 0) == p]
    if not good: print('no place for', mark)
    for p in good: ctypes.memset(p, 7, 4096)
end = time.monotonic() + 0.4
def work():
    while time.monotonic() < end: pass
t = threading.Thread(target=work); t.start(); own = time.clock_gettime(time.pthread_getcpuclockid(t.ident)); t.join()
clock = ctypes.c_int(); print(libc.clock_getcpuclockid(0, ctypes.byref(clock)), clock.value)
whole = time.clock_gettime(time.CLOCK_PROCESS_CPUTIME_ID)
libc.mremap.restype = ctypes.c_size_t
libc.mremap.argtypes = [ctypes.c_size_t] * 3 + [ctypes.c_int, ctypes.c_size_t]
page = 4096; size = 8 * page; to = good[0] + (1 << 28)
def look(at, count=1): return ctypes.string_at(at, count)
for shared in (0, 1):
    at = libc.mmap(0, size, 3, 0x22 - shared, -1, 0)
    for i in range(8): ctypes.memset(at + i * page, 65 + i, page)
    libc.mprotect(ctypes.c_void_p(at + page), ctypes.c_size_t(page), 1)
    assert libc.mremap(at, size, size, 3, to) == to
    assert [look(to + i * page) for i in range(8)] == [bytes([65 + i]) for i in range(8)]
    assert libc.mremap(to, size, size, 3, to + page) == 2**64 - 1 or ctypes.get_errno() == 22
    if not shared:
        new = libc.mremap(to, size, size, 5, 0)
        assert new != to and look(new + 7 * page) == b'H' and look(to + 7 * page) == b'\0'
        more = libc.mremap(new, size, 4 * size, 1, 0)
        assert look(more + 7 * page) == b'H' and look(more + size) == b'\0'
with open('/s/asks.py', 'rb') as f:
    m = mmap.mmap(f.fileno(), 0, prot=1)
    maps = open('/proc/self/maps').read()
assert '/s/asks.py' in maps and ' r-xp ' in maps and maps.count('/libpython3.12.so') > 1, maps
print(whole > 0.2, time.thread_time() < whole - 0.15, abs(time.clock_gettime(clock.value) - whole) < 0.1, own >= 0)
"@
    $asks | Set-Content "$folder\asks.py" -Encoding utf8NoBOM
    Test 'addresses and clocks' '(^| )0 -6 True True True True$' ((sb run --rm -v "${folder}:/s" python:3.12-alpine python /s/asks.py) -join ' ')

    # Programs that forbid calls to themselves, with filters.
    $forbid = @"
import ctypes, os, signal, struct, threading, time
libc = ctypes.CDLL(None, use_errno=True)
def filter(*steps):
    code = ctypes.create_string_buffer(b''.join(struct.pack('<HBBI', *s) for s in steps))
    return ctypes.create_string_buffer(struct.pack('<HxxxxxxQ', len(steps), ctypes.addressof(code))), code
# If the call is that one, it says that; if not, all is well.
def when(call, say): return filter((0x20, 0, 0, 0), (0x15, 0, 1, call), (6, 0, 0, say), (6, 0, 0, 0x7fff0000))
def child(work):
    pid = os.fork()
    if pid == 0:
        work(); os._exit(0)
    state = os.waitpid(pid, 0)[1]
    return os.WEXITSTATUS(state) if os.WIFEXITED(state) else -os.WTERMSIG(state)
def install(call, say, flags=0):
    f, keep = when(call, say); return libc.syscall(317, 1, flags, f)
def status(name): return [l.split()[1] for l in open('/proc/self/status') if l.startswith(name + ':')][0]
UNAME = 63
def answers():
    assert libc.prctl(22, 2, 0, 0, 0) == -1 and ctypes.get_errno() == 14
    assert libc.prctl(38, 1, 0, 0, 0) == 0 and libc.prctl(39, 0, 0, 0, 0) == 1
    assert install(UNAME, 0x50000 | 77) == 0 and libc.prctl(21, 0, 0, 0, 0) == 2
    assert status('Seccomp') == '2' and status('NoNewPrivs') == '1'
    try: os.uname(); os._exit(1)
    except OSError as e: assert e.errno == 77
    # Its children too, whatever they run.
    os._exit(os.waitstatus_to_exitcode(os.system('grep -q "Seccomp:.2" /proc/self/status')) + 40)
def killed(): install(UNAME, 0x80000000); os.uname()
def threads():
    said = []; go = threading.Event()
    def other():
        go.wait()
        try: os.uname()
        except OSError as e: said.append(e.errno)
    t = threading.Thread(target=other); t.start()
    assert install(UNAME, 0x50000 | 5, 1) == 0; go.set(); t.join(); os._exit(len(said) and said[0])
def user():
    os.setuid(1000); os._exit(ctypes.get_errno() if install(UNAME, 0) == -1 else 0)
def strict(): libc.prctl(22, 1); os.getpid(); libc.syscall(39)
def endless(): f, keep = filter((5, 0, 0, 0)); os._exit(ctypes.get_errno() if libc.syscall(317, 1, 0, f) == -1 else 0)
def trapped():
    code = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
    def handler(number, info, context):
        info = ctypes.string_at(info, 32); os._exit(struct.unpack_from('<i', info, 4)[0] + struct.unpack_from('<i', info, 24)[0])
    keep = code(handler); act = ctypes.create_string_buffer(256); struct.pack_into('<Q', act, 0, ctypes.cast(keep, ctypes.c_void_p).value)
    struct.pack_into('<i', act, 136, 4); libc.sigaction(31, act, None); install(UNAME, 0x30000 | 9); os.uname()
print(child(answers), child(killed), child(threads), child(user), child(strict), child(endless), child(trapped))
"@
    $forbid | Set-Content "$folder\forbid.py" -Encoding utf8NoBOM
    Test 'filters of calls' '(^| )40 -31 5 13 -9 22 72$' ((sb run --rm --cap-add SYS_ADMIN -v "${folder}:/s" python:3.12-alpine timeout 20 python /s/forbid.py) -join ' ')

    Test 'a descriptor without a path' '^12 640$' ((sb run --rm python:3.12-alpine python -c "import os,ctypes; f=os.open('/x',os.O_CREAT); c=ctypes.CDLL(None); c.fchownat(f,b'',12,-1,0x1000); os.chmod(f,0o640); s=os.fstat(f); print(s.st_uid,oct(s.st_mode)[-3:])") -join ' ')
    Test 'what is about a process is of its user' '^1000 -17$' ((sb run --rm -u 1000 alpine sh -c 'cd /proc/self; echo -17 > oom_score_adj; echo $(stat -c %u status) $(cat oom_score_adj)') -join ' ')

    # A thread that only calculates sees every signal.
    $busy = @"
import hashlib, signal, threading, time
seen = 0
def handler(*_):
    global seen; seen += 1
signal.signal(signal.SIGUSR1, handler)
def send():
    for _ in range(50): signal.pthread_kill(threading.main_thread().ident, signal.SIGUSR1); time.sleep(0.01)
t = threading.Thread(target=send); t.start()
data = bytes(8 << 20); first = hashlib.sha512(data).digest(); good = True
while t.is_alive(): good &= hashlib.sha512(data).digest() == first
print(seen > 25, good)
"@
    $busy | Set-Content "$folder\busy.py" -Encoding utf8NoBOM
    Test 'signals while it calculates' '(^| )True True$' ((sb run --rm -v "${folder}:/s" python:3.12-alpine timeout 20 python /s/busy.py) -join ' ')

    # The commands about one that runs.
    sb rm -f test-one test-two | Out-Null
    sb run -d --name test-one alpine sh -c 'trap "echo told" USR1; seq 5; while :; do sleep 0.1; done' | Out-Null
    Wait-For '5' { sb logs test-one } | Out-Null
    Test 'last lines' '^4 5$' ((sb logs --tail 2 test-one) -join ' ')
    sb kill -s USR1 test-one | Out-Null
    Test 'a signal' 'told$' (Wait-For 'told' { sb logs test-one })
    sb rename test-one test-two
    Test 'another name' '^test-two$' (sb ps --filter name=test- | Select-Object -Last 1 | ForEach-Object { ($_ -split ' ')[-1] })
    New-Item -ItemType Directory "$folder\copy\sub" -Force | Out-Null
    [IO.File]::WriteAllBytes("$folder\copy\sub\data", [byte[]](0..255 * 9000))
    sb cp "$folder\copy" test-two:/new
    sb cp test-two:/new/. "$folder\back"
    $hashes = 'copy', 'back' | ForEach-Object { (Get-FileHash "$folder\$_\sub\data").Hash }
    Test 'files there and back' '^True$' ($hashes[0] -and $hashes[0] -eq $hashes[1])
    sb kill test-two | Out-Null
    Test 'killed' '^test-two$' (sb ps -a --filter status=exited | Select-String 'exited \(137\).* (test-two)$' | ForEach-Object { $_.Matches[0].Groups[1].Value })
    sb rm test-two | Out-Null
    Test 'what else Docker lets say' '^100 200 777 2 134217728 nameserver 9.9.9.9 no$' ((sb run --rm --ulimit nofile=100:200 --shm-size 128m --sysctl net.core.somaxconn=777 --cpuset-cpus 0-1 --dns 9.9.9.9 --cap-drop CHOWN alpine sh -c 'ulimit -Sn; ulimit -Hn; cat /proc/sys/net/core/somaxconn; nproc; echo $(($(stat -f -c "%b*%S" /dev/shm))); cat /etc/resolv.conf; chown 5 /etc/motd 2>/dev/null || echo no') -join ' ')
    # With the network of the computer: what listens here is there, and the other way, and nobody can have the port of another.
    $here = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $here.Start(); $port = $here.LocalEndpoint.Port
    sb run -d --name test-two --network host alpine sh -c "nc -w 5 127.0.0.1 $port < /etc/hostname; nc -l -p $port 2>&1 | head -1; echo hello | nc -l -s 127.0.0.1 -p 48217" | Out-Null
    $client = $here.AcceptTcpClientAsync(); $came = $client.Wait(10000); if ($came) { $client.Result.Close() }
    Test 'the network of the computer: out' '^True$' $came
    Test 'the network of the computer: in' '^hello$' $(foreach ($i in 1..10) { try { $c = [Net.Sockets.TcpClient]::new('127.0.0.1', 48217); [IO.StreamReader]::new($c.GetStream()).ReadLine(); break } catch {} })
    Test 'the network of the computer: taken' 'in use' "$(sb logs test-two)"
    $here.Stop(); sb rm -f test-two | Out-Null
    # All its processes are killed at once, as when the computer loses its power.
    $id = sb run -d --name test-one alpine sh -c 'if [ -e /kept ]; then cat /kept /new; [ -e /etc/motd ] || echo gone; exit; fi; echo one > /kept; sleep 7; echo two > /new; rm /etc/motd; sleep 1000'
    # It is saved from time to time, and the slower the disk the less often: a minute at most, with so little.
    $made = (Get-Date).AddSeconds(8); $end = $made.AddSeconds(70)
    do { Start-Sleep 1; $kept = Get-ChildItem "$env:LOCALAPPDATA\silobox" -Recurse -File -Include '*.pack', '*.more' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match $id -and $_.LastWriteTime -gt $made } } until ($kept -or (Get-Date) -gt $end)
    Get-CimInstance Win32_Process -Filter "Name='silobox.exe'" | Where-Object CommandLine -Match "supervise linux $id" | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Start-Sleep 1
    Test 'what it had changed when it was killed' '^one two gone$' ((sb start -a test-one) -join ' ')
    sb rm -f test-one | Out-Null

    # Names of the same file, and a volume that a second container begins to use.
    $two = 'cd /v; mkdir c; echo one > c/x; ln c/x b/y; ln c/x z; mv z c/w; echo two >> b/y; rm c/x; stat -c %h c/w'
    Test 'several names' '^2$' (sb run --rm -v test-names:/v alpine sh -c $two)
    $same = 'cd /v; stat -c %h c/w; echo three >> c/w; echo $(cat b/y) $(stat -c %h b/y)'
    Test 'in another container too' '^2 one two three 2$' ((sb run --rm -v test-names:/v alpine sh -c $same) -join ' ')
    $many = 'for i in $(seq 2000); do echo $i > /v/c/n$i; done; echo end; sleep 100'
    sb run -d --name test-many -v test-names:/v alpine sh -c $many | Out-Null
    foreach ($i in 1..100) { if ((sb logs test-many) -match 'end') { break }; Start-Sleep -Milliseconds 20 }
    Test 'a volume for two' '^2001000 2000$' (sb run --rm -v test-names:/v alpine sh -c 'cat /v/c/n* | awk "{s+=\$1} END {print s, NR}"')
    sb rm -f test-many | Out-Null
    sb volume rm test-names | Out-Null
    # Much more memory than there is, asked for without expecting to use it.
    $code = 'import mmap, os; m = mmap.mmap(-1, 200 << 30, 0x4022); m[150 << 30] = 7; r = os.fork(); m[20 << 30] = 5 if r == 0 else 6; s = r == 0 or os.waitpid(r, 0)[1]; print(m[150 << 30], m[20 << 30], m[0]) if r else os._exit(m[150 << 30] - 7)'
    Test 'memory for later' '^7 6 0$' (sb run --rm python:3.12-alpine python -c $code)
    # Addresses that were taken one after another, and then used as one: a child has them too.
    $code = 'import ctypes as c, os; m = c.CDLL(None).mmap; m.restype = c.c_void_p; m.argtypes = [c.c_void_p, c.c_size_t] + [c.c_int] * 3 + [c.c_long]; at = [m(p, s, 3, 50, -1, 0) for p, s in ((1 << 38, 1 << 16), ((1 << 38) + (1 << 16), 1 << 16), (1 << 38, 1 << 17))]; c.memset(1 << 38, 7, 1 << 17); r = os.fork(); s = r == 0 or os.waitpid(r, 0)[1]; print(s, c.string_at((1 << 38) + 65535, 2)) if r else os._exit(c.string_at((1 << 38) + 65535, 2) != b"\x07\x07")'
    Test 'a child with joined addresses' '^0 b' (sb run --rm python:3.12-alpine python -c $code)
    # Addresses that SQL Server wants: Windows would put something there in one process of eight.
    $code = 'import ctypes as c; m = c.CDLL(None).mmap; m.restype = c.c_void_p; m.argtypes = [c.c_void_p, c.c_size_t] + [c.c_int] * 3 + [c.c_long]; print(m(1 << 32, 127 << 30, 3, 0x4032, -1, 0) == 1 << 32)'
    $all = 1..12 | ForEach-Object { sb run --rm python:3.12-alpine python -c $code }
    Test 'low addresses are always free' '^(True ?){12}$' ($all -join ' ')
    # Sockets that share a port: who may, and who gets what.
    $text = (sb run --rm -v "$PSScriptRoot\ports.py:/ports.py:ro" python:3.12-alpine python /ports.py) -join "`n"
    $good = (Get-Content "$PSScriptRoot\ports.txt") -join "`n"
    Test 'shared ports' '^True$' ($text -eq $good)
    if ($text -ne $good) { $text }
    $text = (sb run --rm -v "$PSScriptRoot\calls.py:/calls.py:ro" python:3.12-alpine python -W ignore /calls.py) -join "`n"
    $good = (Get-Content "$PSScriptRoot\calls.txt") -join "`n"
    Test 'small things as on Linux' '^True$' ($text -eq $good)
    if ($text -ne $good) { $text }
    # None of its threads may keep the state of the container.
    $text = sb run --rm -v "$PSScriptRoot\ends.go:/ends.go:ro" golang:1-alpine sh -c 'go build -o /ends /ends.go && /ends 2>&1'
    Test 'processes that end while their threads start' 'done$' ($text -join ' ')
    $text = sb run --rm -v "$PSScriptRoot\first.c:/first.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -o /first /first.c && /first'
    Test 'first stack and clocks' '^stack 1 1 child 1 1 clock 0: 0 clock 1: 0 clock 7: 0 clock 2: 0 clock 3: 0$' ($text -join ' ')
    foreach ($system in '386', 'amd64') {
        # What it says while it brings it is not of the program.
        $null = sb run --rm --platform "linux/$system" alpine true
        $text = sb run --rm --platform "linux/$system" -v "$PSScriptRoot\newer.c:/newer.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -pthread -o /newer /newer.c && /newer'
        Test "newer calls, $system" "^$([regex]::Escape((Get-Content "$PSScriptRoot\newer.txt") -join ' '))$" ($text -join ' ')
    }
    # What it can mount if it is let, and nothing if it is not.
    $text = sb run --rm --cap-add SYS_ADMIN -v "$PSScriptRoot\spaces.c:/spaces.c:ro" alpine sh -c 'apk add -q gcc musl-dev linux-headers && gcc -o /spaces /spaces.c && /spaces'
    Test 'spaces' '^spaces: 0 wrong$' ($text -join ' ')
    $text = sb run --rm -v "$PSScriptRoot\spaces.c:/spaces.c:ro" alpine sh -c 'apk add -q gcc musl-dev linux-headers && gcc -o /spaces /spaces.c && /spaces no'
    Test 'no spaces' '^refused: 0 wrong$' ($text -join ' ')
    $text = sb run --rm -v "$PSScriptRoot\stopped.c:/s.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -O2 -pthread -o /s /s.c && /s'
    Test 'signals at new pages' '^19200 pages, many signals$' $text
    $text = sb run --rm -v "$PSScriptRoot\zeros.c:/z.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -O2 -pthread -o /z /z.c && /z'
    Test 'memory given back is there for other threads' '^zeros ok$' $text
    $text = sb run --rm -v "$PSScriptRoot\crowd.c:/c.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -O2 -pthread -o /c /c.c && /c'
    Test 'more threads than processors, all together' '^all together$' $text
    $text = sb run --rm -v "$PSScriptRoot\holes.c:/h.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -O2 -o /h /h.c && /h'
    Test 'files that grow and have holes' '^good$' $text
    $text = sb run --rm -v "$PSScriptRoot\leftovers.c:/l.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -O1 -o /l /l.c && /l'
    Test 'nothing left by other programs' '^nothing left$' $text
    $text = sb run --rm -v "$PSScriptRoot\kills.sh:/k.sh:ro" alpine sh /k.sh
    Test 'programs ended while they make others' '^still running: 0$' ($text | Select-Object -Last 1)
    # The first program, as if it had another one before: with no signal of its own, and nothing left.
    $left = foreach ($first in @(), @('--init')) {
        sb run -d --name test-init @first alpine sh -c '(sleep 0.2 &); exec sleep 60' | Out-Null
        Start-Sleep -Milliseconds 700
        sb exec test-init sh -c 'ps | grep -c "\[sleep\]"'
        sb rm -f test-init | Out-Null
    }
    Test 'init' '^1 0$' "$left"
    sb run --rm --init alpine sh -c '(sleep 0.3; kill 1) & sleep 5; echo not ended' | Out-Null
    Test 'init and a signal' '^143$' $LASTEXITCODE
    $where = 1..2 | ForEach-Object { (sb run --rm alpine grep -E 'stack|heap|busybox' /proc/self/maps) -replace '-.*' }
    Test 'programs are never in the same place' '^0$' @($where | Group-Object | Where-Object Count -gt 1).Count
    $text = sb run --rm -v "$PSScriptRoot\overflow.c:/overflow.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -O1 -pthread -o /overflow /overflow.c && /overflow'
    Test 'a stack that overflows' 'recovered 3 times the child, 3 the threads, 12 without a handler, signal 11$' ($text -join ' ')
    $text = sb run --rm -v "$PSScriptRoot\forks.c:/f.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -O2 -o /f /f.c && /f'
    Test 'children wherever Windows has its own' ' 60 forks, 0 without memory code 0$' "$text code $LASTEXITCODE"
    $text = sb run --rm -v "$PSScriptRoot\vectors.c:/v.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -O2 -pthread -o /v /v.c && /v'
    Test 'vector registers' '^alone 0 0 signals 0 0 1 threads 0$' ($text -join ' ')
    # Programs of 32 bits: in an image of them, and alone in one of 64.
    New-Item -ItemType Directory "$folder\narrow" | Out-Null
    Copy-Item "$PSScriptRoot\narrow.c", "$PSScriptRoot\vectors.c" "$folder\narrow"
    Set-Content "$folder\narrow\Dockerfile" @(
        'FROM debian:trixie-slim'
        'RUN apt-get update -q && apt-get install -qy --no-install-recommends gcc libc6-dev'
        'COPY *.c /'
        'RUN gcc -O2 -pthread -o /narrow /narrow.c && gcc -O2 -static -pthread -o /alone /narrow.c'
        'RUN gcc -O2 -msse2 -static -pthread -o /vectors /vectors.c')
    $log = sb build --platform linux/386 -t test-narrow "$folder\narrow"
    if ($LASTEXITCODE) { $log }
    Test 'an image of 32 bits' '^386$' (sb inspect -f '{{.Architecture}}' test-narrow)
    $good = (Get-Content "$PSScriptRoot\narrow.txt") -join "`n"
    sb run --rm -v "$folder\narrow:/to" test-narrow cp /alone /vectors /to | Out-Null
    $own = '-v', "$folder\narrow:/n:ro"
    foreach ($run in @('test-narrow', '/narrow'), @('test-narrow', '/alone'), ($own + 'alpine', '/n/alone')) {
        $text = (sb run --rm @run) -join "`n"
        Test "calls of 32 bits: $($run[-2..-1])" '^True$' ($text -eq $good)
        if ($text -ne $good) { $text }
    }
    foreach ($run in @('test-narrow', '/vectors'), ($own + 'alpine', '/n/vectors')) {
        Test "vector registers of 32 bits: $($run[-2])" '^alone 0 0 signals 0 0 1 threads 0$' ((sb run --rm @run) -join ' ')
    }
    foreach ($system in '386', 'amd64') {
        $text = sb run --rm --platform "linux/$system" -v "$PSScriptRoot\detached.c:/d.c:ro" alpine sh -c 'apk add -q gcc musl-dev && gcc -pthread -o /d /d.c && /d && /d'
        Test "threads that take away their stack: $system" '^ended 300 ended 300$' (($text -match '^ended') -join ' ')
    }
    # Helgrind has a mistake with the threads of musl, also in Linux, that ends it from time to time.
    # What valgrind says, for who has no rights: it reads the programs, and makes its own code.
    $look = 'apk add -q valgrind gcc musl-dev musl-dbg && gcc -g -pthread -o /m /m.c && ' +
        'valgrind --leak-check=full --error-exitcode=9 /m 2>&1; echo code $?; ' +
        'for i in 1 2 3 4 5 6 7 8; do valgrind --tool=helgrind /m 2>&1 | grep -m 1 -o "Possible data race" && break; done; ' +
        'valgrind --tool=cachegrind --cache-sim=yes --cachegrind-out-file=/c /m 2>&1 | grep "D1  misses"'
    $text = (sb run --rm -v "$PSScriptRoot\memory.c:/m.c:ro" alpine sh -c $look) -join ' '
    Test 'valgrind' 'uninitialised value.*m\.c:16.*Invalid read of size 4.*m\.c:18.*4 bytes in 1 blocks are definitely lost.*3 errors.*code 9 Possible data race.*D1  misses: +[1-9]' $text
    $look = 'apk add -q valgrind gcc musl-dev musl-dbg && gcc -g -pthread -o /m /m.c && valgrind --error-exitcode=9 /m 2>&1; echo code $?'
    $text = (sb run --rm --platform linux/386 -v "$PSScriptRoot\memory.c:/m.c:ro" alpine sh -c $look) -join ' '
    Test 'valgrind of 32 bits' 'uninitialised value.*m\.c:16.*Invalid read of size 4.*m\.c:18.*code 9' $text
    # What gdb and strace see: the same as in Linux.
    foreach ($system in '386', 'amd64') {
        $text = sb run --rm --platform "linux/$system" -v "${PSScriptRoot}:/tests:ro" alpine sh /tests/debug.sh
        Test "debuggers: $system" '^12 0$' "$(@($text -match '^ok ').Count) $(@($text -notmatch '^ok ').Count)$($text -match '^FAIL')"
    }
    # And what a gdb sees from another container.
    foreach ($system in '386', 'amd64') {
        $text = & "$PSScriptRoot\debugger.ps1" $program "linux/$system"
        Test "debug: $system" 'debugger: 0 failed$' ($text -join "`n")
    }
    # Which functions take the time.
    New-Item -ItemType Directory "$folder\p" | Out-Null
    Copy-Item "$PSScriptRoot\profile.c" "$folder\p\p.c"
    $of = '-v', "$folder\p:/p", 'alpine'
    sb run --rm @of sh -c 'apk add -q gcc musl-dev && gcc -O2 -pthread -o /p/p /p/p.c' | Out-Null
    foreach ($system in 'amd64', '386') {
        if ($system -eq '386') {
            sb run --rm --platform linux/386 @of sh -c 'apk add -q gcc musl-dev && gcc -O2 -pthread -o /p/p /p/p.c' | Out-Null
        }
        sb run --rm --platform "linux/$system" --profile "$folder\p\a.json" @of /p/p 3 | Out-Null
        $parts = @{}
        foreach ($line in (sb profile --read "$folder\p\a.json")) {
            if ($line -match '^ *([\d.]+) % +[\d.]+ % +(sixty|thirty|ten) ') { $parts[$matches[2]] = [double]$matches[1] }
        }
        $right = $parts.sixty -gt 50 -and $parts.sixty -lt 70 -and $parts.thirty -gt 20 -and $parts.thirty -lt 40 -and
            $parts.ten -gt 4 -and $parts.ten -lt 17
        Test "profile: $system" '^right$' ($right ? 'right' : ($parts | Out-String))
    }
    sb run -d --name test-profile @of /p/p 60 x | Out-Null
    Test 'profile of one that runs' 'sixty' (sb profile -t 1 -n 1 -o "$folder\p\a.svg" test-profile)
    Test 'flame graph' '</svg>\s*$' (Get-Content -Raw "$folder\p\a.svg")
    sb rm -f test-profile | Out-Null
    # Go has very small stacks, and tells the system nothing about them.
    sb run --rm -e GOARCH=386 -v "$PSScriptRoot\many.go:/many.go:ro" -v "$folder\narrow:/to" golang:1-alpine go build -o /to/many /many.go | Out-Null
    foreach ($image in 'test-narrow', 'alpine') {
        Test "Go of 32 bits: $image" '^386 19900 son <nil> true end$' ((sb run --rm @own $image /n/many) -join ' ')
    }
    sb rmi test-narrow | Out-Null
    # What was cut and grew again is zeros in the disk too, and not what it had.
    sb run --rm -v test-cut:/v alpine sh -c 'yes | head -c 700 > /v/a; sync; truncate -s 411 /v/a; truncate -s 2000 /v/a' | Out-Null
    Test 'a file that was cut and grew' '^2000 411$' ((sb run --rm -v test-cut:/v alpine sh -c 'cat /v/a | wc -c; tr -d "\0" < /v/a | wc -c') -join ' ')
    sb volume rm test-cut | Out-Null

    # As when Windows starts: one was running, and somebody had stopped the other.
    sb run -d --name test-on --restart always alpine sleep 1000 | Out-Null
    sb run -d --name test-off --restart always alpine sleep 1000 | Out-Null
    sb stop -t 0 test-off | Out-Null
    $on = (sb inspect test-on | ConvertFrom-Json).id
    Get-CimInstance Win32_Process -Filter "name='silobox.exe'" | Where-Object CommandLine -Match "supervise linux $on" |
        ForEach-Object { Stop-Process -Force $_.ProcessId }
    $before = $env:APPDATA
    $env:APPDATA = "$folder\roaming"
    $startup = New-Item -ItemType Directory "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
    sb startup on
    Test 'startup on' '^on$' (sb startup)
    Start-Process "$startup\silobox.lnk"
    Test 'startup now' '^test-on$' (Wait-For 'test' { sb ps | Select-String -NoEmphasis -Raw 'test-o\w+' | ForEach-Object { [regex]::Match($_, 'test-o\w+').Value } })
    sb startup off
    Test 'startup off' '^off$' (sb startup)
    $env:APPDATA = $before
    sb rm -f test-on test-off | Out-Null
    sb run -d --name test-ports -P -p 81 alpine sleep 100 | Out-Null
    Test 'free ports' '^0\.0\.0\.0:\d+$' (sb port test-ports 81)
    sb rm -f test-ports | Out-Null

    Set-Content "$folder\app.go" 'package main; import "fmt"; func main() { fmt.Println("built") }'
    Set-Content "$folder\Dockerfile" @(
        'FROM golang:1-alpine AS build'
        'COPY app.go /app.go'
        'RUN --mount=type=cache,target=/root/.cache CGO_ENABLED=0 go build -o /app /app.go'
        'FROM scratch'
        'COPY --from=build /app /app'
        'ENTRYPOINT ["/app"]')
    $log = sb build -t silobox-test $folder
    Test 'build' '^0$' $LASTEXITCODE
    Test 'what was built' '^built$' (sb run --rm silobox-test)
    if ($failed) { $log }
    sb rmi silobox-test | Out-Null
    $log = sb build -q -t test-extras "$PSScriptRoot\extras"
    Test 'what files say besides' '^$' "$(New-Item -ItemType Directory "$folder\extras" | Out-Null; sb run --rm test-extras 2>&1; foreach ($i in 1, 2) { sb run --rm -v "$folder\extras:/tmp" test-extras 2>&1 })"
    if ($failed) { $log }
    sb rmi test-extras | Out-Null

    # Stopped where it is, and seen from outside.
    $loop = 'while :; do echo a; sleep 0.05; done'
    sb run -d --name test-pause alpine sh -c $loop | Out-Null
    sb pause test-pause | Out-Null
    Test 'pause' '^paused$' (sb inspect -f '{{.State.Status}}' test-pause)
    $before = (sb logs test-pause).Count
    Start-Sleep -Milliseconds 500
    Test 'pause stops it' "^$before$" (sb logs test-pause).Count
    Test 'exec in a paused one' 'unpause it first' (sb exec test-pause true)
    sb unpause test-pause | Out-Null
    Test 'unpause' 'True' (Wait-For 'True' { (sb logs test-pause).Count -gt $before })
    sb rm -f test-pause | Out-Null
    $began = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    sb run -d -i --name test-attach alpine sh -c 'read x; echo got $x; exit 7' | Out-Null
    Test 'attach' '^got it\s*$' ('it' | & $program attach test-attach)
    Test 'exit code of attach' '^7$' $LASTEXITCODE
    Test 'start and see' '^got again\s*$' ('again' | & $program start -ai test-attach)
    sb commit --change 'CMD ["echo", "changed"]' test-attach test-changed | Out-Null
    Test 'commit with changes' '^changed$' (sb run --rm test-changed)
    $events = sb events --since $began --until 0s --filter container=test-attach --format '{{.Action}}'
    Test 'events' '^create start die start die commit$' "$events"
    sb rm test-attach | Out-Null
    sb rmi test-changed | Out-Null
    # Programs of Windows of 32 bits, in the Wine of an image. It has libraries of Windows inside.
    New-Item -ItemType Directory "$folder\wine" | Out-Null
    Set-Content "$folder\wine\Dockerfile" @(
        'FROM alpine:edge'
        'RUN apk add -q --no-cache -X https://dl-cdn.alpinelinux.org/alpine/edge/community wine')
    $log = sb build -q -t test-wine "$folder\wine"
    $wine = 'wine cmd /c echo 64; wine C:\\windows\\syswow64\\cmd.exe /c echo 32'
    $env:SILOBOX_TIMINGS = 1
    $said = & $program run --rm -e WINEDEBUG=-all test-wine sh -c $wine 2>"$folder\wine\said"
    Remove-Item env:SILOBOX_TIMINGS
    Test 'wine' '\b64\s+32\b' $said
    # It has failed once without anybody knowing why.
    if ("$said" -notmatch '\b64\s+32\b') { Get-Content "$folder\wine\said" -Tail 40 }
    if ($failed) { $log }
    sb rmi test-wine | Out-Null
    # Commands of Linux from here, in a system that stays.
    New-Item -ItemType Directory "$folder\of linux" | Out-Null
    Push-Location "$folder\of linux"
    'one two' | & $program linux --distro alpine sh -c 'cat > made; echo stays > /etc/mine' 2>$null
    Test 'linux' 'of linux one two stays$' ((& $program linux --distro alpine sh -c 'pwd; cat made /etc/mine') -join ' ')
    & $program linux --distro alpine sh -c 'exit 6'
    Test 'exit code of linux' '^6$' $LASTEXITCODE
    Pop-Location
    sb rm -f silobox-linux-alpine | Out-Null
    # A program of Linux by itself, with a file of another folder.
    New-Item -ItemType Directory "$folder\tool" | Out-Null
    [IO.File]::WriteAllText("$folder\tool\count", "#!/bin/sh`nwc -c < `"`$1`"; exit 4`n")
    [IO.File]::WriteAllText("$folder\five.txt", '12345')
    Test 'app' '(^| )5 4$' "$(sb app "$folder\tool\count" "$folder\five.txt") $LASTEXITCODE"
    # One of macOS, as its authors publish it.
    $jq = "$folder\tool\jq"
    curl.exe -sSfL -o $jq https://github.com/jqlang/jq/releases/download/jq-1.8.1/jq-macos-amd64
    if ((Get-FileHash $jq).Hash -ne 'e80dbe0d2a2597e3c11c404f03337b981d74b4a8504b70586c354b7697a7c27f') { throw 'jq is not the one that was expected' }
    [IO.File]::WriteAllText("$folder\a.json", '{"a": [1, 2]}')
    Test 'app of macOS' '(^| )3 0$' "$(sb app $jq '.a | add' "$folder\a.json") $LASTEXITCODE"
    Set-Content "$folder\compose.yaml" @(
        'name: silobox-test'
        'services:'
        '  db:'
        '    image: postgres:17-alpine'
        '    environment: {POSTGRES_PASSWORD: x}'
        '    healthcheck: {test: pg_isready -h 127.0.0.1 -U postgres, interval: 1s, retries: 60}'
        '    volumes: ["data:/var/lib/postgresql/data"]'
        '  client:'
        '    image: postgres:17-alpine'
        '    environment: {PGPASSWORD: x}'
        '    command: sh -c "psql -h db -U postgres -Atc ''select 6*7'' && sleep 1000"'
        '    depends_on: {db: {condition: service_healthy}}'
        'volumes: {data: {}}')
    $log = sb compose -f "$folder\compose.yaml" up -d
    $logs = { sb compose -f "$folder\compose.yaml" logs client }
    Test 'compose' '42' (Wait-For '42' $logs)
    if ($failed) { $log }
    sb compose -f "$folder\compose.yaml" down -v | Out-Null
    Test 'nothing is left' '^$' (sb ps -a -q)
} finally {
    Remove-Item -Recurse -Force $folder
}
"$failed failed"
exit $failed
