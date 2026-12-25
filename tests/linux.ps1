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
    Test 'input' '^3$' ('a', 'b', 'c' | & $program run --rm -i alpine wc -l)
    Test 'memory' '^67108864$' (sb run --rm -m 64m alpine cat /sys/fs/cgroup/memory.max)
    Test 'no network' 'unreachable' (sb run --rm --network none alpine wget -T 2 http://1.1.1.1)
    Test 'interfaces' 'eth0.*172\.30\.0\.' (sb run --rm alpine ip addr)
    Test 'ping' ' 0% packet loss' (sb run --rm alpine sh -c 'ping -c 1 -W 2 $(hostname)')
    Test 'host name' '^me 172\.30\.0\.\d+\s+me$' (sb run --rm --hostname me alpine sh -c 'echo $(hostname) $(grep me /etc/hosts | tail -n 1)')
    Test 'packages' 'curl \d' (sb run --rm alpine sh -c 'apk add -q curl && curl --version')

    if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {
        $cards = @(nvidia-smi -L).Count
        Test 'graphics cards' "^$cards$" (sb run --rm --gpus all debian sh -c 'nvidia-smi -L | grep -c UUID')
        Test 'one graphics card' '^1$' (sb run --rm --gpus device=0 debian sh -c 'nvidia-smi -L | grep -c UUID')
    }

    sb run -d --name test-web -p 127.0.0.1:18080:80 nginx:alpine | Out-Null
    $get = { curl.exe -s -m 2 http://127.0.0.1:18080/ }
    Test 'published port' 'Welcome to nginx' (Wait-For 'Welcome' $get)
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
            'ls /data/in; ls /data/out/')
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
    Test 'addresses and clocks' '^0 -6 True True True True$' ((sb run --rm -v "${folder}:/s" python:3.12-alpine python /s/asks.py) -join ' ')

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

    Set-Content "$folder\compose.yaml" @(
        'name: silobox-test'
        'services:'
        '  db:'
        '    image: postgres:17-alpine'
        '    environment: {POSTGRES_PASSWORD: x}'
        '    healthcheck: {test: pg_isready -U postgres, interval: 1s, retries: 60}'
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
