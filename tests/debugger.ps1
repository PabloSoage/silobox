# Checks `silobox debug`: a gdb that is in one container looks at the programs of another, that has none.
param([string]$Silobox = "$PSScriptRoot\..\target\release\silobox.exe", [string]$Platform = 'linux/amd64')

$Silobox = (Resolve-Path $Silobox).Path
$port = Get-Random -Minimum 20000 -Maximum 30000
$script:failed = 0

# Runs gdb with these commands, against `debug` with these arguments.
function Look([string[]]$What, [string[]]$Orders, [int]$Patience = 40) {
    $server = Start-Process -PassThru -WindowStyle Hidden $Silobox -ArgumentList (@('debug', '-p', $port, 'seen') + $What)
    $null = $server.Handle
    Start-Sleep 1
    $all = @('set debuginfod enabled off', "target remote host.docker.internal:$port") + $Orders
    $words = $all | ForEach-Object { '-ex'; $_ }
    $script:seen = (& $Silobox exec looker timeout -s KILL $Patience gdb -q -batch @words 2>&1) -join "`n"
    if (-not $server.WaitForExit(5000)) { 'FAIL debug goes on'; $script:failed++; $server.Kill() }
}
function Check([string]$Name, [string]$Wanted) {
    if ($script:seen -match $Wanted) { "ok   $Name" } else { "FAIL ${Name}: $script:seen"; $script:failed++ }
}

$PSNativeCommandArgumentPassing = 'Standard'
& $Silobox rm -f seen looker *> $null
& $Silobox run -d --name looker --platform $Platform -v "${PSScriptRoot}:/tests:ro" -v debugger-shared:/shared alpine sh -c 'apk add -q gdb gcc musl-dev && gcc -g -O0 -static -pthread -o /shared/t /tests/debug.c && touch /ready; exec sleep 1000' | Out-Null
foreach ($i in 1..120) { & $Silobox exec looker test -e /ready 2>$null; if ($LASTEXITCODE -eq 0) { break }; Start-Sleep 1 }
& $Silobox run -d --name seen --platform $Platform -u 1000:1000 -v debugger-shared:/shared:ro alpine /shared/t wait | Out-Null
Start-Sleep 1
Look '1' 'bt', 'watch count', 'continue', 'delete', 'stepi 3', 'detach'
Check 'one that runs, by another user' 'New value = '
Check 'and it goes on' 'detached'
# More than the processor has: the others are looked at one instruction after another.
Look '1' 'watch -l *(int *)((long)main & -16)', 'watch -l *((int *)((long)main & -16) + 1)', 'watch -l *((int *)((long)main & -16) + 2)', 'watch -l *((int *)((long)main & -16) + 3)', 'watch count', 'continue', 'info breakpoints', 'delete', 'detach'
Check 'a fifth variable' 'Hardware watchpoint 5: count[\s\S]*New value = '
Look '--', '/shared/t' 'break add', 'continue', 'info registers', 'delete', 'handle SIGUSR1 nostop', 'continue'
Check 'a new one stops' 'Breakpoint 1, add \(a=1, b=0\)'
Check 'and ends' 'exited with code 07'
Look '--', '/shared/t' 'break work', 'continue', 'info threads', 'delete', 'handle SIGUSR1 nostop', 'continue'
Check 'threads' 'Breakpoint 1, work'
Look '--', '/nothing' 'info threads'
Check 'one that is not there' 'error|closed|Connection|disconnected'
# With breakpoints put, and nobody to take them out but silobox.
Look '1' 'break usleep', 'continue', 'shell sleep 60' -Patience 4
Start-Sleep 1
Look '1' 'print count', 'print stop_now=1', 'detach'
Check 'it survives that the debugger is killed' '\$1 = [0-9]+'
foreach ($i in 1..5) { Start-Sleep 1; $script:seen = & $Silobox inspect -f '{{.State.Status}} {{.State.ExitCode}}' seen; if ($script:seen -like 'exited*') { break } }
Check 'and ends well' 'exited 0'
& $Silobox rm -f seen looker *> $null
& $Silobox volume rm debugger-shared *> $null
if ($script:failed -eq 0) { 'debugger: 0 failed' }
exit $script:failed
