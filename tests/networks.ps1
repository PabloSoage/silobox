# Checks that networks are closed to each other, and the internal ones to all, as networks.sh does in
# the other systems: tests\networks.ps1 [path of silobox.exe]
param([string]$Silobox = "$PSScriptRoot\..\target\release\silobox.exe")
$PSNativeCommandUseErrorActionPreference = $false
$program = (Resolve-Path $Silobox).Path
$failed = 0
function sb { & $program @args 2>&1 }
function Test($name, $expected, $answer) {
    $good = "$answer" -match $expected
    if (!$good) { $script:failed++ }
    "$($good ? 'ok   ' : 'FAIL ') $name$($good ? '' : ": $answer")"
}
function Clear-All {
    sb rm -f net-0 net-1 net-2 net-3 net-4 | Out-Null
    sb network rm -f net-a net-b net-in | Out-Null
}
Clear-All
try {
    sb run -d --name net-0 alpine sh -c 'apk add -q socat && touch /ready; exec sleep 100' | Out-Null
    foreach ($i in 1..60) {
        sb exec net-0 test -e /ready | Out-Null
        if ($LASTEXITCODE -eq 0) { break }
        Start-Sleep 1
    }
    sb commit net-0 net-test | Out-Null
    sb rm -f net-0 | Out-Null
    sb network create net-a | Out-Null
    sb network create net-b | Out-Null
    sb network create --internal net-in | Out-Null
    Test 'twice' 'already' (sb network create net-a)
    # Each says its number to those that come, by a connection and by a packet.
    $networks = @(), @('net-a'), @('net-b'), @('net-in'), @('net-a', 'net-b', 'net-in')
    foreach ($n in 0..4) {
        $options = $networks[$n] | ForEach-Object { '--network', $_ }
        $serve = "socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:'echo $n' & socat UDP-LISTEN:53,fork SYSTEM:'echo $n'"
        sb run -d --name "net-$n" @options net-test sh -c $serve | Out-Null
    }
    Start-Sleep 1
    $addresses = foreach ($n in 0..4) { sb exec "net-$n" sh -c 'hostname -i' | Select-String '172\.30\.0\.\d+' | ForEach-Object { $_.Matches[0].Value } }
    # Whom one can reach, by their addresses.
    function Get-Reached($n) {
        $ask = "for a in $addresses; do " + 't=$(nc -w 1 $a 80 </dev/null 2>/dev/null); u=$(echo | socat -t 0.5 - UDP:$a:53 2>/dev/null); [ -n "$t$u" ] && printf "%s/%s " "$t" "$u"; done'
        "$(sb exec "net-$n" sh -c $ask)"
    }
    $wanted = '0/0', '1/1 4/4', '2/2 4/4', '3/3 4/4', '1/1 2/2 3/3 4/4'
    foreach ($n in 0..4) { Test "whom $n reaches" "^$($wanted[$n]) ?$" (Get-Reached $n) }
    Test 'by its name' '^4$' (sb exec net-3 nc -w 1 net-4 80)
    Test 'others have no name' 'bad address' (sb exec net-1 nc -w 1 net-2 80)
    $way = 'nc -w 3 1.1.1.1 80 </dev/null 2>/dev/null && echo out; nslookup example.com 2>&1 | grep -c "^Address: "'
    Test 'an internal one has no way out' '^0$' (sb exec net-3 sh -c $way)
    Test 'nor to this computer' '^1$' (sb exec net-3 sh -c 'nc -w 2 host.docker.internal 445 </dev/null >/dev/null 2>&1; echo $?')
    Test 'what is in another one too does' '^out' (sb exec net-4 sh -c $way)
    # Nor what runs in this computer to it.
    $line = [Net.Sockets.TcpClient]::new()
    $got = try { $line.Connect(($addresses[3] -replace '^172', '127'), 80); $line.GetStream().ReadByte() } catch { -1 }
    $line.Dispose()
    Test 'nor from it' '^-1$' $got
    # What listens at all the addresses of this computer is not to be found at that of another container,
    # and it does not take the port from it.
    $here = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 0)
    $here.ExclusiveAddressUse = $true
    $here.Start()
    $port = $here.LocalEndpoint.Port
    $ask = "nc -w 2 $($addresses[4]) $port </dev/null >/dev/null 2>&1; echo `$?"
    Test 'nor through another container' '^1$' (sb exec net-3 sh -c $ask)
    Test 'nor what Windows has' '^1$' (sb exec net-3 sh -c $ask.Replace("$port", '135'))
    sb exec -d net-4 socat "TCP-LISTEN:$port,fork" "SYSTEM:echo mine" | Out-Null
    Start-Sleep 0.5
    Test 'a port that is taken here' '^mine$' (sb exec net-3 nc -w 2 net-4 $port)
    $here.Stop()
    sb network connect net-b net-1 | Out-Null
    Test 'connect' '^2 2$' (sb exec net-1 sh -c 'nc -w 1 net-2 80 </dev/null; echo | socat -t 0.5 - UDP:net-2:53')
    sb exec -d net-2 socat TCP-LISTEN:81 "SYSTEM:while sleep 0.2; do echo x; done" | Out-Null
    sb exec -d net-1 sh -c "sleep 0.3; socat -u TCP:net-2:81 - > /long" | Out-Null
    Start-Sleep 1.5
    sb network disconnect net-b net-1 | Out-Null
    Start-Sleep 1
    $before = "$(sb exec net-1 wc -c /long)"
    Start-Sleep 1
    $after = "$(sb exec net-1 wc -c /long)"
    Test "a line that was open is cut" "^[1-9]\d* /long True$" "$after $($before -eq $after)"
    Test 'disconnect' '^1/1 4/4 ?$' (Get-Reached 1)
    sb network connect net-in net-1 | Out-Null
    Test 'a way out does not close while it runs' 'stop it first' (sb network disconnect net-a net-1)
    Test 'the last one stays' 'only network' (sb network disconnect net-b net-2)
    Test 'one in use stays' 'is used by' (sb network rm net-b)
    Test 'ip' '^172\.30\.0\.77' (sb run --rm --ip 172.30.0.77 alpine hostname -i)
    Test 'inspect' '^True$' (sb network inspect -f '{{.Internal}}' net-in)
} finally {
    Clear-All
    sb rmi net-test | Out-Null
}
Test 'gone' 'no such network' (sb network rm net-in)
"$failed failed"
exit $failed