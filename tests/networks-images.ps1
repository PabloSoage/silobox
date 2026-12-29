# Checks that networks are closed to each other with Windows images too, as networks.ps1 does with
# the Linux ones. As an administrator: tests\networks-images.ps1 [path of silobox.exe] [of meet.exe]
param([string]$Silobox = "$PSScriptRoot\..\target\release\silobox.exe", [string]$Meet = "$PSScriptRoot\..\target\meet.exe")
$PSNativeCommandUseErrorActionPreference = $false
$program = (Resolve-Path $Silobox).Path
$folder = Split-Path (Resolve-Path $Meet).Path
$image = 'nanoserver:ltsc2025'
$failed = 0
function sb { & $program @args 2>&1 }
function Test($name, $expected, $answer) {
    $good = "$answer" -match $expected
    if (!$good) { $script:failed++ }
    "$($good ? 'ok   ' : 'FAIL ') $name$($good ? '' : ": $answer")"
}
function Clear-All {
    sb rm -f wnet-0 wnet-1 wnet-2 wnet-3 wnet-4 wnet-5 wnet-6 | Out-Null
    sb network rm -f wnet-a wnet-b wnet-in | Out-Null
}
Clear-All
try {
    sb pull --platform windows $image | Out-Null
    sb network create wnet-a | Out-Null
    sb network create wnet-b | Out-Null
    sb network create --internal wnet-in | Out-Null
    # The last one is, as the first, in the network of those that do not say any.
    $networks = @(), @('wnet-a'), @('wnet-b'), @('wnet-in'), @('wnet-a', 'wnet-b', 'wnet-in'), @()
    function Start-One($n, $of, $more) {
        $options = @($of | ForEach-Object { '--network', $_ }) + $more
        sb run -d --name "wnet-$n" @options -v "${folder}:C:\t:ro" -u ContainerAdministrator $image C:\t\meet.exe serve $n
    }
    foreach ($n in 0..5) {
        $said = Start-One $n $networks[$n] @($n -eq 1 ? '-p', '18097:80' : $null | Where-Object { $_ })
        if ($LASTEXITCODE) { Test "start $n" '^$' $said }
    }
    Start-Sleep 2
    function Get-Address($n) { "$(sb exec "wnet-$n" ipconfig)" -match 'IPv4 Address[ .]+: ([\d.]+)' | Out-Null; $Matches[1] }
    $addresses = 0..5 | ForEach-Object { Get-Address $_ }
    $sixth = 0..5 | ForEach-Object { "$(sb exec "wnet-$_" ipconfig)" -match 'Link-local IPv6 Address[ .]+: ([0-9a-f:]+)' | Out-Null; $Matches[1] }
    "      $addresses"
    function Get-Reached($n, $them = $addresses) { sb exec "wnet-$n" C:\t\meet.exe ask @them }
    $wanted = '0/0 5/5', '1/1 4/4', '2/2 4/4', '3/3 4/4', '1/1 2/2 3/3 4/4', '0/0 5/5'
    foreach ($n in 0..5) { Test "whom $n reaches" "^\[$($wanted[$n])\]$" (Get-Reached $n) }
    # They have others, that Windows gives them, of the version 6.
    foreach ($n in 0, 1) {
        "$(sb exec "wnet-$n" ipconfig)" -match 'Link-local IPv6 Address[ .]+: [0-9a-f:]+%(\d+)' | Out-Null
        $scope = $Matches[1]
        Test "by the version 6, $n" ($n ? '^\[(1/1)?\]$' : '^\[0/0 5/5\]$') (Get-Reached $n ($sixth | ForEach-Object { "$_%$scope" }))
    }
    Test 'by its name' '^4$' (sb exec wnet-3 curl.exe -s --http0.9 -m 5 http://wnet-4/)
    Test 'others have no name' '^6$' (sb exec wnet-1 cmd /c 'curl.exe -s -m 5 http://wnet-2/ & call echo %^errorlevel%')
    $way = 'curl.exe -s -o nul -m 8 https://1.1.1.1/ && echo out& curl.exe -s -o nul -m 8 https://mcr.microsoft.com/ && echo out& echo end'
    Test 'one of a network has a way out' '^out out end$' (sb exec wnet-1 cmd /c $way)
    Test 'an internal one does not' '^end$' (sb exec wnet-3 cmd /c $way)
    Test 'what is in another one too does' '^out out end$' (sb exec wnet-4 cmd /c $way)
    Test 'a published port' '^1$' (curl.exe -s --http0.9 -m 5 http://localhost:18097/)
    $gate = "$($addresses[3] -replace '\.\d+$', '').1"; $gate = "$(sb exec wnet-1 ipconfig)" -match 'Default Gateway[ .]+: ([\d.]+)' ? $Matches[1] : $gate
    $here = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 18098); $here.Start()
    Test 'an internal one does not reach this computer' '^28$|^7$' (sb exec wnet-3 cmd /c "curl.exe -s -m 3 http://${gate}:18098/ & call echo %^errorlevel%")
    $here.Stop()
    $line = [Net.Sockets.TcpClient]::new()
    $got = try { if ($line.ConnectAsync($addresses[3], 80).Wait(3000)) { $line.GetStream().ReadByte() } else { -1 } } catch { -1 }
    $line.Dispose()
    Test 'nor this computer it' '^-1$' $got
    # One that comes later, and one that goes.
    Start-One 6 @('wnet-a') @() | Out-Null
    sb rm -f wnet-4 | Out-Null
    Start-Sleep 3
    $addresses += Get-Address 6
    Test 'whom 1 reaches now' '^\[1/1 6/6\]$' (Get-Reached 1)
    Test 'whom 6 reaches' '^\[1/1 6/6\]$' (Get-Reached 6)
    Test 'whom 2 reaches now' '^\[2/2\]$' (Get-Reached 2)
    # And one that changes, also from the network that all have.
    sb network connect wnet-b wnet-1 | Out-Null
    Start-Sleep 1
    Test 'whom 1 reaches in one more' '^\[1/1 2/2 6/6\]$' (Get-Reached 1)
    Test 'by its new name' '^1$' (sb exec wnet-2 curl.exe -s --http0.9 -m 5 http://wnet-1/)
    sb network disconnect wnet-a wnet-1 | Out-Null
    Start-Sleep 1
    Test 'and in one less' '^\[1/1 2/2\]$' (Get-Reached 1)
    Test 'nor it is reached' '^\[6/6\]$' (Get-Reached 6)
    sb network connect wnet-a wnet-0 | Out-Null
    sb network disconnect nat wnet-0 | Out-Null
    Start-Sleep 1
    Test 'the first one, moved' '^\[0/0 6/6\]$' (Get-Reached 0)
    Test 'and not reached now' '^\[5/5\]$' (Get-Reached 5)
    sb network connect nat wnet-0 | Out-Null
    sb network disconnect wnet-a wnet-0 | Out-Null
    Start-Sleep 1
    Test 'and back' '^\[0/0 5/5\]$' (Get-Reached 0)
    Test 'an internal one is not opened' 'stop it first' (sb network connect nat wnet-3)
} finally { Clear-All }
"$failed failed"
exit $failed
