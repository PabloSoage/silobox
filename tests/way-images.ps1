# What a container of a Windows image is told about names, and going out by a proxy without knowing it, as
# way.sh does with the Linux ones. As an administrator: tests\way-images.ps1 [path of silobox.exe] [of meet.exe]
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
$work = New-Item -ItemType Directory (Join-Path ([IO.Path]::GetTempPath()) "way-$PID")
$port = Get-Random -Minimum 20000 -Maximum 29000
$proxy = Start-Process -PassThru -NoNewWindow python -ArgumentList "$PSScriptRoot\proxy.py", $port, "$work\log" -RedirectStandardOutput "$work\ready"
function Get-Asked($what) { @(Get-Content "$work\log" -ErrorAction Ignore | Where-Object { $_ -eq "$kind $what" }).Count }
function run { sb run --rm @args }
$web = 'https://mcr.microsoft.com/v2/'
$code = '-s', '-o', 'nul', '-w', '%{http_code}'
try {
    sb pull --platform windows $image | Out-Null
    foreach ($i in 1..50) { if (Get-Content "$work\ready" -ErrorAction Ignore) { break }; Start-Sleep -Milliseconds 100 }

    '--- names'
    $rule = '--dns-rule', 'host.example=10.9.8.7'
    Test 'a name with a rule' '\[10\.9\.8\.7\]' (run @rule $image ping -n 1 -w 100 host.example)
    Test 'all that end so' '\[10\.9\.8\.7\]' (run --dns-rule '*.example=10.9.8.7' $image ping -n 1 -w 100 a.b.Example)
    Test 'one that is not there' 'could not find host' (run --dns-rule 'mcr.microsoft.com=none' $image ping -n 1 -w 100 mcr.microsoft.com)
    Test 'the others are as always' '200' (run @rule $image curl.exe -m 20 @code $web)
    Test 'a name that is not whole' '\[10\.9\.8\.7\]' (run @rule --dns-search example $image ping -n 1 -w 100 host)
    Test 'by a connection too' '10\.9\.8\.7 10\.9\.8\.7' (run @rule -v "${folder}:C:\t:ro" -u ContainerAdministrator $image C:\t\meet.exe name host.example)
    $all = "ipconfig /all & curl.exe -m 20 $code $web"
    Test 'who it asks' '1\.1\.1\.1.*200' ((run --dns 1.1.1.1 $image cmd /c $all) -join ' ')
    Test 'where it looks' 'Search List[ .]*: a\.b .*200' ((run --dns-search a.b $image cmd /c $all) -join ' ')

    foreach ($kind in 'http', 'socks5') {
        "--- $kind"
        "${kind}://me:it%20is%3A%20secret@127.0.0.1:$port" | Set-Content "$work\proxy"
        $by = '--proxy', "@$work\proxy"
        # One container for all, since each takes a while to start.
        Test 'it starts' '^\w{32}$' (sb run -d --name way-one @by --no-proxy '*.github.com' $image ping -t localhost)
        function one { sb exec way-one @args }
        Test 'a name that only it knows' 'by the proxy' (one curl.exe -s -m 9 http://only.the.proxy.knows/)
        Test 'it has been asked for the name' '^1$' (Get-Asked 'only.the.proxy.knows:80')
        Test 'the internet' '200' (one curl.exe -m 20 @code $web)
        Test 'by its name, not by its address' '^[1-9]' (Get-Asked 'mcr.microsoft.com:443')
        one curl.exe -s -m 3 http://192.0.2.7:81/ | Out-Null
        Test 'an address goes too' '^1$' (Get-Asked '192.0.2.7:81')
        Test 'nobody there' '^000' (one curl.exe -m 9 @code http://127-is-not-here.invalid/)
        Test 'nor pings' '100% loss|General failure|could not' (one ping -n 1 -w 1000 1.1.1.1)
        Test 'who carries them has no other way out' '^000' (sb exec -u 'NT AUTHORITY\LocalService' way-one curl.exe -m 5 @code http://1.1.1.1/)
        Test 'an administrator goes by it too' 'by the proxy' (sb exec -u ContainerAdministrator way-one curl.exe -s -m 9 http://only.the.proxy.knows/)
        Test 'a name that does not go by it' '200' (one curl.exe -m 20 @code https://api.github.com/zen)
        Test 'and it has not been asked' '^0$' (Get-Asked 'api.github.com:443')
        Test 'this computer, without the proxy' '^407' (one curl.exe -m 9 @code "http://host.docker.internal:$port/")
        sb rm -f way-one | Out-Null
        sb run -d --name way-one @by -p 18095:80 -v "${folder}:C:\t:ro" -u ContainerAdministrator $image C:\t\meet.exe serve me | Out-Null
        Start-Sleep 2
        Test 'what it publishes' '^me$' (curl.exe -s --http0.9 -m 5 http://localhost:18095/)
        Test 'itself' '^me$' (one curl.exe -s --http0.9 -m 5 http://localhost/)
        $own = "$(sb exec way-one ipconfig)" -match 'IPv4 Address[ .]+: ([\d.]+)' ? $Matches[1] : 'none'
        Test 'itself by its address' '^me$' (one curl.exe -s --http0.9 -m 5 "http://$own/")
        sb rm -f way-one | Out-Null
        sb network create --internal way-inside | Out-Null
        Test 'an internal network stays closed' '000' (run @by --network way-inside $image curl.exe -m 5 @code http://only.the.proxy.knows/)
        sb network create way-other | Out-Null
        Test 'another network' 'by the proxy' (run @by --network way-other $image curl.exe -s -m 9 http://only.the.proxy.knows/)
        sb network rm way-inside way-other | Out-Null
    }
    "socks5://me:other@127.0.0.1:$port" | Set-Content "$work\proxy"
    Test 'a wrong password' '000' (run --proxy "@$work\proxy" $image curl.exe -m 5 @code http://only.the.proxy.knows/)
    Test 'nothing is left' '^$' (Get-ChildItem \\.\pipe\ | Where-Object Name -Like 'silobox-lead*')
} finally {
    sb rm -f way-one | Out-Null
    Stop-Process $proxy
    $proxy.WaitForExit()
    Remove-Item -Recurse $work
}
if ($failed) { "$failed failed"; exit 1 }
'all good'
exit 0
