# Gives containers the devices of tests/usb/devices.py. It needs usbip-win2 and administrator, as
# they are plugged in this computer: only for one that is used for nothing else.
#   tests\usb.ps1 [path of silobox.exe] [path of usbip.exe]
param(
    [string]$Silobox = "$PSScriptRoot\..\target\release\silobox.exe",
    [string]$Usbip = "$env:ProgramFiles\USBip\usbip.exe"
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$program = (Resolve-Path $Silobox).Path
$failed = 0
$folder = "$env:TEMP\silobox-usb"
function sb { & $program @args 2>&1 }
function Test($name, $good, $answer) {
    if (!$good) { $script:failed++ }
    "$($good ? 'good  ' : 'FAILED') $name$($good ? '' : ": $answer")"
}
function Check($kinds, $what) {
    "--- $what"
    $usb = $kinds | ForEach-Object { '--usb', $_ }
    sb run --rm @usb -v "$PSScriptRoot\usb:/tests:ro" test-usb python /tests/check.py $what
    Test $what ($LASTEXITCODE -eq 0) $LASTEXITCODE
}
function Attach($place) { & $Usbip attach -r 127.0.0.1 -b $place }

$server = Start-Process python -ArgumentList "$PSScriptRoot\usb\devices.py" -PassThru -NoNewWindow
try {
    Start-Sleep 2
    "FROM python:3-alpine`nRUN apk add --no-cache libusb && pip install --no-cache-dir pyusb pyserial" |
        Set-Content "$env:TEMP\usb.dockerfile"
    sb build -t test-usb -f "$env:TEMP\usb.dockerfile" $PSScriptRoot\usb
    '1-1', '1-2', '1-3', '1-4' | ForEach-Object { Attach $_ }
    foreach ($i in 1..60) {
        if (((sb usb) -join ' ') -match 'Loop\s+S0001\s+all.*Serial.*serial \(COM') { break }
        Start-Sleep 1
    }
    sb usb
    Check '1209:0001' loop
    Check '1209:0002' reports
    Check '1209:0004' taken
    Check '1209:0001' speed
    '--- what it does is told'
    $report = "$env:TEMP\usb.jsonl"
    foreach ($more in @(), @('--sandbox')) {
        sb run --rm @more --audit $report --usb 1209:0001 -v "$PSScriptRoot\usb:/tests:ro" test-usb python /tests/check.py orders
        Test "orders $more" ($LASTEXITCODE -eq 0) $LASTEXITCODE
        $text = sb audit --all $report | Out-String
        foreach ($line in '(?m)^!! .*Loop 1209:0001: changes its firmware', '(?m)^!! .*erases all of it', 'Loop 1209:0001: reads blocks') {
            Test $line ($text -match $line) $text
        }
        Test 'the bytes are there' ([Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes("$report.pcapng")) -match 'USBC') 'no'
    }
    sb run --rm --usb-only-read --audit $report --usb 1209:0001 -v "$PSScriptRoot\usb:/tests:ro" test-usb python /tests/check.py closed
    Test 'only read' ($LASTEXITCODE -eq 0) $LASTEXITCODE
    $text = sb audit --all $report | Out-String
    Test 'what was not sent' ($text -match 'was not sent') $text
    '--- a program of 32 bits'
    sb build -q --platform linux/386 -t test-usb32 -f "$env:TEMP\usb.dockerfile" $PSScriptRoot\usb
    sb run --rm --platform linux/386 --usb 1209:0001 -v "$PSScriptRoot\usb:/tests:ro" test-usb32 python /tests/check.py loop
    Test 'a program of 32 bits' ($LASTEXITCODE -eq 0) $LASTEXITCODE
    '--- the same without a container'
    pip install -q pyusb libusb-package
    $env:LIBUSB = python -c 'import libusb_package; print(libusb_package.get_library_path())'
    python "$PSScriptRoot\usb\check.py" speed
    Check '1209:0003' serial
    $port = [regex]::Match(((sb usb) -join ' '), 'COM\d+').Value
    "--- $port by its name"
    sb run --rm --device "${port}:/dev/ttyUSB9" -v "$PSScriptRoot\usb:/tests:ro" test-usb python /tests/check.py serial /dev/ttyUSB9
    Test 'by its name' ($LASTEXITCODE -eq 0) $LASTEXITCODE
    '--- the same without a container'
    pip install -q pyserial
    python "$PSScriptRoot\usb\check.py" serial $port
    # Those that Windows has, or that nobody has.
    foreach ($kind in '1209:0004', '1209:0003') {
        sb usb take $kind
        Test "take $kind" ($LASTEXITCODE -eq 0) $LASTEXITCODE
        Start-Sleep 3
        sb usb
        Check $kind whole
        sb usb give $kind
        Test "give $kind" ($LASTEXITCODE -eq 0) $LASTEXITCODE
    }
    Start-Sleep 3
    $all = (sb usb) -join ' '
    Test 'given back' ($all -match 'serial \(COM\d+\).*no driver') $all
    # A container of Windows gets all that there is of the class.
    '--- Windows'
    # It has got another number.
    $port = [regex]::Match(((sb usb) -join ' '), 'COM\d+').Value
    $image = 'nanoserver:ltsc2025'
    New-Item -ItemType Directory -Force "$folder\tools" | Out-Null
    rustc -C target-feature=+crt-static -o "$folder\tools\open.exe" "$PSScriptRoot\usb\open.rs"
    function Test-Open([string] $name, [string] $path, [string[]] $usb, [bool] $can) {
        $text = sb run --rm -u ContainerAdministrator --network none @usb -v "$folder\tools:C:\tools" $image C:\tools\open.exe $path | Out-String
        Test "$name in Windows, $can" (($text -match 'good') -eq $can) $text
    }
    Test-Open 'a port' "\\.\$port" ('--usb', '1209:0003') $true
    Test-Open 'a port' "\\.\$port" @() $false
    foreach ($kind in '1209:0001', '1209:0002') {
        $found = (sb usb --format json | ConvertFrom-Json) | Where-Object { $_.texts[2] -eq "S$($kind.Substring(5))" }
        $way = $found.parts[0].way
        $path = $way.Whole ? $way.Whole : $way.Reports[0].path
        Test-Open $kind $path ('--usb', $kind) $true
        Test-Open $kind $path @() $false
    }
    # One that goes away and comes back.
    "--- away"
    sb run -d --name test-away --usb 1209:0001 -v "$PSScriptRoot\usb:/tests:ro" test-usb python /tests/check.py away
    foreach ($i in 1..60) { if ((sb logs test-away) -match 'plug it in') { break }; Start-Sleep 1 }
    Start-Sleep 2
    Attach '1-1'
    $code = sb wait test-away
    sb logs test-away
    Test 'away' ("$code" -eq '0') $code
    sb rm -f test-away
    "$failed failed"
} finally {
    & $Usbip detach --all
    Stop-Process -Id $server.Id
}
exit $failed
