# Programs of Windows that are looked at: audit-run.ps1 SILOBOX [FOLDER FOR THE REPORTS] [-Usb]. It has
# to be an administrator, in a computer that is used for nothing else.
param($silobox, $out = "$env:TEMP\reports", [switch]$Usb)
$silobox = (Resolve-Path $silobox).Path
$play = "$PSScriptRoot\audit\play.ps1"
$d = "$env:TEMP\silobox-play"; Remove-Item -Recurse -Force $d, $out -ErrorAction Ignore
mkdir $d, $out -Force | Out-Null
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$script:bad = 0
function Check($name, $right) { if ($right) { "ok   $name" } else { "FAIL $name"; $script:bad++ } }
function Fill {
    'dear' | Set-Content $d\letter.txt; 'old' | Set-Content $d\old.txt
    foreach ($i in 1..4) { "word " * 500 | Set-Content $d\doc$i.txt }
    mkdir "$env:USERPROFILE\.ssh" -Force | Out-Null
    if (-not (Test-Path "$env:USERPROFILE\.ssh\play")) { 'secret' | Set-Content "$env:USERPROFILE\.ssh\play" }
}
function Look($name, $options, $what) {
    $start = Get-Date
    & $silobox audit --run "$out\$name.json" @options pwsh -NoProfile -File $play $d $what 2>&1 | Out-File "$out\$name.out"
    $code = $LASTEXITCODE
    & $silobox audit --html "$out\$name.html" "$out\$name.json"
    $script:report = (& $silobox audit --all "$out\$name.json") -join "`n"
    $script:report | Out-File "$out\$name.txt"
    $script:events = Get-Content "$out\$name.json" | ConvertFrom-Json
    "-- $name`: ended with $code after $([int]((Get-Date) - $start).TotalSeconds) s, $($events.Count) events"
    Check "$name`: how it ended" ($code -eq 7)
}
function Has($kind, $about, $what, $level = '.') {
    [bool]($events | Where-Object { $_.kind -eq $kind -and $_.about -like $about -and $_.what -like $what -and $_.level -match $level })
}

Fill
Look user @() 'files,registry,web,child'
Check 'made and deleted' (Has file '*\made.txt' 'deletes what it had made')
Check 'read' (Has file '*\letter.txt' 'reads')
Check 'deleted' (Has file '*\old.txt' 'deletes')
Check 'secrets' (Has file '*\.ssh\play' 'reads the keys of SSH' danger)
Check 'encrypted' (Has file '*\doc3.txt.locked' '*looks encrypted' danger)
Check 'runs by itself' (Has registry '*\Run\silobox-play' '*each time that the user*' care)
Check 'a key of its own' (Has registry 'HKEY_CURRENT_USER\Software\silobox-play\word' 'changes it')
Check 'left' (Has left '*\Run\silobox-play' 'is new*')
Check 'who looks at it' (Has watched '*' '*machine for tests*')
Check 'name' (Has network 'example.org' 'asks for its address*')
Check 'web, before it is encrypted' (Has network 'https://example.com/telemetry?user=me' 'asks the web: GET')
Check 'web, encrypted' (Has network '*:443*' '*for example.com (encrypted)')
Check 'web, what comes' (Has network '*:443*' 'receives')
Check 'datagram' (Has network '203.0.113.9:4567*' '*')
Check 'nobody there' (Has network '203.0.113.9:4568*' '*')
Check 'child' (Has program '*\cmd.exe' '*hello from below*')
Check 'grandchild' (Has program '*\PING.EXE' '*127.0.0.1*')
Check 'who asked' ([bool]($events | Where-Object { $_.kind -eq 'caller' -and $_.calls.Count -gt 3 -and ($_.calls.function -match 'Write|Set|Create|Delete') }))
$packets = [IO.File]::ReadAllBytes("$out\user.json.pcapng")
Check 'packets' ([Text.Encoding]::Latin1.GetString($packets).Contains('datagram'))
$own = (& pwsh -NoProfile -c 'whoami /groups') -match 'S-1-16'
Check 'the test is an administrator' ("$own" -match '12288')
Remove-ItemProperty $run silobox-play -ErrorAction Ignore

Remove-Item $d\* -Force; Fill
Look closed @('--sandbox') 'files,registry,child'
Check 'closed: files are as they were' ((Test-Path $d\old.txt) -and -not (Get-ChildItem $d *.locked))
Check 'closed: nothing left' (-not (Get-ItemProperty $run).'silobox-play')
Check 'closed: it tried' (Has refused '*' '*')

Look elevated @('--elevated') 'lsass,disk'
Check 'memory of others' (Has process '*lsass.exe' '*passwords*' danger)
Check 'a disk is written' (Has device '*' 'writes right in it*' danger)
Check 'orders by hand' (Has device '*' '*orders by hand (SCSI)' care)

Look blinded @('--elevated') 'blind'
Check 'it ends what looks at it' (Has watched '*' 'somebody has ended what looks at it*' danger)
Check 'nothing is left of it' (-not (logman query -ets | Select-String '7c1f3e52|silobox'))

if ($Usb) {
    Look usb @('--elevated') 'usb'
    Check 'USB' (Has usb '*' '*')
}
# Windows takes a while to let go of the disk that was a file.
foreach ($i in 1..20) { try { Remove-Item -Recurse -Force $d -ErrorAction Stop; break } catch { Start-Sleep 1 } }
"$script:bad bad"
exit [int]($script:bad -gt 0)
