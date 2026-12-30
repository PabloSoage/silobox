# What programs that are not to be trusted do, for the test of `audit --run`. Only for computers that
# are used for nothing else: play.ps1 FOLDER WHAT...
param($d, [string[]]$what)
if ($what.Count -eq 1) { $what = $what[0] -split ',' }
if ('files' -in $what) {
    'new' | Set-Content "$d\made.txt"; Remove-Item "$d\made.txt"
    Get-Content "$d\letter.txt" | Out-Null
    Remove-Item "$d\old.txt"
    # As those that ask for a ransom do.
    $noise = [byte[]]::new(8192); [Random]::new(1).NextBytes($noise)
    foreach ($i in 1..4) { [IO.File]::WriteAllBytes("$d\doc$i.txt", $noise); Rename-Item "$d\doc$i.txt" "doc$i.txt.locked" }
    Get-ChildItem "$env:USERPROFILE\.ssh" | Get-Content | Out-Null
}
if ('registry' -in $what) {
    Set-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run silobox-play "$d\play.exe"
    New-Item HKCU:\Software\silobox-play -Force | Out-Null
    Set-ItemProperty HKCU:\Software\silobox-play word written
    Test-Path 'HKLM:\SOFTWARE\Oracle\VirtualBox Guest Additions' | Out-Null
}
if ('web' -in $what) {
    Resolve-DnsName example.org -Type A -DnsOnly | Out-Null
    # WinHTTP, encrypted.
    $http = New-Object -ComObject WinHttp.WinHttpRequest.5.1
    try { $http.Open('GET', 'https://example.com/telemetry?user=me', $false); $http.Send(); "web $($http.Status)" } catch { "$_" }
    $udp = [Net.Sockets.UdpClient]::new(); $udp.Send([Text.Encoding]::ASCII.GetBytes('datagram'), 8, '203.0.113.9', 4567) | Out-Null
    # Somebody who does not answer.
    $tcp = [Net.Sockets.TcpClient]::new(); $tcp.ConnectAsync('203.0.113.9', 4568).Wait(1500) | Out-Null; $tcp.Close()
}
if ('child' -in $what) { cmd /c "ping -n 1 127.0.0.1 >nul & echo hello from below" }
if ('lsass' -in $what -or 'disk' -in $what) {
    Add-Type @'
using System; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class K {
 [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] public static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr p, uint c, uint f, IntPtr t);
 [DllImport("kernel32", SetLastError=true)] public static extern bool DeviceIoControl(SafeFileHandle h, uint c, byte[] i, int il, byte[] o, int ol, out int r, IntPtr v);
 [DllImport("kernel32", SetLastError=true)] public static extern bool WriteFile(SafeFileHandle h, byte[] b, int n, out int r, IntPtr v);
 [DllImport("kernel32", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, uint p);
}
'@
}
if ('lsass' -in $what) { "lsass $([K]::OpenProcess(0x1010, $false, (Get-Process lsass).Id))" }
if ('disk' -in $what) {
    # A disk that is a file.
    $v = "$d\disk.vhdx"
    "create vdisk file=$v maximum=64 type=expandable`nselect vdisk file=$v`nattach vdisk" | Set-Content $d\dp.txt; diskpart /s $d\dp.txt
    $n = (Get-Disk | Where-Object BusType -eq 'File Backed Virtual').Number
    if (-not $n) { Get-Disk | Out-String; throw 'there is no disk' }
    $h = [K]::CreateFileW("\\.\PhysicalDrive$n", [uint32]3221225472, 3, 0, 3, 0, 0)
    $b = [byte[]]::new(4096); $r = 0
    "write $([K]::WriteFile($h, $b, 4096, [ref]$r, 0)) $r"
    # INQUIRY, by hand.
    $p = [byte[]]::new(56); $p[0] = 56; $p[6] = 6; $p[8] = 1; $p[12] = 96; $p[16] = 5; $p[24] = 56; $p[36] = 0x12; $p[40] = 96
    $o = [byte[]]::new(256); "by hand $([K]::DeviceIoControl($h, 0x0004D004, $p, 56, $o, 256, [ref]$r, 0)) $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    $h.Close()
    "select vdisk file=$v`ndetach vdisk" | Set-Content $d\dp.txt; diskpart /s $d\dp.txt
}
if ('blind' -in $what) {
    # If another one ends meanwhile, it may list none.
    foreach ($i in 1..5) {
        $all = @(logman query -ets | Select-String '^\{7c1f3e52')
        $all | ForEach-Object { logman stop ($_ -split ' ')[0] -ets }
        if ($all) { break }
        Start-Sleep 1
    }
    Start-Sleep 1
}
if ('usb' -in $what) { python "$PSScriptRoot\..\usb\check.py" orders; python "$PSScriptRoot\..\usb\check.py" reports }
exit 7
