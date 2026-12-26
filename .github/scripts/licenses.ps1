# Writes the licenses of the libraries that go inside the programs for this system to the file $Out.
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$target, $programs = if ($IsLinux) { 'x86_64-unknown-linux-gnu', @('silobox') } else { 'x86_64-pc-windows-msvc', @('silobox', 'silobox-gui') }
$used = cargo tree ($programs | ForEach-Object { '-p', $_ }) -e normal --target $target --prefix none --format '{p}' --locked |
    ForEach-Object { ($_ -split ' ')[0, 1] -join ' ' } | Sort-Object -Unique
$text = [Text.StringBuilder]::new("$($programs -join ' and ') contain these libraries.`n")
$packages = (cargo metadata --format-version 1 --locked --filter-platform $target | ConvertFrom-Json).packages
foreach ($package in $packages | Where-Object { $_.source -and "$($_.name) v$($_.version)" -in $used }) {
    $folder = Split-Path $package.manifest_path
    $files = Get-ChildItem $folder -File | Where-Object Name -match '^(LICEN[SC]E|COPYING|NOTICE|UNLICENSE)'
    [void]$text.Append("`n$('=' * 80)`n$($package.name) $($package.version): $($package.license)`n$($package.repository)`n")
    if (-not $files) { "$($package.name): no license file, only '$($package.license)'" }
    foreach ($file in $files) { [void]$text.Append("`n--- $($file.Name)`n$(Get-Content $file -Raw)`n") }
}
[IO.File]::WriteAllText([IO.Path]::GetFullPath($Out, $pwd), $text)
