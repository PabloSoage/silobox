# Writes the licenses of the libraries that go inside the programs for this system to the file $Out.
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$target = $IsLinux ? "$(uname -m)-unknown-linux-gnu" : $IsMacOS ? 'aarch64-apple-darwin' : 'x86_64-pc-windows-msvc'
$programs = $IsLinux ? @('silobox') : @('silobox', 'silobox-gui')
$used = cargo tree ($programs | ForEach-Object { '-p', $_ }) -e normal --target $target --prefix none --format '{p}' --locked |
    ForEach-Object { ($_ -split ' ')[0, 1] -join ' ' } | Sort-Object -Unique
$mit = @'
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit
persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
'@
$text = [Text.StringBuilder]::new("$($programs -join ' and ') contain these libraries.`n")
$packages = (cargo metadata --format-version 1 --locked --filter-platform $target | ConvertFrom-Json).packages
foreach ($package in $packages | Where-Object { $_.source -and "$($_.name) v$($_.version)" -in $used }) {
    $folder = Split-Path $package.manifest_path
    $files = Get-ChildItem $folder -File | Where-Object Name -match '^(LICEN[SC]E|COPYING|NOTICE|UNLICENSE)'
    [void]$text.Append("`n$('=' * 80)`n$($package.name) $($package.version): $($package.license)`n$($package.repository)`n")
    # Those of the letters are with them.
    $files = @($files) + @(Get-ChildItem "$folder/fonts" -Filter *.txt -ErrorAction Ignore) | Where-Object { $_ }
    if (-not ($files | Where-Object Name -match '^(LICEN|COPYING|UNLICENSE)')) {
        # Its package brings no text. It is this one, which all of these allow.
        if ($package.license -notmatch 'MIT') { throw "$($package.name): '$($package.license)' and no text" }
        $authors = if ($package.authors) { $package.authors -join ', ' } else { "the authors of $($package.name)" }
        [void]$text.Append("`n--- MIT`nCopyright (c) $authors`n`n$mit`n")
    }
    foreach ($file in $files) { [void]$text.Append("`n--- $($file.Name)`n$(Get-Content $file -Raw)`n") }
}
[IO.File]::WriteAllText([IO.Path]::GetFullPath($Out, $pwd), $text)
