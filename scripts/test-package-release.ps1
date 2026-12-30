# Windows PowerShell 5.1 regression: the default output contains a different, same-version PE.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("netattrib package " + [guid]::NewGuid())
$oldTarget = $env:CARGO_TARGET_DIR
$oldOffline = $env:CARGO_NET_OFFLINE
New-Item -ItemType Directory -Path $tmp | Out-Null
Push-Location $tmp
try {
    foreach ($item in '.cargo','Cargo.toml','Cargo.lock','build.rs','assets','src','scripts','README.md','README_RU.md','LICENSE') {
        Copy-Item -LiteralPath (Join-Path $root $item) -Destination $tmp -Recurse
    }
    $version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
    $env:CARGO_NET_OFFLINE = 'true'
    $env:CARGO_TARGET_DIR = Join-Path $tmp 'redirected build'
    New-Item -ItemType Directory -Path 'target\release' | Out-Null
    $stale = Join-Path $tmp 'target\release\netattrib.exe'
    Set-Content -Path stale.rs -Encoding Ascii -Value ('fn main() { println!("netattrib ' + $version + '"); }')
    & rustc.exe --target x86_64-pc-windows-msvc stale.rs -o $stale
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build stale test fixture' }
    & .\scripts\package-release.ps1 -Frozen
    $fresh = Join-Path $env:CARGO_TARGET_DIR 'x86_64-pc-windows-msvc\release\netattrib.exe'
    $zip = Join-Path $tmp "dist\netattrib-v$version-windows-x64.zip"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, (Join-Path $tmp 'unpacked'))
    $zipped = (Get-FileHash -LiteralPath 'unpacked\netattrib.exe').Hash
    $expected = (Get-FileHash -LiteralPath $fresh).Hash
    $previous = (Get-FileHash -LiteralPath $stale).Hash
    Write-Host "PowerShell $($PSVersionTable.PSVersion) stale=$previous fresh=$expected zipped=$zipped"
    if ($zipped -eq $previous -or $zipped -ne $expected) { throw 'ZIP does not contain the fresh Cargo artifact' }
    $sum = (Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant()
    if ([IO.File]::ReadAllText("$zip.sha256") -cne "$sum  $([IO.Path]::GetFileName($zip))`n") { throw 'Incorrect ZIP checksum' }
}
finally {
    Pop-Location
    $env:CARGO_TARGET_DIR = $oldTarget
    $env:CARGO_NET_OFFLINE = $oldOffline
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
