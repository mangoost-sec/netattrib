<#
.SYNOPSIS
Builds netattrib in release mode and packages it for a GitHub release.

.DESCRIPTION
Writes into dist\, replacing only the selected version's files:
  netattrib-v<version>-windows-x64.zip         netattrib.exe, README.md, README_RU.md, LICENSE
  netattrib-v<version>-windows-x64.zip.sha256  "<sha256>  <zip name>" (sha256sum format, so both
                                               `sha256sum -c` and Get-FileHash can check it)
The version and package ID come from Cargo metadata. Only the AMD64 executable reported by
this locked build is eligible. Use -Frozen to additionally prohibit network access.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File scripts\package-release.ps1
#>
[CmdletBinding()]
param([switch]$Frozen)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$previousEncoding = [Console]::OutputEncoding
Push-Location $root
try {
    # Cargo emits UTF-8 JSON, including absolute paths that may not be ASCII.
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $lock = @('--locked')
    if ($Frozen) { $lock += '--frozen' }
    $metadata = & cargo metadata @lock --no-deps --format-version 1
    if ($LASTEXITCODE -ne 0) { throw "cargo metadata failed (exit code $LASTEXITCODE)" }
    $packages = @((($metadata -join "`n") | ConvertFrom-Json).packages | Where-Object { $_.name -ceq 'netattrib' })
    if ($packages.Count -ne 1 -or !$packages[0].id -or !$packages[0].version) { throw 'Expected one netattrib package' }
    $package = $packages[0]
    $version = $package.version
    $name = "netattrib-v$version-windows-x64"

    Write-Host "Building netattrib $version (release)..."
    # Windows PowerShell 5.1 may treat native stderr as errors under Stop.
    # Only stdout carries Cargo messages; check the exit code before trusting any.
    $ErrorActionPreference = 'Continue'
    $messages = & cargo build @lock --release --target x86_64-pc-windows-msvc --message-format=json-render-diagnostics
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "cargo build failed (exit code $code)" }
    $matchesFound = @(foreach ($line in $messages) {
        $msg = $line | ConvertFrom-Json
        if ($msg.reason -ceq 'compiler-artifact' -and $msg.package_id -ceq $package.id -and
            $msg.target.name -ceq 'netattrib' -and $msg.target.kind -ccontains 'bin' -and $msg.executable) {
            $msg.executable
        }
    })
    if ($matchesFound.Count -ne 1) { throw "Expected one netattrib executable, found $($matchesFound.Count)" }
    $exe = $matchesFound[0]
    if (-not [IO.Path]::IsPathRooted($exe) -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw "Missing Cargo executable: $exe"
    }
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($exe))
    try {
        if ($reader.ReadUInt16() -ne 0x5A4D) { throw 'Missing MZ header' }
        $reader.BaseStream.Position = 0x3c
        $offset = $reader.ReadUInt32()
        $reader.BaseStream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550) { throw 'Missing PE header' }
        if ($reader.ReadUInt16() -ne 0x8664) { throw 'Cargo executable is not AMD64' }
    }
    finally { $reader.Dispose() }
    $reported = & $exe --version
    if ($LASTEXITCODE -ne 0) { throw "netattrib --version failed (exit code $LASTEXITCODE)" }
    $reported = ($reported -join ' ').Trim()
    if ($reported -cne "netattrib $version") {
        throw "The built exe reports '$reported', expected 'netattrib $version'"
    }

    $files = @($exe) + (@('README.md', 'README_RU.md', 'LICENSE') |
        ForEach-Object { Join-Path $root $_ })
    foreach ($f in $files) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "Missing $f" }
    }

    $dist = Join-Path $root 'dist'
    New-Item -ItemType Directory -Path $dist -Force | Out-Null

    # The four files sit at the root of the archive.
    $zip = Join-Path $dist "$name.zip"
    Compress-Archive -LiteralPath $files -DestinationPath $zip -CompressionLevel Optimal -Force

    # .NET directly rather than Get-FileHash: Windows PowerShell started from PowerShell 7
    # inherits its module path and may fail to load the module Get-FileHash lives in.
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($zip)
    try {
        $hash = -join ($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('x2') })
    }
    finally {
        $stream.Dispose()
        $sha.Dispose()
    }
    $sumFile = "$zip.sha256"
    [System.IO.File]::WriteAllText($sumFile, "$hash  $name.zip`n", [System.Text.Encoding]::ASCII)

    Write-Host ''
    Write-Host "Package: $zip ($((Get-Item $zip).Length) bytes)"
    Write-Host "SHA-256: $hash"
    Write-Host "Written: $sumFile"
}
finally {
    [Console]::OutputEncoding = $previousEncoding
    Pop-Location
}
