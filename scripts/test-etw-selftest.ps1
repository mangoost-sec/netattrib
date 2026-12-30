#Requires -Version 5.1
# Offline only. Parse and import helper definitions, never execute the monitor script.
$ErrorActionPreference = 'Stop'
$errors = $null
$scriptPath = Join-Path $PSScriptRoot 'etw-selftest.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$null,[ref]$errors)
if ($errors) { throw $errors[0] }
foreach ($fn in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
$base = Join-Path $env:TEMP ("O'Brien offline " + [guid]::NewGuid())
New-Item -ItemType Directory -Path $base | Out-Null
try {
    $one = New-Workspace $base
    $two = New-Workspace $base
    if ($one -eq $two -or @(Get-ChildItem -LiteralPath $two -Force).Count) { throw 'not fresh' }
    $child = Join-Path $one 'offline child.ps1'
    Write-Child $child
    $null = [Management.Automation.Language.Parser]::ParseFile($child,[ref]$null,[ref]$errors)
    if ($errors) { throw $errors[0] }
    # Replace network code entirely with an inert argument probe.
    'param($TargetHost, $Report); if ($TargetHost -ne "example.com") {exit 2}; @{pid=$PID}|ConvertTo-Json|Set-Content -LiteralPath $Report -Encoding UTF8' | Set-Content -LiteralPath $child -Encoding UTF8
    $report = Join-Path $two 'child report.json'
    $p = Start-Process powershell.exe -NoNewWindow -Wait -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-File',(Quote-File $child),'example.com',(Quote-File $report))
    if ($p.ExitCode -ne 0 -or (Read-Report $report $p.Id).pid -ne $p.Id) {throw 'argument mismatch'}
    $rejected=$false
    try { Read-Report $report 0 } catch { $rejected=$true }
    if (-not $rejected) {throw 'stale child accepted'}
    $unicode = [string][char]0x0416 + [char]0x00E9
    [IO.File]::WriteAllText($report, ('{"text":"' + $unicode + '"}'), [Text.UTF8Encoding]::new($false))
    if ((Read-Utf8 $report | ConvertFrom-Json).text -cne $unicode) {throw 'UTF8 mismatch'}
    'PASS: PS syntax, fresh workspace, child arguments, PID and BOM-free UTF-8'
} finally {Remove-Item -LiteralPath $base -Recurse -Force}
