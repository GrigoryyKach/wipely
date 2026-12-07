# Starts Windows Sandbox, runs every Wipely scenario inside it, waits for the reports, prints a summary
# and closes the Sandbox. One command:
#
#   .\testbed\run-sandbox.ps1            (add -Rebuild to rebuild the test installers first)
#
# Needs the release build (cargo build --release) and Windows Sandbox enabled. Nothing runs on the host
# except WindowsSandbox.exe; the removals happen inside the throwaway VM.

param(
    [switch]$Rebuild,
    [int]$TimeoutMinutes = 25,
    [string[]]$Only = @()
)

$ErrorActionPreference = 'Stop'
$testbed = Split-Path -Parent $MyInvocation.MyCommand.Path
$project = Split-Path -Parent $testbed
$build = Join-Path $project 'target\release'
$out = Join-Path $testbed 'out'
$results = Join-Path $testbed 'results'

if ($Rebuild -or -not (Test-Path (Join-Path $out 'BluefinMark.msi'))) { & (Join-Path $testbed 'build-testbed.ps1') }
foreach ($f in 'Wipely.exe', 'WipelyHelper.exe') {
    if (-not (Test-Path (Join-Path $build $f))) { throw "$f is missing: run cargo build --release first." }
}
if (-not (Get-Command WindowsSandbox.exe -ErrorAction SilentlyContinue)) { throw 'Windows Sandbox is not enabled.' }
if (Get-Process WindowsSandbox, WindowsSandboxClient -ErrorAction SilentlyContinue) { throw 'A Windows Sandbox is already running. Close it first.' }

if (Test-Path $results) { Get-ChildItem $results -Force | Remove-Item -Recurse -Force } else { New-Item -ItemType Directory $results | Out-Null }
New-Item -ItemType Directory -Force $results | Out-Null

$cfg = (Get-Content (Join-Path $testbed 'wipely.wsb') -Raw).Replace('{{BUILD}}', $build).Replace('{{TESTBED}}', $testbed).Replace('{{RESULTS}}', $results)
# Accept both `-Only a,b` and `-Only "a,b"`: the Sandbox script gets one comma-separated list either way.
$Only = @($Only | ForEach-Object { $_ -split '[,;\s]+' } | Where-Object { $_ })
if ($Only.Count -gt 0) {
    $cfg = $cfg.Replace('run-scenarios.ps1</Command>', 'run-scenarios.ps1 -Only ' + ($Only -join ',') + '</Command>')
}
$wsb = Join-Path $out 'run.wsb'
Set-Content -Path $wsb -Value $cfg -Encoding utf8

Write-Host 'Starting Windows Sandbox...'
Start-Process WindowsSandbox.exe -ArgumentList "`"$wsb`""

$flag = Join-Path $results 'done.flag'
$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
while (-not (Test-Path $flag)) {
    if ((Get-Date) -gt $deadline) { Write-Warning 'Timed out waiting for the Sandbox.'; break }
    Start-Sleep -Seconds 5
}

# Close only the Sandbox we started (it is a throwaway VM; nothing in it needs saving).
Get-Process WindowsSandbox, WindowsSandboxClient, WindowsSandboxRemoteSession -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

$summaryFile = Join-Path $results 'summary.json'
if (-not (Test-Path $summaryFile)) { Write-Host 'No summary was written. See testbed\results\transcript.txt'; exit 2 }
$s = Get-Content $summaryFile -Raw | ConvertFrom-Json
$s | ForEach-Object {
    $mark = if ($_.passed) { 'PASS' } else { 'FAIL' }
    '{0}  {1,-20} {2} checks {3}' -f $mark, $_.scenario, $_.checks, ($_.failed -join '; ')
}
$bad = @($s | Where-Object { -not $_.passed }).Count
Write-Host ("{0} of {1} scenarios passed. Reports: {2}" -f (@($s).Count - $bad), @($s).Count, $results)
exit ([int]($bad -gt 0))
