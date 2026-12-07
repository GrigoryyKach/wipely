# Runs INSIDE Windows Sandbox only (started by the logon command in wipely.wsb).
# It installs the test apps, runs every Wipely scenario headless, and writes JSON reports to C:\results.
# It refuses to run anywhere else: the scenarios remove things for real.

param(
    [string[]]$Only = @(),
    [string]$Results = 'C:\results',
    [string]$Build = 'C:\wipely-build',
    [string]$Testbed = 'C:\testbed'
)

$ErrorActionPreference = 'Continue'
if ($env:USERNAME -ne 'WDAGUtilityAccount') {
    Write-Error 'This script runs only inside Windows Sandbox (user WDAGUtilityAccount). Use testbed\run-sandbox.ps1.'
    exit 3
}

New-Item -ItemType Directory -Force $Results | Out-Null
Start-Transcript -Path (Join-Path $Results 'transcript.txt') -Force | Out-Null

$out = Join-Path $Testbed 'out'
$work = 'C:\wipely-run'
New-Item -ItemType Directory -Force $work | Out-Null
# Run from a local copy so the helper and the exe sit together on a normal disk.
Copy-Item (Join-Path $Build 'Wipely.exe') $work -Force
Copy-Item (Join-Path $Build 'WipelyHelper.exe') $work -Force
$wipely = Join-Path $work 'Wipely.exe'

$pf = $env:ProgramFiles
$vendor = 'WipelyTestlab'

function Test-Installed([string]$Dir) { Test-Path (Join-Path $pf "$vendor\$Dir") }

function Install-Bluefin {
    if (Test-Installed 'BluefinMark') { return }
    Start-Process msiexec.exe -ArgumentList '/i', (Join-Path $out 'BluefinMark.msi'), '/qn', '/norestart' -Wait
}
function Install-Cedar {
    if (Test-Installed 'CedarQuill') { return }
    Start-Process (Join-Path $out 'CedarQuill-setup.exe') -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-' -Wait
}
function Install-Dune {
    if (Test-Installed 'DuneHarbor') { return }
    Start-Process (Join-Path $out 'DuneHarbor-setup.exe') -ArgumentList '/S' -Wait
}
function Install-Garnet {
    if (Test-Installed 'GarnetCompass') { return }
    Start-Process (Join-Path $out 'GarnetCompass-setup.exe') -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-' -Wait
}
# A "broken" install: the entry points to an uninstaller that does not exist.
function Install-Ember {
    if (Test-Installed 'EmberLantern') { return }
    $dir = Join-Path $pf "$vendor\EmberLantern"
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item (Join-Path $out 'WipelyTestApp.exe') (Join-Path $dir 'EmberLantern.exe') -Force
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\EmberLantern'
    New-Item -Path $k -Force | Out-Null
    New-ItemProperty $k -Name DisplayName -Value 'Ember Lantern' -Force | Out-Null
    New-ItemProperty $k -Name DisplayVersion -Value '0.9.0' -Force | Out-Null
    New-ItemProperty $k -Name Publisher -Value 'WipelyTestlab Ltd' -Force | Out-Null
    New-ItemProperty $k -Name InstallLocation -Value $dir -Force | Out-Null
    New-ItemProperty $k -Name UninstallString -Value "`"$dir\unins000.exe`"" -Force | Out-Null
    New-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name EmberLantern -Value "`"$dir\EmberLantern.exe`"" -Force | Out-Null
}
# A portable app: no uninstall entry. Not used by the W1 scenarios (it is for the tracked installs of W3).
function Install-Flint {
    $dir = 'C:\Portable\FlintMeadow'
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item (Join-Path $out 'WipelyTestApp.exe') (Join-Path $dir 'FlintMeadow.exe') -Force
    & (Join-Path $dir 'FlintMeadow.exe') --first-run $vendor 'FlintMeadow'
}

$needs = @{
    'dry_run_nochange'  = 'Dune'
    'undo_restores'     = 'Dune'
    'msi_full'          = 'Bluefin'
    'inno_leftovers'    = 'Cedar'
    'nsis_leftovers'    = 'Dune'
    'forced_broken'     = 'Ember'
    'batch_two'         = 'Cedar', 'Dune'
    'locked_file'       = @()
    'planted_restore'   = @()
    'secure_root'       = @()
    'helper_ipc'        = @()
    'regfile_live'      = @()
    'restore_point'     = @()
    'neighbour_survives' = @()
    'cleaner_all'       = @()
    'cleaner_links'     = @()
    'track_inno'        = @()
    'track_nsis'        = @()
    'track_portable'    = @()
    'track_tamper'      = @()
    'track_resume'      = @()
    'track_nojournal'   = @()
    'track_msi'         = @()
    'track_shared'      = @()
}
$order = 'dry_run_nochange', 'undo_restores', 'msi_full', 'inno_leftovers', 'nsis_leftovers', 'forced_broken', 'batch_two', 'locked_file', 'planted_restore', 'secure_root', 'helper_ipc', 'regfile_live', 'restore_point', 'neighbour_survives', 'cleaner_all', 'cleaner_links', 'track_inno', 'track_nsis', 'track_portable', 'track_tamper', 'track_resume', 'track_nojournal', 'track_msi', 'track_shared'
# `-Only a,b` arrives as one string "a,b" when the script is started with -File: split it.
$Only = @($Only | ForEach-Object { $_ -split '[,;\s]+' } | Where-Object { $_ })
if ($Only.Count -gt 0) { $order = $order | Where-Object { $Only -contains $_ } }

Install-Garnet
$summary = @()
foreach ($name in $order) {
    Write-Host "=== $name"
    foreach ($n in $needs[$name]) { & "Install-$n" }
    $report = Join-Path $Results "$name.json"
    Remove-Item $report -ErrorAction SilentlyContinue
    $p = Start-Process $wipely -ArgumentList '--scenario', $name, '--report', "`"$report`"" -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit($(if ($name -eq 'cleaner_all') { 1500000 } elseif ($name -like 'track_*') { 900000 } else { 300000 }))) {
        Write-Host "scenario $name timed out"
        Stop-Process -Id $p.Id -Force
        $summary += [pscustomobject]@{ scenario = $name; passed = $false; note = 'timeout' }
        continue
    }
    Copy-Item (Join-Path $env:ProgramData 'Wipely\Logs') (Join-Path $Results 'logs') -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $report) {
        $j = Get-Content $report -Raw | ConvertFrom-Json
        $failed = @($j.checks | Where-Object { -not $_.ok } | ForEach-Object { $_.name })
        $summary += [pscustomobject]@{ scenario = $name; passed = [bool]$j.passed; checks = @($j.checks).Count; failed = $failed; seconds = $j.seconds }
    } else {
        $summary += [pscustomobject]@{ scenario = $name; passed = $false; note = "no report, exit $($p.ExitCode)" }
    }
}

$summary | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $Results 'summary.json') -Encoding utf8
$summary | Format-Table -AutoSize | Out-String | Write-Host
Stop-Transcript | Out-Null
'done' | Set-Content (Join-Path $Results 'done.flag') -Encoding ascii
