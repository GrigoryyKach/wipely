# Builds the Wipely test bed on the host: the dummy app and the test installers.
# Nothing here installs anything. The installers are only built; they run inside Windows Sandbox.
#
#   .\testbed\build-testbed.ps1
#
# Tools are fetched once into testbed\tools and checked against pinned SHA-256 hashes.
# WiX v4 is a dotnet local tool (testbed\.config\dotnet-tools.json, version pinned).

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$tools = Join-Path $root 'tools'
$dl = Join-Path $tools 'dl'
$out = Join-Path $root 'out'
New-Item -ItemType Directory -Force $dl, $out | Out-Null

$pins = @(
    @{ Name = 'inno.nupkg'; Url = 'https://www.nuget.org/api/v2/package/Tools.InnoSetup/6.2.2'; Sha256 = '15f31f2524d9b62f7bb228ff60ed1437cda566cadb7a9eb760e83d4cc24fbc9f'; Dir = 'inno' },
    @{ Name = 'nsis.zip'; Url = 'https://sourceforge.net/projects/nsis/files/NSIS%203/3.10/nsis-3.10.zip/download'; Sha256 = 'fcdce3229717a2a148e7cda0ab5bdb667f39d8fb33ede1da8dabc336bd5ad110'; Dir = 'nsis' }
)
foreach ($p in $pins) {
    $file = Join-Path $dl $p.Name
    if (-not (Test-Path $file)) {
        Write-Host "Downloading $($p.Name)"
        Invoke-WebRequest -Uri $p.Url -OutFile $file -UseBasicParsing
    }
    $hash = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $p.Sha256) { throw "Hash mismatch for $($p.Name): $hash" }
    $dest = Join-Path $tools $p.Dir
    if (-not (Test-Path $dest)) {
        Write-Host "Extracting $($p.Name)"
        Expand-Archive -Path $file -DestinationPath $dest -Force
    }
}
$iscc = Join-Path $tools 'inno\tools\ISCC.exe'
$makensis = Join-Path $tools 'nsis\nsis-3.10\makensis.exe'

# 1. The dummy app.
Write-Host 'Building WipelyTestApp.exe'
Push-Location (Join-Path $root 'testapp')
cargo build --release
if ($LASTEXITCODE -ne 0) { throw 'testapp build failed' }
Pop-Location
$app = Join-Path $root 'testapp\target\release\WipelyTestApp.exe'
Copy-Item $app (Join-Path $out 'WipelyTestApp.exe') -Force
$appOut = Join-Path $out 'WipelyTestApp.exe'

# 2. MSI (WiX v4).
Write-Host 'Building BluefinMark.msi'
Push-Location $root
dotnet tool restore | Out-Null
dotnet wix build -arch x64 -d "AppExe=$appOut" -o (Join-Path $out 'BluefinMark.msi') (Join-Path $root 'installers\msi\BluefinMark.wxs')
if ($LASTEXITCODE -ne 0) { throw 'wix build failed' }
Pop-Location

# 3. Inno Setup: Cedar Quill and the neighbour Garnet Compass.
foreach ($n in 'CedarQuill', 'GarnetCompass') {
    Write-Host "Building $n-setup.exe"
    & $iscc "/DAppExe=$appOut" "/Q" (Join-Path $root "installers\inno\$n.iss")
    if ($LASTEXITCODE -ne 0) { throw "iscc failed for $n" }
}

# 4. NSIS: Dune Harbor.
Write-Host 'Building DuneHarbor-setup.exe'
& $makensis /V2 "/DAPPEXE=$appOut" (Join-Path $root 'installers\nsis\DuneHarbor.nsi')
if ($LASTEXITCODE -ne 0) { throw 'makensis failed' }

# 5. Hashes of everything we built, for the report.
Get-ChildItem $out -File | ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name } | Set-Content (Join-Path $out 'SHA256SUMS.txt') -Encoding ascii
Write-Host 'Done:'
Get-ChildItem $out -File | Format-Table Name, Length -AutoSize
