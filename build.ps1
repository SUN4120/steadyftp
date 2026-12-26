# Build script for SteadyFTP (Windows, PowerShell).
# Usage: powershell -ExecutionPolicy Bypass -File build.ps1 [-SkipTests]
param([switch]$SkipTests)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Version = (Select-String -Path "steadyftp\__init__.py" -Pattern '__version__\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
Write-Host "== SteadyFTP v$Version =="

if (-not $SkipTests) {
    Write-Host "Running tests..."
    python -W ignore tests\test_ftp.py
    if ($LASTEXITCODE -ne 0) { throw "Tests failed" }
}

if (Test-Path "build") { Remove-Item -Recurse -Force "build" }
if (Test-Path "dist") { Remove-Item -Recurse -Force "dist" }

Write-Host "Syncing version metadata..."
python scripts\sync_version.py
if ($LASTEXITCODE -ne 0) { throw "Version sync failed" }

Write-Host "Building single-file portable executable..."
python -m PyInstaller --noconfirm --clean --onefile --noconsole `
    --name SteadyFTP `
    --icon "$Root\icon.ico" `
    --version-file "$Root\version_info.txt" `
    --add-data "$Root\steadyftp\webui.html;steadyftp" `
    --add-data "$Root\steadyftp\assets;steadyftp\assets" `
    --hidden-import pystray --hidden-import pystray._win32 `
    --hidden-import PIL.Image --hidden-import PIL.ImageDraw `
    --distpath "$Root\dist" --workpath "$Root\build" --specpath "$Root\build" `
    "$Root\run_steadyftp.py"
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

$exe = "dist\SteadyFTP.exe"
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
"$hash  SteadyFTP-v$Version-win-x64.exe" | Set-Content -Encoding ascii "dist\SHA256SUMS.txt"

# Portable zip: exe + docs
$stage = "build\package"
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item $exe "$stage\SteadyFTP.exe"
Copy-Item "README.md" "$stage\README.md"
Copy-Item "LICENSE" "$stage\LICENSE"
if (Test-Path "docs") {
    Get-ChildItem "docs\*.txt" -ErrorAction SilentlyContinue | Copy-Item -Destination $stage
}
$zip = "dist\SteadyFTP-v$Version-win-x64.zip"
Compress-Archive -Path "$stage\*" -DestinationPath $zip -CompressionLevel Optimal

Write-Host ""
Write-Host "Done:"
Write-Host "  dist\SteadyFTP.exe"
Write-Host "  $zip"
Write-Host "  dist\SHA256SUMS.txt"
Write-Host "SHA256: $hash"
