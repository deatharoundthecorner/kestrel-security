$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $Root

$Python = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Python)) { $Python = "python" }

$Common = @(
  "--noconfirm", "--clean", "--paths", $Root,
  "--hidden-import", "kestrel.api",
  "--hidden-import", "reportlab",
  "--add-data", "ui;ui", "--add-data", "wordlists;wordlists",
  "--collect-all", "keyring"
)

& $Python -m PyInstaller @Common --onedir --windowed --name Kestrel-Portable `
  --hidden-import PySide6.QtWebEngineWidgets `
  --hidden-import PySide6.QtWebEngineCore scripts\kestrel_desktop.py
if ($LASTEXITCODE -ne 0) { throw "Portable desktop build failed." }

& $Python -m PyInstaller @Common --onedir --console --name kestrel-cli scripts\kestrel_cli.py
if ($LASTEXITCODE -ne 0) { throw "Portable CLI build failed." }

Write-Host "Built portable distributions:"
Write-Host "  Desktop: dist\Kestrel-Portable\Kestrel-Portable.exe"
Write-Host "  CLI:     dist\kestrel-cli\kestrel-cli.exe"
