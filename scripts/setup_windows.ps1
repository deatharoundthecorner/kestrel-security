param(
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\Kestrel"),
  [switch]$NoDesktopShortcut
)
$ErrorActionPreference = "Stop"
$Source = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ($Source -eq (Resolve-Path $InstallDir -ErrorAction SilentlyContinue).Path) {
  throw "InstallDir must not be the source project directory."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
robocopy $Source $InstallDir /E /XD .git .venv __pycache__ .pytest_cache artifacts dist build `
  /XF kestrel.db kestrel.db-shm kestrel.db-wal .env
if ($LASTEXITCODE -ge 8) { throw "Project copy failed with robocopy exit code $LASTEXITCODE." }

$Python = Get-Command py -ErrorAction SilentlyContinue
if ($Python) { & py -3 -m venv (Join-Path $InstallDir ".venv") }
else { & python -m venv (Join-Path $InstallDir ".venv") }
if ($LASTEXITCODE -ne 0) { throw "Python 3.11+ is required to create the Kestrel environment." }

$VenvPython = Join-Path $InstallDir ".venv\Scripts\python.exe"
& $VenvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed." }
& $VenvPython -m pip install -e "${InstallDir}[desktop]"
if ($LASTEXITCODE -ne 0) { throw "Kestrel installation failed." }

$Scripts = Join-Path $InstallDir ".venv\Scripts"
$Shell = New-Object -ComObject WScript.Shell
$StartMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Kestrel"
New-Item -ItemType Directory -Force -Path $StartMenu | Out-Null
$DesktopTarget = Join-Path $Scripts "kestrel-desktop.exe"
$CliTarget = Join-Path $Scripts "kestrel.exe"
$ShortcutPaths = @((Join-Path $StartMenu "Kestrel.lnk"))
if (-not $NoDesktopShortcut) {
  $ShortcutPaths += Join-Path ([Environment]::GetFolderPath("Desktop")) "Kestrel.lnk"
}
foreach ($ShortcutPath in $ShortcutPaths) {
  $Shortcut = $Shell.CreateShortcut($ShortcutPath)
  $Shortcut.TargetPath = $DesktopTarget
  $Shortcut.WorkingDirectory = $InstallDir
  $Shortcut.Description = "Kestrel local security assessment dashboard"
  $Shortcut.Save()
}

Write-Host "Kestrel installed in $InstallDir"
Write-Host "Desktop app: $DesktopTarget"
Write-Host "CLI: $CliTarget"
Write-Host "Rerun this script to update Kestrel while preserving its user data."
