@echo off
setlocal EnableExtensions

cd /d "%~dp0"
set "PROJECT_DIR=%CD%"
set "HOST=127.0.0.1"
set "PORT=8080"
set "URL=http://%HOST%:%PORT%"

echo ==================================================
echo  KESTREL Security Assessment Platform
echo  Project: %PROJECT_DIR%
echo ==================================================

set "PYTHON_CMD="
if exist "%PROJECT_DIR%\.venv\Scripts\python.exe" (
    set "PYTHON_CMD=%PROJECT_DIR%\.venv\Scripts\python.exe"
) else (
    where python >nul 2>&1
    if not errorlevel 1 (
        set "PYTHON_CMD=python"
    ) else (
        where py >nul 2>&1
        if not errorlevel 1 (
            set "PYTHON_CMD=py -3"
        )
    )
)

if "%PYTHON_CMD%"=="" (
    echo [ERROR] Python 3.11+ was not found on PATH and no .venv exists.
    echo Install Python 3.11+ or create .venv, then run START_KESTREL.bat again.
    if not defined KESTREL_NO_PAUSE pause
    exit /b 1
)

echo [1/3] Checking Python runtime and KESTREL dependencies...
%PYTHON_CMD% -c "import sys; assert sys.version_info >= (3, 11), f'Python 3.11+ required, found {sys.version}'; import kestrel, fastapi, uvicorn, typer, httpx, pydantic" >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Missing or incompatible KESTREL dependencies in: %PYTHON_CMD%
    echo Run the following command from the project root and retry:
    echo   %PYTHON_CMD% -m pip install -e ".[dev]"
    if not defined KESTREL_NO_PAUSE pause
    exit /b 1
)

echo [2/3] Checking if %HOST%:%PORT% is available...
%PYTHON_CMD% -c "import socket, sys; s = socket.socket(); s.settimeout(0.5); rc = s.connect_ex(('%HOST%', %PORT%)); s.close(); sys.exit(1 if rc == 0 else 0)"
if errorlevel 1 (
    echo [ERROR] Port %PORT% on %HOST% is already in use.
    echo Another KESTREL instance or local service may already be running at %URL%.
    echo Close the existing process or open %URL% in your browser.
    if not defined KESTREL_NO_PAUSE pause
    exit /b 1
)

echo [3/3] Starting KESTREL dashboard on %URL% ...
if "%KESTREL_NO_BROWSER%"=="1" goto :start_server
start "" /b powershell -NoProfile -WindowStyle Hidden -Command "for($i=0;$i -lt 40;$i++){try{$c=New-Object Net.Sockets.TcpClient('%HOST%',%PORT%);$c.Close();Start-Process '%URL%';break}catch{Start-Sleep -Milliseconds 250}}"

:start_server
echo Press Ctrl+C in this window to stop KESTREL.
%PYTHON_CMD% -m kestrel serve --host %HOST% --port %PORT%
set "EXIT_CODE=%errorlevel%"
if not "%EXIT_CODE%"=="0" (
    echo.
    echo [ERROR] KESTREL exited unexpectedly with code %EXIT_CODE%.
    if not defined KESTREL_NO_PAUSE pause
    exit /b %EXIT_CODE%
)

endlocal
