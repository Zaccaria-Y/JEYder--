@echo off
rem CTF toolbox one-click launcher
setlocal
cd /d "%~dp0"

if not exist "launcher.pyw" (
    echo [ERROR] launcher.pyw not found in %~dp0
    pause
    exit /b 1
)

rem 1) pythonw on PATH (no console window)
where pythonw.exe >nul 2>nul
if not errorlevel 1 (
    start "" pythonw.exe "%~dp0launcher.pyw"
    exit /b 0
)

rem 2) official py launcher
where pyw.exe >nul 2>nul
if not errorlevel 1 (
    start "" pyw.exe -3 "%~dp0launcher.pyw"
    exit /b 0
)

rem 3) last resort: console python, keep window open on failure
where python.exe >nul 2>nul
if not errorlevel 1 (
    python "%~dp0launcher.pyw"
    if errorlevel 1 pause
    exit /b %errorlevel%
)

echo [ERROR] Python 3.9+ not found.
echo Install it from https://www.python.org/downloads/
echo Remember to enable "Add python.exe to PATH" and tcl/tk.
pause
exit /b 1
