@echo off
rem CTF toolbox launcher with console (for troubleshooting)
setlocal
cd /d "%~dp0"
chcp 65001 >nul
python -m ctfbox
if errorlevel 1 pause
