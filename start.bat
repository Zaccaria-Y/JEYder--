@echo off
rem 无终端启动：优先走 VBS（推荐直接双击 启动.vbs）
start "" wscript.exe "%~dp0启动.vbs"
exit /b 0
