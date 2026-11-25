@echo off
REM One-click start for SecAssist: installs Node (if missing) + deps, then opens the app.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1"
pause
