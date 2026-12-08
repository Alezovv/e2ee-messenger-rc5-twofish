@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\run_messenger.ps1"
if %ERRORLEVEL% neq 0 (
    echo.
    echo [ERROR] An error occurred while launching.
    pause
)
