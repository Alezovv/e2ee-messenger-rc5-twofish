@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\run_server.ps1"
if %ERRORLEVEL% neq 0 (
    echo.
    echo [ERROR] Ошибка запуска сервера.
    pause
)
