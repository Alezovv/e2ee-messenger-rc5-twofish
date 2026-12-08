@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\run_client.ps1"
if %ERRORLEVEL% neq 0 (
    echo.
    echo [ERROR] Ошибка запуска клиента.
    pause
)
