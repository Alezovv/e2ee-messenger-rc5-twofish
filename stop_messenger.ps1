# PowerShell скрипт остановки всех процессов и окон мессенджера
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host "Остановка всех компонентов мессенджера..." -ForegroundColor Yellow

# 1. Завершение серверных и клиентских процессов
Stop-Process -Name "CryptoCourseWork.Server" -Force -ErrorAction SilentlyContinue
Stop-Process -Name "CryptoCourseWork.Client" -Force -ErrorAction SilentlyContinue

# 2. Завершение окон командных строк лаунчера, сервера и консолей
$targets = Get-Process -Name cmd, conhost, powershell, pwsh -ErrorAction SilentlyContinue |
    Where-Object { 
        $_.Id -ne $PID -and (
            $_.MainWindowTitle -like "*Crypto*" -or 
            $_.MainWindowTitle -like "*Launcher*"
        )
    }

if ($targets) {
    $targets | Stop-Process -Force -ErrorAction SilentlyContinue
}

Write-Host "Все процессы и окна успешно закрыты!" -ForegroundColor Green
Start-Sleep -Milliseconds 600
