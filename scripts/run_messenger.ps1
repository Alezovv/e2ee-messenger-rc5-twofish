# PowerShell скрипт запуска E2E Мессенджера (RabbitMQ + Сервер [LAN + Local] + 2 Клиента)
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "   Запуск E2E Мессенджера (RabbitMQ + Сервер LAN + 2 Клиента)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$parentDir = Split-Path -Parent $scriptDir
if (Test-Path "$scriptDir\CryptoCourseWork.slnx") {
    $solutionDir = $scriptDir
} elseif (Test-Path "$parentDir\CryptoCourseWork.slnx") {
    $solutionDir = $parentDir
} elseif (Test-Path "$scriptDir\CryptoCourseWork\CryptoCourseWork.slnx") {
    $solutionDir = "$scriptDir\CryptoCourseWork"
} else {
    Write-Error "Не найден файл CryptoCourseWork.slnx!"
}

Write-Host "[1/6] Остановка старых процессов и окон..." -ForegroundColor Yellow
Stop-Process -Name "CryptoCourseWork.Server" -Force -ErrorAction SilentlyContinue
Stop-Process -Name "CryptoCourseWork.Client" -Force -ErrorAction SilentlyContinue
Get-Process -Name cmd,conhost -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like "*Crypto*" } | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host "[2/6] Проверка и запуск RabbitMQ (docker compose up -d)..." -ForegroundColor Yellow
$composeFile = Join-Path $solutionDir "docker-compose.yml"
if ((Get-Command docker -ErrorAction SilentlyContinue) -and (Test-Path $composeFile)) {
    try {
        Push-Location $solutionDir
        cmd /c "docker compose up -d >nul 2>&1"
        Pop-Location
    } catch {
        try { Pop-Location } catch {}
        Write-Host "  [Предупреждение] Не удалось запустить Docker Compose: $($_.Exception.Message)" -ForegroundColor DarkYellow
    }
}

$rabbitReady = $false
for ($i = 0; $i -lt 10; $i++) {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect("127.0.0.1", 5672, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(500, $false) -and $tcp.Connected) {
            $rabbitReady = $true
            $tcp.Close()
            break
        }
        $tcp.Close()
    } catch {}
    Start-Sleep -Milliseconds 500
}

if ($rabbitReady) {
    Write-Host "  -> RabbitMQ готов на localhost:5672" -ForegroundColor Green
} else {
    Write-Host "  -> RabbitMQ (localhost:5672) недоступен: сервер запустится в резервном In-Memory режиме" -ForegroundColor DarkYellow
}

Write-Host "[3/6] Сборка решения..." -ForegroundColor Yellow
dotnet build "$solutionDir\CryptoCourseWork.slnx" -c Debug --nologo -v q
if ($LASTEXITCODE -ne 0) {
    Write-Error "Ошибка при сборке проекта!"
}

Write-Host "[4/6] Запуск Сервера (https://0.0.0.0:5051 + UDP 5052)..." -ForegroundColor Green
$env:ASPNETCORE_ENVIRONMENT = "Development"
$serverExe = "$solutionDir\CryptoCourseWork.Server\bin\Debug\net10.0\CryptoCourseWork.Server.exe"
Start-Process cmd.exe -ArgumentList "/c title Crypto Server [HTTPS 5051 LAN] && `"$serverExe`"" -WorkingDirectory "$solutionDir\CryptoCourseWork.Server"

Start-Sleep -Seconds 2

$brokerBanner = if ($rabbitReady) { "RabbitMQ (персистентный брокер)" } else { "Degraded In-Memory (брокер не найден)" }

Write-Host "[5/6] Запуск Клиента 1..." -ForegroundColor Green
$clientExe = "$solutionDir\CryptoCourseWork.Client\bin\Debug\net10.0\CryptoCourseWork.Client.exe"
Start-Process $clientExe -WorkingDirectory "$solutionDir\CryptoCourseWork.Client"

Start-Sleep -Seconds 1

Write-Host "[6/6] Запуск Клиента 2..." -ForegroundColor Green
Start-Process $clientExe -WorkingDirectory "$solutionDir\CryptoCourseWork.Client"

$lanIps = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" -and $_.PrefixOrigin -ne "WellKnown" } |
    Select-Object -ExpandProperty IPAddress -Unique

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "   Все компоненты успешно запущены!" -ForegroundColor Cyan
Write-Host "   - Режим брокера: $brokerBanner" -ForegroundColor White
Write-Host "   - Локальный адрес сервера: https://localhost:5051" -ForegroundColor White
foreach ($ip in $lanIps) {
    Write-Host "   - Адрес для других устройств в сети: https://$ip`:5051" -ForegroundColor Green
}
Write-Host "   - На другом ПК запустите run_client.bat и нажмите «Найти»" -ForegroundColor White
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Для быстрой остановки всех окон запустите stop_messenger.bat" -ForegroundColor Gray
Start-Sleep -Seconds 2
