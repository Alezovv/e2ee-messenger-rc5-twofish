# Запуск только сервера (для подключения с разных устройств в одной сети)
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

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

Write-Host "[1/3] Остановка старого процесса сервера и сборка..." -ForegroundColor Yellow
Stop-Process -Name "CryptoCourseWork.Server" -Force -ErrorAction SilentlyContinue
dotnet build "$solutionDir\CryptoCourseWork.Server\CryptoCourseWork.Server.csproj" -c Debug --nologo -v q
if ($LASTEXITCODE -ne 0) {
    Write-Error "Ошибка при сборке сервера!"
}

Write-Host "[2/3] Проверка и запуск RabbitMQ (docker compose up -d)..." -ForegroundColor Yellow
$composeFile = Join-Path $solutionDir "docker-compose.yml"
if ((Get-Command docker -ErrorAction SilentlyContinue) -and (Test-Path $composeFile)) {
    try {
        Push-Location $solutionDir
        cmd /c "docker compose up -d >nul 2>&1"
        Pop-Location
    } catch {
        try { Pop-Location } catch {}
    }
}

Write-Host "[3/3] Запуск сервера в режиме локальной сети (HTTPS 5051, UDP 5052)..." -ForegroundColor Green
Write-Host "Если другое устройство не может подключиться, разрешите порты TCP 5051 и UDP 5052 в брандмауэре Windows (от администратора):" -ForegroundColor DarkYellow
Write-Host '  netsh advfirewall firewall add rule name="CryptoMessenger TCP 5051" dir=in action=allow protocol=TCP localport=5051 && netsh advfirewall firewall add rule name="CryptoMessenger UDP 5052" dir=in action=allow protocol=UDP localport=5052' -ForegroundColor Gray
Write-Host ""

$env:ASPNETCORE_ENVIRONMENT = "Development"
$serverExe = "$solutionDir\CryptoCourseWork.Server\bin\Debug\net10.0\CryptoCourseWork.Server.exe"
Push-Location "$solutionDir\CryptoCourseWork.Server"
try {
    & $serverExe
} finally {
    Pop-Location
}
