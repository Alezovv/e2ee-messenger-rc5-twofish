# Запуск одного окна клиента (удобно на втором устройстве в локальной сети)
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

Write-Host "Сборка и запуск клиента CryptoMessenger..." -ForegroundColor Cyan
dotnet build "$solutionDir\CryptoCourseWork.Client\CryptoCourseWork.Client.csproj" -c Debug --nologo -v q
if ($LASTEXITCODE -ne 0) {
    Write-Error "Ошибка при сборке клиента!"
}

$clientExe = "$solutionDir\CryptoCourseWork.Client\bin\Debug\net10.0\CryptoCourseWork.Client.exe"
Start-Process $clientExe -WorkingDirectory "$solutionDir\CryptoCourseWork.Client"
Write-Host "Клиент запущен! Нажмите «Найти» в поле адреса сервера или введите IP сервера (например https://192.168.x.x:5051)." -ForegroundColor Green
Start-Sleep -Seconds 1
