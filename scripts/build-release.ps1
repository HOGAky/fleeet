# Сборка release-версии со встроенным в сервер agent.exe:
# сначала собирается агент, он копируется в server/resources, затем собирается сервер —
# build.rs встраивает агента внутрь fleetcontrol-server.exe. Результат: один серверный
# exe, который может сам устанавливать агенты на другие ПК без дополнительных файлов.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not (Test-Path (Join-Path $root "Cargo.toml"))) {
    # fallback: скрипт запущен из корня репозитория
    $root = (Get-Location).Path
}
Set-Location $root

Write-Host "1/3: сборка агента..."
cargo build --release -p fleetcontrol-agent
if ($LASTEXITCODE -ne 0) { throw "agent build failed" }

Write-Host "2/3: копирование agent.exe в ресурсы сервера..."
$resources = Join-Path $root "server\resources"
New-Item -ItemType Directory -Force -Path $resources | Out-Null
Copy-Item -Force (Join-Path $root "target\release\fleetcontrol-agent.exe") (Join-Path $resources "agent.exe")

Write-Host "3/3: сборка сервера с встроенным агентом..."
cargo build --release -p fleetcontrol-server
if ($LASTEXITCODE -ne 0) { throw "server build failed" }

Write-Host ""
Write-Host "Готово: target\release\fleetcontrol-server.exe — самодостаточный сервер."
Write-Host "Запустите его на машине администратора от имени администратора:"
Write-Host "он сам установится в Program Files, откроет порт и настроит автозапуск."
Write-Host "Установка агентов — вкладка «Сеть» в GUI: сканирование и удалённая установка."
