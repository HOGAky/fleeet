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

Write-Host "1/4: сборка агента..."
cargo build --release -p fleetcontrol-agent
if ($LASTEXITCODE -ne 0) { throw "agent build failed" }

Write-Host "2/4: копирование agent.exe в ресурсы сервера..."
$resources = Join-Path $root "server\resources"
New-Item -ItemType Directory -Force -Path $resources | Out-Null
Copy-Item -Force (Join-Path $root "target\release\fleetcontrol-agent.exe") (Join-Path $resources "agent.exe")

Write-Host "3/4: сборка сервера с встроенным агентом..."
cargo build --release -p fleetcontrol-server
if ($LASTEXITCODE -ne 0) { throw "server build failed" }

Write-Host "4/4: сборка приложения оператора..."
cargo build --release -p fleetcontrol-operator
if ($LASTEXITCODE -ne 0) { throw "operator build failed" }

Write-Host ""
Write-Host "Готово:"
Write-Host "  target\release\fleetcontrol-server.exe   — самодостаточный сервер (со встроенным агентом)."
Write-Host "  target\release\fleetcontrol-agent.exe    — отдельный бинарь агента (для обновлений)."
Write-Host "  target\release\fleetcontrol-operator.exe — пульт оператора (удалённое управление серверами)."
Write-Host "Запустите сервер на машине администратора от имени администратора:"
Write-Host "он сам установится в Program Files, откроет порты 9000/9002 и настроит автозапуск."
Write-Host "Установка агентов — вкладка «Сеть» в GUI: сканирование и удалённая установка."
