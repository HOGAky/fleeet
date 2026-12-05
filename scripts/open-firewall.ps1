#Requires -RunAsAdministrator
param(
    # Управляющая подсеть, с которой разрешены подключения агентов. Пусто = любые адреса.
    # Пока в протоколе нет TLS, порт не следует открывать шире изолированной LAN/VPN.
    [string]$RemoteAddress = "",
    [int]$Port = 9000
)
$ErrorActionPreference = "Stop"

$ruleName = "FleetControl Server $Port"

# Идемпотентность: повторный запуск не создаёт дубликаты правила.
$existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
if ($existing) {
    Remove-NetFirewallRule -DisplayName $ruleName
}

$params = @{
    DisplayName = $ruleName
    Direction   = "Inbound"
    Protocol    = "TCP"
    LocalPort   = $Port
    Action      = "Allow"
    # Только доменные/частные сети: порт управления не должен быть доступен из публичных профилей.
    Profile     = "Domain,Private"
}
if (-not [string]::IsNullOrWhiteSpace($RemoteAddress)) {
    $params.RemoteAddress = $RemoteAddress
}
New-NetFirewallRule @params | Out-Null
Write-Host "Входящий TCP-порт $Port открыт (профили: Domain, Private)"
if ([string]::IsNullOrWhiteSpace($RemoteAddress)) {
    Write-Warning "Правило не ограничено по удалённым адресам. До внедрения TLS рекомендуется указать -RemoteAddress с подсетью агентов."
}
