#Requires -RunAsAdministrator
param(
    # Управляющая подсеть, с которой разрешены подключения агентов. Пусто = любые адреса.
    [string]$RemoteAddress = "",
    [int]$Port = 9000,
    [int]$OperatorPort = 9002,
    [switch]$SkipOperator
)
$ErrorActionPreference = "Stop"

function Ensure-InboundRule {
    param(
        [string]$RuleName,
        [int]$LocalPort,
        [string]$Remote
    )
    $existing = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
    if ($existing) {
        Remove-NetFirewallRule -DisplayName $RuleName
    }
    $params = @{
        DisplayName = $RuleName
        Direction   = "Inbound"
        Protocol    = "TCP"
        LocalPort   = $LocalPort
        Action      = "Allow"
        Profile     = "Domain,Private"
    }
    if (-not [string]::IsNullOrWhiteSpace($Remote)) {
        $params.RemoteAddress = $Remote
    }
    New-NetFirewallRule @params | Out-Null
}

Ensure-InboundRule -RuleName "FleetControl Server $Port" -LocalPort $Port -Remote $RemoteAddress
Write-Host "Входящий TCP-порт $Port (агенты) открыт (профили: Domain, Private)"

if (-not $SkipOperator) {
    Ensure-InboundRule -RuleName "FleetControl-Operator" -LocalPort $OperatorPort -Remote $RemoteAddress
    Write-Host "Входящий TCP-порт $OperatorPort (оператор) открыт (профили: Domain, Private)"
}
