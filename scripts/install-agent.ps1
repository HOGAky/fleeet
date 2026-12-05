param(
    [Parameter(Mandatory=$true)][string]$ServerAddress,
    [string]$InstallKey = "",
    [string]$Token = "",
    [string]$AgentId = "",
    [string]$BinaryPath = "target\release\fleetcontrol-agent.exe",
    [string]$ServerCertPath = "",
    [switch]$EnableConsole
)

#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

function Assert-TomlSafe {
    param([string]$Value, [string]$Name)
    # Запрещаем символы, ломающие TOML-строку: кавычки, backslash и управляющие символы.
    if ($Value -match '[\\"]' -or $Value -match '[\x00-\x1f]') {
        throw "$Name contains characters that are unsafe for TOML (quote, backslash or control chars)"
    }
}

function Invoke-Sc {
    # sc.exe — native command: $ErrorActionPreference не ловит ненулевой exit code,
    # поэтому проверяем $LASTEXITCODE явно после каждого вызова.
    param([string[]]$Arguments, [string]$Action, [switch]$IgnoreFailure)
    sc.exe @Arguments 2>$null | Out-Null
    if (-not $IgnoreFailure -and $LASTEXITCODE -ne 0) {
        throw "sc.exe $Action failed with exit code $LASTEXITCODE"
    }
}

function Wait-ServiceState {
    param([string]$Name, [string]$State, [int]$TimeoutSec = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($null -eq $service) {
            if ($State -eq "Missing") { return }
        } elseif ($service.Status.ToString() -eq $State) {
            return
        }
        Start-Sleep -Milliseconds 500
    }
    throw "Service $Name did not reach state $State within $TimeoutSec seconds"
}

if ([string]::IsNullOrWhiteSpace($InstallKey) -and [string]::IsNullOrWhiteSpace($Token)) {
    throw "Specify either -InstallKey (preferred) or -Token (legacy)"
}
if ($Token.Length -gt 0 -and $Token.Length -lt 32) {
    throw "Token must be at least 32 characters long"
}
if (-not (Test-Path $BinaryPath)) {
    throw "Agent binary not found: $BinaryPath"
}
if ($AgentId -and $AgentId -notmatch '^[a-zA-Z0-9._-]{1,128}$') {
    throw "AgentId must match [a-zA-Z0-9._-]{1,128}"
}
Assert-TomlSafe $ServerAddress "ServerAddress"
Assert-TomlSafe $InstallKey "InstallKey"
Assert-TomlSafe $Token "Token"
Assert-TomlSafe $AgentId "AgentId"

$installDir = "C:\Program Files\FleetControl"
$dataDir = "C:\ProgramData\FleetControl"
$filesDir = Join-Path $dataDir "files"
$logsDir = Join-Path $dataDir "logs"
$targetExe = Join-Path $installDir "agent.exe"
$configPath = Join-Path $dataDir "agent.toml"

New-Item -ItemType Directory -Force -Path $installDir, $dataDir, $filesDir, $logsDir | Out-Null

# Ужесточаем ACL всего каталога данных до создания токена: токен, конфиг и логи
# не должны читаться непривилегированными локальными пользователями.
icacls $dataDir /inheritance:r /grant "*S-1-5-32-544:F" "*S-1-5-18:F" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning "icacls on $dataDir failed (exit $LASTEXITCODE)" }

Invoke-Sc @("stop", "FleetControlAgent") "stop" -IgnoreFailure
# Ждём реальной остановки службы, а не фиксированные 500 мс: иначе Copy-Item может
# не смочь заменить занятый бинарник.
$service = Get-Service -Name FleetControlAgent -ErrorAction SilentlyContinue
if ($null -ne $service -and $service.Status -ne "Stopped") {
    Wait-ServiceState "FleetControlAgent" "Stopped" -TimeoutSec 30
}
Copy-Item -Force $BinaryPath $targetExe

# TLS: если администратор передал сертификат сервера, размещаем его заранее —
# тогда даже первое подключение агента защищено от MITM (строгий pinning сразу).
if (-not [string]::IsNullOrWhiteSpace($ServerCertPath)) {
    if (-not (Test-Path $ServerCertPath)) {
        throw "Server certificate not found: $ServerCertPath"
    }
    Copy-Item -Force $ServerCertPath (Join-Path $dataDir "server-cert.pem")
    Write-Host "Сертификат сервера установлен: pinning активен с первого подключения."
}

if ([string]::IsNullOrWhiteSpace($AgentId)) {
    $AgentId = "pc-" + ($env:COMPUTERNAME.ToLowerInvariant() -replace '[^a-z0-9-]', '-')
}

$consoleEnabledToml = if ($EnableConsole) { "true" } else { "false" }

if (Test-Path $configPath) {
    $backupPath = "$configPath.backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    Copy-Item -Force $configPath $backupPath
    Write-Host "Существующая конфигурация сохранена в $backupPath"
}

$credentialsLine = ""
if (-not [string]::IsNullOrWhiteSpace($InstallKey)) {
    $credentialsLine = "install_key = `"$InstallKey`""
} else {
    $credentialsLine = "token = `"$Token`""
}

# Внимание: пути в TOML-строках используют прямые слэши — Windows API принимает их
# наравне с обратными, а TOML не требует экранирования.
$config = @"
[agent]
id = "$AgentId"
server = "$ServerAddress"
$credentialsLine
reconnect_delay_sec = 5
max_reconnect_delay_sec = 60
heartbeat_interval_sec = 15
dead_connection_timeout_sec = 45

[files]
storage_dir = "C:/ProgramData/FleetControl/files"
allowed_dirs = ["C:/ProgramData/FleetControl/files"]
max_file_size_mb = 2048
allowed_extensions = [".bat", ".cmd", ".exe", ".msi", ".zip", ".ps1", ".txt", ".json", ".ini", ".cfg"]

[execution]
default_timeout_sec = 300
max_timeout_sec = 1800
max_output_bytes = 1048576
create_no_window = true
allow_executables = false

[console]
enabled = $consoleEnabledToml
default_shell = "cmd"
allowed_shells = ["cmd", "powershell"]
idle_timeout_sec = 300
max_sessions = 2

[logging]
file = "C:/ProgramData/FleetControl/logs/agent.log"
level = "info"
"@
Set-Content -Path $configPath -Value $config -Encoding UTF8
icacls $configPath /inheritance:r /grant "*S-1-5-32-544:F" "*S-1-5-18:F" | Out-Null

# Если постоянный токен уже был выдан ранее — не удаляем его при переустановке:
# служба продолжит использовать agent.token, а install_key останется запасным путём регистрации.
$tokenFile = Join-Path $dataDir "agent.token"
if (Test-Path $tokenFile) {
    icacls $tokenFile /inheritance:r /grant "*S-1-5-32-544:F" "*S-1-5-18:F" | Out-Null
}

# Идемпотентное обновление службы: останавливаем и ждём stopped state перед удалением.
Invoke-Sc @("stop", "FleetControlAgent") "stop" -IgnoreFailure
$service = Get-Service -Name FleetControlAgent -ErrorAction SilentlyContinue
if ($null -ne $service -and $service.Status -ne "Stopped") {
    Wait-ServiceState "FleetControlAgent" "Stopped" -TimeoutSec 30
}
Invoke-Sc @("delete", "FleetControlAgent") "delete" -IgnoreFailure
Start-Sleep -Milliseconds 500
$binPath = '"' + $targetExe + '" --service --config "' + $configPath + '"'
Invoke-Sc @("create", "FleetControlAgent", "binPath=", $binPath, "start=", "auto", "obj=", "LocalSystem") "create"
Invoke-Sc @("description", "FleetControlAgent", "Fleet Control remote management agent") "description"
Invoke-Sc @("failure", "FleetControlAgent", "reset=", "86400", "actions=", "restart/60000/restart/60000/restart/60000") "failure"
Invoke-Sc @("start", "FleetControlAgent") "start"

Write-Host "FleetControl Agent установлен и запущен. Agent ID: $AgentId"
if (-not [string]::IsNullOrWhiteSpace($InstallKey)) {
    Write-Host "Агент зарегистрируется по install key и сохранит постоянный токен в $tokenFile"
    Write-Host "Если на сервере выключено автоподтверждение, подтвердите ПК на вкладке «ПК» в GUI сервера."
}
