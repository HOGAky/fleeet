param(
    [string]$Token = "",
    [string]$InstallKey = "",
    [string]$BinaryPath = "target\release\fleetcontrol-server.exe"
)

#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

if ($Token.Length -gt 0 -and $Token.Length -lt 32) {
    throw "Token must be at least 32 characters long"
}
if (-not (Test-Path $BinaryPath)) {
    throw "Server binary not found: $BinaryPath"
}

# Защита от TOML-инъекции: ключи вставляются в конфиг без escaping.
foreach ($pair in @(@($Token, "Token"), @($InstallKey, "InstallKey"))) {
    if ($pair[0] -match '[\\"]' -or $pair[0] -match '[\x00-\x1f]') {
        throw "$($pair[1]) contains characters that are unsafe for TOML (quote, backslash or control chars)"
    }
}

if ([string]::IsNullOrWhiteSpace($InstallKey)) {
    # Cryptographic RNG instead of Get-Random: install key is a fleet-wide secret,
    # a predictable PRNG is not acceptable here.
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 32
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $InstallKey = "fkc_install_" + (($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join '')
}

$installDir = "C:\Program Files\FleetControl"
$dataDir = "C:\ProgramData\FleetControl"
$logsDir = Join-Path $dataDir "logs"
$targetExe = Join-Path $installDir "server.exe"
$configPath = Join-Path $dataDir "server.toml"

New-Item -ItemType Directory -Force -Path $installDir, $dataDir, $logsDir, (Join-Path $dataDir "server_files") | Out-Null
Copy-Item -Force $BinaryPath $targetExe

if (Test-Path $configPath) {
    $backupPath = "$configPath.backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    Copy-Item -Force $configPath $backupPath
    Write-Host "Существующая конфигурация сохранена в $backupPath"
}

$legacyTokenLine = ""
if ($Token.Length -ge 32) {
    $legacyTokenLine = "agent_token = `"$Token`"`n"
}

# Внимание: пути в TOML-строках используют прямые слэши — Windows API принимает их
# наравне с обратными, а TOML не требует экранирования.
$config = @"
[server]
bind_address = "0.0.0.0"
port = 9000
max_agents = 200
max_concurrent_transfers = 20
chunk_size_bytes = 1048576
max_message_bytes = 8388608

[operator]
enabled = true
bind_address = "0.0.0.0"
port = 9002

[files]
storage_dir = "C:/ProgramData/FleetControl/server_files"
max_file_size_mb = 2048

[security]
install_key = "$InstallKey"
allow_auto_approve = false
${legacyTokenLine}allowed_file_dirs = ["C:/ProgramData/FleetControl/files"]
allowed_extensions = [".bat", ".cmd", ".exe", ".msi", ".zip", ".ps1", ".txt", ".json", ".ini", ".cfg"]

[execution]
default_timeout_sec = 300
max_timeout_sec = 1800
max_output_bytes = 1048576

[console]
enabled = true
max_sessions = 20
idle_timeout_sec = 300

[wol]
enabled = true
broadcast_address = "255.255.255.255"
port = 9

[logging]
file = "C:/ProgramData/FleetControl/logs/server.log"
level = "info"
journal_file = "C:/ProgramData/FleetControl/fleetcontrol-journal.db"
"@
Set-Content -Path $configPath -Value $config -Encoding UTF8
icacls $configPath /inheritance:r /grant "*S-1-5-32-544:F" "*S-1-5-18:F" | Out-Null

Write-Host "FleetControl Server установлен в $targetExe"
Write-Host "Install key для регистрации новых агентов: $InstallKey"
Write-Host "Сохраните его: он нужен для первичной установки агентов (install-agent.ps1 -InstallKey)."
Write-Host "Ключ всегда можно посмотреть и ротировать на вкладке «Настройки» сервера."
Write-Host ""
Write-Host "TLS: при первом запуске сервер сгенерирует server-cert.pem и server-key.pem в $dataDir."
Write-Host "Скопируйте server-cert.pem на машины агентов и передайте путь в install-agent.ps1 -ServerCertPath —"
Write-Host "тогда pinning сертификата сервера будет активен с самого первого подключения (защита от MITM)."
Write-Host "SHA-256 отпечаток сертификата отображается в консоли сервера и на вкладке «Настройки» GUI."
Write-Host ""
Write-Host "Откройте входящие TCP-порты 9000 (агенты) и 9002 (оператор) в брандмауэре при необходимости:"
Write-Host "New-NetFirewallRule -DisplayName 'FleetControl Server 9000' -Direction Inbound -Protocol TCP -LocalPort 9000 -Action Allow -Profile Domain,Private"
Write-Host "New-NetFirewallRule -DisplayName 'FleetControl-Operator' -Direction Inbound -Protocol TCP -LocalPort 9002 -Action Allow -Profile Domain,Private"
