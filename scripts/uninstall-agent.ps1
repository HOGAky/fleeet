#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
sc.exe stop FleetControlAgent 2>$null | Out-Null
sc.exe delete FleetControlAgent | Out-Null
Write-Host "Служба FleetControlAgent удалена. Каталоги C:\Program Files\FleetControl и C:\ProgramData\FleetControl не удалены автоматически."
