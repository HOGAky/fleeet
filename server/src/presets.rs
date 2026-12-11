//! Библиотека готовых административных скриптов для вкладки BAT.
//! PowerShell-скрипты заворачиваются в .bat через -EncodedCommand: не ломаются
//! о кавычки, переводы строк и кириллицу. cmd-скрипты — только ASCII в echo,
//! потому что cmd читает bat в OEM-кодировке и кириллица превращается в мусор.

pub struct Preset {
    pub id: &'static str,
    pub category: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub shell: Shell,
    /// Требует двойного подтверждения в GUI: уничтожает данные или мешает работе.
    pub dangerous: bool,
    pub script: &'static str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Cmd,
    PowerShell,
}

pub fn presets() -> Vec<Preset> {
    vec![
        // ---------- Диагностика ----------
        Preset {
            id: "diag-disks",
            category: "Диагностика",
            name: "Состояние дисков и томов",
            description: "Показывает все диски, разделы и тома: буквы, файловые системы (включая RAW), состояние Online/Offline, здоровье. Ничего не меняет — безопасно. Результат смотрите в журнале.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"Get-Disk | Format-Table Number, FriendlyName, @{N='Size(GB)';E={[math]::Round($_.Size/1GB,1)}}, PartitionStyle, OperationalStatus, HealthStatus -AutoSize | Out-String -Width 200
Write-Output '--- Volumes ---'
Get-Volume | Format-Table DriveLetter, FileSystemLabel, FileSystem, @{N='Size(GB)';E={[math]::Round($_.Size/1GB,1)}}, @{N='Free(GB)';E={[math]::Round($_.SizeRemaining/1GB,1)}}, HealthStatus -AutoSize | Out-String -Width 200
Write-Output '--- Physical disks (SMART) ---'
Get-PhysicalDisk | Format-Table DeviceId, FriendlyName, MediaType, HealthStatus, OperationalStatus -AutoSize | Out-String -Width 200"#,
        },
        Preset {
            id: "diag-system",
            category: "Диагностика",
            name: "Информация о системе",
            description: "Версия Windows, время работы, память, процессор, IP-адреса. Безопасно, ничего не меняет.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor
Write-Output ("OS: " + $os.Caption + " " + $os.Version)
Write-Output ("Uptime: " + ((Get-Date) - $os.LastBootUpTime).ToString("d\.hh\:mm"))
Write-Output ("CPU: " + $cpu.Name)
Write-Output ("RAM total GB: " + [math]::Round($cs.TotalPhysicalMemory/1GB,1))
Write-Output ("RAM free GB: " + [math]::Round($os.FreePhysicalMemory/1MB,1))
Write-Output '--- IP addresses ---'
Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.InterfaceAlias -notlike 'Loopback*'} | Format-Table InterfaceAlias, IPAddress, PrefixLength -AutoSize | Out-String -Width 200"#,
        },
        Preset {
            id: "diag-programs",
            category: "Диагностика",
            name: "Установленные программы",
            description: "Список установленных программ с версиями из реестра. Полезно проверить, что стоит на ПК класса. Ничего не меняет.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"$paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
Get-ItemProperty $paths -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName } |
    Sort-Object DisplayName |
    Format-Table DisplayName, DisplayVersion -AutoSize | Out-String -Width 200"#,
        },
        Preset {
            id: "diag-network",
            category: "Диагностика",
            name: "Сетевая диагностика",
            description: "ipconfig /all, проверка шлюза и DNS. Ничего не меняет.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nipconfig /all\r\necho --- gateway ping ---\r\nfor /f \"tokens=2 delims=:\" %%g in ('ipconfig ^| findstr /i \"Gateway\"') do ping %%g -n 2\r\necho --- dns test ---\r\nnslookup ya.ru\r\n",
        },
        // ---------- Обслуживание ----------
        Preset {
            id: "maint-cleanup",
            category: "Обслуживание",
            name: "Очистка временных файлов",
            description: "Чистит C:\\Windows\\Temp, %TEMP% ВСЕХ пользователей и ПОЛНОСТЬЮ очищает корзину. Удалённое из корзины восстановить нельзя; незавершённые закачки в temp прервутся.",
            shell: Shell::PowerShell,
            dangerous: true,
            script: r#"$before = (Get-PSDrive C).Free
Remove-Item "$env:WINDIR\Temp\*" -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem 'C:\Users\*\AppData\Local\Temp\*' -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Clear-RecycleBin -Force -ErrorAction SilentlyContinue
$after = (Get-PSDrive C).Free
Write-Output ("Freed MB: " + [math]::Round(($after - $before)/1MB, 1))
Write-Output ("Free GB now: " + [math]::Round($after/1GB, 1))"#,
        },
        Preset {
            id: "maint-winget",
            category: "Обслуживание",
            name: "Обновить программы (winget)",
            description: "Обновляет все программы, установленные через winget. Игры и софт, поставленные другими способами, не затрагиваются — для них используйте шаблон обновления игр. Может занять десятки минут — ставьте большой таймаут (3600).",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nwinget upgrade --all --silent --accept-package-agreements --accept-source-agreements --disable-interactivity\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "maint-games",
            category: "Обслуживание",
            name: "Обновление игр — шаблон",
            description: "ШАБЛОН — отредактируйте под ваши лаунчеры и пути перед запуском. Примеры для Steam, Epic, Battle.net внутри. Типовой приём: лаунчер с параметрами сам докачивает обновления.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nrem === GAME UPDATE TEMPLATE - edit paths for your PCs ===\r\nrem Steam: force update of all installed games\r\nrem \"C:\\Program Files (x86)\\Steam\\steam.exe\" -silent -shutdown\r\nrem timeout /t 5\r\nrem start \"\" \"C:\\Program Files (x86)\\Steam\\steam.exe\" steam://open/downloads\r\nrem\r\nrem Epic Games Launcher: check updates\r\nrem start \"\" \"C:\\Program Files (x86)\\Epic Games\\Launcher\\Portal\\Binaries\\Win32\\EpicGamesLauncher.exe\"\r\nrem\r\nrem Manual copy update example: sync game folder from a master PC share\r\nrem robocopy \\\\SERVER\\Games\\CS16 \"D:\\Games\\CS16\" /MIR /R:2 /W:5\r\nrem\r\necho EDIT THIS SCRIPT BEFORE USE - it does nothing as-is\r\n",
        },
        // ---------- FleetControl ----------
        Preset {
            id: "fc-agent-update",
            category: "FleetControl",
            name: "Обновить агент FleetControl",
            description: "Обновляет службу агента на новую версию. ПЕРЕД ЗАПУСКОМ: отправьте свежий fleetcontrol-agent.exe на ПК через вкладку «Отправка файлов» (путь назначения можно оставить пустым, запуск после загрузки — выключен). Скрипт запускает отдельный скрытый процесс, который останавливает службу, подменяет agent.exe и снова её запускает — ПК переподключится сам через несколько секунд. Путь службы определяется автоматически, нестандартный каталог установки не мешает.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"$dir = 'C:\ProgramData\FleetControl\files'
# Принимаем оба варианта имени: agent-new.exe (если указали путь назначения)
# или fleetcontrol-agent.exe (если путь оставили пустым — файл упал с исходным именем).
$new = $null
foreach ($candidate in @("$dir\agent-new.exe", "$dir\fleetcontrol-agent.exe")) {
    if (Test-Path $candidate) { $new = $candidate; break }
}
if (-not $new) {
    Write-Output 'ERROR: new agent binary not found in' $dir
    Write-Output 'Send fleetcontrol-agent.exe to this PC first (file transfer tab, no run-after).'
    exit 1
}
Write-Output "Staged update file: $new"
$svc = (Get-CimInstance Win32_Service -Filter "Name='FleetControlAgent'" -ErrorAction SilentlyContinue).PathName
$target = $null
if ($svc) {
    # bin path format: "<exe>" --service --config "<config>"
    if ($svc -match '^"([^"]+)"') { $target = $Matches[1] } else { $target = ($svc -split ' --service')[0].Trim('"') }
}
if (-not $target -or -not (Test-Path $target)) { $target = 'C:\Program Files\FleetControl\agent.exe' }
Write-Output "Service binary: $target"
# Отдельный скрытый процесс: когда служба остановится, агент умрёт вместе с ЭТИМ
# скриптом — поэтому подмену делает независимый cmd, запущенный через Start-Process.
$cmd = "timeout /t 2 /nobreak >nul & net stop FleetControlAgent & copy /y `"$new`" `"$target`" >nul & net start FleetControlAgent & del `"$new`""
Start-Process cmd.exe -ArgumentList "/c $cmd" -WindowStyle Hidden
Write-Output 'Update scheduled: in a few seconds the service restarts and the PC reconnects.'
Write-Output 'If the PC does not come back online in a minute - check the service manually.'"#,
        },
        // ---------- Игры / SteamCMD ----------
        Preset {
            id: "game-steamcmd-install",
            category: "Игры",
            name: "Установить SteamCMD",
            description: "Создаёт C:\\steamcmd, скачивает официальный steamcmd.zip с серверов Valve, распаковывает и выполняет первый запуск для самообновления. Ничего не удаляет. После установки используйте пресет «Обновить игру (SteamCMD)».",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"$dir = 'C:\steamcmd'
if (Test-Path "$dir\steamcmd.exe") { Write-Output 'SteamCMD already installed, checking bootstrap...' } else {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Write-Output 'Downloading steamcmd.zip from Valve...'
    Invoke-WebRequest -Uri 'https://steamcdn-a.akamaihd.net/client/installer/steamcmd.zip' -OutFile "$dir\steamcmd.zip" -UseBasicParsing
    Expand-Archive -Path "$dir\steamcmd.zip" -DestinationPath $dir -Force
    Remove-Item "$dir\steamcmd.zip" -Force
}
Write-Output 'Bootstrap run (self-update, may take a minute)...'
& "$dir\steamcmd.exe" +quit
Write-Output 'Done. SteamCMD is in C:\steamcmd'"#,
        },
        Preset {
            id: "game-steamcmd-update",
            category: "Игры",
            name: "Обновить игру (SteamCMD) — шаблон",
            description: "ШАБЛОН — отредактируйте app id и пути перед запуском. SteamCMD скачивает СЕРВЕРНЫЕ сборки игр по app id, большинство — анонимно, без аккаунта. Обычные клиентские игры обновляются через Steam-клиент, а не steamcmd. Таймаут ставьте большой (3600+) — игры весят гигабайты.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nrem === STEAMCMD GAME UPDATE TEMPLATE - edit before use ===\r\nrem Order matters: +force_install_dir FIRST, then +login, then +app_update.\r\nrem 'validate' re-checks all files but RESTORES edited stock configs.\r\nrem Look for 'Success! App N fully installed' in output; exit code is unreliable.\r\nrem\r\nrem Common dedicated server app ids:\r\nrem   730     Counter-Strike 2\r\nrem   232330  Counter-Strike: Source\r\nrem   232250  Team Fortress 2\r\nrem   4020    Garry's Mod\r\nrem   222860  Left 4 Dead 2\r\nrem   258550  Rust\r\nrem   90      Half-Life dedicated server (base for CS 1.6)\r\nrem\r\nrem Example - Counter-Strike 2 server (remove 'rem' after editing path):\r\nrem C:\\steamcmd\\steamcmd.exe +force_install_dir \"D:\\Games\\cs2-server\" +login anonymous +app_update 730 validate +quit\r\nrem\r\nrem Example - Counter-Strike 1.6 (needs +app_set_config for the mod):\r\nrem C:\\steamcmd\\steamcmd.exe +force_install_dir \"D:\\Games\\hlds\" +login anonymous +app_set_config 90 mod cstrike +app_update 90 validate +quit\r\nrem\r\nrem Update WITHOUT validate (faster, keeps custom configs):\r\nrem C:\\steamcmd\\steamcmd.exe +force_install_dir \"D:\\Games\\cs2-server\" +login anonymous +app_update 730 +quit\r\nrem\r\necho EDIT THIS SCRIPT BEFORE USE - it does nothing as-is\r\n",
        },
        // ---------- Диски ----------
        Preset {
            id: "disk-repair-raw",
            category: "Диски",
            name: "Починить RAW БЕЗ потери данных",
            description: "Первая помощь RAW-диску: пересканирование дисков, перевод Offline в Online, затем chkdsk /f по всем RAW-томам вне системного диска. chkdsk часто восстанавливает NTFS, если разметка живая — игры остаются на месте. Ничего не форматирует и не удаляет. Смотрите вывод в журнале: если chkdsk не смог — данные ещё можно спасти TestDisk/R-Studio, главное НЕ форматировать.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"Write-Output '--- rescanning disks ---'
'rescan','exit' | diskpart | Out-Null
Get-Disk | Where-Object { $_.OperationalStatus -contains 'Offline' } | ForEach-Object {
    Write-Output ("Bringing disk " + $_.Number + " online...")
    Set-Disk -Number $_.Number -IsOffline $false -ErrorAction SilentlyContinue
    Set-Disk -Number $_.Number -IsReadOnly $false -ErrorAction SilentlyContinue
}
$systemDisk = (Get-Partition -DriveLetter C -ErrorAction Stop).DiskNumber
$rawVolumes = Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.FileSystem -eq 'RAW' -and $_.DriveLetter }
if (-not $rawVolumes) { Write-Output 'No RAW volumes with letters found. State:'; Get-Volume | Format-Table DriveLetter, FileSystem, HealthStatus -AutoSize | Out-String -Width 200; exit 0 }
foreach ($vol in $rawVolumes) {
    $part = Get-Partition -DriveLetter $vol.DriveLetter -ErrorAction SilentlyContinue
    if ($part -and $part.DiskNumber -eq $systemDisk) {
        Write-Output ("SKIP " + $vol.DriveLetter + ": - system disk, refusing")
        continue
    }
    Write-Output ("--- chkdsk " + $vol.DriveLetter + ": /f ---")
    & chkdsk ("{0}:" -f $vol.DriveLetter) /f 2>&1 | Out-String | Write-Output
}
Write-Output '--- final state ---'
Get-Volume | Format-Table DriveLetter, FileSystemLabel, FileSystem, HealthStatus -AutoSize | Out-String -Width 200
Write-Output 'If a volume is still RAW: do NOT format it - use TestDisk or R-Studio first if the data matters.'"#,
        },
        Preset {
            id: "disk-chkdsk",
            category: "Диски",
            name: "Проверка диска D: (chkdsk)",
            description: "Read-only проверка диска D: без исправлений — сначала посмотрите, что с ним. Для исправления есть пресет ремонта RAW выше. Букву поменяйте под себя.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nchkdsk D:\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "disk-fix-raw",
            category: "Диски",
            name: "Форматировать RAW (ПОСЛЕДНЯЯ мера)",
            description: "ВНИМАНИЕ: ПОЛНОЕ УНИЧТОЖЕНИЕ данных на RAW-томах. Только ПОСЛЕ того, как «Починить RAW без потери данных» не помог и данные либо спасены TestDisk/R-Studio, либо не нужны. Если на диске игры — сначала пробуйте ремонт! Системный диск скрипт не трогает никогда.",
            shell: Shell::PowerShell,
            dangerous: true,
            script: r#"$systemDisk = (Get-Partition -DriveLetter C -ErrorAction Stop).DiskNumber
$rawVolumes = Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.FileSystem -eq 'RAW' }
if (-not $rawVolumes) { Write-Output 'No RAW volumes found'; exit 0 }
foreach ($vol in $rawVolumes) {
    $part = Get-Partition -DriveLetter $vol.DriveLetter -ErrorAction SilentlyContinue
    if ($part -and $part.DiskNumber -eq $systemDisk) {
        Write-Output ("SKIP " + $vol.DriveLetter + ": - on system disk, refusing")
        continue
    }
    $letter = $vol.DriveLetter
    Write-Output ("Wiping RAW volume " + $letter + ": and formatting to NTFS...")
    try {
        Format-Volume -DriveLetter $letter -FileSystem NTFS -NewFileSystemLabel 'Games' -Confirm:$false -Force -ErrorAction Stop
        Write-Output ("OK " + $letter + ": formatted")
    } catch {
        Write-Output ("FAIL " + $letter + ": " + $_.Exception.Message + " - trying partition recreate")
        if ($part) {
            $disk = $part.DiskNumber
            $part | Remove-Partition -Confirm:$false -ErrorAction SilentlyContinue
            $np = New-Partition -DiskNumber $disk -UseMaximumSize -DriveLetter $letter -ErrorAction SilentlyContinue
            if ($np) {
                Format-Volume -Partition $np -FileSystem NTFS -NewFileSystemLabel 'Games' -Confirm:$false -Force -ErrorAction SilentlyContinue
                Write-Output ("OK " + $letter + ": partition recreated and formatted")
            } else {
                Write-Output ("FAIL " + $letter + ": could not create partition")
            }
        }
    }
}
Write-Output '--- final state ---'
Get-Volume | Format-Table DriveLetter, FileSystemLabel, FileSystem, HealthStatus -AutoSize | Out-String -Width 200"#,
        },
        Preset {
            id: "disk-init-new",
            category: "Диски",
            name: "Инициализировать новый/пустой диск",
            description: "Находит НЕинициализированные диски (RAW partition style, без разделов), инициализирует в GPT, создаёт раздел NTFS с буквой D:. Трогает только совсем пустые диски без единого раздела. Уничтожает всё, что могло остаться в неразмеченной области.",
            shell: Shell::PowerShell,
            dangerous: true,
            script: r#"$systemDisk = (Get-Partition -DriveLetter C -ErrorAction Stop).DiskNumber
$targets = Get-Disk | Where-Object { $_.PartitionStyle -eq 'RAW' -and $_.Number -ne $systemDisk }
if (-not $targets) { Write-Output 'No uninitialized disks found'; exit 0 }
foreach ($disk in $targets) {
    Write-Output ("Initializing disk " + $disk.Number + " (" + [math]::Round($disk.Size/1GB,1) + " GB)...")
    try {
        Initialize-Disk -Number $disk.Number -PartitionStyle GPT -Confirm:$false -ErrorAction Stop
        $np = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter -ErrorAction Stop
        Format-Volume -Partition $np -FileSystem NTFS -NewFileSystemLabel 'Games' -Confirm:$false -Force -ErrorAction Stop
        Write-Output ("OK disk " + $disk.Number + " -> letter " + $np.DriveLetter + " formatted")
    } catch {
        Write-Output ("FAIL disk " + $disk.Number + ": " + $_.Exception.Message)
    }
}
Write-Output '--- final state ---'
Get-Disk | Format-Table Number, PartitionStyle, HealthStatus -AutoSize | Out-String -Width 200
Get-Volume | Format-Table DriveLetter, FileSystemLabel, FileSystem -AutoSize | Out-String -Width 200"#,
        },
        // ---------- Быстрые действия карты ----------
        Preset {
            id: "ctx-usb-block",
            category: "Управление",
            name: "Запретить USB-флешки",
            description: "Отключает класс USBSTOR реестровой политикой. Новые USB-накопители перестанут монтироваться; уже вставленные могут потребовать извлечения.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nreg add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR\" /v Start /t REG_DWORD /d 4 /f\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "ctx-usb-allow",
            category: "Управление",
            name: "Разрешить USB-флешки",
            description: "Возвращает USBSTOR в автоматический режим и разрешает USB-накопители.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nreg add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR\" /v Start /t REG_DWORD /d 3 /f\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "ctx-usb-list",
            category: "Управление",
            name: "Показать USB-устройства",
            description: "Выводит USB/PnP-устройства с InstanceId. Ничего не меняет.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"Get-PnpDevice -Class USB -ErrorAction SilentlyContinue |
    Sort-Object Status, FriendlyName |
    Format-Table Status, FriendlyName, InstanceId -AutoSize | Out-String -Width 240"#,
        },
        Preset {
            id: "ctx-audio-mute",
            category: "Управление",
            name: "Отключить звук",
            description: "Останавливает службу Audiosrv — звук пропадёт до обратного запуска.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nnet stop Audiosrv /y\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "ctx-audio-unmute",
            category: "Управление",
            name: "Включить звук",
            description: "Запускает службу Audiosrv обратно.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nnet start Audiosrv\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "ctx-lock-workstation",
            category: "Управление",
            name: "Заблокировать экран",
            description: "Вызывает LockWorkStation в активной пользовательской сессии.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nrundll32.exe user32.dll,LockWorkStation\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "ctx-power-reboot",
            category: "Управление",
            name: "Перезагрузить ПК",
            description: "Немедленная перезагрузка без задержки.",
            shell: Shell::Cmd,
            dangerous: true,
            script: "@echo off\r\nshutdown /r /t 0\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "ctx-power-shutdown",
            category: "Управление",
            name: "Выключить ПК",
            description: "Немедленное выключение без задержки.",
            shell: Shell::Cmd,
            dangerous: true,
            script: "@echo off\r\nshutdown /s /t 0\r\necho EXITCODE=%errorlevel%\r\n",
        },
        // ---------- Справочник: USB и периферия ----------
        Preset {
            id: "usb-disable-now",
            category: "USB и периферия",
            name: "Мгновенно отключить USB-флешки",
            description: "Отключает уже подключённые USB Mass Storage через Disable-PnpDevice. Устройства остаются в системе выключенными.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"Get-PnpDevice -Class USB -ErrorAction SilentlyContinue |
    Where-Object { $_.FriendlyName -match 'Mass Storage|USB Flash|Flash Drive|USB-накоп' } |
    Disable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue
Get-PnpDevice -Class USB -ErrorAction SilentlyContinue | Format-Table Status, FriendlyName, InstanceId -AutoSize | Out-String -Width 220"#,
        },
        Preset {
            id: "usb-disable-device",
            category: "USB и периферия",
            name: "Отключить устройство по InstanceId",
            description: "Отключает конкретное PnP-устройство. Сначала получите InstanceId командой «Показать USB-устройства».",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"$id = '{instance_id}'
Disable-PnpDevice -InstanceId $id -Confirm:$false
Get-PnpDevice -InstanceId $id | Format-Table Status, FriendlyName, InstanceId -AutoSize | Out-String -Width 220"#,
        },
        Preset {
            id: "usb-enable-device",
            category: "USB и периферия",
            name: "Включить устройство по InstanceId",
            description: "Возвращает ранее отключённое PnP-устройство по InstanceId.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"$id = '{instance_id}'
Enable-PnpDevice -InstanceId $id -Confirm:$false
Get-PnpDevice -InstanceId $id | Format-Table Status, FriendlyName, InstanceId -AutoSize | Out-String -Width 220"#,
        },
        Preset {
            id: "usb-pnputil-disable",
            category: "USB и периферия",
            name: "Отключить устройство через pnputil",
            description: "Низкоуровневое отключение по InstanceId через pnputil; подходит, если Disable-PnpDevice недоступен.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\npnputil /disable-device \"{instance_id}\"\r\necho EXITCODE=%errorlevel%\r\n",
        },
        // ---------- Справочник: сеть и сайты ----------
        Preset {
            id: "net-block-domain",
            category: "Сеть и сайты",
            name: "Заблокировать сайт через hosts",
            description: "Добавляет домен в hosts и выключает DoH в Chrome/Edge политиками. Маркер FleetControl нужен для безопасной очистки.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"$domain = '{domain}'
$hosts = "$env:WINDIR\System32\drivers\etc\hosts"
$line = "127.0.0.1`t$domain`t# FleetControl"
if (-not (Select-String -Path $hosts -Pattern ([regex]::Escape($line)) -Quiet)) {
    Add-Content -Path $hosts -Value $line
}
foreach ($root in @('HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Microsoft\Edge')) {
    New-Item -Path $root -Force | Out-Null
    New-ItemProperty -Path $root -Name DnsOverHttpsMode -PropertyType DWord -Value 0 -Force | Out-Null
}
Write-Output "Blocked: $domain""#,
        },
        Preset {
            id: "net-unblock-domain",
            category: "Сеть и сайты",
            name: "Разблокировать сайт",
            description: "Убирает строку домена с маркером FleetControl из hosts. Чужие записи не трогает.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"$domain = '{domain}'
$hosts = "$env:WINDIR\System32\drivers\etc\hosts"
$lines = Get-Content $hosts -ErrorAction SilentlyContinue
$kept = $lines | Where-Object { -not ($_ -match [regex]::Escape($domain) -and $_ -match 'FleetControl') }
Set-Content -Path $hosts -Value $kept
Write-Output "Unblocked: $domain""#,
        },
        Preset {
            id: "net-clear-hosts-block",
            category: "Сеть и сайты",
            name: "Очистить блокировки FleetControl",
            description: "Удаляет все строки hosts с маркером FleetControl и возвращает DoH-политики браузеров к значению by default.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"$hosts = "$env:WINDIR\System32\drivers\etc\hosts"
$lines = Get-Content $hosts -ErrorAction SilentlyContinue
Set-Content -Path $hosts -Value ($lines | Where-Object { $_ -notmatch 'FleetControl' })
foreach ($root in @('HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Microsoft\Edge')) {
    Remove-ItemProperty -Path $root -Name DnsOverHttpsMode -ErrorAction SilentlyContinue
}
Write-Output 'FleetControl hosts blocks removed'"#,
        },
        Preset {
            id: "net-connections",
            category: "Сеть и сайты",
            name: "Активные сетевые соединения",
            description: "Показывает netstat -ano и связанные процессы. Ничего не меняет.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nnetstat -ano\r\n",
        },
        // ---------- Справочник: процессы ----------
        Preset {
            id: "proc-top-ram",
            category: "Процессы",
            name: "Топ процессов по памяти",
            description: "Список процессов, отсортированный по занятой RAM.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 20 |
    Format-Table Id, ProcessName, @{N='RAM(MB)';E={[math]::Round($_.WorkingSet64/1MB,1)}}, CPU -AutoSize | Out-String -Width 200"#,
        },
        Preset {
            id: "proc-kill-name",
            category: "Процессы",
            name: "Завершить процесс по имени",
            description: "taskkill /F /IM для имени образа, например chrome.exe. Завершает все процессы с таким именем.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\ntaskkill /F /IM {process_name}\r\necho EXITCODE=%errorlevel%\r\n",
        },
        // ---------- Справочник: политики Windows ----------
        Preset {
            id: "policy-disable-taskmgr",
            category: "Политики Windows",
            name: "Запретить Диспетчер задач",
            description: "Ставит пользовательскую политику DisableTaskMgr=1.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nreg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\" /v DisableTaskMgr /t REG_DWORD /d 1 /f\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "policy-enable-taskmgr",
            category: "Политики Windows",
            name: "Разрешить Диспетчер задач",
            description: "Снимает пользовательский запрет DisableTaskMgr.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nreg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\" /v DisableTaskMgr /t REG_DWORD /d 0 /f\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "policy-disable-cmd",
            category: "Политики Windows",
            name: "Запретить CMD",
            description: "DisableCMD=1: запуск cmd.exe блокируется для текущего пользователя.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nreg add \"HKCU\\Software\\Policies\\Microsoft\\Windows\\System\" /v DisableCMD /t REG_DWORD /d 1 /f\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "policy-enable-cmd",
            category: "Политики Windows",
            name: "Разрешить CMD",
            description: "Снимает пользовательский запрет DisableCMD.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nreg add \"HKCU\\Software\\Policies\\Microsoft\\Windows\\System\" /v DisableCMD /t REG_DWORD /d 0 /f\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "policy-disable-regedit",
            category: "Политики Windows",
            name: "Запретить редактор реестра",
            description: "DisableRegistryTools=1 для текущего пользователя.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nreg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\" /v DisableRegistryTools /t REG_DWORD /d 1 /f\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "policy-enable-regedit",
            category: "Политики Windows",
            name: "Разрешить редактор реестра",
            description: "Снимает пользовательский запрет DisableRegistryTools.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nreg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\" /v DisableRegistryTools /t REG_DWORD /d 0 /f\r\necho EXITCODE=%errorlevel%\r\n",
        },
        // ---------- Справочник: звук и службы ----------
        Preset {
            id: "audio-stop",
            category: "Звук и службы",
            name: "Остановить Audiosrv",
            description: "Останавливает службу Windows Audio до обратного запуска.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nnet stop Audiosrv /y\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "audio-start",
            category: "Звук и службы",
            name: "Запустить Audiosrv",
            description: "Запускает службу Windows Audio.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nnet start Audiosrv\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "service-restart",
            category: "Звук и службы",
            name: "Перезапустить службу по имени",
            description: "Выполняет Restart-Service для короткого имени службы, например Spooler.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"Restart-Service -Name '{service_name}' -Force
Get-Service -Name '{service_name}' | Format-Table Name, Status, DisplayName -AutoSize | Out-String -Width 160"#,
        },
        // ---------- Справочник: система и диагностика ----------
        Preset {
            id: "system-hardware-summary",
            category: "Система и диагностика",
            name: "Сводка о железе",
            description: "CPU, RAM, GPU, диски и материнская плата. Ничего не меняет.",
            shell: Shell::PowerShell,
            dangerous: false,
            script: r#"Get-CimInstance Win32_ComputerSystem | Format-List Manufacturer, Model, TotalPhysicalMemory | Out-String -Width 200
Get-CimInstance Win32_Processor | Format-Table Name, NumberOfCores, NumberOfLogicalProcessors -AutoSize | Out-String -Width 200
Get-CimInstance Win32_VideoController | Format-Table Name, AdapterRAM -AutoSize | Out-String -Width 200
Get-PhysicalDisk | Format-Table DeviceId, FriendlyName, MediaType, Size, HealthStatus -AutoSize | Out-String -Width 200"#,
        },
        Preset {
            id: "power-shutdown",
            category: "Система и диагностика",
            name: "Выключение через 1 минуту",
            description: "shutdown /s с задержкой 60 секунд и сообщением пользователю.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nshutdown /s /t 60 /c \"Shutdown by administrator in 60 seconds\"\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "rdp-shadow-rollback",
            category: "Система и диагностика",
            name: "Откатить RDP Shadowing",
            description: "Удаляет правило FleetControl Shadowing, выключает RDP и удаляет политику Shadow.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nnetsh advfirewall firewall delete rule name=\"FleetControl Shadowing\"\r\nreg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections /t REG_DWORD /d 1 /f\r\nreg delete \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\" /v Shadow /f\r\necho EXITCODE=%errorlevel%\r\n",
        },
        // ---------- Питание/система ----------
        Preset {
            id: "power-reboot",
            category: "Система",
            name: "Перезагрузка через 1 минуту",
            description: "shutdown /r с задержкой 60 секунд и сообщением пользователю — ученик видит предупреждение. Отменяется следующим пресетом. Текущая работа на ПК прервётся.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nshutdown /r /t 60 /c \"Reboot by administrator in 60 seconds\"\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "power-abort",
            category: "Система",
            name: "Отмена перезагрузки/выключения",
            description: "Отменяет запланированный shutdown, если успеть до конца таймера.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nshutdown /a\r\necho EXITCODE=%errorlevel%\r\n",
        },
        Preset {
            id: "power-kill",
            category: "Система",
            name: "Завершить процесс — шаблон",
            description: "ШАБЛОН — замените game.exe на нужное имя процесса. Убивает процесс на всех выбранных ПК: зависшая игра, запрещённая программа.",
            shell: Shell::Cmd,
            dangerous: false,
            script: "@echo off\r\nrem EDIT: replace game.exe with the real process name\r\ntaskkill /f /im game.exe\r\necho EXITCODE=%errorlevel%\r\n",
        },
    ]
}

/// Оборачивает скрипт в байты .bat-файла. PowerShell — через -EncodedCommand:
/// устойчиво к кавычкам, переводам строк и кириллице (base64 от UTF-16LE).
/// CMD — кодируется в CP866: cmd.exe разбирает .bat в OEM-кодировке консоли,
/// поэтому UTF-8-кириллица в пользовательских пресетах превращалась бы в мусор.
/// Заодно нормализуем переводы строк в CRLF — cmd чувствителен к голым LF.
pub fn wrap_custom_script(shell: fleetcontrol_shared::PresetShell, script: &str) -> Vec<u8> {
    match shell {
        fleetcontrol_shared::PresetShell::Cmd => {
            let normalized = script.replace("\r\n", "\n").replace('\n', "\r\n");
            let (bytes, _, _) = encoding_rs::IBM866.encode(&normalized);
            bytes.into_owned()
        }
        fleetcontrol_shared::PresetShell::PowerShell => {
            let wide: Vec<u8> = script
                .encode_utf16()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            use base64::Engine;
            let encoded = base64::engine::general_purpose::STANDARD.encode(wide);
            format!(
                "@echo off\r\npowershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}\r\necho EXITCODE=%errorlevel%\r\n"
            )
            .into_bytes()
        }
    }
}

pub fn script_parameters(script: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut rest = script;
    while let Some(start) = rest.find('{') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('}') else {
            break;
        };
        let name = rest[..end].trim();
        if !name.is_empty()
            && name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            && !result.iter().any(|item| item == name)
        {
            result.push(name.to_string());
        }
        rest = &rest[end + 1..];
    }
    result
}

fn counter_preset_id(id: &str) -> Option<&'static str> {
    match id {
        "ctx-usb-block" => Some("ctx-usb-allow"),
        "ctx-usb-allow" => Some("ctx-usb-block"),
        "ctx-audio-mute" => Some("ctx-audio-unmute"),
        "ctx-audio-unmute" => Some("ctx-audio-mute"),
        "ctx-power-reboot" => Some("power-abort"),
        "ctx-power-shutdown" => Some("power-abort"),
        "power-reboot" => Some("power-abort"),
        "power-shutdown" => Some("power-abort"),
        "usb-disable-device" => Some("usb-enable-device"),
        "net-block-domain" => Some("net-unblock-domain"),
        "policy-disable-taskmgr" => Some("policy-enable-taskmgr"),
        "policy-disable-cmd" => Some("policy-enable-cmd"),
        "policy-disable-regedit" => Some("policy-enable-regedit"),
        "audio-stop" => Some("audio-start"),
        "rdp-shadow-rollback" => None,
        _ => None,
    }
}

fn preset_info(preset: Preset) -> fleetcontrol_shared::PresetInfo {
    fleetcontrol_shared::PresetInfo {
        id: preset.id.to_string(),
        category: preset.category.to_string(),
        name: preset.name.to_string(),
        description: preset.description.to_string(),
        shell: match preset.shell {
            Shell::Cmd => fleetcontrol_shared::PresetShell::Cmd,
            Shell::PowerShell => fleetcontrol_shared::PresetShell::PowerShell,
        },
        dangerous: preset.dangerous,
        script: preset.script.to_string(),
        parameters: script_parameters(preset.script),
        counter_preset_id: counter_preset_id(preset.id).map(str::to_string),
        custom: false,
    }
}

pub fn preset_infos(
    custom_presets: &[crate::config::CustomPresetSection],
) -> Vec<fleetcontrol_shared::PresetInfo> {
    let mut result: Vec<_> = presets().into_iter().map(preset_info).collect();
    result.extend(
        custom_presets
            .iter()
            .map(|preset| fleetcontrol_shared::PresetInfo {
                id: preset.id.clone(),
                category: preset.category.clone(),
                name: preset.name.clone(),
                description: preset.description.clone(),
                shell: preset.shell,
                dangerous: preset.dangerous,
                script: preset.script.clone(),
                parameters: script_parameters(&preset.script),
                counter_preset_id: None,
                custom: true,
            }),
    );
    result
}

pub fn preset_by_id(
    custom_presets: &[crate::config::CustomPresetSection],
    preset_id: &str,
) -> Option<fleetcontrol_shared::PresetInfo> {
    preset_infos(custom_presets)
        .into_iter()
        .find(|preset| preset.id == preset_id)
}

#[cfg(test)]
mod tests {
    #[test]
    fn wrap_powershell_produces_encoded_command() {
        let presets = super::presets();
        let ps = presets
            .iter()
            .find(|preset| preset.shell == super::Shell::PowerShell)
            .unwrap();
        let wrapped =
            super::wrap_custom_script(fleetcontrol_shared::PresetShell::PowerShell, ps.script);
        let text = String::from_utf8(wrapped).unwrap();
        assert!(text.contains("-EncodedCommand"));
        assert!(text.starts_with("@echo off"));
    }

    #[test]
    fn wrap_cmd_encodes_cyrillic_as_cp866() {
        let wrapped =
            super::wrap_custom_script(fleetcontrol_shared::PresetShell::Cmd, "echo Привет\n");
        // «П» в CP866 — 0x8F; UTF-8-последовательности (0xD0+) быть не должно.
        assert!(wrapped.contains(&0x8F));
        assert!(!wrapped.contains(&0xD0));
        // LF нормализуется в CRLF.
        assert!(wrapped.windows(2).any(|w| w == b"\r\n"));
    }

    #[test]
    fn every_preset_has_content() {
        for preset in super::presets() {
            assert!(!preset.script.is_empty(), "{}: empty script", preset.id);
            assert!(
                !preset.description.is_empty(),
                "{}: empty description",
                preset.id
            );
        }
    }
}
