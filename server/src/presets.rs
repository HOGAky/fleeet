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

/// Оборачивает PowerShell-скрипт в .bat через -EncodedCommand: устойчиво
/// к кавычкам, переводам строк и кириллице (base64 от UTF-16LE).
pub fn wrap_script(preset: &Preset) -> String {
    let shell = match preset.shell {
        Shell::Cmd => fleetcontrol_shared::PresetShell::Cmd,
        Shell::PowerShell => fleetcontrol_shared::PresetShell::PowerShell,
    };
    wrap_custom_script(shell, preset.script)
}

pub fn wrap_custom_script(shell: fleetcontrol_shared::PresetShell, script: &str) -> String {
    match shell {
        fleetcontrol_shared::PresetShell::Cmd => script.to_string(),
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
        }
    }
}

pub fn preset_infos() -> Vec<fleetcontrol_shared::PresetInfo> {
    presets()
        .into_iter()
        .map(|preset| fleetcontrol_shared::PresetInfo {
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
        })
        .collect()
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
        let wrapped = super::wrap_script(ps);
        assert!(wrapped.contains("-EncodedCommand"));
        assert!(wrapped.starts_with("@echo off"));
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
