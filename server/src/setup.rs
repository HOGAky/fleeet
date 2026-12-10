use std::path::{Path, PathBuf};

/// Каталог установки сервера в production.
pub const INSTALL_DIR: &str = r"C:\Program Files\FleetControl";
pub const DATA_DIR: &str = r"C:\ProgramData\FleetControl";

/// Встроенный в серверный бинарник agent.exe (если собран с resources/agent.exe).
#[cfg(embedded_agent)]
pub const EMBEDDED_AGENT: &[u8] = include_bytes!("../resources/agent.exe");

/// Команда без консольного окна: сервер — GUI-приложение, и без флага
/// CREATE_NO_WINDOW каждый вызов sc/netsh/icacls мигал бы консолью на рабочем
/// столе администратора.
pub fn hidden_command(program: &str) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

pub fn has_embedded_agent() -> bool {
    cfg!(embedded_agent)
}

/// Возвращает байты agent.exe: сначала встроенный ресурс, затем файл рядом с server.exe
/// или в каталоге установки. Нужен для удалённой установки агентов.
pub fn agent_binary_bytes() -> Option<Vec<u8>> {
    #[cfg(embedded_agent)]
    {
        return Some(EMBEDDED_AGENT.to_vec());
    }
    #[allow(unreachable_code)]
    find_agent_binary_on_disk().and_then(|path| std::fs::read(path).ok())
}

/// Ищет agent.exe на диске: рядом с текущим exe, в каталоге установки, в cwd.
fn find_agent_binary_on_disk() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("agent.exe"));
            candidates.push(dir.join("fleetcontrol-agent.exe"));
        }
    }
    candidates.push(Path::new(INSTALL_DIR).join("agent.exe"));
    candidates.push(PathBuf::from("agent.exe"));
    candidates.push(PathBuf::from("fleetcontrol-agent.exe"));
    candidates.into_iter().find(|path| path.exists())
}

/// Проверка прав администратора: `net session` доступна только с повышением.
fn is_elevated() -> bool {
    hidden_command("net")
        .args(["session"])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

pub struct SetupReport {
    /// Полная автоустановка выполнена при этом запуске.
    pub installed_fresh: bool,
    pub messages: Vec<String>,
}

/// Самоустановка сервера при первом запуске из любого места:
/// копирует exe в Program Files, выгружает встроенный agent.exe,
/// открывает порт в брандмауэре, создаёт задачу автозапуска.
/// Вызывается только когда конфиг в ProgramData ещё не создан (первый запуск).
pub fn auto_install() -> SetupReport {
    let mut report = SetupReport {
        installed_fresh: false,
        messages: Vec::new(),
    };
    if !cfg!(windows) || !is_elevated() {
        report
            .messages
            .push("Нет прав администратора: работаем в portable-режиме, файлы рядом с exe".into());
        return report;
    }

    let install_dir = Path::new(INSTALL_DIR);
    let data_dir = Path::new(DATA_DIR);
    if std::fs::create_dir_all(install_dir).is_err() || std::fs::create_dir_all(data_dir).is_err() {
        report
            .messages
            .push("Не удалось создать каталоги установки".into());
        return report;
    }

    // Копируем сам сервер в Program Files (если запущен не оттуда).
    if let Ok(exe) = std::env::current_exe() {
        let target = install_dir.join("server.exe");
        let same = exe
            .canonicalize()
            .ok()
            .zip(target.canonicalize().ok())
            .map(|(a, b)| a == b)
            .unwrap_or(false);
        if !same {
            match std::fs::copy(&exe, &target) {
                Ok(_) => report
                    .messages
                    .push(format!("Сервер установлен в {}", target.display())),
                Err(error) => report
                    .messages
                    .push(format!("Не удалось скопировать server.exe: {error}")),
            }
        }
    }

    // Выгружаем agent.exe для последующей удалённой установки.
    let agent_target = install_dir.join("agent.exe");
    if !agent_target.exists() {
        if let Some(bytes) = agent_binary_bytes() {
            match std::fs::write(&agent_target, &bytes) {
                Ok(_) => report
                    .messages
                    .push(format!("agent.exe выгружен в {}", agent_target.display())),
                Err(error) => report
                    .messages
                    .push(format!("Не удалось записать agent.exe: {error}")),
            }
        }
    }

    // Брандмауэр: порты сервера агентов, операторов и HTTP-раздачи установщика.
    if ensure_firewall_rule("FleetControl Server 9000", 9000) {
        report
            .messages
            .push("Порт 9000 открыт в брандмауэре (Domain/Private)".into());
    } else {
        report
            .messages
            .push("Не удалось открыть порт 9000 — откройте вручную".into());
    }
    if ensure_firewall_rule(
        "FleetControl-Operator",
        fleetcontrol_shared::DEFAULT_OPERATOR_PORT,
    ) {
        report.messages.push(format!(
            "Порт {} (оператор) открыт в брандмауэре (Domain/Private)",
            fleetcontrol_shared::DEFAULT_OPERATOR_PORT
        ));
    } else {
        report.messages.push(format!(
            "Не удалось открыть порт {} (оператор) — откройте вручную",
            fleetcontrol_shared::DEFAULT_OPERATOR_PORT
        ));
    }

    // Автозапуск GUI сервера при входе администратора.
    let task = hidden_command("schtasks")
        .args([
            "/create",
            "/f",
            "/tn",
            "FleetControlServer",
            "/sc",
            "onlogon",
            "/rl",
            "highest",
            "/tr",
            "\"C:\\Program Files\\FleetControl\\server.exe\"",
        ])
        .output();
    if matches!(task, Ok(output) if output.status.success()) {
        report
            .messages
            .push("Автозапуск сервера при входе настроен (планировщик задач)".into());
    }

    report.installed_fresh = true;
    report
}

/// Удаляет правило брандмауэра — вызывается при выключении временной HTTP-раздачи.
pub fn remove_firewall_rule(rule_name: &str) {
    let _ = hidden_command("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule_name}"),
        ])
        .output();
}

/// Идемпотентно создаёт правило брандмауэра для входящего TCP-порта.
/// Требует прав администратора; при их отсутствии тихо возвращает false.
pub fn ensure_firewall_rule(rule_name: &str, port: u16) -> bool {
    let _ = hidden_command("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule_name}"),
        ])
        .output();
    hidden_command("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=in",
            "action=allow",
            "protocol=TCP",
            &format!("localport={port}"),
            "profile=domain,private",
        ])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}
