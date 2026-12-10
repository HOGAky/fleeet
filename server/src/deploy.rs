use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Статус удалённой установки на один хост — UI показывает построчно.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployStatus {
    Pending,
    Working(String),
    Success(String),
    Failed(String),
}

impl std::fmt::Display for DeployStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => write!(f, "в очереди"),
            Self::Working(step) => write!(f, "{step}"),
            Self::Success(msg) => write!(f, "готово: {msg}"),
            Self::Failed(msg) => write!(f, "ошибка: {msg}"),
        }
    }
}

#[derive(Debug, Default)]
pub struct DeployState {
    pub in_progress: bool,
    pub results: Vec<(Ipv4Addr, DeployStatus)>,
}

pub type SharedDeploy = Arc<Mutex<DeployState>>;

impl DeployState {
    pub fn to_info(&self) -> fleetcontrol_shared::DeployProgressInfo {
        fleetcontrol_shared::DeployProgressInfo {
            in_progress: self.in_progress,
            results: self
                .results
                .iter()
                .map(|(ip, status)| {
                    let (state, message) = match status {
                        DeployStatus::Pending => ("pending".into(), status.to_string()),
                        DeployStatus::Working(_) => ("working".into(), status.to_string()),
                        DeployStatus::Success(_) => ("success".into(), status.to_string()),
                        DeployStatus::Failed(_) => ("failed".into(), status.to_string()),
                    };
                    fleetcontrol_shared::DeployHostResult {
                        ip: ip.to_string(),
                        state,
                        message,
                    }
                })
                .collect(),
        }
    }
}

pub struct DeployParams {
    pub hosts: Vec<Ipv4Addr>,
    pub username: String,
    pub password: String,
    pub server_address: String,
    pub install_key: String,
    pub server_cert_pem: Vec<u8>,
}

fn set_status(
    state: &SharedDeploy,
    ip: Ipv4Addr,
    status: DeployStatus,
    on_update: &Option<Arc<dyn Fn() + Send + Sync>>,
) {
    if let Ok(mut guard) = state.lock() {
        if let Some(entry) = guard.results.iter_mut().find(|(host, _)| *host == ip) {
            entry.1 = status;
        }
    }
    if let Some(cb) = on_update {
        cb();
    }
}

/// Запускает удалённую установку агента на выбранные хосты в фоновом потоке.
///
/// Механика — только штатные инструменты Windows: `net use` открывает доступ к
/// административному ресурсу C$, файлы пишутся по UNC-пути, а служба создаётся
/// через `sc.exe \\host`, который умеет работать с удалённым Service Control Manager.
/// Требования к целевому ПК: включённый "File and Printer Sharing"/админресурсы и
/// учётная запись с правами администратора на той машине.
pub fn deploy_agents(
    state: SharedDeploy,
    params: DeployParams,
    agent_binary: Vec<u8>,
    on_update: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    {
        let mut guard = match state.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        guard.in_progress = true;
        guard.results = params
            .hosts
            .iter()
            .map(|ip| (*ip, DeployStatus::Pending))
            .collect();
    }
    if let Some(cb) = &on_update {
        cb();
    }
    std::thread::spawn(move || {
        let mut params = params;
        for ip in &params.hosts {
            let result = deploy_one(*ip, &params, &agent_binary, &state, &on_update);
            match result {
                Ok(msg) => set_status(&state, *ip, DeployStatus::Success(msg), &on_update),
                Err(msg) => set_status(&state, *ip, DeployStatus::Failed(msg), &on_update),
            }
        }
        // Затираем пароль в памяти сразу после завершения, а не ждём drop —
        // секрет не должен лежать в heap дольше необходимого.
        unsafe {
            let bytes = params.password.as_bytes_mut();
            bytes.fill(0);
        }
        params.password.clear();
        params.install_key.clear();
        if let Ok(mut guard) = state.lock() {
            guard.in_progress = false;
        }
        if let Some(cb) = &on_update {
            cb();
        }
    });
}

fn deploy_one(
    ip: Ipv4Addr,
    params: &DeployParams,
    agent_binary: &[u8],
    state: &SharedDeploy,
    on_update: &Option<Arc<dyn Fn() + Send + Sync>>,
) -> Result<String, String> {
    let step = |text: &str| set_status(state, ip, DeployStatus::Working(text.into()), on_update);

    step("подключение к административному ресурсу");
    let share = format!(r"\\{ip}\C$");
    // Подключение SMB-ресурса через WNetAddConnection2W: пароль НЕ попадает
    // в командную строку процесса (а та видна другим процессам и мониторам).
    if let Err(error) = wnet_connect(&share, &params.username, &params.password) {
        return Err(format!(
            "подключение к C$ не удалось: неверные учётные данные или нет доступа ({error})"
        ));
    }
    // Гарантированно освобождаем SMB-сессию в конце, даже при ошибках ниже.
    let cleanup = scopeguard_net_use(share.clone());
    let result = deploy_one_inner(ip, params, agent_binary, &step);
    drop(cleanup);
    result
}

fn deploy_one_inner(
    ip: Ipv4Addr,
    params: &DeployParams,
    agent_binary: &[u8],
    step: &dyn Fn(&str),
) -> Result<String, String> {
    let program_files = PathBuf::from(format!(r"\\{ip}\C$\Program Files\FleetControl"));
    let data_dir = PathBuf::from(format!(r"\\{ip}\C$\ProgramData\FleetControl"));

    step("создание каталогов");
    std::fs::create_dir_all(&program_files).map_err(|e| format!("каталог Program Files: {e}"))?;
    std::fs::create_dir_all(data_dir.join("files"))
        .map_err(|e| format!("каталог ProgramData: {e}"))?;
    std::fs::create_dir_all(data_dir.join("logs")).ok();

    step("копирование agent.exe");
    std::fs::write(program_files.join("agent.exe"), agent_binary)
        .map_err(|e| format!("запись agent.exe: {e}"))?;

    step("запись конфигурации и сертификата");
    let config = render_agent_config(params, ip);
    std::fs::write(data_dir.join("agent.toml"), config)
        .map_err(|e| format!("запись agent.toml: {e}"))?;
    if !params.server_cert_pem.is_empty() {
        std::fs::write(data_dir.join("server-cert.pem"), &params.server_cert_pem)
            .map_err(|e| format!("запись server-cert.pem: {e}"))?;
    }

    // Пересоздаём службу: stop/delete игнорируют отсутствие службы.
    step("регистрация службы");
    // sc.exe требует сервер в формате \\host — голый IP он воспринимает как неверную команду и печатает справку.
    let host = format!(r"\\{ip}");
    let _ = run_hidden(
        "sc.exe",
        &[host.clone(), "stop".into(), "FleetControlAgent".into()],
    );
    std::thread::sleep(std::time::Duration::from_millis(700));
    let _ = run_hidden(
        "sc.exe",
        &[host.clone(), "delete".into(), "FleetControlAgent".into()],
    );
    let bin_path =
        "\"C:\\Program Files\\FleetControl\\agent.exe\" --service --config \"C:\\ProgramData\\FleetControl\\agent.toml\"";
    let create = run_hidden(
        "sc.exe",
        &[
            host.clone(),
            "create".into(),
            "FleetControlAgent".into(),
            // binPath и значение — отдельные аргументы: проверенная форма, как в install-agent.ps1.
            "binPath=".into(),
            bin_path.into(),
            "start=".into(),
            "auto".into(),
            "obj=".into(),
            "LocalSystem".into(),
        ],
    );
    if !create.status.success() {
        return Err(format!(
            "sc create не удался: {}. Проверьте доступ к Service Control Manager (порты 445/135)",
            tail(&create.stderr)
        ));
    }
    let _ = run_hidden(
        "sc.exe",
        &[
            host.clone(),
            "failure".into(),
            "FleetControlAgent".into(),
            "reset=".into(),
            "86400".into(),
            "actions=".into(),
            "restart/60000/restart/60000/restart/60000".into(),
        ],
    );

    step("запуск службы");
    let start = run_hidden(
        "sc.exe",
        &[host, "start".into(), "FleetControlAgent".into()],
    );
    if !start.status.success() {
        return Err(format!(
            "служба создана, но не запустилась: {}",
            tail(&start.stderr)
        ));
    }
    Ok("служба запущена; ПК появится в списке через несколько секунд".into())
}

fn scopeguard_net_use(share: String) -> impl Drop {
    struct Guard(String);
    impl Drop for Guard {
        fn drop(&mut self) {
            wnet_disconnect(&self.0);
        }
    }
    Guard(share)
}

fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Открывает SMB-сессию к административному ресурсу без передачи пароля
/// в командной строке. Соединение непостоянное (не записывается в профиль).
#[cfg(windows)]
fn wnet_connect(share: &str, username: &str, password: &str) -> Result<(), String> {
    use windows_sys::Win32::NetworkManagement::WNet::{
        WNetAddConnection2W, NETRESOURCEW, RESOURCETYPE_DISK,
    };
    let share_wide = to_wide(share);
    let user_wide = to_wide(username);
    // Пустой пароль передаём как null — иначе API иногда отвергает пустую строку.
    let password_wide = to_wide(password);
    let password_ptr = if password.is_empty() {
        std::ptr::null()
    } else {
        password_wide.as_ptr()
    };
    let resource = NETRESOURCEW {
        dwScope: 0,
        dwType: RESOURCETYPE_DISK,
        dwDisplayType: 0,
        dwUsage: 0,
        lpLocalName: std::ptr::null_mut(),
        lpRemoteName: share_wide.as_ptr() as *mut u16,
        lpComment: std::ptr::null_mut(),
        lpProvider: std::ptr::null_mut(),
    };
    // dwflags = 0: соединение живёт до явного WNetCancelConnection2W/завершения
    // процесса сервера и не сохраняется в профиле пользователя.
    let rc = unsafe { WNetAddConnection2W(&resource, password_ptr, user_wide.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("Win32 error {rc}"))
    }
}

#[cfg(not(windows))]
fn wnet_connect(_share: &str, _username: &str, _password: &str) -> Result<(), String> {
    Err("unsupported platform".into())
}

#[cfg(windows)]
fn wnet_disconnect(share: &str) {
    use windows_sys::Win32::NetworkManagement::WNet::WNetCancelConnection2W;
    let share_wide = to_wide(share);
    // fforce = 1: закрыть даже при открытых файлах — семантика `net use /delete /y`.
    unsafe {
        WNetCancelConnection2W(share_wide.as_ptr(), 0, 1);
    }
}

#[cfg(not(windows))]
fn wnet_disconnect(_share: &str) {}

struct CmdOutput {
    status: std::process::ExitStatus,
    stderr: String,
}

// return внутри cfg(windows)-блока намеренный: на Windows ветка завершает функцию,
// а не-Windows ветка компилируется только на других платформах.
#[allow(clippy::needless_return)]
fn run_hidden(program: &str, args: &[String]) -> CmdOutput {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = std::process::Command::new(program)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        return match output {
            Ok(output) => CmdOutput {
                status: output.status,
                // Консольные утилиты Windows выводят в OEM-кодировке (CP866 для русских
                // систем), а не UTF-8 — декодируем правильно, иначе ошибки нечитаемы.
                stderr: decode_console_output(&output.stderr)
                    + &decode_console_output(&output.stdout),
            },
            Err(error) => CmdOutput {
                status: std::process::ExitStatus::default(),
                stderr: error.to_string(),
            },
        };
    }
    #[cfg(not(windows))]
    {
        let _ = (program, args);
        CmdOutput {
            status: std::process::ExitStatus::default(),
            stderr: "unsupported platform".into(),
        }
    }
}

/// Декодирует вывод консольной утилиты: пробуем UTF-8, затем CP866.
fn decode_console_output(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    let (decoded, _, _) = encoding_rs::IBM866.decode(bytes);
    decoded.into_owned()
}

/// Извлекает осмысленную часть вывода утилиты: sc.exe при синтаксической ошибке
/// печатает всю справку, где последняя строка — пример про NDIS, а не причина сбоя.
/// Поэтому отсекаем usage-блок и берём первые содержательные строки.
fn tail(text: &str) -> String {
    let cut = text.split("Examples:").next().unwrap_or(text);
    let meaningful: Vec<&str> = cut
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.starts_with("SYNTAX") && !line.starts_with("sc.exe")
        })
        .collect();
    let joined = if meaningful.is_empty() {
        text.trim().to_string()
    } else {
        meaningful.join(" | ")
    };
    joined.chars().take(200).collect()
}

/// TOML конфигурации агента. Пути — с прямыми слэшами: Windows их принимает,
/// а TOML не требует экранирования. Консоль включена сразу — это главный
/// сценарий удалённого управления.
/// Публичная обёртка для экспорта установщика из UI.
pub fn render_agent_config_public(server_address: &str, install_key: &str) -> String {
    render_agent_config_text(server_address, install_key)
}

fn render_agent_config(params: &DeployParams, ip: Ipv4Addr) -> String {
    let _ = ip;
    render_agent_config_text(&params.server_address, &params.install_key)
}

fn render_agent_config_text(server_address: &str, install_key: &str) -> String {
    // ID намеренно пустой-шаблонный: агент при первом запуске сам подставит pc-<hostname>,
    // если id начинается с "auto". Так каждая машина получит уникальное имя без ручной работы.
    format!(
        r#"[agent]
id = "auto"
server = "{server}"
install_key = "{install_key}"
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
enabled = true
default_shell = "cmd"
allowed_shells = ["cmd", "powershell"]
idle_timeout_sec = 300
max_sessions = 2

[logging]
file = "C:/ProgramData/FleetControl/logs/agent.log"
level = "info"
"#,
        server = server_address,
        install_key = install_key,
    )
}
