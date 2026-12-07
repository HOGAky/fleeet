use anyhow::Result;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Процессы-помощники не должны мигать консольными окнами.
fn hidden_command(program: &str) -> Command {
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

pub const SERVICE_NAME: &str = "FleetControlAgent";
pub const INSTALL_DIR: &str = r"C:\Program Files\FleetControl";
pub const PROGRAM_DATA_DIR: &str = r"C:\ProgramData\FleetControl";

/// Спрашивает папку установки с разумным дефолтом. В неинтерактивном режиме
/// (stdin закрыт) — молча дефолт. Отклоняет неабсолютные пути и подозрительные
/// пользовательские каталоги: в Downloads/рабочем столе ученика службе не место.
fn choose_install_dir() -> PathBuf {
    use std::io::Write;
    print!("Install directory [C:\\Program Files\\FleetControl] (Enter = default): ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_ok() {
        let trimmed = line.trim().trim_matches('"');
        if trimmed.is_empty() {
            return PathBuf::from(INSTALL_DIR);
        }
        let candidate = PathBuf::from(trimmed);
        if !candidate.is_absolute() {
            println!("Not an absolute path, using default");
        } else if trimmed.starts_with(r"C:\Users\") {
            println!("Refusing user-writable location, using default");
        } else {
            return candidate;
        }
    }
    PathBuf::from(INSTALL_DIR)
}

pub fn install_service(current_exe: &Path) -> Result<()> {
    println!("FleetControl Agent installer");
    let install_dir = choose_install_dir();
    println!("Installing to {}", install_dir.display());
    std::fs::create_dir_all(&install_dir)?;
    std::fs::create_dir_all(PROGRAM_DATA_DIR)?;
    std::fs::create_dir_all(r"C:\ProgramData\FleetControl\files")?;
    std::fs::create_dir_all(r"C:\ProgramData\FleetControl\logs")?;
    // Если exe является самоустанавливающимся комплектом (сервер приклеил
    // конфиг и сертификат в хвост) — выписываем их. Конфиг перезаписываем
    // всегда: свежий установщик означает намерение привязаться к текущему
    // серверу. Токен живёт в agent.token и не страдает.
    if let Some(bundle) = crate::bundle::extract_bundle(current_exe) {
        std::fs::write(
            PathBuf::from(PROGRAM_DATA_DIR).join("agent.toml"),
            &bundle.agent_toml,
        )?;
        if !bundle.server_cert_pem.is_empty() {
            std::fs::write(
                PathBuf::from(PROGRAM_DATA_DIR).join("server-cert.pem"),
                &bundle.server_cert_pem,
            )?;
        }
        println!("Bundle found: server config and certificate extracted");
    }
    // Идемпотентность: если служба уже существует — остановить, дождаться выхода
    // процесса и удалить ПЕРЕД копированием exe, иначе файл занят и sc create падает.
    if service_exists() {
        let _ = run_sc(&["stop", SERVICE_NAME]);
        // Ждём до 10 секунд, пока процесс освободит исполняемый файл.
        for _ in 0..20 {
            if !service_is_running() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let _ = run_sc(&["delete", SERVICE_NAME]);
        // SCM удаляет службу асинхронно, особенно если кто-то держит открытый handle.
        for _ in 0..20 {
            if !service_exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    let target = install_dir.join("agent.exe");
    // Если exe всё ещё занят — пробуем несколько раз с паузой.
    let mut copy_result = std::fs::copy(current_exe, &target);
    for _ in 0..10 {
        if copy_result.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        copy_result = std::fs::copy(current_exe, &target);
    }
    copy_result?;
    let config_path = PathBuf::from(PROGRAM_DATA_DIR).join("agent.toml");
    if !config_path.exists() {
        let config = crate::config::AgentConfig::default();
        std::fs::write(&config_path, toml::to_string_pretty(&config)?)?;
    }
    let _ = hidden_command("icacls")
        .arg(&config_path)
        .args(["/inheritance:r", "/grant", "*S-1-5-32-544:F", "*S-1-5-18:F"])
        .output();
    let bin_path = format!(
        "\"{}\" --service --config \"{}\"",
        target.display(),
        config_path.display()
    );
    run_sc(&[
        "create",
        SERVICE_NAME,
        "binPath=",
        &bin_path,
        "start=",
        "auto",
        "obj=",
        "LocalSystem",
    ])?;
    run_sc(&[
        "description",
        SERVICE_NAME,
        "Fleet Control remote management agent",
    ])?;
    run_sc(&[
        "failure",
        SERVICE_NAME,
        "reset=",
        "86400",
        "actions=",
        "restart/60000/restart/60000/restart/60000",
    ])?;
    run_sc(&["start", SERVICE_NAME])?;
    println!("Служба {SERVICE_NAME} установлена и запущена");
    Ok(())
}

pub fn uninstall_service() -> Result<()> {
    let _ = run_sc(&["stop", SERVICE_NAME]);
    run_sc(&["delete", SERVICE_NAME])?;
    println!("Служба {SERVICE_NAME} удалена. Файлы в ProgramData и Program Files не удаляются автоматически.");
    Ok(())
}

// ---------- Самообновление через «отправил файл и запустил» ----------
//
// Сценарий: сервер передаёт новый agent.exe в стейджинг-каталог файловых
// передач и запускает его после загрузки. Запущенный процесс — дочерний для
// службы старого агента и отслеживается ею: при остановке службы его убьют.
// Поэтому работа двухфазная:
//   фаза 1 (этот процесс) — порождает отсоединённую копию себя с флагом
//     --update-worker и немедленно завершается (сервер видит успешный запуск);
//   фаза 2 (воркер) — уже не отслеживается агентом: ждёт, останавливает службу,
//     подменяет бинарь службы собой, запускает службу и удаляет свой файл.

/// Каталог стейджинга файловых передач: единственное место, куда серверу
/// разрешено складывать exe, поэтому запуск отсюда означает инжекцию обновления.
pub fn staging_files_dir() -> PathBuf {
    PathBuf::from(PROGRAM_DATA_DIR).join("files")
}

/// True, если текущий exe запущен из стейджинг-каталога при установленной службе.
pub fn is_staged_update_launch(exe: &Path) -> bool {
    exe.starts_with(staging_files_dir()) && service_exists()
}

/// Фаза 1: отсоединённый запуск воркера. DETACHED_PROCESS + новая группа процессов —
/// воркер не получает ctrl-событий родителя и не убивается при остановке службы.
pub fn launch_detached_worker(exe: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new(exe)
            .arg("--update-worker")
            .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| anyhow::anyhow!("spawn detached update worker: {e}"))?;
    }
    Ok(())
}

/// Путь к бинарю службы из SCM; при неудаче — дефолтный каталог установки.
fn service_binary_path() -> PathBuf {
    if let Ok(output) = hidden_command("sc.exe").args(["qc", SERVICE_NAME]).output() {
        let text = crate::encoding::decode_console_output(&output.stdout);
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with("BINARY_PATH_NAME") {
                if let Some(rest) = line.split_once(':').map(|pair| pair.1) {
                    let rest = rest.trim();
                    if let Some(stripped) = rest.strip_prefix('"') {
                        if let Some(end) = stripped.find('"') {
                            return PathBuf::from(&stripped[..end]);
                        }
                    }
                    let cut = rest.split(" --").next().unwrap_or(rest);
                    return PathBuf::from(cut.trim().trim_matches('"'));
                }
            }
        }
    }
    PathBuf::from(INSTALL_DIR).join("agent.exe")
}

/// Фаза 2: подмена бинаря службы с перезапуском. Запускается отсоединённо,
/// поэтому переживает остановку службы, которую сам же и выполняет.
pub fn run_update_worker() -> Result<()> {
    let exe = std::env::current_exe()?;
    // Даже если фаза 1 ещё не завершилась — не страшно, службу останавливаем
    // с запасом: сначала ждём, потом стоп.
    std::thread::sleep(std::time::Duration::from_secs(3));
    let target = service_binary_path();
    let _ = hidden_command("net.exe")
        .args(["stop", SERVICE_NAME])
        .status();
    // Служба отпускает exe не мгновенно — пробуем копировать до минуты.
    let mut copied = false;
    for _ in 0..120 {
        if std::fs::copy(&exe, &target).is_ok() {
            copied = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    // Службу поднимаем в любом случае: если подмена не удалась, вернётся
    // старая версия — это лучше, чем оставить ПК без агента.
    let _ = hidden_command("net.exe")
        .args(["start", SERVICE_NAME])
        .status();
    if copied {
        // Свой файл из стейджинга удаляем через отложенный cmd: работающий
        // exe сам себя удалить не может, а через 2 секунды этот процесс завершится.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let cleanup = format!("timeout /t 2 /nobreak >nul & del \"{}\"", exe.display());
            let _ = Command::new("cmd.exe")
                .args(["/c", &cleanup])
                .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
                .spawn();
        }
    }
    Ok(())
}

fn service_exists() -> bool {
    hidden_command("sc.exe")
        .args(["query", SERVICE_NAME])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn service_is_running() -> bool {
    hidden_command("sc.exe")
        .args(["query", SERVICE_NAME])
        .output()
        .map(|o| {
            let text = crate::encoding::decode_console_output(&o.stdout);
            text.contains("RUNNING")
        })
        .unwrap_or(false)
}

fn run_sc(args: &[&str]) -> Result<()> {
    let output = hidden_command("sc.exe").args(args).output()?;
    if output.status.success() {
        return Ok(());
    }
    let stdout = crate::encoding::decode_console_output(&output.stdout);
    let stderr = crate::encoding::decode_cp866(&output.stderr);
    anyhow::bail!("sc {:?} failed: {}{}", args, stdout, stderr)
}

#[cfg(windows)]
mod windows_service_impl {
    use super::SERVICE_NAME;
    use anyhow::Result;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;
    use tokio::sync::watch;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_dispatcher;

    static SERVICE_CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

    windows_service::define_windows_service!(ffi_service_main, fleetcontrol_service_main);

    pub fn run_as_service(config_path: PathBuf) -> Result<()> {
        SERVICE_CONFIG_PATH
            .set(config_path)
            .map_err(|_| anyhow::anyhow!("service config path already initialized"))?;
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
        Ok(())
    }

    fn fleetcontrol_service_main(_arguments: Vec<OsString>) {
        if let Err(error) = service_main_impl() {
            tracing::error!(%error, "service failed");
        }
    }

    fn service_main_impl() -> Result<()> {
        let (stop_tx, stop_rx) = watch::channel(false);
        let event_handler = {
            let stop_tx = stop_tx.clone();
            move |control_event| -> ServiceControlHandlerResult {
                match control_event {
                    ServiceControl::Stop => {
                        let _ = stop_tx.send(true);
                        ServiceControlHandlerResult::NoError
                    }
                    ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                    _ => ServiceControlHandlerResult::NotImplemented,
                }
            }
        };
        let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        })?;

        let result = (|| -> Result<()> {
            let config_path = SERVICE_CONFIG_PATH
                .get()
                .cloned()
                .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\FleetControl\agent.toml"));
            let config = Arc::new(crate::config::load_or_create(&config_path)?);
            status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::Running,
                controls_accepted: ServiceControlAccept::STOP,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::default(),
                process_id: None,
            })?;

            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("fleetcontrol-agent")
                .build()?;
            let token_path = crate::config::token_file_path(&config_path);
            runtime.block_on(crate::net::run_agent(
                config,
                token_path,
                config_path,
                stop_rx,
            ))
        })();

        if let Err(error) = &result {
            tracing::error!(%error, "agent runtime stopped with error");
        }
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(if result.is_ok() { 0 } else { 1 }),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })?;
        result
    }
}

#[cfg(windows)]
pub use windows_service_impl::run_as_service;

#[cfg(not(windows))]
pub fn run_as_service(_config_path: PathBuf) -> Result<()> {
    anyhow::bail!("Windows services are supported only on Windows")
}
