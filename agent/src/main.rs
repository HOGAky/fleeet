mod bundle;
mod config;
mod console;
mod encoding;
mod exec;
mod net;
mod screen;
mod security;
mod service;
mod shadow;
mod tls;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use crate::config::{default_config_path, load_or_create, AgentConfig};
use crate::net::run_agent;

#[derive(Debug, Parser)]
#[command(
    name = "fleetcontrol-agent",
    version,
    about = "FleetControl remote management agent"
)]
struct Args {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    service: bool,
    #[arg(long)]
    install: bool,
    #[arg(long)]
    uninstall: bool,
    /// Скрытый режим второй фазы самообновления: запускается отсоединённо
    /// процессом-фазой 1, пользователю не предназначен.
    #[arg(long, hide = true)]
    update_worker: bool,
    /// Скрытый режим screen capture worker в пользовательской сессии.
    #[arg(long, hide = true)]
    screen_worker: bool,
    /// Имя named pipe, заранее созданного службой с ACL на пользователя сессии.
    #[arg(long, hide = true)]
    pipe: Option<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    // Screen worker запускается в пользовательской сессии и не должен читать
    // agent.toml/token из ACL-закрытого ProgramData: ему нужен только pipe.
    if args.screen_worker {
        let pipe = args
            .pipe
            .clone()
            .ok_or_else(|| anyhow::anyhow!("--screen-worker requires --pipe"))?;
        let _log_guard = init_screen_worker_logging();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("fleetcontrol-screen-worker")
            .build()?;
        return runtime.block_on(crate::screen::run_screen_worker(pipe));
    }
    // Фаза 2 самообновления: отсоединённый воркер, ничего кроме подмены бинаря.
    if args.update_worker {
        return service::run_update_worker();
    }
    // Запуск из стейджинг-каталога файловых передач не как служба означает, что
    // сервер прислал этот exe с включённым «запустить после загрузки» — то есть
    // это инжекция обновления. Перезапускаемся отсоединённым воркером и сразу
    // завершаемся: агент убьёт отслеживаемых детей при остановке службы.
    if !args.install && !args.service && !args.uninstall {
        if let Ok(exe) = std::env::current_exe() {
            if service::is_staged_update_launch(&exe) {
                println!("Staged update detected: spawning detached update worker");
                service::launch_detached_worker(&exe)?;
                return Ok(());
            }
        }
    }
    // Двойной клик по fleetcontrol-setup.exe (без аргументов): если в хвост
    // приклеен комплект — это установщик, а не запуск агента.
    let bare_double_click = std::env::args_os().len() <= 1;
    let is_bundle_installer = bare_double_click
        && std::env::current_exe()
            .ok()
            .and_then(|exe| bundle::extract_bundle(&exe))
            .is_some();
    if args.install || is_bundle_installer {
        if !bundle::is_elevated() {
            // Двойной клик по установщику: перезапускаемся через UAC сами.
            // При пустом пароле администратора UAC спрашивает только кнопку «Да».
            if bundle::relaunch_elevated() {
                return Ok(());
            }
            anyhow::bail!("Administrator rights required. Right click, Run as administrator.");
        }
        let exe = std::env::current_exe()?;
        let result = service::install_service(&exe);
        // Даём прочитать результат перед закрытием консольного окна.
        println!("Press Enter to close...");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        return result;
    }
    if args.uninstall {
        return service::uninstall_service();
    }

    let config_path = args.config.clone().unwrap_or_else(default_config_path);
    let config = Arc::new(load_or_create(&config_path)?);
    let _log_guard = init_logging(&config);
    // rustls 0.23: явно устанавливаем криптопровайдер aws-lc-rs как процессный по умолчанию.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    if args.service {
        return service::run_as_service(config_path);
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("fleetcontrol-agent")
        .build()?;
    runtime.block_on(async move {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = shutdown_tx.send(true);
            }
        });
        tracing::info!(agent_id = %config.agent.id, server = %config.agent.server, "starting FleetControl agent");
        // Служба живёт неделями — чистим старые логи не только при старте, но и раз в час.
        let log_file = config.logging.file.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                let path = PathBuf::from(&log_file);
                if let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) {
                    cleanup_old_logs(dir, name);
                }
            }
        });
        let token_path = crate::config::token_file_path(&config_path);
        run_agent(config, token_path, config_path, shutdown_rx).await
    })
}

fn init_screen_worker_logging() -> Option<tracing_appender::non_blocking::WorkerGuard> {
    // ProgramData\\FleetControl намеренно закрыт ACL до SYSTEM/Administrators.
    // Worker исполняется под обычным пользователем сессии, поэтому его диагностический
    // лог живёт в пользовательском профиле; основной канал диагностики — typed pipe в службу.
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("TEMP").map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    let directory = base.join("FleetControl").join("logs");
    if std::fs::create_dir_all(&directory).is_err() {
        return None;
    }
    let file_name = "screen-worker.log";
    cleanup_old_logs(&directory, file_name);
    let appender = tracing_appender::rolling::daily(&directory, file_name);
    let (writer, guard) = tracing_appender::non_blocking(appender);
    let filter = EnvFilter::try_new("info").unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .with_ansi(false)
        .init();
    Some(guard)
}

fn init_logging(config: &AgentConfig) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    let path = PathBuf::from(&config.logging.file);
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("fleetcontrol-agent.log");
    std::fs::create_dir_all(directory).ok();
    cleanup_old_logs(directory, file_name);
    // Дневная ротация + автоочистка: на диске остаются только последние 24 часа.
    let appender = tracing_appender::rolling::daily(directory, file_name);
    let (writer, guard) = tracing_appender::non_blocking(appender);
    let filter =
        EnvFilter::try_new(&config.logging.level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .with_ansi(false)
        .init();
    Some(guard)
}

/// Удаляет ротированные логи старше 24 часов. Текущий файл не трогает:
/// tracing-appender хранит дневные файлы как `agent.log.YYYY-MM-DD`.
fn cleanup_old_logs(directory: &std::path::Path, file_name: &str) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let max_age = std::time::Duration::from_secs(24 * 3600);
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(&format!("{file_name}.")) {
            continue;
        }
        let too_old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age > max_age);
        if too_old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}
