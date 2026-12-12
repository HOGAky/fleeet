#![cfg_attr(not(test), windows_subsystem = "windows")]

mod config;
mod deploy;
mod discovery;
mod http;
mod installer;
mod journal;
mod net;
mod opnet;
mod ops;
mod presets;
mod registry;
mod setup;
mod state;
mod tls;
mod ui;
mod wol;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::config::{default_config_path, load_or_create, ServerConfig};
use crate::journal::Journal;
use crate::net::{close_console, open_console, run_server, send_console_input, NetworkState};
use crate::ops::send_file_to_targets;
use crate::state::new_shared_ui;
use crate::ui::FleetControlApp;

#[derive(Debug, Parser)]
#[command(
    name = "fleetcontrol-server",
    version,
    about = "FleetControl management server"
)]
struct Args {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    no_gui: bool,
    /// Run an automated end-to-end check against the first connected agent and exit.
    #[arg(long, alias = "selftest")]
    self_test: bool,
    /// Держать тестовый screen stream к первому подключённому агенту до Ctrl+C.
    /// Скрытый ручной инструмент проверки user-session worker на живой машине.
    #[arg(long, hide = true)]
    screen_test: bool,
}

#[cfg(windows)]
fn attach_console_for_cli(alloc_fallback: bool) {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        AllocConsole, AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
    };
    unsafe {
        let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
        let has_redirected_stdout = !stdout.is_null() && stdout != INVALID_HANDLE_VALUE;
        if !has_redirected_stdout && AttachConsole(ATTACH_PARENT_PROCESS) == 0 && alloc_fallback {
            AllocConsole();
        }
    }
}

#[cfg(not(windows))]
fn attach_console_for_cli(_alloc_fallback: bool) {}

fn maybe_attach_cli_console() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let is_selftest_or_headless = raw_args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--self-test" | "--selftest" | "--no-gui" | "--screen-test"
        )
    });
    let is_help_or_version = raw_args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help" | "-V" | "--version"));
    if is_selftest_or_headless || is_help_or_version {
        attach_console_for_cli(is_selftest_or_headless);
    }
}

fn main() -> Result<()> {
    maybe_attach_cli_console();
    let args = Args::parse();
    // Самоустановка при первом запуске release-бинарника: копирование в Program Files,
    // правило брандмауэра, автозапуск. В dev-режиме (debug-сборка с локальным server.toml) пропускаем.
    let mut setup_messages: Vec<String> = Vec::new();
    if args.config.is_none() && !cfg!(debug_assertions) {
        let default_data_config = std::path::Path::new(crate::setup::DATA_DIR).join("server.toml");
        if !default_data_config.exists() {
            let report = crate::setup::auto_install();
            setup_messages = report.messages;
        }
    }
    let config_path = args.config.unwrap_or_else(default_config_path);
    let config = Arc::new(load_or_create(&config_path)?);
    cleanup_stale_preset_files(&config.files.storage_dir);
    crate::opnet::cleanup_all_operator_uploads_on_startup(&config.files.storage_dir);
    let _log_guard = init_logging(&config, &config_path);
    // rustls 0.23: явно устанавливаем криптопровайдер aws-lc-rs как процессный по умолчанию.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("fleetcontrol-server")
        .build()?;

    let ui = new_shared_ui();
    let journal_path = PathBuf::from(&config.logging.journal_file);
    let journal = Journal::open(&journal_path)?;
    // Retention журнала: удаляем записи старше 90 дней, чтобы SQLite не рос бессрочно.
    match journal.purge_older_than(chrono::Duration::days(90)) {
        Ok(deleted) if deleted > 0 => {
            tracing::info!(deleted, "purged old journal entries");
        }
        Err(error) => {
            tracing::warn!(%error, "failed to purge old journal entries");
        }
        _ => {}
    }
    let registry_path = journal_path
        .parent()
        .map(|parent| parent.join("fleetcontrol-registry.db"))
        .unwrap_or_else(|| PathBuf::from("fleetcontrol-registry.db"));
    let registry = crate::registry::Registry::open(&registry_path)?;
    if let Ok(mut state) = ui.write() {
        let mut entries = journal.latest_entries(2000);
        // В памяти держим ограниченный вывод — полный остаётся в SQLite.
        for entry in &mut entries {
            crate::state::cap_stream_in_memory(&mut entry.stdout);
            crate::state::cap_stream_in_memory(&mut entry.stderr);
        }
        state.operations = entries;
        // Восстанавливаем постоянный реестр ПК: все известные машины видны даже офлайн.
        for record in registry.all() {
            state.agents.insert(
                record.agent_id.clone(),
                crate::state::AgentUi {
                    agent_id: record.agent_id,
                    hostname: record.hostname,
                    ip: record.last_ip,
                    agent_version: record.agent_version,
                    os: record.os,
                    mac_address: record.mac_address,
                    status: record.status,
                    online: false,
                    connected_at: None,
                    last_activity: record.last_seen,
                    active_task: None,
                    last_result: None,
                    waking_since: None,
                    display_name: record.display_name,
                    display_number: record.display_number,
                    zone_name: record.zone_name,
                    grid_x: record.grid_x,
                    grid_y: record.grid_y,
                    notes: record.notes,
                    active_session_id: record.active_session_id,
                },
            );
        }
    }
    // TLS: загружаем или генерируем самоподписанный сертификат сервера.
    // Агенты аутентифицируют сервер pinning-ом этого сертификата.
    let data_dir = journal_path
        .parent()
        .map(|parent| parent.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    // ACL всего data dir, а не только server.toml: журнал, реестр, консольные логи
    // и резервные копии тоже содержат чувствительные данные. В dev-режиме (data dir —
    // обычный каталог вроде testdata) это безопасный no-op по смыслу, но применяем
    // только к реальному ProgramData, чтобы не ломать права рабочего каталога разработчика.
    if data_dir.starts_with(crate::setup::DATA_DIR) {
        crate::tls::restrict_dir_acl(&data_dir);
    }
    let server_tls = crate::tls::load_or_generate(
        &data_dir.join("server-cert.pem"),
        &data_dir.join("server-key.pem"),
    )?;
    tracing::info!(
        pin = %server_tls.cert_pin,
        cert = %server_tls.cert_pem_path.display(),
        "TLS enabled; distribute server-cert.pem to agents for certificate pinning"
    );
    if args.no_gui || args.self_test {
        println!("Server certificate SHA-256 pin: {}", server_tls.cert_pin);
    }
    let tls_acceptor = tokio_rustls::TlsAcceptor::from(server_tls.config.clone());
    let cert_pem_bytes = std::fs::read(&server_tls.cert_pem_path).unwrap_or_default();
    let network = NetworkState::new(
        config.clone(),
        config_path.clone(),
        ui.clone(),
        journal,
        registry,
        tls_acceptor,
        server_tls.cert_pin.clone(),
        cert_pem_bytes.clone(),
    );

    // HTTP-раздача установщика по умолчанию ВЫКЛЮЧЕНА: открытый на весь LAN
    // канал без TLS, раздающий install key, — главный вектор атаки. Администратор
    // включает её вручную на вкладке развёртывания на 15 минут; URL содержит
    // одноразовый токен (см. ui.rs / http.rs).

    // Периодическая чистка консольных логов и стейджинга загрузок операторов:
    // сервер может работать неделями без перезапуска.
    {
        let log_dir = resolve_log_path(&config, &config_path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let storage_dir = config.files.storage_dir.clone();
        let log_file_name = resolve_log_path(&config, &config_path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("fleetcontrol-server.log")
            .to_string();
        runtime.spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
            loop {
                interval.tick().await;
                cleanup_console_logs(&log_dir);
                cleanup_old_logs(&log_dir, &log_file_name);
                crate::opnet::cleanup_stale_operator_uploads(&storage_dir);
            }
        });
    }

    {
        let network_task = network.clone();
        let ui_error = ui.clone();
        runtime.spawn(async move {
            if let Err(error) = run_server(network_task).await {
                tracing::error!(%error, "server listener failed");
                if let Ok(mut ui) = ui_error.write() {
                    ui.server_running = false;
                    ui.server_error = Some(error.to_string());
                }
            }
        });
    }

    {
        let op_network = network.clone();
        runtime.spawn(async move {
            crate::opnet::run_operator_server(op_network).await;
        });
    }

    if args.screen_test {
        runtime.block_on(run_screen_test(network.clone()));
        return Ok(());
    }

    if args.self_test {
        let self_test_network = network.clone();
        runtime.spawn(async move {
            run_self_test(self_test_network).await;
        });
    }

    if args.no_gui || args.self_test {
        tracing::info!("server started in headless mode");
        runtime.block_on(async {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            }
        });
        return Ok(());
    }

    if let Ok(mut state) = ui.write() {
        state.setup_messages = setup_messages;
    }
    let app = FleetControlApp::new(ui, network, config, config_path, runtime);
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1360.0, 860.0])
            .with_min_inner_size([980.0, 640.0]),
        ..Default::default()
    };
    eframe::run_native(
        "FleetControl Server",
        options,
        Box::new(move |_cc| Ok(Box::new(app))),
    )
    .map_err(|error| anyhow::anyhow!("GUI error: {error}"))?;
    Ok(())
}

async fn wait_first_agent(network: &NetworkState, prefix: &str) -> String {
    use tokio::time::{sleep, Duration, Instant};

    println!("{prefix}: waiting for an online agent");
    let wait_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(agent) = network
            .agents
            .iter()
            .next()
            .map(|entry| entry.key().clone())
        {
            return agent;
        }
        if Instant::now() > wait_deadline {
            println!("{prefix}: no agent connected within 30 seconds");
            std::process::exit(1);
        }
        sleep(Duration::from_millis(150)).await;
    }
}

async fn run_screen_test(network: NetworkState) {
    let agent_id = wait_first_agent(&network, "SCREEN-TEST").await;
    if let Err(error) = network
        .attach_screen_stream("server-screen-test", &agent_id, 10, 60, 0.5, false)
        .await
    {
        println!("SCREEN-TEST: failed to attach screen stream: {error}");
        std::process::exit(1);
    }
    println!(
        "SCREEN-TEST: stream to {agent_id} is active; keep this process running and press Ctrl+C to stop"
    );
    let _ = tokio::signal::ctrl_c().await;
    let _ = network.detach_screen_stream("server-screen-test").await;
    println!("SCREEN-TEST: stream stopped");
}

async fn run_self_test(network: NetworkState) {
    use fleetcontrol_shared::TaskStatus;
    use tokio::time::{sleep, Duration, Instant};

    let agent_id = wait_first_agent(&network, "SELFTEST").await;

    println!("SELFTEST: agent {agent_id} connected; testing file deployment");
    let test_file = std::env::temp_dir().join("fleetcontrol-selftest.bat");
    if let Err(error) = std::fs::write(
        &test_file,
        "@echo off\r\necho FLEETCONTROL_SELFTEST_OK\r\nexit /b 0\r\n",
    ) {
        println!("SELFTEST: failed to create test BAT: {error}");
        std::process::exit(1);
    }
    if let Err(error) = send_file_to_targets(
        network.clone(),
        vec![agent_id.clone()],
        test_file.display().to_string(),
        None,
        true,
        30,
    )
    .await
    {
        println!("SELFTEST: failed to queue file deployment: {error}");
        std::process::exit(1);
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    let deployment_result = loop {
        let operation = network.ui.read().ok().and_then(|ui| {
            ui.operations
                .iter()
                .find(|entry| entry.agent_id == agent_id && entry.operation_type == "send_file_run")
                .cloned()
        });
        if let Some(operation) = operation {
            if matches!(
                operation.status,
                TaskStatus::Completed
                    | TaskStatus::Failed
                    | TaskStatus::Rejected
                    | TaskStatus::Timeout
                    | TaskStatus::Cancelled
            ) {
                break operation;
            }
        }
        if Instant::now() > deadline {
            println!("SELFTEST: timeout waiting for file deployment result");
            std::process::exit(1);
        }
        sleep(Duration::from_millis(200)).await;
    };

    if deployment_result.status != TaskStatus::Completed
        || !deployment_result
            .stdout
            .contains("FLEETCONTROL_SELFTEST_OK")
    {
        println!(
            "SELFTEST: file deployment failed: status={} error={:?} stdout={:?} stderr={:?}",
            deployment_result.status.as_str(),
            deployment_result.error,
            deployment_result.stdout,
            deployment_result.stderr
        );
        std::process::exit(1);
    }
    println!("SELFTEST: file deployment and BAT execution passed");

    println!("SELFTEST: testing remote console");
    let session_id = match open_console(network.clone(), agent_id.clone(), "cmd".into()).await {
        Ok(session_id) => session_id,
        Err(error) => {
            println!("SELFTEST: failed to open console: {error}");
            std::process::exit(1);
        }
    };
    sleep(Duration::from_millis(700)).await;
    if let Err(error) = send_console_input(
        &network,
        &session_id,
        "echo CONSOLE_SELFTEST_OK\r\necho CONSOLE_RU_Привет\r\n".into(),
    )
    .await
    {
        println!("SELFTEST: failed to write to console: {error}");
        std::process::exit(1);
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    let console_ok = loop {
        let output = network.ui.read().ok().and_then(|ui| {
            ui.console_sessions
                .get(&session_id)
                .map(|session| session.output.clone())
        });
        if output
            .map(|output| {
                output.contains("CONSOLE_SELFTEST_OK") && output.contains("CONSOLE_RU_Привет")
            })
            .unwrap_or(false)
        {
            break true;
        }
        if Instant::now() > deadline {
            break false;
        }
        sleep(Duration::from_millis(150)).await;
    };
    let _ = close_console(&network, &session_id).await;
    if !console_ok {
        println!("SELFTEST: remote console output was not received");
        std::process::exit(1);
    }

    println!("SELFTEST: testing screen stream worker");
    let mut frame_events = network.screen_bus.subscribe();
    if let Err(error) = network
        .attach_screen_stream("server-selftest", &agent_id, 5, 60, 0.5, false)
        .await
    {
        println!("SELFTEST: failed to attach screen stream: {error}");
        std::process::exit(1);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let screen_ok = loop {
        if Instant::now() > deadline {
            break false;
        }
        match tokio::time::timeout(Duration::from_millis(500), frame_events.recv()).await {
            Ok(Ok(fleetcontrol_shared::OperatorEvent::ScreenFrame { frame, .. }))
                if frame.source_agent_id == agent_id && frame.width > 0 && frame.height > 0 =>
            {
                break true;
            }
            Ok(Ok(_)) => {}
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break false,
            Err(_) => {}
        }
    };
    let _ = network.detach_screen_stream("server-selftest").await;
    if !screen_ok {
        println!("SELFTEST: no screen frame received within 10 seconds");
        std::process::exit(1);
    }
    println!("SELFTEST: screen worker started and delivered frames");

    println!("SELFTEST: all checks passed");
    std::process::exit(0);
}

/// Относительный путь лога резолвится от каталога конфига, а не от рабочей
/// директории процесса: при автозапуске через планировщик cwd — System32,
/// и логи иначе теряются там вместо ProgramData.
fn resolve_log_path(config: &ServerConfig, config_path: &std::path::Path) -> PathBuf {
    let path = PathBuf::from(&config.logging.file);
    if path.is_absolute() {
        return path;
    }
    config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.join(&path))
        .unwrap_or(path)
}

fn init_logging(
    config: &ServerConfig,
    config_path: &std::path::Path,
) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    let path = resolve_log_path(config, config_path);
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("fleetcontrol-server.log");
    std::fs::create_dir_all(directory).ok();
    cleanup_old_logs(directory, file_name);
    cleanup_console_logs(directory);
    // Дневная ротация + автоочистка старше 7 суток (при старте и каждые 6 часов).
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

/// Удаляет логи консольных сессий (`console-*.log`) старше 3 суток.
/// Каждая консольная сессия оставляет отдельный файл; без retention каталог
/// логов превращается в свалку из сотен файлов. Аудит-записи о самих сессиях
/// (открытие/закрытие, ввод) при этом остаются в журнале SQLite — он живёт 90 дней.
fn cleanup_console_logs(directory: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let max_age = std::time::Duration::from_secs(3 * 24 * 3600);
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(|n| n.to_string()) else {
            continue;
        };
        if !name.starts_with("console-") || !name.ends_with(".log") {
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

/// Удаляет ротированные логи старше 7 суток (формат `server.log.YYYY-MM-DD`).
/// Неделя — компромисс: хватает для ретроспективной диагностики инцидентов,
/// при этом каталог не разрастается (по файлу в день, info-уровень — килобайты).
fn cleanup_old_logs(directory: &std::path::Path, file_name: &str) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let max_age = std::time::Duration::from_secs(7 * 24 * 3600);
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(|n| n.to_string()) else {
            continue;
        };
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

/// Удаляет временные файлы пресетов (fc-preset-*.bat) старше часа из temp.
/// Удалять их сразу после постановки передачи нельзя: файлы читаются лениво
/// по ходу рассылки, была бы гонка. Поэтому чистим при старте сервера.
fn cleanup_stale_preset_files(storage_dir: &str) {
    // Чистим и новый стейджинг-каталог, и legacy temp (файлы от старых версий).
    let staging = std::path::Path::new(storage_dir).join("staging");
    cleanup_fc_preset_in(&staging);
    cleanup_fc_preset_in(&std::env::temp_dir());
}

fn cleanup_fc_preset_in(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(|n| n.to_string()) else {
            continue;
        };
        if !name.starts_with("fc-preset-") {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age > std::time::Duration::from_secs(3600));
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}
