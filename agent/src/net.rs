use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use fleetcontrol_shared::{
    clamp_screen_params, AfterAction, Message, TaskStatus, PROTOCOL_VERSION,
};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Mutex};
use tokio::time::{sleep, timeout};
use tokio_util::codec::{FramedRead, LinesCodec, LinesCodecError};

use crate::config::AgentConfig;
use crate::console::ConsoleManager;
use crate::exec::run_bat;
use crate::security::validate_destination;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectOutcome {
    Disconnected,
    Shutdown,
}

struct TransferState {
    final_path: PathBuf,
    temp_path: PathBuf,
    file: tokio::fs::File,
    hasher: Sha256,
    expected_offset: u64,
    size_bytes: u64,
    expected_sha256: String,
    after_action: Option<AfterAction>,
}

/// Учётные данные агента: постоянный токен (из файла agent.token) или install key для первичной регистрации.
#[derive(Debug, Clone)]
struct Credentials {
    token_path: PathBuf,
    config_path: PathBuf,
}

impl Credentials {
    fn load_token(&self) -> Option<String> {
        if let Ok(text) = fs::read_to_string(&self.token_path) {
            let token = text.trim().to_string();
            if token.len() >= 32 {
                return Some(token);
            }
        }
        None
    }

    /// Атомарно сохраняет токен и ограничивает доступ к файлу (только SYSTEM/Administrators).
    fn save_token(&self, token: &str) -> Result<()> {
        if let Some(parent) = self.token_path.parent() {
            fs::create_dir_all(parent).ok();
        }
        // Пишем во временный файл и атомарно заменяем, чтобы при сбое
        // не остался усечённый или пустой agent.token.
        let temp_path = self.token_path.with_extension("token.tmp");
        fs::write(&temp_path, token).with_context(|| format!("write {}", temp_path.display()))?;
        if let Err(error) = replace_file_atomic(&temp_path, &self.token_path) {
            fs::remove_file(&temp_path).ok();
            return Err(error).with_context(|| format!("replace {}", self.token_path.display()));
        }
        restrict_file_acl(&self.token_path);
        tracing::info!(path = %self.token_path.display(), "agent token saved");
        Ok(())
    }

    fn clear_token(&self) {
        fs::remove_file(&self.token_path).ok();
    }

    /// Удаляет install key из agent.toml после успешного enrollment: общий
    /// fleet-wide секрет не должен оставаться на конечной машине — её компрометация
    /// с правами администратора иначе раскрывает ключ для enrollment чужих машин.
    /// Ключ в памяти процесса при этом не нужен: постоянный токен уже сохранён.
    fn strip_install_key(&self) {
        let Ok(text) = fs::read_to_string(&self.config_path) else {
            return;
        };
        let mut out = String::with_capacity(text.len());
        let mut stripped = false;
        for line in text.lines() {
            let trimmed = line.trim_start();
            if !stripped
                && trimmed.starts_with("install_key")
                && trimmed.contains('=')
                && !trimmed.contains("= \"\"")
            {
                out.push_str("install_key = \"\" # stripped after enrollment");
                stripped = true;
            } else {
                out.push_str(line);
            }
            out.push('\n');
        }
        if !stripped {
            return;
        }
        // Та же атомарная схема, что и для токена: temp + замена + ACL.
        let temp_path = self.config_path.with_extension("toml.tmp");
        if fs::write(&temp_path, &out).is_err() {
            return;
        }
        if replace_file_atomic(&temp_path, &self.config_path).is_ok() {
            restrict_file_acl(&self.config_path);
            tracing::info!("install key stripped from agent config after enrollment");
        } else {
            fs::remove_file(&temp_path).ok();
        }
    }

    /// Путь к закреплённому сертификату сервера — рядом с agent.token.
    fn server_cert_path(&self) -> PathBuf {
        self.token_path
            .parent()
            .map(|dir| dir.join("server-cert.pem"))
            .unwrap_or_else(|| PathBuf::from("server-cert.pem"))
    }
}

/// Рекурсивно (с ограничением глубины) удаляет *.part-файлы — недокачанные остатки
/// прерванных передач. Запускается один раз при старте агента.
fn cleanup_orphaned_part_files(dir: &str) {
    fn walk(path: &std::path::Path, depth: u32, removed: &mut u32) {
        if depth > 8 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir() {
                walk(&entry_path, depth + 1, removed);
            } else if entry_path.extension().is_some_and(|ext| ext == "part")
                && std::fs::remove_file(&entry_path).is_ok()
            {
                *removed += 1;
            }
        }
    }
    let mut removed = 0u32;
    walk(std::path::Path::new(dir), 0, &mut removed);
    if removed > 0 {
        tracing::info!(removed, dir, "cleaned up orphaned .part files");
    }
}

pub async fn run_agent(
    config: Arc<AgentConfig>,
    token_path: PathBuf,
    config_path: PathBuf,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let console = ConsoleManager::new(config.clone());
    // Ужесточаем ACL всего рабочего каталога (токен, конфиг, логи) до первой записи токена.
    if let Some(parent) = token_path.parent() {
        fs::create_dir_all(parent).ok();
        restrict_file_acl(parent);
    }
    // Подчистка .part-файлов, оставшихся после аварийного завершения/обрыва —
    // иначе они копятся в storage_dir бесконечно.
    cleanup_orphaned_part_files(&config.files.storage_dir);
    let credentials = Arc::new(Credentials {
        token_path,
        config_path,
    });
    let mut delay = config.agent.reconnect_delay_sec.max(1);
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let attempt_started = std::time::Instant::now();
        match connect_once(
            config.clone(),
            credentials.clone(),
            console.clone(),
            shutdown.clone(),
        )
        .await
        {
            Ok(ConnectOutcome::Shutdown) => {
                console.close_all();
                return Ok(());
            }
            Ok(ConnectOutcome::Disconnected) => {
                tracing::warn!(delay, "connection to server lost; reconnecting");
                console.close_all();
                if attempt_started.elapsed() > Duration::from_secs(30) {
                    delay = config.agent.reconnect_delay_sec.max(1);
                }
                sleep_or_shutdown(Duration::from_secs(delay), &mut shutdown).await;
                delay = (delay * 2).min(config.agent.max_reconnect_delay_sec.max(delay));
            }
            Err(error) => {
                tracing::warn!(%error, delay, "connection attempt failed");
                sleep_or_shutdown(Duration::from_secs(delay), &mut shutdown).await;
                delay = (delay * 2).min(config.agent.max_reconnect_delay_sec.max(delay));
            }
        }
    }
}

async fn sleep_or_shutdown(duration: Duration, shutdown: &mut watch::Receiver<bool>) {
    tokio::select! {
        _ = sleep(duration) => {}
        _ = shutdown.changed() => {}
    }
}

async fn connect_once(
    config: Arc<AgentConfig>,
    credentials: Arc<Credentials>,
    console: ConsoleManager,
    mut shutdown: watch::Receiver<bool>,
) -> Result<ConnectOutcome> {
    let server = config.agent.server.clone();
    let stream = TcpStream::connect(&server)
        .await
        .with_context(|| format!("connect {}", server))?;
    stream.set_nodelay(true).ok();
    // IP берём из уже установленного TCP-подключения к серверу: это гарантированно
    // тот интерфейс, через который идёт управление, а не случайный адаптер при VPN/нескольких NIC.
    let connection_ip = stream
        .local_addr()
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|_| local_ip().unwrap_or_default());

    // TLS: сервер аутентифицируется pinning-ом сертификата. При первом подключении
    // (trust-on-first-use) сертификат сохраняется рядом с agent.token.
    let cert_path = credentials.server_cert_path();
    let (client_config, strict_mode) = crate::tls::build_client_config(&cert_path)?;
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let tls_stream = connector
        .connect(crate::tls::server_name(), stream)
        .await
        .context("TLS handshake with server")?;
    if !strict_mode {
        let (_, connection) = tls_stream.get_ref();
        if let Some(certs) = connection.peer_certificates() {
            if let Some(cert) = certs.first() {
                crate::tls::save_pinned_cert(&cert_path, cert)?;
            }
        }
    }
    let (reader, mut writer) = tokio::io::split(tls_stream);
    let (outbound, mut outgoing) = mpsc::channel::<String>(8);
    let writer_task = tokio::spawn(async move {
        while let Some(message) = outgoing.recv().await {
            if writer.write_all(message.as_bytes()).await.is_err() {
                break;
            }
        }
    });

    // Постоянный токен из файла; legacy-токен из конфигурации — резервный вариант;
    // если токена нет — первичная регистрация по install key.
    let stored_token = credentials.load_token().or_else(|| {
        let legacy = config.agent.token.trim().to_string();
        if legacy.len() >= 32 {
            Some(legacy)
        } else {
            None
        }
    });
    let install_key = if stored_token.is_none() {
        let key = config.agent.install_key.trim().to_string();
        if key.is_empty() {
            anyhow::bail!("no agent token and no install_key configured; cannot register");
        }
        Some(key)
    } else {
        None
    };

    let os = os_version();
    let register = Message::Register {
        protocol_version: PROTOCOL_VERSION,
        agent_id: config.agent.id.clone(),
        hostname: hostname(),
        ip: connection_ip,
        agent_version: env!("CARGO_PKG_VERSION").into(),
        os: os.clone(),
        token: stored_token.clone(),
        install_key,
        mac_address: mac_address(),
        started_at: Utc::now(),
        capabilities: vec![
            "run_bat".into(),
            "file_transfer".into(),
            "console_conpty".into(),
        ],
    };
    send_message(&outbound, &register).await?;

    let codec = LinesCodec::new_with_max_length(fleetcontrol_shared::DEFAULT_MAX_MESSAGE_BYTES);
    let mut lines = FramedRead::new(reader, codec);
    let first = timeout(Duration::from_secs(10), lines.next())
        .await
        .context("registration response timeout")?
        .context("server closed connection")?
        .map_err(|error| anyhow::anyhow!("registration line error: {error}"))?;
    match Message::decode(&first)? {
        Message::RegisterResult {
            ok: true,
            agent_token: Some(new_token),
            status,
            ..
        } => {
            // Enrollment завершён: сервер закроет это соединение, переподключаемся с новым токеном.
            if let Err(error) = credentials.save_token(&new_token) {
                tracing::error!(%error, "failed to persist enrolled token; will retry enrollment");
                anyhow::bail!("failed to save agent token: {error:#}");
            }
            // Токен надёжно сохранён — только теперь затираем install key в конфиге.
            // Порядок важен: если бы затёрли до сохранения токена и save упал,
            // машина потеряла бы оба способа регистрации.
            credentials.strip_install_key();
            tracing::info!(
                %server,
                agent_id = %config.agent.id,
                status = status.as_deref().unwrap_or("unknown"),
                "enrolled with install key; reconnecting with agent token"
            );
            writer_task.abort();
            return Ok(ConnectOutcome::Disconnected);
        }
        Message::RegisterResult { ok: true, .. } => {
            tracing::info!(%server, agent_id = %config.agent.id, "registered with FleetControl server");
        }
        Message::RegisterResult {
            ok: false, message, ..
        } => {
            if message.contains("invalid token") && stored_token.is_some() {
                // Токен отозван/сброшен на сервере: удаляем и пробуем enrollment заново.
                tracing::warn!("stored token rejected by server; clearing token file");
                credentials.clear_token();
            }
            anyhow::bail!("registration rejected: {message}");
        }
        other => anyhow::bail!("unexpected registration response: {:?}", other),
    }

    let transfers = Arc::new(Mutex::new(HashMap::<String, TransferState>::new()));
    // Negative cache недавно отменённых transfer id: если FileCancel пришёл
    // ЧУТЬ раньше FileBegin (гонка на сервере), без кэша begin создал бы .part-файл,
    // который некому было бы отменить. Кольцевой буфер — память не растёт.
    let cancelled_ids = Arc::new(Mutex::new(std::collections::VecDeque::<String>::new()));
    let heartbeat_secs = config.agent.heartbeat_interval_sec.max(5);
    let dead_after = Duration::from_secs(config.agent.dead_connection_timeout_sec.max(15));
    let mut heartbeat = tokio::time::interval(Duration::from_secs(heartbeat_secs));
    heartbeat.tick().await;
    let mut last_inbound = std::time::Instant::now();
    let mut watchdog = tokio::time::interval(Duration::from_secs(5));
    watchdog.tick().await;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    cleanup_transfers(&transfers).await;
                    writer_task.abort();
                    return Ok(ConnectOutcome::Shutdown);
                }
            }
            _ = heartbeat.tick() => {
                let _ = send_message(&outbound, &Message::Heartbeat {
                    agent_id: config.agent.id.clone(),
                    active_session_id: active_console_session_id(),
                    os: Some(os.clone()),
                }).await;
            }
            _ = watchdog.tick() => {
                // Детект «мёртвого» соединения: сервер отвечает Pong на каждый heartbeat,
                // поэтому длительное отсутствие любых входящих сообщений означает обрыв.
                if last_inbound.elapsed() > dead_after {
                    tracing::warn!("no inbound traffic for {:?}; treating connection as dead", last_inbound.elapsed());
                    cleanup_transfers(&transfers).await;
                    writer_task.abort();
                    return Ok(ConnectOutcome::Disconnected);
                }
            }
            line = lines.next() => {
                match line {
                    Some(Ok(line)) => {
                        last_inbound = std::time::Instant::now();
                        match Message::decode(&line) {
                            Ok(message) => handle_message(config.clone(), credentials.clone(), console.clone(), transfers.clone(), cancelled_ids.clone(), outbound.clone(), message).await,
                            Err(error) => tracing::warn!(%error, "invalid server message"),
                        }
                    }
                    Some(Err(LinesCodecError::MaxLineLengthExceeded)) => {
                        tracing::warn!("oversized line from server discarded");
                    }
                    Some(Err(LinesCodecError::Io(error))) => {
                        tracing::debug!(%error, "socket read failed");
                        cleanup_transfers(&transfers).await;
                        writer_task.abort();
                        return Ok(ConnectOutcome::Disconnected);
                    }
                    None => {
                        cleanup_transfers(&transfers).await;
                        writer_task.abort();
                        return Ok(ConnectOutcome::Disconnected);
                    }
                }
            }
        }
    }
}

async fn handle_message(
    config: Arc<AgentConfig>,
    credentials: Arc<Credentials>,
    console: ConsoleManager,
    transfers: Arc<Mutex<HashMap<String, TransferState>>>,
    cancelled_ids: Arc<Mutex<std::collections::VecDeque<String>>>,
    outbound: mpsc::Sender<String>,
    message: Message,
) {
    match message {
        Message::Pong => {}
        Message::TokenRotate { new_token } => {
            tracing::info!("server rotated agent token; saving new token");
            // Подтверждаем ротацию только после успешной записи токена на диск:
            // сервер меняет хеш в реестре лишь после этого ACK, поэтому при обрыве
            // соединения агент не остаётся без действующего токена.
            let ack = match credentials.save_token(&new_token) {
                Ok(()) => Message::TokenRotateAck {
                    ok: true,
                    error: None,
                },
                Err(error) => {
                    tracing::error!(%error, "failed to persist rotated token");
                    Message::TokenRotateAck {
                        ok: false,
                        error: Some(format!("{error:#}")),
                    }
                }
            };
            let _ = send_message(&outbound, &ack).await;
        }
        Message::RunBat {
            command_id,
            path,
            working_dir,
            arguments,
            timeout_sec,
        } => {
            tokio::spawn(async move {
                let result = run_bat(
                    &config,
                    &path,
                    working_dir.as_deref(),
                    &arguments,
                    timeout_sec,
                )
                .await;
                let message = Message::BatResult {
                    command_id,
                    status: result.status,
                    exit_code: result.exit_code,
                    stdout: result.stdout,
                    stderr: result.stderr,
                    started_at: result.started_at,
                    finished_at: result.finished_at,
                    error: result.error,
                };
                let _ = send_message(&outbound, &message).await;
            });
        }
        Message::ShadowPrepare {
            command_id,
            control,
        } => {
            tokio::spawn(async move {
                let message = match crate::shadow::prepare(control).await {
                    Ok(session_id) => Message::ShadowPrepareResult {
                        command_id,
                        ok: true,
                        session_id: Some(session_id),
                        error: None,
                    },
                    Err(error) => Message::ShadowPrepareResult {
                        command_id,
                        ok: false,
                        session_id: None,
                        error: Some(error.to_string()),
                    },
                };
                let _ = send_message(&outbound, &message).await;
            });
        }
        Message::ScreenStart {
            fps,
            quality,
            scale,
            control,
        } => {
            let (fps, quality, scale) = clamp_screen_params(fps, quality, scale);
            tracing::warn!(
                fps,
                quality,
                scale,
                control,
                "screen stream requested before worker implementation"
            );
            let outbound = outbound.clone();
            tokio::spawn(async move {
                let _ = send_message(
                    &outbound,
                    &Message::ScreenError {
                        message: "screen streaming is not implemented in this agent build".into(),
                    },
                )
                .await;
            });
        }
        Message::ScreenUpdate {
            fps,
            quality,
            scale,
        } => {
            let _ = clamp_screen_params(fps, quality, scale);
            let outbound = outbound.clone();
            tokio::spawn(async move {
                let _ = send_message(
                    &outbound,
                    &Message::ScreenError {
                        message: "screen streaming is not implemented in this agent build".into(),
                    },
                )
                .await;
            });
        }
        Message::ScreenInput { .. } => {
            let outbound = outbound.clone();
            tokio::spawn(async move {
                let _ = send_message(
                    &outbound,
                    &Message::ScreenError {
                        message: "screen input is not implemented in this agent build".into(),
                    },
                )
                .await;
            });
        }
        Message::ScreenStop => {
            let outbound = outbound.clone();
            tokio::spawn(async move {
                let _ = send_message(
                    &outbound,
                    &Message::ScreenStopped {
                        reason: "screen streaming is not implemented in this agent build".into(),
                    },
                )
                .await;
            });
        }
        Message::FileBegin {
            transfer_id,
            file_name,
            size_bytes,
            sha256,
            destination,
            after_action,
        } => {
            let was_cancelled = cancelled_ids.lock().await.contains(&transfer_id);
            if was_cancelled {
                // FileCancel опередил FileBegin: игнорируем начало передачи —
                // иначе .part-файл остался бы висеть до перезапуска агента.
                tracing::info!(%transfer_id, "ignoring FileBegin for recently cancelled transfer");
                let _ = send_message(
                    &outbound,
                    &Message::FileResult {
                        transfer_id,
                        status: TaskStatus::Cancelled,
                        sha256_ok: false,
                        saved_path: None,
                        action_status: None,
                        exit_code: None,
                        stdout: String::new(),
                        stderr: String::new(),
                        error: Some("cancelled before start".into()),
                    },
                )
                .await;
            } else {
                file_begin(
                    config,
                    transfers,
                    outbound,
                    transfer_id,
                    file_name,
                    size_bytes,
                    sha256,
                    destination,
                    after_action,
                )
                .await;
            }
        }
        Message::FileChunk {
            transfer_id,
            offset,
            data_base64,
        } => {
            file_chunk(transfers, outbound, transfer_id, offset, data_base64).await;
        }
        Message::FileEnd { transfer_id } => {
            file_end(config, transfers, outbound, transfer_id).await;
        }
        Message::FileCancel {
            transfer_id,
            reason,
        } => {
            {
                let mut cache = cancelled_ids.lock().await;
                cache.push_back(transfer_id.clone());
                while cache.len() > 64 {
                    cache.pop_front();
                }
            }
            cancel_transfer(transfers.clone(), &transfer_id).await;
            let _ = send_message(
                &outbound,
                &Message::FileResult {
                    transfer_id,
                    status: TaskStatus::Cancelled,
                    sha256_ok: false,
                    saved_path: None,
                    action_status: None,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: Some(reason.unwrap_or_else(|| "cancelled by server".into())),
                },
            )
            .await;
        }
        Message::ConsoleOpen {
            session_id,
            shell,
            columns,
            rows,
            idle_timeout_sec,
        } => {
            let result = console.open(
                session_id.clone(),
                &shell,
                columns,
                rows,
                idle_timeout_sec,
                outbound.clone(),
            );
            let message = match result {
                Ok(()) => Message::ConsoleOpened {
                    session_id,
                    ok: true,
                    error: None,
                },
                Err(error) => Message::ConsoleOpened {
                    session_id,
                    ok: false,
                    error: Some(error.to_string()),
                },
            };
            let _ = send_message(&outbound, &message).await;
        }
        Message::ConsoleInput { session_id, data } => {
            if let Err(error) = console.input(&session_id, &data) {
                tracing::warn!(%session_id, %error, "failed to write console input");
            }
        }
        Message::ConsoleClose { session_id } => {
            if console.close(&session_id) {
                let _ = send_message(
                    &outbound,
                    &Message::ConsoleClosed {
                        session_id,
                        reason: "closed_by_operator".into(),
                    },
                )
                .await;
            }
        }
        other => tracing::debug!(message = ?other, "ignoring unexpected server message"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn file_begin(
    config: Arc<AgentConfig>,
    transfers: Arc<Mutex<HashMap<String, TransferState>>>,
    outbound: mpsc::Sender<String>,
    transfer_id: String,
    file_name: String,
    size_bytes: u64,
    sha256: String,
    destination: String,
    after_action: Option<AfterAction>,
) {
    let result = async {
        let final_path = validate_destination(&config, &destination, size_bytes)?;
        // Уникальное временное имя на каждую передачу: параллельные передачи
        // одного файла не повреждают чужие .part-файлы.
        let safe_id: String = transfer_id
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        let temp_path = PathBuf::from(format!("{}.{safe_id}.part", final_path.display()));
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }
        // Проверяем свободное место заранее, а не в середине записи.
        if let Some(parent) = final_path.parent() {
            if let Some(free) = free_space_bytes(parent) {
                if free < size_bytes {
                    anyhow::bail!(
                        "not enough disk space: need {} bytes, have {} bytes",
                        size_bytes,
                        free
                    );
                }
            }
        }
        let file = tokio::fs::File::create(&temp_path)
            .await
            .with_context(|| format!("create {}", temp_path.display()))?;
        Ok::<_, anyhow::Error>(TransferState {
            final_path,
            temp_path,
            file,
            hasher: Sha256::new(),
            expected_offset: 0,
            size_bytes,
            expected_sha256: sha256.to_ascii_lowercase(),
            after_action,
        })
    }
    .await;

    match result {
        Ok(state) => {
            let mut transfers = transfers.lock().await;
            // Не допускаем две одновременные передачи в один и тот же путь назначения.
            if transfers
                .values()
                .any(|active| active.final_path == state.final_path)
            {
                let temp_path = state.temp_path.clone();
                drop(transfers);
                drop(state);
                fs::remove_file(&temp_path).ok();
                send_file_error(
                    &outbound,
                    &transfer_id,
                    TaskStatus::Rejected,
                    "another transfer to the same destination is already in progress",
                )
                .await;
                return;
            }
            transfers.insert(transfer_id, state);
            tracing::info!(%file_name, size_bytes, "file transfer started");
        }
        Err(error) => {
            send_file_error(
                &outbound,
                &transfer_id,
                TaskStatus::Rejected,
                &format!("file rejected: {error}"),
            )
            .await;
        }
    }
}

async fn file_chunk(
    transfers: Arc<Mutex<HashMap<String, TransferState>>>,
    outbound: mpsc::Sender<String>,
    transfer_id: String,
    offset: u64,
    data_base64: String,
) {
    let data = match BASE64.decode(data_base64) {
        Ok(data) => data,
        Err(error) => {
            cancel_transfer(transfers, &transfer_id).await;
            send_file_error(
                &outbound,
                &transfer_id,
                TaskStatus::Failed,
                &format!("invalid base64 chunk: {error}"),
            )
            .await;
            return;
        }
    };
    let mut transfers = transfers.lock().await;
    let Some(transfer) = transfers.get_mut(&transfer_id) else {
        return;
    };
    if offset != transfer.expected_offset {
        let temp = transfer.temp_path.clone();
        transfers.remove(&transfer_id);
        drop(transfers);
        fs::remove_file(temp).ok();
        send_file_error(
            &outbound,
            &transfer_id,
            TaskStatus::Failed,
            "chunk offset mismatch",
        )
        .await;
        return;
    }
    if transfer.expected_offset + data.len() as u64 > transfer.size_bytes {
        let temp = transfer.temp_path.clone();
        transfers.remove(&transfer_id);
        drop(transfers);
        fs::remove_file(temp).ok();
        send_file_error(
            &outbound,
            &transfer_id,
            TaskStatus::Failed,
            "file exceeds declared size",
        )
        .await;
        return;
    }
    if let Err(error) = transfer.file.write_all(&data).await {
        let temp = transfer.temp_path.clone();
        transfers.remove(&transfer_id);
        drop(transfers);
        fs::remove_file(temp).ok();
        send_file_error(
            &outbound,
            &transfer_id,
            TaskStatus::Failed,
            &format!("disk write failed: {error}"),
        )
        .await;
        return;
    }
    transfer.hasher.update(&data);
    transfer.expected_offset += data.len() as u64;
}

async fn file_end(
    config: Arc<AgentConfig>,
    transfers: Arc<Mutex<HashMap<String, TransferState>>>,
    outbound: mpsc::Sender<String>,
    transfer_id: String,
) {
    let Some(mut transfer) = transfers.lock().await.remove(&transfer_id) else {
        return;
    };
    if let Err(error) = transfer.file.flush().await {
        fs::remove_file(&transfer.temp_path).ok();
        send_file_error(
            &outbound,
            &transfer_id,
            TaskStatus::Failed,
            &format!("flush failed: {error}"),
        )
        .await;
        return;
    }
    if transfer.expected_offset != transfer.size_bytes {
        fs::remove_file(&transfer.temp_path).ok();
        send_file_error(
            &outbound,
            &transfer_id,
            TaskStatus::Failed,
            "file size mismatch",
        )
        .await;
        return;
    }
    let actual_hash = hex::encode(transfer.hasher.finalize());
    let sha256_ok = actual_hash.eq_ignore_ascii_case(&transfer.expected_sha256);
    if !sha256_ok {
        fs::remove_file(&transfer.temp_path).ok();
        send_file_error(
            &outbound,
            &transfer_id,
            TaskStatus::Failed,
            "SHA-256 mismatch",
        )
        .await;
        return;
    }

    // Гарантируем, что данные дошли до диска, прежде чем файл займёт конечный путь.
    if let Err(error) = transfer.file.sync_all().await {
        fs::remove_file(&transfer.temp_path).ok();
        send_file_error(
            &outbound,
            &transfer_id,
            TaskStatus::Failed,
            &format!("disk sync failed: {error}"),
        )
        .await;
        return;
    }
    // Закрываем дескриптор перед заменой: на Windows открытый файл может мешать MoveFileExW.
    drop(transfer.file);
    // Атомарная замена: прежний файл не удаляется, пока новый не займёт его место.
    if let Err(error) = replace_file_atomic(&transfer.temp_path, &transfer.final_path) {
        fs::remove_file(&transfer.temp_path).ok();
        send_file_error(
            &outbound,
            &transfer_id,
            TaskStatus::Failed,
            &format!("rename failed: {error}"),
        )
        .await;
        return;
    }
    tracing::info!(path = %transfer.final_path.display(), "file received and verified");

    let final_path = transfer.final_path.clone();
    tokio::spawn(async move {
        let mut status = TaskStatus::Completed;
        let mut action_status = None;
        let mut exit_code = None;
        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut error = None;

        if let Some(AfterAction::RunBat(action)) = transfer.after_action {
            let result = run_bat(
                &config,
                &action.path,
                action.working_dir.as_deref(),
                &action.arguments,
                action.timeout_sec,
            )
            .await;
            action_status = Some(result.status);
            exit_code = result.exit_code;
            stdout = result.stdout;
            stderr = result.stderr;
            error = result.error;
            if result.status != TaskStatus::Completed {
                status = result.status;
            }
        }

        let _ = send_message(
            &outbound,
            &Message::FileResult {
                transfer_id,
                status,
                sha256_ok,
                saved_path: Some(final_path.display().to_string()),
                action_status,
                exit_code,
                stdout,
                stderr,
                error,
            },
        )
        .await;
    });
}

/// Агент в production работает службой от SYSTEM. ACL ужесточаем только в этом случае:
/// при запуске от обычного пользователя (dev, self-test) ограничение заблокировало бы
/// доступ владельца к собственным файлам.
#[cfg(windows)]
fn running_as_system() -> bool {
    use std::sync::OnceLock;
    static CACHE: OnceLock<bool> = OnceLock::new();
    *CACHE.get_or_init(|| {
        std::process::Command::new("whoami")
            .output()
            .map(|output| {
                String::from_utf8_lossy(&output.stdout)
                    .trim()
                    .eq_ignore_ascii_case("nt authority\\system")
            })
            .unwrap_or(false)
    })
}

/// Ограничивает ACL файла или каталога: только SYSTEM и Administrators.
/// Ошибки не фатальны (например, при запуске не от администратора в тестах) — только warning.
#[cfg(windows)]
fn restrict_file_acl(path: &std::path::Path) {
    if !running_as_system() {
        return;
    }
    let result = std::process::Command::new("icacls")
        .arg(path.as_os_str())
        .args(["/inheritance:r", "/grant:r"])
        .arg("*S-1-5-18:(F)") // SYSTEM
        .arg("*S-1-5-32-544:(F)") // Administrators
        .output();
    match result {
        Ok(output) if output.status.success() => {
            tracing::info!(path = %path.display(), "ACL restricted to SYSTEM/Administrators");
        }
        Ok(output) => {
            tracing::warn!(
                path = %path.display(),
                stderr = %String::from_utf8_lossy(&output.stderr),
                "icacls failed"
            );
        }
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "failed to run icacls");
        }
    }
}

#[cfg(not(windows))]
fn restrict_file_acl(_path: &std::path::Path) {}

/// Свободное место на томе каталога в байтах (с учётом квот пользователя).
#[cfg(windows)]
fn free_space_bytes(dir: &std::path::Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_available: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_available as *mut u64 as *mut _,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        None
    } else {
        Some(free_available)
    }
}

#[cfg(not(windows))]
fn free_space_bytes(_dir: &std::path::Path) -> Option<u64> {
    None
}

/// Атомарно заменяет `final_path` содержимым `temp_path`.
/// На Windows используется MoveFileExW с REPLACE_EXISTING + WRITE_THROUGH —
/// прежний файл не теряется, если замена не удалась, и запись сразу уходит на диск.
#[cfg(windows)]
fn replace_file_atomic(
    temp_path: &std::path::Path,
    final_path: &std::path::Path,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let from: Vec<u16> = temp_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let to: Vec<u16> = final_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_file_atomic(
    temp_path: &std::path::Path,
    final_path: &std::path::Path,
) -> std::io::Result<()> {
    fs::rename(temp_path, final_path)
}

async fn cancel_transfer(transfers: Arc<Mutex<HashMap<String, TransferState>>>, transfer_id: &str) {
    if let Some(transfer) = transfers.lock().await.remove(transfer_id) {
        fs::remove_file(transfer.temp_path).ok();
    }
}

async fn cleanup_transfers(transfers: &Arc<Mutex<HashMap<String, TransferState>>>) {
    let mut transfers = transfers.lock().await;
    for (_, transfer) in transfers.drain() {
        fs::remove_file(transfer.temp_path).ok();
    }
}

async fn send_file_error(
    outbound: &mpsc::Sender<String>,
    transfer_id: &str,
    status: TaskStatus,
    error: &str,
) {
    let _ = send_message(
        outbound,
        &Message::FileResult {
            transfer_id: transfer_id.to_string(),
            status,
            sha256_ok: false,
            saved_path: None,
            action_status: None,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: Some(error.to_string()),
        },
    )
    .await;
}

async fn send_message(outbound: &mpsc::Sender<String>, message: &Message) -> Result<()> {
    let encoded = message.encode()?;
    outbound
        .send(encoded)
        .await
        .context("outgoing connection queue closed")?;
    Ok(())
}

/// Lossy-очередь только для screen frames. Два слота маленького agent outbound
/// канала всегда остаются под heartbeat, результаты задач и консоль.
#[allow(dead_code)]
fn try_send_lossy_message(outbound: &mpsc::Sender<String>, message: &Message) -> bool {
    const CONTROL_RESERVED_SLOTS: usize = 2;
    if outbound.capacity() <= CONTROL_RESERVED_SLOTS {
        return false;
    }
    let Ok(encoded) = message.encode() else {
        return false;
    };
    outbound.try_send(encoded).is_ok()
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into())
}

fn os_version() -> String {
    os_info::get().to_string()
}

#[cfg(windows)]
fn active_console_session_id() -> Option<u32> {
    let session_id =
        unsafe { windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId() };
    (session_id != u32::MAX).then_some(session_id)
}

#[cfg(not(windows))]
fn active_console_session_id() -> Option<u32> {
    None
}

fn local_ip() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:80").ok()?;
    socket
        .local_addr()
        .ok()
        .map(|address| address.ip().to_string())
}

/// MAC-адрес основного сетевого адаптера (нужен серверу для Wake-on-LAN).
fn mac_address() -> Option<String> {
    mac_address_api().or_else(mac_address_getmac)
}

/// MAC через GetAdaptersAddresses: выбирается физический Ethernet/Wi-Fi адаптер
/// в состоянии Up, предпочтительно с шлюзом по умолчанию. Это надёжнее разбора
/// CSV из getmac.exe, где поля с запятыми и виртуальные адаптеры давали неверный MAC.
#[cfg(windows)]
fn mac_address_api() -> Option<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    const AF_UNSPEC: u32 = 0;
    const IF_TYPE_ETHERNET: u32 = 6;
    const IF_TYPE_IEEE80211: u32 = 71;
    const IF_OPER_STATUS_UP: i32 = 1;
    const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x0080;

    unsafe {
        let mut size: u32 = 0;
        // Первый вызов — узнать размер буфера; ERROR_BUFFER_OVERFLOW ожидаем.
        GetAdaptersAddresses(
            AF_UNSPEC,
            GAA_FLAG_INCLUDE_GATEWAYS,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        );
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0_u8; size as usize];
        let result = GetAdaptersAddresses(
            AF_UNSPEC,
            GAA_FLAG_INCLUDE_GATEWAYS,
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        );
        if result != 0 {
            return None;
        }

        let mut fallback: Option<String> = None;
        let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !current.is_null() {
            let adapter = &*current;
            let mac_len = adapter.PhysicalAddressLength as usize;
            let is_physical = matches!(adapter.IfType, IF_TYPE_ETHERNET | IF_TYPE_IEEE80211);
            let is_up = adapter.OperStatus == IF_OPER_STATUS_UP;
            if is_physical && is_up && mac_len == 6 {
                let mac = adapter.PhysicalAddress[..6]
                    .iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(":");
                // Пустой/локально-обнулённый MAC пропускаем.
                if mac != "00:00:00:00:00:00" {
                    // Адаптер с шлюзом по умолчанию — почти наверняка основной интерфейс.
                    if !adapter.FirstGatewayAddress.is_null() {
                        return Some(mac);
                    }
                    fallback.get_or_insert(mac);
                }
            }
            current = adapter.Next;
        }
        fallback
    }
}

#[cfg(not(windows))]
fn mac_address_api() -> Option<String> {
    None
}

/// Запасной вариант через getmac.exe, если API недоступен.
#[cfg(windows)]
fn mac_address_getmac() -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new(r"C:\Windows\System32\getmac.exe")
        .args(["/fo", "csv", "/nh", "/v"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let fields: Vec<String> = line
            .split(',')
            .map(|field| field.trim().trim_matches('"').to_string())
            .collect();
        let Some(raw_mac) = fields.get(2) else {
            continue;
        };
        let normalized: String = raw_mac
            .chars()
            .filter(|ch| ch.is_ascii_hexdigit())
            .collect();
        if normalized.len() != 12 {
            continue;
        }
        if fields
            .get(3)
            .map(|transport| transport.eq_ignore_ascii_case("n/a") || transport.is_empty())
            .unwrap_or(false)
        {
            continue;
        }
        let mac = normalized
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap_or("00").to_uppercase())
            .collect::<Vec<_>>()
            .join(":");
        return Some(mac);
    }
    None
}

#[cfg(not(windows))]
fn mac_address_getmac() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lossy_sender_drops_frame_but_preserves_control_capacity() {
        let (tx, _rx) = mpsc::channel(4);
        let frame = Message::ScreenFrame {
            frame_seq: 1,
            width: 1280,
            height: 720,
            jpeg_base64: "anBlZw".into(),
            captured_ms: 1,
        };
        assert!(try_send_lossy_message(&tx, &frame));
        assert!(try_send_lossy_message(&tx, &frame));
        assert!(!try_send_lossy_message(&tx, &frame));
        assert!(tx.try_send(Message::Pong.encode().unwrap()).is_ok());
    }
}
