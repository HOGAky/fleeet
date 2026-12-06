use anyhow::{Context, Result};
use chrono::Utc;
use dashmap::DashMap;
use fleetcontrol_shared::{Message, TaskStatus, PROTOCOL_VERSION};
use futures_util::StreamExt;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::time::{timeout, Duration};
use tokio_util::codec::{FramedRead, LinesCodec, LinesCodecError};
use uuid::Uuid;

use crate::config::ServerConfig;
use crate::journal::Journal;
use crate::registry::{AgentRecord, AgentStatus, Registry};
use crate::state::{AgentUi, ConsoleSessionUi, OperationEntry, SharedUi};

#[derive(Clone)]
pub struct NetworkState {
    pub config: Arc<ServerConfig>,
    pub ui: SharedUi,
    pub journal: Journal,
    pub registry: Registry,
    pub agents: Arc<DashMap<String, AgentConnection>>,
    pub console_sessions: Arc<DashMap<String, String>>,
    pub cancelled_transfers: Arc<DashMap<String, ()>>,
    pub aborted_transfers: Arc<DashMap<String, ()>>,
    pub transfer_permits: Arc<Semaphore>,
    pub install_key: Arc<std::sync::RwLock<String>>,
    pub tls_acceptor: tokio_rustls::TlsAcceptor,
    /// SHA-256 сертификата сервера в hex — показывается администратору для pinning.
    pub server_cert_pin: String,
    /// PEM сертификата сервера — ЕДИНСТВЕННЫЙ источник для экспорта/установки.
    /// Читается один раз при старте из канонического data_dir; путь не вычисляется
    /// заново в разных местах (баг рассинхронизации сертификатов).
    pub cert_pem: Arc<Vec<u8>>,
    registration_attempts: Arc<DashMap<String, (u32, std::time::Instant)>>,
    // Pending-ротации (agent_id -> хеш нового токена) хранятся в SQLite через
    // Registry: перезапуск сервера в середине ротации не теряет состояние.
    // Пока ротация в pending, сервер принимает и старый, и новый токен.
}

#[derive(Clone)]
pub struct AgentConnection {
    pub connection_id: String,
    pub sender: mpsc::Sender<String>,
    close: watch::Sender<bool>,
}

impl NetworkState {
    pub fn new(
        config: Arc<ServerConfig>,
        ui: SharedUi,
        journal: Journal,
        registry: Registry,
        tls_acceptor: tokio_rustls::TlsAcceptor,
        server_cert_pin: String,
        cert_pem: Vec<u8>,
    ) -> Self {
        let transfer_permits = Arc::new(Semaphore::new(config.server.max_concurrent_transfers));
        let install_key = Arc::new(std::sync::RwLock::new(config.security.install_key.clone()));
        Self {
            config,
            ui,
            journal,
            registry,
            tls_acceptor,
            server_cert_pin,
            cert_pem: Arc::new(cert_pem),
            agents: Arc::new(DashMap::new()),
            console_sessions: Arc::new(DashMap::new()),
            cancelled_transfers: Arc::new(DashMap::new()),
            aborted_transfers: Arc::new(DashMap::new()),
            transfer_permits,
            install_key,
            registration_attempts: Arc::new(DashMap::new()),
        }
    }

    pub fn is_online(&self, agent_id: &str) -> bool {
        self.agents.contains_key(agent_id)
    }

    /// Возвращает (connection_id, sender) ТЕКУЩЕГО подключения агента.
    /// Передачи файлов захватывают sender один раз в начале: тем самым они
    /// привязываются к конкретному epoch подключения, и после переподключения
    /// агента chunks не уходят в новое соединение, где нет transfer state.
    pub fn connection_sender(&self, agent_id: &str) -> Option<(String, mpsc::Sender<String>)> {
        self.agents
            .get(agent_id)
            .map(|entry| (entry.connection_id.clone(), entry.sender.clone()))
    }

    pub async fn send_message(&self, agent_id: &str, message: &Message) -> Result<()> {
        let sender = self
            .agents
            .get(agent_id)
            .map(|entry| entry.sender.clone())
            .with_context(|| format!("agent {} is offline", agent_id))?;
        let encoded = message.encode()?;
        sender
            .send(encoded)
            .await
            .context("connection queue closed")?;
        Ok(())
    }

    pub fn record_operation(&self, entry: OperationEntry) {
        if let Err(error) = self.journal.insert(&entry) {
            tracing::error!(%error, "failed to write operation journal");
        }
        if let Ok(mut ui) = self.ui.write() {
            ui.push_operation(entry);
        }
    }

    pub fn mark_operation_queued(
        &self,
        operation_type: &str,
        agent_id: &str,
        task_id: &str,
        file_name: &str,
        details: String,
    ) {
        self.record_operation(OperationEntry {
            timestamp: Utc::now(),
            operation_type: operation_type.to_string(),
            agent_id: agent_id.to_string(),
            task_id: task_id.to_string(),
            file_name: file_name.to_string(),
            status: TaskStatus::Queued,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: None,
            details,
        });
        if let Ok(mut ui) = self.ui.write() {
            if let Some(agent) = ui.agents.get_mut(agent_id) {
                agent.active_task = Some(task_id.to_string());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_operation(
        &self,
        agent_id: &str,
        task_id: &str,
        status: TaskStatus,
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        error: Option<String>,
    ) {
        // Серверная квота вывода ПЕРЕД записью в SQLite: агентское ограничение
        // max_output_bytes — лишь вежливость легитимного агента; скомпрометированный
        // агент может слать мегабайты в каждом результате и заполнить диск журнала.
        let cap = self.config.execution.max_output_bytes;
        let mut stdout = stdout;
        let mut stderr = stderr;
        truncate_for_journal(&mut stdout, cap);
        truncate_for_journal(&mut stderr, cap);
        if let Err(error) = self.journal.update_status(
            task_id,
            status,
            exit_code,
            &stdout,
            &stderr,
            error.as_deref(),
        ) {
            tracing::error!(%error, %task_id, "failed to update operation journal");
        }
        if let Ok(mut ui) = self.ui.write() {
            let mut stdout = stdout;
            let mut stderr = stderr;
            // В памяти UI храним только часть вывода; полный уже записан в журнал выше.
            crate::state::cap_stream_in_memory(&mut stdout);
            crate::state::cap_stream_in_memory(&mut stderr);
            ui.update_operation(agent_id, task_id, |entry| {
                entry.status = status;
                entry.exit_code = exit_code;
                entry.stdout = stdout;
                entry.stderr = stderr;
                entry.error = error.clone();
            });
            if let Some(agent) = ui.agents.get_mut(agent_id) {
                if agent.active_task.as_deref() == Some(task_id) {
                    agent.active_task = None;
                }
                agent.last_result = Some(status.as_str().to_string());
                agent.last_activity = Some(Utc::now());
            }
        }
    }
}

pub async fn run_server(state: NetworkState) -> Result<()> {
    let bind = format!(
        "{}:{}",
        state.config.server.bind_address, state.config.server.port
    );
    let listener = TcpListener::bind(&bind)
        .await
        .with_context(|| format!("bind {}", bind))?;
    tracing::info!(%bind, "FleetControl server listening");
    if let Ok(mut ui) = state.ui.write() {
        ui.server_running = true;
        ui.server_error = None;
    }

    // Защита от resource exhaustion через массовые неаутентифицированные подключения:
    // 1) глобальный лимит параллельных pre-auth соединений (handshake+registration),
    // 2) лимит одновременных соединений с одного IP.
    // Легитимный агент держит одно постоянное соединение (при переподключении —
    // кратковременно два), поэтому лимиты щедрые для класса, но стопят сканеры.
    const MAX_UNAUTHENTICATED: usize = 64;
    const MAX_PER_IP: usize = 4;
    let unauthenticated = Arc::new(Semaphore::new(MAX_UNAUTHENTICATED));
    let per_ip: Arc<DashMap<std::net::IpAddr, usize>> = Arc::new(DashMap::new());

    loop {
        let (stream, peer) = listener.accept().await.context("accept connection")?;
        // Превышение лимитов — не ошибка сервера: просто сразу закрываем сокет.
        let Ok(permit) = unauthenticated.clone().try_acquire_owned() else {
            tracing::debug!(%peer, "dropping connection: unauthenticated connection limit");
            continue;
        };
        {
            let mut count = per_ip.entry(peer.ip()).or_insert(0);
            if *count >= MAX_PER_IP {
                tracing::debug!(%peer, "dropping connection: per-ip connection limit");
                continue;
            }
            *count += 1;
        }
        let ip_guard = IpConnectionGuard {
            map: per_ip.clone(),
            ip: peer.ip(),
        };
        let connection_state = state.clone();
        tokio::spawn(async move {
            // guard живёт всё время соединения; permit — только фазу pre-auth,
            // он освобождается при выходе из handle_connection до основного цикла.
            let _ip_guard = ip_guard;
            stream.set_nodelay(true).ok();
            // TLS-рукопожатие до любого протокольного трафика: токены и команды
            // больше не передаются открытым текстом, а агент проверяет сертификат сервера.
            let tls_result = timeout(
                Duration::from_secs(10),
                connection_state.tls_acceptor.accept(stream),
            )
            .await;
            let tls_stream = match tls_result {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    tracing::debug!(%peer, %error, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "TLS handshake timed out");
                    return;
                }
            };
            if let Err(error) = handle_connection(connection_state, tls_stream, peer, permit).await
            {
                tracing::debug!(%peer, %error, "agent connection ended");
            }
        });
    }
}

/// RAII-разрядник per-IP счётчика подключений: при любом выходе из задачи
/// (ошибка, паника, завершение) счётчик уменьшается, иначе карта деградировала бы
/// в перманентную блокировку после первых же обрывов.
struct IpConnectionGuard {
    map: Arc<DashMap<std::net::IpAddr, usize>>,
    ip: std::net::IpAddr,
}

impl Drop for IpConnectionGuard {
    fn drop(&mut self) {
        if let Some(mut count) = self.map.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                drop(count);
                self.map.remove(&self.ip);
            }
        }
    }
}

async fn handle_connection<S>(
    state: NetworkState,
    stream: S,
    peer: SocketAddr,
    unauthenticated_permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<String>(8);
    let writer_task = tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if writer.write_all(message.as_bytes()).await.is_err() {
                break;
            }
        }
    });

    let codec = LinesCodec::new_with_max_length(state.config.server.max_message_bytes);
    let mut lines = FramedRead::new(reader, codec);
    let first_line = timeout(Duration::from_secs(10), lines.next())
        .await
        .context("registration timeout")?
        .context("connection closed before registration")?
        .map_err(|error| anyhow::anyhow!("registration line error: {error}"))?;
    let first = Message::decode(&first_line).context("invalid registration message")?;

    let Message::Register {
        protocol_version,
        agent_id,
        hostname,
        ip,
        agent_version,
        os,
        token,
        install_key,
        mac_address,
        ..
    } = first
    else {
        send_encoded(&tx, &register_error("first message must be register")).await;
        anyhow::bail!("first message was not register");
    };

    if protocol_version != PROTOCOL_VERSION {
        send_encoded(&tx, &register_error("unsupported protocol version")).await;
        anyhow::bail!("unsupported protocol version");
    }

    // Валидация метаданных: без ограничений в реестр/UI можно было бы записать
    // мусорные значения произвольной длины с управляющими символами.
    fn valid_text(value: &str, max_len: usize) -> bool {
        !value.is_empty()
            && value.chars().count() <= max_len
            && !value.chars().any(|ch| ch.is_control())
    }
    let valid_agent_id = !agent_id.is_empty()
        && agent_id.chars().count() <= 128
        && agent_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    let valid_ip = ip.is_empty() || ip.parse::<std::net::IpAddr>().is_ok();
    let valid_mac = mac_address.as_deref().is_none_or(|mac| {
        mac.len() <= 17
            && mac
                .chars()
                .all(|ch| ch.is_ascii_hexdigit() || matches!(ch, ':' | '-'))
    });
    if !valid_agent_id
        || !valid_text(&hostname, 128)
        || !valid_text(&agent_version, 64)
        || !valid_text(&os, 128)
        || !valid_ip
        || !valid_mac
    {
        send_encoded(&tx, &register_error("invalid registration metadata")).await;
        record_failed_registration(&state, &peer.ip().to_string());
        anyhow::bail!("invalid registration metadata");
    }

    if registration_rate_limit_exceeded(&state, &peer.ip().to_string()) {
        tracing::warn!(%peer, %agent_id, "registration rate limit exceeded");
        send_encoded(&tx, &register_error("too many registration attempts")).await;
        anyhow::bail!("registration rate limit exceeded");
    }

    // Адрес подключения (peer) — единственный авторитетный источник IP: поле `ip`
    // в сообщении агент может подделать, а на нём строится подтверждение Pending.
    // Self-reported адрес оставляем только в логе для диагностики расхождений
    // (например, если агент за NAT/с несколькими интерфейсами).
    let effective_ip = peer.ip().to_string();
    if !ip.is_empty() && ip != effective_ip {
        tracing::info!(
            %agent_id,
            reported_ip = %ip,
            peer_ip = %effective_ip,
            "agent-reported ip differs from connection peer ip; using peer ip"
        );
    }

    let auth = authenticate(&state, &agent_id, token.as_deref(), install_key.as_deref());

    match auth {
        AuthOutcome::Active => {}
        AuthOutcome::Enrolled { token, status } => {
            let pending = status == AgentStatus::Pending;
            send_encoded(
                &tx,
                &Message::RegisterResult {
                    ok: true,
                    message: if pending {
                        "enrolled, pending approval".into()
                    } else {
                        "enrolled".into()
                    },
                    agent_token: Some(token.clone()),
                    status: Some(status.as_str().to_string()),
                },
            )
            .await;
            state.record_operation(OperationEntry {
                timestamp: Utc::now(),
                operation_type: "enroll".into(),
                agent_id: agent_id.clone(),
                task_id: format!("enroll-{}", Uuid::new_v4()),
                file_name: String::new(),
                status: TaskStatus::Completed,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                error: None,
                details: if pending {
                    format!("Новый ПК {hostname} зарегистрирован и ожидает подтверждения")
                } else {
                    format!("Новый ПК {hostname} зарегистрирован")
                },
            });
            if let Err(error) = state.registry.touch(
                &agent_id,
                &hostname,
                mac_address.as_deref(),
                &effective_ip,
                &agent_version,
                &os,
            ) {
                tracing::error!(%error, %agent_id, "registry touch failed after enrollment");
            }
            if let Ok(mut ui) = state.ui.write() {
                // Метку администратора не затираем: при re-enrollment она должна выжить.
                let preserved_name = ui
                    .agents
                    .get(&agent_id)
                    .map(|agent| agent.display_name.clone())
                    .unwrap_or_default();
                ui.agents.insert(
                    agent_id.clone(),
                    AgentUi {
                        agent_id: agent_id.clone(),
                        hostname: hostname.clone(),
                        ip: effective_ip.clone(),
                        agent_version: agent_version.clone(),
                        os: os.clone(),
                        mac_address: mac_address.clone(),
                        status,
                        online: false,
                        connected_at: None,
                        last_activity: Some(Utc::now()),
                        active_task: None,
                        last_result: None,
                        waking_since: None,
                        display_name: preserved_name,
                    },
                );
            }
            tracing::info!(%agent_id, %hostname, %peer, ?status, "agent enrolled via install key");
            let _ = token;
            // Соединение закрывается всегда: агент сохраняет выданный токен и переподключается.
            // Если ПК в статусе Pending, подключение будет принято только после подтверждения.
            anyhow::bail!("agent enrolled; reconnect with agent token");
        }
        AuthOutcome::Rejected(reason) => {
            record_failed_registration(&state, &peer.ip().to_string());
            tracing::warn!(%peer, %agent_id, %reason, "rejected agent registration");
            send_encoded(
                &tx,
                &Message::RegisterResult {
                    ok: false,
                    message: reason.clone(),
                    agent_token: None,
                    status: None,
                },
            )
            .await;
            state.record_operation(OperationEntry {
                timestamp: Utc::now(),
                operation_type: "register_rejected".into(),
                agent_id: agent_id.clone(),
                task_id: format!("rej-{}", Uuid::new_v4()),
                file_name: String::new(),
                status: TaskStatus::Rejected,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                error: Some(reason.clone()),
                details: format!("Подключение {} отклонено: {}", hostname, reason),
            });
            anyhow::bail!(reason);
        }
    }

    // Legacy-агенты со статическим токеном из конфигурации автоматически вносятся в реестр
    if state.registry.get(&agent_id).is_none() {
        let upsert_result = state.registry.upsert_enrolled(&AgentRecord {
            agent_id: agent_id.clone(),
            token_hash: token.as_deref().map(fleetcontrol_shared::sha256_hex),
            hostname: hostname.clone(),
            mac_address: mac_address.clone(),
            last_ip: effective_ip.clone(),
            agent_version: agent_version.clone(),
            os: os.clone(),
            status: AgentStatus::Active,
            created_at: Utc::now(),
            last_seen: Some(Utc::now()),
            display_name: String::new(),
        });
        if let Err(error) = upsert_result {
            tracing::error!(%error, %agent_id, "registry upsert failed for legacy agent");
        }
    }

    // Проверка подтверждения для агентов с постоянным токеном
    if let Some(record) = state.registry.get(&agent_id) {
        match record.status {
            AgentStatus::Pending => {
                send_encoded(&tx, &register_error("pending approval")).await;
                anyhow::bail!("agent is pending approval");
            }
            AgentStatus::Revoked => {
                send_encoded(&tx, &register_error("agent revoked")).await;
                anyhow::bail!("agent revoked");
            }
            AgentStatus::Blocked => {
                send_encoded(&tx, &register_error("agent blocked")).await;
                anyhow::bail!("agent blocked");
            }
            AgentStatus::Active => {}
        }
    }

    if state.agents.len() >= state.config.server.max_agents && !state.agents.contains_key(&agent_id)
    {
        send_encoded(&tx, &register_error("agent limit reached")).await;
        anyhow::bail!("agent limit reached");
    }

    let connection_id = Uuid::new_v4().to_string();
    let (close_tx, mut close_rx) = watch::channel(false);
    let connection = AgentConnection {
        connection_id: connection_id.clone(),
        sender: tx.clone(),
        close: close_tx,
    };
    if let Some(old) = state.agents.insert(agent_id.clone(), connection) {
        tracing::warn!(%agent_id, "duplicate agent id connected; replacing previous connection");
        let _ = old.close.send(true);
    }

    send_encoded(
        &tx,
        &Message::RegisterResult {
            ok: true,
            message: "registered".into(),
            agent_token: None,
            status: Some("active".into()),
        },
    )
    .await;
    // Регистрация завершена — освобождаем pre-auth слот: лимит неаутентифицированных
    // соединений не должен вычитаться живыми агентами.
    drop(unauthenticated_permit);
    if let Err(error) = state.registry.touch(
        &agent_id,
        &hostname,
        mac_address.as_deref(),
        &effective_ip,
        &agent_version,
        &os,
    ) {
        tracing::error!(%error, %agent_id, "registry touch failed");
    }
    let now = Utc::now();
    let registry_record = state.registry.get(&agent_id);
    let registry_status = registry_record
        .as_ref()
        .map(|record| record.status)
        .unwrap_or(AgentStatus::Active);
    if let Ok(mut ui) = state.ui.write() {
        ui.agents.insert(
            agent_id.clone(),
            AgentUi {
                agent_id: agent_id.clone(),
                hostname: hostname.clone(),
                ip: effective_ip.clone(),
                agent_version: agent_version.clone(),
                os: os.clone(),
                mac_address: mac_address.clone(),
                status: registry_status,
                online: true,
                connected_at: Some(now),
                last_activity: Some(now),
                active_task: None,
                last_result: None,
                waking_since: None,
                display_name: registry_record
                    .as_ref()
                    .map(|record| record.display_name.clone())
                    .unwrap_or_default(),
            },
        );
    }
    state.record_operation(OperationEntry {
        timestamp: now,
        operation_type: "register".into(),
        agent_id: agent_id.clone(),
        task_id: connection_id.clone(),
        file_name: String::new(),
        status: TaskStatus::Completed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: format!("Агент {} подключён с {}", hostname, peer),
    });
    tracing::info!(%agent_id, %hostname, %peer, "agent registered");

    loop {
        let line = tokio::select! {
            changed = close_rx.changed() => {
                if changed.is_err() || *close_rx.borrow() {
                    break;
                }
                continue;
            }
            line = timeout(Duration::from_secs(75), lines.next()) => {
                match line {
                    Ok(Some(line)) => line,
                    Ok(None) => break,
                    Err(_) => {
                        tracing::warn!(%agent_id, "agent heartbeat timeout");
                        break;
                    }
                }
            }
        };
        let line = match line {
            Ok(line) => line,
            Err(LinesCodecError::MaxLineLengthExceeded) => {
                tracing::warn!(%agent_id, "oversized line from agent discarded");
                continue;
            }
            Err(LinesCodecError::Io(error)) => {
                tracing::debug!(%agent_id, %error, "socket read failed");
                break;
            }
        };
        let message = match Message::decode(&line) {
            Ok(message) => message,
            Err(error) => {
                tracing::warn!(%agent_id, %error, "invalid message from agent");
                continue;
            }
        };
        touch_agent(&state, &agent_id);
        handle_agent_message(&state, &agent_id, message).await;
    }

    cleanup_connection(&state, &agent_id, &connection_id);
    drop(tx);
    writer_task.abort();
    Ok(())
}

async fn send_encoded(sender: &mpsc::Sender<String>, message: &Message) {
    if let Ok(encoded) = message.encode() {
        let _ = sender.send(encoded).await;
    }
}

fn touch_agent(state: &NetworkState, agent_id: &str) {
    if let Ok(mut ui) = state.ui.write() {
        if let Some(agent) = ui.agents.get_mut(agent_id) {
            agent.last_activity = Some(Utc::now());
            agent.online = true;
        }
    }
}

fn cleanup_connection(state: &NetworkState, agent_id: &str, connection_id: &str) {
    let should_remove = state
        .agents
        .get(agent_id)
        .map(|connection| connection.connection_id == connection_id)
        .unwrap_or(false);
    if should_remove {
        state.agents.remove(agent_id);
    }
    if should_remove {
        let now = Utc::now();
        let mut pending_tasks = Vec::new();
        let mut closed_sessions = Vec::new();
        if let Ok(mut ui) = state.ui.write() {
            if let Some(agent) = ui.agents.get_mut(agent_id) {
                agent.online = false;
                agent.active_task = None;
                agent.last_activity = Some(now);
            }
            pending_tasks = ui
                .operations
                .iter()
                .filter(|entry| {
                    entry.agent_id == agent_id
                        && matches!(entry.status, TaskStatus::Queued | TaskStatus::Running)
                })
                .map(|entry| entry.task_id.clone())
                .collect();
            for session in ui.console_sessions.values_mut() {
                if session.agent_id == agent_id && session.active {
                    session.active = false;
                    session
                        .output
                        .push_str("\r\n[агент отключён, сессия завершена]\r\n");
                    closed_sessions.push(session.session_id.clone());
                }
            }
        }
        for task_id in pending_tasks {
            state.finish_operation(
                agent_id,
                &task_id,
                TaskStatus::Failed,
                None,
                String::new(),
                String::new(),
                Some("Агент отключился до получения результата".into()),
            );
            if let Ok(mut ui) = state.ui.write() {
                if let Some(progress) = ui.transfer_progress.get_mut(&task_id) {
                    progress.status = "агент отключён".into();
                    progress.retryable = true;
                    progress.finished_at = Some(Utc::now());
                }
            }
        }
        for session_id in closed_sessions {
            state.console_sessions.remove(&session_id);
        }
        tracing::info!(%agent_id, "agent disconnected");
    } else {
        tracing::debug!(%agent_id, "stale duplicate connection closed");
    }
}

async fn handle_agent_message(state: &NetworkState, agent_id: &str, message: Message) {
    match message {
        Message::Heartbeat { agent_id: _ } => {
            // Подтверждаем живость соединения, чтобы агент мог детектировать «мёртвый» сокет.
            if state.is_online(agent_id) {
                let _ = state.send_message(agent_id, &Message::Pong).await;
            }
        }
        Message::BatResult {
            command_id,
            status,
            exit_code,
            stdout,
            stderr,
            error,
            ..
        } => {
            state.finish_operation(
                agent_id,
                &command_id,
                status,
                exit_code,
                stdout,
                stderr,
                error,
            );
        }
        Message::FileResult {
            transfer_id,
            status,
            sha256_ok,
            saved_path,
            action_status,
            exit_code,
            stdout,
            stderr,
            error,
        } => {
            let transfer_active = state
                .ui
                .read()
                .ok()
                .and_then(|ui| {
                    ui.transfer_progress.get(&transfer_id).map(|progress| {
                        progress.bytes_sent < progress.total_bytes && !progress.retryable
                    })
                })
                .unwrap_or(false);
            if status != TaskStatus::Completed && transfer_active {
                state.aborted_transfers.insert(transfer_id.clone(), ());
            } else {
                state.cancelled_transfers.remove(&transfer_id);
            }
            let final_error = if sha256_ok {
                error
            } else {
                Some(error.unwrap_or_else(|| "SHA-256 mismatch".into()))
            };
            state.finish_operation(
                agent_id,
                &transfer_id,
                status,
                exit_code,
                stdout,
                stderr,
                final_error,
            );
            if let Ok(mut ui) = state.ui.write() {
                if let Some(progress) = ui.transfer_progress.get_mut(&transfer_id) {
                    progress.status = match status {
                        TaskStatus::Completed => match action_status {
                            Some(action) => format!("получен, действие: {}", action.as_str()),
                            None => "получен".into(),
                        },
                        other => format!("ошибка: {}", other.as_str()),
                    };
                    if let Some(path) = saved_path {
                        progress.status.push_str(&format!(" ({path})"));
                    }
                    progress.retryable = status != TaskStatus::Completed;
                    progress.finished_at = Some(Utc::now());
                }
            }
        }
        Message::ConsoleOpened {
            session_id,
            ok,
            error,
        } => {
            state.finish_operation(
                agent_id,
                &session_id,
                if ok {
                    TaskStatus::Running
                } else {
                    TaskStatus::Failed
                },
                None,
                String::new(),
                String::new(),
                error.clone(),
            );
            if let Ok(mut ui) = state.ui.write() {
                if let Some(session) = ui.console_sessions.get_mut(&session_id) {
                    session.active = ok;
                    if let Some(error) = error {
                        session
                            .output
                            .push_str(&format!("\r\n[ошибка открытия консоли: {error}]\r\n"));
                    }
                }
            }
            if !ok {
                state.console_sessions.remove(&session_id);
            }
        }
        Message::ConsoleOutput { session_id, data } => {
            // Принимаем вывод только для пары (session_id, agent_id), которую сервер
            // сам зарегистрировал: иначе скомпрометированный агент мог бы писать
            // в чужие/придуманные сессии и вести неограниченные лог-файлы.
            let owned = state
                .console_sessions
                .get(&session_id)
                .is_some_and(|owner| *owner == agent_id);
            if !owned {
                tracing::warn!(
                    %agent_id,
                    %session_id,
                    "dropping console output for unknown/foreign session (misbehaving agent?)"
                );
                return;
            }
            append_console_log(state, &session_id, &data);
            if let Ok(mut ui) = state.ui.write() {
                ui.append_console_output(&session_id, &data);
            }
        }
        Message::ConsoleClosed { session_id, reason } => {
            let owned = state
                .console_sessions
                .get(&session_id)
                .is_some_and(|owner| *owner == agent_id);
            if !owned {
                tracing::warn!(
                    %agent_id,
                    %session_id,
                    "dropping console close for unknown/foreign session (misbehaving agent?)"
                );
                return;
            }
            append_console_log(state, &session_id, &format!("\r\n[closed: {reason}]\r\n"));
            state.finish_operation(
                agent_id,
                &session_id,
                TaskStatus::Completed,
                None,
                String::new(),
                String::new(),
                if reason == "process_exited"
                    || reason == "closed_by_operator"
                    || reason == "idle_timeout"
                {
                    None
                } else {
                    Some(reason.clone())
                },
            );
            if let Ok(mut ui) = state.ui.write() {
                if let Some(session) = ui.console_sessions.get_mut(&session_id) {
                    session.active = false;
                    session
                        .output
                        .push_str(&format!("\r\n[сессия закрыта: {reason}]\r\n"));
                }
            }
            state.console_sessions.remove(&session_id);
        }
        Message::TokenRotateAck { ok, error } => {
            if ok {
                // Агент подтвердил запись нового токена — фиксируем ротацию в реестре.
                if let Some(new_hash) = state.registry.pending_rotation(agent_id) {
                    finalize_rotation(state, agent_id, &new_hash);
                    tracing::info!(%agent_id, "token rotation confirmed by agent");
                } else {
                    tracing::debug!(%agent_id, "unexpected token rotation ack (no pending rotation)");
                }
            } else {
                // Агент не смог сохранить токен: старый токен остаётся действующим.
                state.registry.clear_pending_rotation(agent_id);
                tracing::warn!(%agent_id, error = error.as_deref().unwrap_or("unknown"), "agent failed to persist rotated token");
                state.record_operation(OperationEntry {
                    timestamp: Utc::now(),
                    operation_type: "rotate_token".into(),
                    agent_id: agent_id.to_string(),
                    task_id: format!("rotate-{}", Uuid::new_v4()),
                    file_name: String::new(),
                    status: TaskStatus::Failed,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: error.clone(),
                    details: format!(
                        "ПК {agent_id} не смог сохранить новый токен; старый токен сохраняет действие"
                    ),
                });
            }
        }
        Message::Error { message } => {
            tracing::warn!(%agent_id, %message, "agent error");
        }
        other => {
            tracing::debug!(%agent_id, message = ?other, "unexpected message from agent");
        }
    }
}

pub async fn open_console(state: NetworkState, agent_id: String, shell: String) -> Result<String> {
    if !state.config.console.enabled {
        anyhow::bail!("Удалённая консоль отключена в настройках сервера");
    }
    if state.console_sessions.len() >= state.config.console.max_sessions {
        anyhow::bail!("Достигнут лимит одновременных консольных сессий");
    }
    let session_id = format!("sess-{}", Uuid::new_v4());
    state
        .console_sessions
        .insert(session_id.clone(), agent_id.clone());
    if let Ok(mut ui) = state.ui.write() {
        ui.console_sessions.insert(
            session_id.clone(),
            ConsoleSessionUi {
                session_id: session_id.clone(),
                agent_id: agent_id.clone(),
                shell: shell.clone(),
                active: false,
                output: String::new(),
                opened_at: Utc::now(),
            },
        );
    }
    state.record_operation(OperationEntry {
        timestamp: Utc::now(),
        operation_type: "console_open".into(),
        agent_id: agent_id.clone(),
        task_id: session_id.clone(),
        file_name: String::new(),
        status: TaskStatus::Queued,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: format!("Открытие удалённой консоли {shell}"),
    });
    if let Err(error) = state
        .send_message(
            &agent_id,
            &Message::ConsoleOpen {
                session_id: session_id.clone(),
                shell: shell.clone(),
                columns: 120,
                rows: 30,
                idle_timeout_sec: state.config.console.idle_timeout_sec,
            },
        )
        .await
    {
        state.console_sessions.remove(&session_id);
        state.finish_operation(
            &agent_id,
            &session_id,
            TaskStatus::Failed,
            None,
            String::new(),
            String::new(),
            Some(format!("Не удалось отправить команду открытия: {error}")),
        );
        if let Ok(mut ui) = state.ui.write() {
            if let Some(session) = ui.console_sessions.get_mut(&session_id) {
                session.active = false;
                session.output.push_str(&format!(
                    "\r\n[не удалось отправить команду открытия: {error}]\r\n"
                ));
            }
        }
        return Err(error);
    }
    append_console_log(
        &state,
        &session_id,
        &format!("\r\n[opened shell={shell} agent={agent_id}]\r\n"),
    );
    Ok(session_id)
}

pub async fn send_console_input(
    state: &NetworkState,
    session_id: &str,
    data: String,
) -> Result<()> {
    let agent_id = state
        .console_sessions
        .get(session_id)
        .map(|entry| entry.value().clone())
        .context("console session not found")?;
    append_console_log(state, session_id, &format!("\r\n>>> {data}"));
    state
        .send_message(
            &agent_id,
            &Message::ConsoleInput {
                session_id: session_id.to_string(),
                data,
            },
        )
        .await
}

pub async fn close_console(state: &NetworkState, session_id: &str) -> Result<()> {
    if let Some((_, agent_id)) = state.console_sessions.remove(session_id) {
        state
            .send_message(
                &agent_id,
                &Message::ConsoleClose {
                    session_id: session_id.to_string(),
                },
            )
            .await?;
    }
    if let Ok(mut ui) = state.ui.write() {
        if let Some(session) = ui.console_sessions.get_mut(session_id) {
            session.active = false;
        }
    }
    Ok(())
}

pub async fn cancel_file_transfer(
    state: &NetworkState,
    agent_id: &str,
    transfer_id: &str,
) -> Result<()> {
    state
        .cancelled_transfers
        .insert(transfer_id.to_string(), ());
    state
        .send_message(
            agent_id,
            &Message::FileCancel {
                transfer_id: transfer_id.to_string(),
                reason: Some("cancelled by administrator".into()),
            },
        )
        .await?;
    if let Ok(mut ui) = state.ui.write() {
        if let Some(progress) = ui.transfer_progress.get_mut(transfer_id) {
            progress.status = "отмена запрошена".into();
        }
    }
    Ok(())
}

/// Обрезает строку до cap байт по границе символов с пометкой об усечении.
fn truncate_for_journal(text: &mut String, cap: usize) {
    if text.len() <= cap {
        return;
    }
    let mut end = cap.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str("\n[output truncated by server quota]");
}

/// Базовая маскировка секретов в консольных логах: точное значение install key
/// (сервер его знает) и простые паттерны `password=...`/`token=...`/`-p ...`.
/// Полная маскировка невозможна — сервер не знает чужих паролей, — поэтому в UI
/// есть предупреждение, что ввод и вывод логируются.
fn redact_console_secrets(state: &NetworkState, text: &str) -> String {
    let mut redacted = text.to_string();
    if let Ok(key) = state.install_key.read() {
        if key.len() >= 8 && redacted.contains(key.as_str()) {
            redacted = redacted.replace(key.as_str(), "[REDACTED-INSTALL-KEY]");
        }
    }
    // Паттерны вида password=secret / token=secret — заменяем значение до пробела.
    // Сканируем побайтово по ИСХОДНОМУ тексту: индексы UTF-8 остаются валидными,
    // а to_lowercase() целой строки мог бы изменить длину (например, ß -> ss)
    // и сместить позиции замен.
    let markers = ["password=", "passwd=", "pwd=", "token=", "pass="];
    let bytes = redacted.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut matched_end = None;
        for marker in markers {
            let marker_bytes = marker.as_bytes();
            if i + marker_bytes.len() <= bytes.len() {
                let window = &bytes[i..i + marker_bytes.len()];
                let eq = window
                    .iter()
                    .zip(marker_bytes.iter())
                    .all(|(a, b)| a.to_ascii_lowercase() == *b);
                // Не в середине слова: перед маркером не должно быть буквы/цифры.
                let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                if eq && boundary {
                    let value_start = i + marker_bytes.len();
                    let mut value_end = value_start;
                    while value_end < bytes.len()
                        && !bytes[value_end].is_ascii_whitespace()
                        && bytes[value_end] != b'"'
                        && bytes[value_end] != b'\''
                    {
                        value_end += 1;
                    }
                    if value_end > value_start {
                        spans.push((value_start, value_end));
                    }
                    matched_end = Some(value_end.max(i + 1));
                    break;
                }
            }
        }
        i = matched_end.unwrap_or(i + 1);
    }
    if spans.is_empty() {
        return redacted;
    }
    let mut result = String::with_capacity(redacted.len());
    let mut pos = 0usize;
    for (start, end) in spans {
        if start >= pos {
            result.push_str(&redacted[pos..start]);
            result.push_str("[REDACTED]");
            pos = end;
        }
    }
    result.push_str(&redacted[pos..]);
    result
}

/// Удаляет лог-файлы перечисленных консольных сессий. Используется кнопкой
/// «Очистить закрытые» в GUI; session_id санитизируется так же, как при записи.
pub fn delete_console_logs(state: &NetworkState, session_ids: &[String]) {
    let log_path = PathBuf::from(&state.config.logging.file);
    let directory = log_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    for session_id in session_ids {
        let safe_session: String = session_id
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        let _ = std::fs::remove_file(directory.join(format!("console-{safe_session}.log")));
    }
}

fn append_console_log(state: &NetworkState, session_id: &str, data: &str) {
    let data = &redact_console_secrets(state, data);
    let log_path = PathBuf::from(&state.config.logging.file);
    let directory = log_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    if std::fs::create_dir_all(&directory).is_err() {
        return;
    }
    let safe_session: String = session_id
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let path = directory.join(format!("console-{safe_session}.log"));
    // Квота на размер консольного лога сессии: иначе скомпрометированный агент,
    // бесконечно шлющий вывод, заполнил бы диск сервера.
    const MAX_CONSOLE_LOG_BYTES: u64 = 16 * 1024 * 1024;
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() >= MAX_CONSOLE_LOG_BYTES {
            return;
        }
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "\n--- {} ---", Utc::now().to_rfc3339());
        let _ = file.write_all(data.as_bytes());
    }
}

fn register_error(message: &str) -> Message {
    Message::RegisterResult {
        ok: false,
        message: message.into(),
        agent_token: None,
        status: None,
    }
}

/// Проверяет, превышен ли лимит отклонённых попыток регистрации с этого IP.
/// Счётчик ведётся только по неудачным попыткам, чтобы легитимные агенты,
/// ожидающие подтверждения, не блокировались.
fn registration_rate_limit_exceeded(state: &NetworkState, ip: &str) -> bool {
    let max_attempts = state.config.security.max_registration_attempts_per_ip;
    let window = Duration::from_secs(state.config.security.registration_window_sec);
    let now = std::time::Instant::now();
    if let Some(entry) = state.registration_attempts.get(ip) {
        if now.duration_since(entry.1) <= window {
            return entry.0 >= max_attempts;
        }
    }
    false
}

fn record_failed_registration(state: &NetworkState, ip: &str) {
    let window = Duration::from_secs(state.config.security.registration_window_sec);
    let now = std::time::Instant::now();
    // Периодически вычищаем протухшие записи, чтобы карта не росла бессрочно
    // от сканеров и ботнетов с уникальных IP.
    if state.registration_attempts.len() > 1024 {
        state
            .registration_attempts
            .retain(|_, (_, when)| now.duration_since(*when) <= window);
    }
    let mut entry = state
        .registration_attempts
        .entry(ip.to_string())
        .or_insert((0, now));
    if now.duration_since(entry.1) > window {
        *entry = (0, now);
    }
    entry.0 += 1;
}

enum AuthOutcome {
    Active,
    Enrolled { token: String, status: AgentStatus },
    Rejected(String),
}

fn authenticate(
    state: &NetworkState,
    agent_id: &str,
    token: Option<&str>,
    install_key: Option<&str>,
) -> AuthOutcome {
    // 1. Постоянный токен агента из реестра
    if let Some(token) = token {
        let presented_hash = fleetcontrol_shared::sha256_hex(token);
        if let Some(record) = state.registry.get(agent_id) {
            if let Some(stored_hash) = &record.token_hash {
                if fleetcontrol_shared::constant_time_eq(&presented_hash, stored_hash) {
                    return AuthOutcome::Active;
                }
            }
            // Если идёт ротация, принимаем также новый токен. Это делает ротацию
            // самовосстанавливающейся даже при потере ACK: агент, успевший сохранить
            // новый токен, сможет подключиться, и ротация зафиксируется здесь.
            if let Some(new_hash) = state.registry.pending_rotation(agent_id) {
                if fleetcontrol_shared::constant_time_eq(&presented_hash, &new_hash) {
                    finalize_rotation(state, agent_id, &new_hash);
                    return AuthOutcome::Active;
                }
            }
        }
        // 2. Legacy: статический токен из конфигурации (общий или per-agent)
        let expected = state
            .config
            .security
            .agent_tokens
            .get(agent_id)
            .unwrap_or(&state.config.security.agent_token);
        if !expected.is_empty() && fleetcontrol_shared::constant_time_eq(token, expected) {
            return AuthOutcome::Active;
        }
        return AuthOutcome::Rejected("invalid token".into());
    }

    // 3. Первичная регистрация по install key
    let Some(install_key) = install_key else {
        return AuthOutcome::Rejected("no credentials provided".into());
    };
    let configured_key = state
        .install_key
        .read()
        .map(|key| key.clone())
        .unwrap_or_default();
    if configured_key.is_empty() {
        return AuthOutcome::Rejected("install key enrollment is disabled".into());
    }
    if !fleetcontrol_shared::constant_time_eq(install_key, &configured_key) {
        return AuthOutcome::Rejected("invalid install key".into());
    }
    if let Some(existing) = state.registry.get(agent_id) {
        match existing.status {
            AgentStatus::Revoked | AgentStatus::Blocked => {
                return AuthOutcome::Rejected("agent is revoked or blocked".into());
            }
            AgentStatus::Active => {
                // Защита от захвата identity: зная install key, нельзя молча перевыпустить
                // токен активного ПК. Администратор должен сначала отозвать или удалить агента.
                tracing::warn!(
                    %agent_id,
                    hostname = %existing.hostname,
                    last_ip = %existing.last_ip,
                    "re-enrollment attempt for active agent rejected"
                );
                return AuthOutcome::Rejected(
                    "agent already enrolled; revoke or remove it before re-enrollment".into(),
                );
            }
            AgentStatus::Pending => {
                // Pending-агент ещё не доверенный: повторная заявка возможна, если
                // первый ответ с токеном не дошёл. Доступ всё равно даст только
                // ручное подтверждение администратора. Фиксируем событие в журнале.
                tracing::warn!(
                    %agent_id,
                    hostname = %existing.hostname,
                    last_ip = %existing.last_ip,
                    "re-enrollment of pending agent: reissuing token"
                );
            }
        }
    }

    let token = fleetcontrol_shared::generate_agent_token();
    let token_hash = fleetcontrol_shared::sha256_hex(&token);
    let status = if state.config.security.allow_auto_approve {
        AgentStatus::Active
    } else {
        AgentStatus::Pending
    };
    // Токен выдаётся агенту только если реестр зафиксировал его хеш: иначе
    // агент сохранил бы токен, которому сервер не сможет доверять после перезапуска.
    let write_result = if state.registry.get(agent_id).is_some() {
        // Повторная регистрация pending-агента с install key: выдаём новый токен, статус сохраняем.
        state.registry.set_token_hash(agent_id, &token_hash)
    } else {
        state.registry.upsert_enrolled(&AgentRecord {
            agent_id: agent_id.to_string(),
            token_hash: Some(token_hash),
            hostname: String::new(),
            mac_address: None,
            last_ip: String::new(),
            agent_version: String::new(),
            os: String::new(),
            status,
            created_at: Utc::now(),
            last_seen: None,
            display_name: String::new(),
        })
    };
    if let Err(error) = write_result {
        tracing::error!(%agent_id, %error, "registry write failed during enrollment");
        return AuthOutcome::Rejected("internal registry error; retry enrollment later".into());
    }
    let effective_status = state
        .registry
        .get(agent_id)
        .map(|record| record.status)
        .unwrap_or(status);
    AuthOutcome::Enrolled {
        token,
        status: effective_status,
    }
}

/// Подтвердить ожидающий ПК: переводит статус Pending -> Active.
pub fn approve_agent(state: &NetworkState, agent_id: &str) {
    if let Err(error) = state.registry.set_status(agent_id, AgentStatus::Active) {
        tracing::error!(%error, %agent_id, "failed to persist agent approval");
    }
    if let Ok(mut ui) = state.ui.write() {
        if let Some(agent) = ui.agents.get_mut(agent_id) {
            agent.status = AgentStatus::Active;
        }
    }
    state.record_operation(OperationEntry {
        timestamp: Utc::now(),
        operation_type: "approve".into(),
        agent_id: agent_id.to_string(),
        task_id: format!("approve-{}", Uuid::new_v4()),
        file_name: String::new(),
        status: TaskStatus::Completed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: format!("ПК {agent_id} подтверждён администратором"),
    });
}

/// Отклонить заявку: статус -> Revoked, соединение закрывается.
pub fn reject_agent(state: &NetworkState, agent_id: &str) {
    revoke_agent(state, agent_id, "заявка отклонена администратором");
}

/// Отозвать токен агента: статус -> Revoked, активное соединение разрывается.
pub fn revoke_agent(state: &NetworkState, agent_id: &str, reason: &str) {
    if let Err(error) = state.registry.set_status(agent_id, AgentStatus::Revoked) {
        tracing::error!(%error, %agent_id, "failed to persist agent revocation");
    }
    if let Some(connection) = state.agents.get(agent_id) {
        let _ = connection.close.send(true);
    }
    if let Ok(mut ui) = state.ui.write() {
        if let Some(agent) = ui.agents.get_mut(agent_id) {
            agent.status = AgentStatus::Revoked;
            agent.online = false;
        }
    }
    state.record_operation(OperationEntry {
        timestamp: Utc::now(),
        operation_type: "revoke".into(),
        agent_id: agent_id.to_string(),
        task_id: format!("revoke-{}", Uuid::new_v4()),
        file_name: String::new(),
        status: TaskStatus::Completed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: format!("Токен ПК {agent_id} отозван: {reason}"),
    });
}

/// Заблокировать агента временно.
pub fn block_agent(state: &NetworkState, agent_id: &str) {
    if let Err(error) = state.registry.set_status(agent_id, AgentStatus::Blocked) {
        tracing::error!(%error, %agent_id, "failed to persist agent block");
    }
    if let Some(connection) = state.agents.get(agent_id) {
        let _ = connection.close.send(true);
    }
    if let Ok(mut ui) = state.ui.write() {
        if let Some(agent) = ui.agents.get_mut(agent_id) {
            agent.status = AgentStatus::Blocked;
            agent.online = false;
        }
    }
    state.record_operation(OperationEntry {
        timestamp: Utc::now(),
        operation_type: "block".into(),
        agent_id: agent_id.to_string(),
        task_id: format!("block-{}", Uuid::new_v4()),
        file_name: String::new(),
        status: TaskStatus::Completed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: format!("ПК {agent_id} заблокирован"),
    });
}

pub fn unblock_agent(state: &NetworkState, agent_id: &str) {
    if let Err(error) = state.registry.set_status(agent_id, AgentStatus::Active) {
        tracing::error!(%error, %agent_id, "failed to persist agent unblock");
    }
    if let Ok(mut ui) = state.ui.write() {
        if let Some(agent) = ui.agents.get_mut(agent_id) {
            agent.status = AgentStatus::Active;
        }
    }
    state.record_operation(OperationEntry {
        timestamp: Utc::now(),
        operation_type: "unblock".into(),
        agent_id: agent_id.to_string(),
        task_id: format!("unblock-{}", Uuid::new_v4()),
        file_name: String::new(),
        status: TaskStatus::Completed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: format!("ПК {agent_id} разблокирован"),
    });
}

/// Финализирует pending-ротацию: записывает новый хеш в реестр.
fn finalize_rotation(state: &NetworkState, agent_id: &str, new_hash: &str) {
    if let Err(error) = state.registry.set_token_hash(agent_id, new_hash) {
        // Хеш не записан: оставляем ротацию pending, чтобы оба токена продолжали приниматься,
        // иначе агент с новым токеном был бы потерян.
        tracing::error!(%error, %agent_id, "failed to persist rotated token hash; rotation stays pending");
        state.record_operation(OperationEntry {
            timestamp: Utc::now(),
            operation_type: "rotate_token".into(),
            agent_id: agent_id.to_string(),
            task_id: format!("rotate-{}", Uuid::new_v4()),
            file_name: String::new(),
            status: TaskStatus::Failed,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: Some(format!("{error:#}")),
            details: format!("Ошибка записи реестра при ротации токена ПК {agent_id}"),
        });
        return;
    }
    state.registry.clear_pending_rotation(agent_id);
    state.record_operation(OperationEntry {
        timestamp: Utc::now(),
        operation_type: "rotate_token".into(),
        agent_id: agent_id.to_string(),
        task_id: format!("rotate-{}", Uuid::new_v4()),
        file_name: String::new(),
        status: TaskStatus::Completed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: format!("Ротация токена ПК {agent_id} подтверждена агентом"),
    });
}

/// Сбросить токен: генерирует новый и отправляет агенту, если онлайн.
/// Хеш в реестре меняется только после TokenRotateAck — агент подтверждает,
/// что записал токен на диск. Пока ротация pending, принимаются оба токена.
/// Если агент офлайн — токен инвалидируется, и ПК должен пройти enrollment заново по install key.
pub async fn rotate_agent_token(state: &NetworkState, agent_id: &str) -> Result<()> {
    let new_token = fleetcontrol_shared::generate_agent_token();
    let new_hash = fleetcontrol_shared::sha256_hex(&new_token);
    if state.is_online(agent_id) {
        // Параллельные ротации одного агента запрещены: иначе первая пара
        // старый/новый токен перетирается второй, и сценарии потери ACK
        // становятся неразрешимыми.
        if state.registry.pending_rotation(agent_id).is_some() {
            anyhow::bail!(
                "token rotation for {agent_id} already in progress; wait for agent confirmation"
            );
        }
        // Сначала фиксируем pending-хеш в SQLite, потом отправляем токен:
        // если отправка упадёт, pending просто снимаем. Обратный порядок давал бы
        // окно, где агент уже пишет токен, а сервер ещё не знает его хеш.
        state
            .registry
            .set_pending_rotation(agent_id, &new_hash)
            .context("persist pending rotation")?;
        if let Err(error) = state
            .send_message(
                agent_id,
                &Message::TokenRotate {
                    new_token: new_token.clone(),
                },
            )
            .await
        {
            state.registry.clear_pending_rotation(agent_id);
            return Err(error);
        }
        state.record_operation(OperationEntry {
            timestamp: Utc::now(),
            operation_type: "rotate_token".into(),
            agent_id: agent_id.to_string(),
            task_id: format!("rotate-{}", Uuid::new_v4()),
            file_name: String::new(),
            status: TaskStatus::Running,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: None,
            details: format!("Новый токен отправлен ПК {agent_id}; ожидание подтверждения агента"),
        });
    } else {
        // Агент офлайн: новый токен доставить невозможно. Это операция ОТЗЫВА:
        // хеш перезаписывается неизвестным агенту значением, и ПК переводится
        // в Pending — тогда повторный enrollment по install key не будет отклонён
        // как "agent already enrolled", а после него машина снова пройдёт ручное
        // подтверждение администратором. Без перевода в Pending агент попадал бы
        // в необратимую ловушку: старый токен невалиден, enrollment запрещён.
        if let Err(error) = state.registry.set_token_hash(agent_id, &new_hash) {
            tracing::error!(%error, %agent_id, "failed to persist offline token invalidation");
            anyhow::bail!("registry write failed: {error:#}");
        }
        if let Err(error) = state.registry.set_status(agent_id, AgentStatus::Pending) {
            tracing::error!(%error, %agent_id, "failed to mark agent pending after offline rotation");
        }
        state.registry.clear_pending_rotation(agent_id);
        if let Ok(mut ui) = state.ui.write() {
            if let Some(agent) = ui.agents.get_mut(agent_id) {
                agent.status = AgentStatus::Pending;
            }
        }
        state.record_operation(OperationEntry {
            timestamp: Utc::now(),
            operation_type: "rotate_token".into(),
            agent_id: agent_id.to_string(),
            task_id: format!("rotate-{}", Uuid::new_v4()),
            file_name: String::new(),
            status: TaskStatus::Completed,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: None,
            details: format!(
                "Токен ПК {agent_id} инвалидирован (агент офлайн); ПК переведён в ожидающие — потребуется повторный enrollment по install key и подтверждение"
            ),
        });
    }
    Ok(())
}

/// Удалить ПК из реестра полностью.
/// Сохраняет пользовательскую метку ПК: в реестр (SQLite) и в живое состояние UI.
/// Метка хранится только на сервере — агент о ней не знает, протокол не меняется.
pub fn set_display_name(state: &NetworkState, agent_id: &str, display_name: &str) -> Result<()> {
    state.registry.set_display_name(agent_id, display_name)?;
    if let Ok(mut ui) = state.ui.write() {
        if let Some(agent) = ui.agents.get_mut(agent_id) {
            agent.display_name = display_name.trim().chars().take(64).collect();
        }
    }
    state.record_operation(OperationEntry {
        timestamp: Utc::now(),
        operation_type: "rename".into(),
        agent_id: agent_id.to_string(),
        task_id: format!("rename-{}", Uuid::new_v4()),
        file_name: String::new(),
        status: TaskStatus::Completed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: if display_name.trim().is_empty() {
            "Метка ПК сброшена".to_string()
        } else {
            format!("ПК подписан как «{}»", display_name.trim())
        },
    });
    Ok(())
}

pub fn remove_agent(state: &NetworkState, agent_id: &str) {
    if let Some(connection) = state.agents.get(agent_id) {
        let _ = connection.close.send(true);
    }
    if let Err(error) = state.registry.remove(agent_id) {
        tracing::error!(%error, %agent_id, "failed to remove agent from registry");
    }
    if let Ok(mut ui) = state.ui.write() {
        ui.agents.remove(agent_id);
    }
    state.record_operation(OperationEntry {
        timestamp: Utc::now(),
        operation_type: "remove".into(),
        agent_id: agent_id.to_string(),
        task_id: format!("remove-{}", Uuid::new_v4()),
        file_name: String::new(),
        status: TaskStatus::Completed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: format!("ПК {agent_id} удалён из реестра"),
    });
}

/// Wake-on-LAN: отправить magic packet выключенному ПК.
pub fn wake_agent(state: &NetworkState, agent_id: &str) -> Result<()> {
    if !state.config.wol.enabled {
        anyhow::bail!("Wake-on-LAN отключён в настройках сервера");
    }
    let record = state
        .registry
        .get(agent_id)
        .with_context(|| format!("agent {agent_id} not in registry"))?;
    let mac = record
        .mac_address
        .clone()
        .with_context(|| format!("MAC-адрес {agent_id} неизвестен — ПК ни разу не подключался"))?;
    crate::wol::send_magic_packet(
        &mac,
        &state.config.wol.broadcast_address,
        state.config.wol.port,
    )?;
    if let Ok(mut ui) = state.ui.write() {
        if let Some(agent) = ui.agents.get_mut(agent_id) {
            agent.waking_since = Some(Utc::now());
        }
    }
    state.record_operation(OperationEntry {
        timestamp: Utc::now(),
        operation_type: "wake_on_lan".into(),
        agent_id: agent_id.to_string(),
        task_id: format!("wol-{}", Uuid::new_v4()),
        file_name: String::new(),
        status: TaskStatus::Completed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        details: format!("Отправлен magic packet на {mac}"),
    });
    tracing::info!(%agent_id, %mac, "wake-on-lan magic packet sent");
    Ok(())
}
