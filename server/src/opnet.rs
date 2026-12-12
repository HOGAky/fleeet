use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use dashmap::DashMap;
use fleetcontrol_shared::{
    ConsoleSessionState, InstallerShareInfo, OperationEntry, OperatorCommand, OperatorEvent,
    OperatorKeyInfo, OperatorMessage, ServerInfo, TaskStatus, OPERATOR_PROTOCOL_VERSION,
};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch, Semaphore};
use tokio::time::timeout;
use tokio_util::codec::{FramedRead, LinesCodec, LinesCodecError};
use uuid::Uuid;

use crate::net::{
    approve_agent_with_origin, block_agent_with_origin, cancel_file_transfer, close_console,
    delete_console_logs, open_console_with_origin, reject_agent_with_origin,
    remove_agent_with_origin, revoke_agent_with_origin, rotate_agent_token_with_origin,
    send_console_input, set_agent_hall_layout_with_origin, set_display_name_with_origin,
    set_hall_config_with_origin, unblock_agent_with_origin, wake_agent_with_origin, NetworkState,
};
use crate::ops::{launch_bat_with_origin, send_file_to_targets_with_origin};
use crate::state::ActiveOperatorUi;

pub const OPERATOR_OUTBOUND_CAPACITY: usize = 1024;
pub const OPERATOR_BUS_CAPACITY: usize = 4096;
pub const MAX_CONSOLE_SNAPSHOT_BYTES: usize = 256 * 1024;
pub const MAX_CONSOLE_BYTES_PER_SEC: usize = 256 * 1024;
/// Часть outbound-канала резервируется под контрольные сообщения: даже поток
/// кадров не может занять все слоты и вытеснить auth/ack/ping.
pub const OPERATOR_CONTROL_RESERVED_SLOTS: usize = 32;
/// Кадр имеет смысл только свежим: более четырёх любых сообщений в очереди
/// означают, что зритель уже не успевает и дальнейшие кадры надо терять.
pub const OPERATOR_FRAME_QUEUE_BUDGET: usize = 4;
const MAX_OP_UNAUTHENTICATED: usize = 8;
const MAX_OP_PER_IP: usize = 2;
const MAX_CONCURRENT_UPLOADS: usize = 4;
const OPERATOR_IDLE_TIMEOUT_SECS: u64 = 60;

#[derive(Clone)]
pub struct OperatorBus {
    seq: Arc<AtomicU64>,
    tx: broadcast::Sender<OperatorEvent>,
}

impl OperatorBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(OPERATOR_BUS_CAPACITY);
        Self {
            seq: Arc::new(AtomicU64::new(1)),
            tx,
        }
    }

    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn current_seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed).saturating_sub(1)
    }

    pub fn publish(&self, event: OperatorEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<OperatorEvent> {
        self.tx.subscribe()
    }
}

impl Default for OperatorBus {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct ActiveOperatorSession {
    pub session_id: String,
    pub operator_id: String,
    pub label: String,
    pub client_name: String,
    pub peer_ip: String,
    pub close_tx: watch::Sender<Option<String>>,
    pub outbound_tx: mpsc::Sender<String>,
}

struct IpGuard {
    map: Arc<DashMap<std::net::IpAddr, usize>>,
    ip: std::net::IpAddr,
}

impl Drop for IpGuard {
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

struct RateWindow {
    started_at: Instant,
    bytes_sent: usize,
    dropped_bytes: usize,
}

pub struct ConsoleRateLimiter {
    limit_per_sec: usize,
    windows: HashMap<String, RateWindow>,
}

impl ConsoleRateLimiter {
    pub fn new(limit_per_sec: usize) -> Self {
        Self {
            limit_per_sec,
            windows: HashMap::new(),
        }
    }

    pub fn filter(&mut self, session_id: &str, data: &str, now: Instant) -> Option<String> {
        if data.is_empty() {
            return None;
        }
        let window = self
            .windows
            .entry(session_id.to_string())
            .or_insert_with(|| RateWindow {
                started_at: now,
                bytes_sent: 0,
                dropped_bytes: 0,
            });
        let mut prefix = String::new();
        if now.duration_since(window.started_at) >= Duration::from_secs(1) {
            if window.dropped_bytes > 0 {
                prefix = format!(
                    "\n[output rate-limited, {} bytes dropped]\n",
                    window.dropped_bytes
                );
            }
            window.started_at = now;
            window.bytes_sent = 0;
            window.dropped_bytes = 0;
        }
        let remaining = self.limit_per_sec.saturating_sub(window.bytes_sent);
        if data.len() <= remaining {
            window.bytes_sent += data.len();
            if prefix.is_empty() {
                Some(data.to_string())
            } else {
                prefix.push_str(data);
                Some(prefix)
            }
        } else if remaining > 0 {
            let mut cut = remaining.min(data.len());
            while cut > 0 && !data.is_char_boundary(cut) {
                cut -= 1;
            }
            let dropped = data.len() - cut;
            window.bytes_sent += cut;
            window.dropped_bytes += dropped;
            let mut out = prefix;
            out.push_str(&data[..cut]);
            out.push_str(&format!(
                "\n[output rate-limited, {dropped} bytes dropped]\n"
            ));
            Some(out)
        } else {
            window.dropped_bytes += data.len();
            if prefix.is_empty() {
                None
            } else {
                Some(prefix)
            }
        }
    }

    pub fn remove(&mut self, session_id: &str) {
        self.windows.remove(session_id);
    }
}

struct ActiveUpload {
    file: tokio::fs::File,
    temp_path: PathBuf,
    final_path: PathBuf,
    size_bytes: u64,
    expected_offset: u64,
    expected_sha256: String,
    hasher: Sha256,
}

pub fn cleanup_stale_operator_uploads(storage_dir: &str) {
    let dir = Path::new(storage_dir).join("operator_uploads");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age > Duration::from_secs(2 * 3600));
        if stale || path.is_dir() {
            if path.is_dir() {
                if stale {
                    let _ = std::fs::remove_dir_all(&path);
                }
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

pub fn cleanup_all_operator_uploads_on_startup(storage_dir: &str) {
    let dir = Path::new(storage_dir).join("operator_uploads");
    if dir.exists() {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

pub async fn run_operator_server(state: NetworkState) {
    let mut enabled_rx = state.operator_enabled_tx.subscribe();
    let unauthenticated = Arc::new(Semaphore::new(MAX_OP_UNAUTHENTICATED));
    let per_ip: Arc<DashMap<std::net::IpAddr, usize>> = Arc::new(DashMap::new());

    loop {
        if !*enabled_rx.borrow() {
            tracing::info!("operator listener disabled; waiting for enable signal");
            if enabled_rx.changed().await.is_err() {
                return;
            }
            continue;
        }
        let bind = format!(
            "{}:{}",
            state.config.operator.bind_address, state.config.operator.port
        );
        let listener = match TcpListener::bind(&bind).await {
            Ok(listener) => listener,
            Err(error) => {
                tracing::error!(%bind, %error, "failed to bind operator listener");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        tracing::info!(%bind, "FleetControl operator listener started");

        loop {
            let accept_res = tokio::select! {
                changed = enabled_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    if !*enabled_rx.borrow() {
                        tracing::info!("operator listener stopped by configuration change");
                        break;
                    }
                    continue;
                }
                res = listener.accept() => res,
            };
            let (stream, peer) = match accept_res {
                Ok(pair) => pair,
                Err(error) => {
                    tracing::debug!(%error, "operator accept error");
                    continue;
                }
            };
            let Ok(permit) = unauthenticated.clone().try_acquire_owned() else {
                tracing::debug!(%peer, "dropping operator connection: unauthenticated limit");
                continue;
            };
            {
                let mut count = per_ip.entry(peer.ip()).or_insert(0);
                if *count >= MAX_OP_PER_IP {
                    tracing::debug!(%peer, "dropping operator connection: per-ip limit");
                    continue;
                }
                *count += 1;
            }
            let ip_guard = IpGuard {
                map: per_ip.clone(),
                ip: peer.ip(),
            };
            let conn_state = state.clone();
            tokio::spawn(async move {
                let _ip_guard = ip_guard;
                stream.set_nodelay(true).ok();
                let tls_result = timeout(
                    Duration::from_secs(10),
                    conn_state.tls_acceptor.accept(stream),
                )
                .await;
                let tls_stream = match tls_result {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(error)) => {
                        tracing::debug!(%peer, %error, "operator TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%peer, "operator TLS handshake timed out");
                        return;
                    }
                };
                if let Err(error) =
                    handle_operator_connection(conn_state, tls_stream, peer, permit).await
                {
                    tracing::debug!(%peer, %error, "operator session ended");
                }
            });
        }
    }
}

pub fn build_operator_snapshot(
    state: &NetworkState,
    current_operator_id: &str,
) -> (OperatorMessage, u64) {
    let seq = state.operator_bus.current_seq();
    let (agents, operations_recent, transfers, console_sessions) = state
        .ui
        .read()
        .map(|ui| {
            let mut agents: Vec<_> = ui.agents.values().cloned().collect();
            agents.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
            let ops: Vec<_> = ui.operations.iter().take(200).cloned().collect();
            let mut transfers: Vec<_> = ui.transfer_progress.values().cloned().collect();
            transfers.sort_by(|a, b| a.transfer_id.cmp(&b.transfer_id));
            let mut sessions: Vec<ConsoleSessionState> =
                ui.console_sessions.values().map(|s| s.to_state()).collect();
            sessions.sort_by_key(|s| std::cmp::Reverse(s.opened_at));
            (agents, ops, transfers, sessions)
        })
        .unwrap_or_default();
    let online_agents = agents.iter().filter(|a| a.online).count();
    let total_agents = agents.len();
    let install_key = state
        .install_key
        .read()
        .map(|k| k.clone())
        .unwrap_or_default();
    let installer_share = state.installer_share_info();
    let scan = state
        .scan_state
        .lock()
        .map(|s| s.to_info())
        .unwrap_or_default();
    let deploy = state
        .deploy_state
        .lock()
        .map(|d| d.to_info())
        .unwrap_or_default();
    let operators = operator_key_infos(state, Some(current_operator_id));
    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "FleetControl-Server".into());
    let server_info = ServerInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        hostname,
        uptime_sec: state.started_at.elapsed().as_secs(),
        server_cert_pin: state.server_cert_pin.clone(),
        agent_port: state.config.server.port,
        operator_port: state.config.operator.port,
        operator_enabled: state.operator_enabled.load(Ordering::Relaxed),
        online_agents,
        total_agents,
        max_agents: state.config.server.max_agents,
        max_concurrent_transfers: state.config.server.max_concurrent_transfers,
        chunk_size_bytes: state.config.server.chunk_size_bytes,
        max_file_size_mb: state.config.files.max_file_size_mb,
        max_timeout_sec: state.config.execution.max_timeout_sec,
        default_timeout_sec: state.config.execution.default_timeout_sec,
        allowed_file_dirs: state.config.security.allowed_file_dirs.clone(),
        allowed_extensions: state.config.security.allowed_extensions.clone(),
        console_enabled: state.config.console.enabled,
        wol_enabled: state.config.wol.enabled,
        wol_broadcast: state.config.wol.broadcast_address.clone(),
        wol_port: state.config.wol.port,
        allow_auto_approve: state.config.security.allow_auto_approve,
        has_embedded_agent: crate::setup::has_embedded_agent()
            || crate::setup::agent_binary_bytes().is_some(),
        primary_ipv4: crate::discovery::primary_ipv4().map(|ip| ip.to_string()),
        install_key,
        installer_share,
        scan,
        deploy,
        operators,
        presets: crate::presets::preset_infos(
            &state
                .custom_presets
                .read()
                .map(|presets| presets.clone())
                .unwrap_or_default(),
        ),
        hall_layout: crate::net::hall_layout(state),
    };
    let msg = OperatorMessage::OperatorSnapshot {
        agents,
        operations_recent,
        transfers,
        console_sessions,
        server_info: Box::new(server_info),
        seq,
    };
    (msg, seq)
}

pub fn operator_key_infos(
    state: &NetworkState,
    current_operator_id: Option<&str>,
) -> Vec<OperatorKeyInfo> {
    state
        .registry
        .list_operators()
        .into_iter()
        .map(|rec| OperatorKeyInfo {
            is_current: current_operator_id.is_some_and(|id| id == rec.operator_id),
            operator_id: rec.operator_id,
            label: rec.label,
            created_at: rec.created_at,
            last_seen: rec.last_seen,
            revoked: rec.revoked,
        })
        .collect()
}

pub fn try_enqueue_operator_msg(
    tx: &mpsc::Sender<String>,
    message: &OperatorMessage,
) -> std::result::Result<(), &'static str> {
    let encoded = message.encode().map_err(|_| "encode_error")?;
    tx.try_send(encoded).map_err(|err| match err {
        mpsc::error::TrySendError::Full(_) => "slow_consumer",
        mpsc::error::TrySendError::Closed(_) => "channel_closed",
    })
}

/// Lossy-path только для screen frames. Возвращает Ok(false), если кадр был
/// молча дропнут из-за заполнения lossy-части очереди; закрытие канала остаётся ошибкой.
pub fn try_enqueue_operator_frame(
    tx: &mpsc::Sender<String>,
    message: &OperatorMessage,
) -> std::result::Result<bool, &'static str> {
    if tx.capacity() <= OPERATOR_CONTROL_RESERVED_SLOTS {
        return Ok(false);
    }
    let frame_budget_threshold = tx
        .max_capacity()
        .saturating_sub(OPERATOR_FRAME_QUEUE_BUDGET);
    if tx.capacity() <= frame_budget_threshold {
        return Ok(false);
    }
    let encoded = message.encode().map_err(|_| "encode_error")?;
    match tx.try_send(encoded) {
        Ok(()) => Ok(true),
        Err(mpsc::error::TrySendError::Full(_)) => Ok(false),
        Err(mpsc::error::TrySendError::Closed(_)) => Err("channel_closed"),
    }
}

async fn handle_operator_connection<S>(
    state: NetworkState,
    stream: S,
    peer: SocketAddr,
    unauthenticated_permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<String>(OPERATOR_OUTBOUND_CAPACITY);
    let writer_task = tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if writer.write_all(message.as_bytes()).await.is_err() {
                break;
            }
            let _ = writer.flush().await;
        }
    });

    let codec = LinesCodec::new_with_max_length(state.config.server.max_message_bytes);
    let mut lines = FramedRead::new(reader, codec);
    let first_line = timeout(Duration::from_secs(10), lines.next())
        .await
        .context("operator auth timeout")?
        .context("operator disconnected before auth")?
        .map_err(|error| anyhow::anyhow!("operator line error: {error}"))?;
    let first = OperatorMessage::decode(&first_line).context("invalid operator hello")?;
    let OperatorMessage::OperatorHello {
        protocol_version,
        token,
        client_name,
    } = first
    else {
        let _ = send_auth_error(&tx, "first message must be operator_hello").await;
        drop(tx);
        let _ = timeout(Duration::from_millis(200), writer_task).await;
        anyhow::bail!("first message was not operator_hello");
    };

    if protocol_version != OPERATOR_PROTOCOL_VERSION {
        let _ = send_auth_error(&tx, "unsupported operator protocol version").await;
        drop(tx);
        let _ = timeout(Duration::from_millis(200), writer_task).await;
        anyhow::bail!("unsupported operator protocol version {protocol_version}");
    }

    let Some(record) = state.registry.find_operator_by_token(&token) else {
        tracing::warn!(%peer, "rejected operator authentication attempt");
        let _ = send_auth_error(&tx, "invalid credentials").await;
        drop(tx);
        let _ = timeout(Duration::from_millis(200), writer_task).await;
        anyhow::bail!("invalid operator credentials");
    };

    let clean_client_name: String = client_name
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(64)
        .collect();
    let clean_client_name = if clean_client_name.is_empty() {
        "operator".to_string()
    } else {
        clean_client_name
    };
    let peer_ip = peer.ip().to_string();

    if let Err(error) = state.registry.touch_operator(&record.operator_id) {
        tracing::warn!(%error, operator_id = %record.operator_id, "failed to touch operator last_seen");
    }

    let session_id = format!("opsess-{}", Uuid::new_v4());
    let (close_tx, mut close_rx) = watch::channel::<Option<String>>(None);
    let new_session = ActiveOperatorSession {
        session_id: session_id.clone(),
        operator_id: record.operator_id.clone(),
        label: record.label.clone(),
        client_name: clean_client_name.clone(),
        peer_ip: peer_ip.clone(),
        close_tx: close_tx.clone(),
        outbound_tx: tx.clone(),
    };

    // Эксклюзивность сессии: новый оператор вытесняет старого.
    let displaced = state
        .active_operator
        .lock()
        .ok()
        .and_then(|mut guard| guard.replace(new_session));
    if let Some(old) = displaced {
        let _ = try_enqueue_operator_msg(
            &old.outbound_tx,
            &OperatorMessage::OperatorSessionClosed {
                reason: "displaced_by_new_session".into(),
            },
        );
        let _ = old.close_tx.send(Some("displaced_by_new_session".into()));
        let details = format!(
            "Сессия оператора {} ({}, {}) вытеснена новой сессией {} ({}, {})",
            old.label, old.client_name, old.peer_ip, record.label, clean_client_name, peer_ip
        );
        state.record_operation(OperationEntry {
            timestamp: Utc::now(),
            operation_type: "operator_displaced".into(),
            agent_id: "server".into(),
            task_id: format!("opdisp-{}", Uuid::new_v4()),
            file_name: String::new(),
            status: TaskStatus::Completed,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: None,
            details,
            origin: format!("operator:{}", record.label),
        });
        tracing::info!(
            old_client = %old.client_name,
            old_ip = %old.peer_ip,
            new_client = %clean_client_name,
            new_ip = %peer_ip,
            "operator session displaced by new connection"
        );
    }

    if let Ok(mut ui) = state.ui.write() {
        ui.active_operator = Some(ActiveOperatorUi {
            operator_id: record.operator_id.clone(),
            label: record.label.clone(),
            client_name: clean_client_name.clone(),
            peer_ip: peer_ip.clone(),
            connected_at: Utc::now(),
        });
    }
    state.emit_operators_changed();

    let server_name =
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "FleetControl-Server".into());
    if let Ok(encoded) = (OperatorMessage::OperatorAuthResult {
        ok: true,
        error: None,
        server_name: Some(server_name),
        server_cert_pin: Some(state.server_cert_pin.clone()),
        operator_id: Some(record.operator_id.clone()),
        operator_label: Some(record.label.clone()),
    })
    .encode()
    {
        let _ = tx.send(encoded).await;
    }
    drop(unauthenticated_permit);

    // Подписываемся на шину ДО снятия снапшота, чтобы не потерять события между ними.
    let mut bus_rx = state.operator_bus.subscribe();
    let mut screen_rx = state.screen_bus.subscribe();
    let (snapshot, mut min_seq) = build_operator_snapshot(&state, &record.operator_id);
    if let Err(reason) = try_enqueue_operator_msg(&tx, &snapshot) {
        cleanup_operator_session(&state, &session_id, HashMap::new()).await;
        writer_task.abort();
        anyhow::bail!("failed to enqueue snapshot: {reason}");
    }

    tracing::info!(
        operator_id = %record.operator_id,
        label = %record.label,
        client_name = %clean_client_name,
        %peer,
        "operator connected"
    );

    let origin = format!("operator:{}", record.label);
    let screen_viewer_key = format!("operator:{session_id}");
    let mut active_screen_agent: Option<String> = None;
    // session_id -> watermark seq шины на момент подписки: события с seq <= watermark
    // уже учтены в снапшоте вывода и не должны пересылаться повторно.
    let mut subscribed_consoles: HashMap<String, u64> = HashMap::new();
    let mut rate_limiter = ConsoleRateLimiter::new(MAX_CONSOLE_BYTES_PER_SEC);
    let mut active_uploads: HashMap<String, ActiveUpload> = HashMap::new();
    let mut close_reason: Option<String> = None;
    let mut last_inbound = tokio::time::Instant::now();

    loop {
        let idle_deadline = last_inbound + Duration::from_secs(OPERATOR_IDLE_TIMEOUT_SECS);
        tokio::select! {
            changed = close_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                if let Some(reason) = close_rx.borrow().clone() {
                    close_reason = Some(reason);
                    break;
                }
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                tracing::warn!(%peer, "operator heartbeat timeout (60s)");
                close_reason = Some("heartbeat_timeout".into());
                break;
            }
            screen_item = screen_rx.recv() => {
                match screen_item {
                    Ok(OperatorEvent::ScreenFrame { seq, frame }) => {
                        if active_screen_agent.as_deref() != Some(frame.source_agent_id.as_str()) {
                            continue;
                        }
                        let message = OperatorMessage::OperatorEvent {
                            event: OperatorEvent::ScreenFrame { seq, frame },
                        };
                        match try_enqueue_operator_frame(&tx, &message) {
                            Ok(true) => {}
                            Ok(false) => {
                                // Кадры — единственный lossy-класс протокола: переполненный
                                // зритель теряет кадр, но не разрывается и не блокирует control path.
                            }
                            Err(reason) => {
                                close_reason = Some(reason.to_string());
                                break;
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::debug!(%peer, skipped, "screen frame bus lagged; dropping stale frames");
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            bus_item = bus_rx.recv() => {
                match bus_item {
                    Ok(mut event) => {
                        if event.seq() <= min_seq {
                            continue;
                        }
                        match &mut event {
                            OperatorEvent::ConsoleOutputAppended { session_id: sid, seq, data, .. } => {
                                let Some(&watermark) = subscribed_consoles.get(sid) else {
                                    continue;
                                };
                                if *seq <= watermark {
                                    continue;
                                }
                                let Some(filtered) = rate_limiter.filter(sid, data, Instant::now()) else {
                                    continue;
                                };
                                *data = filtered;
                            }
                            OperatorEvent::ConsoleSessionRemoved { session_id: sid, .. } => {
                                subscribed_consoles.remove(sid);
                                rate_limiter.remove(sid);
                            }
                            OperatorEvent::OperatorsChanged { operators, .. } => {
                                for op in operators.iter_mut() {
                                    op.is_current = op.operator_id == record.operator_id;
                                }
                            }
                            OperatorEvent::ScreenStreamStopped { agent_id, .. }
                                if active_screen_agent.as_deref() == Some(agent_id.as_str()) =>
                            {
                                active_screen_agent = None;
                            }
                            _ => {}
                        }
                        if let Err(reason) = try_enqueue_operator_msg(&tx, &OperatorMessage::OperatorEvent { event }) {
                            close_reason = Some(reason.to_string());
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(%peer, skipped, "operator event bus lagged; closing as slow_consumer");
                        close_reason = Some("slow_consumer".into());
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            line_res = lines.next() => {
                let line = match line_res {
                    Some(Ok(line)) => {
                        last_inbound = tokio::time::Instant::now();
                        line
                    }
                    Some(Err(LinesCodecError::MaxLineLengthExceeded)) => {
                        last_inbound = tokio::time::Instant::now();
                        tracing::warn!(%peer, "oversized message from operator discarded");
                        continue;
                    }
                    Some(Err(LinesCodecError::Io(error))) => {
                        tracing::debug!(%peer, %error, "operator socket read failed");
                        break;
                    }
                    None => break,
                };
                let msg = match OperatorMessage::decode(&line) {
                    Ok(msg) => msg,
                    Err(error) => {
                        tracing::warn!(%peer, %error, "invalid operator message");
                        continue;
                    }
                };
                match msg {
                    OperatorMessage::Ping { ts_ms } => {
                        if let Err(reason) = try_enqueue_operator_msg(&tx, &OperatorMessage::Pong { ts_ms }) {
                            close_reason = Some(reason.to_string());
                            break;
                        }
                    }
                    OperatorMessage::OperatorFileUploadBegin {
                        request_id,
                        upload_id,
                        file_name,
                        size_bytes,
                        sha256,
                    } => {
                        let ack = handle_upload_begin(
                            &state,
                            &mut active_uploads,
                            request_id,
                            upload_id,
                            file_name,
                            size_bytes,
                            sha256,
                        )
                        .await;
                        if let Err(reason) = try_enqueue_operator_msg(&tx, &ack) {
                            close_reason = Some(reason.to_string());
                            break;
                        }
                    }
                    OperatorMessage::OperatorFileUploadChunk {
                        upload_id,
                        offset,
                        data_base64,
                    } => {
                        if let Err(error) = handle_upload_chunk(
                            &mut active_uploads,
                            &upload_id,
                            offset,
                            &data_base64,
                        )
                        .await
                        {
                            tracing::warn!(%upload_id, %error, "operator upload chunk error");
                            abort_active_upload(&mut active_uploads, &upload_id).await;
                        }
                    }
                    OperatorMessage::OperatorFileUploadEnd {
                        request_id,
                        upload_id,
                    } => {
                        let ack = handle_upload_end(
                            &state,
                            &mut active_uploads,
                            request_id,
                            &upload_id,
                        )
                        .await;
                        if let Err(reason) = try_enqueue_operator_msg(&tx, &ack) {
                            close_reason = Some(reason.to_string());
                            break;
                        }
                    }
                    OperatorMessage::OperatorFileUploadCancel { upload_id } => {
                        abort_active_upload(&mut active_uploads, &upload_id).await;
                    }
                    OperatorMessage::Command { command } => {
                        match command {
                            OperatorCommand::ScreenStart {
                                request_id,
                                target_agent_id,
                                fps,
                                quality,
                                scale,
                                control,
                            } => {
                                let result = state
                                    .attach_screen_stream(
                                        &screen_viewer_key,
                                        &target_agent_id,
                                        fps,
                                        quality,
                                        scale,
                                        control,
                                    )
                                    .await;
                                if result.is_ok() {
                                    active_screen_agent = Some(target_agent_id);
                                }
                                let ack = ack_from_result(request_id, result, None);
                                if let Err(reason) = try_enqueue_operator_msg(&tx, &ack) {
                                    close_reason = Some(reason.to_string());
                                    break;
                                }
                            }
                            OperatorCommand::ScreenUpdate {
                                request_id,
                                target_agent_id,
                                fps,
                                quality,
                                scale,
                            } => {
                                let result = state
                                    .update_screen_stream(
                                        &screen_viewer_key,
                                        &target_agent_id,
                                        fps,
                                        quality,
                                        scale,
                                    )
                                    .await;
                                let ack = ack_from_result(request_id, result, None);
                                if let Err(reason) = try_enqueue_operator_msg(&tx, &ack) {
                                    close_reason = Some(reason.to_string());
                                    break;
                                }
                            }
                            OperatorCommand::ScreenStop {
                                request_id,
                                target_agent_id,
                            } => {
                                let result = state
                                    .detach_screen_stream_from(&screen_viewer_key, &target_agent_id)
                                    .await;
                                if result.is_ok()
                                    && active_screen_agent.as_deref() == Some(target_agent_id.as_str())
                                {
                                    active_screen_agent = None;
                                }
                                let ack = ack_from_result(request_id, result, None);
                                if let Err(reason) = try_enqueue_operator_msg(&tx, &ack) {
                                    close_reason = Some(reason.to_string());
                                    break;
                                }
                            }
                            OperatorCommand::ScreenInput {
                                target_agent_id,
                                input,
                            } => {
                                if let Err(error) = state
                                    .send_screen_input(&screen_viewer_key, &target_agent_id, input)
                                    .await
                                {
                                    tracing::debug!(%target_agent_id, %error, "screen input rejected");
                                }
                            }
                            OperatorCommand::ConsoleSubscribe { session_id: sid } => {
                                // Watermark и снапшот захватываются под одним read-lock:
                                // события, emit'нутые до watermark, гарантированно учтены
                                // в снапшоте (мутация всегда предшествует emission) и
                                // отфильтровываются по seq, что исключает дублирование вывода.
                                let (data, watermark) = state
                                    .ui
                                    .read()
                                    .ok()
                                    .map(|ui| {
                                        let data = ui
                                            .console_sessions
                                            .get(&sid)
                                            .map(|s| tail_utf8(&s.output, MAX_CONSOLE_SNAPSHOT_BYTES))
                                            .unwrap_or_default();
                                        (data, state.operator_bus.current_seq())
                                    })
                                    .unwrap_or((String::new(), state.operator_bus.current_seq()));
                                subscribed_consoles.insert(sid.clone(), watermark);
                                if let Err(reason) = try_enqueue_operator_msg(
                                    &tx,
                                    &OperatorMessage::ConsoleOutputSnapshot {
                                        session_id: sid,
                                        data,
                                    },
                                ) {
                                    close_reason = Some(reason.to_string());
                                    break;
                                }
                            }
                            OperatorCommand::ConsoleUnsubscribe { session_id: sid } => {
                                subscribed_consoles.remove(&sid);
                                rate_limiter.remove(&sid);
                            }
                            OperatorCommand::RequestSnapshot {} => {
                                let (snap, seq) = build_operator_snapshot(&state, &record.operator_id);
                                min_seq = seq;
                                if let Err(reason) = try_enqueue_operator_msg(&tx, &snap) {
                                    close_reason = Some(reason.to_string());
                                    break;
                                }
                            }
                            other => {
                                let (responses, should_close) = dispatch_command(
                                    &state,
                                    &record.operator_id,
                                    &origin,
                                    other,
                                )
                                .await;
                                let mut send_failed = None;
                                for resp in responses {
                                    if let Err(reason) = try_enqueue_operator_msg(&tx, &resp) {
                                        send_failed = Some(reason.to_string());
                                        break;
                                    }
                                }
                                if let Some(reason) = send_failed {
                                    close_reason = Some(reason);
                                    break;
                                }
                                if let Some(reason) = should_close {
                                    close_reason = Some(reason);
                                    break;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(reason) = &close_reason {
        if reason != "displaced_by_new_session" {
            let _ = try_enqueue_operator_msg(
                &tx,
                &OperatorMessage::OperatorSessionClosed {
                    reason: reason.clone(),
                },
            );
        }
    }

    cleanup_operator_session(&state, &session_id, active_uploads).await;
    drop(tx);
    let _ = timeout(Duration::from_millis(200), writer_task).await;
    tracing::info!(operator_id = %record.operator_id, %peer, reason = ?close_reason, "operator disconnected");
    Ok(())
}

async fn send_auth_error(tx: &mpsc::Sender<String>, error: &str) -> Result<()> {
    let msg = OperatorMessage::OperatorAuthResult {
        ok: false,
        error: Some(error.to_string()),
        server_name: None,
        server_cert_pin: None,
        operator_id: None,
        operator_label: None,
    };
    let encoded = msg.encode()?;
    let _ = tx.send(encoded).await;
    Ok(())
}

async fn cleanup_operator_session(
    state: &NetworkState,
    session_id: &str,
    active_uploads: HashMap<String, ActiveUpload>,
) {
    let screen_viewer_key = format!("operator:{session_id}");
    let _ = state.detach_screen_stream(&screen_viewer_key).await;
    for (_, upload) in active_uploads {
        drop(upload.file);
        let _ = tokio::fs::remove_file(&upload.temp_path).await;
        if let Some(parent) = upload.temp_path.parent() {
            let _ = tokio::fs::remove_dir(parent).await;
        }
    }
    let cleared = state
        .active_operator
        .lock()
        .ok()
        .map(|mut guard| {
            let matches = guard
                .as_ref()
                .is_some_and(|active| active.session_id == session_id);
            if matches {
                *guard = None;
            }
            matches
        })
        .unwrap_or(false);
    if cleared {
        if let Ok(mut ui) = state.ui.write() {
            ui.active_operator = None;
        }
    }
}

fn tail_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut start = input.len() - max_bytes;
    while start < input.len() && !input.is_char_boundary(start) {
        start += 1;
    }
    input[start..].to_string()
}

fn sanitize_upload_id(upload_id: &str) -> Result<String> {
    if upload_id.is_empty()
        || upload_id.len() > 64
        || !upload_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
    {
        anyhow::bail!("invalid upload_id");
    }
    Ok(upload_id.to_string())
}

fn sanitize_file_name(file_name: &str) -> Result<String> {
    let trimmed = file_name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.chars().any(|ch| ch.is_control())
    {
        anyhow::bail!("invalid upload file name");
    }
    Ok(trimmed.to_string())
}

async fn handle_upload_begin(
    state: &NetworkState,
    active_uploads: &mut HashMap<String, ActiveUpload>,
    request_id: String,
    upload_id: String,
    file_name: String,
    size_bytes: u64,
    sha256: String,
) -> OperatorMessage {
    let res: Result<()> = async {
        if active_uploads.len() >= MAX_CONCURRENT_UPLOADS {
            anyhow::bail!("слишком много параллельных загрузок");
        }
        let clean_id = sanitize_upload_id(&upload_id)?;
        let clean_name = sanitize_file_name(&file_name)?;
        let max_bytes = state
            .config
            .files
            .max_file_size_mb
            .saturating_mul(1024 * 1024);
        if size_bytes > max_bytes {
            anyhow::bail!(
                "Файл больше разрешённого размера {} МБ",
                state.config.files.max_file_size_mb
            );
        }
        let ext = Path::new(&clean_name)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();
        let allowed = state
            .config
            .security
            .allowed_extensions
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&ext));
        if !allowed {
            anyhow::bail!("Расширение '{}' не разрешено настройками сервера", ext);
        }
        let dir = Path::new(&state.config.files.storage_dir)
            .join("operator_uploads")
            .join(&clean_id);
        tokio::fs::create_dir_all(&dir)
            .await
            .context("create upload staging dir")?;
        let temp_path = dir.join(format!("{clean_name}.part"));
        let final_path = dir.join(&clean_name);
        let file = tokio::fs::File::create(&temp_path)
            .await
            .context("create staging file")?;
        active_uploads.insert(
            clean_id,
            ActiveUpload {
                file,
                temp_path,
                final_path,
                size_bytes,
                expected_offset: 0,
                expected_sha256: sha256.to_ascii_lowercase(),
                hasher: Sha256::new(),
            },
        );
        Ok(())
    }
    .await;
    ack_from_result(request_id, res, None)
}

async fn handle_upload_chunk(
    active_uploads: &mut HashMap<String, ActiveUpload>,
    upload_id: &str,
    offset: u64,
    data_base64: &str,
) -> Result<()> {
    let upload = active_uploads
        .get_mut(upload_id)
        .context("unknown upload_id")?;
    if offset != upload.expected_offset {
        anyhow::bail!(
            "unexpected upload offset: got {}, expected {}",
            offset,
            upload.expected_offset
        );
    }
    let bytes = BASE64
        .decode(data_base64)
        .context("invalid base64 in upload chunk")?;
    let next_offset = upload
        .expected_offset
        .checked_add(bytes.len() as u64)
        .context("upload size overflow")?;
    if next_offset > upload.size_bytes {
        anyhow::bail!("upload chunk exceeds declared size");
    }
    upload.file.write_all(&bytes).await?;
    upload.hasher.update(&bytes);
    upload.expected_offset = next_offset;
    Ok(())
}

async fn handle_upload_end(
    state: &NetworkState,
    active_uploads: &mut HashMap<String, ActiveUpload>,
    request_id: String,
    upload_id: &str,
) -> OperatorMessage {
    let res: Result<()> = async {
        let mut upload = active_uploads
            .remove(upload_id)
            .context("unknown upload_id")?;
        upload.file.flush().await?;
        drop(upload.file);
        if upload.expected_offset != upload.size_bytes {
            let _ = tokio::fs::remove_file(&upload.temp_path).await;
            anyhow::bail!(
                "incomplete upload: received {} of {} bytes",
                upload.expected_offset,
                upload.size_bytes
            );
        }
        let actual_sha = hex::encode(upload.hasher.finalize());
        if !fleetcontrol_shared::constant_time_eq(&actual_sha, &upload.expected_sha256) {
            let _ = tokio::fs::remove_file(&upload.temp_path).await;
            anyhow::bail!("SHA-256 mismatch on uploaded file");
        }
        tokio::fs::rename(&upload.temp_path, &upload.final_path)
            .await
            .context("finalize staged upload")?;
        state
            .operator_uploads
            .insert(upload_id.to_string(), upload.final_path);
        Ok(())
    }
    .await;
    ack_from_result(request_id, res, None)
}

async fn abort_active_upload(active_uploads: &mut HashMap<String, ActiveUpload>, upload_id: &str) {
    if let Some(upload) = active_uploads.remove(upload_id) {
        drop(upload.file);
        let _ = tokio::fs::remove_file(&upload.temp_path).await;
        if let Some(parent) = upload.temp_path.parent() {
            let _ = tokio::fs::remove_dir(parent).await;
        }
    }
}

fn ack_from_result(
    request_id: String,
    result: Result<()>,
    data: Option<serde_json::Value>,
) -> OperatorMessage {
    match result {
        Ok(()) => OperatorMessage::OperatorCommandAck {
            request_id,
            ok: true,
            error: None,
            data,
        },
        Err(error) => OperatorMessage::OperatorCommandAck {
            request_id,
            ok: false,
            error: Some(error.to_string()),
            data: None,
        },
    }
}

async fn dispatch_command(
    state: &NetworkState,
    current_operator_id: &str,
    origin: &str,
    command: OperatorCommand,
) -> (Vec<OperatorMessage>, Option<String>) {
    match command {
        OperatorCommand::SendFile {
            request_id,
            targets,
            upload_id,
            destination,
            run_after,
            timeout_sec,
            action_arguments,
            action_working_dir,
        } => {
            let staged = state
                .operator_uploads
                .get(&upload_id)
                .map(|entry| entry.value().clone());
            let Some(path) = staged else {
                return (
                    vec![ack_from_result(
                        request_id,
                        Err(anyhow::anyhow!("Загруженный файл не найден (upload_id)")),
                        None,
                    )],
                    None,
                );
            };
            let result = send_file_to_targets_with_origin(
                state.clone(),
                targets,
                path.display().to_string(),
                destination,
                run_after,
                timeout_sec,
                action_arguments,
                action_working_dir,
                origin.to_string(),
            )
            .await;
            match result {
                Ok(count) => (
                    vec![OperatorMessage::OperatorCommandAck {
                        request_id,
                        ok: true,
                        error: None,
                        data: Some(serde_json::json!({ "queued": count })),
                    }],
                    None,
                ),
                Err(error) => (vec![ack_from_result(request_id, Err(error), None)], None),
            }
        }
        OperatorCommand::RetryTransfer {
            request_id,
            transfer_id,
        } => {
            let item = state
                .ui
                .read()
                .ok()
                .and_then(|ui| ui.transfer_progress.get(&transfer_id).cloned());
            let Some(item) = item else {
                return (
                    vec![ack_from_result(
                        request_id,
                        Err(anyhow::anyhow!("Передача не найдена")),
                        None,
                    )],
                    None,
                );
            };
            let result = send_file_to_targets_with_origin(
                state.clone(),
                vec![item.agent_id],
                item.source_path,
                Some(item.destination),
                item.run_after,
                item.timeout_sec,
                item.action_arguments,
                item.action_working_dir,
                origin.to_string(),
            )
            .await;
            (
                vec![ack_from_result(request_id, result.map(|_| ()), None)],
                None,
            )
        }
        OperatorCommand::CancelTransfer {
            request_id,
            agent_id,
            transfer_id,
        } => {
            let res = cancel_file_transfer(state, &agent_id, &transfer_id).await;
            (vec![ack_from_result(request_id, res, None)], None)
        }
        OperatorCommand::RunBat {
            request_id,
            targets,
            action,
        } => {
            let launched = launch_bat_with_origin(
                state.clone(),
                targets,
                action.path,
                action.working_dir,
                action.arguments,
                action.timeout_sec,
                origin.to_string(),
            )
            .await;
            (
                vec![OperatorMessage::OperatorCommandAck {
                    request_id,
                    ok: true,
                    error: None,
                    data: Some(serde_json::json!({ "launched": launched })),
                }],
                None,
            )
        }
        OperatorCommand::RunPreset {
            request_id,
            targets,
            preset_id,
            custom_script,
            custom_shell,
            timeout_sec,
        } => {
            let script_result: Result<Vec<u8>> = (|| {
                let custom_presets = state
                    .custom_presets
                    .read()
                    .map(|presets| presets.clone())
                    .unwrap_or_default();
                if let Some(custom) = custom_script {
                    let shell = custom_shell.unwrap_or_else(|| {
                        crate::presets::preset_by_id(&custom_presets, &preset_id)
                            .map(|p| p.shell)
                            .unwrap_or(fleetcontrol_shared::PresetShell::Cmd)
                    });
                    Ok(crate::presets::wrap_custom_script(shell, &custom))
                } else {
                    let preset = crate::presets::preset_by_id(&custom_presets, &preset_id)
                        .with_context(|| format!("Пресет '{preset_id}' не найден"))?;
                    Ok(crate::presets::wrap_custom_script(
                        preset.shell,
                        &preset.script,
                    ))
                }
            })();
            let script = match script_result {
                Ok(s) => s,
                Err(error) => return (vec![ack_from_result(request_id, Err(error), None)], None),
            };
            let staging = Path::new(&state.config.files.storage_dir).join("staging");
            let _ = std::fs::create_dir_all(&staging);
            let temp = staging.join(format!("fc-preset-{}.bat", Uuid::new_v4()));
            if let Err(error) = std::fs::write(&temp, script) {
                return (
                    vec![ack_from_result(
                        request_id,
                        Err(anyhow::anyhow!("Не удалось записать скрипт: {error}")),
                        None,
                    )],
                    None,
                );
            }
            let res = send_file_to_targets_with_origin(
                state.clone(),
                targets,
                temp.display().to_string(),
                None,
                true,
                timeout_sec,
                Vec::new(),
                None,
                origin.to_string(),
            )
            .await;
            match res {
                Ok(count) => (
                    vec![OperatorMessage::OperatorCommandAck {
                        request_id,
                        ok: true,
                        error: None,
                        data: Some(serde_json::json!({ "queued": count })),
                    }],
                    None,
                ),
                Err(error) => (vec![ack_from_result(request_id, Err(error), None)], None),
            }
        }
        OperatorCommand::ConsoleOpen {
            request_id,
            targets,
            shell,
        } => {
            let busy: HashSet<String> = state
                .ui
                .read()
                .map(|ui| {
                    ui.console_sessions
                        .values()
                        .filter(|s| s.active)
                        .map(|s| s.agent_id.clone())
                        .collect()
                })
                .unwrap_or_default();
            let mut opened = Vec::new();
            let mut last_err = None;
            for target in targets {
                if busy.contains(&target) {
                    continue;
                }
                match open_console_with_origin(state.clone(), target, shell.clone(), origin).await {
                    Ok(sid) => opened.push(sid),
                    Err(error) => last_err = Some(error.to_string()),
                }
            }
            if opened.is_empty() {
                let err = last_err
                    .unwrap_or_else(|| "Консоли уже открыты или цели не выбраны".to_string());
                (
                    vec![OperatorMessage::OperatorCommandAck {
                        request_id,
                        ok: false,
                        error: Some(err),
                        data: None,
                    }],
                    None,
                )
            } else {
                (
                    vec![OperatorMessage::OperatorCommandAck {
                        request_id,
                        ok: true,
                        error: last_err,
                        data: Some(serde_json::json!({ "session_ids": opened })),
                    }],
                    None,
                )
            }
        }
        OperatorCommand::ConsoleInput { session_id, data } => {
            let _ = send_console_input(state, &session_id, data).await;
            (Vec::new(), None)
        }
        OperatorCommand::ConsoleClose { session_id } => {
            let _ = close_console(state, &session_id).await;
            (Vec::new(), None)
        }
        OperatorCommand::ConsoleRemoveClosed { request_id } => {
            let mut removed_ids = Vec::new();
            if let Ok(mut ui) = state.ui.write() {
                removed_ids = ui
                    .console_sessions
                    .values()
                    .filter(|s| !s.active)
                    .map(|s| s.session_id.clone())
                    .collect();
                ui.console_sessions.retain(|_, s| s.active);
            }
            if !removed_ids.is_empty() {
                delete_console_logs(state, &removed_ids);
                for sid in &removed_ids {
                    state.emit_console_session_removed(sid);
                }
            }
            (
                vec![OperatorMessage::OperatorCommandAck {
                    request_id,
                    ok: true,
                    error: None,
                    data: Some(serde_json::json!({ "removed": removed_ids.len() })),
                }],
                None,
            )
        }
        OperatorCommand::AgentApprove {
            request_id,
            agent_id,
        } => {
            approve_agent_with_origin(state, &agent_id, origin);
            (vec![ack_from_result(request_id, Ok(()), None)], None)
        }
        OperatorCommand::AgentReject {
            request_id,
            agent_id,
        } => {
            reject_agent_with_origin(state, &agent_id, origin);
            (vec![ack_from_result(request_id, Ok(()), None)], None)
        }
        OperatorCommand::AgentBlock {
            request_id,
            agent_id,
        } => {
            block_agent_with_origin(state, &agent_id, origin);
            (vec![ack_from_result(request_id, Ok(()), None)], None)
        }
        OperatorCommand::AgentUnblock {
            request_id,
            agent_id,
        } => {
            unblock_agent_with_origin(state, &agent_id, origin);
            (vec![ack_from_result(request_id, Ok(()), None)], None)
        }
        OperatorCommand::AgentRevoke {
            request_id,
            agent_id,
            reason,
        } => {
            let reason = reason.unwrap_or_else(|| "отозван оператором".into());
            revoke_agent_with_origin(state, &agent_id, &reason, origin);
            (vec![ack_from_result(request_id, Ok(()), None)], None)
        }
        OperatorCommand::AgentRemove {
            request_id,
            agent_id,
        } => {
            remove_agent_with_origin(state, &agent_id, origin);
            (vec![ack_from_result(request_id, Ok(()), None)], None)
        }
        OperatorCommand::AgentRotateToken {
            request_id,
            agent_id,
        } => {
            let res = rotate_agent_token_with_origin(state, &agent_id, origin).await;
            (vec![ack_from_result(request_id, res, None)], None)
        }
        OperatorCommand::AgentSetDisplayName {
            request_id,
            agent_id,
            display_name,
        } => {
            let res = set_display_name_with_origin(state, &agent_id, &display_name, origin);
            (vec![ack_from_result(request_id, res, None)], None)
        }
        OperatorCommand::AgentSetHallLayout {
            request_id,
            agent_id,
            display_number,
            zone_name,
            grid_x,
            grid_y,
            notes,
        } => {
            let res = set_agent_hall_layout_with_origin(
                state,
                &agent_id,
                display_number.as_deref(),
                zone_name.as_deref(),
                grid_x,
                grid_y,
                notes.as_deref(),
                origin,
            );
            (vec![ack_from_result(request_id, res, None)], None)
        }
        OperatorCommand::HallLayoutUpdate { request_id, layout } => {
            let res = set_hall_config_with_origin(state, &layout, origin);
            (vec![ack_from_result(request_id, res, None)], None)
        }
        OperatorCommand::AgentWake {
            request_id,
            agent_id,
        } => {
            let res = wake_agent_with_origin(state, &agent_id, origin);
            (vec![ack_from_result(request_id, res, None)], None)
        }
        OperatorCommand::AgentShadow {
            request_id,
            agent_id,
            control,
        } => {
            let result = state
                .prepare_shadow_with_origin(&agent_id, control, origin)
                .await;
            let (res, data) = match result {
                Ok(target) => (Ok(()), Some(serde_json::to_value(target).unwrap())),
                Err(error) => (Err(error), None),
            };
            (vec![ack_from_result(request_id, res, data)], None)
        }
        OperatorCommand::ScanNetwork { request_id, prefix } => {
            let agent_ips: Vec<Ipv4Addr> = state
                .ui
                .read()
                .map(|ui| {
                    ui.agents
                        .values()
                        .filter_map(|a| a.ip.parse().ok())
                        .collect()
                })
                .unwrap_or_default();
            let cb_state = state.clone();
            let on_update: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                cb_state.emit_scan_updated();
            });
            crate::discovery::scan_subnet(
                state.scan_state.clone(),
                prefix.trim().to_string(),
                agent_ips,
                Some(on_update),
            );
            (vec![ack_from_result(request_id, Ok(()), None)], None)
        }
        OperatorCommand::Deploy {
            request_id,
            targets,
            username,
            mut password,
        } => {
            let res: Result<()> = (|| {
                let agent_binary =
                    crate::setup::agent_binary_bytes().context("agent.exe не найден на сервере")?;
                let ip = crate::discovery::primary_ipv4()
                    .context("Не удалось определить локальный IP сервера")?;
                let hosts: Vec<Ipv4Addr> = targets
                    .iter()
                    .filter_map(|t| t.parse::<Ipv4Addr>().ok())
                    .collect();
                if hosts.is_empty() {
                    anyhow::bail!("Не выбраны целевые IP-адреса");
                }
                let server_address = format!("{}:{}", ip, state.config.server.port);
                let install_key = state
                    .install_key
                    .read()
                    .map(|k| k.clone())
                    .unwrap_or_default();
                let params = crate::deploy::DeployParams {
                    hosts: hosts.clone(),
                    username: username.trim().to_string(),
                    password: std::mem::take(&mut password),
                    server_address,
                    install_key,
                    server_cert_pem: state.cert_pem.as_ref().clone(),
                };
                let cb_state = state.clone();
                let on_update: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                    cb_state.emit_deploy_updated();
                });
                crate::deploy::deploy_agents(
                    state.deploy_state.clone(),
                    params,
                    agent_binary,
                    Some(on_update),
                );
                state.record_operation(OperationEntry {
                    timestamp: Utc::now(),
                    operation_type: "deploy".into(),
                    agent_id: "server".into(),
                    task_id: format!("deploy-{}", Uuid::new_v4()),
                    file_name: String::new(),
                    status: TaskStatus::Completed,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: None,
                    details: format!(
                        "Запущена удалённая установка агента на {} ПК (учётная запись {})",
                        hosts.len(),
                        username.trim()
                    ),
                    origin: origin.to_string(),
                });
                Ok(())
            })();
            unsafe {
                password.as_bytes_mut().fill(0);
            }
            password.clear();
            (vec![ack_from_result(request_id, res, None)], None)
        }
        OperatorCommand::InstallerShareStart { request_id } => {
            match state.start_installer_share() {
                Ok(url) => (
                    vec![OperatorMessage::OperatorCommandAck {
                        request_id,
                        ok: true,
                        error: None,
                        data: Some(serde_json::json!({ "url": url })),
                    }],
                    None,
                ),
                Err(error) => (vec![ack_from_result(request_id, Err(error), None)], None),
            }
        }
        OperatorCommand::InstallerShareStop { request_id } => {
            state.stop_installer_share();
            (vec![ack_from_result(request_id, Ok(()), None)], None)
        }
        OperatorCommand::GetJournal {
            request_id,
            filter,
            offset,
            limit,
        } => {
            let (entries, has_more) = state.journal.query_filtered(&filter, offset, limit);
            (
                vec![OperatorMessage::JournalPage {
                    request_id,
                    entries,
                    has_more,
                }],
                None,
            )
        }
        OperatorCommand::GetPresets { request_id } => (
            vec![OperatorMessage::PresetsResponse {
                request_id,
                presets: crate::presets::preset_infos(
                    &state
                        .custom_presets
                        .read()
                        .map(|presets| presets.clone())
                        .unwrap_or_default(),
                ),
            }],
            None,
        ),
        OperatorCommand::PresetSave { request_id, preset } => {
            let result = (|| -> Result<()> {
                let section = crate::config::CustomPresetSection {
                    id: preset.id,
                    category: preset.category,
                    name: preset.name,
                    description: preset.description,
                    shell: preset.shell,
                    dangerous: preset.dangerous,
                    script: preset.script,
                };
                let mut presets = state
                    .custom_presets
                    .read()
                    .map(|items| items.clone())
                    .unwrap_or_default();
                if let Some(existing) = presets.iter_mut().find(|item| item.id == section.id) {
                    *existing = section;
                } else {
                    presets.push(section);
                }
                crate::config::update_custom_presets(&state.config_path, &presets)?;
                if let Ok(mut guard) = state.custom_presets.write() {
                    *guard = presets;
                }
                Ok(())
            })();
            let presets = crate::presets::preset_infos(
                &state
                    .custom_presets
                    .read()
                    .map(|presets| presets.clone())
                    .unwrap_or_default(),
            );
            (
                vec![
                    ack_from_result(request_id.clone(), result, None),
                    OperatorMessage::PresetsResponse {
                        request_id: format!("{request_id}-presets"),
                        presets,
                    },
                ],
                None,
            )
        }
        OperatorCommand::PresetDelete {
            request_id,
            preset_id,
        } => {
            let result = (|| -> Result<()> {
                let mut presets = state
                    .custom_presets
                    .read()
                    .map(|items| items.clone())
                    .unwrap_or_default();
                presets.retain(|preset| preset.id != preset_id);
                crate::config::update_custom_presets(&state.config_path, &presets)?;
                if let Ok(mut guard) = state.custom_presets.write() {
                    *guard = presets;
                }
                Ok(())
            })();
            let presets = crate::presets::preset_infos(
                &state
                    .custom_presets
                    .read()
                    .map(|presets| presets.clone())
                    .unwrap_or_default(),
            );
            (
                vec![
                    ack_from_result(request_id.clone(), result, None),
                    OperatorMessage::PresetsResponse {
                        request_id: format!("{request_id}-presets"),
                        presets,
                    },
                ],
                None,
            )
        }
        OperatorCommand::RotateInstallKey { request_id } => {
            let new_key = fleetcontrol_shared::generate_install_key();
            let res = crate::config::update_install_key(&state.config_path, &new_key);
            if res.is_ok() {
                if let Ok(mut key) = state.install_key.write() {
                    *key = new_key.clone();
                }
                state.emit_server_config_changed();
                state.record_operation(OperationEntry {
                    timestamp: Utc::now(),
                    operation_type: "rotate_install_key".into(),
                    agent_id: "server".into(),
                    task_id: format!("ik-{}", Uuid::new_v4()),
                    file_name: String::new(),
                    status: TaskStatus::Completed,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: None,
                    details: "Install key обновлён оператором".into(),
                    origin: origin.to_string(),
                });
                (
                    vec![OperatorMessage::OperatorCommandAck {
                        request_id,
                        ok: true,
                        error: None,
                        data: Some(serde_json::json!({ "install_key": new_key })),
                    }],
                    None,
                )
            } else {
                (vec![ack_from_result(request_id, res, None)], None)
            }
        }
        OperatorCommand::OperatorKeyCreate { request_id, label } => {
            match state.registry.create_operator(&label) {
                Ok((rec, token)) => {
                    state.emit_operators_changed();
                    state.record_operation(OperationEntry {
                        timestamp: Utc::now(),
                        operation_type: "operator_key_create".into(),
                        agent_id: "server".into(),
                        task_id: format!("opk-{}", Uuid::new_v4()),
                        file_name: String::new(),
                        status: TaskStatus::Completed,
                        exit_code: None,
                        stdout: String::new(),
                        stderr: String::new(),
                        error: None,
                        details: format!("Создан ключ оператора «{}»", rec.label),
                        origin: origin.to_string(),
                    });
                    (
                        vec![OperatorMessage::OperatorCommandAck {
                            request_id,
                            ok: true,
                            error: None,
                            data: Some(serde_json::json!({
                                "operator_id": rec.operator_id,
                                "label": rec.label,
                                "token": token,
                            })),
                        }],
                        None,
                    )
                }
                Err(error) => (vec![ack_from_result(request_id, Err(error), None)], None),
            }
        }
        OperatorCommand::OperatorKeyRevoke {
            request_id,
            operator_id,
            confirm_self,
        } => {
            let revoking_self = operator_id == current_operator_id;
            if revoking_self && !confirm_self {
                return (
                    vec![ack_from_result(
                        request_id,
                        Err(anyhow::anyhow!(
                            "Нельзя отозвать текущий активный ключ без явного подтверждения"
                        )),
                        None,
                    )],
                    None,
                );
            }
            let res = state.registry.revoke_operator(&operator_id);
            if res.is_ok() {
                state.emit_operators_changed();
                state.record_operation(OperationEntry {
                    timestamp: Utc::now(),
                    operation_type: "operator_key_revoke".into(),
                    agent_id: "server".into(),
                    task_id: format!("opr-{}", Uuid::new_v4()),
                    file_name: String::new(),
                    status: TaskStatus::Completed,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: None,
                    details: format!("Отозван ключ оператора {operator_id}"),
                    origin: origin.to_string(),
                });
            }
            let close = if res.is_ok() && revoking_self {
                Some("key_revoked".to_string())
            } else {
                None
            };
            (vec![ack_from_result(request_id, res, None)], close)
        }
        OperatorCommand::OperatorKeyRename {
            request_id,
            operator_id,
            label,
        } => {
            let res = state.registry.rename_operator(&operator_id, &label);
            if res.is_ok() {
                state.emit_operators_changed();
            }
            (vec![ack_from_result(request_id, res, None)], None)
        }
        OperatorCommand::SetOperatorPortEnabled {
            request_id,
            enabled,
        } => {
            let res = state.set_operator_port_enabled(enabled, origin);
            (vec![ack_from_result(request_id, res, None)], None)
        }
        OperatorCommand::ServerRestart { request_id } => {
            state.record_operation(OperationEntry {
                timestamp: Utc::now(),
                operation_type: "server_restart".into(),
                agent_id: "server".into(),
                task_id: format!("srv-restart-{}", Uuid::new_v4()),
                file_name: String::new(),
                status: TaskStatus::Completed,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                error: None,
                details: "Запрошен перезапуск сервера оператором".into(),
                origin: origin.to_string(),
            });
            tracing::info!(%origin, "server restart requested by operator");
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                trigger_server_restart();
            });
            (
                vec![ack_from_result(request_id, Ok(()), None)],
                Some("server_restarting".into()),
            )
        }
        OperatorCommand::ServerShutdown { request_id } => {
            state.record_operation(OperationEntry {
                timestamp: Utc::now(),
                operation_type: "server_shutdown".into(),
                agent_id: "server".into(),
                task_id: format!("srv-stop-{}", Uuid::new_v4()),
                file_name: String::new(),
                status: TaskStatus::Completed,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                error: None,
                details: "Запрошена остановка сервера оператором".into(),
                origin: origin.to_string(),
            });
            tracing::info!(%origin, "server shutdown requested by operator");
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                std::process::exit(0);
            });
            (
                vec![ack_from_result(request_id, Ok(()), None)],
                Some("server_shutting_down".into()),
            )
        }
        OperatorCommand::ScreenStart { request_id, .. }
        | OperatorCommand::ScreenUpdate { request_id, .. }
        | OperatorCommand::ScreenStop { request_id, .. } => (
            vec![ack_from_result(
                request_id,
                Err(anyhow::anyhow!(
                    "screen commands require an operator session viewer"
                )),
                None,
            )],
            None,
        ),
        OperatorCommand::ScreenInput { .. } => (Vec::new(), None),
        OperatorCommand::ConsoleSubscribe { .. }
        | OperatorCommand::ConsoleUnsubscribe { .. }
        | OperatorCommand::RequestSnapshot {} => (Vec::new(), None),
    }
}

fn trigger_server_restart() {
    if let Ok(exe) = std::env::current_exe() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut cmd = crate::setup::hidden_command(exe.to_str().unwrap_or("server.exe"));
        cmd.args(&args);
        if cmd.spawn().is_err() {
            let _ = crate::setup::hidden_command("schtasks")
                .args(["/run", "/tn", "FleetControlServer"])
                .spawn();
        }
    }
    std::process::exit(0);
}

#[allow(dead_code)]
pub fn installer_share_snapshot(info: &InstallerShareInfo) -> (bool, Option<String>, u64) {
    (info.active, info.url.clone(), info.expires_in_sec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use crate::journal::Journal;
    use crate::registry::Registry;
    use crate::state::new_shared_ui;
    use fleetcontrol_shared::tls_client;
    use tokio::net::TcpStream;

    fn test_network_state(op_port: u16) -> (NetworkState, PathBuf) {
        test_network_state_full(0, op_port, false)
    }

    fn test_network_state_full(
        agent_port: u16,
        op_port: u16,
        auto_approve: bool,
    ) -> (NetworkState, PathBuf) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("fc-optest-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = ServerConfig::default();
        cfg.server.bind_address = "127.0.0.1".into();
        cfg.server.port = agent_port;
        cfg.operator.enabled = true;
        cfg.operator.bind_address = "127.0.0.1".into();
        cfg.operator.port = op_port;
        cfg.security.allow_auto_approve = auto_approve;
        cfg.files.storage_dir = dir.join("files").display().to_string();
        cfg.logging.file = dir.join("server.log").display().to_string();
        cfg.logging.journal_file = dir.join("journal.db").display().to_string();
        let config_path = dir.join("server.toml");
        std::fs::write(&config_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();
        let journal = Journal::open(&dir.join("journal.db")).unwrap();
        let registry = Registry::open(&dir.join("registry.db")).unwrap();
        let tls =
            crate::tls::load_or_generate(&dir.join("server-cert.pem"), &dir.join("server-key.pem"))
                .unwrap();
        let cert_pem = std::fs::read(&tls.cert_pem_path).unwrap();
        let state = NetworkState::new(
            Arc::new(cfg),
            config_path,
            new_shared_ui(),
            journal,
            registry,
            tokio_rustls::TlsAcceptor::from(tls.config),
            tls.cert_pin,
            cert_pem,
        );
        (state, dir)
    }

    async fn connect_op_tls(
        port: u16,
    ) -> (
        FramedRead<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>, LinesCodec>,
        tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    ) {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(tls_client::build_tofu_client_config());
        let tls = connector
            .connect(tls_client::server_name(), tcp)
            .await
            .unwrap();
        let (r, w) = tokio::io::split(tls);
        let lines = FramedRead::new(r, LinesCodec::new_with_max_length(8 * 1024 * 1024));
        (lines, w)
    }

    fn free_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    #[test]
    fn console_rate_limiter_drops_excess_with_notice() {
        let mut limiter = ConsoleRateLimiter::new(100);
        let t0 = Instant::now();
        let first = limiter.filter("s1", &"a".repeat(80), t0).unwrap();
        assert_eq!(first.len(), 80);
        let second = limiter.filter("s1", &"b".repeat(50), t0).unwrap();
        assert!(second.starts_with(&"b".repeat(20)));
        assert!(second.contains("30 bytes dropped"));
        let third = limiter.filter("s1", &"c".repeat(40), t0);
        assert!(third.is_none());
        let next_window = limiter
            .filter("s1", "ok", t0 + Duration::from_secs(2))
            .unwrap();
        assert!(next_window.contains("70 bytes dropped"));
        assert!(next_window.ends_with("ok"));
    }

    #[test]
    fn slow_consumer_returns_error_on_full_bounded_channel() {
        let (tx, _rx) = mpsc::channel::<String>(2);
        let ping = OperatorMessage::Ping { ts_ms: 1 };
        assert!(try_enqueue_operator_msg(&tx, &ping).is_ok());
        assert!(try_enqueue_operator_msg(&tx, &ping).is_ok());
        assert_eq!(try_enqueue_operator_msg(&tx, &ping), Err("slow_consumer"));
    }

    #[test]
    fn screen_frames_drop_but_control_still_fits_reserved_capacity() {
        let (tx, _rx) = mpsc::channel::<String>(OPERATOR_CONTROL_RESERVED_SLOTS + 2);
        let frame = OperatorMessage::OperatorEvent {
            event: OperatorEvent::ScreenFrame {
                seq: 1,
                frame: fleetcontrol_shared::ScreenFrame {
                    source_agent_id: "pc-1".into(),
                    frame_seq: 1,
                    width: 1280,
                    height: 720,
                    jpeg_base64: "anBlZw".into(),
                    captured_ms: 1,
                },
            },
        };
        assert_eq!(try_enqueue_operator_frame(&tx, &frame), Ok(true));
        assert_eq!(try_enqueue_operator_frame(&tx, &frame), Ok(true));
        assert_eq!(try_enqueue_operator_frame(&tx, &frame), Ok(false));

        let control = OperatorMessage::Pong { ts_ms: 10 };
        assert!(try_enqueue_operator_msg(&tx, &control).is_ok());
    }

    #[test]
    fn screen_frames_drop_once_latency_budget_is_exceeded() {
        let (tx, mut rx) = mpsc::channel::<String>(OPERATOR_OUTBOUND_CAPACITY);
        let frame = OperatorMessage::OperatorEvent {
            event: OperatorEvent::ScreenFrame {
                seq: 1,
                frame: fleetcontrol_shared::ScreenFrame {
                    source_agent_id: "pc-1".into(),
                    frame_seq: 1,
                    width: 1280,
                    height: 720,
                    jpeg_base64: "anBlZw".into(),
                    captured_ms: 1,
                },
            },
        };

        for _ in 0..OPERATOR_FRAME_QUEUE_BUDGET {
            assert_eq!(try_enqueue_operator_frame(&tx, &frame), Ok(true));
        }
        assert_eq!(try_enqueue_operator_frame(&tx, &frame), Ok(false));

        // Даже если занятые слоты заполнены контрольными сообщениями, кадр всё
        // равно дропается: любая очередь означает, что зритель уже отстаёт.
        let control = OperatorMessage::Ping { ts_ms: 10 };
        assert!(try_enqueue_operator_msg(&tx, &control).is_ok());
        assert_eq!(try_enqueue_operator_frame(&tx, &frame), Ok(false));

        // После того как зритель разгрёб очередь ниже latency-бюджета, свежий
        // кадр снова принимается — поток восстанавливается без реконнекта.
        rx.try_recv().unwrap();
        rx.try_recv().unwrap();
        assert_eq!(try_enqueue_operator_frame(&tx, &frame), Ok(true));
    }

    #[tokio::test]
    async fn screen_upstream_is_shared_and_last_detach_stops_agent() {
        let (state, dir) = test_network_state(0);
        let mut agent_rx = state.insert_test_agent_connection("pc-1");
        state
            .attach_screen_stream("viewer-1", "pc-1", 100, 1, 2.0, false)
            .await
            .unwrap();
        let start = fleetcontrol_shared::Message::decode(agent_rx.recv().await.unwrap().trim_end())
            .unwrap();
        assert!(matches!(
            start,
            fleetcontrol_shared::Message::ScreenStart {
                fps: 30,
                quality: 10,
                scale: 1.0,
                control: false
            }
        ));

        state
            .attach_screen_stream("viewer-2", "pc-1", 20, 60, 0.5, false)
            .await
            .unwrap();
        let update =
            fleetcontrol_shared::Message::decode(agent_rx.recv().await.unwrap().trim_end())
                .unwrap();
        assert!(matches!(
            update,
            fleetcontrol_shared::Message::ScreenUpdate { fps: 20, .. }
        ));
        {
            let streams = state.screen_streams.lock().unwrap();
            assert_eq!(streams.len(), 1);
            assert_eq!(streams["pc-1"].subscribers.len(), 2);
        }

        state.detach_screen_stream("viewer-1").await.unwrap();
        assert!(agent_rx.try_recv().is_err());
        state.detach_screen_stream("viewer-2").await.unwrap();
        let stop = fleetcontrol_shared::Message::decode(agent_rx.recv().await.unwrap().trim_end())
            .unwrap();
        assert!(matches!(stop, fleetcontrol_shared::Message::ScreenStop));
        assert!(state.screen_streams.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn screen_stream_limit_is_four_upstream_agents() {
        let (state, dir) = test_network_state(0);
        let mut receivers = Vec::new();
        for idx in 0..4 {
            let agent_id = format!("pc-{idx}");
            receivers.push(state.insert_test_agent_connection(&agent_id));
            state
                .attach_screen_stream(&format!("viewer-{idx}"), &agent_id, 10, 60, 0.5, false)
                .await
                .unwrap();
        }
        receivers.push(state.insert_test_agent_connection("pc-5"));
        let error = state
            .attach_screen_stream("viewer-5", "pc-5", 10, 60, 0.5, false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("limit"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn screen_frames_route_without_reencoding_and_oversize_drops() {
        let (state, dir) = test_network_state(0);
        let mut agent_rx = state.insert_test_agent_connection("pc-1");
        state
            .attach_screen_stream("viewer-1", "pc-1", 10, 60, 0.5, false)
            .await
            .unwrap();
        let _ = agent_rx.recv().await;
        let mut frames = state.screen_bus.subscribe();
        state.route_screen_frame("pc-1", 7, 1280, 720, "original-base64".into(), 99);
        let event = frames.recv().await.unwrap();
        match event {
            OperatorEvent::ScreenFrame { frame, .. } => {
                assert_eq!(frame.source_agent_id, "pc-1");
                assert_eq!(frame.frame_seq, 7);
                assert_eq!(frame.jpeg_base64, "original-base64");
            }
            other => panic!("unexpected event: {other:?}"),
        }

        state.route_screen_frame(
            "pc-1",
            8,
            1280,
            720,
            "x".repeat(crate::net::MAX_SCREEN_FRAME_BASE64_BYTES + 1),
            100,
        );
        assert!(frames.try_recv().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn large_base64_screen_frame_passes_real_lines_codec_limit() {
        let raw = vec![0x5Au8; 5 * 1024 * 1024];
        let jpeg_base64 = BASE64.encode(raw);
        let frame = fleetcontrol_shared::Message::ScreenFrame {
            frame_seq: 1,
            width: 1920,
            height: 1080,
            jpeg_base64,
            captured_ms: 1,
        };
        let encoded = frame.encode().unwrap();
        assert!(encoded.len() < fleetcontrol_shared::DEFAULT_MAX_MESSAGE_BYTES);

        let (mut writer, reader) = tokio::io::duplex(encoded.len() + 16);
        let write_task = tokio::spawn(async move {
            writer.write_all(encoded.as_bytes()).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let codec = LinesCodec::new_with_max_length(fleetcontrol_shared::DEFAULT_MAX_MESSAGE_BYTES);
        let mut lines = FramedRead::new(reader, codec);
        let line = lines.next().await.unwrap().unwrap();
        assert!(matches!(
            fleetcontrol_shared::Message::decode(&line).unwrap(),
            fleetcontrol_shared::Message::ScreenFrame { frame_seq: 1, .. }
        ));
        write_task.await.unwrap();
    }

    #[tokio::test]
    async fn operator_auth_and_session_displacement() {
        let port = free_port();
        let (state, dir) = test_network_state(port);
        let (op_rec, valid_token) = state.registry.create_operator("Admin1").unwrap();
        let (rev_rec, revoked_token) = state.registry.create_operator("RevokedOp").unwrap();
        state
            .registry
            .revoke_operator(&rev_rec.operator_id)
            .unwrap();

        let server_state = state.clone();
        let server_task = tokio::spawn(async move {
            run_operator_server(server_state).await;
        });
        tokio::time::sleep(Duration::from_millis(120)).await;

        // 1. Invalid token rejected
        {
            let (mut lines, mut w) = connect_op_tls(port).await;
            let hello = OperatorMessage::OperatorHello {
                protocol_version: OPERATOR_PROTOCOL_VERSION,
                token: "fkc_operator_invalid_00000000000000000000000000".into(),
                client_name: "bad".into(),
            };
            w.write_all(hello.encode().unwrap().as_bytes())
                .await
                .unwrap();
            let line = lines.next().await.unwrap().unwrap();
            let msg = OperatorMessage::decode(&line).unwrap();
            assert!(matches!(
                msg,
                OperatorMessage::OperatorAuthResult { ok: false, .. }
            ));
        }

        // 2. Revoked token rejected
        {
            let (mut lines, mut w) = connect_op_tls(port).await;
            let hello = OperatorMessage::OperatorHello {
                protocol_version: OPERATOR_PROTOCOL_VERSION,
                token: revoked_token,
                client_name: "revoked".into(),
            };
            w.write_all(hello.encode().unwrap().as_bytes())
                .await
                .unwrap();
            let line = lines.next().await.unwrap().unwrap();
            let msg = OperatorMessage::decode(&line).unwrap();
            assert!(matches!(
                msg,
                OperatorMessage::OperatorAuthResult { ok: false, .. }
            ));
        }

        // 3. Valid operator 1 connects and gets auth ok + snapshot
        let (mut lines1, mut w1) = connect_op_tls(port).await;
        let hello1 = OperatorMessage::OperatorHello {
            protocol_version: OPERATOR_PROTOCOL_VERSION,
            token: valid_token.clone(),
            client_name: "op-one".into(),
        };
        w1.write_all(hello1.encode().unwrap().as_bytes())
            .await
            .unwrap();
        let auth1 = OperatorMessage::decode(&lines1.next().await.unwrap().unwrap()).unwrap();
        assert!(matches!(
            auth1,
            OperatorMessage::OperatorAuthResult { ok: true, .. }
        ));
        let snap1 = OperatorMessage::decode(&lines1.next().await.unwrap().unwrap()).unwrap();
        assert!(matches!(snap1, OperatorMessage::OperatorSnapshot { .. }));
        assert_eq!(
            state
                .ui
                .read()
                .unwrap()
                .active_operator
                .as_ref()
                .unwrap()
                .operator_id,
            op_rec.operator_id
        );

        // 4. Operator 2 connects -> displaces operator 1
        let (mut lines2, mut w2) = connect_op_tls(port).await;
        let hello2 = OperatorMessage::OperatorHello {
            protocol_version: OPERATOR_PROTOCOL_VERSION,
            token: valid_token,
            client_name: "op-two".into(),
        };
        w2.write_all(hello2.encode().unwrap().as_bytes())
            .await
            .unwrap();
        let auth2 = OperatorMessage::decode(&lines2.next().await.unwrap().unwrap()).unwrap();
        assert!(matches!(
            auth2,
            OperatorMessage::OperatorAuthResult { ok: true, .. }
        ));

        // Operator 1 receives OperatorSessionClosed { reason: "displaced_by_new_session" }
        let mut saw_displaced = false;
        for _ in 0..10 {
            let Some(Ok(line)) = timeout(Duration::from_secs(2), lines1.next())
                .await
                .unwrap_or(None)
            else {
                break;
            };
            if let Ok(OperatorMessage::OperatorSessionClosed { reason }) =
                OperatorMessage::decode(&line)
            {
                if reason == "displaced_by_new_session" {
                    saw_displaced = true;
                    break;
                }
            }
        }
        assert!(
            saw_displaced,
            "first operator must receive displacement notice"
        );

        server_task.abort();
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    type OpLines =
        FramedRead<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>, LinesCodec>;
    type OpWriter = tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>;

    async fn send_op(w: &mut OpWriter, msg: &OperatorMessage) {
        w.write_all(msg.encode().unwrap().as_bytes()).await.unwrap();
    }

    async fn wait_op<F>(lines: &mut OpLines, mut pred: F, what: &str) -> OperatorMessage
    where
        F: FnMut(&OperatorMessage) -> bool,
    {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(Instant::now() < deadline, "timeout waiting for {what}");
            let line = timeout(Duration::from_secs(5), lines.next())
                .await
                .unwrap_or_else(|_| panic!("timeout waiting for {what}"))
                .expect("operator stream closed")
                .expect("operator line error");
            let msg = OperatorMessage::decode(&line).expect("decode operator message");
            if pred(&msg) {
                return msg;
            }
        }
    }

    fn is_ack(request: &str) -> impl FnMut(&OperatorMessage) -> bool + '_ {
        move |m| {
            matches!(
                m,
                OperatorMessage::OperatorCommandAck { request_id, ok: true, .. }
                if request_id == request
            )
        }
    }

    async fn op_hello(port: u16, token: &str, name: &str) -> (OpLines, OpWriter) {
        let (mut lines, mut w) = connect_op_tls(port).await;
        send_op(
            &mut w,
            &OperatorMessage::OperatorHello {
                protocol_version: OPERATOR_PROTOCOL_VERSION,
                token: token.to_string(),
                client_name: name.into(),
            },
        )
        .await;
        let auth = wait_op(
            &mut lines,
            |m| matches!(m, OperatorMessage::OperatorAuthResult { ok: true, .. }),
            "auth ok",
        )
        .await;
        assert!(matches!(
            auth,
            OperatorMessage::OperatorAuthResult { ok: true, .. }
        ));
        (lines, w)
    }

    #[tokio::test]
    async fn operator_screen_commands_reach_single_upstream() {
        use fleetcontrol_shared::{Message, RemoteInputEvent};

        let port = free_port();
        let (state, dir) = test_network_state(port);
        let (_op_rec, token) = state.registry.create_operator("ScreenOp").unwrap();
        let mut agent_rx = state.insert_test_agent_connection("pc-screen");

        let server_state = state.clone();
        let server_task = tokio::spawn(async move {
            run_operator_server(server_state).await;
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (mut lines, mut w) = op_hello(port, &token, "screen-viewer").await;
        wait_op(
            &mut lines,
            |m| matches!(m, OperatorMessage::OperatorSnapshot { .. }),
            "snapshot",
        )
        .await;

        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::ScreenStart {
                    request_id: "r-screen-start".into(),
                    target_agent_id: "pc-screen".into(),
                    fps: 100,
                    quality: 1,
                    scale: 2.0,
                    control: true,
                },
            },
        )
        .await;
        wait_op(&mut lines, is_ack("r-screen-start"), "screen start ack").await;
        let start = Message::decode(agent_rx.recv().await.unwrap().trim_end()).unwrap();
        assert!(matches!(
            start,
            Message::ScreenStart {
                fps: 30,
                quality: 10,
                scale: 1.0,
                control: true
            }
        ));

        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::ScreenInput {
                    target_agent_id: "pc-screen".into(),
                    input: RemoteInputEvent::Key {
                        scan_code: 30,
                        vk_code: 65,
                        pressed: true,
                    },
                },
            },
        )
        .await;
        assert!(matches!(
            Message::decode(agent_rx.recv().await.unwrap().trim_end()).unwrap(),
            Message::ScreenInput { .. }
        ));

        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::ScreenUpdate {
                    request_id: "r-screen-update".into(),
                    target_agent_id: "pc-screen".into(),
                    fps: 12,
                    quality: 70,
                    scale: 0.75,
                },
            },
        )
        .await;
        wait_op(&mut lines, is_ack("r-screen-update"), "screen update ack").await;
        assert!(matches!(
            Message::decode(agent_rx.recv().await.unwrap().trim_end()).unwrap(),
            Message::ScreenUpdate {
                fps: 12,
                quality: 70,
                ..
            }
        ));

        state.route_screen_frame("pc-screen", 3, 640, 480, "anBlZw".into(), 77);
        let event = wait_op(
            &mut lines,
            |m| {
                matches!(
                    m,
                    OperatorMessage::OperatorEvent {
                        event: OperatorEvent::ScreenFrame { .. }
                    }
                )
            },
            "screen frame event",
        )
        .await;
        assert!(matches!(
            event,
            OperatorMessage::OperatorEvent {
                event: OperatorEvent::ScreenFrame { frame, .. }
            } if frame.source_agent_id == "pc-screen" && frame.frame_seq == 3
        ));

        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::ScreenStop {
                    request_id: "r-screen-stop".into(),
                    target_agent_id: "pc-screen".into(),
                },
            },
        )
        .await;
        wait_op(&mut lines, is_ack("r-screen-stop"), "screen stop ack").await;
        assert!(matches!(
            Message::decode(agent_rx.recv().await.unwrap().trim_end()).unwrap(),
            Message::ScreenStop
        ));

        server_task.abort();
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Сквозной сценарий ТЗ: auth → snapshot → ping/pong → upload chunks → SendFile →
    // RunBat → ConsoleOpen (offline) → события шины → журнал с origin=operator →
    // вытеснение → переподключение.
    #[tokio::test]
    async fn operator_end_to_end_upload_commands_events_journal() {
        use fleetcontrol_shared::{JournalFilter, RunBatAction};

        let port = free_port();
        let (state, dir) = test_network_state(port);
        let (_op_rec, token) = state.registry.create_operator("E2E").unwrap();

        // Офлайн-ПК в состоянии UI (как восстановленный из реестра при старте сервера).
        {
            let mut ui = state.ui.write().unwrap();
            ui.agents.insert(
                "pc-e2e".to_string(),
                crate::state::AgentUi {
                    agent_id: "pc-e2e".into(),
                    hostname: "PC-E2E".into(),
                    ip: "192.0.2.10".into(),
                    agent_version: "0.1.0".into(),
                    os: "Windows 10".into(),
                    mac_address: None,
                    status: fleetcontrol_shared::AgentStatus::Active,
                    online: false,
                    connected_at: None,
                    last_activity: None,
                    active_task: None,
                    last_result: None,
                    waking_since: None,
                    display_name: String::new(),
                    display_number: None,
                    zone_name: None,
                    grid_x: None,
                    grid_y: None,
                    notes: None,
                    active_session_id: None,
                },
            );
        }

        let server_state = state.clone();
        let server_task = tokio::spawn(async move {
            run_operator_server(server_state).await;
        });
        tokio::time::sleep(Duration::from_millis(120)).await;

        // 1. Auth + snapshot с офлайн-агентом.
        let (mut lines, mut w) = op_hello(port, &token, "e2e-one").await;
        let snap = wait_op(
            &mut lines,
            |m| matches!(m, OperatorMessage::OperatorSnapshot { .. }),
            "snapshot",
        )
        .await;
        if let OperatorMessage::OperatorSnapshot { agents, .. } = &snap {
            assert!(
                agents.iter().any(|a| a.agent_id == "pc-e2e"),
                "snapshot must include offline agent"
            );
        } else {
            panic!("expected snapshot");
        }

        // 2. Ping/pong heartbeat.
        send_op(&mut w, &OperatorMessage::Ping { ts_ms: 42 }).await;
        let pong = wait_op(
            &mut lines,
            |m| matches!(m, OperatorMessage::Pong { ts_ms: 42 }),
            "pong",
        )
        .await;
        assert!(matches!(pong, OperatorMessage::Pong { ts_ms: 42 }));

        // 3. Upload файла двумя чанками с корректными offset.
        let content = b"@echo off\r\necho e2e\r\n";
        let sha = hex::encode(Sha256::digest(content));
        let upload_id = "upe2e1".to_string();
        send_op(
            &mut w,
            &OperatorMessage::OperatorFileUploadBegin {
                request_id: "r-up-begin".into(),
                upload_id: upload_id.clone(),
                file_name: "e2e-test.bat".into(),
                size_bytes: content.len() as u64,
                sha256: sha,
            },
        )
        .await;
        wait_op(&mut lines, is_ack("r-up-begin"), "upload begin ack").await;
        let mid = 5_usize;
        send_op(
            &mut w,
            &OperatorMessage::OperatorFileUploadChunk {
                upload_id: upload_id.clone(),
                offset: 0,
                data_base64: BASE64.encode(&content[..mid]),
            },
        )
        .await;
        send_op(
            &mut w,
            &OperatorMessage::OperatorFileUploadChunk {
                upload_id: upload_id.clone(),
                offset: mid as u64,
                data_base64: BASE64.encode(&content[mid..]),
            },
        )
        .await;
        send_op(
            &mut w,
            &OperatorMessage::OperatorFileUploadEnd {
                request_id: "r-up-end".into(),
                upload_id: upload_id.clone(),
            },
        )
        .await;
        wait_op(&mut lines, is_ack("r-up-end"), "upload end ack").await;

        // 4. SendFile по upload_id — файл из staging ставится в очередь на офлайн-ПК.
        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::SendFile {
                    request_id: "r-send".into(),
                    targets: vec!["pc-e2e".into()],
                    upload_id: upload_id.clone(),
                    destination: None,
                    run_after: false,
                    timeout_sec: 30,
                    action_arguments: vec![],
                    action_working_dir: None,
                },
            },
        )
        .await;
        let ack = wait_op(&mut lines, is_ack("r-send"), "sendfile ack").await;
        if let OperatorMessage::OperatorCommandAck { data, .. } = &ack {
            assert_eq!(
                data.as_ref()
                    .and_then(|d| d.get("queued"))
                    .and_then(|v| v.as_u64()),
                Some(1)
            );
        }

        // 5. RunBat на офлайн-ПК: ack ok, но launched=0, журнал всё равно пишется.
        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::RunBat {
                    request_id: "r-bat".into(),
                    targets: vec!["pc-e2e".into()],
                    action: RunBatAction {
                        path: "C:\\test.bat".into(),
                        working_dir: None,
                        arguments: vec![],
                        timeout_sec: 30,
                    },
                },
            },
        )
        .await;
        wait_op(&mut lines, is_ack("r-bat"), "runbat ack").await;

        // 6. ConsoleOpen на офлайн-ПК: ack с ошибкой, но journal-запись с origin есть.
        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::ConsoleOpen {
                    request_id: "r-con".into(),
                    targets: vec!["pc-e2e".into()],
                    shell: "cmd".into(),
                },
            },
        )
        .await;
        let con_ack = wait_op(
            &mut lines,
            |m| matches!(m, OperatorMessage::OperatorCommandAck { request_id, .. } if request_id == "r-con"),
            "console ack",
        )
        .await;
        assert!(matches!(
            con_ack,
            OperatorMessage::OperatorCommandAck { ok: false, .. }
        ));

        // 7. События шины доходят до оператора (операции записывались на шагах 4-6).
        let event = wait_op(
            &mut lines,
            |m| matches!(m, OperatorMessage::OperatorEvent { .. }),
            "operator event",
        )
        .await;
        assert!(matches!(event, OperatorMessage::OperatorEvent { .. }));

        // 8. Журнал через GetJournal: send_file/run_bat/console_open с origin=operator:E2E.
        let mut saw_send_file = false;
        let mut saw_run_bat = false;
        let mut saw_console = false;
        for _ in 0..20 {
            send_op(
                &mut w,
                &OperatorMessage::Command {
                    command: OperatorCommand::GetJournal {
                        request_id: "r-jrn".into(),
                        filter: JournalFilter::default(),
                        offset: 0,
                        limit: 100,
                    },
                },
            )
            .await;
            let page = wait_op(
                &mut lines,
                |m| matches!(m, OperatorMessage::JournalPage { .. }),
                "journal page",
            )
            .await;
            if let OperatorMessage::JournalPage { entries, .. } = &page {
                for entry in entries {
                    if entry.origin != "operator:E2E" {
                        continue;
                    }
                    match entry.operation_type.as_str() {
                        "send_file" | "send_file_run" => saw_send_file = true,
                        "run_bat" => saw_run_bat = true,
                        "console_open" => saw_console = true,
                        _ => {}
                    }
                }
            }
            if saw_send_file && saw_run_bat && saw_console {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            saw_send_file,
            "journal must contain send_file with origin operator:E2E"
        );
        assert!(
            saw_run_bat,
            "journal must contain run_bat with origin operator:E2E"
        );
        assert!(
            saw_console,
            "journal must contain console_open with origin operator:E2E"
        );

        // 9. Вытеснение второй сессией и переподключение первой.
        let (mut lines2, w2) = op_hello(port, &token, "e2e-two").await;
        let displaced = wait_op(
            &mut lines,
            |m| {
                matches!(
                    m,
                    OperatorMessage::OperatorSessionClosed { reason }
                    if reason == "displaced_by_new_session"
                )
            },
            "displacement notice",
        )
        .await;
        assert!(matches!(
            displaced,
            OperatorMessage::OperatorSessionClosed { .. }
        ));
        drop(w);
        drop(lines);

        // Первая сессия переподключается и вытесняет вторую обратно.
        let (mut lines3, _w3) = op_hello(port, &token, "e2e-one-back").await;
        let snap3 = wait_op(
            &mut lines3,
            |m| matches!(m, OperatorMessage::OperatorSnapshot { .. }),
            "snapshot after reconnect",
        )
        .await;
        assert!(matches!(snap3, OperatorMessage::OperatorSnapshot { .. }));
        let displaced2 = wait_op(
            &mut lines2,
            |m| {
                matches!(
                    m,
                    OperatorMessage::OperatorSessionClosed { reason }
                    if reason == "displaced_by_new_session"
                )
            },
            "second session displacement",
        )
        .await;
        assert!(matches!(
            displaced2,
            OperatorMessage::OperatorSessionClosed { .. }
        ));
        drop(w2);

        // Вытеснение зафиксировано в журнале сервера.
        let mut saw_displacement_journal = false;
        for _ in 0..20 {
            let entries = state
                .journal
                .query_filtered(&JournalFilter::default(), 0, 200)
                .0;
            if entries
                .iter()
                .any(|e| e.operation_type == "operator_displaced" && e.origin == "operator:E2E")
            {
                saw_displacement_journal = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            saw_displacement_journal,
            "journal must record operator_displaced"
        );

        server_task.abort();
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    type AgentLines =
        FramedRead<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>, LinesCodec>;
    type AgentWriter = tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>;

    async fn connect_agent_tls(port: u16) -> (AgentLines, AgentWriter) {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(tls_client::build_tofu_client_config());
        let tls = connector
            .connect(tls_client::server_name(), tcp)
            .await
            .unwrap();
        let (r, w) = tokio::io::split(tls);
        let lines = FramedRead::new(r, LinesCodec::new_with_max_length(8 * 1024 * 1024));
        (lines, w)
    }

    async fn agent_send(w: &mut AgentWriter, msg: &fleetcontrol_shared::Message) {
        w.write_all(msg.encode().unwrap().as_bytes()).await.unwrap();
    }

    async fn agent_recv(lines: &mut AgentLines) -> fleetcontrol_shared::Message {
        let line = timeout(Duration::from_secs(10), lines.next())
            .await
            .expect("agent read timeout")
            .expect("agent stream closed")
            .expect("agent line error");
        fleetcontrol_shared::Message::decode(&line).expect("decode agent message")
    }

    fn register_msg(
        agent_id: &str,
        token: Option<String>,
        install_key: Option<String>,
    ) -> fleetcontrol_shared::Message {
        fleetcontrol_shared::Message::Register {
            protocol_version: fleetcontrol_shared::PROTOCOL_VERSION,
            agent_id: agent_id.into(),
            hostname: "PC-LIVE".into(),
            ip: String::new(),
            agent_version: "0.1.0".into(),
            os: "Windows 10".into(),
            token,
            install_key,
            mac_address: None,
            started_at: Utc::now(),
            capabilities: vec![],
        }
    }

    // Симулированный агент: enrollment по install key, переподключение с токеном,
    // затем цикл ответов на команды сервера (консоль, BAT, файлы).
    async fn fake_agent_live(port: u16, install_key: String) {
        use fleetcontrol_shared::Message;
        let agent_id = "pc-live";
        // 1. Enrollment по install key.
        let token = {
            let (mut lines, mut w) = connect_agent_tls(port).await;
            agent_send(&mut w, &register_msg(agent_id, None, Some(install_key))).await;
            let result = agent_recv(&mut lines).await;
            let Message::RegisterResult {
                ok: true,
                agent_token: Some(token),
                ..
            } = result
            else {
                panic!("enrollment failed: {result:?}");
            };
            token
        };
        // 2. Переподключение с выданным токеном.
        let (mut lines, mut w) = connect_agent_tls(port).await;
        agent_send(&mut w, &register_msg(agent_id, Some(token), None)).await;
        let result = agent_recv(&mut lines).await;
        assert!(
            matches!(result, Message::RegisterResult { ok: true, .. }),
            "token registration failed: {result:?}"
        );
        // 3. Цикл обработки команд сервера.
        while let Some(Ok(line)) = lines.next().await {
            let Ok(msg) = Message::decode(&line) else {
                continue;
            };
            match msg {
                Message::ConsoleOpen { session_id, .. } => {
                    agent_send(
                        &mut w,
                        &Message::ConsoleOpened {
                            session_id: session_id.clone(),
                            ok: true,
                            error: None,
                        },
                    )
                    .await;
                    agent_send(
                        &mut w,
                        &Message::ConsoleOutput {
                            session_id,
                            data: "Microsoft Windows [Version 10.0]\r\nC:\\fake>".into(),
                        },
                    )
                    .await;
                }
                Message::ConsoleInput { session_id, data } => {
                    agent_send(
                        &mut w,
                        &Message::ConsoleOutput {
                            session_id,
                            data: format!("{data}FAKE_ECHO_MARKER\r\nC:\\fake>"),
                        },
                    )
                    .await;
                }
                Message::ConsoleClose { session_id } => {
                    agent_send(
                        &mut w,
                        &Message::ConsoleClosed {
                            session_id,
                            reason: "closed_by_server".into(),
                        },
                    )
                    .await;
                }
                Message::RunBat { command_id, .. } => {
                    agent_send(
                        &mut w,
                        &Message::BatResult {
                            command_id,
                            status: fleetcontrol_shared::TaskStatus::Completed,
                            exit_code: Some(0),
                            stdout: "BAT_LIVE_OK".into(),
                            stderr: String::new(),
                            started_at: Utc::now(),
                            finished_at: Utc::now(),
                            error: None,
                        },
                    )
                    .await;
                }
                Message::FileEnd { transfer_id } => {
                    agent_send(
                        &mut w,
                        &Message::FileResult {
                            transfer_id,
                            status: fleetcontrol_shared::TaskStatus::Completed,
                            sha256_ok: true,
                            saved_path: Some("C:\\fake\\file.bat".into()),
                            action_status: None,
                            exit_code: None,
                            stdout: String::new(),
                            stderr: String::new(),
                            error: None,
                        },
                    )
                    .await;
                }
                _ => {}
            }
        }
    }

    // Полный сквозной сценарий ТЗ с живым агентом: enrollment агента виден оператору,
    // SendFile через upload доезжает до агента, RunBat выполняется, консоль
    // открывается/пишет/читает/закрывается, журнал содержит origin=operator.
    #[tokio::test]
    async fn operator_live_agent_full_cycle() {
        use fleetcontrol_shared::{JournalFilter, RunBatAction};

        let agent_port = free_port();
        let op_port = free_port();
        let (state, dir) = test_network_state_full(agent_port, op_port, true);
        let (_op_rec, token) = state.registry.create_operator("Live").unwrap();
        let install_key = state.install_key.read().unwrap().clone();

        let agent_server = state.clone();
        let agent_task = tokio::spawn(async move {
            let _ = crate::net::run_server(agent_server).await;
        });
        let op_server = state.clone();
        let op_task = tokio::spawn(async move {
            run_operator_server(op_server).await;
        });
        tokio::time::sleep(Duration::from_millis(150)).await;

        // 1. Оператор подключается ДО агента и получает пустой snapshot.
        let (mut lines, mut w) = op_hello(op_port, &token, "live-op").await;
        wait_op(
            &mut lines,
            |m| matches!(m, OperatorMessage::OperatorSnapshot { .. }),
            "initial snapshot",
        )
        .await;

        // 2. Живой агент: enrollment + подключение.
        let agent_handle = tokio::spawn(fake_agent_live(agent_port, install_key));

        // 3. Оператор видит появление агента онлайн через события шины.
        let agent_event = wait_op(
            &mut lines,
            |m| {
                matches!(
                    m,
                    OperatorMessage::OperatorEvent {
                        event: OperatorEvent::AgentUpsert { agent, .. }
                    } if agent.agent_id == "pc-live" && agent.online
                )
            },
            "agent online event",
        )
        .await;
        assert!(matches!(agent_event, OperatorMessage::OperatorEvent { .. }));

        // 4. Upload + SendFile: файл доезжает до агента, операция завершается успехом.
        let content = b"@echo off\r\necho live\r\n";
        let sha = hex::encode(Sha256::digest(content));
        let upload_id = "uplive1".to_string();
        send_op(
            &mut w,
            &OperatorMessage::OperatorFileUploadBegin {
                request_id: "l-up-b".into(),
                upload_id: upload_id.clone(),
                file_name: "live-test.bat".into(),
                size_bytes: content.len() as u64,
                sha256: sha,
            },
        )
        .await;
        wait_op(&mut lines, is_ack("l-up-b"), "upload begin ack").await;
        send_op(
            &mut w,
            &OperatorMessage::OperatorFileUploadChunk {
                upload_id: upload_id.clone(),
                offset: 0,
                data_base64: BASE64.encode(content),
            },
        )
        .await;
        send_op(
            &mut w,
            &OperatorMessage::OperatorFileUploadEnd {
                request_id: "l-up-e".into(),
                upload_id: upload_id.clone(),
            },
        )
        .await;
        wait_op(&mut lines, is_ack("l-up-e"), "upload end ack").await;
        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::SendFile {
                    request_id: "l-send".into(),
                    targets: vec!["pc-live".into()],
                    upload_id,
                    destination: None,
                    run_after: false,
                    timeout_sec: 30,
                    action_arguments: vec![],
                    action_working_dir: None,
                },
            },
        )
        .await;
        wait_op(&mut lines, is_ack("l-send"), "sendfile ack").await;
        // Дожидаемся завершения передачи (событие OperationUpdated completed).
        wait_op(
            &mut lines,
            |m| {
                matches!(
                    m,
                    OperatorMessage::OperatorEvent {
                        event: OperatorEvent::OperationUpdated { entry, .. }
                    } if entry.operation_type == "send_file"
                        && entry.status == fleetcontrol_shared::TaskStatus::Completed
                )
            },
            "send_file completion event",
        )
        .await;

        // 5. RunBat на живом агенте: выполняется, stdout BAT_LIVE_OK.
        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::RunBat {
                    request_id: "l-bat".into(),
                    targets: vec!["pc-live".into()],
                    action: RunBatAction {
                        path: "C:\\fake\\file.bat".into(),
                        working_dir: None,
                        arguments: vec![],
                        timeout_sec: 30,
                    },
                },
            },
        )
        .await;
        wait_op(&mut lines, is_ack("l-bat"), "runbat ack").await;
        wait_op(
            &mut lines,
            |m| {
                matches!(
                    m,
                    OperatorMessage::OperatorEvent {
                        event: OperatorEvent::OperationUpdated { entry, .. }
                    } if entry.operation_type == "run_bat"
                        && entry.status == fleetcontrol_shared::TaskStatus::Completed
                        && entry.stdout.contains("BAT_LIVE_OK")
                )
            },
            "run_bat completion event",
        )
        .await;

        // 6. Консоль: открыть → подписаться → ввод → живой вывод → закрыть.
        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::ConsoleOpen {
                    request_id: "l-con".into(),
                    targets: vec!["pc-live".into()],
                    shell: "cmd".into(),
                },
            },
        )
        .await;
        let con_ack = wait_op(&mut lines, is_ack("l-con"), "console open ack").await;
        let session_id = if let OperatorMessage::OperatorCommandAck { data, .. } = &con_ack {
            data.as_ref()
                .and_then(|d| d.get("session_ids"))
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .expect("session id in ack")
                .to_string()
        } else {
            panic!("expected console ack");
        };
        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::ConsoleSubscribe {
                    session_id: session_id.clone(),
                },
            },
        )
        .await;
        // Снапшот вывода консоли приходит при подписке.
        wait_op(
            &mut lines,
            |m| matches!(m, OperatorMessage::ConsoleOutputSnapshot { session_id: sid, .. } if *sid == session_id),
            "console output snapshot",
        )
        .await;
        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::ConsoleInput {
                    session_id: session_id.clone(),
                    data: "echo hi\r\n".into(),
                },
            },
        )
        .await;
        // Живой вывод доходит до подписанного оператора.
        wait_op(
            &mut lines,
            |m| {
                matches!(
                    m,
                    OperatorMessage::OperatorEvent {
                        event: OperatorEvent::ConsoleOutputAppended { session_id: sid, data, .. }
                    } if *sid == session_id && data.contains("FAKE_ECHO_MARKER")
                )
            },
            "live console output",
        )
        .await;
        send_op(
            &mut w,
            &OperatorMessage::Command {
                command: OperatorCommand::ConsoleClose {
                    session_id: session_id.clone(),
                },
            },
        )
        .await;

        // 7. Журнал: операции живого цикла помечены origin=operator:Live.
        let mut verified = false;
        for _ in 0..20 {
            let entries = state
                .journal
                .query_filtered(&JournalFilter::default(), 0, 200)
                .0;
            let bat_ok = entries.iter().any(|e| {
                e.operation_type == "run_bat"
                    && e.origin == "operator:Live"
                    && e.status == fleetcontrol_shared::TaskStatus::Completed
            });
            let file_ok = entries.iter().any(|e| {
                e.operation_type == "send_file"
                    && e.origin == "operator:Live"
                    && e.status == fleetcontrol_shared::TaskStatus::Completed
            });
            let console_ok = entries
                .iter()
                .any(|e| e.operation_type == "console_open" && e.origin == "operator:Live");
            if bat_ok && file_ok && console_ok {
                verified = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            verified,
            "journal must contain completed operator-origin operations"
        );

        agent_handle.abort();
        agent_task.abort();
        op_task.abort();
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
